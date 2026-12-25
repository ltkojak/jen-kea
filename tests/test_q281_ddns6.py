"""
tests/test_q281_ddns6.py
────────────────────────
Q281 (lane N): DDNS for kea-dhcp6 against the real test database. The Naming tab of /ddns takes `family=v6` (the IPv6 half of the same page), its save goes through
`kea_changeset.apply_change("dhcp6", ...)` over the file path of every server, the Status tab says what each kea-dhcp6 sends, the D2 Configuration tab hints the ip6.arpa. zones
of the IPv6 subnets the caller sees, Health, Capabilities and the Doctor read `Dhcp6` beside `Dhcp4` while IPv6 is on, and the Reconcile page says AAAA records are not compared.

The Kea hosts are `tests/_author_world.World`: two hosts whose kea-dhcp6.conf really changes (`jen-kea-helper` is the stand-in), and here also a kea-dhcp4.conf and a
kea-dhcp-ddns.conf each, so "leaves Dhcp4 and D2's file alone" is observed as the state of the hosts. The pure half is `tests/test_q281_ddns6_pure.py`.
"""

import copy
import re

import pytest

from jen import extensions
from jen.services import health
from tests._author_world import A, B, World

V4 = {1: {"name": "LAN-A", "cidr": "192.168.1.0/24"}, 2: {"name": "LAN-B", "cidr": "192.168.2.0/24"}}
V6 = {
    5: {"name": "V6-FIVE", "cidr": "2001:db8:5::/64", "paired_subnet4_id": 1},
    6: {"name": "V6-SIX", "cidr": "2001:db8:6::/64", "paired_subnet4_id": None},
    7: {"name": "V6-SEVEN", "cidr": "2001:db8:7::/64", "paired_subnet4_id": 2},
}
ZONE5 = "0.0.0.0.5.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
ZONE6 = "0.0.0.0.6.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
ZONE7 = "0.0.0.0.7.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
ZONE_V4_1 = "1.168.192.in-addr.arpa."
SENTENCE6 = "No Kea server takes a change to kea-dhcp6:"  # (Q282) the one sentence of T8: it no longer names the file


def _dhcp4():
    return {
        "Dhcp4": {
            "valid-lifetime": 3600,
            "ddns-qualifying-suffix": "v4.example.com",
            "dhcp-ddns": {"enable-updates": False},
        }
    }


def _dhcp6():
    return {
        "Dhcp6": {
            "interfaces-config": {"interfaces": []},
            "preferred-lifetime": 3000,
            "ddns-qualifying-suffix": "v6.example.com",
            "dhcp-ddns": {"enable-updates": False, "server-ip": "127.0.0.1", "server-port": 53001},
            "subnet6": [{"id": 5, "subnet": "2001:db8:5::/64"}],
        }
    }


def _d2():
    return {
        "DhcpDdns": {
            "ip-address": "127.0.0.1",
            "port": 53001,
            "forward-ddns": {"ddns-domains": []},
            "reverse-ddns": {"ddns-domains": []},
        }
    }


@pytest.fixture
def world(monkeypatch, db, mock_kea):
    """Two hosts holding a kea-dhcp6.conf, a kea-dhcp4.conf and a kea-dhcp-ddns.conf each; kea-dhcp6 answers `config-get` with host 1's file. IPv6 is OFF: a test asks for
    `ipv6_flag_on` when it wants it on."""
    w = World(monkeypatch)
    monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal", lambda server, cfg: "")
    monkeypatch.setattr(
        "jen.services.investigation_logging.file_write_refusal_for", lambda server, cfg, service="dhcp4": ""
    )
    w.fake.responses["service"] = {"ok": True, "unit": "kea-dhcp6-server", "state": "active"}
    for sid in (1, 2):
        w.put(sid, _dhcp6(), f"sha6-{sid}")
        w.fake.configs[(sid, "dhcp4")] = _dhcp4()
        w.fake.shas[(sid, "dhcp4")] = f"sha4-{sid}"
        w.fake.configs[(sid, "d2")] = _d2()
        w.fake.shas[(sid, "d2")] = f"shad2-{sid}"
    monkeypatch.setattr(extensions, "SUBNET_MAP", copy.deepcopy(V4))
    monkeypatch.setattr(extensions, "SUBNET6_MAP", copy.deepcopy(V6))
    monkeypatch.setattr("jen.services.kea.get_active_kea_server", lambda: dict(A))
    w.asked6 = []

    def kea6_command(command, arguments=None, server=None):
        w.asked6.append(command)
        return {"result": 0, "arguments": {"Dhcp6": w.fake.configs[(1, "dhcp6")]["Dhcp6"]}}

    monkeypatch.setattr("jen.services.kea6.kea6_command", kea6_command)
    return w


def _files(w):
    return {k: copy.deepcopy(v) for k, v in w.fake.configs.items()}


def _audits(db, action):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT entity, details FROM audit_log WHERE action=%s ORDER BY id", (action,))
        return [(r["entity"], r["details"]) for r in cur.fetchall()]


def _flashes(client):
    with client.session_transaction() as sess:
        return [msg for _cat, msg in sess.get("_flashes", [])]


def _form(**over):
    data = {
        "family": "v6",
        "enable-updates": "1",
        "server-ip": "127.0.0.1",
        "server-port": "53001",
        "ncr-protocol": "UDP",
        "ncr-format": "JSON",
        "ddns-send-updates": "1",
        "ddns-replace-client-name": "never",
        "ddns-generated-prefix": "myhost",
        "ddns-qualifying-suffix": "lan6.example.com",
        "ddns-conflict-resolution-mode": "check-with-dhcid",
        "hostname-char-set": "[^A-Za-z0-9.-]",
        "hostname-char-replacement": "x",
    }
    data.update(over)
    return data


def _naming_card(html):
    """The Naming card of the page, with the per-session token taken out of it."""
    m = re.search(
        r'<div class="card">\s*<div class="card-header"><span class="card-title">.{0,200}?DDNS Naming.*?</form>',
        html,
        re.S,
    )
    assert m, "no naming card"
    return re.sub(r'name="csrf_token" value="[^"]*"', 'name="csrf_token" value=""', m.group(0))


def _switch(html):
    return re.sub(r'<div class="segmented-control segmented">.*?</div>\s*', "", html, flags=re.S)


class TestIpv6IsOff:
    def test_family_v6_is_404_on_get_and_post_and_nothing_is_sent(self, logged_in_client, world):
        before = _files(world)
        assert logged_in_client.get("/ddns?tab=naming&family=v6").status_code == 404
        assert logged_in_client.post("/ddns/naming/save", data=_form()).status_code == 404
        assert _files(world) == before and world.fake.calls == [] and world.asked6 == []

    def test_the_ipv4_page_has_no_switch_and_names_no_dhcp6(self, logged_in_client, world):
        r = logged_in_client.get("/ddns?tab=naming")
        html = r.data.decode()
        assert r.status_code == 200 and "segmented-control" not in html
        assert 'name="family"' not in html and "dhcp6" not in html and "kea-dhcp6" not in html
        assert 'value="v4.example.com"' in html and "Whether dhcp4 tells D2" in html
        assert world.asked6 == []

    def test_the_status_tab_asks_no_kea_dhcp6_and_shows_no_second_card(self, logged_in_client, world):
        r = logged_in_client.get("/ddns?tab=status")
        assert r.status_code == 200 and "dhcp6" not in r.data.decode() and world.asked6 == []

    def test_the_reverse_hints_are_ipv4_only(self, logged_in_client, world):
        html = logged_in_client.get("/ddns?tab=d2config").data.decode()
        assert ZONE_V4_1 in html and "ip6.arpa" not in html.replace("e.g. ", "")


class TestTheNamingPageOfKeaDhcp6:
    def test_the_ipv4_half_is_the_page_it_was_with_only_the_switch_added(self, logged_in_client, world, db):
        off = logged_in_client.get("/ddns?tab=naming").data.decode()
        from jen.models.user import _invalidate_settings_cache, set_global_setting

        set_global_setting("ipv6_enabled", "true")
        _invalidate_settings_cache()
        try:
            on = logged_in_client.get("/ddns?tab=naming").data.decode()
            explicit = logged_in_client.get("/ddns?tab=naming&family=v4").data.decode()
        finally:
            set_global_setting("ipv6_enabled", "false")
            _invalidate_settings_cache()
        assert "segmented-control" in on and 'href="/ddns?tab=naming&family=v6"' in on
        assert _naming_card(_switch(on)) == _naming_card(off) == _naming_card(_switch(explicit))
        assert 'value="v4.example.com"' in on and "v6.example.com" not in on

    def test_the_switch_names_the_two_families_and_marks_the_current_one(self, logged_in_client, world, ipv6_flag_on):
        v6 = logged_in_client.get("/ddns?tab=naming&family=v6").data.decode()
        assert re.search(r'href="/ddns\?tab=naming" class="btn btn-sm btn-secondary">IPv4<', v6)
        assert re.search(r'href="/ddns\?tab=naming&family=v6" class="btn btn-sm btn-primary">IPv6<', v6)

    def test_the_form_shows_kea_dhcp6s_settings_and_not_kea_dhcp4s(self, logged_in_client, world, ipv6_flag_on):
        html = logged_in_client.get("/ddns?tab=naming&family=v6").data.decode()
        assert 'value="v6.example.com"' in html and "v4.example.com" not in html
        assert '<input type="hidden" name="family" value="v6">' in html
        assert (
            "Whether dhcp6 tells D2" in html and "dhcp4" not in html.split("DDNS Naming", 1)[1].split("</form>", 1)[0]
        )
        assert "Save DDNS Naming" in html and SENTENCE6 not in html

    def test_a_kea_dhcp6_conf_that_cannot_be_read_says_so_by_name(self, logged_in_client, world, ipv6_flag_on):
        for sid in (1, 2):
            world.fake.configs.pop((sid, "dhcp6"))
        html = logged_in_client.get("/ddns?tab=naming&family=v6").data.decode()
        assert "Could not read kea-dhcp6.conf from the active server" in html and "kea-dhcp4.conf" not in html

    def test_the_save_writes_dhcp6_on_both_hosts_and_nothing_else(self, logged_in_client, world, ipv6_flag_on, db):
        before = _files(world)
        r = logged_in_client.post("/ddns/naming/save", data=_form(), follow_redirects=False)
        assert r.status_code == 302 and r.headers["Location"].endswith("/ddns?tab=naming&family=v6")
        for sid in (1, 2):
            d6 = world.fake.configs[(sid, "dhcp6")]["Dhcp6"]
            assert d6["dhcp-ddns"]["enable-updates"] is True and d6["ddns-qualifying-suffix"] == "lan6.example.com"
            assert d6["preferred-lifetime"] == 3000 and d6["subnet6"] == before[(sid, "dhcp6")]["Dhcp6"]["subnet6"]
            assert world.fake.configs[(sid, "dhcp4")] == before[(sid, "dhcp4")]  # kea-dhcp4.conf is as it was
            assert world.fake.configs[(sid, "d2")] == before[(sid, "d2")]  # D2's file is as it was
        applied = world.calls("apply-config")
        assert sorted((sid, p["service"]) for sid, p in applied) == [(1, "dhcp6"), (2, "dhcp6")]
        assert {p["service"] for _sid, p in world.calls("service")} <= {"dhcp6"}
        assert world.calls("service"), "kea-dhcp6 is restarted on each host"

    def test_the_saved_value_reads_back_on_the_page(self, logged_in_client, world, ipv6_flag_on):
        logged_in_client.post("/ddns/naming/save", data=_form(**{"ddns-qualifying-suffix": "back.example.com"}))
        html = logged_in_client.get("/ddns?tab=naming&family=v6").data.decode()
        assert 'value="back.example.com"' in html

    def test_the_save_is_one_audit_row_and_a_save_of_ipv4_is_not(self, logged_in_client, world, ipv6_flag_on, db):
        logged_in_client.post("/ddns/naming/save", data=_form())
        rows = _audits(db, "SAVE_DDNS6")
        assert len(rows) == 1 and rows[0][0] == "dhcp6" and "enable-updates=True" in rows[0][1]
        assert "lan6.example.com" in rows[0][1]
        n = len(rows)
        logged_in_client.post("/ddns/naming/save", data=_form(family="v4"))
        assert len(_audits(db, "SAVE_DDNS6")) == n

    def test_an_ipv4_save_still_writes_dhcp4_only(self, logged_in_client, world, ipv6_flag_on):
        before = _files(world)
        r = logged_in_client.post("/ddns/naming/save", data=_form(family="v4"), follow_redirects=False)
        assert r.status_code == 302 and r.headers["Location"].endswith("/ddns?tab=naming")
        assert [p["service"] for _sid, p in world.calls("apply-config")] == ["dhcp4", "dhcp4"]
        for sid in (1, 2):
            assert world.fake.configs[(sid, "dhcp6")] == before[(sid, "dhcp6")]
            assert world.fake.configs[(sid, "dhcp4")]["Dhcp4"]["ddns-qualifying-suffix"] == "lan6.example.com"

    def test_a_bad_port_refuses_before_anything_is_written(self, logged_in_client, world, ipv6_flag_on):
        r = logged_in_client.post("/ddns/naming/save", data=_form(**{"server-port": "99999"}), follow_redirects=False)
        assert r.status_code == 302 and r.headers["Location"].endswith("family=v6")
        assert world.calls("apply-config") == []
        assert any("port must be 1-65535" in f for f in _flashes(logged_in_client))

    def test_a_host_that_changed_since_the_form_was_read_is_not_overwritten(
        self, logged_in_client, world, ipv6_flag_on
    ):
        world.fail_apply.add(2)
        before = _files(world)
        logged_in_client.post("/ddns/naming/save", data=_form())
        assert world.fake.configs[(1, "dhcp6")] == before[(1, "dhcp6")], (
            "the first host is put back when the second fails"
        )

    def test_the_two_writers_warning_is_asked_of_dhcp6(self, logged_in_client, world, ipv6_flag_on):
        hook = {"library": "/usr/lib/kea/hooks/libdhcp_run_script.so"}
        for sid in (1, 2):
            world.fake.configs[(sid, "dhcp6")]["Dhcp6"]["hooks-libraries"] = [hook]
        page = logged_in_client.get("/ddns?tab=naming&family=v6").data.decode()
        assert "libdhcp_run_script.so" in page and "dhcp6 sends updates to D2 and a run_script hook is loaded" in page
        logged_in_client.post("/ddns/naming/save", data=_form())
        assert any(f.startswith("dhcp6 sends updates to D2 and a run_script hook") for f in _flashes(logged_in_client))

    def test_a_hook_on_dhcp4_alone_is_no_warning_for_the_ipv6_form(self, logged_in_client, world, ipv6_flag_on):
        hook = {"library": "/usr/lib/kea/hooks/libdhcp_run_script.so"}
        for sid in (1, 2):
            world.fake.configs[(sid, "dhcp4")]["Dhcp4"]["hooks-libraries"] = [hook]
        assert "libdhcp_run_script.so" not in logged_in_client.get("/ddns?tab=naming&family=v6").data.decode()
        logged_in_client.post("/ddns/naming/save", data=_form())
        assert not any("run_script" in f for f in _flashes(logged_in_client))

    def test_a_viewer_is_sent_to_status_and_cannot_save(self, client, db, world, ipv6_flag_on):
        from tests.conftest import restricted_client

        restricted_client(client, db, allowed_subnets=None, role="viewer", username="q281n_viewer")
        before = _files(world)
        page = client.get("/ddns?tab=naming&family=v6").data.decode()
        assert "Save DDNS Naming" not in page and "Recent Log Activity" in page
        r = client.post("/ddns/naming/save", data=_form(), follow_redirects=True)
        assert b"Admin access required" in r.data and _files(world) == before and world.calls("apply-config") == []


class TestNoServerTakesAChange:
    @pytest.fixture
    def api_only(self, monkeypatch, world):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "api-only", "api_url": "http://x"}])
        return world

    def test_the_page_is_read_only_and_says_why(self, logged_in_client, api_only, ipv6_flag_on):
        html = logged_in_client.get("/ddns?tab=naming&family=v6").data.decode()
        assert SENTENCE6 in html and "Save DDNS Naming" not in html and "<fieldset disabled" in html

    def test_every_post_says_the_same_sentence_and_changes_nothing(self, logged_in_client, api_only, ipv6_flag_on):
        for data in (_form(), _form(**{"enable-updates": ""}), _form(**{"server-port": "abc"})):
            r = logged_in_client.post("/ddns/naming/save", data=data, follow_redirects=False)
            assert r.status_code == 302 and r.headers["Location"].endswith("family=v6")
            assert any(SENTENCE6 in f for f in _flashes(logged_in_client)), _flashes(logged_in_client)
        assert api_only.calls("apply-config") == []


def _status_world(monkeypatch, world, per_server):
    """kea-dhcp6 answers `config-get` per server from `per_server`: True / False (the switch) or None (no answer)."""
    third = {"id": 3, "name": "Kea C", "ssh_host": "10.0.0.3"}
    monkeypatch.setattr(extensions, "KEA_SERVERS", [dict(A), dict(B), third])

    def kea6_command(command, arguments=None, server=None):
        world.asked6.append(command)
        state = per_server[server["id"]]
        if state is None:
            return {"result": 1, "text": "Cannot connect to Kea API"}
        return {"result": 0, "arguments": {"Dhcp6": {"dhcp-ddns": {"enable-updates": state}}}}

    monkeypatch.setattr("jen.services.kea6.kea6_command", kea6_command)


class TestTheStatusTab:
    def test_each_server_is_enabled_disabled_or_not_read(self, logged_in_client, world, monkeypatch, ipv6_flag_on):
        _status_world(monkeypatch, world, {1: True, 2: False, 3: None})
        html = logged_in_client.get("/ddns?tab=status").data.decode()
        card = html.split("dhcp6 → D2", 1)[1].split("</table>", 1)[0]
        rows = re.findall(r"<td>(Kea [A-Z]|kea-[ab])</td>\s*<td>\s*(.*?)\s*</td>", card, re.S)
        states = {name: re.sub(r"<[^>]+>", "", text).strip() for name, text in rows}
        assert states == {"kea-a": "✓ Enabled", "kea-b": "Disabled", "Kea C": "Not read."}, states

    def test_dhcp6_sending_makes_the_mode_d2_and_asks_d2(self, logged_in_client, world, monkeypatch, ipv6_flag_on):
        from jen.services import kea as kea_svc

        _status_world(monkeypatch, world, {1: True, 2: False, 3: False})
        asked = []

        def kea_command(cmd, service="dhcp4", arguments=None, server=None, timeout=10):
            asked.append((cmd, service))
            if cmd == "config-get":
                return {"result": 0, "arguments": {"Dhcp4": {"dhcp-ddns": {"enable-updates": False}}}}
            return {"result": 0, "arguments": {"extended": "3.0.5"}, "text": "3.0.5"}

        monkeypatch.setattr(kea_svc, "kea_command", kea_command)
        cfg = __import__("configparser").ConfigParser()
        cfg.read_dict({s: dict(extensions.cfg.items(s)) for s in extensions.cfg.sections()})
        cfg["ddns"] = {"dns_provider": "none"}
        monkeypatch.setattr(extensions, "cfg", cfg)
        html = logged_in_client.get("/ddns?tab=status").data.decode()
        assert ">D2<" in html and ("version-get", "d2") in asked

    def test_nothing_sending_says_both_daemons_are_off(self, logged_in_client, world, monkeypatch, ipv6_flag_on):
        _status_world(monkeypatch, world, {1: False, 2: False, 3: False})
        assert "DDNS updates disabled in dhcp4 and dhcp6" in logged_in_client.get("/ddns?tab=status").data.decode()


class TestTheReverseZoneHints:
    def _hints(self, client):
        html = client.get("/ddns?tab=d2config").data.decode()
        m = re.search(r"Suggested from your subnets: (.*?) \(classless", html, re.S)
        return set(re.findall(r'<span class="mono">([^<]+)</span>', m.group(1))) if m else set()

    def test_an_unrestricted_admin_sees_every_zone(self, logged_in_client, world, ipv6_flag_on):
        assert self._hints(logged_in_client) == {ZONE_V4_1, "2.168.192.in-addr.arpa.", ZONE5, ZONE6, ZONE7}

    def test_a_restricted_admin_sees_none_of_the_zones_it_may_not_see(self, client, db, world, ipv6_flag_on):
        """(Q282, EB) The D2 Configuration tab is read-only for an admin without every subnet: the zone-name form, and the hints beside it, are not drawn. What RBAC-005 asks still holds:
        a zone derived from a subnet the account may not see is nowhere on the page."""
        from tests.conftest import restricted_client

        restricted_client(client, db, allowed_subnets=[1], role="admin", username="q281n_scoped")
        html = client.get("/ddns?tab=d2config").data.decode()
        assert self._hints(client) == set()
        for hidden in ("2.168.192.in-addr.arpa.", ZONE6, ZONE7):
            assert hidden not in html, hidden

    def test_the_placeholder_stays(self, logged_in_client, world, ipv6_flag_on):
        assert 'placeholder="1.168.192.in-addr.arpa."' in logged_in_client.get("/ddns?tab=d2config").data.decode()


class TestHealth:
    """The three DDNS checks and the context they run on. Kea's commands are stubbed at `kea_command` (the boundary the checks call)."""

    def _stub(self, monkeypatch, world, dhcp6_sends, dhcp4_sends=False, dhcp6_answers=True):
        from jen.services import kea as kea_svc

        calls = []

        def kea_command(cmd, service="dhcp4", arguments=None, server=None, timeout=10, **kw):
            calls.append((cmd, service))
            if cmd == "version-get":
                return {"result": 0, "arguments": {"extended": "3.0.5"}, "text": "3.0.5"}
            if cmd == "statistic-get-all":
                return {"result": 0, "arguments": {"ncr-error": [[0, "t"]], "update-error": [[0, "t"]]}}
            if cmd == "config-get" and service == "dhcp6":
                if not dhcp6_answers:
                    return {"result": 1, "text": "down"}
                return {"result": 0, "arguments": {"Dhcp6": {"dhcp-ddns": {"enable-updates": dhcp6_sends}}}}
            if cmd == "config-get":
                return {"result": 0, "arguments": {"Dhcp4": {"dhcp-ddns": {"enable-updates": dhcp4_sends}}}}
            return {"result": 0, "arguments": {}}

        monkeypatch.setattr(kea_svc, "kea_command", kea_command)
        monkeypatch.setattr(
            "jen.services.kea6.kea6_command",
            lambda c, arguments=None, server=None: kea_command(c, "dhcp6", server=server),
        )
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "agent")
        return calls

    def _ctx(self, **over):
        ctx = {"server_status": [], "active_server": dict(A), "unrestricted": True}
        ctx.update(over)
        return health._build_ctx(ctx)

    def test_ipv6_off_reads_no_dhcp6_and_keeps_the_ipv4_detail_words(self, world, monkeypatch):
        calls = self._stub(monkeypatch, world, dhcp6_sends=True)
        ctx = self._ctx()
        assert "dhcp6_config" not in ctx and ("config-get", "dhcp6") not in calls
        c = health._d2_reachable(ctx)
        assert (c.status, c.detail) == ("skip", "DDNS updates disabled in dhcp4")

    def test_ipv6_on_and_only_kea_dhcp6_sending_runs_the_three_checks(self, world, monkeypatch, ipv6_flag_on):
        self._stub(monkeypatch, world, dhcp6_sends=True)
        ctx = self._ctx()
        assert ctx["dhcp6_config"] == {"dhcp-ddns": {"enable-updates": True}}
        reach, errors = health._d2_reachable(ctx), health._d2_errors(ctx)
        assert (reach.status, errors.status) == ("ok", "ok")
        assert "kea-dhcp6 sends updates" in reach.detail and "kea-dhcp6 sends updates" in errors.detail
        assert "kea-dhcp4" not in reach.detail

    def test_both_sending_names_both(self, world, monkeypatch, ipv6_flag_on):
        self._stub(monkeypatch, world, dhcp6_sends=True, dhcp4_sends=True)
        assert "kea-dhcp4 and kea-dhcp6 send updates" in health._d2_reachable(self._ctx()).detail

    def test_a_dhcp6_that_does_not_answer_keeps_the_ipv4_answer(self, world, monkeypatch, ipv6_flag_on):
        self._stub(monkeypatch, world, dhcp6_sends=True, dhcp6_answers=False)
        ctx = self._ctx()
        assert ctx["dhcp6_config"] is None
        assert health._d2_reachable(ctx).status == "skip"  # dhcp4 sends nothing and dhcp6 was not read: not "up"
        self._stub(monkeypatch, world, dhcp6_sends=True, dhcp4_sends=True, dhcp6_answers=False)
        assert health._d2_reachable(self._ctx()).status == "ok"

    def test_neither_sending_says_dhcp4_and_dhcp6(self, world, monkeypatch, ipv6_flag_on):
        self._stub(monkeypatch, world, dhcp6_sends=False)
        assert health._d2_reachable(self._ctx()).detail == "DDNS updates disabled in dhcp4 and dhcp6"

    def test_the_dashboards_data_asks_no_kea_dhcp6(self, world, monkeypatch, ipv6_flag_on):
        calls = self._stub(monkeypatch, world, dhcp6_sends=True)
        ctx = self._ctx(probe_kea6=False)
        assert "dhcp6_config" not in ctx and ("config-get", "dhcp6") not in calls

    def test_the_context_carries_one_read_however_many_checks_ask(self, world, monkeypatch, ipv6_flag_on):
        calls = self._stub(monkeypatch, world, dhcp6_sends=True)
        ctx = self._ctx()
        for check in (health._d2_reachable, health._d2_errors):
            check(ctx)
        assert calls.count(("config-get", "dhcp6")) == 1


class TestCapabilitiesAndTheDoctor:
    def test_the_capabilities_row_counts_dhcp6_updates_as_ddns(self, world, ipv6_flag_on):
        from jen.services import capabilities

        status = {"server": dict(A), "up": True, "version": "3.0.5"}
        cfg4 = {"hooks-libraries": [], "dhcp-ddns": {"enable-updates": False}}
        assert capabilities.from_status(status, dhcp4_cfg=cfg4).ddns is False
        assert (
            capabilities.from_status(status, dhcp4_cfg=cfg4, dhcp6_cfg={"dhcp-ddns": {"enable-updates": True}}).ddns
            is True
        )

    def test_the_reason_names_both_daemons_while_ipv6_is_on_and_one_while_off(self, world, db):
        from jen.models.user import _invalidate_settings_cache, set_global_setting
        from jen.services import capabilities

        status = {"server": dict(A), "up": True, "version": "3.0.5"}
        c = capabilities.from_status(status, dhcp4_cfg={"hooks-libraries": []})
        off = capabilities._WHY["ddns"](c)
        set_global_setting("ipv6_enabled", "true")
        _invalidate_settings_cache()
        try:
            on = capabilities._WHY["ddns"](c)
        finally:
            set_global_setting("ipv6_enabled", "false")
            _invalidate_settings_cache()
        assert "off in kea-dhcp4 (dhcp-ddns" in off and "kea-dhcp6" not in off
        assert "off in kea-dhcp4 and kea-dhcp6 (dhcp-ddns" in on

    def test_the_doctor_page_names_kea_dhcp6_when_it_has_the_hook_and_updates(
        self, logged_in_client, world, monkeypatch, ipv6_flag_on
    ):
        from jen.services import kea as kea_svc

        d6 = {"dhcp-ddns": {"enable-updates": True}, "hooks-libraries": [{"library": "/x/libdhcp_run_script.so"}]}

        def kea_command(cmd, *a, **kw):
            return {"result": 0, "arguments": {"Dhcp4": {"valid-lifetime": 3600}}}

        monkeypatch.setattr(kea_svc, "kea_command", kea_command)
        monkeypatch.setattr(
            "jen.services.kea6.kea6_command",
            lambda c, arguments=None, server=None: {"result": 0, "arguments": {"Dhcp6": d6}},
        )
        html = logged_in_client.get("/tools/doctor").data.decode()
        assert "Two things may be writing DNS names" in html and "dhcp6 sends updates to D2" in html

    def test_the_doctor_page_with_ipv6_off_reads_no_dhcp6(self, logged_in_client, world, monkeypatch):
        from jen.services import kea as kea_svc

        monkeypatch.setattr(
            kea_svc, "kea_command", lambda *a, **kw: {"result": 0, "arguments": {"Dhcp4": {"valid-lifetime": 3600}}}
        )
        assert logged_in_client.get("/tools/doctor").status_code == 200 and world.asked6 == []


class TestTheReconcilePage:
    SAYS = "IPv6 records (AAAA) are not compared on this page yet."

    def _asked(self, monkeypatch, sends):
        monkeypatch.setattr(
            "jen.services.kea6.kea6_command",
            lambda c, arguments=None, server=None: {
                "result": 0,
                "arguments": {"Dhcp6": {"dhcp-ddns": {"enable-updates": sends}}},
            },
        )

    def test_it_says_so_while_ipv6_is_on_and_kea_dhcp6_sends(self, logged_in_client, world, monkeypatch, ipv6_flag_on):
        self._asked(monkeypatch, True)
        assert self.SAYS in logged_in_client.get("/ddns/reconcile").data.decode()

    def test_it_says_nothing_when_kea_dhcp6_sends_nothing(self, logged_in_client, world, monkeypatch, ipv6_flag_on):
        self._asked(monkeypatch, False)
        assert self.SAYS not in logged_in_client.get("/ddns/reconcile").data.decode()

    def test_it_says_nothing_when_kea_dhcp6_did_not_answer(self, logged_in_client, world, monkeypatch, ipv6_flag_on):
        monkeypatch.setattr(
            "jen.services.kea6.kea6_command", lambda c, arguments=None, server=None: {"result": 1, "text": "down"}
        )
        assert self.SAYS not in logged_in_client.get("/ddns/reconcile").data.decode()

    def test_it_says_nothing_and_asks_nothing_while_ipv6_is_off(self, logged_in_client, world, monkeypatch):
        self._asked(monkeypatch, True)
        assert self.SAYS not in logged_in_client.get("/ddns/reconcile").data.decode() and world.asked6 == []


class TestWhatKeaHoldsAndWhatThePageMustNotLetThrough:
    """`pass/q281/s/FACTS.md` part C on real kea-dhcp6 3.0.5, 3.2.1 and 3.3.4, as the IPv6 Naming form meets it. Each test names its FACTS row."""

    def _nothing_written(self, world):
        assert world.calls("apply-config") == []

    @pytest.mark.parametrize("port", ["65536", "70000", "-1", "abc", "0"])
    def test_a_server_port_outside_1_to_65535_is_refused(self, logged_in_client, world, ipv6_flag_on, port):
        # FACTS C2 / C4 row 1: Kea holds 65536 (and binds 4464 for a sender-port of 70000); 0 is Kea's own "any", never what an operator means for D2
        logged_in_client.post("/ddns/naming/save", data=_form(**{"server-port": port}))
        self._nothing_written(world)
        assert any("port must be 1-65535" in f for f in _flashes(logged_in_client))

    def test_max_queue_size_and_the_sender_keys_cannot_be_posted_into_the_file(
        self, logged_in_client, world, ipv6_flag_on
    ):
        # FACTS C2 / C4 rows 1 and 2: `max-queue-size` 0 passes `-t` and the daemon then does not start; `sender-port` 70000 is held and binds 4464
        for sid in (1, 2):
            world.fake.configs[(sid, "dhcp6")]["Dhcp6"]["dhcp-ddns"]["max-queue-size"] = 2048
        logged_in_client.post(
            "/ddns/naming/save",
            data=_form(**{"max-queue-size": "0", "sender-port": "70000", "sender-ip": "::", "ddns-ttl": "-1"}),
        )
        for sid in (1, 2):
            d6 = world.fake.configs[(sid, "dhcp6")]["Dhcp6"]
            assert d6["dhcp-ddns"]["enable-updates"] is True  # the save happened
            assert d6["dhcp-ddns"]["max-queue-size"] == 2048  # and the file's own value is as it was
            assert "sender-port" not in d6["dhcp-ddns"] and "sender-ip" not in d6["dhcp-ddns"] and "ddns-ttl" not in d6

    @pytest.mark.parametrize("pattern", ["[", "(a"])
    def test_a_character_set_that_does_not_compile_is_refused(self, logged_in_client, world, ipv6_flag_on, pattern):
        # FACTS C3 / C4 row 7: Kea accepts it at global level (and refuses it on a subnet), so the page is where it stops
        logged_in_client.post("/ddns/naming/save", data=_form(**{"hostname-char-set": pattern}))
        self._nothing_written(world)
        # (Q282, C8) the one check is Kea's dialect; the sentence names the construct
        assert any("hostname-char-set is not a pattern Kea accepts: " in f for f in _flashes(logged_in_client))

    @pytest.mark.parametrize(
        "field, value",
        [
            ("ncr-protocol", "TCP"),
            ("ncr-format", "XML"),
            ("ddns-conflict-resolution-mode", "bogus"),
            ("hostname-char-replacement", "xy"),
            ("ddns-qualifying-suffix", ".example.com"),
            ("ddns-generated-prefix", "my host"),
        ],
    )
    def test_each_other_value_kea_refuses_or_should_not_hold_changes_nothing(
        self, logged_in_client, world, ipv6_flag_on, field, value
    ):
        # FACTS C2 (TCP: "NCR Protocol: TCP is not supported."), C3 (the modes) and C4 rows 4, 7 and 9
        before = _files(world)
        r = logged_in_client.post("/ddns/naming/save", data=_form(**{field: value}), follow_redirects=False)
        assert r.status_code == 302 and r.headers["Location"].endswith("family=v6")
        assert _files(world) == before and world.calls("apply-config") == []
        assert _flashes(logged_in_client), "a refusal says why"

    def test_the_form_offers_udp_only_for_ipv6_and_both_for_ipv4(self, logged_in_client, world, ipv6_flag_on):
        # FACTS C2: TCP is refused by kea-dhcp6 (every version); kea-dhcp4's form is as it was
        v6 = logged_in_client.get("/ddns?tab=naming&family=v6").data.decode()
        v4 = logged_in_client.get("/ddns?tab=naming").data.decode()
        assert '<option value="UDP"' in v6 and '<option value="TCP"' not in v6
        assert '<option value="UDP"' in v4 and '<option value="TCP"' in v4

    def test_enable_updates_true_with_no_server_ip_shows_the_address_kea_holds(
        self, logged_in_client, world, ipv6_flag_on
    ):
        # (Q282, R2) the record is `pass/q281/s/out/<version>/C.jsonl`, document `C-block-enable-only` (`held_delta` is `{'/dhcp-ddns/enable-updates': True}` alone on 3.0.5,
        # 3.2.1 and 3.3.4): `enable-updates: true` and no `server-ip` is held as 127.0.0.1, not `::1` (FACTS C1 of Q281 misread the two documents that WROTE `::1`); an absent
        # block is `enable-updates: false` and 127.0.0.1
        for sid in (1, 2):
            world.fake.configs[(sid, "dhcp6")]["Dhcp6"]["dhcp-ddns"] = {"enable-updates": True}
        assert 'name="server-ip" value="127.0.0.1"' in logged_in_client.get("/ddns?tab=naming&family=v6").data.decode()
        for sid in (1, 2):
            del world.fake.configs[(sid, "dhcp6")]["Dhcp6"]["dhcp-ddns"]
        html = logged_in_client.get("/ddns?tab=naming&family=v6").data.decode()
        assert 'name="server-ip" value="127.0.0.1"' in html and re.search(r'name="enable-updates" value="1"\s*>', html)

    def test_an_older_conflict_spelling_is_shown_as_the_mode_kea_holds_and_a_save_drops_it(
        self, logged_in_client, world, ipv6_flag_on
    ):
        # FACTS C3: `ddns-use-conflict-resolution: false` is held as `no-check-with-dhcid` (and the old key never); a file with both spellings is REFUSED
        for sid in (1, 2):
            d6 = world.fake.configs[(sid, "dhcp6")]["Dhcp6"]
            d6["ddns-use-conflict-resolution"] = False
        html = logged_in_client.get("/ddns?tab=naming&family=v6").data.decode()
        assert re.search(r'<option value="no-check-with-dhcid"\s+selected', html), "the form shows what Kea holds"
        logged_in_client.post(
            "/ddns/naming/save", data=_form(**{"ddns-conflict-resolution-mode": "no-check-with-dhcid"})
        )
        for sid in (1, 2):
            d6 = world.fake.configs[(sid, "dhcp6")]["Dhcp6"]
            assert d6["ddns-conflict-resolution-mode"] == "no-check-with-dhcid"
            assert "ddns-use-conflict-resolution" not in d6, "never both spellings in one file"

    def test_the_older_spelling_true_is_the_default_mode_and_a_save_drops_it_too(
        self, logged_in_client, world, ipv6_flag_on
    ):
        for sid in (1, 2):
            world.fake.configs[(sid, "dhcp6")]["Dhcp6"]["ddns-use-conflict-resolution"] = True
        html = logged_in_client.get("/ddns?tab=naming&family=v6").data.decode()
        assert re.search(r'<option value="check-with-dhcid"\s+selected', html)
        logged_in_client.post("/ddns/naming/save", data=_form())
        assert "ddns-use-conflict-resolution" not in world.fake.configs[(1, "dhcp6")]["Dhcp6"]

    def test_a_ddns_send_updates_default_of_true_is_not_a_sender(
        self, logged_in_client, world, monkeypatch, ipv6_flag_on
    ):
        # FACTS C1: `ddns-send-updates` is true by default and `dhcp-ddns.enable-updates` is false: nothing is sent until the block says true. The rule is IPv4's own
        # (`dhcp-ddns.enable-updates` of the daemon): the Status line says Disabled for the whole held default.
        held_default = {
            "enable-updates": False,
            "server-ip": "127.0.0.1",
            "server-port": 53001,
            "sender-ip": "0.0.0.0",
            "sender-port": 0,
        }
        for cfg6 in ({"ddns-send-updates": True, "dhcp-ddns": held_default}, {"ddns-send-updates": True}):
            monkeypatch.setattr(
                "jen.services.kea6.kea6_command",
                lambda c, arguments=None, server=None, cfg6=cfg6: {"result": 0, "arguments": {"Dhcp6": cfg6}},
            )
            html = logged_in_client.get("/ddns?tab=status").data.decode()
            card = html.split("dhcp6 → D2", 1)[1].split("</table>", 1)[0]
            assert "Disabled" in card and "Enabled" not in card
            assert health._ddns_senders({"dhcp4_config": {}, "dhcp6_config": cfg6}) == []

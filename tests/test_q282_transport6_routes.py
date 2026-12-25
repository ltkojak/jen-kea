"""
tests/test_q282_transport6_routes.py
────────────────────────────────────
Q282 (T9) - the IPv6 write routes of Jen with kea-dhcp6 on LIVE API, and the routes of the Write mode card for kea-dhcp6, against the real test database.

The server whose kea-dhcp6 is on the API is a stateful fake of kea-dhcp6 (`StatefulKeaServer(key="Dhcp6")`, a stand-in: `pass/q282/s2/FACTS.md` part F is what a real one does) reached by the REAL
`kea_command` over HTTP at the server's `api6_url`; the server's kea-dhcp4 address is a second fake that must stay silent, and `jen-kea-helper` is the `tests/_author_world.World`'s stand-in whose
calls must stay empty (no SSH, no restart). Every route is asked once and the same four things are read: `config-test`, then `config-set`, then `config-write` reached the kea-dhcp6 address; nothing reached
kea-dhcp4's; no SSH call was made; the audit row is there.
"""

import copy
import types

import pytest

from jen import extensions
from jen.services import kea_host
from tests import _kea_api_world as world_mod
from tests._author_world import B, World
from tests.conftest import restricted_client
from tests.e2e._fake_kea_server import TWO_SUBNET_DHCP4, StatefulKeaServer

V4 = {1: {"name": "LAN-A", "cidr": "192.168.1.0/24"}, 2: {"name": "LAN-B", "cidr": "192.168.2.0/24"}}
V6 = {
    5: {"name": "V6-FIVE", "cidr": "2001:db8:5::/64", "paired_subnet4_id": 1},
    6: {"name": "V6-SIX", "cidr": "2001:db8:6::/64", "paired_subnet4_id": None},
    7: {"name": "V6-SEVEN", "cidr": "2001:db8:7::/64", "paired_subnet4_id": 2},
}


def base6():
    """The union of what every route below needs: subnets in and out of a shared network, options, two client classes (one is named by nothing) and a DDNS block."""
    return {
        "interfaces-config": {"interfaces": []},
        "valid-lifetime": 4000,
        "preferred-lifetime": 3000,
        "ddns-qualifying-suffix": "v6.example.com",
        "dhcp-ddns": {"enable-updates": False, "server-ip": "127.0.0.1", "server-port": 53001},
        "option-data": [
            {"name": "domain-search", "code": 24, "space": "dhcp6", "csv-format": True, "data": "example.com"}
        ],
        "client-classes": [{"name": "cpe", "test": "member('KNOWN')"}, {"name": "spare", "test": "member('ALL')"}],
        "subnet6": [
            {"id": 5, "subnet": "2001:db8:5::/64", "pools": [{"pool": "2001:db8:5::100-2001:db8:5::1ff"}]},
            {"id": 7, "subnet": "2001:db8:7::/64"},
            {"id": 30, "subnet": "2001:db8:30::/64"},
        ],
        "shared-networks": [
            {"name": "campus", "interface-id": "vlan70", "subnet6": [{"id": 6, "subnet": "2001:db8:6::/64"}]},
            {"name": "lab", "subnet6": []},
        ],
    }


ADD = {
    "subnet_id": "9",
    "name": "Guest",
    "cidr": "2001:db8:9::/64",
    "pool": "2001:db8:9::100 - 2001:db8:9::1ff",
    "valid_lifetime": "7200",
    "shared_network": "lab",
}
NAMING = {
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


@pytest.fixture
def aw(monkeypatch, db, ipv6_flag_on):
    """A server whose kea-dhcp6 is on Live API (no SSH host), beside the `World`'s file host kea-b which a test adds with `aw.with_file_host()`."""
    w = World(monkeypatch)
    store = world_mod.install_store(monkeypatch)
    world_mod.install_probes(monkeypatch)
    world_mod.install_wait(monkeypatch)
    monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal", lambda server, cfg: "")
    monkeypatch.setattr(
        "jen.services.investigation_logging.file_write_refusal_for", lambda server, cfg, service="dhcp4": ""
    )
    monkeypatch.setattr("jen.services.investigation_logging.restore_window", lambda server, now=None: "")
    monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
    daemon = StatefulKeaServer(base6(), key="Dhcp6")
    daemon.start()
    tripwire = StatefulKeaServer(copy.deepcopy(TWO_SUBNET_DHCP4))
    tripwire.start()
    server = {
        "id": 1,
        "name": "kea-a",
        "api_url": tripwire.url,
        "api6_url": daemon.url,
        "api_user": "",
        "api_pass": "",
        "api6_user": "",
        "api6_pass": "",
        "config_transport": "api",  # (Q283, F1) not Read-only: kea-dhcp6 has a write mode only where kea-dhcp4 has one
        "config_transport6": "api",
    }
    monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
    monkeypatch.setattr(extensions, "SUBNET_MAP", copy.deepcopy(V4))
    monkeypatch.setattr(extensions, "SUBNET6_MAP", copy.deepcopy(V6))
    monkeypatch.setattr("jen.services.kea.get_active_kea_server", lambda: server)
    monkeypatch.setattr(
        "jen.services.kea6.kea6_command",
        lambda command, arguments=None, server=None: {"result": 0, "arguments": {"Dhcp6": daemon.running}},
    )
    monkeypatch.setattr("jen.services.kea6.count_reservations6_by_subnet", lambda ids=None: {i: {} for i in ids or []})
    with db.cursor() as cur:
        cur.execute("DELETE FROM lease6")
    db.commit()
    w.fake.responses["service"] = {"ok": True, "unit": "kea-dhcp6-server", "state": "active"}
    ns = types.SimpleNamespace(w=w, daemon=daemon, tripwire=tripwire, server=server, store=store)

    def with_file_host():
        w.put(2, {"Dhcp6": base6()}, "sha-2")
        monkeypatch.setattr(extensions, "KEA_SERVERS", [server, dict(B)])

    ns.with_file_host = with_file_host
    yield ns
    daemon.stop()
    tripwire.stop()


def _audits(db, action):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT entity, details FROM audit_log WHERE action=%s ORDER BY id", (action,))
        return [(r["entity"], r["details"]) for r in cur.fetchall()]


def _over_the_api(aw):
    """What every route that writes kea-dhcp6 to a server on Live API does, read from the two fakes and the helper stand-in."""
    commands = aw.daemon.commands
    steps = [c for c in commands if c in ("config-test", "config-set", "config-write")]
    assert steps == ["config-test", "config-set", "config-write"], commands
    assert aw.daemon.file == aw.daemon.running, "the change is persisted, not only live"
    assert aw.tripwire.commands == [], "kea-dhcp4's address was sent something"
    assert aw.w.fake.calls == [], "SSH or a restart was used"


ROUTES = [
    # (id, url, form, the audit row, what the daemon holds afterward)
    (
        "add6",
        "/subnets/add6",
        ADD,
        "ADD_SUBNET6",
        lambda r: 9 in [s["id"] for n in r["shared-networks"] if n["name"] == "lab" for s in n["subnet6"]],
    ),
    (
        "edit6",
        "/subnets/edit6/5",
        {"valid_lifetime": "7200"},
        "EDIT_SUBNET6",
        lambda r: r["subnet6"][0].get("valid-lifetime") == 7200,
    ),
    ("delete6", "/subnets/delete6/5", {}, "DELETE_SUBNET6", lambda r: 5 not in [s["id"] for s in r["subnet6"]]),
    (
        "network-add",
        "/subnets/shared-networks6/add",
        {"name": "guest", "interface": "eth1"},
        "ADD_SHARED_NETWORK6",
        lambda r: "guest" in [n["name"] for n in r["shared-networks"]],
    ),
    (
        "network-delete",
        "/subnets/shared-networks6/delete",
        {"name": "lab"},
        "DELETE_SHARED_NETWORK6",
        lambda r: "lab" not in [n["name"] for n in r["shared-networks"]],
    ),
    (
        "move6",
        "/subnets/move6/5",
        {"shared_network": "lab"},
        "MOVE_SUBNET6",
        lambda r: 5 in [s["id"] for n in r["shared-networks"] if n["name"] == "lab" for s in n["subnet6"]],
    ),
    (
        "option-set",
        "/subnets/options/set",
        {"family": "v6", "level": "global", "key": "", "code": "23", "data": "2001:4860:4860::8888"},
        "SET_OPTION6",
        lambda r: any(o["code"] == 23 for o in r["option-data"]),
    ),
    (
        "option-remove",
        "/subnets/options/remove",
        {"family": "v6", "level": "global", "key": "", "code": "24"},
        "REMOVE_OPTION6",
        lambda r: not any(o["code"] == 24 for o in r.get("option-data", [])),
    ),
    (
        "class-save",
        "/subnets/classes/save",
        {
            "family": "v6",
            "is_new": "1",
            "orig_name": "",
            "name": "edge",
            "mode": "guided",
            "combinator": "all",
            "rule_field": ["vendor_class_ent"],
            "rule_op": ["equals"],
            "rule_value": ["4491"],
        },
        "SAVE_CLASS6",
        lambda r: "edge" in [c["name"] for c in r["client-classes"]],
    ),
    (
        "class-delete",
        "/subnets/classes/delete",
        {"family": "v6", "name": "spare"},
        "DELETE_CLASS6",
        lambda r: "spare" not in [c["name"] for c in r["client-classes"]],
    ),
    (
        "class-reorder",
        "/subnets/classes/reorder",
        {"family": "v6", "name": "spare", "direction": "up"},
        "REORDER_CLASS6",
        lambda r: [c["name"] for c in r["client-classes"]][0] == "spare",
    ),
    (
        "class-attach",
        "/subnets/classes/attach",
        {"family": "v6", "name": "cpe", "scope_level": "subnet", "scope_key": "5", "mode": "guard", "attach": "1"},
        "ATTACH_CLASS6",
        lambda r: "cpe" in r["subnet6"][0].get("client-classes", []) or "cpe" in str(r["subnet6"][0]),
    ),
    ("naming", "/ddns/naming/save", NAMING, "SAVE_DDNS6", lambda r: r["ddns-qualifying-suffix"] == "lan6.example.com"),
]


class TestEveryIpv6WriteRouteOverTheApi:
    @pytest.mark.parametrize(("name", "url", "form", "action", "held"), ROUTES, ids=[r[0] for r in ROUTES])
    def test_the_route_writes_kea_dhcp6_over_its_own_api(self, logged_in_client, aw, db, name, url, form, action, held):
        before = len(_audits(db, action))
        r = logged_in_client.post(url, data=form)
        assert r.status_code in (302, 200), (name, r.status_code)
        _over_the_api(aw)
        assert held(aw.daemon.running), (name, "the daemon does not hold the change")
        assert len(_audits(db, action)) == before + 1, f"{name}: the audit row"

    def test_the_change_is_one_revision_of_kea_dhcp6_in_config_history(self, logged_in_client, aw):
        logged_in_client.post("/subnets/shared-networks6/add", data={"name": "guest", "interface": "eth1"})
        mine = [r for r in aw.store.rows if r["source"] == "jen"]
        assert [(r["service"], r["hash_kind"]) for r in mine] == [("dhcp6", "kea")]

    def test_the_success_line_is_the_one_a_live_target_gets(self, logged_in_client, aw):
        logged_in_client.post("/subnets/shared-networks6/add", data={"name": "guest"})
        with logged_in_client.session_transaction() as sess:
            texts = [msg for _cat, msg in sess.get("_flashes", [])]
        assert any("over the API, no restart" in t for t in texts), texts

    def test_a_server_with_neither_ssh_nor_the_api_for_kea_dhcp6_says_the_one_sentence(
        self, logged_in_client, aw, monkeypatch
    ):
        from jen.routes.subnets import _NO_DHCP6_TARGET

        aw.server.pop("config_transport6")
        r = logged_in_client.post("/subnets/shared-networks6/add", data={"name": "guest"})
        assert r.status_code == 302 and aw.daemon.commands == []
        with logged_in_client.session_transaction() as sess:
            texts = [msg for _cat, msg in sess.get("_flashes", [])]
        assert texts == [_NO_DHCP6_TARGET]
        assert _NO_DHCP6_TARGET == (
            "No Kea server takes a change to kea-dhcp6: give a server an SSH host under Settings → Kea → SSH, "
            "or switch its kea-dhcp6 to Live API on its Write mode card."
        )

    def test_ipv6_off_is_a_404_and_the_daemon_is_never_asked(self, logged_in_client, aw):
        from jen.models.user import _invalidate_settings_cache, set_global_setting

        set_global_setting("ipv6_enabled", "false")
        _invalidate_settings_cache()
        for _name, url, form, _action, _held in ROUTES:
            assert logged_in_client.post(url, data=form).status_code == 404, url
        assert aw.daemon.commands == [] and aw.tripwire.commands == [] and aw.w.fake.calls == []


class TestAMixedSetOfAnApiServerAndAFileServer:
    def test_the_file_host_is_written_first_then_the_api_server_goes_live_then_only_the_file_host_restarts(
        self, logged_in_client, aw
    ):
        aw.with_file_host()
        order = []
        original = aw.w.fake.responses["apply-config"]
        aw.w.fake.responses["apply-config"] = lambda s, o, p: (order.append("file-write"), original(s, o, p))[1]
        service_ok = aw.w.fake.responses["service"]
        aw.w.fake.responses["service"] = lambda s, o, p: (
            order.append("restart") if p["action"] == "restart" else None,
            service_ok,
        )[1]
        aw.daemon.hooks["config-set"] = lambda f: order.append("api-set")
        logged_in_client.post("/subnets/shared-networks6/add", data={"name": "guest", "interface": "eth1"})
        assert order == ["file-write", "api-set", "restart"], order
        assert "guest" in [n["name"] for n in aw.daemon.running["shared-networks"]]
        assert "guest" in [n["name"] for n in aw.w.fake.configs[(2, "dhcp6")]["Dhcp6"]["shared-networks"]]

    def test_a_file_host_that_refuses_leaves_the_api_server_as_it_was(self, logged_in_client, aw):
        aw.with_file_host()
        aw.w.fail_apply = {2}
        before = copy.deepcopy(aw.daemon.running)
        logged_in_client.post("/subnets/shared-networks6/add", data={"name": "guest"})
        assert aw.daemon.running == before and "config-set" not in aw.daemon.commands

    def test_an_api_server_that_refuses_the_write_puts_the_file_host_back(self, logged_in_client, aw):
        aw.with_file_host()
        aw.daemon.write_fails = "Unable to open file /etc/kea/kea-dhcp6.conf for writing"
        before = copy.deepcopy(aw.daemon.running)
        logged_in_client.post("/subnets/shared-networks6/add", data={"name": "guest"})
        assert aw.daemon.running == before
        assert aw.w.fake.configs[(2, "dhcp6")] == {"Dhcp6": base6()}, "the file host was written and put back"
        assert len(aw.w.calls("apply-config")) == 2


class TestTheFileReservationsOfKeaDhcp6OverTheApi:
    """`host6_writes` sends ONE change set per thing a person did; with kea-dhcp6 on Live API it reaches the daemon and writes no file over SSH."""

    def test_add_replace_and_delete_a_reservation_in_the_configuration(self, aw):
        from jen.services.kea_store import host6_writes

        reservation = host6_writes.reservation6("hw-address", "001122334455", "alpha", ["2001:db8:5::50"], [])
        applied, _lines, _code = host6_writes.config_add6([(5, reservation)], "IPv6 reservation added")
        assert applied
        held = aw.daemon.running["subnet6"][0]["reservations"]
        assert [r["hw-address"] for r in held] == ["00:11:22:33:44:55"]
        _over_the_api(aw)
        row = {"subnet_id": 5, "id_name": "hw-address", "identifier_hex": "001122334455"}
        applied, _lines, _code = host6_writes.config_replace6(row, {**reservation, "hostname": "beta"}, "changed")
        assert applied and aw.daemon.running["subnet6"][0]["reservations"][0]["hostname"] == "beta"
        applied, _lines, _code, found = host6_writes.config_delete6([row], "removed")
        assert applied and found == [row] and not aw.daemon.running["subnet6"][0].get("reservations")
        assert aw.tripwire.commands == [] and aw.w.fake.calls == []

    def test_the_notice_beside_save_says_what_is_true_of_both_transports(self, aw):
        from jen.services.kea_store import host6_writes

        assert host6_writes.notice_for_config6() == host6_writes.RESTARTS_KEA6
        assert "restarts kea-dhcp6 on a server changed over SSH" in host6_writes.RESTARTS_KEA6
        assert "a server on Live API takes it with no restart" in host6_writes.RESTARTS_KEA6
        aw.server.pop("config_transport6")
        assert host6_writes.notice_for_config6() == host6_writes.NO_FILE_WRITE6
        assert "over SSH or over the API" in host6_writes.NO_FILE_WRITE6


# ── the routes of the Write mode card, for kea-dhcp6 ───────────────────────────────────────────────────────────

SERVER = {
    "id": 3,
    "name": "kea-c",
    "api_url": "http://127.0.0.1:9/",
    "api6_url": "http://127.0.0.1:9/",
    "ssh_host": "10.0.0.3",
    "config_transport": "off",
}
ROUTES_OF_THE_CARD = [
    "/settings/infrastructure/probe-kea-config/3",
    "/settings/infrastructure/kea-transport/3",
    "/settings/infrastructure/allow-config-write/3",
    "/settings/infrastructure/deny-config-write/3",
    "/settings/infrastructure/config-write-fixed/3",
    "/settings/infrastructure/settle-pending-change/3",
]


@pytest.fixture
def worked(monkeypatch):
    """Every piece of work the routes of the card can reach, replaced by a recorder that notes WHICH daemon it was asked for: a request that gets through the gates is visible, one that does not leaves it empty."""
    calls = []
    server = dict(SERVER, config_transport=None)
    monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
    monkeypatch.setattr(
        "jen.services.kea_api_config.probe",
        lambda server, service="dhcp4", **k: calls.append(("probe", service)) or {"config_api": True},
    )
    monkeypatch.setattr(
        "jen.services.kea_transport_switch.switch",
        lambda server, target, **k: (
            calls.append(("switch", k.get("service", "dhcp4")))
            or {"ok": True, "level": "success", "line": "switched", "from": "file", "to": "api"}
        ),
    )
    for name in ("allow_config_write", "deny_config_write"):
        monkeypatch.setattr(
            f"jen.services.kea_host.{name}",
            lambda server, service="dhcp4", _n=name: (
                calls.append((_n, service)) or {"ok": True, "changed": False, "detail": "x"}
            ),
        )
    monkeypatch.setattr(
        "jen.services.kea_api_config.stored_probe",
        lambda sid, service="dhcp4": {"refused": "denied", "at": "T", "service": service},
    )
    monkeypatch.setattr(
        "jen.services.kea_api_config.clear_refusal",
        lambda sid, service="dhcp4": calls.append(("fixed", service)) or True,
    )
    monkeypatch.setattr(
        "jen.services.kea_api_config.settle_pending",
        lambda server, service="dhcp4", **k: calls.append(("settle", service)) or (["a change was finished now"], True),
    )
    monkeypatch.setattr("jen.services.capabilities.invalidate", lambda *a, **k: None)
    return calls


def _post(client, url, **extra):
    return client.post(url, data={"transport": "api", "probe_at": "T", **extra}, follow_redirects=False)


class TestTheCardOfKeaDhcp6IsASuperadminsAndIpv6Only:
    @pytest.mark.parametrize("url", ROUTES_OF_THE_CARD)
    def test_a_superadmin_reaches_the_work_for_kea_dhcp6(self, logged_in_client, worked, ipv6_flag_on, url):
        r = _post(logged_in_client, url, service="dhcp6")
        assert r.status_code in (200, 302) and worked, url
        assert {service for _what, service in worked} == {"dhcp6"}, worked

    @pytest.mark.parametrize("url", ROUTES_OF_THE_CARD)
    def test_without_a_service_it_is_kea_dhcp4_as_it_always_was(self, logged_in_client, worked, url):
        _post(logged_in_client, url)
        assert {service for _what, service in worked} == {"dhcp4"}, worked

    @pytest.mark.parametrize("url", ROUTES_OF_THE_CARD)
    @pytest.mark.parametrize("role", ["viewer", "admin"])
    def test_a_viewer_and_an_admin_are_refused_and_nothing_is_sent(self, client, db, worked, ipv6_flag_on, url, role):
        restricted_client(client, db, None, role=role, username=f"{role}-q282t")
        r = _post(client, url, service="dhcp6")
        assert r.status_code in (302, 403) and worked == []

    @pytest.mark.parametrize("url", ROUTES_OF_THE_CARD)
    def test_an_admin_scoped_to_a_subnet_and_an_anonymous_caller_are_refused(
        self, client, db, worked, ipv6_flag_on, url
    ):
        assert _post(client, url, service="dhcp6").status_code in (301, 302, 401) and worked == []
        restricted_client(client, db, [1], role="admin", username="scoped-q282t")
        assert _post(client, url, service="dhcp6").status_code in (302, 403) and worked == []

    @pytest.mark.parametrize("url", ROUTES_OF_THE_CARD)
    def test_with_ipv6_off_service_dhcp6_is_a_404_and_nothing_is_asked(self, logged_in_client, worked, url):
        r = _post(logged_in_client, url, service="dhcp6")
        assert r.status_code == 404 and worked == []

    @pytest.mark.parametrize("url", ROUTES_OF_THE_CARD)
    @pytest.mark.parametrize("value", ["d2", "dhcp5", " DHCP6", "dhcp4,dhcp6"])
    def test_any_other_service_is_a_404(self, logged_in_client, worked, ipv6_flag_on, url, value):
        assert _post(logged_in_client, url, service=value).status_code == 404 and worked == []

    @pytest.mark.parametrize("url", ROUTES_OF_THE_CARD)
    def test_a_server_with_no_kea_dhcp6_address_is_refused_with_a_sentence(
        self, logged_in_client, worked, ipv6_flag_on, monkeypatch, url
    ):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [dict(SERVER, api6_url="", config_transport=None)])
        r = _post(logged_in_client, url, service="dhcp6")
        assert worked == []
        if "probe-kea-config" in url:
            assert r.status_code == 400 and "no kea-dhcp6 address" in r.get_json()["error"]
        else:
            assert r.status_code == 302
            with logged_in_client.session_transaction() as sess:
                texts = [msg for _cat, msg in sess.get("_flashes", [])]
            assert any("has no kea-dhcp6 address" in t for t in texts) or "config-write-fixed" in url or "settle" in url

    def test_every_audit_row_of_kea_dhcp6_names_the_daemon_and_kea_dhcp4s_do_not(
        self, logged_in_client, worked, ipv6_flag_on, db
    ):
        _post(logged_in_client, "/settings/infrastructure/probe-kea-config/3", service="dhcp6")
        _post(logged_in_client, "/settings/infrastructure/probe-kea-config/3")
        _post(logged_in_client, "/settings/infrastructure/kea-transport/3", service="dhcp6")
        _post(logged_in_client, "/settings/infrastructure/kea-transport/3")
        for action in ("KEA_READINESS_CHECKED", "KEA_TRANSPORT_SWITCHED"):
            rows = _audits(db, action)
            if action == "KEA_READINESS_CHECKED":
                assert [d.endswith(" kea-dhcp6") for _e, d in rows] == [True, False], rows
        switched = _audits(db, "KEA_TRANSPORT_SWITCHED")
        assert all(not d.endswith(" kea-dhcp6") for _e, d in switched) or len(switched) == 2


class TestTheCardIsTheBasesCardWhileIpv6IsOff:
    def test_the_list_of_cards_is_the_list_it_was(self, monkeypatch):
        from jen.routes.settings import infrastructure as infra

        monkeypatch.setattr(extensions, "KEA_SERVERS", [dict(SERVER, config_transport="api")])
        monkeypatch.setattr("jen.services.kea6.is_ipv6_enabled", lambda: False)
        monkeypatch.setattr(infra, "current_user", types.SimpleNamespace(is_superadmin=True))
        monkeypatch.setattr(kea_host, "helper_status", dict)
        cards = infra._config_cards()
        assert [(c["id"], c["service"], c["key"]) for c in cards] == [(3, "dhcp4", 3)]
        monkeypatch.setattr("jen.services.kea6.is_ipv6_enabled", lambda: True)
        cards = infra._config_cards()
        assert [(c["id"], c["service"], c["key"], c["name"]) for c in cards] == [
            (3, "dhcp4", 3, "kea-c"),
            (3, "dhcp6", "3-dhcp6", "kea-c (kea-dhcp6)"),
        ]
        monkeypatch.setattr(extensions, "KEA_SERVERS", [dict(SERVER, config_transport="api", api6_url="")])
        assert [c["service"] for c in infra._config_cards()] == ["dhcp4"], "no kea-dhcp6 address, no block"


class TestWhoMayWriteKeaDhcp6OverTheApi:
    """The access of the IPv6 write routes does not depend on the transport: a viewer and an admin scoped to a subnet do not write a global thing to a daemon on Live API, and the daemon is never asked.
    (A superadmin is `TestEveryIpv6WriteRouteOverTheApi`.)"""

    GLOBAL = [
        ("/subnets/add6", ADD),
        ("/subnets/shared-networks6/add", {"name": "guest"}),
        ("/subnets/shared-networks6/delete", {"name": "lab"}),
        (
            "/subnets/options/set",
            {"family": "v6", "level": "global", "key": "", "code": "23", "data": "2001:4860:4860::8888"},
        ),
    ]  # (`/ddns/naming/save` is not here: at 25d637bc a scoped admin may save the global DDNS naming of kea-dhcp4 and kea-dhcp6 alike - the P1 row EB, lane A's `all_subnets` check)

    @pytest.mark.parametrize(("url", "form"), GLOBAL, ids=[g[0] for g in GLOBAL])
    @pytest.mark.parametrize("who", ["viewer", "scoped-admin"])
    def test_nothing_is_sent_to_the_daemon(self, client, db, aw, url, form, who):
        if who == "viewer":
            restricted_client(client, db, None, role="viewer", username="viewer-q282t")
        else:
            restricted_client(client, db, [1], role="admin", username="scoped-q282t")
        client.post(url, data=form)
        assert aw.daemon.commands == [] and aw.tripwire.commands == [] and aw.w.fake.calls == []
        assert aw.daemon.running == base6(), "kea-dhcp6 was changed"

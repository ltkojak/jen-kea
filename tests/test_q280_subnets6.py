"""
tests/test_q280_subnets6.py
───────────────────────────
Q280 (lane P): IPv6 subnets on the Subnets page. Add, delete, move, shared networks and the prefix delegation rows of the edit page, each the twin of the
IPv4 route beside it, each behind `ipv6_enabled`, each through `kea_changeset.apply_change("dhcp6", ...)`.

The Kea hosts are `tests/_author_world.World`: two hosts whose kea-dhcp6.conf really changes (`jen-kea-helper` is the stand-in, so a put-back is observed as the
state of the hosts and not as a call count). The mutation, the change set, the access rule and the audit row are real; the transport (SSH, a restart) is not.
What each test asserts is the WHOLE `Dhcp6` section of each host before and after, Jen's `[subnets6]` as the route handed it to the writer, and the audit row.
"""

import copy
import json

import pytest

from jen import extensions
from jen.services import kea_store
from tests._author_world import World
from tests._page import without_the_clock

V4 = {1: {"name": "LAN-A", "cidr": "192.168.1.0/24"}, 2: {"name": "LAN-B", "cidr": "192.168.2.0/24"}}
V6 = {
    5: {"name": "V6-FIVE", "cidr": "2001:db8:5::/64", "paired_subnet4_id": 1},
    6: {"name": "V6-SIX", "cidr": "2001:db8:6::/64", "paired_subnet4_id": None},
    7: {"name": "V6-SEVEN", "cidr": "2001:db8:7::/64", "paired_subnet4_id": 2},
}


def _base():
    return {
        "Dhcp6": {
            "interfaces-config": {"interfaces": []},
            "valid-lifetime": 4000,
            "subnet6": [
                {"id": 5, "subnet": "2001:db8:5::/64", "pools": [{"pool": "2001:db8:5::100-2001:db8:5::1ff"}]},
                {"id": 7, "subnet": "2001:db8:7::/64"},
                {"id": 30, "subnet": "2001:db8:30::/64"},
            ],
            "shared-networks": [
                {
                    "name": "campus",
                    "interface-id": "vlan70",
                    "subnet6": [
                        {
                            "id": 6,
                            "subnet": "2001:db8:6::/64",
                            "pd-pools": [
                                {
                                    "prefix": "2001:db8:6000::",
                                    "prefix-len": 48,
                                    "delegated-len": 56,
                                    "pool-id": 4,
                                    "client-classes": ["cpe"],
                                }
                            ],
                        }
                    ],
                },
                {"name": "lab", "subnet6": []},
            ],
        }
    }


@pytest.fixture
def world(monkeypatch, db, mock_kea, ipv6_flag_on):
    w = World(monkeypatch)
    # `apply_config` asks the investigation-logging guard, which reads Jen's settings: this file is about the routes, that guard has its own tests
    monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal", lambda server, cfg: "")
    monkeypatch.setattr(
        "jen.services.investigation_logging.file_write_refusal_for", lambda server, cfg, service="dhcp4": ""
    )
    w.fake.responses["service"] = {"ok": True, "unit": "kea-dhcp6-server", "state": "active"}
    for sid in (1, 2):
        w.put(sid, _base(), f"sha-{sid}")
    monkeypatch.setattr(extensions, "SUBNET_MAP", copy.deepcopy(V4))
    monkeypatch.setattr(extensions, "SUBNET6_MAP", copy.deepcopy(V6))
    # kea-dhcp6 answers `config-get` with what host 1's file holds now
    monkeypatch.setattr(
        "jen.services.kea6.kea6_command",
        lambda command, arguments=None, server=None: {
            "result": 0,
            "arguments": {"Dhcp6": w.fake.configs[(1, "dhcp6")]["Dhcp6"]},
        },
    )
    monkeypatch.setattr("jen.services.kea6.count_reservations6_by_subnet", lambda ids=None: {i: {} for i in ids or []})
    with db.cursor() as cur:
        cur.execute("DELETE FROM lease6")
    db.commit()
    return w


def _dhcp6(w, server=1):
    return w.fake.configs[(server, "dhcp6")]["Dhcp6"]


def _audits(db, action):
    db.commit()  # the test's connection keeps a snapshot until it ends the transaction: a second read must see the rows the route wrote since
    with db.cursor() as cur:
        cur.execute("SELECT entity, details FROM audit_log WHERE action=%s ORDER BY id", (action,))
        return [(r["entity"], r["details"]) for r in cur.fetchall()]


def _unchanged(w):
    return all(w.fake.configs[(sid, "dhcp6")] == _base() for sid in (1, 2))


def _flashes(client):
    with client.session_transaction() as sess:
        return [msg for _cat, msg in sess.get("_flashes", [])] + [
            item[1] if isinstance(item, list) else str(item) for item in sess.get("field_errors", [])
        ]


ADD = {
    "subnet_id": "9",
    "name": "Guest",
    "cidr": "2001:db8:9::/64",
    "pool": "2001:db8:9::100 - 2001:db8:9::1ff",
    "pd_prefix": "2001:db8:9000::",
    "pd_prefix_len": "48",
    "pd_delegated_len": "56",
    "valid_lifetime": "7200",
    "preferred_lifetime": "3600",
    "dns_servers": "2001:4860:4860::8888, 2001:4860:4860::8844",
    "shared_network": "lab",
    "paired_v4_id": "2",
}

ADDED_BLOCK = {
    "id": 9,
    "subnet": "2001:db8:9::/64",
    "pools": [{"pool": "2001:db8:9::100-2001:db8:9::1ff"}],
    "pd-pools": [{"prefix": "2001:db8:9000::", "prefix-len": 48, "delegated-len": 56}],
    "option-data": [
        {
            "name": "dns-servers",
            "code": 23,
            "space": "dhcp6",
            "csv-format": True,
            "data": "2001:4860:4860::8888,2001:4860:4860::8844",
        }
    ],
    "preferred-lifetime": 3600,
    "valid-lifetime": 7200,
}


class TestAddSubnet6:
    def test_the_page_opens_with_the_next_id_and_the_networks(self, logged_in_client, world):
        r = logged_in_client.get("/subnets/add6")
        assert r.status_code == 200
        html = r.data.decode()
        assert 'value="31"' in html, "the next id is above every id kea-dhcp6 has, 30 included"
        assert '<option value="campus">' in html and '<option value="lab">' in html
        assert "LAN-A (192.168.1.0/24)" in html

    def test_the_happy_path_adds_the_block_to_both_hosts_records_jens_subnet_and_audits(
        self, logged_in_client, world, db
    ):
        r = logged_in_client.post("/subnets/add6", data=ADD)
        assert r.status_code == 302 and r.headers["Location"].endswith("/subnets")
        want = _base()
        want["Dhcp6"]["shared-networks"][1]["subnet6"].append(ADDED_BLOCK)
        assert _dhcp6(world, 1) == want["Dhcp6"] and _dhcp6(world, 2) == want["Dhcp6"]
        assert [(sid, p["service"]) for sid, p in world.calls("apply-config")] == [(1, "dhcp6"), (2, "dhcp6")]
        assert len(world.subnet_writes) == 1
        assert world.subnet_writes[0][9] == {"name": "Guest", "cidr": "2001:db8:9::/64", "paired_subnet4_id": 2}
        assert set(world.subnet_writes[0]) == {5, 6, 7, 9}
        ((entity, details),) = _audits(db, "ADD_SUBNET6")[-1:]
        assert entity == "9" and "name=Guest" in details and "network=lab" in details and "paired=2" in details
        assert "pd=2001:db8:9000::/48 to /56" in details

    def test_an_unpaired_subnet_with_no_pool_is_the_smallest_add(self, logged_in_client, world):
        logged_in_client.post("/subnets/add6", data={"subnet_id": "9", "name": "Bare", "cidr": "2001:db8:9::/64"})
        want = _base()
        want["Dhcp6"]["subnet6"].append({"id": 9, "subnet": "2001:db8:9::/64"})
        assert _dhcp6(world, 1) == want["Dhcp6"]
        assert world.subnet_writes[0][9]["paired_subnet4_id"] is None

    @pytest.mark.parametrize(
        "change, fragment",
        [
            ({"subnet_id": "0"}, "positive whole number"),
            ({"subnet_id": "x"}, "positive whole number"),
            ({"subnet_id": "5"}, "already in use"),  # in Jen's map
            ({"subnet_id": "30"}, "already in use"),  # in kea-dhcp6, not in Jen's map
            ({"name": ""}, "required"),
            ({"name": "a,b"}, "comma"),
            ({"cidr": "2001:db8:9::1/64"}, "Invalid prefix"),
            ({"cidr": "10.0.0.0/24"}, "Invalid prefix"),
            ({"cidr": "2001:db8:5::/64"}, "overlaps with existing IPv6 subnet 'V6-FIVE'"),
            ({"cidr": "2001:db8::/32"}, "overlaps with existing IPv6 subnet"),
            ({"pool": "2001:db8:99::1-2001:db8:99::9"}, "must fall within the prefix"),
            ({"pool": "2001:db8:9::9-2001:db8:9::1"}, "starts after it ends"),
            ({"pool": "nonsense"}, "Pool must be a range"),
            ({"pd_delegated_len": "40"}, "cannot be shorter than the prefix length"),
            ({"pd_prefix": "2001:db8:9000::1"}, "not an IPv6 network address"),
            ({"dns_servers": "8.8.8.8"}, "Invalid DNS server"),
            ({"valid_lifetime": "1000"}, "Preferred Lifetime cannot exceed"),
            ({"renew_timer": "-3"}, "Renew Timer must be a positive integer"),
            ({"shared_network": "bad name!"}, "Invalid shared network name"),
            ({"shared_network": "nowhere"}, "no shared network named"),
            ({"paired_v4_id": "99"}, "Choose one of the listed IPv4 subnets"),
        ],
    )
    def test_each_refusal_changes_nothing(self, logged_in_client, world, change, fragment):
        r = logged_in_client.post("/subnets/add6", data={**ADD, **change})
        assert r.status_code == 302 and r.headers["Location"].endswith("/subnets/add6")
        assert any(fragment in f for f in _flashes(logged_in_client)), _flashes(logged_in_client)
        assert _unchanged(world) and world.subnet_writes == [] and world.calls("apply-config") == []

    def test_a_failing_second_host_puts_the_first_back_and_leaves_jens_subnets_alone(self, logged_in_client, world):
        world.fail_apply.add(2)
        logged_in_client.post("/subnets/add6", data=ADD)
        assert _unchanged(world), "host 1 took the block, then was put back"
        assert world.subnet_writes == []
        assert [sid for sid, _p in world.calls("apply-config")][:2] == [1, 2]

    def test_a_record_that_cannot_be_saved_puts_every_host_back(self, logged_in_client, world, monkeypatch):
        def disk_full(_map):
            raise OSError(28, "No space left on device")

        monkeypatch.setattr("jen.config.write_subnets6_config", disk_full)
        r = logged_in_client.post("/subnets/add6", data=ADD, follow_redirects=False)
        assert r.headers["Location"].endswith("/subnets/add6")
        assert _unchanged(world)
        assert any("put back" in f or "rolled back" in f for f in _flashes(logged_in_client))

    def test_a_name_the_writer_refuses_puts_every_host_back_too(self, logged_in_client, world, monkeypatch):
        def refuse(_map):
            raise ValueError("subnet 9: Name must be at most 64 characters")

        monkeypatch.setattr("jen.config.write_subnets6_config", refuse)
        logged_in_client.post("/subnets/add6", data=ADD)
        assert _unchanged(world)

    def test_ipv6_off_is_404_and_changes_nothing(self, logged_in_client, world):
        from jen.models.user import _invalidate_settings_cache, set_global_setting

        set_global_setting("ipv6_enabled", "false")
        _invalidate_settings_cache()
        assert logged_in_client.get("/subnets/add6").status_code == 404
        assert logged_in_client.post("/subnets/add6", data=ADD).status_code == 404
        assert _unchanged(world) and world.subnet_writes == [] and world.fake.calls == []

    def test_a_host_with_no_ssh_takes_no_change(self, logged_in_client, world, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "api-only", "api_url": "http://x"}])
        r = logged_in_client.get("/subnets/add6")
        assert r.status_code == 302 and r.headers["Location"].endswith("/subnets")
        assert any("SSH" in f for f in _flashes(logged_in_client))


class TestDeleteSubnet6:
    def _lease(self, db, subnet_id):
        with db.cursor() as cur:
            cur.execute(
                """INSERT INTO lease6 (address, duid, valid_lifetime, expire, subnet_id, pref_lifetime, lease_type, iaid,
                       prefix_len, hostname, hwaddr, state)
                   VALUES (INET6_ATON('2001:db8:5::1'), %s, 3600, '2037-01-01 00:00:00', %s, 1800, 0, 1, 128, '', NULL, 0)""",
                (bytes.fromhex("00030001001a2b3c4d5e"), subnet_id),
            )
        db.commit()

    def test_the_happy_path_removes_the_block_on_both_hosts_and_jens_record(self, logged_in_client, world, db):
        r = logged_in_client.post("/subnets/delete6/5")
        assert r.status_code == 302
        want = _base()["Dhcp6"]
        want["subnet6"] = [s for s in want["subnet6"] if s["id"] != 5]
        assert _dhcp6(world, 1) == want and _dhcp6(world, 2) == want
        assert world.subnet_writes == [{6: V6[6], 7: V6[7]}]
        assert _audits(db, "DELETE_SUBNET6")[-1] == ("5", "name=V6-FIVE")

    def test_a_subnet_in_a_shared_network_is_removed_from_it(self, logged_in_client, world):
        logged_in_client.post("/subnets/delete6/6")
        want = _base()["Dhcp6"]
        want["shared-networks"][0]["subnet6"] = []
        assert _dhcp6(world, 1) == want

    def test_a_current_lease_refuses_the_delete(self, logged_in_client, world, db):
        self._lease(db, 5)
        logged_in_client.post("/subnets/delete6/5")
        assert _unchanged(world) and world.subnet_writes == []
        assert any("still has 1 active lease" in f for f in _flashes(logged_in_client))
        with db.cursor() as cur:
            cur.execute("DELETE FROM lease6")
        db.commit()

    def test_a_reservation_refuses_the_delete(self, logged_in_client, world, monkeypatch):
        monkeypatch.setattr(
            "jen.services.kea6.count_reservations6_by_subnet", lambda ids=None: {5: {"IA_NA": 2, "IA_PD": 0}}
        )
        logged_in_client.post("/subnets/delete6/5")
        assert _unchanged(world) and world.subnet_writes == []
        assert any("still has 2 reservations" in f for f in _flashes(logged_in_client))

    def test_a_count_that_could_not_be_read_is_a_refusal_never_a_zero(self, logged_in_client, world, monkeypatch):
        def unread(ids=None):
            raise kea_store.StoreUnavailable("Kea's IPv6 reservations could not be read just now.")

        monkeypatch.setattr("jen.services.kea6.count_reservations6_by_subnet", unread)
        logged_in_client.post("/subnets/delete6/5")
        assert _unchanged(world) and world.subnet_writes == []
        assert "Kea's IPv6 reservations could not be read just now." in _flashes(logged_in_client)

    def test_an_unexpected_failure_of_a_count_is_a_refusal_with_no_text_of_it(
        self, logged_in_client, world, monkeypatch
    ):
        def broken(ids=None):
            raise RuntimeError("secret-driver-text")

        monkeypatch.setattr("jen.services.kea6.count_lease6_by_subnet", broken)
        logged_in_client.post("/subnets/delete6/5")
        assert _unchanged(world)
        assert "secret-driver-text" not in " ".join(_flashes(logged_in_client))

    def test_a_failing_second_host_puts_the_first_back_and_keeps_the_record(self, logged_in_client, world):
        world.fail_apply.add(2)
        logged_in_client.post("/subnets/delete6/5")
        assert _unchanged(world) and world.subnet_writes == []

    def test_a_record_that_cannot_be_saved_puts_every_host_back(self, logged_in_client, world, monkeypatch):
        def disk_full(_map):
            raise OSError(28, "No space left on device")

        monkeypatch.setattr("jen.config.write_subnets6_config", disk_full)
        logged_in_client.post("/subnets/delete6/5")
        assert _unchanged(world)

    def test_a_subnet_every_host_lacks_only_drops_jens_stale_record(self, logged_in_client, world, db):
        for sid in (1, 2):
            cfg = _base()
            cfg["Dhcp6"]["subnet6"] = [s for s in cfg["Dhcp6"]["subnet6"] if s["id"] != 5]
            world.put(sid, cfg, f"sha-{sid}")
        logged_in_client.post("/subnets/delete6/5")
        assert world.calls("apply-config") == []
        assert world.subnet_writes == [{6: V6[6], 7: V6[7]}]

    def test_an_unknown_subnet_and_ipv6_off_are_404(self, logged_in_client, world):
        assert logged_in_client.post("/subnets/delete6/999").status_code == 404
        from jen.models.user import _invalidate_settings_cache, set_global_setting

        set_global_setting("ipv6_enabled", "false")
        _invalidate_settings_cache()
        assert logged_in_client.post("/subnets/delete6/5").status_code == 404
        assert _unchanged(world) and world.subnet_writes == []


class TestSharedNetworks6:
    def test_add_with_an_interface(self, logged_in_client, world, db):
        logged_in_client.post("/subnets/shared-networks6/add", data={"name": "guest", "interface": "eth1"})
        want = _base()["Dhcp6"]
        want["shared-networks"].append({"name": "guest", "subnet6": [], "interface": "eth1"})
        assert _dhcp6(world, 1) == want and _dhcp6(world, 2) == want
        assert _audits(db, "ADD_SHARED_NETWORK6")[-1] == ("guest", "interface=eth1")
        assert world.subnet_writes == []

    def test_a_name_in_use_and_a_bad_name_and_a_bad_interface_change_nothing(self, logged_in_client, world):
        for data in ({"name": "lab"}, {"name": "bad name"}, {"name": "ok", "interface": "bad iface!"}):
            logged_in_client.post("/subnets/shared-networks6/add", data=data)
            assert _unchanged(world)

    def test_delete_an_empty_network(self, logged_in_client, world, db):
        logged_in_client.post("/subnets/shared-networks6/delete", data={"name": "lab"})
        want = _base()["Dhcp6"]
        want["shared-networks"] = [n for n in want["shared-networks"] if n["name"] != "lab"]
        assert _dhcp6(world, 1) == want
        assert _audits(db, "DELETE_SHARED_NETWORK6")[-1][0] == "lab"

    def test_a_network_with_subnets_and_an_unknown_one_are_refused(self, logged_in_client, world, db):
        before = len(_audits(db, "DELETE_SHARED_NETWORK6"))
        logged_in_client.post("/subnets/shared-networks6/delete", data={"name": "campus"})
        assert any("still has subnets" in f for f in _flashes(logged_in_client))
        logged_in_client.post("/subnets/shared-networks6/delete", data={"name": "ghost"})
        assert _unchanged(world) and len(_audits(db, "DELETE_SHARED_NETWORK6")) == before

    def test_the_interface_id_relay_and_rapid_commit_of_a_network_are_kept(self, logged_in_client, world):
        for sid in (1, 2):
            cfg = _base()
            cfg["Dhcp6"]["shared-networks"][0].update(
                {"relay": {"ip-addresses": ["2001:db8:ffff::1"]}, "rapid-commit": True}
            )
            world.put(sid, cfg, f"sha-{sid}")
        logged_in_client.post("/subnets/shared-networks6/add", data={"name": "guest"})
        kept = _dhcp6(world, 2)["shared-networks"][0]
        assert kept["interface-id"] == "vlan70" and kept["rapid-commit"] is True and kept["relay"]

    def test_a_scoped_admin_may_not_add_or_delete_a_network(self, client, db, world):
        from tests.conftest import restricted_client

        restricted_client(client, db, [1], role="admin")
        client.post("/subnets/shared-networks6/add", data={"name": "guest"})
        client.post("/subnets/shared-networks6/delete", data={"name": "lab"})
        assert _unchanged(world)

    def test_ipv6_off_is_404(self, logged_in_client, world):
        from jen.models.user import _invalidate_settings_cache, set_global_setting

        set_global_setting("ipv6_enabled", "false")
        _invalidate_settings_cache()
        assert logged_in_client.post("/subnets/shared-networks6/add", data={"name": "g"}).status_code == 404
        assert logged_in_client.post("/subnets/shared-networks6/delete", data={"name": "lab"}).status_code == 404
        assert _unchanged(world)


class TestMoveSubnet6:
    def test_into_a_network_and_back_out_carries_the_block_unchanged(self, logged_in_client, world, db):
        logged_in_client.post("/subnets/move6/5", data={"shared_network": "lab"})
        want = _base()["Dhcp6"]
        block = want["subnet6"].pop(0)
        want["shared-networks"][1]["subnet6"].append(block)
        assert _dhcp6(world, 1) == want and _dhcp6(world, 2) == want
        assert _audits(db, "MOVE_SUBNET6")[-1] == ("5", "network=lab")
        logged_in_client.post("/subnets/move6/5", data={"shared_network": ""})
        back = _dhcp6(world, 1)
        assert [s["id"] for s in back["subnet6"]] == [7, 30, 5]
        assert back["subnet6"][-1] == block
        assert _audits(db, "MOVE_SUBNET6")[-1] == ("5", "network=(top level)")
        assert world.subnet_writes == [], "a move changes no id: Jen's record stays"

    def test_already_there_unknown_network_and_bad_name_change_nothing(self, logged_in_client, world, db):
        before = len(_audits(db, "MOVE_SUBNET6"))
        logged_in_client.post("/subnets/move6/5", data={"shared_network": ""})
        assert any("already there" in f for f in _flashes(logged_in_client))
        logged_in_client.post("/subnets/move6/5", data={"shared_network": "ghost"})
        logged_in_client.post("/subnets/move6/5", data={"shared_network": "bad name!"})
        assert _unchanged(world) and len(_audits(db, "MOVE_SUBNET6")) == before

    def test_an_unknown_subnet_and_ipv6_off_are_404(self, logged_in_client, world):
        assert logged_in_client.post("/subnets/move6/999", data={"shared_network": ""}).status_code == 404
        from jen.models.user import _invalidate_settings_cache, set_global_setting

        set_global_setting("ipv6_enabled", "false")
        _invalidate_settings_cache()
        assert logged_in_client.post("/subnets/move6/5", data={"shared_network": "lab"}).status_code == 404
        assert _unchanged(world)


def _own(client, db, own6, allowed=(), role="admin", name="own6"):
    """A restricted account: IPv4 ids `allowed` and IPv6 ids `own6` of its own."""
    from tests.conftest import restricted_client

    c, uid = restricted_client(client, db, list(allowed), role=role, username=name)
    with db.cursor() as cur:
        cur.execute("UPDATE users SET subnet6_access=%s WHERE id=%s", (json.dumps(own6), uid))
    db.commit()
    with c.session_transaction() as sess:
        sess["_user_cache"] = {**sess["_user_cache"], "subnet6_access": own6}
    return c


class TestWhoCanSeeASubnetMayDeleteAndMoveIt:
    """A pair-only account (an IPv4 subnet it sees), an account with an IPv6 id of its own, and one with neither: subnet 5 is paired with IPv4 1, 6 is unpaired."""

    def test_pair_only_may_move_and_delete_the_paired_subnet_and_nothing_else(self, client, db, world):
        c = _own(client, db, [], allowed=[1])
        assert c.post("/subnets/move6/6", data={"shared_network": ""}).status_code == 404
        assert c.post("/subnets/delete6/6").status_code == 404
        assert c.post("/subnets/delete6/7").status_code == 404
        assert _unchanged(world)
        assert c.post("/subnets/move6/5", data={"shared_network": "lab"}).status_code == 302
        assert [s["id"] for s in _dhcp6(world)["shared-networks"][1]["subnet6"]] == [5]

    def test_an_own_id_is_enough_and_unpaired(self, client, db, world):
        c = _own(client, db, [6])
        assert c.post("/subnets/move6/5", data={"shared_network": "lab"}).status_code == 404
        assert _unchanged(world)
        assert c.post("/subnets/move6/6", data={"shared_network": ""}).status_code == 302
        assert 6 in [s["id"] for s in _dhcp6(world)["subnet6"]]

    def test_neither_is_a_404_everywhere_and_nothing_is_read_or_written(self, client, db, world):
        c = _own(client, db, [], allowed=[])
        for sid in V6:
            assert c.post(f"/subnets/delete6/{sid}").status_code == 404
            assert c.post(f"/subnets/move6/{sid}", data={"shared_network": ""}).status_code == 404
        assert _unchanged(world) and world.subnet_writes == []

    def test_a_scoped_admin_may_not_add(self, client, db, world):
        c = _own(client, db, [6], allowed=[1])
        r = c.post("/subnets/add6", data=ADD)
        assert r.status_code == 302 and r.headers["Location"].endswith("/subnets")
        assert c.get("/subnets/add6").headers["Location"].endswith("/subnets")
        assert _unchanged(world) and world.subnet_writes == []

    def test_a_viewer_is_refused_every_route(self, client, db, world):
        c = _own(client, db, [5, 6], allowed=[1, 2], role="viewer")
        for path, data in (
            ("/subnets/add6", ADD),
            ("/subnets/delete6/5", {}),
            ("/subnets/move6/5", {"shared_network": "lab"}),
            ("/subnets/shared-networks6/add", {"name": "g"}),
            ("/subnets/shared-networks6/delete", {"name": "lab"}),
        ):
            assert c.post(path, data=data).status_code in (302, 403), path
        assert _unchanged(world) and world.subnet_writes == []


PD_ROW = {
    "pd_rows_present": "1",
    "pd_prefix": ["2001:db8:6000::"],
    "pd_prefix_len": ["48"],
    "pd_delegated_len": ["56"],
    "pd_excluded_prefix": [""],
    "pd_excluded_len": [""],
}


class TestPrefixDelegationRowsOnTheEditPage:
    def _post(self, client, rows, extra=None, subnet=6):
        data = {**PD_ROW, **rows, **(extra or {})}
        return client.post(f"/subnets/edit6/{subnet}", data=data)

    def _pools(self, w, server=1):
        return _dhcp6(w, server)["shared-networks"][0]["subnet6"][0].get("pd-pools")

    def test_the_page_lists_the_rows_the_hidden_marker_and_the_delete_card(self, logged_in_client, world):
        html = logged_in_client.get("/subnets/edit6/6").data.decode()
        assert 'name="pd_rows_present"' in html
        assert 'value="2001:db8:6000::"' in html and 'name="pd_delegated_len" value="56"' in html
        assert 'action="/subnets/delete6/6"' in html
        assert "shared network campus" in html

    def test_unchanged_rows_are_no_change(self, logged_in_client, world):
        logged_in_client.post("/subnets/edit6/6", data=PD_ROW)
        assert _unchanged(world) and world.calls("apply-config") == []

    def test_a_changed_delegated_length_keeps_the_pools_other_keys_only_when_the_identity_is_the_same(
        self, logged_in_client, world, db
    ):
        # a new excluded prefix on the same pool: the pool-id and the classes stay
        self._post(logged_in_client, {"pd_excluded_prefix": ["2001:db8:6000:1::"], "pd_excluded_len": ["64"]})
        pool = self._pools(world)[0]
        assert pool["pool-id"] == 4 and pool["client-classes"] == ["cpe"]
        assert pool["excluded-prefix"] == "2001:db8:6000:1::" and pool["excluded-prefix-len"] == 64
        assert self._pools(world, 2) == self._pools(world, 1)
        assert "pd-pools=" in _audits(db, "EDIT_SUBNET6")[-1][1]

    def test_another_delegated_length_is_a_new_pool_entry(self, logged_in_client, world):
        self._post(logged_in_client, {"pd_delegated_len": ["60"]})
        assert self._pools(world) == [{"prefix": "2001:db8:6000::", "prefix-len": 48, "delegated-len": 60}]

    def test_a_second_pool_is_appended(self, logged_in_client, world):
        self._post(
            logged_in_client,
            {
                "pd_prefix": ["2001:db8:6000::", "2001:db8:7000::"],
                "pd_prefix_len": ["48", "48"],
                "pd_delegated_len": ["56", "56"],
                "pd_excluded_prefix": ["", ""],
                "pd_excluded_len": ["", ""],
            },
        )
        assert [p["prefix"] for p in self._pools(world)] == ["2001:db8:6000::", "2001:db8:7000::"]

    def test_blank_rows_remove_every_pool(self, logged_in_client, world):
        blank = {
            k: [""] for k in ("pd_prefix", "pd_prefix_len", "pd_delegated_len", "pd_excluded_prefix", "pd_excluded_len")
        }
        self._post(logged_in_client, blank)
        assert "pd-pools" not in _dhcp6(world)["shared-networks"][0]["subnet6"][0]

    def test_a_post_without_the_marker_leaves_the_pools_alone(self, logged_in_client, world):
        logged_in_client.post("/subnets/edit6/6", data={"valid_lifetime": "5000"})
        assert self._pools(world) == _base()["Dhcp6"]["shared-networks"][0]["subnet6"][0]["pd-pools"]
        assert _dhcp6(world)["shared-networks"][0]["subnet6"][0]["valid-lifetime"] == 5000

    def test_the_scalar_fields_and_the_rows_are_one_change_set(self, logged_in_client, world):
        self._post(logged_in_client, {"pd_delegated_len": ["60"]}, {"valid_lifetime": "5000"})
        subnet = _dhcp6(world)["shared-networks"][0]["subnet6"][0]
        assert subnet["valid-lifetime"] == 5000 and subnet["pd-pools"][0]["delegated-len"] == 60
        assert len(world.calls("apply-config")) == 2, "one write per host, not one per field"

    @pytest.mark.parametrize(
        "rows, fragment",
        [
            ({"pd_delegated_len": ["40"]}, "cannot be shorter"),
            ({"pd_prefix": ["2001:db8:6000::5"]}, "not an IPv6 network address"),
            (
                {"pd_excluded_prefix": ["2001:db8:9::"], "pd_excluded_len": ["64"]},
                "is not inside the first delegated prefix",
            ),
            ({"pd_excluded_prefix": ["2001:db8:6000::"], "pd_excluded_len": ["56"]}, "must be longer"),
            (
                {
                    "pd_prefix": ["2001:db8:6000::", "2001:db8:6000::"],
                    "pd_prefix_len": ["48", "48"],
                    "pd_delegated_len": ["56", "56"],
                    "pd_excluded_prefix": ["", ""],
                    "pd_excluded_len": ["", ""],
                },
                "overlaps prefix delegation pool 1",
            ),
        ],
    )
    def test_a_bad_row_is_refused_before_kea_is_asked(self, logged_in_client, world, rows, fragment):
        r = self._post(logged_in_client, rows)
        assert r.status_code == 302 and r.headers["Location"].endswith("/subnets/edit6/6")
        assert any(fragment in f for f in _flashes(logged_in_client))
        assert _unchanged(world) and world.calls("apply-config") == []

    def test_the_preview_shows_the_rows_as_a_diff_and_tests_the_candidate(self, logged_in_client, world):
        r = logged_in_client.post("/subnets/edit6/6/preview", data={**PD_ROW, "pd_delegated_len": ["60"]})
        data = r.get_json()
        assert data["ok"] and not data["no_changes"] and data["all_passed"]
        assert data["diff"] == [
            {
                "field": "Prefix Delegation Pools",
                "old": "2001:db8:6000::/48 to /56",
                "new": "2001:db8:6000::/48 to /60",
            }
        ]
        assert _unchanged(world), "a preview writes nothing"
        assert world.calls("apply-config") == [] and world.calls("test-config")

    def test_the_preview_of_the_same_rows_is_no_change(self, logged_in_client, world):
        data = logged_in_client.post("/subnets/edit6/6/preview", data=PD_ROW).get_json()
        assert data["no_changes"] is True and world.calls("test-config") == []

    def test_the_preview_refuses_a_bad_row_with_a_400(self, logged_in_client, world):
        r = logged_in_client.post("/subnets/edit6/6/preview", data={**PD_ROW, "pd_delegated_len": ["40"]})
        assert r.status_code == 400 and "cannot be shorter" in r.get_json()["error"]

    def test_a_page_that_could_not_read_kea_posts_no_rows(self, logged_in_client, world, monkeypatch):
        monkeypatch.setattr("jen.services.kea6.kea6_command", lambda *a, **k: {"result": 1, "text": "down"})
        html = logged_in_client.get("/subnets/edit6/6").data.decode()
        assert 'name="pd_rows_present"' not in html and "could not be read" in html

    def test_a_pool_jen_cannot_show_is_left_alone_and_the_page_says_so(self, logged_in_client, world):
        for sid in (1, 2):
            cfg = _base()
            cfg["Dhcp6"]["shared-networks"][0]["subnet6"][0]["pd-pools"].append({"prefix": "2001:db8:7000::"})
            world.put(sid, cfg, f"sha-{sid}")
        html = logged_in_client.get("/subnets/edit6/6").data.decode()
        assert 'name="pd_rows_present"' not in html and "cannot show here" in html


class TestTheSubnetsPage:
    def test_networks_are_headings_with_their_unpaired_subnets_and_the_tools(self, logged_in_client, world):
        html = logged_in_client.get("/subnets").data.decode()
        assert "Add IPv6 subnet" in html and 'href="/subnets/add6"' in html
        assert "Shared network: campus" in html and "interface-id vlan70" in html
        assert "Shared network: lab" in html and "No subnets in this network yet." in html
        assert 'action="/subnets/shared-networks6/delete"' in html
        assert 'action="/subnets/move6/6"' in html and "V6-SIX" in html
        assert 'action="/subnets/shared-networks6/add"' in html

    def test_a_scoped_account_sees_its_subnets_and_no_network_forms(self, client, db, world):
        c = _own(client, db, [6], allowed=[1], name="page6")
        html = c.get("/subnets").data.decode()
        assert "V6-SIX" in html and "V6-SEVEN" not in html
        assert "/subnets/add6" not in html and "shared-networks6" not in html

    def test_a_viewer_sees_no_tools(self, client, db, world):
        c = _own(client, db, [6], allowed=[1], role="viewer", name="viewer6")
        html = c.get("/subnets").data.decode()
        assert "V6-SIX" in html and "/subnets/move6/" not in html and "/subnets/edit6/" not in html

    def test_ipv6_off_shows_no_ipv6_action(self, logged_in_client, world):
        from jen.models.user import _invalidate_settings_cache, set_global_setting

        set_global_setting("ipv6_enabled", "false")
        _invalidate_settings_cache()
        html = without_the_clock(
            logged_in_client.get("/subnets").data.decode()
        )  # (Q283, A11) the login label is 16 hex digits
        assert "add6" not in html and "shared-networks6" not in html and "move6" not in html

    def test_a_kea_that_cannot_be_read_says_so_and_shows_the_cards(self, logged_in_client, world, monkeypatch):
        monkeypatch.setattr("jen.services.kea6.kea6_command", lambda *a, **k: {"result": 1, "text": "down"})
        html = logged_in_client.get("/subnets").data.decode()
        assert "shared networks are not shown" in html and "V6-SIX" in html


class TestJensRecordLine:
    def test_the_helper_builds_the_record_and_the_writer_prints_the_pairing(self):
        import configparser

        from jen import config

        new = config.subnets6_with(V6, 9, "Guest", "2001:db8:9::/64", 2)
        assert new[9] == {"name": "Guest", "cidr": "2001:db8:9::/64", "paired_subnet4_id": 2} and 9 not in V6
        assert config.subnets6_with(V6, 9, "G", "2001:db8:9::/64")[9]["paired_subnet4_id"] is None
        parser = configparser.ConfigParser()
        config.subnets6_into(parser, new)
        assert parser.get("subnets6", "9") == "Guest, 2001:db8:9::/64, 2"
        assert parser.get("subnets6", "6") == "V6-SIX, 2001:db8:6::/64"
        assert set(config.subnets6_without(new, 9)) == {5, 6, 7}

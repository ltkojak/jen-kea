"""
tests/test_q280_engine.py
─────────────────────────
Q280: the subnet and shared-network mutators of `jen/services/kea_config_edit.py` for kea-dhcp6, and the prefix-delegation pools of an IPv6
subnet. Pure: no database, no Kea, no Flask (`py -m pytest --noconftest tests/test_q280_engine.py`).

The IPv4 functions are the same code with the other family (`_FAM4`), and their own tests in `tests/test_kea_config_edit.py` are unchanged:
`TestTheTwoFamiliesAreOneFunction` holds that neither family's function can reach the other daemon's section.
"""

import copy

import pytest

from jen.services import kea_config_edit as edit

_V6 = {
    "Dhcp6": {
        "subnet6": [
            {"id": 10, "subnet": "2001:db8:10::/64", "pools": [{"pool": "2001:db8:10::100-2001:db8:10::1ff"}]},
        ],
        "shared-networks": [
            {
                "name": "campus",
                "interface": "eth1",
                "interface-id": "vlan70",
                "relay": {"ip-addresses": ["2001:db8:ffff::1"]},
                "subnet6": [
                    {
                        "id": 70,
                        "subnet": "2001:db8:70::/64",
                        "pd-pools": [
                            {
                                "prefix": "2001:db8:7000::",
                                "prefix-len": 48,
                                "delegated-len": 56,
                                "pool-id": 4,
                                "client-classes": ["cpe"],
                                "user-context": {"site": "north"},
                            }
                        ],
                    },
                    {"id": 71, "subnet": "2001:db8:71::/64"},
                ],
            },
            {"name": "lab", "subnet6": []},
        ],
    },
    "Dhcp4": {
        "subnet4": [{"id": 10, "subnet": "10.0.10.0/24"}],
        "shared-networks": [{"name": "campus", "subnet4": []}],
    },
}


def _net(cfg, name):
    return next(n for n in cfg["Dhcp6"]["shared-networks"] if n["name"] == name)


def _subnet(cfg, subnet_id):
    section = cfg["Dhcp6"]
    for holder in (section, *section.get("shared-networks", [])):
        for s in holder.get("subnet6", []):
            if s["id"] == subnet_id:
                return s
    raise AssertionError(f"no subnet6 {subnet_id}")


class TestAddDeleteSubnet6:
    def test_add_at_the_top_level(self):
        block = {"id": 30, "subnet": "2001:db8:30::/64", "pools": [{"pool": "2001:db8:30::/80"}]}
        cfg, code = edit.add_subnet6(_V6, block)
        assert code == "ok"
        assert [s["id"] for s in cfg["Dhcp6"]["subnet6"]] == [10, 30]
        assert cfg["Dhcp4"] == _V6["Dhcp4"]

    def test_add_into_a_shared_network(self):
        cfg, code = edit.add_subnet6(_V6, {"id": 72, "subnet": "2001:db8:72::/64"}, shared_network="lab")
        assert code == "ok"
        assert [s["id"] for s in _net(cfg, "lab")["subnet6"]] == [72]
        assert [s["id"] for s in cfg["Dhcp6"]["subnet6"]] == [10]

    def test_an_id_in_use_anywhere_is_idexists(self):
        for taken in (10, 70, 71):
            cfg, code = edit.add_subnet6(_V6, {"id": taken, "subnet": "2001:db8:99::/64"})
            assert code == "idexists"
            assert cfg == _V6

    def test_the_ipv4_subnet_of_the_same_id_does_not_count(self):
        """IPv6 subnet ids are a numbering of their own: Dhcp4's subnet 10 never makes an IPv6 id taken, and the reverse."""
        only4 = {"Dhcp4": {"subnet4": [{"id": 5, "subnet": "10.0.5.0/24"}]}}
        cfg, code = edit.add_subnet6(only4, {"id": 5, "subnet": "2001:db8:5::/64"})
        assert code == "ok"
        assert cfg["Dhcp6"]["subnet6"] == [{"id": 5, "subnet": "2001:db8:5::/64"}]
        assert cfg["Dhcp4"] == only4["Dhcp4"]

    def test_a_network_that_is_not_there_is_nonetwork(self):
        cfg, code = edit.add_subnet6(_V6, {"id": 30, "subnet": "2001:db8:30::/64"}, shared_network="ghost")
        assert code == "nonetwork"
        assert cfg == _V6

    def test_an_ipv4_network_of_that_name_is_not_an_ipv6_one(self):
        only4net = {"Dhcp4": {"shared-networks": [{"name": "campus", "subnet4": []}]}, "Dhcp6": {}}
        _cfg, code = edit.add_subnet6(only4net, {"id": 1, "subnet": "2001:db8:1::/64"}, shared_network="campus")
        assert code == "nonetwork"

    def test_the_callers_block_is_not_the_configs(self):
        block = {
            "id": 30,
            "subnet": "2001:db8:30::/64",
            "pd-pools": [{"prefix": "3000::", "prefix-len": 48, "delegated-len": 56}],
        }
        cfg, _code = edit.add_subnet6(_V6, block)
        block["pd-pools"][0]["delegated-len"] = 64
        assert _subnet(cfg, 30)["pd-pools"][0]["delegated-len"] == 56

    def test_delete_at_the_top_level_and_in_a_network(self):
        cfg, code = edit.delete_subnet6(_V6, 10)
        assert code == "ok"
        assert cfg["Dhcp6"]["subnet6"] == []
        cfg, code = edit.delete_subnet6(_V6, 71)
        assert code == "ok"
        assert [s["id"] for s in _net(cfg, "campus")["subnet6"]] == [70]

    def test_a_network_keeps_its_other_keys_when_a_subnet_is_deleted_from_it(self):
        # (Q281, M47) only the subnet goes: the network's interface, interface-id and relay stay, and so does every other subnet in it
        cfg, code = edit.delete_subnet6(_V6, 71)
        assert code == "ok"
        before, after = dict(_net(_V6, "campus")), dict(_net(cfg, "campus"))
        assert {k: v for k, v in after.items() if k != "subnet6"} == {k: v for k, v in before.items() if k != "subnet6"}
        assert after["interface"] == "eth1" and after["interface-id"] == "vlan70" and after["relay"] == before["relay"]
        assert after["subnet6"] == [s for s in before["subnet6"] if s["id"] != 71]
        assert _net(cfg, "lab") == _net(_V6, "lab")

    def test_delete_of_an_id_kea_does_not_have_is_notfound(self):
        cfg, code = edit.delete_subnet6(_V6, 999)
        assert code == "notfound"
        assert cfg == _V6
        assert edit.delete_subnet6({}, 1)[1] == "notfound"
        assert edit.delete_subnet6({"Dhcp6": []}, 1)[1] == "notfound"

    def test_delete_leaves_the_ipv4_subnet_of_the_same_id(self):
        cfg, code = edit.delete_subnet6(_V6, 10)
        assert code == "ok"
        assert cfg["Dhcp4"] == _V6["Dhcp4"]


class TestSharedNetworks6:
    def test_create_then_exists(self):
        cfg, code = edit.create_shared_network6(_V6, "dorms", interface="eth2")
        assert code == "ok"
        assert _net(cfg, "dorms") == {"name": "dorms", "subnet6": [], "interface": "eth2"}
        assert edit.create_shared_network6(cfg, "dorms")[1] == "exists"

    def test_create_into_an_empty_config(self):
        cfg, code = edit.create_shared_network6({}, "n1")
        assert code == "ok"
        assert cfg == {"Dhcp6": {"shared-networks": [{"name": "n1", "subnet6": []}]}}

    def test_a_name_ipv4_uses_is_free_for_ipv6(self):
        only4net = {"Dhcp4": {"shared-networks": [{"name": "campus", "subnet4": []}]}}
        cfg, code = edit.create_shared_network6(only4net, "campus")
        assert code == "ok"
        assert cfg["Dhcp4"] == only4net["Dhcp4"]

    def test_delete_an_empty_network(self):
        cfg, code = edit.delete_shared_network6(_V6, "lab")
        assert code == "ok"
        assert [n["name"] for n in cfg["Dhcp6"]["shared-networks"]] == ["campus"]
        assert cfg["Dhcp4"] == _V6["Dhcp4"]

    def test_a_network_with_subnets_is_notempty(self):
        cfg, code = edit.delete_shared_network6(_V6, "campus")
        assert code == "notempty"
        assert cfg == _V6

    def test_a_network_that_is_not_there_is_notfound(self):
        assert edit.delete_shared_network6(_V6, "ghost")[1] == "notfound"
        assert edit.delete_shared_network6({}, "lab")[1] == "notfound"
        assert edit.delete_shared_network6({"Dhcp6": {"shared-networks": "x"}}, "lab")[1] == "notfound"


class TestMoveSubnet6:
    def test_top_to_network(self):
        cfg, code = edit.move_subnet6(_V6, 10, "lab")
        assert code == "ok"
        assert cfg["Dhcp6"]["subnet6"] == []
        assert [s["id"] for s in _net(cfg, "lab")["subnet6"]] == [10]

    def test_network_to_top(self):
        cfg, code = edit.move_subnet6(_V6, 71, "")
        assert code == "ok"
        assert [s["id"] for s in cfg["Dhcp6"]["subnet6"]] == [10, 71]
        assert [s["id"] for s in _net(cfg, "campus")["subnet6"]] == [70]

    def test_the_subnet_is_carried_whole_with_its_pd_pools(self):
        before = copy.deepcopy(_subnet(_V6, 70))
        cfg, code = edit.move_subnet6(_V6, 70, "lab")
        assert code == "ok"
        assert _net(cfg, "lab")["subnet6"] == [before]

    def test_the_network_keeps_its_own_keys(self):
        cfg, _code = edit.move_subnet6(_V6, 70, "")
        campus = _net(cfg, "campus")
        assert campus["interface-id"] == "vlan70"
        assert campus["relay"] == {"ip-addresses": ["2001:db8:ffff::1"]}

    def test_where_it_already_is_is_nochange(self):
        assert edit.move_subnet6(_V6, 70, "campus")[1] == "nochange"
        assert edit.move_subnet6(_V6, 10, "")[1] == "nochange"
        assert edit.move_subnet6(_V6, 10, None)[1] == "nochange"

    def test_a_network_that_is_not_there_is_nonetwork(self):
        cfg, code = edit.move_subnet6(_V6, 10, "ghost")
        assert code == "nonetwork"
        assert cfg == _V6

    def test_a_subnet_that_is_not_there_is_notfound(self):
        assert edit.move_subnet6(_V6, 999, "lab")[1] == "notfound"
        assert edit.move_subnet6({}, 10, "lab")[1] == "notfound"


class TestTheTwoFamiliesAreOneFunction:
    """Each public name is the shared body with its own family. A name wired to the wrong family would edit the other daemon's section."""

    BOTH = {
        "Dhcp4": {"subnet4": [{"id": 1, "subnet": "10.0.1.0/24"}], "shared-networks": [{"name": "n", "subnet4": []}]},
        "Dhcp6": {
            "subnet6": [{"id": 1, "subnet": "2001:db8:1::/64"}],
            "shared-networks": [{"name": "n", "subnet6": []}],
        },
    }

    @pytest.mark.parametrize(
        "call, touched",
        [
            (lambda c: edit.add_subnet4(c, {"id": 2, "subnet": "10.0.2.0/24"}), "Dhcp4"),
            (lambda c: edit.add_subnet6(c, {"id": 2, "subnet": "2001:db8:2::/64"}), "Dhcp6"),
            (lambda c: edit.delete_subnet4(c, 1), "Dhcp4"),
            (lambda c: edit.delete_subnet6(c, 1), "Dhcp6"),
            (lambda c: edit.create_shared_network4(c, "m"), "Dhcp4"),
            (lambda c: edit.create_shared_network6(c, "m"), "Dhcp6"),
            (lambda c: edit.delete_shared_network4(c, "n"), "Dhcp4"),
            (lambda c: edit.delete_shared_network6(c, "n"), "Dhcp6"),
            (lambda c: edit.move_subnet4(c, 1, "n"), "Dhcp4"),
            (lambda c: edit.move_subnet6(c, 1, "n"), "Dhcp6"),
        ],
    )
    def test_a_function_changes_its_own_daemons_section_alone(self, call, touched):
        given = copy.deepcopy(self.BOTH)
        cfg, code = call(given)
        assert code == "ok"
        assert given == self.BOTH, "the caller's dict was edited"
        untouched = "Dhcp6" if touched == "Dhcp4" else "Dhcp4"
        assert cfg[untouched] == self.BOTH[untouched]
        assert cfg[touched] != self.BOTH[touched]

    def test_the_families_name_the_right_keys(self):
        assert edit._FAM4 == ("Dhcp4", "subnet4")
        assert edit._FAM6 == ("Dhcp6", "subnet6")


_PD = {"prefix": "2001:db8:7000::", "prefix-len": 48, "delegated-len": 56}


class TestPdPools6:
    def test_a_first_pool_is_added(self):
        cfg, code = edit.set_pd_pools6(_V6, 10, [{"prefix": "3000::", "prefix-len": 40, "delegated-len": 48}])
        assert code == "ok"
        assert _subnet(cfg, 10)["pd-pools"] == [{"prefix": "3000::", "prefix-len": 40, "delegated-len": 48}]
        assert _subnet(cfg, 10)["pools"] == _subnet(_V6, 10)["pools"]

    def test_the_same_pools_are_nochange_and_the_entry_is_untouched(self):
        cfg, code = edit.set_pd_pools6(_V6, 70, [dict(_PD)])
        assert code == "nochange"
        assert cfg == _V6

    def test_the_prefix_is_compared_as_an_address(self):
        for spelling in ("2001:DB8:7000::", "2001:db8:7000:0::", " 2001:db8:7000:: "):
            _cfg, code = edit.set_pd_pools6(_V6, 70, [{**_PD, "prefix": spelling}])
            assert code == "nochange", spelling

    def test_a_respelled_excluded_prefix_is_nochange(self):
        # (Q281, DL) the excluded prefix is compared as an address, as the pool's own prefix is
        cfg = copy.deepcopy(_V6)
        pool = _subnet(cfg, 70)["pd-pools"][0]
        pool["excluded-prefix"], pool["excluded-prefix-len"] = "2001:DB8:7000:0::", 64
        for spelling in ("2001:db8:7000::", "2001:db8:7000:0:0::", "2001:DB8:7000::"):
            out, code = edit.set_pd_pools6(cfg, 70, [{**_PD, "excluded-prefix": spelling, "excluded-prefix-len": 64}])
            assert code == "nochange", spelling
            assert out == cfg
        _out, code = edit.set_pd_pools6(
            cfg, 70, [{**_PD, "excluded-prefix": "2001:db8:7000:1::", "excluded-prefix-len": 64}]
        )
        assert code == "ok"

    def test_an_unchanged_pool_keeps_what_jen_does_not_edit(self):
        more = {"prefix": "2001:db8:8000::", "prefix-len": 48, "delegated-len": 60}
        cfg, code = edit.set_pd_pools6(_V6, 70, [dict(_PD), more])
        assert code == "ok"
        assert _subnet(cfg, 70)["pd-pools"] == [_subnet(_V6, 70)["pd-pools"][0], more]

    def test_an_excluded_prefix_is_set_and_the_kept_keys_stay(self):
        cfg, code = edit.set_pd_pools6(
            _V6, 70, [{**_PD, "excluded-prefix": "2001:db8:7000:ff00::", "excluded-prefix-len": 64}]
        )
        assert code == "ok"
        pool = _subnet(cfg, 70)["pd-pools"][0]
        assert pool["excluded-prefix"] == "2001:db8:7000:ff00::"
        assert pool["excluded-prefix-len"] == 64
        assert (pool["pool-id"], pool["client-classes"], pool["user-context"]) == (4, ["cpe"], {"site": "north"})

    def test_an_excluded_prefix_left_out_goes(self):
        having, _ = edit.set_pd_pools6(
            _V6, 70, [{**_PD, "excluded-prefix": "2001:db8:7000:ff00::", "excluded-prefix-len": 64}]
        )
        cfg, code = edit.set_pd_pools6(having, 70, [dict(_PD)])
        assert code == "ok"
        assert _subnet(cfg, 70)["pd-pools"] == _subnet(_V6, 70)["pd-pools"]

    def test_a_blank_excluded_field_is_none_given(self):
        _cfg, code = edit.set_pd_pools6(_V6, 70, [{**_PD, "excluded-prefix": "", "excluded-prefix-len": None}])
        assert code == "nochange"

    def test_another_delegated_length_is_another_pool(self):
        cfg, code = edit.set_pd_pools6(_V6, 70, [{**_PD, "delegated-len": 60}])
        assert code == "ok"
        assert _subnet(cfg, 70)["pd-pools"] == [{**_PD, "delegated-len": 60}]

    def test_an_empty_list_removes_the_key(self):
        cfg, code = edit.set_pd_pools6(_V6, 70, [])
        assert code == "ok"
        assert "pd-pools" not in _subnet(cfg, 70)
        assert edit.set_pd_pools6(_V6, 10, [])[1] == "nochange"
        assert edit.set_pd_pools6(_V6, 10, None)[1] == "nochange"

    def test_a_subnet_that_is_not_there_is_notfound(self):
        cfg, code = edit.set_pd_pools6(_V6, 999, [dict(_PD)])
        assert code == "notfound"
        assert cfg == _V6

    def test_an_entry_of_the_file_jen_cannot_read_is_replaced_not_kept(self):
        odd = copy.deepcopy(_V6)
        _subnet(odd, 70)["pd-pools"] = ["x", {"prefix": "nonsense", "prefix-len": 48, "delegated-len": 56}]
        cfg, code = edit.set_pd_pools6(odd, 70, [dict(_PD)])
        assert code == "ok"
        assert _subnet(cfg, 70)["pd-pools"] == [_PD]

    def test_the_callers_dict_is_never_edited(self):
        given = copy.deepcopy(_V6)
        edit.set_pd_pools6(given, 70, [])
        assert given == _V6

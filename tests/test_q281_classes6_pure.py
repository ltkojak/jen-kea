"""
tests/test_q281_classes6_pure.py
────────────────────────────────
Q281 (lane C): client classes for kea-dhcp6, the pure half. The IPv6 rule fields and the expression each builds, the rejections, the built-in names, the
attachment keys, what references a class across IPv6 subnets, address pools, prefix-delegation pools and shared networks, the merge, and the engine
`upsert_class6` / `delete_class6` / `reorder_class6` / `attach_class6`. Nothing here needs a database: `py -m pytest --noconftest tests/test_q281_classes6_pure.py`.
"""

import copy

import pytest

from jen.services import kea_classes as C
from jen.services import kea_config_edit as E


def _expr(field, value="", op="equals", **kw):
    return C.build_expression([{"field": field, "op": op, "value": value}], family="v6", **kw)


# ── the fields and the expression each builds ───────────────────────────────


class TestFields:
    def test_the_decided_field_list(self):
        assert list(C.FIELDS6) == [
            "vendor_class_ent",
            "vendor_class_data",
            "user_class6",
            "duid",
            "relay_interface_id",
            "relay_link",
            "iface",
            "known",
            "unknown",
            "member",
        ]

    def test_the_ipv4_fields_are_untouched(self):
        assert list(C.FIELDS) == [
            "vendor_class",
            "user_class",
            "user_class_lp",
            "hostname",
            "mac",
            "mac_oui",
            "client_id",
            "circuit_id",
            "remote_id",
            "member",
        ]

    @pytest.mark.parametrize(
        "field, value, op, expected",
        [
            ("vendor_class_ent", "4491", "equals", "vendor-class[4491].exists"),
            ("vendor_class_ent", " 0 ", "equals", "vendor-class[0].exists"),
            ("vendor_class_data", "4491:docsis3.0", "equals", "vendor-class[4491].data == 'docsis3.0'"),
            (
                "vendor_class_data",
                "4491:docsis3",
                "starts_with",
                "substring(vendor-class[4491].data,0,7) == 'docsis3'",
            ),
            ("user_class6", "lab", "equals", "option[15].hex == 0x00036c6162"),
            ("user_class6", "lab", "starts_with", "substring(option[15].hex,2,3) == 'lab'"),
            ("duid", "00:03:00:01:aa:bb:cc:dd:ee:ff", "equals", "option[1].hex == 0x00030001aabbccddeeff"),
            ("duid", "0003", "starts_with", "substring(option[1].hex,0,2) == 0x0003"),
            ("relay_interface_id", "eth1", "equals", "relay6[0].option[18].hex == 'eth1'"),
            ("relay_link", "2001:0DB8:0:0:0:0:0:1", "equals", "relay6[0].linkaddr == 2001:db8::1"),
            ("iface", "eth0", "equals", "pkt.iface == 'eth0'"),
            ("known", "", "equals", "member('KNOWN')"),
            ("known", "ignored", "equals", "member('KNOWN')"),
            ("unknown", "", "equals", "not member('KNOWN')"),
            ("member", "cpe", "equals", "member('cpe')"),
        ],
    )
    def test_each_field_builds_the_expression_the_daemons_accepted(self, field, value, op, expected):
        assert _expr(field, value, op) == expected

    def test_several_rules_negate_and_any(self):
        rules = [
            {"field": "vendor_class_ent", "op": "equals", "value": "4491"},
            {"field": "known", "op": "equals", "value": ""},
        ]
        assert C.build_expression(rules, family="v6") == "(vendor-class[4491].exists) and (member('KNOWN'))"
        assert (
            C.build_expression(rules, "any", True, family="v6")
            == "not ((vendor-class[4491].exists) or (member('KNOWN')))"
        )

    def test_an_ipv4_field_is_unknown_to_the_ipv6_builder_and_the_other_way_round(self):
        with pytest.raises(ValueError, match="unknown field"):
            _expr("mac", "00:11:22:33:44:55")
        with pytest.raises(ValueError, match="unknown field"):
            C.build_expression([{"field": "duid", "op": "equals", "value": "0003"}])
        assert C.build_expression([{"field": "mac", "op": "equals", "value": "00:11:22:33:44:55"}]) == (
            "pkt4.mac == 0x001122334455"
        )

    @pytest.mark.parametrize(
        "field, value, op, fragment",
        [
            ("vendor_class_ent", "", "equals", "enterprise number"),
            ("vendor_class_ent", "-1", "equals", "enterprise number"),
            ("vendor_class_ent", "4294967296", "equals", "enterprise number"),
            ("vendor_class_ent", "44x", "equals", "enterprise number"),
            ("vendor_class_data", "docsis", "equals", "enterprise number"),
            ("vendor_class_data", "4491:", "equals", "a value is required"),
            ("vendor_class_data", "4491:it's", "equals", "single quote"),
            ("user_class6", "", "equals", "a value is required"),
            ("user_class6", "it's", "equals", "single quote"),
            ("duid", "0g", "equals", "hex"),
            ("duid", "abc", "equals", "hex"),
            ("duid", "", "equals", "hex"),
            ("relay_link", "192.0.2.1", "equals", "IPv6 address"),
            ("relay_link", "2001:db8::/64", "equals", "IPv6 address"),
            ("relay_link", "", "equals", "IPv6 address"),
            ("relay_interface_id", "", "equals", "a value is required"),
            ("relay_interface_id", "e'th", "equals", "single quote"),
            ("iface", "", "equals", "a value is required"),
            ("relay_interface_id", "eth1", "starts_with", "not valid"),
            ("known", "", "starts_with", "not valid"),
            ("member", "", "equals", "a value is required"),
        ],
    )
    def test_the_rejections(self, field, value, op, fragment):
        with pytest.raises(ValueError, match=fragment):
            _expr(field, value, op)

    def test_an_empty_rule_list_and_a_bad_combinator(self):
        with pytest.raises(ValueError, match="at least one rule"):
            C.build_expression([], family="v6")
        with pytest.raises(ValueError, match="combinator"):
            C.build_expression([{"field": "iface", "value": "x"}], "most", family="v6")


# ── built-in names and attachment keys ──────────────────────────────────────


class TestBuiltins:
    @pytest.mark.parametrize("name", ["ALL", "KNOWN", "UNKNOWN", "BOOTP"])
    def test_the_four_names_kea_refuses_a_test_on_are_builtin_for_ipv6(self, name):
        assert C.is_builtin(name, "v6") and C.is_builtin(name)

    @pytest.mark.parametrize(
        "name", ["DROP", "SKIP_DDNS", "VENDOR_CLASS_4491", "HA_server1", "AFTER_x", "SPAWN_x_y", "cpe", "known", "ALLY"]
    )
    def test_what_kea_accepts_with_a_test_is_an_ordinary_name_for_ipv6(self, name):
        assert not C.is_builtin(name, "v6")

    @pytest.mark.parametrize("name", ["DROP", "VENDOR_CLASS_4491", "HA_server1", "AFTER_x", "SPAWN_x_y"])
    def test_the_ipv4_list_is_unchanged(self, name):
        assert C.is_builtin(name)


def _doc():
    return {
        "client-classes": [{"name": "cpe", "test": "member('KNOWN')"}],
        "subnet6": [
            {
                "id": 5,
                "subnet": "2001:db8:5::/64",
                "pools": [{"pool": "2001:db8:5::100-2001:db8:5::1ff"}, {"pool": "2001:db8:5::/120"}],
                "pd-pools": [{"prefix": "2001:db8:5000::", "prefix-len": 48, "delegated-len": 56}],
            },
            {"id": 7, "subnet": "2001:db8:7::/64"},
        ],
        "shared-networks": [
            {"name": "campus", "subnet6": [{"id": 6, "subnet": "2001:db8:6::/64"}]},
            {"name": "lab", "subnet6": []},
        ],
    }


class TestAttachmentKeys:
    @pytest.mark.parametrize("version", [(3, 0, 5), (3, 2, 1), (3, 3, 4), None])
    def test_ipv6_always_writes_the_names_all_three_versions_take(self, version):
        assert C.attachment_keys(_doc(), version, "v6") == {
            "guard": "client-classes",
            "additional": "evaluate-additional-classes",
            "only": "only-in-additional-list",
        }

    def test_a_document_that_still_has_the_old_names_is_not_followed_for_ipv6(self):
        d = _doc()
        d["subnet6"][1]["client-class"] = "cpe"
        d["client-classes"][0]["only-if-required"] = True
        assert C.attachment_keys(d, (3, 0, 5), "v6")["guard"] == "client-classes"


# ── references ──────────────────────────────────────────────────────────────


class TestReferences:
    def test_nothing_references_an_unattached_class(self):
        assert C.references(_doc(), "cpe", "v6") == []

    def test_every_place_a_class_can_be_attached_is_named(self):
        d = _doc()
        d["subnet6"][1]["client-classes"] = ["cpe"]
        d["subnet6"][0]["pools"][0]["evaluate-additional-classes"] = ["cpe"]
        d["subnet6"][0]["pd-pools"][0]["client-class"] = "cpe"
        d["shared-networks"][0]["client-classes"] = ["cpe"]
        d["shared-networks"][0]["subnet6"][0]["require-client-classes"] = ["cpe"]
        d["client-classes"].append({"name": "child", "test": "member('cpe')"})
        assert sorted(C.references(d, "cpe", "v6")) == sorted(
            [
                "subnet 7",
                "subnet 6",
                "pool 2001:db8:5::100-2001:db8:5::1ff of subnet 5",
                "prefix-delegation pool 2001:db8:5000::/48 (delegating /56) of subnet 5",
                "shared network campus",
                "class child (member)",
            ]
        )

    def test_a_reservation_that_names_a_class_counts_in_a_subnet_a_network_and_the_global_list(self):
        d = _doc()
        d["subnet6"][1]["reservations"] = [
            {"duid": "01:02:03", "client-classes": ["cpe"]},
            {"duid": "09", "ip-addresses": ["2001:db8:7::9"]},
        ]
        d["shared-networks"][0]["subnet6"][0]["reservations"] = [
            {"hw-address": "aa:bb:cc:dd:ee:ff", "client-classes": ["cpe"]}
        ]
        d["reservations"] = [{"flex-id": "'x'", "client-classes": ["cpe"]}]
        assert sorted(C.references(d, "cpe", "v6")) == [
            "global reservation 'x'",
            "reservation 01:02:03 of subnet 7",
            "reservation aa:bb:cc:dd:ee:ff of subnet 6",
        ]
        assert C.reservation_label({}) == "(no identifier)"

    def test_a_class_is_not_its_own_reference_and_a_double_quoted_member_counts(self):
        d = _doc()
        d["client-classes"][0]["test"] = "member('cpe')"
        d["client-classes"].append({"name": "x", "test": 'member("cpe")'})
        assert C.references(d, "cpe", "v6") == ["class x (member)"]

    def test_the_ipv4_reader_does_not_read_an_ipv6_document(self):
        d = _doc()
        d["subnet6"][1]["client-classes"] = ["cpe"]
        assert C.references(d, "cpe") == []

    def test_attached_as_additional_reads_a_pd_pool_and_a_network(self):
        d = _doc()
        assert not C.attached_as_additional(d, "cpe", "v6")
        d["subnet6"][0]["pd-pools"][0]["evaluate-additional-classes"] = ["cpe"]
        assert C.attached_as_additional(d, "cpe", "v6")
        d = _doc()
        d["shared-networks"][1]["require-client-classes"] = ["cpe"]
        assert C.attached_as_additional(d, "cpe", "v6")


# ── merge ───────────────────────────────────────────────────────────────────


class TestMerge:
    def test_ipv6_ignores_the_boot_fields_and_keeps_a_key_the_class_already_has(self):
        existing = {
            "name": "x",
            "test": "old",
            "option-data": [{"code": 23}],
            "next-server": "192.0.2.1",
            "comment": "c",
        }
        merged = C.merge_class_fields(existing, "x", "new", next_server="10.0.0.1", boot_file_name="f", family="v6")
        assert merged == {
            "name": "x",
            "test": "new",
            "option-data": [{"code": 23}],
            "next-server": "192.0.2.1",
            "comment": "c",
        }

    def test_ipv4_still_owns_the_boot_fields(self):
        existing = {"name": "x", "test": "old", "next-server": "192.0.2.1"}
        merged = C.merge_class_fields(existing, "x", "new", boot_file_name="f")
        assert merged == {"name": "x", "test": "new", "boot-file-name": "f"}

    def test_ipv6_keeps_a_comment_the_daemon_moved_into_user_context_and_owns_only_the_jen_key(self):
        existing = {"name": "x", "test": "old", "user-context": {"comment": "hand", "jen": {"v": 0}}}
        merged = C.merge_class_fields(existing, "x", "new", user_context={"jen": {"v": 1}}, family="v6")
        assert merged["user-context"] == {"comment": "hand", "jen": {"v": 1}}
        merged = C.merge_class_fields(existing, "x", "new", user_context=None, family="v6")
        assert merged["user-context"] == {"comment": "hand"}
        only_jen = {"name": "x", "test": "old", "user-context": {"jen": {"v": 0}}}
        assert "user-context" not in C.merge_class_fields(only_jen, "x", "new", family="v6")
        assert C.merge_class_fields(None, "x", "new", user_context={"jen": 1}, family="v6")["user-context"] == {
            "jen": 1
        }

    def test_the_only_flag_is_written_under_the_key_given_and_the_other_spelling_is_dropped(self):
        existing = {"name": "x", "test": "t", "only-if-required": True}
        merged = C.merge_class_fields(
            existing, "x", "t", only_key="only-in-additional-list", only_additional=True, family="v6"
        )
        assert merged == {"name": "x", "test": "t", "only-in-additional-list": True}

    def test_the_existing_dict_is_not_edited(self):
        existing = {"name": "x", "test": "old", "user-context": {"a": 1}}
        before = copy.deepcopy(existing)
        C.merge_class_fields(existing, "x", "new", family="v6")
        assert existing == before


# ── the engine ──────────────────────────────────────────────────────────────


def _cfg():
    return {"Dhcp6": _doc()}


class TestUpsert:
    def test_a_new_class_is_appended_and_the_argument_is_not_edited(self):
        cfg = _cfg()
        before = copy.deepcopy(cfg)
        new, code = E.upsert_class6(cfg, {"name": "voip", "test": "vendor-class[4491].exists"})
        assert code == "ok" and cfg == before
        assert [c["name"] for c in new["Dhcp6"]["client-classes"]] == ["cpe", "voip"]

    def test_an_existing_class_is_replaced_in_place_and_every_key_of_it_is_the_one_given(self):
        cfg = _cfg()
        cfg["Dhcp6"]["client-classes"].append({"name": "b", "test": "t"})
        keep = {
            "name": "cpe",
            "test": "member('UNKNOWN')",
            "user-context": {"z": [1, 2]},
            "option-data": [{"code": 23}],
        }
        new, _ = E.upsert_class6(cfg, keep)
        assert new["Dhcp6"]["client-classes"][0] == keep
        assert new["Dhcp6"]["client-classes"][1] == {"name": "b", "test": "t"}

    def test_position_applies_to_a_new_class_only(self):
        cfg = _cfg()
        new, _ = E.upsert_class6(cfg, {"name": "first", "test": "t"}, position=0)
        assert [c["name"] for c in new["Dhcp6"]["client-classes"]] == ["first", "cpe"]
        new, _ = E.upsert_class6(new, {"name": "cpe", "test": "t2"}, position=0)
        assert [c["name"] for c in new["Dhcp6"]["client-classes"]] == ["first", "cpe"]

    def test_a_missing_section_or_list_is_made_and_the_ipv4_section_is_never_touched(self):
        new, code = E.upsert_class6({"Dhcp4": {"x": 1}}, {"name": "a", "test": "t"})
        assert code == "ok" and new == {"Dhcp4": {"x": 1}, "Dhcp6": {"client-classes": [{"name": "a", "test": "t"}]}}

    def test_the_returned_document_does_not_alias_the_class_given(self):
        c = {"name": "a", "test": "t", "user-context": {"k": 1}}
        new, _ = E.upsert_class6({}, c)
        c["user-context"]["k"] = 2
        assert new["Dhcp6"]["client-classes"][0]["user-context"] == {"k": 1}


class TestDelete:
    def test_ok(self):
        new, code = E.delete_class6(_cfg(), "cpe")
        assert code == "ok" and new["Dhcp6"]["client-classes"] == []

    def test_builtin_and_notfound_and_no_section(self):
        assert E.delete_class6(_cfg(), "KNOWN")[1] == "builtin"
        assert E.delete_class6(_cfg(), "ghost")[1] == "notfound"
        assert E.delete_class6({}, "cpe")[1] == "notfound"
        assert E.delete_class6({"Dhcp6": {}}, "cpe")[1] == "notfound"

    @pytest.mark.parametrize("where", ["subnet", "pool", "pd", "network", "nested", "member", "additional-pd"])
    def test_a_class_something_still_names_is_referenced_and_nothing_changes(self, where):
        cfg = _cfg()
        d = cfg["Dhcp6"]
        if where == "subnet":
            d["subnet6"][1]["client-classes"] = ["cpe"]
        elif where == "pool":
            d["subnet6"][0]["pools"][1]["client-class"] = "cpe"
        elif where == "pd":
            d["subnet6"][0]["pd-pools"][0]["client-classes"] = ["cpe"]
        elif where == "additional-pd":
            d["subnet6"][0]["pd-pools"][0]["evaluate-additional-classes"] = ["cpe"]
        elif where == "network":
            d["shared-networks"][1]["client-classes"] = ["cpe"]
        elif where == "nested":
            d["shared-networks"][0]["subnet6"][0]["client-classes"] = ["cpe"]
        else:
            d["client-classes"].append({"name": "child", "test": "member('cpe')"})
        before = copy.deepcopy(cfg)
        new, code = E.delete_class6(cfg, "cpe")
        assert code == "referenced" and new == before and cfg == before

    def test_the_ipv4_section_is_not_asked(self):
        cfg = _cfg()
        cfg["Dhcp4"] = {
            "client-classes": [{"name": "cpe", "test": "t"}],
            "subnet4": [{"id": 1, "client-classes": ["cpe"]}],
        }
        new, code = E.delete_class6(cfg, "cpe")
        assert code == "ok" and new["Dhcp4"] == cfg["Dhcp4"]


class TestReorder:
    def _two(self):
        cfg = _cfg()
        cfg["Dhcp6"]["client-classes"].append({"name": "b", "test": "t"})
        return cfg

    def test_down_up_and_the_two_boundaries(self):
        cfg = self._two()
        new, code = E.reorder_class6(cfg, "cpe", "down")
        assert code == "ok" and [c["name"] for c in new["Dhcp6"]["client-classes"]] == ["b", "cpe"]
        assert E.reorder_class6(cfg, "cpe", "up")[1] == "boundary"
        assert E.reorder_class6(cfg, "b", "down")[1] == "boundary"
        new, code = E.reorder_class6(cfg, "b", "up")
        assert code == "ok" and [c["name"] for c in new["Dhcp6"]["client-classes"]] == ["b", "cpe"]

    def test_notfound(self):
        assert E.reorder_class6(self._two(), "ghost", "up")[1] == "notfound"
        assert E.reorder_class6({}, "x", "up")[1] == "notfound"


def _container(cfg, level, key):
    from jen.services import kea_config_view as V

    d = cfg["Dhcp6"]
    if level == "subnet":
        return V.subnet6_by_id(d, key)[0]
    if level == "pool":
        sid, pool = key
        return next(p for p in V.subnet6_by_id(d, sid)[0]["pools"] if p["pool"] == pool)
    return next(n for n in d["shared-networks"] if n["name"] == key)


SCOPES = [
    ("subnet", 7),
    ("subnet", 6),  # inside a shared network
    ("pool", (5, "2001:db8:5::100-2001:db8:5::1ff")),
    ("pool", (5, "2001:db8:5::/120")),
    ("shared-network", "campus"),
    ("shared-network", "lab"),
]


class TestAttach:
    @pytest.mark.parametrize("level, key", SCOPES)
    def test_guard_attach_and_detach_new_names(self, level, key):
        cfg = _cfg()
        new, code = E.attach_class6(cfg, "cpe", level, key, "guard", True, (3, 0, 5))
        assert code == "ok" and _container(new, level, key)["client-classes"] == ["cpe"]
        again, _ = E.attach_class6(new, "cpe", level, key, "guard", True, (3, 0, 5))
        assert again == new  # a second attach adds nothing
        back, code = E.attach_class6(new, "cpe", level, key, "guard", False, (3, 0, 5))
        assert code == "ok" and back == cfg  # the empty list's key is gone again

    @pytest.mark.parametrize("level, key", SCOPES)
    def test_additional_attach_and_detach_new_names(self, level, key):
        cfg = _cfg()
        new, _ = E.attach_class6(cfg, "cpe", level, key, "additional", True, (3, 0, 5))
        assert _container(new, level, key)["evaluate-additional-classes"] == ["cpe"]
        back, _ = E.attach_class6(new, "cpe", level, key, "additional", False, (3, 0, 5))
        assert back == cfg

    @pytest.mark.parametrize("level, key", SCOPES)
    def test_a_container_with_the_old_names_is_migrated_and_a_detach_finds_either_spelling(self, level, key):
        cfg = _cfg()
        holder = _container(cfg, level, key)
        holder["client-class"] = "voip"
        holder["require-client-classes"] = ["voip"]
        new, code = E.attach_class6(cfg, "cpe", level, key, "guard", True, None)
        c = _container(new, level, key)
        assert code == "ok" and c["client-classes"] == ["voip", "cpe"] and "client-class" not in c
        assert c["require-client-classes"] == ["voip"]  # the other list is not this call's
        new, _ = E.attach_class6(new, "voip", level, key, "additional", False, (3, 3, 4))
        c = _container(new, level, key)
        assert "require-client-classes" not in c and "evaluate-additional-classes" not in c
        back, _ = E.attach_class6(cfg, "voip", level, key, "guard", False, (3, 3, 4))
        c = _container(back, level, key)
        assert "client-class" not in c and "client-classes" not in c

    def test_an_attach_of_a_class_the_document_does_not_define_is_refused_and_a_detach_of_one_cleans_up(self):
        cfg = _cfg()
        new, code = E.attach_class6(cfg, "ghost", "subnet", 7, "guard", True)
        assert code == "noclass" and new == cfg
        cfg["Dhcp6"]["subnet6"][1]["client-classes"] = ["ghost"]
        back, code = E.attach_class6(cfg, "ghost", "subnet", 7, "guard", False)
        assert code == "ok" and "client-classes" not in back["Dhcp6"]["subnet6"][1]

    def test_a_second_class_joins_the_list_and_detaching_one_keeps_the_other(self):
        cfg = _cfg()
        cfg["Dhcp6"]["subnet6"][1]["client-classes"] = ["a"]
        new, _ = E.attach_class6(cfg, "cpe", "subnet", 7, "guard", True, (3, 0, 5))
        assert new["Dhcp6"]["subnet6"][1]["client-classes"] == ["a", "cpe"]
        back, _ = E.attach_class6(new, "cpe", "subnet", 7, "guard", False, (3, 0, 5))
        assert back == cfg

    def test_notfound(self):
        assert E.attach_class6(_cfg(), "cpe", "subnet", 99, "guard", True)[1] == "notfound"
        assert E.attach_class6(_cfg(), "cpe", "shared-network", "ghost", "guard", True)[1] == "notfound"
        assert E.attach_class6(_cfg(), "cpe", "pool", (5, "2001:db8:5::/99"), "guard", True)[1] == "notfound"
        assert E.attach_class6({}, "cpe", "subnet", 5, "guard", True)[1] == "notfound"

    def test_a_prefix_delegation_pool_is_never_a_scope(self):
        cfg = _cfg()
        new, code = E.attach_class6(cfg, "cpe", "pool", (5, "2001:db8:5000::"), "guard", True)
        assert code == "notfound" and new == cfg

    def test_what_is_not_edited_is_kept_byte_for_byte(self):
        cfg = _cfg()
        cfg["Dhcp6"]["subnet6"][0]["pd-pools"][0]["client-classes"] = ["x"]
        new, _ = E.attach_class6(cfg, "cpe", "subnet", 5, "guard", True, (3, 0, 5))
        assert new["Dhcp6"]["subnet6"][0]["pd-pools"] == cfg["Dhcp6"]["subnet6"][0]["pd-pools"]
        assert list(new["Dhcp6"]["subnet6"][0]) == ["id", "subnet", "pools", "pd-pools", "client-classes"]

    def test_the_ipv4_wrappers_are_unchanged(self):
        cfg = {"Dhcp4": {"client-classes": [], "subnet4": [{"id": 1, "subnet": "10.0.0.0/24"}]}}
        new, code = E.attach_class4(cfg, "c", "subnet", 1, "guard", True, (3, 0, 5))
        assert code == "ok" and new["Dhcp4"]["subnet4"][0]["client-classes"] == ["c"]
        assert E.upsert_class4({}, {"name": "a", "test": "t"})[0] == {
            "Dhcp4": {"client-classes": [{"name": "a", "test": "t"}]}
        }

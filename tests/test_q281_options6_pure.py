"""
tests/test_q281_options6_pure.py
────────────────────────────────
Q281 (lane O): DHCP options for kea-dhcp6, the pure half. The catalog, every validator, the read functions of `dhcp_options` with `family="v6"` and
the engine `set_option6` / `remove_option6` at the five levels. Nothing here needs a database: `py -m pytest --noconftest tests/test_q281_options6_pure.py`.
"""

import copy
import json

import pytest

from jen.services import dhcp_options as O
from jen.services import kea_config_edit as E

# ── the catalog ─────────────────────────────────────────────────────────────


class TestCatalog:
    def test_the_catalog_is_the_decided_list(self):
        assert sorted(O.V6_OPTIONS) == [7, 12, 21, 22, 23, 24, 27, 28, 29, 30, 31, 32, 41, 42, 59, 64, 103]

    def test_every_row_has_a_known_type_and_a_unique_name(self):
        names = [v["name"] for v in O.V6_OPTIONS.values()]
        assert len(names) == len(set(names))
        assert all(v["type"] in O.TYPES for v in O.V6_OPTIONS.values())
        assert {v["name"]: c for c, v in O.V6_OPTIONS.items()} == O.NAME_TO_CODE6

    def test_dns_servers_is_managed_at_subnet_level_only_for_ipv6(self):
        assert {23} == O.MANAGED_AT_SUBNET6
        assert {3, 6} == O.MANAGED_AT_SUBNET

    def test_the_choices_are_the_ipv6_rows_and_the_ipv4_default_is_unchanged(self):
        assert [c["code"] for c in O.catalog_choices("v6")] == sorted(O.V6_OPTIONS)
        assert [c["code"] for c in O.catalog_choices()] == sorted(O.V4_OPTIONS)
        assert O.type_for(23, "v6") == "ipv6-list" and O.type_for(23) is None
        assert O.type_for(6) == "ip-list"


# ── validators: each type, good and bad ─────────────────────────────────────


class TestIpv6:
    def test_good_and_canonical(self):
        assert O.validate("ipv6", "2001:db8::1") is None
        assert O.normalize("ipv6", " 2001:0DB8:0:0:0:0:0:1 ") == "2001:db8::1"

    @pytest.mark.parametrize("bad", ["", "nope", "2001:db8::g", "2001:db8::1/64", "2001:db8::1, 2001:db8::2"])
    def test_bad(self, bad):
        assert O.validate("ipv6", bad)

    def test_an_ipv4_address_is_refused_and_the_sentence_names_the_family(self):
        err = O.validate("ipv6", "192.0.2.1")
        assert "IPv6" in err and "IPv4" in err

    def test_a_zone_id_is_refused(self):
        err = O.validate("ipv6", "fe80::1%eth0")
        assert err and "zone id" in err

    def test_the_list_is_each_address_and_stored_compressed(self):
        assert O.validate("ipv6-list", "2001:db8::1, 2001:db8::2") is None
        # FACTS A3: Kea holds a space after a comma as written, so an IPv6 list is written with none
        assert O.normalize("ipv6-list", "2001:DB8:0::1, 2001:db8:0:0::2,") == "2001:db8::1,2001:db8::2"

    def test_the_list_names_every_bad_member(self):
        err = O.validate("ipv6-list", "2001:db8::1, 192.0.2.1, x")
        assert "192.0.2.1" in err and "x" in err and "2001:db8::1" not in err
        assert "IPv4" in err
        assert "zone id" in O.validate("ipv6-list", "fe80::1%eth0")
        assert O.validate("ipv6-list", " , ")


class TestNumbers:
    @pytest.mark.parametrize(
        "opt_type, ok, bad",
        [
            ("uint8", ["0", "255"], ["256", "-1", "+5", "1.5", "abc", "", "٣"]),
            ("uint16", ["0", "65535"], ["65536", "-1"]),
            ("uint32", ["0", "4294967295"], ["4294967296", "-1", "99999999999999999999"]),
        ],
    )
    def test_range_ends(self, opt_type, ok, bad):
        assert all(O.validate(opt_type, v) is None for v in ok)
        assert all(O.validate(opt_type, v) for v in bad)


class TestNames:
    def test_fqdn_and_the_list(self):
        assert O.validate("fqdn", "aftr.example.com") is None
        assert O.validate("fqdn", "-bad-.example") and O.validate("fqdn", "a b")
        assert O.validate("fqdn-list", "example.com, lab.example.org") is None
        assert "bad_name" in O.validate("fqdn-list", "example.com, bad_name")

    def test_a_list_of_names_is_never_empty_and_is_written_with_no_spaces_for_ipv6(self):
        # FACTS A3: Kea holds an empty list of names as an empty option
        assert O.validate("fqdn-list", " , ") and O.validate("fqdn-list", "")
        assert O.normalize("fqdn-list", "a.test, b.test,", family="v6") == "a.test,b.test"
        assert O.normalize("fqdn-list", "a.test, b.test") == "a.test, b.test"  # IPv4 as it was

    @pytest.mark.parametrize("bad", ["bad name!.example.com", "a..b", "-x.example", "x_y.example"])
    def test_a_name_with_a_character_a_name_does_not_have_is_refused_in_every_name_field(self, bad):
        # FACTS A3: Kea accepts `bad name!.example.com` in 21, 24, 29, 30 and in 64 on 3.3.4 only
        assert O.validate("fqdn", bad) and O.validate("fqdn-list", f"ok.example, {bad}")

    def test_string_and_hex_are_the_shared_validators(self):
        assert O.validate("string", "https://boot.example/x.efi") is None
        assert O.validate("hex", "0a1b") is None and O.validate("hex", "0a1") and O.validate("hex", "zz")


class TestHexOfACustomCode:
    @pytest.mark.parametrize("data", ["010", "0", "abc", "0x1"])
    def test_odd_length_hex_is_refused(self, data):
        # FACTS A4: Kea pads `010` on the left to `0010`
        assert O.validate("hex", data)

    def test_even_hex_is_lowercased_and_0x_removed(self):
        assert O.validate("hex", "0X0A1b") is None and O.normalize("hex", "0X0A1b") == "0a1b"
        assert O.validate("hex", "") and O.validate("hex", "0x")


class TestPools:
    # FACTS A2: `2001:db8:5::300-2001:db8:5::3ff` is held by the daemon as `2001:db8:5::300/120`
    def test_a_range_and_its_prefix_are_one_pool(self):
        assert O.pool_range("2001:db8:5::300-2001:db8:5::3ff") == O.pool_range("2001:db8:5::300/120")
        assert O.pool_range("2001:db8:5::300 - 2001:db8:5::3ff") == O.pool_range("2001:db8:5::300/120")
        assert O.same_pool("2001:db8:5::300/120", "2001:db8:5::300-2001:db8:5::3ff")
        assert O.same_pool("x", "x")

    @pytest.mark.parametrize(
        "a, b",
        [
            ("2001:db8:5::300/120", "2001:db8:5::300/121"),
            ("2001:db8:5::1-2001:db8:5::9", "2001:db8:5::1-2001:db8:5::8"),
        ],
    )
    def test_different_ranges_are_two_pools(self, a, b):
        assert not O.same_pool(a, b)

    @pytest.mark.parametrize("text", ["", None, "nope", "a-b", "2001:db8::/200", "1.2.3.4-5.6.7.8x"])
    def test_a_string_that_is_no_range_matches_only_itself(self, text):
        assert O.pool_range(text) is None
        assert not O.same_pool(text, "2001:db8::/64")


# ── the read functions, family "v6" ─────────────────────────────────────────


def _opt(code, name, data, **extra):
    return {"name": name, "code": code, "space": "dhcp6", "csv-format": True, "data": data, **extra}


def _cfg6():
    return {
        "Dhcp6": {
            "option-data": [_opt(23, "dns-servers", "2001:db8::53"), _opt(24, "domain-search", "example.com")],
            "client-classes": [{"name": "cpe", "option-data": [_opt(7, "preference", "9")]}],
            "shared-networks": [
                {
                    "name": "campus",
                    "option-data": [_opt(24, "domain-search", "campus.example.com")],
                    "subnet6": [
                        {"id": 6, "subnet": "2001:db8:6::/64", "pools": [{"pool": "2001:db8:6::10-2001:db8:6::20"}]}
                    ],
                },
                {"name": "lab", "subnet6": []},
            ],
            "subnet6": [
                {
                    "id": 5,
                    "subnet": "2001:db8:5::/64",
                    "option-data": [_opt(7, "preference", "1")],
                    "pools": [
                        {"pool": "2001:db8:5::100-2001:db8:5::1ff", "option-data": [_opt(7, "preference", "200")]},
                    ],
                    "pd-pools": [
                        {
                            "prefix": "2001:db8:5000::",
                            "prefix-len": 48,
                            "delegated-len": 56,
                            "option-data": [_opt(7, "preference", "7")],
                        }
                    ],
                },
                {"id": 7, "subnet": "2001:db8:7::/64"},
            ],
        }
    }


class TestReads:
    def test_options_at_each_level(self):
        d = _cfg6()["Dhcp6"]
        assert [r["code"] for r in O.options_at(d, "global", None, family="v6")] == [23, 24]
        assert O.options_at(d, "shared-network", "campus", family="v6")[0]["data"] == "campus.example.com"
        assert O.options_at(d, "subnet", 5, family="v6")[0]["name"] == "preference"
        assert (
            O.options_at(d, "subnet", 6, family="v6") == []
        )  # a subnet inside a network is found, and has none of its own
        assert O.options_at(d, "pool", (5, "2001:db8:5::100-2001:db8:5::1ff"), family="v6")[0]["data"] == "200"
        assert O.options_at(d, "class", "cpe", family="v6")[0]["code"] == 7

    def test_a_missing_level_is_empty_and_ipv4_does_not_see_a_v6_subnet(self):
        d = _cfg6()["Dhcp6"]
        assert O.options_at(d, "subnet", 99, family="v6") == []
        assert O.options_at(d, "subnet", 5) == []  # the IPv4 reader looks for subnet4

    def test_a_row_carries_its_space(self):
        d = {
            "option-data": [
                _opt(7, "preference", "1"),
                {"code": 7, "data": "x", "space": "vendor-4491"},
                {"name": "preference", "data": "3"},
            ]
        }
        assert [r["space"] for r in O.options_at(d, "global", None, family="v6")] == ["dhcp6", "vendor-4491", "dhcp6"]

    def test_a_name_only_entry_gets_its_code_from_the_ipv6_catalog(self):
        d = {"option-data": [{"name": "dns-servers", "data": "2001:db8::1"}]}
        row = O.options_at(d, "global", None, family="v6")[0]
        assert row["code"] == 23 and row["name"] == "dns-servers"

    def test_effective_options_walk_global_network_subnet_pool(self):
        d = _cfg6()["Dhcp6"]
        rows = {r["code"]: r for r in O.effective_options(d, 5, pool="2001:db8:5::100-2001:db8:5::1ff", family="v6")}
        assert rows[7]["data"] == "200" and rows[7]["source"] == "pool" and rows[7]["overridden"] == ["subnet"]
        assert rows[23]["source"] == "global"
        inside = {r["code"]: r for r in O.effective_options(d, 6, family="v6")}
        assert inside[24]["data"] == "campus.example.com" and inside[24]["source"] == "shared-network:campus"
        assert inside[24]["overridden"] == ["global"]

    def test_effective_options_ignore_pd_pool_options(self):
        d = _cfg6()["Dhcp6"]
        assert [r["data"] for r in O.effective_options(d, 5, family="v6") if r["code"] == 7] == ["1"]

    def test_an_option_of_another_space_is_its_own_key(self):
        d = {"option-data": [_opt(7, "preference", "1"), {"code": 7, "data": "x", "space": "vendor-4491"}]}
        assert len(O.effective_options({**d, "subnet6": [{"id": 1, "subnet": "2001:db8::/64"}]}, 1, family="v6")) == 2

    def test_the_counts(self):
        d = _cfg6()["Dhcp6"]
        assert O.count_here_and_inherited(d, 5, family="v6") == (1, 2)
        assert O.count_here_and_inherited(d, 99, family="v6") == (0, 0)

    def test_the_ipv4_defaults_are_unchanged(self):
        d4 = {
            "option-data": [{"name": "domain-name", "data": "x.test"}],
            "subnet4": [{"id": 1, "subnet": "10.0.0.0/24", "option-data": [{"code": 6, "data": "10.0.0.1"}]}],
        }
        rows = O.effective_options(d4, 1)
        assert [(r["code"], r["source"]) for r in rows] == [(6, "subnet"), (15, "global")]
        assert O.options_at(d4, "subnet", 1) == [
            {"code": 6, "name": "domain-name-servers", "data": "10.0.0.1", "csv_format": True}
        ]


# ── the engine ──────────────────────────────────────────────────────────────

POOL = "2001:db8:5::100-2001:db8:5::1ff"
LEVELS = [
    ("global", None),
    ("shared-network", "campus"),
    ("subnet", 5),
    ("subnet", 6),
    ("pool", (5, POOL)),
    ("class", "cpe"),
]


class TestSetOption6:
    @pytest.mark.parametrize("level, key", LEVELS)
    def test_a_new_option_is_appended_at_every_level_with_the_dhcp6_space(self, level, key):
        before = _cfg6()
        new, code = E.set_option6(before, level, key, 31, "sntp-servers", "2001:db8::123", True)
        assert code == "ok" and before == _cfg6()  # the argument is never edited
        container, _ = E._container_for_level(new, E._FAM6, level, key)
        assert container["option-data"][-1] == {
            "name": "sntp-servers",
            "code": 31,
            "space": "dhcp6",
            "csv-format": True,
            "data": "2001:db8::123",
        }

    @pytest.mark.parametrize(
        "level, key, code, name", [("global", None, 24, "domain-search"), ("class", "cpe", 7, "preference")]
    )
    def test_a_code_that_is_there_is_replaced_in_place(self, level, key, code, name):
        new, status = E.set_option6(_cfg6(), level, key, code, name, "5" if code == 7 else "new.example.com", True)
        assert status == "ok"
        container, _ = E._container_for_level(new, E._FAM6, level, key)
        assert [o["code"] for o in container["option-data"]].count(code) == 1
        assert [o for o in container["option-data"] if o["code"] == code][0]["data"] in ("5", "new.example.com")

    def test_the_keys_jen_does_not_write_are_kept_on_the_entry_it_replaces(self):
        cfg = _cfg6()
        extra = {"always-send": True, "user-context": {"note": "x"}, "never-send": False}
        cfg["Dhcp6"]["subnet6"][0]["option-data"] = [_opt(7, "preference", "1", **extra)]
        new, status = E.set_option6(cfg, "subnet", 5, 7, "preference", "2", True)
        assert status == "ok"
        entry = new["Dhcp6"]["subnet6"][0]["option-data"][0]
        assert entry["data"] == "2" and {k: entry[k] for k in extra} == extra
        assert list(entry)[:5] == ["name", "code", "space", "csv-format", "data"]

    def test_a_name_only_entry_is_matched_by_the_catalog_code(self):
        cfg = {"Dhcp6": {"option-data": [{"name": "dns-servers", "data": "2001:db8::1"}]}}
        new, status = E.set_option6(cfg, "global", None, 23, "dns-servers", "2001:db8::2", True)
        assert status == "ok" and len(new["Dhcp6"]["option-data"]) == 1
        assert new["Dhcp6"]["option-data"][0]["code"] == 23 and new["Dhcp6"]["option-data"][0]["data"] == "2001:db8::2"

    def test_what_jen_does_not_write_is_kept_byte_for_byte(self):
        cfg = _cfg6()
        keep = [
            {"code": 7, "data": "x", "space": "vendor-4491"},  # the same code, another space
            _opt(12, "unicast", "2001:db8::9", **{"never-send": True}),
            "not-a-dict",
        ]
        cfg["Dhcp6"]["option-data"] = copy.deepcopy(keep)
        new, _ = E.set_option6(cfg, "global", None, 7, "preference", "4", True)
        got = new["Dhcp6"]["option-data"]
        assert got[:3] == keep  # no entry matched, so the entry is appended and every neighbor is as it was
        assert json.dumps(got[:3], sort_keys=False) == json.dumps(keep, sort_keys=False)
        assert got[3]["code"] == 7 and got[3]["space"] == "dhcp6"
        again, _ = E.set_option6(new, "global", None, 12, "unicast", "2001:db8::a", True)
        assert again["Dhcp6"]["option-data"][:3] == [keep[0], {**keep[1], "data": "2001:db8::a"}, keep[2]]

    def test_the_code_23_at_subnet_level_is_managed_and_nothing_changes(self):
        before = _cfg6()
        new, status = E.set_option6(before, "subnet", 5, 23, "dns-servers", "2001:db8::1", True)
        assert status == "managed" and new == before
        for level, key in [("global", None), ("shared-network", "campus"), ("pool", (5, POOL)), ("class", "cpe")]:
            assert E.set_option6(before, level, key, 23, "dns-servers", "2001:db8::1", True)[1] == "ok"

    @pytest.mark.parametrize(
        "level, key",
        [
            ("subnet", 99),
            ("shared-network", "ghost"),
            ("pool", (5, "2001:db8:5::1-2001:db8:5::2")),
            ("pool", (99, POOL)),
            ("class", "ghost"),
        ],
    )
    def test_a_missing_level_is_notfound_and_nothing_changes(self, level, key):
        before = _cfg6()
        new, status = E.set_option6(before, level, key, 7, "preference", "1", True)
        assert status == "notfound" and new == before

    def test_a_config_with_no_dhcp6_is_notfound(self):
        assert E.set_option6({"Dhcp4": {}}, "global", None, 7, "preference", "1", True)[1] == "notfound"

    def test_a_custom_code_is_written_as_hex_without_csv(self):
        new, status = E.set_option6(_cfg6(), "global", None, 200, "custom-200", "0a1b", False)
        assert status == "ok"
        assert new["Dhcp6"]["option-data"][-1] == {
            "name": "custom-200",
            "code": 200,
            "space": "dhcp6",
            "csv-format": False,
            "data": "0a1b",
        }

    def test_the_pool_level_finds_a_pool_by_its_range_in_any_spelling(self):
        cfg = _cfg6()
        for spelling in ("2001:db8:5::100-2001:db8:5::1ff", "2001:db8:5::100/120", "2001:db8:5::100 - 2001:db8:5::1ff"):
            new, status = E.set_option6(cfg, "pool", (5, spelling), 31, "sntp-servers", "2001:db8::1", True)
            assert status == "ok", spelling
            assert new["Dhcp6"]["subnet6"][0]["pools"][0]["pool"] == POOL  # the document's own spelling stays
            assert O.options_at(new["Dhcp6"], "pool", (5, spelling), family="v6")[-1]["code"] == 31
        assert E.remove_option6(cfg, "pool", (5, "2001:db8:5::100/120"), 7)[1] == "ok"
        assert (
            E.set_option6(cfg, "pool", (5, "2001:db8:5::100/121"), 31, "sntp-servers", "2001:db8::1", True)[1]
            == "notfound"
        )

    def test_a_custom_code_is_written_with_no_name_and_found_again_by_its_code(self):
        # FACTS A4: Kea drops the name of an option it has no definition for
        new, status = E.set_option6(_cfg6(), "global", None, 250, None, "0102", False)
        assert status == "ok" and new["Dhcp6"]["option-data"][-1] == {
            "code": 250,
            "space": "dhcp6",
            "csv-format": False,
            "data": "0102",
        }
        again, _ = E.set_option6(new, "global", None, 250, None, "0304", False)
        assert [o["data"] for o in again["Dhcp6"]["option-data"] if o["code"] == 250] == ["0304"]
        assert E.remove_option6(again, "global", None, 250)[1] == "ok"

    def test_a_pd_pool_is_never_reached_by_the_pool_level(self):
        before = _cfg6()
        new, status = E.set_option6(before, "pool", (5, "2001:db8:5000::"), 7, "preference", "1", True)
        assert status == "notfound" and new == before


class TestRemoveOption6:
    @pytest.mark.parametrize(
        "level, key, code",
        [
            ("global", None, 24),
            ("shared-network", "campus", 24),
            ("subnet", 5, 7),
            ("pool", (5, POOL), 7),
            ("class", "cpe", 7),
        ],
    )
    def test_the_entry_goes_and_its_neighbors_stay(self, level, key, code):
        before = _cfg6()
        new, status = E.remove_option6(before, level, key, code)
        assert status == "ok" and before == _cfg6()
        container, _ = E._container_for_level(new, E._FAM6, level, key)
        assert all(o["code"] != code for o in container["option-data"])
        was, _ = E._container_for_level(before, E._FAM6, level, key)
        assert container["option-data"] == [o for o in was["option-data"] if o["code"] != code]

    def test_notfound_for_a_code_that_is_not_set_and_for_a_missing_level(self):
        before = _cfg6()
        assert E.remove_option6(before, "subnet", 5, 31) == (before, "notfound")
        assert E.remove_option6(before, "subnet", 7, 7) == (before, "notfound")  # no option-data at all
        assert E.remove_option6(before, "subnet", 99, 7) == (before, "notfound")
        assert E.remove_option6(before, "class", "ghost", 7) == (before, "notfound")

    def test_the_dns_servers_are_removed_at_every_level(self):
        """(Q291, B2-F13) at a subnet too: the Edit page sets them and has no way to take them out"""
        cfg = _cfg6()
        was = copy.deepcopy(cfg)
        cfg["Dhcp6"]["subnet6"][0]["option-data"].append(_opt(23, "dns-servers", "2001:db8::1"))
        assert E.remove_option6(cfg, "subnet", 5, 23) == (was, "ok")
        new, status = E.remove_option6(cfg, "global", None, 23)
        assert status == "ok" and [o["code"] for o in new["Dhcp6"]["option-data"]] == [24]

    def test_an_entry_of_another_space_is_not_removed(self):
        cfg = {"Dhcp6": {"option-data": [{"code": 7, "data": "x", "space": "vendor-4491"}]}}
        assert E.remove_option6(cfg, "global", None, 7) == (cfg, "notfound")
        cfg["Dhcp6"]["option-data"].append(_opt(7, "preference", "1"))
        new, status = E.remove_option6(cfg, "global", None, 7)
        assert status == "ok" and new["Dhcp6"]["option-data"] == [{"code": 7, "data": "x", "space": "vendor-4491"}]


class TestTheTwoFamiliesDoNotTouch:
    def test_an_ipv6_call_leaves_the_dhcp4_document_as_it_was(self):
        cfg = {
            **_cfg6(),
            "Dhcp4": {
                "option-data": [{"name": "domain-name", "code": 15, "data": "v4.test"}],
                "subnet4": [{"id": 5, "subnet": "10.5.0.0/24"}],
            },
        }
        d4 = copy.deepcopy(cfg["Dhcp4"])
        for fn, args in [
            (E.set_option6, ("subnet", 5, 7, "preference", "3", True)),
            (E.set_option6, ("global", None, 24, "domain-search", "x.test", True)),
            (E.remove_option6, ("subnet", 5, 7)),
        ]:
            new, status = fn(cfg, *args)
            assert status == "ok" and new["Dhcp4"] == d4

    def test_an_ipv4_call_leaves_the_dhcp6_document_as_it_was(self):
        cfg = {
            **_cfg6(),
            "Dhcp4": {
                "subnet4": [
                    {
                        "id": 5,
                        "subnet": "10.5.0.0/24",
                        "option-data": [{"name": "domain-name", "code": 15, "data": "v4.test"}],
                    }
                ]
            },
        }
        d6 = copy.deepcopy(cfg["Dhcp6"])
        new, status = E.set_option4(cfg, "subnet", 5, 28, "broadcast-address", "10.5.0.255", True)
        assert status == "ok" and new["Dhcp6"] == d6
        new, status = E.remove_option4(cfg, "subnet", 5, 15)
        assert status == "ok" and new["Dhcp6"] == d6

    def test_the_ipv4_functions_read_the_space_of_an_entry_too(self):
        # (Q291, RT) until 7.4.3 the IPv4 match was by code alone and this entry of another option space was written over
        other = {"code": 15, "name": "domain-name", "space": "other-space", "data": "a"}
        new, status = E.set_option4({"Dhcp4": {"option-data": [other]}}, "global", None, 15, "domain-name", "b", True)
        assert status == "ok" and new["Dhcp4"]["option-data"][0] == other
        assert [o["space"] for o in new["Dhcp4"]["option-data"]] == ["other-space", "dhcp4"]

    def test_the_ipv4_wrapper_of_the_container_function_is_the_family_function(self):
        cfg = {"Dhcp4": {"subnet4": [{"id": 1, "subnet": "10.0.0.0/24"}]}}
        assert E._container_for_level4(cfg, "subnet", 1) == E._container_for_level(cfg, E._FAM4, "subnet", 1)
        assert E._container_for_level4(cfg, "subnet", 1)[1] == "ok"
        assert E._container_for_level4({}, "global", None) == (None, "notfound")

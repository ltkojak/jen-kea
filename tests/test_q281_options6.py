"""
tests/test_q281_options6.py
───────────────────────────
Q281 (lane O): DHCP options for kea-dhcp6 on the options page (`/subnets/options?family=v6`). The routes, the access rule, the audit rows and the
read-only and could-not-read states, through the change set to two Kea hosts whose kea-dhcp6.conf really changes (`tests/_author_world.World`, as
`tests/test_q280_subnets6.py`). The engine and the validators have their own pure file, `tests/test_q281_options6_pure.py`.
"""

import copy
import html as html_lib
import json
import re

import pytest

from jen import extensions
from jen.routes.subnets import _NO_DHCP6_TARGET
from jen.services.dhcp_options import V6_OPTIONS
from tests._author_world import World

V4 = {1: {"name": "LAN-A", "cidr": "192.168.1.0/24"}, 2: {"name": "LAN-B", "cidr": "192.168.2.0/24"}}
V6 = {
    5: {"name": "V6-FIVE", "cidr": "2001:db8:5::/64", "paired_subnet4_id": 1},
    6: {"name": "V6-SIX", "cidr": "2001:db8:6::/64", "paired_subnet4_id": None},
    7: {"name": "V6-SEVEN", "cidr": "2001:db8:7::/64", "paired_subnet4_id": 2},
}
POOL = "2001:db8:5::100-2001:db8:5::1ff"


def _opt(code, name, data, **extra):
    return {"name": name, "code": code, "space": "dhcp6", "csv-format": True, "data": data, **extra}


def _base():
    return {
        "Dhcp6": {
            "interfaces-config": {"interfaces": []},
            "valid-lifetime": 4000,
            "option-data": [_opt(24, "domain-search", "example.com")],
            "client-classes": [{"name": "cpe", "test": "member('KNOWN')"}],
            "subnet6": [
                {
                    "id": 5,
                    "subnet": "2001:db8:5::/64",
                    "pools": [{"pool": POOL}],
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
            "shared-networks": [
                {"name": "campus", "subnet6": [{"id": 6, "subnet": "2001:db8:6::/64"}]},
                {"name": "lab", "subnet6": []},
            ],
        }
    }


@pytest.fixture
def world(monkeypatch, db, mock_kea, ipv6_flag_on):
    w = World(monkeypatch)
    monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal", lambda server, cfg: "")
    monkeypatch.setattr(
        "jen.services.investigation_logging.file_write_refusal_for", lambda server, cfg, service="dhcp4": ""
    )
    w.fake.responses["service"] = {"ok": True, "unit": "kea-dhcp6-server", "state": "active"}
    for sid in (1, 2):
        w.put(sid, _base(), f"sha-{sid}")
    monkeypatch.setattr(extensions, "SUBNET_MAP", copy.deepcopy(V4))
    monkeypatch.setattr(extensions, "SUBNET6_MAP", copy.deepcopy(V6))
    w.reads = []  # every command sent to kea-dhcp6 over the API
    w.answer = None  # a test sets a reply (or an exception) to stand in for the daemon

    def kea6_command(command, arguments=None, server=None):
        w.reads.append(command)
        if isinstance(w.answer, Exception):
            raise w.answer
        if w.answer is not None:
            return w.answer
        return {"result": 0, "arguments": {"Dhcp6": w.fake.configs[(1, "dhcp6")]["Dhcp6"]}}

    monkeypatch.setattr("jen.services.kea6.kea6_command", kea6_command)
    return w


def _dhcp6(w, server=1):
    return w.fake.configs[(server, "dhcp6")]["Dhcp6"]


def _unchanged(w):
    return all(w.fake.configs[(sid, "dhcp6")] == _base() for sid in (1, 2))


def _audits(db, action):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT entity, details FROM audit_log WHERE action=%s ORDER BY id", (action,))
        return [(r["entity"], r["details"]) for r in cur.fetchall()]


def _flashes(client):
    with client.session_transaction() as sess:
        return [msg for _cat, msg in sess.get("_flashes", [])]


def _ipv6_off():
    from jen.models.user import _invalidate_settings_cache, set_global_setting

    set_global_setting("ipv6_enabled", "false")
    _invalidate_settings_cache()


def _form(level="global", key="", **more):
    return {"family": "v6", "level": level, "key": key, **more}


def _set(client, level, key, code, data, **more):
    return client.post("/subnets/options/set", data=_form(level, key, code=str(code), data=data, **more))


def _remove(client, level, key, code):
    return client.post("/subnets/options/remove", data=_form(level, key, code=str(code)))


# ── the page ────────────────────────────────────────────────────────────────


class TestThePage:
    def test_the_global_level_lists_its_options_the_picker_and_the_ipv6_catalog(self, logged_in_client, world):
        r = logged_in_client.get("/subnets/options?family=v6")
        html = r.get_data(as_text=True)
        assert r.status_code == 200
        assert "domain-search" in html and "example.com" in html
        assert 'value="v6"' in html and 'name="family"' in html
        for name in ("V6-FIVE", "V6-SIX", "V6-SEVEN", "campus", "lab"):
            assert name in html
        assert "dns-servers" in html and "v6-captive-portal" in html
        assert "domain-name-servers" not in html and "routers" not in html  # no IPv4 catalog row
        assert world.reads == ["config-get"]

    def test_the_switch_is_shown_only_while_ipv6_is_on_and_names_the_active_half(self, logged_in_client, world):
        on = logged_in_client.get("/subnets/options?family=v6").get_data(as_text=True)
        assert "segmented-control" in on and "family=v6" in on
        v4 = logged_in_client.get("/subnets/options").get_data(as_text=True)
        assert "segmented-control" in v4 and 'name="family"' not in v4  # the IPv4 forms carry no family field
        _ipv6_off()
        off = logged_in_client.get("/subnets/options").get_data(as_text=True)
        assert "segmented-control" not in off and "family=v6" not in off

    def test_a_subnet_shows_its_effective_options_and_a_pool_its_own_level(self, logged_in_client, world):
        _set(logged_in_client, "subnet", "5", 7, "3")
        html = logged_in_client.get("/subnets/options?family=v6&level=subnet&key=5").get_data(as_text=True)
        assert "Effective options" in html and "preference" in html
        assert "V6-FIVE" in html
        pool = logged_in_client.get(f"/subnets/options?family=v6&level=pool&key=5:{POOL}").get_data(as_text=True)
        assert POOL in pool and "No options set at this level" in pool

    def test_a_prefix_delegation_pool_is_not_a_level_and_its_options_are_kept(self, logged_in_client, world):
        html = logged_in_client.get("/subnets/options?family=v6&level=subnet&key=5").get_data(as_text=True)
        assert "2001:db8:5000::" not in html
        _set(logged_in_client, "subnet", "5", 31, "2001:db8::123")
        assert _dhcp6(world)["subnet6"][0]["pd-pools"] == _base()["Dhcp6"]["subnet6"][0]["pd-pools"]

    def test_the_dns_servers_of_a_subnet_say_the_edit_page_owns_them(self, logged_in_client, world):
        world.fake.configs[(1, "dhcp6")]["Dhcp6"]["subnet6"][0]["option-data"] = [
            _opt(23, "dns-servers", "2001:db8::1")
        ]
        html = logged_in_client.get("/subnets/options?family=v6&level=subnet&key=5").get_data(as_text=True)
        assert "managed by Edit form" in html and "/subnets/edit6/5" in html

    def test_an_option_of_another_space_is_shown_and_has_no_delete(self, logged_in_client, world):
        world.fake.configs[(1, "dhcp6")]["Dhcp6"]["option-data"].append(
            {"code": 7, "data": "00", "space": "vendor-4491"}
        )
        html = logged_in_client.get("/subnets/options?family=v6").get_data(as_text=True)
        assert "vendor-4491" in html and "not edited here" in html

    def test_a_level_that_is_not_there_is_the_invalid_level_flash_and_keeps_the_family(self, logged_in_client, world):
        r = logged_in_client.get("/subnets/options?family=v6&level=bogus")
        assert r.status_code == 302 and "family=v6" in r.headers["Location"]
        assert "Invalid DHCP options level." in _flashes(logged_in_client)

    def test_family_is_ipv4_for_any_value_that_is_not_v6(self, logged_in_client, world):
        r = logged_in_client.get("/subnets/options?family=v4")
        assert r.status_code == 200 and world.reads == []
        r = logged_in_client.get("/subnets/options?family=garbage")
        assert r.status_code == 200 and world.reads == []


class TestIpv6Off:
    def test_every_ipv6_half_is_404_and_nothing_is_sent(self, logged_in_client, world):
        _ipv6_off()
        assert logged_in_client.get("/subnets/options?family=v6").status_code == 404
        assert _set(logged_in_client, "global", "", 24, "x.test").status_code == 404
        assert _remove(logged_in_client, "global", "", 24).status_code == 404
        assert _unchanged(world) and world.reads == [] and world.fake.calls == []


class TestCouldNotRead:
    @pytest.mark.parametrize(
        "answer, fragment",
        [
            ({"result": 1, "text": "forwarding socket is gone"}, "forwarding socket is gone"),
            ({"result": 0, "arguments": {}}, "no Dhcp6 section"),
            (RuntimeError("secret-driver-text"), "could not be read"),
        ],
    )
    def test_an_unreadable_kea_dhcp6_is_a_page_that_says_so_and_never_none(
        self, logged_in_client, world, answer, fragment
    ):
        world.answer = answer
        html = logged_in_client.get("/subnets/options?family=v6").get_data(as_text=True)
        assert "could not be read" in html and fragment in html
        assert "No options set" not in html and "Add option" not in html
        assert "secret-driver-text" not in html


class TestNoServerTakesTheChange:
    @pytest.fixture(autouse=True)
    def api_only(self, monkeypatch, world):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "api-only", "api_url": "http://x"}])

    def test_the_page_is_read_only_with_the_sentence(self, logged_in_client, world):
        html = logged_in_client.get("/subnets/options?family=v6").get_data(as_text=True)
        assert _NO_DHCP6_TARGET.split(":")[0] in html
        assert "example.com" in html  # it still reads
        assert "Add option" not in html and "Set option" not in html and "/subnets/options/remove" not in html

    def test_both_posts_flash_the_same_sentence_and_change_nothing(self, logged_in_client, world):
        r = _set(logged_in_client, "global", "", 24, "x.test")
        assert r.status_code == 302 and "family=v6" in r.headers["Location"]
        assert _flashes(logged_in_client) == [_NO_DHCP6_TARGET]
        r = _remove(logged_in_client, "global", "", 24)
        assert r.status_code == 302 and "family=v6" in r.headers["Location"]
        assert _flashes(logged_in_client)[-1] == _NO_DHCP6_TARGET
        assert _unchanged(world) and world.fake.calls == []


# ── writes ──────────────────────────────────────────────────────────────────

LEVELS = [
    ("global", "", None),
    ("shared-network", "campus", None),
    ("subnet", "5", None),
    ("subnet", "6", None),
    ("pool", f"5:{POOL}", None),
    ("class", "cpe", None),
]


def _container(d, level, key):
    from jen.services import kea_config_edit as E

    if level == "pool":
        sid, _, pool = key.partition(":")
        return E._container_for_level({"Dhcp6": d}, E._FAM6, "pool", (int(sid), pool))[0]
    k = int(key) if level == "subnet" else (key or None)
    return E._container_for_level({"Dhcp6": d}, E._FAM6, level, k)[0]


class TestSetAndRemove:
    @pytest.mark.parametrize("level, key, _x", LEVELS)
    def test_set_writes_the_entry_to_both_hosts_audits_it_and_keeps_the_family(
        self, logged_in_client, world, db, level, key, _x
    ):
        r = _set(logged_in_client, level, key, 31, "2001:DB8:0::123, 2001:db8::124")
        assert (
            r.status_code == 302 and "family=v6" in r.headers["Location"] and f"level={level}" in r.headers["Location"]
        )
        entry = {
            "name": "sntp-servers",
            "code": 31,
            "space": "dhcp6",
            "csv-format": True,
            "data": "2001:db8::123,2001:db8::124",
        }
        for sid in (1, 2):
            assert _container(_dhcp6(world, sid), level, key)["option-data"][-1] == entry
        assert _audits(db, "SET_OPTION6") == [("sntp-servers", f"level={level} key={key} code=31")]
        assert _audits(db, "SET_DHCP_OPTION") == []

    def test_the_rest_of_the_document_is_as_it_was(self, logged_in_client, world):
        _set(logged_in_client, "subnet", "5", 7, "4")
        for sid in (1, 2):
            expected = _base()
            expected["Dhcp6"]["subnet6"][0]["option-data"] = [_opt(7, "preference", "4")]
            assert world.fake.configs[(sid, "dhcp6")] == expected

    def test_a_second_set_replaces_and_the_row_is_on_the_page(self, logged_in_client, world):
        _set(logged_in_client, "global", "", 24, "a.test, b.test,")
        # FACTS A3: Kea holds a space after a comma and a trailing comma as written, so the page writes neither
        assert [o["data"] for o in _dhcp6(world)["option-data"]] == ["a.test,b.test"]
        html = logged_in_client.get("/subnets/options?family=v6").get_data(as_text=True)
        assert "a.test,b.test" in html

    def test_remove_takes_the_entry_off_both_hosts_and_audits_it(self, logged_in_client, world, db):
        r = _remove(logged_in_client, "global", "", 24)
        assert r.status_code == 302 and "family=v6" in r.headers["Location"]
        for sid in (1, 2):
            assert _dhcp6(world, sid)["option-data"] == []
        assert _audits(db, "REMOVE_OPTION6") == [("domain-search", "level=global key= code=24")]
        assert _audits(db, "REMOVE_DHCP_OPTION") == []

    def test_a_remove_of_what_is_not_set_flashes_and_audits_nothing(self, logged_in_client, world, db):
        _remove(logged_in_client, "subnet", "5", 31)
        assert any("not set at subnet" in f for f in _flashes(logged_in_client))
        assert _unchanged(world) and _audits(db, "REMOVE_OPTION6") == []

    def test_a_level_that_is_not_in_kea_flashes_notfound(self, logged_in_client, world, db):
        _set(logged_in_client, "shared-network", "ghost", 31, "2001:db8::1")
        assert any("not found in the live Kea config" in f for f in _flashes(logged_in_client))
        assert _unchanged(world) and _audits(db, "SET_OPTION6") == []

    def test_the_dns_servers_of_a_subnet_are_managed_in_both_directions(self, logged_in_client, world, db):
        _set(logged_in_client, "subnet", "5", 23, "2001:db8::1")
        assert any("managed by the Edit Subnet form" in f for f in _flashes(logged_in_client))
        _remove(logged_in_client, "subnet", "5", 23)
        assert _unchanged(world) and _audits(db, "SET_OPTION6") == [] and _audits(db, "REMOVE_OPTION6") == []
        _set(logged_in_client, "global", "", 23, "2001:db8::1")  # the other levels take it
        assert _dhcp6(world)["option-data"][-1]["code"] == 23

    @pytest.mark.parametrize(
        "code, data, fragment",
        [
            (23, "192.0.2.53", "IPv4"),
            (23, "fe80::1%eth0", "zone id"),
            (23, "not-an-address", "IPv6"),
            (7, "300", "between 0 and 255"),
            (7, "", "a value is required"),
            (32, "-1", "whole number"),
            (24, "bad_name!", "valid domain name"),
        ],
    )
    def test_a_bad_value_is_refused_before_kea_is_touched(self, logged_in_client, world, db, code, data, fragment):
        _set(logged_in_client, "global", "", code, data)
        assert any(fragment in f for f in _flashes(logged_in_client)), _flashes(logged_in_client)
        assert _unchanged(world) and world.fake.calls == [] and _audits(db, "SET_OPTION6") == []

    @pytest.mark.parametrize("code", ["", "abc", "0", "65536", "-3", "1.5", "99999999999999999999"])
    def test_a_bad_code_is_refused(self, logged_in_client, world, code):
        _set(logged_in_client, "global", "", code, "x")
        assert any("Invalid option code" in f for f in _flashes(logged_in_client))
        assert _unchanged(world)

    def test_a_code_that_is_not_in_the_catalog_needs_custom(self, logged_in_client, world):
        _set(logged_in_client, "global", "", 200, "0a1b")
        assert any("Unknown catalog option" in f for f in _flashes(logged_in_client))
        assert _unchanged(world)

    def test_a_custom_code_is_hex_without_csv_and_with_no_name(self, logged_in_client, world, db):
        # FACTS A4: Kea drops the name of a code it has no definition for, and pads an odd hex on the left; the page writes no name and refuses odd hex
        _set(logged_in_client, "global", "", 40000, "0A1B", custom="1", name="my-opt")
        assert _dhcp6(world)["option-data"][-1] == {
            "code": 40000,
            "space": "dhcp6",
            "csv-format": False,
            "data": "0a1b",
        }
        assert _audits(db, "SET_OPTION6") == [("code 40000", "level=global key= code=40000")]
        before = copy.deepcopy(_dhcp6(world))
        for code, data in ((201, "zz"), (202, "010"), (203, ""), (204, "0x")):
            _set(logged_in_client, "global", "", code, data, custom="1")
            assert _dhcp6(world) == before, (code, data)

    @pytest.mark.parametrize("code", sorted(V6_OPTIONS))
    def test_a_known_code_is_never_written_as_hex(self, logged_in_client, world, code):
        # FACTS A4 / A5-3: option 7 with hex 0102 is silently cut to one byte, the others are refused or held as a raw string
        _set(logged_in_client, "global", "", code, "0102", custom="1")
        assert any("choose it from the list" in f for f in _flashes(logged_in_client)), _flashes(logged_in_client)
        assert _unchanged(world) and world.fake.calls == []

    @pytest.mark.parametrize("code", sorted(V6_OPTIONS))
    @pytest.mark.parametrize("data", ["", "   "])
    def test_empty_data_is_refused_for_every_catalog_option(self, logged_in_client, world, code, data):
        # FACTS A3 / A5-1: Kea accepts an empty body for 21 to 24, 27 to 31 and 60 as an option with no content
        _set(logged_in_client, "global", "", code, data)
        assert any("required" in f or "must be" in f or "not " in f for f in _flashes(logged_in_client)), _flashes(
            logged_in_client
        )
        assert _unchanged(world)

    @pytest.mark.parametrize("code", [c for c, v in sorted(V6_OPTIONS.items()) if v["type"].endswith("-list")])
    def test_a_list_of_nothing_is_refused_for_every_list_option(self, logged_in_client, world, code):
        # FACTS A3: a list that is only commas is a list of nothing, held by Kea as an empty option
        _set(logged_in_client, "global", "", code, " , ")
        assert _flashes(logged_in_client)
        assert _unchanged(world)

    def test_the_pool_is_found_by_its_range_in_either_spelling(self, logged_in_client, world):
        # FACTS A2: config-get holds a range as a prefix; the FILE keeps the operator's spelling. The page's key is the daemon's, the write is to the file.
        file_cfg = _dhcp6(
            world
        )  # host 1's file is also what kea6_command answers: give hosts and daemon different spellings
        daemon = copy.deepcopy(world.fake.configs[(1, "dhcp6")])
        daemon["Dhcp6"]["subnet6"][0]["pools"] = [{"pool": "2001:db8:5::100/120"}]
        world.answer = {"result": 0, "arguments": {"Dhcp6": daemon["Dhcp6"]}}
        assert file_cfg["subnet6"][0]["pools"][0]["pool"] == POOL
        html = logged_in_client.get("/subnets/options?family=v6&level=subnet&key=5").get_data(as_text=True)
        assert "2001:db8:5::100/120" in html
        r = _set(logged_in_client, "pool", "5:2001:db8:5::100/120", 7, "3")
        assert r.status_code == 302
        for sid in (1, 2):
            assert _dhcp6(world, sid)["subnet6"][0]["pools"][0]["option-data"][0]["data"] == "3"
            assert _dhcp6(world, sid)["subnet6"][0]["pools"][0]["pool"] == POOL  # the file's spelling is kept

    def test_a_failing_second_host_puts_the_first_back_and_audits_nothing(self, logged_in_client, world, db):
        world.fail_apply = {2}
        _set(logged_in_client, "global", "", 24, "x.test")
        assert _unchanged(world) and _audits(db, "SET_OPTION6") == []


# ── access ──────────────────────────────────────────────────────────────────


def _scoped(client, db, allowed=(), own6=None, role="admin", name="o6"):
    from tests.conftest import restricted_client

    c, uid = restricted_client(client, db, list(allowed), role=role, username=name)
    if own6 is not None:
        with db.cursor() as cur:
            cur.execute("UPDATE users SET subnet6_access=%s WHERE id=%s", (json.dumps(own6), uid))
        db.commit()
        with c.session_transaction() as sess:
            sess["_user_cache"] = {**sess["_user_cache"], "subnet6_access": own6}
    return c


class TestAccess:
    def test_a_scoped_admin_sets_an_option_on_a_subnet_it_sees_and_finds_it_on_the_page(self, client, db, world):
        c = _scoped(client, db, allowed=[1])  # IPv4 subnet 1 is paired with IPv6 subnet 5
        assert _set(c, "subnet", "5", 7, "9").status_code == 302
        assert _dhcp6(world)["subnet6"][0]["option-data"] == [_opt(7, "preference", "9")]
        html = c.get("/subnets/options?family=v6&level=subnet&key=5").get_data(as_text=True)
        assert "preference" in html and ">9<" in html.replace(" ", "").replace("\n", "")
        pool = c.post("/subnets/options/set", data=_form("pool", f"5:{POOL}", code="7", data="1"))
        assert pool.status_code == 302
        assert _dhcp6(world)["subnet6"][0]["pools"][0]["option-data"][0]["data"] == "1"

    def test_the_picker_lists_only_the_subnets_it_sees_and_no_global_or_network(self, client, db, world):
        c = _scoped(client, db, allowed=[1])
        html = c.get("/subnets/options?family=v6&level=subnet&key=5").get_data(as_text=True)
        assert "V6-FIVE" in html and "2001:db8:5::/64" in html
        for hidden in ("V6-SIX", "V6-SEVEN", "2001:db8:6::", "2001:db8:7::", "key=campus", "key=lab"):
            assert hidden not in html
        assert "level=global" not in html and "level=shared-network" not in html

    def test_an_own_id_is_enough(self, client, db, world):
        c = _scoped(client, db, own6=[6])
        assert _set(c, "subnet", "6", 7, "2").status_code == 302
        assert _container(_dhcp6(world), "subnet", "6")["option-data"][0]["data"] == "2"
        assert _set(c, "subnet", "5", 7, "2").status_code == 404

    def test_a_subnet_it_does_not_see_is_404_everywhere_and_nothing_is_read_or_written(self, client, db, world):
        c = _scoped(client, db, allowed=[1])
        for sid in ("6", "7", "999"):
            assert c.get(f"/subnets/options?family=v6&level=subnet&key={sid}").status_code == 404
            assert _set(c, "subnet", sid, 7, "2").status_code == 404
            assert _remove(c, "subnet", sid, 7).status_code == 404
        assert c.get("/subnets/options?family=v6&level=pool&key=7:2001:db8:7::1-2001:db8:7::2").status_code == 404
        assert _set(c, "pool", "7:2001:db8:7::1-2001:db8:7::2", 7, "2").status_code == 404
        assert _unchanged(world) and world.reads == []

    def test_global_network_and_class_levels_need_every_subnet(self, client, db, world):
        c = _scoped(client, db, allowed=[1])
        for level, key in (("global", ""), ("shared-network", "campus"), ("class", "cpe")):
            r = _set(c, level, key, 24, "x.test")
            assert r.status_code == 302 and r.headers["Location"].endswith("/subnets")
            assert any("need access to all subnets" in f for f in _flashes(c))
            r = _remove(c, level, key, 24)
            assert r.status_code == 302 and r.headers["Location"].endswith("/subnets")
            assert c.get(f"/subnets/options?family=v6&level={level}&key={key}").status_code == 302
        assert _unchanged(world)

    def test_a_scoped_admin_with_neither_sees_an_empty_picker_and_is_refused_everywhere(self, client, db, world):
        c = _scoped(client, db)
        html = c.get("/subnets/options?family=v6&level=subnet&key=5")
        assert html.status_code == 404
        assert _set(c, "subnet", "5", 7, "2").status_code == 404
        assert _unchanged(world)

    def test_a_viewer_is_turned_away_from_the_page_and_both_posts(self, client, db, world):
        c = _scoped(client, db, allowed=[1], role="viewer", name="o6viewer")
        assert c.get("/subnets/options?family=v6").status_code == 302
        assert _set(c, "subnet", "5", 7, "2").status_code == 302
        assert _remove(c, "subnet", "5", 7).status_code == 302
        assert _unchanged(world) and world.reads == []

    def test_the_superadmin_sees_every_subnet_and_the_global_link(self, logged_in_client, world):
        html = logged_in_client.get("/subnets/options?family=v6").get_data(as_text=True)
        assert "level=global" in html and "level=shared-network" in html and "V6-SIX" in html


class TestTheSubnetsPageLinksToIt:
    def test_each_ipv6_card_the_caller_sees_has_an_options_link_and_a_hidden_one_has_none(
        self, client, db, world, monkeypatch
    ):
        monkeypatch.setattr(
            "jen.services.kea6.count_reservations6_by_subnet", lambda ids=None: {i: {} for i in ids or []}
        )
        c = _scoped(client, db, allowed=[1])
        page = c.get("/subnets").get_data(as_text=True)
        links = [html_lib.unescape(h) for h in re.findall(r'href="([^"]*/subnets/options[^"]*)"', page)]
        assert any("key=5" in h and "family=v6" in h for h in links), links
        assert not any("key=6" in h or "key=7" in h for h in links), links

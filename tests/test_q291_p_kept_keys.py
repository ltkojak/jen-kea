"""Q291 lane P (rows A5-1, A5-2, A5-3; rule E16, CFG-020): Jen changes what it was asked to change and keeps every other key of every object it
rewrites.

  TestEveryEditKeepsEveryNote   every function that edits a Kea configuration, over a configuration in which every object carries keys no form has
  TestThePoolsOfASubnet         A5-1: which posted range is which pool, both families
  TestADelegatedPrefixPool      a row of the IPv6 page whose prefix or length was edited is still that pool
  TestAnOptionEntry             A5-3: always-send, never-send and the rest, at every level
  TestAClassAReservationADomain the class form, the reservation forms, D2's domains and keys, the control socket
  TestTheEditSubnetPage         A5-2: what the page posts, and the post of a page drawn before the update; what a pool holds beside its range
  TestTwoServers                E22: a save writes the fields that were changed, to every server
  TestTheOptionsPageShowsTheFlags, TestTheReservationsOfKeasTable   what a page cannot set and says; the order of the reservations list
"""

import copy
import html
import inspect
import json
import re

import pytest

from jen.services import dhcp_options as opts
from jen.services import kea_classes, kea_ddns, pd_pools6
from jen.services import kea_config_edit as edit
from jen.services.kea_authoring import build_control_socket
from jen.services.kea_store import host6_writes, host_writes


def _entry(code, data, note, **more):
    return {"code": code, "data": data, "csv-format": True, "always-send": True, "user-context": {"note": note}, **more}


def rich(family):
    """A configuration whose every object carries a note of its own (`user-context`) and keys no page of Jen has a field for."""
    v6 = family == "v6"
    subnet_key, dns = ("subnet6", 23) if v6 else ("subnet4", 6)
    a = (lambda net, n: f"2001:db8:{net}::{n}") if v6 else (lambda net, n: f"10.0.{net}.{int(str(n), 16) if v6 else n}")

    def subnet(net):
        s = {
            "id": net,
            "subnet": f"2001:db8:{net}::/64" if v6 else f"10.0.{net}.0/24",
            "valid-lifetime": 4000,
            "relay": {"ip-addresses": [a(net, 1)]},
            "client-classes": ["a"],
            "user-context": {"note": f"subnet {net}"},
            "pools": [
                {
                    "pool": f"{a(net, 10)} - {a(net, 20)}",
                    "pool-id": 7,
                    "client-classes": ["a"],
                    "evaluate-additional-classes": ["b"],
                    "option-data": [_entry(dns, a(net, 5), f"pool 1 dns {net}"), _entry(99, "AB", f"pool 1 raw {net}")],
                    "user-context": {"note": f"pool 1 of {net}"},
                },
                {"pool": f"{a(net, 30)} - {a(net, 40)}", "pool-id": 8, "user-context": {"note": f"pool 2 of {net}"}},
            ],
            "option-data": [_entry(dns, a(net, 6), f"subnet dns {net}")]
            + ([] if v6 else [_entry(3, a(net, 1), f"subnet routers {net}")]),
            "reservations": [
                {
                    "duid" if v6 else "hw-address": "01:02:03:04:05:06",
                    "hostname": "h",
                    **({"ip-addresses": [a(net, 77)]} if v6 else {"ip-address": a(net, 77)}),
                    "client-classes": ["a"],
                    "option-data": [_entry(dns, a(net, 8), f"reservation dns {net}")],
                    "user-context": {"note": f"reservation {net}"},
                }
            ],
        }
        if v6:
            s["pd-pools"] = [
                {
                    "prefix": f"2001:db8:{net}000::",
                    "prefix-len": 40,
                    "delegated-len": 56,
                    "pool-id": 9,
                    "client-classes": ["a"],
                    "option-data": [_entry(23, a(net, 9), f"pd dns {net}")],
                    "user-context": {"note": f"pd pool {net}"},
                }
            ]
        return s

    section = {
        subnet_key: [subnet(1), subnet(2)],
        "shared-networks": [
            {
                "name": "net",
                subnet_key: [subnet(3)],
                "option-data": [_entry(dns, a(3, 3), "network dns")],
                "user-context": {"note": "network"},
            },
            {"name": "empty", subnet_key: [], "user-context": {"note": "the empty network"}},
        ],
        "client-classes": [
            {
                "name": n,
                "test": "member('KNOWN')",
                "option-data": [_entry(dns, a(1, 2), f"class {n} dns")],
                "user-context": {"note": f"class {n}", "comment": "mine"},
            }
            for n in ("a", "b", "unused")
        ],
        "option-data": [_entry(dns, a(1, 3), "global dns")],
        "option-def": [{"name": "x", "code": 200, "type": "string", "user-context": {"note": "definition"}}],
        "hooks-libraries": [{"library": "/x/libdhcp_ha.so", "parameters": {"note": "hook"}}],
        "loggers": [
            {
                "name": "kea-dhcp6" if v6 else "kea-dhcp4",
                "severity": "INFO",
                "output-options": [{"output": "stdout"}],
                "user-context": {"note": "logger"},
            }
        ],
        "dhcp-ddns": {"enable-updates": False, "max-queue-size": 99, "user-context": {"note": "ddns"}},
        "control-sockets": [
            {"socket-type": "unix", "socket-name": "/x", "user-context": {"note": "unix socket"}},
            {
                "socket-type": "http",
                "socket-address": "10.0.0.1",
                "socket-port": 8000,
                "http-headers": [{"name": "X", "value": "1", "user-context": {"note": "header"}}],
                "authentication": {
                    "type": "basic",
                    "realm": "site",
                    "directory": "/etc/kea",
                    "clients": [{"user": "sync", "password-file": "p", "user-context": {"note": "a second API user"}}],
                    "user-context": {"note": "authentication"},
                },
                "user-context": {"note": "http socket"},
            },
        ],
        "user-context": {"note": "top"},
    }
    return {"Dhcp6" if v6 else "Dhcp4": section}


def d2():
    return {
        "DhcpDdns": {
            "tsig-keys": [
                {
                    "name": "k",
                    "algorithm": "HMAC-SHA256",
                    "digest-bits": 128,
                    "secret": "x",
                    "user-context": {"note": "key"},
                }
            ],
            "forward-ddns": {
                "ddns-domains": [
                    {
                        "name": "example.com.",
                        "key-name": "k",
                        "dns-servers": [
                            {"ip-address": "10.0.0.1", "key-name": "k", "user-context": {"note": "server 1"}},
                            {"ip-address": "10.0.0.2", "port": 5353, "user-context": {"note": "server 2"}},
                        ],
                        "user-context": {"note": "domain"},
                    }
                ]
            },
        }
    }


def notes(node):
    """Every object that carries a note, by its note, without what it holds in lists of its own (each of those has its own note)."""
    out = {}
    if isinstance(node, dict):
        if isinstance(node.get("note"), str):
            out[node["note"]] = True
        for v in node.values():
            out.update(notes(v))
    elif isinstance(node, list):
        for v in node:
            out.update(notes(v))
    return out


P4, P6 = "10.0.1.10-10.0.1.20", "2001:db8:1::10-2001:db8:1::20"
X4, X6 = ["10.0.1.30-10.0.1.40"], ["2001:db8:1::30-2001:db8:1::40"]
PD = {"prefix": "2001:db8:1000::", "prefix-len": 40, "delegated-len": 56}
HEX = "010203040506"
SOCKET = build_control_socket("http", "10.0.0.9", 8001, "jen", "pw")
BLOCK4, BLOCK6 = {"id": 9, "subnet": "10.0.9.0/24"}, {"id": 9, "subnet": "2001:db8:9::/64"}


def _class(cfg, key, name="a"):
    held = next(c for c in cfg[key]["client-classes"] if c["name"] == name)
    return kea_classes.merge_class_fields(
        held, name, "member('ALL')", user_context={"jen": {"v": 1}}, family="v6" if key == "Dhcp6" else "v4"
    )


def _reservation(cfg, key):
    return cfg[key]["subnet4" if key == "Dhcp4" else "subnet6"][0]["reservations"][0]


# every editing function: (configuration, the edit, the notes that go because the object that carries them is what was removed)
EDITS = {
    "patch_subnet4": ("v4", lambda c: edit.patch_subnet4(c, 1, P4, X4, "5000", "60", "90", "10.0.1.254", "9.9.9.9")),
    "patch_subnet4 first pool": ("v4", lambda c: edit.patch_subnet4(c, 1, "10.0.1.11-10.0.1.20", X4, *[""] * 5)),
    "patch_subnet6": ("v6", lambda c: edit.patch_subnet6(c, 1, P6, X6, "60", "5000", "60", "90", "2001:db8::9")),
    "patch_subnet6 first pool": (
        "v6",
        lambda c: edit.patch_subnet6(c, 1, "2001:db8:1::11-2001:db8:1::20", X6, *[""] * 5),
    ),
    "add_subnet4": ("v4", lambda c: edit.add_subnet4(c, BLOCK4, "net")),
    "add_subnet6": ("v6", lambda c: edit.add_subnet6(c, BLOCK6, "net")),
    "add_hook_library": ("v4", lambda c: edit.add_hook_library(c, "libdhcp_lease_cmds.so")),
    "delete_subnet4": ("v4", lambda c: edit.delete_subnet4(c, 2), " 2$|of 2$"),
    "delete_subnet6": ("v6", lambda c: edit.delete_subnet6(c, 2), " 2$|of 2$"),
    "create_shared_network4": ("v4", lambda c: edit.create_shared_network4(c, "new", "eth1")),
    "create_shared_network6": ("v6", lambda c: edit.create_shared_network6(c, "new", "eth1")),
    "delete_shared_network4": ("v4", lambda c: edit.delete_shared_network4(c, "empty"), "empty"),
    "delete_shared_network6": ("v6", lambda c: edit.delete_shared_network6(c, "empty"), "empty"),
    "move_subnet4": ("v4", lambda c: edit.move_subnet4(c, 1, "net")),
    "move_subnet6": ("v6", lambda c: edit.move_subnet6(c, 1, "net")),
    "set_pd_pools6": ("v6", lambda c: edit.set_pd_pools6(c, 1, [{**PD, "delegated-len": 60}], [PD])),
    "set_option4": ("v4", lambda c: edit.set_option4(c, "global", None, 6, "domain-name-servers", "9.9.9.9")),
    "set_option6": ("v6", lambda c: edit.set_option6(c, "global", None, 23, "dns-servers", "2001:db8::9")),
    "remove_option4": ("v4", lambda c: edit.remove_option4(c, "global", None, 6), "global dns"),
    "remove_option6": ("v6", lambda c: edit.remove_option6(c, "global", None, 23), "global dns"),
    "upsert_class4": ("v4", lambda c: edit.upsert_class4(c, _class(c, "Dhcp4"))),
    "upsert_class6": ("v6", lambda c: edit.upsert_class6(c, _class(c, "Dhcp6"))),
    "delete_class4": ("v4", lambda c: edit.delete_class4(c, "unused"), "class unused"),
    "delete_class6": ("v6", lambda c: edit.delete_class6(c, "unused"), "class unused"),
    "reorder_class4": ("v4", lambda c: edit.reorder_class4(c, "a", "down")),
    "reorder_class6": ("v6", lambda c: edit.reorder_class6(c, "a", "down")),
    "attach_class4": ("v4", lambda c: edit.attach_class4(c, "b", "pool", (1, "10.0.1.10 - 10.0.1.20"))),
    "attach_class6": ("v6", lambda c: edit.attach_class6(c, "b", "pool", (1, P6))),
    "attach_class_pd_pool6": ("v6", lambda c: edit.attach_class_pd_pool6(c, "b", 1, ("2001:db8:1000::", 40, 56))),
    "set_ddns4": ("v4", lambda c: edit.set_ddns4(c, {"enable-updates": True, "ddns-send-updates": True})),
    "set_ddns6": ("v6", lambda c: edit.set_ddns6(c, {"enable-updates": True, "ddns-send-updates": True})),
    "set_control_socket": ("v4", lambda c: edit.set_control_socket(c, "dhcp4", SOCKET)),
    "restore_control_sockets": (
        "v4",
        lambda c: edit.restore_control_sockets(edit.set_control_socket(c, "dhcp4", SOCKET)[0], "dhcp4", _sockets(c)),
    ),
    "remove_control_socket": (
        "v4",
        lambda c: edit.remove_control_socket(c, "dhcp4"),
        "http socket|header|authentication|a second API user",
    ),
    "set_investigation_logging": ("v4", lambda c: edit.set_investigation_logging(c, "2030-01-01T00:00:00+00:00")),
    "clear_investigation_logging": (
        "v4",
        lambda c: edit.clear_investigation_logging(edit.set_investigation_logging(c, "2030-01-01T00:00:00+00:00")[0]),
    ),
    "set_logger_output": ("v4", lambda c: edit.set_logger_output(c, "file", "/x.log", 1, 1)),
    "restore_logger_output": (
        "v4",
        lambda c: edit.restore_logger_output(
            edit.set_logger_output(c, "file", "/x.log", 1, 1)[0], edit.logger_output_snapshot(c)
        ),
    ),
    "add_reservations4": (
        "v4",
        lambda c: edit.add_reservations4(c, [(1, {"hw-address": "0a:00:00:00:00:01", "ip-address": "10.0.1.78"})]),
    ),
    "add_reservations6": (
        "v6",
        lambda c: edit.add_reservations6(c, [(1, {"duid": "0a:00", "ip-addresses": ["2001:db8:1::78"]})]),
    ),
    "replace_reservation4": (
        "v4",
        lambda c: edit.replace_reservation4(
            c, 1, "hw-address", HEX, host_writes.edited(_reservation(c, "Dhcp4"), "new", "9.9.9.9")
        ),
    ),
    "replace_reservation6": (
        "v6",
        lambda c: edit.replace_reservation6(
            c, 1, "duid", HEX, host6_writes.edited6(_reservation(c, "Dhcp6"), "new", ["2001:db8:1::79"], [])
        ),
    ),
    "delete_reservations4": ("v4", lambda c: edit.delete_reservations4(c, [(1, "hw-address", HEX)]), "reservation.* 1"),
    "delete_reservations6": ("v6", lambda c: edit.delete_reservations6(c, [(1, "duid", HEX)]), "reservation.* 1"),
    "add_ddns_domain": (
        "d2",
        lambda c: kea_ddns.add_ddns_domain(
            c, "forward", "example.com.", None, [("10.0.0.3", 53), ("10.0.0.2", 5353), ("10.0.0.1", 53)]
        ),
    ),
    "remove_ddns_domain": (
        "d2",
        lambda c: kea_ddns.remove_ddns_domain(c, "forward", "example.com."),
        "domain|server",
    ),
    "set_tsig_key": ("d2", lambda c: kea_ddns.set_tsig_key(c, "k", "hmac-sha256", "y")),
    "remove_tsig_key": (
        "d2",
        lambda c: kea_ddns.remove_tsig_key(kea_ddns.remove_ddns_domain(c, "forward", "example.com.")[0], "k"),
        "key|domain|server",
    ),
}


def _sockets(cfg):
    return edit.control_sockets(cfg, "dhcp4")


class TestEveryEditKeepsEveryNote:
    @pytest.mark.parametrize("name", EDITS)
    def test_an_edit_loses_no_note_but_of_what_it_removes(self, name):
        family, change, *gone = EDITS[name]
        before = d2() if family == "d2" else rich(family)
        kept = copy.deepcopy(before)
        after, code = change(before)
        assert code in ("ok", True), code
        assert before == kept, "the caller's configuration was changed"
        lost = set(notes(before)) - set(notes(after))
        allowed = {n for n in lost if gone and re.search(gone[0], n)}
        assert lost == allowed
        assert not gone or lost, "the edit was to remove something"

    def test_every_function_that_edits_a_configuration_is_in_the_table(self):
        """A new one is added here in the commit that adds it: the table is the proof of CFG-020."""
        words = "patch_|add_|set_|delete_|remove_|create_|move_|upsert_|reorder_|attach_|clear_|replace_|restore_"
        found = set()
        for module in (edit, kea_ddns):
            for name, fn in inspect.getmembers(module, inspect.isfunction):
                first = next(iter(inspect.signature(fn).parameters), "")
                if fn.__module__ == module.__name__ and re.match(words, name) and first == "cfg":
                    found.add(name)
        found.discard("restore_problem")
        assert found == {name.split(" ")[0] for name in EDITS}


def _pools(family="v4"):
    return copy.deepcopy(
        rich(family)["Dhcp6" if family == "v6" else "Dhcp4"]["subnet6" if family == "v6" else "subnet4"][0]
    )


def _ranges(s):
    return [p["pool"] for p in s["pools"]]


class TestThePoolsOfASubnet:
    """A5-1: until 7.4.3 every save of the page made the list again from the ranges alone."""

    @pytest.mark.parametrize("spelling", ["10.0.1.10 - 10.0.1.20", "10.0.1.10-10.0.1.20", " 10.0.1.10-  10.0.1.20 "])
    def test_the_ranges_the_subnet_has_are_no_change_in_any_spelling(self, spelling):
        s = _pools()
        assert edit._set_pools(s, spelling, X4) is False
        assert s == _pools()

    def test_kea_answers_a_range_that_is_a_prefix_as_the_prefix(self):
        for file, daemon in (
            ("10.0.1.128 - 10.0.1.255", "10.0.1.128/25"),
            ("2001:db8:1::1000-2001:db8:1::1fff", "2001:DB8:1:0::1000/116"),
        ):
            s = {"pools": [{"pool": file, "pool-id": 3}]}
            assert edit._set_pools(s, daemon, []) is False
            assert s == {"pools": [{"pool": file, "pool-id": 3}]}

    @pytest.mark.parametrize("family", ["v4", "v6"])
    def test_an_edited_first_pool_keeps_the_rest_of_it(self, family):
        s, extra = _pools(family), X6 if family == "v6" else X4
        new = "2001:db8:1::12-2001:db8:1::20" if family == "v6" else "10.0.1.12-10.0.1.20"
        assert edit._set_pools(s, new, extra) is True
        was = _pools(family)["pools"]
        assert s["pools"] == [{**was[0], "pool": new}, was[1]]

    def test_the_first_field_is_the_pool_that_is_not_posted_wherever_this_server_has_it(self):
        s = _pools()
        s["pools"].reverse()
        was = copy.deepcopy(s["pools"])
        assert edit._set_pools(s, "10.0.1.12-10.0.1.20", X4) is True
        assert s["pools"] == [was[0], {**was[1], "pool": "10.0.1.12-10.0.1.20"}]

    def test_another_range_in_the_place_of_the_second_pool_is_that_pool(self):
        s, was = _pools(), _pools()["pools"]
        edit._set_pools(s, P4, ["10.0.1.30-10.0.1.50"])
        assert s["pools"] == [was[0], {**was[1], "pool": "10.0.1.30-10.0.1.50"}]

    def test_a_new_range_that_does_not_stand_in_the_place_of_the_missing_pool_is_a_pool_of_its_own(self):
        """The first pool is not posted and a new range comes after the second: one was removed and one was added."""
        s, was = _pools(), _pools()["pools"]
        edit._set_pools(s, X4[0], ["10.0.1.60-10.0.1.70"])
        assert s["pools"] == [was[1], {"pool": "10.0.1.60-10.0.1.70"}]

    def test_an_added_pool_is_bare_and_leaves_the_others(self):
        s, was = _pools(), _pools()["pools"]
        assert edit._set_pools(s, P4, [*X4, "10.0.1.60-10.0.1.70"]) is True
        assert s["pools"] == [*was, {"pool": "10.0.1.60-10.0.1.70"}]

    def test_a_pool_that_is_not_posted_is_removed_and_the_other_is_whole(self):
        s, was = _pools(), _pools()["pools"]
        assert edit._set_pools(s, P4, []) is True
        assert s["pools"] == [was[0]]

    def test_two_new_ranges_take_the_keys_of_no_pool(self):
        s = _pools()
        edit._set_pools(s, "10.0.1.60-10.0.1.70", ["10.0.1.80-10.0.1.90"])
        assert s["pools"] == [{"pool": "10.0.1.60-10.0.1.70"}, {"pool": "10.0.1.80-10.0.1.90"}]

    def test_two_new_ranges_and_one_pool_gone_take_the_keys_of_no_pool(self):
        s, was = _pools(), _pools()["pools"]
        edit._set_pools(s, "10.0.1.60-10.0.1.70", ["10.0.1.80-10.0.1.90", *X4])
        assert s["pools"] == [{"pool": "10.0.1.60-10.0.1.70"}, {"pool": "10.0.1.80-10.0.1.90"}, was[1]]

    def test_a_subnet_with_no_pools_gets_the_ones_posted_in_their_order(self):
        for s in ({}, {"pools": []}, {"pools": None}):
            assert edit._set_pools(s, "a", ["b", "c"]) is True
            assert _ranges(s) == ["a", "b", "c"]


class TestADelegatedPrefixPool:
    def test_an_edited_row_keeps_the_rest_of_its_pool(self):
        for changed in ({"delegated-len": 60}, {"prefix": "2001:db8:1100::"}, {"prefix-len": 44}):
            cfg = rich("v6")
            was = copy.deepcopy(cfg["Dhcp6"]["subnet6"][0]["pd-pools"][0])
            after, code = edit.set_pd_pools6(cfg, 1, [{**PD, **changed}], [PD])
            assert code == "ok"
            assert after["Dhcp6"]["subnet6"][0]["pd-pools"] == [{**was, **changed}]

    def test_an_added_row_takes_nothing_and_a_row_whose_old_pool_is_posted_too_takes_nothing(self):
        new = {**PD, "prefix": "2001:db8:1100::"}
        for posted, opened in (([PD, new], [PD, None]), ([new, PD], [PD, None])):
            after, _ = edit.set_pd_pools6(rich("v6"), 1, posted, opened)
            pools = after["Dhcp6"]["subnet6"][0]["pd-pools"]
            assert pools[posted.index(new)] == new
            assert pools[posted.index(PD)]["user-context"] == {"note": "pd pool 1"}

    def test_a_removed_row_and_an_added_one_are_told_apart_by_their_place(self):
        class Form(dict):
            def getlist(self, name):
                return self.get(name, [])

        form = Form(pd_prefix=["", "2001:db8:1100::"], pd_prefix_len=["", "40"], pd_delegated_len=["", "56"])
        rows = pd_pools6.rows_from_form(form)
        assert len(rows) == 1
        assert pd_pools6.opened_as(form, [PD]) == [None]
        assert pd_pools6.opened_as(form, [None, PD]) == [PD]
        pools, _ = pd_pools6.validate(rows)
        after, _ = edit.set_pd_pools6(rich("v6"), 1, pools, pd_pools6.opened_as(form, [PD]))
        assert after["Dhcp6"]["subnet6"][0]["pd-pools"] == [{**PD, "prefix": "2001:db8:1100::"}]


LEVELS = [
    ("global", None),
    ("shared-network", "net"),
    ("subnet", 1),
    ("pool", (1, "10.0.1.10 - 10.0.1.20")),
    ("class", "a"),
]


class TestAnOptionEntry:
    """A5-3: `set_option4` replaced the whole entry, so an edit of the value dropped `always-send` and `never-send`, with success."""

    @pytest.mark.parametrize("family", ["v4", "v6"])
    @pytest.mark.parametrize("level,key", LEVELS)
    @pytest.mark.parametrize("flag", ["always-send", "never-send"])
    def test_a_new_value_keeps_every_other_key(self, family, level, key, flag):
        v6 = family == "v6"
        code, name = (31, "sntp-servers") if v6 else (42, "ntp-servers")
        if v6 and level == "pool":
            key = (1, P6)
        cfg = rich(family)
        fam = edit._FAM6 if v6 else edit._FAM4
        held = {"code": code, "data": "10.0.0.1", "csv-format": True, flag: True, "user-context": {"comment": "mine"}}
        edit._container_for_level(cfg, fam, level, key)[0]["option-data"].append(held)
        new = "2001:db8::9" if v6 else "10.0.0.9"
        after, ok = (edit.set_option6 if v6 else edit.set_option4)(cfg, level, key, code, name, new)
        assert ok == "ok"
        entry = edit._container_for_level(after, fam, level, key)[0]["option-data"][-1]
        assert entry == {**held, "name": name, "space": "dhcp6" if v6 else "dhcp4", "data": new}

    def test_what_the_page_writes_is_not_mixed_with_what_was_there(self):
        """150 is written as bytes with no name (LM): the name the entry had does not stay beside them, and bytes that become text say so."""
        cfg = {"Dhcp4": {"option-data": [{"code": 150, "name": "old", "data": "x", "always-send": True}]}}
        after, _ = edit.set_option4(cfg, "global", None, 150, "tftp-servers", "10.0.0.1")
        assert after["Dhcp4"]["option-data"] == [
            {"code": 150, "space": "dhcp4", "csv-format": False, "data": "0A000001", "always-send": True}
        ]
        cfg = {"Dhcp4": {"option-data": [{"code": 6, "csv-format": False, "data": "0A000001", "never-send": True}]}}
        after, _ = edit.set_option4(cfg, "global", None, 6, "domain-name-servers", "10.0.0.2")
        assert after["Dhcp4"]["option-data"][0]["csv-format"] is True

    def test_the_fields_of_edit_subnet_keep_the_flags_and_a_text_value_over_bytes_is_text(self):
        cfg = rich("v4")
        s = cfg["Dhcp4"]["subnet4"][0]
        s["option-data"] = [{"code": 6, "csv-format": False, "data": "0A000001", "never-send": True}]
        after, changed = edit.patch_subnet4(cfg, 1, "", [], "", "", "", "", "10.0.0.2")
        assert changed
        assert after["Dhcp4"]["subnet4"][0]["option-data"] == [
            {"code": 6, "csv-format": True, "data": "10.0.0.2", "never-send": True}
        ]
        _same, changed = edit.patch_subnet4(cfg, 1, "", [], "", "", "", "", "0A000001")
        assert not changed

    def test_a_reservations_dns_field_keeps_what_the_entry_carries_and_its_place(self):
        dns = {
            "code": 6,
            "name": "domain-name-servers",
            "data": "10.0.0.1",
            "never-send": True,
            "user-context": {"a": 1},
        }
        rest = {"code": 42, "data": "10.0.0.7", "always-send": True}
        assert opts.with_dns([dns, rest], "10.0.0.1") == [dns, rest]
        assert opts.with_dns([dns, rest], "10.0.0.2") == [{**dns, "data": "10.0.0.2"}, rest]
        assert opts.with_dns([dns, rest], "") == [rest]
        assert opts.with_dns([rest], "10.0.0.2") == [rest, {"name": "domain-name-servers", "data": "10.0.0.2"}]
        assert opts.with_dns(None, "") == []
        bare = {"code": 6, "never-send": True}
        assert opts.with_dns([bare], "") == [bare]
        assert opts.with_dns([bare], "10.0.0.2") == [{**bare, "data": "10.0.0.2"}]


#: (A5-4) what a reservation may hold for option 6, and what the edit form draws of it: Kea's table keeps no text for bytes
DNS_HELD = {
    "bytes": ([{"code": 6, "space": "dhcp4", "csv-format": False, "data": "0A090001"}], ""),
    "always-send": ([{"code": 6, "csv-format": True, "data": "10.9.0.1", "always-send": True}], "10.9.0.1"),
    "never-send": (
        [{"code": 6, "csv-format": True, "data": "10.9.0.1", "never-send": True, "user-context": {"a": 1}}],
        "10.9.0.1",
    ),
    "never-send alone": ([{"code": 6, "never-send": True}], ""),
    "spelled another way": ([{"code": 6, "data": "10.9.0.1,10.9.0.2"}], "10.9.0.1, 10.9.0.2"),
    "two entries": ([{"code": 6, "data": "10.9.0.1"}, {"code": 6, "data": "10.9.0.2"}], "10.9.0.1"),
    "before another option": ([{"code": 6, "data": "10.9.0.1"}, {"code": 42, "data": "10.9.0.7"}], "10.9.0.1"),
}


class TestA5_4AReservationInAHostsDatabase:
    """`_edit_in_database`: what is sent as `reservation-update`, with `reservation-get`'s answer and the text the form drew given."""

    def sent(self, monkeypatch, options, typed, drawn):
        from jen.routes import reservations

        read = {"host-id": 3, "hw-address": "02:00:00:00:00:04", "ip-address": "10.77.0.34", "hostname": "h4"}
        got = []
        monkeypatch.setattr(reservations, "_read_in_database", lambda *a: (True, {**read, "option-data": options}))
        monkeypatch.setattr(
            "jen.services.kea_store.host_writes.kea_update", lambda res: got.append(res) or {"result": 0}
        )
        host = {"ip": "10.77.0.34", "subnet_id": 1, "hostname": "h4"}
        args = (host, "k", "hw-address", "02:00:00:00:00:04", "new4", typed, drawn)
        assert reservations._edit_in_database(*args) is None
        assert got[0]["hostname"] == "new4"
        return got[0].get("option-data")

    @pytest.mark.parametrize("held", DNS_HELD)
    def test_A5_4_a_new_hostname_alone_sends_the_options_back_as_kea_answered_them(self, app, monkeypatch, held):
        options, drawn = DNS_HELD[held]
        with app.test_request_context():
            assert self.sent(monkeypatch, copy.deepcopy(options), drawn, drawn) == options

    def test_A5_4_a_typed_value_replaces_the_bytes_and_an_emptied_field_removes_the_option(self, app, monkeypatch):
        options, drawn = DNS_HELD["bytes"]
        with app.test_request_context():
            assert self.sent(monkeypatch, copy.deepcopy(options), "10.9.0.3", drawn) == [
                {"code": 6, "space": "dhcp4", "csv-format": True, "data": "10.9.0.3"}
            ]
            flagged, shown = DNS_HELD["always-send"]
            assert self.sent(monkeypatch, copy.deepcopy(flagged), "", shown) is None

    @pytest.mark.parametrize("held", DNS_HELD)
    def test_A5_4_a_reservation_of_the_file_with_its_dns_field_unchanged_keeps_its_options(self, held):
        from jen.services.kea_store import host_writes

        options, _drawn = DNS_HELD[held]
        raw = {"hw-address": "02:00:00:00:00:04", "hostname": "h4", "option-data": copy.deepcopy(options)}
        assert host_writes.edited(raw, "new4", None) == {**raw, "hostname": "new4"}

    @pytest.mark.parametrize("held", ["bytes", "two entries"])
    def test_A5_4_the_route_says_that_the_field_was_not_changed(self, app, logged_in_client, monkeypatch, held):
        """The edit form's own post, for a reservation of the configuration file: the DNS field as the form drew it."""
        from jen.routes import reservations
        from jen.services import kea_store
        from jen.services.kea_store import host_writes

        options, _drawn = DNS_HELD[held]
        raw = {"hw-address": "02:00:00:00:00:04", "ip-address": "10.77.0.34", "hostname": "h4", "option-data": options}
        shown = options[0]["data"]  # (a row of the configuration file draws the entry's own text)
        host = {"key": "1~hw-address~020000000004", "ip": "10.77.0.34", "subnet_id": 1, "hostname": "h4", "raw": raw}
        host |= {"source": host_writes.CONFIG, "dns_override": shown, "host_id": None}
        got = []

        class Cursor:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def cursor(self):
                return self

        monkeypatch.setattr(kea_store, "statements", lambda **kw: Cursor())
        monkeypatch.setattr(kea_store, "require_config_rows", lambda: None)
        monkeypatch.setattr(reservations, "_host_of_key", lambda cur, key: dict(host))
        monkeypatch.setattr(
            host_writes, "config_replace", lambda row, new, summary: got.append(new(raw)) or (False, [], "stop")
        )
        logged_in_client.post(
            f"/reservations/edit/{host['key']}", data={"hostname": "new4", "dns_override": shown, "notes": ""}
        )
        assert got == [{**raw, "hostname": "new4"}]


class TestTheFlagsOfAnOptionThatShowsNoValue:
    def test_never_send_alone_stays_while_the_field_is_empty(self):
        bare = {"code": 6, "never-send": True}
        assert opts.with_dns([bare], "") == [bare]


class TestAClassAReservationADomain:
    def test_the_class_form_owns_only_its_own_key_of_the_user_context(self):
        held = {"name": "a", "user-context": {"comment": "mine", "jen": {"old": 1}}}
        for family in ("v4", "v6"):
            guided = kea_classes.merge_class_fields(held, "a", "t", user_context={"jen": {"v": 1}}, family=family)
            assert guided["user-context"] == {"comment": "mine", "jen": {"v": 1}}
            raw = kea_classes.merge_class_fields(held, "a", "t", family=family)
            assert raw["user-context"] == {"comment": "mine"}
            assert "user-context" not in kea_classes.merge_class_fields({"name": "a"}, "a", "t", family=family)

    def test_a_domain_saved_again_keeps_its_servers_own_keys_and_takes_the_key_of_the_form(self):
        after, _ = kea_ddns.add_ddns_domain(d2(), "forward", "example.com.", "k2", [("10.0.0.1", 53), ("10.0.0.2", 53)])
        domain = after["DhcpDdns"]["forward-ddns"]["ddns-domains"][0]
        assert domain == {
            "name": "example.com.",
            "key-name": "k2",
            "dns-servers": [
                {"ip-address": "10.0.0.1", "key-name": "k", "user-context": {"note": "server 1"}},
                {"ip-address": "10.0.0.2", "port": 53},
            ],
            "user-context": {"note": "domain"},
        }

    def test_a_key_saved_again_keeps_its_length_only_with_its_algorithm_and_never_a_secret_file(self):
        after, _ = kea_ddns.set_tsig_key(d2(), "k", "hmac-sha256", "y")
        assert after["DhcpDdns"]["tsig-keys"][0]["digest-bits"] == 128
        after, _ = kea_ddns.set_tsig_key(d2(), "k", "hmac-sha512", "y")
        assert "digest-bits" not in after["DhcpDdns"]["tsig-keys"][0]
        cfg = d2()
        cfg["DhcpDdns"]["tsig-keys"][0] = {"name": "k", "algorithm": "HMAC-SHA256", "secret-file": "/x"}
        after, _ = kea_ddns.set_tsig_key(cfg, "k", "hmac-sha256", "y")
        assert after["DhcpDdns"]["tsig-keys"][0] == {"name": "k", "algorithm": "hmac-sha256", "secret": "y"}

    def test_a_socket_set_again_keeps_its_headers_and_no_certificate_when_it_becomes_http(self):
        held = {
            "socket-type": "https",
            "socket-address": "10.0.0.1",
            "socket-port": 8000,
            "trust-anchor": "/a",
            "cert-file": "/b",
            "key-file": "/c",
            "cert-required": True,
            "http-headers": [{"name": "X", "value": "1"}],
        }
        after, code = edit.set_control_socket({"Dhcp4": {"control-sockets": [held]}}, "dhcp4", SOCKET)
        assert code == "ok"
        assert after["Dhcp4"]["control-sockets"] == [{**SOCKET, "http-headers": held["http-headers"]}]
        assert edit.set_control_socket(after, "dhcp4", SOCKET)[1] == "nochange"

    def test_a_socket_set_again_keeps_every_api_user_but_the_password_of_its_own(self):
        """The form posts one user and one password: a second program's user, `realm` and `directory` are not in it."""
        prom = {"user": "prom", "password": "x"}
        files = {"user": "sync", "password-file": "p"}
        ours = {"user": "jen", "password-file": "jen.pw", "user-context": {"note": "ours"}}
        more = {"realm": "site", "directory": "/etc/kea/api", "user-context": {"note": "a"}}

        def users(*clients):
            held = {**SOCKET, "authentication": {"type": "basic", **more, "clients": list(clients)}}
            after, code = edit.set_control_socket({"Dhcp4": {"control-sockets": [held]}}, "dhcp4", SOCKET)
            assert code == "ok"
            got = after["Dhcp4"]["control-sockets"][0]["authentication"]
            assert {k: v for k, v in got.items() if k != "clients"} == {"type": "basic", **more}
            assert edit.set_control_socket(after, "dhcp4", SOCKET)[1] == "nochange"
            return got["clients"]

        new = {"user": "jen", "password": "pw"}
        assert users(prom, files) == [prom, files, new]
        assert users(prom, ours, files) == [prom, {**new, "user-context": {"note": "ours"}}, files]
        assert users({"user": "jen", "password": "a"}, prom, {"user": "jen", "password": "b"}) == [new, prom]
        for held in ({}, {"authentication": None}, {"authentication": {"type": "basic"}}):
            bare = {**{k: v for k, v in SOCKET.items() if k != "authentication"}, **held}
            after, _code = edit.set_control_socket({"Dhcp4": {"control-sockets": [bare]}}, "dhcp4", SOCKET)
            assert after["Dhcp4"]["control-sockets"] == [SOCKET]


TAGGED = {"code": 6, "name": "domain-name-servers", "data": "10.9.0.1", "client-classes": ["phones"]}
OLD_PAGE = "This page was opened before Jen was updated; reload it and try again."


def _fields(page):
    """The Edit Subnet form as a browser posts it."""
    body = next(f for f in re.findall(r"<form.*?</form>", page, re.S) if 'name="dns_servers"' in f)
    body = re.sub(r"<template.*?</template>", "", body, flags=re.S)
    out: dict = {}
    for tag in re.findall(r"<input[^>]*>", body):
        name, value = re.search(r'name="([^"]*)"', tag), re.search(r'value="([^"]*)"', tag)
        if name:
            out.setdefault(name.group(1), []).append(html.unescape(value.group(1)) if value else "")
    return out


class TestTheEditSubnetPage:
    """A5-2 and E16 through the real page and its routes. The change set is the only stand-in: it runs the route's own mutation on a document."""

    @pytest.fixture
    def world(self, logged_in_client, monkeypatch):
        from jen import extensions
        from jen.services import kea, kea6, kea_changeset, kea_host

        cfgs = {"dhcp4": rich("v4"), "dhcp6": rich("v6")}
        for service, key in (("dhcp4", "Dhcp4"), ("dhcp6", "Dhcp6")):
            cfgs[service][key].update({"valid-lifetime": 4000, "renew-timer": 1000, "rebind-timer": 2000})
        said = {}

        def answer(service):
            return lambda command, *a, **k: {"result": 0, "arguments": copy.deepcopy(cfgs[service])}

        def apply_change(service, mutate, summary, **kw):
            result = kea_changeset.ChangeSetResult(status="ok", last_code="ok")
            after, code = mutate(copy.deepcopy(cfgs[service]))
            said["code"], said["message"] = str(code), kw["code_messages"].get(str(code))
            result.last_code = code
            if code == "ok":
                cfgs[service] = after
            return result

        monkeypatch.setattr(extensions, "SUBNET_MAP", {1: {"name": "One", "cidr": "10.0.1.0/24"}})
        monkeypatch.setattr(extensions, "SUBNET6_MAP", {1: {"name": "Six", "cidr": "2001:db8:1::/64"}})
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "kea-a", "ssh_host": "10.0.0.1"}])
        monkeypatch.setattr(kea, "kea_command", answer("dhcp4"))
        monkeypatch.setattr(kea6, "kea6_command", answer("dhcp6"))
        monkeypatch.setattr(kea6, "is_ipv6_enabled", lambda: True)
        monkeypatch.setattr(kea_changeset, "apply_change", apply_change)
        monkeypatch.setattr("jen.routes.subnets._config_shas", lambda service: {})
        monkeypatch.setattr(
            kea_host, "read_via_transport", lambda server, service: (copy.deepcopy(cfgs[service]), "sha")
        )
        monkeypatch.setattr(kea_host, "test_via_transport", lambda *a, **k: {"ok": True, "code": "ok"})
        monkeypatch.setattr("jen.routes.subnets.__changeset._transport", lambda *a: "ssh")

        class World:
            client = logged_in_client

            def subnet(self, family="v4"):
                return cfgs["dhcp6"]["Dhcp6"]["subnet6"][0] if family == "v6" else cfgs["dhcp4"]["Dhcp4"]["subnet4"][0]

            def url(self, family="v4"):
                return "/subnets/edit6/1" if family == "v6" else "/subnets/edit/1"

            def page(self, family="v4"):
                return self.client.get(self.url(family)).get_data(as_text=True)

            def save(self, fields, family="v4"):
                said.clear()
                self.client.post(self.url(family), data=fields)
                return dict(said)

        World.said = said
        return World()

    @pytest.mark.parametrize("family", ["v4", "v6"])
    def test_a_save_of_the_lifetime_changes_the_lifetime_and_nothing_else(self, world, family):
        was = copy.deepcopy(world.subnet(family))
        fields = _fields(world.page(family))
        fields["valid_lifetime"] = ["5555"]
        assert world.save(fields, family)["code"] == "ok"
        assert world.subnet(family) == {**was, "valid-lifetime": 5555}

    def test_a_field_left_alone_is_not_written_where_a_server_holds_another_value(self, world):
        """The page shows one server. What a second one has in its place (or somebody changed since the page was drawn) is not the page's to write."""
        s = world.subnet()
        s["option-data"] = [{"code": 6, "data": "10.0.0.6"}, {"code": 3, "data": "10.0.1.1"}]
        fields = _fields(world.page())
        assert fields["dns_servers"] == ["10.0.0.6"] and fields["routers"] == ["10.0.1.1"]
        s["option-data"] = [{"code": 6, "data": "10.0.0.7"}, {"code": 3, "data": "10.0.1.2"}]
        s.update({"valid-lifetime": 4001, "renew-timer": 1001, "rebind-timer": 2001})
        was = copy.deepcopy(s)
        assert world.save(fields)["code"] == "nochange"
        fields["renew_timer"] = ["777"]
        assert world.save(fields)["code"] == "ok"
        assert world.subnet() == {**was, "renew-timer": 777}

    @pytest.mark.parametrize("family", ["v4", "v6"])
    def test_a_save_of_nothing_is_no_change(self, world, family):
        assert world.save(_fields(world.page(family)), family)["code"] == "nochange"

    def test_the_first_pool_is_changed_and_keeps_its_options(self, world):
        was = copy.deepcopy(world.subnet()["pools"])
        fields = _fields(world.page())
        fields["pool"] = ["10.0.1.11-10.0.1.20"]
        world.save(fields)
        assert world.subnet()["pools"] == [{**was[0], "pool": "10.0.1.11-10.0.1.20"}, was[1]]

    def test_a_pool_kea_answers_as_a_prefix_is_no_reason_to_refuse_the_page(self, world):
        """Kea answers 10.0.1.128 - 10.0.1.255 as 10.0.1.128/25, and the IPv4 field takes a range alone: until 7.4.3 every save was refused."""
        world.subnet()["pools"][0]["pool"] = "10.0.1.128/25"
        fields = _fields(world.page())
        fields["renew_timer"] = ["60"]
        assert world.save(fields)["code"] == "ok"
        assert world.subnet()["pools"][0]["pool"] == "10.0.1.128/25"

    def test_an_edited_pd_row_keeps_its_pools_keys_through_the_page(self, world):
        was = copy.deepcopy(world.subnet("v6")["pd-pools"][0])
        fields = _fields(world.page("v6"))
        fields["pd_delegated_len"] = ["60"]
        world.save(fields, "v6")
        assert world.subnet("v6")["pd-pools"] == [{**was, "delegated-len": 60}]

    def test_the_field_shows_the_entry_for_every_client_and_never_a_classs(self, world):
        world.subnet()["option-data"] = [TAGGED]
        assert _fields(world.page())["dns_servers"] == [""]
        world.subnet()["option-data"] = [TAGGED, {"code": 6, "data": "10.9.0.2"}]
        assert _fields(world.page())["dns_servers"] == ["10.9.0.2"]

    def _old(self, world, family="v4", **typed):
        """The post of the page v7.4.3 drew: its DNS field held the last entry by name. The IPv4 one posts no `opened`; the IPv6 one does."""
        fields = _fields(world.page(family))
        dns = world.subnet(family)["option-data"][0]["data"]
        if family == "v6":
            opened = json.loads(fields["opened"][0])
            opened["dns_servers"] = dns
            del opened["own_entries"]
            fields["opened"] = [json.dumps(opened)]
        else:
            del fields["opened"]
        fields["dns_servers"] = [dns]
        fields.update({k: [v] for k, v in typed.items()})
        return fields

    def test_A5_2_a_page_from_before_the_update_adds_no_entry_for_every_client(self, world):
        """The reader's sequence: the one DNS entry is for a class; the page of 7.4.3 drew it, and is posted with another field changed."""
        world.subnet()["option-data"] = [dict(TAGGED)]
        was = copy.deepcopy(world.subnet())
        assert world.save(self._old(world, renew_timer="60")) == {"code": "stale", "message": OLD_PAGE}
        assert world.subnet() == was
        fields = _fields(world.page())
        fields["renew_timer"] = ["60"]
        assert world.save(fields)["code"] == "ok"
        assert world.subnet() == {**was, "renew-timer": 60}

    @pytest.mark.parametrize(
        "entry",
        [
            {"code": 6, "space": "vendor-encapsulated-options-space", "data": "10.9.0.5"},
            {"name": "domain-name-servers", "data": "10.9.0.5", "client-classes": ["phones"]},
            {"code": 3, "data": "10.9.0.5", "client-classes": ["phones"]},
        ],
    )
    def test_A5_2_the_old_page_is_refused_for_each_entry_it_could_not_tell_apart(self, world, entry):
        world.subnet()["option-data"] = [entry]
        typed = {"routers": "10.9.0.5", "dns_servers": ""} if entry.get("code") == 3 else {}
        assert world.save(self._old(world, **typed))["code"] == "stale"

    def test_A5_2_an_old_page_goes_where_it_could_mean_one_thing_only(self, world):
        """No entry of the option but the one for everyone; or the field is empty; or the entry is of an option the form has no field for."""
        assert world.save(self._old(world, renew_timer="60"))["code"] == "ok"
        world.subnet()["option-data"] = [dict(TAGGED)]
        assert world.save(self._old(world, renew_timer="61", dns_servers=""))["code"] == "ok"
        world.subnet()["option-data"] = [{**TAGGED, "code": 42, "name": "ntp-servers"}]
        assert world.save(self._old(world, renew_timer="62", dns_servers="10.9.0.2"))["code"] == "ok"

    def test_A5_2_the_ipv6_page_of_7_4_3_with_its_dns_edited_is_refused_and_untouched_goes(self, world):
        tagged = {"code": 23, "data": "2001:db8::1", "client-classes": ["phones"]}
        world.subnet("v6")["option-data"] = [dict(tagged)]
        assert world.save(self._old(world, "v6", dns_servers="2001:db8::2"), "v6")["code"] == "stale"
        assert world.save(self._old(world, "v6", valid_lifetime="5555"), "v6")["code"] == "ok"
        assert world.subnet("v6")["option-data"] == [tagged]

    def test_A5_2_a_new_page_sets_the_entry_for_everyone_beside_the_classs(self, world):
        world.subnet()["option-data"] = [dict(TAGGED)]
        fields = _fields(world.page())
        fields["dns_servers"] = ["10.9.0.2"]
        assert world.save(fields)["code"] == "ok"
        assert [o["data"] for o in world.subnet()["option-data"]] == ["10.9.0.1", "10.9.0.2"]

    @pytest.mark.parametrize("family", ["v4", "v6"])
    def test_A5_2_the_preview_says_so_too(self, world, family):
        code, new = (23, "2001:db8::2") if family == "v6" else (6, "10.9.0.2")
        world.subnet(family)["option-data"] = [{"code": code, "data": "x", "client-classes": ["phones"]}]
        fields = self._old(world, family, dns_servers=new)
        answer = world.client.post(world.url(family) + "/preview", data=fields).get_json()
        assert [s["message"] for s in answer["servers"]] == [OLD_PAGE]
        assert answer["all_passed"] is False

    @pytest.mark.parametrize("opened", ["", "[", "[]", "3", '{"own_entries": 1}', '{"own_entries": "true"}'])
    def test_A5_2_an_opened_that_does_not_read_is_the_page_from_before(self, world, opened):
        world.subnet()["option-data"] = [dict(TAGGED)]
        fields = self._old(world, renew_timer="60")
        fields["opened"] = [opened]
        assert world.save(fields)["code"] == "stale"

    def test_the_sentence_beside_the_pools_is_on_the_page(self, world):
        text = re.sub(r"\s+", " ", world.page())
        assert "(10.0.1.30 - 10.0.1.40) will be preserved as-is when you save." in text

    def _holds(self, world, family="v4"):
        found = re.findall(r"<div[^>]* data-pool-holds>(.*?)</div>", world.page(family), re.S)
        return [re.sub(r"\s+", " ", html.unescape(text)) for text in found]

    def test_the_page_says_what_an_address_pool_holds_beside_its_range(self, world):
        plain = {"pool": "10.0.1.50 - 10.0.1.60", "option-data": [], "pool-id": 0, "user-context": {}}
        options = [{"code": 67, "data": "a"}, {"code": 66, "data": "b"}]
        full = {"pool": "10.0.1.10 - 10.0.1.20", "option-data": options, "client-classes": ["<b>phones"], "pool-id": 7}
        full |= {"evaluate-additional-classes": ["x"], "ddns-send-updates": False}
        old = {"pool": "10.0.1.30 - 10.0.1.40", "client-class": "lab"}
        many = {"pool": "10.0.1.70 - 10.0.1.80", "client-classes": ["a", "b"], "user-context": {"n": 1}}
        world.subnet()["pools"] = [full, plain, old, many]
        assert self._holds(world) == [
            "This pool also holds: 2 options, client class <b>phones, pool id 7 and 2 more settings.",
            "Pool 10.0.1.30 - 10.0.1.40 also holds: client class lab.",
            "Pool 10.0.1.70 - 10.0.1.80 also holds: client classes a, b and 1 more setting.",
        ]
        assert "<b>phones" not in world.page()
        world.subnet()["pools"] = [plain, {**plain, "pool": "10.0.1.61 - 10.0.1.62", "comment": "x"}]
        assert self._holds(world) == ["Pool 10.0.1.61 - 10.0.1.62 also holds: 1 more setting."]
        world.subnet()["pools"] = [plain]
        assert self._holds(world) == []

    def test_the_ipv6_page_says_it_of_a_delegated_prefix_pool_too_and_what_removing_it_takes(self, world):
        s = world.subnet("v6")
        pd = {"prefix": "2001:db8:8000::", "prefix-len": 48, "delegated-len": 56}
        s["pools"] = [{"pool": "2001:db8:1::/80", "option-data": [{"code": 23, "data": "::1"}]}]
        s["pd-pools"] = [pd, {**pd, "prefix": "2001:db8:9000::", "client-classes": ["phones"], "pool-id": 3}]
        assert self._holds(world, "v6") == [
            "This pool also holds: 1 option.",
            "This pool also holds: client class phones, pool id 3. Removing this pool from the form removes those too.",
        ]


class TestTwoServers:
    """E22, what the notes tell an operator with two servers, through the real change set on two hosts whose files change."""

    @pytest.fixture
    def pair(self, logged_in_client, monkeypatch):
        from jen import extensions
        from tests._author_world import A, B, World

        world = World(monkeypatch)
        world.fake.responses["service"] = {"ok": True, "unit": "kea-dhcp4-server", "state": "active"}
        for name in ("file_write_refusal", "file_write_refusal_for"):
            monkeypatch.setattr(f"jen.services.investigation_logging.{name}", lambda *a, **k: "")
        hosts = [{**host, "kea_conf": "/etc/kea/kea-dhcp4.conf"} for host in (A, B)]
        monkeypatch.setattr(extensions, "KEA_SERVERS", hosts)
        monkeypatch.setattr(extensions, "SUBNET_MAP", {1: {"name": "One", "cidr": "10.0.1.0/24"}})
        files = world.fake.configs
        for sid, lifetime in ((1, 3600), (2, 7200)):
            subnet = {"id": 1, "subnet": "10.0.1.0/24", "valid-lifetime": lifetime, "renew-timer": 60}
            files[(sid, "dhcp4")] = {"Dhcp4": {"interfaces-config": {"interfaces": []}, "subnet4": [subnet]}}
            world.fake.shas[(sid, "dhcp4")] = f"sha-{sid}"
        monkeypatch.setattr(
            "jen.services.kea.kea_command",
            lambda command, *a, **k: {"result": 0, "arguments": copy.deepcopy(files[(1, "dhcp4")])},
        )

        def save(**typed):
            """Opens the page (it shows server 1), types, saves; what each server has afterward."""
            fields = _fields(logged_in_client.get("/subnets/edit/1").get_data(as_text=True))
            logged_in_client.post("/subnets/edit/1", data={**fields, **typed})
            held = [files[(sid, "dhcp4")]["Dhcp4"]["subnet4"][0] for sid in (1, 2)]
            return [(s["valid-lifetime"], s["renew-timer"]) for s in held]

        return save

    def test_only_a_changed_field_goes_to_the_second_server(self, pair):
        assert pair() == [(3600, 60), (7200, 60)]
        assert pair(renew_timer="90") == [(3600, 90), (7200, 90)]
        assert pair(valid_lifetime="3600") == [(3600, 90), (7200, 90)]
        # the value the page shows already, given to the second server on purpose
        assert pair(valid_lifetime="4000") == [(4000, 90), (4000, 90)]
        assert pair(valid_lifetime="3600") == [(3600, 90), (3600, 90)]


class TestTheOptionsPageShowsTheFlags:
    @pytest.mark.parametrize("family", ["v4", "v6"])
    @pytest.mark.parametrize("flag,said", [("always-send", "always sent"), ("never-send", "never sent")])
    def test_a_row_says_what_kea_was_told_beside_the_value(self, logged_in_client, monkeypatch, family, flag, said):
        from jen.routes import subnets

        v6 = family == "v6"
        code = 24 if v6 else 42
        section = {("subnet6" if v6 else "subnet4"): []}
        monkeypatch.setattr("jen.services.kea6.is_ipv6_enabled", lambda: True)
        answer = {"result": 0, "arguments": {("Dhcp6" if v6 else "Dhcp4"): section}}
        monkeypatch.setattr("jen.services.kea.kea_command", lambda *a, **k: copy.deepcopy(answer))
        monkeypatch.setattr("jen.services.kea6.kea6_command", lambda *a, **k: copy.deepcopy(answer))
        monkeypatch.setattr(subnets, "_dhcp6_write_targets", lambda: [{"id": 1}])

        def badges(**more):
            section["option-data"] = [{"code": code, "data": "a.example" if v6 else "10.0.0.1", **more}]
            page = logged_in_client.get("/subnets/options" + ("?family=v6" if v6 else "")).get_data(as_text=True)
            assert "a.example" in page or "10.0.0.1" in page
            return re.findall(r'<span class="badge[^>]*>((?:always|never) sent)</span>', page)

        assert badges(**{flag: True}) == [said]
        assert badges(**{flag: False}) == [] and badges() == []

    @pytest.mark.parametrize("family", ["v4", "v6"])
    def test_every_level_carries_the_flags(self, family):
        key = "Dhcp6" if family == "v6" else "Dhcp4"
        entry = {"code": 24 if family == "v6" else 42, "data": "x", "never-send": True, "always-send": True}
        pool = {"pool": "p", "option-data": [entry]}
        subnet = {"id": 1, "subnet": "s", "option-data": [entry], "pools": [pool]}
        section = {"option-data": [entry], "client-classes": [{"name": "c", "option-data": [entry]}]}
        section["shared-networks"] = [
            {"name": "n", "option-data": [entry], ("subnet6" if key == "Dhcp6" else "subnet4"): [subnet]}
        ]
        for level, at in (("global", None), ("shared-network", "n"), ("subnet", 1), ("pool", (1, "p")), ("class", "c")):
            (row,) = opts.options_at(section, level, at, family)
            assert row["never_send"] is True and row["always_send"] is True, level


@pytest.fixture
def tied(db, monkeypatch):
    """Three reservations of Kea's own table: two in one subnet, laid in the opposite order of their addresses."""
    from jen import extensions

    monkeypatch.setattr(extensions, "SUBNET_MAP", {71: {"name": "S", "cidr": "10.71.0.0/24"}})
    with db.cursor() as cur:
        ids = []
        for ident, ip in (("0291AA000003", "10.71.0.9"), ("0291AA000002", "10.71.0.8"), ("0291AA000001", "10.71.0.7")):
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
                "VALUES (UNHEX(%s), 0, 71, INET_ATON(%s), 'tied')",
                (ident, ip),
            )
            ids.append(cur.lastrowid)
    db.commit()
    yield ids
    with db.cursor() as cur:
        marks = ",".join(["%s"] * len(ids))
        cur.execute(f"DELETE FROM dhcp4_options WHERE host_id IN ({marks})", ids)
        cur.execute(f"DELETE FROM hosts WHERE host_id IN ({marks})", ids)
    db.commit()


class TestTheReservationsOfKeasTable:
    @pytest.mark.parametrize("direction", ["asc", "desc"])
    @pytest.mark.parametrize("sort_col", ["h.dhcp4_subnet_id", "COALESCE(h.hostname, '')"])
    def test_rows_the_order_leaves_equal_come_by_address(self, tied, sort_col, direction):
        """As the two readers of Kea give them (`host_rows._by_address`)."""
        from jen.services import kea_store

        wanted = ["10.71.0.7", "10.71.0.8", "10.71.0.9"]
        ask = {"sort_col": sort_col, "direction": direction, "where": ["h.dhcp4_subnet_id=%s"], "params": [71]}
        with kea_store.statements() as kdb, kdb.cursor() as cur:
            cur.reservations_reservations_1(limit_clause="", **ask)
            assert [row["ip"] for row in cur.fetchall()] == wanted
            pages = []
            for offset in (0, 1, 2):
                cur.reservations_reservations_1(limit_clause=f"LIMIT 1 OFFSET {offset}", **ask)
                pages += [row["ip"] for row in cur.fetchall()]
            assert pages == wanted
            cur.reservations_without_leases(**ask)
            assert [row["ip"] for row in cur.fetchall()] == wanted

    LEAVE_BLANK = "Leave blank to use the subnet's DNS servers."
    KEPT = "This reservation has a DNS servers option that this form cannot show. It is kept unless you fill in this field."

    def _hint(self, client, db, host_id, *rows):
        with db.cursor() as cur:
            cur.execute("DELETE FROM dhcp4_options WHERE host_id=%s", (host_id,))
            for code, value, text, space, classes in rows:
                cur.execute(
                    "INSERT INTO dhcp4_options (code, value, formatted_value, space, persistent, host_id, scope_id, client_classes) "
                    "VALUES (%s, UNHEX(%s), %s, %s, 0, %s, 3, %s)",
                    (code, value, text, space, host_id, classes),
                )
        db.commit()
        page = client.get("/reservations/edit/71~hw-address~0291aa000003").get_data(as_text=True)
        hint = re.search(r'id="f-dns_override-hint">(.*?)</div>', page, re.S).group(1)
        return " ".join(html.unescape(hint).split())

    def test_A5_4_the_form_says_that_it_cannot_show_the_option(self, logged_in_client, db, tied):
        def said(*rows):
            return self._hint(logged_in_client, db, tied[0], *rows)

        text, raw = (6, None, "10.9.0.1", "dhcp4", "[ ]"), (6, "0A090001", None, "dhcp4", "")
        phones = (6, None, "10.9.0.2", "dhcp4", '[ "<i>phones" ]')
        of_class = "This reservation has DNS servers for clients of class <i>phones. This form does not change them."
        assert said() == said(text) == self.LEAVE_BLANK
        assert said((6, "0A", None, "vendor-encapsulated-options-space", "")) == self.LEAVE_BLANK
        assert said((42, "0A090001", None, "dhcp4", "")) == self.LEAVE_BLANK
        assert said(raw) == self.KEPT
        assert said(phones) == said(phones, text) == of_class
        assert said(phones, raw) == f"{self.KEPT} {of_class}"

    def test_A5_4_a_reservation_of_the_file_is_read_the_same(self):
        from jen.routes import reservations
        from jen.services.kea_store import host_set

        def undrawn(*entries):
            raw = {"hw-address": "02:91:aa:00:00:03", "ip-address": "10.71.0.9", "option-data": list(entries)}
            row = host_set.row_of(raw, 71, "config")
            return reservations._dns_undrawn(None, row, row["dns_override"])

        nothing = {"value": False, "classes": []}
        assert undrawn() == undrawn({"code": 6, "data": "10.9.0.1"}) == nothing
        # (the file's own text is what the field shows, bytes too)
        assert undrawn({"code": 6, "csv-format": False, "data": "0A090001"}) == nothing
        assert undrawn({"code": 6, "never-send": True}) == {"value": True, "classes": []}
        assert undrawn(dict(TAGGED)) == {"value": False, "classes": ["phones"]}
        assert undrawn({"name": "domain-name-servers", "space": "vendor-4491", "data": "x"}) == nothing

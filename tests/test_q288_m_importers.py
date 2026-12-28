"""
tests/test_q288_m_importers.py
──────────────────────────────
(Q288, rows LK, LR, MB, MG) What the IPv4 importers make of a file whose parts cannot all be written, and the IPv6 lines for lifetimes that
go nowhere. Each test names its row. Control: the same file run on 7.4.0 fails each of them (see lane M's report for the counts).
"""

import copy
import re

import pytest

from jen.services import dhcp6_import as d6
from jen.services import isc_dhcp6_import as isc6
from jen.services import isc_dhcp_import as isc
from jen.services import kea_config_edit as edit
from jen.services import win_dhcp_import as win

SELECT = {"server_options": True, "classes": True}


def run(text, existing=None, classes=True, base_id=100):
    """(plan, cfg, reservations, report) of a dhcpd.conf written onto `existing` (an empty Dhcp4 when None), every subnet ticked."""
    plan = isc.parse_config(text.encode() if isinstance(text, str) else text)
    names = {s.scope_id: {"id": base_id + i, "name": s.name} for i, s in enumerate(plan.scopes)}
    selections = {"scopes": {s.scope_id: True for s in plan.scopes}, "server_options": True, "classes": classes}
    cfg, rows, _declare, report = isc.to_kea(
        plan, copy.deepcopy(existing) if existing else {"Dhcp4": {}}, names, selections
    )
    return plan, cfg, rows, report


def has(lines, *fragments):
    return [x for x in lines if all(f in x for f in fragments)]


def classes_of(cfg):
    return {c["name"]: c for c in cfg["Dhcp4"].get("client-classes", [])}


def guards(cfg):
    """Every class name a subnet or a pool is guarded by."""
    out = []
    for subnet in cfg["Dhcp4"].get("subnet4", []):
        for box in [subnet, *subnet["pools"]]:
            out += box.get("client-classes", []) + ([box["client-class"]] if box.get("client-class") else [])
    return out


def nothing_is_undefined(cfg):
    """No guard and no `member()` names a class the configuration does not define: Kea would refuse the whole document."""
    defined = set(classes_of(cfg)) | {"KNOWN", "UNKNOWN", "ALL"}
    assert set(guards(cfg)) <= defined, (guards(cfg), defined)
    for c in classes_of(cfg).values():
        assert set(re.findall(r"member\('([^']*)'\)", c.get("test", ""))) <= defined, c


HOST = "host {n} {{ hardware ethernet 02:00:00:00:00:{m}; fixed-address {ip}; }}\n"
NET = "subnet 10.0.0.0 netmask 255.255.255.0 {{ range 10.0.0.50 10.0.0.60; {hosts} }}\n"


class TestASecondReservationOfOneAddressOrClientIsLeftOut:
    """LK."""

    def three(self):
        return NET.format(
            hosts=HOST.format(n="laptop", m="0a", ip="10.0.0.5")
            + HOST.format(n="wifi", m="0b", ip="10.0.0.5")
            + HOST.format(n="c", m="0c", ip="10.0.0.6")
        )

    def add(self, cfg, rows):
        return edit.add_reservations4(
            cfg, [(r["subnet-id"], {k: v for k, v in r.items() if k != "subnet-id"}) for r in rows]
        )

    def test_the_second_address_is_left_out_with_a_line(self):
        """LK: 7.4.0 passed all three rows on, and `add_reservations4` refused the whole set."""
        _plan, cfg, rows, report = run(self.three())
        assert [r["hostname"] for r in rows] == ["laptop", "c"]
        assert has(report, "wifi", "02:00:00:00:00:0b", "10.0.0.5", "holds an address an earlier one has")
        assert self.add(cfg, rows)[1] == "ok"
        assert has(report, "mapped to subnet 100", "2 reservations")

    def test_the_second_reservation_of_one_client_is_left_out(self):
        """LK."""
        text = NET.format(hosts=HOST.format(n="a", m="0a", ip="10.0.0.5") + HOST.format(n="b", m="0a", ip="10.0.0.6"))
        _plan, cfg, rows, report = run(text)
        assert [r["hostname"] for r in rows] == ["a"] and has(report, "a second reservation of", "b (02:00:00:00:00:0a")
        assert self.add(cfg, rows)[1] == "ok"

    def test_a_configuration_that_allows_one_address_twice_keeps_both(self):
        """LK: Kea's own `ip-reservations-unique: false`."""
        _plan, cfg, rows, report = run(self.three(), existing={"Dhcp4": {"ip-reservations-unique": False}})
        assert [r["hostname"] for r in rows] == ["laptop", "wifi", "c"] and not has(report, "not imported")
        assert self.add(cfg, rows)[1] == "ok"


QUOTE = 'class "q" { match if option %s = "it\'s"; }\n'
POOL = (
    "subnet 10.1.0.0 netmask 255.255.255.0 { pool { %s; range 10.1.0.41 10.1.0.50; } "
    "pool { range 10.1.0.60 10.1.0.70; } }\n"
)


class TestAClassDroppedLateLeavesNothingBehind:
    """LR."""

    @pytest.mark.parametrize(
        "cls", [QUOTE % "user-class", QUOTE % "vendor-class-identifier"], ids=["user-class", "vci"]
    )
    @pytest.mark.parametrize("verb", ["allow", "deny"])
    def test_the_pool_is_said_to_be_open(self, cls, verb):
        """LR: 7.4.0 said nothing for `allow`, and for `deny` wrote a member() of a class Kea was not given."""
        _plan, cfg, _rows, report = run(cls + POOL % f'{verb} members of "q"')
        nothing_is_undefined(cfg)
        assert guards(cfg) == []
        assert has(report, "pool 10.1.0.41 - 10.1.0.50 imported unguarded")

    def test_two_allow_lines_one_of_them_dropped(self):
        """LR: the generated `q_or_p` names a class that was never written."""
        text = (
            QUOTE % "user-class"
            + 'class "p" { match if option host-name = "x"; }\n'
            + POOL % 'allow members of "q"; allow members of "p"'
        )
        _plan, cfg, _rows, report = run(text)
        nothing_is_undefined(cfg)
        assert guards(cfg) == [] and set(classes_of(cfg)) == {"p"}
        assert has(report, "pool 10.1.0.41 - 10.1.0.50 imported unguarded", "names a class that was not imported")
        assert has(report, "mapped to subnet 100", "0 classes")

    @pytest.mark.parametrize("verb", ["allow members of", "deny members of"])
    def test_client_classes_not_ticked_still_writes_the_class_a_guard_names(self, verb):
        """LR: the IPv6 rule (a guard's class is always written); 7.4.0 gave Kea a guard of a class it was not given."""
        text = (
            'class "p" { match if option host-name = "x"; }\nclass "o" { match if option host-name = "y"; }\n'
            + POOL % f'{verb} "p"'
        )
        _plan, cfg, _rows, report = run(text, classes=False)
        nothing_is_undefined(cfg)
        assert "o" not in classes_of(cfg) and "p" in classes_of(cfg) and len(guards(cfg)) == 1
        if verb.startswith("deny"):
            assert has(report, "class 'p' is written although Client classes is not ticked")

    def test_a_windows_policy_that_cannot_be_written_says_its_range_is_open(self):
        """LR: a Windows export's policy with a range of the scope."""
        policy = win.Policy(
            name="odd",
            enabled=True,
            processing_order=1,
            condition="AND",
            conditions=[{"type": "UserClass", "operator": "Equals", "value": "it's"}],
            ip_ranges=[("10.2.0.20", "10.2.0.29")],
        )
        scope = win.Scope(
            scope_id="10.2.0.0",
            subnet_mask="255.255.255.0",
            name="s",
            state="Active",
            start_range="10.2.0.10",
            end_range="10.2.0.60",
            lease_seconds=600,
            policies=[policy],
        )
        mapped = win.scope_to_subnet(scope, 1)
        assert has(mapped.warnings, "pool 10.2.0.20 - 10.2.0.29 imported unguarded", "'odd' was not imported")
        assert mapped.pool_guards == [] and mapped.subnet_guards == []
        disabled = win.Policy(
            name="off", enabled=False, processing_order=1, condition="AND", ip_ranges=[("10.2.0.20", "10.2.0.29")]
        )
        scope.policies = [disabled]
        assert not has(win.scope_to_subnet(scope, 1).warnings, "imported unguarded")


KEA_HAS = {"Dhcp4": {"client-classes": [{"name": "voip", "test": "option[12].text == 'printer'"}]}}
VOIP = 'class "voip" { match if option host-name = "%s"; }\n'
GUARDED = VOIP + POOL % 'allow members of "voip"'


class TestKeasOwnClassOfANameIsKept:
    """MG."""

    def test_a_different_class_of_one_name_is_kept_and_said(self):
        """MG: 7.4.0 replaced Kea's `voip` with the file's, so Kea's own pools admitted other clients."""
        _plan, cfg, _rows, report = run(GUARDED % "phone", existing=KEA_HAS)
        assert classes_of(cfg)["voip"] == KEA_HAS["Dhcp4"]["client-classes"][0]
        assert has(report, "class 'voip' already exists in Kea - kept as it is")
        assert guards(cfg) == ["voip"]  # the new pool is guarded by the class Kea holds

    def test_the_same_class_says_nothing(self):
        """MG: a second import of one file."""
        _plan, first, _rows, _report = run(VOIP % "printer" + POOL % 'allow members of "voip"')
        _plan, cfg, _rows, report = run(
            VOIP % "printer" + POOL % 'allow members of "voip"',
            existing={"Dhcp4": {"client-classes": first["Dhcp4"]["client-classes"]}},
        )
        assert not has(report, "already exists in Kea") and classes_of(cfg) == classes_of(first)

    def test_a_global_class_nothing_guards_is_kept_too(self):
        """MG."""
        _plan, cfg, _rows, report = run(VOIP % "phone" + NET.format(hosts=""), existing=KEA_HAS)
        assert classes_of(cfg)["voip"]["test"] == KEA_HAS["Dhcp4"]["client-classes"][0]["test"]
        assert has(report, "already exists in Kea")

    def test_a_windows_policy_of_one_name_is_kept_too(self):
        """MG."""
        policy = win.Policy(
            name="voip",
            enabled=True,
            processing_order=1,
            condition="AND",
            conditions=[{"type": "UserClass", "operator": "Equals", "value": "new"}],
        )
        scope = win.Scope(
            scope_id="10.2.0.0",
            subnet_mask="255.255.255.0",
            name="s",
            state="Active",
            start_range="10.2.0.10",
            end_range="10.2.0.60",
            lease_seconds=600,
            policies=[policy],
        )
        plan = win.Plan(scopes=[scope])
        cfg, _rows, _declare, report = win.to_kea(
            plan, copy.deepcopy(KEA_HAS), {"10.2.0.0": {"id": 1, "name": "s"}}, {"scopes": {"10.2.0.0": True}}
        )
        assert classes_of(cfg)["voip"] == KEA_HAS["Dhcp4"]["client-classes"][0]
        assert has(report, "already exists in Kea")


PXE = """option domain-name-servers 9.9.9.9;
option dhcp-renewal-time 1000;
subnet 10.0.0.0 netmask 255.255.255.0 { range 10.0.0.10 10.0.0.20; }
group { next-server 9.9.9.9; filename "pxelinux.0"; option routers 10.0.0.1; default-lease-time 777;
 host a { hardware ethernet 02:00:00:00:00:0a; fixed-address 10.0.0.5; } }
host b { hardware ethernet 02:00:00:00:00:0b; fixed-address 10.0.0.6; filename "own"; }
"""


def rows_of(report_and_rows):
    return {r["hostname"]: (r.get("next-server"), r.get("boot-file-name")) for r in report_and_rows}


class TestNextServerFilenameAndLifetimesReachTheirHosts:
    """MB."""

    def test_the_groups_and_the_hosts_own_are_on_the_reservations(self):
        """MB: 7.4.0 wrote neither, and said the group's settings were applied."""
        _plan, cfg, rows, report = run(PXE)
        assert rows_of(rows) == {"a": ("9.9.9.9", "pxelinux.0"), "b": (None, "own")}
        assert not has(report, "per-host `filename`") and not has(report, "timers are applied")
        assert has(report, "group blocks are flattened", "next-server and filename to their subnets and hosts")
        assert has(report, "the group's default-lease-time is not imported for its hosts")
        assert has(report, "server option 58 (renew-timer) not imported")
        cfg, code = edit.add_reservations4(
            cfg, [(r["subnet-id"], {k: v for k, v in r.items() if k != "subnet-id"}) for r in rows]
        )
        held = cfg["Dhcp4"]["subnet4"][0]["reservations"][0]
        assert code == "ok" and held["next-server"] == "9.9.9.9" and held["boot-file-name"] == "pxelinux.0"

    def test_a_subnets_own_next_server_is_not_overridden_by_a_group_around_it(self):
        """MB: the group AROUND a subnet gives its next-server to the subnet, which has its own."""
        text = """group { next-server 9.9.9.9;
          subnet 10.0.0.0 netmask 255.255.255.0 { next-server 8.8.8.8; range 10.0.0.10 10.0.0.20;
            host a { hardware ethernet 02:00:00:00:00:0a; fixed-address 10.0.0.5; } } }"""
        _plan, cfg, rows, _report = run(text)
        assert rows_of(rows) == {"a": (None, None)} and cfg["Dhcp4"]["subnet4"][0]["next-server"] == "8.8.8.8"

    def test_a_group_inside_a_subnet(self):
        """MB: 7.4.0 said `next-server inside a group inside a subnet - ignored`."""
        text = """subnet 10.0.0.0 netmask 255.255.255.0 { range 10.0.0.10 10.0.0.20;
          group { next-server 9.9.9.9; filename "g"; host a { hardware ethernet 02:00:00:00:00:0a; fixed-address 10.0.0.5; }
                  host b { hardware ethernet 02:00:00:00:00:0b; fixed-address 10.0.0.6; next-server 7.7.7.7; } } }"""
        _plan, cfg, rows, report = run(text)
        assert rows_of(rows) == {"a": ("9.9.9.9", "g"), "b": ("7.7.7.7", "g")}
        assert not has(report, "inside a group inside a subnet") and "next-server" not in cfg["Dhcp4"]["subnet4"][0]

    @pytest.mark.parametrize("value", ["a" * 128, "b\\303\\266t"], ids=["128-bytes", "not-ascii"])
    def test_a_boot_file_name_kea_or_the_file_cannot_hold_is_said(self, value):
        """MB: kea-dhcp4 refuses 128 bytes, and the reservation would have refused the whole import."""
        text = NET.format(
            hosts='host a { hardware ethernet 02:00:00:00:00:0a; fixed-address 10.0.0.5; filename "' + value + '"; }'
        )
        _plan, _cfg, rows, report = run(text)
        assert "boot-file-name" not in rows[0] and has(report, "filename not imported for the reservation")

    def test_a_next_server_that_is_not_an_address_is_said(self):
        """MB."""
        text = NET.format(
            hosts="host a { hardware ethernet 02:00:00:00:00:0a; fixed-address 10.0.0.5; next-server tftp.example; }"
        )
        _plan, _cfg, rows, report = run(text)
        assert "next-server" not in rows[0] and has(report, "host a", "next-server needs an IPv4 address")

    def test_timers_of_a_host_and_a_class_are_said(self):
        """MB."""
        text = 'class "c" { match if option host-name = "x"; option dhcp-rebinding-time 500; }\n' + NET.format(
            hosts="host a { hardware ethernet 02:00:00:00:00:0a; fixed-address 10.0.0.5; option dhcp-renewal-time 300; }"
        )
        _plan, _cfg, _rows, report = run(text)
        assert has(report, "option 58 (renew-timer) of reservation 10.0.0.5", "no lease timers")
        assert has(report, "global policy 'c'", "option 59 (rebind-timer)", "no lease timer on a client class")

    def test_a_group_with_nothing_to_take_its_settings(self):
        """MB."""
        _plan, _cfg, _rows, report = run(
            'group { next-server 9.9.9.9; default-lease-time 5; class "c" { match if option host-name = "x"; } }\n'
            + NET.format(hosts="")
        )
        assert has(report, "the group's next-server goes to nothing")
        assert has(report, "the group's default-lease-time goes to nothing")

    def test_a_group_of_subnets_only_says_nothing(self):
        """MB: the control of the lines above."""
        _plan, _cfg, _rows, report = run("group { default-lease-time 5; " + NET.format(hosts="") + " }")
        assert not has(report, "the group's")


HOST6 = "host h { host-identifier option dhcp6.client-id 00:01:02:03; fixed-address6 2001:db8::5; }\n"
NET6 = "subnet6 2001:db8::/64 { range6 2001:db8::10 2001:db8::20; }\n"


def six(text):
    plan = isc6.parse_config6(text.encode())
    scope = plan.scopes[0]
    _cfg, _rows, _declare, report = d6.to_kea6(
        plan,
        {"Dhcp6": {}},
        {scope.key: {"id": 6000, "name": "n"}},
        {"scopes": {scope.key: True}, "server_options": True, "classes": True},
    )
    return report


class TestAnIPv6LifetimeThatGoesNowhereIsSaid:
    """MB (IMPORT6-003)."""

    @pytest.mark.parametrize(
        "statement", ["default-lease-time 9", "preferred-lifetime 9", "max-lease-time 9", "option dhcp-renewal-time 9"]
    )
    def test_a_groups_lifetime_for_its_hosts(self, statement):
        """MB."""
        report = six(NET6 + f"group {{ {statement}; {HOST6} }}")
        name = statement.rsplit(" ", 1)[0]
        assert has(report, f"the group's {name} is not imported for its hosts"), report

    def test_a_group_of_subnets_only_says_nothing(self):
        """MB: its lifetime reaches the subnet."""
        assert not has(six(f"group {{ default-lease-time 9; {NET6} }}"), "the group's")

    def test_a_timer_in_a_group_inside_a_subnet(self):
        """MB: 7.4.0 read it into a context nothing used."""
        text = f"subnet6 2001:db8::/64 {{ group {{ option dhcp-renewal-time 9; {HOST6} }} }}"
        assert has(six(text), "`option dhcp-renewal-time` inside a group inside a subnet6 - ignored")

    def test_the_flattened_line_says_where_the_lifetimes_go(self):
        """MB."""
        assert has(six(NET6 + f"group {{ {HOST6} }}"), "group blocks are flattened", "their lifetimes to their subnets")

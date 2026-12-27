"""
tests/test_q286_importers.py
────────────────────────────
(Q286, lane I) The importers' rows of the pass on 7.4.0-beta.4: JI (a scope's settings after its blocks), JS (dhcpd's string escapes), JR
(ISC's own sample), JY (names that become one, class options against a subnet's, a whole-/64 pool), JZ (deep nesting, the lookup's speed,
what a Windows export drops, words) and the survivors of KH's mutations for IMPORT6-003. Pure: no database, no Kea
(`py -m pytest --noconftest tests/test_q286_importers.py`). What a real kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 say to the candidates is
`tests/fixtures/isc6/README.md`.
"""

import pathlib
import time

import pytest

from jen.services import dhcp6_import as d6
from jen.services import isc_dhcp6_import as isc6
from jen.services import isc_dhcp_import as isc4
from jen.services import kea_classes
from jen.services import win_dhcp6_import as win6
from jen.services import win_dhcp_import as win4

ROOT = pathlib.Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "tests" / "fixtures" / "isc6" / "isc-dhcpd-dhcpv6.conf"
LIFE = "default-lease-time 600;\npreferred-lifetime 300;\n"


def parse6(text: str):
    return isc6.parse_config6(text.encode())


def parse4(text: str):
    return isc4.parse_config(text.encode())


def map6(plan, existing=None, interfaces=None, scopes=None):
    names = {
        s.key: {"id": 10 + n, "name": s.name, **({"interface": interfaces} if interfaces else {})}
        for n, s in enumerate(plan.scopes)
    }
    chosen = scopes or {s.key: True for s in plan.scopes}
    return d6.to_kea6(
        plan, existing or {"Dhcp6": {}}, names, {"scopes": chosen, "server_options": True, "classes": True}
    )


def map4(plan, existing=None):
    names = {s.scope_id: {"id": 10 + n, "name": s.name} for n, s in enumerate(plan.scopes)}
    selections = {"scopes": {s.scope_id: True for s in plan.scopes}, "server_options": True, "classes": True}
    return win4.to_kea(plan, existing or {"Dhcp4": {}}, names, selections)


def said(lines, *words):
    return [line for line in lines if all(word in line for word in words)]


def subnets6(cfg):
    out = list(cfg["Dhcp6"].get("subnet6") or [])
    for network in cfg["Dhcp6"].get("shared-networks") or []:
        out.extend(network["subnet6"])
    return sorted(out, key=lambda s: s["id"])


def subnets4(cfg):
    out = list(cfg["Dhcp4"].get("subnet4") or [])
    for network in cfg["Dhcp4"].get("shared-networks") or []:
        out.extend(network["subnet4"])
    return sorted(out, key=lambda s: s["id"])


def dns(block):
    return [o["data"] for o in block.get("option-data", []) if o["name"] == "dns-servers"]


# ── JI: a scope has no order ─────────────────────────────────────────────────

JI6_SUBNETS = "subnet6 2001:db8:1::/64 { range6 2001:db8:1::10 2001:db8:1::20; }\n"
JI6_AFTER = f"""shared-network lan {{
  {JI6_SUBNETS}  subnet6 2001:db8:2::/64 {{ range6 2001:db8:2::10 2001:db8:2::20; }}
  option dhcp6.name-servers 2001:db8::53;
  default-lease-time 3600;
}}
"""


class TestJI:
    """JI: what is written after the block it applies to was lost, with a false line about the lifetime."""

    def test_JI_a_shared_networks_late_statements_reach_its_subnets_as_the_early_ones_do(self):
        early = JI6_AFTER.split("\n")
        early = "\n".join([early[0], early[3], early[4], early[1], early[2], early[5], ""])
        after, before = map6(parse6(JI6_AFTER)), map6(parse6(early))
        assert subnets6(after[0]) == subnets6(before[0])
        for block in subnets6(after[0]):
            assert block["valid-lifetime"] == 3600 and dns(block) == ["2001:db8::53"]
        assert not said(after[3], "no default-lease-time")

    @pytest.mark.parametrize(
        "text",
        [
            JI6_SUBNETS + "default-lease-time 600;\npreferred-lifetime 300;\n",
            "group { host a { hardware ethernet 02:00:00:00:00:01; fixed-address6 2001:db8:1::5; }\n"
            " option dhcp6.name-servers 2001:db8::53; }\n" + LIFE + JI6_SUBNETS,
        ],
        ids=["global-after-the-subnet", "group-option-after-its-host"],
    )
    def test_JI_global_and_group_statements_after_their_blocks(self, text):
        cfg, reservations, _declare, _report = map6(parse6(text))
        block = subnets6(cfg)[0]
        if "group" in text:
            assert reservations[0]["option-data"][0]["data"] == "2001:db8::53"
        else:
            assert (block["valid-lifetime"], block["preferred-lifetime"]) == (600, 300)

    def test_JI_inside_a_subnet6_and_inside_its_group(self):
        text = LIFE + (
            "subnet6 2001:db8:1::/64 {\n group { host a { hardware ethernet 02:00:00:00:00:01; fixed-address6 2001:db8:1::5; }\n"
            "  option dhcp6.name-servers 2001:db8::7; }\n option dhcp6.sntp-servers 2001:db8::9; }\n"
        )
        cfg, reservations, _declare, _report = map6(parse6(text))
        assert [o["name"] for o in subnets6(cfg)[0]["option-data"]] == ["sntp-servers"]
        assert reservations[0]["option-data"][0]["data"] == "2001:db8::7"

    def test_JI_the_ipv4_importer_the_same(self):
        text = (
            "shared-network N { subnet 10.1.0.0 netmask 255.255.255.0 { range 10.1.0.10 10.1.0.20; }\n"
            " subnet 10.2.0.0 netmask 255.255.255.0 { range 10.2.0.10 10.2.0.20; }\n"
            " option domain-name-servers 10.9.9.9; default-lease-time 1200; }\n"
        )
        for block in subnets4(map4(parse4(text))[0]):
            assert block["valid-lifetime"] == 1200
            assert [o["data"] for o in block["option-data"]] == ["10.9.9.9"]
        late = "subnet 10.1.0.0 netmask 255.255.255.0 { range 10.1.0.10 10.1.0.20; }\ndefault-lease-time 600;\n"
        assert subnets4(map4(parse4(late))[0])[0]["valid-lifetime"] == 600

    def test_JI_use_host_decl_names_written_last_still_names_the_hosts(self):
        text = (
            "host printer { hardware ethernet 02:00:00:00:00:01; fixed-address 10.1.0.5; }\nuse-host-decl-names on;\n"
            "subnet 10.1.0.0 netmask 255.255.255.0 { range 10.1.0.10 10.1.0.20; }\n"
        )
        assert map4(parse4(text))[1][0]["hostname"] == "printer"

    def test_JI_a_pool_keeps_its_place_among_the_ranges(self):
        """Ranges are not settings: a pool6 before a range6 stays before it (R2: the order of pools is unchanged)."""
        text = LIFE + (
            "subnet6 2001:db8:1::/64 { pool6 { range6 2001:db8:1::10 2001:db8:1::20; } range6 2001:db8:1::30 2001:db8:1::40; }\n"
        )
        cfg = map6(parse6(text))[0]
        assert [p["pool"] for p in subnets6(cfg)[0]["pools"]] == [
            "2001:db8:1::10-2001:db8:1::20",
            "2001:db8:1::30-2001:db8:1::40",
        ]


# ── JS: dhcpd's escapes are bytes ────────────────────────────────────────────


class TestJS:
    """JS: a quoted DUID with escapes was imported as another DUID, silently."""

    @pytest.mark.parametrize(
        "written",
        [r'"\000\003\000\001\002\203Z\000\000\004"', r'"\x00\x03\x00\x01\x02\x83\x5a\x00\x00\x04"'],
        ids=["octal", "hex"],
    )
    def test_JS_a_quoted_duid_is_its_bytes(self, written):
        text = LIFE + (
            "subnet6 2001:db8:1::/64 {}\n"
            f"host a {{ host-identifier option dhcp6.client-id {written}; fixed-address6 2001:db8:1::5; }}\n"
        )
        assert map6(parse6(text))[1][0]["duid"] == "00:03:00:01:02:83:5a:00:00:04"

    def test_JS_the_lexer_reads_what_dhcpd_reads(self):
        """ISC DHCP's `read_string`: `\\t \\r \\n \\b`, octal from 0-3, `\\x`, and every other escaped character is itself (no `\\e`)."""
        toks, _ = isc4.tokenize(r'"\t\r\n\b\101\x41\"\\\e\9"')
        assert toks[0].data() == b'\t\r\n\x08AA"\\e9'

    def test_JS_a_class_match_uses_the_bytes(self):
        text = LIFE + (
            'class "c" { match if substring(option dhcp6.client-id, 0, 2) = "\\000\\003"; }\n'
            'class "d" { match if option dhcp6.client-id = "\\000\\003\\377"; }\nsubnet6 2001:db8:1::/64 {}\n'
        )
        cfg = map6(parse6(text))[0]
        tests = {c["name"]: c["test"] for c in cfg["Dhcp6"]["client-classes"]}
        assert tests == {"c": "substring(option[1].hex,0,2) == 0x0003", "d": "option[1].hex == 0x0003ff"}

    def test_JS_an_ipv4_match_on_binary_text_is_compared_as_bytes(self):
        text = (
            'class "v" { match if option vendor-class-identifier = "\\001\\002"; }\n'
            'class "h" { match if substring(option host-name, 0, 2) = "\\001x"; }\n'
            'class "p" { match if option vendor-class-identifier = "a\\\'b"; }\n'
            "subnet 10.1.0.0 netmask 255.255.255.0 { range 10.1.0.10 10.1.0.20; }\n"
        )
        tests = {c["name"]: c["test"] for c in map4(parse4(text))[0]["Dhcp4"]["client-classes"]}
        assert tests["v"] == "option[60].hex == 0x0102"
        assert tests["h"] == "substring(option[12].hex,0,2) == 0x0178"
        assert tests["p"] == "option[60].hex == 0x612762"

    def test_JS_a_plain_value_is_still_a_string_literal(self):
        """Control of the three above: no escape, no change (R2)."""
        rule = {"field": "vendor_class", "op": "equals", "value": "PXEClient"}
        assert kea_classes.build_expression([rule]) == "option[60].hex == 'PXEClient'"
        text = (
            'class "v" { match if option vendor-class-identifier = "PXEClient"; }\n'
            "subnet 10.1.0.0 netmask 255.255.255.0 { range 10.1.0.10 10.1.0.20; }\n"
        )
        assert map4(parse4(text))[0]["Dhcp4"]["client-classes"][0]["test"] == "option[60].hex == 'PXEClient'"

    def test_JS_an_option_that_is_not_text_is_written_as_hex_with_a_note(self):
        text = LIFE + (
            'subnet6 2001:db8:1::/64 { option dhcp6.bootfile-url "a\\377\\001"; option dhcp6.new-tzdb-timezone "A\\tB\\101"; }\n'
        )
        cfg, _r, _d, report = map6(parse6(text))
        by_name = {o["name"]: o for o in subnets6(cfg)[0]["option-data"]}
        assert by_name["bootfile-url"]["csv-format"] is False and by_name["bootfile-url"]["data"] == "61ff01"
        assert by_name["new-tzdb-timezone"]["data"] == "A\tBA"
        assert said(report, "option 59", "hex")

    def test_JS_an_escaped_utf8_text_keeps_its_bytes(self):
        """`\\303\\251` is the two bytes of an e with an acute accent; written as a JSON text Kea would send one byte."""
        text = 'subnet 10.1.0.0 netmask 255.255.255.0 { range 10.1.0.10 10.1.0.20; option tftp-server-name "caf\\303\\251"; }\n'
        option = subnets4(map4(parse4(text))[0])[0]["option-data"][0]
        assert (option["csv-format"], option["data"]) == (False, "636166c3a9")

    def test_JS_bytes_in_an_option_that_is_not_text_are_said_and_left_out(self):
        text = 'subnet 10.1.0.0 netmask 255.255.255.0 { range 10.1.0.10 10.1.0.20; option routers "\\377"; }\n'
        cfg, _r, _d, report = map4(parse4(text))
        assert subnets4(cfg)[0]["option-data"] == [] and said(report, "option 3", "not imported")

    def test_JS_a_hostname_option_with_bytes_is_not_their_hex(self):
        text = (
            "subnet 10.1.0.0 netmask 255.255.255.0 { range 10.1.0.10 10.1.0.20;\n"
            ' host a { hardware ethernet 02:00:00:00:00:01; fixed-address 10.1.0.5; option host-name "pr\\351n"; } }\n'
        )
        assert map4(parse4(text))[1][0]["hostname"] == "pr-n"


# ── JR: ISC's own sample ─────────────────────────────────────────────────────


class TestJR:
    """JR: ISC's sample dhcpd6.conf has an address pool inside its delegated-prefix range, which Kea refuses."""

    def test_JR_the_sample_is_read_and_the_one_subnet_kea_refuses_is_named(self):
        plan = isc6.parse_config6(SAMPLE.read_bytes())
        assert [bool(s.refusal) for s in plan.scopes] == [True, False, False]
        refusal = plan.scopes[0].refusal
        assert "3ffe:501:ffff:100::/64" in refusal and "Untick this subnet" in refusal
        cfg, _r, _d, report = map6(plan)
        assert refusal in report and subnets6(cfg)[0]["pools"] and subnets6(cfg)[0]["pd-pools"]
        others = {"s1": False, "s2": True, "s3": True}
        _cfg, _r, _d, report = map6(plan, scopes=others)
        assert not said(report, "share addresses")

    @pytest.mark.parametrize(
        "pool,prefix,clash",
        [
            ("2001:db8:1::10-2001:db8:1::20", ("2001:db8:1::", 64), True),
            ("2001:db8:1::/64", ("2001:db8:1::", 80), True),
            ("2001:db8:1:0:1::-2001:db8:1:0:3::", ("2001:db8:1:0:2::", 80), True),
            ("2001:db8:1::1:ffff:ffff-2001:db8:1::1:ffff:ffff", ("2001:db8:1:0:2::", 80), False),
            ("2001:db8:1::10-2001:db8:1::20", ("2001:db8:2::", 56), False),
        ],
        ids=["address-in-prefix", "prefix-in-address", "partial", "touching", "apart"],
    )
    def test_JR_an_overlap_is_what_kea_calls_one(self, pool, prefix, clash):
        """The cells of kea-dhcp6 -t on 3.0.5, 3.2.1 and 3.3.4 (tests/fixtures/isc6/README.md)."""
        block = {"pools": [{"pool": pool}], "pd-pools": [{"prefix": prefix[0], "prefix-len": prefix[1]}]}
        assert (d6.pool_clash(block) is not None) is clash


# ── JY ───────────────────────────────────────────────────────────────────────


def guards6(cfg):
    return {p["pool"]: p.get("client-classes") for s in subnets6(cfg) for p in s.get("pools", [])}


class TestJY:
    """JY: the wrong class guarded a pool, a class's option lost to the subnet's, a whole /64 pool: each with no line."""

    def test_JY_two_class_names_that_become_one_stay_two(self):
        text = LIFE + (
            'class "lab a" { match if option dhcp6.client-id = 00:01; }\nclass "lab_a" { match if option dhcp6.client-id = 00:02; }\n'
            'subnet6 2001:db8:1::/64 { pool6 { allow members of "lab a"; range6 2001:db8:1::/120; }\n'
            ' pool6 { allow members of "lab_a"; range6 2001:db8:1::1:0/120; } }\n'
        )
        cfg, _r, _d, report = map6(parse6(text))
        tests = {c["name"]: c["test"] for c in cfg["Dhcp6"]["client-classes"]}
        assert guards6(cfg) == {"2001:db8:1::/120": ["lab_a_2"], "2001:db8:1::1:0/120": ["lab_a"]}
        assert tests["lab_a_2"] == "option[1].hex == 0x0001" and tests["lab_a"] == "option[1].hex == 0x0002"
        assert said(report, "'lab a'", "lab_a_2")

    def test_JY_a_files_class_named_like_the_generated_one_keeps_its_name(self):
        text = LIFE + (
            'class "a" { match if option dhcp6.client-id = 00:01; }\nclass "not_a" { match if option dhcp6.client-id = 00:02; }\n'
            'subnet6 2001:db8:1::/64 { pool6 { deny members of "a"; range6 2001:db8:1::/120; } }\n'
        )
        cfg, _r, _d, report = map6(parse6(text))
        guard = guards6(cfg)["2001:db8:1::/120"][0]
        tests = {c["name"]: c["test"] for c in cfg["Dhcp6"]["client-classes"]}
        assert guard != "not_a" and tests[guard] == "not (member('a'))" and tests["not_a"] == "option[1].hex == 0x0002"
        assert said(report, "not_a", guard)

    def test_JY_two_generated_guards_cut_at_64_characters_stay_two(self):
        long = "c" * 62
        classes = "".join(f'class "{long}{n}" {{ match if option dhcp6.client-id = 00:0{n}; }}\n' for n in (1, 2, 3))
        pools = "".join(
            f'pool6 {{ allow members of "{long}1"; allow members of "{long}{n}"; range6 2001:db8:1::{n}:0/120; }}\n'
            for n in (2, 3)
        )
        cfg, *_ = map6(parse6(LIFE + classes + "subnet6 2001:db8:1::/64 {\n" + pools + "}\n"))
        first, second = guards6(cfg).values()
        assert first != second and all(len(name) <= 64 for name in first + second)
        tests = {c["name"]: c["test"] for c in cfg["Dhcp6"]["client-classes"]}
        assert f"{long}2" in tests[first[0]] and f"{long}3" in tests[second[0]]

    def test_JY_shared_networks_that_become_one_stay_two(self):
        net = 'shared-network "{}" {{ subnet6 2001:db8:{}::/64 {{}} subnet6 2001:db8:{}::/64 {{}} }}\n'
        cfg, *_ = map6(parse6(LIFE + net.format("a b", 1, 2) + net.format("a_b", 3, 4)))
        assert sorted(n["name"] for n in cfg["Dhcp6"]["shared-networks"]) == ["a_b", "a_b_2"]

    def test_JY_the_ipv4_importer_the_same(self):
        text = (
            'class "lab a" { match if option vendor-class-identifier = "x"; }\n'
            'class "lab_a" { match if option vendor-class-identifier = "y"; }\n'
            "subnet 10.1.0.0 netmask 255.255.255.0 {\n"
            ' pool { allow members of "lab a"; range 10.1.0.10 10.1.0.20; }\n'
            ' pool { allow members of "lab_a"; range 10.1.0.30 10.1.0.40; } }\n'
        )
        cfg, _r, _d, report = map4(parse4(text))
        guards = {p["pool"]: p["client-classes"][0] for p in subnets4(cfg)[0]["pools"]}
        tests = {c["name"]: c["test"] for c in cfg["Dhcp4"]["client-classes"]}
        assert tests[guards["10.1.0.10 - 10.1.0.20"]] == "option[60].hex == 'x'"
        assert tests[guards["10.1.0.30 - 10.1.0.40"]] == "option[60].hex == 'y'"
        assert said(report, "'lab a'", "lab_a_2")

    def test_JY_two_windows_policies_of_one_name_in_two_scopes(self):
        def scope(n, value):
            policy = win4.Policy(
                name="Phones",
                enabled=True,
                processing_order=1,
                condition="AND",
                conditions=[{"type": "VendorClass", "operator": "Equals", "value": value}],
            )
            return win4.Scope(
                f"10.{n}.0.0",
                "255.255.255.0",
                f"s{n}",
                "Active",
                f"10.{n}.0.10",
                f"10.{n}.0.20",
                600,
                policies=[policy],
            )

        cfg, _r, _d, report = map4(win4.Plan(scopes=[scope(1, "a"), scope(2, "b")]))
        by_subnet = {s["id"]: s["client-classes"][0] for s in subnets4(cfg)}
        tests = {c["name"]: c["test"] for c in cfg["Dhcp4"]["client-classes"]}
        assert tests[by_subnet[10]] == "option[60].hex == 'a'" and tests[by_subnet[11]] == "option[60].hex == 'b'"
        assert said(report, "'Phones'", "Phones_2")

    def test_JY_a_class_option_the_subnet_also_sets_is_said(self):
        text = LIFE + (
            'class "c" { match if option dhcp6.client-id = 00:01; option dhcp6.name-servers 2001:db8::c; }\n'
            "subnet6 2001:db8:1::/64 { option dhcp6.name-servers 2001:db8::5; }\n"
        )
        report = map6(parse6(text))[3]
        line = said(report, "class 'c'", "option 23")
        assert line and "subnet 10" in line[0] and "Kea sends" in line[0] and "dhcpd sent" in line[0]
        assert not said(map6(parse6(text.replace("2001:db8::5;", "2001:db8::c;")))[3], "class 'c'", "option 23")

    def test_JY_the_ipv4_class_option_is_said(self):
        text = (
            'class "c" { match if option vendor-class-identifier = "x"; option domain-name-servers 10.0.0.1; }\n'
            "subnet 10.1.0.0 netmask 255.255.255.0 { range 10.1.0.10 10.1.0.20; option domain-name-servers 10.0.0.2; }\n"
        )
        assert said(map4(parse4(text))[3], "class 'c'", "option 6", "subnet 10")

    def test_JY_a_pool_that_is_a_whole_64_names_the_random_allocator(self):
        whole = LIFE + "subnet6 2001:db8:1::/64 { range6 2001:db8:1::/64; }\n"
        cfg, _r, _d, report = map6(parse6(whole))
        assert said(report, "whole /64", '"allocator": "random"')
        assert "allocator" not in subnets6(cfg)[0]
        narrow = LIFE + "subnet6 2001:db8:1::/64 { range6 2001:db8:1::/65; }\n"
        assert not said(map6(parse6(narrow))[3], "allocator")

    def test_JQ_an_interface_is_written_and_its_absence_said(self):
        plan = parse6(LIFE + "subnet6 2001:db8:1::/64 {}\n")
        cfg, _r, _d, report = map6(plan)
        assert "interface" not in subnets6(cfg)[0] and said(report, "no interface is set")
        cfg, _r, _d, report = map6(plan, interfaces=" eth0 ")
        assert subnets6(cfg)[0]["interface"] == "eth0" and not said(report, "no interface is set")


# ── JZ ───────────────────────────────────────────────────────────────────────


class TestJZ:
    @pytest.mark.parametrize("parser", [isc4.parse_config, isc6.parse_config6], ids=["v4", "v6"])
    def test_JZ_a_file_nested_thousands_deep_is_a_sentence_not_a_recursion_error(self, parser):
        plan = parser(("group { " * 5000 + "}" * 5000).encode())
        assert not plan.scopes and "nested more than 64 deep" in plan.warnings[0]

    def test_JZ_64_deep_is_read_and_65_is_not(self):
        def file(depth):
            return ("group { " * depth + LIFE + "}" * depth + "\nsubnet6 2001:db8:1::/64 {}\n").encode()

        assert isc6.parse_config6(file(64)).scopes
        assert not isc6.parse_config6(file(65)).scopes
        assert isc4.parse_leases(b"a { " * 5000) == {}

    def test_JZ_thousands_of_parentheses_refuse_the_match(self):
        text = 'class "c" { match if ' + "(" * 5000 + "option dhcp6.client-id = 00:01" + ")" * 5000 + "; }\n"
        started = time.perf_counter()
        plan = parse6(LIFE + text + "subnet6 2001:db8:1::/64 {}\n")
        assert time.perf_counter() - started < 5 and said(plan.warnings, "parentheses nested")

    def test_JZ_thousands_of_hosts_against_thousands_of_subnets(self):
        """1000 subnets and 5000 hosts took 14 s (reader I). Linear: well under a second here; the bound has room for a slow box."""
        subnets = "".join(f"subnet6 2001:db8:{i:x}::/64 {{}}\n" for i in range(1, 3001))
        hosts = "".join(
            f"host h{j} {{ hardware ethernet 02:00:00:{j >> 16:02x}:{(j >> 8) & 255:02x}:{j & 255:02x};"
            f" fixed-address6 2001:db8:{j % 3000 + 1:x}::1:{j:x}; }}\n"
            for j in range(20000)
        )
        started = time.perf_counter()
        plan = parse6(LIFE + subnets + hosts)
        assert time.perf_counter() - started < 30
        assert sum(len(s.reservations) for s in plan.scopes) == 20000

    def test_JZ_the_index_agrees_with_reading_every_network(self):
        import ipaddress
        import random

        rng = random.Random(286)
        index, nets = win4.NetIndex(), []
        for n in range(300):
            net = ipaddress.IPv6Network((rng.getrandbits(8) << 120, rng.choice([8, 12, 16])), strict=False)
            index.add(net, n)
            nets.append(net)
        for _ in range(600):
            probe = ipaddress.IPv6Network((rng.getrandbits(8) << 120, rng.choice([8, 12, 16])), strict=False)
            first = next((i for i, n in enumerate(nets) if probe.network_address in n), None)
            assert index.holding(int(probe.network_address)) == first
            clash = next(((n, i) for i, n in enumerate(nets) if n.overlaps(probe)), None)
            assert index.overlapping(probe) == clash

    def test_JZ_an_overlap_inside_the_file_is_not_said_to_be_kea_s(self):
        text = LIFE + "subnet6 2001:db8::/48 {}\nsubnet6 2001:db8:0:1::/64 {}\n"
        report = map6(parse6(text))[3]
        assert said(report, "another subnet of the file") and not said(report, "Kea already")
        kea = {"Dhcp6": {"subnet6": [{"id": 1, "subnet": "2001:db8::/48"}]}}
        assert said(map6(parse6(LIFE + "subnet6 2001:db8:0:1::/64 {}\n"), existing=kea)[3], "Kea already")

    def test_JZ_the_same_windows_scope_twice_is_the_files_own(self):
        scope = win4.Scope("10.1.0.0", "255.255.255.0", "a", "Active", "10.1.0.10", "10.1.0.20", 600)
        report = map4(win4.Plan(scopes=[scope, scope]))[3]
        assert said(report, "declared twice in the file") and not said(report, "already exists in Kea")

    @pytest.mark.parametrize("parser", [isc4.parse_config, isc6.parse_config6], ids=["v4", "v6"])
    def test_JZ_a_byte_order_mark_does_not_spoil_the_first_statement(self, parser):
        first = "default-lease-time 600;\n"
        assert parser(b"\xef\xbb\xbf" + first.encode()).warnings == parser(first.encode()).warnings

    def test_JZ_an_emoji_in_a_text_option_is_its_bytes(self):
        """kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 refuse a configuration with a character above U+00FF; hex of the same bytes is taken."""
        text = LIFE + 'subnet6 2001:db8:1::/64 { option dhcp6.bootfile-url "http://h/\U0001f600"; }\n'
        cfg, _r, _d, report = map6(parse6(text))
        option = subnets6(cfg)[0]["option-data"][0]
        assert (option["csv-format"], option["data"]) == (False, "http://h/\U0001f600".encode().hex())
        assert said(report, "option 59", "hex")

    def test_JZ_bytes_that_are_not_utf8_in_a_file_are_not_guessed(self):
        data = LIFE.encode() + b'subnet6 2001:db8:1::/64 { option dhcp6.bootfile-url "a\xe9"; }\n'
        plan = isc6.parse_config6(data)
        assert not plan.scopes[0].options and said(plan.warnings, "not UTF-8")


def export6(body: str, encoding: str = "utf-8") -> bytes:
    return (
        f'<?xml version="1.0" encoding="{encoding}"?>\n'
        '<DHCPServer xmlns="http://schemas.microsoft.com/windows/DHCPServer"><IPv6><Scopes><Scope>'
        "<Prefix>2001:db8:1::</Prefix><Name>HQ</Name><Preference>0</Preference><State>Active</State>"
        f"{body}</Scope></Scopes></IPv6></DHCPServer>"
    ).encode(encoding)


class TestJZWindows:
    """A file made to Microsoft's schema: letter case, time spans, a namespace, UTF-16, and what a scope holds that nothing carries."""

    BODY = (
        "<PreferredLifeTime>8.00:00:00</PreferredLifeTime><ValidLifeTime>12.00:00:00.5000000</ValidLifeTime>"
        "<T1>4.00:00:00</T1><T2>6.09:36:00</T2>"
        "<StatelessStore><Enabled>true</Enabled><PurgeInterval>30.00:00:00</PurgeInterval></StatelessStore>"
        "<Leases><Lease><IPAddress>2001:db8:1::1</IPAddress></Lease></Leases>"
        "<Reservations><Reservation><Name>pc1</Name><IPAddress>2001:db8:1::10</IPAddress>"
        "<ClientDuid>00-01-00-01-1d-22-33-44-00-15-5d-01-02-03</ClientDuid><IAID>5</IAID></Reservation></Reservations>"
    )

    @pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
    def test_JZ_the_schema_shaped_file_is_read(self, encoding):
        plan = win6.parse_export6(export6(self.BODY, encoding))
        scope = plan.scopes[0]
        assert (scope.preferred, scope.valid, scope.renew, scope.rebind) == (691200, 1036800, 345600, 552960)
        assert scope.reservations[0].identifier.startswith("00:01:00:01")
        assert said(plan.warnings, "1 lease", "not imported") and said(plan.warnings, "stateless client inventory")
        assert said(plan.warnings, "IAIDs")

    def test_JZ_nothing_is_said_of_an_empty_store(self):
        plan = win6.parse_export6(export6("<StatelessStore><Enabled>false</Enabled></StatelessStore>"))
        assert not said(plan.warnings, "stateless") and not said(plan.warnings, "lease")

    def test_JZ_the_ipv4_scope_says_its_leases_too(self):
        data = (
            "<DHCPServer><IPv4><Scopes><Scope><ScopeId>10.1.0.0</ScopeId><SubnetMask>255.255.255.0</SubnetMask>"
            "<StartRange>10.1.0.10</StartRange><EndRange>10.1.0.20</EndRange><LeaseDuration>01:00:00</LeaseDuration>"
            "<Leases><Lease/><Lease/></Leases></Scope></Scopes></IPv4></DHCPServer>"
        )
        assert said(win4.parse_export(data.encode()).warnings, "2 leases", "not imported")


# ── KH: the survivors of IMPORT6-003 ─────────────────────────────────────────


class TestKH:
    """KH: an option inside a class, a host or a pool6, a pool with allow and deny, a class whose required class is missing and a
    delegated-prefix pool whose guard failed were each held by no test."""

    @pytest.mark.parametrize(
        "text,words",
        [
            (
                'class "c" { match if option dhcp6.client-id = 00:01; option dhcp6.nope 1; }\nsubnet6 2001:db8:1::/64 {}\n',
                ("dhcp6.nope",),
            ),
            (
                "subnet6 2001:db8:1::/64 { host a { hardware ethernet 02:00:00:00:00:01; fixed-address6 2001:db8:1::5;\n"
                " option dhcp6.nope 1; } }\n",
                ("dhcp6.nope",),
            ),
            (
                "subnet6 2001:db8:1::/64 { pool6 { range6 2001:db8:1::/120; option dhcp6.name-servers 2001:db8::1; } }\n",
                ("option inside a pool6",),
            ),
        ],
        ids=["class", "host", "pool6"],
    )
    def test_KH_IMPORT6_003_an_option_there_is_said(self, text, words):
        assert said(parse6(LIFE + text).warnings, *words)

    def test_KH_a_pool_with_allow_and_deny_is_said_and_guarded_by_the_allow(self):
        text = LIFE + (
            'class "a" { match if option dhcp6.client-id = 00:01; }\nclass "b" { match if option dhcp6.client-id = 00:02; }\n'
            'subnet6 2001:db8:1::/64 { pool6 { allow members of "a"; deny members of "b"; range6 2001:db8:1::/120; } }\n'
        )
        plan = parse6(text)
        assert said(plan.warnings, "both `allow members of` and `deny members of`")
        assert plan.scopes[0].pools[0].guard == "a"

    def test_KH_a_class_whose_required_class_is_missing_is_not_imported(self):
        plan = d6.Plan6(source="isc6")
        plan.classes = [d6.Class6("g", rules=[{"field": "member", "op": "equals", "value": "gone"}], requires=["gone"])]
        cfg, _r, _d, report = map6(plan)
        assert not cfg["Dhcp6"].get("client-classes") and said(report, "'g'", "a class it names was not imported")

    def test_KH_a_delegated_prefix_pool_whose_guard_failed_is_said_to_be_open(self):
        scope = d6.Scope6("s1", "2001:db8:1::/64", "n", pd_pools=[d6.PdPool6("2001:db8:8::", 56, 64, "gone")])
        report = map6(d6.Plan6(source="isc6", scopes=[scope]))[3]
        assert said(report, "prefix pool 2001:db8:8::/56", "open to every client")

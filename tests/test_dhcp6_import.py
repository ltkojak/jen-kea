"""
tests/test_dhcp6_import.py
──────────────────────────
(Q285) The IPv6 importers, pure: `dhcp6_import` (Plan6 and `to_kea6`), `isc_dhcp6_import` (a `dhcpd6.conf`) and `win_dhcp6_import`
(the `<IPv6>` section of a Windows export), and the one primitive they needed beside the pages' own
(`kea_config_edit.attach_class_pd_pool6`). No database, no Kea: `py -m pytest --noconftest tests/test_dhcp6_import.py`.

The three `dhcpd6.conf` fixtures were accepted by a real `dhcpd -6 -t` (isc-dhcpd-4.4.3-P1) and the candidate made of each, and of the
synthetic Windows export, by a real `kea-dhcp6 -t` of 3.0.5, 3.2.1 and 3.3.4: `tests/fixtures/isc6/README.md` holds both records.
The routes are `tests/test_dhcp6_import_wizard.py`.
"""

import copy
import pathlib
import re

import pytest

from jen.services import dhcp6_import as d6
from jen.services import isc_dhcp6_import as isc6
from jen.services import isc_dhcp_import as isc4
from jen.services import kea_config_edit as edit
from jen.services import win_dhcp6_import as win6
from tests.kea_compat import import6_cases as cases

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASE = {"interfaces-config": {"interfaces": []}}


def parse(text: str):
    return isc6.parse_config6(text.encode())


def kea(plan, existing=None, ids=None, **selections):
    names = {s.key: {"id": (ids or {}).get(s.key, 10 + n), "name": s.name} for n, s in enumerate(plan.scopes)}
    selections.setdefault("scopes", {})
    selections.setdefault("server_options", True)
    return d6.to_kea6(plan, existing if existing is not None else {"Dhcp6": {}}, names, selections)


def said(lines, *words):
    return [line for line in lines if all(word in line for word in words)]


# ── the primitive added beside attach_class6 ─────────────────────────────────


class TestAttachClassPdPool6:
    CFG = {
        "Dhcp6": {
            "client-classes": [{"name": "cpe", "test": "member('KNOWN')"}],
            "subnet6": [
                {
                    "id": 7,
                    "subnet": "2001:db8:7::/64",
                    "pools": [{"pool": "2001:db8:7::/80"}],
                    "pd-pools": [
                        {"prefix": "2001:db8:8000::", "prefix-len": 40, "delegated-len": 56, "user-context": {"a": 1}},
                        {"prefix": "2001:db8:9000::", "prefix-len": 40, "delegated-len": 56},
                    ],
                }
            ],
        }
    }

    def test_it_guards_the_one_pd_pool_and_keeps_every_other_key(self):
        cfg, code = edit.attach_class_pd_pool6(self.CFG, "cpe", 7, ("2001:DB8:8000:0::", 40, 56))
        assert code == "ok"
        first, second = cfg["Dhcp6"]["subnet6"][0]["pd-pools"]
        assert first["client-classes"] == ["cpe"] and first["user-context"] == {"a": 1}
        assert "client-classes" not in second
        assert (
            "client-classes" not in self.CFG["Dhcp6"]["subnet6"][0]["pd-pools"][0]
        )  # the caller's dict is not changed

    def test_a_detach_takes_it_off_again(self):
        cfg, _code = edit.attach_class_pd_pool6(self.CFG, "cpe", 7, ("2001:db8:8000::", 40, 56))
        cfg, code = edit.attach_class_pd_pool6(cfg, "cpe", 7, ("2001:db8:8000::", 40, 56), attach=False)
        assert code == "ok" and cfg == self.CFG

    def test_a_class_the_document_does_not_define_is_refused(self):
        cfg, code = edit.attach_class_pd_pool6(self.CFG, "nobody", 7, ("2001:db8:8000::", 40, 56))
        assert code == "noclass" and cfg == self.CFG

    @pytest.mark.parametrize(
        "subnet_id,pool",
        [(8, ("2001:db8:8000::", 40, 56)), (7, ("2001:db8:8000::", 40, 60)), (7, ("nonsense", 40, 56)), (7, ())],
    )
    def test_no_such_subnet_or_pool_is_notfound(self, subnet_id, pool):
        cfg, code = edit.attach_class_pd_pool6(self.CFG, "cpe", subnet_id, pool)
        assert code == "notfound" and cfg == self.CFG

    def test_control_the_pages_primitive_never_reaches_a_pd_pool(self):
        # why the function exists: `attach_class6` takes an address pool as its "pool" scope, and a prefix-delegation pool is none
        cfg, code = edit.attach_class6(self.CFG, "cpe", "pool", (7, "2001:db8:8000::/40"))
        assert code == "notfound" and cfg == self.CFG


# ── a rule the IPv4 importer keeps ───────────────────────────────────────────


class TestTheIPv4ReaderIsWhatItWas:
    EXPRESSIONS = [
        'option vendor-class-identifier = "PXEClient"',
        'substring(option vendor-class-identifier, 0, 9) = "PXEClient"',
        "hardware = 1:aa:bb:cc:dd:ee:ff",
        'not (option user-class = "x") ',
        'option host-name = "a" or option host-name = "b"',
        "option dhcp6.client-id = 00:01:02",
    ]

    @pytest.mark.parametrize("text", EXPRESSIONS)
    def test_match_to_rules_with_no_reader_given_is_the_ipv4_reader(self, text):
        toks, _comments = isc4.tokenize(text)
        assert isc4.match_to_rules(toks) == isc4.match_to_rules(toks, isc4._comparison_to_rule)

    def test_the_ipv4_reader_does_not_read_an_ipv6_match(self):
        toks, _comments = isc4.tokenize("option dhcp6.client-id = 00:01:02")
        assert isc4.match_to_rules(toks)[0] == []

    def test_a_dhcpd6_conf_given_to_the_ipv4_importer_yields_no_subnet(self):
        plan = isc4.parse_config((ROOT / "tests/fixtures/isc6/dhcpd6-basic.conf").read_bytes())
        assert plan.scopes == [] and said(plan.warnings, "subnet6", "not recognized")


# ── helpers ──────────────────────────────────────────────────────────────────


class TestIdentifiersAndRanges:
    @pytest.mark.parametrize(
        "text,expected",
        [
            ("00:01:00:01:4a:1f:ba:e3:60:b9:1f:01:23:45", "00:01:00:01:4a:1f:ba:e3:60:b9:1f:01:23:45"),
            ("00-03-00-01-00-1B-21-AA-BB-CC", "00:03:00:01:00:1b:21:aa:bb:cc"),
            ("0003000100AABBCC", "00:03:00:01:00:aa:bb:cc"),
            ("0:3:0:1:a:b", "00:03:00:01:0a:0b"),
        ],
    )
    def test_a_duid_in_any_spelling(self, text, expected):
        assert d6.duid(text) == expected

    @pytest.mark.parametrize("text", ["", "00:01", "not-a-duid", "zz:00:01", ":".join(["ab"] * 131)])
    def test_what_is_no_duid(self, text):
        assert d6.duid(text) is None

    def test_an_address_with_a_zone_is_none(self):
        assert d6.address6("fe80::1%eth0") is None and d6.address6("2001:DB8::1") == "2001:db8::1"

    def test_a_prefix_with_a_bit_beyond_its_length_is_none(self):
        assert d6.network6("2001:db8::1/64") is None and str(d6.network6("2001:db8::/64")) == "2001:db8::/64"

    def test_one_block(self):
        assert d6.pd_pools_of_range("2001:db8:1a00::", "2001:db8:1aff::", 48) == [("2001:db8:1a00::", 40)]

    def test_a_single_prefix(self):
        assert d6.pd_pools_of_range("2001:db8:1::", "2001:db8:1::", 48) == [("2001:db8:1::", 48)]

    def test_a_range_that_is_not_one_block_is_the_fewest_blocks(self):
        blocks = d6.pd_pools_of_range("2001:db8:0:100::", "2001:db8:0:f00::", 56)
        assert blocks == [
            ("2001:db8:0:100::", 56),
            ("2001:db8:0:200::", 55),
            ("2001:db8:0:400::", 54),
            ("2001:db8:0:800::", 53),
        ]
        # fifteen /56 prefixes, as the range names them
        assert sum(1 << (56 - length) for _prefix, length in blocks) == 15

    @pytest.mark.parametrize(
        "low,high,length",
        [
            ("2001:db8:0:101::", "2001:db8:0:f00::", 48),  # the low end is no /48
            ("2001:db8:2::", "2001:db8:1::", 48),  # backward
            ("2001:db8::", "nonsense", 48),
            ("2001:db8::", "2001:db8::", 0),
        ],
    )
    def test_what_names_no_range_of_prefixes(self, low, high, length):
        assert d6.pd_pools_of_range(low, high, length) is None


class TestOptions:
    def test_a_known_option_is_written_as_the_options_page_writes_it(self):
        entries, warnings = d6.options_to_kea6({23: "2001:DB8::1, 2001:db8::2", 24: "a.example, b.example"}, "x")
        assert warnings == []
        assert entries == [
            {
                "name": "dns-servers",
                "code": 23,
                "space": "dhcp6",
                "csv-format": True,
                "data": "2001:db8::1,2001:db8::2",
            },
            {"name": "domain-search", "code": 24, "space": "dhcp6", "csv-format": True, "data": "a.example,b.example"},
        ]

    def test_a_code_the_table_does_not_hold_is_a_note_and_is_not_written(self):
        entries, warnings = d6.options_to_kea6({200: "HQ-0001"}, "subnet x")
        assert entries == [] and warnings == ["subnet x: option 200 is not in Jen's IPv6 option table - not imported"]

    def test_a_value_the_table_refuses_is_a_note_and_is_not_written(self):
        entries, warnings = d6.options_to_kea6({23: "10.0.0.1"}, "x")
        assert entries == [] and said(warnings, "option 23", "not imported")

    def test_a_text_with_a_comma_is_escaped_once(self):
        entries, _warnings = d6.options_to_kea6({41: "EST5EDT4,M3.2.0/02:00,M11.1.0/02:00"}, "x")
        assert entries[0]["data"] == "EST5EDT4\\,M3.2.0/02:00\\,M11.1.0/02:00"


# ── dhcpd6.conf ──────────────────────────────────────────────────────────────


class TestDhcpd6Subnets:
    def test_a_subnet6_with_a_range_and_a_prefix_pool(self):
        plan = parse(
            "default-lease-time 3600; preferred-lifetime 1800;\n"
            "subnet6 2001:db8:1::/64 { range6 2001:db8:1::10 2001:db8:1::20; range6 2001:db8:1:0:1::/80;\n"
            "  prefix6 2001:db8:100:: 2001:db8:1ff:: /48; }"
        )
        (scope,) = plan.scopes
        assert scope.prefix == "2001:db8:1::/64" and scope.key == "s1"
        assert [p.pool for p in scope.pools] == ["2001:db8:1::10-2001:db8:1::20", "2001:db8:1:0:1::/80"]
        assert [(p.prefix, p.prefix_len, p.delegated_len) for p in scope.pd_pools] == [("2001:db8:100::", 40, 48)]
        assert (scope.valid, scope.preferred) == (3600, 1800)

    def test_range6_temporary_is_said_and_not_carried(self):
        plan = parse("subnet6 2001:db8:1::/64 { range6 2001:db8:1::/64 temporary; }")
        assert plan.scopes[0].pools == []
        assert said(plan.warnings, "temporary", "not imported", "line 1")

    def test_a_range_outside_the_subnet_is_said_and_skipped(self):
        plan = parse("subnet6 2001:db8:1::/64 { range6 2001:db8:2::1 2001:db8:2::9; range6 2001:db8:2::/80; }")
        assert plan.scopes[0].pools == [] and len(said(plan.warnings, "outside the subnet")) == 2

    def test_a_prefix6_that_names_no_range_is_said(self):
        plan = parse("subnet6 2001:db8:1::/64 { prefix6 2001:db8:100::1 2001:db8:1ff:: /48; prefix6 2001:db8::; }")
        assert plan.scopes[0].pd_pools == []
        assert said(plan.warnings, "does not name a range") and said(plan.warnings, "low high /length")

    def test_dhcpds_own_defaults_when_the_file_gives_no_lifetime(self):
        plan = parse("subnet6 2001:db8:1::/64 { } subnet6 2001:db8:2::/64 { }")
        assert [(s.valid, s.preferred) for s in plan.scopes] == [(43200, 27000), (43200, 27000)]
        # said once, not once a subnet
        assert len(said(plan.warnings, "dhcpd's own default")) == 1 and len(said(plan.warnings, "5/8")) == 1

    def test_lifetimes_are_inherited_and_the_inner_one_wins(self):
        plan = parse(
            "default-lease-time 1000; max-lease-time 9000;\n"
            "shared-network n { preferred-lifetime 500;\n"
            " subnet6 2001:db8:1::/64 { }\n subnet6 2001:db8:2::/64 { default-lease-time 2000; preferred-lifetime 700; } }"
        )
        assert [(s.valid, s.preferred, s.max_valid) for s in plan.scopes] == [(1000, 500, 9000), (2000, 700, 9000)]
        assert plan.networks == {"n": ["s1", "s2"]}

    def test_t1_and_t2_are_the_two_dhcpv4_option_names_dhcpd_reads(self):
        plan = parse(
            "option dhcp-renewal-time 100; option dhcp-rebinding-time 200; default-lease-time 400;\n"
            "subnet6 2001:db8:1::/64 { }"
        )
        assert (plan.scopes[0].renew, plan.scopes[0].rebind) == (100, 200)
        cfg, *_rest = kea(plan)
        assert cfg["Dhcp6"]["subnet6"][0]["renew-timer"] == 100 and cfg["Dhcp6"]["subnet6"][0]["rebind-timer"] == 200

    def test_a_subnet_declared_twice_and_one_that_is_no_prefix(self):
        plan = parse(
            "subnet6 2001:db8:1::/64 { } subnet6 2001:DB8:1:0::/64 { } subnet6 nonsense { } subnet6 fe80::%e/64 { }"
        )
        assert len(plan.scopes) == 1
        assert said(plan.warnings, "declared twice") and len(said(plan.warnings, "is not a prefix")) == 2

    def test_an_ipv4_subnet_in_the_file_is_said(self):
        plan = parse("subnet 10.0.0.0 netmask 255.255.255.0 { range 10.0.0.5 10.0.0.9; }")
        assert plan.scopes == [] and said(plan.warnings, "IPv4 subnet")

    def test_the_comment_above_names_the_subnet(self):
        plan = parse("# Office LAN\nsubnet6 2001:db8:1::/64 { }\nsubnet6 2001:db8:2::/64 { }")
        assert [s.name for s in plan.scopes] == ["Office LAN", "2001:db8:2::/64"]

    def test_odd_input_never_raises(self):
        for text in [
            "",
            "{",
            "}",
            "subnet6",
            "subnet6 { }",
            "host { } class { }",
            "subnet6 2001:db8::/64 { pool6 { } range6; }",
        ]:
            parse(text)


class TestDhcpd6Options:
    def test_the_options_the_table_knows(self):
        plan = parse(
            'option dhcp6.name-servers 2001:db8::53, 2001:db8::54; option dhcp6.domain-search "a.example", "b.example";\n'
            "option dhcp6.sntp-servers 2001:db8::123; option dhcp6.info-refresh-time 600;\n"
            "subnet6 2001:db8:1::/64 { option dhcp6.preference 9; }"
        )
        assert plan.server_options == {
            23: "2001:db8::53, 2001:db8::54",
            24: "a.example, b.example",
            31: "2001:db8::123",
            32: "600",
        }
        assert plan.scopes[0].options == {7: "9"}

    @pytest.mark.parametrize(
        "statement,words",
        [
            ("option dhcp6.fqdn 1 2;", ("dhcp6.fqdn", "not in Jen's IPv6 option table")),
            ("option dhcp6.rapid-commit;", ("rapid-commit", "subnet's own")),
            ('option domain-name "x.example";', ("domain-name", "not a DHCPv6 option")),
            ("option space acme;", ("option space",)),
            ("option acme.x code 1 = text;", ("option definition",)),
        ],
    )
    def test_what_is_not_carried_is_a_note_with_its_line(self, statement, words):
        plan = parse(statement + "\nsubnet6 2001:db8:1::/64 { }")
        assert plan.server_options == {} and said(plan.warnings, "line 1", *words)

    def test_every_option_statement_of_every_fixture_is_carried_or_said(self):
        # never a silent drop: an `option` line is in the plan's options, is T1 or T2, or is named in a note by its line
        for name, (path, parser) in cases.CASES.items():
            if not path.endswith(".conf"):
                continue
            text = (cases.FIXTURES / path).read_text(encoding="utf-8")
            plan = parser(text.encode())
            carried = dict(plan.server_options)
            for scope in plan.scopes:
                carried.update(scope.options)
                for res in scope.reservations:
                    carried.update(res.options)
            for cls in plan.classes:
                carried.update(cls.options)
            for number, line in enumerate(text.splitlines(), start=1):
                match = re.match(r"\s*option\s+(\S+)", line)
                if not match or line.lstrip().startswith("#"):
                    continue
                option = match.group(1).rstrip(";")
                short = option[len("dhcp6.") :] if option.startswith("dhcp6.") else None
                code = isc6._DHCPD6_OPTION_CODES.get(short)
                in_note = any(f"line {number})" in w or f"line {number}:" in w for w in plan.warnings)
                assert (code in carried) or option in isc6._TIMER_OPTIONS or in_note, (
                    f"{name} line {number}: `{line.strip()}` is neither carried nor said"
                )


class TestDhcpd6Hosts:
    def test_a_host_by_its_duid_goes_to_the_subnet_of_its_address(self):
        plan = parse(
            "subnet6 2001:db8:1::/64 { } subnet6 2001:db8:2::/64 { }\n"
            "host a { host-identifier option dhcp6.client-id 00:01:00:01:aa:bb; fixed-address6 2001:db8:2::5; }"
        )
        (res,) = plan.scopes[1].reservations
        assert (res.id_name, res.identifier, res.addresses, res.hostname) == (
            "duid",
            "00:01:00:01:aa:bb",
            ["2001:db8:2::5"],
            "a",
        )
        assert plan.scopes[0].reservations == []

    def test_a_host_by_its_hardware_address_and_the_note_that_says_how_kea_learns_it(self):
        plan = parse(
            "subnet6 2001:db8:1::/64 { host b { hardware ethernet 0:16:3E:1:2:3; fixed-address6 2001:db8:1::7; } }"
        )
        (res,) = plan.scopes[0].reservations
        assert (res.id_name, res.identifier) == ("hw-address", "00:16:3e:01:02:03")
        assert said(plan.warnings, "mac-sources")

    def test_a_host_with_both_is_imported_by_its_duid(self):
        plan = parse(
            "subnet6 2001:db8:1::/64 { }\nhost c { hardware ethernet 00:16:3e:01:02:03;\n"
            " host-identifier option dhcp6.client-id 00:03:00:01:00:16:3e:01:02:03; fixed-address6 2001:db8:1::8; }"
        )
        assert plan.scopes[0].reservations[0].id_name == "duid" and said(plan.warnings, "imported by its DUID")

    def test_a_delegated_prefix_places_the_host_where_the_pool_is(self):
        plan = parse(
            "subnet6 2001:db8:1::/64 { }\nsubnet6 2001:db8:2::/64 { prefix6 2001:db8:a000:: 2001:db8:afff:: /48; }\n"
            "host cpe { host-identifier option dhcp6.client-id 00:03:00:01:01:02:03:04:05:06; fixed-prefix6 2001:db8:a00f::/48; }"
        )
        (res,) = plan.scopes[1].reservations
        assert res.prefixes == ["2001:db8:a00f::/48"] and res.addresses == []

    def test_a_prefix_only_host_written_inside_a_subnet6_stays_there(self):
        plan = parse(
            "subnet6 2001:db8:1::/64 { host cpe { host-identifier option dhcp6.client-id 00:03:00:01:01:02:03:04:05:06;"
            " fixed-prefix6 2001:db8:b000::/48; } }"
        )
        assert plan.scopes[0].reservations[0].prefixes == ["2001:db8:b000::/48"]

    def test_a_host_in_no_subnet_of_the_file_is_said_and_not_imported(self):
        plan = parse(
            "subnet6 2001:db8:1::/64 { }\n"
            "host far { host-identifier option dhcp6.client-id 00:01:00:01:aa:bb; fixed-address6 2001:db8:99::5; }"
        )
        assert plan.scopes[0].reservations == [] and said(plan.warnings, "host far", "in no subnet6")

    def test_an_address_outside_the_hosts_subnet_is_said_and_left_out(self):
        plan = parse(
            "subnet6 2001:db8:1::/64 { }\nhost two { host-identifier option dhcp6.client-id 00:01:00:01:aa:bb;"
            " fixed-address6 2001:db8:1::5, 2001:db8:77::5; }"
        )
        assert plan.scopes[0].reservations[0].addresses == ["2001:db8:1::5"]
        assert said(plan.warnings, "2001:db8:77::5", "left out")

    @pytest.mark.parametrize(
        "body,words",
        [
            ("fixed-address6 2001:db8:1::5;", ("no `host-identifier",)),
            ("host-identifier option dhcp6.client-id 00:01:00:01:aa:bb;", ("no fixed-address6",)),
            ("host-identifier option dhcp6.client-id zz; fixed-address6 2001:db8:1::5;", ("not a DUID",)),
            ("host-identifier v6relopt 1 dhcp6.interface-id 01:02; fixed-address6 2001:db8:1::5;", ("not imported",)),
            ("hardware token-ring 00:01:02:03:04:05; fixed-address6 2001:db8:1::5;", ("not ethernet",)),
            ("hardware ethernet 00:01:02:03:04:05; fixed-address 10.0.0.5;", ("DHCPv4 address",)),
        ],
    )
    def test_a_host_jen_cannot_reserve_is_said(self, body, words):
        plan = parse("subnet6 2001:db8:1::/64 { }\nhost h { " + body + " }")
        assert plan.scopes[0].reservations == [] and said(plan.warnings, "host h", *words)

    def test_a_groups_options_reach_its_hosts(self):
        plan = parse(
            "subnet6 2001:db8:1::/64 { }\ngroup { option dhcp6.name-servers 2001:db8::9;\n"
            " host g { host-identifier option dhcp6.client-id 00:01:00:01:aa:bb; fixed-address6 2001:db8:1::5; } }"
        )
        assert plan.scopes[0].reservations[0].options == {23: "2001:db8::9"}


class TestDhcpd6Classes:
    def test_a_match_on_the_whole_client_id(self):
        plan = parse(
            'class "one" { match if option dhcp6.client-id = 00:01:00:01:AA:BB; }\nsubnet6 2001:db8:1::/64 { }'
        )
        (cls,) = plan.classes
        assert cls.rules == [{"field": "duid", "op": "equals", "value": "00:01:00:01:aa:bb"}]
        assert d6.class_to_kea6(cls, "global")[0] == {"name": "one", "test": "option[1].hex == 0x00010001aabb"}

    def test_a_match_on_its_leading_bytes(self):
        plan = parse('class "ll" { match if substring(option dhcp6.client-id, 0, 4) = 00:03:00:01; }')
        assert d6.class_to_kea6(plan.classes[0], "global")[0]["test"] == "substring(option[1].hex,0,4) == 0x00030001"

    def test_two_matches_joined_by_or(self):
        plan = parse(
            'class "either" { match if option dhcp6.client-id = 00:01:02 or option dhcp6.client-id = 00:01:03; }'
        )
        assert plan.classes[0].combinator == "any" and len(plan.classes[0].rules) == 2

    @pytest.mark.parametrize(
        "match",
        [
            'option dhcp6.interface-id = "ge-0/0/1"',
            "hardware = 1:aa:bb:cc:dd:ee:ff",
            "substring(option dhcp6.client-id, 2, 2) = 00:01",
            "substring(option dhcp6.client-id, 0, 3) = 00:01",
            'option vendor-class-identifier = "x"',
        ],
    )
    def test_a_match_jen_does_not_read_is_not_guessed(self, match):
        plan = parse('class "c" { match if ' + match + "; }")
        assert plan.classes == [] and said(plan.warnings, "class 'c' not imported")

    def test_a_pool6_allowed_to_one_class_is_guarded_by_it(self):
        plan = parse(
            'class "phones" { match if substring(option dhcp6.client-id, 0, 2) = 00:03; }\n'
            'subnet6 2001:db8:1::/64 { pool6 { allow members of "phones"; range6 2001:db8:1::10 2001:db8:1::20;'
            " prefix6 2001:db8:100:: 2001:db8:1ff:: /48; } range6 2001:db8:1::100 2001:db8:1::200; }"
        )
        scope = plan.scopes[0]
        assert [(p.pool, p.guard) for p in scope.pools] == [
            ("2001:db8:1::10-2001:db8:1::20", "phones"),
            ("2001:db8:1::100-2001:db8:1::200", None),
        ]
        assert scope.pd_pools[0].guard == "phones" and plan.classes[0].referenced

    def test_a_pool6_denied_to_a_class_is_guarded_by_a_class_that_is_everyone_else(self):
        plan = parse(
            'class "phones" { match if substring(option dhcp6.client-id, 0, 2) = 00:03; }\n'
            'subnet6 2001:db8:1::/64 { pool6 { deny members of "phones"; range6 2001:db8:1::10 2001:db8:1::20; } }'
        )
        assert plan.scopes[0].pools[0].guard == "not_phones"
        made = next(c for c in plan.classes if c.name == "not_phones")
        assert made.requires == ["phones"] and made.negate
        assert d6.class_to_kea6(made, "global")[0]["test"] == "not (member('phones'))"

    def test_a_pool6_that_names_a_class_jen_could_not_import_is_open_and_says_so(self):
        plan = parse(
            'class "port" { match if option dhcp6.interface-id = "x"; }\n'
            'subnet6 2001:db8:1::/64 { pool6 { allow members of "port"; range6 2001:db8:1::10 2001:db8:1::20; }'
            ' pool6 { allow members of "ghost"; range6 2001:db8:1::30 2001:db8:1::40; } }'
        )
        assert [p.guard for p in plan.scopes[0].pools] == [None, None]
        assert said(plan.warnings, "'port'", "pool imported unguarded")
        assert said(plan.warnings, "'ghost'", "not declared before")


# ── to_kea6 ──────────────────────────────────────────────────────────────────


class TestToKea6:
    def plan(self):
        return cases.plan("dhcpd6-classes")

    def test_the_callers_configuration_is_never_changed(self):
        existing = {"Dhcp6": {"subnet6": [], "option-data": []}}
        before = copy.deepcopy(existing)
        kea(self.plan(), existing)
        assert existing == before

    def test_the_candidate_of_the_classes_fixture(self):
        cfg, rows, declare, report = kea(self.plan())
        section = cfg["Dhcp6"]
        assert [c["name"] for c in section["client-classes"]] == ["phones", "lab-bench", "not_phones"]
        (network,) = section["shared-networks"]
        a, b = network["subnet6"]
        assert network["name"] == "campus" and (a["id"], b["id"]) == (10, 11)
        assert [p.get("client-classes") for p in a["pools"]] == [["phones"], ["not_phones"]]
        assert a["pd-pools"] == [
            {"prefix": "2001:db8:1a00::", "prefix-len": 40, "delegated-len": 48, "client-classes": ["not_phones"]}
        ]
        assert (a["valid-lifetime"], a["preferred-lifetime"]) == (7200, 4500)
        assert (b["valid-lifetime"], b["preferred-lifetime"]) == (7200, 1800)
        assert declare == {
            10: {"name": "Building A", "cidr": "2001:db8:10:a::/64"},
            11: {"name": "Building B", "cidr": "2001:db8:10:b::/64"},
        }
        assert [(r["subnet-id"], r.get("duid"), r.get("hw-address")) for r in rows] == [
            (11, None, "00:16:3e:11:22:33"),
            (11, "00:02:00:00:0d:e9:65:78:61:6d:70:6c:65", None),
        ]
        assert said(report, "Building A", "mapped to subnet 10", "3 guarded pools")

    def test_a_reservation_row_is_the_one_the_page_builds(self):
        from jen.services.kea_store import host6_writes

        _cfg, rows, _declare, _report = kea(cases.plan("dhcpd6-basic"))
        row = dict(rows[1])
        assert row.pop("subnet-id") == 10
        assert row == host6_writes.reservation6(
            "duid", "0003000100" + "1b21aabbcc", "cpe-router", ["2001:db8:0:1::200"], ["2001:db8:0:a00::/56"]
        )

    def test_an_unticked_subnet_is_left_out_and_one_member_is_no_shared_network(self):
        plan = self.plan()
        cfg, rows, declare, _report = kea(plan, scopes={"s1": True, "s2": False})
        assert "shared-networks" not in cfg["Dhcp6"] and [s["id"] for s in cfg["Dhcp6"]["subnet6"]] == [10]
        assert rows == [] and list(declare) == [10]

    def test_a_class_a_guard_needs_is_made_with_the_box_unticked_and_the_rest_are_not(self):
        cfg, *_rest = kea(self.plan(), classes=False)
        assert [c["name"] for c in cfg["Dhcp6"]["client-classes"]] == ["phones", "not_phones"]

    def test_with_the_guarded_subnet_unticked_and_the_box_unticked_no_class_is_made(self):
        cfg, *_rest = kea(self.plan(), classes=False, scopes={"s1": False, "s2": True})
        assert "client-classes" not in cfg["Dhcp6"]

    def test_a_class_kea_already_has_under_that_name_is_kept(self):
        existing = {"Dhcp6": {"client-classes": [{"name": "phones", "test": "member('ALL')"}]}}
        cfg, _rows, _declare, report = kea(self.plan(), existing)
        assert cfg["Dhcp6"]["client-classes"][0] == {"name": "phones", "test": "member('ALL')"}
        assert said(report, "class 'phones' already exists", "kept as it is")

    def test_global_options_only_when_chosen_and_one_kea_has_is_kept(self):
        plan = self.plan()
        assert "option-data" not in kea(plan, server_options=False)[0]["Dhcp6"]
        held = {"name": "dns-servers", "code": 23, "space": "dhcp6", "csv-format": True, "data": "2001:db8::1"}
        cfg, _rows, _declare, report = kea(plan, {"Dhcp6": {"option-data": [dict(held)]}})
        assert cfg["Dhcp6"]["option-data"][0] == held and len(cfg["Dhcp6"]["option-data"]) == 2
        assert said(report, "server option 23 already present")

    def test_a_prefix_kea_has_and_one_that_overlaps_are_skipped(self):
        existing = {
            "Dhcp6": {"subnet6": [{"id": 1, "subnet": "2001:db8:10:a::/64"}, {"id": 2, "subnet": "2001:db8:10:b::/72"}]}
        }
        cfg, rows, declare, report = kea(self.plan(), existing)
        assert [s["id"] for s in cfg["Dhcp6"]["subnet6"]] == [1, 2] and declare == {} and rows == []
        assert said(report, "2001:db8:10:a::/64 already exists") and said(report, "overlaps 2001:db8:10:b::/72")

    def test_an_id_kea_already_uses_is_skipped(self):
        existing = {"Dhcp6": {"subnet6": [{"id": 10, "subnet": "2001:db8:ffff::/64"}]}}
        _cfg, _rows, declare, report = kea(self.plan(), existing)
        assert list(declare) == [11] and said(report, "could not add subnet 10 (idexists)")

    def test_a_row_with_no_id_is_skipped(self):
        plan = self.plan()
        names = {"s1": {"id": None, "name": "x"}, "s2": {"id": 5, "name": "y"}}
        _cfg, _rows, declare, report = d6.to_kea6(plan, {"Dhcp6": {}}, names, {"scopes": {}})
        assert list(declare) == [5] and said(report, "no subnet id chosen")

    def test_a_second_reservation_of_a_client_or_of_an_address_is_said(self):
        plan = parse(
            "subnet6 2001:db8:1::/64 { }\n"
            "host a { host-identifier option dhcp6.client-id 00:01:00:01:aa:bb; fixed-address6 2001:db8:1::5; }\n"
            "host b { host-identifier option dhcp6.client-id 00:01:00:01:aa:bb; fixed-address6 2001:db8:1::6; }\n"
            "host c { host-identifier option dhcp6.client-id 00:01:00:01:aa:cc; fixed-address6 2001:db8:1::5; }\n"
        )
        _cfg, rows, _declare, report = kea(plan)
        assert len(rows) == 1 and said(report, "second reservation") and said(report, "an earlier one has")

    def test_a_name_with_a_comma_is_adjusted_for_jens_record(self):
        plan = parse("subnet6 2001:db8:1::/64 { }")
        names = {"s1": {"id": 3, "name": "East, upper"}}
        _cfg, _rows, declare, report = d6.to_kea6(plan, {"Dhcp6": {}}, names, {"scopes": {}})
        assert declare[3]["name"] == "East upper" and said(report, "adjusted")


class TestLifetimes:
    def scope(self, **kw):
        return d6.Scope6(key="s1", prefix="2001:db8:1::/64", name="x", **kw)

    def test_preferred_longer_than_valid_is_written_as_valid_and_said(self):
        mapped = d6.scope_to_subnet6(self.scope(valid=100, preferred=200), 1)
        assert mapped.subnet["preferred-lifetime"] == 100 and said(mapped.warnings, "longer than the valid lifetime")

    def test_a_maximum_shorter_than_valid_is_not_written_and_said(self):
        mapped = d6.scope_to_subnet6(self.scope(valid=100, preferred=50, max_valid=60), 1)
        assert "max-valid-lifetime" not in mapped.subnet and said(
            mapped.warnings, "maximum lifetime 60s is not written"
        )

    @pytest.mark.parametrize("renew,rebind", [(200, 100), (100, None), (100, 900), (100, 100)])
    def test_timers_kea_would_refuse_are_not_written_and_said(self, renew, rebind):
        mapped = d6.scope_to_subnet6(self.scope(valid=500, preferred=300, renew=renew, rebind=rebind), 1)
        assert "renew-timer" not in mapped.subnet and "rebind-timer" not in mapped.subnet
        assert said(mapped.warnings, "renew and rebind times")

    def test_no_lifetime_is_left_to_kea(self):
        mapped = d6.scope_to_subnet6(self.scope(), 1)
        assert mapped.subnet == {"id": 1, "subnet": "2001:db8:1::/64"} and mapped.warnings == []

    def test_two_pools_that_overlap_are_one_pool_and_a_note(self):
        scope = self.scope(pools=[d6.Pool6("2001:db8:1::/80"), d6.Pool6("2001:db8:1::5-2001:db8:1::9")])
        mapped = d6.scope_to_subnet6(scope, 1)
        assert mapped.subnet["pools"] == [{"pool": "2001:db8:1::/80"}] and said(mapped.warnings, "overlaps a pool")


# ── every fixture, whole ─────────────────────────────────────────────────────


class TestEveryFixture:
    @pytest.mark.parametrize("name", sorted(cases.CASES))
    def test_the_candidate_holds_every_subnet_and_its_reservations(self, name):
        doc = cases.candidate(name, BASE)
        subnets = list(doc.get("subnet6") or [])
        for network in doc.get("shared-networks") or []:
            subnets.extend(network["subnet6"])
        assert len(subnets) == len(cases.plan(name).scopes) > 0
        assert doc["interfaces-config"] == {"interfaces": []}
        _cfg, rows, _declare, _report = cases.mapped(name, BASE)
        assert sum(len(s.get("reservations") or []) for s in subnets) == len(rows)
        for subnet in subnets:
            assert subnet["id"] >= cases.FIRST_ID
            if "preferred-lifetime" in subnet and "valid-lifetime" in subnet:
                assert subnet["preferred-lifetime"] <= subnet["valid-lifetime"]

    def test_the_counts_of_the_three_dhcpd6_fixtures(self):
        got = {}
        for name in ("dhcpd6-basic", "dhcpd6-classes", "dhcpd6-stateless"):
            plan = cases.plan(name)
            got[name] = (
                len(plan.scopes),
                sum(len(s.pools) for s in plan.scopes),
                sum(len(s.pd_pools) for s in plan.scopes),
                sum(len(s.reservations) for s in plan.scopes),
                len(plan.classes),
            )
        assert got == {
            "dhcpd6-basic": (2, 2, 4, 2, 0),
            "dhcpd6-classes": (2, 3, 1, 2, 3),
            "dhcpd6-stateless": (2, 1, 3, 0, 0),
        }


# ── the Windows export ───────────────────────────────────────────────────────

SYNTHETIC = ROOT / "tests/fixtures/windows-dhcp-export-ipv6-synthetic.xml"


def export(scopes_xml: str, extra: str = "") -> bytes:
    return (
        '<DHCPServer xmlns="http://schemas.microsoft.com/windows/DHCPServer"><IPv6 xmlns="">'
        f"{extra}<Scopes>{scopes_xml}</Scopes></IPv6></DHCPServer>"
    ).encode()


class TestWindowsExport:
    def test_the_fixture_says_in_its_name_and_in_its_first_lines_that_it_is_synthetic(self):
        assert "synthetic" in SYNTHETIC.name
        assert "SYNTHETIC. This is NOT the export of a real Windows DHCP server." in SYNTHETIC.read_text(
            encoding="utf-8"
        )

    def test_the_first_note_of_every_plan_is_the_unchecked_sentence(self):
        for data in (SYNTHETIC.read_bytes(), export(""), b"<DHCPServer/>"):
            assert win6.parse_export6(data).warnings[0] == win6.UNCHECKED
        assert "has not yet been checked against an export of a real server with IPv6 scopes" in win6.UNCHECKED

    def test_the_synthetic_export(self):
        plan = win6.parse_export6(SYNTHETIC.read_bytes())
        assert [(s.prefix, s.name, s.active) for s in plan.scopes] == [
            ("2001:db8:100:1::/64", "Head office", True),
            ("2001:db8:100:2::/64", "Warehouse, east", True),
            ("2001:db8:100:3::/64", "Decommissioned lab", False),
        ]
        head, warehouse, _lab = plan.scopes
        assert (head.preferred, head.valid, head.renew, head.rebind) == (691200, 1036800, 345600, 552960)
        assert [p.pool for p in head.pools] == ["2001:db8:100:1::1:0-2001:db8:100:1:fffe:ffff:ffff:ffff"]
        assert [p.pool for p in warehouse.pools] == ["2001:db8:100:2::/64"]
        assert warehouse.options == {7: "10"}  # the scope's Preference
        assert head.options == {23: "2001:db8:100:1::53", 24: "hq.corp.example.com,corp.example.com", 200: "HQ-0001"}
        assert plan.server_options == {23: "2001:db8:53::1,2001:db8:53::2", 24: "corp.example.com"}
        first, second = head.reservations
        assert first.identifier == "00:01:00:01:2a:7c:11:22:00:15:5d:01:02:03"
        assert first.addresses == ["2001:db8:100:1::10", "2001:db8:100:1::11"]  # one DUID, two IAIDs: one reservation
        assert first.options == {23: "2001:db8:100:1::54"}
        assert (second.hostname, second.addresses) == ("Front-Desk-Printer", ["2001:db8:100:1::20"])
        for words in (
            ("option 31", "vendor or user class"),
            ("second reservation of one DUID",),
            ("broken", "not a DUID"),
            ("elsewhere", "outside the scope's prefix"),
            ("Inactive in Windows",),
            ("IAIDs are not carried",),
            ("class registration",),
        ):
            assert said(plan.warnings, *words), words

    def test_an_inactive_scope_is_unticked_by_default_and_the_unknown_option_is_said_at_the_mapping(self):
        plan = win6.parse_export6(SYNTHETIC.read_bytes())
        cfg, rows, declare, report = kea(plan)
        assert sorted(declare) == [10, 11] and len(rows) == 2
        assert said(report, "option 200", "not in Jen's IPv6 option table")
        assert declare[11]["name"] == "Warehouse east"

    def test_the_real_export_in_the_tree_has_no_ipv6_scope(self):
        plan = win6.parse_export6((ROOT / "tests/fixtures/windows-dhcp-export-real.xml").read_bytes())
        assert plan.scopes == [] and plan.warnings[-1] == "No IPv6 scopes found in the export."
        assert [r["name"] for r in plan.registrations] == ["Microsoft Windows Options"]

    def test_a_field_is_read_as_an_element_or_as_an_attribute_and_the_prefix_under_either_name(self):
        as_elements = export(
            "<Scope><Prefix>2001:db8:5::</Prefix><Name>e</Name><ValidLifetime>01:00:00</ValidLifetime></Scope>"
        )
        as_attributes = export('<Scope ScopeId="2001:db8:5::" Name="e" ValidLifetime="01:00:00" />')
        for data in (as_elements, as_attributes):
            (scope,) = win6.parse_export6(data).scopes
            assert (scope.prefix, scope.name, scope.valid) == ("2001:db8:5::/64", "e", 3600)

    def test_a_scope_with_no_prefix_is_said_and_skipped(self):
        plan = win6.parse_export6(export("<Scope><Name>lost</Name></Scope><Scope><Prefix>10.0.0.0</Prefix></Scope>"))
        assert plan.scopes == [] and len(said(plan.warnings, "missing or invalid Prefix")) == 2

    def test_a_duration_jen_cannot_read_is_left_to_kea_and_said(self):
        plan = win6.parse_export6(
            export("<Scope><Prefix>2001:db8:5::</Prefix><ValidLifetime>Infinite</ValidLifetime></Scope>")
        )
        assert plan.scopes[0].valid is None and said(plan.warnings, "ValidLifetime", "left to Kea's default")

    def test_exclusions_that_cover_the_prefix_leave_no_pool(self):
        plan = win6.parse_export6(
            export(
                "<Scope><Prefix>2001:db8:5::</Prefix><ExclusionRanges><IPRange><StartRange>2001:db8:5::</StartRange>"
                "<EndRange>2001:db8:5:0:ffff:ffff:ffff:ffff</EndRange></IPRange></ExclusionRanges></Scope>"
            )
        )
        assert plan.scopes[0].pools == [] and said(plan.warnings, "cover the whole prefix")

    def test_an_exclusion_in_the_middle_makes_two_pools(self):
        plan = win6.parse_export6(
            export(
                "<Scope><Prefix>2001:db8:5::</Prefix><ExclusionRanges><IPRange><StartRange>2001:db8:5::100</StartRange>"
                "<EndRange>2001:db8:5::1ff</EndRange></IPRange></ExclusionRanges></Scope>"
            )
        )
        assert [p.pool for p in plan.scopes[0].pools] == [
            "2001:db8:5::-2001:db8:5::ff",
            "2001:db8:5::200-2001:db8:5:0:ffff:ffff:ffff:ffff",
        ]

    def test_hostile_xml_is_refused_by_the_parser(self):
        with pytest.raises(Exception):  # noqa: B017 - whatever defusedxml raises; the route turns it into a sentence
            win6.parse_export6((ROOT / "tests/fixtures/billion-laughs.xml").read_bytes())

    def test_the_ipv4_importer_reads_the_same_file_as_it_always_did(self):
        from jen.services import win_dhcp_import as win4

        plan = win4.parse_export(SYNTHETIC.read_bytes())
        assert plan.scopes == [] and "IPv6 scopes are not imported (IPv4 only)" in plan.warnings


# ── the pages say what was not checked ───────────────────────────────────────


class TestThePagesSayIt:
    def test_the_windows_upload_page_prints_the_unchecked_sentence(self):
        text = (ROOT / "templates/import_windows6.html").read_text(encoding="utf-8")
        assert "{{ unchecked }}" in text and "Not yet checked against a real server" in text

    def test_no_script_and_no_inline_handler_in_the_new_templates(self):
        for name in ("import_isc6.html", "import_windows6.html", "import6_review.html"):
            text = (ROOT / "templates" / name).read_text(encoding="utf-8")
            assert "<script" not in text and not re.search(r"\son[a-z]+=", text)

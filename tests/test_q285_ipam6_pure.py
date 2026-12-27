"""
tests/test_q285_ipam6_pure.py
─────────────────────────────
Q285 lane 11, IPAM Lite 1.10.0: the IPv6 prefix view, the parts that need no database.

    py -m pytest --noconftest tests/test_q285_ipam6_pure.py -q

  TestOneSpellingOfAnAddress        `_canon6`: two spellings are one address; a zone index, a prefix length and IPv4 are refused
  TestADuid                         `_normalize_duid`, `_duid_text`
  TestSizesAreArithmetic            `_size_text`, `_prefix_sizes`; the IPv6 half of the plugin never walks a network
  TestPoolsOfAnIpv6Subnet           `subnet_context.parse_pool6`, `parse_pd_pool6`, `subnet6_context` on an explicit configuration
  TestWhatASubnetHolds              `_kea6_sets`: the subnet's own rows, a global reservation where its address falls, prefixes
  TestWhatAConflictIs               `_conflict6` and `_designation_blocker6`, each rule with its control
  TestTheList                       `_prefix_rows`, `_count_rows6`, `_match6`
  TestTheImportParserTakesAFamily   `_parse_import_rows`: an IPv4 file parses to what it always did; a file says its family
  TestEveryStatementNamesItsFamily  WHOLE TREE: every SQL statement of a bundled plugin on IPAM's three tables names `family`
  TestTheManifest                   13 new migrations, one plain statement each, the new key before the old key goes
  TestTheTemplates                  no script, no inline style, no inline handler; the IPv6 section is inside the IPv6 gate
  TestThePluginApiAdditions         the four names of `jen.plugin_api`, IPv6 off and on, with the access rule stood in

Nothing of Kea, the database or Flask's request is used here; `tests/test_q285_ipam6.py` is the same code on the real ones.
"""

import ast
import importlib.util
import ipaddress
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = json.loads((ROOT / "plugins" / "ipam" / "manifest.json").read_text(encoding="utf-8"))
NET = ipaddress.IPv6Network("2001:db8:285:a::/64")
DUID_A = "000300015254000000a1"
DUID_B = "000300015254000000b2"


def _load():
    name = "q285_pure_ipam"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, ROOT / "plugins" / "ipam" / "plugin.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def ipam():
    return _load()


def _entry(status="static", duid="", mac="", **more):
    return {"entry_status": status, "is_static": 1 if status == "static" else 0, "duid": duid, "mac": mac, **more}


def _holder(duid="", mac="", hostname="", prefix=False, lease_type=""):
    return {"hostname": hostname, "duid": duid, "mac": mac, "lease_type": lease_type, "prefix": prefix}


class TestOneSpellingOfAnAddress:
    @pytest.mark.parametrize(
        "spelled",
        [
            "2001:db8:285:a::5",
            "2001:DB8:285:A::5",
            "2001:0db8:0285:000a:0000:0000:0000:0005",
            " 2001:db8:285:a:0:0:0:5 ",
        ],
    )
    def test_every_spelling_is_the_one_form(self, ipam, spelled):
        assert ipam._canon6(spelled) == "2001:db8:285:a::5"

    @pytest.mark.parametrize(
        "bad", ["", None, "fe80::1%eth0", "2001:db8::/64", "2001:db8::5/128", "10.0.0.5", "nas", "::g"]
    )
    def test_what_is_not_a_plain_ipv6_address_is_refused(self, ipam, bad):
        assert ipam._canon6(bad) is None

    def test_control_the_plain_text_of_two_spellings_differs(self):
        """What `_canon6` is for: stored as typed, these would be two rows."""
        assert "2001:DB8:285:A::5" != "2001:db8:285:a::5"


class TestADuid:
    def test_colons_dashes_case_and_a_prefix_are_one_duid(self, ipam):
        for text in (
            "00:03:00:01:52:54:00:00:00:A1",
            "00-03-00-01-52-54-00-00-00-a1",
            DUID_A.upper(),
            "duid:" + DUID_A,
        ):
            assert ipam._normalize_duid(text) == DUID_A
        assert ipam._duid_text(DUID_A) == "00:03:00:01:52:54:00:00:00:a1"

    def test_blank_is_no_duid_and_garbled_is_refused(self, ipam):
        assert ipam._normalize_duid("") == "" and ipam._normalize_duid(None) == ""
        for bad in ("zz", "abc", "00:0g", "ab" * 131, ":"):
            assert ipam._normalize_duid(bad) is None, bad
        assert ipam._normalize_duid("ab" * 130) == "ab" * 130  # 130 bytes, the longest a DUID is


class TestSizesAreArithmetic:
    def test_a_short_number_is_the_number_and_a_long_one_a_power_of_two(self, ipam):
        assert ipam._size_text(254) == "254"
        assert ipam._size_text(65_536) == "65,536"
        assert ipam._size_text(1 << 64) == "2^64"
        assert ipam._size_text(3 << 62) == "about 2^63"
        assert ipam._size_text(1 << 128) == "2^128"

    def test_a_slash_64_and_its_pools(self, ipam):
        ctx = {
            "pools": [(int(NET.network_address) + 0x100, int(NET.network_address) + 0x1FF, "a - b")],
            "pd_pools": [
                {"prefix": "2001:db8:285:b000::", "prefix_len": 52, "delegated_len": 60, "first": 0, "last": 0}
            ],
        }
        sizes = ipam._prefix_sizes(NET, ctx)
        assert sizes["addresses"] == "2^64"
        assert sizes["pools"] == [{"text": "a - b", "size": "256"}]
        assert sizes["pd_pools"] == [{"text": "2001:db8:285:b000::/52", "delegated_len": 60, "size": "256"}]

    def test_the_ipv6_half_never_walks_a_network(self):
        """A /64 holds 2^64 addresses: nothing of the IPv6 half may call `.hosts()` or loop over a network or a range of one."""
        src = (ROOT / "plugins" / "ipam" / "plugin.py").read_text(encoding="utf-8")
        start = src.index("# ── IPv6: the prefix view (v1.10.0)")
        end = src.index("# ── Investigation provider (v1.7.0")
        half = src[start:end]
        assert len(half) > 10_000
        tree = ast.parse(half)
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute):
                assert node.attr not in ("hosts", "subnets", "num_addresses"), f"line {node.lineno}: .{node.attr}"
            if isinstance(node, (ast.For, ast.comprehension)):
                iterated = ast.unparse(node.iter)
                # the one range of the half walks the hex digits of a DUID
                assert "network" not in iterated, iterated
                assert not iterated.startswith("range(") or iterated == "range(0, len(hexed), 2)", iterated


class TestPoolsOfAnIpv6Subnet:
    def test_an_address_pool_as_a_range_and_as_a_prefix(self):
        from jen.services import subnet_context as sc

        first, last, text = sc.parse_pool6("2001:DB8:285:A::100 - 2001:db8:285:a::1ff", NET)
        assert last - first + 1 == 256 and text == "2001:db8:285:a::100 - 2001:db8:285:a::1ff"
        first, last, text = sc.parse_pool6("2001:db8:285:a:8000::/65", NET)
        assert last - first + 1 == 1 << 63 and text == "2001:db8:285:a:8000::/65"

    @pytest.mark.parametrize(
        "bad",
        [
            "",
            None,
            "nonsense",
            "2001:db8:285:b::1 - 2001:db8:285:b::9",
            "2001:db8:285:a::9 - 2001:db8:285:a::1",
            "2001:db8::/32",
        ],
    )
    def test_a_pool_that_is_not_one_or_lies_outside_the_subnet_is_none(self, bad):
        from jen.services import subnet_context as sc

        assert sc.parse_pool6(bad, NET) is None

    def test_a_prefix_delegation_pool(self):
        from jen.services import subnet_context as sc

        pd = sc.parse_pd_pool6({"prefix": "2001:db8:285:b000::", "prefix-len": 52, "delegated-len": 60})
        assert (pd["prefix"], pd["prefix_len"], pd["delegated_len"]) == ("2001:db8:285:b000::", 52, 60)
        assert pd["last"] - pd["first"] + 1 == 1 << 76 and pd["text"] == "2001:db8:285:b000::/52 delegating /60"
        for bad in (
            None,
            "x",
            {},
            {"prefix": "x", "prefix-len": 52, "delegated-len": 60},
            {"prefix": "2001:db8::", "prefix-len": 60, "delegated-len": 52},
        ):
            assert sc.parse_pd_pool6(bad) is None, bad

    @pytest.fixture
    def one_subnet(self, monkeypatch):
        from jen import extensions
        from jen.services import kea6

        monkeypatch.setattr(extensions, "SUBNET6_MAP", {7: {"name": "lab6", "cidr": "2001:DB8:285:A::/64"}})
        monkeypatch.setattr(
            extensions,
            "KEA_SERVERS",
            [{"ssh_host": "2001:db8:285:a::53", "api_url": "http://[2001:db8:285:a::54]:8000"}],
        )
        monkeypatch.setattr(kea6, "is_ipv6_enabled", lambda: True)
        return {
            "subnet6": [
                {
                    "id": 7,
                    "subnet": "2001:db8:285:a::/64",
                    "pools": [{"pool": "2001:db8:285:a::100 - 2001:db8:285:a::1ff"}, {"pool": "garbled"}],
                    "pd-pools": [{"prefix": "2001:db8:285:b000::", "prefix-len": 52, "delegated-len": 60}],
                    "option-data": [
                        {"name": "dns-servers", "code": 23, "data": "2001:db8:285:a::1, 2001:4860:4860::8888"}
                    ],
                }
            ]
        }

    def test_the_context_of_a_subnet_from_an_explicit_configuration(self, one_subnet):
        from jen.services import subnet_context as sc

        ctx = sc.subnet6_context(7, dhcp6_cfg=one_subnet)
        assert ctx["cidr"] == "2001:db8:285:a::/64" and ctx["prefixlen"] == 64 and ctx["config_read"] is True
        assert [text for _f, _l, text in ctx["pools"]] == ["2001:db8:285:a::100 - 2001:db8:285:a::1ff"]
        assert [p["text"] for p in ctx["pd_pools"]] == ["2001:db8:285:b000::/52 delegating /60"]
        assert ctx["dns"] == ["2001:db8:285:a::1", "2001:4860:4860::8888"]
        assert ctx["infrastructure"] == {
            "2001:db8:285:a::1": "dns",
            "2001:db8:285:a::53": "kea-server",
            "2001:db8:285:a::54": "kea-server",
        }
        assert "gateways" not in ctx and "broadcast" not in ctx

    def test_unknown_ids_and_ipv6_off_are_none(self, one_subnet, monkeypatch):
        from jen.services import kea6
        from jen.services import subnet_context as sc

        assert sc.subnet6_context(8, dhcp6_cfg=one_subnet) is None
        assert sc.subnet6_context("x", dhcp6_cfg=one_subnet) is None
        monkeypatch.setattr(kea6, "is_ipv6_enabled", lambda: False)
        assert sc.subnet6_context(7, dhcp6_cfg=one_subnet) is None

    def test_a_configuration_that_was_not_read_says_so(self, one_subnet, monkeypatch):
        from jen.services import subnet_context as sc

        monkeypatch.setattr(sc, "dhcp6_config", lambda force=False: None)
        ctx = sc.subnet6_context(7)
        assert ctx["config_read"] is False and ctx["pools"] == [] and ctx["pd_pools"] == []


class TestWhatASubnetHolds:
    LEASES = [
        {
            "address": "2001:DB8:285:A::10",
            "prefix_len": 128,
            "lease_type": "IA_NA",
            "duid_hex": DUID_A.upper(),
            "mac_hex": "5254000000A1",
            "hostname": "nas",
            "subnet_id": 5,
        },
        {
            "address": "2001:db8:285:8100::",
            "prefix_len": 56,
            "lease_type": "IA_PD",
            "duid_hex": DUID_A.upper(),
            "mac_hex": "",
            "hostname": "",
            "subnet_id": 5,
        },
        {
            "address": "2001:db8:285:b::10",
            "prefix_len": 128,
            "lease_type": "IA_NA",
            "duid_hex": DUID_B.upper(),
            "mac_hex": "",
            "hostname": "far",
            "subnet_id": 6,
        },
    ]
    RESERVATIONS = [
        {
            "addresses": ("2001:db8:285:a::50",),
            "prefixes": ("2001:db8:285:9000::/56",),
            "hostname": "tv",
            "ident_hex": DUID_B.upper(),
            "ident_type": 1,
            "subnet_id": 5,
        },
        {
            "addresses": ("2001:db8:285:a::60", "2001:db8:285:c::60"),
            "prefixes": ("2001:db8:285:a000::/56",),
            "hostname": "roam",
            "ident_hex": "5254000000C3",
            "ident_type": 0,
            "subnet_id": None,
        },
        {
            "addresses": ("2001:db8:285:b::50",),
            "prefixes": (),
            "hostname": "far-res",
            "ident_hex": DUID_B.upper(),
            "ident_type": 1,
            "subnet_id": 6,
        },
    ]

    def test_the_subnets_own_rows_and_a_global_reservation_where_it_falls(self, ipam):
        leases, reservations = ipam._kea6_sets(5, NET, self.LEASES, self.RESERVATIONS)
        assert set(leases) == {"2001:db8:285:a::10", "2001:db8:285:8100::/56"}
        assert leases["2001:db8:285:a::10"] == {
            "hostname": "nas",
            "duid": DUID_A,
            "mac": "52:54:00:00:00:a1",
            "lease_type": "IA_NA",
            "prefix": False,
        }
        assert leases["2001:db8:285:8100::/56"]["prefix"] is True
        # the subnet's reservation with its prefix; the global one's address INSIDE this prefix, not its second address, not its prefix
        assert set(reservations) == {"2001:db8:285:a::50", "2001:db8:285:9000::/56", "2001:db8:285:a::60"}
        assert reservations["2001:db8:285:a::50"]["duid"] == DUID_B and reservations["2001:db8:285:a::50"]["mac"] == ""
        assert (
            reservations["2001:db8:285:a::60"]["mac"] == "52:54:00:00:00:c3"
            and reservations["2001:db8:285:a::60"]["duid"] == ""
        )

    def test_ja_a_withheld_global_reservation_takes_its_address_and_holds_nothing(self, ipam):
        """Q286 JA: what `jen.plugin_api` gives a caller without every subnet - the address counts, nobody is named."""
        hidden = dict(self.RESERVATIONS[1], hostname="", ident_hex="", ident_type=0, withheld=True)
        _leases, reservations = ipam._kea6_sets(5, NET, [], [hidden])
        assert reservations == {
            "2001:db8:285:a::60": {
                "hostname": "",
                "duid": "",
                "mac": "",
                "lease_type": "",
                "prefix": False,
                "withheld": True,
                "global": True,
            }
        }
        rows = ipam._prefix_rows({}, reservations, {}, {"pools": [], "pd_pools": []})
        assert [(r["status"], r["hostname"], r["who"]) for r in rows] == [("reserved", ipam.NOT_SHOWN, "")]

    def test_a_subnet_id_is_this_familys_numbering_only(self, ipam):
        """Subnet 6 here is an IPv6 subnet id; nothing is taken from subnet 5's rows for it."""
        leases, reservations = ipam._kea6_sets(
            6, ipaddress.IPv6Network("2001:db8:285:b::/64"), self.LEASES, self.RESERVATIONS
        )
        assert set(leases) == {"2001:db8:285:b::10"} and set(reservations) == {"2001:db8:285:b::50"}


class TestWhatAConflictIs:
    def test_an_entry_that_names_its_client(self, ipam):
        mine, theirs = _holder(duid=DUID_A), _holder(duid=DUID_B)
        entry = _entry(duid=DUID_A)
        assert ipam._conflict6(entry, None, mine) == ""  # the client's own reservation
        assert ipam._conflict6(entry, mine, None) == ""  # the client's own lease
        assert ipam._conflict6(entry, mine, mine) == ""
        assert ipam._conflict6(entry, None, theirs) == "reservation"
        assert ipam._conflict6(entry, theirs, None) == "lease"
        assert ipam._conflict6(entry, theirs, mine) == "lease"  # reserved for it, held by another

    def test_a_client_named_by_its_mac(self, ipam):
        entry = _entry(mac="52:54:00:00:00:a1")
        assert ipam._conflict6(entry, _holder(mac="52:54:00:00:00:a1", duid=DUID_B), None) == ""
        assert ipam._conflict6(entry, _holder(mac="52:54:00:00:00:b2"), None) == "lease"
        assert (
            ipam._conflict6(entry, _holder(duid=DUID_B), None) == "lease"
        )  # a holder with no MAC is not known to be it

    def test_an_entry_that_names_nobody_keeps_the_ipv4_rule(self, ipam):
        entry = _entry()
        assert ipam._conflict6(entry, _holder(duid=DUID_B), None) == "lease"
        assert ipam._conflict6(entry, _holder(duid=DUID_B), _holder(duid=DUID_B)) == ""
        assert ipam._conflict6(entry, None, _holder(duid=DUID_B)) == ""

    def test_control_a_note_and_no_entry_are_never_a_conflict(self, ipam):
        theirs = _holder(duid=DUID_B)
        assert ipam._conflict6(_entry(status="available", duid=DUID_A), theirs, theirs) == ""
        assert ipam._conflict6(None, theirs, theirs) == ""
        assert ipam._conflict6(_entry(status="planned", duid=DUID_A), theirs, None) == "lease"

    def test_what_may_be_newly_designated(self, ipam):
        ip = "2001:db8:285:a::50"
        reserved, leased = {ip: _holder(duid=DUID_B)}, {ip: _holder(duid=DUID_B, mac="52:54:00:00:00:b2")}
        nobody, other, same = {"duid": "", "mac": ""}, {"duid": DUID_A, "mac": ""}, {"duid": DUID_B, "mac": ""}
        assert "Kea reservation" in ipam._designation_blocker6(ip, "static", nobody, {}, reserved, None)
        assert "Kea reservation" in ipam._designation_blocker6(ip, "static", other, {}, reserved, None)
        assert ipam._designation_blocker6(ip, "static", same, {}, reserved, None) == ""
        assert "DHCP lease" in ipam._designation_blocker6(ip, "planned", nobody, leased, {}, None)
        assert (
            ipam._designation_blocker6(ip, "planned", {"duid": "", "mac": "52:54:00:00:00:b2"}, leased, {}, None) == ""
        )
        # controls: a note is never blocked, a free address is never blocked, an entry that is already designated stays editable
        assert ipam._designation_blocker6(ip, "available", nobody, leased, reserved, None) == ""
        assert ipam._designation_blocker6("2001:db8:285:a::51", "static", nobody, leased, reserved, None) == ""
        assert ipam._designation_blocker6(ip, "static", nobody, leased, reserved, _entry(status="planned")) == ""


class TestOneClientTwoNames:
    """Q286 KZ."""

    MAC = "52:54:00:00:00:b2"
    IP = "2001:db8:285:a::50"

    def test_kz_a_mac_against_a_duid_is_not_known_and_not_a_conflict(self, ipam):
        reserved = _holder(duid="0004" + "a" * 32)
        assert ipam._same_client6(_entry(mac=self.MAC), reserved) is None
        assert ipam._conflict6(_entry(mac=self.MAC), None, reserved) == ""
        assert ipam._designation_blocker6(self.IP, "static", _entry(mac=self.MAC), {}, {self.IP: reserved}, None) == ""

    def test_kz_the_mac_inside_a_duid_is_the_same_client(self, ipam):
        assert ipam._same_client6(_entry(mac=self.MAC), _holder(duid=DUID_B)) is True
        assert ipam._same_client6(_entry(mac="52:54:00:00:00:c9"), _holder(duid=DUID_B)) is None

    def test_kz_the_lease_ties_the_reservations_duid_to_a_mac(self, ipam):
        duid = "0004" + "a" * 32
        reserved, leased = _holder(duid=duid), _holder(duid=duid, mac=self.MAC)
        assert ipam._conflict6(_entry(mac=self.MAC), leased, reserved) == ""
        assert ipam._conflict6(_entry(mac="52:54:00:00:00:c9"), leased, reserved) == "reservation"
        blocked = ipam._designation_blocker6(
            self.IP, "static", _entry(mac="52:54:00:00:00:c9"), {self.IP: leased}, {self.IP: reserved}, None
        )
        assert "is a Kea reservation" in blocked

    def test_kz_control_another_duid_or_another_mac_is_another_client(self, ipam):
        assert ipam._same_client6(_entry(duid=DUID_A), _holder(duid=DUID_B)) is False
        assert ipam._same_client6(_entry(mac=self.MAC), _holder(mac="52:54:00:00:00:c9")) is False
        assert ipam._same_client6(_entry(mac=self.MAC), _holder()) is False


class TestTheList:
    CTX = {
        "pools": [(int(NET.network_address) + 0x10, int(NET.network_address) + 0x1F, "pool")],
        "pd_pools": [
            {
                "first": int(ipaddress.IPv6Address("2001:db8:285:8000::")),
                "last": int(ipaddress.IPv6Address("2001:db8:285:8fff:ffff:ffff:ffff:ffff")),
            }
        ],
        "infrastructure": {"2001:db8:285:a::1": "dns"},
    }

    def _rows(self, ipam):
        leases = {
            "2001:db8:285:a::10": _holder(duid=DUID_A, mac="52:54:00:00:00:a1", hostname="nas", lease_type="IA_NA"),
            "2001:db8:285:8100::/56": _holder(duid=DUID_A, prefix=True, lease_type="IA_PD"),
            "2001:db8:285:a::70": _holder(duid=DUID_B, hostname="intruder", lease_type="IA_NA"),
        }
        reservations = {"2001:db8:285:a::50": _holder(duid=DUID_B, hostname="tv")}
        entries = {
            "2001:db8:285:a::70": _entry(duid=DUID_A, label="printer", owner="ops", notes="rack 2", hostname="prn"),
            "2001:db8:285:a::80": _entry(status="planned", label="soon"),
            "2001:db8:285:a::90": _entry(status="available", notes="just a note"),
            "2001:db8:285:a::50": _entry(status="available", notes="the tv"),
        }
        return ipam._prefix_rows(leases, reservations, entries, self.CTX)

    def test_one_row_per_known_address_in_address_order_prefixes_last(self, ipam):
        rows = self._rows(ipam)
        assert [(r["ip"], r["status"], r["kind"]) for r in rows] == [
            ("2001:db8:285:a::1", "infrastructure", "address"),
            ("2001:db8:285:a::10", "dynamic", "address"),
            ("2001:db8:285:a::50", "reserved", "address"),
            ("2001:db8:285:a::70", "conflict", "address"),
            ("2001:db8:285:a::80", "planned", "address"),
            ("2001:db8:285:a::90", "note", "address"),
            ("2001:db8:285:8100::/56", "dynamic", "prefix"),
        ]
        by_ip = {r["ip"]: r for r in rows}
        assert by_ip["2001:db8:285:a::1"]["label"] == "DNS server"
        assert by_ip["2001:db8:285:a::10"]["in_pool"] is True and by_ip["2001:db8:285:a::50"]["in_pool"] is False
        assert by_ip["2001:db8:285:8100::/56"]["in_pool"] is True
        assert by_ip["2001:db8:285:a::10"]["who"] == "52:54:00:00:00:a1"
        assert (
            by_ip["2001:db8:285:a::50"]["who"] == "00:03:00:01:52:54:00:00:00:b2"
            and by_ip["2001:db8:285:a::50"]["notes"] == "the tv"
        )

    def test_a_conflict_row_names_the_client_that_holds_the_address(self, ipam):
        row = next(r for r in self._rows(ipam) if r["status"] == "conflict")
        assert row["held_by"] == "lease" and row["hostname"] == "intruder" and row["duid"] == DUID_B
        assert row["label"] == "printer" and row["designated"] == "static" and row["has_entry"] is True

    def test_the_counts(self, ipam):
        counts = ipam._count_rows6(self._rows(ipam))
        assert (counts["known"], counts["dynamic"], counts["reserved"], counts["conflict"]) == (7, 2, 1, 1)
        assert (counts["planned"], counts["note"], counts["infrastructure"], counts["static"], counts["prefixes"]) == (
            1,
            1,
            1,
            0,
            1,
        )

    def test_nothing_known_is_an_empty_list_never_the_prefix(self, ipam):
        assert ipam._prefix_rows({}, {}, {}, {"pools": [], "pd_pools": [], "infrastructure": {}}) == []

    @pytest.mark.parametrize(
        ("query", "found"),
        [
            ("a::7", ["2001:db8:285:a::70"]),  # a fragment of the address
            ("2001:0DB8:0285:000A::0070", ["2001:db8:285:a::70"]),  # the address in a different spelling
            ("intruder", ["2001:db8:285:a::70"]),  # the hostname
            ("PRINTER", ["2001:db8:285:a::70"]),  # the label
            ("ops", ["2001:db8:285:a::70"]),  # the owner
            ("52:54:00:00:00:b2", ["2001:db8:285:a::50", "2001:db8:285:a::70"]),  # the DUID, with colons
            ("5254000000B2", ["2001:db8:285:a::50", "2001:db8:285:a::70"]),  # the DUID, without
            (
                "52:54:00:00:00:a1",
                ["2001:db8:285:a::10", "2001:db8:285:8100::/56"],
            ),  # a MAC, and the DUID that ends with it
            ("no-such-thing", []),
        ],
    )
    def test_search(self, ipam, query, found):
        assert [r["ip"] for r in self._rows(ipam) if ipam._match6(r, query)] == found

    def test_an_empty_search_is_every_row(self, ipam):
        rows = self._rows(ipam)
        assert all(ipam._match6(r, "") for r in rows) and all(ipam._match6(r, "  ") for r in rows)


class TestTheImportParserTakesAFamily:
    V4_FIELDS = ["ip", "status", "hostname", "mac", "label", "owner", "notes"]
    V4_ROWS = [
        {
            "ip": "10.0.0.5",
            "status": "static",
            "hostname": "nas",
            "mac": "aa:bb:cc:dd:ee:05",
            "label": "NAS",
            "owner": "ops",
            "notes": "n",
        },
        {"ip": "10.0.0.6", "status": "dynamic", "hostname": "", "mac": "", "label": "", "owner": "", "notes": ""},
        {"ip": "10.0.0.7", "status": "planned", "hostname": "", "mac": "", "label": "later", "owner": "", "notes": ""},
    ]

    @pytest.mark.parametrize("fmt", ["jen", "generic"])
    def test_an_ipv4_file_parses_to_what_it_always_did(self, ipam, fmt):
        parsed, errors = ipam._parse_import_rows(self.V4_ROWS, self.V4_FIELDS, fmt)
        assert errors == []
        assert [r["ip"] for r in parsed] == (
            ["10.0.0.5", "10.0.0.7"] if fmt == "jen" else ["10.0.0.5", "10.0.0.6", "10.0.0.7"]
        )
        assert set(parsed[0]) == {"ip", "status", "label", "owner", "notes", "hostname", "mac"}, (
            "an IPv4 row gained a key"
        )
        assert parsed[0] == {
            "ip": "10.0.0.5",
            "status": "static",
            "label": "NAS",
            "owner": "ops",
            "notes": "n",
            "hostname": "nas",
            "mac": "aa:bb:cc:dd:ee:05",
        }

    V6_FIELDS = ["family", "ip", "kind", "status", "hostname", "duid", "mac", "label", "owner", "notes", "in_pool"]

    def _v6(self, **row):
        base = dict.fromkeys(self.V6_FIELDS, "")
        base.update({"family": "6", "kind": "address", "status": "static"})
        base.update(row)
        return base

    def test_the_export_of_a_prefix_comes_back(self, ipam):
        rows = [
            self._v6(ip="2001:DB8:285:A::5", label="NAS", duid="00:03:00:01:52:54:00:00:00:a1"),
            # Kea's own rows and a conflict are not entries of IPAM's: left out, as the IPv4 import leaves them out
            self._v6(ip="2001:db8:285:a::6", status="reserved", notes="kept in Kea"),
            self._v6(ip="2001:db8:285:a::16", status="dynamic"),
            self._v6(ip="2001:db8:285:a::26", status="conflict", label="x"),
            self._v6(ip="2001:db8:285:a::7", status="note", notes="just a note"),
            self._v6(ip="2001:db8:285:8100::/56", kind="prefix", label="a prefix"),
            self._v6(ip="10.0.0.5", label="not IPv6"),
            self._v6(ip="2001:db8:285:a::8", family="4", label="says IPv4"),
        ]
        parsed, errors = ipam._parse_import_rows(rows, self.V6_FIELDS, "jen", family=6)
        assert errors == []
        assert [(r["ip"], r["status"]) for r in parsed] == [
            ("2001:db8:285:a::5", "static"),
            ("2001:db8:285:a::7", "available"),
        ]
        assert parsed[0]["duid"] == "00:03:00:01:52:54:00:00:00:a1" and parsed[0]["label"] == "NAS"

    def test_a_file_that_says_family_6_brings_nothing_into_an_ipv4_subnet(self, ipam):
        rows = [
            dict(self.V4_ROWS[0], family="6"),
            dict(self.V4_ROWS[2], family="4"),
            dict(self.V4_ROWS[0], ip="10.0.0.9", family=""),
        ]
        fields = ["family", *self.V4_FIELDS]
        for fmt in ("jen", "generic"):
            parsed, _errors = ipam._parse_import_rows(rows, fields, fmt)
            assert [r["ip"] for r in parsed] == ["10.0.0.7", "10.0.0.9"], fmt

    def test_control_without_the_family_column_the_same_rows_all_parse(self, ipam):
        rows = [self.V4_ROWS[0], self.V4_ROWS[2], dict(self.V4_ROWS[0], ip="10.0.0.9")]
        parsed, _errors = ipam._parse_import_rows(rows, self.V4_FIELDS, "jen")
        assert [r["ip"] for r in parsed] == ["10.0.0.5", "10.0.0.7", "10.0.0.9"]

    def test_a_generic_file_of_ipv6_addresses(self, ipam):
        rows = [
            {"Address": "2001:db8:285:a::5/64", "Name": "nas", "Client DUID": DUID_A},
            {"Address": "10.0.0.5", "Name": "v4"},
        ]
        parsed, errors = ipam._parse_import_rows(rows, ["Address", "Name", "Client DUID"], "generic", family=6)
        assert errors == [] and [r["ip"] for r in parsed] == ["2001:db8:285:a::5"] and parsed[0]["duid"] == DUID_A


# ── the whole tree: a statement on IPAM's tables names its family ────────────

IPAM_TABLES = ("ipam_static_entries", "ipam_assignment_history", "ipam_conflict_state")

#: statements that name no family, each with why that is right. Matched by plugin and by the statement's first words.
NO_FAMILY_REVIEWED = {
    (
        "ipam",
        "DELETE FROM ipam_static_entries WHERE subnet_kind='ipam'",
    ): "an unmanaged subnet holds IPv4 only; its rows go with it",
    ("ipam", "DELETE FROM ipam_assignment_history WHERE subnet_kind='ipam'"): "the same, for its history",
    (
        "ipam",
        "DELETE FROM ipam_conflict_state WHERE id=%s",
    ): "by the row's own id, read with its family a statement earlier",
    ("ipam", "UPDATE ipam_conflict_state SET last_seen=UTC_TIMESTAMP() WHERE id=%s"): "by the row's own id",
    (
        "dns-sync",
        "SELECT ip, label AS hostname, subnet_id FROM ipam_static_entries WHERE subnet_kind='kea' AND entry_status",
    ): (
        "the read for an IPAM Lite before 1.10.0, reached only after MySQL's 1054 on the read that names family=4: that table has no "
        "family column and holds IPv4 only"
    ),
    (
        "watchdog",
        "SELECT ip, mac, label, subnet_id FROM ipam_static_entries WHERE subnet_kind='kea' AND entry_status",
    ): ("the same fallback, for the host picker"),
    (
        "network-discovery",
        "SELECT ip, mac, label, entry_status FROM ipam_static_entries WHERE subnet_kind='kea' AND subnet_id=%s",
    ): ("the same fallback, for a scan's cross-reference"),
}


def _statements(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    inside_fstring = {id(v) for node in ast.walk(tree) if isinstance(node, ast.JoinedStr) for v in node.values}
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            text = "".join(v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in inside_fstring:
            text = node.value
        else:
            continue
        text = " ".join(text.split())
        if text.startswith(("SELECT ", "DELETE ", "UPDATE ", "INSERT ")) and any(t in text for t in IPAM_TABLES):
            yield node.lineno, text


class TestEveryStatementNamesItsFamily:
    def _all(self):
        out = []
        for path in sorted((ROOT / "plugins").glob("*/plugin.py")):
            out += [(path.parent.name, line, text) for line, text in _statements(path)]
        return out

    def test_every_statement_of_every_bundled_plugin(self):
        found = self._all()
        assert len(found) >= 25, f"the scan lost its statements: {len(found)}"
        unexplained = [
            f"plugins/{plugin}/plugin.py:{line}: {text[:120]}"
            for plugin, line, text in found
            if "family" not in text
            and not any(plugin == p and text.startswith(start) for p, start in NO_FAMILY_REVIEWED)
        ]
        assert not unexplained, "a statement on IPAM's tables names no family:\n" + "\n".join(unexplained)

    def test_every_reviewed_exception_is_still_in_the_tree(self):
        found = self._all()
        for (plugin, start), why in NO_FAMILY_REVIEWED.items():
            assert why
            assert any(p == plugin and text.startswith(start) and "family" not in text for p, _l, text in found), (
                plugin,
                start,
            )

    def test_the_ipv4_readers_of_the_two_plugins_ask_for_family_4(self):
        for plugin in ("dns-sync", "watchdog"):
            reads = [t for p, _l, t in self._all() if p == plugin and "family" in t]
            assert reads and all("subnet_kind='kea' AND family=4" in t for t in reads), (plugin, reads)

    def test_jen_itself_reads_none_of_ipams_tables(self):
        """The count of uses is the plugins' alone: core never names IPAM's tables in a statement."""
        for path in sorted((ROOT / "jen").rglob("*.py")):
            assert not list(_statements(path)), path


class TestTheManifest:
    NEW = [m for m in MANIFEST["db_migrations"] if m["version"] >= 17]

    def test_thirteen_new_statements_in_order(self):
        assert [m["version"] for m in MANIFEST["db_migrations"]] == list(range(1, 30))
        assert len(self.NEW) == 13
        assert MANIFEST["version"] == "1.10.1" and MANIFEST["requires_jen"] == "7.4.0" and MANIFEST["plugin_api"] == 3

    def test_each_is_one_plain_statement_the_runner_can_run_again(self):
        """No `IF [NOT] EXISTS` on an ALTER (MySQL 8 has none): the runner's reading of 1060, 1061 and 1091 is the guard."""
        for m in self.NEW:
            sql = m["sql"]
            assert sql.startswith("ALTER TABLE ipam_") and ";" not in sql and "IF " not in sql.upper(), sql
            assert re.search(r" (ADD COLUMN|MODIFY COLUMN|ADD UNIQUE KEY|DROP INDEX) ", sql), sql

    @pytest.mark.parametrize(
        ("table", "new_key", "old_key"),
        [
            ("ipam_static_entries", "uniq_ip_kind_subnet_family", "uniq_ip_kind_subnet"),
            ("ipam_conflict_state", "uniq_conflict_family", "uniq_conflict"),
        ],
    )
    def test_the_family_then_the_new_key_then_the_old_key_goes(self, table, new_key, old_key):
        def at(fragment):
            hits = [
                m["version"] for m in self.NEW if m["sql"].startswith(f"ALTER TABLE {table} ") and fragment in m["sql"]
            ]
            assert len(hits) == 1, (table, fragment, hits)
            return hits[0]

        family, wide = at("ADD COLUMN family TINYINT NOT NULL DEFAULT 4"), at("MODIFY COLUMN ip VARCHAR(45) NOT NULL")
        added, dropped = (
            at(f"ADD UNIQUE KEY {new_key} (ip, subnet_kind, subnet_id, family)"),
            at(f"DROP INDEX {old_key}"),
        )
        assert family < added < dropped and wide < added, (
            "no moment may have no unique key, and the key needs its column"
        )

    def test_the_registry_entry_is_the_manifest(self):
        entry = next(
            e for e in json.loads((ROOT / "plugins" / "registry.json").read_text(encoding="utf-8")) if e["id"] == "ipam"
        )
        assert entry["version"] == "1.10.1" and entry["requires_jen"] == "7.4.0"
        assert entry["db_migrations"] == MANIFEST["db_migrations"] and entry["download_url"].endswith("/raw/v1.10.1")


class TestTheTemplates:
    DIR = ROOT / "plugins" / "ipam" / "templates" / "ipam"

    def test_the_prefix_page_has_no_script_no_inline_style_and_no_inline_handler(self):
        page = (self.DIR / "prefix.html").read_text(encoding="utf-8")
        assert "<script" not in page and " style=" not in page and not re.search(r"\son[a-z]+=", page)
        assert "{% from '_investigate.html' import investigate_link %}" in page and "investigate_link(row.who" in page
        assert page.count('name="csrf_token"') == page.count('<form method="POST"') == 3
        for media in re.findall(r"@media[^{]*\{", page):
            assert "screen" in media, media

    def test_the_ipv6_section_of_the_overview_is_inside_the_gate(self):
        page = (self.DIR / "index.html").read_text(encoding="utf-8")
        section = page[page.index('<h2 class="ip6-heading"') :]
        before = page[: page.index('<h2 class="ip6-heading"')]
        assert (
            before.rstrip().endswith("{% if ipv6_enabled and subnets6 %}")
            or "{% if ipv6_enabled and subnets6 %}" in before[-400:]
        )
        assert "prefix_detail" in section and "prefix_detail" not in before, "a link to a prefix outside the IPv6 gate"
        # what tests/test_kea6_search_metrics.py holds the page to, kept
        assert "{% if ipv6_enabled %}" in page and "IPv4 addresses only" in page

    def test_the_import_preview_posts_an_ipv6_import_to_the_ipv6_route(self):
        page = (self.DIR / "import_preview.html").read_text(encoding="utf-8")
        assert (
            "url_for('ipam.import6_commit', subnet_id=subnet_id)" in page
            and "{% set family6 = family6|default(false) %}" in page
        )
        assert "url_for('ipam.import_commit', kind=kind, subnet_id=subnet_id)" in page

    def test_the_new_page_has_no_em_dash_in_its_prose(self):
        """The dash that stands for an empty cell is the one use; a sentence of the page has none."""
        page = (self.DIR / "prefix.html").read_text(encoding="utf-8")
        body = page[page.index("</style>") :]
        dashes = [line.strip() for line in body.splitlines() if "\u2014" in line]
        assert dashes and all("or '\u2014'" in line or "\u2014{% endif %}" in line for line in dashes), dashes


class _User:
    def __init__(self, authenticated=True):
        self.is_authenticated = authenticated


class TestThePluginApiAdditions:
    MAP6 = {
        1: {"name": "one6", "cidr": "2001:db8:1::/64", "paired_subnet4_id": 2},
        2: {"name": "two6", "cidr": "2001:db8:2::/64", "paired_subnet4_id": 1},
        9: {"name": "nine6", "cidr": "2001:db8:9::/64", "paired_subnet4_id": None},
    }

    @pytest.fixture
    def on(self, monkeypatch):
        from jen import extensions
        from jen.services import plugin_store

        monkeypatch.setattr(extensions, "SUBNET6_MAP", {k: dict(v) for k, v in self.MAP6.items()})
        monkeypatch.setattr(
            extensions,
            "SUBNET_MAP",
            {1: {"name": "one4", "cidr": "10.0.1.0/24"}, 2: {"name": "two4", "cidr": "10.0.2.0/24"}},
        )
        monkeypatch.setattr(plugin_store, "ipv6_enabled", lambda: True)
        return monkeypatch

    def test_the_four_names_are_published_and_the_version_did_not_move(self):
        from jen import plugin_api

        for name in ("subnet6_context", "dhcp6_config", "get_accessible_subnet6_map", "api_key_can_access_subnet6"):
            assert name in plugin_api.__all__ and callable(getattr(plugin_api, name)), name
        assert plugin_api.PLUGIN_API_VERSION == 3

    def test_a_key_with_every_subnet_sees_every_ipv6_subnet(self, on):
        from jen.plugin_api import api_key_can_access_subnet6 as can

        key = {"id": 1, "subnet_access": None}
        assert can(key, 1) and can(key, 2) and can(key, "9")
        assert can(key, 7) is False and can(key, None) is False and can(key, "x") is False and can(key, True) is False

    def test_a_key_limited_to_ipv4_subnet_1_sees_the_ipv6_subnet_paired_with_it_and_not_ipv6_subnet_1(self, on):
        """The two numberings: IPv4 subnet 1 is paired with IPv6 subnet 2. The key's `[1]` is never read as IPv6 subnet 1."""
        from jen.plugin_api import api_key_can_access_subnet6 as can

        key = {"id": 1, "subnet_access": "[1]"}
        assert can(key, 2) is True
        assert can(key, 1) is False, "an IPv4 subnet id was read as an IPv6 subnet id"
        assert can(key, 9) is False, "an unpaired IPv6 subnet was given to a limited key"

    def test_a_key_given_an_ipv6_subnet_by_its_own_id(self, on):
        from jen.plugin_api import api_key_can_access_subnet6 as can

        key = {"id": 1, "subnet_access": "[]", "subnet6_access": "[9]"}
        assert can(key, 9) is True and can(key, 1) is False and can(key, 2) is False

    def test_a_missing_key_and_a_malformed_scope_fail_closed(self, on):
        from jen.plugin_api import api_key_can_access_subnet6 as can

        assert can(None, 1) is False and can({}, 1) is False and can("key", 1) is False
        assert can({"id": 1, "subnet_access": "not json"}, 2) is False

    def test_ipv6_off_is_no_for_every_key(self, on):
        from jen.plugin_api import api_key_can_access_subnet6 as can
        from jen.services import plugin_store

        key = {"id": 1, "subnet_access": None}
        assert can(key, 1) is True  # the control: on, this key sees it
        on.setattr(plugin_store, "ipv6_enabled", lambda: False)
        assert can(key, 1) is False and can(key, 2) is False

    def test_the_accessible_map_is_a_copy_of_the_access_rules_answer(self, on):
        from jen import plugin_api
        from jen.services import access, plugin_store

        answer = {2: {"name": "two6", "cidr": "2001:db8:2::/64", "paired_subnet4_id": 1}}
        on.setattr(access, "accessible_subnet6_map", lambda: answer)
        got = plugin_api.get_accessible_subnet6_map()
        assert got == answer and got is not answer and got[2] is not answer[2]
        on.setattr(plugin_store, "ipv6_enabled", lambda: False)
        assert plugin_api.get_accessible_subnet6_map() == {}

    def test_subnet6_context_and_dhcp6_config_are_the_services_own(self):
        from jen import plugin_api
        from jen.services import subnet_context

        assert plugin_api.subnet6_context is subnet_context.subnet6_context
        assert plugin_api.dhcp6_config is subnet_context.dhcp6_config

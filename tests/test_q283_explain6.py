"""Q283: Explain for a DHCPv6 client. Pure (`py -m pytest --noconftest tests/test_q283_explain6.py -q`).

Every expected answer here is something a real kea-dhcp6 DID. `tests/vectors/q283_explain6.json` holds, for kea-dhcp6 3.0.5, 3.2.1 and
3.3.4, the daemon's own `config-get`, the packet each client sent, the leases the daemon held before, and its answer (the ADVERTISE)
and lease; `tests/vectors/q283_log6.json` holds the lines the same daemons wrote for seven of those clients at INFO, debuglevel 45 and
debuglevel 55. The rule a case measures is named in RULES by its X-number (the rows of `pass/q283/x/RUN.md`), and where lane M
measured it first by its F-number (`pass/q283/m6/FACTS.md`)."""

import ast
import ipaddress
import json
import os

import pytest

from jen.services import dhcp_explain6 as x6
from jen.services import kea_log_inputs as kli
from jen.services import pools6

HERE = os.path.dirname(os.path.abspath(__file__))


def _read(*parts) -> str:
    with open(os.path.join(HERE, *parts), encoding="utf-8") as fh:
        return fh.read()


VECTORS = json.loads(_read("vectors", "q283_explain6.json"))["versions"]


def explain6(*args, **kwargs):
    """`x6.explain6` for a caller who may see every subnet: the engine takes `visible` from every caller (Q284), and these are the
    measured cases, which have no caller."""
    kwargs.setdefault("visible", None)
    return x6.explain6(*args, **kwargs)


LOGS = json.loads(_read("vectors", "q283_log6.json"))["versions"]
Q281 = json.loads(_read("vectors", "q281_config6.json"))
VERSIONS = sorted(VECTORS)
CASES = [(ver, case["name"]) for ver in VERSIONS for case in VECTORS[ver]["cases"]]

#: the rule each recorded client measures. X-numbers are lane X's rows; F-numbers lane M's facts that say the same.
RULES = {
    "X1 a directly connected client is selected by a subnet's `interface` (F17)": [
        "x01-reserved-duid",
        "x06-pd-direct",
    ],
    "X1b ... or by the `interface` of the subnet's shared network": ["n01-network-interface"],
    "X2 a relayed client is selected by the subnet its relay's link-address lies in (F19)": [
        "x07-relayed",
        "x02-class-port",
    ],
    "X3 the relay's interface-id (a subnet's, or its shared network's) is tried before the link-address": [
        "x08-ifid-over-link",
        "x09-ifid-foreign-link",
        "x13-network-ifid",
        "x14-unknown-ifid",
    ],
    "X4 a subnet's (or shared network's) relay address is tried before the subnet the link-address lies in": [
        "x10-relay-address",
        "x11-relay-address-over-range",
        "x15-net-first",
    ],
    "X5 through two relays the link-address of the one nearest the client decides (F21)": ["x12-two-relays"],
    "X5b no subnet for the link-address: no subnet is selected, NoAddrsAvail and NoPrefixAvail (F18)": [
        "x05-no-subnet"
    ],
    "X6 identifier types are tried in host-reservation-identifiers order": [
        "x25-hw-and-duid",
        "o02-duid-first",
        "x01-reserved-duid",
    ],
    "X6b a hw-address reservation matches when Kea can learn the MAC: option 79 (F38)": ["x26-hw-option79"],
    "X6c ... and never when it cannot (F39)": ["x27-hw-no-source"],
    "X6d a global reservation counts only where reservations-global is on": ["x28-global-res", "x29-global-res-off"],
    "X7 a guard list lets in a client of ANY ONE of its classes; of none, the subnet is not selected": [
        "x18-guard-any-a",
        "x19-guard-both",
        "x20-guard-out",
    ],
    "X7b a pool's guard is skipped the same way; KNOWN and UNKNOWN are decided by the reservation": [
        "x21-pool-guard-in",
        "x22-pool-guard-out",
        "x23-known-pool",
        "x24-unknown-pool",
    ],
    "X8 lifetimes: a matched class, then the subnet, then the global value": [
        "x38-life-class-subnet",
        "x39-life-class-global",
        "x40-life-subnet",
    ],
    "X9 of two subnets that match, the one with the lower id is selected, whatever the file's order": [
        "o01-two-on-interface"
    ],
    "X10 a flex-id is the value of the flex-id hook's identifier-expression": ["f01-flex", "f02-flex-no-match"],
    "X11 a shared network: the selected subnet's pools, then a sibling's; a sibling's reservation is honored": [
        "x16-net-sibling",
        "x17-net-sibling-res",
    ],
    "X12 options: reservation > pool > subnet > shared network > class > global; of two classes the first in the file": [
        "x30-subnet-over-class",
        "x31-network-over-class",
        "x32-pool-over-subnet",
        "x33-host-over-pool",
        "x19-guard-both",
        "x02-class-port",
    ],
    "X13 a class that is only-in-additional-list is evaluated where a subnet lists it, after the others": [
        "x34-additional-class",
        "x35-additional-not-listed",
    ],
    "X14 IA_NA and IA_PD are answered apart: a full pool is NoAddrsAvail, a full or absent pd-pool NoPrefixAvail (F18)": [
        "x03-last-address",
        "x04-exhausted",
        "x36-pd-one-prefix",
        "x37-pd-exhausted",
    ],
    "X15 a client that holds a lease is given the same address and prefix again": ["n02-solicits-again"],
}


def _case(ver, name):
    return next(c for c in VECTORS[ver]["cases"] if c["name"] == name)


def _pool_used(used):
    def count(subnet_id, kind, pool):
        n = 0
        for sid, lease_type, address in used:
            if sid != subnet_id:
                continue
            if kind == "na" and lease_type == "IA_NA":
                bounds = pools6.parse_pool6(str(pool.get("pool")))
                n += bool(bounds and bounds[0] <= int(ipaddress.IPv6Address(address)) <= bounds[1])
            elif kind == "pd" and lease_type == "IA_PD":
                n += ipaddress.IPv6Address(address) in ipaddress.IPv6Network(
                    f"{pool['prefix']}/{pool['prefix-len']}", strict=False
                )
        return n

    return count


def _explain(ver, name, **changes):
    case = _case(ver, name)
    client = dict(case["client"], **changes)
    return explain6(
        VECTORS[ver]["configs"][case["config"]], client, leases=case["leases"], pool_used=_pool_used(case["used"])
    ), case


def _inside(answer, did, kind):
    """Is what Kea handed out inside the pool the engine named (Q284: inside one of the pools it named, where it names several)?"""
    for pool in [p["pool"] for p in answer["among"]]:
        if kind == "na":
            bounds = pools6.parse_pool6(pool)
            if bounds and bounds[0] <= int(ipaddress.IPv6Address(did)) <= bounds[1]:
                return True
        elif ipaddress.IPv6Network(did, strict=False).subnet_of(
            ipaddress.IPv6Network(pool.split(" ")[0], strict=False)
        ):
            return True
    return False


class TestExplainSaysWhatKeaDid:
    @pytest.mark.parametrize("ver,name", CASES, ids=[f"{v}:{n}" for v, n in CASES])
    def test_the_answer_computed_before_the_exchange_is_the_answer_kea_gave(self, ver, name):
        result, case = _explain(ver, name)
        kea = case["kea"]
        assert result["ok"]
        for kind, status in (("na", "NoAddrsAvail"), ("pd", "NoPrefixAvail")):
            answer, did = result["answer"][kind], kea[kind]
            if did is None:
                assert answer["verdict"] == "not-asked", (kind, answer)
            elif did == status:
                assert answer["verdict"] in ("full", "none", "no-subnet") and answer["status"] == status, (kind, answer)
            elif answer["verdict"] in ("reserved", "lease"):
                assert answer["value"] == did, (kind, answer)
            else:
                assert answer["verdict"] == "pool" and _inside(answer, did, kind), (kind, answer, did)
        got_something = any(kea[k] and not str(kea[k]).startswith("No") for k in ("na", "pd"))
        several = any(len(result["answer"][k].get("among") or ()) > 1 for k in ("na", "pd"))
        if got_something and not result["options_uncertain"]:
            dns = next((o["data"] for o in result["options"] if o["code"] == 23), None)
            assert dns == kea["dns"]
            assert (result["answer"]["lifetime"], result["answer"]["preferred"]) == (kea["valid"], kea["preferred"])
        if got_something:
            named = {p["subnet_id"] for p in result["pools"] + result["pd_pools"]} | {result["subnet"]["id"]}
            assert {sid for _a, sid in kea["lease"]} <= named
        # (Q284) what these measured cases leave open: which of several open pools gives the lease (and so whose options apply),
        # and which of two classes that set one option Kea assigned first, where one of them is not a class of the first step
        assert result["options_uncertain"] <= several
        assert all(" for sure: " in line for line in result["cannot_tell"]), result["cannot_tell"]

    def test_every_recorded_client_measures_a_rule_named_here(self):
        named = {n for names in RULES.values() for n in names}
        assert {n for _v, n in CASES} - named == set()
        assert named - {n for _v, n in CASES} == set()

    @pytest.mark.parametrize("ver", VERSIONS)
    @pytest.mark.parametrize(
        "name,rule,subnet",
        [
            ("x06-pd-direct", "interface", 1),
            ("n01-network-interface", "interface", 21),
            ("x07-relayed", "link-address", 2),
            ("x08-ifid-over-link", "interface-id", 6),
            ("x13-network-ifid", "interface-id", 18),
            ("x14-unknown-ifid", "link-address", 2),
            ("x10-relay-address", "relay-address", 7),
            ("x11-relay-address-over-range", "relay-address", 8),
            ("x12-two-relays", "link-address", 7),
            ("o01-two-on-interface", "interface", 1),
        ],
    )
    def test_the_subnet_is_selected_by_the_rule_that_was_measured(self, ver, name, rule, subnet):
        result, _case_ = _explain(ver, name)
        assert (result["selection"]["rule"], result["subnet"]["id"]) == (rule, subnet)
        assert result["steps"][0]["stage"] == "subnet" and result["steps"][0]["verdict"] == "selected"

    @pytest.mark.parametrize("ver", VERSIONS)
    def test_a_link_address_in_no_subnet_selects_none_and_says_what_the_log_cannot(self, ver):
        result, _c = _explain(ver, "x05-no-subnet")
        assert result["subnet"] is None and result["selection"]["state"] == "none"
        assert (
            result["answer"]["na"]["status"] == "NoAddrsAvail" and result["answer"]["pd"]["status"] == "NoPrefixAvail"
        )
        assert "at INFO its log does not say why" in result["steps"][0]["detail"]
        assert result["summary"].startswith("DHCPv6: Kea would select no subnet")

    @pytest.mark.parametrize("ver", VERSIONS)
    def test_a_client_in_none_of_a_guards_classes_is_not_selected_into_the_subnet(self, ver):
        result, _c = _explain(ver, "x20-guard-out")
        assert result["subnet"] is None
        assert any("none of its classes (q283x-a, q283x-b)" in line for line in result["steps"][0]["evidence"])

    @pytest.mark.parametrize("ver", VERSIONS)
    def test_a_guard_whose_class_reads_an_option_jen_does_not_have_is_undecided_not_guessed(self, ver):
        result, _c = _explain(ver, "x18-guard-any-a", options={}, options_complete=False)
        assert result["subnet"] is None and result["selection"]["state"] == "undecided"
        assert "user_class" in result["missing_inputs"]

    @pytest.mark.parametrize("ver", VERSIONS)
    def test_the_classes_jen_evaluates_are_the_classes_kea_logged(self, ver):
        """Kea's own DHCP6_CLASSES_ASSIGNED line at debuglevel 45, against the engine's reading of the same packet."""
        for name, entry in LOGS[ver]["D45"].items():
            if name == "clients":
                continue
            logged = set(kli.latest_transaction6(entry["lines"], entry["duid"])["classes"]["classes"])
            result, _c = _explain(ver, name)
            mine = {r["name"] for r in result["classes"] if r["matched"] is True} | {"ALL"}
            mine.add("KNOWN" if result["reservation"] else "UNKNOWN")
            mine |= {c for c in logged if c.startswith("VENDOR_CLASS_") and x6.builtin_vendor_class(_c["client"]) == c}
            assert mine == logged, name
            assert not [r for r in result["classes"] if not r["evaluable"]]


class TestReservationsByHardwareAddress:
    """D26: a hw-address reservation matches only when Kea can learn the MAC."""

    WORDS = "a hw-address reservation matches only when Kea can learn the MAC (DUID-LLT, DUID-LL, or option 79)"

    @pytest.mark.parametrize("ver", VERSIONS)
    def test_option_79_from_the_relay_is_a_mac_kea_can_learn(self, ver):
        result, _c = _explain(ver, "x26-hw-option79")
        assert result["reservation"]["identifier_type"] == "hw-address"
        assert "option (79)" in result["steps"][1]["detail"]

    @pytest.mark.parametrize("ver", VERSIONS)
    def test_a_mac_jen_holds_and_kea_cannot_learn_is_said_in_those_words(self, ver):
        # the same DUID-UUID client with no option 79: Jen knows the MAC (a linked device), Kea does not (F39)
        result, _c = _explain(ver, "x27-hw-no-source", mac="02:83:07:00:00:0c", mac_source="device")
        step = result["steps"][1]
        assert result["reservation"] is None and step["verdict"] == "never matched"
        assert self.WORDS in step["detail"] and "DUID-UUID" in step["detail"]
        assert result["answer"]["na"]["verdict"] == "pool"

    def test_the_mac_inside_a_duid_llt_or_duid_ll_is_read_and_no_other_duid_has_one(self):
        assert x6.mac_in_duid("00:03:00:01:02:83:07:00:00:0d") == "02:83:07:00:00:0d"
        assert x6.mac_in_duid("00:01:00:01:2b:28:30:06:02:83:06:00:00:01") == "02:83:06:00:00:01"
        assert x6.mac_in_duid("00:04:30:31:32:33:34:35:36:37:38:39:3a:3b:3c:3d:3e:3f") == ""
        assert x6.mac_in_duid("00:02:00:00:9f:08:71:32") == ""
        assert x6.kea_mac({"duid": "0004" + "11" * 16, "mac": "02:00:00:00:00:01", "mac_source": "device"}) == ("", "")

    @pytest.mark.parametrize("ver", VERSIONS)
    def test_with_no_reservation_and_no_mac_the_step_says_when_a_hw_address_one_would_match(self, ver):
        result, _c = _explain(ver, "x27-hw-no-source")
        assert (
            "A hw-address reservation matches only when Kea can learn the MAC (DUID-LLT, DUID-LL, or option 79)."
            in (result["steps"][1]["detail"])
        )

    @pytest.mark.parametrize("ver", VERSIONS)
    def test_an_identifier_type_that_is_not_enabled_is_never_matched(self, ver):
        case = _case(ver, "x01-reserved-duid")
        cfg = dict(VECTORS[ver]["configs"]["main"], **{"host-reservation-identifiers": ["hw-address"]})
        result = explain6(cfg, dict(case["client"], duid="0002000000090102"), reservations=[
            {"subnet_id": 1, "id_name": "duid", "identifier_hex": "0002000000090102", "addresses": ("2001:db8:1::77",), "prefixes": ()}
        ])  # fmt: skip
        assert result["reservation"] is None and result["steps"][1]["verdict"] == "never matched"
        assert "duid is not in host-reservation-identifiers" in result["steps"][1]["detail"]


class TestWhatJenCannotTell:
    """A rule that was not measured is not applied: the result says so in the step and lists it."""

    CFG = VECTORS["3.0.5"]["configs"]["main"]

    def test_how_the_packet_arrives_is_not_known_and_no_subnet_is_given(self):
        result = explain6(self.CFG, {"duid": "000300010283070000aa"})
        assert result["ok"] and result["subnet"] is None and result["selection"]["state"] == "unknown"
        assert result["summary"] == "DHCPv6: Jen cannot tell which subnet Kea selects for this client."
        assert result["answer"]["na"]["verdict"] == "unknown"

    def test_with_a_subnet_given_everything_below_assumes_it_and_says_so(self):
        result = explain6(self.CFG, {"duid": "000300010283070000aa"}, subnet_id=2)
        assert result["subnet"]["id"] == 2 and result["steps"][0]["verdict"] == "assumed"
        assert "Jen cannot tell which subnet Kea selects" in result["steps"][0]["detail"]
        assert result["answer"]["na"]["verdict"] == "pool"

    def test_a_subnet_given_that_kea_would_not_select_is_said_to_be_not_selected(self):
        result = explain6(self.CFG, {"duid": "000300010283070000aa", "link_address": "2001:db8:7::1"}, subnet_id=2)
        assert result["steps"][0]["verdict"] == "NOT selected"
        assert "Kea would select subnet 7" in result["steps"][0]["detail"]
        assert result["summary"].startswith("DHCPv6: Kea would not select this subnet for the client; if it did: ")

    def test_an_interface_no_subnet_names_is_not_guessed_from_the_source_address(self):
        result = explain6(self.CFG, {"duid": "000300010283070000aa", "interface": "eth9"})
        assert result["selection"]["state"] == "unknown"
        assert "Jen cannot tell what it selects (that rule was not measured)" in result["selection"]["detail"]
        assert result["cannot_tell"]

    def test_a_reserved_address_another_client_holds_is_said_and_what_kea_hands_out_meanwhile_is_not_guessed(self):
        case = _case("3.0.5", "x01-reserved-duid")
        holder = {
            "duid": "00:03:00:01:aa:aa:aa:aa:aa:aa",
            "expire": "2026-12-23 10:00:00 UTC",
            "linkable": False,
            "who": "",
        }
        result = explain6(self.CFG, case["client"], holder_of=lambda value, kind: holder if kind == "na" else None)
        assert result["answer"]["na"]["verdict"] == "held" and result["answer"]["pd"]["verdict"] == "reserved"
        assert any("Jen cannot tell what Kea hands a client whose reserved address" in c for c in result["cannot_tell"])
        assert result["why_not"][0]["element"] == "reservation"

    def test_a_flex_id_that_needs_a_relay_jen_does_not_know_is_cannot_tell(self):
        cfg = VECTORS["3.0.5"]["configs"]["flex"]
        result = explain6(cfg, {"duid": "000300010283070000f1"}, subnet_id=7)
        assert any(c.startswith("Jen cannot tell whether a flex-id reservation matches") for c in result["cannot_tell"])

    def test_a_template_test_and_the_functions_jen_does_not_evaluate_say_cannot_evaluate_and_show_the_test(self):
        cfg = dict(self.CFG)
        cfg["client-classes"] = [
            {"name": "t", "template-test": "substring(option[1].hex,0,2)"},
            {"name": "s", "test": "split(option[15].hex, '.', 1) == 'a'"},
            {"name": "m", "test": "match('^a', option[15].hex)"},
            {"name": "text", "test": "option[15].text == 'a'"},
            {"name": "sub", "test": "option[17].option[1].exists"},
        ]
        result = explain6(cfg, {"duid": "000300010283070000aa", "link_address": "2001:db8:7::1"})
        rows = {r["name"]: r for r in result["classes"]}
        assert sorted(result["confidence"]["not_evaluable"]) == ["m", "s", "sub", "t", "text"]
        for name in rows:
            assert rows[name]["reason"].startswith("Jen cannot evaluate this test (") and rows[name]["reason"].endswith(
                "shown verbatim"
            )
            assert rows[name]["matched"] is None and rows[name]["expression"]

    def test_no_duid_is_an_error_not_an_answer(self):
        assert explain6(self.CFG, {"mac": "02:00:00:00:00:01"})["ok"] is False
        assert (
            explain6(self.CFG, {"duid": "0003"}, subnet_id=999)["error"]
            == "subnet 999 is not in kea-dhcp6's configuration"
        )


def _tests_under(node, found):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "test" and isinstance(value, str):
                found.add(value)
            else:
                _tests_under(value, found)
    elif isinstance(node, list):
        for value in node:
            _tests_under(value, found)
    return found


ACCEPTED_TESTS = sorted(_tests_under(Q281["classes"], set()) | _tests_under(Q281["base"], set()))
PACKET = {
    "duid": "000300010283070000aa",
    "interface": "eth0",
    "msgtype": 1,
    "options": {"1": "000300010283070000aa", "15": "00036c6162", "16": "0000118b0003637065"},
    "options_complete": True,
    "relays": [
        {"link_address": "2001:db8::1", "peer_address": "fe80::1", "options": {"18": "65746831", "37": "00000009aabb"}}
    ],
}


class TestTheClassGrammar:
    """D25: exactly the accessors lane M measured kea-dhcp6 accepting (F40); anything else is "Jen cannot evaluate this test"."""

    def test_the_vectors_hold_class_tests_to_run(self):
        assert len(ACCEPTED_TESTS) >= 15

    @pytest.mark.parametrize("test", ACCEPTED_TESTS)
    def test_a_test_kea_dhcp6_accepts_is_evaluated_or_answered_cannot_evaluate_and_never_crashes(self, test):
        cfg = {
            "client-classes": [{"name": "c", "test": test}],
            "subnet6": [{"id": 1, "subnet": "2001:db8::/64", "interface": "eth0"}],
        }
        for client in (PACKET, {"duid": "000300010283070000aa", "interface": "eth0"}):
            row = explain6(cfg, client)["classes"][0]
            assert row["expression"] == test
            if row["evaluable"]:
                assert row["matched"] in (True, False, None)
                assert row["matched"] is not None or row["reason"].startswith("undecided")
            else:
                assert row["reason"].startswith(x6.CANNOT_EVALUATE)

    @pytest.mark.parametrize(
        "test,expected",
        [
            ("vendor-class[4491].exists", True),
            ("vendor-class[4492].exists", False),
            ("vendor-class[*].exists", True),
            ("vendor-class.enterprise == 4491", True),
            ("vendor-class[4491].data == 'cpe'", True),
            ("vendor-class[4491].data[1] == ''", True),
            ("vendor[4491].exists", False),
            ("option[16].exists", True),
            ("option[17].exists", False),
            ("option[dns-servers].exists", False),
            ("option[15].hex == 0x00036c6162", True),
            ("substring(option[15].hex,2,3) == 'lab'", True),
            ("substring(option[15].hex,-3,all) == 'lab'", True),
            ("substring(option[15].hex,9,1) == ''", True),
            ("relay6[0].option[18].hex == 'eth1'", True),
            ("relay6[-1].option[18].exists", True),
            ("relay6[1].option[18].exists", False),
            ("relay6[0].linkaddr == 2001:db8::1", True),
            ("relay6[0].peeraddr == fe80::1", True),
            ("addrtotext(relay6[0].linkaddr) == '2001:db8::1'", True),
            ("pkt.iface == 'eth0'", True),
            ("pkt6.msgtype == 1", True),
            ("pkt6.msgtype == 3", False),
            ("member('ALL')", True),
            ("not member('ALL')", False),
            ("option[16].exists and (pkt6.msgtype == 3 or pkt.iface == 'eth0')", True),
            ("concat('a', 'b') == 'ab'", True),
            ("lcase('AB') == 'ab' and ucase('ab') == 'AB'", True),
            ("hexstring(0x0a0b, ':') == '0a:0b'", True),
            ("ifelse(option[17].exists, 'y', 'n') == 'n'", True),
            ("uint16totext(0x0010) == '16'", True),
            ("int8totext(0xff) == '-1'", True),
            ("option[1].hex == 0x000300010283070000aa", True),
        ],
    )
    def test_an_accessor_of_the_grammar_reads_the_packet(self, test, expected):
        missing = set()
        assert x6.evaluate(x6.parse_expression(test), PACKET, {"ALL": True}, missing) is expected, missing

    @pytest.mark.parametrize(
        "test,supply",
        [
            ("option[16].exists", "vendor_class"),
            ("option[15].hex == 'a'", "user_class"),
            ("relay6[0].option[18].hex == 'eth1'", "interface_id"),
            ("relay6[0].linkaddr == 2001:db8::1", "link_address"),
            ("pkt.iface == 'eth0'", "interface"),
            ("pkt6.msgtype == 1", "msgtype"),
            ("pkt6.transid == 5", "the transaction id"),
            ("pkt.src == fe80::1", "the packet's source address"),
        ],
    )
    def test_a_value_jen_does_not_have_leaves_the_test_undecided_and_names_what_to_supply(self, test, supply):
        missing = set()
        assert x6.evaluate(x6.parse_expression(test), {"duid": "0003aa"}, {}, missing) is None
        assert supply in missing

    @pytest.mark.parametrize(
        "test",
        [
            "pkt4.mac == 0x010203040506",
            "option[60].text == 'a'",
            "'true'",
            "option[16].exists &&",
            "relay4[1].exists",
            "option[nonesuch].exists",
            "pkt6.nothing == 1",
            "substring(option[15].hex,4,-2) == 'la'",
            "",
        ],
    )
    def test_anything_outside_the_grammar_is_cannot_evaluate(self, test):
        with pytest.raises(x6.ExprError):
            x6.evaluate(x6.parse_expression(test), PACKET, {}, set())

    def test_an_option_the_dump_printed_another_way_exists_and_its_value_is_not_guessed(self):
        client = {"duid": "0003aa", "options": {"39": None}, "options_complete": True}
        missing = set()
        assert x6.evaluate(x6.parse_expression("option[39].exists"), client, {}, missing) is True
        assert x6.evaluate(x6.parse_expression("option[39].hex == 'a'"), client, {}, missing) is None
        assert x6.evaluate(x6.parse_expression("option[40].exists"), client, {}, missing) is False


class TestTheLogOfARealKeaDhcp6:
    """D21 and D24: a DHCPv6 client is known by DUID, an exchange by DUID and tid, and each level shows what it shows."""

    ENTRIES = [(v, n) for v in VERSIONS for n in sorted(LOGS[v]["D55"])]

    @pytest.mark.parametrize("ver,name", ENTRIES)
    def test_at_info_the_log_names_the_client_the_message_and_the_interface_and_nothing_else(self, ver, name):
        entry = LOGS[ver]["INFO"][name]
        tx = kli.latest_transaction6(entry["lines"], entry["duid"])
        assert (tx["tid"], tx["message"], tx["interface"]) == (entry["tid"], "SOLICIT", "q283m6a")
        assert tx["classes"] is None and tx["subnet"] is None and tx["query"] is None and tx["complete"] is False

    @pytest.mark.parametrize("ver,name", ENTRIES)
    def test_at_45_the_log_names_the_subnet_and_the_classes_and_no_packet(self, ver, name):
        entry = LOGS[ver]["D45"][name]
        tx = kli.latest_transaction6(entry["lines"], entry["duid"])
        result, case = _explain(ver, name)
        assert tx["classes"]["id"] == "DHCP6_CLASSES_ASSIGNED" and "ALL" in tx["classes"]["classes"]
        assert tx["query"] is None and tx["complete"] is True
        if name == "x05-no-subnet":
            assert tx["subnet"] is None  # DHCP6_SUBNET_SELECTION_FAILED is a debuglevel 55 line
        else:
            assert tx["subnet"]["subnet_id"] == result["subnet"]["id"]

    @pytest.mark.parametrize("ver,name", ENTRIES)
    def test_at_55_the_dump_is_the_packet_that_was_sent(self, ver, name):
        entry, sent = LOGS[ver]["D55"][name], LOGS[ver]["clients"][name]
        tx = kli.latest_transaction6(entry["lines"], entry["duid"])
        dump = tx["query"]
        assert dump["msgtype"] == 1 and dump["wants"] == sent["wants"]
        assert set(dump["options"]) == {int(c) for c in sent["options"]}
        for code, value in dump["options"].items():
            assert value is None or value == sent["options"][str(code)], code
        assert {c for c, v in dump["options"].items() if v is None} <= {3, 6, 8, 25, 39}
        assert [
            (r["link_address"], r["peer_address"], {str(c): v for c, v in r["options"].items()}) for r in dump["relays"]
        ] == [(r["link_address"], r["peer_address"], r["options"]) for r in sent["relays"]]
        if name == "x05-no-subnet":
            assert tx["subnet"] == {"failed": True, "at": tx["subnet"]["at"]}

    @pytest.mark.parametrize("ver", VERSIONS)
    def test_the_dump_alone_gives_the_engine_the_answer_kea_gave(self, ver):
        """Log evidence end to end: the client rebuilt from Kea's own dump, not from what was sent."""
        for name in sorted(LOGS[ver]["D55"]):
            entry = LOGS[ver]["D55"][name]
            tx = kli.latest_transaction6(entry["lines"], entry["duid"])
            case = _case(ver, name)
            client = {
                "duid": entry["duid"],
                "options": tx["query"]["options"],
                "options_complete": True,
                "relays": tx["query"]["relays"],
                "wants": tx["query"]["wants"],
                "msgtype": tx["query"]["msgtype"],
            }
            if not client["relays"]:
                client["interface"] = tx["interface"]
            result = explain6(VECTORS[ver]["configs"]["main"], client, pool_used=_pool_used(case["used"]))
            want, _c = _explain(ver, name)
            assert result["answer"] == want["answer"], name
            assert [r["matched"] for r in result["classes"]] == [r["matched"] for r in want["classes"]], name

    def test_a_client_is_found_by_its_duid_however_it_is_written_and_never_by_another(self):
        entry = LOGS["3.0.5"]["D45"]["x02-class-port"]
        colon = ":".join(entry["duid"][i : i + 2] for i in range(0, len(entry["duid"]), 2))
        assert kli.latest_transaction6(entry["lines"], colon.upper())["tid"] == entry["tid"]
        assert kli.latest_transaction6(entry["lines"], entry["duid"][:-2] + "ff") is None
        assert kli.latest_transaction6(entry["lines"], "") is None

    def test_two_exchanges_of_one_client_are_never_stitched_together(self):
        first = LOGS["3.0.5"]["D45"]["x02-class-port"]
        lines = first["lines"] + [
            ln.replace(first["tid"], "0x999999").replace("q283m6-port, ", "") for ln in first["lines"]
        ]
        seen = kli.transactions6(lines, first["duid"])
        assert [t["tid"] for t in seen] == [first["tid"], "0x999999"]
        assert "q283m6-port" in seen[0]["classes"]["classes"] and "q283m6-port" not in seen[1]["classes"]["classes"]

    def test_33_prints_the_hardware_address_on_some_lines_and_the_key_is_still_the_duid(self):
        entry = LOGS["3.3.4"]["D55"]["x06-pd-direct"]
        assert any("hwtype=1 " in ln for ln in entry["lines"]) and any(
            "[no hwaddr info]" in ln for ln in entry["lines"]
        )
        tx = kli.latest_transaction6(entry["lines"], entry["duid"])
        assert tx["hwaddr"] == "02:83:07:00:00:06" and tx["query"] is not None

    def test_the_hint_names_the_level_each_missing_thing_needs(self):
        assert "debuglevel 55" in kli.level_hint6(["vendor_class"]) and "kea-dhcp6" in kli.level_hint6(["vendor_class"])
        assert "debuglevel 45 names the subnet Kea selected and lists the classes" in kli.level_hint6(["classes"])
        assert kli.level_hint6([]) == ""


class TestTheEngineIsPure:
    def test_dhcp_explain6_imports_nothing_that_does_io(self):
        tree = ast.parse(_read("..", "jen", "services", "dhcp_explain6.py"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported |= {a.name for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                imported |= {f"{node.module}.{a.name}" for a in node.names}
        allowed = {
            "__future__.annotations",
            "ipaddress",
            "re",
            "jen.services.dhcp_options",
            "jen.services.kea_classes",
            "jen.services.kea_config_view",
            "jen.services.kea_names",  # (Q291, B2-F9) no import of its own, no I/O
            "jen.services.pools6",
            "jen.services.dhcp_explain.DROP_SENTENCE",
            "jen.services.dhcp_explain.HIDDEN_SIBLING",
            "jen.services.dhcp_explain._and",
            "jen.services.dhcp_explain._or",
            "jen.services.dhcp_explain.reservation_flags",
            "jen.services.reltime.plural",
        }
        assert imported == allowed
        calls = {n.func.id for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
        assert not calls & {"open", "print", "exec", "eval", "__import__"}

    def test_the_ipv4_engine_is_not_branched(self):
        source = _read("..", "jen", "services", "dhcp_explain.py")
        assert "dhcp6" not in source.lower() and "explain6" not in source

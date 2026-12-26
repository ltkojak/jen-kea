"""Q284 lane E: Explain is definite only where the rule was measured, and never reads past what the caller may see.

Pure (`py -m pytest --noconftest tests/test_q284_explain6.py`). Three parts:

1. THE GATE. `tests/vectors/q284_explain6.json` is the packet each of 83 clients sent, kea-dhcp6's own `config-get` and leases before
   it, and what the real kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 answered (reader D's 41 configurations of the pass on 7.4.0-beta.3 and nine of
   this lane's, run inside `systemd-nspawn --private-network`). No DEFINITE answer of `explain6` may disagree with Kea; an answer that
   says what Jen did not check is allowed, and the number of those is held so that "hedge everything" cannot pass either.
2. Each rule of the lane, by name, on a small configuration.
3. E1, the scope: nothing of a subnet outside `visible` enters a result, and every caller of the engine passes `visible`.
"""

import ast
import ipaddress
import json
import os

import pytest

from jen.services import dhcp_explain as x4
from jen.services import dhcp_explain6 as x6
from jen.services import kea_log_inputs as kli
from jen.services import pools6

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "vectors", "q284_explain6.json"), encoding="utf-8") as _fh:
    GATE = json.load(_fh)["versions"]
VERSIONS = sorted(GATE)
HEDGES = ("undecided", "unknown", "held")


def _opts(data):
    out, i = [], 0
    while i + 4 <= len(data):
        code, size = int.from_bytes(data[i : i + 2], "big"), int.from_bytes(data[i + 2 : i + 4], "big")
        out.append((code, data[i + 4 : i + 4 + size]))
        i += 4 + size
    return out


def client_of(sent_hex, interface):
    """The engine's client from the packet that was sent: the relay chain (outermost first) and the client's own options."""
    data, relays = bytes.fromhex(sent_hex), []
    while data and data[0] == 12:
        relay = {
            "link_address": str(ipaddress.IPv6Address(data[2:18])),
            "peer_address": str(ipaddress.IPv6Address(data[18:34])),
            "options": {},
        }
        inner = b""
        for code, value in _opts(data[34:]):
            if code == 9:
                inner = value
            else:
                relay["options"][str(code)] = value.hex()
        relays.append(relay)
        data = inner
    client = {"msgtype": data[0], "options": {}, "options_complete": True, "relays": relays, "wants": []}
    for code, value in _opts(data[4:]):
        client["options"].setdefault(str(code), value.hex())
        if code == 1:
            client["duid"] = value.hex()
        if code == 3 and "na" not in client["wants"]:
            client["wants"].append("na")
        if code == 25 and "pd" not in client["wants"]:
            client["wants"].append("pd")
    if not relays:
        client["interface"] = interface
    return client


def _rows(leases):
    return [
        {
            "subnet_id": le["subnet-id"],
            "address": le["ip-address"],
            "prefix_len": le.get("prefix-len"),
            "lease_type": 2 if le["type"] == "IA_PD" else 0,
            "type_name": le["type"],
            "state": le.get("state", 0),
            "expired": False,
            "iaid": le.get("iaid"),
            "duid": le["duid"].replace(":", ""),
        }
        for le in leases
    ]


def run_case(ver, case):
    cfg = GATE[ver]["configs"][case["config"]]
    rows = _rows(case["leases_before"])
    mine = [r for r in rows if r["duid"] == case["duid"] and r["state"] == 0]

    def holder(value, kind):
        for r in rows:
            if r["address"] == str(value).split("/")[0] and r["duid"] != case["duid"] and r["state"] == 0:
                return {"duid": r["duid"], "expire": "", "linkable": True, "who": r["duid"]}
        return None

    return x6.explain6(
        cfg,
        client_of(case["sent_hex"], case["direct_interface"]),
        visible=None,
        leases=mine,
        pool_used=lambda sid, kind, pool: x6.count_pool(rows, sid, kind, pool),
        holder_of=holder,
    )


def judge(result, case):
    """(definite disagreements, hedged differences). A definite one is an answer given as certain that Kea did not give."""
    kea, definite, hedged = case["kea"], [], []
    if not kea["replied"]:
        if result.get("dropped") is not True:
            (hedged if result.get("dropped") is None else definite).append("Kea sent no reply")
        return definite, hedged
    if result.get("dropped") is True:
        return ["said dropped, Kea replied"], hedged
    for kind in ("na", "pd"):
        answer, did = result["answer"][kind], kea[kind]
        verdict = answer["verdict"]
        if verdict == "not-asked":
            continue
        if verdict in HEDGES:
            hedged.append(f"{kind}: {verdict}, did {did}")
        elif verdict in ("reserved", "lease"):
            if answer["value"] != did:
                (hedged if answer.get("same_iaid_assumed") else definite).append(
                    f"{kind}: {answer['value']}, did {did}"
                )
        elif verdict == "pool":
            inside = False
            if isinstance(did, str) and not did.startswith(("No", "status")):
                for pool in answer.get("among") or []:
                    if kind == "na":
                        bounds = pools6.parse_pool6(pool["pool"])
                        inside = inside or bool(bounds and bounds[0] <= int(ipaddress.IPv6Address(did)) <= bounds[1])
                    else:
                        net = ipaddress.IPv6Network(pool["pool"].split(" ")[0], strict=False)
                        inside = inside or ipaddress.IPv6Network(did, strict=False).subnet_of(net)
            if not inside:
                definite.append(f"{kind}: {answer['value']}, did {did}")
        elif answer.get("status") != did:
            definite.append(f"{kind}: {answer.get('status')}, did {did}")
    got = any(kea[k] and not str(kea[k]).startswith(("No", "status")) for k in ("na", "pd"))
    any_hedge = any(result["answer"][k]["verdict"] in HEDGES for k in ("na", "pd"))
    if got and result.get("subnet") is not None:
        soft = result.get("options_uncertain") or any_hedge
        dns = next((o for o in result["options"] if o["code"] == 23), None)
        if (dns or {}).get("data") != kea["dns"]:
            (hedged if soft or (dns or {}).get("uncertain") else definite).append(f"dns: {dns}, did {kea['dns']}")
        for key, mine in (("valid", "lifetime"), ("preferred", "preferred")):
            if kea[key] is None or result["answer"][mine] == kea[key]:
                continue
            low, high = result["answer"][mine + "_bounds"]
            if (
                (low is not None or high is not None)
                and (low is None or low <= kea[key])
                and (high is None or kea[key] <= high)
            ):
                continue  # the page gives the range
            (hedged if soft or result["answer"][mine + "_uncertain"] else definite).append(
                f"{key}: {result['answer'][mine]}, did {kea[key]}"
            )
        named = {p["subnet_id"] for k in ("na", "pd") for p in result["answer"][k].get("among") or []}
        named.add(result["subnet"]["id"])
        if kea["lease"] and kea["lease"][-1][1] not in named and not any_hedge:
            definite.append(f"lease in {kea['lease']}")
    return definite, hedged


def _case(ver, cell, client="c01"):
    return next(c for c in GATE[ver]["cases"] if c["cell"] == cell and c["client"] == client)


ALL_CASES = [(v, c["cell"], c["client"]) for v in VERSIONS for c in GATE[v]["cases"]]


class TestNoDefiniteAnswerDisagreesWithARealKeaDhcp6:
    @pytest.mark.parametrize("ver,cell,client", ALL_CASES, ids=[f"{v}:{c}:{n}" for v, c, n in ALL_CASES])
    def test_what_explain_says_for_certain_is_what_kea_did(self, ver, cell, client):
        case = _case(ver, cell, client)
        definite, _hedged = judge(run_case(ver, case), case)
        assert not definite, (case["note"], definite)

    @pytest.mark.parametrize("ver", VERSIONS)
    def test_the_gate_holds_three_versions_and_every_configuration(self, ver):
        cells = {c["cell"] for c in GATE[ver]["cases"]}
        assert len(GATE[ver]["cases"]) == 83 and len(cells) == 50
        assert VERSIONS == ["3.0.5", "3.2.1", "3.3.4"]

    @pytest.mark.parametrize("ver", VERSIONS)
    def test_a_hedge_is_the_exception_and_not_the_way_to_agree(self, ver):
        """Hedging every answer would pass the first test. These 17 of the 83 packets, and no more, end in an answer that says
        what Jen did not check where Kea's answer is not the one Jen would have named; the 66 that remain are Kea's own answer."""
        hedged = {f"{c['cell']}:{c['client']}" for c in GATE[ver]["cases"] if judge(run_case(ver, c), c)[1]}
        assert hedged == {
            "e01_two_scopes:c01",  # two reservations in different places
            "e01b_two_subnets:c01",
            "g02_subnet_then_global:c01",
            "e02_global_out_of_subnet:c01",  # a global reservation's address outside the selected subnet
            "e05_out_of_pool:c01",  # reservations-out-of-pool with a reserved address inside a pool
            "e13_early_global:c01",  # early-global-reservations-lookup
            "e16_ldra:c01",  # an interface-id with no link-address Kea uses: 3.0 and 3.2 differ
            "e16_ldra:c02",
            "e16_ldra:c03",
            "e18_class_order:c01",  # two classes set one option, one of them not of the first step
            "e18_class_order:c02",
            "e18_class_order:c03",
            "e29_additional:c01",
            "e20_lifetimes:c01",  # a preferred-lifetime longer than the valid-lifetime
            "e28_spawned:c01",  # a class Kea makes itself, with no class list
            "e35_reserved_held_by_another:c01",  # the reserved address is held by another client
            "e40_flex:c01",  # a flex-id reservation and a duid one
        }

    @pytest.mark.parametrize("ver", VERSIONS)
    @pytest.mark.parametrize(
        "cell,client,kind,verdict",
        [
            ("g01_file_order", "c01", "na", "pool"),  # GE 6: the lower id, with the higher one first in the file
            ("g01b_file_order_relayed", "c01", "na", "pool"),
            ("g03_guard_out", "c01", "na", "no-subnet"),
            ("g03_guard_out", "c02", "na", "pool"),
            ("g04_default_identifiers", "c01", "na", "reserved"),
            ("e06_leased_then_reserved_for_another", "c01", "na", "pool"),
            ("e07_lease_pool_guard_changed", "c01", "na", "pool"),
            ("e08_lease_outside_pools", "c01", "na", "pool"),
            ("e09_last_free_is_reserved", "c01", "na", "full"),
            ("e10_declined", "c01", "na", "full"),
            ("g08_reserved_pd_for_another", "c01", "pd", "full"),
            ("e12_drop", "c01", "na", "dropped"),
            ("g05_drop_known", "c01", "na", "dropped"),
            ("g05_drop_known", "c02", "na", "pool"),
            ("e14_linklocal_inner", "c01", "na", "pool"),
        ],
    )
    def test_these_measured_cases_get_a_definite_answer_and_it_is_keas(self, ver, cell, client, kind, verdict):
        case = _case(ver, cell, client)
        result = run_case(ver, case)
        assert result["answer"][kind]["verdict"] == verdict, (case["note"], result["answer"][kind])
        assert judge(result, case) == ([], []), case["note"]

    @pytest.mark.parametrize("ver", VERSIONS)
    def test_subnets_out_of_id_order_select_the_lower_id(self, ver):
        """GE 6 (reader B, B3): every vector of Q283 listed its subnets in id order, so "whatever the file's order" was never
        tried. Kea's own `config-get` lists them by id whatever its file's order was (the harness wrote 20 before 10), so the order
        is turned around here, where the engine reads it."""
        for cell in ("g01_file_order", "g01b_file_order_relayed"):
            case = _case(ver, cell)
            cfg = json.loads(json.dumps(GATE[ver]["configs"][case["config"]]))
            assert case["kea"]["lease"][-1][1] == 10 and {s["id"] for s in cfg["subnet6"]} == {10, 20}
            for order in ([10, 20], [20, 10]):
                cfg["subnet6"].sort(key=lambda s: order.index(s["id"]))
                assert [s["id"] for s in cfg["subnet6"]] == order
                result = x6.explain6(cfg, client_of(case["sent_hex"], case["direct_interface"]), visible=None)
                assert result["subnet"]["id"] == 10 and judge(result, case) == ([], []), order

    @pytest.mark.parametrize("ver", VERSIONS)
    def test_the_default_identifier_order_is_hw_address_then_duid(self, ver):
        case = _case(ver, "g04_default_identifiers")
        cfg = GATE[ver]["configs"][case["config"]]
        assert [next(k for k in r if k in ("duid", "hw-address")) for r in cfg["subnet6"][0]["reservations"]] == [
            "duid",
            "hw-address",
        ]
        result = run_case(ver, case)
        assert result["answer"]["na"]["value"] == "2001:db8:2::aa" == case["kea"]["na"]
        assert result["reservation"]["identifier_type"] == "hw-address"


# ── the rules, each on a small configuration ──────────────────────────────────────────────────────────────────────────────────────

DUID = "00030001aabbccddee01"
OTHER = "00030001aabbccddee09"


def cfg_of(*subnets, **more):
    return {"valid-lifetime": 4000, "preferred-lifetime": 3000, "subnet6": list(subnets), **more}


def sub(i, pools=("1000 - 10ff",), **more):
    return {
        "id": i,
        "subnet": f"2001:db8:{i}::/64",
        "pools": [
            {"pool": " - ".join(f"2001:db8:{i}::{end.strip()}" for end in p.split("-"))} if isinstance(p, str) else p
            for p in pools
        ],
        **more,
    }


def ask(cfg, client=None, **kw):
    kw.setdefault("visible", None)
    kw.setdefault("subnet_id", cfg["subnet6"][0]["id"] if cfg.get("subnet6") else None)
    return x6.explain6(cfg, dict({"duid": DUID}, **(client or {})), **kw)


def lease(address, subnet=1, **more):
    return {"address": address, "prefix_len": 128, "subnet_id": subnet, "type_name": "IA_NA", **more}


class TestAGuardClassKeaMakesItself:
    """E2 (FG 1, FL 5)."""

    @pytest.mark.parametrize("guard", ["HA_server1", "SPAWN_tm_gold", "VENDOR_CLASS_foo", "a-hook-class"])
    def test_with_no_class_list_of_keas_jen_cannot_tell(self, guard):
        cfg = cfg_of(sub(1, pools=[{"pool": "2001:db8:1::10 - 2001:db8:1::20", "client-classes": [guard]}]))
        result = ask(cfg)
        assert result["answer"]["na"]["verdict"] == "undecided"
        assert any(guard in line and "no configured class has that name" in line for line in result["cannot_tell"])

    @pytest.mark.parametrize("guard", ["HA_server1", "SPAWN_tm_gold"])
    def test_named_in_keas_list_it_is_satisfied_and_absent_from_a_list_jen_has_it_is_blocked(self, guard):
        cfg = cfg_of(sub(1, pools=[{"pool": "2001:db8:1::10 - 2001:db8:1::20", "client-classes": [guard]}]))
        named = ask(cfg, assigned_classes={"classes": ["ALL", guard, "UNKNOWN"], "at": "12:00"})
        assert named["answer"]["na"]["verdict"] == "pool"
        absent = ask(cfg, assigned_classes={"classes": ["ALL", "UNKNOWN"], "at": "12:00"})
        assert absent["answer"]["na"]["verdict"] == "none" and absent["answer"]["na"]["status"] == "NoAddrsAvail"

    def test_a_configured_class_that_did_not_match_still_blocks(self):
        cfg = cfg_of(
            sub(1, pools=[{"pool": "2001:db8:1::10 - 2001:db8:1::20", "client-classes": ["cpe"]}]),
            **{"client-classes": [{"name": "cpe", "test": "option[15].exists"}]},
        )
        result = ask(cfg, {"options": {}, "options_complete": True})
        assert result["answer"]["na"]["verdict"] == "none"

    def test_the_guard_of_a_subnet_at_selection_is_judged_the_same_way(self):
        cfg = cfg_of(sub(1, interface="eth0", **{"client-classes": ["HA_server1"]}))
        picked = x6.select_subnet6(cfg, {"duid": DUID, "interface": "eth0"}, {"ALL": True})
        assert picked["state"] == "undecided"
        said = x6.select_subnet6(cfg, {"duid": DUID, "interface": "eth0"}, {"ALL": True}, {"ALL", "HA_server1"})
        assert said["state"] == "selected" and said["subnet"]["id"] == 1


class TestAClientInClassDrop:
    """E4 (FG 3, FL 3): both families say the same words."""

    def test_dhcpv6_kea_drops_the_packet_and_answers_nothing(self):
        cfg = cfg_of(sub(1), **{"client-classes": [{"name": "DROP", "test": "option[15].exists"}]})
        result = ask(cfg, {"options": {"15": "0001ff"}, "options_complete": True})
        assert result["dropped"] is True and result["answer"]["na"]["verdict"] == "dropped"
        assert result["answer"]["na"]["value"] is None
        assert result["summary"] == "DHCPv6: Kea drops the packet and answers nothing (the client is in class DROP)."
        out = ask(cfg, {"options": {}, "options_complete": True})
        assert out["dropped"] is False and out["answer"]["na"]["verdict"] == "pool"

    def test_dhcpv6_a_drop_jen_cannot_decide_is_said(self):
        cfg = cfg_of(sub(1), **{"client-classes": [{"name": "DROP", "test": "option[15].exists"}]})
        result = ask(cfg)
        assert result["dropped"] is None and result["answer"]["na"]["verdict"] == "pool"
        assert any("whether Kea drops this client's packets" in line for line in result["cannot_tell"])

    def test_dhcpv4_says_the_same_sentence(self):
        cfg = {
            "valid-lifetime": 3600,
            "client-classes": [{"name": "DROP", "test": "option[60].hex == 'bad'"}],
            "subnet4": [{"id": 1, "subnet": "192.0.2.0/24", "pools": [{"pool": "192.0.2.10 - 192.0.2.20"}]}],
        }
        result = x4.explain(cfg, {"mac": "aa:bb:cc:dd:ee:01", "vendor_class": "bad"}, subnet_id=1)
        assert result["answer"]["ip"] is None
        assert result["answer"]["how"] == "the client is in class DROP: Kea drops the packet and answers nothing"
        assert x4.answer_line(result).endswith(
            "Kea drops the packet and answers nothing (the client is in class DROP)."
        )
        fine = x4.explain(cfg, {"mac": "aa:bb:cc:dd:ee:01", "vendor_class": "good"}, subnet_id=1)
        assert fine["answer"]["ip"] and "DROP" not in fine["answer"]["how"]
        assert x4.DROP_SENTENCE == x6.DROP_SENTENCE == "Kea drops the packet and answers nothing"


class TestTheClassesStepReadsAsSentences:
    def test_the_matched_classes_end_in_a_period_before_keas_own_classes(self):
        cfg = cfg_of(sub(1), **{"client-classes": [{"name": "cpe", "test": "option[15].exists"}]})
        result = ask(cfg, {"options": {"15": "0001ff"}, "options_complete": True})
        step = next(s for s in result["steps"] if s["stage"] == "classes")
        assert step["detail"].startswith("Matched: cpe. Kea's own classes for this client: ALL, UNKNOWN")
        none = ask(cfg, {"options": {}, "options_complete": True})
        detail = next(s for s in none["steps"] if s["stage"] == "classes")["detail"]
        assert detail.startswith("No configured client class matched. Kea's own classes for this client: ")


class TestALinkLocalLinkAddressIsSkipped:
    """E5 (FG 4)."""

    def test_the_next_relay_decides(self):
        cfg = cfg_of(sub(1), sub(2))
        client = {
            "duid": DUID,
            "relays": [
                {"link_address": "2001:db8:2::1", "peer_address": "fe80::2", "options": {}},
                {"link_address": "fe80::1", "peer_address": "fe80::3", "options": {}},
            ],
        }
        picked = x6.select_subnet6(cfg, client, {"ALL": True})
        assert picked["state"] == "selected" and picked["subnet"]["id"] == 2


class TestLeasesThatCouldNotBeRead:
    """E6 (FG 5): not read is never "no lease"."""

    def test_the_answer_is_cannot_tell_and_not_a_pool(self):
        result = ask(cfg_of(sub(1)), leases=[], leases_unread="StoreUnavailable")
        answer = result["answer"]["na"]
        assert answer["verdict"] == "unknown" and "could not be read" in answer["how"]
        assert "Jen cannot tell" in result["summary"] and "pool" not in result["summary"]
        assert ask(cfg_of(sub(1)), leases=[])["answer"]["na"]["verdict"] == "pool"

    def test_a_holder_lookup_that_fails_is_not_nobody_holds_it(self):
        cfg = cfg_of(sub(1, reservations=[{"duid": DUID, "ip-addresses": ["2001:db8:1::aa"]}]))

        def broken(value, kind):
            raise RuntimeError("the leases could not be read")

        result = ask(cfg, holder_of=broken)
        assert any("whether another client holds the reserved address" in line for line in result["cannot_tell"])
        assert not ask(cfg, holder_of=lambda value, kind: None)["cannot_tell"]

    def test_reservations_that_could_not_be_read_are_not_no_reservation(self):
        result = ask(cfg_of(sub(1)), reservations_unread="StoreUnavailable")
        step = next(s for s in result["steps"] if s["stage"] == "reservation")
        assert step["verdict"] == "undecided" and "Jen cannot tell whether the client is KNOWN" in step["detail"]


class TestWouldKeepItsCurrentAddress:
    """E7 (FL 1): only while the address is still the client's to keep."""

    HELD = [lease("2001:db8:1::1000", iaid=1)]

    def test_a_lease_in_an_open_pool_is_kept(self):
        answer = ask(cfg_of(sub(1)), leases=self.HELD)["answer"]["na"]
        assert (answer["verdict"], answer["value"]) == ("lease", "2001:db8:1::1000")

    def test_now_reserved_for_another_client_it_is_taken_away(self):
        cfg = cfg_of(sub(1, reservations=[{"duid": OTHER, "ip-addresses": ["2001:db8:1::1000"]}]))
        answer = ask(cfg, leases=self.HELD)["answer"]["na"]
        assert answer["verdict"] == "pool" and "now reserved for another client" in answer["how"]

    def test_its_pool_now_keeps_the_client_out(self):
        cfg = cfg_of(
            sub(1, pools=[{"pool": "2001:db8:1::1000 - 2001:db8:1::10ff", "client-classes": ["cpe"]}, "2000 - 20ff"]),
            **{"client-classes": [{"name": "cpe", "test": "option[15].exists"}]},
        )
        answer = ask(cfg, {"options": {}, "options_complete": True}, leases=self.HELD)["answer"]["na"]
        assert answer["verdict"] == "pool" and answer["among"] == [
            {"subnet_id": 1, "pool": "2001:db8:1::2000 - 2001:db8:1::20ff"}
        ]
        assert "now kept for cpe" in answer["how"]

    def test_in_no_pool_any_more(self):
        answer = ask(cfg_of(sub(1, pools=["2000 - 20ff"])), leases=self.HELD)["answer"]["na"]
        assert answer["verdict"] == "pool" and "in no pool of subnet 1 any more" in answer["how"]

    def test_a_request_with_another_iaid_is_another_request(self):
        client = {"options": {"3": "0000004d" + "00" * 8}, "options_complete": True}
        answer = ask(cfg_of(sub(1)), client, leases=self.HELD)["answer"]["na"]
        assert answer["verdict"] == "pool" and "IAID 77" in answer["how"]
        same = {"options": {"3": "00000001" + "00" * 8}, "options_complete": True}
        assert ask(cfg_of(sub(1)), same, leases=self.HELD)["answer"]["na"]["verdict"] == "lease"

    def test_without_the_iaid_of_the_request_the_answer_says_which_iaid_it_assumes(self):
        result = ask(cfg_of(sub(1)), leases=self.HELD)
        assert result["answer"]["na"]["same_iaid_assumed"] is True
        assert "(asking with the same IAID)" in result["summary"]


class TestTheFreeCountOfAPool:
    """E8 (FL 2): what Kea will not hand out is not free."""

    POOL = {"pool": "2001:db8:1::1000 - 2001:db8:1::1001"}

    def _rows(self, *rows):
        return [dict(lease(a), lease_type=0, state=s, expired=s != 0) for a, s in rows]

    def test_count_pool_tells_a_declined_address_from_a_lease(self):
        rows = self._rows(("2001:db8:1::1000", 0), ("2001:db8:1::1001", 1), ("2001:db8:1::9", 0))
        assert x6.count_pool(rows, 1, "na", self.POOL) == {
            "leased": 1,
            "declined": 1,
            "addresses": {"2001:db8:1::1000", "2001:db8:1::1001"},
            "declined_addresses": {
                "2001:db8:1::1001"
            },  # (Q285, IF e) which ones: a reserved address among them is not handed out
        }
        assert x6.count_pool(rows, 2, "na", self.POOL)["leased"] == 0

    def test_a_declined_address_is_not_free(self):
        rows = self._rows(("2001:db8:1::1000", 0), ("2001:db8:1::1001", 1))
        result = ask(cfg_of(sub(1, pools=[self.POOL])), pool_used=lambda s, k, p: x6.count_pool(rows, s, k, p))
        assert result["answer"]["na"]["verdict"] == "full" and result["pools"][0]["free"] == 0
        assert "1 of 2 leased, 1 declined" in result["why_not"][0]["text"]

    def test_an_address_reserved_for_another_client_is_not_free(self):
        cfg = cfg_of(sub(1, pools=[self.POOL], reservations=[{"duid": OTHER, "ip-addresses": ["2001:db8:1::1001"]}]))
        rows = self._rows(("2001:db8:1::1000", 0))
        result = ask(cfg, pool_used=lambda s, k, p: x6.count_pool(rows, s, k, p))
        assert result["answer"]["na"]["verdict"] == "full" and result["pools"][0]["reserved"] == 1
        # the same address leased to its own client is one address, not two
        both = self._rows(("2001:db8:1::1001", 0))
        again = ask(cfg, pool_used=lambda s, k, p: x6.count_pool(both, s, k, p))
        assert again["pools"][0]["free"] == 1 and again["pools"][0]["reserved"] == 0

    def test_where_the_reserved_ones_cannot_be_told_from_the_leased_the_count_is_not_printed(self):
        cfg = cfg_of(sub(1, pools=[self.POOL], reservations=[{"duid": OTHER, "ip-addresses": ["2001:db8:1::1001"]}]))
        result = ask(cfg, pool_used=lambda s, k, p: 1)  # a bare number: which addresses are leased is not known
        assert result["pools"][0]["free"] is None
        assert "free" not in (result["answer"]["na"]["value"] or "")
        assert any("has room" in line for line in result["cannot_tell"])

    def test_a_hosts_database_nobody_read_is_said(self):
        cfg = cfg_of(sub(1), **{"hosts-database": {"type": "mysql"}})
        assert any("could not read every reservation" in line for line in ask(cfg)["cannot_tell"])
        read = ask(cfg, reserved_in=lambda subnet_id: [])
        assert not any("could not read every reservation" in line for line in read["cannot_tell"])


class TestWhatJenDidNotCheckIsSaid:
    """E9 (FL 4, 6, 8)."""

    def test_two_reservations_in_different_places_name_no_reservation(self):
        cfg = cfg_of(
            sub(1, reservations=[{"duid": DUID, "ip-addresses": ["2001:db8:1::bb"]}], **{"reservations-global": True}),
            reservations=[{"duid": DUID, "ip-addresses": ["2001:db8:1::aa"]}],
        )
        result = ask(cfg)
        assert result["reservation"] is None and result["answer"]["na"]["verdict"] == "undecided"
        assert "2 reservations match this client in different places" in result["reservation_doubt"]
        assert next(s for s in result["steps"] if s["stage"] == "reservation")["verdict"] == "undecided"
        assert any("which reservation Kea honors" in line for line in result["cannot_tell"])

    def test_two_reservations_in_one_place_follow_the_identifier_order(self):
        cfg = cfg_of(
            sub(
                1,
                reservations=[
                    {"duid": DUID, "ip-addresses": ["2001:db8:1::bb"]},
                    {"hw-address": "aa:bb:cc:dd:ee:01", "ip-addresses": ["2001:db8:1::aa"]},
                ],
            )
        )
        assert ask(cfg)["answer"]["na"]["value"] == "2001:db8:1::aa"
        cfg["host-reservation-identifiers"] = ["duid", "hw-address"]
        assert ask(cfg)["answer"]["na"]["value"] == "2001:db8:1::bb"

    def test_two_classes_that_set_one_option_are_certain_only_among_classes_of_the_first_step(self):
        def dns(tail):
            return [{"name": "dns-servers", "code": 23, "space": "dhcp6", "data": f"2001:db8:d::{tail}"}]

        early = cfg_of(
            sub(1),
            **{
                "client-classes": [
                    {"name": "a", "test": "option[15].exists", "option-data": dns(1)},
                    {"name": "b", "test": "option[15].exists", "option-data": dns(2)},
                ]
            },
        )
        client = {"options": {"15": "0001ff"}, "options_complete": True}
        row = next(o for o in ask(early, client)["options"] if o["code"] == 23)
        assert row["data"] == "2001:db8:d::1" and "uncertain" not in row
        late = json.loads(json.dumps(early))
        late["client-classes"][0]["test"] = "member('UNKNOWN')"
        result = ask(late, client)
        row = next(o for o in result["options"] if o["code"] == 23)
        assert "Jen did not check that order" in row["uncertain"]
        assert any("dns-servers (23) for sure" in line for line in result["cannot_tell"])

    def test_several_open_pools_are_named_together(self):
        answer = ask(cfg_of(sub(1, pools=["1000 - 10ff", "2000 - 20ff"])))["answer"]["na"]
        assert answer["verdict"] == "pool" and len(answer["among"]) == 2
        assert "Jen did not check which" in answer["how"] and "from one of the pools" in answer["value"]
        one = ask(cfg_of(sub(1)))["answer"]["na"]
        assert len(one["among"]) == 1 and one["pool_text"] == "2001:db8:1::1000 - 2001:db8:1::10ff"

    def test_an_option_marked_never_send_leaves_no_row(self):
        option = {"name": "dns-servers", "code": 23, "space": "dhcp6", "data": "2001:db8:d::1"}
        cfg = cfg_of(sub(1, **{"option-data": [dict(option, **{"never-send": True})]}), **{"option-data": [option]})
        assert not [o for o in ask(cfg)["options"] if o["code"] == 23]
        cfg["subnet6"][0]["option-data"][0]["never-send"] = False
        assert [o for o in ask(cfg)["options"] if o["code"] == 23]


class TestTheMessageNameWithAnUnderscore:
    """FL 7: kea-dhcp6 writes INFORMATION_REQUEST, and the interface of the packet was lost with it."""

    def test_the_received_line_of_an_information_request_is_read(self):
        text = "DHCP6_PACKET_RECEIVED duid=[00:03:00:01:aa:bb:cc:dd:ee:01], [no hwaddr info], tid=0x1: INFORMATION_REQUEST (type 11) received from fe80::1 to ff02::1:2 on interface eth7"
        found = kli._RECEIVED6_RE.search(text)
        assert found and found.group("name") == "INFORMATION_REQUEST" and found.group("iface") == "eth7"
        dashed = kli._RECEIVED6_RE.search(text.replace("INFORMATION_REQUEST", "RELAY-FORW"))
        assert dashed and dashed.group("name") == "RELAY-FORW"


# ── E1: the scope ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────


def _campus():
    """Subnet 7 (the caller's) and subnet 8 (hidden) in one shared network; 9 stands alone."""
    seven = sub(7, pools=["1000 - 1000"], interface="eth7")
    eight = sub(
        8,
        reservations=[
            {"duid": DUID, "ip-addresses": ["2001:db8:8::777"], "hostname": "hidden-host", "client-classes": ["gold"]},
            {"duid": OTHER, "ip-addresses": ["2001:db8:8::778"], "hostname": "hidden-two"},
        ],
        **{
            "client-classes": ["gold"],
            "option-data": [{"name": "dns-servers", "code": 23, "space": "dhcp6", "data": "2001:db8:8::53"}],
        },
    )
    return {
        "valid-lifetime": 4000,
        "preferred-lifetime": 3000,
        "client-classes": [{"name": "gold"}],
        "subnet6": [sub(9)],
        "shared-networks": [{"name": "campus", "subnet6": [seven, eight]}],
    }


HIDDEN_WORDS = ("2001:db8:8:", "hidden-host", "hidden-two", "subnet 8", '"subnet_id": 8', '"id": 8')


class TestNothingOfASubnetTheCallerCannotSeeEntersAResult:
    """E1 (FD, the P1)."""

    def test_the_reservation_of_a_hidden_sibling_is_never_read(self):
        result = ask(_campus(), subnet_id=7, visible={7})
        text = json.dumps(result, default=str)
        for word in HIDDEN_WORDS:
            assert word not in text, word
        assert result["reservation"] is None
        # (Q285, IM) not "none": a sibling that was not read may hold one, so KNOWN is not stated either way
        step = next(s for s in result["steps"] if s["stage"] == "reservation")
        assert step["verdict"] == "undecided" and "Jen cannot tell whether the client is KNOWN" in step["detail"]
        assert "The client is UNKNOWN" not in text and '"UNKNOWN"' not in json.dumps(result["classes"], default=str)
        # the same words for a client with no reservation anywhere: nothing of the hidden subnet is told
        nobody = ask(_campus(), {"duid": OTHER.replace("02", "7f")}, subnet_id=7, visible={7})
        assert next(s for s in nobody["steps"] if s["stage"] == "reservation")["detail"] == step["detail"]
        assert "a subnet of this shared network you cannot see" in text
        assert result["subnet"]["candidates"] == [{"id": 7, "subnet": "2001:db8:7::/64"}]
        assert result["subnet"]["hidden_siblings"] is True

    def test_the_control_an_account_with_every_subnet_still_gets_all_of_it(self):
        result = ask(_campus(), subnet_id=7, visible=None)
        text = json.dumps(result, default=str)
        assert "2001:db8:8::777" in text and "hidden-host" in text and '"id": 8' in text
        assert "you cannot see" not in text and result["subnet"]["hidden_siblings"] is False

    def test_a_reservation_handed_in_for_a_hidden_subnet_is_dropped_too(self):
        row = {
            "subnet_id": 8,
            "id_name": "duid",
            "identifier_hex": DUID.upper(),
            "addresses": ("2001:db8:8::779",),
            "prefixes": (),
        }
        result = ask(_campus(), subnet_id=7, visible={7}, reservations=[row])
        assert "2001:db8:8::779" not in json.dumps(result, default=str) and result["reservation"] is None
        assert "2001:db8:8::779" in json.dumps(
            ask(_campus(), subnet_id=7, visible=None, reservations=[row]), default=str
        )

    def test_a_global_reservation_is_for_an_account_with_every_subnet_only(self):
        """(Q285, IE; RBAC-008) the configuration's global reservation and one handed in: neither enters a limited caller's result,
        and the page says the same words for a client that has one and for a client that has none."""
        cfg = _campus()
        cfg["reservations-global"] = True
        cfg["reservations"] = [{"duid": DUID, "ip-addresses": ["2001:db8:8::a1"], "hostname": "global-host"}]
        row = {
            "subnet_id": None,
            "id_name": "duid",
            "identifier_hex": DUID.upper(),
            "addresses": ("2001:db8:9::a2",),
            "prefixes": (),
        }
        limited = ask(cfg, subnet_id=7, visible={7}, reservations=[row])
        text = json.dumps(limited, default=str)
        for word in ("2001:db8:8::a1", "global-host", "2001:db8:9::a2", "The client is KNOWN"):
            assert word not in text, word
        assert limited["reservation"] is None
        step = next(s for s in limited["steps"] if s["stage"] == "reservation")
        assert (
            step["verdict"] == "undecided" and "global reservations, which your account does not read" in step["detail"]
        )
        bare = dict(cfg, reservations=[])
        assert json.dumps(ask(bare, subnet_id=7, visible={7}), default=str) == json.dumps(
            ask(cfg, subnet_id=7, visible={7}), default=str
        ), "a client with a global reservation and one without read the same to a limited account"
        # the control, on the subnet that stands alone (in the shared network the client also matches a sibling's reservation)
        whole = json.dumps(ask(cfg, subnet_id=9, visible=None), default=str)
        assert "2001:db8:8::a1" in whole and "global-host" in whole and "does not read" not in whole

    def test_without_reservations_global_nothing_is_said_of_them(self):
        assert "does not read" not in json.dumps(ask(_campus(), subnet_id=7, visible={7}), default=str)

    def test_a_full_pool_beside_a_hidden_sibling_is_not_called_noaddrsavail(self):
        asked = []

        def used(subnet_id, kind, pool):
            asked.append(subnet_id)
            return 1

        result = ask(_campus(), subnet_id=7, visible={7}, pool_used=used)
        answer = result["answer"]["na"]
        assert answer["verdict"] == "undecided" and answer["status"] is None
        assert "a subnet of this shared network you cannot see" in answer["how"]
        assert set(asked) == {7}, "no count of a hidden subnet's pool is even asked for"
        assert [p["subnet_id"] for p in result["pools"]] == [7]

    def test_the_reservations_of_other_clients_are_asked_for_visible_subnets_only(self):
        asked = []

        def reserved_in(subnet_id):
            asked.append(subnet_id)
            return []

        ask(_campus(), subnet_id=7, visible={7}, reserved_in=reserved_in)
        assert set(asked) == {0, 7}

    def test_a_hidden_subnet_chosen_by_hand_reads_as_a_subnet_that_does_not_exist(self):
        hidden = ask(_campus(), subnet_id=8, visible={7})
        absent = ask(_campus(), subnet_id=4242, visible={7})
        assert hidden["ok"] is False and absent["ok"] is False
        assert hidden["error"].replace("8", "N") == absent["error"].replace("4242", "N")

    def test_a_packet_kea_would_place_in_a_hidden_subnet_gets_the_sentence_of_a_client_nobody_has_seen(self):
        cfg = _campus()
        result = ask(cfg, {"link_address": "2001:db8:9::1"}, subnet_id=None, visible={7})
        assert result == {"ok": False, "error": x6.NO_VISIBLE_SUBNET, "steps": []}

    def test_selection_leaves_no_line_for_a_hidden_subnet_it_passes_over(self):
        cfg = cfg_of(sub(6, interface="eth7", **{"client-classes": ["gold"]}), sub(7, interface="eth7"))
        cfg["client-classes"] = [{"name": "gold", "test": "option[15].exists"}]
        client = {"duid": DUID, "interface": "eth7", "options": {}, "options_complete": True}
        seen = x6.select_subnet6(cfg, client, {"ALL": True, "gold": False}, None, {7})
        assert seen["subnet"]["id"] == 7 and not any(
            "subnet 6" in line or "gold" in line for line in seen["considered"]
        )
        every = x6.select_subnet6(cfg, client, {"ALL": True, "gold": False}, None, None)
        assert any("subnet 6" in line and "gold" in line for line in every["considered"])


def _calls(tree, names):
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            if name in names:
                yield node


class TestEveryCallerOfTheEnginePassesVisible:
    """The whole tree, never a file list: a caller that leaves `visible` out is a caller that reads every subnet."""

    def test_no_call_of_explain6_or_run6_under_jen_or_plugins_leaves_visible_out(self):
        root = os.path.join(HERE, "..")
        seen = 0
        for top in ("jen", "plugins"):
            for folder, _dirs, files in os.walk(os.path.join(root, top)):
                for name in files:
                    if not name.endswith(".py"):
                        continue
                    path = os.path.join(folder, name)
                    with open(path, encoding="utf-8") as fh:
                        tree = ast.parse(fh.read())
                    for call in _calls(tree, {"explain6", "run6"}):
                        seen += 1
                        assert "visible" in {k.arg for k in call.keywords}, f"{path}:{call.lineno}"
        assert seen == 2, (
            "explain_context.run6 calls the engine and the Explain route calls run6: a new caller is counted here"
        )

    def test_visible_has_no_default_in_the_engine_or_in_run6(self):
        with pytest.raises(TypeError):
            x6.explain6(cfg_of(sub(1)), {"duid": DUID})
        from jen.services import explain_context

        with open(explain_context.__file__, encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        run6 = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "run6")
        names = [a.arg for a in run6.args.kwonlyargs]
        assert run6.args.kw_defaults[names.index("visible")] is None, "a keyword with no default"

    def test_the_route_works_visible_out_once_from_the_resolver_of_the_ipv6_pages(self):
        from jen.routes import explain

        with open(explain.__file__, encoding="utf-8") as fh:
            source = fh.read()
        body = source.split("def explain6_context", 1)[1].split("\ndef ", 1)[0]
        assert body.count("visible_ids = ") == 1
        assert (
            'visible_ids = None if everything else {s.get("id") for s, _n in iter_subnet6(cfg) if visible(s.get("id"))}'
            in body
        )
        assert "return subnet6_visible(" in body

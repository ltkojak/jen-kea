"""Q285 lane 8 (the pass on Q284, IF, IU): Explain for DHCPv6 against the configurations it had NOT been measured on.

Pure (`py -m pytest --noconftest tests/test_q285_explain6.py`).

`tests/vectors/q285_explain6.json` is reader E's 33 configurations of the pass on Q284 (81 clients: the packet each sent, kea-dhcp6's
own `config-get` and leases before it, and what real kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 answered, the same on each). On `eb44f91d` 23 of
those clients got an answer that was definite and wrong (the pass, E3); the control `9909a599` had more. Here no definite answer
disagrees with Kea, the rules that became definite are named one by one with the client that measured them, and the kinds nobody
measured Jen's way say what Jen did not check.

The judge is `tests/test_q284_explain6.py`'s. Two of its readings are its own and not the engine's, and are held by name
(`JUDGES_OWN`): it reads the LAST of two IA_NAs where the page names the first, and it calls a lease that lies in a sibling subnet a
disagreement about the subnet where the address itself is Kea's.
"""

import json
import os

import pytest

from jen.services import dhcp_explain6 as x6
from tests import test_q284_explain6 as gate

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "vectors", "q285_explain6.json"), encoding="utf-8") as _fh:
    MEASURED = json.load(_fh)["versions"]
VERSIONS = sorted(MEASURED)

#: what the judge calls definite and is not the engine's: (cell, client) -> why
_SIBLING = "the address, its options and its lifetimes are Kea's; the lease lies in sibling 3"
JUDGES_OWN = {
    ("f11_two_ias", "c01"): "two IA_NAs: the judge reads the last, the page names the reserved one, Kea gave both",
    ("f11_two_ias", "c02"): "two IA_NAs, two reserved addresses: Kea gave both, the judge reads the last",
    ("f04_sibling_reservation_options", "c01"): _SIBLING,
    ("f05_sibling_lease_options", "c01"): _SIBLING,
    ("f33_reserved_leased_by_self_elsewhere", "c01"): _SIBLING,  # one of the cell's two configurations
}


def run(ver, case):
    cfg = MEASURED[ver]["configs"][case["config"]]
    rows = gate._rows(case["leases_before"])
    mine = [r for r in rows if r["duid"] == case["duid"] and r["state"] == 0]

    def holder(value, kind):
        """As `explain_context.holder_of6` answers: a declined address first, then another client's current lease."""
        for r in rows:
            if r["address"] == str(value).split("/")[0] and r["state"] == 1:
                return {"declined": True, "duid": "", "expire": "", "linkable": False, "who": ""}
        for r in rows:
            if r["address"] == str(value).split("/")[0] and r["duid"] != case["duid"] and r["state"] == 0:
                return {"duid": r["duid"], "expire": "", "linkable": True, "who": r["duid"]}
        return None

    return x6.explain6(
        cfg,
        gate.client_of(case["sent_hex"], case["direct_interface"]),
        visible=None,
        leases=mine,
        pool_used=lambda sid, kind, pool: x6.count_pool(rows, sid, kind, pool),
        holder_of=holder,
    )


def case_of(ver, cell, client="c01", note=""):
    """One measured client. A cell holds several configurations, each with a client c01: `note` picks one of them by its words."""
    cell = next(c["cell"] for c in MEASURED[ver]["cases"] if c["cell"] == cell or c["cell"].startswith(cell + "_"))
    found = [c for c in MEASURED[ver]["cases"] if c["cell"] == cell and c["client"] == client and note in c["note"]]
    assert found, (cell, client, note)
    return found[0]


def cases_of(ver, cell):
    return [c for c in MEASURED[ver]["cases"] if c["cell"].startswith(cell)]


ALL = [(v, i) for v in VERSIONS for i in range(len(MEASURED[v]["cases"]))]
EACH_VERSION = pytest.mark.parametrize("ver", VERSIONS)


class TestNoDefiniteAnswerDisagreesWithARealKeaDhcp6OnThirtyThreeMoreConfigurations:
    @pytest.mark.parametrize("ver,index", ALL, ids=[f"{v}:{i}:{MEASURED[v]['cases'][i]['cell']}" for v, i in ALL])
    def test_what_explain_says_for_certain_is_what_kea_did(self, ver, index):
        case = MEASURED[ver]["cases"][index]
        cell, client = case["cell"], case["client"]
        definite, _hedged = gate.judge(run(ver, case), case)
        if (cell, client) in JUDGES_OWN:
            assert all(d.startswith(("lease in", "na:")) for d in definite), (
                JUDGES_OWN[(cell, client)],
                definite,
            )
            return
        assert not definite, (case["note"], definite)

    @EACH_VERSION
    def test_the_file_holds_three_versions_and_every_configuration(self, ver):
        cells = {c["cell"] for c in MEASURED[ver]["cases"]}
        assert len(MEASURED[ver]["cases"]) == 81 and len(MEASURED[ver]["configs"]) == 45 and len(cells) >= 33
        assert VERSIONS == ["3.0.5", "3.2.1", "3.3.4"]

    @EACH_VERSION
    def test_a_hedge_is_the_exception_and_not_the_way_to_agree(self, ver):
        """Hedging every answer would pass the first test. The clients whose answer says what Jen did not check, where Kea's answer is
        not the one Jen would have named, are held as a number: 14 of 81. On `eb44f91d` it was 1, beside 23 definite and wrong."""
        hedged = [f"{c['cell']}:{c['client']}" for c in MEASURED[ver]["cases"] if gate.judge(run(ver, c), c)[1]]
        assert len(hedged) == HEDGED, sorted(hedged)


HEDGED = 14


class TestTheRulesThatBecameDefinite:
    """Each rule with the measured client that carries it. The control of every one is the pass's own run of the same clients through
    `eb44f91d` (`pass/q284pass/e/cmp-noble.txt`): definite and different there."""

    @EACH_VERSION
    @pytest.mark.parametrize(
        "cell", ["f06_kept_lease_pool_options", "f07_reserved_in_pool_options", "f27_kept_pd_options"]
    )
    def test_a_kept_or_reserved_address_gets_the_options_of_the_pool_it_lies_in(self, ver, cell):
        cases = cases_of(ver, cell)
        assert cases, cell
        for case in cases:
            result = run(ver, case)
            dns = next((o for o in result["options"] if o["code"] == 23), None)
            assert (dns or {}).get("data") == case["kea"]["dns"], (case["note"], dns)
            assert not result["options_uncertain"]

    @EACH_VERSION
    def test_a_reserved_address_that_is_declined_is_not_handed_out(self, ver):
        case = case_of(ver, "f10_reserved_declined")
        result = run(ver, case)
        assert result["answer"]["na"]["verdict"] == "pool", result["answer"]["na"]
        assert "is declined (a client reported it in use)" in json.dumps(result["steps"])
        assert result["reservation"] is not None, "the reservation still matches: only its address is not given"

    @EACH_VERSION
    def test_control__the_same_client_with_the_declined_row_unread_is_told_the_reserved_address(self, ver):
        """What the holder lookup answered before: current leases only."""
        case = case_of(ver, "f10_reserved_declined")
        blind = dict(case, leases_before=[le for le in case["leases_before"] if le.get("state", 0) != 1])
        assert run(ver, blind)["answer"]["na"]["verdict"] == "reserved"

    @EACH_VERSION
    def test_a_reservation_that_assigns_drop_is_answered_nothing(self, ver):
        cases = cases_of(ver, "f09")
        assert len(cases) == 5
        for case in cases:
            assert case["kea"]["replied"] is False
            result = run(ver, case)
            assert result["dropped"] is True, case["note"]

    @EACH_VERSION
    def test_option_79_is_read_before_the_mac_inside_the_duid(self, ver):
        for cell, client in (("g01", "c23"), ("g01", "c24"), ("g01", "c26")):
            case = case_of(ver, cell, client)
            result = run(ver, case)
            assert gate.judge(result, case) == ([], []), case["note"]
            assert result["answer"]["na"]["verdict"] in ("reserved", "pool")
        # the DUID-LL of client 2 behind option 79 of client 1: client 1's reservation matches, and client 1 holds its address
        mixed = case_of(ver, "f25", "c03")
        assert run(ver, mixed)["answer"]["na"]["verdict"] == "held" and gate.judge(run(ver, mixed), mixed)[0] == []

    def test_option_79_first_by_the_function_itself(self):
        duid_ll = "00030001aabbccddee01"
        relayed = {"duid": duid_ll, "relays": [{"options": {"79": "0001aabbccddee02"}}]}
        assert x6.kea_mac(relayed) == ("aa:bb:cc:dd:ee:02", "the relay's client link-layer address option (79)")
        assert x6.kea_mac({"duid": duid_ll}) == ("aa:bb:cc:dd:ee:01", "the MAC inside its DUID-LL")

    @EACH_VERSION
    def test_a_reservation_kea_never_matches_holds_its_address_all_the_same(self, ver):
        case = case_of(ver, "f18_hw_reserved_other", note="the client's own reservation by hw-address, not enabled")
        result = run(ver, case)
        assert case["kea"]["na"] == "NoAddrsAvail" and result["answer"]["na"]["status"] == x6.STATUS_NO_ADDRS

    @EACH_VERSION
    def test_a_lease_or_a_reservation_in_a_sibling_gets_that_subnets_lifetimes(self, ver):
        for cell in ("f04_sibling_reservation_options", "f05_sibling_lease_options"):
            case = case_of(ver, cell)
            result = run(ver, case)
            assert (result["answer"]["lifetime"], result["answer"]["preferred"]) == (
                case["kea"]["valid"],
                case["kea"]["preferred"],
            )
            dns = next((o for o in result["options"] if o["code"] == 23), None)
            assert (dns or {}).get("data") == case["kea"]["dns"], (cell, dns)


class TestTheKindsNobodyMeasuredSayWhatJenDidNotCheck:
    @EACH_VERSION
    @pytest.mark.parametrize(
        "cell, words",
        [
            ("f01_sibling_guarded_out_reservation", "reservation flags or a class guard of its own"),
            ("f02_sibling_guarded_known", "reservation flags or a class guard of its own"),
            ("f03_sibling_not_in_subnet", "reservation flags or a class guard of its own"),
        ],
    )
    def test_a_reservation_in_a_sibling_with_rules_of_its_own(self, ver, cell, words):
        for case in [c for c in MEASURED[ver]["cases"] if c["cell"] == cell and c["client"] == "c01"]:
            result = run(ver, case)
            assert words in " ".join(result["cannot_tell"]), result["cannot_tell"]
            assert result["reservation"] is None and result["answer"]["na"]["verdict"] == "undecided"
            step = next(s for s in result["steps"] if s["stage"] == "reservation")
            assert any(line.startswith("matches this client: a reservation in subnet") for line in step["evidence"])

    @EACH_VERSION
    def test_a_duid_of_another_hardware_type(self, ver):
        for client in ("c01", "c02"):
            result = run(ver, case_of(ver, "f24_nonether", client))
            assert "which Kea reads and Jen does not" in " ".join(result["cannot_tell"])
            assert result["answer"]["na"]["verdict"] == "undecided"

    def test_the_hardware_type_is_read_from_the_duid(self):
        assert x6.duid_other_hardware("00030006aabbccddee01") == 6
        assert x6.duid_other_hardware("0003001b0011223344556677") == 27
        assert (
            x6.duid_other_hardware("00030001aabbccddee01") is None
            and x6.duid_other_hardware("000200000009aabb") is None
        )

    @EACH_VERSION
    def test_a_class_lifetime_beside_a_kept_lease_and_an_additional_classes_lifetime(self, ver):
        for cell in ("g05_kept_class_lifetimes", "f08_kept_pool_additional"):
            for case in cases_of(ver, cell):
                result = run(ver, case)
                differs = (result["answer"]["lifetime"], result["answer"]["preferred"]) != (
                    case["kea"]["valid"],
                    case["kea"]["preferred"],
                )
                if differs:
                    assert result["answer"]["lifetime_uncertain"] or result["answer"]["preferred_uncertain"], case[
                        "note"
                    ]


class TestNoCountIsMadeFromReservationsThatWereNotRead:
    """IU: a pool of one address, that address another client's reservation, the hosts database not readable: "(1 free)"."""

    CFG = {
        "valid-lifetime": 4000,
        "preferred-lifetime": 3000,
        "hosts-database": {"type": "mysql", "name": "kea"},
        "subnet6": [
            {"id": 1, "subnet": "2001:db8:1::/64", "interface": "eth1", "pools": [{"pool": "2001:db8:1::1000/128"}]}
        ],
    }
    CLIENT = {"duid": "000100012a2b2c2d0a0b0c0d0e0f", "interface": "eth1", "wants": ["na"], "options": {}, "relays": []}

    def _ask(self, reserved_in):
        return x6.explain6(
            json.loads(json.dumps(self.CFG)),
            dict(self.CLIENT),
            visible=None,
            leases=[],
            pool_used=lambda sid, kind, pool: x6.count_pool([], sid, kind, pool),
            holder_of=lambda value, kind: None,
            reserved_in=reserved_in,
        )

    def test_unread_reservations_and_the_pool_has_no_free_count(self):
        result = self._ask(lambda sid: None)
        pool = result["pools"][0]
        assert pool["free"] is None and "could not all be read" in pool["unsure"]
        assert "free)" not in result["summary"], result["summary"]

    def test_control__read_and_reserved_for_another_client_it_is_no_address(self):
        row = {
            "subnet_id": 1,
            "id_name": "duid",
            "identifier_hex": "0003000199",
            "addresses": ("2001:db8:1::1000",),
            "prefixes": (),
        }
        result = self._ask(lambda sid: [row] if sid == 1 else [])
        assert result["pools"][0]["free"] == 0 and result["answer"]["na"]["status"] == x6.STATUS_NO_ADDRS

    def test_control__read_and_empty_it_is_one_free(self):
        result = self._ask(lambda sid: [])
        assert result["pools"][0]["free"] == 1 and "(1 free)" in result["summary"]


class TestASubnetWhoseGuardKeepsTheClientOutGivesNoAddress:
    """IG (reader E's E7): the branch `if eligible is False and not candidates` could be replaced by `if False` with every test of the
    engine green; the answer then read "from pool ..." where Kea answers NoAddrsAvail. The last test here is that mutation."""

    CFG = gate.cfg_of(
        gate.sub(1, **{"client-classes": ["gold"]}),
        **{"client-classes": [{"name": "gold", "test": "option[16].exists"}]},
    )

    def test_the_only_subnet_keeps_the_client_out(self):
        result = gate.ask(
            json.loads(json.dumps(self.CFG)), {"wants": ["na", "pd"], "options": {}, "options_complete": True}
        )
        for kind, status in (("na", x6.STATUS_NO_ADDRS), ("pd", x6.STATUS_NO_PREFIX)):
            answer = result["answer"][kind]
            assert (answer["verdict"], answer["status"], answer["value"]) == ("none", status, None), answer
            assert "class guard keeps the client out" in answer["how"]

    def test_control__a_client_in_the_class_is_given_an_address_from_the_pool(self):
        client = {"wants": ["na"], "options": {"16": "00000009"}, "options_complete": True}
        assert gate.ask(json.loads(json.dumps(self.CFG)), client)["answer"]["na"]["verdict"] == "pool"

    def test_the_mutation_that_survived_is_red_now(self, tmp_path, monkeypatch):
        import importlib.util
        import inspect

        source = inspect.getsource(x6)
        branch = "        if eligible is False and not candidates:\n"
        assert source.count(branch) == 1
        mutated = tmp_path / "dhcp_explain6_mutated.py"
        mutated.write_text(source.replace(branch, "        if False:\n"), encoding="utf-8")
        spec = importlib.util.spec_from_file_location("jen.services.dhcp_explain6_mutated", mutated)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        client = {"duid": gate.DUID, "wants": ["na"], "options": {}, "options_complete": True}
        wrong = module.explain6(json.loads(json.dumps(self.CFG)), client, visible=None, subnet_id=1)
        assert wrong["answer"]["na"]["verdict"] != "none", (
            "the mutation changes the answer, so the first test of this class kills it"
        )


class TestALimitedCallerAndTheGlobalReservations:
    """IE with IU, and IG (E6). A limited caller's rows hold no global reservation (RBAC-008). Where Kea honors global reservations
    that is "not read", never "there are none": no free count is made over them. And the two readers of the context take the caller's
    scope with no default, as the engine and `run6` do."""

    CLIENT = {"duid": gate.DUID, "interface": "eth1", "wants": ["na"], "options": {}, "relays": []}

    def _run(self, cfg, visible):
        from jen.services import explain_context as ctx

        built = {"client": dict(self.CLIENT), "assigned": None, "selected": None}
        real_pool, real_holder = ctx.pool_used6, ctx.holder_of6
        ctx.pool_used6 = lambda sid, kind, pool, allowed: x6.count_pool([], sid, kind, pool)
        ctx.holder_of6 = lambda value, kind, duid, accessible_ids=None: None
        try:
            return ctx.run6(cfg, built, visible=visible, subnet_id=1, leases=[], reservations=[], every_reservation=[])
        finally:
            ctx.pool_used6, ctx.holder_of6 = real_pool, real_holder

    def test_global_reservations_in_force_and_a_limited_caller_gets_no_free_count(self):
        cfg = gate.cfg_of(gate.sub(1, pools=["1000 - 1000"], interface="eth1"), **{"reservations-global": True})
        result = self._run(cfg, {1})
        assert result["pools"][0]["free"] is None and "free)" not in result["summary"]
        assert any("could not read every reservation" in line for line in result["cannot_tell"])

    def test_control__the_same_for_a_caller_with_every_subnet_is_counted(self):
        cfg = gate.cfg_of(gate.sub(1, pools=["1000 - 1000"], interface="eth1"), **{"reservations-global": True})
        assert self._run(cfg, None)["pools"][0]["free"] == 1

    def test_control__with_no_global_reservations_in_force_a_limited_caller_is_counted_too(self):
        cfg = gate.cfg_of(gate.sub(1, pools=["1000 - 1000"], interface="eth1"))
        assert self._run(cfg, {1})["pools"][0]["free"] == 1

    def test_the_scope_has_no_default_in_the_two_readers(self):
        import ast

        from jen.services import explain_context as ctx

        with open(ctx.__file__, encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        for name in ("pool_used6", "reservations6_of"):
            fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == name)
            assert fn.args.args[-1].arg == "visible" and not fn.args.defaults, name

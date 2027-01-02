"""
tests/test_q290_i_compare.py
────────────────────────────
(Q290, lane I) The comparison Jen makes before it imports into two or more servers, pure: what a subnet the file brings inherits is judged by its
value in force (rows PG, PH, PJ), the options and their definitions a client of it is given (PJ, PH), `user-context` (PO), the order of the client
classes (PP), every pair of servers (PQ) and the refusal's words (PR). The defaults are the recorded ones under `jen/data/`.
"""

import copy
import itertools
import json

import pytest

from jen.services import import_compare as ic
from jen.services import kea_api_config as api

NEW = {"dhcp4": {"id": 2, "subnet": "10.2.0.0/24"}, "dhcp6": {"id": 2, "subnet": "2001:db8:2::/64"}}
SECTION = {"dhcp4": "Dhcp4", "dhcp6": "Dhcp6"}


def _paths(service, version="3.0.5"):
    return api.load_vector(version, service=service)[0]


def _server(glob=None, net=None, sub=None, service="dhcp4", classes=None, **top):
    """One server's section: `glob` at the global level, the shared network `campus` with `net`, and the settings `sub` of the subnet the import adds."""
    return {
        "glob": dict(glob or {}, **top),
        "net": dict(net or {}),
        "sub": dict(sub or {}),
        "classes": classes,
        "service": service,
    }


def _import(*servers, classes=None, versions=None, service="dhcp4"):
    """The differences of an import of one new subnet into `campus` on each of `servers`, with the file's `classes`."""
    listed, name = f"subnet{service[-1]}", SECTION[service]
    origs, after = [], []
    for server in servers:
        section = dict(server["glob"], **{"shared-networks": [dict(server["net"], name="campus", **{listed: []})]})
        section[listed] = []
        if server["classes"] is not None:
            section["client-classes"] = copy.deepcopy(server["classes"])
        origs.append({name: section})
        made = copy.deepcopy(section)
        made["shared-networks"][0][listed].append(dict(NEW[service], **server["sub"]))
        after.append({name: made})
    brought = {"shared-networks": [{"name": "campus", listed: [NEW[service]]}], listed: []}
    if classes is not None:
        brought["client-classes"] = classes
    versions = versions or ["3.0.5"] * len(servers)
    writes = [_paths(service, v) if v else None for v in versions]
    return ic.differences(origs, after, {name: brought}, service, writes, versions=versions)


def _said(found, service="dhcp4", names=("kea-a", "kea-b"), **kw):
    return ic.describe(found, list(names), service, **kw)


# one value of each inherited setting that is not Kea's default
VALUES = {
    "valid-lifetime": 600,
    "min-valid-lifetime": 300,
    "max-valid-lifetime": 9000,
    "preferred-lifetime": 500,
    "min-preferred-lifetime": 200,
    "max-preferred-lifetime": 800,
    "renew-timer": 100,
    "rebind-timer": 200,
    "t1-percent": 0.4,
    "t2-percent": 0.7,
    "calculate-tee-times": None,  # its default differs between the families
    "cache-threshold": 0.1,
    "cache-max-age": 100,
    "store-extended-info": True,
    "allocator": "random",
    "pd-allocator": "random",
    "rapid-commit": True,
    "offer-lifetime": 30,
    "ddns-send-updates": False,
    "ddns-override-no-update": True,
    "ddns-override-client-update": True,
    "ddns-replace-client-name": "always",
    "ddns-generated-prefix": "made",
    "ddns-qualifying-suffix": "a.example",
    "ddns-update-on-renew": True,
    "ddns-conflict-resolution-mode": "no-check-with-dhcid",
    "ddns-ttl": 100,
    "ddns-ttl-percent": 0.5,
    "ddns-ttl-min": 60,
    "ddns-ttl-max": 600,
    "hostname-char-set": "[^a-z]",
    "hostname-char-replacement": "x",
    "reservations-global": True,
    "reservations-in-subnet": False,
    "reservations-out-of-pool": True,
    "next-server": "10.0.0.7",
    "server-hostname": "boot.example",
    "boot-file-name": "boot.0",
    "match-client-id": False,
    "authoritative": True,
    # (Q291) Kea 3.2's and 3.3's settings, and the relay a shared network gives its subnets
    "adaptive-lease-time-threshold": 0.5,
    "ddns-reverse-zone": "rev.example",
    "relay": {"ip-addresses": ["10.0.0.254"]},
}
# what cannot be said at the global level: the shared network says it
NETWORK_ONLY = ("rapid-commit", "relay")
EVERY = [("dhcp4", key) for key in ic.INHERITED4] + [("dhcp6", key) for key in ic.INHERITED6]


def _value(service, key):
    if key == "calculate-tee-times":
        return service == "dhcp4"
    return VALUES[key]


class TestAnInheritedValueIsJudgedInForce:
    """PG, PH, PJ: D-I2."""

    @pytest.mark.parametrize("service,key", EVERY, ids=[f"{s}-{k}" for s, k in EVERY])
    def test_PJ_a_value_only_one_server_has_in_force_is_a_difference(self, service, key):
        """PJ: the global level of one server says it, the file does not bring it, and the imported subnet inherits it (`rapid-commit` cannot be said
        at the global level: the shared network says it)."""
        value = _value(service, key)
        # a preferred lifetime nobody sets is its bound (`test_PH_a_preferred_lifetime_nobody_sets_is_the_minimum`): both servers set one here
        both = {"preferred-lifetime": 400} if key.endswith("-preferred-lifetime") else {}
        ours = (
            _server(net={key: value}, service=service)
            if key in NETWORK_ONLY
            else _server(dict(both, **{key: value}), service=service)
        )
        for pair in ((ours, _server(both, service=service)), (_server(both, service=service), ours)):
            found = _import(*pair, service=service)
            assert found, key
            assert key in _said(found, service), _said(found, service)

    @pytest.mark.parametrize("service,key", EVERY, ids=[f"{s}-{k}" for s, k in EVERY])
    def test_PH_the_same_value_from_another_level_is_no_difference(self, service, key):
        """PH: Kea writes into a shared network and a subnet what they inherit; the same value in force from another level is the same server."""
        value = _value(service, key)
        ours = (
            _server(net={key: value}, service=service)
            if key in NETWORK_ONLY
            else _server({key: value}, service=service)
        )
        theirs = _server(
            None if key in NETWORK_ONLY else {key: value}, net={key: value}, sub={key: value}, service=service
        )
        assert _import(ours, theirs, service=service) == []

    def test_PG_a_bound_is_inherited_by_itself(self):
        """PG, the pass's pair: both servers' global says 600/300/1200 and A's network pins min and max to its lifetime. 7.4.2 took it."""
        globals_ = {"valid-lifetime": 600, "min-valid-lifetime": 300, "max-valid-lifetime": 1200}
        pinned = _server(globals_, net={"valid-lifetime": 600, "min-valid-lifetime": 600, "max-valid-lifetime": 600})
        plain = _server(globals_, net={"valid-lifetime": 600})
        for pair in ((pinned, plain), (plain, pinned)):
            said = _said(_import(*pair))
            assert "min-valid-lifetime" in said, said
        assert "600, from the shared network" in said and "300, from the global level" in said, said

    def test_PG_a_bound_nobody_sets_is_the_lifetime_in_force(self):
        ours = _server({"valid-lifetime": 600}, net={"min-valid-lifetime": 600, "max-valid-lifetime": 600})
        assert _import(ours, _server({"valid-lifetime": 600})) == []

    def test_PH_the_timers_kea_wrote_into_a_network_and_a_subnet(self):
        """PH, the pass's cell: global `renew-timer` and `rebind-timer` on both, one file as Kea wrote it. 7.4.2: "rebind-timer: not set; 75600"."""
        timers = {"valid-lifetime": 86400, "renew-timer": 43200, "rebind-timer": 75600}
        rendered = dict(
            timers, **{"min-valid-lifetime": 86400, "max-valid-lifetime": 86400, "t1-percent": 0.5, "t2-percent": 0.875}
        )
        assert _import(_server(timers), _server(timers, net=rendered, sub=rendered)) == []

    def test_PH_a_preferred_lifetime_nobody_sets_is_the_minimum(self):
        ours = _server({"min-preferred-lifetime": 300}, service="dhcp6")
        theirs = _server(
            {"min-preferred-lifetime": 300},
            net={"preferred-lifetime": 300, "min-preferred-lifetime": 300, "max-preferred-lifetime": 300},
            service="dhcp6",
        )
        assert _import(ours, theirs, service="dhcp6") == []

    def test_PH_a_class_definition_with_what_kea_writes_into_it(self):
        """PH, the third shape: a PXE class's own definition of 43, one file as Kea wrote it."""
        definition = {"name": "vendor-encapsulated-options", "code": 43, "type": "empty", "encapsulate": "PXE"}
        written = dict(definition, space="dhcp4", array=False, **{"record-types": ""})
        cls = {"name": "PXE", "test": "option[60].text == 'PXEClient'"}
        ours = [dict(cls, **{"option-def": [definition]})]
        theirs = [dict(cls, **{"option-def": [written], "next-server": "0.0.0.0", "option-data": []})]
        assert _import(_server(classes=ours), _server(classes=theirs), classes=ours) == []
        other = [dict(cls, **{"option-def": [dict(written, array=True)]})]
        assert _import(_server(classes=ours), _server(classes=other), classes=ours) != []

    def test_PJ_a_global_that_no_imported_subnet_inherits_is_not_compared(self):
        """D-I1: the scope does not change. Both networks and the subnet say their own, so the global level reaches nothing the file brings."""
        own = {"t1-percent": 0.3}
        ours = _server({"t1-percent": 0.4}, net=own, sub=own)
        theirs = _server({"t1-percent": 0.6}, net=own, sub=own)
        assert _import(ours, theirs) == []

    def test_PJ_a_setting_kea_does_not_hand_down_is_not_compared(self):
        """(Q291, RM) `server-tag` names the host and is on `NOT_COMPARED`. Until 7.4.3 this test also held `decline-probation-period` on one
        server only: that decides how long a declined address is kept from every client, and is compared from 7.4.4
        (`tests/test_q291_i_everything.py`)."""
        ours = _server({"server-tag": "a"})
        assert _import(ours, _server({"server-tag": "b"})) == []


class TestAServerWhoseVersionIsNotKnown:
    """D-I4: it has no defaults, and nothing passes on what is not known."""

    def test_PJ_a_value_one_server_says_is_not_the_default_nobody_can_say(self):
        found = _import(_server({"t1-percent": 0.5}), _server(), versions=["3.0.5", ""])
        assert [key for key, _ in found] == [("network", "campus"), ("subnet", 2)], found
        assert "kea-b: not known" in _said(found), _said(found)
        assert _import(_server({"t1-percent": 0.5}), _server()) == []

    def test_PJ_control_what_neither_configuration_says_is_not_compared(self):
        assert _import(_server(), _server(), versions=["3.0.5", ""]) == []
        assert _import(_server(), _server(), versions=["", ""]) == []

    def test_PJ_a_key_only_one_server_writes_is_no_default_without_the_other_servers_version(self):
        cls = {"name": "voip", "test": "option[60].text == 'p'"}
        written = dict(cls, **{"next-server": "0.0.0.0"})
        pair = (_server(classes=[cls]), _server(classes=[written]))
        assert _import(*pair, classes=[cls]) == []
        assert [key for key, _ in _import(*pair, classes=[cls], versions=["", "3.0.5"])] == [("class", "voip")]


class TestEveryServerWithEveryOther:
    """PQ: D-I7."""

    # A says nothing, B says nothing and its version is not known, C says what A's daemon does by itself
    A = (_server(), "3.0.5")
    B = (_server(), "")
    C = (_server({"t1-percent": 0.5}), "3.0.5")

    @pytest.mark.parametrize("order", list(itertools.permutations("ABC")), ids="".join)
    def test_PQ_three_servers_give_one_verdict_in_every_order(self, order):
        """PQ: B and C differ (nobody can say B's value), and A is the same as each; a comparison with the first server alone took the order ABC."""
        chosen = [getattr(self, letter) for letter in order]
        found = _import(*[s for s, _v in chosen], versions=[v for _s, v in chosen])
        assert [key for key, _ in found] == [("network", "campus"), ("subnet", 2)], found


def _option(code, data, **more):
    return dict({"code": code, "data": data}, **more)


class TestTheOptionsAClientIsGiven:
    """PJ, PH: D-I3."""

    @pytest.mark.parametrize("service,code", [("dhcp4", 6), ("dhcp6", 23)])
    def test_PJ_a_global_option_the_file_does_not_bring(self, service, code):
        one = "9.9.9.9" if service == "dhcp4" else "2001:db8::9"
        two = "1.1.1.1" if service == "dhcp4" else "2001:db8::1"
        ours = _server({"option-data": [_option(code, one)]}, service=service)
        theirs = _server({"option-data": [_option(code, two)]}, service=service)
        said = _said(_import(ours, theirs, service=service), service)
        assert "given to subnet 2" in said and f"kea-a: {one}, from the global level" in said, said
        absent = _said(_import(ours, _server(service=service), service=service), service)
        assert "kea-b: not set" in absent, absent

    def test_PJ_control_the_same_option_from_another_level(self):
        at_top = _server({"option-data": [_option(6, "9.9.9.9")]})
        at_network = _server(net={"option-data": [_option(6, "9.9.9.9")]})
        found = _import(at_top, at_network)
        # the shared network is one the file brings, so its own option list is still compared as before (D-I1: that comparison is unchanged)
        assert [key for key, _ in found] == [("network", "campus")], found

    def test_PJ_control_an_option_the_subnet_overrides_on_both(self):
        own = {"option-data": [_option(6, "8.8.8.8")]}
        ours = _server({"option-data": [_option(6, "9.9.9.9")]}, sub=own)
        theirs = _server({"option-data": [_option(6, "1.1.1.1")]}, sub=own)
        assert _import(ours, theirs) == []

    def test_PJ_an_option_by_name_and_by_code(self):
        ours = _server({"option-data": [{"name": "domain-name-servers", "data": "9.9.9.9, 8.8.8.8"}]})
        theirs = _server({"option-data": [_option(6, "9.9.9.9,8.8.8.8", space="dhcp4", **{"csv-format": True})]})
        assert _import(ours, theirs) == []

    def test_PJ_always_send_on_one_server(self):
        ours = _server({"option-data": [_option(6, "9.9.9.9", **{"always-send": True})]})
        theirs = _server({"option-data": [_option(6, "9.9.9.9")]})
        said = _said(_import(ours, theirs))
        assert "always sent" in said, said

    def test_PH_the_definition_of_an_option_a_client_is_given(self):
        data = {"option-data": [_option(222, "1")]}
        ours = _server(dict(data, **{"option-def": [{"name": "site", "code": 222, "type": "uint32"}]}))
        theirs = _server(dict(data, **{"option-def": [{"name": "site", "code": 222, "type": "string"}]}))
        said = _said(_import(ours, theirs))
        assert "the definition of option 222" in said and "uint32" in said and "string" in said, said
        written = {"name": "site", "code": 222, "type": "uint32", "space": "dhcp4", "array": False, "encapsulate": ""}
        assert _import(ours, _server(dict(data, **{"option-def": [written]}))) == []


class TestWhatStandsUnderUserContext:
    """PO: D-I5."""

    CLASS = {"name": "voip", "test": "option[60].text == 'p'"}

    def test_PO_a_limit_the_limits_hook_reads_on_one_server_only(self):
        limited = dict(self.CLASS, **{"user-context": {"limits": {"rate-limit": "1 packet per hour"}}})
        pair = (_server(classes=[self.CLASS]), _server(classes=[limited]))
        said = _said(_import(*pair, classes=[self.CLASS]))
        assert "the class 'voip'" in said and "user-context" in said and "1 packet per hour" in said, said

    @pytest.mark.parametrize("where", ["net", "sub"])
    def test_PO_on_a_shared_network_and_a_subnet(self, where):
        ours = _server(**{where: {"user-context": {"site": "a"}}})
        theirs = _server(**{where: {"user-context": {"site": "b"}}})
        assert "user-context, site" in _said(_import(ours, theirs))

    def test_PO_a_comment_is_the_same_in_both_spellings(self):
        ours = [dict(self.CLASS, comment="phones")]
        theirs = [dict(self.CLASS, **{"user-context": {"comment": "the phones"}})]
        assert _import(_server(classes=ours), _server(classes=theirs), classes=ours) == []


class TestTheOrderOfTheClasses:
    """PP: D-I6."""

    VOIP = {"name": "voip", "test": "option[60].text == 'p'"}
    PXE = {"name": "pxe", "test": "option[60].text == 'x'"}
    OWN = {"name": "own", "test": "option[60].text == 'o'"}

    def test_PP_two_orders_are_named(self):
        brought = [self.VOIP, self.PXE]
        found = _import(_server(classes=[self.VOIP, self.PXE]), _server(classes=[self.PXE, self.VOIP]), classes=brought)
        assert [key for key, _ in found] == [("class-order", None)], found
        assert _said(found) == "the order of the client classes (kea-a: voip, then pxe; kea-b: pxe, then voip)"

    def test_RM_a_class_the_file_does_not_bring_stands_in_the_order_too(self):
        """(Q291, RM, D-I6) Until 7.4.3 a class the file did not bring could stand anywhere, and this test said so; a real kea-dhcp4 gives a client
        that is in two classes the option of the one standing first, whether or not a file brought it."""
        brought = [self.VOIP, self.PXE]
        ours = _server(classes=[self.OWN, self.VOIP, self.PXE])
        theirs = _server(classes=[self.VOIP, self.PXE, self.OWN])
        found = _import(ours, theirs, classes=brought)
        assert [key for key, _ in found] == [("class-order", None)], found
        assert _said(found) == (
            "the order of the client classes (kea-a: own, then voip, then pxe; kea-b: voip, then pxe, then own)"
        )

    def test_RM_control_the_same_order_with_a_class_the_file_does_not_bring(self):
        brought = [self.VOIP, self.PXE]
        ours = _server(classes=[self.OWN, self.VOIP, self.PXE])
        assert _import(ours, copy.deepcopy(ours), classes=brought) == []


class TestTheWords:
    """PR: D-I8."""

    def test_PR_no_password_of_an_address_is_printed_from_a_global_option(self):
        ours = _server({"option-data": [_option(66, "http://bob:synthetic1@10.0.0.1/a")]})
        theirs = _server({"option-data": [_option(66, "http://10.0.0.2/a")]})
        said = _said(_import(ours, theirs))
        assert "synthetic1" not in said and "10.0.0.1" in said, said

    def test_PR_no_password_of_an_address_is_printed_from_a_class_test(self):
        one = [{"name": "c", "test": "option[61].text == 'http://bob:synthetic2@h/a'"}]
        two = [{"name": "c", "test": "option[61].text == 'http://h/b'"}]
        said = _said(_import(_server(classes=one), _server(classes=two), classes=one))
        assert "synthetic2" not in said and "test:" in said, said

    def test_PR_no_password_of_an_address_is_printed_from_an_inherited_value(self):
        ours = _server({"boot-file-name": "http://bob:synthetic3@h/a"})
        said = _said(_import(ours, _server({"boot-file-name": "http://h/a"})))
        assert "synthetic3" not in said and "boot-file-name" in said, said

    def test_PR_a_reservation_is_found_by_its_identifier_not_its_place(self):
        one = {"hw-address": "aa:bb:cc:00:00:01", "ip-address": "10.2.0.9"}
        two = {"hw-address": "aa:bb:cc:00:00:02", "ip-address": "10.2.0.8"}
        ours = _server(sub={"reservations": [one, two]})
        assert _import(ours, _server(sub={"reservations": [two, one]})) == []
        said = _said(_import(ours, _server(sub={"reservations": [dict(two, **{"ip-address": "10.2.0.7"}), one]})))
        assert said == "subnet 2 (reservation aa:bb:cc:00:00:02, ip-address: kea-a: 10.2.0.8; kea-b: 10.2.0.7)", said

    def test_PR_a_pool_is_found_by_its_range(self):
        low = {"pool": "10.2.0.10-10.2.0.20", "client-classes": ["a"]}
        high = {"pool": "10.2.0.30 - 10.2.0.40"}
        ours = _server(sub={"pools": [high, low]})
        theirs = _server(sub={"pools": [dict(low, pool="10.2.0.10 - 10.2.0.20", **{"client-classes": ["b"]}), high]})
        said = _said(_import(ours, theirs))
        assert "pool 10.2.0.10" in said and "kea-a: a; kea-b: b" in said, said

    def test_PR_bytes_kea_does_not_report_are_not_read_as_nothing(self):
        empty = {"code": 43, "csv-format": False}
        held = {"code": 43, "csv-format": False, "data": "0104c0a80001"}
        found = _import(_server({"option-data": [empty]}), _server({"option-data": [held]}))
        said = _said(found, over_api=[True, False])
        assert "kea-a: no value that Kea reports" in said and "kea-a: not set" not in said, said
        assert "kea-a: no value" in _said(found, over_api=[False, False])

    def test_PR_one_setting_many_subnets_inherit_is_said_once(self):
        found = _import(_server({"t1-percent": 0.4}), _server({"t1-percent": 0.6}))
        said = _said(found)
        assert said == (
            "the shared network 'campus', subnet 2 (t1-percent: kea-a: 0.4, from the global level; kea-b: 0.6, from the global level)"
        ), said


class TestWhatTheOracleFound:
    """Two shapes 7.4.2 refused that the first form of this change took (reader I's oracle, `pass/q290/I/cells/o2.py`)."""

    ONE = {"code": 6, "data": "1.1.1.1"}
    CLASS = {"name": "c", "test": "option[60].text == 'p'"}
    NINE = {"code": 6, "data": "9.9.9.9"}

    @pytest.mark.parametrize("scope", ["class", "global"])
    def test_PH_two_entries_of_one_code_in_two_orders_are_a_difference(self, scope):
        def cfg(entries):
            if scope == "global":
                return _server({"option-data": entries})
            return _server(classes=[dict(self.CLASS, **{"option-data": entries})])

        classes = [self.CLASS] if scope == "class" else None
        a, b = cfg([self.ONE, self.NINE]), cfg([self.NINE, self.ONE])
        assert _import(a, b, classes=classes) != []
        assert _import(a, cfg([self.ONE, self.NINE]), classes=classes) == []

    def test_PS_a_pools_empty_suffix_turns_off_the_one_its_subnet_would_give(self):
        pool = {"pool": "10.1.0.10 - 10.1.0.20"}
        top = {"ddns-qualifying-suffix": "a.example"}
        off = _server(top, sub={"pools": [dict(pool, **{"ddns-qualifying-suffix": ""})]})
        plain = _server(top, sub={"pools": [pool]})
        assert _import(off, plain) != [] and _import(plain, off) != []
        assert _import(off, off) == []

    def test_PS_control_an_empty_suffix_with_nothing_to_turn_off_is_no_difference(self):
        pool = {"pool": "10.1.0.10 - 10.1.0.20"}
        off = _server(sub={"pools": [dict(pool, **{"ddns-qualifying-suffix": ""})]})
        assert _import(off, _server(sub={"pools": [pool]})) == []

    def test_PJ_control_a_custom_option_by_name_and_by_code_is_one_option(self):
        defs = [{"name": "foo", "code": 230, "space": "dhcp4", "type": "uint32"}]
        by_name = _server({"option-def": defs, "option-data": [{"name": "foo", "data": "5"}]})
        by_code = _server({"option-def": defs, "option-data": [{"code": 230, "data": "5"}]})
        assert _import(by_name, by_code) == [] and _import(by_code, by_name) == []
        assert _import(by_name, _server({"option-def": defs, "option-data": [{"code": 230, "data": "6"}]})) != []


def _with_text(level, data, service):
    """One server that gives a text option `data` at `level` (tftp-server-name, or bootfile-url over DHCPv6)."""
    code = 66 if service == "dhcp4" else 59
    entry = {"option-data": [{"code": code, "data": data}]}
    if level == "class":
        return _server(classes=[dict(name="voip", test="member('ALL')", **entry)], service=service)
    if level == "pool":
        pool = "10.2.0.10-10.2.0.20" if service == "dhcp4" else "2001:db8:2::10-2001:db8:2::20"
        return _server(sub={"pools": [dict(pool=pool, **entry)]}, service=service)
    if level == "reservation":
        who = {"hw-address": "02:00:00:00:00:01"} if service == "dhcp4" else {"duid": "00:03:00:01:02:00:00:00:00:01"}
        return _server(sub={"reservations": [dict(who, **entry)]}, service=service)
    where = {"global": {"glob": entry}, "network": {"net": entry}, "subnet": {"sub": entry}}[level]
    return _server(service=service, **where)


def _two_texts(level, one, two, service):
    brought = [{"name": "voip", "test": "member('ALL')"}] if level == "class" else None
    pair = (_with_text(level, one, service), _with_text(level, two, service))
    return _import(*pair, classes=brought, service=service)


LEVELS = ("global", "network", "subnet", "pool", "class", "reservation")


class TestTheCharactersKeaTakesOffAText:
    """QN: Kea takes the space, the tab and the newline off a text and sends every other character (asked on the wire, kea-dhcp4 and kea-dhcp6 3.0.5,
    3.2.1 and 3.3.4); the comparison takes off no more than Kea does."""

    @pytest.mark.parametrize("service", ["dhcp4", "dhcp6"])
    @pytest.mark.parametrize("level", LEVELS)
    @pytest.mark.parametrize("other", ["abc\r", "abc\u00a0", "\u00a0abc", "abc\x0b", "abc\x0c"], ids=repr)
    def test_QN_a_character_kea_sends_is_a_difference(self, service, level, other):
        """QN: 7.4.2 called these `abc` and took the import; a client of one server gets another byte."""
        for pair in (("abc", other), (other, "abc")):
            found = _two_texts(level, *pair, service)
            assert found, (level, pair)
            said = _said(found, service)
            assert json.dumps(other) in said, said  # written out, not left to be seen

    @pytest.mark.parametrize("service", ["dhcp4", "dhcp6"])
    @pytest.mark.parametrize("level", LEVELS)
    @pytest.mark.parametrize("other", ["abc ", " abc", "abc\t", "abc\n", " \tabc\n "], ids=repr)
    def test_QN_control_what_kea_takes_off_is_no_difference(self, service, level, other):
        assert _two_texts(level, "abc", other, service) == [] and _two_texts(level, other, "abc", service) == []

    RECORD = [{"name": "foo", "code": 230, "space": "dhcp4", "type": "record", "record-types": "uint8, string"}]

    def _record(self, data):
        return _server({"option-def": self.RECORD, "option-data": [{"code": 230, "data": data}]})

    def test_QN_after_a_comma_too(self):
        """QN: a record's text field keeps a no-break space after its comma (`5,\\xa0abc` is sent with it). (Q291, RN) Until 7.4.3 this test gave
        the two values to tftp-server-name, ONE text: Kea sends what stands before the first comma of that and nothing after it (asked on the wire,
        `tests/test_q291_i_wire.py`), so it is held with a record now, which is what it describes."""
        assert _import(self._record("5,abc"), self._record("5,\u00a0abc"))
        assert _import(self._record("5,abc"), self._record("5, \n\tabc")) == []

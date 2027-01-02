"""
tests/test_q291_i_everything.py
────────────────────────────────
(Q291, lane I, row RM: D-I6) What decides the answer a client of an imported subnet gets is compared whether or not the file brings it.

Until 7.4.3 the check compared the objects the file brings and what the import changed. Two servers whose client class `lab` (which the file
does not name) had another test, another option, another lifetime or another boot file, whose classes stood in another order, whose neighbor
subnet in the shared network was another one, or that differed in `echo-client-id`, `dhcp-ddns` or `decline-probation-period`, took one import
and went on answering the clients of the imported subnets differently. Each case here was run on real kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and
3.3.4 (`pass/q291/I/cells/cells5.py`, section "DIFFER: what the file does not bring": served differently, and taken by 7.4.3).

Each refusal names the thing; each has its control (one configuration is taken). What is not compared is one list (`NOT_COMPARED_LIST`), and
each line of it is run here once.
"""

import copy

import pytest

from jen.services import import_compare as ic
from tests.test_q290_i_compare import NEW, SECTION, _import, _option, _paths, _said, _server

VOIP = {"name": "voip", "test": "option[60].text == 'phone'"}
LAB = {"name": "lab", "test": "option[60].text == 'lab'"}


def _refused(one, two, service="dhcp4", **kw):
    """The sentence of the difference, asked in both orders of the servers (each must be refused)."""
    found = _import(one, two, service=service, **kw)
    assert found and _import(two, one, service=service, **kw), "taken"
    return _said(found, service)


class TestEveryClientClassIsCompared:
    """RM, D-I6 (a): the file brings `voip`; `lab` is on the servers already."""

    @pytest.mark.parametrize(
        "theirs,said",
        [
            (
                dict(LAB, test="member('ALL')"),
                "the class 'lab' (test: kea-a: option[60].text == 'lab'; kea-b: member('ALL'))",
            ),
            (
                dict(LAB, **{"option-data": [_option(66, "b")]}),
                "the class 'lab' (option-data: kea-a: not set; kea-b: option tftp-server-name (66))",
            ),
            (dict(LAB, **{"valid-lifetime": 1200}), "the class 'lab' (valid-lifetime: kea-a: not set; kea-b: 1200)"),
            (dict(LAB, **{"boot-file-name": "b"}), "the class 'lab' (boot-file-name: kea-a: not set; kea-b: b)"),
            (
                dict(LAB, **{"next-server": "10.0.0.9"}),
                "the class 'lab' (next-server: kea-a: not set; kea-b: 10.0.0.9)",
            ),
            (
                dict(LAB, **{"only-in-additional-list": True}),
                "the class 'lab' (only-in-additional-list: kea-a: not set; kea-b: true)",
            ),
            (
                dict(LAB, **{"user-context": {"limits": {"rate-limit": "1 packet per hour"}}}),
                "the class 'lab' (user-context",
            ),
        ],
    )
    def test_RM_a_class_the_file_does_not_bring_that_differs_is_refused(self, theirs, said):
        """Control: `test_RM_control_the_same_classes_are_taken`."""
        ours = _server(classes=[VOIP, LAB])
        assert said in _refused(ours, _server(classes=[VOIP, theirs]), classes=[VOIP])

    def test_RM_a_class_only_one_server_has_is_refused_by_name(self):
        said = _refused(_server(classes=[VOIP, LAB]), _server(classes=[VOIP]), classes=[VOIP])
        assert "the class 'lab' (kea-a: option[60].text == 'lab'; kea-b: not there)" in said, said

    def test_RM_a_file_that_brings_no_class_at_all(self):
        """The import of a plain subnet: the classes of the servers still decide what its clients are given."""
        said = _refused(_server(classes=[LAB]), _server(classes=[dict(LAB, test="member('ALL')")]))
        assert "the class 'lab' (test:" in said, said

    def test_RM_the_definition_a_class_of_the_servers_uses(self):
        ours = _server(classes=[VOIP, dict(LAB, **{"option-def": [{"name": "zed", "code": 231, "type": "string"}]})])
        theirs = _server(classes=[VOIP, dict(LAB, **{"option-def": [{"name": "zed", "code": 231, "type": "uint8"}]})])
        said = _refused(ours, theirs, classes=[VOIP])
        assert "the class 'lab'" in said and "type: kea-a: string; kea-b: uint8" in said, said

    def test_RM_the_global_definition_of_an_option_such_a_class_holds(self):
        """`lab` is not the file's and holds option 230 by its code, the same on both servers; the servers' own definitions of 230 are not one
        (an array on one). The value here makes the same bytes under both, so the class is one class, and the definition is what is named.
        Control: one definition on both is taken."""
        lab = dict(LAB, **{"option-data": [{"code": 230, "data": "1500"}]})
        plain = {"option-def": [{"name": "zed", "code": 230, "type": "uint16"}]}
        array = {"option-def": [{"name": "zed", "code": 230, "type": "uint16", "array": True}]}
        said = _refused(_server(plain, classes=[VOIP, lab]), _server(array, classes=[VOIP, lab]), classes=[VOIP])
        assert "the definition of option 230" in said and "the class 'lab'" not in said, said
        assert _import(_server(plain, classes=[VOIP, lab]), _server(plain, classes=[VOIP, lab]), classes=[VOIP]) == []

    def test_RM_the_order_of_classes_the_file_does_not_bring(self):
        said = _refused(_server(classes=[VOIP, LAB]), _server(classes=[LAB, VOIP]), classes=[VOIP])
        assert "the order of the client classes (kea-a: voip, then lab; kea-b: lab, then voip)" in said, said

    def test_RM_control_the_same_classes_are_taken(self):
        rich = dict(LAB, **{"option-data": [_option(66, "b")], "valid-lifetime": 1200, "boot-file-name": "b"})
        assert (
            _import(_server(classes=[VOIP, rich]), _server(classes=[VOIP, copy.deepcopy(rich)]), classes=[VOIP]) == []
        )

    def test_RM_the_same_for_kea_dhcp6(self):
        lab = {"name": "lab", "test": "option[16].hex == 0x6C6162"}
        ours = _server(classes=[lab], service="dhcp6")
        theirs = _server(classes=[dict(lab, **{"preferred-lifetime": 900})], service="dhcp6")
        assert "the class 'lab' (preferred-lifetime: kea-a: not set; kea-b: 900)" in _refused(ours, theirs, "dhcp6")
        assert _import(ours, copy.deepcopy(ours), service="dhcp6") == []


def _neighbors(*neighbors, service="dhcp4", net=None, top=None, glob=None, own=None):
    """The differences of an import of one subnet into `campus`, where each server already has its own `neighbors[n]` subnets in `campus`, its
    own `net[n]` settings of the network, its own `top[n]` subnets outside it and its own `glob[n]` at the global level; `own` is what the
    imported subnet itself carries, on every server."""
    listed, name = f"subnet{service[-1]}", SECTION[service]
    origs, after = [], []
    new = dict(NEW[service], **(own or {}))
    for at, held in enumerate(neighbors):
        network = dict((net or [{}] * len(neighbors))[at], name="campus", **{listed: copy.deepcopy(held)})
        section = {"shared-networks": [network], listed: copy.deepcopy((top or [[]] * len(neighbors))[at])}
        section.update(copy.deepcopy((glob or [{}] * len(neighbors))[at]))
        origs.append({name: section})
        made = copy.deepcopy(section)
        made["shared-networks"][0][listed].append(copy.deepcopy(new))
        after.append({name: made})
    brought = {"shared-networks": [{"name": "campus", listed: [new]}], listed: []}
    writes = [_paths(service)] * len(neighbors)
    return ic.differences(origs, after, {name: brought}, service, writes, versions=["3.0.5"] * len(neighbors))


NEIGHBOR = {"id": 1, "subnet": "10.1.0.0/24", "pools": [{"pool": "10.1.0.10 - 10.1.0.20"}]}


class TestEverySubnetOfATouchedNetworkIsCompared:
    """RM, D-I6 (b): Kea may answer a client of a shared network from any subnet of it."""

    def test_RM_a_neighbor_only_one_server_has(self):
        found = _neighbors([NEIGHBOR], [])
        assert "subnet 1 (kea-a: 10.1.0.0/24 in campus; kea-b: not there)" in _said(found), _said(found)

    def test_RM_a_neighbor_only_the_second_server_has(self):
        """Reader A2, F8: the subnets of the network are read from every server, not from the first."""
        found = _neighbors([], [NEIGHBOR])
        assert "subnet 1 (kea-a: not there; kea-b: 10.1.0.0/24 in campus)" in _said(found), _said(found)

    def test_RM_control_a_kea_dhcp6_neighbor_typed_in_capitals_is_taken(self):
        """Reader A2, F3, the pair it found: a neighbor of kea-dhcp6 as a person typed it beside the same as the daemon answers it (7.4.3 took it).
        Control: another prefix is refused."""

        def held(up):
            return {
                "id": 1,
                "subnet": up("2001:db8:1::") + "/64",
                "pd-pools": [{"prefix": up("2001:db8:8::"), "prefix-len": 48, "delegated-len": 56}],
                "reservations": [{"duid": "00:03:00:01:02:00:00:00:00:09", "ip-addresses": [up("2001:db8:1::5")]}],
            }

        typed, answered = held(str.upper), held(str)
        assert _neighbors([typed], [answered], service="dhcp6") == []
        assert _neighbors([answered], [typed], service="dhcp6") == []
        assert _neighbors([typed], [dict(answered, subnet="2001:db8:a::/64")], service="dhcp6")

    @pytest.mark.parametrize(
        "change,said",
        [
            ({"pools": [{"pool": "10.1.0.10 - 10.1.0.99"}]}, "subnet 1 (pool"),
            ({"valid-lifetime": 60}, "valid-lifetime"),
            ({"option-data": [_option(6, "9.9.9.9")]}, "domain-name-servers (6)"),
            ({"reservations": [{"hw-address": "02:00:00:00:00:01", "ip-address": "10.1.0.5"}]}, "reservation"),
            ({"client-class": "voip"}, "client-class"),
        ],
    )
    def test_RM_a_neighbor_that_differs_is_refused(self, change, said):
        """Control: `test_RM_control_one_neighbor_on_both_is_taken`."""
        found = _neighbors([NEIGHBOR], [dict(NEIGHBOR, **change)])
        assert found and _neighbors([dict(NEIGHBOR, **change)], [NEIGHBOR])
        assert said in _said(found), _said(found)

    def test_RM_the_networks_own_settings(self):
        found = _neighbors([NEIGHBOR], [NEIGHBOR], net=[{"valid-lifetime": 600}, {"valid-lifetime": 900}])
        assert "valid-lifetime: kea-a: 600, from the shared network; kea-b: 900, from the shared network" in _said(
            found
        )

    def test_RM_what_a_neighbor_is_given_from_the_global_level(self):
        """The imported subnet names its own DNS servers on both servers, so nothing of it differs; the neighbor names none and takes the global
        ones, which are not the same on the two servers. A client of the shared network may be answered from the neighbor. Control: with the
        same global option on both, taken."""
        dns = {"option-data": [_option(6, "10.0.0.53")]}
        globs = [{"option-data": [_option(6, "1.1.1.1")]}, {"option-data": [_option(6, "9.9.9.9")]}]
        said = _said(_neighbors([NEIGHBOR], [NEIGHBOR], glob=globs, own=dns))
        assert (
            "the option domain-name-servers (6) given to subnet 1 (kea-a: 1.1.1.1, from the global level; kea-b: 9.9.9.9"
            in said
        ), said
        assert _neighbors([NEIGHBOR], [NEIGHBOR], glob=[globs[0], copy.deepcopy(globs[0])], own=dns) == []

    def test_RM_control_one_neighbor_on_both_is_taken(self):
        assert _neighbors([NEIGHBOR], [copy.deepcopy(NEIGHBOR)]) == []

    def test_RM_control_a_neighbor_typed_otherwise_is_taken(self):
        """R19: other spacing of the pool, and Kea's default written out."""
        typed = dict(NEIGHBOR, pools=[{"pool": "10.1.0.10-10.1.0.20"}], **{"valid-lifetime": 7200})
        assert _neighbors([NEIGHBOR], [typed]) == []

    def test_RM_not_compared_a_subnet_outside_the_networks_the_import_touches(self):
        """`NOT_COMPARED_LIST`: "a subnet that is neither in such a network nor in the file"."""
        elsewhere = {"id": 9, "subnet": "10.9.0.0/24"}
        assert _neighbors([NEIGHBOR], [NEIGHBOR], top=[[elsewhere], [dict(elsewhere, **{"valid-lifetime": 60})]]) == []
        assert _neighbors([NEIGHBOR], [NEIGHBOR], top=[[elsewhere], []]) == []

    def test_RM_not_compared_a_shared_network_the_import_does_not_touch(self):
        """`NOT_COMPARED_LIST`: "a shared network this import does not touch"."""
        assert _import_with_another_network() == []

    def test_RM_the_network_an_imported_subnet_stands_in(self):
        """D-I6 (b), the second half: the file brings a subnet at the top level and each server already holds that subnet inside its shared
        network. The network is not the file's and the import does not change it; it is compared all the same, its own settings (here the class
        that guards it, on one server only) and its other subnets. Control: two servers with the same network are taken."""
        assert _standing_in({}, {}) == []
        assert _standing_in({"subnet4": [NEIGHBOR]}, {"subnet4": [copy.deepcopy(NEIGHBOR)]}) == []
        said = _said(_standing_in({"client-classes": ["voip"]}, {}))
        assert "the shared network 'campus' (client-classes: kea-a: voip; kea-b: not set)" in said, said
        said = _said(_standing_in({"subnet4": [NEIGHBOR]}, {"subnet4": [dict(NEIGHBOR, **{"valid-lifetime": 60})]}))
        assert "subnet 1 (valid-lifetime" in said, said

    def test_RM_a_network_the_file_brings_with_no_subnet(self):
        """D-I6 (b), the first half: the file brings the shared network `campus` and no subnet of it. The network is one the import writes
        into, so every subnet a server has in it is compared. Control: the same subnet on both."""
        listed, name = "subnet4", "Dhcp4"

        def differences(*held):
            origs = [{name: {"shared-networks": [{"name": "campus", listed: [copy.deepcopy(h)]}]}} for h in held]
            after = copy.deepcopy(origs)
            for made in after:
                made[name]["shared-networks"][0]["valid-lifetime"] = 1234
            brought = {name: {"shared-networks": [{"name": "campus", "valid-lifetime": 1234, listed: []}]}}
            return ic.differences(
                origs, after, brought, "dhcp4", [_paths("dhcp4")] * len(held), versions=["3.0.5"] * len(held)
            )

        assert differences(NEIGHBOR, NEIGHBOR) == []
        said = _said(differences(NEIGHBOR, dict(NEIGHBOR, **{"client-class": "voip"})))
        assert "subnet 1 (client-class" in said, said


def _standing_in(*nets, service="dhcp4"):
    """The differences of an import whose file brings ONE subnet at the top level, where each server already holds that subnet inside its
    shared network `campus`; `nets[n]` is that server's own settings of the network and its other subnets."""
    listed, name = f"subnet{service[-1]}", SECTION[service]
    origs, after = [], []
    for net in nets:
        network = dict(net, name="campus")
        network[listed] = [dict(NEW[service]), *copy.deepcopy(net.get(listed, []))]
        origs.append({name: {"shared-networks": [network], listed: []}})
        made = copy.deepcopy(origs[-1])
        made[name]["shared-networks"][0][listed][0]["valid-lifetime"] = 1234
        after.append(made)
    brought = {listed: [dict(NEW[service], **{"valid-lifetime": 1234})]}
    writes = [_paths(service)] * len(nets)
    return ic.differences(origs, after, {name: brought}, service, writes, versions=["3.0.5"] * len(nets))


def _import_with_another_network():
    """As `_import` of two plain servers, each with a second shared network `far` of its own: another lifetime, another subnet."""
    listed, name = "subnet4", "Dhcp4"
    origs, after = [], []
    for at in range(2):
        far = {"name": "far", "valid-lifetime": 60 + at, listed: [{"id": 7 + at, "subnet": f"10.{7 + at}.0.0/24"}]}
        section = {"shared-networks": [{"name": "campus", listed: []}, far], listed: []}
        origs.append({name: section})
        made = copy.deepcopy(section)
        made["shared-networks"][0][listed].append(dict(NEW["dhcp4"]))
        after.append({name: made})
    brought = {"shared-networks": [{"name": "campus", listed: [NEW["dhcp4"]]}], listed: []}
    return ic.differences(origs, after, {name: brought}, "dhcp4", [_paths("dhcp4")] * 2, versions=["3.0.5"] * 2)


class TestTheServerWideSettingsAreCompared:
    """RM, D-I6 (c): what a client is answered with, whatever subnet it is in."""

    @pytest.mark.parametrize(
        "key,value,said",
        [
            (
                "host-reservation-identifiers",
                ["client-id", "hw-address"],
                "the setting host-reservation-identifiers (kea-a: client-id, hw-address; kea-b: not set)",
            ),
            ("decline-probation-period", 60, "the setting decline-probation-period (kea-a: 60; kea-b: not set)"),
            ("echo-client-id", False, "the setting echo-client-id (kea-a: false; kea-b: not set)"),
            ("ip-reservations-unique", False, "the setting ip-reservations-unique (kea-a: false; kea-b: not set)"),
            (
                "early-global-reservations-lookup",
                True,
                "the setting early-global-reservations-lookup (kea-a: true; kea-b: not set)",
            ),
            ("reservations-lookup-first", True, "the setting reservations-lookup-first (kea-a: true; kea-b: not set)"),
            ("stash-agent-options", True, "the setting stash-agent-options (kea-a: true; kea-b: not set)"),
            (
                "compatibility",
                {"lenient-option-parsing": True},
                "the setting compatibility (kea-a: lenient-option-parsing true; kea-b: not set)",
            ),
            (
                "dhcp-ddns",
                {"enable-updates": True},
                "the setting dhcp-ddns (kea-a: enable-updates true; kea-b: enable-updates false)",
            ),
        ],
    )
    def test_RM_a_server_wide_setting_on_one_server_is_refused(self, key, value, said):
        """Control: `test_RM_control_a_default_written_out_is_no_difference` and the same value on both."""
        assert said in _refused(_server({key: value}), _server())
        assert _import(_server({key: value}), _server({key: copy.deepcopy(value)})) == []

    def test_RM_the_order_of_the_identifiers(self):
        """Kea looks a reservation up by each identifier in the order of this list."""
        said = _refused(
            _server({"host-reservation-identifiers": ["hw-address", "client-id"]}),
            _server({"host-reservation-identifiers": ["client-id", "hw-address"]}),
        )
        assert (
            "the setting host-reservation-identifiers (kea-a: hw-address, client-id; kea-b: client-id, hw-address)"
            in said
        )

    @pytest.mark.parametrize(
        "key,value",
        [
            ("host-reservation-identifiers", ["hw-address", "duid", "circuit-id", "client-id"]),
            ("decline-probation-period", 86400),
            ("echo-client-id", True),
            ("ip-reservations-unique", True),
            ("early-global-reservations-lookup", False),
            ("reservations-lookup-first", False),
            ("stash-agent-options", False),
            ("compatibility", {"lenient-option-parsing": False, "ignore-dhcp-server-identifier": False}),
            ("dhcp-ddns", {"enable-updates": False, "server-ip": "127.0.0.1", "server-port": 53001}),
        ],
    )
    def test_RM_control_a_default_written_out_is_no_difference(self, key, value):
        """R19: a file Kea wrote states its defaults; a hand-typed one beside it does not. One configuration."""
        assert _import(_server({key: value}), _server()) == []
        assert _import(_server(), _server({key: value})) == []

    def test_RM_the_same_for_kea_dhcp6(self):
        said = _refused(_server({"mac-sources": ["duid"]}, service="dhcp6"), _server(service="dhcp6"), "dhcp6")
        assert "the setting mac-sources (kea-a: duid; kea-b: not set)" in said, said
        said = _refused(
            _server({"relay-supplied-options": ["110"]}, service="dhcp6"), _server(service="dhcp6"), "dhcp6"
        )
        assert "the setting relay-supplied-options" in said, said

    def test_RM_control_what_kea_dhcp6_writes_into_the_relay_list_itself(self):
        """kea-dhcp6 writes option 65 into `relay-supplied-options` by itself (asked of the real daemons)."""
        hand = _server({"relay-supplied-options": ["110"]}, service="dhcp6")
        written = _server({"relay-supplied-options": ["65", "110"]}, service="dhcp6")
        assert _import(hand, written, service="dhcp6") == []
        assert (
            _import(
                _server(service="dhcp6"), _server({"relay-supplied-options": ["65"]}, service="dhcp6"), service="dhcp6"
            )
            == []
        )

    def test_RM_a_setting_an_older_kea_does_not_have(self):
        """R19, a pair of two Kea versions (`pass/q291/I/cells/cross.py`: one configuration on 3.0.5 beside the file kea-dhcp6 3.2.1 writes of
        it). kea-dhcp6 3.2 writes `allow-address-registration: true` into every file it writes; 3.0 has no such setting. Its default on the
        Kea that has it is no difference. Control: another value than the default is one, and so is a server whose version is not known."""
        old, new = _server(service="dhcp6"), _server({"allow-address-registration": True}, service="dhcp6")
        for versions in (["3.0.5", "3.2.1"], ["3.0.5", "3.3.4"], ["3.2.1", "3.2.1"]):
            assert _import(old, new, service="dhcp6", versions=versions) == [], versions
            assert _import(new, old, service="dhcp6", versions=versions[::-1]) == [], versions
        off = _server({"allow-address-registration": False}, service="dhcp6")
        said = _said(_import(old, off, service="dhcp6", versions=["3.0.5", "3.2.1"]), "dhcp6")
        assert "the setting allow-address-registration (kea-a: not set; kea-b: false)" in said, said
        assert _import(old, new, service="dhcp6", versions=["", "3.2.1"])
        assert _import(old, new, service="dhcp6", versions=["3.2.1", ""])

    def test_RM_the_global_reservations_where_a_compared_subnet_takes_them(self):
        ours = {"reservations-global": True, "reservations": [{"hw-address": "02:00:00:00:00:09", "hostname": "a"}]}
        theirs = {"reservations-global": True, "reservations": [{"hw-address": "02:00:00:00:00:09", "hostname": "b"}]}
        said = _refused(_server(ours), _server(theirs))
        assert "the setting reservations (reservation 02:00:00:00:00:09, hostname: kea-a: a; kea-b: b)" in said, said

    def test_RM_not_compared_the_global_reservations_nobody_takes(self):
        """`NOT_COMPARED_LIST`: "the reservations of the global level while no compared subnet has reservations-global on and no server has
        early-global-reservations-lookup on"."""
        ours = {"reservations": [{"hw-address": "02:00:00:00:00:09", "hostname": "a"}]}
        theirs = {"reservations": [{"hw-address": "02:00:00:00:00:09", "hostname": "b"}]}
        assert _import(_server(ours), _server(theirs)) == []

    @pytest.mark.parametrize(
        "service,who",
        [("dhcp4", {"hw-address": "02:00:00:00:00:01"}), ("dhcp6", {"duid": "00:03:00:01:02:00:00:00:00:01"})],
    )
    def test_RM_the_global_reservations_under_the_early_lookup(self, service, who):
        """Reader A2, F1. With `early-global-reservations-lookup` on, Kea looks a client up among the global reservations before it picks a subnet,
        and the classes of the reservation are the client's though `reservations-global` is off everywhere: on real kea-dhcp4 and kea-dhcp6 3.0.5,
        3.2.1 and 3.3.4 the client got the class's option from one server and none from the other (`pass/q291/A2/kt/c1.py`, `c16.py`). Controls:
        with the setting off neither server gave it, and the same reservation on both is one configuration."""
        gold = {
            "name": "gold",
            "option-data": [{"name": "domain-name" if service == "dhcp4" else "bootfile-url", "data": "gold.example"}],
        }

        def server(early, classes):
            held = {"reservations": [dict(who, **({"client-classes": classes} if classes else {}))]}
            return _server(dict(held, **{"early-global-reservations-lookup": early}), classes=[gold], service=service)

        said = _refused(server(True, ["gold"]), server(True, []), service)
        assert "the setting reservations (reservation" in said and "client-classes: kea-a: gold" in said, said
        assert _refused(server(True, []), server(True, ["gold"]), service)
        assert _import(server(True, ["gold"]), server(True, ["gold"]), service=service) == []
        assert _import(server(False, ["gold"]), server(False, []), service=service) == []

    def test_RM_not_compared_where_d2_is(self):
        """`NOT_COMPARED_LIST`: "the D2 connection of dhcp-ddns apart from enable-updates"."""
        ours = _server({"dhcp-ddns": {"enable-updates": True, "server-ip": "10.0.0.8", "sender-ip": "10.0.0.1"}})
        theirs = _server({"dhcp-ddns": {"enable-updates": True, "server-ip": "10.0.0.9", "sender-ip": "10.0.0.2"}})
        assert _import(ours, theirs) == []

    def test_E17_an_option_definition_nobody_uses_is_compared(self):
        """Used by no option and read by no test; and the same definition used by an option, and read by a test. Control: one definition."""
        ours = {"option-def": [{"name": "zed", "code": 231, "type": "string"}]}
        theirs = {"option-def": [{"name": "zed", "code": 231, "type": "uint8"}]}
        assert _import(_server(ours), _server(theirs))
        assert _import(_server(ours), _server(ours)) == []
        used = {"option-data": [{"name": "zed", "data": "1"}]}
        assert _import(_server(dict(ours, **used)), _server(dict(theirs, **used)))
        reads = [{"name": "k", "test": "option[zed].exists"}]
        assert _import(_server(ours, classes=reads), _server(theirs, classes=reads))

    @pytest.mark.parametrize(
        "key,one,two",
        [
            ("hooks-libraries", [{"library": "/usr/lib/kea/hooks/libdhcp_ha.so"}], []),
            ("lease-database", {"type": "memfile"}, {"type": "mysql", "name": "kea"}),
            ("hosts-database", {"type": "mysql", "host": "10.0.0.5"}, None),
            ("interfaces-config", {"interfaces": ["ens18"]}, {"interfaces": ["enp1s0"]}),
            ("control-sockets", [{"socket-type": "unix", "socket-name": "/run/kea/a.sock"}], []),
            ("loggers", [{"name": "kea-dhcp4", "severity": "DEBUG"}], [{"name": "kea-dhcp4", "severity": "INFO"}]),
            ("server-tag", "a", "b"),
            ("multi-threading", {"enable-multi-threading": False}, None),
            ("dhcp-queue-control", {"enable-queue": True, "queue-type": "kea-ring4"}, None),
            ("parked-packet-limit", 8, None),
            ("expired-leases-processing", {"reclaim-timer-wait-time": 5}, None),
            ("sanity-checks", {"lease-checks": "fix"}, None),
            ("statistic-default-sample-count", 5, None),
            ("config-control", {"config-fetch-wait-time": 5}, None),
            ("dhcp4o6-port", 6767, None),
            ("user-context", {"site": "a"}, {"site": "b"}),
            ("comment", "a", "b"),
        ],
    )
    def test_RM_not_compared_what_names_the_host(self, key, one, two):
        """Each line of `NOT_COMPARED_LIST` that is a key of the configuration, once (R4): two servers that differ in it take one import."""
        assert key in ic.NOT_COMPARED["global"]
        assert _import(_server({key: one}), _server({} if two is None else {key: two})) == []

    def test_RM_not_compared_the_interface_of_a_subnet_or_network(self):
        ours = _server(net={"interface": "ens18"}, sub={"interface": "ens18", "4o6-interface": "ens19"})
        theirs = _server(net={"interface": "enp1s0"}, sub={"interface": "enp1s0"})
        assert _import(ours, theirs) == []

    def test_RM_not_compared_comments(self):
        ours = _server(net={"comment": "a"}, sub={"comment": "a"}, classes=[dict(VOIP, comment="a")])
        theirs = _server(net={"comment": "b"}, sub={}, classes=[dict(VOIP)])
        assert _import(ours, theirs, classes=[VOIP]) == []


class TestThreeServers:
    """RM with three servers: the pair that differs is found wherever it stands."""

    @pytest.mark.parametrize("odd", [0, 1, 2])
    def test_RM_the_one_server_that_differs_is_found(self, odd):
        servers = [_server(classes=[VOIP, LAB]) for _ in range(3)]
        servers[odd] = _server(classes=[VOIP, dict(LAB, **{"boot-file-name": "b"})])
        found = _import(*servers, classes=[VOIP])
        said = _said(found, names=("kea-a", "kea-b", "kea-c"))
        assert "the class 'lab' (boot-file-name" in said and said.count("b") >= 1, said

    def test_RM_control_three_alike_are_taken(self):
        assert (
            _import(
                *[_server(classes=[VOIP, LAB], **{"decline-probation-period": 60}) for _ in range(3)], classes=[VOIP]
            )
            == []
        )

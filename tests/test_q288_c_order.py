"""
tests/test_q288_c_order.py
──────────────────────────
(Q288, rows MR and MA; the passes on 7.4.0-beta.5) What `config-get` of a real kea-dhcp4 or kea-dhcp6 says of a document it took, and what Jen makes of it. Kea returns several lists in an order of its
own and writes its own defaults into every object; a file a person (or Jen) wrote must still read as the daemon's configuration, and a change that was applied must still be recognized when its answer was
lost. The documents are the real daemons' own, on 3.0.5, 3.2.1 and 3.3.4:

    tests/vectors/q288_c_order.json   lists written out of order (`sent`) and the daemon's answer (`got`)
    tests/vectors/q288_c_bare.json    every kind of object written bare, and the answer (dhcp4: a PXE network)

Pure: runs under `--noconftest`.
"""

import copy
import json
import pathlib

import pytest

from jen.services import kea_api_config as api

VECTORS = pathlib.Path(__file__).parent / "vectors"
ORDER = json.loads((VECTORS / "q288_c_order.json").read_text(encoding="utf-8"))
BARE = json.loads((VECTORS / "q288_c_bare.json").read_text(encoding="utf-8"))
NAMES = sorted(k for k in ORDER if k != "_about")


def _case(vectors, name):
    service, version = name.split()
    top = api.SERVICE_KEY[service]
    said, running = {top: vectors[name]["sent"]}, {top: vectors[name]["got"]}
    paths = api.load_vector(f"{version}.0", **({"service": "dhcp6"} if service == "dhcp6" else {}))[0]
    return service, top, said, running, paths


@pytest.fixture
def shipped_defaults(monkeypatch):
    """`_is_the_change` asks the daemon which version's defaults apply; the version is the vector's."""

    def use(paths):
        monkeypatch.setattr(api, "defaults_for", lambda server, service: (paths, {}))

    return use


class TestMRTheListsKeaReturnsInItsOwnOrder:
    """MR."""

    @pytest.mark.parametrize("name", NAMES)
    def test_the_recorded_daemon_reorders_the_lists_the_rule_names(self, name):
        """The vectors are not vacuous: the daemon's answer holds these lists in another order than it was sent."""
        service, top, said, running, _ = _case(ORDER, name)
        sent, got = said[top], running[top]
        fam = service[-1]
        assert [n["name"] for n in sent["shared-networks"]] != [n["name"] for n in got["shared-networks"]]
        by_id = {s["id"]: s for s in got[f"subnet{fam}"]}
        assert [p["pool"] for p in sent[f"subnet{fam}"][0]["pools"]][0].split("-")[0] != by_id[9]["pools"][0][
            "pool"
        ].split("-")[0]
        assert [o.get("space") for o in got["option-def"]] == sorted(o.get("space") for o in got["option-def"])
        assert sent["interfaces-config"]["interfaces"] != got["interfaces-config"]["interfaces"]
        if fam == "6":
            assert sent["relay-supplied-options"] != got["relay-supplied-options"]
            assert [p["prefix"] for p in by_id[9]["pd-pools"]] != [p["prefix"] for p in sent["subnet6"][0]["pd-pools"]]

    @pytest.mark.parametrize("name", NAMES)
    def test_the_document_sent_is_the_daemons_configuration_both_ways(self, name, shipped_defaults):
        service, _top, said, running, paths = _case(ORDER, name)
        assert api.file_in_daemon(said, running, service, defaults=paths), api.difference_text(
            said, running, service, defaults=paths
        )
        assert api.difference_text(said, running, service, defaults=paths) == ""
        shipped_defaults(paths)
        assert api._is_the_change({"id": 1}, service, running, said) is True

    @pytest.mark.parametrize("name", NAMES)
    def test_what_is_a_difference_is_still_a_difference(self, name):
        """A list Kea keeps in the order sent, and the order within one option space, are part of the configuration."""
        service, top, said, running, _ = _case(ORDER, name)
        fam = service[-1]
        assert api._carries(running[top], said[top])

        def changed(edit):
            doc = copy.deepcopy(said)
            edit(doc[top])
            return not api._carries(running[top], doc[top])

        assert changed(lambda d: d["client-classes"].reverse()), "the order of client classes decides which wins"
        assert changed(lambda d: d[f"subnet{fam}"][0]["relay"]["ip-addresses"].reverse()), "relay addresses"
        assert changed(lambda d: d["host-reservation-identifiers"].reverse()), "the lookup order"
        assert changed(lambda d: d[f"subnet{fam}"][0]["client-classes"].reverse()), "a subnet's classes"
        assert changed(lambda d: d["hooks-libraries"].reverse()), "hooks load in order"
        assert changed(lambda d: d["option-data"].__setitem__(0, {**d["option-data"][0], "data": "77"}))
        assert changed(
            lambda d: d[f"subnet{fam}"][0]["pools"][0].__setitem__("client-classes", ["aa-class", "zz-class"])
        )
        assert changed(lambda d: d["shared-networks"][0].__setitem__("name", "mm-net"))

    def test_two_options_of_one_space_keep_their_order(self):
        sent = [{"code": 6, "data": "a"}, {"code": 6, "data": "b"}]
        kea = [
            {"code": 6, "name": "n", "space": "dhcp4", "data": "a"},
            {"code": 6, "name": "n", "space": "dhcp4", "data": "b"},
        ]
        assert api._walk(kea, sent, path="option-data") is None
        assert api._walk(list(reversed(kea)), sent, path="option-data") is not None

    def test_vendor_spaces_are_grouped_after_the_named_ones(self):
        """Kea lists `option-data` of the named spaces first and the vendor spaces (`vendor-N`) by number after them; the order within a space is what counts."""
        sent = [
            {"space": "vendor-4491", "code": 2, "data": "v"},
            {"space": "zz", "code": 1, "data": "z"},
            {"space": "vendor-9", "code": 3, "data": "w"},
            {"code": 6, "data": "d"},
        ]
        got = [
            {"space": "dhcp4", "code": 6, "data": "d"},
            {"space": "zz", "code": 1, "data": "z"},
            {"space": "vendor-9", "code": 3, "data": "w"},
            {"space": "vendor-4491", "code": 2, "data": "v"},
        ]
        assert api._walk(got, sent, path="option-data") is None

    def test_an_identity_used_twice_is_compared_by_position(self):
        sent = [{"name": "a", "x": 1}, {"name": "a", "x": 2}]
        assert api._walk(copy.deepcopy(sent), sent, path="shared-networks") is None
        assert api._walk(list(reversed(copy.deepcopy(sent))), sent, path="shared-networks") is not None

    def test_nothing_inside_a_user_context_or_hook_parameters_is_reordered(self):
        for path in ("user-context.pools", "hooks-libraries[0].parameters.shared-networks"):
            sent = [{"name": "b"}, {"name": "a"}]
            assert api._walk(list(reversed(sent)), sent, path=path) is not None

    @pytest.mark.parametrize("service", ["dhcp4", "dhcp6"])
    def test_the_passs_cell_networks_pools_and_subnets(self, service, shipped_defaults):
        """pass/q286pass/up/c6.py: `_is_the_change` answered False for a change applied with a network or a pool added where Kea lists it elsewhere."""
        top, sn = api.SERVICE_KEY[service], "subnet" + service[-1]
        a, b, net = (
            ("10.0.0.110-10.0.0.120", "10.0.0.170-10.0.0.180", "10.0.0.0/24")
            if service == "dhcp4"
            else ("2001:db8::110-2001:db8::120", "2001:db8::170-2001:db8::180", "2001:db8::/64")
        )
        shipped_defaults(api.load_vector("3.0.5", **({"service": "dhcp6"} if service == "dhcp6" else {}))[0])
        said = {top: {"shared-networks": [{"name": "zz", sn: []}, {"name": "aa", sn: []}], sn: []}}
        run = {top: {"shared-networks": [{"name": "aa", sn: []}, {"name": "zz", sn: []}], sn: []}}
        assert api._is_the_change({"id": 1}, service, run, said) is True

        def pools(*p):
            return {top: {sn: [{"id": 1, "subnet": net, "pools": [{"pool": x} for x in p]}]}}

        assert api._is_the_change({"id": 1}, service, pools(a, b), pools(b, a)) is True
        assert api._is_the_change({"id": 1}, service, pools(a, b), pools(b)) is False


class TestMAWhatKeaWritesIntoAnObjectThatSaidNothing:
    """MA (and its siblings, R10)."""

    @pytest.mark.parametrize("name", NAMES)
    def test_every_bare_object_is_the_daemons_configuration(self, name, shipped_defaults):
        service, _top, said, running, paths = _case(BARE, name)
        assert api.difference_text(said, running, service, defaults=paths) == ""
        assert api.file_in_daemon(said, running, service, defaults=paths)
        shipped_defaults(paths)
        assert api._is_the_change({"id": 1}, service, running, said) is True

    @pytest.mark.parametrize("name", [n for n in NAMES if n.startswith("dhcp4")])
    def test_a_pxe_field_an_operator_set_and_deleted_is_named(self, name):
        """The other side of the rule: a reservation or a class that runs a value of its own the file does not say is still a difference."""
        service, top, said, running, paths = _case(BARE, name)
        for where in (("reservations", 0), ("client-classes", 0), ("subnet4", 1, "reservations", 0)):
            for key, value in (("next-server", "10.9.9.9"), ("boot-file-name", "x"), ("server-hostname", "h")):
                edited = copy.deepcopy(running)
                holder = edited[top]
                for part in where:
                    holder = holder[part]
                holder[key] = value
                assert not api.file_in_daemon(said, edited, service, defaults=paths), (where, key)

    @pytest.mark.parametrize("version", ["3.0", "3.2", "3.3"])
    @pytest.mark.parametrize("v6", [False, True])
    def test_the_passs_cell_an_option_on_a_reservation(self, v6, version, shipped_defaults):
        """pass/q286pass/up/test_o286_i9.py: an option of a reservation said by the file as Jen writes it, and by Kea with `always-send` and `never-send`."""
        service, top, sn = ("dhcp6", "Dhcp6", "subnet6") if v6 else ("dhcp4", "Dhcp4", "subnet4")
        option = {
            "name": "dns-servers" if v6 else "domain-name-servers",
            "code": 23 if v6 else 6,
            "space": service,
            "data": "2001:db8::9" if v6 else "9.9.9.9",
            "csv-format": True,
        }
        written = {**option, "always-send": False, "never-send": False}
        reservation = (
            {"duid": "00:01:02", "ip-addresses": ["2001:db8::5"]}
            if v6
            else {"hw-address": "02:00:00:00:00:01", "ip-address": "10.0.0.5"}
        )
        net = "2001:db8::/64" if v6 else "10.0.0.0/24"

        def doc(o):
            return {top: {sn: [{"id": 1, "subnet": net, "reservations": [{**reservation, "option-data": [o]}]}]}}

        shipped_defaults(api.load_vector(f"{version}.0", **({"service": "dhcp6"} if v6 else {}))[0])
        assert api._is_the_change({"id": 1, "name": "x"}, service, doc(written), doc(option)) is True

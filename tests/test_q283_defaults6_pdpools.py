"""
tests/test_q283_defaults6_pdpools.py
────────────────────────────────────
Q283 (C12) - `pd-pools` is one of the keys kea-dhcp6 writes out by itself: a subnet a person wrote with no `pd-pools` comes back from `config-get` with `pd-pools: []`, and that is the same configuration.

The recording of Q282 gave EVERY subnet a `pd-pools`, so the key was never seen as an addition and `jen/data/kea_defaults6_<minor>.json` lacked `subnet6[].pd-pools` and `shared-networks[].subnet6[].pd-pools`: a hand-written
file with a subnet that has none read as "the daemon runs another configuration". The recording now carries a subnet with none at each place (`tests/kea_compat/test_q282_defaults6.py`, subnets 99 and 100), re-recorded on
real kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 (`tests/vectors/q282_defaults6_replies.json`), and the three data files are made from that recording (`tests/test_q282_defaults6.py` holds the two equal). Pure: runs under `--noconftest`.
"""

import copy
import json
import pathlib

import pytest

from jen.services import kea_api_config as api

VECTORS = pathlib.Path(__file__).parent / "vectors"
REPLIES = json.loads((VECTORS / "q282_defaults6_replies.json").read_text(encoding="utf-8"))
MINORS = ("3.0", "3.2", "3.3")


def shipped(minor):
    return api.load_vector(f"{minor}.0", service="dhcp6")[0]


def _subnet(doc, sid):
    for subnet in doc["subnet6"]:
        if subnet["id"] == sid:
            return subnet
    for network in doc["shared-networks"]:
        for subnet in network["subnet6"]:
            if subnet["id"] == sid:
                return subnet
    raise KeyError(sid)


@pytest.mark.parametrize("minor", MINORS)
class TestAFileWithASubnetThatHasNoPdPoolsIsTheDaemonsConfiguration:
    def test_the_recording_sent_a_subnet_with_none_at_each_place_and_the_daemon_wrote_an_empty_list(self, minor):
        rich, running = REPLIES[minor]["rich"], REPLIES[minor]["running"]
        for sid in (99, 100):
            assert "pd-pools" not in _subnet(rich, sid)
            assert _subnet(running, sid)["pd-pools"] == []

    def test_the_two_places_are_defaults_of_the_shipped_vector(self, minor):
        paths = shipped(minor)
        assert "subnet6[].pd-pools" in paths and "shared-networks[].subnet6[].pd-pools" in paths

    def test_the_file_as_sent_is_carried_by_what_the_daemon_runs(self, minor):
        rich, running = REPLIES[minor]["rich"], REPLIES[minor]["running"]
        assert api.file_in_daemon({"Dhcp6": rich}, {"Dhcp6": running}, "dhcp6", defaults=shipped(minor))
        assert api.difference_text({"Dhcp6": rich}, {"Dhcp6": running}, "dhcp6", defaults=shipped(minor)) == ""

    def test_a_populated_list_deleted_from_the_file_is_still_a_difference(self, minor):
        """The control: an EMPTY list is the default, a populated one is not, so deleting subnet 95's delegated prefixes is still named."""
        rich, running = copy.deepcopy(REPLIES[minor]["rich"]), REPLIES[minor]["running"]
        del _subnet(rich, 95)["pd-pools"]
        assert not api.file_in_daemon({"Dhcp6": rich}, {"Dhcp6": running}, "dhcp6", defaults=shipped(minor))
        assert "pd-pools" in api.difference_text({"Dhcp6": rich}, {"Dhcp6": running}, "dhcp6", defaults=shipped(minor))

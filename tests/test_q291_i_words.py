"""
tests/test_q291_i_words.py
───────────────────────────
(Q291, lane I, row RL: D-I3) The sentence of a difference names an option once, by its name and its code, and never says "not set" of a value
that is set.

7.4.3, reader I's cell `own/i1.py`: `ntp-servers` typed by name on one server and answered with its code 42 by the next, one value. The check
refused the pair in TWO items, "the option ntp-servers ... (A: 10.0.0.1; B: not set)" and "the option 42 ... (A: not set; B: 10.0.0.1)": a
refusal of one configuration, whose words sent the operator looking for a value that was there. The same for every standard option outside
Jen's catalog (62 of kea-dhcp4's 125, 54 of kea-dhcp6's 76).
"""

import pytest

from jen.services import import_compare as ic
from tests.test_q290_i_compare import _import, _said, _server

# reader I's cell: the options of `own/i1.py`, name-only beside Kea's answer
I1 = [
    ("dhcp4", "ntp-servers", 42, "10.0.0.1"),
    ("dhcp4", "root-path", 17, "/srv/nfs"),
    ("dhcp4", "v6-only-preferred", 108, "1800"),
    ("dhcp4", "domain-name-servers", 6, "9.9.9.9"),
    ("dhcp4", "v4-captive-portal", 114, "https://portal.example/"),
    ("dhcp6", "bootfile-param", 60, "a"),
    ("dhcp6", "v6-captive-portal", 103, "https://portal.example/"),
    ("dhcp6", "dns-servers", 23, "2001:db8::1"),
]


def _typed(name, data):
    return {"name": name, "data": data}


def _answered(service, name, code, data):
    """The entry as `config-get` answers it."""
    return {
        "name": name,
        "code": code,
        "space": service,
        "csv-format": True,
        "data": data,
        "always-send": False,
        "never-send": False,
    }


class TestOneOptionIsOneOption:
    """RL: a name and the code it means."""

    @pytest.mark.parametrize("service,name,code,data", I1)
    def test_RL_a_name_beside_keas_answer_is_one_configuration(self, service, name, code, data):
        """Control: `test_RL_control_another_value_is_one_item_that_names_the_option_once`."""
        typed = _server({"option-data": [_typed(name, data)]}, service=service)
        answered = _server({"option-data": [_answered(service, name, code, data)]}, service=service)
        assert _import(typed, answered, service=service) == []
        assert _import(answered, typed, service=service) == []
        coded = _server({"option-data": [{"code": code, "data": data}]}, service=service)
        assert _import(typed, coded, service=service) == []

    @pytest.mark.parametrize("service,name,code,data", I1)
    def test_RL_control_another_value_is_one_item_that_names_the_option_once(self, service, name, code, data):
        typed = _server({"option-data": [_typed(name, data)]}, service=service)
        other = _answered(service, name, code, data[:-1] + ("2" if data[-1] != "2" else "3"))
        found = _import(typed, _server({"option-data": [other]}, service=service), service=service)
        assert len(found) == 1, found
        said = _said(found, service)
        assert said.count(f"{name} ({code})") == 1 and said.count(name) == 1, said
        assert "not set" not in said and "not there" not in said, said
        assert f"the option {name} ({code}) given to subnet 2 (kea-a: " in said, said

    @pytest.mark.parametrize("where", ["net", "sub"])
    def test_RL_at_a_network_and_a_subnet(self, where):
        typed = _server(**{where: {"option-data": [_typed("root-path", "/srv")]}})
        answered = _server(**{where: {"option-data": [_answered("dhcp4", "root-path", 17, "/srv")]}})
        assert _import(typed, answered) == []
        said = _said(_import(typed, _server(**{where: {"option-data": [{"code": 17, "data": "/other"}]}})))
        assert "root-path (17)" in said and "not set" not in said, said

    def test_RL_in_a_class_a_pool_and_a_reservation(self):
        voip = {"name": "voip", "test": "option[60].text == 'phone'"}
        typed, coded = _typed("root-path", "/srv"), {"code": 17, "data": "/srv"}
        pool = {"pool": "10.2.0.10-10.2.0.20"}
        host = {"hw-address": "02:00:00:00:00:01", "ip-address": "10.2.0.5"}
        for held in (
            lambda entry: _server(classes=[dict(voip, **{"option-data": [entry]})]),
            lambda entry: _server(sub={"pools": [dict(pool, **{"option-data": [entry]})]}),
            lambda entry: _server(sub={"reservations": [dict(host, **{"option-data": [entry]})]}),
        ):
            assert _import(held(typed), held(coded), classes=[voip]) == []
            said = _said(_import(held(typed), held({"code": 17, "data": "/other"}), classes=[voip]))
            assert "option root-path (17), data: kea-a: /srv; kea-b: /other" in said, said


class TestTheWordsOfADifference:
    """RL, D-I3: what the operator reads."""

    def test_RL_an_option_only_one_server_gives(self):
        """Here "not set" is true, and it is said of the server that has none."""
        said = _said(_import(_server({"option-data": [_typed("root-path", "/srv")]}), _server()))
        assert (
            "the option root-path (17) given to subnet 2 (kea-a: /srv, from the global level; kea-b: not set)" in said
        ), said

    def test_RL_an_option_kea_has_no_name_for_is_named_by_its_code(self):
        ours = _server({"option-data": [{"code": 222, "csv-format": False, "data": "0A"}]})
        theirs = _server({"option-data": [{"code": 222, "csv-format": False, "data": "0B"}]})
        said = _said(_import(ours, theirs))
        assert (
            "the option 222 given to subnet 2 (kea-a: 0A, from the global level; kea-b: 0B, from the global level)"
            in said
        ), said

    def test_RL_an_option_of_another_space_names_its_space(self):
        ours = _server({"option-data": [{"name": "circuit-id", "space": "dhcp-agent-options-space", "data": "a"}]})
        theirs = _server({"option-data": [{"code": 1, "space": "dhcp-agent-options-space", "data": "b"}]})
        said = _said(_import(ours, theirs))
        assert "the option circuit-id (1) of space dhcp-agent-options-space given to subnet 2" in said, said
        assert said.count("circuit-id") == 1, said

    def test_RL_a_value_typed_as_hex_is_shown_as_what_it_spells(self):
        """One value in two spellings is not a difference; where the bytes differ, each server's is shown as the Options page shows it."""
        ours = _server({"option-data": [_typed("tftp-server-name", "abc")]})
        theirs = _server({"option-data": [{"code": 66, "csv-format": False, "data": "616264"}]})
        said = _said(_import(ours, theirs))
        assert (
            "the option tftp-server-name (66) given to subnet 2 (kea-a: abc, from the global level; kea-b: abd" in said
        ), said

    def test_RL_a_setting_that_is_a_map_is_shown_by_what_it_holds(self):
        """Not "there": the operator is told what the one server has."""
        said = _said(_import(_server({"compatibility": {"lenient-option-parsing": True}}), _server()))
        assert "the setting compatibility (kea-a: lenient-option-parsing true; kea-b: not set)" in said, said

    def test_RL_a_class_that_one_server_lacks_is_not_there(self):
        lab = {"name": "lab", "test": "member('ALL')"}
        said = _said(_import(_server(classes=[lab]), _server(classes=[])))
        assert "the class 'lab' (kea-a: member('ALL'); kea-b: not there)" in said, said

    def test_RL_the_label_of_an_option_key(self):
        assert ic.label(("option", ("dhcp4", 17)), "dhcp4") == "the global option root-path (17)"
        assert ic.label(("option", ("dhcp6", 60)), "dhcp6") == "the global option bootfile-param (60)"
        assert ic.label(("option", ("dhcp4", 222)), "dhcp4") == "the global option 222"

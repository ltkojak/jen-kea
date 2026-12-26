"""Q285, row HL of the pass on Q284: two ordinary changes that landed could never be settled after a lost reply, because the walk that asks "is this the change?" compared a network's subnets
by POSITION and did not know a subnet's written-out defaults inside a shared network for kea-dhcp6. Pure: `py -m pytest --noconftest tests/test_q285_walk.py`.
"""

import pytest

from jen.services import kea_api_config as api


def _net(family, *ids, **more):
    key = f"subnet{family}"
    prefix = "10.{}.0.0/24" if family == 4 else "2001:db8:{}::/64"
    return {
        "shared-networks": [{"name": "campus", key: [dict({"id": i, "subnet": prefix.format(i)}, **more) for i in ids]}]
    }


class TestANetworksSubnetsAreMatchedById:
    @pytest.mark.parametrize("family", [4, 6])
    def test_a_subnet_appended_behind_a_higher_id_is_the_same_configuration(self, family):
        """Kea reports them sorted by id (2, 9); Jen appended the one it moved in (9, 2)."""
        running, said = _net(family, 2, 9), _net(family, 9, 2)
        assert api._carries(running, said) and api._carries(said, running)
        assert api._walk(running, said) is None

    @pytest.mark.parametrize("family", [4, 6])
    def test_the_top_level_list_the_same(self, family):
        key = f"subnet{family}"
        running = {key: [{"id": 1, "subnet": "a"}, {"id": 5, "subnet": "b"}]}
        assert api._carries(running, {key: [{"id": 5, "subnet": "b"}, {"id": 1, "subnet": "a"}]})

    @pytest.mark.parametrize("family", [4, 6])
    def test_another_set_of_ids_is_still_a_difference(self, family):
        assert not api._carries(_net(family, 2, 9), _net(family, 9, 3))

    def test_the_same_id_twice_is_compared_as_written(self):
        twice = {"subnet4": [{"id": 1, "subnet": "a"}, {"id": 1, "subnet": "b"}]}
        assert not api._carries({"subnet4": [{"id": 1, "subnet": "b"}, {"id": 1, "subnet": "a"}]}, twice)

    def test_a_subnet_with_no_id_is_compared_as_written(self):
        running = {"subnet4": [{"subnet": "a"}, {"id": 2, "subnet": "b"}]}
        assert not api._carries(running, {"subnet4": [{"id": 2, "subnet": "b"}, {"subnet": "a"}]})
        assert api._carries(running, {"subnet4": [{"subnet": "a"}, {"id": 2, "subnet": "b"}]})

    def test_the_difference_inside_a_matched_subnet_is_named_at_the_daemons_place(self):
        running, said = _net(4, 2, 9), _net(4, 9, 2)
        said["shared-networks"][0]["subnet4"][1]["subnet"] = "10.99.0.0/24"  # subnet 2, written second
        assert api._walk(running, said) == ("shared-networks[0].subnet4[0].subnet", "10.99.0.0/24", "10.2.0.0/24")

    def test_which_lists_are_subnet_lists(self):
        assert api._is_subnet_list("subnet4") and api._is_subnet_list("shared-networks[3].subnet6")
        assert not api._is_subnet_list("subnet4[0].pools") and not api._is_subnet_list("shared-networks")
        assert api._subnet_identity({"id": 7}) == 7 and api._subnet_identity({"id": True}) is None
        assert api._subnet_identity({"id": "7"}) is None and api._subnet_identity([]) is None


class _Vector(frozenset):
    scalars: dict = {}


def _vector(**scalars):
    vector = _Vector(scalars)
    vector.scalars = scalars
    return vector


ALWAYS = "subnet6[].option-data[].always-send"
INSIDE = "shared-networks[0].subnet6[1].option-data[0].always-send"


class TestASubnetInsideANetworkHasASubnetsDefaults:
    def test_a_key_the_vector_lists_for_a_top_level_subnet_is_a_default_inside_a_network(self):
        vector = _vector(**{ALWAYS: False})
        assert api._vector_path("shared-networks[].subnet6[].option-data[].always-send", vector) == ALWAYS
        assert api._is_default(INSIDE, False, vector, ({},))

    def test_only_at_the_value_kea_writes_out(self):
        assert not api._is_default(INSIDE, True, _vector(**{ALWAYS: False}), ({},))

    def test_a_path_the_vector_lists_itself_is_read_as_it_was(self):
        own = "shared-networks[].subnet4[].option-data[].always-send"
        vector = _vector(**{own: False})
        assert api._vector_path(own, vector) == own

    def test_nothing_else_of_a_network_borrows_from_a_subnet(self):
        vector = _vector(**{ALWAYS: False})
        assert api._vector_path("shared-networks[].option-data[].always-send", vector) is None
        assert api._vector_path("client-classes[].option-data[].always-send", vector) is None
        assert not api._is_default("shared-networks[0].option-data[0].always-send", False, vector, ({},))

    @pytest.mark.parametrize("version", ["3.0", "3.2", "3.3"])
    def test_the_shipped_kea_dhcp6_vectors_answer_for_a_subnet_inside_a_network(self, version):
        """The row itself: a subnet with DNS servers added into a network. The control is the lookup the walk made before: the path is not in the shipped vector."""
        import json
        import pathlib

        data = json.loads(
            (pathlib.Path(api.__file__).resolve().parent.parent / "data" / f"kea_defaults6_{version}.json").read_text()
        )
        listed = set(data["paths"])
        inside = "shared-networks[].subnet6[].option-data[].always-send"
        assert inside not in listed and ALWAYS in listed, (
            "the control: the vector lists the top-level subnet's key only"
        )
        assert api._vector_path(inside, frozenset(listed)) == ALWAYS


SERVER = {"id": 7, "name": "kea-x", "api_url": "http://127.0.0.1:1"}
HELD = {
    "result": 1,
    "text": "Kea API request timed out.",
    "transport": "timeout",
    "stopped": "changed",
    "expect_hash": "A",
    "seen_hash": "B",
}


class TestTheLineAfterALostReplySaysWhatJenRead:
    """(Q285; the pass's own cells run against this Q, three lost replies) Jen reads the daemon once after a held-back second attempt. The line an operator
    reads says what that read showed: it never says "does not run this change" over a daemon Jen has just seen running it."""

    def _ask(self, monkeypatch, shows, again):
        monkeypatch.setattr(api, "_get", lambda server, service: ({"Dhcp4": {}}, "B", ""))
        monkeypatch.setattr(api, "_is_the_change", lambda server, service, got, document: shows)
        monkeypatch.setattr(api, "_set_if_unchanged", lambda server, service, got, digest: again)
        return api._ask_where_the_change_shows(SERVER, "dhcp4", {"Dhcp4": {}}, dict(HELD))

    def test_the_change_shown_and_its_set_unanswered_too(self, monkeypatch):
        reply = self._ask(monkeypatch, True, {"result": 1, "text": "x", "transport": "timeout"})
        assert reply["shown"] is True and reply["stopped"] == "changed"
        detail = api._after_a_set_without_an_answer(SERVER, "dhcp4", "A", reply)["detail"]
        assert "it runs this change and nothing else" in detail and "finishes it" in detail
        assert "does not run this change" not in detail

    def test_the_change_not_shown(self, monkeypatch):
        reply = self._ask(monkeypatch, None, {"result": 0})
        assert reply["shown"] is False
        detail = api._after_a_set_without_an_answer(SERVER, "dhcp4", "A", reply)["detail"]
        assert (
            "does not run this change and nothing else" in detail
            and "will not finish it" in detail
            and "Config history" in detail
        )

    def test_the_daemon_not_read(self, monkeypatch):
        monkeypatch.setattr(api, "_get", lambda server, service: (None, "", "no answer"))
        reply = api._ask_where_the_change_shows(SERVER, "dhcp4", {"Dhcp4": {}}, dict(HELD))
        assert "shown" not in reply
        detail = api._after_a_set_without_an_answer(SERVER, "dhcp4", "A", reply)["detail"]
        assert "could not be read afterward" in detail

    def test_an_answered_set_is_the_answer(self, monkeypatch):
        assert self._ask(monkeypatch, True, {"result": 0, "text": "ok"}) == {"result": 0, "text": "ok"}

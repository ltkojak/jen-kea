"""
tests/test_q291_i_rules.py
───────────────────────────
(Q291, lane I, row RS: D-I9) The six rules of the import check that no test held.

The pass on 7.4.3 changed one line of the check at a time and ran the tests IMPORT-001 names. Six of those changes left every test green: the
product did each right, and nothing would have said so the day it stopped. Each rule has its test here, and each test was turned red by the
one-line change the docstring names (`pass/q291/I/cells/mut291.py`), then green again.

The four that are pure are here; the two that the import route decides (a Kea version with no recorded defaults is named in the refusal, and
`over_api` reaches the sentence) are read on the page too.
"""

# the `world` fixture is imported from the Q286 file and named by the tests, which is what F811 flags
# ruff: noqa: F811

import copy
import html

import pytest

from jen.routes import subnets as routes
from jen.services import import_compare as ic
from tests._author_world import A, B
from tests.test_q286_import_plans import _servers, _text, world  # noqa: F401  (the world fixture and its steps)
from tests.test_q288_i_imports import DHCP4, V4, _cfg, _preview
from tests.test_q289_i_import_compare import KEA_TOP
from tests.test_q290_i_compare import _import, _option, _said, _server

VOIP = {"name": "voip", "test": "option[60].text == 'phone'"}
REFUSED = "would not take the same import"


class TestTheReservationModesOfKeaDhcp4:
    """RS 1. Mutation: `_RESERVATION_MODES` taken out of `INHERITED4`."""

    @pytest.mark.parametrize("mode", ["reservations-global", "reservations-in-subnet", "reservations-out-of-pool"])
    @pytest.mark.parametrize("where", ["glob", "net", "sub"])
    def test_RS_a_reservation_mode_in_force_is_compared(self, mode, where):
        """Kea's defaults: global false, in-subnet true, out-of-pool false. Control: the default written out is no difference."""
        default = mode == "reservations-in-subnet"
        said = _said(_import(_server(**{where: {mode: not default}}), _server()))
        assert (
            f"{mode}: kea-a: {str(not default).lower()}, from " in said
            and f"kea-b: {str(default).lower()}, Kea's default" in said
        ), said
        assert _import(_server(**{where: {mode: default}}), _server()) == []

    def test_RS_the_three_are_inherited_by_name(self):
        """By name, not through the table the check itself is built from."""
        for mode in ("reservations-global", "reservations-in-subnet", "reservations-out-of-pool"):
            assert mode in ic.INHERITED4 and mode in ic.INHERITED6, mode


class TestRapidCommitOfKeaDhcp6:
    """RS 2. Mutation: `rapid-commit` taken out of `INHERITED6`."""

    @pytest.mark.parametrize("where", ["net", "sub"])
    def test_RS_rapid_commit_in_force_is_compared(self, where):
        ours, theirs = _server(service="dhcp6", **{where: {"rapid-commit": True}}), _server(service="dhcp6")
        said = _said(_import(ours, theirs, service="dhcp6"), "dhcp6")
        assert "rapid-commit: kea-a: true, from " in said and "kea-b: false, Kea's default" in said, said

    def test_RS_control_the_default_written_out(self):
        ours = _server(service="dhcp6", net={"rapid-commit": False}, sub={"rapid-commit": False})
        assert _import(ours, _server(service="dhcp6"), service="dhcp6") == []

    def test_RS_at_the_network_beside_at_the_network_and_the_subnet(self):
        """One value in force, typed once and typed twice."""
        ours = _server(service="dhcp6", net={"rapid-commit": True})
        theirs = _server(service="dhcp6", net={"rapid-commit": True}, sub={"rapid-commit": True})
        assert _import(ours, theirs, service="dhcp6") == []

    def test_RS_rapid_commit_is_kea_dhcp6s(self):
        assert "rapid-commit" in ic.INHERITED6 and "rapid-commit" not in ic.INHERITED4


class TestTheDefinitionsABroughtClassUses:
    """RS 3. Mutation: `_definition_differences` does not look at the options of a class (`if key[0] == "class"` made never true)."""

    def test_RS_the_definition_of_an_option_in_a_brought_class(self):
        """The file brings `voip`, whose own list gives option 231. What 231 IS, each server's `option-def` says, and they say two things: the
        same `data` is other bytes on the wire."""
        voip = dict(VOIP, **{"option-data": [{"code": 231, "data": "1"}]})
        ours = _server({"option-def": [{"name": "zed", "code": 231, "type": "uint8"}]}, classes=[voip])
        theirs = _server({"option-def": [{"name": "zed", "code": 231, "type": "uint16"}]}, classes=[voip])
        found = _import(ours, theirs, classes=[voip])
        assert found and "231" in _said(found) and "uint8" in _said(found) and "uint16" in _said(found), _said(found)

    def test_RS_control_one_definition_on_both(self):
        voip = dict(VOIP, **{"option-data": [{"code": 231, "data": "1"}]})
        one = {"option-def": [{"name": "zed", "code": 231, "type": "uint8"}]}
        assert _import(_server(one, classes=[voip]), _server(copy.deepcopy(one), classes=[voip]), classes=[voip]) == []

    def test_E17_a_definition_the_class_does_not_use(self):
        """Another code's definition is compared too, and only the one that differs is said."""
        voip = dict(VOIP, **{"option-data": [{"code": 231, "data": "1"}]})
        same = {"name": "zed", "code": 231, "type": "uint8"}
        ours = _server({"option-def": [same, {"name": "why", "code": 232, "type": "uint8"}]}, classes=[voip])
        theirs = _server({"option-def": [same, {"name": "why", "code": 232, "type": "uint16"}]}, classes=[voip])
        found = _import(ours, theirs, classes=[voip])
        assert [item[0] for item in found] == [("definition", ("dhcp4", 232))]


class TestAnOptionOfTheNetworkForSomeClassesOnly:
    """RS 4. Mutation: an entry for some classes only hides the level above it (`_given`'s `if held and all(...)` made never true)."""

    def test_RS_the_level_above_still_reaches_the_clients_of_no_class(self):
        """Both networks give 66 to the clients of `voip` only. Everybody else is given the global level's 66, and that differs."""
        guarded = dict(_option(66, "n"), **{"client-classes": ["voip"]})
        ours = _server({"option-data": [_option(66, "a")]}, net={"option-data": [guarded]}, classes=[VOIP])
        theirs = _server({"option-data": [_option(66, "b")]}, net={"option-data": [guarded]}, classes=[VOIP])
        found = _import(ours, theirs, classes=[VOIP])
        assert found, "taken, though a client outside `voip` is given another tftp-server-name"
        assert "tftp-server-name (66)" in _said(found), _said(found)

    def test_RS_control_an_option_for_everybody_hides_the_level_above(self):
        """The network's 66 is for every client: the global level's reaches nobody in this subnet."""
        ours = _server({"option-data": [_option(66, "a")]}, net={"option-data": [_option(66, "n")]}, classes=[VOIP])
        theirs = _server({"option-data": [_option(66, "b")]}, net={"option-data": [_option(66, "n")]}, classes=[VOIP])
        given = [found for found in _import(ours, theirs, classes=[VOIP]) if found[0][0] == "given"]
        assert given == []


def _answers(monkeypatch, version, documents=None):
    """The daemons over the API: `version-get` answers `version`, `config-get` the document of the server."""

    def daemon(command, service="dhcp4", arguments=None, server=None, **kw):
        if command == "config-get" and documents:
            return {"result": 0, "arguments": dict(copy.deepcopy(documents[server["id"]]), hash="0" * 64)}
        return {"result": 0, "text": version, "arguments": {"extended": version}}

    monkeypatch.setattr("jen.services.kea.kea_command", daemon)


class TestAKeaVersionJenHasNoRecordOf:
    """RS 5. Mutation: the `notes.extend(...)` of `_import_compare_notes` taken out."""

    def test_RS_the_refusal_names_the_version_and_the_server(self, logged_in_client, world, monkeypatch):
        """A Kea of a major version Jen holds no recorded defaults of: a setting one server states and the next does not cannot be compared, and
        the refusal says why, of which server."""
        _servers(monkeypatch, A, B)
        _answers(monkeypatch, "9.1.0")
        _cfg(world, 1, V4)["t1-percent"] = 0.4
        body = html.unescape(_text(_preview(logged_in_client, V4, V4.upload(logged_in_client, DHCP4))))
        assert REFUSED in body, body
        for name in ("kea-a", "kea-b"):
            sentence = f"Jen has no record of what Kea 9.1.0 does by itself, so a setting the configuration of {name} does not state cannot be compared."
            assert sentence in body, body

    def test_RS_control_a_version_jen_knows_is_not_named(self, logged_in_client, world, monkeypatch):
        _servers(monkeypatch, A, B)
        _answers(monkeypatch, "3.0.5")
        _cfg(world, 1, V4)["t1-percent"] = 0.4
        body = html.unescape(_text(_preview(logged_in_client, V4, V4.upload(logged_in_client, DHCP4))))
        assert REFUSED in body and "Jen has no record of what Kea" not in body, body

    def test_RS_the_sentence_itself(self):
        found = [(("setting", "x"), [1, 2])]
        notes = routes._import_compare_notes(
            found, ["kea-a", "kea-b"], [(None, {"version": "9.1.0"}), (frozenset(), {"version": "3.0.5"})]
        )
        assert notes == [
            "Jen has no record of what Kea 9.1.0 does by itself, so a setting the configuration of kea-a does not state cannot be compared."
        ]


class TestOverApiReachesTheSentence:
    """RS 6. Mutation: `over_api=kinds` taken out of the route's call of `describe`."""

    def test_RS_a_value_kea_does_not_report_is_not_said_to_be_nothing(self, logged_in_client, world, monkeypatch):
        """kea-a is on Live API and its daemon shows option 43 with no value (Kea does not report such bytes, or there are none); kea-b's file
        holds bytes. The refusal says of kea-a that Kea reports no value, never "no value" as of a File server, never "not set"."""
        live = {"id": 1, "name": "kea-a", "api_url": "http://kea-a.invalid:8000", "config_transport": "api"}
        plain = dict(KEA_TOP, **{"subnet4": [], "client-classes": [], "shared-networks": []})
        shown = {"name": "vendor-encapsulated-options", "code": 43, "space": "dhcp4", "csv-format": False, "data": ""}
        _answers(monkeypatch, "3.0.5", {1: {"Dhcp4": dict(plain, **{"option-data": [shown]})}})
        monkeypatch.setattr("jen.services.kea_host.test_via_transport", lambda *a, **kw: {"ok": True, "detail": ""})
        _cfg(world, 2, V4)["option-data"] = [{"code": 43, "csv-format": False, "data": "0104C0A80001"}]
        _servers(monkeypatch, live, B)
        body = html.unescape(_text(_preview(logged_in_client, V4, V4.upload(logged_in_client, DHCP4))))
        assert REFUSED in body, body
        assert "kea-a: no value that Kea reports" in body, body

    def test_RS_control_a_file_server_with_no_value_has_no_value(self):
        empty = {"code": 43, "csv-format": False}
        held = {"code": 43, "csv-format": False, "data": "0104C0A80001"}
        found = _import(_server({"option-data": [empty]}), _server({"option-data": [held]}))
        assert "kea-a: no value," in _said(found, over_api=[False, False]) or "kea-a: no value;" in _said(
            found, over_api=[False, False]
        )
        assert "kea-a: no value that Kea reports" in _said(found, over_api=[True, False])

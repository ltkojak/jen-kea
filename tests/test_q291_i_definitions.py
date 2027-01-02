"""
tests/test_q291_i_definitions.py
────────────────────────────────
(Q291, lane I round 5, reader A5) An option definition decides more than the options an import gives: it decides what a client class's test sees.

7.4.3 compared the definitions of the options that stand in a compared class or subnet. Two servers whose class test said `option[my-id].exists`,
with `my-id` as code 224 on one and 225 on the next, took one import, and a client that sent option 224 got the class's option from the first
server only. The same goes for a test that says a code: the definition is how Kea reads the bytes.

`tests/vectors/q291_definitions.json` is what two real kea-dhcp4 and kea-dhcp6 (3.0.5, 3.2.1 and 3.3.4) answered one client for each pair of
servers here, the pairs that must be refused and the ones that must be taken. A row with `refused_though_same` is a pair of servers whose
definitions differ and that answered the packets of the measurement alike: it is refused too (round 6, E17), the safe side. The vector also carries the two flags of a wider level (`always-send`,
`never-send` at the global level under a subnet's value), which no test held.
"""

import json
from pathlib import Path

import pytest

from jen.services import import_compare as ic
from jen.services import kea_api_config as api

ROOT = Path(__file__).resolve().parent.parent
VECTOR = json.loads((ROOT / "tests" / "vectors" / "q291_definitions.json").read_text(encoding="utf-8"))
SECTION = {"dhcp4": ("Dhcp4", "subnet4"), "dhcp6": ("Dhcp6", "subnet6")}
ROWS = [(service, row) for service in SECTION for row in VECTOR[service]]
OWN = {"dhcp4": "v4", "dhcp6": "v6"}


def _verdict(service, servers, version="3.0.5"):
    """`(differences, sentence)` of an import that brings the one subnet of each server's final configuration."""
    top, listed = SECTION[service]
    before = [{top: {k: v for k, v in one[top].items() if k != listed}} for one in servers]
    brought = {top: {listed: servers[0][top][listed]}}
    held = api.load_vector(version, service=service)[0] if service == "dhcp6" else api.load_vector(version)[0]
    found = ic.differences(before, servers, brought, service, [held] * len(servers), versions=[version] * len(servers))
    return found, ic.describe(found, ["kea-a", "kea-b", "kea-c"][: len(servers)], service)


def _servers(*sections, service="dhcp4"):
    top, listed = SECTION[service]
    subnet = {"id": 1, "subnet": "10.1.0.0/24" if service == "dhcp4" else "2001:db8:1::/64"}
    return [{top: dict(section, **{listed: [subnet]})} for section in sections]


def _k(test, *definitions, **more):
    return {"option-def": list(definitions), "client-classes": [dict({"name": "k", "test": test}, **more)]}


def _d(name, code, kind="string", **more):
    return dict({"name": name, "code": code, "type": kind}, **more)


def _read_by(verdict):
    """The classes the sentence of each definition names as the ones whose test reads it."""
    found, said = verdict
    read = [sorted(set(item.read_by)) for item in found if item[0][0] == "definition"]
    assert said.count("read by the test of the class") == sum(bool(r) for r in read), said
    return read


class TestWhatRealKeaAnswered:
    """Every pair of the vector, in both orders of the servers."""

    @pytest.mark.parametrize("version", ["3.0.5", "3.2.1", "3.3.4"])
    @pytest.mark.parametrize("service,row", ROWS, ids=[f"{s}-{r['case']}" for s, r in ROWS])
    def test_A5_the_check_takes_a_pair_only_where_kea_answers_alike(self, service, row, version):
        for servers in (row["servers"], row["servers"][::-1]):
            found, said = _verdict(service, servers, version)
            assert bool(found) is (not row["same"] or row.get("refused_though_same", False)), said or "taken"

    def test_A5_the_vector_holds_both_kinds(self):
        for service in SECTION:
            kinds = [row["same"] for row in VECTOR[service]]
            safe = sum("refused_though_same" in row for row in VECTOR[service])
            assert (
                kinds.count(False) >= 18 and kinds.count(True) - safe == 3 and safe == {"dhcp4": 5, "dhcp6": 4}[service]
            )

    @pytest.mark.parametrize("service", list(SECTION))
    @pytest.mark.parametrize("flag,words", [("always-send", ", always sent"), ("never-send", ", never sent")])
    def test_A5_a_flag_of_the_global_level_holds_for_the_subnets_value(self, service, flag, words):
        """Kea takes the two flags from any level: with `always-send` on the global option the subnet's value is sent to a client that did not ask,
        with `never-send` to nobody. The rows are in the vector; here is the sentence, and the same flag on both is one configuration."""
        row = next(r for r in VECTOR[service] if r["case"].startswith(f"{flag} at the global level"))
        _found, said = _verdict(service, row["servers"])
        assert f"{words}, from the subnet; kea-b: " in said and said.count(words) == 1, said
        assert _verdict(service, [row["servers"][0]] * 2)[0] == []


class TestTheDefinitionsAClassTestReads:
    def test_A5_the_sentence_names_the_definition_the_class_and_both_codes(self):
        servers = _servers(*(_k("option[my-id].exists", _d("my-id", code)) for code in (224, 225)))
        found, said = _verdict("dhcp4", servers)
        assert [item[0] for item in found] == [("definition", ("dhcp4", "my-id"))]
        assert said.startswith("the definition of option my-id (read by the test of the class 'k'; kea-a: "), said
        assert "code 224" in said and "code 225" in said, said

    @pytest.mark.parametrize("key", ["test", "template-test"])
    def test_A5_a_template_class_is_read_too(self, key):
        def server(code):
            return {
                "option-def": [_d("my-id", code)],
                "client-classes": [{"name": "k", key: "option[my-id].hex"}],
            }

        assert _read_by(_verdict("dhcp4", _servers(server(224), server(225)))) == [["k"]]
        assert _verdict("dhcp4", _servers(server(224), server(224)))[0] == []

    def test_A5_a_class_that_only_the_third_server_differs_in(self):
        test = "option[my-id].exists"
        servers = _servers(*(_k(test, _d("my-id", code)) for code in (224, 224, 225)))
        found, said = _verdict("dhcp4", servers)
        assert found and "kea-c: name my-id, code 225" in said, said

    def test_A5_one_definition_is_said_once(self):
        """The class test names it and the global level gives it: one clause, and it is the option's."""
        given = {"option-data": [{"name": "my-id", "data": "x"}]}
        servers = _servers(
            *(dict(_k("option[my-id].exists", _d("my-id", 224, kind)), **given) for kind in ("string", "binary"))
        )
        found, _said = _verdict("dhcp4", servers)
        assert [item[0] for item in found if item[0][0] == "definition"] == [("definition", ("dhcp4", 224))]

    def test_A5_a_name_alone(self):
        """The whole definition is compared, its name too: a name is what the next option or class of this configuration would say."""
        named = [_k("option[126].exists", _d(name, 126)) for name in ("a", "b")]
        assert [item[0] for item in _verdict("dhcp4", _servers(*named))[0]] == [("definition", ("dhcp4", 126))]
        given = {"option-data": [{"code": 126, "data": "x"}]}
        found, _said = _verdict("dhcp4", _servers(*(dict(one, **given) for one in named)))
        assert [item[0] for item in found] == [("definition", ("dhcp4", 126))]

    def test_A5_the_spaces_below_a_space_are_read(self):
        """An option of an option's space that holds a third space."""

        def server(kind):
            return _k(
                "option[126].exists",
                _d("outer", 126, "empty", encapsulate="one"),
                _d("middle", 1, "empty", space="one", encapsulate="two"),
                _d("inner", 1, kind, space="two"),
            )

        found, said = _verdict("dhcp4", _servers(server("uint8"), server("uint16")))
        assert [item[0] for item in found] == [("definition", ("two", 1))], said
        assert _read_by((found, said)) == [["k"]]
        assert _verdict("dhcp4", _servers(server("uint8"), server("uint8")))[0] == []

    def test_A5_a_holder_only_the_second_server_defines(self):
        test = "option[126].exists"
        holder = [_d("outer", 126, "empty", encapsulate="one"), _d("inner", 1, space="one")]
        verdict = _verdict("dhcp4", _servers(_k(test), _k(test, *holder)))
        assert [item[0] for item in verdict[0]] == [("definition", ("dhcp4", 126)), ("definition", ("one", 1))]
        assert _read_by(verdict) == [["k"], ["k"]]

    def test_A5_an_option_that_holds_the_familys_own_space(self):
        """Kea's own options 44 and 45 of DHCPv6 hold DHCPv6 options; a definition with no `space` stands in the family's."""
        servers = _servers(
            *(_k("option[45].exists", _d("x", 1000, kind)) for kind in ("uint8", "uint16")), service="dhcp6"
        )
        assert [item[0] for item in _verdict("dhcp6", servers)[0]] == [("definition", ("dhcp6", 1000))]
        assert _read_by(_verdict("dhcp6", servers)) == [["k"]]

    def test_A5_a_standard_name_that_holds_a_space(self):
        test = "option[vendor-encapsulated-options].exists"
        space = "vendor-encapsulated-options-space"
        servers = _servers(*(_k(test, _d("x", 200, kind, space=space)) for kind in ("uint8", "uint16")))
        assert [item[0] for item in _verdict("dhcp4", servers)[0]] == [("definition", (space, 200))]
        assert _read_by(_verdict("dhcp4", servers)) == [["k"]]

    def test_A5_the_tests_of_every_server_are_read(self):
        """The class itself differs, and only the second server's test names the option: both things are said, so both can be mended at once."""
        servers = _servers(_k("member('ALL')", _d("my-id", 224)), _k("option[my-id].exists", _d("my-id", 225)))
        assert [item[0] for item in _verdict("dhcp4", servers)[0]] == [
            ("class", "k"),
            ("definition", ("dhcp4", "my-id")),
        ]
        assert _read_by(_verdict("dhcp4", servers)) == [["k"]]

    def test_A5_a_space_that_holds_itself_ends(self):
        section = _k(
            "option[126].exists",
            _d("a", 126, "empty", encapsulate="one"),
            _d("b", 1, "empty", space="one", encapsulate="one"),
        )
        assert _verdict("dhcp4", _servers(section, section))[0] == []

    @pytest.mark.parametrize("family", ["v4", "v6"])
    def test_A5_the_holders_are_keas_own(self, family):
        """`_HOLDS` is the table's fifth column, whole, of each version."""
        data = json.loads((ROOT / "jen" / "data" / "kea_standard_options.json").read_text(encoding="utf-8"))
        for minor in ("3.0", "3.2", "3.3"):
            table = data[minor]["dhcp4" if family == "v4" else "dhcp6"]
            held = {(space, row[0]): row[4] for space, rows in table.items() for row in rows.values() if row[4]}
            assert held == ic._HOLDS[family], minor


class TestADefinitionNobodyReads:
    """(E17) Every definition is compared, used or not: it also decides which of a client's packets Kea answers."""

    @pytest.mark.parametrize("service,space", [(s, o) for s in SECTION for o in ("", "own", "vendor-4491", "my-space")])
    def test_E17_on_one_server_only(self, service, space):
        """Every space, the vendor ones too, whichever server has it; and one configuration on both is taken."""
        where = {"space": {"own": service}.get(space, space)} if space else {}
        has, not_ = {"option-def": [_d("zed", 126 if service == "dhcp4" else 1000, "uint16", **where)]}, {}
        for pair in ((has, not_), (not_, has)):
            found, said = _verdict(service, _servers(*pair, service=service))
            assert [item[0][0] for item in found] == ["definition"], said
            assert "no definition" in said and "name zed" in said and "uint16" in said, said
            assert "read by" not in said, said
        assert _verdict(service, _servers(has, has, service=service))[0] == []

    @pytest.mark.parametrize(
        "change",
        [
            {"name": "why"},
            {"code": 127},
            {"type": "uint8"},
            {"array": True},
            {"space": "my-space"},
            {"encapsulate": "x"},
        ],
    )
    def test_E17_each_key_of_a_definition(self, change):
        one = _d("zed", 126, "uint16")
        found, said = _verdict("dhcp4", _servers({"option-def": [one]}, {"option-def": [dict(one, **change)]}))
        assert found, change

    def test_E17_the_record_types(self):
        one, two = (_d("zed", 126, "record", **{"record-types": t}) for t in ("uint8, string", "uint16, string"))
        assert _verdict("dhcp4", _servers({"option-def": [one]}, {"option-def": [two]}))[0]

    @pytest.mark.parametrize(
        "other",
        [
            {"record-types": "uint8,string"},
            {"record-types": " uint8 ,  string "},
            {"space": "dhcp4"},
            {"array": False},
            {"encapsulate": ""},
            {"comment": "a note"},
        ],
    )
    def test_E17_one_definition_in_other_words_is_taken(self, other):
        """Each spelling was loaded by real kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4, and `config-get` answered one definition for all."""
        one = _d("zed", 126, "record", **{"record-types": "uint8, string"})
        assert _verdict("dhcp4", _servers({"option-def": [one]}, {"option-def": [dict(one, **other)]}))[0] == []

    def test_E17_the_order_of_the_definitions_says_nothing(self):
        both = [_d("a", 126), _d("b", 127, "uint16")]
        assert _verdict("dhcp4", _servers({"option-def": both}, {"option-def": both[::-1]}))[0] == []

    def test_E17_in_a_client_class(self):
        has = {"client-classes": [{"name": "k", "test": "member('ALL')", "option-def": [_d("zed", 224, "uint16")]}]}
        hasnt = {"client-classes": [{"name": "k", "test": "member('ALL')"}]}
        found, said = _verdict("dhcp4", _servers(has, hasnt))
        assert [item[0] for item in found] == [("class", "k")] and "zed" in said, said

    def test_E17_one_name_with_two_codes_is_said_once(self):
        found, said = _verdict("dhcp4", _servers(*({"option-def": [_d("zed", code)]} for code in (231, 232))))
        assert [item[0] for item in found] == [("definition", ("dhcp4", "zed"))]
        assert "kea-a: name zed, code 231" in said and "kea-b: name zed, code 232" in said, said

    def test_E17_every_definition_that_differs_is_said(self):
        found, _said = _verdict("dhcp4", _servers({"option-def": [_d("a", 126), _d("b", 127)]}, {}))
        assert {item[0] for item in found} == {("definition", ("dhcp4", 126)), ("definition", ("dhcp4", 127))}

    def test_E17_a_definition_the_import_writes_is_said_once(self):
        """The import itself changes the definition on one server: the object is compared as written, and not said a second time."""
        servers = _servers({"option-def": [_d("zed", 126)]}, {"option-def": [_d("zed", 126, "uint16")]})
        subnets = {"Dhcp4": {"subnet4": servers[0]["Dhcp4"]["subnet4"]}}
        held = api.load_vector("3.0.5")[0]
        found = ic.differences([{"Dhcp4": {}}] * 2, servers, subnets, "dhcp4", [held] * 2, versions=["3.0.5"] * 2)
        assert [item[0] for item in found] == [("option-def", ("dhcp4", 126))]

    def test_E17_only_the_third_server_differs(self):
        one = {"option-def": [_d("zed", 126)]}
        found, said = _verdict("dhcp4", _servers(one, one, {}))
        assert len(found) == 1 and "kea-c: no definition" in said, said


class TestWhereATestSaysAnOption:
    """The forms Kea's parser takes, asked of each version (`pass/q291/I/cells/cdef.py`): a name stands in `option[..]` alone."""

    @pytest.mark.parametrize(
        "test,family,reads",
        [
            ("option[my-id].exists", "v4", {("dhcp4", "my-id")}),
            ("not option[ my_id ].hex == 0x01", "v6", {("dhcp6", "my_id")}),
            ("option[60].text == 'x' and option[61].exists", "v4", {("dhcp4", 60), ("dhcp4", 61)}),
            ("option[my-id].option[7].hex == 'x'", "v4", {("dhcp4", "my-id")}),
            ("ifelse(option[a].exists, option[b].hex, 'c') == 'c'", "v4", {("dhcp4", "a"), ("dhcp4", "b")}),
            ("relay4[1].hex == 'x'", "v4", {("dhcp-agent-options-space", 1)}),
            ("relay6[0].option[18].hex == 'x'", "v6", {("dhcp6", 18)}),
            ("relay6[-1].option[18].exists", "v6", {("dhcp6", 18)}),
            ("relay6[0].peeraddr == fe80::1", "v6", set()),
            ("vendor[4491].option[9].exists", "v4", set()),
            ("vendor[ 4491 ] . option[9].exists", "v4", set()),
            ("relay6 [ 0 ] . option [ 18 ] . exists", "v6", {("dhcp6", 18)}),
            ("vendor[*].exists or vendor-class[4491].data[0] == 'x'", "v6", set()),
            ("member('option[my-id].exists')", "v4", set()),
            ("pkt4.mac == 0x010203040506", "v4", set()),
            (None, "v4", set()),
        ],
    )
    def test_A5_what_one_test_reads(self, test, family, reads):
        assert ic._reads(test, family) == reads

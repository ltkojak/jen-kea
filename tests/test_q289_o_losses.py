"""Q289, lane O (CFG-017): which values a configuration sent over Kea's API would lose, and which it would not. Rows NE, NF and NG of the pass on 7.4.1.

What Kea answers was measured on kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4, the same on the three (the `config-get` of a real daemon started on each file):

- an option that holds sub-options answers `data` "" when it was written as bytes AND when it was written with no value at all, so the answer alone cannot say which;
- a `never-send` one with no value answers no `data` key, and a `never-send` one with bytes answers `data` "";
- a definition of type `empty` that encapsulates a space makes any option such a holder; one of type `empty` alone makes Kea drop the bytes when it loads them;
- a binary definition beside an entry with no value is refused ("no option value specified") unless that entry says `csv-format` false or `never-send`;
- a client class's own definition of 43 is read for that class only.

Pure. Each test names the row it holds and its control.
"""

import copy

import pytest

from jen.services import dhcp_options as opts
from jen.services import kea_config_edit as edit

VS = "vendor-encapsulated-options-space"
BYTES = "01040A000001"


def echo(code=43, data="", **more):
    """The answer of `config-get` for option `code`."""
    return {"always-send": False, "code": code, "csv-format": False, "data": data, "never-send": False, **more}


def typed(code=43, data=BYTES, **more):
    """The same option as a person writes it into the file."""
    return {"code": code, "csv-format": False, "data": data, **more}


#: Kea's answer to `{"code": 43, "never-send": true}`: there is no `data` in it
NEVER = {"always-send": False, "code": 43, "csv-format": False, "never-send": True, "space": "dhcp4"}
SUB = {"code": 1, "csv-format": False, "data": "0A000002", "space": VS}
BINARY = {"name": "vendor-encapsulated-options", "code": 43, "space": "dhcp4", "type": "binary"}
EMPTY_ENCAPS = {
    "name": "vendor-encapsulated-options",
    "code": 43,
    "space": "dhcp4",
    "type": "empty",
    "encapsulate": "PXE",
}
EMPTY_ALONE = {k: v for k, v in EMPTY_ENCAPS.items() if k != "encapsulate"}
PXE = {
    "name": "PXE",
    "test": "option[60].text == 'PXEClient'",
    "option-def": [EMPTY_ENCAPS],
    "option-data": [echo(), {"space": "PXE", "code": 6, "csv-format": False, "data": "03"}],
}


def v4(*entries, defs=(), subnet=(), classes=(), **more):
    return copy.deepcopy(
        {
            "option-data": list(entries),
            "option-def": list(defs),
            "client-classes": list(classes),
            "subnet4": [{"id": 1, "subnet": "10.0.0.0/24", "option-data": list(subnet)}],
            **more,
        }
    )


def named(running, candidate=None, family="v4", file=None):
    """[(where, code, why)]; `file` a map is the daemon's file."""
    ask = (lambda: file) if file is not None else None
    return [
        (x.where, x.code, x.why) for x in opts.losses(running, running if candidate is None else candidate, family, ask)
    ]


class TestTheFileDecidesWhatTheAnswerCannotSay:
    """NF, D3: "" with no bytes in the file loses nothing; "" with bytes there does; nobody to ask is refused."""

    @pytest.mark.parametrize(
        "shape",
        [
            {"subnet": [echo()]},
            {"subnet": [echo(**{"always-send": True})]},
            {"entries": [echo()], "subnet": [SUB]},
            {"subnet": [echo(), SUB], "classes": [{"name": "c", "option-data": [echo()]}]},
        ],
        ids=["empty", "always-send", "global-empty-subs-in-subnet", "class-empty-beside-subs"],
    )
    def test_an_option_with_no_value_in_the_file_is_not_a_loss(self, shape):
        shape = dict(shape)
        doc = v4(*shape.pop("entries", ()), **shape)
        file = copy.deepcopy(doc)
        for node in [file, *file["subnet4"], *file["client-classes"]]:
            for o in node["option-data"]:
                if o["code"] == 43:
                    o.pop("data"), o.pop("csv-format")
        assert named(doc, file=file) == []
        assert named(doc) != [], "the control: with no file to ask it is refused, as on 7.4.1"

    def test_bytes_in_the_file_are_a_loss(self):
        doc = v4(subnet=[echo()])
        assert named(doc, file=v4(subnet=[typed()])) == [("subnet 1", 43, "held")]

    def test_a_file_that_cannot_be_read_leaves_it_unknown(self):
        doc = v4(subnet=[echo()])
        assert [w for _p, _c, w in named(doc)] == ["unknown"]
        assert [x.why for x in opts.losses(doc, doc, "v4", lambda: None)] == ["unknown"]

    def test_the_entry_of_another_place_answers_for_nobody(self):
        """An option the file has elsewhere, or not at all, says nothing about this one."""
        doc = v4(subnet=[echo()])
        assert named(doc, file=v4(echo(), subnet=[])) == [("subnet 1", 43, "unknown")]

    def test_the_file_is_asked_once_and_only_for_an_empty_holder(self):
        asked = []

        def ask():
            asked.append(1)
            return v4(subnet=[typed()], classes=[{"name": "c", "option-data": [typed()]}])

        plain = v4({"code": 67, "csv-format": True, "data": "x"}, echo(150, "0A000001"))
        assert opts.losses(plain, plain, "v4", ask) == [] and asked == []
        doc = v4(subnet=[echo()], classes=[{"name": "c", "option-data": [echo()]}])
        assert len(opts.losses(doc, doc, "v4", ask)) == 2 and asked == [1]

    def test_the_file_is_read_by_place_whatever_its_spelling(self):
        """The file's order, a pool written with spaces and an identifier in capitals name the same place."""
        doc = v4(
            subnet4=[
                {"id": 2, "subnet": "10.0.1.0/24", "option-data": []},
                {
                    "id": 1,
                    "subnet": "10.0.0.0/24",
                    "pools": [{"pool": "10.0.0.10-10.0.0.20", "option-data": [echo()]}],
                    "reservations": [{"hw-address": "aa:bb:cc:00:00:01", "option-data": [echo()]}],
                },
            ]
        )
        file = copy.deepcopy(doc)
        file["subnet4"].reverse()
        file["subnet4"][0]["pools"][0].update({"pool": "10.0.0.10 - 10.0.0.20", "option-data": [typed()]})
        file["subnet4"][0]["reservations"][0].update({"hw-address": "AA:BB:CC:00:00:01", "option-data": [{"code": 43}]})
        assert named(doc, file=file) == [("subnet 1, pool 10.0.0.10-10.0.0.20", 43, "held")]


class TestNeverSend:
    """NF, D3.1: the entry's own `never-send` says it has no value only where Kea answers no `data`; bytes marked `never-send` are bytes."""

    def test_one_with_no_value_is_not_a_loss(self):
        doc = v4(subnet=[NEVER])
        assert named(doc) == []

    def test_control_one_with_bytes_still_is(self):
        doc = v4(subnet=[echo(**{"never-send": True})])
        assert named(doc) == [("subnet 1", 43, "unknown")]
        assert named(doc, file=v4(subnet=[typed(**{"never-send": True})])) == [("subnet 1", 43, "held")]


class TestADefinitionThatDoesNotMakeKeaReport:
    """NE, D4: a definition vouches only when Kea reports the bytes with it."""

    def test_type_empty_with_a_space_does_not_vouch(self):
        doc = v4(subnet=[echo()], defs=[EMPTY_ENCAPS])
        assert named(doc) == [("subnet 1", 43, "unknown")]
        assert named(doc, file=v4(subnet=[typed()], defs=[EMPTY_ENCAPS])) == [("subnet 1", 43, "held")]

    def test_control_type_binary_does(self):
        doc = v4(subnet=[echo()], defs=[BINARY])
        assert named(doc) == []

    def test_any_option_of_such_a_definition_is_a_holder(self):
        mine = {"name": "mine", "code": 224, "space": "dhcp4", "type": "empty", "encapsulate": "box"}
        doc = v4(subnet=[echo(224)], defs=[mine])
        assert named(doc) == [("subnet 1", 224, "unknown")]
        assert named(v4(subnet=[echo(224)], defs=[dict(mine, type="binary")])) == []
        assert named(v4(subnet=[echo(224)])) == [], "the control: 224 with no definition holds no sub-options"

    def test_a_client_class_reads_its_own_definition(self):
        """The class's `empty` definition wins over a global `binary` one in that class (`TestTheGaps`: a class's own option-def)."""
        doc = v4(defs=[BINARY], classes=[{"name": "c", "option-def": [EMPTY_ENCAPS], "option-data": [echo()]}])
        assert named(doc) == [("client class c", 43, "unknown")]
        doc["client-classes"][0]["option-def"] = [BINARY]
        doc["option-def"] = []
        assert named(doc) == [], "the control: the class's own binary definition reports it"

    def test_bytes_the_candidate_brings_under_it_are_refused(self):
        doc = v4(subnet=[])
        assert named(doc, v4(subnet=[typed()], defs=[EMPTY_ENCAPS])) == [("subnet 1", 43, "defined-empty")]
        assert named(doc, v4(subnet=[typed()], defs=[EMPTY_ALONE])) == [("subnet 1", 43, "dropped")]
        assert named(doc, v4(subnet=[typed()])) == [("subnet 1", 43, "undefined")]
        assert named(doc, v4(subnet=[typed(82)])) == [("subnet 1", 82, "no-definition")]
        assert named(doc, v4(subnet=[typed()], defs=[BINARY])) == [], "the control"

    def test_type_empty_alone_has_nothing_left_to_lose(self):
        """Kea dropped the bytes when it loaded them (measured): the daemon serves an empty option already."""
        doc = v4(subnet=[echo()], defs=[EMPTY_ALONE])
        assert named(doc) == []


class TestSubOptionsVouchAtTheirOwnLevelOnly:
    """NE, D4: Kea sends the sub-options of the level the option is taken from, so those of another level explain nothing. (Q291, RJ) Those of the SAME level explain nothing either where the
    daemon shows the option with no value there: Kea serves its bytes and its sub-options together. They account for an empty option only at a place where the layout is being written."""

    def test_global_sub_options_do_not_vouch_for_a_subnets_holder(self):
        doc = v4(echo(), SUB, subnet=[echo()])
        assert named(doc) == [("the global level", 43, "unknown"), ("subnet 1", 43, "unknown")]
        assert named(doc, file=v4(typed(data=""), SUB, subnet=[typed()])) == [("subnet 1", 43, "held")]

    def test_control_those_of_the_same_level_do(self):
        """Where the daemon shows no such option with no value at that place: the candidate writes the layout, and nothing of the daemon's is there to lose."""
        assert named(v4(), v4(subnet=[echo(), SUB])) == []
        assert named(v4(subnet=[typed()], defs=[BINARY]), v4(subnet=[echo(), SUB])) == []
        assert named(v4(subnet=[echo(), SUB])) == [("subnet 1", 43, "unknown")], "the daemon shows it: row RJ"

    def test_the_file_still_finds_bytes_written_beside_them(self):
        """Bytes and a sub-option in one place: with the file read, the bytes are named; with no file nobody knows (until 7.4.4 this was passed, and the bytes were erased: row RJ)."""
        doc = v4(subnet=[echo(), SUB])
        assert named(doc, file=v4(subnet=[typed(), SUB])) == [("subnet 1", 43, "held")]
        assert named(doc, file=v4(subnet=[typed(data=""), SUB])) == []
        assert named(doc) == [("subnet 1", 43, "unknown")]


class TestTheGaps:
    """The pass on 7.4.1 found these with no test: codes 82 and 122, a DHCPv6 code that is not 56, every place that can hold an option, a class's own definition (above)."""

    @pytest.mark.parametrize("code,space", [(43, VS), (82, "dhcp-agent-options-space"), (122, "cablelabs-client-conf")])
    def test_each_code_of_kea_dhcp4(self, code, space):
        assert named(v4(subnet=[echo(code)])) == [("subnet 1", code, "unknown")]
        beside = v4(subnet=[echo(code), {"code": 1, "space": space, "data": "0A"}])
        assert named(beside) == [("subnet 1", code, "unknown")], "(Q291, RJ) a sub-option beside it explains nothing"
        assert named(v4(), beside) == [], "a layout that is being written"

    @pytest.mark.parametrize(
        "code,space",
        [
            (45, "client-data"),
            (56, "v6-ntp-server-suboptions"),
            (66, "rsoo-opts"),
            (94, "s46-cont-mape-options"),
            (95, "s46-cont-mapt-options"),
            (96, "s46-cont-lw-options"),
        ],
    )
    def test_each_code_of_kea_dhcp6(self, code, space):
        doc = {"option-data": [], "subnet6": [{"id": 1, "option-data": [echo(code)]}]}
        assert named(doc, family="v6") == [("subnet 1", code, "unknown")]
        doc["subnet6"][0]["option-data"].append({"code": 1, "space": space, "data": "0A"})
        assert named(doc, family="v6") == [("subnet 1", code, "unknown")], "(Q291, RJ)"
        assert named({"option-data": [], "subnet6": [{"id": 1, "option-data": []}]}, doc, family="v6") == []
        assert opts.losses({"option-data": [echo(code)]}, {"option-data": [echo(code)]}, "v4") == [], "not of kea-dhcp4"

    PLACES4 = {
        "the global level": lambda d, o: d.update({"option-data": o}),
        "the global reservation 01:02": lambda d, o: d.update(
            {"reservations": [{"client-id": "01:02", "option-data": o}]}
        ),
        "client class c": lambda d, o: d.update({"client-classes": [{"name": "c", "option-data": o}]}),
        "shared network n": lambda d, o: d.update({"shared-networks": [{"name": "n", "option-data": o}]}),
        "subnet 7": lambda d, o: d.update(
            {"shared-networks": [{"name": "n", "subnet4": [{"id": 7, "option-data": o}]}]}
        ),
        "subnet 1, pool 10.0.0.0/28": lambda d, o: d["subnet4"][0].update(
            {"pools": [{"pool": "10.0.0.0/28", "option-data": o}]}
        ),
        "the reservation aa:bb:cc:00:00:01 in subnet 1": lambda d, o: d["subnet4"][0].update(
            {"reservations": [{"hw-address": "aa:bb:cc:00:00:01", "option-data": o}]}
        ),
    }

    @pytest.mark.parametrize("where", sorted(PLACES4))
    def test_every_place_of_kea_dhcp4_is_looked_at_and_found_in_the_file(self, where):
        doc, file, none = v4(), v4(), v4()
        self.PLACES4[where](doc, [echo()])
        self.PLACES4[where](file, [typed()])
        self.PLACES4[where](none, [{"code": 43}])
        assert named(doc) == [(where, 43, "unknown")]
        assert named(doc, file=file) == [(where, 43, "held")]
        assert named(doc, file=none) == []

    def test_a_prefix_pool_of_kea_dhcp6(self):
        def doc(o):
            pool = {"prefix": "2001:db8:8::", "prefix-len": 48, "delegated-len": 64, "option-data": [o]}
            return {"subnet6": [{"id": 3, "pd-pools": [pool]}]}

        assert named(doc(echo(45)), family="v6", file=doc(typed(45))) == [
            ("subnet 3, prefix pool 2001:db8:8::", 45, "held")
        ]
        assert named(doc(echo(45)), family="v6", file=doc({"code": 45})) == []


class TestTheDefinitionBesideAClassThatHasItsOwn:
    """NG, D5: the definition a save adds is global, and a class that defines 43 for itself neither supplies it nor stops it."""

    def save(self, doc):
        out, code = edit.set_option4(
            {"Dhcp4": doc}, "subnet", 1, 43, "vendor-encapsulated-options", "01:04:0a:00:00:01", False
        )
        assert code == "ok"
        return out["Dhcp4"]

    def test_the_save_adds_it_and_nothing_is_lost(self):
        running = v4(classes=[PXE])
        out = self.save(running)
        assert [d["type"] for d in out["option-def"]] == ["binary"]
        assert out["client-classes"] == [PXE], "the class keeps its own definition and options"
        assert named(running, out, file=running) == []
        assert named(running, out) == [("client class PXE", 43, "unknown")], (
            "(Q291, RJ) nobody knows what the class's own 43 holds"
        )

    def test_control_without_it_the_bytes_would_not_be_reported(self):
        """What 7.4.1 sent: it took the class's definition for the configuration's."""
        out = self.save(v4(classes=[PXE]))
        out["option-def"] = []
        assert named(v4(classes=[PXE]), out, file=v4(classes=[PXE])) == [("subnet 1", 43, "undefined")]

    def test_a_definition_of_the_configuration_itself_is_left(self):
        doc = v4(defs=[EMPTY_ENCAPS])
        assert opts.add_definition43(doc) == "defined" and doc["option-def"] == [EMPTY_ENCAPS]

    def test_sub_options_of_the_configuration_itself_stop_it(self):
        doc = v4(echo(), SUB)
        assert opts.add_definition43(doc) == "sub-options" and doc["option-def"] == []

    @pytest.mark.parametrize(
        "entry,outcome",
        [
            ({"code": 43}, "sub-options"),
            ({"code": 43, "data": ""}, "sub-options"),
            ({"code": 43, "csv-format": False, "data": ""}, "added"),
            ({"code": 43, "never-send": True}, "added"),
        ],
        ids=["no-value", "blank", "csv-format-false", "never-send"],
    )
    def test_an_entry_with_no_value_stops_it_where_kea_refuses_the_pair(self, entry, outcome):
        """Measured with `kea-dhcp4 -t` on 3.0.5, 3.2.1 and 3.3.4: the first two beside the definition are refused, the last two are taken."""
        assert opts.add_definition43(v4(entry, subnet=[typed()])) == outcome


class TestAFileAsKeaWouldReportIt:
    """OS: bytes Kea does not report are no edit the daemon has not loaded."""

    def test_only_those_bytes_are_left_out_and_the_file_is_not_changed(self):
        running = v4(subnet=[echo()], classes=[{"name": "c", "option-data": [echo(150, "0A000001")]}])
        file = v4(subnet=[typed()], classes=[{"name": "c", "option-data": [typed(150, "0A000009")]}])
        kept = copy.deepcopy(file)
        out = opts.with_what_kea_reports(file, running)
        assert file == kept
        assert out["subnet4"][0]["option-data"][0]["data"] == ""
        assert out["client-classes"] == file["client-classes"], "a value Kea reports is compared as before"

    def test_control_a_place_the_daemon_does_not_have_is_an_edit(self):
        file = v4(subnet=[typed()])
        assert opts.with_what_kea_reports(file, v4()) is file
        assert opts.with_what_kea_reports(file, v4(subnet=[echo()], defs=[BINARY])) is file

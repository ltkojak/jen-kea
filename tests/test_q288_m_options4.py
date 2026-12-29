"""
tests/test_q288_m_options4.py
─────────────────────────────
(Q288, LM) DHCPv4 options 43 and 150 are written as bytes where kea-dhcp4 has no definition that reads Jen's text. The pinned form of every catalog
option is `tests/vectors/q288_catalog_forms.json`; `tests/kea_compat/test_q288_m_importers.py` gives each row to a real daemon.

Control: on 7.4.0 the rows of 43 and 150 differ (they were written `csv-format` true with their text), so `test_the_writer_writes_the_pinned_form`
fails for both there.
"""

import copy
import json
import pathlib

import pytest

from jen.services import dhcp_explain
from jen.services import dhcp_options as opts
from jen.services import isc_dhcp_import as isc
from jen.services import kea_config_edit as edit
from jen.services import win_dhcp_import as win

VECTORS = json.loads((pathlib.Path(__file__).parent / "vectors" / "q288_catalog_forms.json").read_text())
BYTES150 = "0A0000010A000002"
DEF43 = {"name": "vendor-encapsulated-options", "code": 43, "space": "dhcp4", "type": "binary"}


def written(code, text, definition=None, level="global", key=None, cfg=None):
    if cfg is None:
        cfg = {"Dhcp4": {"subnet4": [{"id": 1, "subnet": "10.0.0.0/24"}], "client-classes": [{"name": "c"}]}}
    if definition:
        cfg["Dhcp4"]["option-def"] = [definition]
    value = opts.normalize(opts.V4_OPTIONS[code]["type"], text)
    cfg, status = edit.set_option4(cfg, level, key, code, opts.V4_OPTIONS[code]["name"], value)
    assert status == "ok"
    if level == "global":
        return cfg["Dhcp4"]["option-data"][0]
    if level == "subnet":
        return cfg["Dhcp4"]["subnet4"][0]["option-data"][0]
    return cfg["Dhcp4"]["client-classes"][0]["option-data"][0]


class TestEveryCatalogOptionHasOnePinnedForm:
    def test_the_vectors_hold_the_whole_catalog(self):
        """LM."""
        assert {row["code"] for row in VECTORS["options"]} == set(opts.V4_OPTIONS)

    @pytest.mark.parametrize("row", VECTORS["options"], ids=lambda r: str(r["code"]))
    def test_the_writer_writes_the_pinned_form(self, row):
        """LM."""
        assert written(row["code"], row["text"]) == row["written"]

    @pytest.mark.parametrize("row", VECTORS["defined"], ids=lambda r: f"{r['code']}-{r['option-def']['type']}")
    def test_under_an_operators_definition(self, row):
        """LM: a definition that reads Jen's text keeps the text form, as 7.4.0 wrote it."""
        assert written(row["code"], row["text"], row["option-def"]) == row["written"]

    @pytest.mark.parametrize("level,key", [("subnet", 1), ("class", "c")])
    def test_the_form_is_the_same_at_every_level(self, level, key):
        """LM."""
        assert written(150, "10.0.0.1, 10.0.0.2", level=level, key=key)["data"] == BYTES150
        assert written(43, "0104", level=level, key=key)["csv-format"] is False

    def test_a_custom_option_a_dhcp6_entry_and_the_entry_given_are_left_alone(self):
        """LM."""
        custom = {"name": "x", "code": 150, "space": "dhcp4", "csv-format": False, "data": "01"}
        six = {"name": "tftp-servers", "code": 150, "space": "dhcp6", "csv-format": True, "data": "x"}
        text = {"name": "tftp-servers", "code": 150, "space": "dhcp4", "csv-format": True, "data": "10.0.0.1"}
        before = copy.deepcopy(text)
        assert opts.kea_form(custom) is custom and opts.kea_form(six) is six
        assert opts.kea_form(text)["data"] == "0A000001" and text == before

    def test_a_second_save_replaces_the_first(self):
        """LM: the nameless 150 entry is still found by its code, by a save and by a delete."""
        cfg, _ = edit.set_option4(
            {"Dhcp4": {}}, "global", None, 150, "tftp-servers", opts.normalize("ip-list", "10.0.0.1")
        )
        cfg, _ = edit.set_option4(cfg, "global", None, 150, "tftp-servers", opts.normalize("ip-list", "10.0.0.2"))
        assert [e["data"] for e in cfg["Dhcp4"]["option-data"]] == ["0A000002"]
        cfg, status = edit.remove_option4(cfg, "global", None, 150)
        assert status == "ok" and cfg["Dhcp4"]["option-data"] == []


BINARY43 = {"name": "vendor-encapsulated-options", "code": 43, "space": "dhcp4", "type": "binary"}
TRIGGER = {"name": "vendor-encapsulated-options", "code": 43, "space": "dhcp4"}


class TestOption43HasADefinitionToBeSentWhole:
    """(Q288, LM) With no definition kea-dhcp4 accepts the bytes and sends only what reads as sub-options (`010203` goes out empty)."""

    def save(self, dhcp4, level="global", key=None):
        cfg, status = edit.set_option4({"Dhcp4": dhcp4}, level, key, 43, "vendor-encapsulated-options", "010203")
        assert status == "ok"
        return cfg["Dhcp4"]

    def test_the_writer_adds_it_once(self):
        """LM. Control: 7.4.0 wrote no definition."""
        given = {"subnet4": [{"id": 1, "subnet": "10.0.0.0/24"}]}
        first = self.save(given)
        assert first["option-def"] == [BINARY43] and "option-def" not in given
        assert self.save(first, "subnet", 1)["option-def"] == [BINARY43]

    @pytest.mark.parametrize("kind", ["binary", "string"])
    def test_a_definition_that_is_there_is_left(self, kind):
        """LM."""
        mine = dict(BINARY43, type=kind)
        assert self.save({"option-def": [mine]})["option-def"] == [mine]
        # (Q289, NG) a class's own definition is read for that class only: the option saved at the global level still needs one
        held = self.save({"client-classes": [{"name": "c", "option-def": [mine]}]})
        assert held["option-def"] == [BINARY43] and held["client-classes"][0]["option-def"] == [mine]

    @pytest.mark.parametrize(
        "dhcp4",
        [
            {"subnet4": [{"id": 1, "subnet": "10.0.0.0/24", "option-data": [TRIGGER]}]},
            {
                "option-def": [
                    {"name": "s", "code": 1, "space": "vendor-encapsulated-options-space", "type": "ipv4-address"}
                ]
            },
        ],
        ids=["no-value", "sub-option"],
    )
    def test_none_is_added_beside_sub_options(self, dhcp4):
        """LM: a binary definition would make Kea refuse the entry with no value."""
        assert BINARY43 not in self.save(copy.deepcopy(dhcp4)).get("option-def", [])

    def test_no_other_option_adds_one(self):
        """LM."""
        cfg, _ = edit.set_option4(
            {"Dhcp4": {}}, "global", None, 150, "tftp-servers", opts.normalize("ip-list", "10.0.0.1")
        )
        assert "option-def" not in cfg["Dhcp4"]

    def import_of(self, body, base=None):
        plan = isc.parse_config(b"subnet 10.9.0.0 netmask 255.255.255.0 { range 10.9.0.10 10.9.0.20; " + body + b" }")
        scope = plan.scopes[0]
        cfg, rows, _declare, report = isc.to_kea(
            plan,
            base or {"Dhcp4": {}},
            {scope.scope_id: {"id": 5, "name": "n"}},
            {"scopes": {scope.scope_id: True}, "server_options": True, "classes": True},
        )
        return cfg["Dhcp4"], rows, [x for x in report if "option 43" in x]

    def test_an_import_adds_it_and_says_so(self):
        """LM."""
        cfg, _rows, lines = self.import_of(b"option vendor-encapsulated-options 01:02:03;")
        assert cfg["option-def"] == [BINARY43] and "is added for it" in lines[0]

    def test_an_import_whose_only_43_is_on_a_reservation_adds_it(self):
        """LM: the reservation may go to Kea's hosts database, which the server's definitions read too."""
        cfg, rows, lines = self.import_of(
            b"host a { hardware ethernet 02:00:00:00:00:0a; fixed-address 10.9.0.5; "
            b"option vendor-encapsulated-options 01:02:03; }"
        )
        assert rows[0]["option-data"][0]["code"] == 43 and cfg["option-def"] == [BINARY43] and len(lines) == 1

    def test_an_import_that_writes_no_43_adds_nothing(self):
        """LM: the operator's own bytes, there before the import, are not this import's to define."""
        base = {"Dhcp4": {"option-data": [dict(TRIGGER, **{"csv-format": False, "data": "0104"})]}}
        cfg, _rows, lines = self.import_of(b'option domain-name "a.example";', base)
        assert "option-def" not in cfg and lines == []

    def test_an_import_beside_sub_options_says_what_is_sent(self):
        """LM."""
        base = {"Dhcp4": {"option-data": [dict(TRIGGER)]}}
        cfg, _rows, lines = self.import_of(
            b"host a { hardware ethernet 02:00:00:00:00:0a; fixed-address 10.9.0.5; "
            b"option vendor-encapsulated-options 01:02:03; }",
            base,
        )
        assert "option-def" not in cfg and "only where they read as sub-options" in lines[0]


class TestThePagesShowTheAddresses:
    ENTRY = {"code": 150, "space": "dhcp4", "csv-format": False, "data": BYTES150}

    def cfg(self):
        return {"option-data": [self.ENTRY], "subnet4": [{"id": 1, "subnet": "10.0.0.0/24"}]}

    def test_the_options_page_and_the_effective_view(self):
        """LM."""
        (row,) = opts.options_at(self.cfg(), "global", None)
        assert (row["name"], row["data"], row["code"]) == ("tftp-servers", "10.0.0.1, 10.0.0.2", 150)
        (row,) = opts.effective_options(self.cfg(), 1)
        assert row["data"] == "10.0.0.1, 10.0.0.2"

    def test_explain_and_the_investigation_show_them(self):
        """LM."""
        (row,) = dhcp_explain._merge_options([("global", [self.ENTRY])])
        assert row["data"] == "10.0.0.1, 10.0.0.2" and row["name"] == "tftp-servers"

    def test_the_bytes_of_43_stay_bytes(self):
        """LM."""
        entry = written(43, "01:04:0a:00:00:01")
        assert opts.options_at({"option-data": [entry]}, "global", None)[0]["data"] == "01040A000001"
        assert opts.hex_text(entry) is None

    def test_a_body_that_is_not_addresses_is_shown_as_it_is(self):
        """LM."""
        assert opts.held_addresses(dict(self.ENTRY, data="0A0000")) is None
        assert opts.held_addresses(dict(self.ENTRY, data="zz")) is None
        assert opts.held_addresses(dict(self.ENTRY, code=6)) is None

    def test_the_database_form_keeps_the_bytes(self):
        """LM: a reservation that goes to Kea's hosts database."""
        assert opts.database_form([self.ENTRY]) == [self.ENTRY]


class TestTheImportersWriteTheSameForms:
    DHCPD = (
        b"option option-150 10.0.0.1, 10.0.0.2;\n"
        b'class "p" { match if option vendor-class-identifier = "phone"; option vendor-encapsulated-options 01:02:03; }\n'
        b"subnet 10.9.0.0 netmask 255.255.255.0 { range 10.9.0.10 10.9.0.20; option vendor-encapsulated-options 01:02:03;\n"
        b"  host a { hardware ethernet 02:00:00:00:00:0a; fixed-address 10.9.0.5; option option-150 10.0.0.1, 10.0.0.2; } }\n"
    )

    def imported(self, option_defs=None):
        plan = isc.parse_config(self.DHCPD)
        scope = plan.scopes[0]
        base = {"Dhcp4": {"option-def": option_defs}} if option_defs else {"Dhcp4": {}}
        return isc.to_kea(
            plan,
            base,
            {scope.scope_id: {"id": 5, "name": "n"}},
            {"scopes": {scope.scope_id: True}, "server_options": True, "classes": True},
        )

    def test_server_subnet_class_and_reservation_options_are_bytes(self):
        """LM."""
        cfg, rows, _declare, _report = self.imported()
        d = cfg["Dhcp4"]
        server = [e for e in d["option-data"] if e["code"] == 150]
        assert [(e["csv-format"], e["data"], "name" in e) for e in server] == [(False, BYTES150, False)]

        def forty3(container):
            return [(e["csv-format"], e["data"]) for e in container["option-data"] if e["code"] == 43]

        assert forty3(d["subnet4"][0]) == [(False, "010203")]
        assert forty3(d["client-classes"][0]) == [(False, "010203")]
        assert [(e["csv-format"], e["data"]) for e in rows[0]["option-data"]] == [(False, BYTES150)]

    def test_a_definition_on_the_server_keeps_the_text(self):
        """LM."""
        cfg, _rows, _declare, _report = self.imported([DEF43])
        assert [e["csv-format"] for e in cfg["Dhcp4"]["subnet4"][0]["option-data"] if e["code"] == 43] == [True]

    def test_the_line_about_a_class_and_a_subnet_names_the_option(self):
        """LM: the class note named the option by the entry's name, which 150 written as bytes has not."""
        entry = opts.kea_form({"name": "tftp-servers", "code": 150, "space": "dhcp4", "data": "10.0.0.1"})
        other = opts.kea_form({"name": "tftp-servers", "code": 150, "space": "dhcp4", "data": "10.0.0.2"})
        (line,) = win.class_option_notes([("p", [entry], None)], [("subnet 1", [other])], "dhcpd")
        assert "option 150 (tftp-servers)" in line

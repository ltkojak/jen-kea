"""
tests/test_q282_options_pure.py
───────────────────────────────
Q282 (lane B): the pure half of the rows of the pass on Q281 that touch the option engine. No database: `py -m pytest --noconftest tests/test_q282_options_pure.py`.
C3: a text option is sent as the operator typed it (`text_to_kea` / `text_from_kea`, the bytes of the reply recorded in `tests/vectors/q282_text_option_wire.json`).
The routes through a database are `tests/test_q282_options.py`.
"""

import ast
import itertools
import json
import pathlib

import pytest

from jen.services import dhcp_options as O
from jen.services import kea_config_edit as E

WIRE = json.loads(pathlib.Path("tests/vectors/q282_text_option_wire.json").read_text(encoding="utf-8"))


# ── C3: the pair of functions ───────────────────────────────────────────────


class TestTheWireRecords:
    """`tests/vectors/q282_text_option_wire.json`: for each `data` written to a csv-format text option (code 41 of kea-dhcp6, code 12 of kea-dhcp4), the bytes Kea sent
    (`pass/q282/s1/out/<version>/A6.jsonl`, `A4.jsonl`, the case named by `record`; the same on 3.0.5, 3.2.1 and 3.3.4)."""

    def test_the_records_are_there_for_both_families(self):
        assert len(WIRE["rows"]) >= 80
        assert {r["family"] for r in WIRE["rows"]} == {"v4", "v6"}
        assert WIRE["versions"] == ["3.0.5", "3.2.1", "3.3.4"]

    def test_what_the_page_shows_is_what_kea_sent_unless_a_bare_comma_cuts_it(self):
        for r in WIRE["rows"]:
            shown = O.text_from_kea(r["data"]).strip(" \t\r\n")
            if O.has_bare_comma(r["data"]):
                assert shown != r["sent"], r["record"]  # Kea sent less than the text the file holds
            else:
                assert shown == r["sent"], (r["record"], r["data"], shown, r["sent"])

    def test_every_text_the_records_sent_is_written_as_a_data_that_was_measured_to_send_it(self):
        measured = {(r["family"], r["sent"]): r["data"] for r in WIRE["rows"] if not O.has_bare_comma(r["data"])}
        by_data = {(r["family"], r["data"]): r["sent"] for r in WIRE["rows"]}
        checked = 0
        for r in WIRE["rows"]:
            if O.has_bare_comma(r["data"]) or r["sent"] != r["sent"].strip():
                continue
            wrote = O.text_to_kea(r["sent"])
            if (r["family"], wrote) in by_data:
                assert by_data[(r["family"], wrote)] == r["sent"], (r["record"], wrote)
                checked += 1
        assert checked >= 20 and measured

    @pytest.mark.parametrize(
        "text, data",
        [
            ("EST5EDT4,M3.2.0/02:00,M11.1.0/02:00", "EST5EDT4\\,M3.2.0/02:00\\,M11.1.0/02:00"),
            ("https://example.org/cp?a=1,2", "https://example.org/cp?a=1\\,2"),
            ("a,b", "a\\,b"),
            ("a\\b", "a\\\\b"),
            ("a\\,b", "a\\\\\\,b"),
            ('a"b', 'a"b'),
            ("a'b", "a'b"),
        ],
    )
    def test_the_decided_forms_are_each_a_measured_record(self, text, data):
        assert O.text_to_kea(text) == data
        assert any(r["data"] == data and r["sent"] == text for r in WIRE["rows"]), (text, data)


class TestTheSweep:
    """`WIRE["sweep"]`: every string over `a`, a backslash, a double quote, a comma and a space of up to three characters that Kea took as `data` of code 41
    (IPv6) and of code 12 (IPv4), with the text it sent (`pass/q282/s1/out/<version>/A5x6.jsonl`, `A5x4.jsonl`; the three versions answered alike)."""

    @pytest.mark.parametrize("family", ["v6", "v4"])
    def test_the_sweep_is_whole(self, family):
        rows = WIRE["sweep"][family]
        assert len(rows) >= 300
        assert all(isinstance(d, str) and isinstance(t, str) for d, t in rows)

    @pytest.mark.parametrize("family", ["v6", "v4"])
    def test_what_the_page_shows_is_what_kea_sent_for_every_data_without_a_bare_comma(self, family):
        for data, sent in WIRE["sweep"][family]:
            if O.has_bare_comma(data):
                continue
            assert O.text_from_kea(data).strip(" \t") == sent, (data, sent)

    @pytest.mark.parametrize("family", ["v6", "v4"])
    def test_every_data_with_a_bare_comma_is_one_kea_cuts(self, family):
        # the read side says "sent only up to its first comma" exactly where the wire shows less than the text
        cut = [(d, t) for d, t in WIRE["sweep"][family] if O.has_bare_comma(d)]
        assert cut and all(t != O.text_from_kea(d).strip(" \t") for d, t in cut)

    @pytest.mark.parametrize("family", ["v6", "v4"])
    def test_every_text_the_page_writes_that_the_sweep_holds_is_sent_whole(self, family):
        sent_by_data = dict(WIRE["sweep"][family])
        checked = 0
        for data, _sent in WIRE["sweep"][family]:
            text = O.text_from_kea(data)
            if O.has_bare_comma(data) or not text or text != text.strip(" \t"):
                continue
            written = O.text_to_kea(text)
            if written in sent_by_data:
                assert sent_by_data[written] == text, (text, written)
                checked += 1
        assert checked >= 50


class TestTheRoundTrip:
    ALPHABET = ["a", ",", "\\", '"', "'", " ", "\t", ";", "%", ":", "/"]

    def test_every_text_over_the_measured_characters_comes_back_as_typed(self):
        n = 0
        for length in range(6):
            for chars in itertools.product(["a", ",", "\\", '"', " "], repeat=length):
                text = "".join(chars)
                assert O.text_from_kea(O.text_to_kea(text)) == text, repr(text)
                assert not O.has_bare_comma(O.text_to_kea(text)), repr(text)
                n += 1
        assert n == sum(5**k for k in range(6))

    def test_every_measured_character_alone_and_in_pairs(self):
        for a in self.ALPHABET:
            assert O.text_from_kea(O.text_to_kea(a)) == a
            for b in self.ALPHABET:
                text = a + b
                assert O.text_from_kea(O.text_to_kea(text)) == text, repr(text)

    def test_the_empty_text_and_none(self):
        assert O.text_to_kea("") == "" and O.text_from_kea("") == ""
        assert O.text_to_kea(None) == "" and O.text_from_kea(None) == ""

    def test_the_written_form_has_no_bare_comma_for_any_comma_of_the_text(self):
        assert O.text_to_kea("a,b,c") == "a\\,b\\,c"
        assert not O.has_bare_comma("a\\,b\\,c")
        assert O.has_bare_comma("a,b") and O.has_bare_comma(
            "a\\\\,b"
        )  # two backslashes are one: the comma after them is bare
        assert not O.has_bare_comma("a\\\\\\,b")
        assert not O.has_bare_comma("a\\b") and not O.has_bare_comma("") and not O.has_bare_comma(None)


class TestWhatTheDataIsAndIsNot:
    def test_only_a_catalog_string_in_csv_format_is_text(self):
        assert O.is_text_entry(
            {"code": 41, "name": "new-posix-timezone", "space": "dhcp6", "csv-format": True, "data": "x"}, "v6"
        )
        assert O.is_text_entry({"code": 12, "name": "host-name", "csv-format": True, "data": "x"}, "v4")
        assert O.is_text_entry({"name": "host-name", "data": "x"}, "v4")  # a name-only entry, csv-format by default
        assert not O.is_text_entry({"code": 41, "space": "dhcp6", "csv-format": False, "data": "7878"}, "v6")
        assert not O.is_text_entry(
            {"code": 24, "space": "dhcp6", "csv-format": True, "data": "a.example,b.example"}, "v6"
        )  # fqdn list
        assert not O.is_text_entry({"code": 64, "space": "dhcp6", "data": "aftr.example"}, "v6")  # fqdn
        assert not O.is_text_entry({"code": 23, "space": "dhcp6", "data": "2001:db8::1,2001:db8::2"}, "v6")
        assert not O.is_text_entry({"code": 41, "space": "vendor-4491", "data": "x"}, "v6")
        assert not O.is_text_entry({"code": 12, "data": "x"}, "v6")  # code 12 of dhcp6 is unicast, an address
        assert not O.is_text_entry({"code": 41, "data": "x"}, "v4")  # 41 of dhcp4 is a list of addresses
        assert not O.is_text_entry("junk", "v4")

    def test_the_text_options_of_each_catalog(self):
        assert sorted(c for c, v in O.V6_OPTIONS.items() if v["type"] == "string") == [41, 42, 59, 103]
        assert sorted(c for c, v in O.V4_OPTIONS.items() if v["type"] == "string") == [12, 40, 47, 60, 66, 67]

    def test_normalize_is_the_one_place_a_text_is_escaped_and_validate_takes_any_text(self):
        # the Options page and both importers pass through `normalize`; nothing else calls `text_to_kea`
        assert O.normalize("string", "a,b") == "a\\,b"
        assert (
            O.normalize("string", "  EST5EDT4,M3.2.0/02:00,M11.1.0/02:00 ") == "EST5EDT4\\,M3.2.0/02:00\\,M11.1.0/02:00"
        )
        assert O.normalize("string", "  host  ") == "host"
        assert O.validate("string", "a,b\\") is None

    def test_a_value_is_escaped_once_whatever_the_caller(self):
        for text in ("a,b", "a\\b", "a\\,b", 'a"b'):
            once = O.normalize("string", text)
            assert O.text_from_kea(once) == text
            assert O.normalize("string", text, family="v6") == once  # the family does not change a text

    def test_the_other_types_are_not_escaped(self):
        assert O.normalize("fqdn-list", "a.example, b.example") == "a.example, b.example"
        assert O.normalize("ip-list", "10.0.0.1,10.0.0.2") == "10.0.0.1, 10.0.0.2"
        assert O.normalize("hex", "0x0A,0b") == "0a,0b"


# ── C3: the read paths show the text ────────────────────────────────────────


def _v6cfg(*opts):
    return {"option-data": list(opts), "subnet6": [{"id": 5, "subnet": "2001:db8:5::/64", "option-data": list(opts)}]}


def _opt6(code, data, **more):
    return {"code": code, "space": "dhcp6", "csv-format": True, "data": data, **more}


class TestTheReadPathsShowTheText:
    def test_options_at_v6_shows_the_text_and_flags_a_bare_comma(self):
        cfg = _v6cfg(
            _opt6(41, "EST5EDT4\\,M3.2.0/02:00\\,M11.1.0/02:00", name="new-posix-timezone"),
            _opt6(59, "http://x/a,b", name="bootfile-url"),
            _opt6(24, "a.example.com,b.example.com", name="domain-search"),
        )
        rows = {r["code"]: r for r in O.options_at(cfg, "global", None, family="v6")}
        assert rows[41]["data"] == "EST5EDT4,M3.2.0/02:00,M11.1.0/02:00" and rows[41].get("bare_comma", False) is False
        assert rows[59]["data"] == "http://x/a,b" and rows[59].get("bare_comma", False) is True
        assert (
            rows[24]["data"] == "a.example.com,b.example.com" and rows[24].get("bare_comma", False) is False
        )  # an fqdn list: a comma separates

    def test_options_at_v4_shows_the_text(self):
        cfg = {"option-data": [{"code": 12, "name": "host-name", "csv-format": True, "data": "a\\,b"}]}
        (row,) = O.options_at(cfg, "global", None)
        assert row["data"] == "a,b" and row.get("bare_comma", False) is False

    def test_a_hex_entry_is_shown_as_it_is(self):
        cfg = _v6cfg({"code": 41, "space": "dhcp6", "csv-format": False, "data": "5c2c"})
        (row,) = O.options_at(cfg, "global", None, family="v6")
        assert row["data"] == "5c2c" and row.get("bare_comma", False) is False

    def test_the_effective_view_shows_the_text_too(self):
        cfg = _v6cfg(_opt6(41, "a\\,b", name="new-posix-timezone"))
        rows = O.effective_options(cfg, 5, family="v6")
        assert [r["data"] for r in rows] == ["a,b"]
        cfg4 = {
            "option-data": [{"code": 66, "name": "tftp-server-name", "data": "h\\\\x"}],
            "subnet4": [{"id": 1, "subnet": "192.0.2.0/24"}],
        }
        assert [r["data"] for r in O.effective_options(cfg4, 1)] == ["h\\x"]

    def test_the_write_engine_stores_the_data_it_is_given(self):
        # the escape is the route's; the engine writes `data` as it is handed, as for every type
        out, code = E.set_option6({"Dhcp6": {}}, "global", None, 41, "new-posix-timezone", O.text_to_kea("a,b"))
        assert code == "ok" and out["Dhcp6"]["option-data"][0]["data"] == "a\\,b"


# ── C9: bounds ──────────────────────────────────────────────────────────────


def _addresses6(n):
    return ",".join(f"2001:db8::{i + 1:x}" for i in range(n))


def _hex(nbytes):
    return "ab" * nbytes


class TestWireBytes:
    """`wire_bytes`: the bytes one option's value takes in the option, per type (the records: `pass/q282/s1/out/<version>/E6.jsonl` `E6-list-N`, `data bytes` 16 an address)."""

    @pytest.mark.parametrize(
        "opt_type, data, expected",
        [
            ("ipv6", "2001:db8::1", 16),
            ("ipv6-list", _addresses6(3), 48),
            ("ip", "10.0.0.1", 4),
            ("ip-list", "10.0.0.1, 10.0.0.2", 8),
            ("ip-pair-list", "10.0.0.0, 10.0.0.1, 10.1.0.0, 10.0.0.2", 16),
            ("string", "abc", 3),
            ("string", "caf\u00e9", 5),
            ("fqdn", "example.com", 13),
            ("fqdn", "example.com.", 13),
            ("fqdn-list", "a.example, b.example", 11 + 11),
            ("boolean", "true", 1),
            ("uint8", "7", 1),
            ("uint16", "7", 2),
            ("uint32", "7", 4),
            ("int32", "-7", 4),
            ("hex", "0x0a0b", 2),
            ("hex", "0a:0b:0c", 3),
            ("classless-routes", "192.168.10.0/24 - 10.0.0.1, 0.0.0.0/0 - 10.0.0.1", (1 + 3 + 4) + (1 + 0 + 4)),
        ],
    )
    def test_each_type(self, opt_type, data, expected):
        assert O.wire_bytes(opt_type, data) == expected


class TestTheBound:
    """C9, from `pass/q282/s1/FACTS.md` part E (records named on `OPTION_BYTES_MAX` in `jen/services/dhcp_options.py`): one number for both families, and 255 for the IPv4 lists."""

    def test_the_limits_are_the_decided_ones(self):
        assert O.OPTION_BYTES_MAX == 60000
        assert O.OPTION_BYTES_MAX_V4_UNSPLIT == 255

    @pytest.mark.parametrize("family", ["v4", "v6"])
    def test_a_value_at_the_limit_is_taken_and_a_byte_more_is_not(self, family):
        assert O.length_error("hex", _hex(60000), family) is None
        assert O.length_error("hex", _hex(60001), family) == "This option is too long: 60000 bytes at most."

    def test_ipv6_an_address_list_is_3750_addresses_at_most(self):
        assert O.length_error("ipv6-list", _addresses6(3750), "v6") is None
        assert O.length_error("ipv6-list", _addresses6(3751), "v6") == "This option is too long: 60000 bytes at most."

    @pytest.mark.parametrize("family", ["v4", "v6"])
    def test_a_text_counts_its_utf8_bytes(self, family):
        assert O.length_error("string", "a" * 60000, family) is None
        assert O.length_error("string", "a" * 59999 + "\u00e9", family)

    def test_ipv4_an_address_list_of_63_is_taken_and_64_is_not(self):
        # E4-list-63 is sent (252 bytes); E4-list-64 (256 bytes) breaks the reply
        ok = ", ".join(f"10.0.0.{i + 1}" for i in range(63))
        too_many = ", ".join(f"10.0.0.{i + 1}" for i in range(64))
        assert O.length_error("ip-list", ok, "v4") is None
        assert O.length_error("ip-list", too_many, "v4") == "This option is too long: 255 bytes at most."

    def test_ipv4_static_routes_are_31_pairs_at_most(self):
        # FACTS E1: `32 pairs of static routes` break the reply, 31 are fine
        def pairs(n):
            return ", ".join(f"10.{i}.0.0, 10.0.0.1" for i in range(n))

        assert O.length_error("ip-pair-list", pairs(31)) is None
        assert O.length_error("ip-pair-list", pairs(32)) == "This option is too long: 255 bytes at most."

    def test_ipv4_classless_routes_are_held_to_255_bytes_as_kea_counts_them(self):
        # E24-classless121-40 breaks the reply, 32 routes (224 bytes) are fine: a /16 route is 1 + 2 + 4 = 7 bytes
        def routes(n):
            return ", ".join(f"10.{i}.0.0/16 - 10.0.0.1" for i in range(n))

        assert O.length_error("classless-routes", routes(36)) is None  # 252
        assert O.length_error("classless-routes", routes(37)) == "This option is too long: 255 bytes at most."

    def test_the_255_belongs_to_ipv4_alone(self):
        assert O.length_error("ipv6-list", _addresses6(100), "v6") is None  # 1,600 bytes
        assert (
            O.length_error("ip-list", ", ".join(f"10.0.0.{i + 1}" for i in range(64)), "v6") is None
        )  # not an IPv6 type; the family decides

    def test_ipv4_a_text_and_raw_hex_are_split_by_kea_and_may_be_long(self):
        assert O.length_error("string", "a" * 1000) is None  # E24-string12: four instances
        assert O.length_error("hex", _hex(300)) is None  # E4-bytes-300: two instances

    def test_a_short_value_is_never_refused(self):
        for family in ("v4", "v6"):
            assert O.length_error("string", "x", family) is None and O.length_error("hex", "ab", family) is None

    def test_the_sentence_is_the_decided_one_word_for_word(self):
        assert O.length_error("hex", _hex(70000), "v6") == "This option is too long: 60000 bytes at most."
        assert O.length_error("hex", _hex(70000)) == "This option is too long: 60000 bytes at most."


# the codes of `EC4.jsonl` that Kea refused with `specified option name 'custom-N' does not match the option definition` (125 of them, the same on 3.0.5, 3.2.1, 3.3.4)
EC4_NAME_REFUSED = (
    list(range(1, 80))
    + [81, 82]
    + list(range(85, 95))
    + list(range(97, 102))
    + [108, 112, 113, 114, 116, 117, 118, 119, 121, 122, 124, 125, 136, 137, 138, 141, 143, 146]
    + list(range(151, 158))
    + [159, 162, 212, 213]
)


class TestCustomCodesKeaRefuses:
    def test_the_decided_lists(self):
        assert {"v4": frozenset({255}), "v6": frozenset({144})} == O.CUSTOM_CODES_REFUSED
        assert sorted(O.KEA_DEFINED_CODES4) == sorted(EC4_NAME_REFUSED) and len(EC4_NAME_REFUSED) == 125

    def test_none_of_them_is_a_catalog_code_except_where_the_catalog_names_it(self):
        assert not (O.CUSTOM_CODES_REFUSED["v6"] & set(O.V6_OPTIONS))
        assert not (O.CUSTOM_CODES_REFUSED["v4"] & set(O.V4_OPTIONS))

    def test_ipv6_144_is_refused_and_3_and_60_are_not(self):
        # EC2-144-*: no body is taken; EC2-3-16b and EC2-60-4b are taken, so the page leaves a code Kea takes a body for to Kea's own sentence
        assert O.custom_code_refused(144, "v6")
        assert (
            not O.custom_code_refused(3, "v6")
            and not O.custom_code_refused(60, "v6")
            and not O.custom_code_refused(250, "v6")
        )

    def test_ipv4_255_is_refused_under_any_name(self):
        assert O.custom_code_refused(255, "v4", "anything") and O.custom_code_refused(255, "v4", None)

    def test_ipv4_a_code_kea_defines_is_refused_under_the_default_name_only(self):
        assert (
            O.custom_code_refused(17, "v4", "custom-17")
            and O.custom_code_refused(17, "v4", "")
            and O.custom_code_refused(17, "v4", None)
        )
        assert not O.custom_code_refused(17, "v4", "root-path")  # Kea takes its own name for the code (A2x4 `hexnamed`)

    def test_ipv4_a_code_kea_does_not_define_is_taken(self):
        for code in (224, 128, 200, 250):
            assert not O.custom_code_refused(code, "v4", f"custom-{code}")

    def test_the_other_family_is_not_read(self):
        assert not O.custom_code_refused(255, "v6") and not O.custom_code_refused(144, "v4", "custom-144")
        assert not O.custom_code_refused(17, "v6", "custom-17")


# ── C3 at every writer and every reader ─────────────────────────────────────

ROOT = pathlib.Path(__file__).resolve().parents[1]

_TREE = [p for base in ("jen", "plugins") for p in sorted((ROOT / base).rglob("*.py"))]


def _modules():
    for p in _TREE:
        yield p.relative_to(ROOT).as_posix(), ast.parse(p.read_text(encoding="utf-8"))


def _walk_with_function(tree):
    """(node, name of the innermost def around it or None) for every node of the module."""

    def visit(node, fn):
        for child in ast.iter_child_nodes(node):
            f = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else fn
            yield child, f
            yield from visit(child, f)

    yield from visit(tree, None)


def _is_call_of(node, name):
    return isinstance(node, ast.Call) and (
        (isinstance(node.func, ast.Attribute) and node.func.attr == name)
        or (isinstance(node.func, ast.Name) and node.func.id == name)
    )


# Every function of `jen/` and `plugins/` that BUILDS an option-data entry (a dict with a "data" key and a "name" or "code" key, or `x["data"] = ...`), and what it is.
# A new one fails `test_every_builder_of_an_option_entry_is_reviewed` until it is put here with its reason.
BUILDERS = {
    ("jen/routes/subnets.py", "add_subnet_post"): "routers and domain-name-servers: lists of addresses",
    ("jen/routes/subnets.py", "add_subnet6_post"): "dns-servers: a list of addresses",
    ("jen/routes/api.py", "api_v1_reservation_create"): "domain-name-servers: a list of addresses",
    ("jen/routes/reservations.py", "add_reservation_post"): "domain-name-servers: a list of addresses",
    ("jen/routes/reservations.py", "_with_options"): "domain-name-servers: a list of addresses",
    ("jen/services/kea_store/host_writes.py", "edited"): "domain-name-servers: a list of addresses",
    (
        "jen/services/kea_config_edit.py",
        "_upsert_option",
    ): "routers, domain-name-servers, dns-servers: the callers pass lists of addresses",
    (
        "jen/services/kea_config_edit.py",
        "set_option4",
    ): "WRITER of any catalog option: gets `data` from `normalize` (the Options page route)",
    (
        "jen/services/kea_config_edit.py",
        "set_option6",
    ): "WRITER of any catalog option: gets `data` from `normalize` (the Options page route)",
    (
        "jen/services/win_dhcp_import.py",
        "_options_to_kea",
    ): "WRITER of any catalog option, for the Windows and the ISC importer: `data` is `normalize`d",
    (
        "jen/services/win_dhcp_import.py",
        "hex_entry",
    ): "(Q286, JS) WRITER of a text option a JSON string cannot carry, for the four importers: `csv-format` false hex of its bytes, read by `hex_text`",
    (
        "jen/services/dhcp6_import.py",
        "options_to_kea6",
    ): "(Q285) WRITER of any option of the IPv6 table, for the IPv6 importers: `data` is `normalize`d",
    (
        "jen/services/dhcp_options.py",
        "database_form",
    ): "(Q283, E6) the hosts-database form of an entry `normalize` made: unescapes it, never escapes",
    (
        "jen/services/dhcp_options.py",
        "kea_form",
    ): "(Q288, LM) rewrites option 43 or 150, never a text option, as the bytes of the value `normalize` made",
    (
        "jen/services/dhcp_options.py",
        "with_what_kea_reports",
    ): "(Q289, OS) a copy of the file for one comparison, never written to Kea: it takes a value out and puts none in",
    ("jen/services/dhcp_options.py", "options_at"): "READER: rows for the page (`text_from_kea`)",
    ("jen/services/dhcp_options.py", "effective_options"): "READER: rows for the page (`text_from_kea`)",
    ("jen/services/dhcp_explain.py", "_merge_options"): "READER: Explain's options (`text_from_kea`)",
    (
        "jen/services/dhcp_explain6.py",
        "merge_options",
    ): "READER: (Q283) Explain's options for a DHCPv6 client (`text_from_kea`)",
    ("jen/services/client_subject.py", "load_reservations4"): "READER of a host database row; feeds `_merge_options`",
    ("jen/routes/reports.py", "reports"): "not an option: a chart series of the Reports page",
    (
        "jen/routes/explain.py",
        "reservation_text",
    ): "(Q286, JV) not written to Kea: the entry `database_differs` is asked about; the page shows the stored text and `database_text` of it, on purpose",
    (
        "jen/services/import_compare.py",
        "_option",
    ): "(Q288, LJ) a normalized copy two servers' entries are compared by, never written to Kea: it takes the space after an unescaped comma out of a `data`, and a text's `\\,` keeps it",
    (
        "jen/services/import_compare.py",
        "_short",
    ): "(Q288, LJ) not written to Kea: the entry `is_text_entry` and `hex_text` are asked about, to name a differing option's value in the refusal",
}

# Every function that READS the "data" of something (`x.get("data")`, `x["data"]`): the ones that can show an option's data to a person are text aware or
# only ever see a list of addresses.
READERS = {
    ("jen/services/subnet_context.py", "subnet_context"): "routers and domain-name-servers of `effective_options` rows",
    ("jen/services/subnet_context.py", "subnet6_context"): "(Q285) dns-servers of `effective_options` rows",
    (
        "jen/services/dhcp6_import.py",
        "_to_kea6",
    ): "(Q286, JZ) `to_kea6`'s body, run on its own copy. (Q285) hands the `data` `options_to_kea6` made to `set_option6`: copied, not shown",
    (
        "jen/services/win_dhcp_import.py",
        "class_option_notes",
    ): "(Q286, JY) compares a class's `data` with a subnet's for a note that names the option, never the value",
    (
        "jen/services/dhcp_options.py",
        "value_at",
    ): "(Q291, RT) routers, domain-name-servers and dns-servers of a subnet, for the pages, the Edit forms and the doctor: address lists, never a text",
    ("jen/services/kea_config_edit.py", "_upsert_option"): "routers, domain-name-servers, dns-servers",
    (
        "jen/services/dhcp_options.py",
        "with_value",
    ): "(Q291, E16) is an address list already the one typed; shows nothing",
    (
        "jen/services/kea_only_running.py",
        "entry",
    ): "(Q291, E26) asks only whether Kea shows a value at all; a place is named, never a value",
    ("jen/services/dhcp_options.py", "with_dns"): "(Q291, E16) asks only whether option 6 has a value; shows nothing",
    ("jen/services/kea_store/host_set.py", "row_of"): "domain-name-servers of a reservation",
    (
        "jen/services/kea_store/host_set.py",
        "_dns_entries",
    ): "(Q291, A5-4) domain-name-servers again, addresses and no text option; the edit page reads whose an entry is and never prints its value",
    (
        "jen/services/kea_store/host_set.py",
        "_options_of",
    ): "reads a reservation's options for `load_reservations`, shown through `_merge_options`",
    ("jen/services/dhcp_options.py", "options_at"): "text aware",
    (
        "jen/services/unreported_keep.py",
        "keep",
    ): "(Q290, PW) asks only whether the file's entry has a data, and copies the entry; shows nothing",
    (
        "jen/services/dhcp_options.py",
        "database_differs",
    ): "(Q286, JV) asks only whether a held text has a comma or a backslash; shows nothing",
    (
        "jen/services/dhcp_options.py",
        "database_form",
    ): "text aware (Q283, E6: the file form read to make the database form)",
    ("jen/services/dhcp_options.py", "hex_text"): "(Q283, E6) the text of a text option held as `csv-format` false hex",
    ("jen/services/dhcp_options.py", "effective_options"): "text aware",
    (
        "jen/services/dhcp_options.py",
        "kea_form",
    ): "(Q288, LM) reads the value of 43 or 150 to write its bytes; shows nothing",
    (
        "jen/services/dhcp_options.py",
        "definition43",
    ): "(Q288, LM; Q289, NG) asks only whether an entry of 43 has a value",
    ("jen/services/dhcp_options.py", "held_addresses"): "(Q288, LM) the addresses of option 150 held as bytes",
    (
        "jen/services/dhcp_options.py",
        "losses",
    ): "(Q288, join j2; Q289) asks only whether an option that holds sub-options has a value; shows nothing",
    ("jen/services/dhcp_options.py", "_held_in"): "(Q289) the same question of the daemon's file; shows nothing",
    (
        "jen/services/dhcp_options.py",
        "shown_empty",
    ): "(Q291, RJ) inside `losses`: which options the daemon shows with no value, by place; shows nothing",
    ("jen/services/dhcp_options.py", "_shown_empty"): "(Q289) which rows of the pages have no value; shows nothing",
    (
        "jen/services/dhcp_options.py",
        "with_what_kea_reports",
    ): "(Q289, OS) which values of the file the daemon answers with none; shows nothing",
    (
        "jen/services/kea_api_config.py",
        "_same_bytes",
    ): "(Q288, join j2) compares the hex of two entries without regard to case; shows nothing",
    (
        "jen/services/dhcp_options.py",
        "_shown",
    ): "(Q288, LM) what a row shows for an entry that is not a text option (those go through `text_from_kea` first)",
    (
        "jen/services/import_compare.py",
        "_option",
    ): "(Q288, LJ) the form two servers' copies are compared in; shows nothing",
    ("jen/services/import_compare.py", "_short"): "text aware (Q288, LJ: the value named in the import's refusal)",
    (
        "jen/services/import_compare.py",
        "_wire",
    ): "(Q291, RN) the bytes Kea sends for an entry, which two servers' copies are compared by; shows nothing",
    ("jen/services/dhcp_explain.py", "_merge_options"): "text aware",
    ("jen/services/dhcp_explain.py", "explain"): "formats the rows `_merge_options` made",
    (
        "jen/services/dhcp_explain6.py",
        "merge_options",
    ): "(Q283) text aware: a text option is shown through `text_from_kea`",
    ("jen/services/dhcp_explain6.py", "explain6"): "(Q283) formats the rows `merge_options` made",
    ("jen/routes/reservations.py", "_held6"): "text aware (a held IPv6 reservation's options)",
    ("jen/routes/reports.py", "reports"): "not an option: a chart series",
    ("jen/routes/subnets.py", "dhcp_options_set"): "the `data` field the operator typed: the writer's own input",
    ("jen/routes/ddns.py", "_provider_lookup"): "not an option: a DNS provider's reply",
    ("jen/services/dbexport.py", "_envelope_problem"): "not an option: a Jen export file",
    ("jen/services/dbexport.py", "parse_import_file"): "not an option: a Jen export file",
}

IP_LIST_NAMES = {"routers", "domain-name-servers", "dns-servers"}


class TestEveryWriterAndEveryReaderOfAnOptionsData:
    """(Q282, C3) `text_to_kea` is one call, inside `normalize`; every function that builds an option-data entry or reads an option's data is accounted for over the WHOLE of `jen/` and
    `plugins/` (never a file list). What this cannot see: an entry built through `dict(...)` or a key held in a variable, a value copied from one entry to another without naming
    `data`, and a template that prints a held value; the second walk (readers) and the review list are what stand in for those."""

    def test_the_tree_is_the_whole_tree(self):
        assert len(_TREE) > 150 and any(p.as_posix().endswith("plugins/dns-sync/plugin.py") for p in _TREE)

    def test_text_to_kea_is_called_in_one_place_and_that_is_normalize(self):
        callers = []
        for rel, tree in _modules():
            for node, fn in _walk_with_function(tree):
                if _is_call_of(node, "text_to_kea"):
                    callers.append((rel, fn))
        assert callers == [("jen/services/dhcp_options.py", "normalize")]

    def test_every_caller_of_normalize_that_writes_an_option_passes_through_it_once(self):
        # the two writers of a catalog option's data: the Options page route and the importers
        callers = set()
        for rel, tree in _modules():
            for node, fn in _walk_with_function(tree):
                if _is_call_of(node, "normalize") and isinstance(node.func, ast.Attribute):
                    base = node.func.value
                    if isinstance(base, ast.Name) and base.id in {"_opts", "__opts", "_opts_catalog", "dhcp_options"}:
                        callers.add((rel, fn))
        assert callers == {
            ("jen/routes/subnets.py", "dhcp_options_set"),
            ("jen/services/win_dhcp_import.py", "_options_to_kea"),
            # (Q285) the IPv6 importers' one writer of an option, through the IPv6 option table
            ("jen/services/dhcp6_import.py", "options_to_kea6"),
        }

    def test_set_option4_and_set_option6_are_called_only_by_the_options_route(self):
        callers = set()
        for rel, tree in _modules():
            if rel == "jen/services/kea_config_edit.py":
                continue
            for node, fn in _walk_with_function(tree):
                if _is_call_of(node, "set_option4") or _is_call_of(node, "set_option6"):
                    callers.add((rel, fn))
        # (Q285) and by the IPv6 import, for a server option: the `data` it passes is the one `options_to_kea6` got from `normalize`
        # (Q286, JZ) `_to_kea6` is that importer's body, run on its own copy of the document
        assert callers == {("jen/routes/subnets.py", "dhcp_options_set"), ("jen/services/dhcp6_import.py", "_to_kea6")}

    def test_the_route_does_not_escape_a_second_time(self):
        src = (ROOT / "jen/routes/subnets.py").read_text(encoding="utf-8")
        assert "text_to_kea" not in src and "text_from_kea" not in src

    def test_every_builder_of_an_option_entry_is_reviewed(self):
        found = {}
        for rel, tree in _modules():
            for node, fn in _walk_with_function(tree):
                if isinstance(node, ast.Dict):
                    keys = {
                        k.value: v
                        for k, v in zip(node.keys, node.values, strict=False)
                        if isinstance(k, ast.Constant) and isinstance(k.value, str)
                    }
                    if "data" in keys and ("name" in keys or "code" in keys):
                        name = keys.get("name")
                        if isinstance(name, ast.Constant) and name.value in IP_LIST_NAMES:
                            continue  # a fixed name of a catalog option that is a list of addresses: never text
                        found.setdefault((rel, fn or "<module>"), []).append(node.lineno)
                if isinstance(node, ast.Assign):
                    for t in node.targets:
                        if (
                            isinstance(t, ast.Subscript)
                            and isinstance(t.slice, ast.Constant)
                            and t.slice.value == "data"
                        ):
                            found.setdefault((rel, fn or "<module>"), []).append(node.lineno)
        assert set(found) - set(BUILDERS) == set(), (
            f"a new builder of an option-data entry: review it for text options and add it to BUILDERS: {sorted(set(found) - set(BUILDERS))}"
        )
        # every fixed-name builder is a list of addresses in the catalog, in both families
        for name in IP_LIST_NAMES:
            types = {
                O.V4_OPTIONS.get(O.NAME_TO_CODE.get(name), {}).get("type"),
                O.V6_OPTIONS.get(O.NAME_TO_CODE6.get(name), {}).get("type"),
            } - {None}
            assert types and types <= {"ip-list", "ipv6-list"}, name

    def test_every_function_of_the_review_lists_still_exists(self):
        for table in (BUILDERS, READERS):
            for rel, fn in table:
                tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
                assert any(isinstance(n, ast.FunctionDef) and n.name == fn for n in ast.walk(tree)), (
                    f"{rel}: {fn} was renamed or removed: make the list again"
                )

    def test_every_reader_of_a_data_is_reviewed(self):
        found = set()
        for rel, tree in _modules():
            for node, fn in _walk_with_function(tree):
                get = (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "get"
                    and node.args
                    and isinstance(node.args[0], ast.Constant)
                    and node.args[0].value == "data"
                )
                sub = (
                    isinstance(node, ast.Subscript)
                    and isinstance(node.ctx, ast.Load)
                    and isinstance(node.slice, ast.Constant)
                    and node.slice.value == "data"
                )
                if get or sub:
                    found.add((rel, fn or "<module>"))
        assert found - set(READERS) == set(), (
            f"a new reader of a `data`: show a text option through text_from_kea, or say why not, in READERS: {sorted(found - set(READERS))}"
        )

    def test_the_readers_that_show_an_option_are_the_text_aware_ones(self):
        for rel, fn in [k for k, why in READERS.items() if why.startswith("text aware")]:
            tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
            body = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == fn)
            assert any(_is_call_of(n, "text_from_kea") for n in ast.walk(body)), (rel, fn)


# ── the importers write a text option escaped ───────────────────────────────


class TestTheImportersWriteTheEscape:
    def test_the_windows_importer(self):
        from jen.services import win_dhcp_import as w

        entries, _timers, warnings = w._options_to_kea(
            {12: "a,b", 66: "tftp\\host", 60: "EST5EDT4,M3.2.0/02:00", 119: "a.example", 6: "10.0.0.1, 10.0.0.2"}, "ctx"
        )
        by = {e["code"]: e["data"] for e in entries}
        assert by[12] == "a\\,b" and by[66] == "tftp\\\\host" and by[60] == "EST5EDT4\\,M3.2.0/02:00"
        assert by[119] == "a.example" and by[6] == "10.0.0.1, 10.0.0.2"
        assert all(e["csv-format"] is True for e in entries) and not warnings

    def test_the_isc_importer_global_and_subnet_options(self):
        from jen.services import isc_dhcp_import as isc

        conf = b"""
option host-name "a,b";
subnet 10.0.0.0 netmask 255.255.255.0 {
  range 10.0.0.10 10.0.0.20;
  option tftp-server-name "x,y";
}
"""
        plan = isc.parse_config(conf)
        assert plan.server_options[12] == "a,b"
        names = {s.scope_id: {"id": 100 + i, "name": s.name} for i, s in enumerate(plan.scopes)}
        cfg, _res, _decl, _report = isc.to_kea(plan, None, names, {"scopes": {}, "server_options": True})
        d4 = cfg["Dhcp4"]
        assert [(o["code"], o["data"]) for o in d4["option-data"]] == [(12, "a\\,b")]
        subnet = d4["subnet4"][0]
        assert [(o["code"], o["data"]) for o in subnet["option-data"] if o["code"] == 66] == [(66, "x\\,y")]

    def test_what_kea_then_sends_is_the_whole_text(self):
        # `a\,b` as data is a record of the wire: Kea sent `a,b` (A4-12-csv-esc1)
        assert any(r["family"] == "v4" and r["data"] == "a\\,b" and r["sent"] == "a,b" for r in WIRE["rows"])
        assert (
            any(r["family"] == "v4" and r["data"] == "x\\,y" and r["sent"] == "x,y" for r in WIRE["rows"])
            or O.text_from_kea("x\\,y") == "x,y"
        )

    def test_a_value_the_importer_wrote_is_shown_as_the_text(self):
        from jen.services import win_dhcp_import as w

        entries, _t, _w = w._options_to_kea({12: "a,b"}, "ctx")
        (row,) = O.options_at({"option-data": entries}, "global", None)
        assert row["data"] == "a,b" and "bare_comma" not in row


class TestTheReadersShowTheText:
    def test_explain_shows_the_text_kea_sends(self):
        from jen.services import dhcp_explain as ex

        rows = ex._merge_options(
            [
                ("global", [{"code": 12, "name": "host-name", "csv-format": True, "data": "a\\,b"}]),
                (
                    "subnet",
                    [
                        {"code": 66, "name": "tftp-server-name", "data": "h\\\\x"},
                        {"code": 6, "name": "domain-name-servers", "data": "10.0.0.1,10.0.0.2"},
                    ],
                ),
            ]
        )
        assert {r["code"]: r["data"] for r in rows} == {12: "a,b", 66: "h\\x", 6: "10.0.0.1,10.0.0.2"}

    def test_explain_shows_a_text_held_as_hex_as_the_text_and_leaves_a_database_row_alone(self):
        # (Q283, E6) it was "leaves a hex entry alone": a text option held as `csv-format` false hex is how a hosts database holds a text with a comma
        from jen.services import dhcp_explain as ex

        rows = ex._merge_options(
            [
                (
                    "reservation",
                    [
                        {"code": 12, "data": "612c62", "csv-format": False},
                        {"code": 66, "data": "abc"},
                        {"code": 224, "data": "612c62", "csv-format": False},
                    ],
                )
            ]
        )
        assert {r["code"]: r["data"] for r in rows} == {12: "a,b", 66: "abc", 224: "612c62"}

    def test_a_held_ipv6_reservation_shows_the_text(self):
        from jen.routes import reservations as r

        out = r._held6(
            {
                "option-data": [
                    {"code": 59, "name": "bootfile-url", "space": "dhcp6", "csv-format": True, "data": "http://x/a\\,b"}
                ]
            }
        )
        assert "bootfile-url=http://x/a,b" in out and "\\," not in out

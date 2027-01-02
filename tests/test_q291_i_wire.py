"""
tests/test_q291_i_wire.py
──────────────────────────
(Q291, lane I, rows RN and RQ: D-I4 and D-I7) A value is compared as Kea holds it, and no pair that runs one configuration is refused over how
its file is typed.

Until 7.4.3 the check compared an option's `data` as it is written. One value typed as text on one server and as hex on the next
(`csv-format` false), a hex value with colons beside one without, a class test with other blanks, the relay typed into every subnet of a
shared network beside the relay at the network, `ddns-use-conflict-resolution` beside `ddns-conflict-resolution-mode`: each is one
configuration to Kea and was refused. The form the check compares in is canonical (`import_compare._as_kea_reads`, `_wire`, `_expression`,
`_class_lifetimes`), never a daemon's answer: `config-get` keeps a test's blanks and a hex value as they were typed, and a File server's daemon
is not always proven to run its file.

Every SAME row below was served to a relayed client by real kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 and was the same bytes
(`pass/q291/I/cells/names2.py`: every standard option of both families as text and as hex; `cells5.py`: the shapes). Every row has its control:
the nearest value that IS another one, refused.
"""

import copy

import pytest

from jen.services import import_compare as ic
from tests.test_q290_i_compare import _import, _said, _server

VOIP = {"name": "voip", "test": "option[60].text == 'phone'"}


def _glob(entry, service="dhcp4"):
    return _server({"option-data": [entry]}, service=service)


def _text(name, data):
    return {"name": name, "data": data}


def _hex(code, data):
    return {"code": code, "csv-format": False, "data": data}


# (service, the value as text, the same bytes as hex): what Kea sent for each on the wire
SAME = [
    ("dhcp4", _text("tftp-server-name", "abc"), _hex(66, "616263")),
    ("dhcp4", _text("domain-name-servers", "9.9.9.9, 8.8.8.8"), _hex(6, "0909090908080808")),
    ("dhcp4", _text("ip-forwarding", "true"), _hex(19, "01")),
    ("dhcp4", _text("default-ip-ttl", "64"), _hex(23, "40")),
    ("dhcp4", _text("interface-mtu", "1500"), _hex(26, "05DC")),
    ("dhcp4", _text("time-offset", "-3600"), _hex(2, "FFFFF1F0")),
    (
        "dhcp4",
        _text("domain-search", "example.org, a.example"),
        _hex(119, "076578616D706C65036F7267000161076578616D706C6500"),
    ),
    ("dhcp4", _text("classless-static-route", "10.0.0.0/8 - 10.1.1.1"), _hex(121, "080A0A010101")),
    (
        "dhcp4",
        _text("v4-captive-portal", "https://portal.example/"),
        _hex(114, "68747470733A2F2F706F7274616C2E6578616D706C652F"),
    ),
    ("dhcp6", _text("dns-servers", "2001:db8::1"), _hex(23, "20010DB8000000000000000000000001")),
    ("dhcp6", _text("bootfile-url", "tftp://a/b"), _hex(59, "746674703A2F2F612F62")),
    ("dhcp6", _text("sip-server-dns", "sip.example."), _hex(21, "03736970076578616D706C6500")),
    ("dhcp6", _text("preference", "7"), _hex(7, "07")),
    # a tuple is its length and its text: two octets of length in DHCPv6 and in DHCPv4's v4-sztp-redirect, one in the rest of DHCPv4
    ("dhcp4", _text("v4-sztp-redirect", "abc"), _hex(143, "0003616263")),
    ("dhcp6", _text("bootfile-param", "abc, de"), _hex(60, "000361626300026465")),
]


class TestOneValueAsTextAndAsHex:
    """RN, D-I4: the wire is the judge."""

    @pytest.mark.parametrize("service,text,hexed", SAME)
    def test_RN_the_same_bytes_as_text_and_as_hex_are_one_value(self, service, text, hexed):
        """Control: `test_RN_control_other_bytes_are_refused`."""
        assert _import(_glob(text, service), _glob(hexed, service), service=service) == []
        assert _import(_glob(hexed, service), _glob(text, service), service=service) == []

    @pytest.mark.parametrize("service,text,hexed", SAME)
    def test_RN_control_other_bytes_are_refused(self, service, text, hexed):
        """The same hex with its last octet changed is another value, at every one of them."""
        last = "00" if hexed["data"][-2:] != "00" else "01"
        other = dict(hexed, data=hexed["data"][:-2] + last)
        assert _import(_glob(text, service), _glob(other, service), service=service)

    @pytest.mark.parametrize("where", ["glob", "net", "sub"])
    def test_RN_at_every_level(self, where):
        ours = _server(**{where: {"option-data": [_text("tftp-server-name", "abc")]}})
        theirs = _server(**{where: {"option-data": [_hex(66, "616263")]}})
        assert _import(ours, theirs) == []
        theirs = _server(**{where: {"option-data": [_hex(66, "616264")]}})
        assert _import(ours, theirs)

    def test_RN_in_a_class_a_pool_and_a_reservation(self):
        pool = {"pool": "10.2.0.10-10.2.0.20"}
        host = {"hw-address": "02:00:00:00:00:01", "ip-address": "10.2.0.5"}
        for held in (
            lambda entry: _server(classes=[dict(VOIP, **{"option-data": [entry]})]),
            lambda entry: _server(sub={"pools": [dict(pool, **{"option-data": [entry]})]}),
            lambda entry: _server(sub={"reservations": [dict(host, **{"option-data": [entry]})]}),
        ):
            text = held(_text("tftp-server-name", "abc"))
            assert _import(text, held(_hex(66, "616263")), classes=[VOIP]) == []
            assert _import(text, held(_hex(66, "616264")), classes=[VOIP])

    @pytest.mark.parametrize("spelled", ["616263", "0x616263", "61:62:63", "61 62 63", "'abc'", "6a6b6c"])
    def test_RN_the_ways_kea_reads_hex(self, spelled):
        """`0x` in front, colons or blanks between the octets, text in single quotes, either case: one value each."""
        plain = "6A6B6C" if spelled == "6a6b6c" else "616263"
        assert _import(_glob(_hex(66, spelled)), _glob(_hex(66, plain))) == []
        assert _import(_glob(_hex(66, spelled)), _glob(_hex(66, plain[:-2] + "7A")))

    def test_RN_an_option_nobody_defines_is_hex_only_where_it_says_so(self):
        """Reader A2, F2. Real kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 refuse an entry with no `csv-format` of an option they have no
        definition of, so a configuration that holds one is read by a definition Kea has and Jen lacks (a Kea newer than the table), and nothing
        says its value is hex: two spellings of it are two values. Control: the same text is one, and two entries that SAY `csv-format` false are
        compared by their bytes."""
        assert ic._wire({"code": 222, "data": "abcd"}, "v4") is None
        assert ic._wire({"code": 222, "csv-format": False, "data": "ab:cd"}, "v4") == "ABCD"
        for one, two in (("abcd", "ABCD"), ("abcd", "ab:cd"), ("64", "0x64")):
            assert _import(_glob({"code": 222, "data": one}), _glob({"code": 222, "data": two})), (one, two)
            assert _import(_glob({"code": 222, "data": one}), _glob({"code": 222, "data": one})) == []
        assert _import(_glob({"code": 222, "data": "0a0b"}), _glob({"code": 222, "csv-format": False, "data": "0a0b"}))
        assert _import(_glob(_hex(222, "0a:0b")), _glob(_hex(222, "0A0B"))) == []

    @pytest.mark.parametrize("other", ["ABCD", "ab:cd", "0xabcd"])
    def test_RN_iscs_own_vendor_option_is_a_text(self, other):
        """Reader A2, F2: `vendor-2495` 60000 is `4o6-interface`, a text, to kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 (each name of the space was given
        alone to the real daemons: `tests/vectors/q291_standard_options.json`). Two texts were taken as one value in hex. Control: by its name and
        by its code it is one option."""
        entry = {"space": "vendor-2495", "code": 60000, "data": "abcd"}
        assert _import(_glob(entry, "dhcp6"), _glob(dict(entry, data=other), "dhcp6"), service="dhcp6")
        named = {"space": "vendor-2495", "name": "4o6-interface", "data": "abcd"}
        assert _import(_glob(entry, "dhcp6"), _glob(named, "dhcp6"), service="dhcp6") == []

    # (type, spelling, the bytes): each read from the wire of real kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 (`pass/q291/I/cells/r2facts3.py`)
    SPELLED = [
        ("uint8", "+64", "40"),
        ("uint8", "0x40", "40"),
        ("uint8", "0X40", "40"),
        ("uint8", "064", "40"),
        ("uint8", "ff", "FF"),
        ("uint16", "1e1", "01E1"),
        ("uint16", "0100", "0064"),
        ("int8", "-0x40", "C0"),
        ("int16", "-129", "FF7F"),
        ("uint32", "0xffffffff", "FFFFFFFF"),
        ("binary", "A BCD", "ABCD"),
        ("binary", "AB\tCD\nEF", "ABCDEF"),
        ("boolean", "TRUE", "01"),
        ("boolean", "1", "01"),
        ("boolean", "False", "00"),
        ("boolean", "0", "00"),
        ("ipv6-prefix", "2001:DB8::/33", "2120010DB800"),
        ("psid", "3/4", "043000"),
        ("psid", "3/5", "051800"),
    ]
    # refused by all six daemons, so no bytes
    REFUSED = [
        ("uint8", "256"),
        ("uint8", "0x1ff"),
        ("uint8", "-1"),
        ("uint8", "-0x40"),
        ("int8", "0x80"),
        ("uint16", "0x"),
        ("uint16", "0xg"),
        ("uint16", "0x-1"),
        ("uint16", "6_4"),
        ("uint16", "4 0"),
        ("uint16", "64.0"),
        ("uint16", "++5"),
        ("binary", "ABC"),
        ("binary", "AB:CD"),
        ("binary", "0xABCD"),
        ("psid", "16/4"),
    ]

    @staticmethod
    def _defined(kind, entry):
        return _server({"option-def": [{"name": "zed", "code": 230, "type": kind}], "option-data": [entry]})

    @pytest.mark.parametrize("kind,typed,sent", SPELLED, ids=[f"{k}-{t!r}" for k, t, _s in SPELLED])
    def test_RN_a_value_in_every_spelling_kea_reads(self, kind, typed, sent):
        """Reader A2, F7 and F8. Control: the same with its last octet changed is another value."""
        ours = self._defined(kind, _text("zed", typed))
        assert _import(ours, self._defined(kind, _hex(230, sent))) == []
        other = sent[:-2] + ("00" if sent[-2:] != "00" else "01")
        assert _import(ours, self._defined(kind, _hex(230, other)))

    @pytest.mark.parametrize("kind,typed", REFUSED, ids=[f"{k}-{t!r}" for k, t in REFUSED])
    def test_RN_a_value_kea_refuses_has_no_bytes(self, kind, typed):
        """Reader A2, F7 and F8: what no daemon loads is compared as it is written."""
        assert ic._field(typed, kind) is None

    def test_RN_registered_the_spellings_that_are_compared_as_written(self):
        """REGISTERED, in the troubleshooting guide by name: Kea reads each of these, Jen does not, and two spellings are refused with both ways
        out. Never the other way round: none of them is ever read as another value."""
        for kind, typed in (
            ("boolean", "01"),
            ("boolean", "+1"),
            ("psid", "+3/4"),
            ("psid", "3 / 4"),
            ("ipv6-prefix", "2001:db8:: / 32"),
            ("ipv6-prefix", "2001:db8::/+32"),
        ):
            assert ic._field(typed, kind) is None, (kind, typed)

    @pytest.mark.parametrize(
        "spelled,sent",
        [("ABC", "0ABC"), ("0xABC", "0ABC"), ("a:b", "0A0B"), ("' ab '", "6162"), ("'ab' ", "6162"), ("AB CD", "ABCD")],
    )
    def test_RN_hex_that_is_short_of_a_digit_or_quoted_with_blanks(self, spelled, sent):
        """Reader A2, F8: what kea-dhcp4 3.0.5, 3.2.1 and 3.3.4 sent for each (`pass/q291/A2/kt/w1.py`)."""
        assert ic._from_hex(spelled) == bytes.fromhex(sent)
        assert _import(_glob(_hex(230, spelled)), _glob(_hex(230, sent))) == []

    @pytest.mark.parametrize("spelled", ["abc:de", "AB:CD:", "ab:cd ", "''", "0XABCD"])
    def test_RN_hex_kea_refuses(self, spelled):
        """Reader A2, F8: three digits in one octet, a separator with nothing after it, empty quotes: no daemon loads them."""
        assert not ic._from_hex(spelled)

    def test_RN_an_array_record_repeats_its_last_field(self):
        """Reader A2, F8: the values past a record's fields are of the type of its LAST field."""
        assert ic._encode("1, 10.0.0.1, 10.0.0.2", "record", True, ("uint8", "ipv4-address")) == bytes.fromhex(
            "010A0000010A000002"
        )

    def test_RN_a_text_option_ends_at_its_first_comma(self):
        """Asked of the real daemons: `tftp-server-name` with `5,abc` is sent as `5` (a comma parts the fields, and a text option has one). A
        backslash keeps the comma."""
        assert _import(_glob(_text("tftp-server-name", "5,abc")), _glob(_text("tftp-server-name", "5"))) == []
        assert _import(_glob(_text("tftp-server-name", "5\\,abc")), _glob(_hex(66, "352C616263"))) == []
        assert _import(_glob(_text("tftp-server-name", "5\\,abc")), _glob(_text("tftp-server-name", "5")))

    def test_RN_the_zero_octets_kea_takes_off_a_text_option(self):
        assert _import(_glob(_hex(66, "61626300")), _glob(_text("tftp-server-name", "abc"))) == []

    def test_RN_a_definition_of_the_configuration_says_the_type(self):
        """The servers' own definition of 230 as a uint16: `1500` is `05DC`. With the definition a string, it is the text."""
        number = {"option-def": [{"name": "zed", "code": 230, "type": "uint16"}]}
        ours = _server(dict(number, **{"option-data": [_text("zed", "1500")]}))
        theirs = _server(dict(number, **{"option-data": [_hex(230, "05DC")]}))
        assert _import(ours, theirs) == []
        string = {"option-def": [{"name": "zed", "code": 230, "type": "string"}]}
        ours = _server(dict(string, **{"option-data": [_text("zed", "1500")]}))
        theirs = _server(dict(string, **{"option-data": [_hex(230, "05DC")]}))
        assert _import(ours, theirs)

    def test_RN_a_record_and_an_array(self):
        record = {"option-def": [{"name": "zed", "code": 230, "type": "record", "record-types": "uint8, string"}]}
        ours = _server(dict(record, **{"option-data": [_text("zed", "5, abc")]}))
        assert _import(ours, _server(dict(record, **{"option-data": [_hex(230, "05616263")]}))) == []
        assert _import(ours, _server(dict(record, **{"option-data": [_hex(230, "06616263")]})))
        array = {"option-def": [{"name": "zed", "code": 230, "type": "uint16", "array": True}]}
        ours = _server(dict(array, **{"option-data": [_text("zed", "1, 2,3")]}))
        assert _import(ours, _server(dict(array, **{"option-data": [_hex(230, "000100020003")]}))) == []

    def test_RN_a_record_takes_its_own_fields_and_no_more(self):
        """Kea's `OptionDefinition::optionFactory`: a record that is no array writes one value for each of its fields and passes over what
        follows; a record with fewer values than fields is refused, so it has no bytes here and is compared as it is written."""
        assert ic._encode("5, a, b", "record", False, ("uint8", "string")) == b"\x05a"
        assert ic._encode("5", "record", False, ("uint8", "string")) is None
        record = {"option-def": [{"name": "zed", "code": 230, "type": "record", "record-types": "uint8, string"}]}
        ours = _server(dict(record, **{"option-data": [_text("zed", "5, a, b")]}))
        assert _import(ours, _server(dict(record, **{"option-data": [_hex(230, "0561")]}))) == []
        assert _import(ours, _server(dict(record, **{"option-data": [_hex(230, "056162")]})))
        assert (
            ic._wire(_text("slp-directory-agent", "true"), "v4") is None
        )  # a boolean and then addresses: one value is too few

    @pytest.mark.parametrize("family,name", [("v4", "vendor-encapsulated-options"), ("v6", "rapid-commit")])
    def test_RN_an_option_of_type_empty_takes_no_text(self, family, name):
        """Asked of real kea-dhcp4 and kea-dhcp6 3.0.5 and 3.3.4 (`pass/q291/I/cells/emptyopt.py`): an option whose type is `empty` is taken
        with no data and refused with a text ("option data does not match option definition"). A text there has no bytes Jen can say."""
        assert ic._wire({"name": name}, family) == ""
        assert ic._wire({"name": name, "data": "x"}, family) is None

    def test_RN_the_wire_function_itself(self):
        """The bytes, where a mistake in one would be two wrongs that agree in the cases above."""
        assert ic._wire(_text("tftp-server-name", "abc"), "v4") == "616263"
        assert ic._wire(_hex(66, "61:62:63"), "v4") == "616263"
        assert ic._wire(_text("interface-mtu", "1500"), "v4") == "05DC"
        assert ic._wire(_text("time-offset", "-3600"), "v4") == "FFFFF1F0"
        assert ic._wire(_text("domain-search", "example.org"), "v4") == "076578616D706C65036F726700"
        assert ic._wire(_text("classless-static-route", "0.0.0.0/0 - 10.0.0.1"), "v4") == "000A000001"
        assert ic._wire(_text("dns-servers", "2001:db8::1"), "v6") == "20010DB8000000000000000000000001"
        assert ic._wire({"name": "tftp-server-name"}, "v4") == ""

    @pytest.mark.parametrize(
        "entry",
        [
            _text("interface-mtu", "70000"),  # more than its two octets hold
            _text("interface-mtu", "big"),
            _text("ip-forwarding", "maybe"),
            _text("domain-name-servers", "10.0.0"),
            _hex(66, "6g"),
            _hex(66, "0X616263"),  # Kea takes `0x`, not `0X`
            {"name": "tftp-server-name", "data": 5},
        ],
    )
    def test_RN_what_kea_would_refuse_has_no_bytes(self, entry):
        """Fail closed: where Jen cannot say the bytes it says None, and the two entries are compared as they are written."""
        assert ic._wire(entry, "v4") is None
        assert _import(_glob(entry), _glob(copy.deepcopy(entry))) == []

    def test_RN_registered_an_option_of_a_type_only_kea_reads_is_compared_as_written(self):
        """REGISTERED (the one over-refusal left): `v4-dnr` (162) and `v6-dnr` (144) are of a type Kea reads with a parser of its own, and Jen has
        no encoder for it. The same text on both servers is taken; text beside its hex is refused, with both ways out in the sentence."""
        text = _text("v4-dnr", "1, dot1.example.org., 10.0.2.3, alpn=dot")
        assert ic._wire(text, "v4") is None
        assert _import(_glob(text), _glob(copy.deepcopy(text))) == []
        assert _import(_glob(text), _glob(_hex(162, "0100")))


class TestOneClassTypedTwoWays:
    """RQ, D-I7: a class's test, its lifetimes and its older keys."""

    @pytest.mark.parametrize(
        "typed",
        [
            "substring(option[60].hex,0,9)=='PXEClient'",
            "substring( option[60].hex , 0 , 9 ) == 'PXEClient'",
            "  substring(option[60].hex, 0, 9) == 'PXEClient'  ",
            "substring(option[60].hex,\n0, 9) ==\t'PXEClient'",
        ],
    )
    def test_RQ_a_test_with_other_blanks_is_one_test(self, typed):
        """Kea's parser passes over blanks between two tokens. Control: `test_RQ_control_blanks_inside_a_text_are_the_text`."""
        ours = _server(classes=[dict(VOIP, test="substring(option[60].hex, 0, 9) == 'PXEClient'")])
        assert _import(ours, _server(classes=[dict(VOIP, test=typed)]), classes=[VOIP]) == []

    def test_RQ_control_blanks_inside_a_text_are_the_text(self):
        ours = _server(classes=[dict(VOIP, test="option[60].text == 'a b'")])
        theirs = _server(classes=[dict(VOIP, test="option[60].text == 'ab'")])
        said = _said(_import(ours, theirs, classes=[VOIP]))
        assert "the class 'voip' (test: kea-a: option[60].text == 'a b'; kea-b: option[60].text == 'ab')" in said, said
        # beside a comma too, where no blank would be put back between two words
        ours = _server(classes=[dict(VOIP, test="option[60].text == 'a, b'")])
        theirs = _server(classes=[dict(VOIP, test="option[60].text == 'a,b'")])
        assert _import(ours, theirs, classes=[VOIP])
        assert ic._expression("x == ' a'") != ic._expression("x == 'a'")

    @pytest.mark.parametrize("typed", ["0xAB0C", "0Xab0c", "0XAB0C"])
    def test_RQ_a_hex_literal_in_capitals_is_one_test(self, typed):
        """Reader A2, F5: the same client matched each on real kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 (`pass/q291/I/cells/r2facts.py`).
        Control: another literal, and the same letters between quotes, where they are text."""
        ours = _server(classes=[dict(VOIP, test="option[60].hex == 0xab0c")])
        assert _import(ours, _server(classes=[dict(VOIP, test=f"option[60].hex == {typed}")]), classes=[VOIP]) == []
        assert _import(ours, _server(classes=[dict(VOIP, test="option[60].hex == 0xAB0D")]), classes=[VOIP])
        assert ic._expression("option[60].text == '0xAB'") != ic._expression("option[60].text == '0xab'")
        assert ic._expression("a == '0xAB' and b == 0xAB") == "a=='0xAB'and b==0xab"
        assert ic._expression("member('x') and option[MY0xAB].exists") == "member('x')and option[MY0xAB].exists"

    def test_RQ_a_template_class_with_other_blanks(self):
        """Reader A2, F8: `template-test` is read as `test` is."""
        ours = {"name": "each", "template-test": "substring(option[60].hex, 0, 3)"}
        other = dict(ours, **{"template-test": "substring(option[60].hex,0,3)"})
        assert _import(_server(classes=[ours]), _server(classes=[other]), classes=[ours]) == []
        other = dict(ours, **{"template-test": "substring(option[60].hex,0,4)"})
        assert _import(_server(classes=[ours]), _server(classes=[other]), classes=[ours])

    def test_RQ_a_class_preferred_lifetime_as_kea_holds_it(self):
        """Reader A2, F8: kea-dhcp6's preferred lifetime has its bounds as the valid one does."""
        hand = dict(VOIP, **{"preferred-lifetime": 500})
        held = dict(hand, **{"min-preferred-lifetime": 500, "max-preferred-lifetime": 500})
        pair = [_server(classes=[one], service="dhcp6") for one in (hand, held)]
        assert _import(*pair, classes=[VOIP], service="dhcp6") == []
        held["max-preferred-lifetime"] = 501
        assert _import(pair[0], _server(classes=[held], service="dhcp6"), classes=[VOIP], service="dhcp6")

    def test_RQ_the_older_class_key_on_kea_3_2(self):
        """Reader A2, F8: kea 3.2 reads the older names as 3.0 does; 3.3 refuses them."""
        old = _server(classes=[dict(VOIP, **{"only-if-required": True})])
        new = _server(classes=[dict(VOIP, **{"only-in-additional-list": True})])
        assert _import(old, new, classes=[VOIP], versions=["3.2.1", "3.2.1"]) == []
        assert _import(old, new, classes=[VOIP], versions=["3.3.4", "3.3.4"])

    def test_RQ_control_blanks_between_two_words_part_them(self):
        """`not member('a')` is not `notmember('a')`, and `a and b` is not `aandb`: a blank between two words is kept."""
        assert (
            ic._expression("not  member('a')") == ic._expression("not member('a')") != ic._expression("notmember('a')")
        )
        ours = _server(classes=[dict(VOIP, test="member('a') and member('b')")])
        theirs = _server(classes=[dict(VOIP, test="member('a') or member('b')")])
        assert _import(ours, theirs, classes=[VOIP])

    def test_RQ_the_sentence_shows_a_test_as_it_is_written(self):
        ours = _server(classes=[dict(VOIP, test="option[60].text  ==  'a'")])
        theirs = _server(classes=[dict(VOIP, test="option[60].text == 'b'")])
        said = _said(_import(ours, theirs, classes=[VOIP]))
        assert "kea-a: option[60].text  ==  'a'; kea-b: option[60].text == 'b'" in said, said

    def test_RQ_a_class_as_keas_guide_writes_it_beside_keas_own_writing(self):
        """A hand-typed class beside the same class as `config-get` answers it, with the built-in classes in its test."""
        hand = {"name": "guests", "test": "not member('KNOWN')", "valid-lifetime": 600}
        kea = dict(
            hand,
            **{
                "boot-file-name": "",
                "next-server": "0.0.0.0",
                "server-hostname": "",
                "option-data": [],
                "option-def": [],
                "only-in-additional-list": False,
                "min-valid-lifetime": 600,
                "max-valid-lifetime": 600,
            },
        )
        assert _import(_server(classes=[hand]), _server(classes=[kea]), classes=[hand]) == []

    @pytest.mark.parametrize(
        "typed,held",
        [
            ({"valid-lifetime": 900}, {"valid-lifetime": 900, "min-valid-lifetime": 900, "max-valid-lifetime": 900}),
            (
                {"max-valid-lifetime": 900},
                {"valid-lifetime": 900, "min-valid-lifetime": 900, "max-valid-lifetime": 900},
            ),
            ({"min-valid-lifetime": 900}, {"valid-lifetime": 900}),
            (
                {"valid-lifetime": 900, "max-valid-lifetime": 2000},
                {"valid-lifetime": 900, "min-valid-lifetime": 900, "max-valid-lifetime": 2000},
            ),
        ],
    )
    def test_RQ_a_class_lifetime_as_kea_holds_it(self, typed, held):
        """Asked of kea-dhcp4 3.0.5 and 3.2.1 and kea-dhcp6 3.3.4 (`pass/q291/I/cells/classlife.py`): a bound that is not written is the
        lifetime, and a bound alone is the lifetime. Control: `test_RQ_control_another_bound_is_refused`."""
        ours, theirs = _server(classes=[dict(VOIP, **typed)]), _server(classes=[dict(VOIP, **held)])
        assert _import(ours, theirs, classes=[VOIP]) == []
        assert _import(theirs, ours, classes=[VOIP]) == []

    def test_RQ_control_another_bound_is_refused(self):
        ours = _server(classes=[dict(VOIP, **{"valid-lifetime": 900})])
        theirs = _server(classes=[dict(VOIP, **{"valid-lifetime": 900, "max-valid-lifetime": 2000})])
        said = _said(_import(ours, theirs, classes=[VOIP]))
        assert "the class 'voip' (max-valid-lifetime: kea-a: 900; kea-b: 2000)" in said, said

    def test_RQ_the_older_name_of_a_class_key(self):
        """`only-if-required` is `only-in-additional-list` to kea 3.0 and 3.2 (3.3 refuses the old name, so there it is another key)."""
        old = _server(classes=[dict(VOIP, **{"only-if-required": True})])
        new = _server(classes=[dict(VOIP, **{"only-in-additional-list": True})])
        assert _import(old, new, classes=[VOIP]) == []
        assert _import(old, _server(classes=[VOIP]), classes=[VOIP])
        assert (
            _import(
                _server(classes=[dict(VOIP, **{"only-in-additional-list": False})]),
                _server(classes=[VOIP]),
                classes=[VOIP],
            )
            == []
        )

    OWN_DEF = {"name": "phone-id", "code": 224, "space": "dhcp4", "type": "uint16"}

    def _own(self, entry):
        return _server(classes=[dict(VOIP, **{"option-def": [self.OWN_DEF], "option-data": [entry]})])

    def test_RL_a_name_only_the_classes_own_definition_knows(self):
        """RL, D-I2: a client class may carry its own `option-def` (Kea takes one for option 43 and for the private codes). An option of the
        class written by that definition's name on one server and by its code on the next is one option, and its value as text and as hex is one
        value: the class's own definitions are read before the section's. Control: another value is named."""
        by_name = self._own({"name": "phone-id", "data": "1500"})
        assert _import(by_name, self._own({"code": 224, "data": "1500"}), classes=[VOIP]) == []
        assert _import(by_name, self._own({"code": 224, "csv-format": False, "data": "05DC"}), classes=[VOIP]) == []
        said = _said(_import(by_name, self._own({"code": 224, "data": "1501"}), classes=[VOIP]))
        assert "the class 'voip' (option 224, data: kea-a: 1500; kea-b: 1501)" in said, said


RELAY = {"relay": {"ip-addresses": ["10.0.0.254"]}}


class TestOneNetworkTypedTwoWays:
    """RQ, D-I7: the relay of a shared network, the older DDNS key and a reservation's identifier."""

    def test_RQ_the_relay_at_the_network_beside_the_relay_in_every_subnet(self):
        """Kea gives a subnet its shared network's relay. Control: `test_RQ_control_another_relay_is_refused`."""
        assert _import(_server(net=RELAY), _server(net=RELAY, sub=RELAY)) == []

    def test_RQ_registered_a_setting_at_the_network_on_one_server_and_only_in_its_subnets_on_the_next(self):
        """REGISTERED, as 7.4.3 and before: the shared network itself is compared by its values in force, so a relay that one server writes at
        the network and the next writes only in the network's subnets is named, though today's subnets run the same. The network would hand a
        subnet added later another relay. The way out is to write it at one level."""
        said = _said(_import(_server(net=RELAY), _server(sub=RELAY)))
        assert (
            "the shared network 'campus' (relay: kea-a: 10.0.0.254, from the shared network; kea-b: not set)" in said
        ), said

    def test_RQ_registered_two_relays_in_another_order_are_named(self):
        """REGISTERED, as every release: the addresses of a relay are compared in the order they are written."""
        one, two = (
            {"relay": {"ip-addresses": list(pair)}} for pair in (("10.0.0.1", "10.0.0.2"), ("10.0.0.2", "10.0.0.1"))
        )
        assert _import(_server(net=one), _server(net=two)) and _import(_server(net=one), _server(net=dict(one))) == []

    def test_RQ_an_empty_relay_is_no_relay(self):
        """What `config-get` writes into every subnet and network that has none."""
        empty = {"relay": {"ip-addresses": []}}
        assert _import(_server(net=empty, sub=empty), _server()) == []
        assert _import(_server(net=RELAY, sub=empty), _server(net=RELAY)) == []

    def test_RQ_the_global_level_has_no_relay(self):
        """Kea has no `relay` at the global level (a document with one is refused by Kea), so nothing there is ever a subnet's relay: a
        subnet's relay comes from the subnet or from its shared network."""
        relay = {"relay": {"ip-addresses": ["10.0.0.254"]}}
        assert ic._nearest([("subnet", {}), ("network", {}), ("global", relay)], "relay") is None
        assert ic._nearest([("subnet", {}), ("network", relay), ("global", {})], "relay") == (["10.0.0.254"], "network")

    def test_RQ_control_another_relay_is_refused(self):
        theirs = _server(net={"relay": {"ip-addresses": ["10.0.0.253"]}})
        said = _said(_import(_server(net=RELAY), theirs))
        assert (
            "relay: kea-a: 10.0.0.254, from the shared network; kea-b: 10.0.0.253, from the shared network" in said
        ), said
        said = _said(_import(_server(net=RELAY), _server()))
        assert "relay: kea-a: 10.0.0.254, from the shared network; kea-b: not set" in said, said

    @pytest.mark.parametrize("where", ["glob", "net", "sub"])
    def test_RQ_the_older_ddns_key_is_the_new_one(self, where):
        """Asked of the real daemons' FILE parsers (`pass/q291/I/cells/oldkey.py`, six daemons): `ddns-use-conflict-resolution` false is
        `ddns-conflict-resolution-mode` `no-check-with-dhcid`, and true is `check-with-dhcid`, Kea's default."""
        old = _server(**{where: {"ddns-use-conflict-resolution": False}})
        new = _server(**{where: {"ddns-conflict-resolution-mode": "no-check-with-dhcid"}})
        assert _import(old, new) == []
        assert _import(_server(**{where: {"ddns-use-conflict-resolution": True}}), _server()) == []

    def test_RQ_control_the_older_ddns_key_against_keas_default(self):
        said = _said(_import(_server({"ddns-use-conflict-resolution": False}), _server()))
        assert (
            "ddns-conflict-resolution-mode: kea-a: no-check-with-dhcid, from the global level; kea-b: check-with-dhcid, Kea's default"
            in said
        ), said

    def test_RQ_both_ddns_keys_in_one_map_are_read_as_kea_reads_them(self):
        """Kea refuses a file with both keys in one map where the newer one is written last (`oldkey.py`). Where the OLDER one is written last it loads
        the file and the older one counts (`tests/vectors/kea_names.json`, "both"): so does the check."""
        both = _server({"ddns-conflict-resolution-mode": "check-with-dhcid", "ddns-use-conflict-resolution": False})
        assert _import(both, _server({"ddns-conflict-resolution-mode": "no-check-with-dhcid"})) == []
        assert _import(both, _server())

    @pytest.mark.parametrize(
        "typed,held",
        [
            ({"hw-address": "02:00:00:00:00:AB"}, {"hw-address": "02:00:00:00:00:ab"}),
            ({"duid": "00:01:00:01:AA:BB"}, {"duid": "00:01:00:01:aa:bb"}),
            ({"duid": "00010001AABB"}, {"duid": "00:01:00:01:aa:bb"}),
            ({"client-id": "01:02:00:00:00:00:ab"}, {"client-id": "0102000000 00AB".replace(" ", "")}),
            ({"circuit-id": "'port1'"}, {"circuit-id": "706F727431"}),
        ],
    )
    def test_RQ_a_reservations_identifier_as_kea_answers_it(self, typed, held):
        """A hand-typed file beside the same reservation as Kea writes it. Control: another client is another reservation."""
        ours = _server(sub={"reservations": [dict(typed, **{"ip-address": "10.2.0.5"})]})
        theirs = _server(sub={"reservations": [dict(held, **{"ip-address": "10.2.0.5"})]})
        assert _import(ours, theirs) == []
        key = next(iter(held))
        another = {key: "02:00:00:00:00:ac" if key == "hw-address" else "0A0B0C0D"}
        assert _import(ours, _server(sub={"reservations": [dict(another, **{"ip-address": "10.2.0.5"})]}))

    def test_RQ_an_address_list_with_other_blanks(self):
        ours = _glob(_text("domain-name-servers", "9.9.9.9,8.8.8.8"))
        theirs = _glob(_text("domain-name-servers", " 9.9.9.9 ,  8.8.8.8 "))
        assert _import(ours, theirs) == []
        assert _import(ours, _glob(_text("domain-name-servers", "8.8.8.8, 9.9.9.9")))


HOST6 = {"duid": "00:03:00:01:02:00:00:00:00:09"}
PD = {"prefix": "2001:db8:8::", "prefix-len": 48, "delegated-len": 56}


def _six(**sub):
    return _server(sub=sub, service="dhcp6")


class TestAnAddressTypedTwoWays:
    """Reader A2, F3 (D-I7): IPv6 text in capitals, or with its zeros written out, is the text kea-dhcp6 answers. Every pair was given to real
    kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 and the daemon's own `config-get` answered the second for the first (`pass/q291/I/cells/r2facts.py`,
    `r2facts2.py`, `r2facts3.py`). Each has its control, the nearest text that is another address."""

    PAIRS = [
        ({"subnet": "2001:DB8:2::/64"}, {"subnet": "2001:db8:2::/64"}, {"subnet": "2001:db8:2::/63"}),
        ({"subnet": "2001:0db8:2:0::/64"}, {"subnet": "2001:db8:2::/64"}, {"subnet": "2001:db8:2:1::/64"}),
        ({"subnet": " 2001:db8:2:: / 64"}, {"subnet": "2001:db8:2::/64"}, {"subnet": "2001:db8:2::1/64"}),
        ({"subnet": "2001:DB8:2::1/64"}, {"subnet": "2001:db8:2::1/64"}, {"subnet": "2001:db8:2::/64"}),
        (
            {"reservations": [dict(HOST6, **{"ip-addresses": ["2001:DB8:2::5"]})]},
            {"reservations": [dict(HOST6, **{"ip-addresses": ["2001:db8:2::5"]})]},
            {"reservations": [dict(HOST6, **{"ip-addresses": ["2001:db8:2::6"]})]},
        ),
        (
            {"reservations": [dict(HOST6, prefixes=["2001:DB8:9:0::/56"])]},
            {"reservations": [dict(HOST6, prefixes=["2001:db8:9::/56"])]},
            {"reservations": [dict(HOST6, prefixes=["2001:db8:9::/57"])]},
        ),
        (
            {"pd-pools": [dict(PD, prefix="2001:DB8:8:0::")]},
            {"pd-pools": [PD]},
            {"pd-pools": [dict(PD, prefix="2001:db8:9::")]},
        ),
        (
            {"pd-pools": [dict(PD, **{"excluded-prefix": "2001:DB8:8:0:101::", "excluded-prefix-len": 72})]},
            {"pd-pools": [dict(PD, **{"excluded-prefix": "2001:db8:8:0:100::", "excluded-prefix-len": 72})]},
            {"pd-pools": [dict(PD, **{"excluded-prefix": "2001:db8:8:0:200::", "excluded-prefix-len": 72})]},
        ),
        (
            {"relay": {"ip-addresses": ["2001:db8:ff::1", "2001:DB8:FF:0::2"]}},
            {"relay": {"ip-addresses": ["2001:db8:ff::1", "2001:db8:ff::2"]}},
            {"relay": {"ip-addresses": ["2001:db8:ff::1", "2001:db8:ff::3"]}},
        ),
    ]

    @pytest.mark.parametrize("typed,held,other", PAIRS, ids=[str(n) for n in range(len(PAIRS))])
    def test_RQ_the_text_kea_answers_is_the_text_that_was_typed(self, typed, held, other):
        assert _import(_six(**typed), _six(**held), service="dhcp6") == []
        assert _import(_six(**held), _six(**typed), service="dhcp6") == []
        assert _import(_six(**typed), _six(**other), service="dhcp6")

    def test_RQ_the_global_reservations_too(self):
        def held(address):
            return {"reservations-global": True, "reservations": [dict(HOST6, **{"ip-addresses": [address]})]}

        ours = _server(held("2001:DB8:2::5"), service="dhcp6")
        assert _import(ours, _server(held("2001:db8:2::5"), service="dhcp6"), service="dhcp6") == []
        assert _import(ours, _server(held("2001:db8:2::6"), service="dhcp6"), service="dhcp6")

    def test_RQ_kea_dhcp4s_subnet_for_4o6(self):
        ours = _server(sub={"4o6-subnet": "2001:DB8::/64"})
        assert _import(ours, _server(sub={"4o6-subnet": "2001:db8::/64"})) == []
        assert _import(ours, _server(sub={"4o6-subnet": "2001:db8::/65"}))

    def test_RQ_an_ipv4_octet_with_a_zero_in_front_is_no_address(self):
        """Kea refuses `10.1.0.05` and so does Python: such a text is compared as it is written, never read as octal or as decimal."""
        assert ic._address("10.1.0.05") == "10.1.0.05" and ic._prefix("10.01.0.0/24") == "10.01.0.0/24"
        assert (
            ic._address("port1") == "port1" and ic._address(None) is None and ic._prefix("2001:DB8::") == "2001:DB8::"
        )

    def test_RQ_the_sentence_shows_the_address_as_it_differs(self):
        said = _said(
            _import(
                _six(reservations=[dict(HOST6, **{"ip-addresses": ["2001:DB8:2::5"]})]),
                _six(reservations=[dict(HOST6, **{"ip-addresses": ["2001:db8:2::6"]})]),
                service="dhcp6",
            ),
            "dhcp6",
        )
        assert "2001:db8:2::6" in said and "::5" in said, said

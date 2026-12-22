"""
tests/test_q282_classes_pure.py
───────────────────────────────
Q282 (lane B): the pure half of the rows of the pass on Q281 that touch client classes and the switch macros. No database:
`py -m pytest --noconftest tests/test_q282_classes_pure.py`. The pages through the routes are `tests/test_q282_classes.py`.
"""

import copy
import pathlib

import pytest
from jinja2 import Environment, FileSystemLoader

from jen.services import kea_classes as C
from jen.services import kea_config_edit as E

ENV = Environment(loader=FileSystemLoader(str(pathlib.Path("templates"))), autoescape=True)


def _render(macro, path, **ctx):
    tpl = ENV.from_string(
        "{% from '_ip_version_control.html' import " + macro + " with context %}[{{ " + macro + "('" + path + "') }}]"
    )
    return tpl.render(**ctx)


def _links(html):
    """[(text, has aria-current="page")] of the two links."""
    import re

    return [(m.group(2), 'aria-current="page"' in m.group(1)) for m in re.finditer(r"<a([^>]*)>(IPv[46])</a>", html)]


class TestTheActiveLinkOfBothSwitchMacros:
    """EH: `aria-current="page"` on the half the page is showing, on neither of the other."""

    def test_family_switch_marks_ipv4_on_the_ipv4_page(self):
        assert _links(_render("ip_family_control", "/subnets/options", family="v4", ipv6_on=True)) == [
            ("IPv4", True),
            ("IPv6", False),
        ]

    def test_family_switch_marks_ipv6_on_the_ipv6_page(self):
        assert _links(_render("ip_family_control", "/ddns?tab=naming", family="v6", ipv6_enabled=True)) == [
            ("IPv4", False),
            ("IPv6", True),
        ]

    def test_family_switch_with_any_other_family_is_the_ipv4_page(self):
        assert _links(_render("ip_family_control", "/x", family="garbage", ipv6_on=True)) == [
            ("IPv4", True),
            ("IPv6", False),
        ]

    def test_family_switch_draws_nothing_and_marks_nothing_with_ipv6_off(self):
        assert _render("ip_family_control", "/x", family="v6", ipv6_enabled=False) == "[]"

    def test_version_switch_marks_ipv4_in_the_ipv4_view(self):
        ctx = {"ipv6_enabled": True, "subnet6_map": {1: {}}}
        assert _links(_render("ip_version_control", "/leases", view_mode="v4", **ctx)) == [
            ("IPv4", True),
            ("IPv6", False),
        ]

    def test_version_switch_marks_ipv6_in_the_ipv6_view(self):
        ctx = {"ipv6_enabled": True, "subnet6_map": {1: {}}}
        assert _links(_render("ip_version_control", "/leases", view_mode="v6", **ctx)) == [
            ("IPv4", False),
            ("IPv6", True),
        ]

    def test_exactly_one_link_is_current_in_every_state(self):
        for view in ("v4", "v6", "x"):
            html = _render("ip_version_control", "/p", view_mode=view, ipv6_enabled=True, subnet6_map={1: {}})
            assert html.count('aria-current="page"') == 1, html
        for fam in ("v4", "v6", "x"):
            html = _render("ip_family_control", "/p", family=fam, ipv6_on=True)
            assert html.count('aria-current="page"') == 1, html

    def test_the_markup_after_the_attribute_is_what_it_was(self):
        # the class and href of each link are what Q281's assertions read: href then class, nothing between
        html = _render("ip_family_control", "/ddns?tab=naming", family="v4", ipv6_enabled=True)
        assert 'href="/ddns?tab=naming" class="btn btn-sm btn-primary">IPv4<' in html


class TestTheOptionFifteenHintSource:
    def test_the_sentence_is_in_the_ipv6_branch_of_the_hint_and_not_the_ipv4_one(self):
        src = pathlib.Path("templates/dhcp_class_edit.html").read_text(encoding="utf-8")
        sentence = "Matches a client whose user class option is exactly this one entry."
        assert src.count(sentence) == 1
        v6_branch, _sep, v4_branch = src.partition('{% else %}<p class="form-hint u-8a77e5" id="user-class-note">')
        assert sentence in v6_branch and sentence not in v4_branch


# ── R4 = C5, R7: a class that anything names is not deleted ─────────────────

POOL6 = "2001:db8:5::100-2001:db8:5::1ff"
PD = {"prefix": "2001:db8:5000::", "prefix-len": 48, "delegated-len": 56}
OPT6 = {"name": "dns-servers", "code": 23, "space": "dhcp6", "csv-format": True, "data": "2001:db8::53"}
OPT4 = {"name": "routers", "code": 3, "space": "dhcp4", "csv-format": True, "data": "10.0.0.1"}


def _base6():
    return {
        "Dhcp6": {
            "client-classes": [
                {"name": "cpe", "test": "member('KNOWN')"},
                {"name": "voip", "test": "vendor-class[4491].exists"},
            ],
            "reservations": [{"duid": "00:01:02", "ip-addresses": ["2001:db8::1"]}],
            "subnet6": [
                {
                    "id": 5,
                    "subnet": "2001:db8:5::/64",
                    "pools": [{"pool": POOL6}],
                    "pd-pools": [dict(PD)],
                    "reservations": [{"duid": "00:03:04", "ip-addresses": ["2001:db8:5::7"]}],
                }
            ],
            "shared-networks": [{"name": "campus", "subnet6": [{"id": 6, "subnet": "2001:db8:6::/64"}]}],
        }
    }


def _base4():
    return {
        "Dhcp4": {
            "client-classes": [
                {"name": "cpe", "test": "member('KNOWN')"},
                {"name": "voip", "test": "option[60].hex == 'x'"},
            ],
            "reservations": [{"hw-address": "aa:bb:cc:00:00:01", "ip-address": "10.0.0.50"}],
            "subnet4": [
                {
                    "id": 10,
                    "subnet": "10.0.10.0/24",
                    "pools": [{"pool": "10.0.10.10 - 10.0.10.99"}],
                    "reservations": [{"hw-address": "aa:bb:cc:00:00:02", "ip-address": "10.0.10.20"}],
                }
            ],
            "shared-networks": [{"name": "guest", "subnet4": [{"id": 70, "subnet": "10.0.70.0/24"}]}],
        }
    }


def _opt(base, **extra):
    return {**base, "client-classes": ["cpe"], **extra}


# (id, mutate(section), the sentence's label). Part D of `pass/q282/s1/FACTS.md`: every place Kea's grammar takes a class name in.
V6_PLACES = [
    ("subnet-guard", lambda d: d["subnet6"][0].update({"client-classes": ["cpe"]}), "subnet 5"),
    ("subnet-additional", lambda d: d["subnet6"][0].update({"evaluate-additional-classes": ["cpe"]}), "subnet 5"),
    ("subnet-older-guard", lambda d: d["subnet6"][0].update({"client-class": "cpe"}), "subnet 5"),
    (
        "pool-older-additional",
        lambda d: d["subnet6"][0]["pools"][0].update({"require-client-classes": ["cpe"]}),
        f"pool {POOL6} of subnet 5",
    ),
    ("pool", lambda d: d["subnet6"][0]["pools"][0].update({"client-classes": ["cpe"]}), f"pool {POOL6} of subnet 5"),
    (
        "pd-pool",
        lambda d: d["subnet6"][0]["pd-pools"][0].update({"client-classes": ["cpe"]}),
        "prefix-delegation pool 2001:db8:5000::/48 (delegating /56) of subnet 5",
    ),
    ("shared-network", lambda d: d["shared-networks"][0].update({"client-classes": ["cpe"]}), "shared network campus"),
    (
        "subnet-in-network",
        lambda d: d["shared-networks"][0]["subnet6"][0].update({"evaluate-additional-classes": ["cpe"]}),
        "subnet 6",
    ),
    (
        "reservation-in-subnet",
        lambda d: d["subnet6"][0]["reservations"][0].update({"client-classes": ["cpe"]}),
        "reservation 00:03:04 of subnet 5",
    ),
    (
        "reservation-global",
        lambda d: d["reservations"][0].update({"client-classes": ["cpe"]}),
        "global reservation 00:01:02",
    ),
    ("option-global", lambda d: d.update({"option-data": [_opt(OPT6)]}), "an option of the global level (code 23)"),
    (
        "option-network",
        lambda d: d["shared-networks"][0].update({"option-data": [_opt(OPT6)]}),
        "an option of shared network campus (code 23)",
    ),
    (
        "option-subnet",
        lambda d: d["subnet6"][0].update({"option-data": [_opt(OPT6)]}),
        "an option of subnet 5 (code 23)",
    ),
    (
        "option-subnet-in-network",
        lambda d: d["shared-networks"][0]["subnet6"][0].update({"option-data": [_opt(OPT6)]}),
        "an option of subnet 6 (code 23)",
    ),
    (
        "option-pool",
        lambda d: d["subnet6"][0]["pools"][0].update({"option-data": [_opt(OPT6)]}),
        f"an option of pool {POOL6} of subnet 5 (code 23)",
    ),
    (
        "option-pd-pool",
        lambda d: d["subnet6"][0]["pd-pools"][0].update({"option-data": [_opt(OPT6)]}),
        "an option of prefix-delegation pool 2001:db8:5000::/48 (delegating /56) of subnet 5 (code 23)",
    ),
    (
        "option-class",
        lambda d: d["client-classes"][1].update({"option-data": [_opt(OPT6)]}),
        "an option of class voip (code 23)",
    ),
    (
        "option-reservation-in-subnet",
        lambda d: d["subnet6"][0]["reservations"][0].update({"option-data": [_opt(OPT6)]}),
        "an option of reservation 00:03:04 of subnet 5 (code 23)",
    ),
    (
        "option-reservation-global",
        lambda d: d["reservations"][0].update({"option-data": [_opt(OPT6)]}),
        "an option of global reservation 00:01:02 (code 23)",
    ),
    (
        "option-by-name-only",
        lambda d: d.update({"option-data": [_opt({"name": "dns-servers", "data": "2001:db8::1"})]}),
        "an option of the global level (code 23)",
    ),
    (
        "option-custom-code",
        lambda d: d.update({"option-data": [_opt({"code": 200, "data": "00"})]}),
        "an option of the global level (code 200)",
    ),
    ("member", lambda d: d["client-classes"][1].update({"test": "member('cpe')"}), "class voip (member)"),
    ("not-member", lambda d: d["client-classes"][1].update({"test": "not member('cpe')"}), "class voip (member)"),
    (
        "member-spaces-inside",
        lambda d: d["client-classes"][1].update({"test": "member( 'cpe' )"}),
        "class voip (member)",
    ),
    (
        "member-tab-newline-inside",
        lambda d: d["client-classes"][1].update({"test": "member(\t'cpe'\n)"}),
        "class voip (member)",
    ),
    (
        "member-space-before-paren",
        lambda d: d["client-classes"][1].update({"test": "member ('cpe')"}),
        "class voip (member)",
    ),
    ("member-double-quote", lambda d: d["client-classes"][1].update({"test": 'member("cpe")'}), "class voip (member)"),
    (
        "member-in-an-and",
        lambda d: d["client-classes"][1].update({"test": "(member('KNOWN')) and (member('cpe'))"}),
        "class voip (member)",
    ),
    (
        "template-test",
        lambda d: d["client-classes"][1].update({"template-test": "ifelse(member('cpe'),'a','b')"}),
        "the template test of class voip",
    ),
]

V4_PLACES = [
    ("subnet-guard", lambda d: d["subnet4"][0].update({"client-classes": ["cpe"]}), "subnet 10"),
    ("subnet-additional", lambda d: d["subnet4"][0].update({"evaluate-additional-classes": ["cpe"]}), "subnet 10"),
    ("subnet-older-guard", lambda d: d["subnet4"][0].update({"client-class": "cpe"}), "subnet 10"),
    (
        "pool",
        lambda d: d["subnet4"][0]["pools"][0].update({"client-classes": ["cpe"]}),
        "pool 10.0.10.10 - 10.0.10.99 of subnet 10",
    ),
    (
        "shared-network",
        lambda d: d["shared-networks"][0].update({"require-client-classes": ["cpe"]}),
        "shared network guest",
    ),
    (
        "subnet-in-network",
        lambda d: d["shared-networks"][0]["subnet4"][0].update({"client-classes": ["cpe"]}),
        "subnet 70",
    ),
    (
        "reservation-in-subnet",
        lambda d: d["subnet4"][0]["reservations"][0].update({"client-classes": ["cpe"]}),
        "reservation aa:bb:cc:00:00:02 of subnet 10",
    ),
    (
        "reservation-global",
        lambda d: d["reservations"][0].update({"client-classes": ["cpe"]}),
        "global reservation aa:bb:cc:00:00:01",
    ),
    ("option-global", lambda d: d.update({"option-data": [_opt(OPT4)]}), "an option of the global level (code 3)"),
    (
        "option-network",
        lambda d: d["shared-networks"][0].update({"option-data": [_opt(OPT4)]}),
        "an option of shared network guest (code 3)",
    ),
    (
        "option-subnet",
        lambda d: d["subnet4"][0].update({"option-data": [_opt(OPT4)]}),
        "an option of subnet 10 (code 3)",
    ),
    (
        "option-subnet-in-network",
        lambda d: d["shared-networks"][0]["subnet4"][0].update({"option-data": [_opt(OPT4)]}),
        "an option of subnet 70 (code 3)",
    ),
    (
        "option-pool",
        lambda d: d["subnet4"][0]["pools"][0].update({"option-data": [_opt(OPT4)]}),
        "an option of pool 10.0.10.10 - 10.0.10.99 of subnet 10 (code 3)",
    ),
    (
        "option-class",
        lambda d: d["client-classes"][1].update({"option-data": [_opt(OPT4)]}),
        "an option of class voip (code 3)",
    ),
    (
        "option-reservation-in-subnet",
        lambda d: d["subnet4"][0]["reservations"][0].update({"option-data": [_opt(OPT4)]}),
        "an option of reservation aa:bb:cc:00:00:02 of subnet 10 (code 3)",
    ),
    (
        "option-reservation-global",
        lambda d: d["reservations"][0].update({"option-data": [_opt(OPT4)]}),
        "an option of global reservation aa:bb:cc:00:00:01 (code 3)",
    ),
    ("member", lambda d: d["client-classes"][1].update({"test": "member('cpe')"}), "class voip (member)"),
    (
        "member-spaces-inside",
        lambda d: d["client-classes"][1].update({"test": "member( 'cpe' )"}),
        "class voip (member)",
    ),
    ("member-double-quote", lambda d: d["client-classes"][1].update({"test": 'member("cpe")'}), "class voip (member)"),
    (
        "template-test",
        lambda d: d["client-classes"][1].update({"template-test": "ifelse(member('cpe'),'a','b')"}),
        "the template test of class voip",
    ),
]


def _with(base, mutate, key):
    cfg = copy.deepcopy(base())
    mutate(cfg[key])
    return cfg


class TestEveryPlaceAClassNameIsWritten:
    @pytest.mark.parametrize("pid, mutate, label", V6_PLACES, ids=[p[0] for p in V6_PLACES])
    def test_ipv6_the_place_is_named_and_the_delete_is_refused(self, pid, mutate, label):
        cfg = _with(_base6, mutate, "Dhcp6")
        assert C.references(cfg["Dhcp6"], "cpe", "v6") == [label]
        out, code = E.delete_class6(cfg, "cpe")
        assert code == "referenced" and out == cfg

    @pytest.mark.parametrize("pid, mutate, label", V4_PLACES, ids=[p[0] for p in V4_PLACES])
    def test_ipv4_the_place_is_named_and_the_delete_is_refused(self, pid, mutate, label):
        cfg = _with(_base4, mutate, "Dhcp4")
        assert C.references(cfg["Dhcp4"], "cpe", "v4") == [label]
        out, code = E.delete_class4(cfg, "cpe")
        assert code == "referenced" and out == cfg

    @pytest.mark.parametrize("family", ["v4", "v6"])
    def test_the_delete_is_allowed_when_the_last_reference_is_gone(self, family):
        places = V6_PLACES if family == "v6" else V4_PLACES
        base, key, delete = (_base6, "Dhcp6", E.delete_class6) if family == "v6" else (_base4, "Dhcp4", E.delete_class4)
        for _pid, mutate, _label in places:
            cfg = _with(base, mutate, key)
            assert C.references(cfg[key], "cpe", family)
        clean = base()
        assert C.references(clean[key], "cpe", family) == []
        out, code = delete(clean, "cpe")
        assert code == "ok" and [c["name"] for c in out[key]["client-classes"]] == ["voip"]

    @pytest.mark.parametrize("family", ["v4", "v6"])
    def test_two_places_are_two_sentences_in_the_order_of_the_file(self, family):
        base, key = (_base6, "Dhcp6") if family == "v6" else (_base4, "Dhcp4")
        sub = "subnet6" if family == "v6" else "subnet4"
        cfg = copy.deepcopy(base())
        cfg[key][sub][0]["client-classes"] = ["cpe"]
        cfg[key]["client-classes"][1]["template-test"] = "ifelse(member('cpe'),'a','b')"
        sid = cfg[key][sub][0]["id"]
        assert C.references(cfg[key], "cpe", family) == [f"subnet {sid}", "the template test of class voip"]

    def test_a_class_is_not_held_by_its_own_option_or_its_own_tests(self):
        cfg = _base6()
        cfg["Dhcp6"]["client-classes"][0].update({"option-data": [_opt(OPT6)], "template-test": "member('cpe')"})
        assert C.references(cfg["Dhcp6"], "cpe", "v6") == []
        assert E.delete_class6(cfg, "cpe")[1] == "ok"

    def test_a_longer_name_is_not_the_name(self):
        cfg = _base6()
        cfg["Dhcp6"]["client-classes"][1]["test"] = "member('cpe2')"
        cfg["Dhcp6"]["option-data"] = [{**OPT6, "client-classes": ["cpe2", "xcpe"]}]
        assert C.references(cfg["Dhcp6"], "cpe", "v6") == []
        assert C.references(cfg["Dhcp6"], "cpe2", "v6") == [
            "an option of the global level (code 23)",
            "class voip (member)",
        ]

    def test_a_name_with_a_space_and_one_with_regex_characters_are_matched_whole(self):
        for name in ("a b", "a.b", "a+b", "(x)"):
            assert C.names_class_in_expression(f"member('{name}')", name)
            assert not C.names_class_in_expression(f"member('{name}x')", name)
        assert not C.names_class_in_expression("member('a b')", "a.b")
        assert not C.names_class_in_expression("member('axb')", "a.b")

    @pytest.mark.parametrize(
        "expression, named",
        [
            ("member('cpe')", True),
            ("member( 'cpe' )", True),
            ("member\t(\n'cpe'\n)", True),
            ("not member('cpe')", True),
            ("ifelse(member('cpe'),'a','b')", True),
            ("MEMBER('cpe')", False),  # FACTS D, `D6-member-spelling-upper`: Kea refuses it
            ("member(cpe)", False),  # no quotes: Kea refuses it
            (
                "'member(x)' == 'cpe'",
                False,
            ),  # FACTS D4, `D26-test-text-member-word`: the word inside a string is not a reference
            ("option[60].text == 'member(\\'cpe\\')'", False),
            ("'a' == 'b' and member('cpe')", True),  # a string before it is skipped, not mistaken for an opening
            ("member(\r'cpe')", False),  # a carriage return is not white space to Kea's lexer
            ("member('cpe'", False),
            ("member('cpe') == true", True),  # Kea refuses the `== true`; the name is still there to read
            ('member("cpe")', True),  # refused by Kea in a test, read all the same
            ("x.member('cpe')", False),
            ("member('Cpe')", False),
            ("member('cpe', 'x')", False),
            ("amember('cpe')", False),
            ("", False),
            (None, False),
            (5, False),
        ],
    )
    def test_the_member_spellings(self, expression, named):
        assert C.names_class_in_expression(expression, "cpe") is named

    def test_junk_in_the_file_does_not_raise(self):
        cfg = _base6()["Dhcp6"]
        cfg["option-data"] = ["junk", {"code": 5, "client-classes": "cpe"}, {"code": 6, "client-classes": [1, None]}]
        cfg["subnet6"][0]["reservations"] = ["junk", {"client-classes": 5}]
        cfg["client-classes"].append("junk")
        assert C.references(cfg, "cpe", "v6") == []


class TestTheReservationLabel:
    def test_ipv6_is_what_it_was(self):
        assert C.reservation_label({"duid": "00:01"}) == "00:01"
        assert C.reservation_label({"hw-address": "aa:bb", "duid": "00:01"}) == "00:01"
        assert C.reservation_label({}) == "(no identifier)"

    def test_ipv4_names_its_identifier_then_its_address(self):
        assert C.reservation_label({"hw-address": "aa:bb"}, "v4") == "aa:bb"
        assert C.reservation_label({"client-id": "01:02", "circuit-id": "x"}, "v4") == "01:02"
        assert C.reservation_label({"ip-address": "10.0.0.5"}, "v4") == "10.0.0.5"
        assert C.reservation_label({}, "v4") == "(no identifier)"

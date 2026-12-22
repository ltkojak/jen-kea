"""
tests/test_q282_ddns_pure.py
────────────────────────────
(Q282, lane A) The parts of the DDNS rows of the pass on Q281 that need no database (`py -m pytest --noconftest tests/test_q282_ddns_pure.py`): R2 in the engine (a `server-ip` the
caller leaves out is left as the file has it), M87 (the keys the form does not offer survive a save), C10, R6, EG in the capabilities and in Health, and C8's port. The routes are
`tests/test_q282_ddns.py`; who may write is `tests/test_q282_ddns_access.py`.
"""

import copy
import json
import pathlib

import pytest

from jen import extensions
from jen.services import capabilities as caps
from jen.services import health
from jen.services import kea_config_edit as edit
from jen.services import kea_ddns as d2
from jen.services import kea_log_trace as klt

MAC = "aa:bb:cc:dd:ee:01"

VALUES = {
    "enable-updates": True,
    "server-ip": "127.0.0.1",
    "server-port": 53001,
    "ncr-protocol": "UDP",
    "ncr-format": "JSON",
    "ddns-send-updates": True,
    "ddns-qualifying-suffix": "lan.example.com",
    "ddns-update-on-renew": True,
}
TTLS = {"ddns-ttl": 7200, "ddns-ttl-percent": 0.25, "ddns-ttl-min": 600, "ddns-ttl-max": 86400}
BLOCK_EXTRAS = {"max-queue-size": 2048, "sender-ip": "127.0.0.1", "sender-port": 53002}


def _file(fam, block):
    return {fam: {"valid-lifetime": 3600, "dhcp-ddns": copy.deepcopy(block), **copy.deepcopy(TTLS)}}


@pytest.mark.parametrize("fam, setter", [("Dhcp4", edit.set_ddns4), ("Dhcp6", edit.set_ddns6)])
class TestAServerIpTheCallerLeavesOutIsLeftAsTheFileHasIt:
    """(R2) `pass/q281/s/out/<version>/C.jsonl`, document `C-block-enable-only`: Kea holds 127.0.0.1 for a block that has `enable-updates` and no `server-ip`, so a save of the other
    fields must not add one."""

    def test_absent_stays_absent(self, fam, setter):
        values = {k: v for k, v in VALUES.items() if k != "server-ip"}
        out, code = setter(_file(fam, {"enable-updates": True}), values)
        assert code == "ok" and "server-ip" not in out[fam]["dhcp-ddns"]
        assert out[fam]["dhcp-ddns"]["server-port"] == 53001 and out[fam]["ddns-qualifying-suffix"] == "lan.example.com"

    def test_present_stays_as_it_is(self, fam, setter):
        values = {k: v for k, v in VALUES.items() if k != "server-ip"}
        out, _ = setter(_file(fam, {"enable-updates": False, "server-ip": "192.0.2.9"}), values)
        assert out[fam]["dhcp-ddns"]["server-ip"] == "192.0.2.9"

    def test_a_server_ip_that_is_given_is_written(self, fam, setter):
        out, _ = setter(_file(fam, {"enable-updates": True}), {**VALUES, "server-ip": "192.0.2.10"})
        assert out[fam]["dhcp-ddns"]["server-ip"] == "192.0.2.10"


@pytest.mark.parametrize("fam, setter", [("Dhcp4", edit.set_ddns4), ("Dhcp6", edit.set_ddns6)])
class TestWhatTheFormDoesNotOfferSurvivesASave:
    """(M87 of reader B: a `set_ddns6` that dropped the file's `ddns-ttl` was caught by no test) The `ddns-ttl*` keys, `max-queue-size`, `sender-ip` and `sender-port` the file
    has are kept exactly as they are by a save of the whole form."""

    def test_the_keys_are_kept(self, fam, setter):
        before = _file(fam, {"enable-updates": True, **BLOCK_EXTRAS})
        out, _ = setter(before, VALUES)
        for k, v in TTLS.items():
            assert out[fam][k] == v, k
        for k, v in BLOCK_EXTRAS.items():
            assert out[fam]["dhcp-ddns"][k] == v, k
        assert out[fam]["valid-lifetime"] == 3600

    def test_each_ttl_key_alone_is_kept(self, fam, setter):
        for k, v in TTLS.items():
            before = {fam: {"dhcp-ddns": {"enable-updates": False}, k: v}}
            out, _ = setter(before, VALUES)
            assert out[fam][k] == v, k


class TestAZoneIdHasNoReverseZone:
    """(C10) `fe80::%eth0/64` raised AddressValueError out of `suggest_reverse_zone` (it needs a hand-edited `[subnets6]` to reach)."""

    @pytest.mark.parametrize("cidr", ["fe80::%eth0/64", "2001:db8::%eth0/64", "2001:db8::1%2/64", "fe80::%/64"])
    def test_a_prefix_with_a_zone_id_is_none_and_raises_nothing(self, cidr):
        assert d2.suggest_reverse_zone(cidr) is None

    def test_the_prefixes_without_one_are_as_they_were(self):
        assert d2.suggest_reverse_zone("2001:db8:1:2::/64") == "2.0.0.0.1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
        assert d2.suggest_reverse_zone("192.168.1.0/24") == "1.168.192.in-addr.arpa."
        assert d2.suggest_reverse_zone("") is None and d2.suggest_reverse_zone(None) is None


def _line(logger, msg_id, body):
    return f"2026-12-21 10:00:00.123 INFO  [{logger}/1234.140] {msg_id} {body}"


LINE4 = _line(
    "kea-dhcp4.leases",
    "DHCP4_LEASE_ALLOC",
    f"[hwtype=1 {MAC}], cid=[01:{MAC}], tid=0x1a: lease 10.0.1.55 has been allocated for 3600 seconds",
)
LINE6 = _line(
    "kea-dhcp6.leases",
    "DHCP6_LEASE_ALLOC",
    f"duid=[00:03:00:01:{MAC}], [no hwaddr info], tid=0x1b: lease for address 2001:db8::5 and iaid=1 has been allocated for 3600 seconds",
)
FAILED6 = (
    "2026-12-21 10:00:01.000 ERROR [kea-dhcp6.ddns6-logger/1234.140] DHCP6_DDNS_REQUEST_SEND_FAILED "
    f"failed sending a request to kea-dhcp-ddns, ncr: address: 2001:db8::5, name: {MAC}"
)


class TestTheIpv4TraceReadsKeaDhcp4Only:
    """(R6) `_LINE_RE` took `DHCP[46]_` in Q281: where kea-dhcp4's log file also receives kea-dhcp6's lines, a kea-dhcp6 line whose DUID-LL carries the client's MAC became an
    `unknown` event of an IPv4 client's trace."""

    def test_a_dhcp6_line_is_no_event_of_the_trace(self):
        events = klt.parse_lines([LINE4, LINE6, FAILED6], MAC)
        assert [e["id"] for e in events] == ["DHCP4_LEASE_ALLOC"]
        assert all(not e["id"].startswith("DHCP6_") for e in events)

    def test_a_dhcp6_line_is_not_a_line_of_the_log_at_all(self):
        assert klt._LINE_RE.match(LINE4) and not klt._LINE_RE.match(LINE6) and not klt._LINE_RE.match(FAILED6)
        assert klt.newest_ts([LINE6, FAILED6]) is None
        assert klt.allocations([LINE6]) == [] and klt.problem_events([LINE6, FAILED6]) == []

    def test_no_id_of_the_table_is_a_dhcp6_id(self):
        assert all(i.startswith("DHCP4_") for i in klt.MESSAGES)

    def test_the_lines_kea_dhcp4_writes_are_read_as_they_were(self):
        events = klt.parse_lines([LINE4], MAC)
        assert len(events) == 1 and events[0]["kind"] == "ack" and events[0]["ip"] == "10.0.1.55"


class TestTheCapabilitiesReasonSaysWhenKeaDhcp6WasNotRead:
    """(EG) The `ddns` reason named kea-dhcp6 as off from the IPv6 switch alone, when it was never asked."""

    @pytest.fixture
    def ipv6(self, monkeypatch):
        monkeypatch.setattr("jen.services.kea6.is_ipv6_enabled", lambda: True)

    def _reason(self, **kw):
        c = caps.derive(hooks=frozenset(), ddns_enabled=False, **kw)
        return caps._WHY["ddns"](c)

    def test_not_read_while_ipv6_is_on_names_kea_dhcp4_alone_and_says_why(self, ipv6):
        assert self._reason(ddns6_unread=True) == (
            "DDNS updates are off in kea-dhcp4 (kea-dhcp6 could not be read) (dhcp-ddns enable-updates) — Network → DDNS."
        )

    def test_read_while_ipv6_is_on_names_both(self, ipv6):
        assert "off in kea-dhcp4 and kea-dhcp6 (dhcp-ddns" in self._reason(ddns6_unread=False)

    def test_ipv6_off_names_kea_dhcp4_alone_as_it_did(self, monkeypatch):
        monkeypatch.setattr("jen.services.kea6.is_ipv6_enabled", lambda: False)
        assert "off in kea-dhcp4 (dhcp-ddns" in self._reason(ddns6_unread=False) and "kea-dhcp6" not in self._reason()

    def test_the_helper_that_decides_unread(self, monkeypatch):
        monkeypatch.setattr("jen.services.kea6.is_ipv6_enabled", lambda: True)
        assert caps._dhcp6_unread(None) is True and caps._dhcp6_unread({"dhcp-ddns": {}}) is False
        assert caps._dhcp6_unread({}) is False  # an empty Dhcp6 map was read
        monkeypatch.setattr("jen.services.kea6.is_ipv6_enabled", lambda: False)
        assert caps._dhcp6_unread(None) is False

    def test_it_is_not_a_capability_and_a_dhcp6_that_sends_still_turns_ddns_on(self, ipv6):
        assert "ddns6_unread" not in caps.CAPABILITY_NAMES and "ddns6_unread" in caps.field_names()
        hooks, ddns = caps._hooks_and_ddns(
            {"dhcp-ddns": {"enable-updates": False}}, {"dhcp-ddns": {"enable-updates": True}}
        )
        assert ddns is True


def _cfg(enabled):
    return {"dhcp-ddns": {"enable-updates": enabled}}


def _ctx(**over):
    base = {
        "server_status": [],
        "active_server": {"id": 1, "name": "kea-a"},
        "dhcp4_config": _cfg(False),
        "subnet_filter": lambda _sid: True,
    }
    base.update(over)
    return base


class TestTheD2ChecksSayWhenKeaDhcp6WasNotRead:
    """(EG) With IPv6 on and kea-dhcp6 not answering, the two D2 checks kept their IPv4 answer in silence."""

    TAIL = " kea-dhcp6 could not be read."

    def test_off_in_dhcp4_and_dhcp6_not_read(self):
        for check in (health._d2_reachable, health._d2_errors):
            c = check(_ctx(dhcp6_config=None))
            assert c.status == "skip" and c.detail.endswith(self.TAIL), c.detail
        assert (
            health._d2_reachable(_ctx(dhcp6_config=None)).detail
            == "DDNS updates disabled in dhcp4. kea-dhcp6 could not be read."
        )

    def test_a_d2_that_answers_while_dhcp6_was_not_read(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "ca")
        monkeypatch.setattr(
            "jen.services.kea.kea_command", lambda *a, **kw: {"result": 0, "text": "3.0.5", "arguments": {}}
        )
        for check in (health._d2_reachable, health._d2_errors):
            c = check(_ctx(dhcp4_config=_cfg(True), dhcp6_config=None))
            assert c.status == "ok" and c.detail.endswith(self.TAIL), c.detail

    def test_a_d2_that_does_not_answer_while_dhcp6_was_not_read(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "ca")
        monkeypatch.setattr("jen.services.kea.kea_command", lambda *a, **kw: {"result": 1, "text": "no d2"})
        c = health._d2_reachable(_ctx(dhcp4_config=_cfg(True), dhcp6_config=None))
        assert c.status == "warn" and c.detail.endswith(self.TAIL)

    def test_nothing_is_added_when_it_was_read_or_never_asked_or_dhcp4_was_not_read(self, monkeypatch):
        for check in (health._d2_reachable, health._d2_errors):
            assert self.TAIL not in check(_ctx(dhcp6_config=_cfg(False))).detail  # read
            assert self.TAIL not in check(_ctx()).detail  # IPv6 off, or the dashboard: the key is absent
            assert (
                self.TAIL not in check(_ctx(dhcp4_config=None, dhcp6_config=None)).detail
            )  # kea-dhcp4's own answer is the one missing
        assert health._d2_reachable(_ctx()).detail == "DDNS updates disabled in dhcp4"


@pytest.mark.parametrize("fam, setter", [("Dhcp4", edit.set_ddns4), ("Dhcp6", edit.set_ddns6)])
class TestTurningUpdatesOnOverAQueueOfZero:
    """(C4) `pass/q282/s1/out/<version>/C6.jsonl` and `C4.jsonl`, ids `C6-on-queue-0` and `C4-on-queue-0`: with `enable-updates` false a `max-queue-size` of 0 is held and the daemon
    starts; with it true `-t` accepts the file and the daemon does NOT start ("NameChangeSender: queue size must be greater than zero"), on 3.0.5, 3.2.1 and 3.3.4. A running daemon
    answers `config-set` with result 5 for the same document (`C6-trans-queue-0`). `max-queue-size` 1 and 1024 start (`C6-on-queue-1`, `C6-on-queue-1024`)."""

    def test_the_engine_refuses_and_hands_the_file_back_as_it_was(self, fam, setter):
        before = _file(fam, {"enable-updates": False, "max-queue-size": 0})
        out, code = setter(before, VALUES)
        assert code == edit.QUEUE_SIZE_ZERO == "queue-size-zero"
        assert out == before

    def test_turning_updates_off_over_it_is_allowed_and_keeps_the_line(self, fam, setter):
        before = _file(fam, {"enable-updates": True, "max-queue-size": 0})
        out, code = setter(before, {**VALUES, "enable-updates": False})
        assert (
            code == "ok"
            and out[fam]["dhcp-ddns"]["max-queue-size"] == 0
            and out[fam]["dhcp-ddns"]["enable-updates"] is False
        )

    @pytest.mark.parametrize("size", [1, 2048, 1024])
    def test_a_queue_that_starts_is_no_refusal(self, fam, setter, size):
        out, code = setter(_file(fam, {"enable-updates": False, "max-queue-size": size}), VALUES)
        assert code == "ok" and out[fam]["dhcp-ddns"]["max-queue-size"] == size

    def test_no_queue_line_is_no_refusal(self, fam, setter):
        assert setter(_file(fam, {"enable-updates": False}), VALUES)[1] == "ok"
        assert setter({fam: {}}, VALUES)[1] == "ok" and setter({}, VALUES)[1] == "ok"

    @pytest.mark.parametrize("size", [False, None, "0", 0.0, [0]])
    def test_a_value_that_is_not_the_number_zero_is_not_this_refusal(self, fam, setter, size):
        assert setter(_file(fam, {"enable-updates": False, "max-queue-size": size}), VALUES)[1] == "ok"

    def test_a_block_that_is_not_a_map_holds_nothing(self, fam, setter):
        assert edit._holds_queue_size_zero({"dhcp-ddns": "x"}) is False and edit._holds_queue_size_zero(None) is False


# The vector file is what real kea-dhcp4 and kea-dhcp6 (3.0.5, 3.2.1, 3.3.4) answered to a subnet with that `hostname-char-set` (pass/q282/s1 part B; `-t` and the start agreed, every
# version and both families gave one answer per pattern).
VECTOR = json.loads(
    (pathlib.Path(__file__).resolve().parent / "vectors" / "q282_hostname_char_set.json").read_text(encoding="utf-8")
)
G = d2.HCS_GROUP_EXTENSION
R_ = d2.HCS_LEADING_REPEAT
B_ = d2.HCS_BAD_BRACE
RB = d2.HCS_REVERSED_BOUND
OP = d2.HCS_OPEN_PAREN
CP = d2.HCS_CLOSE_PAREN
UB = d2.HCS_UNCLOSED_BRACKET
RR = d2.HCS_REVERSED_RANGE
UC = d2.HCS_UNKNOWN_CLASS
TB = d2.HCS_TRAILING_BACKSLASH


class TestJenAgreesWithEveryRecordOfKea:
    """(C8) The vector file holds every subnet-level answer S1 recorded (307 patterns, 217 taken and 90 refused): Jen refuses exactly what Kea refused and takes what Kea took."""

    def test_the_file_is_what_it_says(self):
        cases = VECTOR["cases"]
        assert len(cases) == 307 and len({c["pattern"] for c in cases}) == 307
        assert {c["kea"] for c in cases} == {"takes", "refuses"} and {c["level"] for c in cases} == {"subnet"}
        assert sum(1 for c in cases if c["kea"] == "takes") == 217
        assert all(c["ids"] and c["versions"] for c in cases)

    @pytest.mark.parametrize("case", VECTOR["cases"], ids=lambda c: c["ids"][0] + " " + repr(c["pattern"])[:40])
    def test_each_record(self, case):
        problem = d2.hostname_char_set_problem(case["pattern"])
        assert (problem == "") == (case["kea"] == "takes"), (case["pattern"], case["kea"], problem)

    def test_python_would_have_judged_ten_of_them_the_other_way(self):
        """The reason the check is not Python's: `re.compile` takes `(?i)[a-z]` and `{`, and refuses `a*+` on 3.10, each the other way round from Kea."""
        import re
        import warnings

        wrong = []
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            for c in VECTOR["cases"]:
                try:
                    re.compile(c["pattern"])
                    py_takes = True
                except re.error:
                    py_takes = False
                if py_takes != (c["kea"] == "takes"):
                    wrong.append(c["pattern"])
        assert {"(?i)[a-z]", "(?P<x>a)", "{", "a{2", "[[:nosuch:]]"} <= set(wrong) and len(wrong) >= 10


class TestHostnameCharSetByConstruct:
    """The constructs, by name, with the rule written out (the records above prove each; these name them and try their edges)."""

    @pytest.mark.parametrize(
        "pattern, construct",
        [
            ("(?i)[a-z]", G),
            ("(?P<x>a)", G),
            ("(?:a)", G),
            ("(?=a)b", G),
            ("(?>a)", G),
            ("(?#x)a", G),
            ("(?<n>a)\\k<n>", G),
            ("*a", R_),
            ("?a", R_),
            ("+a", R_),
            ("a|*b", R_),
            ("^*", R_),
            ("$*", R_),
            ("(*a)", R_),
            ("{1}a", R_),
            ("{", R_),
            ("a{", B_),
            ("a{2", B_),
            ("a{x}", B_),
            ("a{,3}", B_),
            ("a{ 1}", B_),
            ("\\p{L}", B_),
            ("a{3,2}", RB),
            ("a{100000}", d2.HCS_COUNT_TOO_BIG),
            ("a{2,65535}", d2.HCS_COUNT_TOO_BIG),
            ("(", OP),
            ("((a)", OP),
            (")", CP),
            ("(a))", CP),
            ("[a-", UB),
            ("[^]", UB),
            ("[", UB),
            ("[[:alpha:]", UB),
            ("[z-a]", RR),
            ("[[:nosuch:]]", UC),
            ("[[:word:]]", UC),
            ("[a-z-9]", d2.HCS_RANGE_AFTER_RANGE),
            ("[[:alpha:]-z]", d2.HCS_RANGE_AFTER_RANGE),
            ("[a-[:alpha:]]", d2.HCS_RANGE_END_ELEMENT),
            ("[[.-.]]", d2.HCS_COLLATING_ELEMENT),
            ("[[.zz.]]", d2.HCS_COLLATING_ELEMENT),
            ("a\\", TB),
        ],
    )
    def test_each_construct_is_named(self, pattern, construct):
        assert d2.hostname_char_set_problem(pattern) == construct

    @pytest.mark.parametrize(
        "pattern",
        [
            "a*?",
            "a*+",
            "a**",
            "a{1}*",
            "()",
            "a|",
            "|a",
            "a||b",
            "(|a)",
            "]",
            "}",
            "a}",
            "[]a]",
            "[a-]",
            "[-a]",
            "[a-z-]",
            "\\d",
            "\\x41",
            "\\u0041",
            "a\\b",
            "(a)\\1",
        ],
    )
    def test_what_kea_takes_is_taken(self, pattern):
        assert d2.hostname_char_set_problem(pattern) == ""

    def test_an_escaped_character_is_never_a_construct(self):
        for p in ("\\(", "\\)", "\\[", "\\{", "\\*", "\\?a", "a\\\\", "\\(\\)", "\\*+"):
            assert d2.hostname_char_set_problem(p) == "", p

    def test_a_bracket_expression_holds_what_would_be_syntax_outside(self):
        for p in ("[(]", "[)]", "[{]", "[*]", "[?]", "[\\]", "[]a]", "[^]a]", "[a-]", "[-a]", "[[]", "[a[]"):
            assert d2.hostname_char_set_problem(p) == "", p

    def test_a_balanced_nest_is_taken_and_an_unbalanced_one_is_named(self):
        assert d2.hostname_char_set_problem("((a)(b))") == ""
        assert d2.hostname_char_set_problem("((a)") == OP and d2.hostname_char_set_problem("(a))") == CP

    def test_a_digit_that_is_not_ascii_is_not_a_count(self):
        assert d2.hostname_char_set_problem("a{\u0662}") == B_

    def test_it_never_raises(self):
        for p in (
            "",
            None,
            "\\",
            "[",
            "[[",
            "[[:",
            "[[:alpha",
            "{",
            "a{",
            "a{1",
            "a{1,",
            "(" * 50,
            ")" * 50,
            "\x00",
            "é[é-a]",
            "[[.",
            "[[=",
            "[a-[.",
        ):
            assert isinstance(d2.hostname_char_set_problem(p), str), p


class TestTheCollatingNamesJenTakesBeyondTheRecords:
    """(Q282, N4) `[.name.]` inside a bracket expression. The records (`tests/vectors/q282_hostname_char_set.json`, three Kea versions) hold only: `[[.a.]]` taken,
    `[[.space.]]` taken, `[[.hyphen.]]` taken, `[[.zz.]]` refused, and the single characters `-`, `]` and `^` refused (`[[.-.]]`, `[[.].]]`, `[[.^.]]`). The rule for a
    MULTI-character name beyond `space`, `hyphen` and `zz` is a GUESS of lane A's, not a measurement: Jen takes exactly the names of POSIX's portable collating-symbol
    list (the list below, case sensitive) and refuses every other name of two or more characters. This class writes the guess down, so a change to it is a change of this
    list and the guess is visible: if a record of a real Kea ever contradicts a name here, the list is what is wrong, not Kea."""

    MEASURED_TAKEN = ["space", "hyphen"]
    MEASURED_REFUSED = ["zz"]
    #: the names `kea_ddns._COLLATING_NAMES` takes, in its order (the guess; `space` and `hyphen` are measured)
    TAKEN_BY_THE_GUESS = [
        "NUL",
        "tab",
        "newline",
        "vertical-tab",
        "form-feed",
        "carriage-return",
        "space",
        "exclamation-mark",
        "quotation-mark",
        "number-sign",
        "dollar-sign",
        "percent-sign",
        "ampersand",
        "apostrophe",
        "left-parenthesis",
        "right-parenthesis",
        "asterisk",
        "plus-sign",
        "comma",
        "hyphen",
        "hyphen-minus",
        "period",
        "full-stop",
        "slash",
        "solidus",
        "zero",
        "one",
        "two",
        "three",
        "four",
        "five",
        "six",
        "seven",
        "eight",
        "nine",
        "colon",
        "semicolon",
        "less-than-sign",
        "equals-sign",
        "greater-than-sign",
        "question-mark",
        "commercial-at",
        "left-square-bracket",
        "backslash",
        "reverse-solidus",
        "right-square-bracket",
        "circumflex",
        "circumflex-accent",
        "underscore",
        "low-line",
        "grave-accent",
        "left-brace",
        "left-curly-bracket",
        "vertical-line",
        "right-brace",
        "right-curly-bracket",
        "tilde",
        "DEL",
    ]
    #: names of two or more characters that Jen refuses and nobody measured: another case of a taken name, a name that is only almost one, a number, two letters
    REFUSED_BY_THE_GUESS = [
        "Space",
        "SPACE",
        "nul",
        "TAB",
        "Tab",
        "dash",
        "minus",
        "plus",
        "underline",
        "slash-mark",
        "space ",
        " space",
        "hyphen-",
        "ab",
        "10",
        "zz",
    ]

    def test_the_list_in_this_test_is_exactly_the_list_in_the_product(self):
        assert sorted(self.TAKEN_BY_THE_GUESS) == sorted(d2._COLLATING_NAMES)
        assert len(self.TAKEN_BY_THE_GUESS) == len(set(self.TAKEN_BY_THE_GUESS))

    def test_the_measured_names_are_in_the_lists_the_records_say(self):
        assert set(self.MEASURED_TAKEN) <= set(self.TAKEN_BY_THE_GUESS)
        assert set(self.MEASURED_REFUSED) <= set(self.REFUSED_BY_THE_GUESS)
        assert not set(self.MEASURED_REFUSED) & set(self.TAKEN_BY_THE_GUESS)

    @pytest.mark.parametrize("name", TAKEN_BY_THE_GUESS)
    def test_each_name_of_the_list_is_taken(self, name):
        assert d2.hostname_char_set_problem(f"[[.{name}.]]") == ""
        assert d2.hostname_char_set_problem(f"[a[.{name}.]b]") == ""

    @pytest.mark.parametrize("name", REFUSED_BY_THE_GUESS)
    def test_every_other_name_of_two_or_more_characters_is_refused(self, name):
        assert d2.hostname_char_set_problem(f"[[.{name}.]]") == d2.HCS_COLLATING_ELEMENT

    def test_a_single_character_is_taken_except_the_three_the_records_refuse(self):
        for char in "aZ09":
            assert d2.hostname_char_set_problem(f"[[.{char}.]]") == ""
        for char in "-]^":
            assert d2.hostname_char_set_problem(f"[[.{char}.]]") == d2.HCS_COLLATING_ELEMENT

    def test_an_empty_name_is_taken_and_that_is_not_measured_either(self):
        """`[[..]]`: the function reads the name between the dots as empty and neither refusal applies. No record has it; this pins what Jen does, not what Kea does."""
        assert d2.hostname_char_set_problem("[[..]]") == ""


class TestTheLettersKeaReadsInPlaceOfClasses:
    """(C8) `\\d`, `\\w` and `\\s` are the letters d, w and s in Kea (`B6-subnet-digit`, `-word`, `-space`): taken, and the form says so."""

    @pytest.mark.parametrize("pattern", ["\\d", "\\w", "\\s", "[^a-z\\d]", "x\\sy", "\\\\\\d", "(\\w)"])
    def test_a_pattern_that_holds_one_is_told(self, pattern):
        assert d2.holds_perl_class(pattern) is True

    @pytest.mark.parametrize("pattern", ["", "[^A-Za-z0-9.-]", "\\\\d", "\\.", "\\D", "d", "a\\", "[0-9]", "\\x41"])
    def test_a_pattern_that_holds_none_is_not(self, pattern):
        assert d2.holds_perl_class(pattern) is False

    def test_the_sentence(self):
        assert d2.PERL_CLASS_HINT == (
            "Kea reads \\d, \\w and \\s as the letters d, w and s. Use [0-9], [A-Za-z0-9_] or a space."
        )

    def test_none_of_them_is_refused(self):
        for p in ("\\d", "\\w", "\\s"):
            assert d2.hostname_char_set_problem(p) == ""


class TestTheRefusalSaysTheConstruct:
    """The sentence of the Naming form, for both families: `hostname-char-set is not a pattern Kea accepts: <construct> is not supported.` and no other."""

    @staticmethod
    def _refusal(v6, pattern):
        from jen.routes import ddns as route

        return route._naming_refusal({**_good_values(), "hostname-char-set": pattern}, v6)

    @pytest.mark.parametrize("v6", [True, False])
    @pytest.mark.parametrize(
        "pattern, construct",
        [
            ("(?i)[a-z]", G),
            ("(?P<x>a)", G),
            ("[[:nosuch:]]", UC),
            ("a{2", B_),
            ("[", UB),
            ("(a", OP),
            ("a{2,1}", RB),
            ("*x", R_),
        ],
    )
    def test_each_refusal_names_the_construct(self, v6, pattern, construct):
        assert (
            self._refusal(v6, pattern)
            == f"hostname-char-set is not a pattern Kea accepts: {construct} is not supported."
        )

    def test_the_old_sentence_is_gone_from_the_route(self):
        import pathlib

        source = (pathlib.Path(__file__).resolve().parent.parent / "jen" / "routes" / "ddns.py").read_text(
            encoding="utf-8"
        )
        assert "not a valid regular expression" not in source and "re.compile" not in source

    @pytest.mark.parametrize("v6", [True, False])
    @pytest.mark.parametrize("pattern", ["[^A-Za-z0-9.-]", "[^a-z]+", "", "\\d", "a*?", "a*+", "()", "[[:ALPHA:]]"])
    def test_a_pattern_kea_takes_is_let_through(self, v6, pattern):
        assert self._refusal(v6, pattern) == ""

    def test_the_ipv4_half_asks_the_one_question_only(self):
        # the other rows of the IPv6 form (UDP only, JSON only, the suffix) are kea-dhcp6's: kea-dhcp4's form offers TCP and is not asked them
        from jen.routes import ddns as route

        values = {"hostname-char-set": "[^A-Za-z0-9.-]", "ncr-protocol": "TCP", "ddns-qualifying-suffix": ".bad suffix"}
        assert route._naming_refusal(values, False) == ""
        assert "UDP only" in route._naming_refusal({**_good_values(), "ncr-protocol": "TCP"}, True)


def _good_values():
    return {
        "ncr-protocol": "UDP",
        "ncr-format": "JSON",
        "ddns-conflict-resolution-mode": "check-with-dhcid",
        "hostname-char-set": "[^A-Za-z0-9.-]",
        "hostname-char-replacement": "x",
        "ddns-qualifying-suffix": "lan.example.com",
        "ddns-generated-prefix": "myhost",
    }

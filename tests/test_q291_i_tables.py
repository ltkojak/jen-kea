"""
tests/test_q291_i_tables.py
────────────────────────────
(Q291, lane I, row RM: D-I5 and D-I8) The import check is complete by construction against KEA'S OWN list of settings.

Until 7.4.3 the check compared what somebody had thought of: the objects the file brings and a list of settings Kea hands down. Every pass found
the next setting nobody had thought of. `jen/services/import_compare.py` now carries two reviewed tables, `COMPARED` (how each key is compared)
and `NOT_COMPARED` (why it is not), and this file builds its cases from Kea's list, never from the tables:

- `tests/vectors/q291_kea_keys.json` is every key Kea's grammar takes at the top of `Dhcp4`/`Dhcp6`, in a shared network, a subnet, a pool, a
  delegated-prefix pool and a client class, at 3.0.5, 3.2.1 and 3.3.4 (`src/bin/dhcp4/dhcp4_parser.yy`, `src/bin/dhcp6/dhcp6_parser.yy`);
- the recorded defaults under `jen/data/` are what the daemons of those versions write out by themselves.

A key of that list in neither table, or in both, fails. Each COMPARED key, given another value on ONE server alone, is refused; each NOT COMPARED
key, given on one server alone, is taken. And the words of what is not compared are ONE list (`NOT_COMPARED_LIST`), the same in the page, the
guides and the registry.
"""

import json
import pathlib

import pytest

from jen.services import import_compare as ic
from jen.services import kea_api_config as api
from tests.test_q290_i_compare import VALUES, _import, _said, _value

ROOT = pathlib.Path(__file__).resolve().parents[1]
KEYS = json.loads((ROOT / "tests" / "vectors" / "q291_kea_keys.json").read_text(encoding="utf-8"))
SCOPES = ("global", "shared-network", "subnet", "pool", "pd-pool", "class")
SERVICES = ("dhcp4", "dhcp6")
MINORS = ("3.0", "3.2", "3.3")
RELEASE = {"3.0": "3.0.5", "3.2": "3.2.1", "3.3": "3.3.4"}


def _written_out(service):
    """The top-level keys the daemons of the three minors write out by themselves (the recorded defaults)."""
    keys = set()
    for minor in MINORS:
        paths = api.load_vector(RELEASE[minor], service=service)[0]
        keys |= {path.split(".")[0].split("[")[0] for path in paths}
    return keys


def _kea(service, scope):
    """Kea's own list of the keys of one scope: its grammar at the three minors, and at the top what its daemons write out."""
    keys = set()
    for minor in MINORS:
        keys |= set(KEYS[minor][service].get(scope, ()))
    if scope == "global":
        keys |= _written_out(service)
    return keys


EVERY = sorted((service, scope, key) for service in SERVICES for scope in SCOPES for key in _kea(service, scope))


class TestEveryKeyOfKeaIsInExactlyOneTable:
    """RM, D-I5: the cases are Kea's list."""

    def test_RM_the_vector_is_keas_grammar_of_the_three_minors(self):
        assert sorted(KEYS) == list(MINORS)
        assert {minor: KEYS[minor]["kea"] for minor in MINORS} == RELEASE
        assert len(EVERY) > 400

    @pytest.mark.parametrize("service", SERVICES)
    @pytest.mark.parametrize("scope", SCOPES)
    def test_RM_a_key_of_kea_is_compared_or_has_a_reason(self, service, scope):
        """A key Kea takes that Jen has not looked at is a failure here, the day the vector is recorded from a newer Kea. (One test for the keys
        of a scope, which names every key that is wrong.)"""
        wrong = {
            key: "both tables" if key in ic.COMPARED[scope] else "neither table"
            for key in sorted(_kea(service, scope))
            if (key in ic.COMPARED[scope]) == (key in ic.NOT_COMPARED[scope])
        }
        assert wrong == {}

    def test_RM_no_key_is_in_both_tables(self):
        for scope in SCOPES:
            assert not set(ic.COMPARED[scope]) & set(ic.NOT_COMPARED[scope]), scope

    def test_RM_the_tables_hold_nothing_kea_does_not_know(self):
        """A key of a table that no supported Kea takes is a line nobody can check."""
        for scope in SCOPES:
            known = _kea("dhcp4", scope) | _kea("dhcp6", scope)
            assert set(ic.COMPARED[scope]) | set(ic.NOT_COMPARED[scope]) <= known, (
                scope,
                sorted((set(ic.COMPARED[scope]) | set(ic.NOT_COMPARED[scope])) - known),
            )

    def test_RM_every_reason_is_written(self):
        for scope in SCOPES:
            for key, why in ic.NOT_COMPARED[scope].items():
                assert isinstance(why, str) and len(why) > 10, (scope, key)

    def test_RM_the_ways_of_comparing_are_the_five(self):
        hows = {how for scope in SCOPES for how in ic.COMPARED[scope].values()}
        assert hows == {ic.OBJECT, ic.IN_FORCE, ic.SERVER_WIDE, ic.ENTRIES, ic.IDENTITY}

    @pytest.mark.parametrize("service", SERVICES)
    def test_RM_what_kea_hands_down_is_compared_in_force(self, service):
        """A key Kea's grammar takes at the top AND in a subnet is one a subnet inherits: its value in force is what is compared, at both levels.
        The five that are not handed down are lists or notes of the level they stand at."""
        own_of_each_level = {"option-data", "client-classes", "reservations", "user-context", "comment"}
        down = (_kea(service, "global") & _kea(service, "subnet")) - own_of_each_level
        inherited = set(ic.INHERITED4 if service == "dhcp4" else ic.INHERITED6) | {"ddns-use-conflict-resolution"}
        assert down <= inherited, sorted(down - inherited)
        for key in down:
            assert ic.COMPARED["global"][key] == ic.COMPARED["subnet"][key] == ic.IN_FORCE, key
            assert ic.COMPARED["shared-network"][key] == ic.IN_FORCE, key


# ── one value of each key that is not what Kea does by itself ───────────────────────────────────────────────────────────
VOIP = {"name": "voip"}
OPTION = {
    "dhcp4": [{"name": "domain-name-servers", "data": "10.0.0.1"}],
    "dhcp6": [{"name": "dns-servers", "data": "2001:db8::1"}],
}
POOL = {"dhcp4": {"pool": "10.2.0.10-10.2.0.20"}, "dhcp6": {"pool": "2001:db8:2::10-2001:db8:2::20"}}
PD_POOL = {"prefix": "2001:db8:2:100::", "prefix-len": 56, "delegated-len": 64}
RESERVATION = {
    "dhcp4": [{"hw-address": "02:00:00:00:00:01", "ip-address": "10.2.0.5"}],
    "dhcp6": [{"duid": "00:01:02:03", "ip-addresses": ["2001:db8:2::5"]}],
}
SAMPLES = dict(
    VALUES,
    **{
        "ddns-use-conflict-resolution": False,
        "client-classes": ["voip"],
        "evaluate-additional-classes": ["voip"],
        "require-client-classes": ["voip"],
        "client-class": "voip",
        "user-context": {"q291": 1},
        "interface-id": "ge-0/0/9",
        "4o6-interface-id": "ge-0/0/9",
        "4o6-subnet": "2001:db8:46::/64",
        "pool-id": 7,
        "excluded-prefix": "2001:db8:2:100:ff00::",
        "excluded-prefix-len": 72,
        "delegated-len": 60,
        # a client class
        "test": "option[60].text == 'phone'",
        "template-test": "substring(option[61].hex, 0, 3)",
        "only-in-additional-list": True,
        "only-if-required": True,
        "option-def": [{"name": "zed", "code": 231, "type": "string"}],
        # server-wide
        "early-global-reservations-lookup": True,
        "reservations-lookup-first": True,
        "ip-reservations-unique": False,
        "echo-client-id": False,
        "stash-agent-options": True,
        "compatibility": {"lenient-option-parsing": True},
        "decline-probation-period": 60,
        "mac-sources": ["duid"],
        "relay-supplied-options": ["110"],
        "allow-address-registration": False,
        "dhcp-ddns": {"enable-updates": True},
    },
)
# how a sentence names a key Kea reads under another name (the daemons of the pair are 3.0.5, which reads the older names)
NAMED_AS = {
    "ddns-use-conflict-resolution": "ddns-conflict-resolution-mode",
    "only-if-required": "only-in-additional-list",
    "template-test": "test",
    "require-client-classes": "evaluate-additional-classes",
}


def _sample(service, scope, key):
    if key == "calculate-tee-times":
        return _value(service, key)
    if key == "option-data":
        return OPTION[service]
    if key == "reservations":
        return RESERVATION[service]
    if key == "host-reservation-identifiers":
        return ["duid"] if service == "dhcp6" else ["client-id", "hw-address"]
    if key == "pools":
        return [POOL[service]]
    if key == "pd-pools":
        return [PD_POOL]
    if key == "subnet":
        return "10.2.0.0/25" if service == "dhcp4" else "2001:db8:2::/65"
    if scope == "class" and key.endswith("-lifetime"):
        return 900
    return SAMPLES[key]


def _servers(service, scope, key, value):
    """Two servers that are one configuration, with `key` of `scope` given `value` on the first alone."""
    one, two = ({"glob": {}, "net": {}, "sub": {}, "classes": [dict(VOIP)], "service": service} for _ in range(2))
    if scope == "global":
        one["glob"][key] = value
        if key == "reservations":  # the global level's reservations count where a compared subnet takes them
            one["glob"]["reservations-global"] = two["glob"]["reservations-global"] = True
    elif scope == "shared-network":
        one["net"][key] = value
    elif scope == "subnet":
        one["sub"][key] = value
    elif scope == "pool":
        one["sub"]["pools"] = [dict(POOL[service], **{key: value})]
        two["sub"]["pools"] = [dict(POOL[service])]
    elif scope == "pd-pool":
        one["sub"]["pd-pools"] = [dict(PD_POOL, **{key: value})]
        two["sub"]["pd-pools"] = [dict(PD_POOL)]
    else:
        one["classes"] = [dict(VOIP, **{key: value})]
    return one, two


def _how(scope, key):
    return ic.COMPARED[scope].get(key)


def _valued(service, scope):
    """The keys of Kea's list for one scope that are compared by a value: every one but the identities and the lists of objects of their own.
    (`delegated-len` stands in every delegated-prefix pool, so it has a test of its own.)"""
    return [
        key
        for key in sorted(_kea(service, scope))
        if _how(scope, key) in (ic.OBJECT, ic.IN_FORCE, ic.SERVER_WIDE) and (scope, key) != ("pd-pool", "delegated-len")
    ]


class TestEachComparedKeyIsCompared:
    """RM, D-I5: a table that says COMPARED of a key the code passes over would be a list of wishes."""

    @pytest.mark.parametrize("service", SERVICES)
    @pytest.mark.parametrize("scope", SCOPES)
    def test_RM_a_compared_key_that_differs_alone_is_refused(self, service, scope):
        """Each key of the scope in turn, in both orders of the servers; every key that is wrong is named. Control:
        `test_RM_control_one_configuration_is_taken`."""
        wrong, tried = {}, 0
        for key in _valued(service, scope):
            one, two = _servers(service, scope, key, _sample(service, scope, key))
            for pair in ((one, two), (two, one)):
                tried += 1
                found = _import(*pair, classes=[dict(VOIP)], service=service)
                if not found:
                    wrong[key] = "taken though one server alone has it"
                    continue
                said = _said(found, service)
                # a bound that stands alone is the lifetime Kea runs (asked of the real daemons), and the sentence names what Kea runs
                named = NAMED_AS.get(key, key)
                if named.endswith("-lifetime"):
                    named = named.replace("min-", "").replace("max-", "")
                if not (named in said or scope in ("pool", "pd-pool") or key in ("subnet", "client-class")):
                    wrong[key] = said
        assert wrong == {}
        assert tried or (service, scope) == ("dhcp4", "pd-pool"), "no key of Kea's list was tried"

    @pytest.mark.parametrize("service", SERVICES)
    @pytest.mark.parametrize("scope", SCOPES)
    def test_RM_control_one_configuration_is_taken(self, service, scope):
        """The same value on BOTH servers is one configuration: the refusal above is of the difference, never of the key."""
        wrong = []
        for key in _valued(service, scope):
            one, _two = _servers(service, scope, key, _sample(service, scope, key))
            same, _two = _servers(service, scope, key, _sample(service, scope, key))
            if _import(one, same, classes=[dict(VOIP)], service=service) != []:
                wrong.append(key)
        assert wrong == []

    def test_RM_a_delegated_length_that_differs_is_refused(self):
        """`delegated-len` stands in every delegated-prefix pool, so it differs by value, not by being there."""
        one, two = (
            {"glob": {}, "net": {}, "sub": {"pd-pools": [dict(PD_POOL)]}, "classes": None, "service": "dhcp6"}
            for _ in range(2)
        )
        assert _import(one, two, service="dhcp6") == []
        two["sub"]["pd-pools"][0]["delegated-len"] = 60
        assert _import(one, two, service="dhcp6")

    @pytest.mark.parametrize("service", SERVICES)
    def test_RM_a_key_that_is_not_compared_is_taken(self, service):
        """R19: no pair is refused over a setting that names the host or is a note. Control: the compared keys above, through the same helper."""
        wrong, tried = [], 0
        for scope in SCOPES:
            for key in sorted(_kea(service, scope) & set(ic.NOT_COMPARED[scope])):
                tried += 1
                value = {"q291": 1} if key == "user-context" else "eth9" if "interface" in key else "a note"
                one, two = _servers(service, scope, key, value)
                if _import(one, two, classes=[dict(VOIP)], service=service) or _import(
                    two, one, classes=[dict(VOIP)], service=service
                ):
                    wrong.append((scope, key))
        assert wrong == [] and tried > 20

    def test_RM_a_top_level_key_jen_does_not_know_is_compared(self):
        """Fail closed: a Kea newer than the tables has a key in neither; it is compared as it is written."""
        one, two = _servers("dhcp4", "global", "a-setting-of-kea-4", 1)
        assert "the setting a-setting-of-kea-4 (kea-a: 1; kea-b: not set)" in _said(_import(one, two), "dhcp4")
        two["glob"]["a-setting-of-kea-4"] = 1
        assert _import(one, two) == []


# ── the ONE list of what is not compared (D-I8) ──────────────────────────────────────────────────────────────────────────
# the words of the list that stand for each key of NOT_COMPARED
WORDS = {
    ("global", "interfaces-config"): "the interfaces",
    ("global", "lease-database"): "the lease and host databases",
    ("global", "hosts-database"): "the lease and host databases",
    ("global", "hosts-databases"): "the lease and host databases",
    ("global", "control-socket"): "control sockets",
    ("global", "control-sockets"): "control sockets",
    ("global", "hooks-libraries"): "the hook libraries",
    ("global", "loggers"): "loggers",
    ("global", "server-tag"): "server tag",
    ("global", "server-id"): "server identifier",
    ("global", "data-directory"): "data directory",
    ("global", "config-control"): "config-control",
    ("global", "multi-threading"): "multi-threading",
    ("global", "dhcp-queue-control"): "dhcp-queue-control",
    ("global", "parked-packet-limit"): "parked-packet-limit",
    ("global", "expired-leases-processing"): "expired-leases-processing",
    ("global", "sanity-checks"): "sanity-checks",
    ("global", "statistic-default-sample-age"): "the statistics settings",
    ("global", "statistic-default-sample-count"): "the statistics settings",
    ("global", "dhcp4o6-port"): "dhcp4o6-port",
    ("global", "user-context"): "the user-context at the top of the configuration",
    ("global", "comment"): "comments",
    ("shared-network", "interface"): "the interface of a subnet or shared network",
    ("shared-network", "comment"): "comments",
    ("subnet", "interface"): "the interface of a subnet or shared network",
    ("subnet", "4o6-interface"): "a subnet's 4o6-interface",
    ("subnet", "comment"): "comments",
    ("pool", "comment"): "comments",
    ("pd-pool", "comment"): "comments",
    ("class", "comment"): "comments",
}


class TestTheOneListOfWhatIsNotCompared:
    """RM, D-I8: one list, the same words wherever it is said."""

    def test_RM_every_key_that_is_not_compared_is_in_the_list(self):
        listed = {(scope, key) for scope in SCOPES for key in ic.NOT_COMPARED[scope]}
        assert listed == set(WORDS), sorted(listed ^ set(WORDS))
        for where, words in WORDS.items():
            assert words in ic.NOT_COMPARED_LIST, where

    def test_RM_the_list_says_what_the_compared_keys_leave_out(self):
        """What is conditionally not compared is said too, each line with the test that runs it (`tests/test_q291_i_everything.py`)."""
        for words in (
            "a shared network this import does not touch, and a subnet that is neither in such a network nor in the file",
            "the reservations of the global level while no compared subnet has reservations-global on and no server has "
            "early-global-reservations-lookup on",
            "the D2 connection of dhcp-ddns apart from enable-updates",
            "so reservations kept in a database",
        ):
            assert words in ic.NOT_COMPARED_LIST, words
        assert "definition" not in ic.NOT_COMPARED_LIST and "every option definition" in ic.WHAT_WAS_COMPARED

    def test_RM_the_page_sentence_carries_the_list(self):
        assert ic.WHAT_WAS_COMPARED.endswith(f"it did not compare {ic.NOT_COMPARED_LIST}.")
        assert ic.WHAT_WAS_COMPARED.count(ic.NOT_COMPARED_LIST) == 1

    @pytest.mark.parametrize("guide", ["docs/admin-guide.md", "docs/troubleshooting.md", "docs/SAFETY_INVARIANTS.md"])
    def test_RM_the_guides_carry_the_list_word_for_word(self, guide):
        text = " ".join((ROOT / guide).read_text(encoding="utf-8").split())
        assert ic.NOT_COMPARED_LIST in text, guide

    def test_RM_the_review_page_prints_the_sentence(self):
        """The template prints what the route hands it, where the import is written to more than one server; the route hands it the module's own
        sentence. (The page itself is read in `tests/test_q291_i_pages.py`.)"""
        template = (ROOT / "templates" / "import_windows_preview.html").read_text(encoding="utf-8")
        assert "{{ what_was_compared }}" in template
        route = (ROOT / "jen" / "routes" / "subnets.py").read_text(encoding="utf-8")
        assert "what_was_compared=__compare.WHAT_WAS_COMPARED" in route

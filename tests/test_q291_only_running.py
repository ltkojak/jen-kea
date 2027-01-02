"""Q291, E26 (INV-016): what the running Kea has and its file does not hold (`jen/services/kea_only_running.py`).

`tests/vectors/q291_only_running.json.xz` is what real daemons answered (kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4, on a private network): pairs of a file and the `config-get` of the Kea that
had just read it. `healthy` are whole files: one feature each, random ones, Kea's own examples with random keys taken out, and every spelling at every kind of object. `pools` are files that differ
from one another in a key or two: every key of Kea's grammar at every place, with the values of the scopes above, and every combination of the three numbers of a lifetime at two scopes.

Two things are held on it. A server that runs its file is named nothing, but for the files below. And for two files of one pool, the daemon of the first with the file of the second: whatever Kea shows
of the first that it does not show of the second is named."""

import collections
import json
import lzma
import os
import pathlib

import pytest

from jen.services import kea_only_running as only

ROOT = pathlib.Path(__file__).resolve().parent.parent
RECORDED = json.loads(lzma.decompress((ROOT / "tests" / "vectors" / "q291_only_running.json.xz").read_bytes()))
#: each file of a pool of n is asked with the daemons of files i + k for these k, which are its neighbors in key and place. `JEN_ALL_PAIRS=1` asks every pair (some minutes)
STEPS = range(1, 10_000) if os.environ.get("JEN_ALL_PAIRS") else (1, 2, 3, 5, 8, 13)
#: the same of the edges (reader C1's last pass): what gives a class its lifetime, a scope in between, both names of one key, an option with no value, hex digits, the names of a MAC source, the order
#: of classes. `refused`: the files Kea did not take
EDGES = json.loads(lzma.decompress((ROOT / "tests" / "vectors" / "q291_only_running_edges.json.xz").read_bytes()))
RECORDED += EDGES
KEAS = sorted({(r["kea"], r["svc"]) for r in RECORDED})
IDS = [" ".join(k) for k in KEAS]


def of(kea, svc):
    sec = svc.capitalize()
    for r in RECORDED:
        if (r["kea"], r["svc"]) == (kea, svc):
            yield sec, r


def asked(kea, svc, live, file):
    sec = svc.capitalize()
    return only.places(live[sec], file[sec], svc, only.rows(kea, svc))


#: the healthy files that are named something, and why no row lets them through: Kea answers another VALUE there than the file's, and the two would have to be known to mean one thing
KNOWN = {
    "enable-queue of dhcp-queue-control": "the file says true, and Kea with more than one thread answers false",
    "relay-supplied-options": "Kea adds option 65, sorts the list and turns names into numbers",
    "data at option": "an option Kea has no definition of: it reads the text as hex digits and answers bytes",
    "csv-format at option": "the same option, answered as bytes",
    "sender-ip of dhcp-ddns": "the file says an empty address, and Kea answers 0.0.0.0",
}


@pytest.mark.parametrize("kea, svc", KEAS, ids=IDS)
def test_a_server_that_runs_its_file_is_named_nothing(kea, svc):
    n, named = 0, collections.Counter()
    for _sec, r in of(kea, svc):
        for name, file, live in r["healthy"] + [x for pool in r["pools"] for x in pool]:
            n += 1
            for place in asked(kea, svc, live, file):
                why = next((k for k in KNOWN if place.startswith(k)), None)
                assert why, f"{name}: {place}"
                named[why] += 1
    assert n > 3000
    assert named, "the list of the known ones is stale"


#: the pairs of the pools that Kea shows apart and nothing is named for. An option with no value has no format: no client can tell
BLIND = ("csv-format",)


@pytest.mark.parametrize("kea, svc", KEAS, ids=IDS)
def test_what_kea_shows_of_one_file_and_not_of_another_is_named(kea, svc):
    differ = 0
    for sec, r in of(kea, svc):
        for pool in r["pools"]:
            for i, (_a, _file, live) in enumerate(pool):
                for name, file, lives in (pool[(i + k) % len(pool)] for k in STEPS if k < len(pool)):
                    if asked(kea, svc, live, file):
                        differ += 1
                        continue
                    shown = only.places(live[sec], lives[sec], svc, only.NO_ROWS)  # Kea's answer against Kea's answer
                    assert all(x.startswith(BLIND) for x in shown), f"{_a} / {name}: {shown}"
    assert differ > 1000


def _nearest(place, key, scopes):
    """Which scope of the file gave the value: its number from the outermost."""
    return next((i for i in range(len(scopes) - 1, -1, -1) if key in scopes[i]), None)


@pytest.mark.parametrize("kea, svc", KEAS, ids=IDS)
def test_every_row_has_its_witness_and_every_scope_rule_one_at_each_scope(kea, svc, monkeypatch):
    """A row no recorded pair uses is a row nobody measured. A key is taken from a scope above only where pairs were recorded with the value given at EACH scope above it."""
    rows = only.rows(kea, svc)
    used, given = set(), collections.defaultdict(set)
    expected, default, spelled = only._Asked.expected, only.Rows.default, only._Asked.spelled

    def seen_expected(self, value, place, key, at, scopes, holder):
        said = expected(self, value, place, key, at, scopes, holder)
        if said:
            used.update({("paired", place)} if place in self.rows.paired else ())
            used.update({("objects", place)} if isinstance(value, dict) else ())
            if place in self.rows.lifetimes or place in self.rows.inherited:
                used.add(("lifetimes" if place in self.rows.lifetimes else "inherited", place))
                given[place].add(_nearest(place, key, scopes[:-1]))
        return said

    def seen_default(self, place, value):
        said = default(self, place, value)
        if said:
            used.update(
                ("written", place, i)
                for i, v in enumerate(self.written.get(place, ()))
                if only._same(value, v) or value == v
            )
        return said

    def seen_spelled(self, running, said, place, holders):
        answer = spelled(self, running, said, place, holders)
        if answer and not only._same(running, said):
            used.add(("spelled", place))
        return answer

    monkeypatch.setattr(only._Asked, "expected", seen_expected)
    monkeypatch.setattr(only.Rows, "default", seen_default)
    monkeypatch.setattr(only._Asked, "spelled", seen_spelled)
    for _sec, r in of(kea, svc):
        for _name, file, live in r["healthy"] + [x for pool in r["pools"] for x in pool]:
            asked(kea, svc, live, file)
    wanted = {("written", p, i) for p, values in rows.written.items() for i in range(len(values))}
    for kind in ("inherited", "lifetimes", "paired", "spelled", "objects"):
        wanted |= {(kind, p) for p in getattr(rows, kind)}
    # the objects inside the high-availability hook's parameters are asked by `written`, which their own rows witness
    missing = {w for w in wanted - used if not (w[0] == "objects" and w[1].startswith("hooks-libraries[]"))}
    assert not missing, sorted(missing, key=str)
    for place in rows.inherited | rows.lifetimes:
        if place.startswith("client-classes") or "[]" not in place:
            continue
        above = {0, 1} if place.startswith("shared-networks[].subnet") else {0}
        if place.endswith(".relay"):
            above = {1}  # Kea takes no relay at the top
        assert above <= given[place], f"{place}: recorded with the value given at {given[place]}"


def _section(kea="3.0.5", svc="dhcp4"):
    """A healthy pair to change by hand: a shared network with a subnet in it, and one beside it."""
    for _sec, r in of(kea, svc):
        for name, file, live in r["healthy"]:
            if name.startswith("one valid-lifetime 0"):
                return json.loads(json.dumps(file)), json.loads(json.dumps(live))
    raise AssertionError("no such pair")


@pytest.mark.parametrize("kea, svc", KEAS, ids=IDS)
def test_a_lifetime_pinned_at_a_subnet_is_named(kea, svc):
    """(Reader C1) The file gives the three numbers at the top, and another program pinned the running subnet to one: each bound equals the lifetime in force there, and is no default."""
    sub = "subnet" + svc[-1]
    for life in ("valid-lifetime", "preferred-lifetime")[: 2 if svc == "dhcp6" else 1]:
        file, live = _section(kea, svc)
        f, g = file[svc.capitalize()], live[svc.capitalize()]
        for where in (f, g, g[sub][0], g["shared-networks"][0], g["shared-networks"][0][sub][0]):
            where.update({f"min-{life}": 1000, life: 2000, f"max-{life}": 3000})
        assert not [x for x in asked(kea, svc, live, file) if life in x]
        for entry in (g[sub][0], g["shared-networks"][0]):
            held = dict(entry)
            entry.update({f"min-{life}": 2000, f"max-{life}": 2000})
            said = asked(kea, svc, live, file)
            assert any(x.startswith(f"min-{life} at") for x in said) and any(
                x.startswith(f"max-{life} at") for x in said
            )
            entry.update(held)


@pytest.mark.parametrize(
    "key", ["ddns-qualifying-suffix", "ddns-generated-prefix", "hostname-char-set", "hostname-char-replacement"]
)
def test_an_empty_string_is_a_value(key):
    """(Reader C1) "" under a value of the scope above is not "nothing": a daemon that holds it where the file says nothing has it named."""
    file, live = _section()
    live["Dhcp4"]["subnet4"][0][key] = ""
    assert [x for x in asked("3.0.5", "dhcp4", live, file) if x.startswith(key)]


@pytest.mark.parametrize("kea, svc", KEAS, ids=IDS)
def test_a_value_taken_from_above_that_kea_does_not_show_is_named(kea, svc):
    """The file sets a key at a scope, and another program took it out of the running one: Kea answers nothing there and hands out the value of the scope above (a rule of host names, for example, where the
    file has "" at the subnet). The `unshown` rows are the places where a real Kea showed the key each time a file had it."""
    rows, sec, sub = only.rows(kea, svc), svc.capitalize(), "subnet" + svc[-1]
    shown, taken = set(), set()

    def walk(live, said, place, above):
        said = only._names.renamed(said, only._names.OLDER)
        for key in {*said, *(k for scope in above for k in scope)}:
            if f"{place}.{key}" in rows.unshown:
                if key in said:
                    assert key in live, f"{place}.{key}: the file says it and Kea does not show it"
                    shown.add(f"{place}.{key}")
                else:
                    assert key not in live, f"{place}.{key}: taken from above, and Kea shows it"
                    taken.add(f"{place}.{key}")
        for key in ("shared-networks", sub, "pools", "pd-pools"):
            for entry, mine in zip(
                live.get(key, []), only._partners(key, live.get(key, []), said.get(key, []), svc), strict=True
            ):
                walk(entry, mine, f"{place}.{key}[]".lstrip("."), (*above, said))

    for _sec, r in of(kea, svc):
        for _name, file, live in r["healthy"] + [x for pool in r["pools"] for x in pool]:
            walk(live[sec], file[sec], "", ())
    assert shown == rows.unshown, sorted(rows.unshown - shown)
    assert len(taken) > 50

    for key, above, here in (
        ("hostname-char-set", "[^a-z]", ""),
        ("ddns-qualifying-suffix", "a.test", "b.test"),
        ("ddns-send-updates", True, False),
    ):
        file, live = _section(kea, svc)
        for where in (file[sec], live[sec]):
            where[key] = above
        file[sec][sub][0][key] = here
        said = asked(kea, svc, live, file)
        assert len(said) == 1 and said[0].startswith(f"{key} at subnet "), said
        live[sec][sub][0][key] = here
        assert asked(kea, svc, live, file) == [], "the control: the running subnet has what the file has"
        del live[sec][sub][0][key]
        file[sec][sub][0][key] = above
        assert asked(kea, svc, live, file) == [], "the same value from above ends nothing"


def test_nothing_is_let_through_by_its_kind():
    """(R2) The default is "differs": an empty text, list or object, zero and false are named like any other value where no row lets them through."""
    for value in ("", [], {}, 0, False, None, 0.0):
        assert only.places({"some-key": value}, {}, "dhcp4", only.rows("3.0.5", "dhcp4")) == ["some-key"], value
        assert only.places({"k": value}, {"k": "x"}, "dhcp4", only.rows("3.0.5", "dhcp4")) == ["k"], value


def test_a_kea_nobody_recorded():
    assert only.rows(None, "dhcp4") is None
    assert only.rows("", "dhcp4") is None and only.rows("2.6.1", "dhcp4") is None and only.rows("3.0.5", "d2") is None
    assert only.rows("3.1.0", "dhcp4") is only.rows("3.1.0", "dhcp4")
    assert only.rows("3.1.0", "dhcp4").written == only.rows("3.0.5", "dhcp4").written
    file, live = _section()
    assert only.places(live["Dhcp4"], file["Dhcp4"], "dhcp4", None), "without rows every default is named"


# ── one entry more, of every kind: what it is called, and which entry of the file it is ─────────────────────────────────


#: (the list, where it stands, an entry the file and Kea both have, one only the running Kea has, its words)
KINDS = {
    "subnet": (
        "subnet4",
        {"id": 1, "subnet": "10.1.0.0/24"},
        {"id": 2, "subnet": "10.2.0.0/24"},
        "subnet 2 (10.2.0.0/24)",
    ),
    "subnet without a number": (
        "subnet4",
        {"id": 1, "subnet": "10.1.0.0/24"},
        {"subnet": "10.2.0.0/24"},
        "a subnet (10.2.0.0/24)",
    ),
    "subnet nobody can read": ("subnet4", {"id": 1, "subnet": "10.1.0.0/24"}, {"id": True, "subnet": "x"}, "a subnet"),
    "network": ("shared-networks", {"name": "a"}, {"name": "b"}, "shared network b"),
    "class": ("client-classes", {"name": "a"}, {"name": "b"}, "client class b"),
    "logger": ("loggers", {"name": "kea-dhcp4"}, {"name": "kea-dhcp4.leases"}, "logger kea-dhcp4.leases"),
    "hook": ("hooks-libraries", {"library": "/x/a.so"}, {"library": "/x/b.so"}, "hook library b.so"),
    "option by code": ("option-data", {"code": 6, "data": "x"}, {"code": 7, "data": "x", "space": "dhcp4"}, "option 7"),
    "option by name": ("option-data", {"name": "a", "data": "x"}, {"name": "b", "data": "x"}, "option b"),
    "option of a space": (
        "option-data",
        {"code": 1, "data": "x", "space": "v"},
        {"code": 1, "data": "x", "space": "w"},
        "option 1 of w",
    ),
    "definition": ("option-def", {"code": 222}, {"code": 223}, "the definition of option 223"),
    "socket": (
        "control-sockets",
        {"socket-type": "http", "socket-port": 1},
        {"socket-type": "http", "socket-port": 2},
        "a control socket",
    ),
    "reservation": (
        "reservations",
        {"hw-address": "0a:00:00:00:00:01"},
        {"hw-address": "0a:00:00:00:00:02"},
        "a reservation",
    ),
    "reservation of another kind": (
        "reservations",
        {"hw-address": "0a:00:00:00:00:01"},
        {"client-id": "0a:00:00:00:00:01"},
        "a reservation",
    ),
}
IN_A_SUBNET = {
    "pool": (
        "pools",
        {"pool": "10.1.0.10 - 10.1.0.20"},
        {"pool": "10.1.0.30 - 10.1.0.40"},
        "a pool at subnet 1 (10.1.0.0/24)",
    ),
    "delegated prefix": (
        "pd-pools",
        {"prefix": "2001:db8::", "prefix-len": 40},
        {"prefix": "2001:db8::", "prefix-len": 41},
        "a delegated-prefix pool at subnet 1 (10.1.0.0/24)",
    ),
    "option": ("option-data", {"code": 6, "data": "x"}, {"code": 7, "data": "x"}, "option 7 at subnet 1 (10.1.0.0/24)"),
}


@pytest.mark.parametrize("kind", [*KINDS, *IN_A_SUBNET])
def test_an_entry_more_is_named_for_what_it_is_wherever_it_stands(kind):
    """The file's entry is found by what it IS and not by where it stands in the list, and what is named is the other one; what only the FILE has is no business of this question."""
    key, ours, theirs, words = (KINDS | IN_A_SUBNET)[kind]

    def doc(*entries):
        inner = {key: [dict(e) for e in entries]}
        return {"subnet4": [{"id": 1, "subnet": "10.1.0.0/24", **inner}]} if kind in IN_A_SUBNET else inner

    def ask(running, said):
        return only.places(running, said, "dhcp4", only.NO_ROWS), only.places(
            running, said, "dhcp4", only.NO_ROWS, entries=True
        )

    assert ask(doc(theirs, ours), doc(ours)) == ([words], [words])
    assert ask(doc(ours, theirs), doc(ours)) == ([words], [words])
    assert ask(doc(theirs, ours), doc(ours, theirs)) == ([], [])
    assert ask(doc(theirs), doc(ours, theirs)) == ([], [])
    assert ask(doc(ours, ours), doc(ours)) == ([_of(key, ours, kind)], [_of(key, ours, kind)])


def _of(key, entry, kind):
    at = " at subnet 1 (10.1.0.0/24)" if kind in IN_A_SUBNET else ""
    return only._entry_words(key, entry, at)


def test_one_entry_is_the_same_one_in_another_spelling():
    """A pool, a prefix, a subnet and an identifier are found by what they say; then the spelling is a row's to allow, and it is the KEY that is named and not the entry."""
    say = {
        "subnet4": [
            {
                "id": 1,
                "subnet": "10.1.0.0/24",
                "pools": [{"pool": "10.1.0.0/28"}],
                "reservations": [{"hw-address": "0A:00:00:00:00:01"}],
            }
        ]
    }
    run = {
        "subnet4": [
            {
                "id": 1,
                "subnet": "10.1.0.0/24",
                "pools": [{"pool": "10.1.0.0-10.1.0.15"}],
                "reservations": [{"hw-address": "0a:00:00:00:00:01"}],
            }
        ]
    }
    at = "subnet 1 (10.1.0.0/24)"
    assert only.places(run, say, "dhcp4", only.NO_ROWS) == [
        f"pool at a pool at {at}",
        f"hw-address at a reservation at {at}",
    ]
    assert only.places(run, say, "dhcp4", only.NO_ROWS, entries=True) == []


def test_two_entries_of_one_option_are_told_apart_by_their_classes():
    def option(classes, data):
        return {"code": 6, "data": data, "client-classes": classes}

    said = {"option-data": [option(["a"], "1"), option(["b"], "2")]}
    assert only.places({"option-data": [option(["b"], "2"), option(["a"], "1")]}, said, "dhcp4", only.NO_ROWS) == []
    assert only.places({"option-data": [option(["b"], "1"), option(["a"], "1")]}, said, "dhcp4", only.NO_ROWS) == [
        "data at option 6"
    ]


def test_shapes_nobody_writes_are_differences_and_never_an_error():
    cases = [
        ({"option-data": ["x", {"code": 6}]}, {"option-data": [{"code": 6}]}),
        ({"option-data": [{"code": 6}, {"code": 7}]}, {"option-data": ["x", {"code": 7}]}),
        ({"subnet4": [["x"]]}, {"subnet4": [{"id": 1}]}),
        ({"subnet4": [{"id": 1, "subnet": 5}]}, {"subnet4": []}),
        ({"reservations": [{"hw-address": "zz"}]}, {"reservations": [{"hw-address": "yy"}]}),
        ({"renew-timer": 1}, {"renew-timer": True}),
        ({"authoritative": True}, {"authoritative": 1}),
        ({"loggers": {"a": 1}}, {"loggers": []}),
        ({"dhcp-ddns": "x"}, {"dhcp-ddns": {"a": 1}}),
        ({"option-data": [{"name": "b"}]}, {"option-data": [{"code": 6}]}),
        ({"option-data": [{"code": True, "name": "b"}]}, {"option-data": []}),
        (
            {"hooks-libraries": [{"library": "a", "parameters": {"l": ["x"]}}]},
            {"hooks-libraries": [{"library": "a", "parameters": {"l": ["y"]}}]},
        ),
        ({"user-context": "x"}, {"user-context": {"a": 1}}),
        ({"pools": [{"pool": "10.1.0.1 - 10.1.0.2"}]}, {"pools": ["x"]}),
        ({"user-context": {"a": 1}}, {"user-context": "x", "comment": "c"}),
        ({"things": [1]}, {"things": "x"}),
        ({"things": "x"}, {"things": [1]}),
        (
            {"hooks-libraries": [{"library": "a", "parameters": {"l": 1}}]},
            {"hooks-libraries": [{"library": "a", "parameters": {"l": {"m": 1}}}]},
        ),
        (
            {"hooks-libraries": [{"library": "a", "parameters": {"l": [1]}}]},
            {"hooks-libraries": [{"library": "a", "parameters": {"l": 1}}]},
        ),
        (
            {"hooks-libraries": [{"library": "a", "parameters": {"l": 1}}]},
            {"hooks-libraries": [{"library": "a", "parameters": {"l": [1]}}]},
        ),
        ({"user-context": {"a": 1}}, {"user-context": "x"}),
        ({"things": [{"a": 1}]}, {"things": ["x"]}),
        (
            {"hooks-libraries": [{"library": "a", "parameters": {"a": {"b": 1}}}]},
            {"hooks-libraries": [{"library": "a", "parameters": {"a": "b"}}]},
        ),
    ]
    for running, said in cases:
        assert only.places(running, said, "dhcp4", only.NO_ROWS), (running, said)
    assert only.places({"option-data": ["x", {"code": 6}]}, {"option-data": [{"code": 6}]}, "dhcp4", only.NO_ROWS) == [
        "an entry of option-data"
    ]
    assert only.places({"things": [{"a": 1}, {"b": 1}]}, {"things": [{"a": 1}]}, "dhcp4", only.NO_ROWS) == [
        "an entry of things"
    ]


def test_a_name_in_the_list_is_printable_and_cut():
    def words(name):
        return only.places({"client-classes": [{"name": name}]}, {}, "dhcp4", only.NO_ROWS)

    assert words("a" * 40) == ["client class " + "a" * 40]
    assert words("a" * 41) == ["client class " + "a" * 40 + "..."]
    assert words("a\n\x1bb") == ["client class ab"]
    assert only.places({"option-data": [{"code": True, "name": "b"}]}, {}, "dhcp4", only.NO_ROWS) == ["option b"]


def test_a_place_is_listed_once():
    pools = [{"pool": "10.1.0.1 - 10.1.0.2"}, {"pool": "10.1.0.3 - 10.1.0.4"}]
    running = {"subnet4": [{"id": 1, "subnet": "10.1.0.0/24", "pools": pools}]}
    assert only.places(running, {"subnet4": [{"id": 1, "subnet": "10.1.0.0/24"}]}, "dhcp4", only.NO_ROWS) == [
        "a pool at subnet 1 (10.1.0.0/24)"
    ]


def test_a_spelling_row_is_about_two_texts_and_bytes_only_where_both_say_bytes():
    rows = only.Rows({"spelled": {"at": "address", "option-data[].data": "bytes"}}, {})
    assert only.places({"at": "0.0.0.5"}, {"at": 5}, "dhcp4", rows) == ["at"]
    assert only.places({"at": 5}, {"at": "0.0.0.5"}, "dhcp4", rows) == ["at"]

    def option(data, **more):
        return {"option-data": [{"code": 43, "data": data, **more}]}

    raw = {"csv-format": False}
    assert only.places(option("0A0B", **raw), option("0a0b", **raw), "dhcp4", rows) == []
    assert only.places(option("0A0B", **raw), option("0a0b"), "dhcp4", rows) == [
        "data at option 43",
        "csv-format at option 43",
    ]
    assert only.places(option("0A0B"), option("0a0b"), "dhcp4", rows) == ["data at option 43"]


def test_an_option_entry_that_shares_no_name_and_no_code_is_another_one():
    assert only.places({"option-data": [{"name": "b"}]}, {"option-data": [{"code": 6}]}, "dhcp4", only.NO_ROWS) == [
        "option b"
    ]


def test_what_this_question_does_not_see():
    """Registered (INV-016): `csv-format` of an option that shows no value. And what only the file says is not its business, at a key Kea shows wherever it is set either."""

    def option(**more):
        return {"option-data": [{"code": 43, **more}]}

    assert only.places(option(**{"csv-format": False}), option(**{"csv-format": True}), "dhcp4", only.NO_ROWS) == []
    assert only.places(
        option(**{"csv-format": False}, data="x"), option(**{"csv-format": True}, data="x"), "dhcp4", only.NO_ROWS
    ) == ["csv-format at option 43"]
    rows = only.Rows({"unshown": ["subnet4[].k"]}, {})
    subnet = {"id": 1, "subnet": "10.1.0.0/24"}
    running, file = {"subnet4": [dict(subnet)]}, {"subnet4": [{**subnet, "k": 1}]}
    assert only.places(running, file, "dhcp4", rows) == [], (
        "no scope above says it: nothing the running Kea has would end"
    )
    assert only.places({**running, "k": 2}, {**file, "k": 2}, "dhcp4", rows) == ["k at subnet 1 (10.1.0.0/24)"]
    assert only.places({**running, "k": 1}, {**file, "k": 1}, "dhcp4", rows) == []


def test_an_entry_nobody_can_read_is_not_every_other_one_and_an_option_for_other_classes_is_the_same_option():
    assert only.places({"pools": [{"pool": "zz"}]}, {"pools": [{"pool": "yy"}]}, "dhcp4", only.NO_ROWS) == ["a pool"]
    one, other = ({"option-data": [{"code": 6, "client-classes": [name]}]} for name in "ab")
    assert only.places(one, other, "dhcp4", only.NO_ROWS) == ["client-classes at option 6"]
    rows = only.Rows({"objects": ["hooks-libraries[].parameters.x"]}, {})
    hook = {"library": "a", "parameters": {"y": 1}}
    more = {"library": "a", "parameters": {"y": 1, "x": {}}}
    assert only.places({"hooks-libraries": [more]}, {"hooks-libraries": [hook]}, "dhcp4", rows) == [
        "parameters at hook library a"
    ]
    inner = {"library": "a", "parameters": {"y": 1, "x": {"z": 1}}}
    assert only.places({"hooks-libraries": [inner]}, {"hooks-libraries": [hook]}, "dhcp4", rows) == [
        "parameters at hook library a"
    ]


def test_a_list_the_file_does_not_have_at_all_is_its_entries():
    net = {"id": 7, "subnet": "10.7.0.0/24"}
    asked = only._Asked(only.NO_ROWS, "dhcp4")
    asked.objects({"subnet4": [net]}, {}, "", "", ())
    assert asked.places and asked.entries == asked.places == ["subnet 7 (10.7.0.0/24)"]


# ── the edges, pinned by name ─────────────────────────────────────────────────────────────────────────────────────────


def edge(kea, svc, running, file):
    """What is named where Kea runs the recorded file `running` and its file is the recorded `file`."""
    pairs = {
        name: (said, live)
        for r in EDGES
        if (r["kea"], r["svc"]) == (kea, svc)
        for p in r["pools"]
        for name, said, live in p
    }
    return asked(kea, svc, pairs[running][1], pairs[file][0])


@pytest.mark.parametrize("kea, svc", KEAS, ids=IDS)
def test_the_scope_above_is_the_nearest_one(kea, svc):
    """Kea runs the suffix of the network; the file gives the subnet the one of the top, and that ends the network's there."""
    at = "the scope in between: a.test. b.test. "
    assert [x.split(" (")[0] for x in edge(kea, svc, at + "None", at + "a.test.")] == [
        "ddns-qualifying-suffix at subnet 1"
    ]
    assert edge(kea, svc, at + "None", at + "b.test.") == []


@pytest.mark.parametrize("kea, svc", KEAS, ids=IDS)
def test_a_file_with_both_names_says_the_older_one(kea, svc):
    """`check-with-dhcid` and then `ddns-use-conflict-resolution: false`: Kea runs the second. A running Kea with the first has what the file ends, and until this test nothing was named."""
    assert edge(kea, svc, "both names: top", "both names: top") == []
    assert edge(kea, svc, "both names: top, true", "both names: top") == ["ddns-conflict-resolution-mode"]
    assert edge(kea, svc, "both names: subnet, the newer", "both names: subnet") == []


def test_what_a_class_does_not_say_of_its_lifetime():
    """A lifetime a class does not say is the one bound it has. No Kea takes both bounds without it (`refused`), and none shows a bound the class does not say: the order is held here alone."""
    for r in EDGES:
        assert "a class valid-lifetime: min max" in r["refused"]
    life, low, high = "valid-lifetime", "min-valid-lifetime", "max-valid-lifetime"
    given = lambda key, own: only._lifetime(key, ({life: 9}, own), 7200, True)  # noqa: E731
    assert given(life, {high: 3}) == 3 and given(life, {low: 1}) == 1 and given(life, {low: 1, high: 3}) == 1
    assert given(high, {low: 1, life: 2}) == 2 and given(life, {}) is only._ABSENT


@pytest.mark.parametrize("kea", sorted({k for k, _svc in KEAS}))
def test_an_option_with_no_value_is_still_asked_whether_it_is_always_sent(kea):
    at = "an option with no value: "
    for flag, key in (("always", "always-send"), ("never", "never-send")):
        assert edge(kea, "dhcp4", at + flag, at + "plain") == [f"{key} at option 43 at subnet 1 (10.1.0.0/24)"]


@pytest.mark.parametrize("kea, svc", KEAS, ids=IDS)
def test_an_odd_digit_has_a_leading_zero_and_not_one_behind_it(kea, svc):
    assert edge(kea, svc, "bytes: 123", "bytes: 0123") == [] == edge(kea, svc, "bytes: 0x1", "bytes: 1")
    assert [x.split(" at ")[0] for x in edge(kea, svc, "bytes: 123", "bytes: 1230")] == ["data"]


@pytest.mark.parametrize("kea", sorted({k for k, _svc in KEAS}))
def test_two_names_of_one_mac_source_and_two_sources(kea):
    at = "names of one source: "
    assert edge(kea, "dhcp6", at + "client-link-addr-option", at + "rfc6939") == []
    assert edge(kea, "dhcp6", at + "remote-id", at + "rfc6939") == ["mac-sources"]


# ── the registered limits (INV-016): a fix turns these red, and the registration goes with it ─────────────────────────

LISTS = {
    "client-classes": [{"name": "a"}, {"name": "b"}],
    "subnet4": [{"id": 1, "subnet": "10.1.0.0/24"}, {"id": 2, "subnet": "10.2.0.0/24"}],
    "shared-networks": [{"name": "x"}, {"name": "y"}],
    "pools": [{"pool": "10.1.0.1-10.1.0.5"}, {"pool": "10.1.0.9-10.1.0.12"}],
    "reservations": [{"hw-address": "0a:00:00:00:00:01"}, {"hw-address": "0a:00:00:00:00:02"}],
    "option-data": [{"code": 6, "data": "10.0.0.1"}, {"code": 15, "data": "a"}],
    "option-def": [{"name": "p", "code": 224}, {"name": "q", "code": 225}],
    "hooks-libraries": [{"library": "/h/a.so"}, {"library": "/h/b.so"}],
    "loggers": [{"name": "kea-dhcp4"}, {"name": "kea-dhcp4.x"}],
    "control-sockets": [{"socket-type": "unix"}, {"socket-type": "http", "socket-port": 1}],
}


@pytest.mark.parametrize("key", sorted(LISTS))
def test_limit_the_order_of_a_list_of_objects_is_not_seen(key):
    """Two classes another program swapped in the running Kea are the file's again after the reload, and a client in both gets the other one's lifetime (real Kea, and the same with 7.4.3)."""
    assert only.places({key: LISTS[key][::-1]}, {key: LISTS[key]}, "dhcp4", only.NO_ROWS) == []


@pytest.mark.parametrize("kea, svc", KEAS, ids=IDS)
def test_limit_the_order_of_classes_on_real_kea(kea, svc):
    assert edge(kea, svc, "the order of classes: b a", "the order of classes: a b") == []


def test_control_the_order_of_plain_values_is_seen():
    assert only.places({"k": ["b", "a"]}, {"k": ["a", "b"]}, "dhcp4", only.NO_ROWS) == ["k"]


@pytest.mark.parametrize("key", sorted(LISTS))
def test_limit_what_the_file_has_and_kea_does_not_is_not_seen(key):
    """The other direction, by design: a class another program took out of the running Kea comes back with the reload (real Kea, and the same with 7.4.3)."""
    assert only.places({key: LISTS[key][:1]}, {key: LISTS[key]}, "dhcp4", only.NO_ROWS) == []

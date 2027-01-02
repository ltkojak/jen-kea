"""
tests/kea_compat/test_q291_standard_options.py
───────────────────────────────────────────────
(Q291, row RL, D-I1) The SOURCE of `tests/vectors/q291_standard_options.json`, and through it the proof of `jen/data/kea_standard_options.json`: Kea's own
table of standard option names, asked of the real daemon.

Until 7.4.3 Jen knew a code for the option names of its own catalog only (63 of kea-dhcp4's 125, 22 of kea-dhcp6's 76). An entry written by name alone,
which is how a person types `root-path` or `v4-captive-portal` into a file, had no code for Jen, so the same option written by code on a second server
(which is how `config-get` answers it) was another option: the import check of 7.4.3 refused the pair and said "not set" of a value that was set. The data
file is Kea's whole table, made from Kea's source (`src/lib/dhcp/std_option_defs.h` and `docsis3_option_defs.h` at the tags 3.0.5, 3.2.1 and 3.3.4); a
table copied from a header is only as right as the copy, so this row gives EVERY name of it to the running daemon, alone and with no code, and reads the
code the daemon's own `config-get` answers. `record(ask, service)` is the whole recording and takes one function (`ask(command, arguments) -> reply`), so
the compat job asks the daemon over HTTP, and the lane that made the vector asked the unix socket of real daemons in a private namespace with this code.

The row FAILS when the daemon's answers differ from the vector of its minor or from the data file (a Kea release that adds, renames or renumbers a
standard option is caught by the weekly run); with no vector for the minor it writes its answers into `KEA_COMPAT_STANDARD_OUT` (a directory) and fails,
so the record is made from the artifact and never by hand. Two controls show the row measures the daemon and not the table: a name that is nobody's is
refused, and a standard name given with another option's code is refused.

Which workflow step runs it: "Configuration over the API on daemons of their own" (`-m kea_write`), against the write step's OWN daemons and never the
leg's: `kea4w` (KEA_COMPAT_URL4W) and `kea6w` (KEA_COMPAT_URL6W). Every test of this file sends `config-set`, so none of it runs in the leg's main pytest
step, which is read-only against Kea. Every test skips, with its reason, unless the URL of its daemon is set, and starts from the document its daemon
started with and puts it back. A reply of a daemon is never printed whole: a `config-get` reply can carry a password.
"""

import json
import os
import pathlib

import pytest

from jen.services import dhcp_options as opts
from jen.services import kea_api_config as api
from tests.kea_compat import own_daemons as own

OUT = os.environ.get("KEA_COMPAT_STANDARD_OUT", "")
VECTOR = pathlib.Path(__file__).resolve().parents[1] / "vectors" / "q291_standard_options.json"
SECTION = {"dhcp4": "Dhcp4", "dhcp6": "Dhcp6"}
OWN_SPACE = {"dhcp4": "dhcp4", "dhcp6": "dhcp6"}

pytestmark = pytest.mark.kea_write

# one value Kea takes for each type of a definition; the first that the daemon takes is used (a second is there for the types a first can be wrong for)
ONE = {
    "ipv4-address": ["10.0.0.1"],
    "ipv6-address": ["2001:db8::1"],
    "uint8": ["1"],
    "uint16": ["1500"],
    "uint32": ["4491"],
    "int8": ["-5"],
    "int16": ["-5"],
    "int32": ["-5"],
    "boolean": ["true"],
    "string": ["abc"],
    "fqdn": ["a.example"],
    "binary": ["0A0B0C"],
    "tuple": ["abc"],
    "ipv6-prefix": ["2001:db8::/64"],
    "psid": ["3/4"],
}
# the options Kea reads with a parser of their own, or whose record is not what its fields say
BY_NAME = {
    "vivco-suboptions": ["4491, 03616263"],
    "vendor-class": ["4491, 0003616263"],
    "classless-static-route": ["10.9.0.0/16 - 10.0.0.1"],
    "v4-dnr": ["1, dot1.example.org., 10.0.0.1, alpn=dot"],
    "v6-dnr": ["1, dot1.example.org., 2001:db8::1, alpn=dot"],
}


def samples(name, spec):
    """The `data` texts to try for one standard option, by the type the table gives it; `[""]` for one that takes no value."""
    _code, kind, array, record, _encapsulates = spec
    if kind == "empty":
        return [""]
    if name in BY_NAME:
        return BY_NAME[name]
    if kind == "record":
        fields = [ONE.get(field, ["1"])[0] for field in record]
        return [", ".join(fields), ", ".join([*fields, fields[-1]])] if array else [", ".join(fields)]
    one = ONE.get(kind, ["1"])
    return [one[0], ", ".join([one[0], one[0]])] if array else list(one)


def entry(service, space, name, data):
    made = {"name": name}
    if space != OWN_SPACE[service]:
        made["space"] = space
    if data != "":
        made["data"] = data
    return made


def table_of(version, service):
    """`{space: {name: [code, type, array, record types, encapsulates]}}` of the data file for a Kea version, None for a minor it does not hold."""
    minor = ".".join(str(version).split(".")[:2])
    held = json.loads(opts.KEA_STANDARD_FILE.read_text(encoding="utf-8")).get(minor)
    return None if held is None else held[service]


def record(ask_fn, service):
    """`{"version", "minor", "names": {"space:name": code or None}, "refused": {...}, "controls": {...}}` from a daemon `ask_fn(command, arguments)`
    answers: each standard name of the data file given ALONE, and the code the daemon's `config-get` answers for it. The daemon's own configuration
    is put back in every case."""
    section = SECTION[service]
    version_reply = ask_fn("version-get", None)
    m = api._VERSION.search(
        str((version_reply.get("arguments") or {}).get("extended") or version_reply.get("text") or "")
    )
    assert m, f"version-get gave no version: {str(version_reply)[:200]}"
    minor = f"{m.group(1)}.{m.group(2)}"
    table = table_of(m.group(0), service)
    assert table is not None, (
        f"jen/data/kea_standard_options.json holds no table for Kea {minor}: make it from that release's std_option_defs.h"
    )
    original = ask_fn("config-get", None)
    assert original.get("result") == 0, "the daemon did not answer config-get"
    mine = original["arguments"][section]
    names, refused, controls = {}, {}, {}

    def given(option):
        return ask_fn("config-set", {section: dict(mine, **{"option-data": [option]})})

    try:
        for space, by_name in sorted(table.items()):
            for name, spec in sorted(by_name.items()):
                key, why = f"{space}:{name}", ""
                names[key] = None
                for data in samples(name, spec):
                    reply = given(entry(service, space, name, data))
                    if reply.get("result") != 0:
                        why = str(reply.get("text", ""))[:160]
                        continue
                    running = ask_fn("config-get", None)
                    assert running.get("result") == 0
                    back = [
                        o
                        for o in running["arguments"][section].get("option-data", [])
                        if o.get("name") == name and o.get("space") == space
                    ]
                    assert len(back) == 1, f"{key}: config-get answered {len(back)} entries of that name"
                    names[key] = back[0].get("code")
                    break
                if names[key] is None:
                    refused[key] = why
        # the controls: the daemon is asked, not the table
        first, second = sorted(table[OWN_SPACE[service]].items(), key=lambda item: item[1][0])[:2]
        nobody = given({"name": "q291-no-such-option", "data": "1"})
        controls["a name that is nobody's"] = nobody.get("result")
        swapped = given(dict(entry(service, OWN_SPACE[service], first[0], samples(*first)[0]), code=second[1][0]))
        controls["a name with another option's code"] = swapped.get("result")
    finally:
        back = ask_fn("config-set", {section: mine})
        assert back.get("result") == 0, (
            f"the daemon's own configuration was not put back: {str(back.get('text', ''))[:200]}"
        )
    return {"version": m.group(0), "minor": minor, "names": names, "refused": refused, "controls": controls}


def check(got, service):
    """What a recording must say: every name answered, with the code the data file gives it; the two controls refused; and the vector of this minor
    the same."""
    table = table_of(got["version"], service)
    expected = {f"{space}:{name}": spec[0] for space, by_name in table.items() for name, spec in by_name.items()}
    if OUT:
        os.makedirs(OUT, exist_ok=True)
        with open(
            os.path.join(OUT, f"q291_standard_options_{got['minor']}_{service}.json"), "w", encoding="utf-8"
        ) as fh:
            json.dump({"kea": got["version"], "names": got["names"]}, fh, indent=1, sort_keys=True)
    assert got["refused"] == {}, f"the daemon took no value for: {got['refused']}"
    differs = {key: (expected[key], code) for key, code in got["names"].items() if expected[key] != code}
    assert differs == {}, f"(the data file's code, the daemon's): {differs}"
    assert got["controls"] == {"a name that is nobody's": 1, "a name with another option's code": 1}, got["controls"]
    vector = json.loads(VECTOR.read_text(encoding="utf-8"))
    assert got["minor"] in vector, (
        f"no vector for Kea {got['minor']}: the artifact ({OUT or 'set KEA_COMPAT_STANDARD_OUT'}) is the record"
    )
    assert vector[got["minor"]][service] == got["names"]


@pytest.fixture
def daemon(request):
    """The write step's own daemon of the service (`kea4w`, `kea6w`), on the document it started with, and put back after the test."""
    service = request.param
    if not own.configured(service):
        pytest.skip(
            f"the write step's own kea-{service} is not set (KEA_COMPAT_URL{service[-1]}W / KEA_COMPAT_CONF{service[-1]}W): "
            "the step that starts it exports them"
        )
    d = own.Own(service)
    assert d.put_back(), "the daemon is not on the document it started with, or does not serve"
    yield d
    d.put_back()


@pytest.mark.parametrize("daemon", ["dhcp4", "dhcp6"], indirect=True)
def test_RL_every_standard_option_name_means_the_code_the_data_file_says(daemon):
    """RL: each name of Kea's table, alone, on the real daemon. Control: the two refusals `check` asserts."""
    check(record(daemon.ask, daemon.service), daemon.service)

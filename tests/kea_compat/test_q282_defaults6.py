"""
tests/kea_compat/test_q282_defaults6.py
────────────────────────────────────────
(Q282, T12) The twin of row 12 of `test_config_write.py` for kea-dhcp6: the SOURCE of `jen/data/kea_defaults6_<major.minor>.json`.

`config-get` writes Kea's defaults out, so "the daemon runs a key the file does not say" is a deleted key only when that key is not one of them (`kea_api_config.file_in_daemon`). For kea-dhcp4 the
set is recorded per minor by row 12; until 7.4.0-beta.3 nothing was recorded for kea-dhcp6 and the reverse question was never asked of it (a key deleted from a kea-dhcp6 file read as agreement).
`record(ask)` is the whole recording and takes one function (`ask(command, arguments) -> reply`), so the compat job asks the daemon over HTTP and the pass that made the files asked the unix socket of
a real daemon in a private namespace with the very same code. TWO configurations are recorded and their additions united: a rich one (one of each structure Jen authors for IPv6: a global option, a
vendor option definition, a client class, a reservation, a pool and a delegated prefix with their options, a user-context, a bare sibling subnet, a shared network, DDNS keys) and a MINIMAL one
(the least Kea boots with: `interfaces-config` with no interface, a `memfile` lease database that persists nothing and the daemon's own control sockets - so each of the top-level keys it omits is
seen written out when the daemon writes it). Every key path that appeared and was not sent is a default; `config-get`'s `hash` is never sent back (`config-set` refuses a `hash` key). The daemon's own
configuration is put back at the end, whatever happened.

The row FAILS when a recorded vector for this minor exists and differs from the daemon's answer (a Kea release that adds a default is caught by the weekly run); with no recorded vector for the minor
it records the answer in `KEA_COMPAT_DEFAULTS6_OUT` (a directory) and fails, so the file is made from the artifact, never by hand. Then the controls row 12 has: the rich document is the daemon's, both
directions; a deletion from the file is a difference with its place named; a populated list deleted wholesale is one too; a scalar the operator deleted while the daemon runs another value is one.

Which workflow step runs it: "Configuration over the API on daemons of their own" (`-m kea_write`, its own results column `<tag>-write`), against the write step's OWN daemons and never the leg's: kea-dhcp6
is `kea6w` (KEA_COMPAT_URL6W) and kea-dhcp4 is `kea4w` (KEA_COMPAT_URL4W). Every test of this file sends `config-set`, so none of it runs in the leg's main pytest step (`-m kea_compat`), which is read-only
against Kea, nor in the three IPv6 steps that name their files. Every test skips, with its reason, unless the URL of its daemon is set. Each test starts from the document its daemon started with and puts
it back (`own_daemons.Own.put_back`), so the order of this file and of the other files of the step does not matter. A reply of a daemon is never printed whole: a `config-get` reply can carry a password.
"""

import copy
import json
import os

import pytest

from jen.services import kea_api_config as api
from tests.kea_compat import own_daemons as own
from tests.kea_compat import test_config_write as row12

OUT = os.environ.get("KEA_COMPAT_DEFAULTS6_OUT", "")

pytestmark = pytest.mark.kea_write


@pytest.fixture
def daemon6():
    """(Q282) The write step's own kea-dhcp6 (`kea6w`), on the document it started with, and put back after the test; the test skips unless the step exported its address."""
    if not own.configured("dhcp6"):
        pytest.skip(
            "KEA_COMPAT_URL6W / KEA_COMPAT_CONF6W not set - the step 'Start kea-dhcp6 for the write step' starts the daemon this file writes to"
        )
    d = own.Own("dhcp6")
    assert d.put_back(), "the daemon is not on the document it started with, or does not serve"
    yield d
    d.put_back()


@pytest.fixture
def daemon4():
    """(Q282) The write step's own kea-dhcp4 (`kea4w`), on the document it started with, and put back after the test."""
    if not own.configured("dhcp4"):
        pytest.skip(
            "KEA_COMPAT_URL4W / KEA_COMPAT_CONF4W not set - the step 'Start kea-dhcp4 for the write step' starts the daemon this file writes to"
        )
    d = own.Own("dhcp4")
    assert d.put_back(), "the daemon is not on the document it started with, or does not serve"
    yield d
    d.put_back()


def minimal6(own):
    """The LEAST Kea 3.x boots kea-dhcp6 with: `interfaces-config` with an empty list, a `memfile` `lease-database` that persists nothing and the daemon's own control sockets (the API this row speaks over)
    - and no `subnet6`, no `loggers`, no `hooks-libraries`, no `hosts-database`, no `valid-lifetime`. A key every recording sends can never be recorded as a default; this one omits them."""
    minimal = {
        "interfaces-config": {"interfaces": []},
        # (a daemon that opens no socket has no interface to make a DUID from: a fixed identifier, the one `test_config_write._dhcp6_config` uses)
        "server-id": {"type": "LL", "htype": 1, "identifier": "02aa00000002", "persist": False},
        "lease-database": {"type": "memfile", "persist": False},
    }
    for key in ("control-socket", "control-sockets"):
        if key in own:
            minimal[key] = copy.deepcopy(own[key])
    return minimal


def rich6(own):
    """The minimal document plus one of each structure Jen authors for IPv6, so the defaults Kea writes out for each are recorded. Nothing of it names a `comment` key (the daemon moves it into a
    `user-context`, which would be recorded as an addition) and nothing of it needs a hook library."""
    rich = minimal6(own)
    rich["valid-lifetime"] = 4000
    rich["preferred-lifetime"] = 3000
    # a logger as a person writes it: the defaults Kea writes into it (`flush`, `maxsize`...) are the ones a hand-written file lacks
    rich["loggers"] = [
        {"name": "kea-dhcp6", "output-options": [{"output": "/var/log/kea/kea-q282-defaults6.log"}], "severity": "INFO"}
    ]
    rich["option-def"] = [{"name": "q282-opt", "code": 250, "space": "dhcp6", "type": "string"}]
    rich["option-data"] = [
        {
            "name": "domain-search",
            "code": 24,
            "space": "dhcp6",
            "csv-format": True,
            "data": "example.com",
            "always-send": True,
        },
        {"name": "q282-opt", "data": "hello"},
        {"code": 21, "data": "sip.example.com"},  # (written by code alone: the daemon adds the name)
        {"code": 23, "data": "2001:db8::53"},
    ]
    rich["client-classes"] = [
        {
            "name": "q282-cpe",
            "test": "vendor-class[4491].exists",
            "option-data": [{"code": 7, "data": "10"}, {"code": 23, "data": "2001:db8::53"}],
        },
        {"name": "q282-voip", "test": "option[16].exists"},
    ]
    rich["subnet6"] = [
        {
            "id": 95,
            "subnet": "2001:db8:95::/64",
            # (a lifetime of its own beside the global one: the bounds Kea writes next to it then differ from the siblings', so no single value is recorded for them)
            "valid-lifetime": 5000,
            "preferred-lifetime": 2500,
            "user-context": {"note": "compat"},
            "evaluate-additional-classes": ["q282-voip"],
            "option-data": [{"code": 23, "data": "2001:db8::53"}],
            "pools": [
                {
                    "pool": "2001:db8:95::100 - 2001:db8:95::1ff",
                    "client-classes": ["q282-cpe"],
                    "option-data": [{"code": 24, "data": "pool.example.com"}],
                }
            ],
            "pd-pools": [
                {
                    "prefix": "2001:db8:9500::",
                    "prefix-len": 48,
                    "delegated-len": 56,
                    "excluded-prefix": "2001:db8:9500:ff::",
                    "excluded-prefix-len": 64,
                    "client-classes": ["q282-voip"],
                    "option-data": [{"code": 7, "data": "7"}],
                }
            ],
            "reservations": [
                # (Q288, MA) a reservation with options of its own, one written by code and one by name: what Kea writes into EACH is a default at
                # `subnet6[].reservations[].option-data[]`, which no recording had seen
                {
                    "duid": "00:03:00:01:aa:bb:cc:dd:ee:ff",
                    "ip-addresses": ["2001:db8:95::10"],
                    "option-data": [
                        {"code": 23, "data": "2001:db8::54"},
                        {"name": "domain-search", "data": "r.example.com"},
                    ],
                },
                {"hw-address": "aa:bb:cc:dd:ee:01", "ip-addresses": ["2001:db8:95::20"]},
            ],
            "relay": {"ip-addresses": ["2001:db8:95::1"]},
        },
        {
            "id": 97,
            "subnet": "2001:db8:97::/64",
            "pools": [{"pool": "2001:db8:97::100 - 2001:db8:97::1ff"}],
            "pd-pools": [{"prefix": "2001:db8:9700::", "prefix-len": 48, "delegated-len": 56}],
        },
        # (Q283, C12) a subnet with NO `pd-pools`, here and one in the shared network below: a key every subnet sends can never be recorded as a default, and Kea writes `pd-pools: []` into a subnet that has none
        {"id": 99, "subnet": "2001:db8:99::/64", "pools": [{"pool": "2001:db8:99::100 - 2001:db8:99::1ff"}]},
    ]
    rich["shared-networks"] = [
        {
            "name": "q282-campus",
            "interface-id": "vlan70",
            "option-data": [{"code": 24, "data": "campus.example.com"}],
            "subnet6": [
                {
                    "id": 98,
                    "subnet": "2001:db8:98::/64",
                    "pools": [{"pool": "2001:db8:98::100 - 2001:db8:98::1ff"}],
                    "pd-pools": [{"prefix": "2001:db8:9800::", "prefix-len": 48, "delegated-len": 56}],
                },
                {
                    "id": 100,
                    "subnet": "2001:db8:100::/64",
                    "pools": [{"pool": "2001:db8:100::100 - 2001:db8:100::1ff"}],
                },
            ],
        }
    ]
    # (Q288, MA) and the BARE forms, so what Kea writes into an object that said nothing is recorded: global reservations (one that says no address at all, one with an option), a reservation of a
    # subnet with no address, a subnet with no address pool (delegated prefixes only) at the top and in a shared network, and a shared network with no option
    rich["reservations"] = [
        {"duid": "00:03:00:01:aa:bb:cc:dd:ee:98"},
        {"duid": "00:03:00:01:aa:bb:cc:dd:ee:99", "option-data": [{"code": 23, "data": "2001:db8::55"}]},
    ]
    rich["subnet6"][0]["reservations"].append({"duid": "00:03:00:01:aa:bb:cc:dd:ee:97", "hostname": "q288-bare"})
    rich["subnet6"].append(
        {
            "id": 101,
            "subnet": "2001:db8:101::/64",
            "pd-pools": [{"prefix": "2001:db8:a100::", "prefix-len": 48, "delegated-len": 56}],
        }
    )
    rich["shared-networks"].append({"name": "q288-bare", "subnet6": [{"id": 102, "subnet": "2001:db8:102::/64"}]})
    rich["dhcp-ddns"] = {"enable-updates": False}
    rich["ddns-qualifying-suffix"] = "example.org"
    return rich


def record(ask_fn):
    """Everything the recording knows, from a daemon `ask_fn(command, arguments)` answers: `{"version", "vector": {kea, paths, populated, scalars}, "rich", "running", "minimal", "running_min", "contextual",
    "tested"}`. Raises AssertionError when the daemon refuses a candidate; the daemon's own configuration is put back in every case."""
    version_reply = ask_fn("version-get", None)
    m = api._VERSION.search(
        str((version_reply.get("arguments") or {}).get("extended") or version_reply.get("text") or "")
    )
    assert m, f"version-get gave no version: {str(version_reply)[:200]}"
    original = ask_fn("config-get", None)
    assert original.get("result") == 0, "the daemon did not answer config-get"
    own = original["arguments"]["Dhcp6"]
    rich, minimal = rich6(own), minimal6(own)
    tested = {}
    try:
        got = {}
        for name, doc in (("rich", rich), ("minimal", minimal)):
            checked = ask_fn("config-test", {"Dhcp6": doc})
            tested[name] = [checked.get("result"), str(checked.get("text", ""))[:200]]
            assert checked.get("result") == 0, f"the daemon refused the {name} candidate: {tested[name]}"
            applied = ask_fn("config-set", {"Dhcp6": doc})
            assert applied.get("result") == 0, (
                f"config-set of the {name} candidate: {str(applied.get('text', ''))[:200]}"
            )
            reply = ask_fn("config-get", None)
            assert reply.get("result") == 0
            got[name] = reply["arguments"]["Dhcp6"]
        populated, observed = {}, {}
        defaults = sorted(
            row12._added_by_the_daemon(rich, got["rich"], "", populated, observed)
            | row12._added_by_the_daemon(minimal, got["minimal"], "", populated, observed)
        )
        inherited = row12._inherited_scalar_paths(got["rich"]) | row12._inherited_scalar_paths(got["minimal"])
        scalars, contextual = row12._agreed_scalars(observed, inherited)
        vector = {
            "kea": m.group(0),
            "paths": defaults,
            "populated": row12._agreed_populated(populated),
            "scalars": scalars,
        }
    finally:
        back = ask_fn("config-set", {"Dhcp6": own})
        assert back.get("result") == 0, (
            f"the daemon's own configuration was not put back: {str(back.get('text', ''))[:200]}"
        )
    return {
        "version": m.group(0),
        "major": int(m.group(1)),
        "minor": int(m.group(2)),
        "vector": vector,
        "rich": rich,
        "running": got["rich"],
        "minimal": minimal,
        "running_min": got["minimal"],
        "contextual": contextual,
        "tested": tested,
        "own": own,
    }


def as_defaults(vector):
    paths = api.DefaultsSet(vector["paths"])
    paths.populated = vector["populated"]
    paths.scalars = vector["scalars"]
    return paths


def check_controls(got, paths):
    """The controls of row 12, over a recording (`record`'s answer, or the same four documents read from a file: `tests/test_q282_defaults6.py` runs this very function on the replies of real daemons).
    Raises AssertionError at the first that does not hold."""
    running, rich = got["running"], got["rich"]
    # control 1: the rich document is the daemon's, both directions
    assert api.file_in_daemon({"Dhcp6": rich}, {"Dhcp6": running}, "dhcp6", defaults=paths), api.difference_text(
        {"Dhcp6": rich}, {"Dhcp6": running}, "dhcp6", defaults=paths
    )
    # control 2: a deletion from the file is a difference, and the place is named
    for deletion in ("client-classes", "option-data", "shared-networks", "option-def"):
        gone = copy.deepcopy(rich)
        del gone[deletion]
        assert not api.file_in_daemon({"Dhcp6": gone}, {"Dhcp6": running}, "dhcp6", defaults=paths), deletion
    named = copy.deepcopy(rich)
    del named["client-classes"]
    assert "client-classes" in api.difference_text({"Dhcp6": named}, {"Dhcp6": running}, "dhcp6", defaults=paths)
    for key in ("option-data", "reservations", "pd-pools", "relay", "user-context"):
        gone = copy.deepcopy(rich)
        del gone["subnet6"][0][key]
        assert not api.file_in_daemon({"Dhcp6": gone}, {"Dhcp6": running}, "dhcp6", defaults=paths), f"subnet6[0].{key}"
    # control 3: the keys the daemon wrote out as defaults, left out of the minimal document, are not a difference
    assert api.file_in_daemon({"Dhcp6": got["minimal"]}, {"Dhcp6": got["running_min"]}, "dhcp6", defaults=paths), (
        api.difference_text({"Dhcp6": got["minimal"]}, {"Dhcp6": got["running_min"]}, "dhcp6", defaults=paths)
    )
    # control 4: a scalar the daemon runs at a value that is not Kea's default, deleted from the file, is a difference
    gone = copy.deepcopy(rich)
    del gone["valid-lifetime"]
    assert not api.file_in_daemon({"Dhcp6": gone}, {"Dhcp6": running}, "dhcp6", defaults=paths), "valid-lifetime"


def test_the_defaults_kea_dhcp6_writes_out(daemon6):
    got = record(daemon6.ask)
    vector = got["vector"]
    recorded = api.vector_path(got["major"], got["minor"], "dhcp6")
    if OUT:
        os.makedirs(OUT, exist_ok=True)
        with open(os.path.join(OUT, recorded.name), "w", encoding="utf-8") as fh:
            json.dump(vector, fh, indent=1, sort_keys=True)
            fh.write("\n")
    check_controls(got, as_defaults(vector))
    # the equality is asserted AFTER the controls: a vector not yet recorded must not hide whether they pass with the daemon's own answer
    assert recorded.exists(), (
        f"{recorded.name} is not recorded: the artifact ({OUT or 'set KEA_COMPAT_DEFAULTS6_OUT'}) is the record"
    )
    on_disk = json.loads(recorded.read_text(encoding="utf-8"))
    assert on_disk["paths"] == vector["paths"], {
        "added_by_the_daemon": sorted(set(vector["paths"]) - set(on_disk["paths"])),
        "gone_from_the_daemon": sorted(set(on_disk["paths"]) - set(vector["paths"])),
    }
    assert on_disk.get("populated") == vector["populated"]
    assert on_disk.get("scalars") == vector["scalars"]


# ── (Q282, T13) a subnet's lifetime edited over the API ──────────────────────────────────────────────────────────────────────────────────────────
# `config-get` writes `min-` and `max-valid-lifetime` (kea-dhcp6 also the preferred ones) into each subnet, each equal to the lifetime; `config-set` of a document whose lifetime ALONE changed is refused. Jen's
# edit functions (`kea_config_edit.patch_subnet4` / `patch_subnet6`, the ones the Edit pages call) move the bounds that are Kea's rendering of the lifetime with it. Each row: the control first (the lifetime
# alone, refused: if the daemon stops refusing it, the rule is no longer needed and the row says so), then Jen's function on the daemon's own document, which `config-test` and `config-set` accept. The daemon's own
# configuration is put back whatever happens.


def _lifetime_row(ask_fn, service):
    from jen.services import kea_config_edit as edit

    key, fam = ("Dhcp6", "subnet6") if service == "dhcp6" else ("Dhcp4", "subnet4")
    original = ask_fn("config-get", None)
    assert original.get("result") == 0
    own = original["arguments"][key]
    subnets = own.get(fam) or []
    candidates = [
        s
        for s in subnets
        if "valid-lifetime" in s and s.get("min-valid-lifetime") == s["valid-lifetime"] == s.get("max-valid-lifetime")
    ]
    if not candidates:
        pytest.skip(
            f"the daemon's own subnets carry no min/max-valid-lifetime equal to their lifetime: {[sorted(s) for s in subnets][:1]}"
        )
    sub = candidates[0]
    wanted = sub["valid-lifetime"] + 1000
    try:
        control = copy.deepcopy(own)
        next(s for s in control[fam] if s["id"] == sub["id"])["valid-lifetime"] = wanted
        refused = ask_fn("config-test", {key: control})
        assert refused.get("result") != 0 and "is not between min-valid-lifetime" in str(refused.get("text", "")), (
            f"the control: the lifetime alone is accepted now - {str(refused.get('text', ''))[:160]}"
        )
        if service == "dhcp6":
            fields = {"new_preferred": "", "new_valid": str(wanted)}
            cfg, changed = edit.patch_subnet6(
                {key: copy.deepcopy(own)}, sub["id"], "", [], fields["new_preferred"], fields["new_valid"], "", "", ""
            )
        else:
            cfg, changed = edit.patch_subnet4({key: copy.deepcopy(own)}, sub["id"], "", [], str(wanted), "", "", "", "")
        assert changed
        tested = ask_fn("config-test", {key: cfg[key]})
        assert tested.get("result") == 0, str(tested.get("text", ""))[:200]
        applied = ask_fn("config-set", {key: cfg[key]})
        assert applied.get("result") == 0, str(applied.get("text", ""))[:200]
        after = ask_fn("config-get", None)["arguments"][key]
        got = next(s for s in after[fam] if s["id"] == sub["id"])
        assert (got["valid-lifetime"], got["min-valid-lifetime"], got["max-valid-lifetime"]) == (wanted, wanted, wanted)
        if (
            service == "dhcp6"
            and "preferred-lifetime" in sub
            and sub.get("min-preferred-lifetime") == sub["preferred-lifetime"] == sub.get("max-preferred-lifetime")
        ):
            more, _ = edit.patch_subnet6(
                {key: copy.deepcopy(after)}, sub["id"], "", [], str(sub["preferred-lifetime"] + 100), "", "", "", ""
            )
            assert ask_fn("config-set", {key: more[key]}).get("result") == 0
    finally:
        back = ask_fn("config-set", {key: own})
        assert back.get("result") == 0, str(back.get("text", ""))[:200]


def test_a_lifetime_edited_through_jens_function_is_accepted_by_kea_dhcp6(daemon6):
    _lifetime_row(daemon6.ask, "dhcp6")


def test_a_lifetime_edited_through_jens_function_is_accepted_by_kea_dhcp4(daemon4):
    _lifetime_row(daemon4.ask, "dhcp4")

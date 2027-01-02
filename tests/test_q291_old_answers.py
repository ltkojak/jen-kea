# ruff: noqa: F811 - the fixtures are imported from the API tests and asked for by name
"""Q291, E26 (INV-016, CFG-017; reader C1): every older function that compares a file with a daemon, proves one or refuses over one answers as it did before the sixth round of this Q.

A looser `_walk`, made for one question of the turn-on, was shared by `file_proof`, by an ordinary change over Live API and by the switch: a change then deleted a person's unloaded edit with a
success line, which 7.4.3 refused. What was recorded: the answers of commit `dcd7e194` (`tests/vectors/q291_old_answers.json`), over the pairs of real files and real `config-get` answers of
`q291_only_running.json.xz`, and over a table of states of one server. `Q291_RECORD=1 pytest tests/test_q291_old_answers.py` on a tree of that commit writes them."""

import copy
import hashlib
import itertools
import json
import lzma
import os
import pathlib
import re

import pytest

from jen.services import kea_api_config as api
from tests.test_kea_api_config import (  # noqa: F401  (fixtures)
    SID,
    fake,
    file_proof_follows_the_read,
    probes,
    refusal,
    server,
    store,
)
from tests.test_q290_o_witness import (
    jen_changes,
    kea,  # noqa: F401  (the fixture)
)

VECTORS = pathlib.Path(__file__).resolve().parent / "vectors"
OLD = VECTORS / "q291_old_answers.json"
RECORD = bool(os.environ.get("Q291_RECORD"))
#: which files of a pool of n are asked with which Kea: (i, i + k) for these k. `JEN_ALL_PAIRS=1` asks every pair (record again on a tree of that commit to compare: the record is of the short list)
STEPS = range(1, 10_000) if os.environ.get("JEN_ALL_PAIRS") else (1,)


def _told(kind, name, now):
    """`now` against the record; with `Q291_RECORD` it becomes the record."""
    said = json.loads(OLD.read_text(encoding="utf-8")) if OLD.exists() else {}
    if RECORD:
        said.setdefault(kind, {})[name] = now
        OLD.write_text(json.dumps(said, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        return now
    return said[kind][name]


def _pairs(r):
    """(name, file, the daemon's answer): each file with the Kea that read it, and with Keas that read its neighbors in the pool."""
    yield from ((name, file, live) for name, file, live in r["healthy"])
    for pool in r["pools"]:
        n = len(pool)
        for i, k in itertools.product(range(n), (0, *(k for k in STEPS if k < n))):
            yield f"{pool[i][0]} / {pool[(i + k) % n][0]}", pool[i][1], pool[(i + k) % n][2]


def _answers(file, live, svc, defaults):
    """Four yes or no, as one digit, and the path the sentence names."""
    sec = svc.capitalize()
    yes = (
        api.file_in_daemon(file, live, svc),
        api.file_in_daemon(file, live, svc, defaults),
        api.mirrors(file, live, svc),
        api._lacks(live[sec], file[sec], defaults, empties=True) is None,
    )
    said = api.difference_text(file, live, svc, defaults=defaults)
    return sum(y << i for i, y in enumerate(yes)), re.split(r": ", said, maxsplit=1)[0]


@pytest.mark.parametrize(
    "kea_svc", ["3.0.5 dhcp4", "3.0.5 dhcp6", "3.2.1 dhcp4", "3.2.1 dhcp6", "3.3.4 dhcp4", "3.3.4 dhcp6"]
)
def test_the_walks_answer_as_they_did(kea_svc):
    recorded = json.loads(lzma.decompress((VECTORS / "q291_only_running.json.xz").read_bytes()))
    version, svc = kea_svc.split()
    defaults, _name = api.load_vector(version, service=svc)
    digits, paths, names = [], [], []
    for r in recorded:
        if (r["kea"], r["svc"]) == (version, svc):
            for name, file, live in _pairs(r):
                digit, path = _answers(file, live, svc, defaults)
                digits.append("0123456789abcdef"[digit])
                paths.append(path)
                names.append(name)
    now = {
        "answers": "".join(digits),
        "paths": [
            hashlib.sha256("\n".join(paths[i : i + 500]).encode()).hexdigest()[:16] for i in range(0, len(paths), 500)
        ],
    }
    then = _told("walks", kea_svc, now)
    assert len(digits) > 4000 and len(set(digits)) >= 4, "the pairs do not tell the answers apart"
    assert len(then["answers"]) == len(now["answers"])
    other = [(names[i], a, b) for i, (a, b) in enumerate(zip(then["answers"], now["answers"], strict=True)) if a != b]
    assert not other, f"{len(other)} answers are others: {other[:5]}"
    assert then["paths"] == now["paths"], "the place a sentence names is another"


def test_a_name_kea_leaves_out_is_no_difference_only_for_bytes():
    """Kea has no name for a code it has no definition of, and answers such an option as bytes. An entry that is not bytes on both sides and lacks the name is another one."""
    named = {"code": 224, "name": "custom-224", "space": "dhcp4", "data": "0A"}
    bytes_ = {"csv-format": False}
    for file, live, same in ((bytes_, bytes_, True), ({}, bytes_, False), (bytes_, {}, False), ({}, {}, False)):
        running = {k: v for k, v in named.items() if k != "name"} | live
        assert api._unnamed_bytes(running, {**named, **file}) is same


# ── the states of one server ──────────────────────────────────────────────────────────────────────────────────────────

LIVES = {"valid-lifetime": 2000, "min-valid-lifetime": 1000, "max-valid-lifetime": 3000}
EDITS = {  # a person's edit of Kea's file, with no restart
    "no edit": None,
    "an empty suffix": lambda c: c["subnet4"][0].update({"ddns-qualifying-suffix": ""}),
    "an empty charset": lambda c: c["subnet4"][0].update({"hostname-char-set": ""}),
    "lifetimes taken out": lambda c: [c["subnet4"][0].pop(k) for k in LIVES],
    "bounds taken out": lambda c: [c["subnet4"][0].pop(k) for k in LIVES if k != "valid-lifetime"],
    "a subnet more": lambda c: c["subnet4"].append({"id": 88, "subnet": "10.88.0.0/24"}),
    "a value": lambda c: c.update({"valid-lifetime": 61}),
}
PROGRAMS = {  # what another program then gives Kea over its API
    "nothing": None,
    "the same": lambda c: None,
    "a subnet": lambda c: c["subnet4"].append({"id": 77, "subnet": "10.77.0.0/24", "pools": []}),
    "a subnet less": lambda c: c["subnet4"].pop(),
    "a default": lambda c: c.update({"decline-probation-period": 123}),
    "a pinned subnet": lambda c: c["subnet4"][0].update(dict.fromkeys(LIVES, 2000)),
}
ENDS = (
    "runs what its file does not hold",
    "is not the one Jen last recorded for it. Jen finds",
    "as far as Jen can compare the two",
)


def _brief(said):
    """A sentence without digests, times and numbers of a run."""
    return re.sub(r"\b[0-9a-f]{12}\b|\d{4}-\d\d-\d\d \d\d:\d\d:\d\d|#\d+", "*", said)


@pytest.mark.parametrize("recorded_row", [False, True], ids=["no-row", "a-row-of-Jens"])
@pytest.mark.parametrize("program", sorted(PROGRAMS))
@pytest.mark.parametrize("edit", sorted(EDITS))
def test_the_proof_and_the_refusals_answer_as_they_did(kea, server, edit, program, recorded_row, monkeypatch):
    """`file_proof` (every change over Live API, the switch), and the question before a write of the file. What was refused is refused; what was let go and is refused now, is so by the new question."""
    monkeypatch.setattr(api, "daemon_version", lambda *a, **k: "3.0.5")
    now = copy.deepcopy(kea.running)
    now["subnet4"][0].pop("option-data")
    now["subnet4"][0].update(LIVES)
    now["subnet4"].append({"id": 66, "subnet": "10.66.0.0/24"})
    kea.set_running(now)
    kea.truth.kea_writes_its_file()
    assert jen_changes(server, kea) == ""
    if recorded_row:
        ran = {"Dhcp4": copy.deepcopy(kea.running)}
        api._rev.record(SID, "dhcp4", ran, kea.digest(), "a change", hash_kind="kea", source="jen")
    clock = kea.host["clock"]
    if EDITS[edit]:
        EDITS[edit](kea.file)
        clock.seen_sha = clock._sha()
        clock.tick(30)
        clock.touch()
    if PROGRAMS[program]:
        clock.tick(30)
        now = copy.deepcopy(kea.running)
        PROGRAMS[program](now)
        kea.set_running(now)
    said = {}
    for page in ("", ", a page opened"):
        if page:
            api.read(server, "dhcp4")
        said["proof" + page] = api.file_proof(server, "dhcp4", capture=False)["how"]
        said["a form" + page] = _brief(api.api_daemon_differs(server, "dhcp4"))
        said["a turn-on" + page] = _brief(api.api_daemon_differs(server, "dhcp4", must_answer=True))
    then = _told("states", f"{edit} | {program} | {recorded_row}", said)
    for key, old in then.items():
        new = said[key]
        if new != old:
            assert not key.startswith("proof"), (key, old, new)
            assert any(x in new for x in ENDS), (key, old, new)  # never "" where there was a refusal

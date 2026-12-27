#!/usr/bin/env python3
"""
tools/ci_shard.py
─────────────────
Q287: which test files one part of the unit suite runs.

The unit suite is one `pytest tests/` of about two hours on a hosted runner. The `pytest` job of
`.github/workflows/tests.yml` runs it as PARTS, each part a job of its own with its own database, so a leg ends when its
slowest part does. This file is the only place that says which file is in which part:

    python3 tools/ci_shard.py <part> <parts>            # prints the paths of that part, one a line
    python3 tools/ci_shard.py <part> <parts> --ignore   # prints `--ignore=<path>` for every path NOT in it

The workflow runs a part as `pytest tests/` with the second list, never as `pytest <the paths of the part>`. A
directory named on pytest's command line has its `conftest.py` loaded before collection starts, and
`tests/e2e/conftest.py` opens with `pytest.importorskip("playwright")`: where playwright is not installed (the unit
job) that skip, raised there, ends pytest with nothing collected. Under `pytest tests/` the same line skips the
directory at collection, as it always did. (The first push of Q287 named the paths: every first part went red.)

A UNIT is a `tests/test_*.py` file, or a directory of `tests/` that holds one (`tests/e2e`, `tests/kea_compat`,
`tests/system`: a directory stays whole, its own `conftest.py` with it). Every unit is in exactly one part.

A part is a CONSECUTIVE run of units in name order, the order `pytest tests/` itself runs them in. So inside a part
every file runs after the same files, in the same order, as in the one-job suite, less the files of the parts before
it; a part never puts a file behind one it did not follow before. That matters: the suite has files that leave a
module global changed for the next file (the first split tried, heaviest file to the lightest part, put
`tests/test_theme_routes.py` behind such a file with the file that repairs it in another part, and four of its tests
failed on a reference machine where the one-job suite passes).

Where a part ends is decided by the number of `def test_` lines: a part is closed when the running count reaches its
share of the total. That is a text count, not a collection and not a duration: it needs no database, no import of the
suite and no stored timings to go stale. It is the same on every machine for the same tree, so the three legs of a
commit split alike.

`tests/test_ci_shards.py` holds the properties (every test file in one unit, every unit in one part, for any number of
parts) and that the workflow asks for the parts this file makes. The job `pytest-parts` of the workflow is the same
statement about what pytest itself collects: the node ids of the parts, together, are the node ids of `pytest tests/`.
"""

import pathlib
import re
import sys

TESTS = pathlib.Path(__file__).resolve().parent.parent / "tests"

_TEST_DEF = re.compile(r"^[ \t]*(?:async[ \t]+)?def test_", re.M)


def _weight(path):
    return len(_TEST_DEF.findall(path.read_text(encoding="utf-8", errors="replace")))


def units(tests=TESTS):
    """{path relative to the repository: weight} for every unit under `tests`, in name order."""
    found = {}
    for entry in sorted(tests.iterdir(), key=lambda p: p.name):
        if entry.is_file() and entry.name.startswith("test_") and entry.suffix == ".py":
            found[f"{tests.name}/{entry.name}"] = _weight(entry)
        elif entry.is_dir() and entry.name != "__pycache__":
            inside = sorted(entry.rglob("test_*.py"))
            if inside:
                found[f"{tests.name}/{entry.name}"] = sum(_weight(p) for p in inside)
    return found


def parts(weights, total):
    """`total` lists of unit paths: consecutive runs of the keys of `weights`, in the order they were given. Every key
    is in exactly one list, and the lists read one after the other are the keys again."""
    if total < 1:
        raise ValueError(f"parts must be 1 or more, not {total}")
    order = list(weights)
    whole = sum(weights.values())
    out = [[] for _ in range(total)]
    index, running = 0, 0
    for position, path in enumerate(order):
        out[index].append(path)
        running += weights[path]
        left = len(order) - position - 1
        # close the part at its share of the total, and early enough that every later part still gets a unit
        if index < total - 1 and (running * total >= whole * (index + 1) or left <= total - 1 - index):
            index += 1
    return out


def main(argv):
    ignore = argv[3:] == ["--ignore"]
    if len(argv) not in (3, 4) or (len(argv) == 4 and not ignore) or not argv[1].isdigit() or not argv[2].isdigit():
        print("usage: ci_shard.py <part> <parts> [--ignore]", file=sys.stderr)
        return 2
    index, total = int(argv[1]), int(argv[2])
    if total < 1 or index >= total:
        print(f"ci_shard.py: part {index} of {total} does not exist", file=sys.stderr)
        return 2
    every = units()
    chosen = parts(every, total)[index]
    if not chosen:
        print(f"ci_shard.py: part {index} of {total} is empty", file=sys.stderr)
        return 1
    if ignore:
        print("\n".join(f"--ignore={path}" for path in every if path not in set(chosen)))
    else:
        print("\n".join(chosen))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

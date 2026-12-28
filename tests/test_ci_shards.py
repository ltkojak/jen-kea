"""
tests/test_ci_shards.py
───────────────────────
Q287: the unit suite runs on CI as parts (`tools/ci_shard.py`), and a tag's release run takes the green CI run of the
same commit instead of running the tests a second time. Both are faster ways to do what was done before, so what this
file holds is that NOTHING IS LEFT OUT:

  * every `test_*.py` under `tests/` is in exactly one unit, and every unit in exactly one part, for any number of
    parts - a file in no part would be a test that stopped running and never said so;
  * a part is whole files, a CONSECUTIVE run of the order `pytest tests/` runs them in, so no file runs behind a
    file it did not follow in the one-job suite (the suite has files that leave a module global changed for the next);
  * the workflow asks for the parts this file's function makes (`PYTEST_PARTS` and the `part:` list agree), and a
    part with no file fails the step instead of running `pytest` with no argument;
  * the release workflow publishes only after the tests passed in it, or after a green CI run of EXACTLY the commit
    it resolved - a push to this repository, never a pull request, never another commit - and runs the tests itself
    whenever that question has no answer.

Pure: no database, no Flask. `pytest --noconftest tests/test_ci_shards.py` runs it anywhere. The job `pytest-parts`
of `.github/workflows/tests.yml` is the same first statement made by pytest's own collection.
"""

import importlib.util
import pathlib
import re

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
TESTS_YML = ROOT / ".github" / "workflows" / "tests.yml"
RELEASE_YML = ROOT / ".github" / "workflows" / "release.yml"


def _shard():
    spec = importlib.util.spec_from_file_location("ci_shard", ROOT / "tools" / "ci_shard.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _text(path):
    return path.read_text(encoding="utf-8")


def _job(text, name):
    start = text.index(f"\n  {name}:\n")
    following = re.search(r"\n  [a-z][a-z0-9-]*:\n", text[start + 1 :])
    return text[start : start + 1 + following.start()] if following else text[start:]


def _files_of(unit):
    path = ROOT / unit
    return [path] if path.is_file() else sorted(path.rglob("test_*.py"))


class TestEveryTestFileIsInExactlyOnePart:
    def test_every_test_file_under_tests_belongs_to_exactly_one_unit(self):
        units = _shard().units()
        owned = [f for unit in units for f in _files_of(unit)]
        every = sorted(p for p in (ROOT / "tests").rglob("test_*.py") if "__pycache__" not in p.parts)
        assert len(every) > 500, len(every)  # the reader found the suite, not an empty directory
        assert sorted(owned) == every
        assert len(owned) == len(set(owned))

    @pytest.mark.parametrize("total", [1, 2, 3, 4, 5, 6, 8, 12])
    def test_every_unit_is_in_exactly_one_part_for_any_number_of_parts(self, total):
        shard = _shard()
        units = shard.units()
        chunks = shard.parts(units, total)
        assert len(chunks) == total
        flat = [unit for chunk in chunks for unit in chunk]
        assert flat == list(units), "the parts, read one after the other, are the suite's own order"
        assert len(flat) == len(set(flat))
        if total <= len(units):
            assert all(chunks), [len(chunk) for chunk in chunks]

    def test_one_part_is_the_whole_suite(self):
        shard = _shard()
        units = shard.units()
        assert shard.parts(units, 1) == [list(units)]

    def test_the_units_are_in_the_order_pytest_runs_them(self):
        """pytest sorts the entries of a directory by name, files and directories together. A part is a consecutive
        run of THAT order, so the order here must be it."""
        names = [unit.split("/", 1)[1] for unit in _shard().units()]
        assert names == sorted(names)
        assert names.index("e2e") < names.index("kea_compat") < names.index("system") < names.index("test_api.py")

    @pytest.mark.parametrize("total", [2, 3, 4, 6])
    def test_few_units_still_give_every_part_one(self, total):
        tiny = {f"tests/test_{letter}.py": weight for letter, weight in zip("abcdef", (50, 1, 1, 1, 1, 1), strict=True)}
        chunks = _shard().parts(tiny, total)
        assert [unit for chunk in chunks for unit in chunk] == list(tiny)
        assert all(chunks), chunks

    def test_the_parts_of_the_workflow_are_balanced(self):
        """The reason for the parts is the time of the slowest one. By the measure the parts are made with, no part
        of the workflow's number is more than a tenth heavier than the mean (a part ends on a whole file)."""
        shard = _shard()
        units = shard.units()
        total = int(re.search(r"^  PYTEST_PARTS: '(\d+)'$", _text(TESTS_YML), re.M).group(1))
        loads = [sum(units[u] for u in chunk) for chunk in shard.parts(units, total)]
        mean = sum(loads) / total
        assert max(loads) <= mean * 1.1, loads
        assert min(loads) > 0, loads

    def test_the_same_tree_splits_the_same_way_twice(self):
        shard = _shard()
        assert shard.parts(shard.units(), 4) == shard.parts(shard.units(), 4)

    def test_a_directory_of_tests_is_one_unit_and_stays_whole(self):
        units = _shard().units()
        for directory in ("tests/e2e", "tests/kea_compat", "tests/system"):
            assert directory in units, sorted(u for u in units if not u.endswith(".py"))
        assert not [u for u in units if u.startswith(("tests/e2e/", "tests/kea_compat/", "tests/system/"))]

    def test_a_part_that_does_not_exist_is_refused(self, capsys):
        shard = _shard()
        assert shard.main(["ci_shard.py", "4", "4"]) == 2
        assert shard.main(["ci_shard.py", "0", "0"]) == 2
        assert shard.main(["ci_shard.py", "x", "4"]) == 2
        assert shard.main(["ci_shard.py", "0"]) == 2
        assert capsys.readouterr().out == ""

    def test_the_command_prints_the_part_one_path_a_line(self, capsys):
        shard = _shard()
        assert shard.main(["ci_shard.py", "1", "4"]) == 0
        assert capsys.readouterr().out.splitlines() == shard.parts(shard.units(), 4)[1]

    def test_the_ignore_list_is_every_unit_of_the_other_parts(self, capsys):
        shard = _shard()
        units = shard.units()
        for index in range(4):
            assert shard.main(["ci_shard.py", str(index), "4", "--ignore"]) == 0
            ignored = [line.removeprefix("--ignore=") for line in capsys.readouterr().out.splitlines()]
            mine = shard.parts(units, 4)[index]
            assert sorted(ignored + mine) == sorted(units)
            assert not set(ignored) & set(mine)
        assert shard.main(["ci_shard.py", "0", "4", "--other"]) == 2
        assert shard.main(["ci_shard.py", "0", "4", "--ignore", "x"]) == 2

    def test_zero_parts_is_an_error_of_the_function_too(self):
        with pytest.raises(ValueError):
            _shard().parts({"tests/test_a.py": 1}, 0)


class TestTheWorkflowRunsTheParts:
    def test_the_part_list_is_zero_to_the_number_of_parts(self):
        text = _text(TESTS_YML)
        total = int(re.search(r"^  PYTEST_PARTS: '(\d+)'$", text, re.M).group(1))
        listed = re.search(r"^        part: \[([0-9, ]+)\]$", _job(text, "pytest"), re.M).group(1)
        assert [int(n) for n in listed.split(",")] == list(range(total))
        assert total >= 2

    def test_the_pytest_job_runs_the_files_of_its_part_and_nothing_else(self):
        job = _job(_text(TESTS_YML), "pytest")
        assert 'mapfile -t others < <(python3 tools/ci_shard.py "${{ matrix.part }}" "$PYTEST_PARTS" --ignore)' in job
        assert 'python3 -m pytest tests/ "${others[@]}" -v' in job
        assert "python3 -m pytest tests/ -v" not in job
        # never the paths of the part on the command line: tests/e2e named there ends the run where playwright is absent
        assert 'pytest "${files[@]}"' not in _text(TESTS_YML)

    def test_an_empty_part_fails_the_step_before_pytest_runs(self):
        """`pytest` with no path runs the whole of `tests/` (pytest.ini `testpaths`): a part whose list came back
        empty would pass, slowly, as the whole suite. The guard stands between the list and the run."""
        job = _job(_text(TESTS_YML), "pytest")
        run = job.index('python3 -m pytest tests/ "${others[@]}" -v')
        assert job.index("mapfile -t files") < job.index('test "${#files[@]}" -gt 0') < run
        # and a part with nothing to leave out would be the whole suite
        assert job.index("mapfile -t others") < job.index('test "${#others[@]}" -gt 0') < run

    def test_every_leg_of_before_is_still_a_leg(self):
        job = _job(_text(TESTS_YML), "pytest")
        legs = re.findall(r"- python-version: '([\d.]+)'\n\s+db-image: (\S+)", job)
        # (Q288, E6) the fourth is Ubuntu 26.04's pair
        assert legs == [
            ("3.10", "mariadb:10.11"),
            ("3.12", "mariadb:10.11"),
            ("3.12", "mysql:8.0"),
            ("3.14", "mariadb:11.8"),
        ]
        assert "fail-fast: false" in job

    def test_a_job_compares_what_pytest_collects_for_the_whole_and_for_the_parts(self):
        job = _job(_text(TESTS_YML), "pytest-parts")
        assert "python3 -m pytest tests/ --collect-only -q -q" in job
        assert 'python3 -m pytest tests/ "${others[@]}" --collect-only -q -q' in job
        assert 'diff "$out/whole.txt" "$out/parts.txt"' in job
        # a parameter's text is dropped (one test is parametrized by the time of the collection), the line is kept
        assert job.count("| sed 's/\\[.*\\]$//'") == 2
        assert 'test "$(wc -l < "$out/whole.txt")" -gt 30000' in job
        assert "ref: ${{ inputs.ref || github.ref }}" in job

    def test_no_job_waits_for_the_unit_suite(self):
        assert "needs: pytest" not in _text(TESTS_YML)


class TestTheReleaseTakesAGreenRunOfTheSameCommitOnly:
    def _job(self, name):
        return _job(_text(RELEASE_YML), name)

    def test_the_question_is_about_exactly_the_resolved_commit(self):
        job = self._job("already-tested")
        assert "needs: resolve" in job
        assert "SHA: ${{ needs.resolve.outputs.sha }}" in job
        assert "actions/workflows/ci.yml/runs?head_sha=${SHA}&event=push&status=success" in job
        for clause in (
            ".head_sha == env.SHA",
            '.event == "push"',
            '.status == "completed"',
            '.conclusion == "success"',
            '.path == ".github/workflows/ci.yml"',
            ".head_repository.full_name == env.GITHUB_REPOSITORY",
        ):
            assert clause in job, clause

    def test_the_job_may_read_runs_and_nothing_else(self):
        job = self._job("already-tested")
        assert re.search(r"permissions:\n\s+actions: read\n\s+outputs:", job)
        assert "secrets." not in job
        assert "contents:" not in job

    def test_no_answer_means_the_tests_run(self):
        job = self._job("already-tested")
        assert '|| run=""' in job
        assert 'if [[ "$run" =~ ^[0-9]+$ ]]; then' in job
        assert job.count('run=""') == 2
        test = self._job("test")
        assert "if: needs.already-tested.outputs.run == ''" in test
        assert "uses: ./.github/workflows/tests.yml" in test
        assert "ref: ${{ needs.resolve.outputs.sha }}" in test

    def test_the_release_needs_the_tests_passed_or_a_run_that_stands_for_them(self):
        release = self._job("release")
        assert "needs: [resolve, already-tested, test]" in release
        condition = re.search(r"^    if: \$\{\{ (.+) \}\}$", release, re.M).group(1)
        assert condition == (
            "always() && needs.resolve.result == 'success' && needs.already-tested.result == 'success' && "
            "(needs.test.result == 'success' || (needs.test.result == 'skipped' && needs.already-tested.outputs.run != ''))"
        )

    def test_the_condition_read_as_a_truth_table(self):
        """The expression above, evaluated for every outcome of the three jobs: the release runs in exactly two rows."""

        def runs(resolve, found, test, run):
            return (
                resolve == "success" and found == "success" and (test == "success" or (test == "skipped" and run != ""))
            )

        results = (
            "success",
            "failure",
            "stopped",
            "skipped",
        )  # "stopped": GitHub's fourth result, a run that was called off
        allowed = [
            (r, f, t, run)
            for r in results
            for f in results
            for t in results
            for run in ("", "123")
            if runs(r, f, t, run)
        ]
        assert allowed == [
            ("success", "success", "success", ""),
            ("success", "success", "success", "123"),
            ("success", "success", "skipped", "123"),
        ]

    def test_ci_still_runs_the_whole_workflow_on_a_push(self):
        ci = _text(ROOT / ".github" / "workflows" / "ci.yml")
        assert "uses: ./.github/workflows/tests.yml" in ci
        assert re.search(r"^  push:\n    branches: \[main, 'release/\*\*'\]$", ci, re.M)

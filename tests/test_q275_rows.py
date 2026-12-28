"""
tests/test_q275_rows.py
───────────────────────
Q275 (7.4.0-beta.1): the registered rows of the pass on v7.3.2 that are prose, a workflow's inputs or a small guard. Pure: no database,
no Kea (`py -m pytest --noconftest tests/test_q275_rows.py` runs it).

  TestThe732NotesAboutPillowAreCorrected     BW21
  TestTheSameCommitRunsNameEveryInput        BW2
"""

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _read(*parts):
    return ROOT.joinpath(*parts).read_text(encoding="utf-8").replace("\r\n", "\n")


class TestThe732NotesAboutPillowAreCorrected:
    def test_the_upgrading_page_says_an_updated_install_has_no_pillow(self):
        text = _read("docs", "release-history", "upgrading-7.3.0-to-7.4.0.md")
        assert "An install that is updated has no Pillow either: each release gets a new virtualenv." in text
        assert "there is nothing to uninstall" in text

    def test_the_upgrading_page_no_longer_tells_anyone_to_uninstall_it(self):
        text = _read("docs", "release-history", "upgrading-7.3.0-to-7.4.0.md")
        assert "removes it if you want it gone" not in text
        assert "keeps the copy it has" not in text

    def test_each_release_gets_its_own_virtualenv(self):
        assert 'VENV_DIR="$RELEASE_DIR/venv"' in _read("install.sh")
        assert "def _try_build_venv(venv_dir):" in _read("jen-update-root.py")

    def test_the_released_732_changelog_entry_is_as_released(self):
        # A correction goes in a later entry; the entry as released is not edited silently.
        text = _read("CHANGELOG.md")
        start = text.index("## [7.3.2]")
        entry = text[start : text.index("\n## [", start + 5)]
        assert "An install that is updated keeps the copy it has" in entry


def _dispatch_inputs(name):
    """The input names under `workflow_dispatch:` of one workflow, by a line pattern (no YAML parser is a requirement)."""
    lines = _read(".github", "workflows", name).splitlines()
    names, inside, in_inputs = [], False, False
    for line in lines:
        if re.match(r"^\s{2}workflow_dispatch:", line):
            inside, in_inputs = True, False
            continue
        if inside and re.match(r"^\s{2}\S", line):
            break
        if inside and re.match(r"^\s{4}inputs:", line):
            in_inputs = True
            continue
        if inside and in_inputs:
            found = re.match(r"^\s{6}([A-Za-z0-9_]+):\s*$", line)
            if found:
                names.append(found.group(1))
    return names


class TestTheSameCommitRunsNameEveryInput:
    def test_every_dispatch_input_of_the_two_workflows_is_named_in_the_step(self):
        audit = _read("docs", "RELEASE_AUDIT.md")
        section = audit.split("## The same-commit runs", 1)[1].split("\n## ", 1)[0]
        missing = []
        for workflow in ("kea-compat.yml", "system-tests.yml"):
            for name in _dispatch_inputs(workflow):
                if f"`{name}`" not in section:
                    missing.append(f"{workflow}: {name}")
        assert missing == [], f"a dispatch input the same-commit step does not say what to give: {missing}"

    def test_the_reader_finds_the_input_the_step_is_about(self):
        # The control for the reader above: it sees `select` in system-tests.yml and nothing in kea-compat.yml.
        assert _dispatch_inputs("system-tests.yml") == ["select"]
        assert _dispatch_inputs("kea-compat.yml") == []

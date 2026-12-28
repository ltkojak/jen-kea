"""
tests/test_upgrading_doc.py
────────────────────────────
v5.66.0-beta.3 (Q105 c) — docs/upgrading.md is a living page, one section per
operator-visible change since the last stable baseline, meant to be kept
current by every later release commit (the round-3 recipe line: "a release
commit updates docs/upgrading.md when the CHANGELOG entry has an
operator-visible item"). This is the cheap "did you actually read them all"
guard the spec calls for: every CHANGELOG heading since the floor must appear
in the page at least once. It can't verify the PROSE is accurate — only that
nothing was silently skipped.

v5.67.0-beta.1 (Q112 promotion, Q113 release commit) — the floor moves
forward every time the stable baseline does: 5.66.0's promotion folded the
previous page's 38 beta headings away, docs/upgrading.md started a fresh
"Upgrading from 5.66.0" page, and the old one moved to
docs/release-history/upgrading-5.56.3-to-5.66.0.md. The floor here moves to
the first beta after that promotion (5.67.0-beta.1) in the same commit —
CLAUDE.md's "Release channels" step 4 names this as standard from here on.

v5.68.0-beta.1 (Q134) — the first release after the 5.67.0 promotion starts a fresh "Upgrading from 5.67.0" page, the old
one moved to docs/release-history/upgrading-5.66.0-to-5.67.0.md, and the floor moves to 5.68.0-beta.1 in the same commit
(5.67.0 itself is the baseline; its eighteen beta headings are folded onto the 5.67.0 entry's Beta history line and are
no longer asked of this page).

v5.69.0-beta.1 (Q170) - the first release after the 5.68.0 promotion starts a fresh "Upgrading from 5.68.0" page, the old one moved to
docs/release-history/upgrading-5.67.0-to-5.68.0.md, and the floor moves to 5.69.0-beta.1 in the same commit (5.68.0 itself is the baseline;
its thirty-one beta headings are folded onto the 5.68.0 entry's Beta history line and are no longer asked of this page).

v7.0.0-beta.1 (Q212) - the first release after the 5.70.0 promotion starts a fresh "Upgrading from 5.70.0" page, the old one moved to
docs/release-history/upgrading-5.69.0-to-5.70.0.md, and the floor moves to 7.0.0-beta.1 in the same commit (5.70.0 itself is the baseline;
its five beta headings are folded onto the 5.70.0 entry's Beta history line and are no longer asked of this page).

v7.2.0-beta.1 (Q243) - the first release after the 7.1.0 promotion starts a fresh "Upgrading from 7.1.0" page, the old one moved to
docs/release-history/upgrading-7.0.0-to-7.1.0.md, and the floor moves to 7.2.0-beta.1 in the same commit (7.1.0 itself is the baseline;
its eleven beta headings are folded onto the 7.1.0 entry's Beta history line and are no longer asked of this page).

v7.2.1 (Q252) - the first release after the 7.2.0 promotion starts a fresh "Upgrading from 7.2.0" page, the old one moved to
docs/release-history/upgrading-7.1.0-to-7.2.0.md, and the floor moves to 7.2.1 in the same commit (7.2.0 itself is the baseline;
its nine beta headings are folded onto the 7.2.0 entry's Beta history line and are no longer asked of this page).

v7.3.1 (Q273) - the first release after the 7.3.0 promotion starts a fresh "Upgrading from 7.3.0" page, the old one moved to
docs/release-history/upgrading-7.2.0-to-7.3.0.md, and the floor moves to 7.3.1 in the same commit (7.3.0 itself is the baseline;
its eight beta headings are folded onto the 7.3.0 entry's Beta history line and are no longer asked of this page).

v7.4.1 (Q288) - the first release after the 7.4.0 promotion starts a fresh "Upgrading from 7.4.0" page, the old one moved to
docs/release-history/upgrading-7.3.0-to-7.4.0.md, and the floor moves to 7.4.1 in the same commit (7.4.0 itself is the baseline;
its five beta headings are folded onto the 7.4.0 entry's Beta history line and are no longer asked of this page).

Also covers docs/runbooks.md (Q105 b): it exists and is linked from the two
places an operator would actually go looking for it.
"""

import pathlib
import re

import pytest

from jen.version import parse_version

_ROOT = pathlib.Path(__file__).resolve().parent.parent
_UPGRADING = _ROOT / "docs" / "upgrading.md"
_RUNBOOKS = _ROOT / "docs" / "runbooks.md"
_CHANGELOG = _ROOT / "CHANGELOG.md"
_ADMIN_GUIDE = _ROOT / "docs" / "admin-guide.md"
_SECURITY = _ROOT / "SECURITY.md"

_FLOOR = "7.4.1"  # the oldest heading upgrading.md must cover — 7.4.0 itself is the baseline


def _beta_history_versions() -> list[str]:
    """Versions named on the newest stable entry's own `**Beta history:**` line.
    A promotion folds the individual `## [X.Y.Z-beta.N]` headings those versions
    used to have into one stable heading — they stop existing as headings, but
    they're still real prior releases this guard must keep checking for."""
    text = _CHANGELOG.read_text(encoding="utf-8")
    match = re.search(r"\*\*Beta history:\*\*\s*(.+)", text)
    if not match:
        return []
    return [v.strip().rstrip(".") for v in match.group(1).split(",")]


def _changelog_versions_since_floor() -> list[str]:
    """Every `## [X.Y.Z...]` heading in CHANGELOG.md at or above the floor version,
    plus every version named on the newest stable entry's own Beta history line,
    oldest CHANGELOG.md entry counted first being 5.56.4-beta.1 (5.56.3 itself, the
    stable floor everything is relative to, is deliberately excluded — the guard is
    about not skipping anything ADDED since, not about restating the floor)."""
    text = _CHANGELOG.read_text(encoding="utf-8")
    headings = re.findall(r"^## \[([^\]]+)\]", text, re.M)
    floor_rank = parse_version(_FLOOR)
    versions = [v for v in headings if parse_version(v) >= floor_rank]
    versions += [v for v in _beta_history_versions() if parse_version(v) >= floor_rank]
    seen = set()
    deduped = []
    for v in versions:
        if v not in seen:
            seen.add(v)
            deduped.append(v)
    return deduped


class TestUpgradingDocExists:
    def test_file_exists(self):
        assert _UPGRADING.is_file()


class TestUpgradingDocCoversEveryVersionSinceTheFloor:
    def test_the_floor_itself_resolves_to_a_real_changelog_heading(self):
        # a canary against the floor constant itself going stale (e.g. a future
        # renumbering) — if 5.56.4-beta.1 ever stops being findable, this test
        # (not the coverage test below, which would just silently cover less)
        # is what should fail. It can appear either as its own literal heading
        # (pre-promotion) or, once a promotion folds it away, on the newest
        # stable entry's own Beta history line.
        text = _CHANGELOG.read_text(encoding="utf-8")
        as_heading = f"## [{_FLOOR}]" in text
        in_beta_history = _FLOOR in _beta_history_versions()
        assert as_heading or in_beta_history, (
            f"{_FLOOR} is neither a CHANGELOG heading nor on the newest stable entry's Beta history line"
        )

    def test_every_changelog_heading_since_5_56_4_is_mentioned(self):
        text = _UPGRADING.read_text(encoding="utf-8")
        versions = _changelog_versions_since_floor()
        assert versions, "no CHANGELOG headings found at or above the floor — the parser itself is broken"
        missing = [v for v in versions if v not in text]
        assert not missing, f"docs/upgrading.md never mentions: {missing}"


class TestUpgradingDocNeverTalksChannelsOrPromotion:
    """Q105 c: 'without channel or promotion language' — written for an operator
    coming from stable 5.56.3, never told what channel anything shipped on or
    that something is a step toward a future promotion. The version numbers
    themselves necessarily carry a literal '-beta.N' suffix (that's the numbering
    scheme, not a claim about channels) — this checks for the NARRATIVE phrases,
    not the numbers."""

    _BANNED_PHRASES = (
        "beta channel",
        "stable channel",
        "release candidate",
        "promote",
        "promotion",
        "promoted",
        "when this ships to stable",
        "once this is stable",
    )

    def test_no_channel_or_promotion_language(self):
        text = _UPGRADING.read_text(encoding="utf-8").lower()
        found = [p for p in self._BANNED_PHRASES if p in text]
        assert not found, f"docs/upgrading.md uses channel/promotion language: {found}"


class TestAStepIsOneMeaning:
    """(Q275, BW22) A section that opens "One step (X.Y.Z)." means a release step from the baseline. The same paragraph never uses the
    word again for "nothing for the operator to do" (7.3.2's did: "Nothing needs a step.")."""

    def test_a_section_that_opens_one_step_uses_the_word_once(self):
        text = _UPGRADING.read_text(encoding="utf-8").replace("\r\n", "\n")
        opening = [p for p in text.split("\n\n") if p.startswith("One step (")]
        assert opening, "no paragraph of docs/upgrading.md opens with 'One step ('"
        twice = [p[:60] for p in opening if len(re.findall(r"\bstep\b", p, re.I)) != 1]
        assert not twice, f"a paragraph that opens 'One step (' uses the word again: {twice}"


class TestRunbooksDocExistsAndIsLinked:
    def test_file_exists(self):
        assert _RUNBOOKS.is_file()

    def test_four_numbered_runbooks_are_present(self):
        text = _RUNBOOKS.read_text(encoding="utf-8")
        for heading in (
            "Rotating the helper signing key",
            "wrong bytes",
            "Installing the Kea host helper by hand",
            "Restoring a JENREC2 recovery bundle",
        ):
            assert heading in text, f"missing runbook: {heading!r}"

    def test_linked_from_admin_guide(self):
        text = _ADMIN_GUIDE.read_text(encoding="utf-8")
        assert "runbooks.md" in text

    def test_linked_from_security_md(self):
        text = _SECURITY.read_text(encoding="utf-8")
        assert "runbooks.md" in text

    def test_upgrading_doc_is_also_linked_from_admin_guide(self):
        text = _ADMIN_GUIDE.read_text(encoding="utf-8")
        assert "upgrading.md" in text


@pytest.mark.parametrize("version", _changelog_versions_since_floor())
def test_each_version_individually_for_a_readable_failure(version):
    """The aggregate test above is what actually guards this; this parametrized
    twin exists only so a red run names the ONE missing version directly instead
    of a Python list repr buried in an assertion message."""
    text = _UPGRADING.read_text(encoding="utf-8")
    assert version in text

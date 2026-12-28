"""
tests/test_q283_doc_lines.py
────────────────────────────
Q283 (E7) - the upgrade page says what a person who typed the escape by hand does now. Pure: runs under `--noconftest`.
"""

import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent


class TestTheUpgradePageSaysWhatToDoWithAnEscapeTypedByHand:
    def test_the_line_is_in_the_paragraph_of_the_escaped_commas(self):
        text = (ROOT / "docs" / "release-history" / "upgrading-7.3.0-to-7.4.0.md").read_text(encoding="utf-8")
        paragraph = next(
            p for p in text.split("\n\n") if p.startswith("**A text option is written with its commas escaped.**")
        )
        assert (
            "If on 7.3.2 or earlier you typed `a\\,b` to send a comma, type `a,b` now: Jen writes the escape, and `a\\,b` typed here sends a backslash and a comma."
            in paragraph
        )

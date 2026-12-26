"""
tests/test_ui_ratchet.py
────────────────────────
v5.51.0 (Q58) — the UI debt only goes down.

Two counters that a later change may lower and never raise:

1. The number of inline `style="` attributes across templates/**. Q58 measured
   the starting value; Q59 and Q60 move the phone layouts into classes and
   lower it (Q60 targets < 600). When a change lowers the count, lower
   MAX_INLINE_STYLES to the new number in the same commit and say so in the
   CHANGELOG entry. Raising it is the failure this test exists to cause.
2. The size of the emoji scanner's allowlist (tests/test_icons.py ALLOWED):
   content that is genuinely not interface chrome. It should shrink, not grow.

Pure (no DB): `py -m pytest --noconftest tests/test_ui_ratchet.py`.
"""

import importlib.util
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent

# Q58 measured 1,739 across templates/**; Q59 (Leases, Reservations, Devices) lowered it to 1,645; Q60 (extracted classes, Management + Network + Settings) to 507; Q61 (dashboard widget wrappers -> the shared .hidden class) to 500; Q63 (tint colors converted to tokens, several newly-duplicate declarations picked up by the extractor) to 497; Q64 (the Alert Summary widget's JS-built row strings moved to classes) to 492. Q92 (v5.65.3): the pin had drifted loose at 492 while the actual count fell to 489 (Q82's Investigate page, then Q90's extractor pass over servers.html and doctor.html) - set to 489, the count today; Q154 (v5.68.0-beta.19) extracted two repeated styles from reports.html and set it to 488; Q179 (v5.69.0-beta.10) extracted five more from settings_kea.html and set it to 484. Q248 (stage a2) took six out with the layouts it rebuilt (the API key form, MFA enrollment's grid and secret, the migration wizard's table list, the Clear All Lockouts form, the IP map's name), and its other stages moved one-off colors and the manufacturer badge into classes: the count is 433. Q280 added the IPv6 subnet pages and ran the extractor over them: four declarations they share with the IPv4 pages became classes, and the count is 429. Q285 added the IPv6 import pages and ran the extractor over every template: ten declarations the IPv6 pages share with the IPv4 import pages became classes, and the count is 421.
MAX_INLINE_STYLES = 421
MAX_EMOJI_ALLOWLIST = 2


def _inline_style_count():
    total = 0
    for p in (ROOT / "templates").rglob("*"):
        if p.is_file():
            total += p.read_text(encoding="utf-8").count('style="')
    return total


class TestInlineStyleRatchet:
    def test_inline_styles_never_grow(self):
        n = _inline_style_count()
        assert n <= MAX_INLINE_STYLES, (
            f"{n} inline style= attributes in templates/ (ceiling {MAX_INLINE_STYLES}). "
            "Use a class or a utility from base.html (docs/ui.md) instead of a new inline style."
        )

    def test_a_lower_count_lowers_the_ceiling(self):
        """The ratchet only works if the ceiling follows the count down."""
        n = _inline_style_count()
        assert n >= MAX_INLINE_STYLES - 25, (
            f"templates/ now has {n} inline styles, well under the ceiling {MAX_INLINE_STYLES}: "
            f"set MAX_INLINE_STYLES = {n} in tests/test_ui_ratchet.py and note it in the CHANGELOG."
        )


class TestEmojiAllowlistRatchet:
    def test_allowlist_never_grows(self):
        spec = importlib.util.spec_from_file_location("test_icons_for_ratchet", ROOT / "tests" / "test_icons.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        assert len(mod.ALLOWED) <= MAX_EMOJI_ALLOWLIST, sorted(mod.ALLOWED)

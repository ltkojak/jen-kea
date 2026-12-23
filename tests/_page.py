"""
tests/_page.py
──────────────
(Q283, A11) Helpers for a test that reads a whole rendered page.
"""

import re

#: what a page carries that changes by the second or by the session: the body's `data-session-*` attributes (`templates/base.html`), the epoch seconds of the clock and a 16-hex login label
_CLOCK = re.compile(r"""\sdata-session-(?:expires|now|login|active)=(?:"[^"]*"|'[^']*')""")

#: the same, for a page read as bytes (`response.data`)
_CLOCK_BYTES = re.compile(rb"""\sdata-session-(?:expires|now|login|active)=(?:"[^"]*"|'[^']*')""")


def without_the_clock(html):
    """`html` (text or bytes) minus the body's `data-session-*` attributes, so a short digit or hex needle (`1064`, `add6`) cannot meet the epoch or the login label. One definition: a test that
    asserts a short needle is ABSENT from a whole authenticated page reads it through this."""
    if isinstance(html, bytes):
        return _CLOCK_BYTES.sub(b"", html)
    return _CLOCK.sub("", html)

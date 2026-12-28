"""
tests/test_q288_p_contrast.py
─────────────────────────────
Q288 lane P, row MU 11 (f13 of the pass on 7.4.0-beta.5): in the light theme IPAM's "Static" read at 2.4:1 and "Planned" at
4.2:1, and Network Discovery's link in the IPv6 note at 3.8:1. Each color is read from the plugin's own template and resolved
with the variables Jen derives for every preset theme (`jen/services/theme.py`), against the backgrounds the text is on.
Pure: no database, no application.
"""

import re
from pathlib import Path

import pytest

from jen.services import theme

ROOT = Path(__file__).resolve().parent.parent
IPAM = ROOT / "plugins" / "ipam" / "templates" / "ipam"
ND = ROOT / "plugins" / "network-discovery" / "templates" / "network_discovery"
AA = 4.5
PRESETS = sorted(theme.PRESETS)

#: (template, class) of every text of the two plugins in the warning color or in the purple of "Planned"
TEXTS = [
    (IPAM / "index.html", ".ip-52df2b"),
    (IPAM / "index.html", ".ip-6414af"),
    (IPAM / "index.html", ".ip-b8cf4b"),
    (IPAM / "import_preview.html", ".ip-52df2b"),
    (IPAM / "import_preview.html", ".ip-6414af"),
    (IPAM / "subnet.html", ".ip-0353c5"),
    (IPAM / "subnet.html", ".ip-05308d"),
    (IPAM / "subnet.html", ".ip-884510"),
    (IPAM / "subnet.html", ".ip-88b841"),
    (IPAM / "prefix.html", ".ip6-st-static"),
    (IPAM / "prefix.html", ".ip6-st-planned"),
]
WARNING_INK = "var(--warning-ink,var(--warning))"
PURPLE = "color-mix(in srgb,#a371f7 var(--tone-keep,100%),var(--tone-pole,#a371f7))"


def _color(path, selector):
    rules = re.findall(r"(?m)^" + re.escape(selector) + r"\{([^}]*)\}", path.read_text(encoding="utf-8"))
    assert len(rules) == 1, (path.name, selector, rules)
    found = re.findall(r"(?:^|;)\s*color:([^;]+)", rules[0])
    assert len(found) == 1, (path.name, selector, rules)
    return found[0].strip()


def _resolve(value, preset):
    tokens = theme.PRESETS[preset]["tokens"]
    derived = theme.derived_vars(tokens)
    if value == WARNING_INK:
        return derived["--warning-ink"]
    if value == PURPLE:
        return theme.mix(theme.TONE_PURPLE, derived["--tone-pole"], int(derived["--tone-keep"].rstrip("%")))
    # what the templates said before, so that the control run against them measures and does not only refuse
    if value == "var(--warning)":
        return tokens["warning"]
    if re.fullmatch(r"#[0-9a-f]{6}", value):
        return value
    raise AssertionError(f"a color this test does not know: {value}")


@pytest.mark.parametrize("preset", PRESETS)
@pytest.mark.parametrize(("path", "selector"), TEXTS, ids=[f"{p.stem}{s}" for p, s in TEXTS])
def test_mu_the_text_reads_on_a_card_and_on_a_row(preset, path, selector):
    """MU 11. Control: `var(--warning)` in the light theme, below."""
    tokens = theme.PRESETS[preset]["tokens"]
    color = _resolve(_color(path, selector), preset)
    for ground in ("surface", "surface2"):
        ratio = theme.contrast_ratio(color, tokens[ground])
        assert ratio >= AA, (preset, path.name, selector, ground, color, round(ratio, 2))


def test_mu_control_the_old_colors_did_not_read_in_light():
    """MU 11 control: what the templates said before."""
    tokens = theme.PRESETS["light"]["tokens"]
    for old in (tokens["warning"], "#8b5cf6"):
        assert theme.contrast_ratio(old, tokens["surface2"]) < AA, old


@pytest.mark.parametrize("preset", PRESETS)
def test_mu_the_link_in_the_ipv6_note_reads_on_its_blue_box(preset):
    """MU 11: the box is `.alert-info` of base.html (18% of the accent in the surface). Its link takes the rule printed with the
    note, or base.html's accent without one (the control run against the old template measures that)."""
    page = (ND / "index.html").read_text(encoding="utf-8")
    note = page.split('data-nd-note="ipv6">', 1)[1].split("</div>", 1)[0]
    tokens = theme.PRESETS[preset]["tokens"]
    rule = re.search(r"(?m)^<style>\.nd-note-link\{([^}]*)\}</style>$", page)
    color = tokens["primary"]
    if rule and '<a class="nd-note-link" href=' in note:
        assert rule.group(1) == "color:var(--primary-ink,var(--primary));text-decoration:underline"
        color = theme.derived_vars(tokens)["--primary-ink"]
    ratio = theme.contrast_ratio(color, theme.mix(tokens["primary"], tokens["surface"], theme.TINT))
    assert ratio >= AA, (preset, color, round(ratio, 2))


def test_mu_the_rule_of_the_link_is_printed_only_with_the_note():
    """MU 11: with IPv6 off the page is byte for byte what it was (`test_q285_plugins_pages.py` holds the whole page)."""
    page = (ND / "index.html").read_text(encoding="utf-8")
    block = page.split("{% if ipv6_enabled %}", 1)[1].split("{% endif %}", 1)[0]
    assert 'data-nd-note="ipv6"' in block and ".nd-note-link{" in block
    assert page.count("nd-note-link") == 2


def test_mu_control_the_link_in_the_accent_did_not_read_in_light():
    tokens = theme.PRESETS["light"]["tokens"]
    chip = theme.mix(tokens["primary"], tokens["surface"], theme.TINT)
    assert theme.contrast_ratio(tokens["primary"], chip) < AA

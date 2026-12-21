"""
tests/test_q281_data_submit_src.py
──────────────────────────────────
(Q281, lane F1) Every `data-submit` control of the tree has a browser test that USES it. base.html's dispatcher submits the form when such a control changes;
until Q281 it disabled the control first, so its own value never reached the server, and no test used the controls (the pass on Q280, row DV).

`tests/e2e/test_q281_data_submit.py` holds CONTROLS: for each template, the tests that use each of its `data-submit` controls. This test walks `templates/`
and `plugins/*/templates`, counts the attribute in each file, and fails for a file or a count CONTROLS does not match, and for a test CONTROLS names that
does not exist. A new control with no browser test fails here. Pure: no database.
"""

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
E2E = ROOT / "tests" / "e2e" / "test_q281_data_submit.py"
# an attribute: after whitespace and followed by whitespace, `>`, `=` or `/`. base.html's comments and its script's `[data-submit]` selector are not.
ATTRIBUTE = re.compile(r"\sdata-submit(?=[\s>=/])")
SKIPPED = {
    "templates/base.html": "the dispatcher itself: its comments and its selector name the attribute, no element carries it"
}


def _controls_table():
    tree = ast.parse(E2E.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "CONTROLS" for t in node.targets):
            return ast.literal_eval(node.value), {n.name for n in tree.body if isinstance(n, ast.FunctionDef)}
    raise AssertionError("CONTROLS is not in the browser test file")


def _found():
    files = list((ROOT / "templates").rglob("*.html")) + list(ROOT.glob("plugins/*/templates/**/*.html"))
    found = {}
    for path in sorted(files):
        rel = path.relative_to(ROOT).as_posix()
        if rel in SKIPPED:
            continue
        count = len(ATTRIBUTE.findall(path.read_text(encoding="utf-8")))
        if count:
            found[rel] = count
    return found


def test_every_data_submit_control_has_a_browser_test():
    table, functions = _controls_table()
    found = _found()
    assert found, "the walk found no data-submit control: the pattern is wrong"
    assert {k: len(v) for k, v in table.items()} == found, (
        "a template's data-submit controls and the tests of tests/e2e/test_q281_data_submit.py's CONTROLS differ: "
        f"{found} in the tree, { ({k: len(v) for k, v in table.items()}) } in CONTROLS"
    )
    for template, names in table.items():
        for name in names:
            assert name in functions, f"{template}: CONTROLS names {name}, which is not a test of the file"


def test_the_dispatcher_never_disables_the_control_it_was_handed():
    """The product half of the same rule: `jenBeginFullPageSubmit` disables only what a person presses."""
    base = (ROOT / "templates" / "base.html").read_text(encoding="utf-8")
    body = base.split("function jenBeginFullPageSubmit(form, submitter) {", 1)[1].split(
        "function jenResetFullPageSubmits", 1
    )[0]
    assert body.count("btn.disabled = true") == 1, "the submitter is disabled in one place only"
    assert "if (pressable) btn.disabled = true;" in body
    for kind in ("'BUTTON'", "'submit'", "'button'", "'image'"):
        assert kind in body, kind
    assert body.count("setAttribute('aria-busy', 'true')") == 1

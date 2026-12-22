"""
tests/test_q281_data_submit_src.py
──────────────────────────────────
(Q281) Every `data-submit` control of the tree has a browser test that USES it. base.html's dispatcher submits the form when such a control changes;
until Q281 it disabled the control first, so its own value never reached the server, and no test used the controls (the pass on Q280, row DV).

`tests/e2e/test_q281_data_submit.py` holds CONTROLS: for each template, the controls it carries, in the order they appear, each with the test that uses it.
This test walks `templates/` and `plugins/` (every `.html`), finds each control, and fails for a control CONTROLS does not name, for a name it does not
find, and for a test CONTROLS names that does not exist. A new control with no browser test fails here. Pure: no database.

(Q282, EC and EQ M49 to M54) A control is KEYED, not counted: its template, its place in that template and the kind of element it is (`select[name=server]`,
`input[name=csv_file]`, `form`). The attribute is found in any case (`DATA-SUBMIT`), inside a Jinja conditional (`{% if x %}data-submit{% endif %}`),
glued to a quote (`class="x"data-submit`), on its own line, or with a value. A control moved within a file, or one that loses the attribute while another
gains it, changes the keys. And the rule of Q282: a SELECT that writes to Kea never submits on change, so every `<select data-submit>` is inside a form
whose method is GET (the IP map's subnet and the two Problems filters); the two Move selects have a Move button.
"""

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
E2E = ROOT / "tests" / "e2e" / "test_q281_data_submit.py"
# the attribute as a name: not part of a longer word or of `data-submitting`; any case. base.html's script names it in a selector, in comments and in prose.
ATTRIBUTE = re.compile(r"(?<![\w-])data-submit(?![\w-])", re.IGNORECASE)
SKIPPED = {
    "templates/base.html": "the dispatcher itself: its comments and its selector name the attribute, no element carries it"
}
# a Jinja comment, an HTML comment and a Jinja statement are blanked (same length) before the search: a statement leaves its place as spaces, so an
# attribute written inside `{% if %}...{% endif %}` is still found, and prose in a comment is not
BLANK = re.compile(r"\{#.*?#\}|<!--.*?-->|\{%.*?%\}", re.DOTALL)


def _controls_table():
    tree = ast.parse(E2E.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "CONTROLS" for t in node.targets):
            return ast.literal_eval(node.value), {n.name for n in tree.body if isinstance(n, ast.FunctionDef)}
    raise AssertionError("CONTROLS is not in the browser test file")


def _templates():
    files = list((ROOT / "templates").rglob("*.html")) + list(ROOT.glob("plugins/**/*.html"))
    return sorted({p for p in files if "node_modules" not in p.parts})


def _blank(text):
    return BLANK.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)


def _tag_at(text, at):
    """(tag name, the tag's own text) of the element whose start tag holds offset `at`, or (None, "")."""
    start = text.rfind("<", 0, at)
    while start != -1 and not re.match(r"<[A-Za-z]", text[start:]):
        start = text.rfind("<", 0, start)
    if start == -1:
        return None, ""
    end = text.find(">", at)
    if end == -1:
        return None, ""
    tag = text[start : end + 1]
    return re.match(r"<([A-Za-z][\w-]*)", tag).group(1).lower(), tag


def _attribute(tag, name):
    m = re.search(r"(?<![\w-])" + name + r"\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))", tag, re.IGNORECASE)
    return next((g for g in m.groups() if g is not None), None) if m else None


def _identity(tag_name, tag):
    name = _attribute(tag, "name")
    return f"{tag_name}[name={name}]" if name else tag_name


def _controls():
    """{template: [(identity, offset, text)]} for every element of the tree that carries the attribute, in the order of the file."""
    found = {}
    for path in _templates():
        rel = path.relative_to(ROOT).as_posix()
        if rel in SKIPPED:
            continue
        text = _blank(path.read_text(encoding="utf-8"))
        rows = []
        for m in ATTRIBUTE.finditer(text):
            tag_name, tag = _tag_at(text, m.start())
            assert tag_name, f"{rel}: data-submit at offset {m.start()} is not inside a start tag"
            rows.append((_identity(tag_name, tag), m.start(), text))
        if rows:
            found[rel] = rows
    return found


def _enclosing_form_method(text, at):
    """The method of the `<form>` that holds offset `at`, lower case ("get" when it has none), or None when no form holds it."""
    tags = list(re.finditer(r"<form\b[^>]*>|</form\s*>", text[:at], re.IGNORECASE))
    if not tags or tags[-1].group(0).startswith("</"):
        return None
    return (_attribute(tags[-1].group(0), "method") or "get").lower()


def test_every_data_submit_control_has_a_browser_test():
    table, functions = _controls_table()
    found = _controls()
    assert found, "the walk found no data-submit control: the pattern is wrong"
    in_tree = {rel: [identity for identity, _at, _text in rows] for rel, rows in found.items()}
    in_table = {rel: [identity for identity, _name in rows] for rel, rows in table.items()}
    assert in_table == in_tree, (
        "a template's data-submit controls and the controls of tests/e2e/test_q281_data_submit.py's CONTROLS differ "
        f"(a control is its template, its place in the file and its kind): {in_tree} in the tree, {in_table} in CONTROLS"
    )
    assert sum(len(v) for v in in_tree.values()) == 8, (
        "eight controls submit on change (FORM-001): the two Move selects have a button since Q282"
    )
    for template, rows in table.items():
        for _identity_name, name in rows:
            assert name in functions, f"{template}: CONTROLS names {name}, which is not a test of the file"


def test_a_select_that_submits_on_change_is_inside_a_form_that_reads():
    """(Q282, FORM-001) A select that writes to Kea never submits on change: every `<select data-submit>` is inside a form whose method is GET."""
    selects = 0
    for rel, rows in _controls().items():
        for identity, at, text in rows:
            if not identity.startswith("select"):
                continue
            selects += 1
            assert _enclosing_form_method(text, at) == "get", (
                f"{rel}: {identity} submits on change inside a form that is not a GET"
            )
    assert selects == 3, "the IP map's subnet and the two Problems filters are the selects that submit on change"


class TestTheWalkSeesEverySpelling:
    """(Q282, EQ M49 to M54) The spellings reader B passed by, each as its own text through the walk's own functions."""

    @staticmethod
    def _keys(html):
        text = _blank(html)
        return [
            (_identity(*_tag_at(text, m.start())), _enclosing_form_method(text, m.start()))
            for m in ATTRIBUTE.finditer(text)
        ]

    def test_the_usual_spelling(self):
        assert self._keys('<form method="GET"><select name="a" data-submit></select></form>') == [
            ("select[name=a]", "get")
        ]

    def test_upper_case(self):  # M49
        assert self._keys('<form method="GET"><select name="a" DATA-SUBMIT></select></form>') == [
            ("select[name=a]", "get")
        ]

    def test_inside_a_jinja_conditional(self):  # M50
        html = '<form method="POST"><select name="a" {% if x %}data-submit{% endif %}></select></form>'
        assert self._keys(html) == [("select[name=a]", "post")]

    def test_glued_to_a_quote(self):  # M52
        assert self._keys('<form><select name="a" class="x"data-submit></select></form>') == [("select[name=a]", "get")]

    def test_on_its_own_line_and_with_a_value(self):  # M51
        assert self._keys('<form method="get"><select name="a"\ndata-submit="1"\n></select></form>') == [
            ("select[name=a]", "get")
        ]
        assert self._keys("<form method='get'><input type=file name=f data-submit=''></form>") == [
            ("input[name=f]", "get")
        ]

    def test_a_control_moved_inside_a_file_changes_the_keys(self):  # M54
        before = self._keys('<form><input name="file" data-submit><input name="csv_file" data-submit></form>')
        after = self._keys(
            '<form><input name="file" data-submit><input name="csv_file"><select name="x" data-submit></select></form>'
        )
        assert len(before) == len(after) == 2 and before != after

    def test_a_comment_prose_and_the_longer_names_are_no_control(self):
        html = (
            "{# a data-submit control #}<!-- data-submit --><form data-submitting='1'><div data-submit-x></div></form>"
        )
        assert self._keys(html) == []

    def test_a_select_outside_any_form_has_no_method(self):
        assert self._keys("<select name='a' data-submit></select>") == [("select[name=a]", None)]
        assert self._keys("<form></form><select name='a' data-submit></select>") == [("select[name=a]", None)]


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

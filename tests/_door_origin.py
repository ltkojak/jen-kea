"""
tests/_door_origin.py
─────────────────────
Q263 moved each statement over Kea's reservation tables from the module that ran it into the door's engine (`jen/services/kea_store/sql_engine.py`),
as a method of `Statements` named `<module>_<function>_<n>` with the statement's text unchanged. The whole-tree audits written before the move
(`tests/test_q249_b.py` to `tests/test_q257.py`) hold rules PER MODULE: which module reads `hosts`, how many times, and whether it asks the one rule.

`read(rel)` is a module's source as those audits read it: the file, and after it the text of that module's statements in the engine. The engine's own
file reads WITHOUT them, so a statement is counted once, under the module it came from.
"""

import ast
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
ENGINE = "jen/services/kea_store/sql_engine.py"
_NAME = re.compile(r"^([a-z0-9]+(?:_[a-z0-9]+)*?)_(.+)_(\d+)$")


def _engine():
    return (ROOT / ENGINE).read_text(encoding="utf-8").replace("\r\n", "\n")


def _modules():
    return {
        p.stem: p.relative_to(ROOT).as_posix()
        for d in ("jen/routes", "jen/services")
        for p in sorted((ROOT / d).glob("*.py"))
    }


def moved():
    """[(module's path, function, the method's name, the method's source)] for every named statement of the engine."""
    src = _engine()
    tree = ast.parse(src)
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Statements")
    modules = _modules()
    out = []
    for node in cls.body:
        if not isinstance(node, ast.FunctionDef) or not re.search(r"_\d+$", node.name):
            continue
        doc = ast.get_docstring(node) or ""
        found = re.fullmatch(r"From `([a-z0-9_]+)\.([A-Za-z0-9_]+)`\.", doc)
        assert found, node.name
        assert found.group(1) in modules, node.name
        out.append((modules[found.group(1)], found.group(2), node.name, ast.get_source_segment(src, node)))
    return out


def statements_of(rel, function=None):
    """The text of the engine's statements that came from module `rel` (and from `function` of it, when given)."""
    return "\n\n".join(
        text
        for path, func, _name, text in moved()
        if path == rel and (function is None or func.lstrip("_") == function.lstrip("_"))
    )


def read(rel):
    rel = pathlib.PurePosixPath(str(rel).replace("\\", "/")).as_posix()
    if rel.startswith(ROOT.as_posix()):
        rel = rel[len(ROOT.as_posix()) + 1 :]
    text = (ROOT / rel).read_text(encoding="utf-8").replace("\r\n", "\n")
    if rel == ENGINE:
        for _path, _func, _name, body in moved():
            text = text.replace(body, "")
        return text
    extra = statements_of(rel)
    return text + ("\n\n# -- this module's statements in the door's engine --\n" + extra if extra else "")

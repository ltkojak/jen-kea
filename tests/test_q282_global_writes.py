"""
tests/test_q282_global_writes.py
────────────────────────────────
(Q282, EB of the pass on Q281) A change to Kea that no single subnet owns needs a caller with every subnet. Q281's pass found the global DDNS naming and the four D2 routes written
by an admin who may see one subnet; each was an `@admin_required` view that reached the change set with no question about WHICH subnets the caller has. This file asks the question of
EVERY view under `jen/routes/` (the whole tree, never a file list), with `ast` and no import of the app, so it runs with `py -m pytest --noconftest tests/test_q282_global_writes.py`.

A view is "a writer" when a call to `apply_change`, `_apply_dhcp4_change`, `_apply_dhcp6_change`, `_apply_d2_change`, `_save_ddns4` or `_save_ddns6` is reachable from it through
the functions of its own module (the closure is computed inside the module). A writer passes when

  (a) it is decorated `superadmin_required` (under any alias the module imports it as), or
  (b) it reads `current_user.all_subnets` - itself or in a function of its module it calls - on a line BEFORE its first call that reaches the change set, or
  (c) in the same position it calls `assert_subnet_access`, `assert_subnet6_access` or `can_access_subnet` (the change is one subnet's own), or
  (d) it is on `REVIEWED` below with the reason.
"""

import ast
import pathlib

ROUTES = pathlib.Path(__file__).resolve().parent.parent / "jen" / "routes"

#: the calls that reach `kea_changeset.apply_change` from a route (the last four are the two DDNS savers and the two daemon wrappers of the Subnets page)
ROOTS = {"apply_change", "_apply_dhcp4_change", "_apply_dhcp6_change", "_apply_d2_change", "_save_ddns4", "_save_ddns6"}
#: (b) the attribute whose read is the question
ALL_SUBNETS = "all_subnets"
#: (c) the single-subnet checks
SINGLE_SUBNET = {"assert_subnet_access", "assert_subnet6_access", "can_access_subnet"}

#: (d) `"<path under jen/routes>::<view>": "why it is safe without (a) to (c)"`. Empty: every writer of the tree passes (a), (b) or (c).
REVIEWED: dict[str, str] = {}


def _calls(node):
    """`[(name, lineno)]` of every call under `node`: a plain name or the attribute of an expression (`x.y()` is `y`)."""
    out = []
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            f = n.func
            if isinstance(f, ast.Name):
                out.append((f.id, n.lineno))
            elif isinstance(f, ast.Attribute):
                out.append((f.attr, n.lineno))
    return out


def _decorator_names(fn, aliases):
    names = set()
    for d in fn.decorator_list:
        t = d.func if isinstance(d, ast.Call) else d
        raw = t.id if isinstance(t, ast.Name) else (t.attr if isinstance(t, ast.Attribute) else "")
        names.add(aliases.get(raw, raw))
    return names


def _is_view(fn):
    return any(
        isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr == "route"
        for d in fn.decorator_list
    )


def _closure(funcs, seed):
    """The names of the module's functions that call a member of `seed` or of the closure so far."""
    found = set()
    changed = True
    while changed:
        changed = False
        for name, fn in funcs.items():
            if name in found:
                continue
            called = {c for c, _ in _calls(fn)}
            if called & seed or called & found:
                found.add(name)
                changed = True
    return found


def _reads_all_subnets(fn):
    return any(isinstance(n, ast.Attribute) and n.attr == ALL_SUBNETS for n in ast.walk(fn))


def survey(source: str):
    """`[(view name, passes_by, first_write_line)]` for every writer view of one module; `passes_by` is "a", "b", "c" or "" (none)."""
    tree = ast.parse(source)
    aliases = {}
    for node in tree.body:
        if isinstance(node, ast.ImportFrom):
            for a in node.names:
                aliases[a.asname or a.name] = a.name
    funcs = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    writers = _closure(funcs, ROOTS)
    asks_all = {name for name, fn in funcs.items() if _reads_all_subnets(fn)}
    asks_all |= _closure(funcs, asks_all)
    asks_one = _closure(funcs, SINGLE_SUBNET) | {
        name for name, fn in funcs.items() if {c for c, _ in _calls(fn)} & SINGLE_SUBNET
    }
    out = []
    for name, fn in funcs.items():
        if not _is_view(fn) or name not in writers:
            continue
        calls = _calls(fn)
        write_lines = [ln for c, ln in calls if c in ROOTS or c in writers]
        first_write = min(write_lines)
        if "superadmin_required" in _decorator_names(fn, aliases):
            out.append((name, "a", first_write))
            continue
        all_lines = [n.lineno for n in ast.walk(fn) if isinstance(n, ast.Attribute) and n.attr == ALL_SUBNETS]
        all_lines += [ln for c, ln in calls if c in asks_all]
        one_lines = [ln for c, ln in calls if c in SINGLE_SUBNET or c in asks_one]
        if any(ln < first_write for ln in all_lines):
            out.append((name, "b", first_write))
        elif any(ln < first_write for ln in one_lines):
            out.append((name, "c", first_write))
        else:
            out.append((name, "", first_write))
    return out


def _walk_tree():
    found = []
    for path in sorted(ROUTES.rglob("*.py")):
        rel = path.relative_to(ROUTES).as_posix()
        for name, by, line in survey(path.read_text(encoding="utf-8")):
            found.append((f"{rel}::{name}", by, line))
    return found


class TestEveryWriterAsksWhichSubnets:
    def test_the_walk_sees_the_writers_of_the_tree(self):
        """The walk is not asleep: it finds the DDNS views, the Subnets page's and the Settings routes that write Kea."""
        names = {key for key, _by, _ln in _walk_tree()}
        for must in (
            "ddns.py::ddns_naming_save",
            "ddns.py::ddns_d2_domain_add",
            "ddns.py::ddns_d2_tsig_remove",
            "subnets.py::dhcp_options_set",
            "subnets.py::dhcp_class_delete",
            "subnets.py::add_subnet6_post",
            "settings/authoring.py::author_kea_config_post",
        ):
            assert must in names, (must, sorted(names))
        assert len(names) >= 25, len(names)

    def test_every_writer_is_superadmin_or_asks_for_every_subnet_or_for_its_one_subnet(self):
        bad = [(key, line) for key, by, line in _walk_tree() if not by and key not in REVIEWED]
        assert not bad, (
            "a view reaches the Kea change set with no question about which subnets the caller has (docs/SAFETY_INVARIANTS.md, the rule of Q282): "
            + ", ".join(f"{k} (line {ln})" for k, ln in bad)
        )

    def test_the_reviewed_list_has_no_stale_entry_and_every_entry_a_reason(self):
        keys = {key for key, _by, _ln in _walk_tree()}
        for key, why in REVIEWED.items():
            assert key in keys, f"{key} is on REVIEWED and no longer a writer: take it off"
            assert len(why) > 20, f"{key} needs its reason"

    def test_the_ddns_views_ask_before_they_write(self):
        by = {key: how for key, how, _ln in _walk_tree()}
        for view in (
            "ddns_naming_save",
            "ddns_d2_domain_add",
            "ddns_d2_domain_remove",
            "ddns_d2_tsig_add",
            "ddns_d2_tsig_remove",
        ):
            assert by[f"ddns.py::{view}"] == "b", view


class TestTheWalkSeesWhatItShouldNotLetThrough:
    """The walk itself, on small modules: a mutation of a real route that drops its question is a view with no pass."""

    ROUTE = (
        "from jen.services.access import superadmin_required as _sa\n"
        "@bp.route('/x', methods=['POST'])\n"
        "{deco}\n"
        "def view():\n"
        "{ask}"
        "    return _apply_dhcp4_change(m, 'x', {{}})\n"
        "def _apply_dhcp4_change(m, p, c):\n"
        "    return __changeset.apply_change('dhcp4', m, p)\n"
    )

    def _by(self, deco="@_admin_required", ask=""):
        return {name: by for name, by, _ln in survey(self.ROUTE.format(deco=deco, ask=ask))}

    def test_an_admin_view_with_no_question_is_found(self):
        assert self._by() == {"view": ""}

    def test_each_kind_of_question_passes(self):
        assert self._by(deco="@_sa") == {"view": "a"}
        assert self._by(ask="    if not current_user.all_subnets:\n        return None\n") == {"view": "b"}
        assert self._by(ask="    assert_subnet_access(1)\n") == {"view": "c"}

    def test_a_question_asked_after_the_write_does_not_count(self):
        src = (
            "@bp.route('/x', methods=['POST'])\n"
            "@_admin_required\n"
            "def view():\n"
            "    r = _apply_dhcp4_change(m, 'x', {})\n"
            "    if not current_user.all_subnets:\n"
            "        return None\n"
            "    return r\n"
            "def _apply_dhcp4_change(m, p, c):\n"
            "    return __changeset.apply_change('dhcp4', m, p)\n"
        )
        assert {n: b for n, b, _ln in survey(src)} == {"view": ""}

    def test_a_question_in_a_helper_the_view_calls_counts(self):
        src = self.ROUTE.format(deco="@_admin_required", ask="    if not _ok():\n        return None\n")
        src += "def _ok():\n    return current_user.all_subnets\n"
        assert {n: b for n, b, _ln in survey(src)} == {"view": "b"}

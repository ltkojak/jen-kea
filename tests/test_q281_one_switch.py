"""Q281: the IPv6 half of a page is asked for in ONE way. Pure (runs with --noconftest): it reads the tree.

Options, client classes and the DDNS Naming tab take `family=v6`. Each route module reads it with its own small `_family()` (a blueprint has no
shared module of helpers), and the two must not drift: both read `request.values`, both compare the stripped value with "v6", both end in a 404 while
IPv6 is off. The switch the pages draw is one macro."""

import ast
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
MODULES = ("jen/routes/subnets.py", "jen/routes/ddns.py")


def _function(path, name):
    tree = ast.parse((ROOT / path).read_text(encoding="utf-8"))
    found = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name]
    assert len(found) == 1, f"{path}: {len(found)} functions named {name}"
    return found[0]


def test_each_module_reads_the_family_the_same_way():
    for path in MODULES:
        source = ast.unparse(_function(path, "_family"))
        assert "(request.values.get('family') or '').strip() == 'v6'" in source, path
        assert source.count("return 'v6'") == 1 and source.rstrip().endswith("return 'v4'"), path
        # the IPv6 half is a 404 while IPv6 is off, before "v6" is returned
        refuses = "_require_ipv6()" in source or ("is_ipv6_enabled()" in source and "abort(404)" in source)
        assert refuses, f"{path}: _family() returns v6 without asking whether IPv6 is on"


def test_no_other_route_module_reads_the_family_itself():
    readers = []
    for path in sorted((ROOT / "jen" / "routes").glob("*.py")):
        text = path.read_text(encoding="utf-8")
        tree = ast.parse(text)
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                body = ast.unparse(node)
                if re.search(r"\.get\('family'\)", body) and node.name != "_family":
                    readers.append(f"{path.name}:{node.name}")
    # (Q285) reviewed: `_get_import_plan` reads the `family` key of an import SOURCE's own record (`_IMPORT_SOURCES`), never the request
    # (Q286, JU) reviewed: `_waiting_plans` reads the same key of each waiting plan's source record, to leave IPv6 plans out while IPv6 is off
    assert readers == ["subnets.py:_get_import_plan", "subnets.py:_waiting_plans"], (
        f"read the family through _family(): {readers}"
    )
    for name in ("_get_import_plan", "_waiting_plans"):
        body = ast.unparse(_function("jen/routes/subnets.py", name))
        assert "request" not in body and "_IMPORT_SOURCES.get(entry.get('source'), {}).get('family')" in body, name


def test_the_switch_is_one_macro_and_every_caller_gives_it_the_path_only():
    macro_file = (ROOT / "templates" / "_ip_version_control.html").read_text(encoding="utf-8")
    assert macro_file.count("{% macro ip_family_control(") == 1
    assert "{% macro ip_family_control(path) -%}" in macro_file
    calls = []
    for path in sorted((ROOT / "templates").rglob("*.html")):
        calls += [
            (path.name, m) for m in re.findall(r"\{\{\s*ip_family_control\(([^)]*)\)", path.read_text(encoding="utf-8"))
        ]
    assert sorted(name for name, _ in calls) == ["ddns.html", "dhcp_classes.html", "dhcp_options.html"]
    for name, args in calls:
        assert "," not in args, f"{name}: ip_family_control takes the path only"

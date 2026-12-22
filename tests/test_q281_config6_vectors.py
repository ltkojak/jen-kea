"""
tests/test_q281_config6_vectors.py
───────────────────────────────────
(Q281, lane V) `tests/vectors/q281_config6.json` is what `tests/kea_compat/test_q281_config6.py` gives a real kea-dhcp6: the calls Jen's IPv6 options, client-class and DDNS routes make
on the engine (`jen/services/kea_config_edit.py`). This file keeps that vector true to the routes and to the engine, and it runs with no database (`py -m pytest --noconftest`):

* every recorded call names an engine function that exists, with arguments that bind to its signature;
* every case applied to the vector's base gives the codes and the document facts the case records;
* every case that names a route and the form posted to it is re-derived here from the form with the route's OWN helpers (`_parse_option_level_key`, `_build_class_expression`,
  `merge_class_fields`, the catalog and `normalize`), and the call it gives is the call the vector records;
* the keys the DDNS form writes (read from the route's source with `ast`) are the keys of the full DDNS case;
* every engine function the three routes call for a write (read from the source with `ast`) is in at least one case.

The documents the pages refuse are checked to be made, and the vector holds no secret.
"""

import ast
import copy
import inspect
import pathlib

import pytest
from werkzeug.datastructures import MultiDict

from jen.routes import subnets as routes_subnets
from jen.services import dhcp_options as opts
from jen.services import kea_classes as classes_mod
from jen.services import kea_config_edit as edit
from jen.services.text import whole
from tests.kea_compat import q281_vector as vec

VECTOR = vec.load()
BASE = VECTOR["base"]
ROOT = pathlib.Path(__file__).resolve().parent.parent
ALL_CASES = [(g, c) for g in vec.GROUPS for c in VECTOR[g]]
ENGINE_CALLS = [
    (g, c["name"], call) for g in vec.GROUPS for c in VECTOR[g] for call in c["calls"] if "function" in call
] + [
    (g, c["name"], call) for g in ("refused", "page_only") for c in VECTOR[g] for call in c["ops"] if "function" in call
]


def _engine_calls(case):
    return [call for call in case["calls"] if "function" in call]


class TestTheVectorIsWellFormed:
    def test_the_groups_are_there_and_not_empty(self):
        for group in (*vec.GROUPS, "refused", "page_only"):
            assert VECTOR[group], group

    def test_names_are_unique_within_a_group(self):
        for group in (*vec.GROUPS, "refused", "page_only"):
            names = [c["name"] for c in VECTOR[group]]
            assert len(names) == len(set(names)), group

    @pytest.mark.parametrize(("group", "name", "call"), ENGINE_CALLS, ids=lambda v: v if isinstance(v, str) else "")
    def test_every_call_names_an_engine_function_with_arguments_that_bind(self, group, name, call):
        assert call["function"] in vec.ENGINE, name
        function = getattr(edit, call["function"])
        inspect.signature(function).bind(
            {"Dhcp6": {}}, *vec.decode(call["args"]), **vec.decode(call.get("kwargs") or {})
        )

    def test_every_engine_function_of_the_proof_exists_and_is_used(self):
        used = {call["function"] for _g, _n, call in ENGINE_CALLS}
        assert used == set(vec.ENGINE)

    def test_the_vector_holds_no_secret(self):
        text = vec.PATH.read_text(encoding="utf-8").lower()
        assert "password" not in text and '"user"' not in text and "token" not in text

    def test_a_row_proved_by_the_file_parser_says_what_was_measured(self):
        marked = [c for g in (*vec.GROUPS, "refused", "page_only") for c in VECTOR[g] if c.get("by")]
        assert marked
        for case in marked:
            assert case["by"] == "file" and "measured" in case["by_why"], case["name"]

    def test_every_page_only_row_says_what_each_version_does(self):
        for case in VECTOR["page_only"]:
            assert set(case["kea"]) == {"3.0", "3.2", "3.3"}, case["name"]
            assert set(case["kea"].values()) <= {"accepted", "refused", "accepted-not-started"}, case["name"]


class TestTheCasesHold:
    @pytest.mark.parametrize(("group", "case"), ALL_CASES, ids=lambda v: v if isinstance(v, str) else v["name"])
    def test_the_codes_and_the_facts_of_the_result(self, group, case):
        doc, codes = vec.case_document(BASE, case)
        assert codes == case["codes"], case["name"]
        assert vec.holds(doc, case["expect"]) == [], case["name"]

    @pytest.mark.parametrize(("group", "case"), ALL_CASES, ids=lambda v: v if isinstance(v, str) else v["name"])
    def test_the_argument_document_is_never_changed(self, group, case):
        before = copy.deepcopy(BASE)
        vec.case_document(BASE, case)
        assert before == BASE

    def test_a_case_that_refuses_changes_nothing(self):
        for _group, case in ALL_CASES:
            if set(case["codes"]) - {"ok"} == set(case["codes"]) and case["codes"]:
                doc, _codes = vec.case_document(BASE, case)
                assert doc == BASE, case["name"]

    def test_the_documents_the_pages_refuse_are_made_and_differ_from_the_base(self):
        for group in ("refused", "page_only"):
            for case in VECTOR[group]:
                doc, _codes = vec.apply_calls(BASE, case["ops"])
                assert doc != BASE, case["name"]

    def test_the_cases_cover_what_the_proof_is_for(self):
        by_name = {c["name"] for g in vec.GROUPS for c in VECTOR[g]}
        # one option of every data type of the catalog at every level the page edits
        types = {
            opts.V6_OPTIONS[int(n.split("-")[2])]["type"]
            for n in by_name
            if n.startswith("set-") and n.split("-")[2].isdigit()
        }
        assert types == {"uint8", "ipv6", "fqdn-list", "ipv6-list", "fqdn", "uint32", "string"}
        for level in ("global", "network", "subnet", "pool", "class"):
            assert any(n.startswith(f"set-{level}-") for n in by_name), level
            assert any(n.startswith(f"custom-hex-{level}-") for n in by_name), level
            assert f"remove-{level}-24" in by_name, level
        for code in opts.V6_OPTIONS:
            assert f"set-global-{code}-{opts.V6_OPTIONS[code]['name']}" in by_name, code
        shapes = {
            r["field"]
            for c in VECTOR["classes"]
            if c.get("route") == "class-save"
            for r in (c["form"].get("rule_field") and [{"field": f} for f in c["form"]["rule_field"]] or [])
        }
        assert shapes == set(classes_mod.FIELDS6)
        assert any(c["form"].get("mode") == "advanced" for c in VECTOR["classes"] if c.get("route") == "class-save")
        for level in ("subnet", "pool", "network"):
            for mode in ("guard", "additional"):
                assert f"attach-{mode}-{level}" in by_name and f"detach-{mode}-{level}" in by_name


# ── the calls are the routes' calls ──────────────────────────────────────────────────────────────────────────────────────────────────────


def _derive_option_set(form):
    """What `dhcp_options_set` (family v6) hands `set_option6`, from the form posted, by the route's own helpers."""
    level, key = routes_subnets._parse_option_level_key(form["level"], form["key"])
    code = whole(form["code"].strip())
    assert code is not None and 1 <= code <= 65535
    if form.get("custom") == "1":
        assert code not in opts.V6_OPTIONS
        name, opt_type, csv_format, engine_name = f"code {code}", "hex", False, None
    else:
        entry = opts.V6_OPTIONS[code]
        name, opt_type, csv_format, engine_name = entry["name"], entry["type"], True, entry["name"]
    assert opts.validate(opt_type, form["data"].strip()) is None, name
    data = opts.normalize(opt_type, form["data"].strip(), family="v6")
    return {
        "function": "set_option6",
        "args": [level, level_key_json(key), code, engine_name, data],
        "kwargs": {"csv_format": csv_format},
    }


def level_key_json(key):
    return {"tuple": list(key)} if isinstance(key, tuple) else key


def _derive_option_remove(form):
    level, key = routes_subnets._parse_option_level_key(form["level"], form["key"])
    return {
        "function": "remove_option6",
        "args": [level, level_key_json(key), whole(form["code"].strip())],
        "kwargs": {},
    }


def _derive_class_save(form):
    f = MultiDict([(k, x) for k, v in form.items() for x in (v if isinstance(v, list) else [v])])
    name, is_new = routes_subnets._class_form_identity(f)
    expr, user_context, error = routes_subnets._build_class_expression(f, "v6")
    assert error is None
    existing = next((c for c in BASE.get("client-classes") or [] if c.get("name") == name), None)
    assert (existing is None) == is_new
    keys = classes_mod.attachment_keys(BASE, None, "v6")
    merged = classes_mod.merge_class_fields(
        existing,
        name,
        expr,
        user_context=user_context,
        next_server=None,
        server_hostname=None,
        boot_file_name=None,
        only_key=keys["only"],
        only_additional=f.get("only_additional") == "1",
        family="v6",
    )
    return {"function": "upsert_class6", "args": [merged], "kwargs": {}}


def _derive_class_attach(form):
    level, key = routes_subnets._parse_option_level_key(form["scope_level"], form["scope_key"])
    return {
        "function": "attach_class6",
        "args": [form["name"].strip(), level, level_key_json(key)],
        "kwargs": {"mode": form.get("mode", "guard"), "attach": form.get("attach") == "1", "version": None},
    }


DERIVE = {
    "options-set": _derive_option_set,
    "options-remove": _derive_option_remove,
    "class-save": _derive_class_save,
    "class-attach": _derive_class_attach,
    "class-delete": lambda form: {"function": "delete_class6", "args": [form["name"].strip()], "kwargs": {}},
    "class-reorder": lambda form: {
        "function": "reorder_class6",
        "args": [form["name"].strip(), form["direction"]],
        "kwargs": {},
    },
}
ROUTED = [(g, c) for g, c in ALL_CASES if c.get("route") and c["route"] != "ddns-save"]


class TestTheRoutesMakeTheRecordedCalls:
    @pytest.mark.parametrize(("group", "case"), ROUTED, ids=lambda v: v if isinstance(v, str) else v["name"])
    def test_the_last_call_of_the_case_is_what_the_route_derives_from_its_form(self, group, case):
        assert case["form"]["family"] == "v6"
        derived = DERIVE[case["route"]](case["form"])
        recorded = _engine_calls(case)[-1]
        assert recorded["function"] == derived["function"], case["name"]
        assert recorded["args"] == derived["args"], case["name"]
        assert recorded.get("kwargs") == derived["kwargs"], case["name"]

    def test_the_routes_of_the_cases_are_the_ones_derived_here(self):
        assert {c["route"] for _g, c in ALL_CASES if c.get("route")} == set(DERIVE) | {"ddns-save"}

    def test_the_ddns_form_writes_these_keys_and_the_full_case_has_all_of_them(self):
        source = (ROOT / "jen" / "routes" / "ddns.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        route = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "ddns_naming_save")
        values = next(
            n.value
            for n in ast.walk(route)
            if isinstance(n, ast.Assign)
            and any(getattr(t, "id", "") == "values" for t in n.targets)
            and isinstance(n.value, ast.Dict)
        )
        keys = {k.value for k in values.keys}
        assert len(keys) == 15
        full = next(c for c in VECTOR["ddns"] if c["name"] == "every-key-at-once")
        assert set(_engine_calls(full)[-1]["args"][0]) == keys
        # every ddns case that names the route posts the whole form, less what the route takes out of the values (`omits`, (Q282, R2): only `server-ip`)
        for case in VECTOR["ddns"]:
            if case.get("route") == "ddns-save":
                assert set(_engine_calls(case)[-1]["args"][0]) == keys - set(case.get("omits", ())), case["name"]

    def test_the_route_takes_server_ip_out_of_the_values_when_the_page_opened_with_it(self):
        """(Q282, R2) `omits` is what `ddns_naming_save` does: it deletes `values["server-ip"]` when the address posted is the one the page opened with. Read from the route's source with `ast`."""
        tree = ast.parse((ROOT / "jen" / "routes" / "ddns.py").read_text(encoding="utf-8"))
        route = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "ddns_naming_save")
        deleted = {
            sub.slice.value
            for node in ast.walk(route)
            if isinstance(node, ast.Delete)
            for sub in node.targets
            if isinstance(sub, ast.Subscript)
            and isinstance(sub.value, ast.Name)
            and sub.value.id == "values"
            and isinstance(sub.slice, ast.Constant)
        }
        assert deleted == {"server-ip"}
        omitting = [c for c in VECTOR["ddns"] if c.get("omits")]
        assert {tuple(c["omits"]) for c in omitting} == {("server-ip",)}
        # a case that omits it leaves the address as the file had it: absent when the file held no block, the held one when it did
        for case in omitting:
            doc, _codes = vec.case_document(BASE, case)
            held = (doc.get("dhcp-ddns") or {}).get("server-ip")
            assert held in (None, "::1"), case["name"]
        assert {c["name"] for c in omitting} == {"save-leaves-server-ip-out", "save-leaves-a-held-server-ip-as-it-is"}

    def test_the_form_never_writes_what_the_facts_say_it_must_not(self):
        for _g, _n, call in ENGINE_CALLS:
            if call["function"] == "set_ddns6":
                assert not (set(call["args"][0]) & {"max-queue-size", "sender-ip", "sender-port", "ddns-ttl"})


def _six_functions_a_route_calls(path, route_names):
    tree = ast.parse((ROOT / "jen" / "routes" / path).read_text(encoding="utf-8"))
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name in route_names:
            for sub in ast.walk(node):
                if (
                    isinstance(sub, ast.Attribute)
                    and isinstance(sub.value, ast.Name)
                    and sub.value.id == "__edit"
                    and sub.attr.endswith("6")
                ):
                    found.add(sub.attr)
    return found


class TestEveryWriteTheRoutesMakeIsInAtLeastOneCase:
    def test_the_options_the_classes_and_the_ddns_routes_call_only_functions_the_vector_covers(self):
        written = _six_functions_a_route_calls(
            "subnets.py",
            {
                "dhcp_options_set",
                "dhcp_options_remove",
                "dhcp_class_save",
                "dhcp_class_preview",
                "dhcp_class_delete",
                "dhcp_class_reorder",
                "dhcp_class_attach",
            },
        ) | _six_functions_a_route_calls("ddns.py", {"_save_ddns6", "ddns_naming_save"})
        assert written == set(vec.ENGINE)
        covered = {
            call["function"]
            for group in vec.GROUPS
            for case in VECTOR[group]
            for call in case["calls"]
            if "function" in call
        }
        assert written <= covered

    def test_each_function_is_in_a_case_that_is_made_the_way_a_route_makes_it(self):
        routed = {_engine_calls(c)[-1]["function"] for _g, c in ALL_CASES if c.get("route")}
        assert routed == set(vec.ENGINE)

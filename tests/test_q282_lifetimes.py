"""
tests/test_q282_lifetimes.py
────────────────────────────
(Q282, T13) A subnet's lifetime edited over the API.

`config-get` writes `min-valid-lifetime` and `max-valid-lifetime` into every subnet (and, for kea-dhcp6, the preferred ones), each equal to the lifetime the subnet has, and `config-set` of that document with the
lifetime alone changed is REFUSED: `the value of (default) valid-lifetime (5000) is not between min-valid-lifetime (4000) and max-valid-lifetime (4000)`. The Edit pages (`edit_subnet_post`,
`edit_subnet6_post`) call `kea_config_edit.patch_subnet4` / `patch_subnet6`, which wrote the lifetime alone - so on the API transport EVERY edit of a lifetime was refused, in kea-dhcp4 (stable) and kea-dhcp6.

`tests/vectors/q282_lifetimes.json` is what the real daemons said (3.0.5, 3.2.1 and 3.3.4, kea-dhcp4 and kea-dhcp6, a private network namespace): per version and per document the daemon's own `config-get`
(the document the edit is made on), what `config-test` and `config-set` answered to each edit of Jen's functions with the rule (`after`) and without it (`before`), and the control (`raw-valid-5000`: the lifetime
alone written into the document). The rule: when the edit sets a lifetime at an object, a `min-` and `max-` of that SAME object that both equal the value it had before move with it; any other bound is the
operator's and is left for Kea to judge (the vector's `*-range` documents: a range of 1000 to 8000, an edit to 9000 that Kea refuses, as it should). Pure: runs under `--noconftest`.
"""

import ast
import copy
import json
import pathlib
import re

import pytest

from jen.services import kea_config_edit as edit

ROOT = pathlib.Path(__file__).resolve().parent.parent
VECTOR = json.loads((ROOT / "tests" / "vectors" / "q282_lifetimes.json").read_text(encoding="utf-8"))
VERSIONS = ("3.0.5", "3.2.1", "3.3.4")
DOCS4 = ("dhcp4-own", "dhcp4-inherit", "dhcp4-own-range")
DOCS6 = ("dhcp6-own", "dhcp6-inherit", "dhcp6-own-range")


def subnet(cfg, service):
    return cfg["Dhcp6" if service == "dhcp6" else "Dhcp4"]["subnet6" if service == "dhcp6" else "subnet4"][0]


def apply_edit(service, cfg, **fields):
    if service == "dhcp4":
        return edit.patch_subnet4(
            cfg, 1, "", [], fields.get("valid", ""), fields.get("renew", ""), fields.get("rebind", ""), "", ""
        )
    return edit.patch_subnet6(
        cfg,
        1,
        "",
        [],
        fields.get("preferred", ""),
        fields.get("valid", ""),
        fields.get("renew", ""),
        fields.get("rebind", ""),
        "",
    )


class TestTheRealDaemonsRefusedTheLifetimeAlone:
    """What the vector says Kea did - the facts the rule rests on, read from the recorded answers."""

    @pytest.mark.parametrize("version", VERSIONS)
    def test_config_get_writes_the_bounds_equal_to_the_lifetime(self, version):
        for tag in ("dhcp4-own", "dhcp4-inherit"):
            sub = subnet(VECTOR[version]["documents"][tag]["config_get"], "dhcp4")
            assert sub["min-valid-lifetime"] == sub["max-valid-lifetime"] == sub["valid-lifetime"] == 4000
        for tag in ("dhcp6-own", "dhcp6-inherit"):
            sub = subnet(VECTOR[version]["documents"][tag]["config_get"], "dhcp6")
            assert sub["min-valid-lifetime"] == sub["max-valid-lifetime"] == sub["valid-lifetime"] == 4000
            assert sub["min-preferred-lifetime"] == sub["max-preferred-lifetime"] == sub["preferred-lifetime"] == 3000

    @pytest.mark.parametrize("version", VERSIONS)
    def test_the_lifetime_alone_is_refused_and_the_sentence_names_the_bounds(self, version):
        for tag in ("dhcp4-own", "dhcp4-inherit", "dhcp6-own", "dhcp6-inherit"):
            answer = VECTOR[version]["documents"][tag]["after"]["raw-valid-5000"]
            assert answer["test"] == 1 and answer["set"] is None
            assert "is not between min-valid-lifetime (4000) and max-valid-lifetime (4000)" in answer["text"]

    @pytest.mark.parametrize("version", VERSIONS)
    def test_jens_edit_without_the_rule_was_refused_on_every_version_and_both_families(self, version):
        before = VECTOR[version]["before"]
        refused = [
            name
            for name, answer in before.items()
            if answer["test"] == 1 and ("jen-valid" in name or "jen-preferred" in name)
        ]
        assert any(n.startswith("dhcp4-own-jen-valid") for n in refused)
        assert any(n.startswith("dhcp4-inherit-jen-valid") for n in refused)
        assert any(n.startswith("dhcp6-own-jen-preferred") for n in refused)
        assert any(n.startswith("dhcp6-inherit-jen-valid") for n in refused)
        for name, answer in before.items():  # renew and rebind were never refused: they have no bounds
            if "renew" in name or "rebind" in name:
                assert answer["test"] == 0, name


class TestJensEditNowMovesTheBoundsWithTheLifetime:
    @pytest.mark.parametrize("version", VERSIONS)
    def test_every_edit_of_the_vector_is_what_the_daemon_accepted(self, version):
        """The documents are the daemon's own; Jen's function makes each edit of them; the recorded answer to the same edit made with the function (`after`) is an acceptance. The only edit Kea refuses is the one that leaves
        the operator's own range (the control that the rule does not hide a real limit)."""
        for tag, doc in VECTOR[version]["documents"].items():
            service = "dhcp6" if tag.startswith("dhcp6") else "dhcp4"
            for name, answer in doc["after"].items():
                if name == "raw-valid-5000":
                    assert (answer["test"] == 0) == tag.endswith("-range"), (tag, name)
                elif name == "jen-valid-9000" and tag.endswith("-range"):
                    assert answer["test"] == 1 and "(9000)" in answer["text"], (tag, name)
                elif "-jen-" in name or name.startswith("jen-"):
                    assert answer["test"] == 0 and answer["set"] == 0, (version, tag, name, answer)
            assert service in tag

    @pytest.mark.parametrize("version", VERSIONS)
    @pytest.mark.parametrize("tag", DOCS4 + DOCS6)
    def test_the_valid_lifetime_edit_on_the_daemons_own_document(self, version, tag):
        service = "dhcp6" if tag.startswith("dhcp6") else "dhcp4"
        cfg = VECTOR[version]["documents"][tag]["config_get"]
        before = copy.deepcopy(subnet(cfg, service))
        new_cfg, changed = apply_edit(service, cfg, valid="5000")
        assert changed
        sub = subnet(new_cfg, service)
        assert sub["valid-lifetime"] == 5000
        if tag.endswith("-range"):
            assert (sub["min-valid-lifetime"], sub["max-valid-lifetime"]) == (1000, 8000)
        else:
            assert sub["min-valid-lifetime"] == sub["max-valid-lifetime"] == 5000
        # nothing else of the subnet moved, and the document it came from is untouched
        for key in before:
            if not key.endswith("valid-lifetime"):
                assert sub[key] == before[key], key
        assert subnet(cfg, service) == before

    @pytest.mark.parametrize("version", VERSIONS)
    @pytest.mark.parametrize("tag", DOCS6)
    def test_the_preferred_lifetime_edit_moves_its_own_bounds_only(self, version, tag):
        cfg = VECTOR[version]["documents"][tag]["config_get"]
        new_cfg, changed = apply_edit("dhcp6", cfg, preferred="3500")
        sub = subnet(new_cfg, "dhcp6")
        assert changed and sub["preferred-lifetime"] == 3500
        assert sub["min-preferred-lifetime"] == sub["max-preferred-lifetime"] == 3500
        assert sub["valid-lifetime"] == 4000
        if tag.endswith("-range"):
            assert (sub["min-valid-lifetime"], sub["max-valid-lifetime"]) == (1000, 8000)
        else:
            assert sub["min-valid-lifetime"] == sub["max-valid-lifetime"] == 4000

    @pytest.mark.parametrize("version", VERSIONS)
    @pytest.mark.parametrize("tag", DOCS4 + DOCS6)
    def test_renew_and_rebind_have_no_bounds_and_move_nothing_else(self, version, tag):
        service = "dhcp6" if tag.startswith("dhcp6") else "dhcp4"
        cfg = VECTOR[version]["documents"][tag]["config_get"]
        new_cfg, changed = apply_edit(service, cfg, renew="1000", rebind="2000")
        sub, old = subnet(new_cfg, service), subnet(cfg, service)
        assert changed and sub["renew-timer"] == 1000 and sub["rebind-timer"] == 2000
        for key in old:
            if key not in ("renew-timer", "rebind-timer"):
                assert sub[key] == old[key]


class TestTheRuleItself:
    def test_both_bounds_equal_to_the_old_value_follow_it(self):
        s = {"id": 1, "valid-lifetime": 4000, "min-valid-lifetime": 4000, "max-valid-lifetime": 4000}
        cfg = {"Dhcp4": {"subnet4": [s]}}
        out, changed = apply_edit("dhcp4", cfg, valid="6000")
        assert changed and out["Dhcp4"]["subnet4"][0] == {
            "id": 1,
            "valid-lifetime": 6000,
            "min-valid-lifetime": 6000,
            "max-valid-lifetime": 6000,
        }

    @pytest.mark.parametrize(
        "bounds",
        [
            {"min-valid-lifetime": 1000, "max-valid-lifetime": 8000},  # the operator's own range
            {"min-valid-lifetime": 4000, "max-valid-lifetime": 8000},  # one bound is, one is not
            {"min-valid-lifetime": 1000, "max-valid-lifetime": 4000},
            {"min-valid-lifetime": 4000},  # one bound alone
            {"max-valid-lifetime": 4000},
            {},  # none: a file Jen or a person wrote
        ],
    )
    def test_any_other_bound_is_left_for_kea_to_judge(self, bounds):
        s = {"id": 1, "valid-lifetime": 4000, **bounds}
        out, changed = apply_edit("dhcp4", {"Dhcp4": {"subnet4": [s]}}, valid="6000")
        got = out["Dhcp4"]["subnet4"][0]
        assert changed and got["valid-lifetime"] == 6000
        assert {k: v for k, v in got.items() if k != "valid-lifetime"} == {"id": 1, **bounds}

    def test_an_edit_that_changes_nothing_changes_no_bound(self):
        s = {"id": 1, "valid-lifetime": 4000, "min-valid-lifetime": 4000, "max-valid-lifetime": 4000}
        out, changed = apply_edit("dhcp4", {"Dhcp4": {"subnet4": [s]}}, valid="4000")
        assert not changed and out["Dhcp4"]["subnet4"][0] == s

    def test_a_subnet_that_inherits_the_lifetime_has_no_old_value_and_no_bound_moves(self):
        s = {"id": 1, "min-valid-lifetime": 4000, "max-valid-lifetime": 4000}
        out, changed = apply_edit("dhcp4", {"Dhcp4": {"valid-lifetime": 4000, "subnet4": [s]}}, valid="6000")
        assert changed and out["Dhcp4"]["subnet4"][0] == {
            "id": 1,
            "valid-lifetime": 6000,
            "min-valid-lifetime": 4000,
            "max-valid-lifetime": 4000,
        }

    def test_the_bounds_of_another_subnet_and_of_the_section_are_not_touched(self):
        cfg = {
            "Dhcp6": {
                "valid-lifetime": 4000,
                "min-valid-lifetime": 4000,
                "max-valid-lifetime": 4000,
                "subnet6": [
                    {"id": 1, "valid-lifetime": 4000, "min-valid-lifetime": 4000, "max-valid-lifetime": 4000},
                    {"id": 2, "valid-lifetime": 4000, "min-valid-lifetime": 4000, "max-valid-lifetime": 4000},
                ],
            }
        }
        out, _changed = apply_edit("dhcp6", cfg, valid="6000")
        section = out["Dhcp6"]
        assert (section["valid-lifetime"], section["min-valid-lifetime"], section["max-valid-lifetime"]) == (
            4000,
            4000,
            4000,
        )
        assert section["subnet6"][0]["max-valid-lifetime"] == 6000
        assert section["subnet6"][1] == cfg["Dhcp6"]["subnet6"][1]

    def test_a_subnet_inside_a_shared_network_is_edited_the_same_way(self):
        cfg = {
            "Dhcp4": {
                "shared-networks": [
                    {
                        "name": "n",
                        "subnet4": [
                            {"id": 1, "valid-lifetime": 4000, "min-valid-lifetime": 4000, "max-valid-lifetime": 4000}
                        ],
                    }
                ]
            }
        }
        out, _changed = apply_edit("dhcp4", cfg, valid="6000")
        assert out["Dhcp4"]["shared-networks"][0]["subnet4"][0]["min-valid-lifetime"] == 6000

    def test_a_value_that_is_not_a_number_is_never_a_bound_to_move(self):
        for before in (True, "4000", None):
            s = {"id": 1, "valid-lifetime": before, "min-valid-lifetime": before, "max-valid-lifetime": before}
            out, _changed = apply_edit("dhcp4", {"Dhcp4": {"subnet4": [s]}}, valid="6000")
            got = out["Dhcp4"]["subnet4"][0]
            assert got["valid-lifetime"] == 6000
            assert got["min-valid-lifetime"] == before == got["max-valid-lifetime"]

    def test_preferred_and_valid_edited_together_each_move_their_own(self):
        s = {
            "id": 1,
            "preferred-lifetime": 3000,
            "min-preferred-lifetime": 3000,
            "max-preferred-lifetime": 3000,
            "valid-lifetime": 4000,
            "min-valid-lifetime": 4000,
            "max-valid-lifetime": 4000,
        }
        out, _changed = apply_edit("dhcp6", {"Dhcp6": {"subnet6": [s]}}, preferred="3500", valid="5000")
        got = out["Dhcp6"]["subnet6"][0]
        assert (got["preferred-lifetime"], got["min-preferred-lifetime"], got["max-preferred-lifetime"]) == (
            3500,
            3500,
            3500,
        )
        assert (got["valid-lifetime"], got["min-valid-lifetime"], got["max-valid-lifetime"]) == (5000, 5000, 5000)

    def test_a_preferred_lifetime_that_was_not_the_valid_ones_bound_is_left(self):
        """The two lifetimes' bounds are separate keys: a `min-valid-lifetime` equal to the old PREFERRED value is nobody's rendering of it."""
        s = {"id": 1, "preferred-lifetime": 3000, "min-valid-lifetime": 3000, "max-valid-lifetime": 3000}
        out, _changed = apply_edit("dhcp6", {"Dhcp6": {"subnet6": [s]}}, preferred="3500")
        assert out["Dhcp6"]["subnet6"][0] == {
            "id": 1,
            "preferred-lifetime": 3500,
            "min-valid-lifetime": 3000,
            "max-valid-lifetime": 3000,
        }


class TestEveryWriterOfALifetimeIsAccountedFor:
    """The repository-wide walk of the definition (CLAUDE.md: a fix to a definition is a fix to every use). The writers of a `valid-lifetime` / `preferred-lifetime` under `jen/` by assignment or call, found by `ast`
    over the WHOLE tree, are listed here with why each needs no move. A new writer fails this until it is added with its reason."""

    KEYS = {"valid-lifetime", "preferred-lifetime"}

    def writers(self):
        found = []
        for path in sorted((ROOT / "jen").rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            rel = path.relative_to(ROOT).as_posix()
            for fn in ast.walk(tree):
                if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                for node in ast.walk(fn):
                    if isinstance(node, ast.Assign):
                        for target in node.targets:
                            if (
                                isinstance(target, ast.Subscript)
                                and isinstance(target.slice, ast.Constant)
                                and target.slice.value in self.KEYS
                            ):
                                found.append((rel, fn.name, "assign"))
                    elif isinstance(node, ast.Call):
                        name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
                        if name in ("_set_if_different", "_set_lifetime") and any(
                            isinstance(a, ast.Constant) and a.value in self.KEYS for a in node.args
                        ):
                            found.append((rel, fn.name, name))
        return sorted(set(found))

    def test_the_writers_are_these_and_each_has_its_reason(self):
        assert self.writers() == [
            # a NEW subnet block (the add pages): no old value and no bound yet; the daemon accepts a lifetime written alone (the vector's `new-subnet-valid-7200`, every version, both families)
            ("jen/routes/subnets.py", "add_subnet6_post", "assign"),
            ("jen/routes/subnets.py", "add_subnet_post", "assign"),
            # (Q285) the import of an IPv6 dhcpd.conf or Windows export: a NEW subnet block too (`add_subnet6` takes it), a lifetime written only in an order Kea takes
            ("jen/services/dhcp6_import.py", "scope_to_subnet6", "assign"),
            # the edit: the only writer that has an OLD value; it goes through `_set_lifetime`, which moves the bounds Kea rendered with it
            ("jen/services/kea_config_edit.py", "patch_subnet4", "_set_lifetime"),
            ("jen/services/kea_config_edit.py", "patch_subnet6", "_set_lifetime"),
        ]

    def test_nothing_else_in_the_edit_module_writes_them_directly(self):
        text = (ROOT / "jen" / "services" / "kea_config_edit.py").read_text(encoding="utf-8")
        assert not re.search(r"_set_if_different\([^)]*(valid|preferred)-lifetime", text)

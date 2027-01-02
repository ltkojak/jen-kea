"""
tests/test_q291_i_standard_options.py
──────────────────────────────────────
(Q291, lane I, row RL: D-I1 and D-I2) Kea's own table of standard option names, and the ONE answer to "what code does this name mean".

Until 7.4.3 a name-only option entry had a code for Jen only when the name was in Jen's catalog (63 of kea-dhcp4's 125 standard options, 22 of
kea-dhcp6's 76), so `root-path` typed by name on one server and answered as 17 by another was two options: the import check refused a pair that
runs one configuration and said "not set" of a value that was set. `jen/data/kea_standard_options.json` is Kea's whole table per minor, made from
Kea's source; `tests/vectors/q291_standard_options.json` is what real kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 answered for every name of
it given ALONE (made by `tests/kea_compat/test_q291_standard_options.py`'s own `record`). This file holds the data file to that recording, and the
resolver (`dhcp_options.option_code`) and every caller that keys an option entry to the data file.
"""

import ast
import json
import pathlib

import pytest

from jen.services import dhcp_options as opts
from jen.services import kea_config_edit as edit

ROOT = pathlib.Path(__file__).resolve().parents[1]
DATA = json.loads(opts.KEA_STANDARD_FILE.read_text(encoding="utf-8"))
VECTOR = json.loads((ROOT / "tests" / "vectors" / "q291_standard_options.json").read_text(encoding="utf-8"))
SERVICES = ("dhcp4", "dhcp6")
FAMILY = {"dhcp4": "v4", "dhcp6": "v6"}


def _codes(minor, service):
    return {f"{space}:{name}": spec[0] for space, table in DATA[minor][service].items() for name, spec in table.items()}


class TestTheDataFileIsWhatTheDaemonsAnswered:
    """RL, D-I1: the table copied from Kea's source is the table the daemons run."""

    def test_RL_the_three_supported_minors_are_recorded(self):
        assert sorted(DATA) == sorted(VECTOR) == ["3.0", "3.2", "3.3"]
        assert {minor: VECTOR[minor]["kea"] for minor in VECTOR} == {"3.0": "3.0.5", "3.2": "3.2.1", "3.3": "3.3.4"}

    @pytest.mark.parametrize("minor", sorted(VECTOR))
    @pytest.mark.parametrize("service", SERVICES)
    def test_RL_every_name_of_the_data_file_is_the_code_the_daemon_answered(self, minor, service):
        """RL: both directions. A name the data file has and no daemon answered, a name answered that the file lacks, and another code are each a
        failure. Control: `test_RL_control_the_comparison_sees_one_wrong_code`."""
        assert _codes(minor, service) == VECTOR[minor][service]

    def test_RL_control_the_comparison_sees_one_wrong_code(self):
        wrong = dict(_codes("3.0", "dhcp4"), **{"dhcp4:root-path": 18})
        assert wrong != VECTOR["3.0"]["dhcp4"]

    def test_RL_the_table_is_whole(self):
        """The counts of Kea's own space, as the header files of the three releases give them and the daemons answered."""
        for minor in DATA:
            assert len(DATA[minor]["dhcp4"]["dhcp4"]) == 125, minor
            assert len(DATA[minor]["dhcp6"]["dhcp6"]) == 76, minor

    def test_RL_a_type_the_minors_do_not_agree_on_is_no_type(self, tmp_path):
        """The three minors agree on every type today. The day a Kea changes one, a value of that option is compared as it is written, never
        read with one minor's type on a server of another: shown here with a file of two minors made for it."""
        made = {
            minor: {
                "dhcp4": {"dhcp4": {"zed": [250, kind, False, [], ""], "yod": [251, "string", False, [], ""]}},
                "dhcp6": {},
            }
            for minor, kind in (("3.0", "string"), ("3.2", "uint16"))
        }
        path = tmp_path / "two-minors.json"
        path.write_text(json.dumps(made), encoding="utf-8")
        codes, names, types = opts._standard_tables(path)["v4"]
        assert codes[("dhcp4", "zed")] == 250 and names[("dhcp4", 250)] == "zed"
        assert ("dhcp4", 250) not in types
        assert types[("dhcp4", 251)] == ("string", False, ())

    @pytest.mark.parametrize("service", SERVICES)
    def test_RL_a_name_means_one_code_in_every_supported_kea(self, service):
        """What lets ONE resolver serve the three minors: no name of a space has two codes, and no code two names, across them."""
        codes, names = {}, {}
        for minor in DATA:
            for space, table in DATA[minor][service].items():
                for name, spec in table.items():
                    assert codes.setdefault((space, name), spec[0]) == spec[0], (minor, space, name)
                    assert names.setdefault((space, spec[0]), name) == name, (minor, space, spec[0])

    @pytest.mark.parametrize("service", SERVICES)
    def test_RL_jens_catalog_agrees_with_kea(self, service):
        """Every option a page offers has, under its catalog name, the code Kea gives that name. ONE catalog name is Jen's own: `tftp-servers`
        (150), which Kea has no standard definition of (Jen writes it with a definition or as bytes: Q288, LM)."""
        family = FAMILY[service]
        table, _names = opts._tables(family)
        own = []
        for code, entry in table.items():
            kea = opts.standard_code(entry["name"], family)
            if kea is None:
                own.append((code, entry["name"]))
            else:
                assert kea == code, entry["name"]
        assert own == ([(150, "tftp-servers")] if service == "dhcp4" else [])


class TestTheOneResolver:
    """RL, D-I2: `option_code` is what a name means; the configuration's own definitions first, then Kea's table."""

    @pytest.mark.parametrize(
        "name,family,code",
        [
            ("root-path", "v4", 17),
            ("v4-captive-portal", "v4", 114),
            ("ntp-servers", "v4", 42),
            ("domain-name-servers", "v4", 6),
            ("tftp-servers", "v4", 150),  # the catalog's own name
            ("bootfile-param", "v6", 60),
            ("v6-captive-portal", "v6", 103),
            ("dns-servers", "v6", 23),
        ],
    )
    def test_RL_a_standard_name_is_its_code(self, name, family, code):
        assert opts.option_code(name, family) == code

    def test_RL_control_until_now_only_the_catalog_answered(self):
        """The control of the row: the catalog, which is all 7.4.3 asked, does not know these names."""
        assert "root-path" not in opts.NAME_TO_CODE and "v4-captive-portal" not in opts.NAME_TO_CODE
        assert "bootfile-param" not in opts.NAME_TO_CODE6

    def test_RL_a_name_is_resolved_in_its_own_space(self):
        """`circuit-id` is option 1 of the relay agent's space and nothing in DHCPv4's own; `routers` is nothing in a vendor's space."""
        assert opts.option_code("circuit-id", "v4", "dhcp-agent-options-space") == 1
        assert opts.option_code("circuit-id", "v4") is None
        assert opts.option_code("routers", "v4", "vendor-4491") is None

    def test_RL_names_are_keas_to_the_letter(self):
        """Kea refuses `ROUTERS` (asked of the real daemons); nobody's name and no name are None."""
        assert opts.option_code("ROUTERS", "v4") is None
        assert opts.option_code("no-such-option", "v4") is None
        assert opts.option_code(None, "v4") is None and opts.option_code("", "v6") is None

    def test_RL_the_configurations_own_definitions_come_first(self):
        defs = [{"name": "foo", "code": 230, "space": "dhcp4", "type": "string"}]
        own = [{"name": "foo", "code": 231, "type": "string"}]
        assert opts.option_code("foo", "v4", None, defs) == 230
        assert opts.option_code("foo", "v4", None, own, defs) == 231  # a client class's own, given first, is read first
        assert opts.option_code("foo", "v4", "PXE", defs) is None  # another space
        assert opts.option_code("foo", "v4") is None

    def test_RL_the_name_of_a_code(self):
        assert opts.option_name(17, "v4") == "root-path"
        assert opts.option_name(150, "v4") == "tftp-servers"
        assert opts.option_name(230, "v4", None, [{"name": "foo", "code": 230}]) == "foo"
        assert opts.option_name(230, "v4") is None
        assert opts.option_name(1, "v4", "dhcp-agent-options-space") == "circuit-id"

    def test_RL_a_type_the_minors_agree_on(self):
        assert opts.standard_type(17, "v4") == ("string", False, ())
        assert opts.standard_type(6, "v4") == ("ipv4-address", True, ())
        assert opts.standard_type(230, "v4") is None


class TestEveryCallerThatKeysAnEntry:
    """RL, D-I2: the sites that key or match an option entry answer for a name-only standard option as for the same option by code."""

    def test_RL_entry_key_of_a_name_only_standard_option(self):
        assert opts.entry_key({"name": "root-path", "data": "/srv"}) == ("dhcp4", 17)
        assert opts.entry_key({"code": 17, "data": "/srv"}) == ("dhcp4", 17)
        assert opts.entry_key({"name": "bootfile-param", "data": "a"}, "v6") == ("dhcp6", 60)

    def test_RL_entry_key_in_another_space(self):
        """Until 7.4.3 a catalog name in ANOTHER space was given the code it has in DHCPv4's own space."""
        assert opts.entry_key({"name": "circuit-id", "space": "dhcp-agent-options-space"}) == (
            "dhcp-agent-options-space",
            1,
        )
        assert opts.entry_key({"name": "routers", "space": "vendor-4491"}) == ("vendor-4491", "routers")

    def test_RL_control_a_name_nobody_knows_stays_its_own_key(self):
        assert opts.entry_key({"name": "foo", "data": "x"}) == ("dhcp4", "foo")

    def test_RL_one_row_for_one_option_by_name_and_by_code(self):
        """The Options page's effective view: the global level names `root-path`, the subnet says 17. One option, the subnet's value wins."""
        cfg = {
            "option-data": [{"name": "root-path", "data": "/global"}],
            "subnet4": [{"id": 1, "subnet": "10.0.0.0/24", "option-data": [{"code": 17, "data": "/subnet"}]}],
        }
        rows = [row for row in opts.effective_options(cfg, 1) if row["code"] == 17]
        assert len(rows) == 1 and rows[0]["data"] == "/subnet" and rows[0]["overridden"] == ["global"]

    def test_RL_a_row_shows_the_code_of_a_name_only_standard_option(self):
        rows = opts.options_at({"option-data": [{"name": "root-path", "data": "/srv"}]}, "global", None)
        assert [(row["code"], row["name"]) for row in rows] == [(17, "root-path")]

    def test_RL_the_options_page_removes_and_replaces_a_name_only_standard_option(self):
        """`kea_config_edit._match_option_index`: until 7.4.3 the row of `root-path` typed by name could not be removed by its code, and setting
        17 added a second entry of the one option."""
        cfg = {"Dhcp4": {"option-data": [{"name": "root-path", "data": "/srv"}]}}
        removed, code = edit.remove_option4(cfg, "global", None, 17)
        assert code == "ok" and removed["Dhcp4"]["option-data"] == []
        written, code = edit.set_option4(cfg, "global", None, 17, "root-path", "/new")
        assert code == "ok" and [o["data"] for o in written["Dhcp4"]["option-data"]] == ["/new"]

    def test_RL_control_another_option_is_not_matched(self):
        cfg = {"Dhcp4": {"option-data": [{"name": "root-path", "data": "/srv"}]}}
        assert edit.remove_option4(cfg, "global", None, 18)[1] == "notfound"

    def test_RL_the_same_for_kea_dhcp6(self):
        cfg = {"Dhcp6": {"option-data": [{"name": "bootfile-param", "data": "a"}]}}
        removed, code = edit.remove_option6(cfg, "global", None, 60)
        assert code == "ok" and removed["Dhcp6"]["option-data"] == []


class TestANameOfAnotherSpaceIsNotTheFamilysOption:
    """Reader A2, F4: the Options page writes the family's own space, so a sub-option a person named like a standard option is never the entry it
    removes or replaces, with a code or without one."""

    SPACE = "vendor-encapsulated-options-space"

    @pytest.mark.parametrize("name,code", [("root-path", 17), ("routers", 3)])
    def test_RL_the_real_option_is_removed_and_the_sub_option_stays(self, name, code):
        """`root-path` is a name only Kea's table has (7.4.3 was right here), `routers` one of Jen's catalog (7.4.3 took the sub-option)."""
        sub = {"name": name, "space": self.SPACE, "data": "10.0.0.9"}
        cfg = {"Dhcp4": {"option-data": [sub, {"code": code, "data": "10.0.0.1"}]}}
        removed, said = edit.remove_option4(cfg, "global", None, code)
        assert said == "ok" and removed["Dhcp4"]["option-data"] == [sub]

    @pytest.mark.parametrize("name,code", [("root-path", 17), ("routers", 3)])
    def test_RL_the_sub_option_alone_is_not_found_and_never_replaced(self, name, code):
        sub = {"name": name, "space": self.SPACE, "data": "10.0.0.9"}
        cfg = {"Dhcp4": {"option-data": [sub]}}
        assert edit.remove_option4(cfg, "global", None, code)[1] == "notfound"
        written, said = edit.set_option4(cfg, "global", None, code, name, "10.0.0.1")
        assert said == "ok" and written["Dhcp4"]["option-data"][0] == sub and len(written["Dhcp4"]["option-data"]) == 2

    def test_RL_a_page_gives_it_no_code_of_the_family(self):
        """Reader A2, F8: a row of a sub-option named `root-path` shows no 17, which would be another option's code."""
        assert opts._display({"name": "root-path", "space": self.SPACE, "data": "/a"}) == (None, "root-path")
        assert opts._display({"name": "root-path", "data": "/a"}) == (17, "root-path")

    def test_RL_control_a_name_in_the_familys_own_space_said_or_not(self):
        for entry in ({"name": "root-path", "data": "/a"}, {"name": "root-path", "space": "dhcp4", "data": "/a"}):
            removed, said = edit.remove_option4({"Dhcp4": {"option-data": [entry]}}, "global", None, 17)
            assert said == "ok" and removed["Dhcp4"]["option-data"] == [], entry

    def test_RT_an_entry_with_a_code_is_matched_by_its_space_too(self):
        """Until 7.4.3 kea-dhcp4's match by code did not read the space (`test_q291_i_option_space.py`)."""
        entry = {"code": 17, "space": self.SPACE, "csv-format": False, "data": "01"}
        assert edit._match_option_index([entry], 17) == -1
        assert edit._match_option_index([entry], 17, space=self.SPACE) == 0


class TestTheTableThatCannotBeRead:
    """Reader A2, F6: the table is read when the module is imported, so a damaged file stopped Jen from starting. Now it is said once in the log and
    a name means what it meant until 7.4.3, as with a defaults vector that cannot be read (`kea_api_config.load_vector`)."""

    @pytest.mark.parametrize(
        "text",
        [
            None,
            "",
            '{"3.0": {"dhcp4": {"dhcp4": {"root-pa',
            "[]",
            "{}",
            '{"3.0": []}',
            '{"3.0": {"dhcp4": {}}}',
            '{"3.0": {"dhcp4": {"dhcp4": {"a": 17}}, "dhcp6": {}}}',
            '{"3.0": {"dhcp4": {"dhcp4": {"a": ["17", "string", false, [], ""]}}, "dhcp6": {}}}',
        ],
        ids=[
            "missing",
            "empty",
            "cut-short",
            "a-list",
            "nothing",
            "no-map",
            "one-family",
            "no-entry",
            "a-code-as-text",
        ],
    )
    def test_RL_jen_goes_on_with_no_table_and_says_so_once(self, text, tmp_path, caplog):
        path = tmp_path / "table.json"
        if text is not None:
            path.write_text(text, encoding="utf-8")
        with caplog.at_level("ERROR"):
            assert opts._load_standard(path) == {"v4": ({}, {}, {}), "v6": ({}, {}, {})}
        said = [r.getMessage() for r in caplog.records if "table of standard option names" in r.getMessage()]
        assert len(said) == 1 and str(path) in said[0] and "Reinstall Jen" in said[0], said

    def test_RL_bytes_that_are_no_text(self, tmp_path):
        path = tmp_path / "table.json"
        path.write_bytes(b"\xff\xfe\x00\x01")
        assert opts._load_standard(path)["v4"] == ({}, {}, {})

    def test_RL_control_the_file_that_ships_is_read(self, caplog):
        with caplog.at_level("ERROR"):
            assert opts._load_standard()["v4"][0][("dhcp4", "root-path")] == 17
        assert not caplog.records

    def test_RL_the_module_is_imported_with_the_file_gone(self, tmp_path):
        """The import itself, in a process of its own on a copy of the module beside no `data` directory: what stopped Jen."""
        import subprocess
        import sys

        for name in ("jen", "jen/services"):
            (tmp_path / name).mkdir()
            (tmp_path / name / "__init__.py").write_text("", encoding="utf-8")
        for name in ("dhcp_options.py", "text.py"):
            (tmp_path / "jen" / "services" / name).write_bytes((ROOT / "jen" / "services" / name).read_bytes())
        code = "from jen.services import dhcp_options as o; print(o.option_code('routers'), o.option_code('root-path'))"
        done = subprocess.run([sys.executable, "-c", code], cwd=tmp_path, capture_output=True, text=True, timeout=60)
        assert done.returncode == 0 and done.stdout.split() == ["3", "None"], done.stderr

    def test_RL_with_no_table_a_name_means_what_the_catalog_says(self, monkeypatch):
        monkeypatch.setattr(opts, "KEA_STANDARD", {"v4": ({}, {}, {}), "v6": ({}, {}, {})})
        assert opts.option_code("routers", "v4") == 3 and opts.option_code("root-path", "v4") is None
        assert opts.standard_type(3, "v4") is None and opts.entry_key({"name": "root-path"}) == ("dhcp4", "root-path")


# every function of jen/ and plugins/ that reads the catalog's name table by itself, with why it is not the resolver
CATALOG_READERS = {
    ("jen/services/dhcp_options.py", "<module>"): "the catalog's own tables",
    (
        "jen/services/dhcp_options.py",
        "_tables",
    ): "hands the catalog to the pages' lists and to `option_code`, its last word",
    (
        "jen/services/dhcp_explain6.py",
        "_index",
    ): "a class test's `option[name]`: an unknown name is said to be one Jen does not know and the test is not evaluated; nothing is keyed",
    (
        "jen/services/isc_dhcp_import.py",
        "option_statement",
    ): "DHCPD's option names, not Kea's: a name the catalog lacks is reported as skipped, never guessed",
}


class TestNobodyElseAnswersWhatANameMeans:
    """RL, D-I2, R1: the whole tree. A new reader of the catalog's name tables is a second answer to what a name means."""

    def test_RL_every_reader_of_the_catalogs_names_is_reviewed(self):
        found = set()
        for top in ("jen", "plugins"):
            for path in sorted((ROOT / top).rglob("*.py")):
                source = path.read_text(encoding="utf-8")
                if "NAME_TO_CODE" not in source:
                    continue
                tree = ast.parse(source)
                owner = {}
                for node in ast.walk(tree):
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        for inner in ast.walk(node):
                            owner.setdefault(id(inner), node.name)
                for node in ast.walk(tree):
                    named = getattr(node, "id", None) or getattr(node, "attr", None)
                    if named in ("NAME_TO_CODE", "NAME_TO_CODE6"):
                        found.add((path.relative_to(ROOT).as_posix(), owner.get(id(node), "<module>")))
        assert found == set(CATALOG_READERS), (
            f"new: {sorted(found - set(CATALOG_READERS))}; gone: {sorted(set(CATALOG_READERS) - found)}"
        )

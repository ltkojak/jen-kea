"""(Q291, B2-F9, B2-F10) A key Kea renamed is one key, whichever name a file holds it under: `jen/services/kea_names.py` is the one place that knows both names.
And what Kea says when it refuses a configuration always reaches the operator (B2, the empty error).

The two vectors are what the real programs of 3.0.5, 3.2.1 and 3.3.4 answered (`tests/vectors/kea_names.json`, `tests/vectors/kea_test_refusals.json`)."""

import ast
import copy
import importlib.machinery
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import types

import pytest

from jen.services import client_changes, import_compare, kea_authoring, kea_classes, kea_log_trace, kea_says
from jen.services import kea_api_config as api
from jen.services import kea_config_edit as edit
from jen.services import kea_names as names
from jen.services import kea_only_running as only
from jen.services.kea_store import facts

ROOT = pathlib.Path(__file__).resolve().parents[1]
MEASURED = json.loads((ROOT / "tests/vectors/kea_names.json").read_text(encoding="utf-8"))
REFUSED = json.loads((ROOT / "tests/vectors/kea_test_refusals.json").read_text(encoding="utf-8"))

UNIX = {"socket-type": "unix", "socket-name": "/run/kea/s"}
MYSQL = {"type": "mysql", "name": "kea"}
#: newer name -> (what the older name holds, the same as the newer one says it)
VALUES = {
    names.GUARD: ("a", ["a"]),
    names.ADDITIONAL: (["a"], ["a"]),
    names.ONLY: (True, True),
    names.SOCKETS: (UNIX, [UNIX]),
    names.CONFLICT_MODE: (False, "no-check-with-dhcid"),
    names.OUTPUTS: ([{"output": "stdout"}], [{"output": "stdout"}]),
    names.HOST_STORES: (MYSQL, [MYSQL]),
}


class TestB2F9TheOneFunction:
    @pytest.mark.parametrize("name", names.OLDER)
    def test_either_name_reads_as_the_newer_value(self, name):
        old, new = VALUES[name]
        assert names.get({names.OLDER[name]: old}, name) == names.get({name: new}, name) == new
        assert names.held({names.OLDER[name]: old}, name) and names.held({name: new}, name)
        assert names.get({}, name, "none") == "none" and names.get(None, name) is None and not names.held([], name)

    def test_the_older_ddns_key_is_true_or_false(self):
        old = names.OLDER[names.CONFLICT_MODE]
        assert names.get({old: True}, names.CONFLICT_MODE) == "check-with-dhcid"
        # both in one object: Kea takes the file only where the older one is last, and runs that one
        assert names.get({names.CONFLICT_MODE: "check-exists-with-dhcid", old: False}, names.CONFLICT_MODE) == (
            "no-check-with-dhcid"
        )

    def test_two_keys_of_hosts_databases_are_all_the_stores(self):
        """Kea 3.0 and 3.2 take a file with both (`tests/vectors/kea_names.json`)."""
        two = {"type": "postgresql", "name": "kea2"}
        cfg = {"hosts-databases": [two], "hosts-database": MYSQL}
        assert names.get(cfg, names.HOST_STORES) == [MYSQL, two]
        assert "mysql" in str(facts.detect(cfg)) and "postgresql" in str(facts.detect(cfg))

    @pytest.mark.parametrize("name", names.OLDER)
    def test_a_write_leaves_the_newer_name_at_the_same_place(self, name):
        old, new = VALUES[name]
        for held in ({"a": 1, names.OLDER[name]: old, "z": 2}, {"a": 1, name: new, "z": 2}):
            names.put(held, name, "x")
            assert list(held.items()) == [("a", 1), (name, "x"), ("z", 2)]
        both = {name: new, "a": 1, names.OLDER[name]: old}
        names.put(both, name, "x")
        assert both == {name: "x", "a": 1}
        both = {name: new, "a": 1, names.OLDER[name]: old}
        names.drop(both, name)
        assert both == {"a": 1}

    def test_a_copy_with_the_newer_names_leaves_the_rest_and_an_object_with_both(self):
        held = {"client-class": "a", "only-if-required": True, "user-context": {"client-class": "note"}}
        assert names.renamed(held, (names.GUARD,)) == {**{k: held[k] for k in list(held)[1:]}, "client-classes": ["a"]}
        both = {"client-class": "a", "client-classes": ["b"]}
        assert names.renamed(both, (names.GUARD,)) == both


class TestB2F9TheListIsKeas:
    def test_the_table_is_what_the_real_programs_took(self):
        assert set(MEASURED["taken"]) - {"reservation-mode"} == set(names.NEWER)
        assert not any(row["old"] for at in MEASURED["taken"]["reservation-mode"].values() for row in at.values())
        for old, new in names.NEWER.items():
            taken_by = {
                key.split(" ")[0] for at in MEASURED["taken"][old].values() for key, row in at.items() if row["old"]
            }
            gone = new in (names.GUARD, names.ADDITIONAL, names.ONLY, names.SOCKETS)
            assert taken_by == ({"3.0.5", "3.2.1"} if gone else {"3.0.5", "3.2.1", "3.3.4"}), old
            for at in MEASURED["taken"][old].values():
                for key, row in at.items():
                    assert row["new"] or not row["old"], (old, key)  # the newer name is taken wherever the older one is
                    if new not in (names.HOST_STORES, names.CONFLICT_MODE):
                        assert not row["both"], (old, key)

    def test_a_daemon_answers_the_newer_name_with_the_newer_value(self):
        for old, new in names.NEWER.items():
            for where, by in MEASURED["answers"].items():
                if where.split(" @ ")[0] != old:
                    continue
                for key, found in by.items():
                    answered = [value for _at, name, value in found if name == new]
                    assert old not in [name for _at, name, _value in found], (key, found)
                    if new in (names.GUARD, names.ADDITIONAL, names.ONLY, names.CONFLICT_MODE, names.SOCKETS):
                        assert answered and answered[0] is not None, (key, where)

    def test_with_both_ddns_keys_the_one_written_last_is_run(self):
        seen = 0
        for where, by in MEASURED["answers"].items():
            if not where.startswith("both "):
                continue
            held = dict(json.loads(where[len("both ") :].rsplit(" @ ", 1)[0]))
            for found in by.values():
                seen += 1
                assert found[-1][2] == names.get(held, names.CONFLICT_MODE), where
        assert seen >= 4


#: a file of Jen's that may write one of the names itself, and why. Every read and write of the key goes through `kea_names`
MAY_NAME = {
    "jen/services/kea_names.py": set(names.OLDER) | set(names.NEWER),
    # the name of a field of the Naming form, and of its value in the form's own dictionary
    "jen/routes/ddns.py": {names.CONFLICT_MODE},
    # the tables that say of every key of Kea's grammar whether an import compares it
    "jen/services/import_compare.py": (set(names.OLDER) | set(names.NEWER)) - {names.OUTPUTS, "output_options"},
    # a new configuration file, written whole; and the Control Agent's own `control-sockets`, a map that was never renamed
    "jen/services/kea_authoring.py": {names.SOCKETS},
    # (E26) the words for an entry of that list, and what makes one the same: it reads the file through `kea_names.renamed`
    "jen/services/kea_only_running.py": {names.SOCKETS},
    # the list of old names Health tells an operator about
    "jen/services/kea_readiness.py": {
        "client-class",
        "require-client-classes",
        "only-if-required",
        names.ADDITIONAL,
        names.ONLY,
    },
}


def test_B2F9_no_other_file_names_a_renamed_key():
    """Whole tree. `client-classes` is also the name of things that were never renamed, so the rule for it is the next test's."""
    watched = (set(names.OLDER) | set(names.NEWER)) - {names.GUARD}
    wrong = []
    for top in ("jen", "plugins", "tools"):
        for path in sorted((ROOT / top).rglob("*.py")):
            where = path.relative_to(ROOT).as_posix()
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                value = node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None
                if value in watched and value not in MAY_NAME.get(where, ()):
                    wrong.append(f"{where}:{node.lineno} {value}")
    assert not wrong, wrong


OLD_FILE = {
    "Dhcp4": {
        "control-socket": UNIX,
        "hosts-database": MYSQL,
        "ddns-use-conflict-resolution": False,
        "client-classes": [{"name": "phones", "test": "x", "only-if-required": True}],
        "loggers": [{"name": "kea-dhcp4", "output_options": [{"output": "/var/log/kea/a.log"}], "severity": "INFO"}],
        "subnet4": [
            {
                "id": 1,
                "subnet": "10.0.0.0/24",
                "client-class": "phones",
                "require-client-classes": ["phones"],
                "pools": [{"pool": "10.0.0.1-10.0.0.9", "client-class": "phones"}],
            }
        ],
    }
}
NEW_FILE = {
    "Dhcp4": {
        "control-sockets": [UNIX],
        "hosts-databases": [MYSQL],
        "ddns-conflict-resolution-mode": "no-check-with-dhcid",
        "client-classes": [{"name": "phones", "test": "x", "only-in-additional-list": True}],
        "loggers": [{"name": "kea-dhcp4", "output-options": [{"output": "/var/log/kea/a.log"}], "severity": "INFO"}],
        "subnet4": [
            {
                "id": 1,
                "subnet": "10.0.0.0/24",
                "client-classes": ["phones"],
                "evaluate-additional-classes": ["phones"],
                "pools": [{"pool": "10.0.0.1-10.0.0.9", "client-classes": ["phones"]}],
            }
        ],
    }
}


class TestB2F9EveryReader:
    """One file under the older names and the same under the newer ones: every reader answers the same."""

    @pytest.mark.parametrize(
        "read",
        [
            lambda cfg: kea_classes.guard_classes(cfg["Dhcp4"]["subnet4"][0]),
            lambda cfg: kea_classes.additional_classes(cfg["Dhcp4"]["subnet4"][0]),
            lambda cfg: kea_classes.form_fields(cfg["Dhcp4"]["client-classes"][0]),
            lambda cfg: kea_classes.also_holds(cfg["Dhcp4"]["subnet4"][0]["pools"][0]),
            lambda cfg: kea_classes.references(cfg["Dhcp4"], "phones"),
            lambda cfg: edit.control_sockets(cfg, "dhcp4"),
            edit.describe_logger_output,
            edit.logger_output_snapshot,
            kea_log_trace.logger_file_outputs,
            lambda cfg: facts.detect(cfg["Dhcp4"]).hosts,
            lambda cfg: import_compare._as_kea_reads(cfg, "dhcp4", True)["Dhcp4"]["subnet4"],
            lambda cfg: import_compare._as_kea_reads(cfg, "dhcp4", True)["Dhcp4"]["client-classes"],
            lambda cfg: import_compare._as_kea_reads(cfg, "dhcp4", True)["Dhcp4"][names.CONFLICT_MODE],
            lambda cfg: edit.set_investigation_logging(
                {"Dhcp4": {"loggers": [{**cfg["Dhcp4"]["loggers"][0], "name": "kea-dhcp4.leases"}]}}, "2030-01-01"
            )[0]["Dhcp4"]["loggers"][1],
        ],
    )
    def test_the_answer_is_the_same(self, read):
        answers = [read(copy.deepcopy(cfg)) for cfg in (OLD_FILE, NEW_FILE)]
        assert answers[0] == answers[1] and answers[1]

    def test_the_doctor_and_the_naming_page(self):
        from jen.routes import ddns
        from jen.services import config_doctor

        for section in (OLD_FILE["Dhcp4"], NEW_FILE["Dhcp4"]):
            assert ddns._naming_of(section, False)[names.CONFLICT_MODE] == "no-check-with-dhcid"
            assert config_doctor._check_logger_output(section) == []

    def test_a_file_and_the_daemon_that_runs_it_are_one_configuration(self):
        """Nothing of the daemon is missing in a file that names the same under older names (INV-016). `difference_text` is a question of 7.4.3 and answers as it did: a name it sees on one side only
        is a difference (E26); where the file's times prove it, nobody asks it."""

        def more(daemon, file):
            return only.places(daemon["Dhcp4"], file["Dhcp4"], "dhcp4", only.NO_ROWS)

        assert more(NEW_FILE, OLD_FILE) == []
        other = copy.deepcopy(OLD_FILE)
        other["Dhcp4"]["subnet4"][0]["client-class"] = "lab"
        assert more(NEW_FILE, other) == ["client-classes at subnet 1 (10.0.0.0/24)"]
        note = {"Dhcp4": {"user-context": {"client-class": "a"}}}
        assert more({"Dhcp4": {"user-context": {"client-classes": ["a"]}}}, note) == ["user-context"]
        assert api.difference_text(OLD_FILE, NEW_FILE, "dhcp4", frozenset())

    def test_C2_C25_a_note_that_holds_such_a_key_is_compared_as_it_is(self):
        """Kea keeps a `user-context` as it was written: a key of it that is spelled like a renamed one is not renamed."""
        older = {"Dhcp4": {"user-context": {"ddns-use-conflict-resolution": True}}}
        newer = {"Dhcp4": {"user-context": {"ddns-conflict-resolution-mode": "check-with-dhcid"}}}
        assert api.difference_text(older, newer, "dhcp4", frozenset())
        assert api.difference_text(older, copy.deepcopy(older), "dhcp4", frozenset()) == ""

    def test_a_rename_is_no_change_for_a_client(self):
        path = client_changes.ClientPath("dhcp4", subnet_ids={1})
        assert client_changes.diff_paths(OLD_FILE, NEW_FILE, path) == []
        assert client_changes.extract(OLD_FILE, path)["class phones"]


class TestB2F9EveryWriter:
    """The key that is written ends under the newer name alone; the older name of a key that is not written stays."""

    @pytest.mark.parametrize("attach", [edit.attach_class4, edit.attach_class6])
    def test_the_two_class_lists(self, attach):
        family = "4" if attach is edit.attach_class4 else "6"
        subnet = {"id": 1, "client-classes": ["phones"], "require-client-classes": ["phones"]}
        cfg = {f"Dhcp{family}": {f"subnet{family}": [subnet], "client-classes": [{"name": "lab"}, {"name": "phones"}]}}

        def after(name, on, mode="additional"):
            return attach(cfg, name, "subnet", 1, mode=mode, attach=on)[0][f"Dhcp{family}"][f"subnet{family}"][0]

        assert after("phones", False) == {"id": 1, "client-classes": ["phones"]}
        assert after("lab", True) == {
            "id": 1,
            "client-classes": ["phones"],
            "evaluate-additional-classes": ["phones", "lab"],
        }
        assert after("lab", True, "guard") == {**subnet, "client-classes": ["phones", "lab"]}

    @pytest.mark.parametrize("family", ["4", "6"])
    def test_B2F10_the_ddns_mode(self, family):
        write = edit.set_ddns4 if family == "4" else edit.set_ddns6
        cfg = {f"Dhcp{family}": {"ddns-use-conflict-resolution": False}}
        assert write(cfg, {"ddns-qualifying-suffix": "a.test"})[0][f"Dhcp{family}"] == {
            "ddns-use-conflict-resolution": False,
            "ddns-qualifying-suffix": "a.test",
        }
        assert write(cfg, {names.CONFLICT_MODE: "check-with-dhcid"})[0][f"Dhcp{family}"] == {
            names.CONFLICT_MODE: "check-with-dhcid"
        }

    def test_the_class_form(self):
        held = {"name": "x", "only-if-required": True, "test": "a"}
        for ticked, wanted in ((True, {"only-in-additional-list": True}), (False, {})):
            after = kea_classes.merge_class_fields(held, "x", "a", only_key=names.ONLY, only_additional=ticked)
            assert after == {"name": "x", "test": "a", **wanted}

    def test_the_log_output_and_back(self):
        # what the file has counts under either name: a logger with a file is not one that logs to the journal already
        to_journal, code = edit.set_logger_output(OLD_FILE, "journal", "", 0, 0)
        assert code == "ok" and edit.describe_logger_output(to_journal)["choice"] == "journal"
        assert "output_options" not in to_journal["Dhcp4"]["loggers"][0]
        before = edit.logger_output_snapshot(OLD_FILE)
        after, code = edit.set_logger_output(OLD_FILE, "file", "/var/log/kea/b.log", 1000000, 3)
        assert code == "ok"
        entry = after["Dhcp4"]["loggers"][0]
        assert list(entry) == ["name", "output-options", "severity"]
        assert [option["output"] for option in entry["output-options"]] == ["/var/log/kea/b.log"]
        back, code = edit.restore_logger_output(after, before)
        assert code == "ok" and back["Dhcp4"]["loggers"] == NEW_FILE["Dhcp4"]["loggers"]

    def test_the_control_sockets(self):
        entry = kea_authoring.build_control_socket("http", "10.0.0.1", 8000, "jen", "p")
        after, code = edit.set_control_socket(OLD_FILE, "dhcp4", entry)
        assert code == "ok" and after["Dhcp4"]["control-sockets"] == [UNIX, entry]
        assert "control-socket" not in after["Dhcp4"] and next(iter(after["Dhcp4"])) == "control-sockets"
        back, code = edit.restore_control_sockets(after, "dhcp4", edit.control_sockets(OLD_FILE, "dhcp4"))
        assert code == "ok" and back["Dhcp4"]["control-sockets"] == [UNIX]


# ── what Kea said ───────────────────────────────────────────────────────────────────────────────────────────


@pytest.fixture(scope="module")
def helper():
    loader = importlib.machinery.SourceFileLoader("kea_helper_q291_p", str(ROOT / "jen-kea-helper"))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def _expected(row):
    """What an operator is told: the lines with Kea's word for an error, else the last lines it wrote. The document here is empty, so every quoted text of Kea's is out of it
    (`kea_says.without_values`, tests/test_q291_p_kea_says.py)."""
    said = kea_says.without_values(row["output"], {"Dhcp4": {}})
    lines = [line.strip() for line in said.splitlines() if line.strip()]
    return " | ".join([x for x in lines if "ERROR" in x or "Error" in x][:3]) or " | ".join(lines[-5:])[-600:]


@pytest.mark.skipif(sys.platform == "win32", reason="the helper is POSIX only")
class TestB2TheReasonIsNeverEmpty:
    def test_the_shapes_of_a_refusal_are_all_there(self):
        assert {(r["kea"], r["daemon"]) for r in REFUSED} == {
            (v, d) for v in ("3.0.5", "3.2.1", "3.3.4") for d in ("dhcp4", "dhcp6", "d2")
        }
        without = [r for r in REFUSED if "ERROR" not in r["output"] and "Error" not in r["output"]]
        assert without and all("Syntax check failed with: " in r["output"] for r in without)

    def _said(self, helper, monkeypatch, tmp_path, code, output):
        monkeypatch.setattr(helper, "_find_kea", lambda service: {"binary": "/x"})
        monkeypatch.setattr(
            helper.subprocess, "run", lambda *a, **k: types.SimpleNamespace(returncode=code, stdout=output, stderr="")
        )
        ok, said = helper._run_kea_test("dhcp4", str(tmp_path / "c.conf"), {"Dhcp4": {}}, [])
        assert ok is False and said["error"] == "testerror"
        return said["detail"]

    def test_the_helper_answers_what_kea_said(self, helper, monkeypatch, tmp_path):
        for row in REFUSED:
            said = self._said(helper, monkeypatch, tmp_path, row["exit"], row["output"])
            assert said and said == _expected(row), row["case"]

    def test_the_helper_with_little_and_with_much_to_say(self, helper, monkeypatch, tmp_path):
        assert (
            self._said(helper, monkeypatch, tmp_path, 3, " \n")
            == "kea-dhcp4 -t ended with exit code 3 and said nothing"
        )
        long = self._said(helper, monkeypatch, tmp_path, 1, "\n".join(f"line {i} {'x' * 200}" for i in range(9)))
        assert len(long) == 600 and "line 8" in long and "line 3" not in long

    def test_the_older_script_answers_the_same(self, monkeypatch, tmp_path):
        (tmp_path / "bin").mkdir()
        kea = tmp_path / "bin" / "kea-dhcp4"
        kea.write_text(f'#!/bin/sh\ncat "{tmp_path}/said"\nexit 1\n')
        kea.chmod(0o755)
        script = kea_authoring.render_author_config_script(
            "dhcp4", str(tmp_path / "kea-dhcp4.conf"), {"Dhcp4": {}}, True, True
        )
        env = {**os.environ, "PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}"}

        def said(output):
            (tmp_path / "said").write_text(output)
            done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=60, env=env)
            assert done.stdout.startswith("testerror:"), done.stderr[-300:]
            return done.stdout[len("testerror:") :].rstrip("\n")

        for row in [r for r in REFUSED if r["kea"] == "3.3.4"]:
            assert said(row["output"]) == _expected(row), row["case"]
        assert said("") == "it ended with exit code 1 and said nothing"

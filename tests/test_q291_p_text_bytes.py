# ruff: noqa: F811 - the fixtures are imported from the restore tests and asked for by name
"""Q291 lane P, round 5 (rule CFG-027): a string of Kea's configuration is bytes, and a save of Jen gives Kea the bytes it held.

Kea keeps a raw byte of its file as it is, reads `\\u00XX` as one byte and refuses `\\u0100` and up. Jen read the file as UTF-8: a raw e-acute (C3 A9) came back as `\\u00e9`, the one byte E9, so a
save of anything changed it, and a database password in it stopped the daemon. `tests/vectors/kea_text_bytes.json` is what kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 held before and after.

  TestTheRecordedBytes     the vector, through the helper's reader and writer and through the reading without a helper
  TestOneReader            the whole tree: no other place decodes Kea's configuration bytes
  TestANameOfAFile         the log file, the unix socket and a credential file of a configuration are opened by their bytes
  TestAnOlderHelper        a host whose helper cannot tell refuses the save before it writes
  TestTheSentences         a character Kea has no byte for; the restore of a revision from before this release
"""

import ast
import html
import importlib.machinery
import importlib.util
import json
import os
import pathlib
import re
import sys

import pytest

from jen.services import kea_authoring, kea_host, kea_readiness
from tests.test_q290_p_restore import SID, _clean, document, host, restore  # noqa: F401
from tests.test_q290_p_restore import rev as revisions

ROOT = pathlib.Path(__file__).resolve().parent.parent
ROWS = json.loads((ROOT / "tests" / "vectors" / "kea_text_bytes.json").read_text(encoding="utf-8"))["rows"]
TAKEN = [r for r in ROWS if r["held"]]
RAW = "QZ\u00c3\u00a9z"  # "QZéz" of a file, each byte a character
POSIX = pytest.mark.skipif(sys.platform == "win32", reason="the helper is POSIX only")


@pytest.fixture(scope="module")
def helper():
    loader = importlib.machinery.SourceFileLoader("kea_helper_q291_bytes", str(ROOT / "jen-kea-helper"))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def kea_holds(raw: bytes) -> bytes:
    """What Kea makes of one quoted string of its file: written from the vector's own rows, and checked against them below."""
    text = re.sub(rb"\\u([0-9a-fA-F]{4})", lambda m: bytes([int(m.group(1), 16)]), raw)  # (bytes() refuses 256 and up)
    return text


def file_with(row) -> bytes:
    return b'{"Dhcp4": {"valid-lifetime": 4000, "user-context": {"text": "' + bytes.fromhex(row["file"]) + b'"}}}'


def text_of(written: bytes) -> bytes:
    return re.search(rb'"text": "([^"]*)"', written).group(1)


class TestTheRecordedBytes:
    def test_the_vector_is_whole(self):
        assert len(ROWS) == 10 and len(TAKEN) == 9
        for row in ROWS:
            assert set(row["measured"]) == {"3.0.5", "3.2.1", "3.3.4"}
            for places in row["measured"].values():
                text = " ".join(places)
                for word in ("dhcp4 helper", "dhcp6 helper", "dhcp4 legacy", "dhcp6 legacy", "api: option text"):
                    assert word in text, (row["form"], word)
                assert "lease database password" in text
        assert all(r["after"] == [r["held"]] for r in TAKEN)
        for row in TAKEN:
            assert kea_holds(bytes.fromhex(row["file"])).hex() == row["held"]

    @pytest.mark.parametrize("row", TAKEN, ids=lambda r: r["form"])
    def test_the_helper_gives_kea_what_it_held(self, helper, row):
        cfg = helper._kea_document(file_with(row))
        cfg["Dhcp4"]["valid-lifetime"] = 7200
        written = json.dumps(cfg, indent=2).encode("utf-8")  # as `op_apply_config` and the restore write it
        assert kea_holds(text_of(written)).hex() == row["held"]
        assert helper._kea_document(written) == cfg  # and a second save reads the same

    @pytest.mark.parametrize("row", TAKEN, ids=lambda r: r["form"])
    def test_a_host_without_the_helper_too(self, helper, row):
        cfg, errors = self._over_ssh(file_with(row))
        assert errors == [] and cfg == helper._kea_document(file_with(row))

    def _over_ssh(self, raw):
        class Out:
            def read(self):
                return raw

        class Ssh:
            def exec_command(self, command, **kw):
                return None, Out(), None

        errors = []
        return kea_authoring.read_remote_json(Ssh(), "/etc/kea/kea-dhcp4.conf", errors=errors), errors

    def test_a_character_kea_has_no_byte_for_stays_refused(self, helper):
        row = next(r for r in ROWS if not r["held"])
        with pytest.raises(ValueError):
            kea_holds(bytes.fromhex(row["file"]))

    @POSIX
    def test_the_op_reads_a_file(self, helper, monkeypatch, tmp_path):
        monkeypatch.setattr(helper, "_allowed_conf_path", lambda p: True)
        for row in TAKEN:
            path = tmp_path / "kea-dhcp4.conf"
            path.write_bytes(file_with(row))
            reply, _ = helper.op_read_config({"service": "dhcp4", "path": str(path)})
            assert reply["ok"] and reply["config"] == helper._kea_document(file_with(row)), row["form"]


def _calls(tree, *names):
    """{(function, call as written)} of every call of one of `names` in a module."""
    found = set()

    def visit(node, where):
        for child in ast.iter_child_nodes(node):
            inside = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else where
            if isinstance(child, ast.Call) and ast.unparse(child.func).endswith(names):
                found.add((inside, ast.unparse(child)))
            visit(child, inside)

    visit(tree, "<module>")
    return found


class TestOneReader:
    """The bytes of a Kea configuration reach Jen in two places: the helper opens the file, or `cat` prints it. Each has one reader."""

    # every other JSON the helper reads, and what it is: none is a configuration
    NOT_A_CONFIGURATION = {
        "_kea_document": "the reader",
        "_probe_helper_version": "the answer of a new helper to its own self-test",
        "_read_state": "the helper's own record of an investigation session",
        "_ask_daemon": "the daemon's own answer, which is ASCII",
        "main": "what Jen sends the helper, which is ASCII",
    }

    def test_the_helper(self):
        tree = ast.parse((ROOT / "jen-kea-helper").read_text(encoding="utf-8"))
        readers = {where for where, _call in _calls(tree, "json.loads", "json.load")}
        assert readers == set(self.NOT_A_CONFIGURATION)
        openers = {where for where, _call in _calls(tree, "_open_conf")}
        uses = {where for where, _call in _calls(tree, "_kea_document")}
        # the others take the bytes as they are (to compare, to keep, to look for an include), or open the helper's own record
        assert openers - uses == {"op_apply_config", "op_remove_config", "op_config_write_check", "_read_state"}

    def test_jen(self):
        """Whoever reads the output of a remote command as JSON, in the whole tree."""
        found = {}
        for top in ("jen", "plugins"):
            for path in sorted((ROOT / top).rglob("*.py")):
                tree = ast.parse(path.read_text(encoding="utf-8"))
                for node in ast.walk(tree):
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        text = ast.unparse(node)
                        if "stdout.read()" in text and re.search(r"json\.loads?\(", text):
                            found[f"{path.relative_to(ROOT).as_posix()}::{node.name}"] = text
        assert set(found) == {
            "jen/services/kea_authoring.py::read_remote_json",
            "jen/services/kea_host.py::helper_call",  # the helper's own answer, which is ASCII
        }
        assert "kea_text(stdout.read())" in found["jen/services/kea_authoring.py::read_remote_json"]
        assert kea_authoring.kea_text(b"\xc3\xa9\xe9") == "\u00c3\u00a9\u00e9"


@POSIX
class TestANameOfAFile:
    """A name of the configuration is the bytes of a file's name: with the reading above, `é` in it is two characters, and no file is called that."""

    def test_the_log_file(self, helper, monkeypatch):
        seen = []
        monkeypatch.setattr(helper, "_allowed_log_path", lambda p: seen.append(p) or True)
        cfg = helper._kea_document(
            '{"Dhcp4": {"loggers": [{"name": "kea-dhcp4", "output-options": [{"output": "/var/log/kea/b\u00fcro.log"}]}]}}'.encode()
        )
        assert helper._file_log_path(cfg) == "/var/log/kea/b\u00fcro.log" and seen == ["/var/log/kea/b\u00fcro.log"]

    def test_the_unix_socket(self, helper, monkeypatch):
        monkeypatch.setattr(helper, "_socket_path_ok", lambda p: True)
        cfg = helper._kea_document(
            '{"Dhcp4": {"control-socket": {"socket-type": "unix", "socket-name": "/run/kea/b\u00fcro.sock"}}}'.encode()
        )
        assert helper._control_socket(cfg) == (("unix", "/run/kea/b\u00fcro.sock"), "")

    def test_a_credential_file(self, helper, monkeypatch, tmp_path):
        (tmp_path / "b\u00fcro.pw").write_text("secret\n", encoding="utf-8")
        monkeypatch.setattr(helper, "_CRED_ROOT", str(tmp_path))
        monkeypatch.setattr(helper, "_credential_file_ok", lambda st, service="dhcp4": True)
        name = helper._kea_document('"b\u00fcro.pw"'.encode())
        assert name != "b\u00fcro.pw" and helper._read_credential(str(tmp_path), name) == "secret"

    def test_every_open_of_a_name_goes_through_it(self):
        tree = ast.parse((ROOT / "jen-kea-helper").read_text(encoding="utf-8"))
        assert {w for w, _c in _calls(tree, "_kea_path")} == {"_file_log_path", "_control_socket", "_read_credential"}

    def test_a_name_no_file_can_have_is_left_alone(self, helper):
        assert helper._kea_path("/run/kea/\u20ac") == "/run/kea/\u20ac"
        assert os.fsencode(helper._kea_path("/run/\u00e9")) == b"/run/\xe9"


def _with(text):
    cfg = document()
    cfg["Dhcp4"]["user-context"] = {"text": text}
    return cfg


class TestAnOlderHelper:
    """Build 27 and earlier answer `\u00e9` for a raw é and for `\\u00e9`, which Kea holds as two bytes and as one."""

    SERVER = {"id": SID, "name": "kea-q290", "ssh_host": "10.0.0.5", "ssh_user": "kea"}

    @pytest.fixture(autouse=True)
    def _asks(self, host, monkeypatch):
        answer = host.helper_call

        def call(server, op, payload=None, timeout=60):
            return {**answer(server, op, payload, timeout), "helper_build": self.build}

        self.helper, self.build = host, 27
        monkeypatch.setattr(kea_host, "helper_call", call)
        monkeypatch.setattr(kea_host, "_known_build", lambda server_id: None)

    def _ops(self):
        return [op for _s, op, _p in self.helper.calls]

    def test_a_save_is_refused_before_anything_is_written(self):
        self.helper.configs[(SID, "dhcp4")] = _with("QZ\u00e9z")
        for res in (
            kea_host.test_config(self.SERVER, "dhcp4", _with("QZ\u00e9z")),
            kea_host.apply_config(self.SERVER, "dhcp4", _with("QZ\u00e9z")),
        ):
            assert res["ok"] is False and res["code"] == "error"
            assert "at Dhcp4.user-context.text exactly" in res["detail"] and "QZ" not in res["detail"]
            assert "Nothing was written" in res["detail"] and "Update helper" in res["detail"]
        assert set(self._ops()) == {"read-config"}

    @pytest.mark.parametrize("letter", ["\u0080", "\u00c2", "\u00ff"])
    def test_every_byte_of_0x80_and_above_is_one(self, letter):
        self.helper.configs[(SID, "dhcp4")] = _with(letter)
        assert "exactly" in kea_host.apply_config(self.SERVER, "dhcp4", _with(letter))["detail"]
        assert self._ops() == ["read-config"]

    def test_the_helper_of_this_release_is_not_refused(self):
        self.build = 28
        self.helper.configs[(SID, "dhcp4")] = _with(RAW)
        assert kea_host.test_config(self.SERVER, "dhcp4", _with(RAW))["ok"]
        assert kea_host.apply_config(self.SERVER, "dhcp4", _with(RAW))["ok"]

    @pytest.mark.parametrize("write", [kea_host.test_config, kea_host.apply_config])
    def test_a_host_with_no_helper_is_not_refused(self, monkeypatch, write):
        """Jen reads such a file itself. (Both writes end in the legacy engine, here one that answers.)"""
        ran = []

        def missing(*a, **k):
            raise kea_host.HelperMissing("none here")

        monkeypatch.setattr(kea_host, "helper_call", missing)
        monkeypatch.setattr(kea_host, "_flag_legacy", lambda server: None)
        monkeypatch.setattr(kea_host, "_legacy_python3", lambda *a, **k: ran.append(a) or ("OK", "", 0))
        write(self.SERVER, "dhcp4", _with("QZ\u00e9z"))
        assert ran

    @pytest.mark.parametrize("write", [kea_host.test_config, kea_host.apply_config])
    def test_a_file_that_was_not_read_is_not_written(self, monkeypatch, write):
        asked = []

        def broken(server, op, payload=None, timeout=60):
            asked.append(op)
            raise kea_host.HelperError("no JSON")

        monkeypatch.setattr(kea_host, "helper_call", broken)
        res = write(self.SERVER, "dhcp4", _with("QZ\u00e9z"))
        assert (res["ok"], res["detail"], asked) == (False, "no JSON", ["read-config"]) and "raised" not in res

    def test_a_save_that_carries_no_such_character_asks_nothing(self):
        """Such an entry may be deleted on an older helper: nothing of it is written back."""
        self.helper.configs[(SID, "dhcp4")] = _with("QZ\u00e9z")
        assert kea_host.apply_config(self.SERVER, "dhcp4", document())["ok"] and self._ops() == ["apply-config"]

    def test_a_host_known_to_have_it_is_not_asked(self, monkeypatch):
        monkeypatch.setattr(kea_host, "_known_build", lambda server_id: 28)
        assert kea_host.apply_config(self.SERVER, "dhcp4", _with("QZ\u00e9z"))["ok"] and self._ops() == ["apply-config"]

    def test_a_file_without_such_a_character_is_saved(self):
        """What is typed now Jen knows exactly: the file decides, not the candidate."""
        assert kea_host.apply_config(self.SERVER, "dhcp4", _with("caf\u00e9"))["ok"]

    def test_a_rollback_and_the_end_of_logging_are_never_refused(self):
        self.helper.configs[(SID, "dhcp4")] = _with("QZ\u00e9z")
        assert kea_host.apply_config(self.SERVER, "dhcp4", _with("QZ\u00e9z"), source="rollback")["ok"]
        self.helper.configs[(SID, "dhcp4")] = _with("QZ\u00e9z")
        with kea_host.investigation_writer():
            assert kea_host.apply_config(self.SERVER, "dhcp4", _with("QZ\u00e9z"))["ok"]

    def test_turning_logging_on_is_refused(self):
        """The one write of logging's own that is: nothing is owed yet. (The whole turn-on, of both daemons, is the walk's: I27.)"""
        self.helper.configs[(SID, "dhcp4")] = _with("QZ\u00e9z")
        with kea_host.investigation_writer(compare=True):
            res = kea_host.apply_config(self.SERVER, "dhcp4", _with("QZ\u00e9z"))
        assert "Update helper" in res["detail"] and self._ops() == ["read-config"]


class TestTheSentences:
    KEA = 'Syntax check failed with: /etc/kea/.x.tmp:9.31-46 (near 12): Unsupported unicode escape in "QZ\\u20acz"'

    def test_a_character_above_ff_says_what_to_do_and_where(self):
        said = kea_readiness.with_way_out(self.KEA, _with("QZ\u20acz"))
        assert said.endswith(
            "Unsupported unicode escape in [not shown]. Kea takes no character above U+00FF in its configuration, such as the euro sign or an emoji. "
            "Remove it at Dhcp4.user-context.text and save again"
        )
        assert "\u20ac" not in said and "QZ" not in said

    def test_over_the_api_it_is_said_before_kea_is_asked(self, monkeypatch):
        """Kea answers such a request with an HTTP error and no reply, so there is no text of Kea's to add to."""
        from jen.services import kea_api_config

        asked = []
        monkeypatch.setattr(kea_api_config, "_cmd", lambda *a, **k: asked.append(a) or {"result": 0})
        said = kea_api_config.test({"id": SID}, "dhcp4", _with("QZ\u20acz"))
        assert (said["ok"], said["code"], asked) == (False, "testerror", [])
        assert "no character above U+00FF" in said["detail"] and "at Dhcp4.user-context.text" in said["detail"]
        assert kea_api_config.test({"id": SID}, "dhcp4", _with("QZ\u00e9z"))["ok"] and len(asked) == 1

    def test_the_place(self):
        place = kea_readiness.place_of_a_character
        assert (
            place({"Dhcp4": {"option-data": [{"data": "a"}, {"data": "\u00e9"}]}}, 0x7F) == "Dhcp4.option-data[1].data"
        )
        assert place({"Dhcp4": {"a": "\u00e9"}}, 0xFF) == "" and place(None, 0x7F) == "" and place({"a": 1}, 0x7F) == ""
        assert place({"Dhcp4": {"user-context": {"\u00e9": 1}}}, 0x7F) == "Dhcp4.user-context (the name of a key)"

    def _page(self, client, cfg, kind="raw"):
        row = revisions.record(SID, "dhcp4", cfg, "sha-file", "x", hash_kind=kind)
        return html.unescape(client.get(f"/servers/{SID}/config-history/{row}").data.decode())

    BEFORE = "A revision taken before Jen 7.4.4 may not hold what Kea held at Dhcp4.user-context.text"

    def test_the_restore_page_of_such_a_revision(self, logged_in_client, host):
        assert self.BEFORE in self._page(logged_in_client, _with("QZ\u00e9z"))

    @pytest.mark.parametrize(("text", "kind"), [("plain", "raw"), ("QZ\u00e9z", "kea")])
    def test_any_revision_else_says_nothing(self, logged_in_client, host, text, kind):
        """A revision taken from Kea's API holds what the daemon answered."""
        page = self._page(logged_in_client, _with(text), kind)
        assert "Restore this revision" in page and "before Jen 7.4.4" not in page

    @pytest.mark.parametrize("starts", [True, False])
    def test_a_restore_kea_does_not_start_on_names_the_way_back(self, logged_in_client, host, starts):
        row = revisions.record(SID, "dhcp4", _with("QZ\u00e9z"), "sha-file", "x", hash_kind="raw")
        host.responses["service"] = {
            "ok": starts,
            "unit": "kea-dhcp4-server",
            "state": "active" if starts else "failed",
        }
        page = html.unescape(restore(logged_in_client, row))
        back = "run `sudo cp /etc/kea/kea-dhcp4.conf.jen_backup /etc/kea/kea-dhcp4.conf` on the Kea host, wait ten seconds and restart it again"
        assert (back in page) is not starts

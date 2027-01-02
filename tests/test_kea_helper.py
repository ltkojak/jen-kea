"""
tests/test_kea_helper.py
────────────────────────
v5.11.0 — jen-kea-helper, the fixed-function root helper that replaces
the `sudo python3` config-push path on Kea hosts. Loaded via importlib
against its repo-root file path, exactly like test_jen_update_root.py
(a hyphenated filename isn't a valid module name).

Pure / tmp-dir tests only — no SSH, no real Kea. The `kea-dhcpX -t`
tests stub the binary with a tiny script on a temp PATH and are skipped
on Windows.
"""

import base64
import importlib.util
import io
import json
import math
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import threading
import time
from importlib.machinery import SourceFileLoader

import pytest

_SCRIPT_PATH = pathlib.Path(__file__).resolve().parent.parent / "jen-kea-helper"
_UPDATE_ROOT_PATH = pathlib.Path(__file__).resolve().parent.parent / "jen-update-root.py"


def _load():
    # No .py suffix (it installs as /usr/local/sbin/jen-kea-helper), so
    # spec_from_file_location can't infer a loader — name one explicitly.
    loader = SourceFileLoader("jen_kea_helper", str(_SCRIPT_PATH))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def helper():
    if not _SCRIPT_PATH.exists():
        pytest.skip("jen-kea-helper not found at expected repo-root path")
    return _load()


@pytest.fixture(autouse=True)
def _a_state_directory_of_its_own(request, monkeypatch, tmp_path_factory):
    """Build 18 (Q170): the per-config lock lives in `<state dir>/locks` (a root-only directory), so every test that takes a lock needs a state directory it may create."""
    if "helper" in request.fixturenames:
        monkeypatch.setattr(
            request.getfixturevalue("helper"), "_STATE_DIR", str(tmp_path_factory.mktemp("jen-kea-helper-state"))
        )


@pytest.fixture(autouse=True)
def _no_real_chown(monkeypatch):
    """The helper runs as root; these tests do not. Build 14 (Q151) stopped swallowing a failed chown/fchown (a requested ownership that cannot be applied
    ABORTS the install), so a test that is not root stubs the CALL - it no longer relies on the failure being ignored. A test that cares about the
    arguments (or about the failure) monkeypatches `os.fchown` / `os.chown` itself and wins over this default."""
    monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: None, raising=False)
    monkeypatch.setattr(os, "chown", lambda path, uid, gid: None, raising=False)


def _run(helper, op, payload, keep_version=False):
    """Invoke main() with a captured stdin/stdout/stderr. Returns
    (exit_code, parsed_stdout_json, stderr_text). v2 stamps `helper_version`
    (v7, Q104: `helper_build` too) on every response; both are popped from
    the parsed dict unless keep_version=True so the many `out == {...}`
    assertions below don't all have to spell them out.
    TestHelperVersionEnvelope checks they're always present. v5.66.0-beta.2
    (Q104) — no longer touches $PATH: every binary this helper runs is
    resolved through _BIN_DIRS, never $PATH — see _fake_kea_bin below for
    how a test supplies a stub binary now."""
    stdin = io.StringIO(json.dumps(payload))
    stdout = io.StringIO()
    stderr = io.StringIO()
    code = helper.main(argv=["jen-kea-helper", op], stdin=stdin, stdout=stdout, stderr=stderr)
    out = stdout.getvalue().strip()
    parsed = json.loads(out) if out else None
    if isinstance(parsed, dict) and not keep_version:
        parsed.pop("helper_version", None)
        parsed.pop("helper_build", None)
    return code, parsed, stderr.getvalue()


def _leftover_temps(directory):
    """Names of helper temp files left in `directory` (build 13: `.<name>.<16 hex>.jen_tmp`) - none must survive an op."""
    return sorted(n for n in os.listdir(directory) if n.endswith(".jen_tmp"))


class TestShape:
    def test_exists_at_repo_root(self):
        assert _SCRIPT_PATH.exists()

    def test_is_valid_python(self):
        import ast

        ast.parse(_SCRIPT_PATH.read_text(encoding="utf-8"))

    def test_no_bare_self_update_op(self, helper):
        # v5.66.0 (Q103) — there IS an "update" op now (TestUpdateOp below), but
        # never a "self-update"/"self_update" name: the whole point is that it
        # only ever installs a release-key-SIGNED, strictly newer candidate —
        # never "whatever Jen sends".
        assert "self-update" not in helper._OPS
        assert "self_update" not in helper._OPS

    def test_shebang_is_isolated_mode(self):
        # v5.66.0-beta.2 (Q104) — the kernel resolves this via sudo's own PATH; isolated mode
        # means no PYTHON* env vars and no script-directory sys.path entry once it's running.
        first_line = _SCRIPT_PATH.read_text(encoding="utf-8").splitlines()[0]
        assert first_line == "#!/usr/bin/python3 -I"


class TestD2Support:
    """v5.23.0 (Q19) — "d2" (kea-dhcp-ddns) joins dhcp4/dhcp6 as a valid
    service everywhere one is accepted."""

    def test_d2_is_a_valid_service(self, helper):
        assert helper._valid_service("d2") is True

    def test_d2_binary_name(self, helper):
        assert helper._SERVICE_BINARY["d2"] == "kea-dhcp-ddns"

    def test_d2_unit_family_is_dhcp_ddns_not_d2(self, helper):
        assert helper._SERVICE_UNIT_FAM["d2"] == "dhcp-ddns"

    def test_read_config_accepts_d2_service(self, helper, tmp_path, monkeypatch):
        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        p = tmp_path / "kea-dhcp-ddns.conf"
        p.write_text('{"DhcpDdns": {}}')
        code, out, _ = _run(helper, "read-config", {"service": "d2", "path": str(p)})
        assert out["ok"] is True and out["config"] == {"DhcpDdns": {}}

    def test_install_package_uses_the_dhcp_ddns_server_package(self, helper):
        """(Q291, build 28) The package is the one of the family the host runs: `kea-dhcp-ddns-server` beside the distribution's Kea or no Kea,
        `isc-kea-dhcp-ddns` beside ISC's. What the op runs for it is tests/test_q291_u_install_package.py."""
        assert helper._KEA_PACKAGES["distribution"]["d2"] == "kea-dhcp-ddns-server"
        assert helper._KEA_PACKAGES["isc"]["d2"] == "isc-kea-dhcp-ddns"
        assert helper._install_plan("d2", {})["target"] == "kea-dhcp-ddns-server"
        isc = {"isc-kea-common": "3.0.5-isc20261026134027", "isc-kea-dhcp4": "3.0.5-isc20261026134027"}
        assert helper._install_plan("d2", isc)["target"] == "isc-kea-dhcp-ddns=3.0.5-isc20261026134027"


class TestProtocolMisuse:
    def test_unknown_op_exits_2_with_json(self, helper):
        code, out, _ = _run(helper, "frobnicate", {})
        assert code == 2
        assert out == {"ok": False, "error": "unknown-op"}

    def test_bad_json_exits_2(self, helper):
        stdin = io.StringIO("{not json")
        stdout, stderr = io.StringIO(), io.StringIO()
        code = helper.main(argv=["jen-kea-helper", "version"], stdin=stdin, stdout=stdout, stderr=stderr)
        assert code == 2
        assert json.loads(stdout.getvalue())["ok"] is False

    def test_oversize_stdin_exits_2(self, helper):
        stdin = io.StringIO("x" * (helper.MAX_STDIN + 10))
        stdout, stderr = io.StringIO(), io.StringIO()
        code = helper.main(argv=["jen-kea-helper", "version"], stdin=stdin, stdout=stdout, stderr=stderr)
        assert code == 2
        assert json.loads(stdout.getvalue()) == {
            "ok": False,
            "error": "stdin-too-large",
            "helper_version": helper.HELPER_VERSION,
            "helper_build": helper.HELPER_BUILD,
        }

    def test_stdout_is_exactly_one_json_document(self, helper):
        _, _, _ = _run(helper, "version", {})
        stdin = io.StringIO("{}")
        stdout = io.StringIO()
        helper.main(argv=["jen-kea-helper", "version"], stdin=stdin, stdout=stdout, stderr=io.StringIO())
        text = stdout.getvalue()
        assert text.count("\n") == 1
        json.loads(text)  # parses whole

    def test_empty_stdin_is_treated_as_empty_object(self, helper):
        stdin = io.StringIO("")
        stdout = io.StringIO()
        code = helper.main(argv=["jen-kea-helper", "version"], stdin=stdin, stdout=stdout, stderr=io.StringIO())
        assert code == 0
        assert json.loads(stdout.getvalue())["ok"] is True


class TestVersion:
    def test_version(self, helper):
        code, out, err = _run(helper, "version", {}, keep_version=True)
        assert code == 0
        assert out["ok"] is True
        assert out["helper_version"] == helper.HELPER_VERSION == 7
        assert out["helper_build"] == helper.HELPER_BUILD == 28
        assert out["python"].count(".") == 2
        assert err.startswith("jen-kea-helper: version ok")


class TestBuildBumpReminder:
    """v5.66.0-beta.2 (Q104), made strict by Q218 BH6 f (AC20), a HISTORY since Q219 BI6 a (AD16), ONE RULE since Q221 (AE1) - tests/kea_helper_build.json is a list of
    {"build": N, "sha256": <hash of jen-kea-helper at that build>, "since": <the Jen version that first carried it>}. `_violations` is the whole rule, as sentences: the LAST entry's sha is the file's
    and its build is HELPER_BUILD, so EVERY change to `jen-kea-helper` fails here until the pin is moved; builds strictly increase and no two entries share a build or a sha; an entry named in
    `RELEASED` keeps the sha it shipped with; and an entry whose `since` is an EARLIER version than this tree's must be named in `RELEASED` - so the release after a helper change cannot be cut until
    the build that shipped is frozen, and a sha can never again be moved in place under a build a host may have installed (7.0.0-beta.6 shipped build 22 with `RELEASED` naming only 21). A helper
    change in a later Q adds its entry, with `since` set to the version that Q ships as, in the SAME commit; the first release commit after it adds the build to `RELEASED`."""

    RELEASED = {
        21: "0cb830fcf281e8b1f7ff916c940afa6de480c51cffdf80a4f660f71b37f85274",
        22: "58f1f4d241851f9f1181259f513763b05815a65eebe97478932e93c9dd79b5d0",
        23: "745123121fee1244a6984b721711e387f8f7f0f68f5079b746067b40f5a741cf",  # shipped in v7.4.0-beta.3 (Q283: build 24 follows it)
        24: "dcc5bbbf9e0b069bb0b84e75bbbef7da1d5eab198fe74ae1681bd3391fa4ebd4",  # on main only: v7.4.0-beta.4 shipped build 26
        25: "80c5c495ed901e87a8db78c99df93d7e7062a9e8fed2d6bb3767f7158b83383f",  # on main only: v7.4.0-beta.4 shipped build 26
        26: "709af7b2f24cb20137ff4de7966043125c4bee8795dec94b75432b635458d9dd",  # shipped in v7.4.0-beta.4 (Q286: build 27 follows it)
        27: "73b8b67a36aa3d4eceaa0a0373b52c779bb11c8f155d823fd9dc8a594dcd2365",  # shipped in v7.4.0-beta.5 and in v7.4.0
    }
    A, B, C = "a" * 64, "b" * 64, "c" * 64

    @staticmethod
    def _history():
        return json.loads(
            (pathlib.Path(__file__).resolve().parent / "kea_helper_build.json").read_text(encoding="utf-8")
        )

    @staticmethod
    def _is_next(since, tree):
        """Is `since` the version the tree will ship as next? For a beta: its next beta, rc.1 or the final; for an rc: the next rc or the final; for a final: the next patch, the next minor or a
        later major (6 was skipped), each as its first beta or its final."""
        from jen.version import parse_version

        s, (x, y, z, rank, n) = parse_version(since), parse_version(tree)
        if rank == 2:
            return s in {(x, y, z + 1, 0, 1), (x, y, z + 1, 2, 0), (x, y + 1, 0, 0, 1), (x, y + 1, 0, 2, 0)} or (
                s[0] > x and s[1:3] == (0, 0) and s[3:] in ((0, 1), (2, 0))
            )
        if rank == 0:
            return s in {(x, y, z, 0, n + 1), (x, y, z, 1, 1), (x, y, z, 2, 0)}
        return s in {(x, y, z, 1, n + 1), (x, y, z, 2, 0)}

    @staticmethod
    def _violations(history, file_sha, helper_build, released, jen_version):
        """Every way the pin is wrong, as sentences; [] when it is right. Pure, so the rule is tested over made-up histories and never only over the one on disk."""
        from jen.version import parse_version

        if not (isinstance(history, list) and history and all(isinstance(h, dict) for h in history)):
            return ["the pin is a history: a non-empty list of {build, sha256, since}"]
        out = []
        builds = [h.get("build") for h in history]
        shas = [h.get("sha256") for h in history]
        if builds != sorted(set(builds)):
            out.append("builds must strictly increase, none twice")
        if len(set(shas)) != len(shas):
            out.append("no two builds share a sha: a build is a CHANGE of the file")
        last = history[-1]
        if last.get("sha256") != file_sha:
            out.append(
                f"jen-kea-helper changed (sha256 {file_sha} != pinned {last.get('sha256')}): bump HELPER_BUILD and ADD an entry to tests/kea_helper_build.json "
                "(a new build, its sha256 and the version it ships in) in the same commit"
            )
        if last.get("build") != helper_build:
            out.append(
                f"the pin says build {last.get('build')} and HELPER_BUILD reads {helper_build} - the two must never disagree"
            )
        for h in history:
            build = h.get("build")
            if build in released:
                if released[build] != h.get("sha256"):
                    out.append(f"build {build} shipped with {released[build]}; its entry is never rewritten")
            elif parse_version(h.get("since")) < parse_version(jen_version):
                out.append(
                    f"build {build} has been carried since {h.get('since') or 'a version the entry does not name'}, before {jen_version}: add it to RELEASED with the sha256 that shipped"
                )
            elif parse_version(h.get("since")) > parse_version(jen_version) and not TestBuildBumpReminder._is_next(
                h.get("since"), jen_version
            ):
                # (Q222, AG8) a `since` AHEAD of the tree would never be forced into RELEASED, and its sha could move in place for as long as it stayed ahead. The one version ahead that is
                # legitimate is the NEXT one: a helper change is pinned in the code commit with the version its release commit will carry
                out.append(
                    f"build {build} says it has been carried since {h.get('since')}, which is later than this tree's {jen_version} and not the next version: `since` is the version that first shipped it"
                )
        for build in released:
            if build not in builds:
                out.append(f"RELEASED names build {build} and the history has no entry for it")
        return out

    def test_the_shipped_pin_is_right(self, helper):
        import hashlib

        from jen import JEN_VERSION

        file_sha = hashlib.sha256(_SCRIPT_PATH.read_bytes()).hexdigest()
        assert self._violations(self._history(), file_sha, helper.HELPER_BUILD, self.RELEASED, JEN_VERSION) == []

    @pytest.mark.parametrize(
        ("name", "history", "file_sha", "build", "released", "version", "says"),
        [
            (
                "the file changed and the pin was not touched",
                [{"build": 21, "sha256": A, "since": "7.0.0-beta.3"}],
                B,
                21,
                {21: A},
                "7.0.0-beta.7",
                "jen-kea-helper changed",
            ),
            (
                "AD16 / AE1: the last entry's sha moved in place under a build that has shipped",
                [
                    {"build": 21, "sha256": A, "since": "7.0.0-beta.3"},
                    {"build": 22, "sha256": C, "since": "7.0.0-beta.5"},
                ],
                C,
                22,
                {21: A, 22: B},
                "7.0.0-beta.7",
                "build 22 shipped with",
            ),
            (
                "the same move while RELEASED has not been given the build: the version says it shipped",
                [
                    {"build": 21, "sha256": A, "since": "7.0.0-beta.3"},
                    {"build": 22, "sha256": C, "since": "7.0.0-beta.5"},
                ],
                C,
                22,
                {21: A},
                "7.0.0-beta.7",
                "add it to RELEASED",
            ),
            (
                "an entry that names no version is one that shipped",
                [{"build": 21, "sha256": A}],
                A,
                21,
                {},
                "7.0.0-beta.7",
                "add it to RELEASED",
            ),
            (
                "the build did not move with the file",
                [
                    {"build": 21, "sha256": A, "since": "7.0.0-beta.3"},
                    {"build": 22, "sha256": B, "since": "7.0.0-beta.7"},
                ],
                B,
                21,
                {21: A},
                "7.0.0-beta.7",
                "the two must never disagree",
            ),
            (
                "AG8: a `since` ahead of the tree, under which a sha could move in place for ever",
                [
                    {"build": 21, "sha256": A, "since": "7.0.0-beta.3"},
                    {"build": 22, "sha256": B, "since": "9.9.9"},
                ],
                B,
                22,
                {21: A},
                "7.0.0-beta.7",
                "not the next version",
            ),
            (
                "a build repeated",
                [
                    {"build": 21, "sha256": A, "since": "7.0.0-beta.3"},
                    {"build": 21, "sha256": B, "since": "7.0.0-beta.7"},
                ],
                B,
                21,
                {21: A},
                "7.0.0-beta.7",
                "builds must strictly increase",
            ),
            (
                "a sha repeated under a new build",
                [
                    {"build": 21, "sha256": A, "since": "7.0.0-beta.3"},
                    {"build": 22, "sha256": A, "since": "7.0.0-beta.7"},
                ],
                A,
                22,
                {21: A},
                "7.0.0-beta.7",
                "no two builds share a sha",
            ),
            (
                "a released entry rewritten",
                [
                    {"build": 21, "sha256": C, "since": "7.0.0-beta.3"},
                    {"build": 22, "sha256": B, "since": "7.0.0-beta.7"},
                ],
                B,
                22,
                {21: A},
                "7.0.0-beta.7",
                "build 21 shipped with",
            ),
            (
                "a released entry removed",
                [{"build": 22, "sha256": B, "since": "7.0.0-beta.7"}],
                B,
                22,
                {21: A},
                "7.0.0-beta.7",
                "the history has no entry for it",
            ),
            ("not a history", {"build": 21, "sha256": A}, A, 21, {}, "7.0.0-beta.7", "the pin is a history"),
        ],
    )
    def test_a_pin_that_cheats_is_named(self, name, history, file_sha, build, released, version, says):
        found = self._violations(history, file_sha, build, released, version)
        assert any(says in line for line in found), (name, found)

    @pytest.mark.parametrize("version", ["7.0.0-beta.6", "7.0.0-beta.7"])
    def test_a_build_of_the_version_being_built_may_still_move(self, version):
        """Nobody has installed it: an entry whose `since` is this tree's version, or the one this tree will ship as, need not be in RELEASED yet."""
        history = [
            {"build": 21, "sha256": self.A, "since": "7.0.0-beta.3"},
            {"build": 22, "sha256": self.C, "since": "7.0.0-beta.7"},
        ]
        assert self._violations(history, self.C, 22, {21: self.A}, version) == []


class TestHelperVersionEnvelope:
    """v2 (v5.16.0) — every response, including protocol-error responses,
    carries helper_version so Jen learns the real number from any op.
    Bumped to 3 in v5.23.0 (Q19, d2 support), to 4 in v5.29.0 (Q29,
    install-tls), to 5 in v5.49.0 (bounded tail-log), to 6 in v5.66.0
    (Q103, signed `update`), to 7 in v5.66.0-beta.2 (Q104, PATH
    hardening + preflight/rollback) — which also adds `helper_build` to
    every envelope alongside `helper_version`."""

    @pytest.mark.parametrize(
        "op,payload",
        [
            ("version", {}),
            ("read-config", {"service": "dhcp4", "path": "/tmp/evil.conf"}),
            ("nonsense-op", {}),
            ("tail-log", {"path": "/etc/passwd"}),
            ("install-tls", {"service": "dhcp4", "files": {}}),
            ("remove-config", {"service": "dhcp4", "path": "/tmp/evil.conf"}),
            ("update", {}),
        ],
    )
    def test_every_response_carries_helper_version_and_build(self, helper, op, payload):
        _code, out, _err = _run(helper, op, payload, keep_version=True)
        assert out["helper_version"] == helper.HELPER_VERSION == 7
        assert out["helper_build"] == helper.HELPER_BUILD


class TestPathWalls:
    @pytest.mark.parametrize(
        "p",
        [
            "/etc/kea/../passwd",
            "/etc/kea/x.conf/",
            "/tmp/x.conf",
            "/etc/kea/kea dhcp4.conf",
            "/var/log/../etc/shadow",
            "relative.conf",
            "/etc/kea/kea-dhcp4.txt",
            "/etc/kea/kea-dhcp4.conf\n",  # Q217 AB14: `$` also matches before one trailing newline
        ],
    )
    def test_conf_path_rejected(self, helper, p):
        assert helper._allowed_conf_path(p) is False

    @pytest.mark.parametrize(
        "p",
        [
            "/etc/kea/kea-dhcp4.conf",
            "/etc/kea/kea-dhcp6.conf",
            "/usr/local/etc/kea/kea-dhcp6.conf",
            "/etc/kea/kea-dhcp-ddns.conf",
            "/usr/local/etc/kea/kea-dhcp-ddns.conf",
        ],
    )
    def test_conf_path_allowed(self, helper, p):
        assert helper._allowed_conf_path(p) is True

    @pytest.mark.parametrize("p", ["/var/log/../etc/shadow", "/var/log/kea/x.txt", "/etc/kea/x.log", "rel.log"])
    def test_log_path_rejected(self, helper, p):
        assert helper._allowed_log_path(p) is False

    @pytest.mark.parametrize("p", ["/var/log/kea/kea-ddns.log", "/var/log/syslog.log"])
    def test_log_path_allowed(self, helper, p):
        assert helper._allowed_log_path(p) is True

    def test_read_config_rejects_a_bad_path(self, helper):
        code, out, _ = _run(helper, "read-config", {"service": "dhcp4", "path": "/tmp/evil.conf"})
        assert code == 0 and out == {"ok": False, "error": "not-allowed"}

    def test_read_config_rejects_a_bad_service(self, helper):
        code, out, _ = _run(helper, "read-config", {"service": "dhcp9", "path": "/etc/kea/kea-dhcp4.conf"})
        assert out == {"ok": False, "error": "not-allowed"}


class TestNoWallIsDollarAnchored:
    """Q217 AB14 - a compiled pattern used as a wall (its name ends `_RE` or starts `_ALLOWED`) carries no `$` anchor and is used with `fullmatch`: `$` also matches before one trailing newline. The
    patterns that read a whole file with `re.M` on bytes (`_HELPER_VERSION_RE`, `_HELPER_BUILD_RE`) are parsers of lines, not walls, and say so by their flag."""

    def _walls(self):
        import ast

        tree = ast.parse(_SCRIPT_PATH.read_text(encoding="utf-8"))
        found = []
        for node in tree.body:
            if (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and isinstance(node.value, ast.Call)
                and getattr(node.value.func, "attr", "") == "compile"
            ):
                name = node.targets[0].id
                if name.endswith("_RE") or name.startswith("_ALLOWED"):
                    found.append((name, node.value))
        return found

    def test_no_wall_carries_a_dollar_anchor(self):
        import ast

        walls = self._walls()
        assert len(walls) >= 4, [n for n, _ in walls]
        for name, call in walls:
            flags = any(isinstance(kw.value, ast.Attribute) and kw.value.attr == "M" for kw in call.keywords) or any(
                isinstance(a, ast.Attribute) and a.attr == "M" for a in call.args[1:]
            )
            pattern = call.args[0].value if isinstance(call.args[0], ast.Constant) else ""
            pattern = pattern.decode() if isinstance(pattern, bytes) else pattern
            if flags:
                continue  # a multi-line parser of a candidate's lines, not a wall
            assert not pattern.rstrip().endswith("$") or pattern.endswith("\\$"), (name, pattern)

    def test_the_two_basename_walls_are_used_with_fullmatch(self):
        src = _SCRIPT_PATH.read_text(encoding="utf-8")
        for name in ("_CONF_BASENAME_RE", "_STATE_FILE_RE"):
            assert f"{name}.fullmatch(" in src and f"{name}.match(" not in src, name


class TestReadConfig:
    def test_missing_file(self, helper, tmp_path, monkeypatch):
        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        p = str(tmp_path / "kea-dhcp4.conf")
        code, out, _ = _run(helper, "read-config", {"service": "dhcp4", "path": p})
        assert out == {"ok": False, "error": "missing"}

    def test_invalid_json(self, helper, tmp_path, monkeypatch):
        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        p = tmp_path / "kea-dhcp4.conf"
        p.write_text("{ this is not json")
        code, out, _ = _run(helper, "read-config", {"service": "dhcp4", "path": str(p)})
        assert out["ok"] is False and out["error"] == "invalid-json"

    def test_ok(self, helper, tmp_path, monkeypatch):
        import hashlib

        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        p = tmp_path / "kea-dhcp4.conf"
        raw = json.dumps({"Dhcp4": {"subnet4": [{"id": 1}]}})
        p.write_bytes(raw.encode())
        code, out, _ = _run(helper, "read-config", {"service": "dhcp4", "path": str(p)})
        assert out == {
            "ok": True,
            "config": {"Dhcp4": {"subnet4": [{"id": 1}]}},
            "sha256": hashlib.sha256(raw.encode()).hexdigest(),
        }

    def test_sha256_is_of_the_raw_bytes_whitespace_included(self, helper, tmp_path, monkeypatch):
        import hashlib

        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        p = tmp_path / "kea-dhcp4.conf"
        pretty = '{\n    "Dhcp4": {}\n}\n'  # a hand-formatted file
        p.write_bytes(pretty.encode())
        _code, out, _ = _run(helper, "read-config", {"service": "dhcp4", "path": str(p)})
        assert out["sha256"] == hashlib.sha256(pretty.encode()).hexdigest()


class TestConfigLoadedOp:
    """Build 22 (Q219): `config-loaded` answers what `read-config` answers PLUS the file's size and mtime, the host's `now` and the daemon's own `status-get` - one clock on one host. The proof Live API
    rests on (`mtime <= now - reload`) is made from this answer, so every error in it must be in the fail-closed direction: `now` is read BEFORE the daemon is asked, and `mtime` rounds UP."""

    SOCKET_CONFIG = {"Dhcp4": {"control-sockets": [{"socket-type": "unix", "socket-name": "/run/kea/kea4-ctrl.sock"}]}}

    def _file(self, helper, tmp_path, monkeypatch, config=None, mtime=None):
        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        monkeypatch.setattr(helper, "_socket_path_ok", lambda name: True)
        p = tmp_path / "kea-dhcp4.conf"
        raw = json.dumps(self.SOCKET_CONFIG if config is None else config)
        p.write_bytes(raw.encode())
        if mtime is not None:
            os.utime(p, (mtime, mtime))
        return p, raw

    def test_the_path_and_service_walls_are_read_configs(self, helper, tmp_path, monkeypatch):
        self._file(helper, tmp_path, monkeypatch)
        code, out, _ = _run(helper, "config-loaded", {"service": "dhcp4", "path": "/tmp/evil.conf"})
        assert out == {"ok": False, "error": "not-allowed"}
        code, out, _ = _run(helper, "config-loaded", {"service": "dhcp9", "path": str(tmp_path / "kea-dhcp4.conf")})
        assert out == {"ok": False, "error": "not-allowed"}

    def test_a_missing_file_a_symlink_and_a_bad_body_are_read_configs_errors(self, helper, tmp_path, monkeypatch):
        p, _raw = self._file(helper, tmp_path, monkeypatch)
        link = tmp_path / "kea-dhcp6.conf"
        link.symlink_to(p)
        code, out, _ = _run(helper, "config-loaded", {"service": "dhcp6", "path": str(link)})
        assert out["ok"] is False and out["error"] == "symlink"
        code, out, _ = _run(helper, "config-loaded", {"service": "dhcp4", "path": str(tmp_path / "nothing.conf")})
        assert out == {"ok": False, "error": "missing"}
        p.write_text("{ this is not json")
        code, out, _ = _run(helper, "config-loaded", {"service": "dhcp4", "path": str(p)})
        assert out["ok"] is False and out["error"] == "invalid-json"

    def test_the_answer_carries_the_files_facts_and_the_daemons_own(self, helper, tmp_path, monkeypatch):
        import hashlib

        p, raw = self._file(helper, tmp_path, monkeypatch, mtime=1_800_000_000)
        monkeypatch.setattr(
            helper,
            "_ask_daemon",
            lambda spec, command: (
                {"result": 0, "arguments": {"pid": 321, "uptime": 900, "reload": 40}}
                if (spec, command) == (("unix", "/run/kea/kea4-ctrl.sock"), "status-get")
                else None
            ),
        )
        code, out, _ = _run(helper, "config-loaded", {"service": "dhcp4", "path": str(p)})
        assert code == 0 and out["ok"] is True
        assert out["config"] == self.SOCKET_CONFIG and out["sha256"] == hashlib.sha256(raw.encode()).hexdigest()
        assert out["size"] == len(raw) and out["mtime"] == 1_800_000_000
        assert out["daemon"] == {"pid": 321, "uptime": 900, "reload": 40} and out["socket_note"] == ""
        assert isinstance(out["now"], int) and abs(out["now"] - int(__import__("time").time())) < 5

    PUT = {
        "cp -p": "cp -p {old} {conf}",
        "tar x and mv": "tar cf {old}.tar -C {dir} old.conf && mkdir {dir}/x && tar xf {old}.tar -C {dir}/x && mv {dir}/x/old.conf {conf}",
        "touch -d": "cat {old} > {conf} && touch -r {old} {conf}",
        "a hard link": "ln -f {old} {conf}",
        "a rename, as sed -i does": "cat {old} > {conf}.n && touch -r {old} {conf}.n && mv {conf}.n {conf}",
        "the directory swapped under it": "mv {etc} {etc}.new && mv {etc}.old {etc}",
    }

    @pytest.mark.parametrize("way", sorted(PUT))
    def test_which_ways_of_putting_an_older_file_there_are_seen(self, helper, tmp_path, monkeypatch, way):
        """(Q291, E19; reader B1) On a real filesystem: Kea started, and then an older file with its old time comes to stand where Kea's file is. `ctime` is the time of the INODE, so every way that
        touches the file itself moves it. A directory moved under the file, or a mount over either, does not: the limit CFG-017 names, with the restart of Kea that ends it."""
        import subprocess
        import time

        etc = tmp_path / "kea"
        etc.mkdir()
        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(etc),))
        old, conf = tmp_path / "old.conf", etc / "kea-dhcp4.conf"
        for p in (old, conf):
            p.write_text(json.dumps({"Dhcp4": {"valid-lifetime": 1}}))
            os.utime(p, (1_700_000_000, 1_700_000_000))
        subprocess.run(["cp", "-a", str(etc), f"{etc}.old"], check=True)
        time.sleep(0.05)
        conf.write_text(json.dumps({"Dhcp4": {"valid-lifetime": 2}}))
        time.sleep(0.05)
        started_ns = time.time_ns()
        time.sleep(0.05)
        subprocess.run(self.PUT[way].format(old=old, conf=conf, dir=tmp_path, etc=etc), shell=True, check=True)
        _code, out, _err = _run(helper, "config-loaded", {"service": "dhcp4", "path": str(conf)})
        assert out["config"] == {"Dhcp4": {"valid-lifetime": 1}} and out["mtime"] == 1_700_000_000
        seen = out["file_ns"] > started_ns
        assert seen is (way != "the directory swapped under it")

    def _kea(self, name="kea-dhcp4"):
        """A real process that carries a daemon's name, as `/proc` shows it."""
        import subprocess
        import sys

        code = f"import ctypes, sys, time; ctypes.CDLL(None).prctl(15, {name.encode()!r}); print('up', flush=True); time.sleep(60)"
        p = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE)
        assert p.stdout.readline() == b"up\n"
        return p

    needs_proc = pytest.mark.skipif(not os.path.exists("/proc/self/status"), reason="needs /proc")

    @pytest.fixture
    def started(self, helper, tmp_path, monkeypatch):
        """A real process named kea-dhcp4 that answers `status-get`, and the pid file it wrote: `(ask, pid file, its process, kea-dhcp4.conf)`."""
        run = tmp_path / "run"
        run.mkdir()
        monkeypatch.setattr(helper, "_PID_DIRS", (str(tmp_path / "nothing"), str(run)))
        p, _raw = self._file(helper, tmp_path, monkeypatch, mtime=1_000_000_000)
        kea = self._kea()
        pid_file = run / "kea-dhcp4.kea-dhcp4.pid"
        pid_file.write_text(f"{kea.pid}\n")
        pid_file.chmod(0o644)
        numbers = {"pid": kea.pid, "uptime": 1, "reload": 1}
        monkeypatch.setattr(helper, "_ask_daemon", lambda spec, command: {"result": 0, "arguments": numbers})

        def ask():
            _code, out, _ = _run(helper, "config-loaded", {"service": "dhcp4", "path": str(p)})
            assert out["ok"] is True
            return out

        try:
            yield ask, pid_file, kea, p
        finally:
            kea.kill()
            kea.wait()

    @needs_proc
    def test_the_file_and_the_start_have_exact_times(self, started):
        """(Q291, E19 and E21, build 28) `ctime`, which a copy that keeps the old time does not set back; and the two moments that order a file and a start inside one second."""
        ask, pid_file, _kea, p = started
        out, st = ask(), os.stat(p)
        assert out["mtime"] == 1_000_000_000, "the file keeps the time it was given"
        assert out["ctime"] == math.ceil(st.st_ctime) and out["file_ns"] == st.st_ctime_ns
        assert out["started_ns"] == os.stat(pid_file).st_mtime_ns
        assert out["file_ns"] < out["started_ns"]
        time.sleep(0.05)
        p.write_text(p.read_text())  # an edit after the start, in the same second or not
        out = ask()
        assert out["file_ns"] > out["started_ns"]
        os.utime(p, ns=(4 * 10**18, 4 * 10**18))
        assert ask()["file_ns"] == 4 * 10**18, "the later of the two"

    @needs_proc
    def test_the_pid_files_mtime_alone(self, started):
        """A `chown` or a `chmod` long after the start moves its `ctime`: taken for the start, an edit made in between would read as one Kea had read."""
        ask, pid_file, _kea, _p = started
        os.utime(pid_file, ns=(5 * 10**17, 5 * 10**17))
        assert os.stat(pid_file).st_ctime_ns > 10**18 and ask()["started_ns"] == 5 * 10**17

    @needs_proc
    @pytest.mark.parametrize(
        "what",
        [
            "of-another-process",
            "with-more-in-it",
            "empty",
            "a-link",
            "a-fifo",
            "others-write",
            "the-group-writes",
            "gone",
        ]
        + ["of-another-config", "of-the-other-daemon", "elsewhere"],
    )
    def test_a_pid_file_that_is_not_keas_own_says_nothing(self, helper, started, tmp_path, monkeypatch, what):
        ask, pid_file, kea, _p = started
        assert ask()["started_ns"] is not None
        if what == "of-another-process":  # an earlier Kea's, too
            pid_file.write_text(f"{kea.pid + 1}\n")
        elif what == "with-more-in-it":
            pid_file.write_text(f"{kea.pid} 1\n")
        elif what == "empty":
            pid_file.write_text("")
        elif what == "a-link":
            pid_file.rename(tmp_path / "real.pid")
            pid_file.symlink_to(tmp_path / "real.pid")
        elif what == "a-fifo":
            pid_file.unlink()
            os.mkfifo(pid_file, 0o644)
            fd = os.open(pid_file, os.O_RDWR)  # with the right number waiting in it
            os.write(fd, f"{kea.pid}\n".encode())
        elif what in ("others-write", "the-group-writes"):
            pid_file.chmod(0o646 if what == "others-write" else 0o664)
        elif what == "gone":
            pid_file.unlink()
        elif what == "of-another-config":
            pid_file.rename(pid_file.with_name("kea-dhcp4-old.kea-dhcp4.pid"))
        elif what == "of-the-other-daemon":
            pid_file.rename(pid_file.with_name("kea-dhcp4.kea-dhcp6.pid"))
        else:  # KEA_PIDFILE_DIR
            monkeypatch.setattr(helper, "_PID_DIRS", (str(tmp_path / "nothing"),))
        out = ask()
        assert out["started_ns"] is None and isinstance(out["file_ns"], int) and out["daemon"]["pid"] == kea.pid

    @needs_proc
    def test_a_pid_file_of_another_account_says_nothing(self, helper, started, tmp_path, monkeypatch):
        """The daemon's account is the EFFECTIVE one of its process, and the pid file is its own."""
        ask, pid_file, kea, _p = started
        proc = tmp_path / "proc" / str(kea.pid)
        proc.mkdir(parents=True)
        mine = os.getuid()
        monkeypatch.setattr(helper, "_PROC_DIR", str(tmp_path / "proc"))
        for ids, right in ((f"{mine + 1} {mine} 7 7", True), (f"{mine} {mine + 1} {mine} {mine}", False)):
            (proc / "status").write_text(f"Name:\tkea-dhcp4\nUid:\t{ids}\n")
            assert (ask()["started_ns"] is not None) is right
        (proc / "status").write_text("Name:\tkea-dhcp4\n")
        assert ask()["started_ns"] is None

    @needs_proc
    def test_a_process_that_is_not_the_daemon_has_no_start(self, helper, started):
        ask, pid_file, kea, p = started
        other = pid_file.with_name("kea-dhcp4.kea-dhcp6.pid")
        other.write_text(f"{kea.pid}\n")
        other.chmod(0o644)
        kea6 = self._kea("kea-dhcp6")
        try:
            own = pid_file.with_name("kea-dhcp6.kea-dhcp6.pid")
            own.write_text(f"{kea6.pid}\n")
            own.chmod(0o644)
            assert helper._pid_file_ns(kea6.pid, "dhcp6", "/etc/kea/kea-dhcp6.conf") == os.stat(own).st_mtime_ns
        finally:
            kea6.kill()
            kea6.wait()
        assert helper._pid_file_ns(kea.pid, "dhcp4", str(p)) is not None
        assert helper._pid_file_ns(kea.pid, "dhcp6", str(p)) is None, "not that daemon's process"
        kea.kill()
        kea.wait()
        assert ask()["started_ns"] is None, "no process"

    @pytest.mark.parametrize("pid", [None, True, 0, -1, 2**31, "1", 1.0])
    def test_a_number_that_is_no_process_has_no_start(self, helper, tmp_path, monkeypatch, pid):
        monkeypatch.setattr(helper, "_PID_DIRS", (str(tmp_path),))
        monkeypatch.setattr(helper, "_PROC_DIR", str(tmp_path / "proc"))
        proc = tmp_path / "proc" / str(pid)
        proc.mkdir(parents=True)
        me = os.getuid() if hasattr(os, "getuid") else 0
        (proc / "status").write_text(f"Name:\tkea-dhcp4\nUid:\t{me} {me} {me} {me}\n")
        (tmp_path / "kea-dhcp4.kea-dhcp4.pid").write_text(str(pid))
        (tmp_path / "kea-dhcp4.kea-dhcp4.pid").chmod(0o644)
        assert helper._pid_file_ns(pid, "dhcp4", "/etc/kea/kea-dhcp4.conf") is None

    def test_a_daemon_that_did_not_answer_has_no_start(self, helper, tmp_path, monkeypatch):
        p, _raw = self._file(helper, tmp_path, monkeypatch)
        monkeypatch.setattr(helper, "_ask_daemon", lambda spec, command: None)
        _code, out, _ = _run(helper, "config-loaded", {"service": "dhcp4", "path": str(p)})
        assert out["started_ns"] is None and isinstance(out["file_ns"], int)

    def test_a_file_with_no_socket_is_daemon_null_with_the_note(self, helper, tmp_path, monkeypatch):
        p, _raw = self._file(helper, tmp_path, monkeypatch, config={"Dhcp4": {}})
        _code, out, _ = _run(helper, "config-loaded", {"service": "dhcp4", "path": str(p)})
        assert out["ok"] is True and out["daemon"] is None and out["socket_note"] == "no control socket in the config"

    @pytest.mark.parametrize(
        "reply,note",
        [
            (None, "the socket did not answer"),
            ({"result": 1, "text": "no"}, "status-get answered 1"),
            ({"result": 0, "arguments": {"pid": 1, "uptime": 5}}, "status-get carries no reload"),
            ({"result": 0, "arguments": {"pid": 1, "uptime": 5, "reload": "soon"}}, "status-get carries no reload"),
            ({"result": 0, "arguments": {"pid": 1, "uptime": 5, "reload": True}}, "status-get carries no reload"),
            ({"result": 0, "arguments": {"pid": 1, "uptime": 5, "reload": -5}}, "status-get carries no reload"),
            ({"result": 0, "arguments": {"pid": 1, "uptime": 5, "reload": 10**12}}, "status-get carries no reload"),
            ({"result": False, "arguments": {"pid": 1, "uptime": 5, "reload": 3}}, "status-get answered False"),
        ],
    )
    def test_a_daemon_that_does_not_answer_a_reload_is_null_never_a_guess(
        self, helper, tmp_path, monkeypatch, reply, note
    ):
        p, _raw = self._file(helper, tmp_path, monkeypatch)
        monkeypatch.setattr(helper, "_ask_daemon", lambda spec, command: reply)
        _code, out, _ = _run(helper, "config-loaded", {"service": "dhcp4", "path": str(p)})
        assert out["ok"] is True and out["daemon"] is None and out["socket_note"] == note

    def test_now_is_read_before_the_daemon_is_asked_and_mtime_rounds_up(self, helper, tmp_path, monkeypatch):
        """Decided 15: both errors are in the fail-closed direction - `now - reload` is never later than the daemon's true commit, and a write in the same second as the commit reads as AFTER it."""
        import types

        p, _raw = self._file(helper, tmp_path, monkeypatch, mtime=100.1)
        order = []
        clock = iter([1000, 1005])

        def fake_time():
            order.append("time")
            return next(clock)

        def ask(spec, command):
            order.append("ask")
            return {"result": 0, "arguments": {"pid": 1, "uptime": 50, "reload": 30}}

        monkeypatch.setattr(
            helper,
            "time",
            types.SimpleNamespace(
                time=fake_time, monotonic=__import__("time").monotonic, sleep=__import__("time").sleep
            ),
        )
        monkeypatch.setattr(helper, "_ask_daemon", ask)
        _code, out, _ = _run(helper, "config-loaded", {"service": "dhcp4", "path": str(p)})
        assert order == ["time", "ask"], order
        assert out["now"] == 1000
        assert out["mtime"] == 101  # an st_mtime of 100.1 reads 101

    def test_a_credential_file_is_taken_only_when_the_daemon_could_read_it_too(self, helper, monkeypatch):
        """Build 22 reads a config nobody validated with `-t`: a root-only 0600 file the daemon could not read is never read for it; a root:kea 0640 file (the packaged shape) is; a root daemon reads all."""
        import types

        def st(uid, gid, mode):
            return types.SimpleNamespace(st_uid=uid, st_gid=gid, st_mode=mode)

        monkeypatch.setattr(helper, "_unit_account", lambda service: {"uid": 100, "gid": 101, "extra_groups": [102]})
        assert helper._readable_by_the_daemon(st(0, 0, 0o600)) is False, "root-only: the daemon cannot read it"
        assert helper._readable_by_the_daemon(st(0, 101, 0o640)) is True, "root:kea 0640"
        assert helper._readable_by_the_daemon(st(0, 102, 0o640)) is True, "a supplementary group"
        assert helper._readable_by_the_daemon(st(0, 0, 0o640)) is False
        assert helper._readable_by_the_daemon(st(0, 0, 0o644)) is True, "world-readable"
        assert helper._readable_by_the_daemon(st(100, 0, 0o600)) is True, "the daemon's own"
        assert helper._readable_by_the_daemon(st(100, 0, 0o200)) is False
        monkeypatch.setattr(helper, "_unit_account", lambda service: None)
        assert helper._readable_by_the_daemon(st(0, 0, 0o600)) is True, "a root daemon"
        monkeypatch.setattr(helper, "_unit_account", lambda service: {"refused": "systemctl failed"})
        assert helper._readable_by_the_daemon(st(0, 0, 0o644)) is False, "an unknown identity is never a guess"

    def test_the_op_reads_credentials_strictly(self):
        source = _SCRIPT_PATH.read_text(encoding="utf-8")
        assert "_control_socket(config, strict=True, service=service)" in source

    def test_the_op_is_in_the_table_and_the_build_is_24(self, helper):
        assert helper._OPS["config-loaded"] is helper.op_config_loaded
        assert helper.HELPER_BUILD == 28 and len(helper._OPS) == 18


class TestConfigLoadedForKeaDhcp6:
    """(Q282, build 23) `config-loaded` asks the control socket of the SERVICE's own section and reads a credential file as the SERVICE's own unit account: a kea-dhcp6.conf is judged by kea-dhcp6's daemon, never by kea-dhcp4's
    (build 22 read only `Dhcp4`, so for a kea-dhcp6.conf `daemon` was always null). Nothing else of the op changed."""

    SOCKET6 = {"Dhcp6": {"control-sockets": [{"socket-type": "unix", "socket-name": "/run/kea/kea6-ctrl.sock"}]}}

    def _file(self, helper, tmp_path, monkeypatch, config, name="kea-dhcp6.conf"):
        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        monkeypatch.setattr(helper, "_socket_path_ok", lambda sock: True)
        p = tmp_path / name
        p.write_bytes(json.dumps(config).encode())
        return p

    def test_the_socket_is_the_services_own_section(self, helper):
        assert helper._control_socket(self.SOCKET6, service="dhcp6")[0] == ("unix", "/run/kea/kea6-ctrl.sock")
        spec, note = helper._control_socket(self.SOCKET6)  # kea-dhcp4's question of a kea-dhcp6 file
        assert spec is None and note == "no control socket in the config"
        dhcp4 = {"Dhcp4": {"control-sockets": [{"socket-type": "unix", "socket-name": "/run/kea/kea4-ctrl.sock"}]}}
        spec, note = helper._control_socket(
            dhcp4, service="dhcp6"
        )  # and the reverse: a Dhcp4 section is not kea-dhcp6's
        assert spec is None and note == "no control socket in the config"
        assert helper._control_socket(dhcp4, service="d2")[0] is None

    def test_the_daemon_asked_is_kea_dhcp6s_own(self, helper, tmp_path, monkeypatch):
        p = self._file(helper, tmp_path, monkeypatch, self.SOCKET6)
        asked = []

        def ask(spec, command):
            asked.append((spec, command))
            return {"result": 0, "arguments": {"pid": 77, "uptime": 900, "reload": 40}}

        monkeypatch.setattr(helper, "_ask_daemon", ask)
        _code, out, _ = _run(helper, "config-loaded", {"service": "dhcp6", "path": str(p)})
        assert out["ok"] is True and out["daemon"] == {"pid": 77, "uptime": 900, "reload": 40}
        assert out["socket_note"] == "" and asked == [(("unix", "/run/kea/kea6-ctrl.sock"), "status-get")]
        assert helper.HELPER_BUILD >= 23

    def test_a_dhcp6_file_with_only_a_dhcp4_socket_is_daemon_null_never_dhcp4s_answer(
        self, helper, tmp_path, monkeypatch
    ):
        p = self._file(helper, tmp_path, monkeypatch, {"Dhcp6": {}})
        monkeypatch.setattr(helper, "_ask_daemon", lambda spec, command: pytest.fail("no socket: nothing is asked"))
        _code, out, _ = _run(helper, "config-loaded", {"service": "dhcp6", "path": str(p)})
        assert out["ok"] is True and out["daemon"] is None and out["socket_note"] == "no control socket in the config"

    def test_a_credential_file_is_read_as_the_services_own_account(self, helper, monkeypatch):
        import types

        asked = []

        def account(service):
            asked.append(service)
            return {"uid": 100 if service == "dhcp4" else 200, "gid": 101, "extra_groups": []}

        monkeypatch.setattr(helper, "_unit_account", account)
        st = types.SimpleNamespace(st_uid=200, st_gid=0, st_mode=0o100600, st_size=3, st_nlink=1)
        assert helper._credential_file_ok(st, "dhcp6") is True, "owned by kea-dhcp6's account"
        assert helper._credential_file_ok(st) is False, "kea-dhcp4's account is another one"
        assert helper._readable_by_the_daemon(st, "dhcp6") is True
        assert helper._readable_by_the_daemon(st) is False
        assert asked == ["dhcp6", "dhcp4", "dhcp6", "dhcp4"]

    def test_the_services_unit_reaches_every_credential_read(self, helper, monkeypatch, tmp_path):
        """`_http_credentials` -> `_read_credential` -> `_credential_file_ok` and `_readable_by_the_daemon`: the service is passed all the way down."""
        seen = []
        monkeypatch.setattr(helper, "_CRED_ROOT", str(tmp_path))
        (tmp_path / "u").write_text("jen\n")
        (tmp_path / "p").write_text("secret\n")
        monkeypatch.setattr(
            helper, "_credential_file_ok", lambda st, service="dhcp4": seen.append(("ok", service)) or True
        )
        monkeypatch.setattr(
            helper, "_readable_by_the_daemon", lambda st, service="dhcp4": seen.append(("read", service)) or True
        )
        entry = {
            "authentication": {
                "type": "basic",
                "directory": str(tmp_path),
                "clients": [{"user-file": "u", "password-file": "p"}],
            }
        }
        assert helper._http_credentials(entry, True, "dhcp6") == ("jen", "secret")
        assert {service for _kind, service in seen} == {"dhcp6"} and len(seen) == 4

    def test_an_http_socket_with_no_address_is_asked_on_the_loopback_kea_dhcp6_listens_on(
        self, helper, tmp_path, monkeypatch
    ):
        """(Q283, build 24) kea-dhcp6 with an http control socket and no `socket-address` listens on [::1] and does not answer on 127.0.0.1 (pass/q283/m6/FACTS.md F32, kea-dhcp6 3.0.5,
        3.2.1, 3.3.4); kea-dhcp4 listens on 127.0.0.1. Build 23 asked 127.0.0.1 for both: for a kea-dhcp6 file that is nobody, or kea-dhcp4 (both default to port 8000)."""
        auth = {"type": "basic", "clients": [{"user": "jen", "password": "pw"}]}
        config = {"Dhcp6": {"control-sockets": [{"socket-type": "http", "authentication": auth}]}}
        p = self._file(helper, tmp_path, monkeypatch, config)
        asked = []
        monkeypatch.setattr(
            helper,
            "_ask_daemon",
            lambda spec, command: (
                asked.append(spec) or {"result": 0, "arguments": {"pid": 7, "uptime": 9, "reload": 4}}
            ),
        )
        _code, out, _ = _run(helper, "config-loaded", {"service": "dhcp6", "path": str(p)})
        assert out["daemon"] == {"pid": 7, "uptime": 9, "reload": 4} and asked == [("http", ("::1", 8000, "jen", "pw"))]
        four = {"Dhcp4": config["Dhcp6"]}
        assert helper._control_socket(four)[0] == ("http", ("127.0.0.1", 8000, "jen", "pw")), (
            "kea-dhcp4's default is what it was"
        )
        explicit = {
            "Dhcp6": {
                "control-sockets": [{"socket-type": "http", "socket-address": "127.0.0.1", "authentication": auth}]
            }
        }
        assert helper._control_socket(explicit, service="dhcp6")[0][1][0] == "127.0.0.1", (
            "an address the file names is the address asked"
        )


def _fake_kea_bin(helper, monkeypatch, tmp_path, name, exit_code=0, stdout="", stderr="", marker=None):
    """Write a /bin/sh stub that mimics `kea-dhcpX -t` (or any other bare-name binary this
    helper resolves through _BIN_DIRS) and put its directory FIRST in _BIN_DIRS — v5.66.0-beta.2
    (Q104): binaries are resolved through _BIN_DIRS now, never $PATH, so a test supplies one by
    monkeypatching _BIN_DIRS directly rather than $PATH. The root-ownership check is stubbed
    True for every path (the fake binaries these tests write are never really root-owned, since
    the test itself doesn't run as root). If `marker` is a path, the stub `touch`es it on every
    call — a test can assert it did or didn't run."""
    import shlex

    d = tmp_path / "bin"
    d.mkdir(exist_ok=True)
    script = d / name
    lines = ["#!/bin/sh"]
    if marker:
        lines.append(f"echo x >> {shlex.quote(str(marker))}")
    if stdout:
        lines.append(f"printf %s {shlex.quote(stdout)}")
    if stderr:
        lines.append(f"printf %s {shlex.quote(stderr)} >&2")
    lines.append(f"exit {exit_code}")
    script.write_text("\n".join(lines) + "\n")
    script.chmod(0o755)
    monkeypatch.setattr(helper, "_BIN_DIRS", (str(d),) + helper._BIN_DIRS)
    monkeypatch.setattr(helper, "_bin_owner_ok", lambda path: True)
    # v5.66.0-beta.7 (Q109) — _find_bin now also checks the DIRECTORY (_bin_dir_ok), not just
    # the file; stubbed True for the same reason _bin_owner_ok is above (this tmp_path
    # directory is never really root-owned, since the test itself doesn't run as root).
    monkeypatch.setattr(helper, "_bin_dir_ok", lambda d: True)
    # build 18 (Q170): a host with a daemon account and no unit of either name is refused a root check; these tests are not that host
    monkeypatch.setattr(helper, "_daemon_account_name", lambda: None)
    return str(d)


class TestBinDirOk:
    """v5.66.0-beta.7 (Q109, item c) — _find_bin() already checked that a candidate BINARY is
    root-owned and not group/other-writable (_bin_owner_ok); it never checked the DIRECTORY
    the binary sits in, so a root-owned file inside a group-writable directory (which anyone
    in that group can replace with their own file, then have root-owned metadata copied onto
    it, or simply rename a new file into place inside) passed anyway. _bin_dir_ok() closes
    that. These tests fake os.stat's return for a real tmp_path directory rather than really
    chowning it to uid 0, since the test process itself doesn't run as root."""

    class _FakeStat:
        def __init__(self, mode, uid):
            self.st_mode = mode
            self.st_uid = uid

    def _patch_stat_for(self, helper, monkeypatch, target_dir, mode, uid):
        real_stat = helper.os.stat
        target_real = os.path.realpath(str(target_dir))

        def fake_stat(path):
            if os.path.realpath(str(path)) == target_real:
                return self._FakeStat(mode, uid)
            return real_stat(path)

        monkeypatch.setattr(helper.os, "stat", fake_stat)

    def test_root_owned_non_writable_directory_passes(self, helper, monkeypatch, tmp_path):
        d = tmp_path / "sbin"
        d.mkdir()
        self._patch_stat_for(helper, monkeypatch, d, stat.S_IFDIR | 0o755, uid=0)
        assert helper._bin_dir_ok(str(d)) is True

    def test_group_writable_root_owned_directory_fails(self, helper, monkeypatch, tmp_path):
        d = tmp_path / "sbin"
        d.mkdir()
        self._patch_stat_for(helper, monkeypatch, d, stat.S_IFDIR | 0o775, uid=0)
        assert helper._bin_dir_ok(str(d)) is False

    def test_other_writable_root_owned_directory_fails(self, helper, monkeypatch, tmp_path):
        d = tmp_path / "sbin"
        d.mkdir()
        self._patch_stat_for(helper, monkeypatch, d, stat.S_IFDIR | 0o757, uid=0)
        assert helper._bin_dir_ok(str(d)) is False

    def test_non_root_owned_directory_fails_even_if_not_writable(self, helper, monkeypatch, tmp_path):
        d = tmp_path / "sbin"
        d.mkdir()
        self._patch_stat_for(helper, monkeypatch, d, stat.S_IFDIR | 0o755, uid=1000)
        assert helper._bin_dir_ok(str(d)) is False

    def test_missing_directory_fails_closed(self, helper):
        assert helper._bin_dir_ok("/does/not/exist/at/all/q109") is False

    def test_find_bin_skips_a_directory_that_fails_the_dir_check_even_when_the_file_itself_passes(
        self, helper, monkeypatch, tmp_path
    ):
        """The exact scenario this Q closes: a root-owned, non-writable binary — the kind
        _bin_owner_ok alone would happily accept — sitting inside a directory that is itself
        group-writable must never be used."""
        bad_dir = tmp_path / "bad"
        bad_dir.mkdir()
        (bad_dir / "systemctl").write_bytes(b"#!/bin/true\n")
        good_dir = tmp_path / "good"
        good_dir.mkdir()
        monkeypatch.setattr(helper, "_BIN_DIRS", (str(bad_dir), str(good_dir)))
        monkeypatch.setattr(helper, "_bin_owner_ok", lambda path: True)
        monkeypatch.setattr(helper, "_bin_dir_ok", lambda d: d != str(bad_dir))

        assert helper._find_bin("systemctl") is None  # bad_dir skipped; good_dir has no such file


win = pytest.mark.skipif(sys.platform == "win32", reason="needs a POSIX exec stub for kea-dhcpX")


class TestNoPathTrust:
    """v5.66.0-beta.2 (Q104) — every binary this helper runs is resolved through the
    root-owned _BIN_DIRS allowlist, never $PATH. A fake binary placed FIRST on $PATH (each
    touching its own marker file if ever run) must never be reached, however plausible its
    name — _BIN_DIRS is left at its real, unmodified default throughout, so the isolation
    is proved without any help from a stubbed allowlist."""

    @win
    def test_a_fake_path_binary_is_never_reached(self, helper, tmp_path, monkeypatch):
        import shlex

        evil = tmp_path / "evil-bin"
        evil.mkdir()
        markers = {}
        for name in ("python3", "ssh-keygen", "systemctl", "apt-get", "dpkg-query", "kea-dhcp4"):
            marker = tmp_path / f"{name}.touched"
            markers[name] = marker
            script = evil / name
            script.write_text(f"#!/bin/sh\necho x >> {shlex.quote(str(marker))}\nexit 0\n")
            script.chmod(0o755)
        monkeypatch.setenv("PATH", str(evil) + os.pathsep + (os.environ.get("PATH") or ""))

        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        p = str(tmp_path / "kea-dhcp4.conf")

        _run(helper, "version", {})
        _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {}})
        _run(helper, "service", {"service": "dhcp4", "action": "status"})
        _run(helper, "install-package", {"service": "dhcp4"})
        _run(
            helper,
            "update",
            {"helper_b64": base64.b64encode(b"x").decode(), "signature_b64": base64.b64encode(b"y").decode()},
        )

        for name, marker in markers.items():
            assert not marker.exists(), f"the fake {name!r} placed first on $PATH was reached"


@win
class TestTestConfig:
    def _paths(self, helper, tmp_path, monkeypatch):
        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        return str(tmp_path / "kea-dhcp4.conf")

    def test_missing_binary(self, helper, tmp_path, monkeypatch):
        # no _fake_kea_bin call: _BIN_DIRS stays at its real default, and kea-dhcp4 genuinely
        # isn't there on a dev/CI box, so _find_bin("kea-dhcp4") returns None on its own.
        p = self._paths(helper, tmp_path, monkeypatch)
        code, out, _ = _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {}})
        assert out == {"ok": False, "error": "missingbinary", "binary": "kea-dhcp4"}

    def test_d2_missing_binary_names_kea_dhcp_ddns(self, helper, tmp_path, monkeypatch):
        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        p = str(tmp_path / "kea-dhcp-ddns.conf")
        code, out, _ = _run(helper, "test-config", {"service": "d2", "path": p, "config": {}})
        assert out == {"ok": False, "error": "missingbinary", "binary": "kea-dhcp-ddns"}

    def test_d2_pass_runs_the_kea_dhcp_ddns_binary(self, helper, tmp_path, monkeypatch):
        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        p = str(tmp_path / "kea-dhcp-ddns.conf")
        _fake_kea_bin(helper, monkeypatch, tmp_path, "kea-dhcp-ddns", exit_code=0)
        code, out, _ = _run(helper, "test-config", {"service": "d2", "path": p, "config": {"DhcpDdns": {}}})
        assert out == {"ok": True}

    def test_pass_and_tmp_is_removed(self, helper, tmp_path, monkeypatch):
        p = self._paths(helper, tmp_path, monkeypatch)
        _fake_kea_bin(helper, monkeypatch, tmp_path, "kea-dhcp4", exit_code=0)
        code, out, _ = _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})
        assert out == {"ok": True}
        assert _leftover_temps(tmp_path) == []

    def test_testerror_detail_and_tmp_removed(self, helper, tmp_path, monkeypatch):
        p = self._paths(helper, tmp_path, monkeypatch)
        _fake_kea_bin(
            helper, monkeypatch, tmp_path, "kea-dhcp4", exit_code=1, stderr="ERROR line one\nERROR line two\ninfo\n"
        )
        code, out, _ = _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {}})
        assert out["error"] == "testerror"
        assert out["detail"] == "ERROR line one | ERROR line two"
        assert _leftover_temps(tmp_path) == []

    def test_tlsmissing_checked_before_the_binary_runs(self, helper, tmp_path, monkeypatch):
        p = self._paths(helper, tmp_path, monkeypatch)
        _fake_kea_bin(helper, monkeypatch, tmp_path, "kea-dhcp4", exit_code=0)
        code, out, _ = _run(
            helper,
            "test-config",
            {"service": "dhcp4", "path": p, "config": {}, "tls_paths": [["/nope/cert.pem", "file"]]},
        )
        assert out == {"ok": False, "error": "tlsmissing", "path": "/nope/cert.pem"}
        assert _leftover_temps(tmp_path) == []


@win
class TestRunAsTheDaemonsOwnAccount:
    """v5.68.0-beta.6 (Q141). ISC's own deb ships /usr/sbin/kea-dhcp4 as `_kea:_kea` 0750; build 7-9 required root:root of EVERY
    binary the helper runs and so answered `missingbinary` ("not installed") for a Kea that was installed - every config push through
    the helper failed on such a host. Build 10 runs `kea-dhcpX -t` as the account the daemon runs as and trusts the binary by who
    executes it: root:root for a binary run as root (unchanged), a regular file owned by exactly that SYSTEM account with no
    group/other write bit for the daemon's. The tests cannot become another user, so they fake what `lstat` and `pwd` report and
    capture the arguments of the `subprocess.run` call (the stub binary is never exec'd as another account)."""

    KEA_UID, KEA_GID = 105, 106

    def _setup(self, helper, tmp_path, monkeypatch, uid=105, mode=0o750, unit=None, root_owned=False, regular=True):
        import pwd
        import types

        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        d = _fake_kea_bin(helper, monkeypatch, tmp_path, "kea-dhcp4", exit_code=0)
        binary = os.path.join(d, "kea-dhcp4")
        # the fake binaries are never really root-owned: _fake_kea_bin stubbed _bin_owner_ok True; this class chooses
        monkeypatch.setattr(helper, "_bin_owner_ok", lambda path: root_owned)
        real_lstat = os.lstat

        def lstat(path, *a, **k):
            if str(path) == binary:
                kind = stat.S_IFREG if regular else stat.S_IFLNK
                return types.SimpleNamespace(st_mode=kind | mode, st_uid=uid, st_gid=uid + 1)
            return real_lstat(path, *a, **k)

        monkeypatch.setattr(os, "lstat", lstat)
        accounts = {
            105: ("_kea", 106),
            300: ("othersys", 301),
            200: ("keauser", 201),
            1001: ("alice", 1001),
            0: ("root", 0),
        }

        def getpwuid(u):
            if u not in accounts:
                raise KeyError(u)
            name, gid = accounts[u]
            return types.SimpleNamespace(pw_name=name, pw_uid=u, pw_gid=gid)

        monkeypatch.setattr(pwd, "getpwuid", getpwuid)
        monkeypatch.setattr(helper, "_unit_account", lambda service: unit)
        # the helper runs as root in production and chowns the validation copy to the account that runs -t; the tests run as
        # whoever the CI runner is, so the call is recorded instead of made
        self.chowns = []
        monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: self.chowns.append((uid, gid)))
        calls = []

        def fake_run(cmd, **kw):
            calls.append((cmd, kw))
            seen = {}
            if os.path.exists(cmd[-1]):
                seen["mode"] = stat.S_IMODE(os.stat(cmd[-1]).st_mode)
            calls[-1] = (cmd, {**kw, "_seen": seen})
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(helper.subprocess, "run", fake_run)
        return str(tmp_path / "kea-dhcp4.conf"), binary, calls

    def test_a_binary_owned_by_a_system_account_is_run_as_that_account(self, helper, tmp_path, monkeypatch):
        p, binary, calls = self._setup(helper, tmp_path, monkeypatch)
        _code, out, _ = _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})
        assert out == {"ok": True}
        ((cmd, kw),) = calls
        assert cmd[:2] == [binary, "-t"]
        assert os.path.dirname(cmd[2]) == os.path.dirname(p) and re.fullmatch(
            r"\.kea-dhcp4\.conf\.[0-9a-f]{16}\.jen_tmp", os.path.basename(cmd[2])
        ), "a unique name in the config's own directory, never the fixed `<conf>.jen_tmp` two helpers would share"
        assert (kw["user"], kw["group"], kw["extra_groups"]) == (105, 106, []), (
            "the daemon's own account, no supplementary groups"
        )
        assert kw["env"]["HOME"] == "/" and kw["env"]["PATH"] == "/usr/sbin:/usr/bin:/sbin:/bin"

    def test_apply_config_goes_through_the_same_run(self, helper, tmp_path, monkeypatch):
        p, _binary, calls = self._setup(helper, tmp_path, monkeypatch)
        _code, out, _ = _run(helper, "apply-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})
        assert out["ok"] is True and calls[0][1]["user"] == 105

    def test_a_root_root_binary_is_run_as_root_exactly_as_before(self, helper, tmp_path, monkeypatch):
        p, _binary, calls = self._setup(helper, tmp_path, monkeypatch, uid=0, mode=0o755, root_owned=True)
        _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})
        ((_cmd, kw),) = calls
        assert "user" not in kw and "group" not in kw and "extra_groups" not in kw

    def test_a_binary_owned_by_an_ordinary_user_is_refused_with_the_reason(self, helper, tmp_path, monkeypatch):
        p, _binary, calls = self._setup(helper, tmp_path, monkeypatch, uid=1001)
        _code, out, _ = _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})
        assert out == {
            "ok": False,
            "error": "missingbinary",
            "binary": "kea-dhcp4",
            "detail": "is owned by alice, not a system account and not the daemon's user",
        }
        assert calls == [], "the binary was never run"

    def test_a_group_writable_binary_is_refused_even_when_a_system_account_owns_it(self, helper, tmp_path, monkeypatch):
        p, _binary, calls = self._setup(helper, tmp_path, monkeypatch, mode=0o770)
        _code, out, _ = _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})
        assert out["error"] == "missingbinary" and out["detail"] == "is writable by its group or by everyone"
        assert calls == []

    def test_a_world_writable_binary_is_refused(self, helper, tmp_path, monkeypatch):
        p, _binary, calls = self._setup(helper, tmp_path, monkeypatch, mode=0o757)
        _code, out, _ = _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})
        assert out["detail"] == "is writable by its group or by everyone" and calls == []

    def test_a_symlink_is_refused(self, helper, tmp_path, monkeypatch):
        p, _binary, calls = self._setup(helper, tmp_path, monkeypatch, regular=False)
        _code, out, _ = _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})
        assert out["detail"] == "is not a regular file" and calls == []

    def test_a_root_owned_binary_that_is_not_root_root_is_not_run_as_root_or_as_anyone(
        self, helper, tmp_path, monkeypatch
    ):
        p, _binary, calls = self._setup(helper, tmp_path, monkeypatch, uid=0, mode=0o755)
        _code, out, _ = _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})
        assert out["error"] == "missingbinary" and "root but not root:root" in out["detail"] and calls == []

    def test_the_units_user_is_the_account_it_runs_as(self, helper, tmp_path, monkeypatch):
        unit = {"name": "keauser", "uid": 200, "gid": 201, "extra_groups": []}
        p, _binary, calls = self._setup(helper, tmp_path, monkeypatch, uid=200, unit=unit)
        _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})
        assert (calls[0][1]["user"], calls[0][1]["group"]) == (200, 201)

    def test_a_binary_owned_by_a_different_system_account_than_the_units_user_is_refused(
        self, helper, tmp_path, monkeypatch
    ):
        unit = {"name": "keauser", "uid": 200, "gid": 201, "extra_groups": []}
        p, _binary, calls = self._setup(helper, tmp_path, monkeypatch, uid=300, unit=unit)
        _code, out, _ = _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})
        assert out["detail"] == "is owned by othersys, not the daemon's user keauser" and calls == []

    def test_a_nonexistent_binary_has_no_detail(self, helper, tmp_path, monkeypatch):
        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        monkeypatch.setattr(helper, "_BIN_DIRS", (str(tmp_path / "empty"),))
        monkeypatch.setattr(helper, "_bin_dir_ok", lambda d: True)
        (tmp_path / "empty").mkdir()
        _code, out, _ = _run(
            helper, "test-config", {"service": "dhcp4", "path": str(tmp_path / "kea-dhcp4.conf"), "config": {}}
        )
        assert out == {"ok": False, "error": "missingbinary", "binary": "kea-dhcp4"}

    @pytest.mark.parametrize("umask", [0o077, 0o022, 0o000])
    def test_the_validation_copy_is_root_owned_0640_readable_not_writable_by_the_daemons_group(
        self, helper, tmp_path, monkeypatch, umask
    ):
        """v5.68.0-beta.13 (Q148) made the copy the daemon account's own 0600; Q150 (build 13) takes the ownership back: it is
        `root:<the daemon's effective gid>` 0640 - READABLE by the account that runs `-t` (through its group), not WRITABLE by it, so that
        account cannot change the config between its write and its validation. It is created 0600 and only becomes 0640 once complete."""
        p, _binary, calls = self._setup(helper, tmp_path, monkeypatch)
        old = os.umask(umask)
        try:
            _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})
        finally:
            os.umask(old)
        assert calls[0][1]["_seen"]["mode"] == 0o640, (
            "group-readable for the account that runs -t, writable by nobody but root"
        )
        assert self.chowns == [(0, self.KEA_GID)], "owned by ROOT, group = the daemon's effective gid (never its uid)"
        assert (calls[0][1]["user"], calls[0][1]["group"]) == (self.KEA_UID, self.KEA_GID)
        assert _leftover_temps(tmp_path) == []

    @pytest.mark.parametrize("umask", [0o077, 0o022])
    def test_the_validation_copy_is_root_0600_when_it_runs_as_root(self, helper, tmp_path, monkeypatch, umask):
        p, _binary, calls = self._setup(helper, tmp_path, monkeypatch, uid=0, mode=0o755, root_owned=True)
        old = os.umask(umask)
        try:
            _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})
        finally:
            os.umask(old)
        assert calls[0][1]["_seen"]["mode"] == 0o600
        assert self.chowns == [], "run as root: the file stays root's own (nobody needs to chown it)"
        assert "user" not in calls[0][1]
        assert _leftover_temps(tmp_path) == []

    def test_a_planted_file_or_symlink_at_the_old_fixed_name_is_never_used_or_followed(
        self, helper, tmp_path, monkeypatch
    ):
        p, _binary, calls = self._setup(helper, tmp_path, monkeypatch)
        stale = pathlib.Path(p + ".jen_tmp")
        stale.write_text("old credentials")
        os.chmod(stale, 0o666)
        victim = tmp_path / "victim"
        victim.write_text("keep")
        os.symlink(victim, tmp_path / ".kea-dhcp4.conf.jen_tmp")
        _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})
        assert calls[0][1]["_seen"]["mode"] == 0o640, "a new O_EXCL file, not the planted one"
        assert stale.read_text() == "old credentials" and victim.read_text() == "keep"

    def test_the_daemon_owned_binary_needs_its_owner_execute_bit(self, helper, tmp_path, monkeypatch):
        """Build 13 (Q150): `os.access(X_OK)` is ROOT's answer - true when ANY class may execute - so a `_kea`-owned file with o+x and no
        u+x passed and then failed to exec as `_kea`. Refused before exec, with the reason."""
        p, _binary, calls = self._setup(helper, tmp_path, monkeypatch, mode=0o605)
        _code, out, _ = _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})
        assert out == {
            "ok": False,
            "error": "missingbinary",
            "binary": "kea-dhcp4",
            "detail": "is owned by a system account that has no execute permission on it",
        }
        assert calls == [], "never exec'd"

    def test_a_root_owned_binary_run_as_root_needs_its_owner_execute_bit_too(self, helper, tmp_path, monkeypatch):
        p, binary, calls = self._setup(helper, tmp_path, monkeypatch, uid=0, mode=0o755, root_owned=True)
        os.chmod(
            binary, 0o655
        )  # r-x for group and other, nothing for the owner: root could exec it, by a bit it is not using
        monkeypatch.setattr(helper.os, "access", lambda path, mode: True)
        _code, out, _ = _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})
        assert out["error"] == "missingbinary" and "no owner execute permission" in out["detail"] and calls == []

    def test_the_clean_environment_has_a_home(self, helper):
        assert helper._CLEAN_ENV == {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "HOME": "/"}

    def test_only_a_system_account_counts(self, helper, monkeypatch, tmp_path):
        import types

        f = tmp_path / "bin"
        f.write_text("x")
        for uid, expect in ((105, True), (999, True), (1000, False), (0, False)):
            monkeypatch.setattr(
                os,
                "lstat",
                lambda path, uid=uid, *a, **k: types.SimpleNamespace(
                    st_mode=stat.S_IFREG | 0o750, st_uid=uid, st_gid=uid
                ),
            )
            assert helper._daemon_bin_ok(str(f), uid) is expect, uid

    @pytest.mark.parametrize(
        "mode,expect", [(0o750, True), (0o700, True), (0o605, False), (0o055, False), (0o640, False)]
    )
    def test_the_owner_execute_bit_is_required(self, helper, monkeypatch, tmp_path, mode, expect):
        import types

        f = tmp_path / "bin"
        f.write_text("x")
        monkeypatch.setattr(
            os,
            "lstat",
            lambda path, *a, **k: types.SimpleNamespace(st_mode=stat.S_IFREG | mode, st_uid=105, st_gid=106),
        )
        assert helper._daemon_bin_ok(str(f), 105) is expect, oct(mode)

    def test_unit_account_reads_the_units_user_and_ignores_root_and_unknown_accounts(self, helper, monkeypatch):
        import pwd
        import types

        monkeypatch.setattr(helper, "_resolve_unit", lambda service: "kea-dhcp4-server")
        kea = {"name": "_kea", "uid": 105, "gid": 106, "extra_groups": []}
        for answer, expect in (
            ("User=_kea\nGroup=\nSupplementaryGroups=\n", kea),
            ("User=root\nGroup=\nSupplementaryGroups=\n", None),
            ("User=\nGroup=\nSupplementaryGroups=\n", None),
            (
                "User=ghost\nGroup=\nSupplementaryGroups=\n",
                {"refused": "its unit runs as User=ghost, which is not an account on this host"},
            ),
        ):
            monkeypatch.setattr(
                helper,
                "_run_bin",
                lambda name, args, answer=answer, **kw: types.SimpleNamespace(stdout=answer, stderr="", returncode=0),
            )

            def getpwnam(n):
                if n == "_kea":
                    return types.SimpleNamespace(pw_name="_kea", pw_uid=105, pw_gid=106)
                raise KeyError(n)

            monkeypatch.setattr(pwd, "getpwnam", getpwnam)
            assert helper._unit_account("dhcp4") == expect, answer
        monkeypatch.setattr(helper, "_resolve_unit", lambda service: None)
        assert helper._unit_account("dhcp4") is None


@win
class TestTheUnitsOwnIdentityIsWhatValidationRunsAs:
    """v5.68.0-beta.13 (Q148). A unit with `Group=` or `SupplementaryGroups=` (TLS material readable through a group) starts fine under
    systemd and used to fail Jen's `-t`, which ran as the account's primary group with no supplementary groups. `_unit_account` reads
    `User`, `Group` and `SupplementaryGroups` in ONE `systemctl show`, the gid is the unit's `Group=` when set, `extra_groups` are the
    supplementary gids, and a group the host lacks is refused with the reason - never guessed. systemctl is a stub (the system suite's
    compose nodes have no systemd - stand-in named here, per CLAUDE.md - so the harness stands in for a scenario that cannot run there)."""

    GROUPS = {"keacerts": 301, "ssl-cert": 302, "kea": 106}
    MEMBERS = []  # the account's own /etc/group memberships; a test sets it on the instance

    def _systemd(self, helper, monkeypatch, show_output):
        import grp
        import pwd
        import types

        asked = []
        monkeypatch.setattr(helper, "_resolve_unit", lambda service: "kea-dhcp4-server")

        def run_bin(name, args, **kw):
            asked.append((name, list(args)))
            return types.SimpleNamespace(stdout=show_output, stderr="", returncode=0)

        monkeypatch.setattr(helper, "_run_bin", run_bin)
        kea = types.SimpleNamespace(pw_name="_kea", pw_uid=105, pw_gid=106)
        monkeypatch.setattr(pwd, "getpwnam", lambda n: kea if n == "_kea" else (_ for _ in ()).throw(KeyError(n)))
        monkeypatch.setattr(pwd, "getpwuid", lambda u: kea if u == 105 else (_ for _ in ()).throw(KeyError(u)))
        # the account's /etc/group memberships, as initgroups(3) reports them (the primary group first, like the real call)
        monkeypatch.setattr(os, "getgrouplist", lambda n, g: [g, *self.MEMBERS])

        def getgrnam(n):
            if n not in self.GROUPS:
                raise KeyError(n)
            return types.SimpleNamespace(gr_gid=self.GROUPS[n])

        monkeypatch.setattr(grp, "getgrnam", getgrnam)
        return asked

    def test_user_only_runs_as_the_account_with_its_primary_group_and_nothing_else(self, helper, monkeypatch):
        asked = self._systemd(helper, monkeypatch, "User=_kea\nGroup=\nSupplementaryGroups=\n")
        assert helper._unit_account("dhcp4") == {"name": "_kea", "uid": 105, "gid": 106, "extra_groups": []}
        assert asked == [
            ("systemctl", ["show", "-p", "User", "-p", "Group", "-p", "SupplementaryGroups", "kea-dhcp4-server"])
        ]

    def test_user_and_group_take_the_units_group_not_the_passwd_primary(self, helper, monkeypatch):
        self._systemd(helper, monkeypatch, "User=_kea\nGroup=keacerts\nSupplementaryGroups=\n")
        assert helper._unit_account("dhcp4") == {"name": "_kea", "uid": 105, "gid": 301, "extra_groups": []}
        self._systemd(helper, monkeypatch, "User=_kea\nGroup=4242\nSupplementaryGroups=\n")
        assert helper._unit_account("dhcp4")["gid"] == 4242, "a numeric Group= is a gid"

    def test_user_and_supplementary_groups_are_all_passed_as_extra_groups(self, helper, monkeypatch):
        self._systemd(helper, monkeypatch, "User=_kea\nGroup=\nSupplementaryGroups=keacerts ssl-cert 9001\n")
        assert helper._unit_account("dhcp4") == {
            "name": "_kea",
            "uid": 105,
            "gid": 106,
            "extra_groups": [301, 302, 9001],
        }

    def test_an_unknown_group_is_refused_with_the_reason_never_guessed(self, helper, monkeypatch):
        self._systemd(helper, monkeypatch, "User=_kea\nGroup=\nSupplementaryGroups=keacerts nosuchgroup\n")
        out = helper._unit_account("dhcp4")
        assert out == {"refused": "its unit names the group 'nosuchgroup', which does not exist on this host"}
        self._systemd(helper, monkeypatch, "User=_kea\nGroup=gone\nSupplementaryGroups=\n")
        assert "'gone'" in helper._unit_account("dhcp4")["refused"]

    def test_the_whole_identity_reaches_the_validator_and_an_unknown_group_never_runs_it(
        self, helper, tmp_path, monkeypatch
    ):
        import types

        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        d = _fake_kea_bin(helper, monkeypatch, tmp_path, "kea-dhcp4", exit_code=0)
        binary = os.path.join(d, "kea-dhcp4")
        monkeypatch.setattr(helper, "_bin_owner_ok", lambda path: False)
        monkeypatch.setattr(helper, "_daemon_bin_ok", lambda path, uid: True)
        monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: None)
        real_lstat = os.lstat
        monkeypatch.setattr(
            os,
            "lstat",
            lambda path, *a, **k: (
                types.SimpleNamespace(st_mode=stat.S_IFREG | 0o750, st_uid=105, st_gid=106)
                if str(path) == binary
                else real_lstat(path, *a, **k)
            ),
        )
        ran = []
        monkeypatch.setattr(
            helper.subprocess,
            "run",
            lambda cmd, **kw: ran.append((cmd, kw)) or types.SimpleNamespace(returncode=0, stdout="", stderr=""),
        )
        p = str(tmp_path / "kea-dhcp4.conf")
        self._systemd(helper, monkeypatch, "User=_kea\nGroup=keacerts\nSupplementaryGroups=ssl-cert 9001\n")
        _code, out, _ = _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})
        assert out == {"ok": True}
        ((cmd, kw),) = ran
        assert (kw["user"], kw["group"], kw["extra_groups"]) == (105, 301, [302, 9001])
        ran.clear()
        self._systemd(helper, monkeypatch, "User=_kea\nGroup=\nSupplementaryGroups=nosuchgroup\n")
        _code, out, _ = _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})
        assert out["error"] == "missingbinary" and "nosuchgroup" in out["detail"] and ran == []

    # ── build 12 (v5.68.0-beta.14, Q149): the unit's identity first, the binary second ──

    def test_a_numeric_user_is_an_account_too(self, helper, monkeypatch):
        self._systemd(helper, monkeypatch, "User=105\nGroup=\nSupplementaryGroups=\n")
        assert helper._unit_account("dhcp4") == {"name": "_kea", "uid": 105, "gid": 106, "extra_groups": []}
        self._systemd(helper, monkeypatch, "User=0\nGroup=\nSupplementaryGroups=\n")
        assert helper._unit_account("dhcp4") is None, "a numeric 0 is root: the unit names no unprivileged account"

    def test_an_unresolvable_user_is_a_refusal_with_the_reason_never_none(self, helper, monkeypatch):
        for who in ("ghost", "4242"):
            self._systemd(helper, monkeypatch, f"User={who}\nGroup=\nSupplementaryGroups=\n")
            assert helper._unit_account("dhcp4") == {
                "refused": f"its unit runs as User={who}, which is not an account on this host"
            }, who

    def test_the_accounts_own_group_memberships_reach_the_validator(self, helper, monkeypatch):
        self.MEMBERS = [302, 9001]  # an ordinary /etc/group line: `ssl-cert:x:302:_kea`
        self._systemd(helper, monkeypatch, "User=_kea\nGroup=\nSupplementaryGroups=\n")
        assert helper._unit_account("dhcp4") == {"name": "_kea", "uid": 105, "gid": 106, "extra_groups": [302, 9001]}

    def test_memberships_and_the_units_supplementary_groups_are_both_passed_without_duplicates(
        self, helper, monkeypatch
    ):
        self.MEMBERS = [302]
        self._systemd(helper, monkeypatch, "User=_kea\nGroup=\nSupplementaryGroups=keacerts ssl-cert\n")
        assert helper._unit_account("dhcp4")["extra_groups"] == [302, 301], "302 once, memberships first"

    def test_a_group_of_the_unit_keeps_the_memberships_and_never_repeats_the_primary(self, helper, monkeypatch):
        self.MEMBERS = [106, 302]  # the passwd primary group is an ordinary membership once Group= replaces it
        self._systemd(helper, monkeypatch, "User=_kea\nGroup=keacerts\nSupplementaryGroups=\n")
        assert helper._unit_account("dhcp4") == {"name": "_kea", "uid": 105, "gid": 301, "extra_groups": [106, 302]}
        self.MEMBERS = [301]
        self._systemd(helper, monkeypatch, "User=_kea\nGroup=keacerts\nSupplementaryGroups=\n")
        assert helper._unit_account("dhcp4")["extra_groups"] == [], "the gid the call sets as primary is not repeated"

    def _kea_on_disk(self, helper, monkeypatch, tmp_path, binary_uid, binary_mode):
        """A kea-dhcp4 stub the test pretends is owned by `binary_uid`; subprocess.run is recorded, never executed."""
        import types

        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        d = _fake_kea_bin(helper, monkeypatch, tmp_path, "kea-dhcp4", exit_code=0)
        binary = os.path.join(d, "kea-dhcp4")
        os.chmod(binary, binary_mode)
        root_owned = binary_uid == 0
        monkeypatch.setattr(helper, "_bin_owner_ok", lambda path: root_owned)
        monkeypatch.setattr(helper, "_daemon_bin_ok", lambda path, uid: uid == binary_uid)
        monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: None)
        ran = []
        monkeypatch.setattr(
            helper.subprocess,
            "run",
            lambda cmd, **kw: ran.append((cmd, kw)) or types.SimpleNamespace(returncode=0, stdout="", stderr=""),
        )
        return str(tmp_path / "kea-dhcp4.conf"), ran

    def test_a_root_owned_binary_under_user_kea_is_run_as_kea_not_as_root(self, helper, tmp_path, monkeypatch):
        """The Q149 finding. Build 11 consulted the unit only after the root:root check had succeeded, so this shape - a root-owned,
        0755 kea-dhcp4 (a hand install, or a package that does not hand the binary to the service account) under a unit that says
        `User=_kea` - was validated as ROOT. The daemon runs as `_kea`; so does `-t`."""
        self.MEMBERS = [302]
        p, ran = self._kea_on_disk(helper, monkeypatch, tmp_path, binary_uid=0, binary_mode=0o755)
        self._systemd(helper, monkeypatch, "User=_kea\nGroup=keacerts\nSupplementaryGroups=ssl-cert\n")
        _code, out, _ = _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})
        assert out == {"ok": True}
        ((_cmd, kw),) = ran
        assert (kw["user"], kw["group"], kw["extra_groups"]) == (105, 301, [302]), "the unit's account, never root"

    def test_a_root_owned_binary_with_no_user_in_the_unit_is_still_run_as_root(self, helper, tmp_path, monkeypatch):
        p, ran = self._kea_on_disk(helper, monkeypatch, tmp_path, binary_uid=0, binary_mode=0o755)
        self._systemd(helper, monkeypatch, "User=\nGroup=\nSupplementaryGroups=\n")
        _code, out, _ = _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})
        assert out == {"ok": True} and "user" not in ran[0][1], "no User=: the daemon is root's, so is -t"

    def test_a_root_owned_binary_the_units_account_cannot_execute_is_refused_not_run_as_root(
        self, helper, tmp_path, monkeypatch
    ):
        p, ran = self._kea_on_disk(helper, monkeypatch, tmp_path, binary_uid=0, binary_mode=0o700)
        self._systemd(helper, monkeypatch, "User=_kea\nGroup=\nSupplementaryGroups=\n")
        _code, out, _ = _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})
        assert out["error"] == "missingbinary" and "does not let the daemon's user _kea execute it" in out["detail"]
        assert ran == []

    def test_an_unknown_user_refuses_whatever_owns_the_binary_and_never_runs_as_root(
        self, helper, tmp_path, monkeypatch
    ):
        for owner in (0, 105):
            p, ran = self._kea_on_disk(helper, monkeypatch, tmp_path, binary_uid=owner, binary_mode=0o755)
            self._systemd(helper, monkeypatch, "User=ghost\nGroup=\nSupplementaryGroups=\n")
            _code, out, _ = _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})
            assert out == {
                "ok": False,
                "error": "missingbinary",
                "binary": "kea-dhcp4",
                "detail": "its unit runs as User=ghost, which is not an account on this host",
            }, owner
            assert ran == [], "not run as root, not run as anyone"

    def test_a_binary_owned_by_the_units_account_still_runs_as_it(self, helper, tmp_path, monkeypatch):
        p, ran = self._kea_on_disk(helper, monkeypatch, tmp_path, binary_uid=105, binary_mode=0o750)
        self._systemd(helper, monkeypatch, "User=_kea\nGroup=\nSupplementaryGroups=\n")
        _code, out, _ = _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})
        assert out == {"ok": True} and ran[0][1]["user"] == 105


@win
class TestApplyConfig:
    def _setup(self, helper, tmp_path, monkeypatch, existing=None):
        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        p = tmp_path / "kea-dhcp4.conf"
        if existing is not None:
            p.write_text(json.dumps(existing))
        _fake_kea_bin(helper, monkeypatch, tmp_path, "kea-dhcp4", exit_code=0)
        return str(p)

    def test_writes_new_file_0644(self, helper, tmp_path, monkeypatch):
        p = self._setup(helper, tmp_path, monkeypatch)
        code, out, _ = _run(
            helper, "apply-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {"subnet4": []}}}
        )
        assert out["ok"] is True and out["backup"] is None
        assert json.loads(pathlib.Path(p).read_text()) == {"Dhcp4": {"subnet4": []}}
        # build 14 (Q151): a brand-new config carries lease-database.password and is NEVER 0644; with no unit account (the daemon runs as root) it is root 0600
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o600

    def test_backup_written_and_mode_preserved(self, helper, tmp_path, monkeypatch):
        p = self._setup(helper, tmp_path, monkeypatch, existing={"old": True})
        os.chmod(p, 0o640)
        code, out, _ = _run(helper, "apply-config", {"service": "dhcp4", "path": p, "config": {"new": True}})
        assert out["ok"] is True and out["backup"] == p + ".jen_backup"
        assert json.loads(pathlib.Path(p + ".jen_backup").read_text()) == {"old": True}
        assert json.loads(pathlib.Path(p).read_text()) == {"new": True}
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o640

    def test_exists_and_no_overwrite_refuses(self, helper, tmp_path, monkeypatch):
        p = self._setup(helper, tmp_path, monkeypatch, existing={"old": True})
        code, out, _ = _run(
            helper,
            "apply-config",
            {"service": "dhcp4", "path": p, "config": {"new": True}, "allow_overwrite": False},
        )
        assert out == {"ok": False, "error": "exists"}
        assert json.loads(pathlib.Path(p).read_text()) == {"old": True}

    def test_chown_calls_made_for_new_file(self, helper, tmp_path, monkeypatch):
        p = self._setup(helper, tmp_path, monkeypatch)
        chowns = []
        monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: chowns.append((uid, gid)))
        monkeypatch.setattr(helper, "_unit_account", lambda service: None)
        _run(helper, "apply-config", {"service": "dhcp4", "path": p, "config": {}})
        assert chowns == [(0, 0)], (
            "root:root, applied to the DESCRIPTOR (build 13), not to a path another process could swap"
        )
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o600

    # ── v2: optimistic concurrency ─────────────────────────────────────────

    def test_apply_returns_the_sha_of_the_bytes_written(self, helper, tmp_path, monkeypatch):
        import hashlib

        p = self._setup(helper, tmp_path, monkeypatch)
        _code, out, _ = _run(helper, "apply-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})
        assert out["ok"] is True
        assert out["sha256"] == hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()

    def test_matching_expect_sha256_applies(self, helper, tmp_path, monkeypatch):
        import hashlib

        p = self._setup(helper, tmp_path, monkeypatch, existing={"Dhcp4": {"a": 1}})
        cur = hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
        _code, out, _ = _run(
            helper,
            "apply-config",
            {"service": "dhcp4", "path": p, "config": {"Dhcp4": {"a": 2}}, "expect_sha256": cur},
        )
        assert out["ok"] is True
        assert json.loads(pathlib.Path(p).read_text()) == {"Dhcp4": {"a": 2}}
        assert out["sha256"] != cur

    def test_stale_expect_sha256_is_a_conflict_and_nothing_is_touched(self, helper, tmp_path, monkeypatch):
        import hashlib

        marker = tmp_path / "kea_ran"
        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        p = tmp_path / "kea-dhcp4.conf"
        p.write_text(json.dumps({"Dhcp4": {"a": 1}}))
        original = p.read_bytes()
        _fake_kea_bin(helper, monkeypatch, tmp_path, "kea-dhcp4", exit_code=0, marker=marker)
        _code, out, _ = _run(
            helper,
            "apply-config",
            {"service": "dhcp4", "path": str(p), "config": {"Dhcp4": {"a": 9}}, "expect_sha256": "deadbeef" * 8},
        )
        assert out["ok"] is False and out["error"] == "conflict"
        assert out["sha256"] == hashlib.sha256(original).hexdigest()
        assert p.read_bytes() == original  # file untouched
        assert _leftover_temps(tmp_path) == []
        assert not marker.exists()  # kea-dhcpX -t was never invoked

    def test_expect_empty_string_on_missing_file_applies(self, helper, tmp_path, monkeypatch):
        p = self._setup(helper, tmp_path, monkeypatch)  # file does not exist
        _code, out, _ = _run(
            helper, "apply-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}, "expect_sha256": ""}
        )
        assert out["ok"] is True

    def test_expect_empty_string_but_file_exists_is_conflict(self, helper, tmp_path, monkeypatch):
        p = self._setup(helper, tmp_path, monkeypatch, existing={"Dhcp4": {}})
        _code, out, _ = _run(
            helper,
            "apply-config",
            {"service": "dhcp4", "path": p, "config": {"Dhcp4": {"new": 1}}, "expect_sha256": ""},
        )
        assert out["ok"] is False and out["error"] == "conflict"

    def test_a_lock_file_is_created_for_every_apply_whether_or_not_expect_is_given(self, helper, tmp_path, monkeypatch):
        p = self._setup(helper, tmp_path, monkeypatch)
        _run(
            helper, "apply-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}}
        )  # no expect_sha256 at all
        assert pathlib.Path(p + ".jen_lock").exists()

    def test_a_lock_file_is_created_when_expect_is_given(self, helper, tmp_path, monkeypatch):
        p = self._setup(helper, tmp_path, monkeypatch, existing={"Dhcp4": {}})
        _run(
            helper, "apply-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {"x": 1}}, "expect_sha256": ""}
        )
        # expect "" conflicts (file exists), but the lock is taken first
        assert pathlib.Path(p + ".jen_lock").exists()


class TestServiceBuild27:
    """Build 27 (Q286, JN, KD) - the `service` op's `try-restart`, its bound and `outside_unit`."""

    def _systemctl(self, helper, monkeypatch, state="active", main_pid=4242, slow=False):
        calls = []

        class Proc:
            def __init__(self, out="", rc=0):
                self.returncode, self.stdout, self.stderr = rc, out, ""

        def fake_run(argv, **kw):
            calls.append((argv, kw.get("timeout")))
            if argv[1] == "show":
                return Proc("loaded" if "LoadState" in argv else str(main_pid))
            if argv[1] == "is-active":
                return Proc(state)
            if slow:
                raise helper.subprocess.TimeoutExpired(argv, kw.get("timeout"))
            return Proc()

        monkeypatch.setattr(helper, "_find_bin", lambda name: name)
        monkeypatch.setattr(helper.subprocess, "run", fake_run)
        return calls

    def test_jn__try_restart_is_systemds_try_restart(self, helper, monkeypatch):
        calls = self._systemctl(helper, monkeypatch)
        _code, out, _ = _run(helper, "service", {"service": "dhcp4", "action": "try-restart"})
        assert out["ok"] is True and out["state"] == "active" and "outside_unit" not in out
        verbs = [argv[1] for argv, _t in calls if argv[1] not in ("show", "is-active")]
        assert verbs == ["try-restart"]

    @pytest.mark.parametrize("action", ["restart", "try-restart", "enable", "disable"])
    def test_kd__a_stop_and_start_waits_the_restarts_bound(self, helper, monkeypatch, action):
        calls = self._systemctl(helper, monkeypatch)
        _run(helper, "service", {"service": "dhcp4", "action": action})
        (bound,) = [t for argv, t in calls if argv[1] == action]
        assert bound == helper._RESTART_TIMEOUT_S > 15

    def test_kd__a_restart_that_outlives_the_bound_says_so(self, helper, monkeypatch):
        self._systemctl(helper, monkeypatch, slow=True)
        _code, out, _ = _run(helper, "service", {"service": "dhcp4", "action": "restart"})
        assert out["ok"] is False and "did not finish" in out["detail"]

    @pytest.mark.parametrize(
        ("state", "main_pid", "pids", "outside"),
        [
            ("inactive", 0, [812], True),
            ("failed", 0, [812], True),
            ("inactive", 0, [], False),
            ("active", 812, [812], False),
        ],
    )
    def test_kd__status_says_outside_unit_only_for_a_process_beside_a_stopped_unit(
        self, helper, monkeypatch, state, main_pid, pids, outside
    ):
        self._systemctl(helper, monkeypatch, state=state, main_pid=main_pid)
        monkeypatch.setattr(helper, "_daemon_pids", lambda service: list(pids))
        monkeypatch.setattr(helper, "_pidfile_process", lambda service: False)
        _code, out, _ = _run(helper, "service", {"service": "dhcp4", "action": "status"})
        assert out["state"] == state and out.get("outside_unit", False) is outside


class TestService:
    """v5.66.0-beta.2 (Q104) — op_service resolves "systemctl" through _find_bin now, not a
    bare name; every test here stubs _find_bin to return the name UNCHANGED (pretending
    resolution is a no-op) so the exact-argv assertions below — written against the
    pre-Q104 bare-name shape — still hold, while subprocess.run itself stays mocked."""

    def test_tries_both_unit_names_and_enable_gets_now(self, helper, monkeypatch):
        calls = []

        class Proc:
            def __init__(self, rc=0, out="", err=""):
                self.returncode, self.stdout, self.stderr = rc, out, err

        def fake_run(argv, **kw):
            calls.append(argv)
            if argv[:3] == ["systemctl", "show", "-p"]:
                unit = argv[-1]
                return Proc(out="loaded" if unit == "isc-kea-dhcp6-server" else "not-found")
            if argv[:2] == ["systemctl", "is-active"]:
                return Proc(out="active")
            return Proc(rc=0)

        monkeypatch.setattr(helper, "_find_bin", lambda name: name)
        monkeypatch.setattr(helper.subprocess, "run", fake_run)
        code, out, _ = _run(helper, "service", {"service": "dhcp6", "action": "enable"})
        assert out == {"ok": True, "unit": "isc-kea-dhcp6-server", "state": "active"}
        action_call = [c for c in calls if c[:2] == ["systemctl", "enable"]][0]
        assert action_call == ["systemctl", "enable", "--now", "isc-kea-dhcp6-server"]

    def test_no_unit(self, helper, monkeypatch):
        class Proc:
            returncode, stdout, stderr = 0, "not-found", ""

        monkeypatch.setattr(helper, "_find_bin", lambda name: name)
        monkeypatch.setattr(helper.subprocess, "run", lambda *a, **k: Proc())
        code, out, _ = _run(helper, "service", {"service": "dhcp4", "action": "restart"})
        assert out == {"ok": False, "error": "no-unit"}

    def test_d2_tries_the_dhcp_ddns_unit_names(self, helper, monkeypatch):
        """v5.23.0 (Q19) — d2's unit family is "dhcp-ddns", not "d2"."""
        calls = []

        class Proc:
            def __init__(self, rc=0, out="", err=""):
                self.returncode, self.stdout, self.stderr = rc, out, err

        def fake_run(argv, **kw):
            calls.append(argv)
            if argv[:3] == ["systemctl", "show", "-p"]:
                unit = argv[-1]
                return Proc(out="loaded" if unit == "kea-dhcp-ddns-server" else "not-found")
            if argv[:2] == ["systemctl", "is-active"]:
                return Proc(out="active")
            return Proc(rc=0)

        monkeypatch.setattr(helper, "_find_bin", lambda name: name)
        monkeypatch.setattr(helper.subprocess, "run", fake_run)
        code, out, _ = _run(helper, "service", {"service": "d2", "action": "restart"})
        assert out == {"ok": True, "unit": "kea-dhcp-ddns-server", "state": "active"}
        show_calls = [c[-1] for c in calls if c[:3] == ["systemctl", "show", "-p"]]
        assert show_calls == ["kea-dhcp-ddns-server"]  # found on the first try

    def test_bad_action(self, helper):
        code, out, _ = _run(helper, "service", {"service": "dhcp4", "action": "obliterate"})
        assert out == {"ok": False, "error": "not-allowed"}


class TestTailLog:
    def test_clamps_and_reads(self, helper, tmp_path, monkeypatch):
        monkeypatch.setattr(helper, "_allowed_log_path", lambda p: p == str(tmp_path / "k.log"))
        f = tmp_path / "k.log"
        f.write_text("\n".join(f"line {i}" for i in range(500)) + "\n")
        code, out, _ = _run(helper, "tail-log", {"path": str(f), "lines": 999999})
        assert out["ok"] is True and len(out["lines"]) == 500 and out["lines"][-1] == "line 499"
        code, out, _ = _run(helper, "tail-log", {"path": str(f), "lines": 3})
        assert out["lines"] == ["line 497", "line 498", "line 499"]

    def test_missing(self, helper, tmp_path, monkeypatch):
        monkeypatch.setattr(helper, "_allowed_log_path", lambda p: True)
        code, out, _ = _run(helper, "tail-log", {"path": str(tmp_path / "nope.log")})
        assert out == {"ok": False, "error": "missing"}

    def test_rejects_bad_path(self, helper):
        code, out, _ = _run(helper, "tail-log", {"path": "/etc/passwd"})
        assert out == {"ok": False, "error": "not-allowed"}


class TestInstallPackage:
    """v5.66.0-beta.2 (Q104) — op_install_package resolves "apt-get" through _find_bin; both tests stub it to return the name unchanged so the
    exact-argv assertions hold. (Q291, build 28) The op asks dpkg first, asks apt for a dry run before the install, and the install carries
    `--no-remove`; every case of it is tests/test_q291_u_install_package.py. These two keep the argument lists and the oldest reader's two keys."""

    DRY = (
        "The following NEW packages will be installed:\n  kea-dhcp6-server\n0 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.\n"
        "Inst kea-dhcp6-server (2.4.1-3ubuntu0.2 Ubuntu:24.04/noble-updates [amd64])\nConf kea-dhcp6-server (2.4.1-3ubuntu0.2 Ubuntu:24.04/noble-updates [amd64])\n"
    )

    def test_argv_and_output_tail(self, helper, monkeypatch, tmp_path):
        calls = []
        installed = []

        def fake_run(argv, **kw):
            calls.append(argv)

            class Proc:
                returncode, stdout, stderr = 0, "", ""

            if argv[0] == "dpkg-query":
                Proc.returncode = 0 if installed else 1
                Proc.stdout = "kea-common\tinstall ok installed\t2.4.1-3ubuntu0.2\n" + "".join(installed)
            elif "-s" in argv:
                Proc.stdout = self.DRY
            elif argv[1] == "install":
                installed.append("kea-dhcp6-server\tinstall ok installed\t2.4.1-3ubuntu0.2\n")
                (tmp_path / "kea-dhcp6").write_text("")
            return Proc()

        monkeypatch.setattr(helper, "_find_bin", lambda name: name)
        monkeypatch.setattr(helper.subprocess, "run", fake_run)
        monkeypatch.setattr(helper, "_PACKAGE_BIN_DIRS", (str(tmp_path),))
        monkeypatch.setattr(helper, "_resolve_unit", lambda service: None)
        monkeypatch.setattr(helper, "_daemon_pids", lambda service: [])
        code, out, _ = _run(helper, "install-package", {"service": "dhcp6"})
        assert out["ok"] is True and out["result"] == "installed" and out["output"] == out["detail"]
        readable = ["-o", "quiet=0", "-o", "APT::Output-Version=0"]
        keep = ["-o", "APT::Get::AutomaticRemove=false"]
        apt = [c for c in calls if c[0] == "apt-get"]
        assert apt[0] == ["apt-get", "update", "-qq"]
        assert apt[1] == ["apt-get", "-s", "install", "-y", *readable, *keep, "kea-dhcp6-server=2.4.1-3ubuntu0.2"]
        assert apt[2] == [
            "apt-get",
            "install",
            "-y",
            "--no-remove",
            *keep,
            "-o",
            "Dpkg::Options::=--refuse-confnew",
            "-o",
            "Dpkg::Options::=--force-confold",
            "kea-dhcp6-server=2.4.1-3ubuntu0.2",
        ]
        assert len(apt) == 3

    def test_failure_reported(self, helper, monkeypatch):
        def fake_run(argv, **kw):
            class Proc:
                returncode, stdout, stderr = 100, "", "E: Unable to locate package\n"

            if argv[0] == "dpkg-query":
                Proc.returncode, Proc.stderr = 1, ""
            elif argv[1] == "update":
                Proc.returncode, Proc.stderr = 0, ""
            return Proc()

        monkeypatch.setattr(helper, "_find_bin", lambda name: name)
        monkeypatch.setattr(helper.subprocess, "run", fake_run)
        code, out, _ = _run(helper, "install-package", {"service": "dhcp4"})
        assert out["ok"] is False and "Unable to locate" in out["output"] and out["result"] == "unreadable"


# ── v4 (v5.29.0, Q29): install-tls ──────────────────────────────────────────

_CERT_PEM = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIU\nZm9v\n-----END CERTIFICATE-----\n"
_KEY_PEM = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49\n-----END PRIVATE KEY-----\n"


def _tls_files(**over):
    files = {"ca.crt": _CERT_PEM, "server.crt": _CERT_PEM, "server.key": _KEY_PEM}
    files.update(over)
    return files


@win  # build 18 (Q170): install-tls works by directory descriptor (`openat`, `mkdirat`), which the Windows dev box does not have; CI runs it
class TestInstallTls:
    """The op's whole path wall is "these three basenames under
    /etc/kea/tls/<service>/": the payload never carries a path, and the
    content guard is markers + size only (the helper can't parse PEM)."""

    @pytest.fixture
    def tls_root(self, helper, tmp_path, monkeypatch):
        root = tmp_path / "tls"
        monkeypatch.setattr(helper, "_TLS_ROOT", str(root))
        monkeypatch.setattr(helper, "_unit_account", lambda service: None)
        return root

    def test_is_registered_and_is_not_an_update_op(self, helper):
        assert "install-tls" in helper._OPS
        assert "update" not in "install-tls"

    def test_writes_exactly_the_three_files_under_the_service_dir(self, helper, tls_root):
        code, out, _ = _run(helper, "install-tls", {"service": "dhcp4", "files": _tls_files()})
        assert code == 0 and out["ok"] is True, out
        d = tls_root / "dhcp4"
        assert sorted(os.listdir(d)) == ["ca.crt", "server.crt", "server.key"]
        assert (d / "server.key").read_text() == _KEY_PEM
        assert (d / "ca.crt").read_text() == _CERT_PEM
        assert out["paths"] == {name: str(d / name) for name in ("ca.crt", "server.crt", "server.key")}
        assert out["owner"] == "root:root"
        assert not any(n.endswith(".jen_tmp") for n in os.listdir(d))

    def test_each_service_gets_its_own_directory(self, helper, tls_root):
        for svc in ("dhcp4", "dhcp6", "d2"):
            _code, out, _ = _run(helper, "install-tls", {"service": svc, "files": _tls_files()})
            assert out["ok"] is True
        assert sorted(n for n in os.listdir(tls_root) if not n.endswith(".jen_lock")) == ["d2", "dhcp4", "dhcp6"]

    @win
    def test_modes_key_0640_certs_0644_dir_0755(self, helper, tls_root):
        _run(helper, "install-tls", {"service": "dhcp4", "files": _tls_files()})
        d = tls_root / "dhcp4"
        assert stat.S_IMODE(os.stat(d).st_mode) == 0o755
        assert stat.S_IMODE(os.stat(d / "server.key").st_mode) == 0o640
        assert stat.S_IMODE(os.stat(d / "server.crt").st_mode) == 0o644
        assert stat.S_IMODE(os.stat(d / "ca.crt").st_mode) == 0o644

    def test_overwrite_replaces_atomically(self, helper, tls_root):
        _run(helper, "install-tls", {"service": "dhcp4", "files": _tls_files()})
        new_key = _KEY_PEM.replace("MIGHAgEAMBMGByqGSM49", "QUJDREVGR0hJSktMTU5P")
        _code, out, _ = _run(
            helper, "install-tls", {"service": "dhcp4", "files": _tls_files(**{"server.key": new_key})}
        )
        assert out["ok"] is True
        assert (tls_root / "dhcp4" / "server.key").read_text() == new_key

    @pytest.mark.parametrize("service", ["dhcp9", "", None, "ca"])
    def test_bad_service_is_not_allowed(self, helper, tls_root, service):
        _code, out, _ = _run(helper, "install-tls", {"service": service, "files": _tls_files()})
        assert out == {"ok": False, "error": "not-allowed"}
        assert not tls_root.exists()

    @pytest.mark.parametrize(
        "files",
        [
            {},
            {"ca.crt": _CERT_PEM},  # missing two
            {"ca.crt": _CERT_PEM, "server.crt": _CERT_PEM, "server.key": _KEY_PEM, "extra.crt": _CERT_PEM},
            {"../ca.crt": _CERT_PEM, "server.crt": _CERT_PEM, "server.key": _KEY_PEM},
            {"/etc/passwd": _CERT_PEM, "server.crt": _CERT_PEM, "server.key": _KEY_PEM},
            "not a dict",
        ],
    )
    def test_file_set_must_be_exactly_the_three_names(self, helper, tls_root, files):
        _code, out, _ = _run(helper, "install-tls", {"service": "dhcp4", "files": files})
        assert out == {"ok": False, "error": "not-allowed"}
        assert not tls_root.exists()

    def test_a_path_in_the_payload_is_ignored_entirely(self, helper, tls_root, tmp_path):
        """No `path`/`dir` key is read — the destination is fixed."""
        elsewhere = tmp_path / "elsewhere"
        _code, out, _ = _run(
            helper,
            "install-tls",
            {"service": "dhcp4", "files": _tls_files(), "path": str(elsewhere), "dir": str(elsewhere)},
        )
        assert out["ok"] is True
        assert not elsewhere.exists()
        assert (tls_root / "dhcp4" / "ca.crt").exists()

    @pytest.mark.parametrize(
        "name,body",
        [
            pytest.param("server.key", _CERT_PEM, id="cert-where-key-goes"),
            pytest.param("ca.crt", _KEY_PEM, id="key-where-cert-goes"),
            pytest.param("server.crt", "not pem at all", id="not-pem"),
            pytest.param("server.crt", "", id="empty"),
            pytest.param("server.crt", 12345, id="not-a-string"),
            pytest.param("server.key", _KEY_PEM + _CERT_PEM, id="key-plus-cert"),
            pytest.param(
                "ca.crt",
                "-----BEGIN CERTIFICATE-----\n" + ("A" * (64 * 1024)) + "\n-----END CERTIFICATE-----\n",
                id="oversize",
            ),
            pytest.param(
                "server.crt", "-----BEGIN CERTIFICATE-----\n#!/bin/sh\n-----END CERTIFICATE-----\n", id="script"
            ),
        ],
    )
    def test_bad_pem_is_refused_and_nothing_written(self, helper, tls_root, name, body):
        _code, out, _ = _run(helper, "install-tls", {"service": "dhcp4", "files": _tls_files(**{name: body})})
        assert out == {"ok": False, "error": "bad-pem", "file": name}
        assert not tls_root.exists()

    def test_a_chain_of_certificates_is_accepted_for_ca_crt(self, helper, tls_root):
        _code, out, _ = _run(
            helper, "install-tls", {"service": "dhcp4", "files": _tls_files(**{"ca.crt": _CERT_PEM * 2})}
        )
        assert out["ok"] is True

    @win
    def test_refuses_a_symlinked_target(self, helper, tls_root, tmp_path):
        d = tls_root / "dhcp4"
        d.mkdir(parents=True)
        victim = tmp_path / "victim"
        victim.write_text("keep me")
        os.symlink(victim, d / "server.key")
        _code, out, _ = _run(helper, "install-tls", {"service": "dhcp4", "files": _tls_files()})
        assert out["ok"] is False and out["error"] == "symlink"
        assert victim.read_text() == "keep me"

    @win
    def test_refuses_a_symlinked_service_dir(self, helper, tls_root, tmp_path):
        tls_root.mkdir()
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        os.symlink(elsewhere, tls_root / "dhcp4", target_is_directory=True)
        _code, out, _ = _run(helper, "install-tls", {"service": "dhcp4", "files": _tls_files()})
        assert out["ok"] is False and out["error"] == "symlink"
        assert os.listdir(elsewhere) == []

    # build 14 (Q151): ONE identity resolver. `_daemon_group` is gone; the key's group is `_unit_account`'s effective gid, the same identity validation runs as.
    def test_the_second_resolver_is_gone(self, helper):
        assert not hasattr(helper, "_daemon_group") and not hasattr(helper, "_chown")

    @win
    @pytest.mark.parametrize(
        "account,expected_gid,expected_owner",
        [
            ({"name": "_kea", "uid": 105, "gid": 106, "extra_groups": []}, 106, "root:_kea"),
            (
                {"name": "kea", "uid": 100, "gid": 300, "extra_groups": [4242]},
                300,
                "root:kea-config",
            ),  # User=kea Group=kea-config
            (
                {"name": "9001", "uid": 9001, "gid": 9002, "extra_groups": []},
                9002,
                "root:9002",
            ),  # a numeric User= and Group=
            (None, 0, "root:root"),  # the daemon runs as root
        ],
        ids=["User=_kea", "User=kea Group=kea-config", "numeric User/Group", "root daemon"],
    )
    def test_server_key_takes_its_group_from_the_one_resolver(
        self, helper, tls_root, monkeypatch, account, expected_gid, expected_owner
    ):
        import grp

        monkeypatch.setattr(helper, "_unit_account", lambda service: account)
        monkeypatch.setattr(
            grp,
            "getgrgid",
            lambda gid: (
                type("G", (), {"gr_name": {106: "_kea", 300: "kea-config"}[gid]})()
                if gid in (106, 300)
                else (_ for _ in ()).throw(KeyError(gid))
            ),
        )
        chowns = []
        monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: chowns.append((uid, gid)))
        _code, out, _ = _run(helper, "install-tls", {"service": "dhcp4", "files": _tls_files()})
        assert out["ok"] is True and out["owner"] == expected_owner
        assert chowns[:2] == [(0, 0), (0, 0)], "the two directory descriptors (tls, tls/<service>) are root:root"
        assert chowns[2:] == [(0, expected_gid)] * 3, "every member is root:<that group>"

    @win
    def test_a_unit_account_that_cannot_be_resolved_refuses_the_install(self, helper, tls_root, monkeypatch):
        monkeypatch.setattr(
            helper,
            "_unit_account",
            lambda service: {"refused": "its unit runs as User=ghost, which is not an account on this host"},
        )
        _code, out, _ = _run(helper, "install-tls", {"service": "dhcp4", "files": _tls_files()})
        assert out["ok"] is False and out["error"] == "unit-account" and "ghost" in out["detail"]
        assert not (tls_root / "dhcp4").exists()


def _load_jen_update_root():
    """The same importlib-against-file-path pattern test_jen_update_root.py uses — needed here
    only for the RELEASE_SIGNERS twin check below."""
    spec = importlib.util.spec_from_file_location("jen_update_root_twin_check", _UPDATE_ROOT_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _candidate_bytes(version, build=None):
    """The real helper source with HELPER_VERSION and HELPER_BUILD (Q104) rewritten — a
    realistic candidate, not a fabricated stub, so a signature over it exercises the exact
    bytes ssh-keygen -Y verify sees, and so a preflight/postflight probe of it genuinely
    runs the real code. `build` defaults to `version` when not given."""
    if build is None:
        build = version
    src = _SCRIPT_PATH.read_text(encoding="utf-8")
    src = re.sub(r"^HELPER_VERSION = \d+$", f"HELPER_VERSION = {version}", src, count=1, flags=re.M)
    src = re.sub(r"^HELPER_BUILD = \d+$", f"HELPER_BUILD = {build}", src, count=1, flags=re.M)
    return src.encode()


def _allow_real_ssh_keygen(helper, monkeypatch):
    """op_update resolves ssh-keygen through _find_bin (a root-owned _BIN_DIRS allowlist),
    never $PATH — patched here to answer with the REAL system ssh-keygen (found via $PATH,
    the same way the signing_key fixture itself needs it) for that one name, so these tests
    can drive a genuine signature check without being root. A plain _BIN_DIRS-prepend isn't
    enough on Windows: shutil.which() resolves PATHEXT (ssh-keygen.EXE), but _find_bin joins
    the bare name, so the two would disagree on the exact path."""
    real = shutil.which("ssh-keygen")
    if real is None:
        pytest.skip("ssh-keygen not available")
    orig_find_bin = helper._find_bin
    monkeypatch.setattr(helper, "_find_bin", lambda name: real if name == "ssh-keygen" else orig_find_bin(name))


def _sign(key_path, namespace, data, tmp_path, name="candidate"):
    """`ssh-keygen -Y sign` signs a FILE (producing `<file>.sig` beside it), unlike `-Y verify`
    which reads the message on stdin — mirrors release.yml's own `ssh-keygen -Y sign -f ... -n
    ... SHA256SUMS` usage exactly, just against a throwaway key and a throwaway file."""
    cand = tmp_path / name
    cand.write_bytes(data)
    subprocess.run(
        ["ssh-keygen", "-Y", "sign", "-f", str(key_path), "-n", namespace, str(cand)],
        check=True,
        capture_output=True,
    )
    return (tmp_path / f"{name}.sig").read_bytes()


@pytest.fixture(scope="module")
def signing_key(tmp_path_factory):
    """A throwaway ed25519 key pair, generated once per test module run. Skipped only if
    ssh-keygen itself is unavailable — never true on CI's ubuntu runner (openssh-client), and
    true here only on a dev box that has somehow removed it."""
    if shutil.which("ssh-keygen") is None:
        pytest.skip("ssh-keygen not available")
    d = tmp_path_factory.mktemp("s103-signing-key")
    key_path = d / "key"
    subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path)], check=True, capture_output=True)
    os.chmod(key_path, 0o600)
    pub_line = (d / "key.pub").read_text().strip().split()
    return {"priv": str(key_path), "signers_line": f"release@jen {pub_line[0]} {pub_line[1]}"}


class TestUpdateOp:
    """v5.66.0 (Q103) — the ONE way the helper ever replaces itself: a candidate signed by the
    Jen project's release key under the `jen-kea-helper` namespace, declaring a strictly higher
    HELPER_VERSION. Every test here uses a THROWAWAY key via the optional `_EXTRA_SIGNERS` file
    (never the embedded, real RELEASE_SIGNERS — a checkout's helper is not signed by the real
    key, and weakening that check to make a test pass would defeat the whole point)."""

    def _use_throwaway_signer(self, helper, monkeypatch, signing_key, tmp_path):
        signers = tmp_path / "allowed_signers"
        signers.write_text(signing_key["signers_line"] + "\n")
        monkeypatch.setattr(helper, "_EXTRA_SIGNERS", str(signers))
        monkeypatch.setattr(helper, "_extra_signers_owner_ok", lambda path: True)
        _allow_real_ssh_keygen(helper, monkeypatch)
        # v5.66.0-beta.2 (Q104): preflight/postflight run _PREFLIGHT_PYTHON (hardcoded
        # /usr/bin/python3 in production — real on every deploy target). Point it at
        # whichever interpreter is running THIS test, so the real preflight/postflight
        # logic is exercised on any platform, not skipped outright.
        monkeypatch.setattr(helper, "_PREFLIGHT_PYTHON", sys.executable)
        if sys.platform == "win32":
            # _CLEAN_ENV is deliberately a Linux-shaped PATH with nothing else — correct in
            # production (this helper never runs anywhere but a real Kea host), but Windows
            # Python needs SYSTEMROOT on the environment to reach its own crypto APIs during
            # interpreter startup (hash randomization), so a plain _CLEAN_ENV subprocess call
            # fails immediately here. Add it back for THIS test's own preflight/postflight
            # subprocess only — production's _CLEAN_ENV is untouched.
            monkeypatch.setattr(
                helper, "_CLEAN_ENV", {**helper._CLEAN_ENV, "SYSTEMROOT": os.environ.get("SYSTEMROOT", "")}
            )

    def _target(self, helper, monkeypatch, tmp_path, content=b"old helper content"):
        target = tmp_path / "installed-helper"
        target.write_bytes(content)
        monkeypatch.setattr(helper, "_SELF_PATH", str(target))
        return target

    def _update(self, helper, candidate, signature):
        payload = {
            "helper_b64": base64.b64encode(candidate).decode(),
            "signature_b64": base64.b64encode(signature).decode(),
        }
        return _run(helper, "update", payload)

    def test_is_registered(self, helper):
        assert "update" in helper._OPS

    def test_release_signers_matches_jen_update_root_byte_for_byte(self, helper):
        assert helper.RELEASE_SIGNERS == _load_jen_update_root().RELEASE_SIGNERS

    def test_good_signature_installs_atomically_and_cleans_up(self, helper, signing_key, tmp_path, monkeypatch):
        self._use_throwaway_signer(helper, monkeypatch, signing_key, tmp_path)
        target = self._target(helper, monkeypatch, tmp_path)
        candidate = _candidate_bytes(99)
        sig = _sign(signing_key["priv"], "jen-kea-helper", candidate, tmp_path)

        code, out, _err = self._update(helper, candidate, sig)
        assert out == {
            "ok": True,
            "installed_version": 99,
            "installed_build": 99,
            "previous_version": helper.HELPER_VERSION,
            "previous_build": helper.HELPER_BUILD,
        }
        assert target.read_bytes() == candidate
        assert not (tmp_path / "installed-helper.prev").exists()  # cleaned up after a good postflight
        if sys.platform != "win32":
            assert stat.S_IMODE(target.stat().st_mode) == 0o755
        # the temp dir op_update made (tempfile.mkdtemp beside the target) is gone — only this
        # test's own fixture files remain (the signers file, and _sign()'s candidate + its .sig)
        assert sorted(p.name for p in tmp_path.iterdir()) == [
            "allowed_signers",
            "candidate",
            "candidate.sig",
            "installed-helper",
        ]

    def test_flipped_byte_is_bad_signature_and_target_untouched(self, helper, signing_key, tmp_path, monkeypatch):
        self._use_throwaway_signer(helper, monkeypatch, signing_key, tmp_path)
        target = self._target(helper, monkeypatch, tmp_path)
        original = target.read_bytes()
        candidate = bytearray(_candidate_bytes(99))
        sig = _sign(signing_key["priv"], "jen-kea-helper", bytes(candidate), tmp_path)
        candidate[-10] ^= 0xFF  # flip a byte AFTER signing — the signature no longer matches

        code, out, _err = self._update(helper, bytes(candidate), sig)
        assert out == {"ok": False, "error": "bad-signature"}
        assert target.read_bytes() == original

    def test_wrong_namespace_is_bad_signature(self, helper, signing_key, tmp_path, monkeypatch):
        """Signed correctly, but under `jen-release` (the checksum-signature namespace) — never
        accepted as a helper-update signature, and vice versa (the whole point of a distinct
        namespace: one signature can't be replayed as the other)."""
        self._use_throwaway_signer(helper, monkeypatch, signing_key, tmp_path)
        target = self._target(helper, monkeypatch, tmp_path)
        original = target.read_bytes()
        candidate = _candidate_bytes(99)
        sig = _sign(signing_key["priv"], "jen-release", candidate, tmp_path)

        code, out, _err = self._update(helper, candidate, sig)
        assert out == {"ok": False, "error": "bad-signature"}
        assert target.read_bytes() == original

    @pytest.mark.parametrize(
        "version,build,case,detail",
        [
            (7, 7, "same version, same build", "build-not-newer"),
            (7, 3, "same version, LOWER build", "build-not-newer"),
            (
                6,
                99,
                "LOWER version, even with a much higher build — a protocol downgrade is never installed",
                "protocol-downgrade",
            ),
            (3, 1, "lower version and lower build", "protocol-downgrade"),
            (
                8,
                8,
                "HIGHER version, but build not newer — v5.66.0-beta.7 (Q109): the old code nested the "
                "build check inside 'same version', so a higher-VERSION candidate skipped it entirely",
                "build-not-newer",
            ),
            (8, 7, "HIGHER version, LOWER build — the exact regression Q109 closes", "build-not-newer"),
        ],
    )
    def test_equal_or_lower_is_not_newer(
        self, helper, signing_key, tmp_path, monkeypatch, version, build, case, detail
    ):
        self._use_throwaway_signer(helper, monkeypatch, signing_key, tmp_path)
        target = self._target(helper, monkeypatch, tmp_path)
        original = target.read_bytes()
        candidate = _candidate_bytes(version, build)
        sig = _sign(signing_key["priv"], "jen-kea-helper", candidate, tmp_path, name=f"candidate-{version}-{build}")

        code, out, _err = self._update(helper, candidate, sig)
        assert out == {"ok": False, "error": "not-newer", "detail": detail}, case
        assert target.read_bytes() == original

    def test_same_version_higher_build_is_newer(self, helper, signing_key, tmp_path, monkeypatch):
        """v5.66.0-beta.2 (Q104) — HELPER_BUILD orders two files that changed WITHOUT a
        protocol bump between them; a same-VERSION, higher-BUILD candidate is accepted."""
        self._use_throwaway_signer(helper, monkeypatch, signing_key, tmp_path)
        target = self._target(helper, monkeypatch, tmp_path)
        candidate = _candidate_bytes(helper.HELPER_VERSION, helper.HELPER_BUILD + 1)
        sig = _sign(signing_key["priv"], "jen-kea-helper", candidate, tmp_path)

        code, out, _err = self._update(helper, candidate, sig)
        assert out["ok"] is True
        assert out["installed_version"] == helper.HELPER_VERSION
        assert out["installed_build"] == helper.HELPER_BUILD + 1
        assert target.read_bytes() == candidate

    @pytest.mark.parametrize(
        "payload",
        [
            {},
            {"helper_b64": "x"},
            {"signature_b64": "x"},
            {"helper_b64": 12345, "signature_b64": "x"},
            {"helper_b64": base64.b64encode(b"x").decode(), "signature_b64": "not valid base64!!"},
        ],
    )
    def test_missing_or_malformed_fields_are_not_allowed(self, helper, payload):
        code, out, _err = _run(helper, "update", payload)
        assert out == {"ok": False, "error": "not-allowed"}

    def test_oversize_helper_is_not_allowed(self, helper, signing_key, tmp_path):
        oversize = b"x" * (helper._UPDATE_MAX_HELPER + 1)
        sig = _sign(signing_key["priv"], "jen-kea-helper", oversize, tmp_path)
        code, out, _err = self._update(helper, oversize, sig)
        assert out == {"ok": False, "error": "not-allowed"}

    def test_oversize_signature_is_not_allowed(self, helper):
        candidate = _candidate_bytes(99)
        code, out, _err = self._update(helper, candidate, b"x" * (helper._UPDATE_MAX_SIGNATURE + 1))
        assert out == {"ok": False, "error": "not-allowed"}

    @pytest.mark.skipif(sys.platform == "win32", reason="needs a real symlink")
    def test_self_path_symlink_is_refused(self, helper, signing_key, tmp_path, monkeypatch):
        self._use_throwaway_signer(helper, monkeypatch, signing_key, tmp_path)
        victim = tmp_path / "victim"
        victim.write_text("keep me")
        link = tmp_path / "installed-helper"
        os.symlink(victim, link)
        monkeypatch.setattr(helper, "_SELF_PATH", str(link))
        candidate = _candidate_bytes(99)
        sig = _sign(signing_key["priv"], "jen-kea-helper", candidate, tmp_path)

        code, out, _err = self._update(helper, candidate, sig)
        assert out == {"ok": False, "error": "symlink"}
        assert victim.read_text() == "keep me"

    def test_no_ssh_keygen_is_reported_distinctly(self, helper, signing_key, tmp_path, monkeypatch):
        # Deliberately NOT _use_throwaway_signer (which now also makes ssh-keygen
        # resolvable) — the signers file is set up by hand so _find_bin("ssh-keygen") is
        # the only thing under test. A CI box's real /usr/bin/ssh-keygen is genuinely
        # root-owned (installed by the package manager, regardless of what UID pytest
        # itself runs as), so leaving _find_bin at its real default would find it there —
        # force the "missing" case explicitly instead of relying on the box's state.
        signers = tmp_path / "allowed_signers"
        signers.write_text(signing_key["signers_line"] + "\n")
        monkeypatch.setattr(helper, "_EXTRA_SIGNERS", str(signers))
        monkeypatch.setattr(helper, "_extra_signers_owner_ok", lambda path: True)
        orig_find_bin = helper._find_bin
        monkeypatch.setattr(helper, "_find_bin", lambda name: None if name == "ssh-keygen" else orig_find_bin(name))
        self._target(helper, monkeypatch, tmp_path)
        candidate = _candidate_bytes(99)
        sig = _sign(signing_key["priv"], "jen-kea-helper", candidate, tmp_path)

        code, out, _err = self._update(helper, candidate, sig)
        assert out == {"ok": False, "error": "no-ssh-keygen"}

    def test_extra_signers_file_with_bad_ownership_is_ignored(self, helper, signing_key, tmp_path, monkeypatch):
        """The owner/mode check is monkeypatched directly (this test doesn't run as root, so it
        can't chown a real file to root:root) — with it forced False, the throwaway key is never
        trusted and only the embedded (real) RELEASE_SIGNERS applies, so a throwaway-signed
        candidate is refused exactly like an unsigned one."""
        signers = tmp_path / "allowed_signers"
        signers.write_text(signing_key["signers_line"] + "\n")
        monkeypatch.setattr(helper, "_EXTRA_SIGNERS", str(signers))
        monkeypatch.setattr(helper, "_extra_signers_owner_ok", lambda path: False)
        _allow_real_ssh_keygen(helper, monkeypatch)
        target = self._target(helper, monkeypatch, tmp_path)
        original = target.read_bytes()
        candidate = _candidate_bytes(99)
        sig = _sign(signing_key["priv"], "jen-kea-helper", candidate, tmp_path)

        code, out, _err = self._update(helper, candidate, sig)
        assert out == {"ok": False, "error": "bad-signature"}
        assert target.read_bytes() == original

    def test_no_installed_file_refuses_not_installed_and_writes_nothing(
        self, helper, signing_key, tmp_path, monkeypatch
    ):
        """v5.66.0-beta.4 (Q106) — update() replaces an installed helper, it never installs
        one: with no regular file at _SELF_PATH, it refuses before writing or preflighting
        anything at all."""
        self._use_throwaway_signer(helper, monkeypatch, signing_key, tmp_path)
        target = tmp_path / "installed-helper"  # never created
        monkeypatch.setattr(helper, "_SELF_PATH", str(target))
        candidate = _candidate_bytes(99)
        sig = _sign(signing_key["priv"], "jen-kea-helper", candidate, tmp_path)

        code, out, _err = self._update(helper, candidate, sig)
        assert out == {"ok": False, "error": "not-installed"}
        assert not target.exists()
        # nothing beyond this test's own fixture files (the signers file, and _sign()'s
        # candidate + its .sig) — no tmp_dir, no partial install
        assert sorted(p.name for p in tmp_path.iterdir()) == ["allowed_signers", "candidate", "candidate.sig"]

    def test_postflight_failure_restores_the_previous_bytes_and_leaves_no_prev(
        self, helper, signing_key, tmp_path, monkeypatch
    ):
        self._use_throwaway_signer(helper, monkeypatch, signing_key, tmp_path)
        target = self._target(helper, monkeypatch, tmp_path)
        original = target.read_bytes()
        candidate = _candidate_bytes(99)
        sig = _sign(signing_key["priv"], "jen-kea-helper", candidate, tmp_path)

        real_probe = helper._probe_helper_version

        def fake_probe(path):
            # the postflight probe is the one call against the INSTALLED path — fail only
            # that one; the preflight probe (against a temp file elsewhere) runs for real.
            if path == str(target):
                return False, None, None, "boom: candidate crashed after install"
            return real_probe(path)

        monkeypatch.setattr(helper, "_probe_helper_version", fake_probe)

        code, out, _err = self._update(helper, candidate, sig)
        assert out == {"ok": False, "error": "postflight-failed", "detail": "boom: candidate crashed after install"}
        assert target.read_bytes() == original
        assert not (tmp_path / "installed-helper.prev").exists()

    def test_a_failed_rollback_reports_rollback_failed_naming_both_paths(
        self, helper, signing_key, tmp_path, monkeypatch
    ):
        """v5.66.0-beta.4 (Q106) — the rollback after a postflight failure is now unconditional;
        this is what fires when the rollback itself can't be applied."""
        self._use_throwaway_signer(helper, monkeypatch, signing_key, tmp_path)
        target = self._target(helper, monkeypatch, tmp_path)
        candidate = _candidate_bytes(99)
        sig = _sign(signing_key["priv"], "jen-kea-helper", candidate, tmp_path)

        monkeypatch.setattr(
            helper,
            "_probe_helper_version",
            lambda path: (False, None, None, "boom") if path == str(target) else (True, 99, 99, ""),
        )
        real_replace = os.replace
        prev_path = str(target) + ".prev"

        def fake_replace(src, dst):
            if str(src) == prev_path:
                raise OSError("disk exploded")
            return real_replace(src, dst)

        monkeypatch.setattr(helper.os, "replace", fake_replace)

        code, out, _err = self._update(helper, candidate, sig)
        assert out["ok"] is False
        assert out["error"] == "rollback-failed"
        assert out["path"] == str(target)
        assert out["prev_path"] == prev_path
        assert "boom" in out["detail"] and "disk exploded" in out["detail"]


class TestBoundedTail:
    """v5.49.0-beta.6 (Q56-6) - tail-log holds only the requested lines in memory
    (collections.deque), however large the log file is."""

    def test_uses_a_bounded_deque_not_a_full_read(self):
        import pathlib

        src = (pathlib.Path(__file__).resolve().parent.parent / "jen-kea-helper").read_text(encoding="utf-8")
        body = src[src.index("def op_tail_log") : src.index("def op_install_package")]
        assert "collections.deque(f, maxlen=lines)" in body
        assert ".read()" not in body  # never the whole file

    def test_a_5mb_log_returns_exactly_the_last_100_lines(self, helper, tmp_path, monkeypatch):
        monkeypatch.setattr(helper, "_allowed_log_path", lambda p: p == str(tmp_path / "big.log"))
        f = tmp_path / "big.log"
        with open(f, "w") as fh:
            for i in range(80000):
                fh.write(f"2026-09-20 10:00:00.000 INFO [kea-dhcp4] line {i:06d} " + "x" * 40 + "\n")
        assert f.stat().st_size >= 5_000_000
        code, out, _ = _run(helper, "tail-log", {"path": str(f), "lines": 100})
        assert out["ok"] is True and len(out["lines"]) == 100
        assert out["lines"][0].split("line ")[1].startswith("079900")
        assert out["lines"][-1].split("line ")[1].startswith("079999")

    def test_lines_have_no_trailing_newline_and_bad_bytes_are_replaced(self, helper, tmp_path, monkeypatch):
        monkeypatch.setattr(helper, "_allowed_log_path", lambda p: True)
        f = tmp_path / "odd.log"
        f.write_bytes(b"first\r\nsecond \xff\xfe bytes\nthird")
        code, out, _ = _run(helper, "tail-log", {"path": str(f), "lines": 10})
        assert out["ok"] is True
        assert out["lines"][0] == "first" and out["lines"][2] == "third"
        assert "�" in out["lines"][1]  # invalid bytes replaced, not an error

    def test_a_short_file_and_the_clamp_still_work(self, helper, tmp_path, monkeypatch):
        monkeypatch.setattr(helper, "_allowed_log_path", lambda p: True)
        f = tmp_path / "s.log"
        f.write_text("a\nb\n")
        assert _run(helper, "tail-log", {"path": str(f), "lines": 999999})[1]["lines"] == ["a", "b"]
        assert _run(helper, "tail-log", {"path": str(f), "lines": 0})[1]["lines"] == ["b"]  # clamped to >= 1


# ── build 13 (v5.68.0-beta.15, Q150): private from the first byte, the lock everywhere, remove-config ─────────────────────────────────


class _DirWatcher(threading.Thread):
    """Stats every entry of `directory` in a tight loop and records the modes it ever sees, by name (a temp file is just "temp")."""

    def __init__(self, directory):
        super().__init__(daemon=True)
        self.directory, self.stop, self.seen, self.samples = directory, threading.Event(), {}, 0

    def run(self):
        while not self.stop.is_set():
            try:
                with os.scandir(self.directory) as it:
                    for entry in it:
                        try:
                            mode = stat.S_IMODE(entry.stat(follow_symlinks=False).st_mode)
                        except FileNotFoundError:
                            continue
                        kind = "temp" if entry.name.startswith(".") and entry.name.endswith(".jen_tmp") else entry.name
                        self.seen.setdefault(kind, set()).add(mode)
                        self.samples += 1
            except FileNotFoundError:
                pass

    def watch(self, work, rounds):
        self.start()
        try:
            for i in range(rounds):
                work(i)
        finally:
            self.stop.set()
            self.join(5)


def _say(request, line):
    reporter = request.config.pluginmanager.getplugin("terminalreporter")
    if reporter is not None:
        reporter.write_line("")
        reporter.write_line(line)


@pytest.fixture
def wide_window(monkeypatch):
    """A 1 ms pause in every fsync: the window between "written" and "final mode" is wide enough that a polling watcher cannot miss it."""
    real = os.fsync

    def slow(fd):
        time.sleep(0.001)
        real(fd)

    monkeypatch.setattr(os, "fsync", slow)


@win
class TestEveryFileTheHelperWritesIsPrivateAtEveryInstant:
    """Q150 (build 13). A watcher stats every entry of the directory in a tight loop while the real op runs 120 times under umask 022
    (so the old `open()` would have produced 0644 and be seen). A file that ends 0600 is only ever seen 0600; one that ends 0640 is seen
    0600 until it is complete."""

    ROUNDS = 120

    @pytest.fixture(autouse=True)
    def _umask(self, wide_window):
        old = os.umask(0o022)
        yield
        os.umask(old)

    def _report(self, request, label, watcher):
        observed = {k: sorted(oct(m) for m in v) for k, v in sorted(watcher.seen.items())}
        _say(
            request,
            f"[helper private-write watcher] {label}: {watcher.samples} stats over {self.ROUNDS} runs; modes seen {observed}",
        )
        assert watcher.samples > 0

    def test_replacing_a_0600_config_is_never_readable_by_another_uid_at_any_instant(
        self, helper, tmp_path, monkeypatch, request
    ):
        conf_dir = tmp_path / "etc"
        conf_dir.mkdir()
        conf = conf_dir / "kea-dhcp4.conf"
        conf.write_text(json.dumps({"Dhcp4": {"password": "s3cret"}}))
        os.chmod(conf, 0o600)
        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(conf_dir),))
        _fake_kea_bin(helper, monkeypatch, tmp_path, "kea-dhcp4", exit_code=0)
        w = _DirWatcher(str(conf_dir))
        w.watch(
            lambda i: _run(
                helper,
                "apply-config",
                {"service": "dhcp4", "path": str(conf), "config": {"Dhcp4": {"password": f"s3cret-{i}"}}},
            ),
            self.ROUNDS,
        )
        self._report(request, "apply-config over a 0600 config", w)
        for kind, modes in w.seen.items():
            assert modes <= {0o600}, f"{kind} was seen with mode(s) {sorted(oct(m) for m in modes - {0o600})}"
        assert "temp" in w.seen, "the watcher never caught a temp file in flight: the test has no power"
        assert json.loads(conf.read_text())["Dhcp4"]["password"] == f"s3cret-{self.ROUNDS - 1}"

    def test_the_backup_of_a_0600_config_is_private_from_its_first_byte_too(
        self, helper, tmp_path, monkeypatch, request
    ):
        conf_dir = tmp_path / "etc"
        conf_dir.mkdir()
        conf = conf_dir / "kea-dhcp4.conf"
        conf.write_text(json.dumps({"Dhcp4": {"password": "s3cret"}}))
        os.chmod(conf, 0o600)
        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(conf_dir),))
        _fake_kea_bin(helper, monkeypatch, tmp_path, "kea-dhcp4", exit_code=0)
        w = _DirWatcher(str(conf_dir))
        w.watch(
            lambda i: _run(
                helper, "apply-config", {"service": "dhcp4", "path": str(conf), "config": {"Dhcp4": {"n": i}}}
            ),
            self.ROUNDS,
        )
        self._report(request, "the .jen_backup copy", w)
        assert w.seen.get("kea-dhcp4.conf.jen_backup") == {0o600}, (
            "shutil.copy2 created it with the umask, then chmod'ed it"
        )

    def test_the_validation_copy_is_never_group_or_other_writable_and_world_unreadable(
        self, helper, tmp_path, monkeypatch, request
    ):
        conf_dir = tmp_path / "etc"
        conf_dir.mkdir()
        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(conf_dir),))
        _fake_kea_bin(helper, monkeypatch, tmp_path, "kea-dhcp4", exit_code=0)
        w = _DirWatcher(str(conf_dir))
        w.watch(
            lambda i: _run(
                helper,
                "test-config",
                {"service": "dhcp4", "path": str(conf_dir / "kea-dhcp4.conf"), "config": {"Dhcp4": {"i": i}}},
            ),
            self.ROUNDS,
        )
        self._report(request, "the -t validation copy (run as root: stays 0600)", w)
        assert w.seen["temp"] == {0o600}

    def test_server_key_is_0600_while_written_and_0640_only_when_complete(self, helper, tmp_path, monkeypatch, request):
        root = tmp_path / "tls"
        monkeypatch.setattr(helper, "_TLS_ROOT", str(root))
        monkeypatch.setattr(helper, "_unit_account", lambda service: None)
        service_dir = root / "dhcp4"
        os.makedirs(service_dir)
        w = _DirWatcher(str(service_dir))
        w.watch(lambda i: _run(helper, "install-tls", {"service": "dhcp4", "files": _tls_files()}), self.ROUNDS)
        self._report(request, "install-tls (server.key final 0640, certs 0644)", w)
        assert w.seen["server.key"] == {0o640}, "the final name is only ever the complete, 0640 file"
        assert w.seen["server.crt"] == {0o644} and w.seen["ca.crt"] == {0o644}
        assert w.seen["temp"] <= {0o600, 0o640, 0o644}
        # the PRIVATE KEY is the thing that must never be world-readable before it is complete: the key's own temp is 0600 until the
        # fchmod, which is the last thing before the replace. (Certificates are public: their temps reach 0644 the same way.)
        assert 0o600 in w.seen["temp"]


@win
class TestTheLockIsTakenForEveryOp:
    """Build 13: `<conf>.jen_lock` for EVERY test-config, apply-config, remove-config (and `<tls dir>.jen_lock` for install-tls)."""

    @pytest.fixture
    def taken(self, helper, monkeypatch):
        import contextlib

        paths = []
        real = helper._locked

        @contextlib.contextmanager
        def spy(path, *a, **kw):
            paths.append(path)
            with real(path, *a, **kw):
                yield

        monkeypatch.setattr(helper, "_locked", spy)
        return paths

    def test_test_config_and_apply_config_and_remove_config_lock_their_path(self, helper, tmp_path, monkeypatch, taken):
        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        _fake_kea_bin(helper, monkeypatch, tmp_path, "kea-dhcp4", exit_code=0)
        p = str(tmp_path / "kea-dhcp4.conf")
        _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})
        _run(helper, "apply-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})
        _run(helper, "remove-config", {"service": "dhcp4", "path": p, "expect_sha256": "0" * 64})
        assert taken == [p, p, p]

    def test_install_tls_locks_the_service_directory(self, helper, tmp_path, monkeypatch, taken):
        root = tmp_path / "tls"
        monkeypatch.setattr(helper, "_TLS_ROOT", str(root))
        monkeypatch.setattr(helper, "_unit_account", lambda service: None)
        _run(helper, "install-tls", {"service": "dhcp4", "files": _tls_files()})
        assert taken == [str(root / "dhcp4")]

    def test_a_held_lock_blocks_the_other_ops_until_it_is_released(self, helper, tmp_path, monkeypatch):
        """A real `flock`: while an apply is inside its (slow) validation, a test-config of the same file does not even start `kea -t`."""
        import fcntl

        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        d = _fake_kea_bin(helper, monkeypatch, tmp_path, "kea-dhcp4", exit_code=0)
        started, finished = tmp_path / "started", tmp_path / "finished"
        stub = pathlib.Path(d) / "kea-dhcp4"
        stub.write_text(f"#!/bin/sh\ntouch {started}\nsleep 0.6\ntouch {finished}\nexit 0\n")
        stub.chmod(0o755)
        p = str(tmp_path / "kea-dhcp4.conf")
        result = {}
        t = threading.Thread(
            target=lambda: result.update(
                apply=_run(helper, "apply-config", {"service": "dhcp4", "path": p, "config": {"Dhcp4": {}}})[1]
            )
        )
        t.start()
        for _ in range(100):
            if started.exists():
                break
            time.sleep(0.02)
        assert started.exists() and not finished.exists(), "the apply is inside its validation"
        fd = os.open(p + ".jen_lock", os.O_RDWR)
        try:
            with pytest.raises(BlockingIOError):
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)  # the apply holds it
        finally:
            os.close(fd)
        t.join(10)
        assert result["apply"]["ok"] is True


@win
class TestConcurrentOpsOnOnePath:
    """Q150: a fixed `<conf>.jen_tmp` was shared by two helper processes on one config. Each op now has its own unique file."""

    def _stub_that_reports_what_it_was_given(self, helper, monkeypatch, tmp_path):
        d = _fake_kea_bin(helper, monkeypatch, tmp_path, "kea-dhcp4", exit_code=1)
        stub = pathlib.Path(d) / "kea-dhcp4"
        # prints the validated file's own content as its ERROR line (so the op's `detail` says WHAT it validated), after a pause
        # long enough for two runs to overlap
        stub.write_text('#!/bin/sh\nsleep 0.3\necho "ERROR saw=$(cat "$2" | tr -d \' \\n\')"\nexit 1\n')
        stub.chmod(0o755)

    def test_two_concurrent_test_configs_with_different_candidates_each_validate_their_own(
        self, helper, tmp_path, monkeypatch
    ):
        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        self._stub_that_reports_what_it_was_given(helper, monkeypatch, tmp_path)
        p = str(tmp_path / "kea-dhcp4.conf")
        results = {}

        def run(marker):
            results[marker] = _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {marker: 1}})[1]

        threads = [threading.Thread(target=run, args=(m,)) for m in ("MARKER-A", "MARKER-B")]
        for t in threads:
            t.start()
        for t in threads:
            t.join(15)
        for mine, other in (("MARKER-A", "MARKER-B"), ("MARKER-B", "MARKER-A")):
            detail = results[mine]["detail"]
            assert mine in detail and other not in detail, f"{mine} validated {detail!r}"
        assert _leftover_temps(tmp_path) == []

    def test_a_test_config_started_during_an_apply_waits_for_it(self, helper, tmp_path, monkeypatch):
        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        d = _fake_kea_bin(helper, monkeypatch, tmp_path, "kea-dhcp4", exit_code=0)
        log = tmp_path / "order.log"
        stub = pathlib.Path(d) / "kea-dhcp4"
        stub.write_text(
            f'#!/bin/sh\necho "start $(tr -d \' \\n\' < "$2")" >> {log}\nsleep 0.3\necho "end" >> {log}\nexit 0\n'
        )
        stub.chmod(0o755)
        p = str(tmp_path / "kea-dhcp4.conf")
        a = threading.Thread(
            target=lambda: _run(helper, "apply-config", {"service": "dhcp4", "path": p, "config": {"m": "APPLY"}})
        )
        a.start()
        for _ in range(100):
            if log.exists():
                break
            time.sleep(0.02)
        _run(helper, "test-config", {"service": "dhcp4", "path": p, "config": {"m": "TEST"}})
        a.join(10)
        lines = log.read_text().splitlines()
        assert [ln.split()[0] for ln in lines] == ["start", "end", "start", "end"], (
            "the two validations never overlapped"
        )
        assert "APPLY" in lines[0] and "TEST" in lines[2]


@win
class TestRemoveConfig:
    """Build 13: the rollback of an Author Kea Config target that had no file. Removes a config only if it still is the file Jen wrote."""

    def _setup(self, helper, tmp_path, monkeypatch, content=None):
        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        p = tmp_path / "kea-dhcp6.conf"
        if content is not None:
            p.write_text(content)
        return p

    def _sha(self, p):
        import hashlib

        return hashlib.sha256(p.read_bytes()).hexdigest()

    def test_is_registered(self, helper):
        assert "remove-config" in helper._OPS

    def test_removes_the_file_when_the_sha_matches(self, helper, tmp_path, monkeypatch):
        p = self._setup(helper, tmp_path, monkeypatch, "{}")
        code, out, _ = _run(
            helper, "remove-config", {"service": "dhcp6", "path": str(p), "expect_sha256": self._sha(p)}
        )
        assert out == {"ok": True, "removed": True} and not p.exists()

    def test_leaves_a_file_somebody_replaced_alone(self, helper, tmp_path, monkeypatch):
        p = self._setup(helper, tmp_path, monkeypatch, "{}")
        wrote = self._sha(p)
        p.write_text('{"someone": "else"}')
        _code, out, _ = _run(helper, "remove-config", {"service": "dhcp6", "path": str(p), "expect_sha256": wrote})
        assert out["ok"] is False and out["error"] == "conflict" and out["sha256"] == self._sha(p) and p.exists()

    def test_an_already_absent_file_is_the_state_wanted(self, helper, tmp_path, monkeypatch):
        p = self._setup(helper, tmp_path, monkeypatch)
        _code, out, _ = _run(helper, "remove-config", {"service": "dhcp6", "path": str(p), "expect_sha256": "a" * 64})
        assert out == {"ok": True, "removed": False}

    @pytest.mark.parametrize("sha", [None, "", "short", "G" * 64, "A" * 64, 123])
    def test_a_missing_or_malformed_sha_is_never_a_license_to_delete(self, helper, tmp_path, monkeypatch, sha):
        p = self._setup(helper, tmp_path, monkeypatch, "{}")
        payload = {"service": "dhcp6", "path": str(p)}
        if sha is not None:
            payload["expect_sha256"] = sha
        _code, out, _ = _run(helper, "remove-config", payload)
        assert out == {"ok": False, "error": "not-allowed"} and p.exists()

    def test_the_path_wall_is_the_same_as_apply_config(self, helper, tmp_path, monkeypatch):
        victim = tmp_path / "kea-dhcp6.conf"
        victim.write_text("{}")
        # not under an allowed directory
        _code, out, _ = _run(
            helper, "remove-config", {"service": "dhcp6", "path": str(victim), "expect_sha256": self._sha(victim)}
        )
        assert out == {"ok": False, "error": "not-allowed"} and victim.exists()
        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        for bad in ("../x.conf", "/etc/passwd", str(tmp_path / "other.txt")):
            _code, out, _ = _run(helper, "remove-config", {"service": "dhcp6", "path": bad, "expect_sha256": "a" * 64})
            assert out == {"ok": False, "error": "not-allowed"}, bad
        _code, out, _ = _run(
            helper, "remove-config", {"service": "bogus", "path": str(victim), "expect_sha256": "a" * 64}
        )
        assert out == {"ok": False, "error": "not-allowed"}


# ── build 14 (v5.68.0-beta.16, Q151): the identity, ownership and set-commit promises, kept by every path ────────────────────────────


@win
class TestANewConfigIsOwnedByTheDaemonsIdentityNeverWorldReadable:
    """Item 2. A brand-new Kea config carries `lease-database.password`. Build 13 created it root:root 0644 (so `_kea` could read it - and so could every
    local account). It is now `root:<the daemon's effective gid>` 0640 when the unit names a non-root account, `root:root` 0600 when the daemon runs as root."""

    def _apply_new(self, helper, tmp_path, monkeypatch, account):
        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        _fake_kea_bin(helper, monkeypatch, tmp_path, "kea-dhcp4", exit_code=0)
        monkeypatch.setattr(helper, "_unit_account", lambda service: account)
        monkeypatch.setattr(
            helper,
            "_find_kea",
            lambda service: {
                "binary": str(tmp_path / "bin" / "kea-dhcp4"),
                "user": None,
                "group": None,
                "extra_groups": [],
            },
        )
        chowns = []
        monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: chowns.append((uid, gid)))
        p = str(tmp_path / "kea-dhcp4.conf")
        _code, out, _ = _run(
            helper,
            "apply-config",
            {"service": "dhcp4", "path": p, "config": {"Dhcp4": {"lease-database": {"password": "s3cret"}}}},
        )
        return p, out, chowns

    @pytest.mark.parametrize(
        "account,gid",
        [
            ({"name": "_kea", "uid": 105, "gid": 106, "extra_groups": []}, 106),
            (
                {"name": "kea", "uid": 100, "gid": 300, "extra_groups": []},
                300,
            ),  # User=kea Group=kea-config: the UNIT's group
        ],
        ids=["User=_kea", "User=kea Group=kea-config"],
    )
    def test_a_non_root_daemon_gets_root_group_0640(self, helper, tmp_path, monkeypatch, account, gid):
        p, out, chowns = self._apply_new(helper, tmp_path, monkeypatch, account)
        assert out["ok"] is True
        assert chowns == [(0, gid)] and stat.S_IMODE(os.stat(p).st_mode) == 0o640, (
            "the daemon's group can read it; nobody else can"
        )

    def test_a_root_daemon_gets_root_root_0600(self, helper, tmp_path, monkeypatch):
        p, out, chowns = self._apply_new(helper, tmp_path, monkeypatch, None)
        assert out["ok"] is True and chowns == [(0, 0)] and stat.S_IMODE(os.stat(p).st_mode) == 0o600

    def test_never_world_readable_whatever_the_umask(self, helper, tmp_path, monkeypatch):
        old = os.umask(0)
        try:
            p, out, _ = self._apply_new(
                helper, tmp_path, monkeypatch, {"name": "_kea", "uid": 105, "gid": 106, "extra_groups": []}
            )
        finally:
            os.umask(old)
        assert out["ok"] is True and stat.S_IMODE(os.stat(p).st_mode) & 0o007 == 0

    def test_a_unit_that_names_an_account_the_host_lacks_is_refused_and_nothing_is_written(
        self, helper, tmp_path, monkeypatch
    ):
        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        _fake_kea_bin(helper, monkeypatch, tmp_path, "kea-dhcp4", exit_code=0)
        monkeypatch.setattr(
            helper,
            "_unit_account",
            lambda service: {"refused": "its unit runs as User=ghost, which is not an account on this host"},
        )
        p = tmp_path / "kea-dhcp4.conf"
        _code, out, _ = _run(helper, "apply-config", {"service": "dhcp4", "path": str(p), "config": {"Dhcp4": {}}})
        assert out["ok"] is False and not p.exists() and _leftover_temps(tmp_path) == []


@win
class TestAFailedOwnershipAbortsBeforeTheReplace:
    """Item 7. `_finish_private` swallowed a failed `fchown` ("a test run as an ordinary user") and the caller then replaced the live file and reported
    success: a config or key owned by the wrong account. A requested ownership that fails now aborts: the temp is removed, the live file untouched."""

    def test_apply_config_over_an_existing_config_leaves_it_byte_for_byte_when_fchown_fails(
        self, helper, tmp_path, monkeypatch
    ):
        monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
        _fake_kea_bin(helper, monkeypatch, tmp_path, "kea-dhcp4", exit_code=0)
        conf = tmp_path / "kea-dhcp4.conf"
        conf.write_bytes(b'{"Dhcp4": {"old": true}}')
        original = conf.read_bytes()

        def refuse(fd, uid, gid):
            raise PermissionError(1, "Operation not permitted")

        monkeypatch.setattr(os, "fchown", refuse)
        _code, out, _ = _run(
            helper, "apply-config", {"service": "dhcp4", "path": str(conf), "config": {"Dhcp4": {"new": True}}}
        )
        assert out["ok"] is False, out
        assert conf.read_bytes() == original and _leftover_temps(tmp_path) == []

    def test_install_tls_returns_the_failure_and_installs_nothing(self, helper, tmp_path, monkeypatch):
        root = tmp_path / "tls"
        monkeypatch.setattr(helper, "_TLS_ROOT", str(root))
        monkeypatch.setattr(helper, "_unit_account", lambda service: None)

        def refuse_files(fd, uid, gid):
            if not stat.S_ISDIR(
                os.fstat(fd).st_mode
            ):  # (the directories are chowned by descriptor first and succeed; the members are what fails)
                raise PermissionError(1, "Operation not permitted")

        monkeypatch.setattr(os, "fchown", refuse_files)
        _code, out, _ = _run(helper, "install-tls", {"service": "dhcp4", "files": _tls_files()})
        assert out["ok"] is False and out["error"] == "write-failed"
        assert sorted(n for n in os.listdir(root / "dhcp4") if not n.endswith(".jen_lock")) == []

    def test_finish_private_does_not_catch_the_error(self, helper, tmp_path, monkeypatch):
        fd, tmp = helper._private_tempfile(str(tmp_path), "x")
        monkeypatch.setattr(
            os, "fchown", lambda fd, uid, gid: (_ for _ in ()).throw(PermissionError(1, "Operation not permitted"))
        )
        try:
            with pytest.raises(PermissionError):
                helper._finish_private(fd, 0, 0, 0o640, tmp)
        finally:
            os.unlink(tmp)

    def test_a_chown_of_the_tls_directories_that_fails_is_a_failure_not_a_skip(self, helper, tmp_path, monkeypatch):
        root = tmp_path / "tls"
        monkeypatch.setattr(helper, "_TLS_ROOT", str(root))
        monkeypatch.setattr(helper, "_unit_account", lambda service: None)
        monkeypatch.setattr(
            os, "fchown", lambda fd, uid, gid: (_ for _ in ()).throw(PermissionError(1, "Operation not permitted"))
        )  # (build 18: by descriptor, so the directories' ownership is `fchown` too)
        _code, out, _ = _run(helper, "install-tls", {"service": "dhcp4", "files": _tls_files()})
        assert out["ok"] is False and out["error"] == "helper-exception"


@win
class TestInstallTlsIsASetCommit:
    """Item 5 (the helper's half; the same shape in its own code - jen/services/certs.py::commit_file_set is the Jen host's). `server.key`,
    `server.crt` and `ca.crt` are installed all-or-nothing: a failure at ANY step leaves the original set (a new key beside an old certificate is a
    daemon that cannot start). Broken BEFORE and AFTER every member, in the staging and in the replace."""

    OLD = {"ca.crt": _CERT_PEM, "server.crt": _CERT_PEM, "server.key": _KEY_PEM}
    NEW_KEY = _KEY_PEM.replace("MIGHAgEAMBMGByqGSM49", "QUJDREVGR0hJSktMTU5P")
    NEW = {
        "ca.crt": _CERT_PEM.replace("Zm9v", "bmV3"),
        "server.crt": _CERT_PEM.replace("Zm9v", "bmV3"),
        "server.key": NEW_KEY,
    }

    @pytest.fixture
    def installed(self, helper, tmp_path, monkeypatch):
        root = tmp_path / "tls"
        monkeypatch.setattr(helper, "_TLS_ROOT", str(root))
        monkeypatch.setattr(helper, "_unit_account", lambda service: None)
        _code, out, _ = _run(helper, "install-tls", {"service": "dhcp4", "files": self.OLD})
        assert out["ok"] is True
        return root / "dhcp4"

    def _assert_original(self, directory):
        for name, content in self.OLD.items():
            assert (directory / name).read_text() == content, f"{name} is not what it was"
        assert stat.S_IMODE((directory / "server.key").stat().st_mode) == 0o640
        assert sorted(n for n in os.listdir(directory)) == ["ca.crt", "server.crt", "server.key"], (
            "no staged temp left behind"
        )

    def test_the_set_is_replaced_together(self, helper, installed):
        _code, out, _ = _run(helper, "install-tls", {"service": "dhcp4", "files": self.NEW})
        assert out["ok"] is True
        assert {n: (installed / n).read_text() for n in self.NEW} == self.NEW

    @pytest.mark.parametrize("n", range(3))
    def test_a_failing_replace_before_or_after_any_member_restores_the_original_set(
        self, helper, installed, monkeypatch, n
    ):
        order = ["ca.crt", "server.crt", "server.key"]
        real = os.replace

        def failing(src, dst, *a, **k):
            if os.path.basename(str(dst)) == order[n]:
                raise OSError(28, "No space left on device")
            return real(src, dst, *a, **k)

        monkeypatch.setattr(os, "replace", failing)
        _code, out, _ = _run(helper, "install-tls", {"service": "dhcp4", "files": self.NEW})
        monkeypatch.setattr(os, "replace", real)
        assert out["ok"] is False and out["error"] == "write-failed" and "No space left" in out["detail"]
        self._assert_original(installed)

    @pytest.mark.parametrize("n", range(3))
    def test_a_failing_staging_touches_no_live_file(self, helper, installed, monkeypatch, n):
        real = helper._private_tempfile
        calls = {"n": 0}

        def failing(directory, prefix, dir_fd=None):
            calls["n"] += 1
            if calls["n"] == n + 1:
                raise OSError(5, "Input/output error")
            return real(directory, prefix, dir_fd)

        monkeypatch.setattr(helper, "_private_tempfile", failing)
        _code, out, _ = _run(helper, "install-tls", {"service": "dhcp4", "files": self.NEW})
        monkeypatch.setattr(helper, "_private_tempfile", real)
        assert out["ok"] is False
        self._assert_original(installed)

    def test_no_key_and_certificate_mismatch_after_any_failure(self, helper, installed, monkeypatch):
        real = os.replace
        for failing_member in ("ca.crt", "server.crt", "server.key"):

            def failing(src, dst, *a, failing_member=failing_member, **k):
                if os.path.basename(str(dst)) == failing_member:
                    raise OSError(28, "No space left on device")
                return real(src, dst, *a, **k)

            monkeypatch.setattr(os, "replace", failing)
            _run(helper, "install-tls", {"service": "dhcp4", "files": self.NEW})
            monkeypatch.setattr(os, "replace", real)
            assert (installed / "server.key").read_text() == _KEY_PEM and (
                installed / "server.crt"
            ).read_text() == _CERT_PEM

    def test_a_restore_that_also_fails_names_the_paths_that_are_now_wrong(self, helper, installed, monkeypatch):
        real_replace = os.replace
        real_install = helper._install_private

        def fail_the_third(src, dst, *a, **k):
            if os.path.basename(str(dst)) == "server.key":
                raise OSError(28, "No space left on device")
            return real_replace(src, dst, *a, **k)

        def fail_restoring_the_ca(path, data, uid=None, gid=None, mode=0o600, **kw):
            if os.path.basename(str(path)) == "ca.crt":
                raise OSError(5, "Input/output error")
            return real_install(path, data, uid, gid, mode, **kw)

        monkeypatch.setattr(os, "replace", fail_the_third)
        monkeypatch.setattr(helper, "_install_private", fail_restoring_the_ca)
        _code, out, _ = _run(helper, "install-tls", {"service": "dhcp4", "files": self.NEW})
        assert out["ok"] is False and str(installed / "ca.crt") in out["detail"] and "now wrong" in out["detail"]
        assert str(installed / "server.crt") not in out["detail"], "server.crt WAS restored"

    def test_a_symlink_at_any_member_is_refused_before_anything_is_touched(self, helper, installed):
        os.unlink(installed / "server.crt")
        victim = installed.parent / "victim"
        victim.write_text("keep")
        os.symlink(victim, installed / "server.crt")
        _code, out, _ = _run(helper, "install-tls", {"service": "dhcp4", "files": self.NEW})
        assert out["ok"] is False and out["error"] == "symlink" and victim.read_text() == "keep"
        assert (installed / "server.key").read_text() == _KEY_PEM, "the key was not replaced"


class TestFsyncOfADirectory:
    @win
    def test_a_filesystem_that_cannot_fsync_a_directory_is_the_one_named_exception(self, helper, tmp_path, monkeypatch):
        import errno

        monkeypatch.setattr(os, "fsync", lambda fd: (_ for _ in ()).throw(OSError(errno.EINVAL, "Invalid argument")))
        helper._fsync_dir(str(tmp_path))  # no exception

    @win
    def test_every_other_failure_propagates(self, helper, tmp_path, monkeypatch):
        import errno

        monkeypatch.setattr(os, "fsync", lambda fd: (_ for _ in ()).throw(OSError(errno.EIO, "Input/output error")))
        with pytest.raises(OSError):
            helper._fsync_dir(str(tmp_path))


# ── helper build 18 (Q170): symlinks, identity, descriptors, walls ─────────────────────────────────────────────────────────────────────────────


def _conf_stub(helper, monkeypatch, tmp_path, name="kea-dhcp4"):
    monkeypatch.setattr(helper, "_ALLOWED_CONF_DIRS", (str(tmp_path),))
    _fake_kea_bin(helper, monkeypatch, tmp_path, name, exit_code=0)
    monkeypatch.setattr(helper, "_unit_account", lambda service: None)
    monkeypatch.setattr(
        helper,
        "_find_kea",
        lambda service: {"binary": str(tmp_path / "bin" / name), "user": None, "group": None, "extra_groups": []},
    )


@win
class TestASymlinkAtAConfigPathIsNeverFollowed:
    """Build 18 (Q170). `_allowed_conf_path` is a string wall; a daemon-owned /etc/kea lets its account plant a symlink at an allowed name. Every reader opens `O_NOFOLLOW`."""

    def _link(self, helper, tmp_path, monkeypatch):
        _conf_stub(helper, monkeypatch, tmp_path)
        target = tmp_path / "elsewhere.json"
        target.write_text('{"secret": true}')
        p = tmp_path / "kea-dhcp4.conf"
        os.symlink(target, p)
        return p, target

    def test_read_config_says_symlink_and_returns_nothing_of_the_target(self, helper, tmp_path, monkeypatch):
        p, _t = self._link(helper, tmp_path, monkeypatch)
        _code, out, _ = _run(helper, "read-config", {"service": "dhcp4", "path": str(p)})
        assert out == {"ok": False, "error": "symlink", "path": str(p)}

    def test_apply_config_refuses_and_leaves_the_target_and_the_link_alone(self, helper, tmp_path, monkeypatch):
        p, target = self._link(helper, tmp_path, monkeypatch)
        _code, out, _ = _run(helper, "apply-config", {"service": "dhcp4", "path": str(p), "config": {"Dhcp4": {}}})
        assert out["ok"] is False and out["error"] == "symlink"
        assert target.read_text() == '{"secret": true}' and os.path.islink(p)
        assert not (tmp_path / "kea-dhcp4.conf.jen_backup").exists()

    def test_remove_config_refuses_a_link_even_with_the_right_sha(self, helper, tmp_path, monkeypatch):
        import hashlib

        p, target = self._link(helper, tmp_path, monkeypatch)
        sha = hashlib.sha256(target.read_bytes()).hexdigest()
        _code, out, _ = _run(helper, "remove-config", {"service": "dhcp4", "path": str(p), "expect_sha256": sha})
        assert out["ok"] is False and out["error"] == "symlink" and target.exists() and os.path.islink(p)

    def test_a_directory_at_the_path_is_not_a_config_either(self, helper, tmp_path, monkeypatch):
        _conf_stub(helper, monkeypatch, tmp_path)
        (tmp_path / "kea-dhcp4.conf").mkdir()
        _code, out, _ = _run(helper, "read-config", {"service": "dhcp4", "path": str(tmp_path / "kea-dhcp4.conf")})
        assert out["ok"] is False and out["error"] == "symlink"


@win
class TestApplyTightensAConfigAnyoneCouldRead:
    """Build 18 (Q170). An existing config that is world-readable (0644 / 0664 - it carries `lease-database.password`) is replaced `root:<the daemon's group>` 0640 (`root:root` 0600
    for a daemon that runs as root); one that is already stricter keeps its owner and mode."""

    def _apply(self, helper, tmp_path, monkeypatch, mode, account):
        _conf_stub(helper, monkeypatch, tmp_path)
        monkeypatch.setattr(helper, "_unit_account", lambda service: account)
        monkeypatch.setattr(helper, "_resolve_unit", lambda service: "kea-dhcp4-server")  # the unit WAS seen
        p = tmp_path / "kea-dhcp4.conf"
        p.write_text(json.dumps({"old": True}))
        os.chmod(p, mode)
        chowns = []
        monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: chowns.append((uid, gid)))
        _code, out, _ = _run(helper, "apply-config", {"service": "dhcp4", "path": str(p), "config": {"new": True}})
        assert out["ok"] is True, out
        return p, out, chowns

    @pytest.mark.parametrize("mode", [0o644, 0o664, 0o666, 0o604])
    def test_world_readable_becomes_0640_for_the_daemons_group(self, helper, tmp_path, monkeypatch, mode):
        p, _out, chowns = self._apply(
            helper, tmp_path, monkeypatch, mode, {"name": "_kea", "uid": 105, "gid": 106, "extra_groups": []}
        )
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o640 and chowns[-1] == (0, 106)

    def test_a_root_daemon_gets_root_0600(self, helper, tmp_path, monkeypatch):
        p, _out, chowns = self._apply(helper, tmp_path, monkeypatch, 0o644, None)
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o600 and chowns[-1] == (0, 0)

    @pytest.mark.parametrize("mode", [0o640, 0o600, 0o660])
    def test_a_stricter_mode_is_kept_with_its_owner(self, helper, tmp_path, monkeypatch, mode):
        p, _out, chowns = self._apply(
            helper, tmp_path, monkeypatch, mode, {"name": "_kea", "uid": 105, "gid": 106, "extra_groups": []}
        )
        assert stat.S_IMODE(os.stat(p).st_mode) == mode and chowns[-1] == (os.stat(p).st_uid, os.stat(p).st_gid)

    @pytest.mark.parametrize("mode", [0o644, 0o664])
    def test_with_no_unit_seen_the_existing_owner_and_mode_are_kept(self, helper, tmp_path, monkeypatch, mode):
        """F5 (fixup): `_unit_account` answers None for "no unit", which reads as "a root daemon": tightening to root:root 0600 would lock out the account that really runs Kea."""
        _conf_stub(helper, monkeypatch, tmp_path)
        monkeypatch.setattr(helper, "_resolve_unit", lambda service: None)
        p = tmp_path / "kea-dhcp4.conf"
        p.write_text(json.dumps({"old": True}))
        os.chmod(p, mode)
        chowns = []
        monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: chowns.append((uid, gid)))
        _code, out, _ = _run(helper, "apply-config", {"service": "dhcp4", "path": str(p), "config": {"new": True}})
        assert out["ok"] is True and stat.S_IMODE(os.stat(p).st_mode) == mode
        assert chowns[-1] == (os.stat(p).st_uid, os.stat(p).st_gid)

    def test_the_reply_carries_the_sha_of_the_bytes_that_were_written(self, helper, tmp_path, monkeypatch):
        import hashlib

        p, out, _chowns = self._apply(helper, tmp_path, monkeypatch, 0o640, None)
        assert out["sha256"] == hashlib.sha256(p.read_bytes()).hexdigest()


class TestIdentityNeverFallsBackToRootOnAGuess:
    """Build 18 (Q170). An unknown unit name, or a `systemctl show` that failed, used to mean "no User=": the check ran as root on a config the daemon will read as `_kea`."""

    def test_a_show_that_failed_is_a_refusal_not_root(self, helper, monkeypatch):
        import types

        monkeypatch.setattr(helper, "_resolve_unit", lambda service: "kea-dhcp4-server")
        monkeypatch.setattr(
            helper,
            "_run_bin",
            lambda name, args, **kw: types.SimpleNamespace(
                stdout="", stderr="Failed to connect to bus: No such file or directory\n", returncode=1
            ),
        )
        got = helper._unit_account("dhcp4")
        assert (
            got is not None
            and "systemctl show kea-dhcp4-server failed" in got["refused"]
            and "Failed to connect to bus" in got["refused"]
        )

    def test_a_show_that_works_and_names_no_user_is_still_root(self, helper, monkeypatch):
        import types

        monkeypatch.setattr(helper, "_resolve_unit", lambda service: "kea-dhcp4-server")
        monkeypatch.setattr(
            helper,
            "_run_bin",
            lambda name, args, **kw: types.SimpleNamespace(
                stdout="User=\nGroup=\nSupplementaryGroups=\n", stderr="", returncode=0
            ),
        )
        assert helper._unit_account("dhcp4") is None

    @win
    def test_no_unit_of_either_name_and_a_daemon_account_refuses_a_root_owned_binary(
        self, helper, tmp_path, monkeypatch
    ):
        _fake_kea_bin(helper, monkeypatch, tmp_path, "kea-dhcp4")
        monkeypatch.setattr(helper, "_unit_account", lambda service: None)
        monkeypatch.setattr(helper, "_resolve_unit", lambda service: None)
        monkeypatch.setattr(helper, "_daemon_account_name", lambda: "_kea")
        got = helper._find_kea("dhcp4")
        assert "binary" not in got
        assert "no Kea unit named kea-dhcp4-server or isc-kea-dhcp4-server was found" in got["refused"]
        assert "the daemon account _kea exists: the check will not run as root" in got["refused"]

    @win
    def test_no_unit_and_no_daemon_account_keeps_the_pre_5_68_root_rule(self, helper, tmp_path, monkeypatch):
        _fake_kea_bin(helper, monkeypatch, tmp_path, "kea-dhcp4")
        monkeypatch.setattr(helper, "_unit_account", lambda service: None)
        monkeypatch.setattr(helper, "_resolve_unit", lambda service: None)
        monkeypatch.setattr(helper, "_daemon_account_name", lambda: None)
        got = helper._find_kea("dhcp4")
        assert got["user"] is None and got["binary"].endswith("kea-dhcp4")

    @win
    def test_a_known_unit_that_names_root_is_not_an_unknown_unit(self, helper, tmp_path, monkeypatch):
        _fake_kea_bin(helper, monkeypatch, tmp_path, "kea-dhcp4")
        monkeypatch.setattr(helper, "_unit_account", lambda service: None)
        monkeypatch.setattr(helper, "_resolve_unit", lambda service: "kea-dhcp4-server")
        monkeypatch.setattr(helper, "_daemon_account_name", lambda: "_kea")
        assert helper._find_kea("dhcp4")["user"] is None

    @win
    def test_a_group_the_unit_names_that_does_not_exist_is_named_alone(self, helper, monkeypatch):
        import grp
        import pwd
        import types

        monkeypatch.setattr(helper, "_resolve_unit", lambda service: "kea-dhcp4-server")
        monkeypatch.setattr(
            helper,
            "_run_bin",
            lambda name, args, **kw: types.SimpleNamespace(
                stdout="User=_kea\nGroup=nogroup-here\nSupplementaryGroups=\n", stderr="", returncode=0
            ),
        )
        kea = types.SimpleNamespace(pw_name="_kea", pw_uid=105, pw_gid=106)
        monkeypatch.setattr(pwd, "getpwnam", lambda n: kea)
        monkeypatch.setattr(
            grp, "getgrnam", lambda n: (_ for _ in ()).throw(KeyError("getgrnam(): name not found: 'nogroup-here'"))
        )
        got = helper._unit_account("dhcp4")
        assert got == {"refused": "its unit names the group 'nogroup-here', which does not exist on this host"}


@win
class TestInstallTlsByDescriptor:
    """Build 18 (Q170). Every directory below /etc/kea is opened `O_DIRECTORY | O_NOFOLLOW` relative to the one above, and the members are written through the last descriptor: a
    symlink put in the way - before the open or after it - is refused or never reached, and nothing is written outside."""

    @pytest.fixture
    def tls_root(self, helper, tmp_path, monkeypatch):
        root = tmp_path / "tls"
        monkeypatch.setattr(helper, "_TLS_ROOT", str(root))
        monkeypatch.setattr(helper, "_unit_account", lambda service: None)
        return root

    @pytest.fixture
    def outside(self, tmp_path):
        d = tmp_path / "outside"
        d.mkdir()
        return d

    def test_a_symlink_as_the_tls_root_is_refused_and_nothing_is_written_outside(self, helper, tls_root, outside):
        os.symlink(outside, tls_root)
        _code, out, _ = _run(helper, "install-tls", {"service": "dhcp4", "files": _tls_files()})
        assert out["ok"] is False and out["error"] == "symlink"
        assert os.listdir(outside) == []

    def test_a_symlink_as_the_service_directory_is_refused(self, helper, tls_root, outside):
        tls_root.mkdir()
        os.symlink(outside, tls_root / "dhcp4")
        _code, out, _ = _run(helper, "install-tls", {"service": "dhcp4", "files": _tls_files()})
        assert out["ok"] is False and out["error"] == "symlink" and os.listdir(outside) == []

    def test_a_symlink_swapped_in_after_the_first_look_is_still_refused(self, helper, tls_root, outside, monkeypatch):
        """The window the pathname version had: between the check of the directory and the write."""
        import shutil

        tls_root.mkdir()
        (tls_root / "dhcp4").mkdir()

        def swap(service):
            shutil.rmtree(tls_root / "dhcp4")
            os.symlink(outside, tls_root / "dhcp4")
            return None

        monkeypatch.setattr(helper, "_unit_account", swap)
        _code, out, _ = _run(helper, "install-tls", {"service": "dhcp4", "files": _tls_files()})
        assert out["ok"] is False and out["error"] == "symlink" and os.listdir(outside) == []

    def test_a_symlink_at_a_member_is_refused_and_the_set_is_left_as_it_was(self, helper, tls_root, outside):
        (tls_root / "dhcp4").mkdir(parents=True)
        (outside / "target").write_text("do not touch")
        os.symlink(outside / "target", tls_root / "dhcp4" / "server.key")
        _code, out, _ = _run(helper, "install-tls", {"service": "dhcp4", "files": _tls_files()})
        assert out["ok"] is False and (outside / "target").read_text() == "do not touch"
        assert not (tls_root / "dhcp4" / "ca.crt").exists(), "all three or none"

    def test_a_plain_install_still_works_and_reports_its_paths(self, helper, tls_root):
        _code, out, _ = _run(helper, "install-tls", {"service": "dhcp4", "files": _tls_files()})
        assert out["ok"] is True and sorted(os.listdir(tls_root / "dhcp4")) == ["ca.crt", "server.crt", "server.key"]
        assert out["paths"]["server.key"] == str(tls_root / "dhcp4" / "server.key")


class TestTailLogOpensByDescriptor:
    @win
    def test_a_symlinked_log_is_not_followed(self, helper, tmp_path, monkeypatch):
        monkeypatch.setattr(helper, "_allowed_log_path", lambda p: True)
        real = tmp_path / "real.log"
        real.write_text("secret line\n")
        link = tmp_path / "k.log"
        os.symlink(real, link)
        _code, out, _ = _run(helper, "tail-log", {"path": str(link)})
        assert out["ok"] is False and "lines" not in out

    @win
    def test_a_directory_is_not_a_log(self, helper, tmp_path, monkeypatch):
        monkeypatch.setattr(helper, "_allowed_log_path", lambda p: True)
        (tmp_path / "d.log").mkdir()
        _code, out, _ = _run(helper, "tail-log", {"path": str(tmp_path / "d.log")})
        assert out["ok"] is False


class TestTlsPathsAreWalled:
    """Build 18 (Q170). `tls_paths` are `[path, kind]` pairs, each under the TLS root by realpath; a path outside it is "missing" without the filesystem being asked."""

    @win
    def test_the_rows(self, helper, tmp_path, monkeypatch):
        _fake_kea_bin(helper, monkeypatch, tmp_path, "kea-dhcp4", exit_code=0)
        monkeypatch.setattr(helper, "_unit_account", lambda service: None)
        root = tmp_path / "tls"
        (root / "dhcp4").mkdir(parents=True)
        (root / "dhcp4" / "ca.crt").write_text("x")
        outside = tmp_path / "outside.crt"
        outside.write_text("x")
        monkeypatch.setattr(helper, "_TLS_ROOT", str(root))
        asked = []
        real_isfile = os.path.isfile
        monkeypatch.setattr(os.path, "isfile", lambda p: asked.append(str(p)) or real_isfile(p))

        def run(tls_paths):
            return helper._run_kea_test("dhcp4", str(tmp_path / "kea-dhcp4.conf"), {"Dhcp4": {}}, tls_paths)

        ok, result = run([[str(root / "dhcp4" / "ca.crt"), "file"], [str(root / "dhcp4"), "dir"]])
        assert ok is True, result
        asked.clear()
        ok, result = run([[str(outside), "file"]])
        assert ok is False and result == {"ok": False, "error": "tlsmissing", "path": str(outside)}
        assert str(outside) not in asked, "a path outside the wall is not looked at"
        ok, result = run([[str(root / ".." / "outside.crt"), "file"]])
        assert result["error"] == "tlsmissing"
        for bad in ("a string", [["x", "socket"]], [None], [[]], [[1, "file"]]):
            ok, result = run(bad)
            assert ok is False and result == {"ok": False, "error": "bad-tls-paths"}, bad

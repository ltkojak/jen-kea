"""
tests/test_q290_x_apt.py
────────────────────────
(Q290, row QM of the pass on 7.4.2) The root updater installed `python3-venv` and a plugin's OS packages with `apt-get install -y -qq`, so apt was free to
remove a package to make room. Every `apt-get install` that Jen's own box runs as root now either carries `--no-remove` or is the one reviewed exception:
`install.sh`'s local MariaDB install, which asks apt first and refuses in a `DPkg::Pre-Install-Pkgs` hook (INSTALL-002).
The install a KEA HOST runs (the helper's `install-package`, which the legacy grant runs too since Q291) is not Jen's box and is judged by
tests/test_q291_u_install_package.py.
"""

import ast
import pathlib
import re
import subprocess  # nosec B404 - only its name is patched
from unittest.mock import MagicMock, patch

import pytest

from tests.test_jen_update_root import _load_module

ROOT = pathlib.Path(__file__).resolve().parent.parent
APT = {"apt-get", "/usr/bin/apt-get", "apt", "/usr/bin/apt"}
#: strings naming an apt install that Jen's box does not run: advice to a person, a log line, or a command for a KEA HOST
REVIEWED_STRINGS = {
    "jen/routes/plugins.py": "advice flashed to the operator: (needed: sudo apt install ...)",
    "jen-update-root.py": "log lines and result sentences naming the apt-get install that failed",
}


def _python_files():
    files = [ROOT / "jen-update-root.py"]
    files += sorted((ROOT / "jen").rglob("*.py")) + sorted((ROOT / "tools").rglob("*.py"))
    return files


def _rel(path):
    return path.relative_to(ROOT).as_posix()


def _apt_argvs(tree):
    """Every list or tuple literal that runs apt's `install`."""
    for node in ast.walk(tree):
        if isinstance(node, (ast.List, ast.Tuple)):
            words = [e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            if APT & set(words) and "install" in words:
                yield node, words


def _docstrings(tree):
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                out.add(id(body[0].value))
    return out


def test_qm_every_argument_list_that_installs_with_apt_refuses_to_remove():
    """QM: the whole tree of Jen's own box, by `ast`."""
    seen, bad = [], []
    for path in _python_files():
        for node, words in _apt_argvs(ast.parse(path.read_text(encoding="utf-8"))):
            seen.append(f"{_rel(path)}:{node.lineno}")
            if "--no-remove" not in words:
                bad.append(f"{_rel(path)}:{node.lineno} {words}")
    assert not bad, bad
    assert len(seen) >= 2 and all(s.startswith("jen-update-root.py:") for s in seen), seen


def test_qm_no_shell_string_in_jens_python_installs_with_apt_unreviewed():
    """QM: a command written as one string would slip past the argument-list check, so each file that names an apt install in a string is reviewed."""
    pattern = re.compile(r"\bapt(-get)?\b[^|;&\n]*\binstall\b")
    found = set()
    for path in _python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        docs = _docstrings(tree)
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and id(node) not in docs
                and pattern.search(node.value)
            ):
                found.add(_rel(path))
    assert found == set(REVIEWED_STRINGS), (
        sorted(found),
        "a new string naming an apt install is reviewed here before it ships",
    )


def _shell_commands(text):
    """The script's lines with continuations joined, comments dropped, and quoted messages removed (a quoted `$(...)` runs, so it stays)."""
    joined = re.sub(r"\\\n\s*", " ", text)
    for line in joined.splitlines():
        code = line.strip()
        if code.startswith("#"):
            continue
        code = re.sub(r"\"(?:[^\"\\]|\\.)*\"|'[^']*'", lambda m: m.group(0) if "$(" in m.group(0) else " ", code)
        if re.search(r"(?<![\w-])(apt-get|apt|_apt_get)(?![\w-]).*\binstall\b", code):
            yield line.strip()


def test_qm_every_apt_install_in_the_shell_refuses_to_remove_or_is_the_reviewed_one():
    """QM, D-X9."""
    scripts = [ROOT / "install.sh", ROOT / "uninstall.sh"]
    scripts += sorted((ROOT / "jen").rglob("*.sh")) + sorted((ROOT / "tools").rglob("*.sh"))
    seen = {"no-remove": [], "simulation": [], "guarded": []}
    for script in scripts:
        for command in _shell_commands(script.read_text(encoding="utf-8")):
            if "--no-remove" in command:
                seen["no-remove"].append(command)
            elif re.search(r"apt-get -s ", command):
                seen["simulation"].append(command)
            elif "install -y mariadb-server" in command and "DPkg::Pre-Install-Pkgs" in command:
                seen["guarded"].append(command)
            else:
                raise AssertionError(f"{script.name}: an apt install that may remove a package: {command}")
    assert [len(seen[k]) for k in ("no-remove", "simulation", "guarded")] == [1, 1, 1], seen
    # (Q291, A3-3) a machine with APT::Get::AutomaticRemove "true": apt refuses every --no-remove, and the installer stopped at its first package
    # and its local MariaDB install was refused on 26.04, where apt would then also remove two libraries nobody needs
    for kind, commands in seen.items():
        assert "-o APT::Get::AutomaticRemove=false" in commands[0], kind
        # (Q291, A6-3) a configuration file on the machine stays, also with force-confnew in dpkg's own settings; the dry run changes nothing
        keeps = [w in commands[0] for w in ("Dpkg::Options::=--refuse-confnew", "Dpkg::Options::=--force-confold")]
        assert keeps == [kind != "simulation"] * 2, kind


@pytest.fixture(scope="module")
def updater():
    return _load_module()


def _record(results):
    calls, answers = [], iter(results)

    def fake_run(argv, **kwargs):
        calls.append(list(argv))
        code, err = next(answers)
        return MagicMock(returncode=code, stderr=err, stdout="")

    return calls, fake_run


def test_qm_the_venv_install_carries_no_remove_on_the_retry_too(updater, tmp_path):
    """QM."""
    calls, fake_run = _record(
        [(100, "E: Unable to locate package"), (0, ""), (100, "E: Packages need to be removed but remove is disabled.")]
    )
    with (
        patch.object(updater, "_try_build_venv", return_value=False),
        patch.object(subprocess, "run", side_effect=fake_run),
    ):
        assert updater._build_venv_with_apt_recovery(str(tmp_path / "venv")) is False
    want = ["/usr/bin/apt-get", "install", "-y", "-qq", "--no-remove", "python3-venv", "python3-full"]
    assert calls == [want, ["/usr/bin/apt-get", "update", "-qq"], want]


def test_qm_a_plugins_packages_carry_no_remove_and_apts_refusal_is_the_reason(updater):
    """QM."""
    refusal = "E: Packages need to be removed but remove is disabled.\n"
    calls, fake_run = _record([(100, refusal), (0, ""), (100, refusal)])
    with patch.object(subprocess, "run", side_effect=fake_run):
        ok, detail = updater._apt_install_packages(["iputils-ping"])
    assert (ok, detail) == (False, "E: Packages need to be removed but remove is disabled.")
    want = ["/usr/bin/apt-get", "install", "-y", "-qq", "--no-remove", "iputils-ping"]
    assert calls == [want, ["/usr/bin/apt-get", "update", "-qq"], want]

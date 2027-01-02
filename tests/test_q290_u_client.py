"""
tests/test_q290_u_client.py
───────────────────────────
(Q290, row QH of the pass on 7.4.2) `install.sh` tested its database with `mysql` only. MariaDB.org's own packages,
installed without their recommends, bring `mariadb` and no `mysql`, so the installer said a working database could not
be reached and stopped. Every client call now goes through `_db_client` (`mysql`, else `mariadb`), and with neither the
installer says the client is missing and never that the database did not answer.
"""

import pathlib
import platform
import re
import shutil
import stat
import subprocess  # nosec B404 - git ls-files on this repository, list args
import textwrap

import pytest

from tests.test_layout import _run

ROOT = pathlib.Path(__file__).resolve().parent.parent
posix_only = pytest.mark.skipif(platform.system() == "Windows", reason="POSIX shell semantics required")

CLIENT = re.compile(r"(?<![\w./-])(mysql|mariadb|mysqldump|mariadb-dump)(?![\w./-])")
SUBPROCESS = re.compile(r"""(\[\s*|which\(\s*)["'](mysql|mariadb|mysqldump|mariadb-dump)["']""")


def _shipped_files():
    """Every tracked file that runs on an operator's machine: no tests, docs or CI."""
    if not shutil.which("git") or not (ROOT / ".git").exists():
        names = [p.relative_to(ROOT).as_posix() for p in ROOT.rglob("*") if p.is_file()]
    else:
        names = subprocess.run(  # nosec B603 B607
            ["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True
        ).stdout.splitlines()
    skip = ("tests/", "docs/", ".github/", "legacy/", "static/", ".git/", "pass/")
    return [ROOT / n for n in names if not n.startswith(skip)]


def _is_shell(path):
    if path.suffix == ".sh":
        return True
    try:
        with path.open("rb") as f:
            first = f.readline(80)
    except OSError:
        return False
    return first.startswith(b"#!") and first.rstrip().endswith(b"sh")


def _shell_words(line):
    """The line without its quoted strings and its comment: what is left are command words."""
    line = re.sub(r'"(\\.|[^"\\])*"', '""', line)
    line = re.sub(r"'[^']*'", "''", line)
    return re.sub(r"(^|\s)#.*$", r"\1", line)


def _bare_calls(text):
    out = []
    inside_resolver = False
    for number, line in enumerate(text.splitlines(), 1):
        if line.startswith("_db_client() {"):
            inside_resolver = True
        if inside_resolver:
            inside_resolver = line != "}"
            continue
        words = _shell_words(line)
        if re.search(r"\bsystemctl\b", words):  # the service is called mariadb too
            continue
        if CLIENT.search(words):
            out.append(f"{number}: {line.strip()}")
    return out


class TestNoShippedScriptNamesAClient:
    """QH: the whole tree, not a list of files."""

    def test_no_shell_script_calls_a_client_by_name(self):
        found = {}
        shells = [p for p in _shipped_files() if _is_shell(p)]
        assert ROOT / "install.sh" in shells and ROOT / "uninstall.sh" in shells, shells
        for path in shells:
            calls = _bare_calls(path.read_text(encoding="utf-8"))
            if calls:
                found[path.name] = calls
        assert not found, found

    def test_no_python_starts_a_client_by_name(self):
        found = []
        sources = [p for p in _shipped_files() if p.suffix == ".py" or p.name == "jen-kea-helper"]
        assert len(sources) > 100
        for path in sources:
            if SUBPROCESS.search(path.read_text(encoding="utf-8")):
                found.append(path.name)
        assert not found, found

    def test_the_sweep_sees_a_bare_call(self):
        """The control: the lines 7.4.2 had."""
        for line in (
            '    _run_logged_noargs "mysql root-socket probe" mysql -u root -e "SELECT 1;"',
            "    command -v mysql &>/dev/null || return 1",
            '        if mysql -u root -e "SELECT 1;" >> "$INSTALL_LOG" 2>&1; then',
            "    mariadb-dump jen > x",
        ):
            assert _bare_calls(line), line


def _box(tmp_path, clients, server=False):
    """PATH-independent: `command -v` answers for exactly these clients; each records how it was called."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    calls = tmp_path / "calls"
    calls.write_text("", encoding="utf-8")
    for name in clients:
        p = bindir / name
        p.write_text(f'#!/bin/sh\necho "{name} $*" >> "{calls}"\ncat >/dev/null 2>&1\nexit 0\n', encoding="utf-8")
        p.chmod(p.stat().st_mode | stat.S_IEXEC)
    has = " ".join(clients) + (" mariadbd" if server else "")
    prelude = textwrap.dedent(f"""
        export PATH="{bindir}:$PATH"
        INSTALL_LOG="{tmp_path / "install.log"}"
        command() {{
            if [[ "$1" == "-v" && ( "$2" == mysql || "$2" == mariadb || "$2" == mariadbd ) ]]; then
                [[ " {has} " == *" $2 "* ]]; return
            fi
            builtin command "$@"
        }}
    """)
    return prelude, calls


@posix_only
class TestTheClientThatIsThereIsUsed:
    """QH, D-U7."""

    @pytest.mark.parametrize(
        "clients,used", [(["mysql"], "mysql"), (["mariadb"], "mariadb"), (["mysql", "mariadb"], "mysql")]
    )
    def test_the_connection_test_the_probe_and_the_create(self, tmp_path, clients, used):
        prelude, calls = _box(tmp_path, clients)
        r = _run(
            tmp_path,
            prelude
            + textwrap.dedent("""
                test_mysql db.example jen pw jen && echo tested
                _jen_db_can_self_create localhost && echo probed
                JEN_DB_NAME=jen; JEN_DB_USER=jen; JEN_DB_PASS=pw
                _jen_db_create_now && echo created
            """),
        )
        assert "tested" in r.stdout and "probed" in r.stdout and "created" in r.stdout, r.stdout + r.stderr
        lines = calls.read_text(encoding="utf-8").splitlines()
        # (Q291, RX) four since 7.4.4: before it creates, the installer asks the server which hosts a user of that name already has
        assert len(lines) == 4 and all(x.startswith(used + " ") for x in lines), lines
        assert "FROM mysql.user" in lines[2] and lines[3] == used + " -u root", lines

    def test_with_neither_the_test_says_so_with_its_own_code(self, tmp_path):
        prelude, calls = _box(tmp_path, [])
        r = _run(tmp_path, prelude + "test_mysql db.example jen pw jen || echo rc=$?\n")
        assert "rc=2" in r.stdout and calls.read_text(encoding="utf-8") == "", r.stdout + r.stderr


@posix_only
class TestWithNoClientNothingSaysUnreachable:
    """QH, D-U8."""

    @pytest.mark.parametrize("server,package", [(False, "default-mysql-client-core"), (True, "mariadb-client")])
    def test_unattended_the_jen_database(self, tmp_path, server, package):
        prelude, _ = _box(tmp_path, [], server=server)
        r = _run(
            tmp_path,
            prelude
            + textwrap.dedent("""
                MODE_UNATTENDED=true; HAVE_TTY=false
                _connection_failure_choice "Jen database" "jen@db.example/jen" required
            """),
        )
        out = r.stdout + r.stderr
        assert r.returncode != 0 and "no database client on this machine (neither mysql nor mariadb)" in out, out
        assert f"sudo apt-get install --no-remove -o APT::Get::AutomaticRemove=false {package}" in out, out
        assert "Could not reach" not in out and "No usable database answered" not in out, out

    @pytest.mark.parametrize(
        "clients,stopped",
        [
            ([], "Installation stopped: the Jen database was not tested, because this machine has no database client."),
            (["mysql"], "Installation stopped: Jen needs its own database."),
        ],
        ids=["no-client", "control-a-client"],
    )
    def test_quitting_the_menu_does_not_say_the_database_is_missing(self, tmp_path, clients, stopped):
        """QY (`pass/q290/O/GATE-2.md`, a real 24.04 box whose database existed): with no client the last line said "Jen needs its own database. Create it with the SQL above"."""
        prelude, _ = _box(tmp_path, clients)
        r = _run(
            tmp_path,
            prelude
            + textwrap.dedent("""
                MODE_UNATTENDED=false; HAVE_TTY=true
                _ask() { echo "$3"; }; _ask_secret() { echo pw; }
                spinner_start() { :; }; spinner_stop() { :; }
                test_mysql() { return 1; }
                _jen_db_offer_create() { return 1; }
                _connection_failure_choice() { _RETRY_ACTION=quit; _JEN_DB_LOCAL_REFUSED=false; }
                _configure_jen_db
            """),
        )
        out = r.stdout + r.stderr
        assert r.returncode != 0 and stopped in out, out
        assert ("Jen needs its own database. Create it" in out) is bool(clients), out

    def test_the_sql_block_and_the_kea_database(self, tmp_path):
        prelude, _ = _box(tmp_path, [])
        r = _run(
            tmp_path,
            prelude
            + textwrap.dedent("""
                MODE_UNATTENDED=true; HAVE_TTY=false
                JEN_DB_HOST=db.example; JEN_DB_NAME=jen; JEN_DB_USER=jen; JEN_DB_PASS=pw
                _jen_db_offer_create || true
                spinner_start() { :; }; spinner_stop() { :; }
                ANSWERS[JEN_KEA_DB_HOST]=db.example
                _configure_kea_db
            """),
        )
        out = r.stdout + r.stderr
        assert out.count("neither mysql nor mariadb") == 2 and "CREATE DATABASE `jen`" in out, out
        assert "Could not connect" not in out and "Could not reach" not in out, out

    def test_with_a_client_the_old_words_stay(self, tmp_path):
        prelude, _ = _box(tmp_path, ["mysql"])
        r = _run(
            tmp_path,
            prelude
            + textwrap.dedent("""
                MODE_UNATTENDED=true; HAVE_TTY=false
                _connection_failure_choice "Jen database" "jen@db.example/jen" required
            """),
        )
        out = r.stdout + r.stderr
        assert "Could not reach Jen database (jen@db.example/jen)" in out and "neither" not in out, out

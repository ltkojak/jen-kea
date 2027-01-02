"""
tests/test_q291_u_installer.py
──────────────────────────────
(Q291, row RX of the pass on 7.4.3) A package that was removed and not purged is not installed. `install.sh` read "MariaDB
is installed" from `command -v mariadbd || dpkg -s mariadb-server`, and after `apt-get remove mariadb-server` both say yes
on Ubuntu 24.04 and 26.04: `dpkg -s` exits 0 for a package in the state `deinstall ok config-files` (`rc`), and
`/usr/sbin/mariadbd` belongs to `mariadb-server-core`, which that command leaves. The installer then said "MariaDB is
already installed on this machine", waited 30 seconds for a unit that is not there and failed the same way on the next run;
and the question to apt that 7.4.3 added (INSTALL-002) hung on the same test, so beside a running MySQL server it was not
asked.

  TestOneDefinitionOfInstalled     `_pkg_installed`: dpkg's own status words, the vector the helper and Jen's Python are held
                                   to (tests/vectors/q291_u_dpkg_status.json); never the exit code of `dpkg -s`
  TestIsAMariaDbServerHere         every state measured on Ubuntu 22.04, 24.04 and 26.04 (pass/q291/U/results/rx/), with the
                                   test of 7.4.3 as the control: it says yes where nothing can be started
  TestAptIsAskedInThatState        after the fix the installer reaches the question to apt: beside a MySQL server it refuses
                                   before the question (INSTALL-002's sentence is true again), on a machine with no server it
                                   installs with the guard
  TestTheWholeTree                 no `dpkg -s` anywhere whose exit code could be read as "installed", and `mariadbd` is
                                   looked for in two reviewed places only
  TestWhereTheLocalInstallCannotWork   D-U22: a server here whose root says no is said at once (no question, no 30 second wait), and a
                                   database the installer created is not created a second time (unattended that was a loop with no end)
  TestTheGuardDirectoryIsRemoved   (row RV) /tmp/jen-apt-guard.XXXXXX is gone however the installer ends: stopped during the apt run
                                   (the traps install.sh itself sets), an apt that fails, a guard that cannot be written
The stand-ins are `sh` scripts on PATH (`dpkg-query`, `dpkg`, `apt-get`), as in tests/test_q290_u_installer.py; the real
installer on the three releases is the report's own run.
"""

import json
import os
import pathlib
import platform
import re
import signal as signals
import stat
import subprocess  # nosec B404 - runs this tree's own install.sh functions under bash
import textwrap

import pytest

from tests.test_layout import _run, _sourceable

ROOT = pathlib.Path(__file__).resolve().parent.parent
INSTALL = ROOT / "install.sh"
STATUS = json.loads((ROOT / "tests" / "vectors" / "q291_u_dpkg_status.json").read_text(encoding="utf-8"))
SIMS = ROOT / "tests" / "vectors" / "q290_u_apt_sim"
RELEASES = ("22.04", "24.04", "26.04")
posix_only = pytest.mark.skipif(platform.system() == "Windows", reason="POSIX shell semantics required")

# what 7.4.3 asked (install.sh:1242 of v7.4.3), kept here as the control of every state below
OLD_TEST = "old_test() { command -v mariadbd &>/dev/null || dpkg -s mariadb-server &>/dev/null; }"

INSTALLED, REMOVED, NEVER = "install ok installed", "deinstall ok config-files", ""
# (state, dpkg's status of mariadb-server, of the versioned server package, where mariadbd is, which package owns that file, installed?, 7.4.3 said)
STATES = [
    ("installed (24.04, 26.04)", INSTALLED, NEVER, "/usr/sbin/mariadbd", "mariadb-server-core", True, True),
    (
        "installed (22.04: the metapackage and mariadb-server-10.6)",
        INSTALLED,
        INSTALLED,
        "/usr/sbin/mariadbd",
        "mariadb-server-core-10.6",
        True,
        True,
    ),
    ("never installed", NEVER, NEVER, "", "", False, False),
    ("removed, then autoremove (24.04, 26.04): rc and no mariadbd", REMOVED, NEVER, "", "", False, True),
    (
        "removed only (24.04, 26.04): rc, and mariadbd stays with mariadb-server-core",
        REMOVED,
        NEVER,
        "/usr/sbin/mariadbd",
        "mariadb-server-core",
        False,
        True,
    ),
    (
        "22.04: the metapackage removed, mariadb-server-10.6 still runs",
        NEVER,
        INSTALLED,
        "/usr/sbin/mariadbd",
        "mariadb-server-core-10.6",
        True,
        True,
    ),
    ("22.04: removed, then autoremove: mariadb-server-10.6 rc", NEVER, REMOVED, "", "", False, False),
    (
        "purged, and mariadb-server-core kept by hand",
        NEVER,
        NEVER,
        "/usr/sbin/mariadbd",
        "mariadb-server-core",
        False,
        True,
    ),
    (
        "a mariadbd no package owns (MariaDB's own archive, or a build)",
        NEVER,
        NEVER,
        "/usr/local/sbin/mariadbd",
        "",
        True,
        True,
    ),
    ("on hold", "hold ok installed", NEVER, "/usr/sbin/mariadbd", "mariadb-server-core", True, True),
    ("unpacked and not configured", "install ok unpacked", NEVER, "", "", False, True),
]


def _text(path):
    return path.read_text(encoding="utf-8").replace("\r\n", "\n")


def _box(tmp_path, server="", versioned="", mariadbd="", owner="", sim="", sim_rc=0):
    """A PATH of stand-ins that answer as dpkg and apt do. `dpkg-query -W -f '${Status}\\n' <names>` prints the status of each
    name it knows and exits 1 when it knows none; `dpkg -s` exits 0 for every package dpkg has a record of (installed OR
    removed-not-purged: that is the fault); `dpkg -S <file>` exits 0 when a package owns the file. `command -v mariadbd`
    answers for this box, whatever the machine that runs the test has."""
    bindir = tmp_path / "box"
    bindir.mkdir(exist_ok=True)
    calls = tmp_path / "calls"
    calls.write_text("", encoding="utf-8")
    recorded = tmp_path / "sim.txt"
    recorded.write_text(sim, encoding="utf-8")
    real = pathlib.Path(os.path.realpath(tmp_path)) / "root" / mariadbd.lstrip("/") if mariadbd else None
    if real is not None:
        real.parent.mkdir(parents=True, exist_ok=True)
        real.write_text("", encoding="utf-8")
    stubs = {
        "dpkg-query": textwrap.dedent(f"""
            printf '%s\n' "dpkg-query $*" >> "{calls}"
            found=1
            for name in "$@"; do
                case "$name" in
                    mariadb-server) [ -n "{server}" ] && {{ echo "{server}"; found=0; }} ;;
                    "mariadb-server-[0-9]*") [ -n "{versioned}" ] && {{ echo "{versioned}"; found=0; }} ;;
                esac
            done
            exit $found
        """),
        "dpkg": textwrap.dedent(f"""
            printf '%s\n' "dpkg $*" >> "{calls}"
            if [ "$1" = -s ]; then [ -n "{server}" ]; exit; fi
            if [ "$1" = -S ]; then [ -n "{owner}" ] && [ "$2" = "{real or ""}" ]; exit; fi
            exit 2
        """),
        "apt-get": f'if [ "$1" = -s ]; then cat "{recorded}"; exit {sim_rc}; fi\necho "apt-get $*" >> "{calls}"',
        "systemctl": f'echo "systemctl $*" >> "{calls}"',
        "mysql": "exit 0",
        "sleep": "exit 0",
        "seq": "echo 1",
    }
    for name, body in stubs.items():
        p = bindir / name
        p.write_text("#!/bin/sh\n" + body.strip() + "\n", encoding="utf-8")
        p.chmod(p.stat().st_mode | stat.S_IEXEC)
    answer = f'echo "{real}"; return 0' if real is not None else "return 1"
    prelude = textwrap.dedent(f"""
        export PATH="{bindir}:$PATH"
        unset JEN_DB_HOST JEN_DB_USER JEN_DB_PASS JEN_DB_NAME JEN_DB_INSTALL_LOCAL   # the suite's own database login
        INSTALL_LOG="{tmp_path / "install.log"}"
        command() {{ if [[ "$*" == "-v mariadbd" ]]; then {answer}; fi; builtin command "$@"; }}
        {OLD_TEST}
    """)
    return prelude, calls


def _function(name):
    text = _text(INSTALL)
    start = text.index(f"\n{name}() {{")
    return text[start : text.index("\n}\n", start)]


@posix_only
class TestOneDefinitionOfInstalled:
    @pytest.mark.parametrize(
        "words, installed", STATUS["words"], ids=[w[0] or "dpkg knows no such package" for w in STATUS["words"]]
    )
    def test_each_status_of_dpkg(self, tmp_path, words, installed):
        """The same rows the helper's `_dpkg_installed` and `kea_authoring.dpkg_installed` are held to (tests/test_q291_u_install_package.py)."""
        prelude, _ = _box(tmp_path, server=words)
        r = _run(
            tmp_path, prelude + '\nif _pkg_installed mariadb-server; then echo "says=yes"; else echo "says=no"; fi'
        )
        assert r.returncode == 0, r.stdout + r.stderr
        assert f"says={'yes' if installed else 'no'}" in r.stdout, r.stdout + r.stderr

    def test_it_asks_dpkg_query_for_the_status_and_never_dpkg_s(self, tmp_path):
        prelude, calls = _box(tmp_path, server=REMOVED)
        r = _run(tmp_path, prelude + '\nif _pkg_installed mariadb-server; then echo "rc=0"; else echo "rc=1"; fi')
        assert "rc=1" in r.stdout, r.stdout + r.stderr
        asked = calls.read_text(encoding="utf-8").splitlines()
        assert asked == ["dpkg-query -W -f ${Status}\\n mariadb-server"], asked

    def test_one_installed_package_among_the_names_is_a_yes_and_none_is_a_no(self, tmp_path):
        prelude, _ = _box(tmp_path, server=REMOVED, versioned=INSTALLED)
        r = _run(
            tmp_path,
            prelude
            + "\nif _pkg_installed mariadb-server 'mariadb-server-[0-9]*'; then echo both=0; fi\nif ! _pkg_installed mariadb-server; then echo one=1; fi",
        )
        assert "both=0" in r.stdout and "one=1" in r.stdout, r.stdout + r.stderr

    def test_a_dpkg_query_that_fails_is_a_no_and_does_not_end_the_installer(self, tmp_path):
        """`set -euo pipefail` is on in install.sh: the function must answer, never exit the script."""
        prelude, _ = _box(tmp_path)
        r = _run(
            tmp_path,
            "set -e\n" + prelude + '\nif _pkg_installed mariadb-server; then echo yes; else echo "went on"; fi',
        )
        assert r.returncode == 0 and "went on" in r.stdout, r.stdout + r.stderr

    def test_the_function_is_the_only_reader_of_dpkgs_status_in_the_installer(self):
        code = "\n".join(line.split("#", 1)[0] for line in _text(INSTALL).splitlines())
        assert code.count("dpkg-query") == 1 and "dpkg-query -W -f '${Status}\\n'" in _function("_pkg_installed")
        assert not re.search(r"dpkg\s+(-s|--status|-l|--list)\b", code), "the exit code of `dpkg -s` is never read"
        assert "apt list" not in code and "apt-cache policy" not in code


@posix_only
class TestIsAMariaDbServerHere:
    @pytest.mark.parametrize("state", STATES, ids=[s[0] for s in STATES])
    def test_each_state(self, tmp_path, state):
        _name, server, versioned, mariadbd, owner, installed, old_said = state
        prelude, _ = _box(tmp_path, server=server, versioned=versioned, mariadbd=mariadbd, owner=owner)
        r = _run(
            tmp_path,
            prelude
            + textwrap.dedent("""
                if _jen_db_mariadb_installed; then echo "now=yes"; else echo "now=no"; fi
                if old_test; then echo "old=yes"; else echo "old=no"; fi
            """),
        )
        assert r.returncode == 0, r.stdout + r.stderr
        assert f"now={'yes' if installed else 'no'}" in r.stdout, r.stdout + r.stderr
        assert f"old={'yes' if old_said else 'no'}" in r.stdout, (
            "the control: the box answers 7.4.3's test as the real machines did"
        )

    def test_the_states_the_pass_found_are_where_the_two_differ(self):
        differ = sorted(s[0] for s in STATES if s[5] != s[6])
        assert differ == sorted(
            [
                "removed, then autoremove (24.04, 26.04): rc and no mariadbd",
                "removed only (24.04, 26.04): rc, and mariadbd stays with mariadb-server-core",
                "purged, and mariadb-server-core kept by hand",
                "unpacked and not configured",
            ]
        ), (
            "in each of them 7.4.3 said 'already installed' and could start nothing; nowhere does the new test say yes where 7.4.3 said no"
        )
        assert not [s[0] for s in STATES if s[5] and not s[6]]

    def test_a_mariadbd_reached_through_a_link_is_judged_by_the_file_it_is(self, tmp_path):
        """`command -v` may answer /sbin/mariadbd on a merged /usr: dpkg knows the file by its real path."""
        prelude, calls = _box(tmp_path, mariadbd="/usr/sbin/mariadbd", owner="mariadb-server-core")
        link = tmp_path / "sbin-mariadbd"
        real = pathlib.Path(os.path.realpath(tmp_path)) / "root" / "usr" / "sbin" / "mariadbd"
        link.symlink_to(real)
        r = _run(
            tmp_path,
            prelude
            + f'\ncommand() {{ if [[ "$*" == "-v mariadbd" ]]; then echo "{link}"; return 0; fi; builtin command "$@"; }}\n'
            + 'if _jen_db_mariadb_installed; then echo "rc=0"; else echo "rc=1"; fi',
        )
        assert "rc=1" in r.stdout, r.stdout + r.stderr
        assert f"dpkg -S {real}" in calls.read_text(encoding="utf-8")


def _recorded(release, state):
    return _text(SIMS / f"{release}-{state}.txt")


@posix_only
class TestAptIsAskedInThatState:
    """D-U22: with MariaDB removed and not purged the installer reaches apt's dry run, so INSTALL-002 judges it."""

    @pytest.mark.parametrize("release", RELEASES)
    @pytest.mark.parametrize("left", ["", "/usr/sbin/mariadbd"], ids=["after autoremove", "mariadbd left behind"])
    def test_beside_a_mysql_server_it_refuses_and_names_the_server(self, tmp_path, release, left):
        prelude, calls = _box(
            tmp_path, server=REMOVED, mariadbd=left, owner="mariadb-server-core", sim=_recorded(release, "mysqlserver")
        )
        r = _run(
            tmp_path,
            prelude
            + textwrap.dedent("""
                if _jen_db_local_install_allowed; then echo "verdict=go"; else echo "verdict=refuse"; fi
                echo "not=[$_JEN_DB_NOT_ALLOWED]"
                if old_test; then echo "old=skips-apt"; fi
            """),
        )
        assert "verdict=refuse" in r.stdout and "mysql-server" in r.stdout.split("not=[", 1)[1], r.stdout + r.stderr
        assert "old=skips-apt" in r.stdout, "the control: 7.4.3's test returned before apt was asked"
        assert "apt-get" not in calls.read_text(encoding="utf-8"), "a dry run only"

    @pytest.mark.parametrize("release", RELEASES)
    def test_the_question_is_not_put_beside_a_mysql_server(self, tmp_path, release):
        prelude, calls = _box(tmp_path, server=REMOVED, sim=_recorded(release, "mysqlserver"))
        asked = tmp_path / "asked"
        r = _run(
            tmp_path,
            prelude
            + textwrap.dedent(f"""
                MODE_UNATTENDED=false; HAVE_TTY=true
                JEN_DB_HOST=localhost; JEN_DB_NAME=jen; JEN_DB_USER=jen; JEN_DB_PASS=pw
                _jen_db_can_self_create() {{ return 1; }}
                prompt_yn() {{ echo "$1" >> "{asked}"; echo y; }}
                if _jen_db_offer_create; then echo "offer-rc=0"; else echo "offer-rc=1"; fi
            """),
        )
        assert "offer-rc=1" in r.stdout, r.stdout + r.stderr
        assert not asked.exists(), "INSTALL-002: before it offers, it asks apt"
        assert "The installer will not install MariaDB here" in r.stdout
        text = calls.read_text(encoding="utf-8")
        assert "apt-get" not in text and "systemctl" not in text, text

    @pytest.mark.parametrize("left", ["", "/usr/sbin/mariadbd"], ids=["after autoremove", "mariadbd left behind"])
    def test_with_no_server_it_installs_with_the_guard_and_does_not_say_already_installed(self, tmp_path, left):
        prelude, calls = _box(
            tmp_path, server=REMOVED, mariadbd=left, owner="mariadb-server-core", sim=_recorded("24.04", "clean")
        )
        r = _run(tmp_path, prelude + '\nif _jen_db_install_local; then echo "rc=0"; else echo "rc=1"; fi')
        out, text = r.stdout + r.stderr, calls.read_text(encoding="utf-8")
        assert "rc=0" in r.stdout and "MariaDB installed" in out, out
        assert "already installed" not in out, out
        line = next(ln for ln in text.splitlines() if ln.startswith("apt-get install"))
        assert "mariadb-server" in line and "DPkg::Pre-Install-Pkgs::=" in line, line
        assert text.index("apt-get install") < text.index("systemctl enable --now mariadb")

    def test_an_installed_server_is_started_and_apt_is_not_run(self, tmp_path):
        prelude, calls = _box(tmp_path, server=INSTALLED, mariadbd="/usr/sbin/mariadbd", owner="mariadb-server-core")
        r = _run(tmp_path, prelude + '\nif _jen_db_install_local; then echo "rc=0"; else echo "rc=1"; fi')
        text = calls.read_text(encoding="utf-8")
        assert "rc=0" in r.stdout and "MariaDB is already installed on this machine" in r.stdout, r.stdout + r.stderr
        assert "apt-get" not in text and "systemctl enable --now mariadb" in text, text


DENIED = "ERROR 1045 (28000): Access denied for user 'root'@'localhost' (using password: NO)"
DOWN = "ERROR 2002 (HY000): Can't connect to local server through socket '/run/mysqld/mysqld.sock' (2)"


def _dbbox(tmp_path, root="ok", after_start="", login="fail", hosts="", server=INSTALLED, sim=""):
    """A machine whose database server answers as the real ones did in the report's runs. `root` is what root's socket login gets: `ok`, `denied`
    (the server's own error 1045) or `down` (nothing listens: 2002); `after_start` is what it gets once `systemctl enable --now mariadb` has run.
    `login` is what Jen's own login gets, `hosts` the hosts a user of Jen's name has on the server before anything is created."""
    prelude, calls = _box(tmp_path, server=server, sim=sim)
    mode, sql = tmp_path / "root-mode", tmp_path / "sql"
    mode.write_text(root, encoding="utf-8")
    sql.write_text("", encoding="utf-8")
    stubs = {
        "mysql": textwrap.dedent(f"""
            printf '%s\n' "mysql $*" | sed "s/-p[^ ]*/-p<password>/" >> "{calls}"
            case "$*" in
                *"-u root"*) ;;
                *) [ "{login}" = ok ]; exit ;;
            esac
            case "$(cat "{mode}")" in
                denied) echo "{DENIED}" >&2; exit 1 ;;
                down) echo "{DOWN}" >&2; exit 1 ;;
            esac
            case "$*" in
                *"FROM mysql.user"*) [ -n "{hosts}" ] && printf '%s\n' {hosts}; exit 0 ;;
                *"SELECT 1"*) exit 0 ;;
            esac
            if [ -e "{tmp_path / "create-fails"}" ]; then
                rm "{tmp_path / "create-fails"}"; echo "ERROR 1030 (HY000): the test's create failed" >&2; exit 1
            fi
            cat >> "{sql}"
        """),
        "systemctl": f'echo "systemctl $*" >> "{calls}"\n[ -n "{after_start}" ] && printf %s "{after_start}" > "{mode}"\nexit 0',
        "sleep": f'echo "sleep $*" >> "{calls}"',
        "seq": "echo 1 2 3",
    }
    for name, body in stubs.items():
        p = tmp_path / "box" / name
        p.write_text("#!/bin/sh\n" + body.strip() + "\n", encoding="utf-8")
        p.chmod(p.stat().st_mode | stat.S_IEXEC)
    prelude += textwrap.dedent(f"""
        asked="{tmp_path / "asked"}"
        prompt_yn() {{ echo "$1" >> "$asked"; echo y; }}
        JEN_DB_HOST=localhost; JEN_DB_NAME=jen; JEN_DB_USER=jen; JEN_DB_PASS=secret-of-the-test
    """)
    return prelude, calls, sql


# a person at a terminal; the spinner draws on /dev/tty, which a test run does not have
TTY = 'MODE_UNATTENDED=false; HAVE_TTY=true\nspinner_start() { info "$1"; }\nspinner_stop() { :; }\n'
OPTED_IN = 'MODE_UNATTENDED=true; HAVE_TTY=false; ANSWERS[JEN_DB_INSTALL_LOCAL]="yes"\n'
OFFER = '\nif _jen_db_offer_create; then echo "offer-rc=0"; else echo "offer-rc=1"; fi\n'


@posix_only
class TestWhereTheLocalInstallCannotWork:
    """D-U22. Each state is one the real installer was run in on Ubuntu 22.04, 24.04 and 26.04 (the report's cells `secured`, `rcrootpw`, `rcdata`)."""

    @pytest.mark.parametrize("who", [TTY, OPTED_IN], ids=["a person", "unattended with the opt-in"])
    def test_a_running_server_whose_root_says_no(self, tmp_path, who):
        """`secured`: MariaDB runs and root has a password. 7.4.3 asked "Install MariaDB on this machine ...?", and `y` waited 30 seconds for nothing."""
        prelude, calls, sql = _dbbox(tmp_path, root="denied")
        r = _run(tmp_path, prelude + who + OFFER)
        out, text = r.stdout + r.stderr, calls.read_text(encoding="utf-8")
        assert "offer-rc=1" in r.stdout, out
        assert "does not let root in over its unix socket" in out and "sudo mariadb -u root -p" in out, out
        assert "CREATE DATABASE `jen`;" in r.stdout, "the SQL the sentence points at is printed"
        assert not (tmp_path / "asked").exists(), "the question is not asked"
        assert "apt-get" not in text and "systemctl" not in text and "sleep" not in text, text
        assert "within 30 seconds" not in out and "could not be installed" not in out, out
        assert sql.read_text(encoding="utf-8") == ""

    @pytest.mark.parametrize("who", [TTY, OPTED_IN], ids=["a person", "unattended with the opt-in"])
    def test_data_of_an_earlier_installation_in_which_root_has_a_password(self, tmp_path, who):
        """`rcrootpw`: MariaDB removed and not purged, nothing runs. It is installed and started, the old data answers root with 1045, and that is
        said at once: no second try and no wait."""
        prelude, calls, sql = _dbbox(
            tmp_path, root="down", after_start="denied", server=REMOVED, sim=_recorded("24.04", "clean")
        )
        r = _run(tmp_path, prelude + who + OFFER)
        out, text = r.stdout + r.stderr, calls.read_text(encoding="utf-8")
        assert "offer-rc=1" in r.stdout and "MariaDB installed" in out, out
        assert "apt-get install -y mariadb-server" in text and "systemctl enable --now mariadb" in text, text
        assert (
            "does not let root in over its unix socket" in out and "kept in the data of an earlier installation" in out
        ), out
        assert "sleep" not in text and "within 30 seconds" not in out and "could not be installed" not in out, out
        assert "CREATE DATABASE `jen`;" in r.stdout and sql.read_text(encoding="utf-8") == ""

    def test_a_server_that_does_not_answer_is_still_waited_for(self, tmp_path):
        """The control of the two above, and 7.4.3's own sentence: only the server's refusal ends the wait."""
        prelude, calls, _sql = _dbbox(tmp_path, root="down", server=INSTALLED)
        r = _run(tmp_path, prelude + OPTED_IN + OFFER)
        out = r.stdout + r.stderr
        assert "offer-rc=1" in r.stdout and "did not accept a root-socket connection within 30 seconds" in out, out
        assert calls.read_text(encoding="utf-8").count("sleep 1") == 3, (
            "every round of the wait (the stand-in for seq gives three)"
        )
        assert "does not let root in" not in out

    @pytest.mark.parametrize("said", [DENIED, DENIED.replace("1045 (28000)", "1698 (28000)")])
    def test_only_the_servers_own_refusal_counts(self, tmp_path, said):
        prelude, _calls, _sql = _dbbox(tmp_path, root="denied")
        (tmp_path / "box" / "mysql").write_text(f'#!/bin/sh\necho "{said}" >&2\nexit 1\n', encoding="utf-8")
        r = _run(tmp_path, prelude + 'if _jen_db_root_refused; then echo "refused=yes"; else echo "refused=no"; fi')
        assert "refused=yes" in r.stdout, r.stdout + r.stderr

    @pytest.mark.parametrize(
        "said, rc",
        [
            (DOWN, 1),
            ("", 0),
            ("ERROR 1045 is a number this line only quotes", 0),
            ("mysql: unknown option", 1),
            ("Warning: ERROR 1045 (28000)", 1),
        ],
    )
    def test_anything_else_is_not_a_refusal(self, tmp_path, said, rc):
        prelude, _calls, _sql = _dbbox(tmp_path)
        (tmp_path / "box" / "mysql").write_text(f'#!/bin/sh\necho "{said}" >&2\nexit {rc}\n', encoding="utf-8")
        r = _run(tmp_path, prelude + 'if _jen_db_root_refused; then echo "refused=yes"; else echo "refused=no"; fi')
        assert "refused=no" in r.stdout, r.stdout + r.stderr

    def test_with_no_client_nothing_is_called_a_refusal(self, tmp_path):
        prelude, _calls, _sql = _dbbox(tmp_path, root="denied")
        r = _run(
            tmp_path,
            prelude
            + '_db_client() { return 1; }\nif _jen_db_root_refused; then echo "refused=yes"; else echo "refused=no"; fi',
        )
        assert "refused=no" in r.stdout, r.stdout + r.stderr

    def test_a_user_that_was_there_keeps_its_password_and_the_second_time_it_is_said(self, tmp_path):
        """`rcdata`: the data of an earlier Jen holds a user `jen` with another password. The first time the database is made; the login still
        fails; the second time nothing is sent and the way out is printed."""
        prelude, calls, sql = _dbbox(tmp_path, root="ok", hosts="% localhost")
        r = _run(tmp_path, prelude + OPTED_IN + OFFER + OFFER)
        out = r.stdout + r.stderr
        assert r.stdout.count("offer-rc=0") == 1 and r.stdout.count("offer-rc=1") == 1, out
        assert r.stdout.index("offer-rc=0") < r.stdout.index("offer-rc=1")
        assert "the user 'jen' was already on this server: its password is left as it is" in r.stdout, out
        assert sql.read_text(encoding="utf-8").count("CREATE USER IF NOT EXISTS 'jen'@'%'") == 1, "sent once"
        assert "A user 'jen' was already on this server when the installer went to create it" in out, out
        assert (
            "ALTER USER 'jen'@'%' IDENTIFIED BY 'yourpassword';" in out
            and "ALTER USER 'jen'@'localhost' IDENTIFIED BY 'yourpassword';" in out
        )
        assert "secret-of-the-test" not in out + calls.read_text(encoding="utf-8"), "the password is in no line"

    def test_a_host_name_the_installer_will_not_print_is_left_out(self, tmp_path):
        prelude, _calls, _sql = _dbbox(tmp_path, root="ok", hosts="% 'x;y'")
        r = _run(tmp_path, prelude + OPTED_IN + OFFER + OFFER)
        out = r.stdout + r.stderr
        assert out.count("ALTER USER") == 1 and "ALTER USER 'jen'@'%'" in out, out

    def test_a_user_the_installer_made_and_a_login_that_still_fails(self, tmp_path):
        prelude, _calls, sql = _dbbox(tmp_path, root="ok", hosts="")
        r = _run(tmp_path, prelude + OPTED_IN + OFFER + OFFER)
        out = r.stdout + r.stderr
        assert "Database and user created" in r.stdout and r.stdout.count("offer-rc=1") == 1, out
        assert "It does not create them a second time." in out and "ALTER USER" not in out, out
        assert sql.read_text(encoding="utf-8").count("CREATE DATABASE IF NOT EXISTS") == 1

    def test_a_create_that_failed_is_not_remembered_as_done(self, tmp_path):
        """(Q291 round 2, N6) The create fails once (a full disk, a server that is just starting). The next try creates: it is not told that the
        database is already there, and the way out for a user that kept its password is not printed."""
        prelude, _calls, sql = _dbbox(tmp_path, root="ok", hosts="")
        (tmp_path / "create-fails").write_text("", encoding="utf-8")
        r = _run(tmp_path, prelude + OPTED_IN + OFFER + OFFER)
        out = r.stdout + r.stderr
        assert "Could not create the database" in out and not (tmp_path / "create-fails").exists(), out
        assert r.stdout.index("offer-rc=1") < r.stdout.index("offer-rc=0"), out
        assert "It does not create them a second time." not in out, out
        assert sql.read_text(encoding="utf-8").count("CREATE DATABASE IF NOT EXISTS") == 1

    def test_other_values_are_created_for(self, tmp_path):
        """The way out "a user name that is not on the server", done: the same run creates for the new name."""
        prelude, _calls, sql = _dbbox(tmp_path, root="ok", hosts="")
        r = _run(tmp_path, prelude + OPTED_IN + OFFER + "JEN_DB_USER=jen2" + OFFER + OFFER)
        assert r.stdout.count("offer-rc=0") == 2 and r.stdout.count("offer-rc=1") == 1, r.stdout + r.stderr
        text = sql.read_text(encoding="utf-8")
        assert (
            text.count("CREATE USER IF NOT EXISTS 'jen'@'%'") == 1
            and text.count("CREATE USER IF NOT EXISTS 'jen2'@'%'") == 1
        )

    LOOP = textwrap.dedent("""
        test_mysql() { return 1; }
        made=0
        eval "real_$(declare -f _jen_db_create_now)"
        _jen_db_create_now() { made=$((made + 1)); if [[ $made -gt 4 ]]; then echo "LOOPING made=$made"; exit 9; fi; real__jen_db_create_now; }
        set +e
        ( set -e; _configure_jen_db )
        echo "ended rc=$?"
    """)

    def test_the_unattended_run_ends(self, tmp_path):
        """The whole loop of the installer (`_configure_jen_db`) with a login that never works: it created once and stopped with the reason."""
        prelude, _calls, sql = _dbbox(tmp_path, root="ok", hosts="%")
        r = _run(tmp_path, prelude + OPTED_IN + self.LOOP)
        out = r.stdout + r.stderr
        assert "ended rc=1" in r.stdout and "LOOPING" not in out, out
        assert sql.read_text(encoding="utf-8").count("CREATE DATABASE IF NOT EXISTS") == 1
        assert "The installer did not create the database and the user a second time (see above)" in out, out
        assert "run the SQL above as root" not in out, "advice that would change nothing here"
        assert "Jen database is required" in out

    def test_the_control_without_the_memory_it_creates_again_and_again(self, tmp_path):
        """What 7.4.3 does on such a server (and what this release would do from the removed-not-purged state without the guard)."""
        prelude, _calls, _sql = _dbbox(tmp_path, root="ok", hosts="%")
        r = _run(tmp_path, prelude + OPTED_IN + "_jen_db_created_here() { return 1; }\n" + self.LOOP)
        assert "LOOPING made=5" in r.stdout and "ended rc=9" in r.stdout, r.stdout + r.stderr

    @pytest.mark.parametrize(
        "state, advice",
        [
            ({"root": "denied"}, "A database server on this machine does not let the installer in (see above)"),
            ({"root": "down", "server": NEVER}, "Set JEN_DB_INSTALL_LOCAL=yes"),
            ({"root": "ok"}, "A MariaDB on this machine accepts root over its socket"),
        ],
        ids=["root says no", "no server (as 7.4.3)", "root gets in (as 7.4.3)"],
    )
    def test_the_advice_of_an_unattended_run_fits_the_machine(self, tmp_path, state, advice):
        prelude, _calls, _sql = _dbbox(tmp_path, sim=_recorded("24.04", "clean"), **state)
        r = _run(
            tmp_path,
            prelude
            + 'MODE_UNATTENDED=true; HAVE_TTY=false\nset +e\n( set -e; _connection_failure_choice "Jen database" "jen@localhost/jen" required )\necho "rc=$?"',
        )
        out = r.stdout + r.stderr
        assert "rc=1" in r.stdout and advice in out, out
        assert (
            sum(
                a in out
                for a in (
                    "Set JEN_DB_INSTALL_LOCAL=yes",
                    "accepts root over its socket",
                    "does not let the installer in (see above)",
                )
            )
            == 1
        )

    @pytest.mark.parametrize(
        "created, stopped",
        [
            (
                True,
                "Installation stopped: Jen's database is there and the login to it fails. Do what the installer says above, then run it again.",
            ),
            (False, "Installation stopped: Jen needs its own database. Create it with the SQL above"),
        ],
        ids=["created in this run", "control: not created (as 7.4.3)"],
    )
    def test_quitting_the_menu_after_a_create_does_not_say_create_it(self, tmp_path, created, stopped):
        prelude, _calls, _sql = _dbbox(tmp_path, root="ok", hosts="%")
        r = _run(
            tmp_path,
            prelude
            + TTY
            + textwrap.dedent(f"""
                _ask() {{ echo "$3"; }}; _ask_secret() {{ echo pw; }}
                test_mysql() {{ return 1; }}
                _jen_db_offer_create() {{ return 1; }}
                _connection_failure_choice() {{ _RETRY_ACTION=quit; _JEN_DB_LOCAL_REFUSED=true; }}
                {'_JEN_DB_CREATED_FOR="localhost/jen/jen"' if created else ":"}
                set +e
                ( set -e; _configure_jen_db )
                echo "ended rc=$?"
            """),
        )
        out = r.stdout + r.stderr
        assert "ended rc=1" in r.stdout and stopped in out, out
        assert ("Create it with the SQL above" in out) is (not created), out

    def test_the_menu_does_not_offer_an_install_that_changes_nothing(self):
        body = _function("_connection_failure_choice")
        assert (
            'if [[ "$offer_local" == "true" ]] && { _jen_db_created_here || _jen_db_root_refused; }; then\n        offer_local=false'
            in body
        )
        assert body.index("! _jen_db_local_install_allowed; then\n        offer_local=false") < body.index(
            "_jen_db_created_here || _jen_db_root_refused"
        )

    def test_the_refusal_of_install_002_comes_first(self):
        """R2 for row RW: beside a MySQL server the sentence is INSTALL-002's, as in 7.4.3, whatever that server's root says."""
        body = _function("_jen_db_offer_create")
        assert (
            body.index("if ! _jen_db_local_install_allowed; then")
            < body.index("elif _jen_db_root_refused; then")
            < body.index("prompt_yn")
        )

    @pytest.mark.parametrize("release", RELEASES)
    def test_beside_a_mysql_server_whose_root_says_no_the_sentence_is_install_002s(self, tmp_path, release):
        prelude, calls, _sql = _dbbox(tmp_path, root="denied", server=REMOVED, sim=_recorded(release, "mysqlserver"))
        r = _run(tmp_path, prelude + TTY + OFFER)
        out = r.stdout + r.stderr
        assert "offer-rc=1" in r.stdout and "The installer will not install MariaDB here" in out, out
        assert "does not let root in over its unix socket" not in out and not (tmp_path / "asked").exists()
        assert "apt-get install" not in calls.read_text(encoding="utf-8")


def _traps():
    """The trap lines of install.sh itself (tests/test_layout.py's `_sourceable` strips them so that sourcing runs nothing)."""
    return [line for line in _text(INSTALL).splitlines() if line.startswith("trap ")]


@posix_only
class TestTheGuardDirectoryIsRemoved:
    """Row RV of the pass on 7.4.3: Ctrl-C during the apt run left /tmp/jen-apt-guard.XXXXXX behind."""

    def _stopped(self, tmp_path, traps, signal):
        """The installer's own install function under the given traps; the stand-in for apt-get sends the installer a signal while it "runs"."""
        prelude, calls = _box(tmp_path, sim=_recorded("24.04", "clean"))
        seen = tmp_path / "seen"
        apt = tmp_path / "box" / "apt-get"
        apt.write_text(
            "#!/bin/sh\n"
            f'if [ "$1" = -s ]; then cat "{tmp_path / "sim.txt"}"; exit 0; fi\n'
            f'for a in "$@"; do case "$a" in DPkg::Pre-Install-Pkgs::=*) g="${{a#*=. }}"; echo "${{g%/guard}}" > "{seen}"; [ -f "$g" ] && echo there >> "{seen}";; esac; done\n'
            f'kill -{signal} "$JEN_TEST_INSTALLER_PID"\nsleep 1\nexit 0\n',
            encoding="utf-8",
        )
        script = "\n".join(
            [
                prelude,
                "rollback() { echo rolled-back; }",
                "export JEN_TEST_INSTALLER_PID=$$",
                *traps,
                '_jen_db_install_local; echo "went-on rc=$?"',
            ]
        )
        # a run started in the background of a shell without job control ignores SIGINT, and bash cannot trap a signal that was ignored when it
        # started: the test gives its bash the default, which is what a person's terminal gives the installer
        full = f'set -uo pipefail\nsource "{_sourceable(tmp_path)}" >/dev/null 2>&1\n{script}\n'
        r = subprocess.run(  # nosec B603 B607
            ["bash", "-c", full],
            capture_output=True,
            text=True,
            preexec_fn=lambda: signals.signal(signals.SIGINT, signals.SIG_DFL),
        )
        lines = seen.read_text(encoding="utf-8").split()
        assert lines[1:] == ["there"], "the stand-in saw the guard file apt was handed"
        return r, pathlib.Path(lines[0])

    @pytest.mark.parametrize("signal", ["INT", "TERM"])
    def test_stopped_during_the_apt_run(self, tmp_path, signal):
        r, guard = self._stopped(tmp_path, _traps(), signal)
        assert r.returncode == 1 and "Installer interrupted." in r.stdout + r.stderr, r.stdout + r.stderr
        assert "rolled-back" in r.stdout and "went-on" not in r.stdout
        assert str(guard).startswith("/tmp/jen-apt-guard.") and not guard.exists(), guard

    def test_the_control_with_the_traps_of_7_4_3_the_directory_stays(self, tmp_path):
        old = [t.replace("; _jen_db_remove_apt_guard", "") for t in _traps()]
        assert old != _traps() and "trap 'spinner_stop' EXIT" in old
        r, guard = self._stopped(tmp_path, old, "INT")
        try:
            assert r.returncode == 1 and guard.is_dir() and (guard / "guard").is_file(), "what the pass found on 7.4.3"
        finally:
            (guard / "guard").unlink()
            guard.rmdir()

    def test_the_traps_are_the_two_the_installer_had_and_exit_removes_the_guard(self):
        traps = _traps()
        assert traps == [
            "trap 'spinner_stop; err \"Installer interrupted.\"; rollback; exit 1' INT TERM",
            "trap 'spinner_stop; _jen_db_remove_apt_guard' EXIT",
        ], traps

    def test_an_apt_that_fails_and_one_that_works_leave_no_directory(self, tmp_path):
        for rc in (1, 0):
            prelude, calls = _box(tmp_path, sim=_recorded("24.04", "clean"))
            apt = tmp_path / "box" / "apt-get"
            apt.write_text(
                f'#!/bin/sh\nif [ "$1" = -s ]; then cat "{tmp_path / "sim.txt"}"; exit 0; fi\necho "apt-get $*" >> "{calls}"\nexit {rc}\n',
                encoding="utf-8",
            )
            r = _run(
                tmp_path,
                prelude
                + '\nif _jen_db_install_local; then rc=0; else rc=1; fi\necho "rc=$rc left=[$_JEN_DB_APT_GUARD_DIR]"',
            )
            line = next(ln for ln in calls.read_text(encoding="utf-8").splitlines() if ln.startswith("apt-get install"))
            guard = pathlib.Path(line.split("::=. ", 1)[1].split(" ", 1)[0]).parent
            assert f"rc={rc} left=[]" in r.stdout, r.stdout + r.stderr
            assert str(guard).startswith("/tmp/jen-apt-guard.") and not guard.exists(), guard

    def test_a_guard_that_cannot_be_written_leaves_no_directory_and_apt_is_not_run(self, tmp_path):
        prelude, calls = _box(tmp_path, sim=_recorded("24.04", "clean"))
        made = tmp_path / "made"
        r = _run(
            tmp_path,
            prelude
            + f'\n_jen_db_write_apt_guard() {{ echo "$1" > "{made}"; return 1; }}\n'
            + 'if _jen_db_install_local; then rc=0; else rc=1; fi\necho "rc=$rc left=[$_JEN_DB_APT_GUARD_DIR]"',
        )
        assert "rc=1 left=[]" in r.stdout and "Could not write the guard" in r.stdout + r.stderr, r.stdout + r.stderr
        guard = pathlib.Path(made.read_text(encoding="utf-8").strip())
        assert str(guard).startswith("/tmp/jen-apt-guard.") and not guard.exists(), guard
        assert "apt-get install" not in calls.read_text(encoding="utf-8")

    @pytest.mark.parametrize("path", ["", "/", "/tmp", "/tmp/jen-apt-guard.", "/etc/jen", "/tmp/somebody-elses"])
    def test_only_a_directory_the_installer_made_is_ever_removed(self, tmp_path, path):
        """The function removes with `rm -rf`: it acts only on a path of the form mktemp gave it."""
        keep = tmp_path / "keep"
        keep.mkdir()
        rm = tmp_path / "rm-calls"
        prelude, _ = _box(tmp_path)
        r = _run(
            tmp_path,
            prelude
            + f'\nrm() {{ echo "rm $*" >> "{rm}"; }}\n_JEN_DB_APT_GUARD_DIR="{path}"\n_jen_db_remove_apt_guard; echo "rc=$? left=[$_JEN_DB_APT_GUARD_DIR]"',
        )
        assert "rc=0 left=[]" in r.stdout, r.stdout + r.stderr
        assert not rm.exists(), rm.read_text(encoding="utf-8")


# every `dpkg -s` of the tree: none is in a shipped script; each of these says why its exit code is not "installed"
REVIEWED_DPKG_S = {
    ".github/workflows/tests.yml": (
        3,
        "the CI's own assertions on a runner it has just purged ('apt-get purge') or just installed on",
    ),
    "install.sh": (1, "the comment of _pkg_installed that says why the exit code is never the question"),
    "jen/services/kea_authoring.py": (1, "the docstring of dpkg_installed, the same sentence"),
    "tests/test_install_database.py": (1, "a needle: the CI job named above must carry its assertion"),
    "tests/test_q291_u_install_package.py": (1, "a docstring that names the fault"),
}
_DPKG_S = re.compile(r"(?<![\w-])dpkg +(-s|--status)(?![\w-])")
# where the installer may look for the `mariadbd` command, and what each look decides
REVIEWED_MARIADBD = {
    "_db_no_client_text": "which family's CLIENT to suggest (a MariaDB server's files are here: MySQL's client cannot sit beside them); installs nothing",
    "_jen_db_mariadb_installed": "a server no package owns (dpkg -S finds no owner): the one state dpkg cannot know",
}


def _tree_files():
    skip = {".git", "__pycache__", "node_modules", ".ruff_cache", ".pytest_cache", "pass", ".venv", "venv"}
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file() or skip & set(path.relative_to(ROOT).parts):
            continue
        yield path


class TestTheWholeTree:
    def test_no_dpkg_s_outside_the_reviewed_places(self):
        """The whole tree, never a file list (D-U20): a new `dpkg -s` fails here until it is placed, with the reason its exit code is not read as
        "installed". CHANGELOG.md and docs/release-history tell the history of the fault, and docs/SAFETY_INVARIANTS.md states this rule in words: they run
        nothing, nobody types from them, and they are skipped by name. Every page a person types from is read."""
        found = {}
        for path in _tree_files():
            rel = path.relative_to(ROOT).as_posix()
            if (
                rel in ("CHANGELOG.md", "docs/SAFETY_INVARIANTS.md")
                or rel.startswith("docs/release-history/")
                or rel == "tests/test_q291_u_installer.py"
            ):
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            n = len(_DPKG_S.findall(text))
            if n:
                found[rel] = n
        expected = {rel: n for rel, (n, _why) in REVIEWED_DPKG_S.items()}
        assert found == expected, f"a `dpkg -s` that is not reviewed (ask dpkg-query for the status instead): {found}"

    def test_no_shipped_script_reads_the_exit_code_of_dpkg_s(self):
        for name in ("install.sh", "uninstall.sh", "jen-update-root.py", "jen-kea-helper", "run.py"):
            code = "\n".join(line.split("#", 1)[0] for line in _text(ROOT / name).splitlines())
            assert not _DPKG_S.search(code), name

    def test_mariadbd_is_looked_for_in_the_reviewed_functions_only(self):
        text = _text(INSTALL)
        code = "\n".join(line.split("#", 1)[0] for line in text.splitlines())
        assert code.count("command -v mariadbd") == len(REVIEWED_MARIADBD) == 2
        for name in REVIEWED_MARIADBD:
            body = "\n".join(line.split("#", 1)[0] for line in _function(name).splitlines())
            assert body.count("command -v mariadbd") == 1, name
        assert "command -v mysqld" not in code

    def test_the_two_callers_of_the_test_are_the_ones_that_were_there(self):
        """R10: who calls `_jen_db_mariadb_installed`: the dry-run verdict (which returns early for an installed server) and the install itself."""
        code = "\n".join(line.split("#", 1)[0] for line in _text(INSTALL).splitlines())
        calls = re.findall(r"^(.*\b_jen_db_mariadb_installed\b.*)$", code, re.M)
        assert [c.strip() for c in calls] == [
            "_jen_db_mariadb_installed() {",
            "_jen_db_mariadb_installed && return 0",
            "if ! _jen_db_mariadb_installed; then",
        ], calls


@posix_only
class TestADatabaseServerWithoutUtf8mb4:
    """(P3-5) A server set to latin1 refuses the first arrow of a migration's name with error 1366. The database made again with CHARACTER SET utf8mb4 is the way out; ALTER DATABASE is not, the
    tables of the first try keep theirs (both run on MariaDB 11.8 with `--character-set-server=latin1`: pass/q291/U/scripts/latin1.sh)."""

    @pytest.mark.parametrize("answer, said", [("1366", True), ("1045", False)])
    def test_the_installer_says_what_to_do(self, tmp_path, answer, said):
        stub = f"""runuser() {{ echo "pymysql.err.DataError: ({answer}, 'no')"; return 1; }}"""
        done = _run(tmp_path, "_seed_jen_db ''; echo went on", prelude=stub)
        assert done.returncode == 1 and "went on" not in done.stdout, done
        assert "Database initialization failed" in done.stdout
        says = "Make Jen's database again, while it is new and empty, with CREATE DATABASE ... CHARACTER SET utf8mb4, and start this installer again."
        assert (says in done.stdout) is said, done.stdout


@posix_only
class TestAFirstInstallThatDidNotFinish:
    """(Q291 round 5, C3-5) The installer stopped while it made Jen's database; its jen.config is there and the layout file, which a first install writes last, is not. The next run keeps
    the configuration and must still seed the database, with the password the person gives: until 7.4.3 nobody did, and the service and the template check both made the admin account."""

    STUBS = """
LAYOUT_FILE="$T/jen-layout.conf"; CONFIG_FILE="$T/jen.config"; MODE_REPAIR=false; MODE_UPGRADE=false; MODE_CONFIGURE=false; MODE_UNATTENDED=true; HAVE_TTY=false; ANSWERS_FILE=
declare -A ANSWERS=(); JEN_INITIAL_ADMIN_PASSWORD=a-password-of-mine
runuser() { echo "SEEDED WITH $(cat)"; echo "$SEED_SAYS"; echo JEN_DB_SEED_OK; }
err() { echo "$*"; }
"""

    def _go(self, tmp_path, upgrade="false", says="Created superadmin 'admin'", extra=""):
        code = 'collect_config; write_config; echo "PASS=${ADMIN_PASS:-} KEPT=$ADMIN_ACCOUNT_KEPT CONFIGURE=$CONFIGURE"'
        real = 'eval "$(declare -f _seed_jen_db | sed \'s/if \\[\\[ "\\$out" != \\*JEN_DB/echo "$out"; &/\')";'
        return _run(
            tmp_path,
            f"{real} {code}",
            prelude=f'T="{tmp_path}"; SEED_SAYS="{says}"; IS_UPGRADE={upgrade}\n{self.STUBS}{extra}',
        )

    @pytest.mark.parametrize(
        "cause", ["Error 1366, Jen's database was made again", "Error 1142, Jen's user was given the right"]
    )
    def test_the_database_is_seeded_with_the_password_given(self, tmp_path, cause):
        """Nothing of the first run's reason is there for the second to read, so the reason decides nothing. Both were run as printed: 1366 on MySQL 8.0, 8.4 and MariaDB, 1142 on MySQL 8.4."""
        (tmp_path / "jen-install.log").write_text(cause, encoding="utf-8")
        (tmp_path / "jen.config").write_text("[jen_db]\n", encoding="utf-8")
        done = self._go(tmp_path)
        assert "The first install on this host did not finish" in done.stdout, done
        assert "SEEDED WITH a-password-of-mine" in done.stdout and "Admin account created" in done.stdout, done
        assert "CONFIGURE=false" in done.stdout and (tmp_path / "jen.config").read_text("utf-8") == "[jen_db]\n"

    def test_accounts_that_are_there_are_kept_and_the_summary_says_so(self, tmp_path):
        (tmp_path / "jen.config").write_text("[jen_db]\n", encoding="utf-8")
        done = self._go(tmp_path, says="")
        assert "has accounts already; they are kept" in done.stdout and "KEPT=true" in done.stdout, done
        assert '&& "$ADMIN_ACCOUNT_KEPT" == "false" ]]' in _text(INSTALL).split("print_summary() {")[1]

    @pytest.mark.parametrize("state", ["an upgrade", "a reinstall on a finished install's configuration"])
    def test_a_finished_install_is_not_seeded_again(self, tmp_path, state):
        (tmp_path / "jen.config").write_text("[jen_db]\n", encoding="utf-8")
        if state != "an upgrade":
            (tmp_path / "jen-layout.conf").write_text("", encoding="utf-8")
        done = self._go(tmp_path, upgrade="true" if state == "an upgrade" else "false")
        assert "SEEDED" not in done.stdout and "did not finish" not in done.stdout, done

    def test_every_way_to_keep_the_configuration_goes_through_it(self):
        body = _text(INSTALL).split("\ncollect_config() {")[1].split("\n}\n")[0]
        assert body.count("_keep_config") == 4 and "CONFIGURE=false" not in body

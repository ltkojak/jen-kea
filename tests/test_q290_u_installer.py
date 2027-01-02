"""
tests/test_q290_u_installer.py
──────────────────────────────
(Q290, row PK of the pass on 7.4.2, JEN-QA-033) "Install MariaDB on this machine" removed a running MySQL server:
`mariadb-server` cannot sit beside it, so apt made room by removing it, and a Kea whose lease database was in it
stopped. The installer now asks apt what the install would remove (a dry run) and refuses when anything but MySQL's
client packages would go; the real apt run carries a hook apt calls before dpkg, which stops the same thing even if
the machine's packages changed in between.

The dry-run texts and the hook's input under tests/vectors/q290_u_apt_sim/ are real apt output recorded in the
distribution's own ubuntu:22.04, 24.04 and 26.04 images: `<release>-clean` (the client the installer itself installs),
`-mysqlclient` (an operator's `mysql-client`), `-mysqlserver` (`mysql-server` installed), `-mysqlhold` (that package on
hold: apt cannot resolve it and exits 100), `hook-<release>-*` (what apt hands a DPkg::Pre-Install-Pkgs hook). The CI
job `installer-keeps-a-database-server` runs the same functions against each release's real apt.
"""

import pathlib
import platform
import re
import stat
import subprocess  # nosec B404 - bash and sh on scripts this test wrote, list args
import textwrap

import pytest
import yaml

from tests.test_layout import _run, _sourceable

ROOT = pathlib.Path(__file__).resolve().parent.parent
INSTALL = ROOT / "install.sh"
TESTS_YML = ROOT / ".github" / "workflows" / "tests.yml"
SIMS = ROOT / "tests" / "vectors" / "q290_u_apt_sim"
RELEASES = ("22.04", "24.04", "26.04")
posix_only = pytest.mark.skipif(platform.system() == "Windows", reason="POSIX shell semantics required")

CLIENT_CORE = {"22.04": "mysql-client-core-8.0", "24.04": "mysql-client-core-8.0", "26.04": "mysql-client-core"}
SERVER_PACKAGES = {
    "22.04": "mysql-server mysql-server-8.0 mysql-server-core-8.0",
    "24.04": "mysql-server mysql-server-8.0 mysql-server-core-8.0",
    "26.04": "mysql-server mysql-server-core",
}


def _text(path):
    return path.read_text(encoding="utf-8").replace("\r\n", "\n")


def _function(name):
    text = _text(INSTALL)
    start = text.index(f"\n{name}() {{")
    return text[start : text.index("\n}\n", start)]


def _box(tmp_path, sim, rc=0, mariadb_installed=False):
    """A PATH of stand-ins: `apt-get -s` prints the recorded text and exits `rc`, every other apt-get call is written
    down. `dpkg` says mariadb-server is not installed (or is), and `command -v mariadbd` answers to match, whatever this
    machine has."""
    bindir = tmp_path / "box"
    bindir.mkdir(exist_ok=True)
    calls = tmp_path / "calls"
    calls.write_text("", encoding="utf-8")
    recorded = tmp_path / "sim.txt"
    recorded.write_text(sim, encoding="utf-8")
    stubs = {
        "apt-get": f'if [ "$1" = -s ]; then cat "{recorded}"; exit {rc}; fi\necho "apt-get $*" >> "{calls}"',
        "dpkg": "exit 0" if mariadb_installed else "exit 1",
        # (Q291, row RX) "installed" is dpkg's status, asked of dpkg-query: the box answers for mariadb-server, whatever this machine has
        "dpkg-query": "echo 'install ok installed'" if mariadb_installed else "exit 1",
        "systemctl": f'echo "systemctl $*" >> "{calls}"',
        "mysql": "exit 0",
        "sleep": "exit 0",
        "seq": "echo 1",
    }
    for name, body in stubs.items():
        p = bindir / name
        p.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
        p.chmod(p.stat().st_mode | stat.S_IEXEC)
    found = "0" if mariadb_installed else "1"
    prelude = textwrap.dedent(f"""
        export PATH="{bindir}:$PATH"
        unset JEN_DB_HOST JEN_DB_USER JEN_DB_PASS JEN_DB_NAME JEN_DB_INSTALL_LOCAL   # the suite's own database login
        INSTALL_LOG="{tmp_path / "install.log"}"
        command() {{ if [[ "$*" == "-v mariadbd" ]]; then return {found}; fi; builtin command "$@"; }}
    """)
    return prelude, calls


def _recorded(release, state):
    return _text(SIMS / f"{release}-{state}.txt")


def _verdict(tmp_path, sim, rc=0, **box):
    prelude, calls = _box(tmp_path, sim, rc, **box)
    r = _run(
        tmp_path,
        prelude
        + textwrap.dedent("""
            if _jen_db_local_install_allowed; then echo "verdict=go"; else echo "verdict=refuse"; fi
            echo "would=[$_JEN_DB_WOULD_REMOVE]"
            echo "not=[$_JEN_DB_NOT_ALLOWED]"
            printf 'error=[%s]\\n' "$_JEN_DB_SIM_ERROR"
        """),
    )
    assert r.returncode == 0, r.stdout + r.stderr
    return r.stdout, calls.read_text(encoding="utf-8")


@posix_only
class TestWhatAptSaysItWouldRemove:
    """PK: the verdict on each release's recorded dry run."""

    @pytest.mark.parametrize("release", RELEASES)
    def test_the_client_the_installer_put_there_gives_way(self, tmp_path, release):
        out, calls = _verdict(tmp_path, _recorded(release, "clean"))
        assert "verdict=go" in out and f"would=[default-mysql-client-core {CLIENT_CORE[release]}]" in out, out
        assert "not=[]" in out and calls == "", "a dry run only"

    @pytest.mark.parametrize("release", RELEASES)
    def test_an_operators_mysql_client_gives_way_as_it_did_on_7_4_2(self, tmp_path, release):
        out, _ = _verdict(tmp_path, _recorded(release, "mysqlclient"))
        assert "verdict=go" in out and "mysql-client " in out, out

    @pytest.mark.parametrize("release", RELEASES)
    def test_a_mysql_server_is_refused_and_named(self, tmp_path, release):
        out, calls = _verdict(tmp_path, _recorded(release, "mysqlserver"))
        assert "verdict=refuse" in out, out
        assert f"not=[{SERVER_PACKAGES[release]}]" in out, out
        assert calls == ""

    @pytest.mark.parametrize("release", RELEASES)
    def test_a_held_mysql_server_that_apt_cannot_resolve_is_refused_with_apts_words(self, tmp_path, release):
        out, _ = _verdict(tmp_path, _recorded(release, "mysqlhold"), rc=100)
        assert "verdict=refuse" in out, out
        error = out.split("error=[", 1)[1]
        assert "mysql-server" in error and "E: " in error, out

    def test_any_removal_outside_the_reviewed_list_is_refused_server_or_not(self, tmp_path):
        out, _ = _verdict(tmp_path, _recorded("24.04", "clean") + "Remv percona-xtradb-cluster-server [8.0]\n")
        assert "verdict=refuse" in out and "not=[percona-xtradb-cluster-server]" in out, out
        out, _ = _verdict(tmp_path, _recorded("24.04", "clean") + "Purg libsomething [1.0]\n")
        assert "verdict=refuse" in out and "not=[libsomething]" in out, out

    @pytest.mark.parametrize("sim", ["", "Reading package lists...\n", "Remv default-mysql-client-core [1]\n"])
    def test_an_answer_that_does_not_install_the_server_is_no_answer(self, tmp_path, sim):
        out, _ = _verdict(tmp_path, sim)
        assert "verdict=refuse" in out and "error=[apt-get -s gave an answer" in out, out

    def test_a_mariadb_that_is_installed_is_not_asked_about(self, tmp_path):
        out, _ = _verdict(tmp_path, "", rc=100, mariadb_installed=True)
        assert "verdict=go" in out, out

    def test_the_reviewed_list_is_client_packages_only(self):
        names = re.search(r'\n_JEN_DB_CLIENTS_APT_MAY_REMOVE="([^"]+)"', _text(INSTALL)).group(1).split()
        assert sorted(names) == sorted(
            [
                "default-mysql-client",
                "default-mysql-client-core",
                "mysql-client",
                "mysql-client-8.0",
                "mysql-client-core",
                "mysql-client-core-8.0",
            ]
        )
        assert all("client" in n and "server" not in n for n in names)


def _offer(tmp_path, release, state, rc=0, mode="interactive", opted_in=False):
    """`_jen_db_offer_create` on a box whose root cannot be reached: the path of the question and of the opt-in."""
    prelude, calls = _box(tmp_path, _recorded(release, state), rc)
    asked = tmp_path / "asked"
    interactive = mode == "interactive"
    r = _run(
        tmp_path,
        prelude
        + textwrap.dedent(f"""
            MODE_UNATTENDED={"false" if interactive else "true"}; HAVE_TTY={"true" if interactive else "false"}
            JEN_DB_HOST=localhost; JEN_DB_NAME=jen; JEN_DB_USER=jen; JEN_DB_PASS=pw
            _jen_db_can_self_create() {{ return 1; }}
            prompt_yn() {{ echo "$1" >> "{asked}"; echo n; }}
            {"ANSWERS[JEN_DB_INSTALL_LOCAL]=yes" if opted_in else ":"}
            if _jen_db_offer_create; then echo "offer-rc=0"; else echo "offer-rc=1"; fi
        """),
    )
    questions = asked.read_text(encoding="utf-8") if asked.exists() else ""
    return r, questions, calls.read_text(encoding="utf-8")


@posix_only
class TestTheQuestionIsNotAskedWhereAServerWouldGo:
    """PK, D-U3."""

    @pytest.mark.parametrize("release", RELEASES)
    def test_interactive_prints_the_refusal_instead_of_the_question(self, tmp_path, release):
        r, questions, calls = _offer(tmp_path, release, "mysqlserver")
        assert "offer-rc=1" in r.stdout, r.stdout + r.stderr
        assert "Install MariaDB on this machine" not in questions, questions
        assert calls == "", "nothing was installed or started"
        out = r.stdout
        assert "The installer will not install MariaDB here" in out
        for name in SERVER_PACKAGES[release].split():
            assert name in out, name
        assert "a Kea lease database, for example" in out
        assert "JEN_DB_HOST, JEN_DB_USER, JEN_DB_PASS and JEN_DB_NAME" in out
        assert f"sudo apt-get remove {SERVER_PACKAGES[release]})" in out
        assert "CREATE DATABASE `jen`" in out, "the SQL the refusal points at follows it"

    def test_on_a_clean_box_the_question_is_asked_as_before(self, tmp_path):
        r, questions, _ = _offer(tmp_path, "24.04", "clean")
        assert "Install MariaDB on this machine and create the database now?" in questions, r.stdout + r.stderr
        assert "will not install MariaDB" not in r.stdout + r.stderr

    @pytest.mark.parametrize("release", RELEASES)
    def test_unattended_with_the_opt_in_refuses_on_stderr_and_installs_nothing(self, tmp_path, release):
        r, questions, calls = _offer(tmp_path, release, "mysqlserver", mode="unattended", opted_in=True)
        assert "offer-rc=1" in r.stdout and questions == "" and calls == "", r.stdout + r.stderr
        assert "The installer will not install MariaDB here" in r.stderr
        assert "The installer will not install MariaDB here" not in r.stdout

    def test_unattended_with_the_opt_in_and_a_held_server_refuses_the_same_way(self, tmp_path):
        r, _, calls = _offer(tmp_path, "22.04", "mysqlhold", rc=100, mode="unattended", opted_in=True)
        assert "offer-rc=1" in r.stdout and calls == "", r.stdout + r.stderr
        assert "apt could not say what that would remove" in r.stderr and "mysql-server" in r.stderr
        assert "MariaDB was not installed and nothing was removed" in r.stderr
        assert "apt-get remove" not in r.stderr, "no command is made up from an answer apt did not give"


@posix_only
class TestNothingAdvisesTheOptInThere:
    """PK, D-U3: the unattended failure message, and the menu."""

    def _fatal(self, tmp_path, state):
        prelude, _ = _box(tmp_path, _recorded("24.04", state))
        return _run(
            tmp_path,
            prelude
            + textwrap.dedent("""
                MODE_UNATTENDED=true; HAVE_TTY=false
                _jen_db_can_self_create() { return 1; }
                _connection_failure_choice "Jen database" "jen@localhost/jen" required
            """),
        )

    def test_it_is_advised_on_a_clean_box_and_not_beside_a_mysql_server(self, tmp_path):
        clean = self._fatal(tmp_path, "clean")
        assert clean.returncode != 0 and "JEN_DB_INSTALL_LOCAL=yes" in clean.stdout, clean.stdout
        there = self._fatal(tmp_path, "mysqlserver")
        out = there.stdout + there.stderr
        assert there.returncode != 0 and "Jen does not start without it" in out, out
        assert "JEN_DB_INSTALL_LOCAL" not in out, out

    def _wizard(self, tmp_path, state, keys):
        """The whole Jen-database section on a terminal, the terminal replaced by this process's stdin and stderr."""
        prelude, calls = _box(tmp_path, _recorded("24.04", state))
        lib = _sourceable(tmp_path, prelude=prelude)
        lib.write_text(
            lib.read_text(encoding="utf-8").replace("< /dev/tty", "").replace("> /dev/tty", ">&2"), encoding="utf-8"
        )
        r = subprocess.run(  # nosec B603 B607
            [
                "bash",
                "-c",
                f'source "{lib}" >/dev/null 2>&1; HAVE_TTY=true; MODE_UNATTENDED=false; '
                "_jen_db_can_self_create() { return 1; }; test_mysql() { return 1; }; _configure_jen_db",
            ],
            input=keys,
            capture_output=True,
            text=True,
            timeout=60,
        )
        return r, calls.read_text(encoding="utf-8")

    def test_the_menu_beside_a_mysql_server_has_no_i_and_quitting_does_not_offer_it(self, tmp_path):
        r, calls = self._wizard(tmp_path, "mysqlserver", "\n\npw\n\ni\nq\n")
        out = r.stdout + r.stderr
        assert r.returncode != 0 and "Installation stopped" in out, out
        assert "Install MariaDB on this machine" not in out, out
        assert "let this installer install MariaDB here" not in out, out
        assert "Please enter r, e or q." not in out
        assert "Please enter one of the letters shown." in out, "typing i does nothing but ask again"
        assert calls == ""

    def test_the_menu_on_a_clean_box_keeps_i_and_the_sentence(self, tmp_path):
        r, calls = self._wizard(tmp_path, "clean", "\n\npw\n\nn\nq\n")
        out = r.stdout + r.stderr
        assert "Install MariaDB on this machine and create the database now?" in out, out
        assert "i)" in out and "(or let this installer install MariaDB here)" in out, out
        assert calls == ""


@posix_only
class TestTheInstallItself:
    """PK, D-U1 and D-U4."""

    def _install(self, tmp_path, release, state):
        prelude, calls = _box(tmp_path, _recorded(release, state))
        r = _run(tmp_path, prelude + "if _jen_db_install_local; then echo rc=0; else echo rc=1; fi\n")
        return r, calls.read_text(encoding="utf-8")

    @pytest.mark.parametrize("release", RELEASES)
    def test_beside_a_mysql_server_apt_is_not_run_and_nothing_is_started(self, tmp_path, release):
        r, calls = self._install(tmp_path, release, "mysqlserver")
        assert "rc=1" in r.stdout and "will not install MariaDB here" in r.stdout, r.stdout + r.stderr
        assert calls == "", calls

    def test_on_a_clean_box_the_apt_run_carries_the_guard(self, tmp_path):
        r, calls = self._install(tmp_path, "24.04", "clean")
        assert "rc=0" in r.stdout, r.stdout + r.stderr
        line = next(x for x in calls.splitlines() if x.startswith("apt-get install"))
        assert re.fullmatch(
            r"apt-get install -y mariadb-server -o APT::Get::AutomaticRemove=false "
            r"-o Dpkg::Options::=--refuse-confnew -o Dpkg::Options::=--force-confold -o DPkg::Pre-Install-Pkgs::=\. /tmp/jen-apt-guard\.\w+/guard "
            r"-o DPkg::Tools::Options::\.::Version=2",
            line,
        ), line
        guard = pathlib.Path(line.split("::=. ", 1)[1].split(" ", 1)[0])
        assert not guard.parent.exists(), "the guard's directory is removed afterward"
        assert "systemctl enable --now mariadb" in calls

    def test_the_real_line_is_in_one_place_behind_the_verdict(self):
        code = [x for x in _text(INSTALL).splitlines() if not x.lstrip().startswith("#")]
        real = [x for x in code if re.search(r"\binstall -y mariadb-server\b", x) and "apt-get -s " not in x]
        assert len(real) == 1 and "_apt_get" in real[0], real
        body = _function("_jen_db_install_local")
        assert body.index("_jen_db_local_install_allowed") < body.index("_apt_get")
        between = body[body.index("_jen_db_local_install_allowed") : body.index("_apt_get")]
        assert "return 1" in between and "_jen_db_write_apt_guard" in between


@posix_only
class TestTheGuardAptRuns:
    """PK, D-U4: the hook, fed what each release's apt really hands it."""

    def _guard(self, tmp_path, stdin):
        r = _run(tmp_path, f'_jen_db_write_apt_guard "{tmp_path}"')
        assert r.returncode == 0, r.stdout + r.stderr
        return subprocess.run(  # nosec B603 B607
            ["sh", "-c", f". {tmp_path / 'guard'}"], input=stdin, capture_output=True, text=True, timeout=60
        )

    @pytest.mark.parametrize("release", RELEASES)
    def test_it_lets_the_client_go(self, tmp_path, release):
        r = self._guard(tmp_path, _text(SIMS / f"hook-{release}-clean.txt"))
        assert r.returncode == 0, r.stderr

    @pytest.mark.parametrize("release", RELEASES)
    def test_it_stops_apt_at_a_mysql_server(self, tmp_path, release):
        r = self._guard(tmp_path, _text(SIMS / f"hook-{release}-mysqlserver.txt"))
        assert r.returncode == 1 and "apt is about to remove mysql-server" in r.stderr, r.stderr

    @pytest.mark.parametrize(
        "stdin", ["", "/var/cache/apt/archives/x.deb\n", "VERSION 3\n\nx 1 > - **REMOVE**\n"], ids=["none", "v1", "v3"]
    )
    def test_a_list_it_cannot_read_stops_apt(self, tmp_path, stdin):
        assert self._guard(tmp_path, stdin).returncode == 1


@posix_only
class TestAnUpgradeNeverAsks:
    """PK, D-U5: `--upgrade` keeps the configuration and never reaches the database questions."""

    @pytest.mark.parametrize("config_there", [True, False], ids=["jen.config", "no jen.config"])
    def test_upgrade_does_not_reach_the_jen_database_section(self, tmp_path, config_there):
        cfg = tmp_path / "jen.config"
        if config_there:
            cfg.write_text("[jen_db]\nhost = localhost\n", encoding="utf-8")
        r = _run(
            tmp_path,
            textwrap.dedent(f"""
                INSTALL_LOG="{tmp_path / "i.log"}"
                CONFIG_FILE="{cfg}"
                MODE_UPGRADE=true; IS_UPGRADE=true; MODE_CONFIGURE=false; MODE_REPAIR=false
                HAVE_TTY=true; MODE_UNATTENDED=false
                for f in _configure_jen_db _jen_db_offer_create _jen_db_install_local _jen_db_local_install_allowed; do
                    eval "$f() {{ echo REACHED $f; }}"
                done
                collect_config
                echo "configure=$CONFIGURE"
            """),
        )
        assert r.returncode == 0 and "configure=false" in r.stdout, r.stdout + r.stderr
        assert "REACHED" not in r.stdout, r.stdout


class TestTheCiAsksEachReleasesApt:
    """PK, acceptance 5: the job `installer-keeps-a-database-server` runs the installer's own functions."""

    def _job(self):
        return yaml.safe_load(TESTS_YML.read_text(encoding="utf-8"))["jobs"]["installer-keeps-a-database-server"]

    def test_it_runs_on_every_release_the_install_job_installs_on(self):
        jobs = yaml.safe_load(TESTS_YML.read_text(encoding="utf-8"))["jobs"]
        installed_on = {o.replace("ubuntu-", "ubuntu:") for o in jobs["install"]["strategy"]["matrix"]["os"]}
        assert set(self._job()["strategy"]["matrix"]["image"]) == installed_on

    def test_it_sources_install_sh_and_calls_the_real_functions(self):
        step = self._job()["steps"][-1]["run"]
        assert "/src/install.sh > /tmp/installer-lib.sh" in step and "source /tmp/installer-lib.sh" in step
        for needle in (
            "apt-get install -y -qq mysql-server",
            "_jen_db_local_install_allowed",
            "_jen_db_install_local",
            "apt is about to remove mysql-",
        ):
            assert needle in step, needle
        assert "apt-get -s" not in step, "the installer asks apt, not the job"

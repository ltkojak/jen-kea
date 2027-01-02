"""
tests/test_q289_u_install.py
────────────────────────────
(Q289, row OM of the pass on 7.4.1) The installer asked for `mariadb-client-core`, a package Ubuntu 22.04 does not
have, so a fresh install on a stock 22.04 stopped there. It asks for `default-mysql-client-core`, which all three
supported releases have.

That package is MySQL's client, and apt cannot keep it beside a MariaDB server: it removes the server. MariaDB.org's
11.x packages give a box `mariadb` and no `mysql`, so the name alone would have removed the database server on
`sudo ./install.sh --upgrade`. The client is asked for only when there is neither command, and the dependency install
may not remove a package.

The names being real is apt's to say, not this file's: the CI job `installer-packages` asks apt in each release's bare
image, and `TestTheCiAsksApt` below holds that the job reads the whole list out of install.sh.
"""

import pathlib
import platform
import re
import shutil
import stat
import subprocess  # nosec B404 - bash on a script this test wrote, list args
import textwrap

import pytest
import yaml

from tests.test_layout import _run

ROOT = pathlib.Path(__file__).resolve().parent.parent
INSTALL = ROOT / "install.sh"
MANUAL = ROOT / "docs" / "manual-install.md"
TESTS_YML = ROOT / ".github" / "workflows" / "tests.yml"
posix_only = pytest.mark.skipif(platform.system() == "Windows", reason="POSIX shell semantics required")


def _text(path):
    return path.read_text(encoding="utf-8").replace("\r\n", "\n")


def _code_lines(path):
    return [line for line in _text(path).splitlines() if not line.lstrip().startswith("#")]


class TestTheClientPackageName:
    """OM."""

    def test_the_installer_asks_for_the_name_every_release_has(self):
        asks = [line.strip() for line in _code_lines(INSTALL) if "pkgs+=(default-mysql-client-core)" in line]
        assert len(asks) == 1, asks
        assert not [line for line in _code_lines(INSTALL) if "mariadb-client-core" in line]

    def test_the_manual_page_asks_for_the_same_name_behind_the_same_two_commands(self):
        text = _text(MANUAL)
        assert "mariadb-client-core" not in text
        assert (
            "command -v mysql >/dev/null || command -v mariadb >/dev/null || "
            "sudo apt install -y --no-remove default-mysql-client-core\n"
        ) in text


@posix_only
class TestWhatTheInstallerAsksApt:
    """OM, the function itself run in a real bash: apt is a stand-in that writes down what it was asked."""

    def _asked(self, tmp_path, present):
        bindir = tmp_path / "bin"
        bindir.mkdir()
        calls = tmp_path / "apt-calls"
        apt = bindir / "apt-get"
        apt.write_text(f'#!/bin/sh\necho "$@" >> "{calls}"\n', encoding="utf-8")
        apt.chmod(apt.stat().st_mode | stat.S_IEXEC)
        have = "|".join(["pip3", "ssh-keygen", "curl", "openssl", "flock", *present])
        r = _run(
            tmp_path,
            textwrap.dedent(f"""
                export PATH="{bindir}:$PATH"
                INSTALL_LOG="{tmp_path / "i.log"}"
                IS_UPGRADE=true
                MODE_UNATTENDED=true
                set -e
                command() {{
                    if [[ "$1" == "-v" ]]; then
                        case "$2" in {have}) return 0 ;; *) return 1 ;; esac
                    fi
                    builtin command "$@"
                }}
                python3() {{ return 0; }}
                install_dependencies
                echo FINISHED
            """),
        )
        assert r.returncode == 0 and "FINISHED" in r.stdout, r.stdout + r.stderr
        return calls.read_text(encoding="utf-8").splitlines() if calls.exists() else []

    def test_with_no_client_of_either_kind_it_asks_for_the_client_and_may_remove_nothing(self, tmp_path):
        assert self._asked(tmp_path, []) == [
            "install -y --no-remove -o APT::Get::AutomaticRemove=false "
            "-o Dpkg::Options::=--refuse-confnew -o Dpkg::Options::=--force-confold default-mysql-client-core"
        ]

    @pytest.mark.parametrize(
        "present",
        [["mysql"], ["mariadb"], ["mysql", "mariadb"]],
        ids=["mysql", "only mariadb (MariaDB.org 11.x)", "both"],
    )
    def test_with_either_client_it_asks_apt_for_nothing(self, tmp_path, present):
        assert self._asked(tmp_path, present) == []


class TestTheCiAsksApt:
    """OM: the job `installer-packages`."""

    def _job(self):
        return yaml.safe_load(TESTS_YML.read_text(encoding="utf-8"))["jobs"]["installer-packages"]

    def _step(self):
        return next(s for s in self._job()["steps"] if "docker run" in str(s.get("run", "")))

    def test_it_asks_in_every_release_the_install_job_installs_on(self):
        jobs = yaml.safe_load(TESTS_YML.read_text(encoding="utf-8"))["jobs"]
        installed_on = {
            os_name.replace("ubuntu-", "ubuntu:") for os_name in jobs["install"]["strategy"]["matrix"]["os"]
        }
        assert set(self._job()["strategy"]["matrix"]["image"]) == installed_on
        assert self._step()["env"]["IMAGE"] == "${{ matrix.image }}"

    def test_it_is_a_dry_run(self):
        asks = [line.strip() for line in self._step()["run"].splitlines() if line.strip().startswith("apt-get install")]
        assert asks and all(" -s " in line for line in asks), asks

    @posix_only
    @pytest.mark.skipif(shutil.which("bash") is None, reason="bash")
    def test_the_step_reads_the_whole_list_out_of_install_sh(self, tmp_path):
        """The step's own script, with a `docker` that prints what it was handed."""
        bindir = tmp_path / "bin"
        bindir.mkdir()
        docker = bindir / "docker"
        docker.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n', encoding="utf-8")
        docker.chmod(docker.stat().st_mode | stat.S_IEXEC)
        r = subprocess.run(  # nosec B603 B607
            ["bash", "-eo", "pipefail", "-c", f'export PATH="{bindir}:$PATH"\n' + self._step()["run"]],
            capture_output=True,
            text=True,
            cwd=ROOT,
            env={"PATH": "/usr/bin:/bin", "IMAGE": "ubuntu:22.04"},
        )
        assert r.returncode == 0, r.stdout + r.stderr
        handed = r.stdout.splitlines()
        given = {a.split("=", 1)[0]: a.split("=", 1)[1].split() for a in handed if a.startswith(("PKGS=", "SERVER="))}
        listed = set()
        for line in _code_lines(INSTALL):
            for group in re.findall(r"pkgs\+=\(([^)]*)\)", line):
                listed.update(group.split())
        assert len(listed) >= 7 and set(given["PKGS"]) == listed, (given, listed)
        assert given["SERVER"] == ["mariadb-server"], given
        assert "ubuntu:22.04" in handed

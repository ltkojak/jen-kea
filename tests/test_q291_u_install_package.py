"""
tests/test_q291_u_install_package.py
────────────────────────────────────
(Q291, row RK of the pass on 7.4.3) "Install" beside a Kea daemon asked apt for the DISTRIBUTION's package name on every host. Beside ISC's packages that name
conflicts with `isc-kea-common`: apt 2 (Ubuntu 22.04, 24.04) gave up, and apt 3 (Ubuntu 26.04) settled it by removing ISC's Kea, so DHCPv4 stopped and the page
said the install had worked. From helper build 28 the op asks dpkg what the host runs, asks for the package of that family at that version, asks apt what it
would do first, and installs only when apt would remove nothing and change nothing that is installed.

  TestWhatInstalledMeans          one definition, two readers (the helper's and Jen's), one vector file: tests/vectors/q291_u_dpkg_status.json
  TestAptsPlanIsReadFromItsOwnText   apt's recorded dry runs from Ubuntu 22.04, 24.04 and 26.04 (tests/vectors/q291_u_apt/), read by the helper
  TestTheOpAndTheLegacyScriptAgree   every case of tests/vectors/q291_u_install_package.json, answered by the helper's op AND by the script Jen sends
                                     through the legacy root grant; dpkg-query and apt-get are stand-ins that replay the recorded texts (the real ones are
                                     the matrix on machine B and the step of .github/workflows/kea-compat.yml)
  TestJenAsksInOrder              `kea_host.install_package`: is it there, which helper build, then the op; an old helper is sent nothing
  TestTheRoute                    one row and one audit row a host; "could not look" is neither there nor installed
  TestThePages                    both pages ask before the press and print a line a host
  TestEveryPackageChangingAptLine the whole tree: a line that installs, removes or upgrades with apt carries --no-remove, is a dry run, or is reviewed here
"""

import ast
import base64
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import re
import shlex
import shutil
import signal
import subprocess  # nosec B404 - runs this tree's own generated script under the test's interpreter
import sys
from importlib.machinery import SourceFileLoader

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
VECTORS = ROOT / "tests" / "vectors"
APT_TEXTS = VECTORS / "q291_u_apt"
HELPER_PATH = ROOT / "jen-kea-helper"
LINUX_ONLY = pytest.mark.skipif(os.name == "nt", reason="the stand-ins for dpkg-query and apt-get are /bin/sh scripts")


def _json(name):
    return json.loads((VECTORS / name).read_text(encoding="utf-8"))


def _load_helper():
    loader = SourceFileLoader("jen_kea_helper_q291", str(HELPER_PATH))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def helper():
    return _load_helper()


def _run_op(helper, payload):
    stdout, stderr = io.StringIO(), io.StringIO()
    code = helper.main(["jen-kea-helper", "install-package"], io.StringIO(json.dumps(payload)), stdout, stderr)
    return code, json.loads(stdout.getvalue())


# ── what "installed" means ──────────────────────────────────────────────────────────────────────────────────────────────────────

STATUS = _json("q291_u_dpkg_status.json")


class TestWhatInstalledMeans:
    @pytest.mark.parametrize("case", STATUS["texts"], ids=[c["name"] for c in STATUS["texts"]])
    def test_the_helper_and_jen_read_dpkg_the_same(self, helper, case):
        from jen.services import kea_authoring

        assert helper._dpkg_installed(case["text"], STATUS["names"]) == case["installed"]
        assert kea_authoring.dpkg_installed(case["text"], STATUS["names"]) == case["installed"]

    @pytest.mark.parametrize("words, installed", STATUS["words"], ids=[w[0] or "nothing" for w in STATUS["words"]])
    def test_each_status_of_dpkg(self, helper, words, installed):
        from jen.services import kea_authoring

        text = f"kea-common\t{words}\t2.4.1-3ubuntu0.2\n" if words else ""
        for reader in (helper._dpkg_installed, kea_authoring.dpkg_installed):
            assert (reader(text, ["kea-common"]) == {"kea-common": "2.4.1-3ubuntu0.2"}) is installed, reader

    def test_the_vector_holds_dpkgs_own_text_of_a_removed_package(self):
        """The state the pass found (RX): `dpkg -s` exits 0 for it. The control of this file's first test: reading "known to dpkg" as installed fails here."""
        text = next(c for c in STATUS["texts"] if "removed and not purged" in c["name"])["text"]
        assert "isc-kea-dhcp6\tdeinstall ok config-files\t" in text
        known = {line.split("\t")[0] for line in text.splitlines() if line.split("\t")[1].split()[2] != "not-installed"}
        assert "isc-kea-dhcp6" in known, "a reading by 'dpkg knows it' would call it installed"

    def test_the_two_name_tables_are_one(self, helper):
        from jen.services import kea_authoring

        for service, (isc, distribution) in kea_authoring.KEA_DAEMON_PACKAGES.items():
            assert helper._KEA_PACKAGES["isc"][service] == isc
            assert helper._KEA_PACKAGES["distribution"][service] == distribution
        assert set(kea_authoring.KEA_DAEMON_PACKAGES) == set(helper._ALLOWED_SERVICES)
        assert kea_authoring.DPKG_QUERY_FORMAT == helper._DPKG_QUERY_FORMAT
        assert kea_authoring._KEA_DAEMON_BINARY == helper._SERVICE_BINARY


# ── apt's own dry run ───────────────────────────────────────────────────────────────────────────────────────────────────────────

PLANS = _json("q291_u_apt.json")["plans"]


class TestAptsPlanIsReadFromItsOwnText:
    @pytest.mark.parametrize("case", PLANS, ids=[c["file"] for c in PLANS])
    def test_the_plan(self, helper, case):
        text = (APT_TEXTS / case["file"]).read_text(encoding="utf-8")
        plan = case["plan"] and {"finish": [], "unfinished": 0, **case["plan"]}
        assert helper._apt_plan(text) == plan, case["asked"]

    def test_the_texts_are_of_all_three_releases(self):
        by_release = {}
        for case in PLANS:
            by_release.setdefault(case["release"], []).append(case)
        assert {"22.04", "24.04", "26.04"} <= set(by_release)
        assert {c["apt"] for c in PLANS if c["release"] == "26.04"} == {"3.2.2"}
        for release in ("22.04", "24.04", "26.04"):
            assert sum(1 for c in by_release[release] if c["plan"] is not None) >= 6, release

    def test_the_fault_is_in_the_vectors(self, helper):
        """What 7.4.3 ran into: the same question, apt 2 gives up and apt 3 removes ISC's Kea and exits 0."""
        by_file = {c["file"]: c for c in PLANS}
        assert by_file["22.04-isc4-distro6.txt"]["exit"] == 100 and by_file["24.04-isc4-distro6.txt"]["exit"] == 100
        fault = by_file["26.04-isc4-distro6.txt"]
        assert fault["exit"] == 0 and fault["plan"]["remove"] == ["isc-kea-dhcp4", "isc-kea-common"]
        # with --no-remove apt 3 names nothing in a line the helper can read: that is why the dry run is asked WITHOUT it
        assert by_file["26.04-isc4-distro6-noremove.txt"]["plan"] is None
        text = (APT_TEXTS / "26.04-isc4-distro6-noremove.txt").read_text(encoding="utf-8")
        assert "E: Packages need to be removed but remove is disabled." in text and "Remv " not in text

    def test_an_upgrade_is_a_change_and_never_an_install(self, helper):
        text = (APT_TEXTS / "24.04-iscold4-isc6.txt").read_text(encoding="utf-8")
        plan = helper._apt_plan(text)
        assert plan["install"] == ["isc-kea-dhcp6"] and len(plan["change"]) == 2 and plan["remove"] == []

    def test_a_package_apt_would_only_configure_is_named(self, helper):
        """(Q291 round 2, A3-6) Its line is `Conf` with no `Inst`. In a plain install the only `Conf` line is the new package's own."""
        for release in ("22.04", "24.04", "26.04"):
            text = (APT_TEXTS / f"{release}-pending-isc4-isc6.txt").read_text(encoding="utf-8")
            assert "Conf isc-kea-dhcp6 " in text and "1 not fully installed or removed." in text
            assert helper._apt_plan(text)["finish"] == ["isc-kea-dhcp4"]

    def test_apts_count_of_unfinished_packages_is_read_when_no_line_names_them(self, helper):
        text = (APT_TEXTS / "26.04-pending-isc4-isc6.txt").read_text(encoding="utf-8")
        text = "\n".join(line for line in text.splitlines() if not line.startswith("Conf isc-kea-dhcp4"))
        plan = helper._apt_plan(text)
        assert plan["finish"] == [] and plan["unfinished"] == 1


# ── the op, and the script Jen sends through the legacy grant ───────────────────────────────────────────────────────────────────

CASES = _json("q291_u_install_package.json")["cases"]

_DPKG_STUB = """#!/bin/sh
d=$(dirname "$0")/..
if [ -e "$d/installed.marker" ]; then cat "$d/dpkg_after.txt"; else cat "$d/dpkg_before.txt"; fi
exit "$(cat "$d/dpkg.rc")"
"""
_APT_STUB = """#!/bin/sh
d=$(dirname "$0")/..
echo "apt-get $*" >> "$d/calls.log"
echo "LC_ALL=$LC_ALL DEBIAN_FRONTEND=$DEBIAN_FRONTEND" >> "$d/env.log"
case "$1" in
  update) cat "$d/update.txt"; exit "$(cat "$d/update.rc")";;
  -s) cat "$d/dry.txt"; exit "$(cat "$d/dry.rc")";;
  install)
    cat "$d/real.txt"; rc=$(cat "$d/real.rc")
    if [ "$rc" = 0 ]; then : > "$d/installed.marker"; [ -e "$d/no_binary" ] || : > "$d/sbin/$(cat "$d/binary")"; fi
    exit "$rc";;
esac
exit 97
"""
_SYSTEMCTL_STUB = """#!/bin/sh
case "$1" in show) echo loaded;; is-active) echo inactive;; esac
"""


class FakeHost:
    """A directory that answers as a host's dpkg and apt would: `bin/` holds the stand-ins, `sbin/` the daemons' files."""

    def __init__(self, tmp_path, case, helper):
        self.dir = tmp_path
        (tmp_path / "bin").mkdir()
        (tmp_path / "sbin").mkdir()
        (
            tmp_path / "proc"
        ).mkdir()  # no Kea process: the machine that runs the tests may run Kea in containers, whose processes its /proc lists
        for name, text in (("dpkg-query", _DPKG_STUB), ("apt-get", _APT_STUB), ("systemctl", _SYSTEMCTL_STUB)):
            stub = tmp_path / "bin" / name
            stub.write_text(text, encoding="utf-8", newline="\n")
            stub.chmod(0o755)
        for binary in case["binaries_before"]:
            (tmp_path / "sbin" / binary).write_text("", encoding="utf-8")
        self._put("dpkg_before.txt", case["dpkg_before"])
        self._put("dpkg_after.txt", case["dpkg_after"])
        self._put("dpkg.rc", str(case["dpkg_rc"]))
        self._put("update.txt", case["update"]["text"])
        self._put("update.rc", str(case["update"]["rc"]))
        dry = case["dry"] or {"rc": 96, "file": None}
        self._put("dry.txt", (APT_TEXTS / dry["file"]).read_text(encoding="utf-8") if dry["file"] else "")
        self._put("dry.rc", str(dry["rc"]))
        self._put("real.txt", case["real"]["text"])
        self._put("real.rc", str(case["real"]["rc"]))
        self._put("binary", helper._SERVICE_BINARY[case["service"]])
        if case["real_leaves_no_binary"]:
            self._put("no_binary", "")

    def _put(self, name, text):
        (self.dir / name).write_text(text, encoding="utf-8", newline="\n")

    def apt_calls(self):
        log = self.dir / "calls.log"
        return log.read_text(encoding="utf-8").splitlines() if log.exists() else []

    def apt_env(self):
        log = self.dir / "env.log"
        return set(log.read_text(encoding="utf-8").splitlines()) if log.exists() else set()

    def by_the_helper(self, helper, monkeypatch, service):
        monkeypatch.setattr(helper, "_BIN_DIRS", (str(self.dir / "bin"),))
        monkeypatch.setattr(helper, "_bin_owner_ok", lambda path: True)
        monkeypatch.setattr(helper, "_bin_dir_ok", lambda d: True)
        monkeypatch.setattr(helper, "_PACKAGE_BIN_DIRS", (str(self.dir / "sbin"),))
        monkeypatch.setattr(helper, "_PROC_DIR", str(self.dir / "proc"))
        _code, out = _run_op(helper, {"service": service})
        return out

    def by_the_legacy_script(self, service):
        """What `_legacy_python3` does on the host: the script on python3's stdin. The five names set here are the stand-ins' places, nothing of the logic."""
        from jen.services import kea_host

        script = kea_host._legacy_install_script(service)
        last = "sys.exit(_ns['main']("
        assert script.count(last) == 1
        stand_ins = (
            f"_ns['_BIN_DIRS'] = ({str(self.dir / 'bin')!r},)\n"
            "_ns['_bin_owner_ok'] = lambda path: True\n"
            "_ns['_bin_dir_ok'] = lambda d: True\n"
            f"_ns['_PACKAGE_BIN_DIRS'] = ({str(self.dir / 'sbin')!r},)\n"
            f"_ns['_PROC_DIR'] = {str(self.dir / 'proc')!r}\n"
        )
        proc = subprocess.run(  # nosec B603
            [sys.executable, "-"],
            input=script.replace(last, stand_ins + last),
            capture_output=True,
            text=True,
            timeout=120,
        )
        return json.loads(proc.stdout.strip().splitlines()[-1])


@pytest.fixture
def _the_tree_is_jens_root(monkeypatch):
    from jen import extensions

    monkeypatch.setattr(extensions, "JEN_ROOT", str(ROOT))


@LINUX_ONLY
@pytest.mark.usefixtures("_the_tree_is_jens_root")
class TestTheOpAndTheLegacyScriptAgree:
    @pytest.mark.parametrize("path", ["helper", "legacy"])
    @pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
    def test_the_case(self, helper, monkeypatch, tmp_path, case, path):
        host = FakeHost(tmp_path, case, helper)
        if path == "helper":
            out = host.by_the_helper(helper, monkeypatch, case["service"])
        else:
            out = host.by_the_legacy_script(case["service"])
        expect = case["expect"]
        assert host.apt_calls() == expect["apt"], out
        assert (out["ok"], out["result"]) == (expect["ok"], expect["result"]), out
        assert out["helper_build"] == helper.HELPER_BUILD
        for key in ("package", "version", "family", "would_remove", "would_change", "also_installed"):
            if key in expect:
                assert out[key] == expect[key], (key, out)
        for words in expect.get("says", []):
            assert words in out["detail"], (words, out["detail"])
        assert out["output"] == out["detail"], "a Jen up to 7.4.3 shows `output`: it carries the same words"
        if expect["result"] == "installed":
            assert out["unit"] and out["unit_state"] == "inactive" and out["processes_changed"] == []
        if not expect["ok"]:
            assert out["error"] == expect["result"]
            assert (
                not any(line.startswith("apt-get install") for line in host.apt_calls()) or expect["result"] == "failed"
            )
        if host.apt_calls():
            assert host.apt_env() == {"LC_ALL=C DEBIAN_FRONTEND=noninteractive"}

    @pytest.mark.parametrize("there", ["a file", "a link to a file", "nothing", "a link that leads nowhere"])
    def test_a_configuration_file_that_is_not_there_is_said(self, helper, monkeypatch, tmp_path, there):
        """(Q291 round 4, B3 P3-2) dpkg does not put a deleted file back; the distribution's unit is `active` for the moment Kea needs to find that out."""
        case = next(c for c in CASES if c["expect"]["result"] == "installed" and c["service"] == "dhcp6")
        host = FakeHost(tmp_path, case, helper)
        (tmp_path / "kea").mkdir()
        conf, target = tmp_path / "kea" / "kea-dhcp6.conf", tmp_path / "target.conf"
        if there in ("a file", "a link to a file"):
            (conf if there == "a file" else target).write_text("{}", encoding="utf-8")
        if there.startswith("a link"):
            conf.symlink_to(target)
        assert helper._PACKAGE_CONF_DIR == "/etc/kea", (
            "where both vendors' units read it (the cell script asks the real packages)"
        )
        monkeypatch.setattr(helper, "_PACKAGE_CONF_DIR", str(tmp_path / "kea"))
        out = host.by_the_helper(helper, monkeypatch, "dhcp6")
        held = there in ("a file", "a link to a file")
        assert out["ok"] is True and out["config_there"] is held, out
        says = f". There is no {conf} on this host (a file that was deleted is not put back), so this daemon does not run until there is one"
        assert out["detail"].endswith(says) is not held

    def test_the_cases_cover_what_the_brief_names(self):
        results = {c["expect"]["result"] for c in CASES}
        assert results == {"installed", "already-installed", "refused", "unreadable", "failed", "broken"}
        assert sum(1 for c in CASES if c["expect"]["result"] == "installed") >= 15

    def test_the_real_line_never_carries_a_word_that_lets_apt_remove_or_downgrade(self, helper, monkeypatch, tmp_path):
        seen = []
        for number, case in enumerate(CASES):
            d = tmp_path / str(number)
            d.mkdir()
            host = FakeHost(d, case, helper)
            host.by_the_helper(helper, monkeypatch, case["service"])
            seen += [line for line in host.apt_calls() if line.startswith("apt-get install")]
        assert len(seen) >= 15
        for line in seen:
            words = line.split()
            assert "--no-remove" in words, line
            assert "Dpkg::Options::=--refuse-confnew" in words and "Dpkg::Options::=--force-confold" in words, (
                "with force-confnew in the host's dpkg settings the first is what keeps the person's file (A6-3)"
            )
            assert "APT::Get::AutomaticRemove=false" in words, "apt refuses --no-remove where the host has it on (A3-2)"
            for never in (
                "--allow-downgrades",
                "--allow-remove-essential",
                "--force-yes",
                "--auto-remove",
                "--autoremove",
                "--purge",
                "--reinstall",
            ):
                assert never not in words, line

    def test_control_the_install_line_of_build_27_fails_the_fault_case(self, helper, monkeypatch, tmp_path):
        """The mutation that IS the old op: ask for the distribution's name and trust apt's exit code. On the recorded 26.04 answer it installs; build 28 refuses."""
        case = next(c for c in CASES if "would REMOVE ISC's Kea" in c["name"])
        host = FakeHost(tmp_path, case, helper)
        dry = host.dir / "dry.txt"
        build_27_would_run = "apt-get install -y kea-dhcp6-server"
        assert helper._apt_plan(dry.read_text(encoding="utf-8"))["remove"], (
            "apt's own text says what that line would have done"
        )
        out = host.by_the_helper(helper, monkeypatch, case["service"])
        assert out["result"] == "refused" and build_27_would_run not in host.apt_calls()
        assert not (host.dir / "installed.marker").exists()

    def test_a_service_that_is_not_kea_is_refused_before_anything_is_asked(self, helper, monkeypatch, tmp_path):
        host = FakeHost(tmp_path, CASES[0], helper)
        for service in ("dhcp5", "kea-dhcp6-server", "isc-kea-dhcp6=1 --allow-downgrades", "", None, ["dhcp6"]):
            monkeypatch.setattr(helper, "_BIN_DIRS", (str(host.dir / "bin"),))
            monkeypatch.setattr(helper, "_bin_owner_ok", lambda path: True)
            monkeypatch.setattr(helper, "_bin_dir_ok", lambda d: True)
            _code, out = _run_op(helper, {"service": service})
            assert out["ok"] is False and out["error"] == "not-allowed", service
        assert host.apt_calls() == []

    def test_a_dry_run_that_does_not_end_is_stopped_and_nothing_is_installed(self, helper, monkeypatch, tmp_path):
        case = next(c for c in CASES if c["expect"]["result"] == "installed")
        host = FakeHost(tmp_path, case, helper)
        (host.dir / "bin" / "apt-get").write_text(
            '#!/bin/sh\nd=$(dirname "$0")/..\necho "apt-get $*" >> "$d/calls.log"\ncase "$1" in update) exit 0;; -s) exec sleep 30;; esac\nexit 0\n',
            encoding="utf-8",
            newline="\n",
        )
        monkeypatch.setattr(helper, "_APT_PLAN_TIMEOUT_S", 1.0)
        out = host.by_the_helper(helper, monkeypatch, case["service"])
        assert (
            out["result"] == "unreadable"
            and "did not finish" in out["detail"]
            and "nothing was installed" in out["detail"]
        )
        assert not any(line.startswith("apt-get install") for line in host.apt_calls())

    def test_unfinished_work_that_apt_only_counts_is_refused_too(self, helper, monkeypatch, tmp_path):
        """(Q291 round 2, A3-6) apt's count without a name: nothing is installed."""
        case = next(c for c in CASES if c["name"].startswith("26.04: apt's dry run would configure isc-kea-dhcp4"))
        host = FakeHost(tmp_path, case, helper)
        dry = host.dir / "dry.txt"
        kept = [x for x in dry.read_text(encoding="utf-8").splitlines() if not x.startswith("Conf isc-kea-dhcp4")]
        dry.write_text("\n".join(kept) + "\n", encoding="utf-8", newline="\n")
        out = host.by_the_helper(helper, monkeypatch, "dhcp6")
        assert out["result"] == "refused" and "1 not named by apt" in out["detail"], out
        assert not any(line.startswith("apt-get install") for line in host.apt_calls())

    def test_an_update_that_does_not_end_is_stopped_and_apt_is_asked_nothing_more(self, helper, monkeypatch, tmp_path):
        """(Q291 round 2, M18) `apt-get update` asks the network: a repository that never answers may not hold the op for ever."""
        case = next(c for c in CASES if c["expect"]["result"] == "installed")
        host = FakeHost(tmp_path, case, helper)
        (host.dir / "bin" / "apt-get").write_text(
            '#!/bin/sh\nd=$(dirname "$0")/..\necho "apt-get $*" >> "$d/calls.log"\ncase "$1" in update) exec sleep 20;; esac\nexit 0\n',
            encoding="utf-8",
            newline="\n",
        )
        monkeypatch.setattr(helper, "_APT_UPDATE_TIMEOUT_S", 1.0)
        out = host.by_the_helper(helper, monkeypatch, case["service"])
        assert out["result"] == "unreadable", out
        assert "apt-get update did not finish in 1 s and was stopped; nothing was installed" in out["detail"]
        assert host.apt_calls() == ["apt-get update -qq"]


class TestWhereAPackagePutsItsDaemon:
    """(Q291 round 2, M22 and A10) The two directories are one rule with two readers: the helper's proof of an install and Jen's look as the SSH user."""

    def test_the_helper_looks_in_the_two_directories_of_a_package_and_nowhere_else(self, helper, monkeypatch):
        looked = []
        monkeypatch.setattr(helper.os.path, "isfile", lambda path: looked.append(path.replace("\\", "/")) or False)
        assert helper._kea_binary_there("dhcp6") is False
        assert looked == ["/usr/sbin/kea-dhcp6", "/usr/bin/kea-dhcp6"], (
            "a file of a person's own under /usr/local is not what a package installed"
        )

    def test_jens_look_asks_for_the_same_directories(self, helper):
        """Jen's check also takes a file under /usr/local/sbin (a Kea somebody built): it says what is on the host, not what a package put there."""
        from jen.services import kea_authoring
        from tests._kea6_helpers import FakeSSHClient

        ssh = FakeSSHClient([(MISSING6, "")])
        kea_authoring.detect_installed_kea_services(ssh)
        assert re.findall(r'\[ -e "([^"]+)/\$f" \]', ssh.calls[0]) == [*helper._PACKAGE_BIN_DIRS, "/usr/local/sbin"]


class TestTheLegacyScriptIsTheHelpersOwnText:
    @pytest.mark.usefixtures("_the_tree_is_jens_root")
    def test_it_carries_the_shipped_helper_byte_for_byte_and_asks_the_same_op(self):
        from jen.services import kea_host

        script = kea_host._legacy_install_script("dhcp6")
        tree = ast.parse(script)
        blobs = [
            n.value
            for n in ast.walk(tree)
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and len(n.value) > 10000
        ]
        assert len(blobs) == 1 and base64.b64decode(blobs[0]) == HELPER_PATH.read_bytes()
        assert "'install-package'" in script and '{"service": "dhcp6"}' in script
        assert "'__name__': 'jen_kea_helper_inline'" in script, (
            "the helper's own `if __name__ == '__main__'` must not run: it would read the script's stdin"
        )

    def test_no_apt_command_is_left_in_jens_own_python_for_a_kea_host(self):
        """Up to 7.4.3 the legacy path was `sudo apt-get install -y kea-<service>-server` typed in kea_host.py: the same fault with no dry run."""
        source = (ROOT / "jen" / "services" / "kea_host.py").read_text(encoding="utf-8")
        strings = [
            n.value for n in ast.walk(ast.parse(source)) if isinstance(n, ast.Constant) and isinstance(n.value, str)
        ]
        assert not [s for s in strings if re.search(r"\bapt-get\b", s) and "sudo" in s]


# ── Jen's side: three questions, in order ───────────────────────────────────────────────────────────────────────────────────────

SERVER = {"id": 7, "name": "kea-a", "ssh_host": "192.0.2.10", "ssh_user": "jen"}
MISSING6 = "kea-dhcp4:FOUND\nkea-dhcp6:MISSING\nkea-dhcp-ddns:MISSING\ndpkg:begin\nisc-kea-dhcp4\tinstall ok installed\t3.0.5-isc20261026134027\ndpkg:end\n"
THERE6 = MISSING6.replace("kea-dhcp6:MISSING", "kea-dhcp6:FOUND").replace(
    "dpkg:end", "isc-kea-dhcp6\tinstall ok installed\t3.0.5-isc20261026134027\ndpkg:end"
)


def _version(build):
    return (json.dumps({"ok": True, "helper_version": 7, "helper_build": build}), "")


def _connections(monkeypatch, *replies):
    """One FakeSSHClient a connection, in order; a reply that is an exception is raised by the connection. Returns the clients made."""
    from jen.services import kea_host
    from tests._kea6_helpers import FakeSSHClient

    made, queue = [], list(replies)

    def connect(_server):
        if not queue:
            raise AssertionError("Jen opened a connection this test did not expect")
        reply = queue.pop(0)
        if isinstance(reply, BaseException):
            made.append(reply)
            raise reply
        client = FakeSSHClient([reply])
        made.append(client)
        return client

    monkeypatch.setattr(getattr(kea_host, "__kea6"), "_connect_ssh", connect)
    monkeypatch.setattr(kea_host, "_flag_legacy", lambda server: None)
    monkeypatch.setattr(kea_host, "record_helper_status", lambda *a, **k: None)
    monkeypatch.setattr(kea_host, "_record_from_resp", lambda *a, **k: None)
    return made


def _commands(made):
    return [client.calls[0] if not isinstance(client, BaseException) else type(client).__name__ for client in made]


class TestJenAsksInOrder:
    def test_a_host_that_has_the_daemon_is_sent_nothing_whatever_its_helper(self, monkeypatch):
        from jen.services import kea_host

        made = _connections(monkeypatch, (THERE6, ""))
        res = kea_host.install_package(SERVER, "dhcp6")
        assert (res["ok"], res["state"]) == (True, "already-there")
        assert (
            "kea-dhcp6 is already on this host (isc-kea-dhcp6 3.0.5-isc20261026134027); nothing was run"
            in res["detail"]
        )
        assert len(made) == 1 and "jen-kea-helper" not in made[0].calls[0] and "sudo" not in made[0].calls[0]

    def test_a_helper_older_than_build_28_is_sent_nothing_and_the_sentence_says_what_to_press(self, monkeypatch):
        from jen.services import kea_host

        made = _connections(monkeypatch, (MISSING6, ""), _version(27))
        res = kea_host.install_package(SERVER, "dhcp6")
        assert (res["ok"], res["state"]) == (False, "helper-old")
        assert _commands(made)[1:] == ["sudo -n /usr/local/sbin/jen-kea-helper version"], (
            "the look, the version, and no third command"
        )
        for words in (
            "the Kea host helper on kea-a is build 27",
            "needs build 28 or later",
            "Jen sent it nothing and nothing was run on the host",
            'Settings → Kea, card "SSH to the Kea server", table "Kea host helper", "Update helper" on the row of kea-a',
            "Then press Install again",
        ):
            assert words in res["detail"], words

    def test_the_place_the_sentence_names_is_on_the_page(self):
        from jen.services import kea_host as _kea_host

        page = (ROOT / "templates" / "settings_kea.html").read_text(encoding="utf-8")
        assert _kea_host.INSTALL_CHECK_PLACE.startswith(
            'Settings → Kea, card "Kea Package Status", "Check Installation"'
        )
        assert "Kea Package Status</span>" in page and re.search(
            r'id="check-kea-pkgs-btn">[^<]*Check Installation</button>', page
        )
        assert (
            "SSH to the Kea server</span>" in page and '<div class="stat-label u-fdf33f">Kea host helper</div>' in page
        )
        assert "{% if s.helper_version %}Update helper{% else %}Install helper{% endif %}" in page
        # the button is offered when the host's build is below the shipped one: the shipped build is the build this needs
        from jen.services import kea_host

        assert kea_host.JEN_HELPER_SHIPPED_BUILD >= kea_host.INSTALL_PACKAGE_MIN_HELPER_BUILD == 28

    @pytest.mark.parametrize("build", [None, True, "28", 0, 27])
    def test_a_build_that_is_not_a_number_of_28_or_more_is_old(self, monkeypatch, build):
        from jen.services import kea_host

        made = _connections(monkeypatch, (MISSING6, ""), _version(build))
        res = kea_host.install_package(SERVER, "dhcp6")
        assert res["state"] == "helper-old" and len(made) == 2

    def test_build_28_is_asked_and_its_own_word_makes_the_answer(self, monkeypatch):
        from jen.services import kea_host

        reply = {
            "ok": True,
            "result": "installed",
            "detail": "installed isc-kea-dhcp6 3.0.5-isc20261026134027; apt removed nothing and changed no installed package",
            "unit": "isc-kea-dhcp6-server",
            "unit_state": "inactive",
            "processes_changed": [],
            "helper_version": 7,
            "helper_build": 28,
        }
        made = _connections(monkeypatch, (MISSING6, ""), _version(28), (json.dumps(reply), ""))
        res = kea_host.install_package(SERVER, "dhcp6")
        assert (res["ok"], res["state"], res["via"]) == (True, "installed", "helper")
        assert _commands(made)[1:] == [
            "sudo -n /usr/local/sbin/jen-kea-helper version",
            "sudo -n /usr/local/sbin/jen-kea-helper install-package",
        ]
        assert json.loads(made[2].stdin_writes[0]) == {"service": "dhcp6"}
        assert res["detail"].endswith("The unit isc-kea-dhcp6-server is not running: the package does not start it")

    def test_a_started_unit_and_a_changed_process_are_said(self, monkeypatch):
        from jen.services import kea_host

        reply = {
            "ok": True,
            "result": "installed",
            "detail": "installed kea-dhcp6-server 2.4.1-3ubuntu0.2; apt removed nothing and changed no installed package",
            "unit": "kea-dhcp6-server",
            "unit_state": "active",
            "processes_changed": ["kea-dhcp4 (process 311 before, 902 after)"],
        }
        _connections(monkeypatch, (MISSING6, ""), _version(28), (json.dumps(reply), ""))
        res = kea_host.install_package(SERVER, "dhcp6")
        assert (
            "The package started the unit kea-dhcp6-server; it runs on the configuration file that is on the host"
            in res["detail"]
        )
        assert (
            "A Kea process of this host changed while apt ran: kea-dhcp4 (process 311 before, 902 after)"
            in res["detail"]
        )

    @pytest.mark.parametrize("state", ["active", "inactive", "failed"])
    def test_a_daemon_with_no_file_is_not_said_to_run_on_one(self, monkeypatch, state):
        from jen.services import kea_host

        said = "installed kea-dhcp6-server 2.4.1. There is no /etc/kea/kea-dhcp6.conf on this host"
        reply = {"ok": True, "result": "installed", "detail": said, "unit": "kea-dhcp6-server", "unit_state": state}
        reply["config_there"] = False
        _connections(monkeypatch, (MISSING6, ""), _version(28), (json.dumps(reply), ""))
        res = kea_host.install_package(SERVER, "dhcp6")
        assert (res["ok"], res["state"], res["detail"]) == (True, "installed", said)

    def test_a_refusal_carries_apts_names_word_for_word(self, monkeypatch):
        from jen.services import kea_host

        said = "nothing was installed: to install kea-dhcp6-server, apt would remove isc-kea-dhcp4, isc-kea-common"
        reply = {
            "ok": False,
            "result": "refused",
            "error": "refused",
            "detail": said,
            "would_remove": ["isc-kea-dhcp4", "isc-kea-common"],
        }
        _connections(monkeypatch, (MISSING6, ""), _version(28), (json.dumps(reply), ""))
        res = kea_host.install_package(SERVER, "dhcp6")
        assert (res["ok"], res["state"], res["detail"]) == (False, "refused", said)

    @pytest.mark.parametrize(
        "reply, state",
        [
            (
                {"ok": True, "output": "Setting up kea-dhcp6-server ..."},
                "unknown",
            ),  # what a build up to 27 answers: never "installed" on `ok` alone
            ({"ok": True, "result": "something-new"}, "unknown"),
            ({"ok": True, "result": "already-installed", "detail": "x"}, "already-there"),
            ({"ok": False, "result": "unreadable", "detail": "x"}, "unknown"),
            ({"ok": False, "result": "failed", "detail": "x"}, "failed"),
            ({"ok": False, "result": "broken", "detail": "x"}, "failed"),
            ({"ok": False, "error": "not-allowed"}, "failed"),
            ({"ok": False, "result": "installed", "detail": "x"}, "failed"),
        ],
    )
    def test_each_answer_of_the_helper(self, monkeypatch, reply, state):
        from jen.services import kea_host

        _connections(monkeypatch, (MISSING6, ""), _version(28), (json.dumps(reply), ""))
        res = kea_host.install_package(SERVER, "dhcp6")
        assert res["state"] == state and res["ok"] is (state in ("installed", "already-there"))

    def test_could_not_look_is_neither_there_nor_installed(self, monkeypatch):
        from jen.services import kea_host

        made = _connections(monkeypatch, TimeoutError("no route to host"))
        res = kea_host.install_package(SERVER, "dhcp6")
        assert (res["ok"], res["state"]) == (False, "unknown") and len(made) == 1
        assert (
            res["detail"]
            == "Jen could not look for kea-dhcp6 on this host (the connection failed (TimeoutError)); nothing was run"
        )

    def test_a_host_that_answers_neither_found_nor_missing_is_not_missing(self, monkeypatch):
        from jen.services import kea_host

        made = _connections(monkeypatch, ("", ""))
        res = kea_host.install_package(SERVER, "dhcp6")
        assert res["state"] == "unknown" and "the host did not answer the question" in res["detail"] and len(made) == 1

    def test_a_helper_that_cannot_be_asked_is_could_not_look(self, monkeypatch):
        from jen.services import kea_host

        made = _connections(monkeypatch, (MISSING6, ""), ("", "something that is not sudo's refusal"))
        res = kea_host.install_package(SERVER, "dhcp6")
        assert (
            res["state"] == "unknown"
            and "Jen could not ask the Kea host helper on this host" in res["detail"]
            and "nothing was run" in res["detail"]
        )
        assert len(made) == 2

    def test_a_host_that_cannot_be_reached_for_the_install_was_sent_nothing(self, monkeypatch):
        from jen.services import kea_host

        _connections(monkeypatch, (MISSING6, ""), _version(28), TimeoutError("timed out"))
        res = kea_host.install_package(SERVER, "dhcp6")
        assert (
            res["state"] == "unknown"
            and "Jen could not reach this host to install" in res["detail"]
            and res["detail"].endswith("nothing was sent")
        )

    def test_a_connection_that_ends_after_the_request_is_not_known(self, monkeypatch):
        from jen.services import kea_host
        from tests._kea6_helpers import FakeSSHClient

        class Silent(FakeSSHClient):
            def exec_command(self, cmd, **kwargs):
                stdin, stdout, stderr = super().exec_command(cmd, **kwargs)

                def read():
                    raise TimeoutError("timed out")

                stdout.read = read
                return stdin, stdout, stderr

        made = _connections(monkeypatch, (MISSING6, ""), _version(28))
        real_connect = getattr(kea_host, "__kea6")._connect_ssh

        def connect(server):
            if len(made) == 2:
                made.append(Silent([("", "")]))
                return made[-1]
            return real_connect(server)

        monkeypatch.setattr(getattr(kea_host, "__kea6"), "_connect_ssh", connect)
        res = kea_host.install_package(SERVER, "dhcp6")
        assert made[2].calls == ["sudo -n /usr/local/sbin/jen-kea-helper install-package"]
        assert res["state"] == "unknown" and "what apt did there is not known. Settings → Kea, card" in res["detail"]

    def test_an_answer_that_is_not_json_after_the_request_is_not_known(self, monkeypatch):
        from jen.services import kea_host

        _connections(monkeypatch, (MISSING6, ""), _version(28), ("Traceback (most recent call last):", "boom"))
        res = kea_host.install_package(SERVER, "dhcp6")
        assert (
            res["state"] == "unknown"
            and "the helper's answer could not be read" in res["detail"]
            and "is not known" in res["detail"]
        )

    @pytest.mark.usefixtures("_the_tree_is_jens_root")
    def test_no_helper_the_same_helper_text_runs_through_the_legacy_grant(self, monkeypatch):
        from jen.services import kea_host

        reply = {
            "ok": True,
            "result": "installed",
            "detail": "installed kea-dhcp6-server 2.4.1-3ubuntu0.2; apt removed nothing and changed no installed package",
        }
        made = _connections(monkeypatch, (MISSING6, ""), ("", "sudo: a password is required"), (json.dumps(reply), ""))
        res = kea_host.install_package(SERVER, "dhcp6")
        assert (res["ok"], res["state"], res["via"]) == (True, "installed", "legacy")
        assert made[2].calls == ["base64 -d | sudo python3"]
        sent = base64.b64decode(made[2].stdin_writes[0]).decode("utf-8")
        assert sent == kea_host._legacy_install_script("dhcp6")

    @pytest.mark.usefixtures("_the_tree_is_jens_root")
    def test_no_helper_and_no_grant_says_nothing_was_installed(self, monkeypatch):
        from jen.services import kea_host

        _connections(
            monkeypatch, (MISSING6, ""), ("", "sudo: a password is required"), ("", "sudo: a password is required", 1)
        )
        res = kea_host.install_package(SERVER, "dhcp6")
        assert (res["ok"], res["state"]) == (False, "unknown")
        assert (
            "the Kea host helper is not installed on this host and its legacy root grant did not run (sudo: a password is required); nothing was installed"
            in res["detail"]
        )

    def test_control_without_the_gate_a_build_27_host_would_be_sent_the_op(self, monkeypatch):
        """The mutation of D-U8: with the floor at 27 the same host is sent `install-package`, which on build 27 is the line that removes ISC's Kea."""
        from jen.services import kea_host

        monkeypatch.setattr(kea_host, "INSTALL_PACKAGE_MIN_HELPER_BUILD", 27)
        made = _connections(monkeypatch, (MISSING6, ""), _version(27), (json.dumps({"ok": True, "output": "done"}), ""))
        res = kea_host.install_package(SERVER, "dhcp6")
        assert _commands(made)[2] == "sudo -n /usr/local/sbin/jen-kea-helper install-package"
        assert res["state"] == "unknown", "and even then an answer with no `result` is never read as installed"


class TestTheLookAsTheSshUser:
    def test_the_command_looks_with_e_and_asks_dpkg_for_the_fixed_names(self):
        from jen.services import kea_authoring
        from tests._kea6_helpers import FakeSSHClient

        ssh = FakeSSHClient([(MISSING6, "")])
        found = kea_authoring.detect_installed_kea_services(ssh)
        command = ssh.calls[0]
        assert '[ -e "/usr/sbin/$f" ]' in command and "-x " not in command, (
            "ISC's daemon is _kea:_kea 0750: Jen's user may see it and may not run it"
        )
        assert "sudo" not in command
        assert (
            "dpkg-query -W -f '${Package}\\t${Status}\\t${Version}\\n' isc-kea-dhcp4 kea-dhcp4-server isc-kea-dhcp6 kea-dhcp6-server"
            in command
        )
        assert found["dhcp4"] == {
            "state": "there",
            "package": "isc-kea-dhcp4",
            "version": "3.0.5-isc20261026134027",
            "note": "",
            "why": "",
        }
        assert found["dhcp6"]["state"] == "missing" and found["d2"]["state"] == "missing"

    def test_a_package_dpkg_holds_half_installed_is_noted(self):
        from jen.services import kea_authoring
        from tests._kea6_helpers import FakeSSHClient

        text = "kea-dhcp4:FOUND\nkea-dhcp6:FOUND\nkea-dhcp-ddns:MISSING\ndpkg:begin\nisc-kea-dhcp6\tinstall ok unpacked\t3.0.5\ndpkg:end\n"
        found = kea_authoring.detect_installed_kea_services(FakeSSHClient([(text, "")]))
        assert found["dhcp6"]["state"] == "there" and found["dhcp6"]["package"] == ""
        assert (
            found["dhcp6"]["note"]
            == "dpkg holds isc-kea-dhcp6 in the state 'install ok unpacked': it is not fully installed"
        )

    def test_no_dpkg_on_the_host_still_answers(self):
        from jen.services import kea_authoring
        from tests._kea6_helpers import FakeSSHClient

        found = kea_authoring.detect_installed_kea_services(
            FakeSSHClient([("kea-dhcp4:FOUND\nkea-dhcp6:MISSING\nkea-dhcp-ddns:MISSING\ndpkg:begin\ndpkg:end\n", "")])
        )
        assert (found["dhcp4"]["state"], found["dhcp6"]["state"]) == ("there", "missing")


# ── the route ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestTheRoute:
    @staticmethod
    def _servers(monkeypatch, answers):
        from jen import extensions
        from jen.services import kea_host

        servers = [{"id": i + 1, "name": name, "ssh_host": f"192.0.2.{i + 1}"} for i, name in enumerate(answers)]
        monkeypatch.setattr(extensions, "KEA_SERVERS", servers + [{"id": 99, "name": "api-only", "ssh_host": ""}])
        calls = []

        def install(server, service):
            calls.append((server["name"], service))
            answer = answers[server["name"]]
            if isinstance(answer, BaseException):
                raise answer
            ok = answer[0] in ("installed", "already-there")
            return {
                "ok": ok,
                "state": answer[0],
                "code": "ok" if ok else answer[0],
                "detail": answer[1],
                "output": answer[1],
                "via": "helper",
            }

        monkeypatch.setattr(kea_host, "install_package", install)
        return calls

    def test_one_row_and_one_audit_row_a_host(self, logged_in_client, monkeypatch, db):
        answers = {
            "kea-a": (
                "installed",
                "installed isc-kea-dhcp6 3.0.5; apt removed nothing and changed no installed package",
            ),
            "kea-b": ("already-there", "kea-dhcp6 is already on this host (isc-kea-dhcp6 3.0.5); nothing was run"),
            "kea-c": (
                "refused",
                "nothing was installed: to install kea-dhcp6-server, apt would remove isc-kea-dhcp4, isc-kea-common",
            ),
            "kea-d": ("helper-old", "the Kea host helper on kea-d is build 27, ..."),
            "kea-e": (
                "unknown",
                "Jen could not look for kea-dhcp6 on this host (the connection failed (TimeoutError)); nothing was run",
            ),
            "kea-f": RuntimeError("a bug"),
        }
        calls = self._servers(monkeypatch, answers)
        data = logged_in_client.post("/settings/infrastructure/install-kea-binary/dhcp6").get_json()
        assert calls == [(name, "dhcp6") for name in answers], "every SSH host is asked; the host with no SSH is not"
        assert data["ok"] is False
        rows = {row["name"]: row for row in data["servers"]}
        assert [(rows[n]["state"], rows[n]["ok"]) for n in answers] == [
            ("installed", True),
            ("already-there", True),
            ("refused", False),
            ("helper-old", False),
            ("unknown", False),
            ("unknown", False),
        ]
        assert rows["kea-c"]["output"].endswith("apt would remove isc-kea-dhcp4, isc-kea-common")
        assert "see the Jen log" in rows["kea-f"]["output"] and "bug" not in rows["kea-f"]["output"]
        cur = db.cursor()
        cur.execute(
            "SELECT details FROM audit_log WHERE action='INSTALL_KEA_BINARY' AND entity='dhcp6' ORDER BY id DESC LIMIT 7"
        )
        details = [row[0] if not isinstance(row, dict) else row["details"] for row in cur.fetchall()]
        assert details[0] == "all_ok=False servers=6"
        per_host = list(reversed(details[1:]))
        assert [d.split(" ")[0] + " " + d.split(" ")[1] for d in per_host] == [
            "server=kea-a state=installed",
            "server=kea-b state=already-there",
            "server=kea-c state=refused",
            "server=kea-d state=helper-old",
            "server=kea-e state=unknown",
            "server=kea-f state=unknown",
        ]
        assert "apt would remove isc-kea-dhcp4, isc-kea-common" in per_host[2]

    def test_installed_and_already_there_together_are_ok(self, logged_in_client, monkeypatch):
        self._servers(monkeypatch, {"kea-a": ("installed", "x"), "kea-b": ("already-there", "y")})
        data = logged_in_client.post("/settings/infrastructure/install-kea-binary/dhcp4").get_json()
        assert data == {
            "ok": True,
            "servers": [
                {"name": "kea-a", "ok": True, "state": "installed", "output": "x"},
                {"name": "kea-b", "ok": True, "state": "already-there", "output": "y"},
            ],
        }

    def test_an_answer_that_names_no_state_is_not_an_install(self, logged_in_client, monkeypatch):
        from jen import extensions
        from jen.services import kea_host

        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "kea-a", "ssh_host": "192.0.2.1"}])
        monkeypatch.setattr(
            kea_host, "install_package", lambda server, service: {"ok": True, "output": "Setting up ..."}
        )
        data = logged_in_client.post("/settings/infrastructure/install-kea-binary/dhcp6").get_json()
        assert data["ok"] is False and data["servers"] == [
            {"name": "kea-a", "ok": False, "state": "unknown", "output": "Setting up ..."}
        ]

    @pytest.mark.parametrize("service", ["d2", "dhcp5", "kea-dhcp6-server"])
    def test_a_service_the_page_does_not_offer_is_refused(self, logged_in_client, monkeypatch, service):
        """(Q291 round 2, R10) The helper can install the D2 daemon. The page offers kea-dhcp4 and kea-dhcp6, so a posted `d2` reaches no host."""
        calls = self._servers(monkeypatch, {"kea-a": ("installed", "x")})
        resp = logged_in_client.post(f"/settings/infrastructure/install-kea-binary/{service}")
        assert resp.status_code == 400 and resp.get_json() == {"ok": False, "error": "Invalid service."}
        assert calls == []

    def test_the_check_has_three_answers_a_daemon(self, logged_in_client, monkeypatch):
        import jen.services.kea6 as kea6_module
        from jen import extensions
        from tests._kea6_helpers import FakeSSHClient

        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "kea-a", "ssh_host": "192.0.2.1"}])
        text = "kea-dhcp4:FOUND\nkea-dhcp-ddns:MISSING\ndpkg:begin\nisc-kea-dhcp4\tinstall ok installed\t3.0.5-isc20261026134027\ndpkg:end\n"
        monkeypatch.setattr(kea6_module, "_connect_ssh", lambda server: FakeSSHClient([(text, "")]))
        row = logged_in_client.post("/settings/infrastructure/check-kea-binaries").get_json()["servers"][0]
        assert row["dhcp4"] is True and row["dhcp6"] is None, (
            "no answer for kea-dhcp6 is null: neither there nor missing"
        )
        assert row["packages"] == {"dhcp4": "isc-kea-dhcp4 3.0.5-isc20261026134027", "dhcp6": ""}


# ── the pages ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestThePages:
    PAGES = ("settings_kea.html", "author_kea_config.html")

    @pytest.mark.parametrize("page", PAGES)
    def test_the_press_is_asked_first_and_the_question_says_what_happens(self, page):
        text = (ROOT / "templates" / page).read_text(encoding="utf-8")
        assert text.count("window.jenConfirm(keaInstallQuestion(") == 1
        question = text[text.index("function keaInstallQuestion") : text.index("function keaInstallLines")]
        for words in (
            "with apt on every Kea server that lacks it",
            "the package of the family each server already runs",
            "at the version it runs",
            "only where apt would remove nothing and change no installed package",
            "is left as it is",
        ):
            assert words in question, words
        # the route is reached only from inside the confirmed function
        assert text.count("/settings/infrastructure/install-kea-binary/") == 1

    @pytest.mark.parametrize("page", PAGES)
    def test_a_line_a_host_with_each_state(self, page):
        text = (ROOT / "templates" / page).read_text(encoding="utf-8")
        lines = text[text.index("function keaInstallLines") : text.index("function keaInstallShow")]
        for state, word in (
            ("installed", "installed"),
            ("already-there", "already there"),
            ("refused", "refused"),
            ("helper-old", "helper too old"),
            ("unknown", "not known"),
            ("failed", "failed"),
        ):
            assert f"'{state}': '{word}'" in lines, state
        assert "var good = s.state === 'installed' || s.state === 'already-there';" in lines
        assert "escapeHtml(s.output || '')" in lines and "escapeHtml(s.name)" in lines

    def test_install_is_offered_only_where_the_host_said_missing(self):
        text = (ROOT / "templates" / "settings_kea.html").read_text(encoding="utf-8")
        row = text[text.index("['dhcp4', 'dhcp6'].map(function(svc) {") : text.index("}).join('&nbsp;&nbsp;');")]
        assert row.count("install-kea-pkg-btn") == 1
        offered = row[row.index("if (s[svc] === false) {") : row.index("the server did not answer")]
        assert "install-kea-pkg-btn" in offered, (
            "the button is in the branch of `false`, not in the branch of no answer"
        )
        assert 'id="kea-pkgs-install-result"' in text and 'id="install-binary-result"' in (
            ROOT / "templates" / "author_kea_config.html"
        ).read_text(encoding="utf-8")

    def test_the_two_pages_carry_the_same_three_functions(self):
        def functions(page):
            text = (ROOT / "templates" / page).read_text(encoding="utf-8").replace("\r\n", "\n")
            return text[text.index("// (Q291, RK) One line a Kea server") : text.index("async function install")]

        assert functions("settings_kea.html") == functions("author_kea_config.html")


class TestTheGrantThatIsPrinted:
    def test_no_page_and_no_guide_prints_a_grant_for_apt(self):
        """(Q291 round 2, A3-7) Until 7.4.3 the page and the guide printed a password-free sudo grant for the very line that removes ISC's Kea on Ubuntu
        26.04. Jen runs no apt over SSH since 7.4.4: no file of the tree grants it. The history under docs/release-history and CHANGELOG.md is history."""
        granted = []
        for path in _tree_files():
            rel = path.relative_to(ROOT).as_posix()
            if rel == "CHANGELOG.md" or rel.startswith(("docs/release-history/", "tests/", "legacy/")):
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            if re.search(r"NOPASSWD:[^'\n]*\bapt(-get)?\b", text):
                granted.append(rel)
        assert granted == []
        for rel in ("templates/settings_kea.html", "docs/admin-guide.md"):
            lines = [
                x for x in (ROOT / rel).read_text(encoding="utf-8").splitlines() if "NOPASSWD: /usr/bin/python3'" in x
            ]
            assert len(lines) == 1 and "/usr/bin/tail -200 /var/log/kea/*' | sudo tee" in lines[0], rel


class TestTheGuidesStepsByHand:
    def test_the_command_is_the_helpers_own(self, helper):
        """(Q291 round 4, B3 P3-1) The printed install line had lost the two options that keep the person's file."""
        guide = (ROOT / "docs" / "admin-guide.md").read_text(encoding="utf-8")
        block = guide[guide.index("By hand, on the Kea host, the same steps (ISC's packages shown") :]
        line = next(x for x in block.splitlines() if x.startswith("sudo apt-get install"))
        words = ["sudo", "apt-get", "install", "--no-remove", *helper._APT_KEEP, *helper._DPKG_KEEP]
        assert line.split() == [*words, '"isc-kea-dhcp6=$V"']
        source = (ROOT / "jen-kea-helper").read_text(encoding="utf-8")
        assert '[apt, "install", "-y", "--no-remove", *_APT_KEEP, *_DPKG_KEEP, target]' in source, "the line of the op"


CELLS_OF_THE_WAY_BACK = ROOT / "tests" / "kea_compat" / "q291_way_back.sh"
RAN_ON_THAT_TEXT = [
    "plain",
    "links",
    "restart_purging",
    "restart_installed",
    "restart_put_back",
    "killed_copy",
    "killed_put_back",
    "edited_now",
    "edited_copy",
    "no_repository",
    "lock_held",
    "offline",
    "served_since",
    "read_only",
    "leases_itself",
    "link_to_itself",
    "other_answer_cut",
    "other_answer_done",
    "other_answer_restart",
    "other_answer_put_back",
    "other_answer_version",
    "other_answer_logs",
    "root_given",
    "refused_gone",
    "refused_there",
    "refused_cut",
    "refused_put_back",
    "refused_done",
    "refused_logs",
    "refused_link",
    "unasked_full",
    "unasked_command",
    "dropin",
    "blank",
    "down_after_done",
]


def _plain_signals():
    """bash cannot trap a signal that was ignored when it started, and a test run under `nohup` or in a background job hands that on: the interruption tests then fail whatever the script says."""
    for name in ("SIGHUP", "SIGINT", "SIGTERM"):
        signal.signal(getattr(signal, name), signal.SIG_DFL)


class TestTheWayBackInTheDocs:
    """(Q291 round 4, B3-1 to B3-3) The section ships ONE script. It was run as printed on real hosts of three releases (pass/q291/U/results/r4/).

    Here the page's own script runs as a whole under a real shell, with its directories moved under a temporary one and dpkg, apt and systemctl replaced by
    functions that keep a small state: which package is there, and what a purge and an install take: a file the package owns, through its link, a link in the
    place of a directory the package owns, and (more than dpkg does with the options the script gives it) a file overwritten and a mode changed."""

    ISC = ("isc-kea-common", "isc-kea-dhcp4", "isc-kea-hooks")
    STUBS = r"""
id() { echo 0; }; flock() { :; }; sleep() { :; }; sync() { :; }; mountpoint() { return 1; }; pgrep() { [ "$2" = kea-dhcp4 ] && grep -qx isc-kea-dhcp4-server $T/on; }
ss() { ! grep -qx isc-kea-dhcp4-server $T/on || echo 'UNCONN 10.0.0.1:67 users:(("kea-dhcp4",pid=1,fd=9))'; }
held() { local c; for c in $T/wants/$1.service.d/*.conf; do [ -e "$c" ] && compgen -G "$(sed -n 's/^ConditionPathExistsGlob=!//p' "$c")" > /dev/null && return 0; done; return 1; }  # systemd's own rule for the condition
dpkg-query() { local f="$3" n s v a line any missed=0; shift 3; for a in "$@"; do any=""; while read -r n s v; do case $n in $a) any=1; line=${f//'${Package}'/$n}; line=${line//'${db:Status-Abbrev}'/$s }
    line=${line//'${Version}'/$v}; line=${line//'${Conffiles}'/$(grep "^$n " $T/conffiles 2>/dev/null)}; printf '%b' "$line";; esac; done < $T/state; [ "$any" ] || missed=1; done; return $missed; }  # as dpkg-query: one unknown name and it ends with 1
dpkg() { case $1 in
    -L) shift; for p; do cat "$T/files-of-$p" 2>/dev/null; done;;
    --purge) [ ! -e $T/lock-late ] || { rm $T/lock-late; return 2; }; echo "PURGE $*" >> $T/did; rm -f "$(realpath -m $T/etc/kea/kea-dhcp4.conf)" $T/etc/kea/kea-dhcp4.conf; [ ! -L $T/var/lib/kea ] || rm $T/var/lib/kea; mkdir -p $T/var/lib/kea; grep -v '^kea-' $T/state > $T/s2; mv $T/s2 $T/state; [ ! -e $T/kill-in-purge ] || { rm $T/kill-in-purge; exit 137; };;
    -i) echo "INSTALL" >> $T/did; echo "dpkg $*" >> $T/asked; [ ! -e $T/kill-in-install ] || { rm $T/kill-in-install; sed -i 's/^isc-kea-common .. /isc-kea-common iHR /' $T/state; exit 137; }
        sed -i 's/^\(isc-kea-[a-z0-9-]*\) [a-zA-Z]* /\1 ii /' $T/state; echo packaged > $T/etc/kea/kea-dhcp6.conf; echo packaged > $T/etc/kea/kea-dhcp4.conf.dpkg-new; chmod 644 $T/etc/kea/keys/tls.key; chmod 755 $T/etc/kea/keys
        echo "isc-kea-common /etc/kea/kea-dhcp6.conf $(echo packaged | md5sum | cut -c1-32)" >> $T/conffiles;; esac; }
apt-cache() { :; }  # it answers from dpkg's own record of a removed package, repository or not (measured on three releases)
apparmor_parser() { [ "$1" = -N ] && cat "$2"; }
timeout() { local WAIT=$1; shift; "$@"; }
systemd-run() { echo "ASK $WAIT $*" >> $T/questions; [ ! -e $T/no-links ] || case "$*" in *StateDirectory=*) return 238;; *) return 240;; esac; }  # does a service start over a directory that is a link? 24.04: yes, 22.04 and 26.04: no, in these numbers
apt-get() { echo "$*" >> $T/asked; case "$1 $2" in "download --print-uris") [ ! -e $T/no-repository ]; return;; esac; case $1 in download) [ ! -e $T/no-download ] && touch "${3%%=*}_1_amd64.deb";; install) return 1;; esac; }
systemctl() { local u; case $1 in start|restart) for u in "${@:2}"; do u=${u%.service}; held $u && continue; echo "START $u $(ls $T/etc/kea | tr '\n' ' ')" >> $T/did; [ -e $T/dead ] || echo $u >> $T/on; done;;
    list-unit-files) echo "isc-kea-dhcp4-server.service enabled";; is-active) u=${3%.service}; grep -qx "$u" $T/on;; stop) echo "STOP $(tr '\n' ' ' < $T/on)" >> $T/did; : > $T/on;; esac; }
"""

    @staticmethod
    def _section():
        text = (ROOT / "docs" / "troubleshooting.md").read_text(encoding="utf-8")
        start = text.index("## An Install of 7.4.3 or earlier removed ISC's Kea and DHCP stopped")
        return text[start : text.index("\n## ", start + 5)]

    @classmethod
    def _script(cls):
        block = re.search(
            r"^   sudo tee /root/kea-way-back\.sh > /dev/null <<'END_OF_SCRIPT'\n(.*?)^   END_OF_SCRIPT\n",
            cls._section(),
            re.S | re.M,
        ).group(1)
        return "".join(x.removeprefix("   ") for x in block.splitlines(True))

    def _host(self, tmp_path):
        """A host after the Install: ISC's packages removed with their files kept, the distribution's kea-dhcp6 in their place."""
        for name in ("etc/kea/keys", "var/lib/kea", "var/log/kea", "root", "wants/a.wants", "srv"):
            (tmp_path / name).mkdir(parents=True)
        (tmp_path / "state").write_text(
            "".join(f"{p} rc 3\n" for p in self.ISC) + "kea-common ii 1\nkea-dhcp6-server ii 1\n", encoding="utf-8"
        )
        (tmp_path / "history.log").write_text(
            "Remove: isc-kea-ctrl-agent:amd64 (2)\n\nRemove: "
            + ", ".join(f"{p}:amd64 (3)" for p in self.ISC)
            + ", other:amd64 (9)\n",
            encoding="utf-8",
        )
        (tmp_path / "wants" / "a.wants" / "isc-kea-dhcp4-server.service").write_text("", encoding="utf-8")
        for lock in ("", "-frontend"):  # there and free, as on a host: the script asks the kernel for them
            (tmp_path / f"lock-of-dpkg{lock}").write_text("", encoding="utf-8")
        (tmp_path / "on").write_text("kea-dhcp6-server\n", encoding="utf-8")
        etc = tmp_path / "etc" / "kea"
        (etc / "kea-dhcp4.conf").write_text(
            '{"Dhcp4": {"interfaces-config": {"interfaces": ["eth1"]}, "lease-database": {"type": "memfile"}}}',
            encoding="utf-8",
        )
        (etc / "kea-dhcp6.conf").write_text("an edited one", encoding="utf-8")
        (etc / "keys" / "tls.key").write_text("k", encoding="utf-8")
        (etc / "keys" / "tls.key").chmod(0o600)
        (etc / "keys").chmod(0o700)
        (tmp_path / "var/lib/kea/kea-leases4.csv").write_text(
            "address,hwaddr,client_id,valid_lifetime,expire\n10.0.0.5,02:00,,3600,4102444800\n10.0.0.6,02:01,,0,1\n",
            encoding="utf-8",
        )
        return etc

    def _run(self, tmp_path, *words, edit=None, stubs=""):
        script = self._script()
        for old, new in edit or []:
            assert script.count(old) >= 1, old
            script = script.replace(old, new)
        assert script.endswith('\nmain "$@"\n')
        script = script[: -len('main "$@"\n')]
        for path in (
            "/root/kea-way-back",
            "/run/kea-way-back.lock",
            "/etc/kea",
            "/var/lib/kea",
            "/var/log/kea",
            "/var/log/apt",
            "/etc/systemd/system",
            "/var/lib/dpkg/updates",
            "/var/lib/dpkg/lock",
            "^/etc/apparmor.d/",
            "> /sys/kernel/security/apparmor/.remove",
            "find / ",
        ):
            assert path in script, path
        t = str(tmp_path)
        for old, new in {
            "B=/root/": f"B={t}/root/",
            "/run/kea-way-back.lock": f"{t}/lock",
            "ETC=/etc/kea": f"ETC={t}/etc/kea",
            "LIB=/var/lib/kea": f"LIB={t}/var/lib/kea",
            "LOG=/var/log/kea": f"LOG={t}/var/log/kea",
            "/var/log/apt/": f"{t}/",
            "/etc/systemd/system": f"{t}/wants",
            "/var/lib/dpkg/updates": f"{t}/updates",
            "/var/lib/dpkg/lock": f"{t}/lock-of-dpkg",
            "^/etc/apparmor.d/": f"^{t}/apparmor.d/",
            "> /sys/kernel/security/apparmor/.remove": f"| sed 's/$/\\n/' >> {t}/unloaded",
            "find / ": f"find {t}/srv {t}/var ",
        }.items():
            script = script.replace(old, new)
        path = tmp_path / "w.sh"
        path.write_text(f"T={t}\n" + script + self.STUBS + stubs + '\nmain "$@"\n', encoding="utf-8")
        done = subprocess.run(
            ["bash", str(path), *words], capture_output=True, text=True, timeout=120, preexec_fn=_plain_signals
        )
        did = tmp_path / "did"
        return done, (did.read_text(encoding="utf-8") if did.exists() else "")

    @staticmethod
    def _tree(*tops):
        out = {}
        for top in tops:
            for path in [top, *sorted(top.rglob("*"))]:
                kind = os.readlink(path) if path.is_symlink() else oct(path.stat().st_mode)
                out[str(path)] = (kind, path.read_bytes() if path.is_file() else None)
        return out

    def test_the_page_prints_the_sum_of_the_script_it_prints(self):
        digest = hashlib.sha256(self._script().encode("utf-8")).hexdigest()
        assert f'echo "{digest}  /root/kea-way-back.sh" | sudo sha256sum -c' in self._section()

    def test_a_changed_script_is_run_again(self):
        """What apt, dpkg, systemd and Kea really do with these lines no test of this file can say: the cells of tests/kea_compat/q291_way_back.sh do. Whoever moves this pin has run them on
        22.04, 24.04 and 26.04 (`bash tests/kea_compat/q291_way_back.sh <release>`, or the job `way-back` of the Kea compatibility workflow) on the text the sum names."""
        script = self._script()
        cells = re.search(r'^CELLS="([^"]+)"$', CELLS_OF_THE_WAY_BACK.read_text("utf-8"), re.M).group(1).split()
        assert (hashlib.sha256(script.encode("utf-8")).hexdigest(), len(script.splitlines())) == (
            "2a158b1bf7ff4c7369099a69bb5ed17700f3413332a9b190b3b164ad934eff1e",
            305,
        )
        assert cells == RAN_ON_THAT_TEXT
        cases = CELLS_OF_THE_WAY_BACK.read_text("utf-8").split("  case $CELL in\n")[1]
        assert [c for c in cells if not re.search(rf"^ *(?:\w+\|)*{c}(?:\|\w+)*\) ", cases, re.M)] == []
        job = (
            (ROOT / ".github" / "workflows" / "kea-compat.yml")
            .read_text("utf-8")
            .split("\n  way-back:\n")[1]
            .split("\n  summary:")[0]
        )
        assert 'run: bash tests/kea_compat/q291_way_back.sh "${{ matrix.ubuntu }}"' in job
        assert "ubuntu: ['22.04', '24.04', '26.04']" in job and "continue-on-error" not in job

    def test_nothing_on_the_page_changes_a_package_but_the_script(self):
        """A step a reader could run out of order is a purge without its check: the blocks beside the script install and remove nothing."""
        page = self._section().replace(self._script(), "")
        blocks = re.findall(r"^( *)```bash\n(.*?)^\1```", page, re.S | re.M)
        outside = "\n".join(b for _, b in blocks if "END_OF_SCRIPT" not in b)
        assert not re.search(r"\b(purge|install|remove|autoremove|rm|cp|mv)\b", outside), outside
        assert "sudo bash /root/kea-way-back.sh\n" in outside and "sudo bash /root/kea-way-back.sh go\n" in outside

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_half_a_script_does_nothing(self, tmp_path):
        """A paste that broke off: without its last line the script only defines functions, and the sum does not match either."""
        lines = self._script().splitlines(True)
        assert lines[-1] == 'main "$@"\n'
        path = tmp_path / "half.sh"
        path.write_text("".join(lines[:-1]), encoding="utf-8")
        done = subprocess.run(["bash", str(path), "go"], capture_output=True, text=True, timeout=60)
        assert (done.returncode, done.stdout, done.stderr) == (0, "", "")

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_the_look_changes_nothing(self, tmp_path):
        self._host(tmp_path)
        before = self._tree(tmp_path / "etc", tmp_path / "var", tmp_path / "root")
        done, did = self._run(tmp_path)
        assert done.returncode == 0 and "Nothing was changed." in done.stdout, done
        assert "isc-kea-dhcp4=3" in done.stdout and "kea-common kea-dhcp6-server" in done.stdout, done.stdout
        assert did == "" and before == self._tree(tmp_path / "etc", tmp_path / "var", tmp_path / "root")

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("layout", ["plain", "etc", "conf", "chain", "relative", "secret", "dangling", "lib"])
    @pytest.mark.parametrize("killed", ["", "purge", "install"])
    def test_every_file_and_every_link_is_as_it_was(self, tmp_path, layout, killed):
        """(B3-1, B3-2) The purge deletes kea-dhcp4.conf through its link; apt had taken the link /var/lib/kea already."""
        etc, lib, srv = self._host(tmp_path), tmp_path / "var" / "lib" / "kea", tmp_path / "srv"
        conf, words = etc / "kea-dhcp4.conf", ["go"]
        if layout == "etc":
            etc.rename(srv / "kea")
            etc.symlink_to(srv / "kea")
        elif layout == "conf":
            conf.rename(srv / "dhcp4.conf")
            conf.symlink_to(srv / "dhcp4.conf")
        elif layout == "chain":
            conf.rename(srv / "real.conf")
            (srv / "hop.conf").symlink_to("real.conf")
            conf.symlink_to(srv / "hop.conf")
        elif layout == "relative":
            conf.rename(etc / "keys" / "dhcp4.conf")
            conf.symlink_to("keys/dhcp4.conf")
        elif layout == "secret":
            (srv / "pw").write_text("synthetic", encoding="utf-8")
            (srv / "pw").chmod(0o400)
            (etc / "pw").symlink_to(srv / "pw")
        elif layout == "dangling":
            (etc / "old.key").symlink_to(srv / "nowhere")
        elif layout == "lib":
            lib.rename(srv / "leases")
            lib.symlink_to(srv / "leases")
        before = self._tree(etc, lib, srv)
        if layout == "lib":  # what apt 3 leaves
            lib.unlink()
            lib.mkdir()
            refused, did = self._run(tmp_path, "go")
            assert refused.returncode == 1 and "leases=DIR" in refused.stdout and did == "", refused
            words.append(f"leases={srv / 'leases'}")
        if killed:
            (tmp_path / f"kill-in-{killed}").write_text("", encoding="utf-8")
            first, _ = self._run(tmp_path, *words)
            assert first.returncode == 137, first
        done, did = self._run(tmp_path, *words)
        assert done.returncode == 0 and "\nDONE." in done.stdout, done
        after = self._tree(etc, lib, srv)
        assert after == before
        assert "START" in did and did.index("PURGE") < did.index("INSTALL") < did.index("START"), did
        assert did.count("PURGE") == 1, "a second run does not purge what is gone"
        assert (layout == "dangling") == ("LEADS NOWHERE already" in done.stdout)
        again, _ = self._run(tmp_path, "go")
        assert again.returncode == 0 and "Nothing to put back" in again.stdout, again

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize(
        "fault, says",
        [
            ("a file of the copy is not the same", "the copy of"),
            ("a link's content is not in the copy", "the copy of"),
            ("the copy breaks off", "could not be copied"),
            ("no room", "no room for the copy"),
            ("another dpkg runs", "another apt or dpkg runs"),
            ("apt above a dpkg runs", "another apt or dpkg runs"),
            ("a file that cannot be read", "holds a file that cannot be read"),
            ("no download", "could not be downloaded"),
            ("no repository", "apt cannot get"),
            ("no list", "neither apt's log nor dpkg"),
            ("no configuration file", "no configuration file of a DHCP daemon"),
            ("the distribution's file in its place", "no configuration file of a DHCP daemon"),
            ("a daemon still runs", "a Kea daemon still runs"),
            ("reinstalled by hand", "put back already, in another way"),
        ],
    )
    def test_no_purge_unless_the_way_back_is_on_the_disk(self, request, tmp_path, fault, says):
        etc, stubs, edit = self._host(tmp_path), "", None
        if fault == "a file of the copy is not the same":
            stubs = 'tar() { command tar "$@" || return; case "$*" in *-xpf*) echo x >> "$2/keys/tls.key" 2>/dev/null;; esac; true; }'
        elif fault == "a link's content is not in the copy":
            (tmp_path / "srv" / "c").write_text("c", encoding="utf-8")
            (etc / "c").symlink_to(tmp_path / "srv" / "c")
            edit = [("tar -h $KEPT --null", "tar $KEPT --null")]
        elif fault == "the copy breaks off":
            stubs = "tar() { cat > /dev/null; return 1; }"
        elif fault == "no room":
            stubs = "df() { echo; echo / 100000 50000 51200 50% /; }"
        elif "dpkg runs" in fault:
            lock = tmp_path / ("lock-of-dpkg" if fault == "another dpkg runs" else "lock-of-dpkg-frontend")
            hold = "import fcntl,sys,time; f = open(sys.argv[1], 'w'); fcntl.lockf(f, fcntl.LOCK_EX); print('held', flush=True); time.sleep(100)"
            other = subprocess.Popen([sys.executable, "-c", hold, str(lock)], stdout=subprocess.PIPE)
            request.addfinalizer(other.kill)
            other.stdout.readline()
        elif fault == "a file that cannot be read":
            stubs = 'cat() { case "$*" in *tls.key*) echo "cat: tls.key: Input/output error" >&2; return 1;; esac; command cat "$@"; }'
            edit = [
                (
                    "-exec cat -- {} + 2>&1 >/dev/null",
                    '-print 2>&1 | while read -r f; do cat "$f" 2>&1 >/dev/null; done',
                )
            ]
        elif fault == "no download":
            (tmp_path / "no-download").write_text("", encoding="utf-8")
        elif fault == "no repository":
            (tmp_path / "no-repository").write_text("", encoding="utf-8")
        elif fault == "no list":
            (tmp_path / "history.log").write_text("", encoding="utf-8")
            (tmp_path / "state").write_text("kea-common ii 1\nisc-kea-common rc 3\n", encoding="utf-8")
            (tmp_path / "root" / "kea-way-back").mkdir()
        elif fault == "no configuration file":
            (etc / "kea-dhcp4.conf").unlink()
        elif fault == "the distribution's file in its place":
            digest = hashlib.md5((etc / "kea-dhcp4.conf").read_bytes(), usedforsecurity=False).hexdigest()
            (tmp_path / "conffiles").write_text(f"kea-dhcp4-server /etc/kea/kea-dhcp4.conf {digest}", encoding="utf-8")
            with (tmp_path / "state").open("a", encoding="utf-8") as state:
                state.write("kea-dhcp4-server ii 1\n")
        elif fault == "a daemon still runs":
            stubs = "pgrep() { [ $1 != -ax ] || echo 1 kea-dhcp6; }"  # it came after the look
        elif fault == "reinstalled by hand":
            (tmp_path / "state").write_text("isc-kea-common ii 4\nisc-kea-dhcp4 ii 4\n", encoding="utf-8")
        before = self._tree(tmp_path / "etc", tmp_path / "var", tmp_path / "srv")
        words = ["go", "unused=dhcp4"] if "configuration" in says else ["go"]  # nor when the person says so
        done, did = self._run(tmp_path, *words, stubs=stubs, edit=edit)
        assert done.returncode == 1 and "STOPPED: " in done.stdout and says in done.stdout, done
        assert "PURGE" not in did and "START isc" not in did, did
        if "copy of" not in says and "copied" not in says and "still runs" not in says:
            assert did == "", "what can fail without Kea being down is asked before anything is stopped"
        assert (tmp_path / "on").read_text(encoding="utf-8") == "kea-dhcp6-server\n", "what ran before runs again"
        assert before == self._tree(tmp_path / "etc", tmp_path / "var", tmp_path / "srv")

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("daemon", ["dhcp6", "ctrl-agent", "dhcp-ddns"])
    @pytest.mark.parametrize("set_to_start", [True, False])
    def test_a_daemon_whose_file_was_deleted_is_no_dead_end(self, tmp_path, daemon, set_to_start):
        """(B3-4) ISC's `isc-kea` brings four daemons; a file that was not there before is not missing from the copy."""
        etc = self._host(tmp_path)
        (etc / "kea-dhcp6.conf").unlink()
        unit = f"isc-kea-{daemon}" + ("" if daemon == "ctrl-agent" else "-server") + ".service"
        log = tmp_path / "history.log"
        log.write_text(
            log.read_text(encoding="utf-8").replace("(3), other", f"(3), isc-kea-{daemon}:amd64 (3), other"), "utf-8"
        )
        with (tmp_path / "state").open("a", encoding="utf-8") as state:
            state.write(f"isc-kea-{daemon} rc 3\n")
        if set_to_start:
            (tmp_path / "wants" / "a.wants" / unit).write_text("", encoding="utf-8")
        stubs = f'eval "systemctl_() $(declare -f systemctl | tail -n +2)"; systemctl() {{ systemctl_ "$@"; [ $1 != restart ] || echo "UNITS $*" >> $T/did; [ $1 != list-unit-files ] || echo "{unit} enabled"; }}'
        words = ["go"]
        first, did = self._run(tmp_path, *words, stubs=stubs)
        if daemon == "dhcp6" and set_to_start:
            assert first.returncode == 1 and "add unused=dhcp6" in first.stdout and did == "", first
            words.append("unused=dhcp6")
            first, did = self._run(tmp_path, *words, stubs=stubs)
        assert first.returncode == 0 and "\nDONE." in first.stdout, first
        assert f"kea-{daemon} was not started" in first.stdout, first.stdout
        assert "UNITS restart isc-kea-dhcp4-server.service\n" in did and f"restart isc-kea-{daemon}" not in did, did
        assert not (etc / f"kea-{daemon}.conf").exists(), "no file is made for it"

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("case", ["no leases anywhere", "leases in both places"])
    def test_it_asks_where_the_leases_are(self, tmp_path, case):
        self._host(tmp_path)
        lease = tmp_path / "var" / "lib" / "kea" / "kea-leases4.csv"
        if case == "no leases anywhere":
            lease.write_text("address,hwaddr,client_id,valid_lifetime,expire\n", encoding="utf-8")
        else:
            (tmp_path / "srv" / "kea-leases4.csv").write_text("address\n10.0.0.9,02:00,,3600,4102444800\n", "utf-8")
        done, did = self._run(tmp_path, "go")
        assert done.returncode == 1 and "leases=here" in done.stdout and did == "", done
        done, did = self._run(tmp_path, "go", "leases=here")
        assert done.returncode == 0 and "\nDONE." in done.stdout, done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("where", ["etc", "lib", "the server's own id"])
    def test_no_daemon_starts_before_the_files_are_compared_with_the_record(self, tmp_path, where):
        """The putting back itself can go wrong (a disk that is full, a mount that came in between): the look at the result is a step of its own."""
        etc = self._host(tmp_path)
        bad = "$ETC" if where == "etc" else "$LIB"
        name = "kea*4*" if where != "the server's own id" else "kea-dhcp6-serverid"
        (tmp_path / "var" / "lib" / "kea" / "kea-dhcp6-serverid").write_text("00:01", encoding="utf-8")
        look = f"records {bad} $B/after"
        edit = [(look, f"rm {bad}/{name}; {look}")]
        done, did = self._run(tmp_path, "go", edit=edit)
        assert done.returncode == 1 and "is not as it was" in done.stdout and "START" not in did, done
        assert (tmp_path / "root" / "kea-way-back" / "copy" / "etc-kea" / "kea-dhcp4.conf").exists()
        assert self._run(tmp_path, "go")[0].returncode == 0, "the same command again puts it right"
        assert (etc / "kea-dhcp4.conf").exists()

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_the_lease_file_is_the_one_the_configuration_names(self, tmp_path):
        """Its own name is read, and a comment is not."""
        etc, lib = self._host(tmp_path), tmp_path / "var" / "lib" / "kea"
        (lib / "kea-leases4.csv").rename(lib / "mine.csv")
        (etc / "kea-dhcp4.conf").write_text(
            '{"Dhcp4": {"interfaces-config": {"interfaces": ["eth1"]},\n'
            f'// "lease-database": {{"type": "memfile", "name": "{lib}/old.csv"}},\n'
            f'"lease-database": {{"type": "memfile", "name": "{lib}/mine.csv"}}}}}}\n',
            encoding="utf-8",
        )
        look, _ = self._run(tmp_path)
        assert look.returncode == 0 and f"{lib}/mine.csv, 2 lines" in look.stdout and "leases=" not in look.stdout, look

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_a_comment_names_no_lease_file(self, tmp_path):
        etc = self._host(tmp_path)
        (etc / "kea-dhcp4.conf").write_text(
            '{"Dhcp4": {"interfaces-config": {"interfaces": ["eth1"]},\n# "lease-database": {"type": "mysql"},\n"valid-lifetime": 60}}\n',
            encoding="utf-8",
        )
        look, _ = self._run(tmp_path)
        assert look.returncode == 0 and "kea-leases4.csv, 2 lines" in look.stdout, look

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("case", ["a database", "a mounted disk"])
    def test_it_does_not_ask_where_no_link_can_be_lost(self, tmp_path, case):
        etc = self._host(tmp_path)
        (tmp_path / "srv" / "kea-leases4.csv").write_text("address\n10.0.0.9,02:00,,3600,4102444800\n", "utf-8")
        stubs = 'mountpoint() { [[ "$*" == *var/lib/kea ]]; }'
        if case == "a database":
            stubs = ""
            text = (etc / "kea-dhcp4.conf").read_text("utf-8")
            (etc / "kea-dhcp4.conf").write_text(text.replace("memfile", "mysql"), "utf-8")
        look, _ = self._run(tmp_path, stubs=stubs)
        assert look.returncode == 0 and "leases=here" not in look.stdout and "If all of this is right" in look.stdout, (
            look
        )

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_a_lease_directory_that_is_not_there_is_made(self, tmp_path):
        self._host(tmp_path)
        lib = tmp_path / "var" / "lib" / "kea"
        (lib / "kea-leases4.csv").unlink()
        lib.rmdir()
        done, _ = self._run(
            tmp_path, "go", "leases=here", stubs='install() { mkdir -p "${@: -1}"; }'
        )  # no account _kea here
        assert done.returncode == 0 and "\nDONE." in done.stdout and lib.is_dir(), done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_an_added_lease_does_not_run_into_a_line_that_broke_off(self, tmp_path):
        """A daemon that was killed leaves a last line with no line break."""
        self._host(tmp_path)
        lease, mark = tmp_path / "var" / "lib" / "kea" / "kea-leases4.csv", self.PHASES["installed"]
        self._run(tmp_path, "go", edit=[(mark, f"kill -9 $$; {mark}")])
        lease.write_text(lease.read_text("utf-8").split("\n")[0] + "\n10.0.0.9,02:09,,3600,4102444800", "utf-8")
        done, _ = self._run(tmp_path, "go")
        assert done.returncode == 0, done
        assert [x.split(",")[0] for x in lease.read_text("utf-8").split("\n")] == [
            "address",
            "10.0.0.9",
            "10.0.0.5",
            "",
        ]

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_a_directory_gets_its_owner_back(self, tmp_path):
        etc = self._host(tmp_path)
        done, _ = self._run(tmp_path, "go", stubs='chown() { echo "$*" >> $T/owners; }')
        assert done.returncode == 0, done
        assert f"{etc.owner()}:{etc.group()} -- ./keys" in (tmp_path / "owners").read_text("utf-8").split("\n")

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("name, text", [("left.conf", "the distribution's"), ("x.conf.dpkg-new", "anything")])
    def test_what_a_removed_package_left_is_no_question(self, tmp_path, name, text):
        """After the purge dpkg no longer knows its packages' files: their sums were kept. And nobody edits a .dpkg-new."""
        etc, mark = self._host(tmp_path), self.PHASES["purged"]
        (tmp_path / "conffiles").write_text(
            f"kea-dhcp6-server /etc/kea/left.conf {hashlib.md5(b'the distribution' + bytes([39]) + b's').hexdigest()}\n",  # nosec B324 - dpkg's own sums
            encoding="utf-8",
        )
        self._run(tmp_path, "go", edit=[(mark, f"kill -9 $$; {mark}")])
        (etc / name).write_text(text, encoding="utf-8")
        look, _ = self._run(tmp_path)
        assert look.returncode == 0 and "CHANGED in" not in look.stdout, look

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_every_package_of_the_distribution_goes(self, tmp_path):
        self._host(tmp_path)
        every = [
            "kea-admin",
            "kea-common",
            "kea-ctrl-agent",
            "kea-dhcp4-server",
            "kea-dhcp6-server",
            "kea-dhcp-ddns-server",
        ]
        state = "".join(f"{p} rc 3\n" for p in self.ISC) + "".join(f"{p} ii 1\n" for p in every)
        (tmp_path / "state").write_text(state, encoding="utf-8")
        done, did = self._run(tmp_path, "go")
        assert done.returncode == 0 and set(every) <= set(did.split("PURGE")[1].split("\n")[0].split()), did

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_a_daemon_whose_file_names_no_interface_is_no_fault(self, tmp_path):
        etc = self._host(tmp_path)
        conf = etc / "kea-dhcp4.conf"
        conf.write_text(conf.read_text("utf-8").replace('["eth1"]', "[]"), "utf-8")
        done, _ = self._run(tmp_path, "go", stubs="ss() { :; }")
        assert done.returncode == 0 and "its file names none: it was not in use" in done.stdout, done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_a_unit_that_failed_too_often_is_started(self, tmp_path):
        """systemd refuses a unit that hit its start limit until it is reset."""
        self._host(tmp_path)
        stubs = 'eval "systemctl_() $(declare -f systemctl | tail -n +2)"; systemctl() { case $1 in reset-failed) touch $T/reset;; restart) [ -e $T/reset ] && systemctl_ "$@";; *) systemctl_ "$@";; esac; }'
        done, _ = self._run(tmp_path, "go", stubs=stubs)
        assert done.returncode == 0 and "\nDONE." in done.stdout, done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_the_list_comes_from_dpkg_where_apts_log_is_gone(self, tmp_path):
        self._host(tmp_path)
        (tmp_path / "history.log").unlink()
        done, _ = self._run(tmp_path)
        assert done.returncode == 0 and "isc-kea-dhcp4=3" in done.stdout and "isc-kea-common=3" in done.stdout, done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("fault", ["a daemon is down", "no port", "a daemon nobody set up is down"])
    def test_done_is_said_only_for_daemons_that_are_there(self, tmp_path, fault):
        self._host(tmp_path)
        stubs = {
            "a daemon is down": "touch $T/dead",
            "no port": "ss() { :; }",
            "a daemon nobody set up is down": 'eval "systemctl_() $(declare -f systemctl | tail -n +2)"; systemctl() { case "$*" in list-unit-files*) printf "isc-kea-dhcp4-server.service e\\nisc-kea-ctrl-agent.service e\\n";; "restart isc-kea-ctrl-agent"*) ;; *) systemctl_ "$@";; esac; }',
        }[fault]
        if fault == "a daemon nobody set up is down":
            # ISC's packaged kea-ctrl-agent.conf names a password file that is not there: that daemon never ran, and is no reason to hold the rest
            agent = tmp_path / "etc" / "kea" / "kea-ctrl-agent.conf"
            agent.write_text("packaged", encoding="utf-8")
            digest = hashlib.md5(agent.read_bytes(), usedforsecurity=False).hexdigest()
            (tmp_path / "conffiles").write_text(f"isc-kea-ctrl-agent {agent} {digest}\n", encoding="utf-8")
            with (tmp_path / "state").open("a", encoding="utf-8") as state:
                state.write("isc-kea-ctrl-agent rc 3\n")
            log = tmp_path / "history.log"
            log.write_text(
                log.read_text("utf-8").replace("(3), other", "(3), isc-kea-ctrl-agent:amd64 (3), other"), "utf-8"
            )
            (tmp_path / "wants" / "a.wants" / "isc-kea-ctrl-agent.service").write_text("", encoding="utf-8")
            done, did = self._run(tmp_path, "go", stubs=stubs)
            assert done.returncode == 0 and "\nDONE." in done.stdout and "it was not in use" in done.stdout, done
            return
        done, did = self._run(tmp_path, "go", stubs=stubs)
        assert done.returncode == 1 and "DONE" not in done.stdout and "START" in did, done
        assert "a daemon does not run or does not listen (above)" in done.stdout and self._tells_the_way_out(done)
        down = "isc-kea-dhcp4-server.service DOES NOT RUN: sudo journalctl -u isc-kea-dhcp4-server.service -n 20"
        assert (down in done.stdout) != ("LISTENS ON NO ADDRESS" in done.stdout), (
            "one reason to look for, the right one"
        )
        assert (tmp_path / "root" / "kea-way-back" / "copy" / "etc-kea" / "kea-dhcp4.conf").exists()

    def _tells_the_way_out(self, done, *words):
        """The last lines of every stop: whether DHCP runs, and the one command."""
        command = " ".join(["This brings DHCP back: sudo bash /root/kea-way-back.sh go", *words])
        lines = done.stdout.rstrip("\n").split("\n")
        return (
            lines[-1].endswith(command) and "DHCPv4 IS DOWN on this host" in done.stdout[done.stdout.index("STOPPED") :]
        )

    PHASES = {
        "copying": "            copy; hold",
        "before purging": "hold\n",
        "purging": "remove_the_distributions; install_iscs",
        "purged": "install_iscs\n",
        "installed": "put_back $ETC etc-kea &&",
        "compared": "records $ETC $B/after",
        "put back": "start_and_check\n    trap",
    }

    def _boot(self, tmp_path):
        """A restart of the machine: systemd starts ISC's daemon where its package and its unit are there and no condition holds it; it gives out a lease and keeps its file."""
        host = f'T={tmp_path}; B=$T/root/kea-way-back\n{self.STUBS}\n: > $T/on; ! grep -q "^isc-kea-dhcp4 ii" $T/state || systemctl start isc-kea-dhcp4-server\n'
        subprocess.run(["bash", "-c", host], check=True, timeout=60)
        up = "isc-kea-dhcp4-server" in (tmp_path / "on").read_text(encoding="utf-8")
        if up:
            with (tmp_path / "var" / "lib" / "kea" / "kea-leases4.csv").open("a", encoding="utf-8") as f:
                f.write("10.0.0.7,02:07,,3600,4102444800\n")
        return up

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("phase", list(PHASES))
    def test_a_restart_of_the_machine_at_every_phase(self, tmp_path, phase):
        """(C3-1) No daemon starts while the files are not back; one that started after they were is left alone, and its leases stay."""
        etc, mark = self._host(tmp_path), self.PHASES[phase]
        before = self._tree(etc)
        cut, _ = self._run(tmp_path, "go", edit=[(mark, f"kill -9 $$; {mark}")])
        assert cut.returncode == -9, cut
        did = tmp_path / "did"
        did.write_text("", encoding="utf-8")
        assert self._boot(tmp_path) == (phase == "put back")
        did.write_text("", encoding="utf-8")
        done, did = self._run(tmp_path, "go")
        assert done.returncode == 0 and "\nDONE." in done.stdout, done
        leases = (tmp_path / "var" / "lib" / "kea" / "kea-leases4.csv").read_text(encoding="utf-8")
        assert self._tree(etc) == before and "10.0.0.5," in leases
        if phase == "put back":
            assert did == "" and "runs already and is left alone" in done.stdout and "10.0.0.7," in leases, did
        else:
            assert "START isc-kea-dhcp4-server" in did, did
        assert not list((tmp_path / "wants").glob("*.service.d")), "nothing of the hold is left"

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("phase", list(PHASES))
    @pytest.mark.parametrize("signal", ["HUP", "INT", "TERM"])
    def test_a_stop_says_that_dhcp_is_down_and_how_it_comes_back(self, tmp_path, phase, signal):
        self._host(tmp_path)
        (tmp_path / "on").write_text("kea-dhcp6-server\nkea-ctrl-agent\n", encoding="utf-8")
        mark = self.PHASES[phase]
        new = f"kill -{signal} $$; {mark}"
        cut, did = self._run(tmp_path, "go", "leases=here", edit=[(mark, new)])
        assert cut.returncode == 1 and "STOPPED: it was interrupted" in cut.stdout, cut
        assert self._tells_the_way_out(cut, "leases=here"), cut.stdout
        on = (tmp_path / "on").read_text(encoding="utf-8").split()
        if phase in ("copying", "before purging"):
            assert on == ["kea-dhcp6-server", "kea-ctrl-agent"] and "started again:" in cut.stdout
        assert ("No Kea daemon starts on this host" in cut.stdout) is (
            phase in ("purging", "purged", "installed", "compared")
        )
        done, _ = self._run(tmp_path, "go", "leases=here")
        assert done.returncode == 0 and "\nDONE." in done.stdout, done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("on", ["isc-kea-dhcp4-server", "kea-dhcp6-server"])
    def test_a_stop_before_it_knows_the_daemons_says_it_too(self, tmp_path, on):
        self._host(tmp_path)
        (tmp_path / "on").write_text(f"{on}\n", encoding="utf-8")
        cut, _ = self._run(tmp_path, "go", "bogus")
        assert cut.returncode == 1
        assert ("DHCP IS DOWN on this host" in cut.stdout) is (on == "kea-dhcp6-server"), (
            "the stub's kea-dhcp6 does not listen"
        )

    #: `ln` fails, but for the link `starts_over_a_link` asks this host's systemd about
    NO_LINK_BUT_THE_QUESTIONS = 'ln() { case "$*" in *kea-way-back.asks) command ln "$@" ;; *) return 1 ;; esac; }'

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_a_link_that_cannot_be_made_takes_nothing_away(self, tmp_path):
        self._host(tmp_path)
        lib, srv = tmp_path / "var" / "lib" / "kea", tmp_path / "srv" / "l"
        srv.mkdir()
        (srv / "kea-leases4.csv").write_bytes((lib / "kea-leases4.csv").read_bytes())
        before = self._tree(lib)
        cut, _ = self._run(tmp_path, "go", f"leases={srv}", stubs=self.NO_LINK_BUT_THE_QUESTIONS)
        assert cut.returncode == 1 and "could not be made a link" in cut.stdout and self._tree(lib) == before, cut

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_a_stop_while_dhcp_runs_does_not_say_it_is_down(self, tmp_path):
        self._host(tmp_path)
        (tmp_path / "on").write_text("isc-kea-dhcp4-server\n", encoding="utf-8")
        (tmp_path / "no-download").write_text("", encoding="utf-8")
        cut, did = self._run(tmp_path, "go")
        last = cut.stdout.rstrip("\n").split("\n")[-2:]
        assert cut.returncode == 1 and did == "" and last[0].strip() == "kea-dhcp4 runs and listens", cut
        assert last[1].endswith("Then go on with: sudo bash /root/kea-way-back.sh go"), last

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_a_daemon_that_serves_is_named_before_it_is_stopped(self, tmp_path):
        self._host(tmp_path)
        (tmp_path / "on").write_text("isc-kea-dhcp4-server\n", encoding="utf-8")
        done, did = self._run(tmp_path, "go")
        assert (
            "isc-kea-dhcp4-server SERVES NOW AND IS STOPPED" in done.stdout
            and "Stopping: isc-kea-dhcp4-server" in done.stdout
        )
        assert done.returncode == 0 and did.startswith("STOP isc-kea-dhcp4-server"), did

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("since", ["a smaller file", "an empty file", "rotated", "a longer file", "all gone"])
    def test_a_lease_file_written_since_is_never_written_over(self, tmp_path, since):
        """(C3-1) The check is about loss: every running lease of the copy is there in the end, and nothing newer is replaced or read after an older one."""
        self._host(tmp_path)
        lib = tmp_path / "var" / "lib" / "kea"
        head = "address,hwaddr,client_id,valid_lifetime,expire\n"
        (lib / "kea-leases4.csv.1").write_text(
            head + "10.0.0.5,02:aa,,3600,4102444000\n10.0.0.8,02:08,,3600,4102444800\n", "utf-8"
        )
        now = {
            "a smaller file": (head + "10.0.0.7,02:07,,3600,4102444800", None),
            "an empty file": ("", None),
            "rotated": (head + "10.0.0.7,02:07,,3600,4102444800\n", head + "10.0.0.5,02:bb,,3600,4102444801\n"),
            "a longer file": ((lib / "kea-leases4.csv").read_text("utf-8") + "10.0.0.7,02:07,,3600,4102444800\n", None),
            "all gone": (None, None),
        }[since]
        (tmp_path / "base").write_text(now[0] or "", encoding="utf-8")
        (tmp_path / "two").write_text(now[1] or "", encoding="utf-8")
        act = (
            f"rm {lib}/*; "
            + (f"cp $T/base {lib}/kea-leases4.csv; " if now[0] is not None else "")
            + (f"cp $T/two {lib}/kea-leases4.csv.2; " if now[1] else "")
        )
        mark = "put_back $ETC etc-kea &&"
        done, _ = self._run(tmp_path, "go", edit=[(mark, f"{act} {mark}")])
        assert done.returncode == 0 and "\nDONE." in done.stdout and "that are missing: 0" in done.stdout, done
        order = [
            lib / f"kea-leases4.csv{x}" for x in (".2", ".1", "")
        ]  # as Kea reads them: the last line of an address counts
        last = {}
        for line in "".join(p.read_text("utf-8") for p in order if p.exists()).splitlines():
            last[line.split(",")[0]] = line.split(",")[1]
        want = {"address": "hwaddr", "10.0.0.5": "02:bb" if since == "rotated" else "02:00", "10.0.0.8": "02:08"}
        if since in ("a smaller file", "rotated", "a longer file"):
            want["10.0.0.7"] = "02:07"
        assert {k: v for k, v in last.items() if k != "10.0.0.6"} == want, last

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_leases_that_cannot_be_completed_are_a_stop(self, tmp_path):
        self._host(tmp_path)
        mark = "put_back $ETC etc-kea &&"
        edit = [(mark, f"sed -i /10.0.0.5/d $LIB/kea-leases4.csv; {mark}"), (' - >> "$f"; fi', " - > /dev/null; fi")]
        done, did = self._run(tmp_path, "go", edit=edit)
        assert done.returncode == 1 and "could not be completed" in done.stdout and "START" not in did, done
        assert self._tells_the_way_out(done)

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("phase", ["purging", "purged", "installed"])
    @pytest.mark.parametrize("linked", [False, True])
    def test_a_file_changed_after_the_copy_is_asked_about(self, tmp_path, linked, phase):
        """(C3-2) After an interruption a person edits a file, or puts a file where a link was, or makes a new one. Nothing is written before the answer, and neither version is lost."""
        for answer in ("now", "copy"):
            top = tmp_path / answer
            top.mkdir()
            etc, srv = self._host(top), top / "srv"
            conf = etc / "kea-dhcp4.conf"
            if linked:
                conf.rename(srv / "d.conf")
                conf.symlink_to(srv / "d.conf")
            (etc / "mine.inc").symlink_to(srv / "m.inc")
            (srv / "m.inc").write_text("m", encoding="utf-8")
            before = self._tree(etc, srv)
            edited = conf.read_text(encoding="utf-8").replace("eth1", "eth2")
            mark = self.PHASES[phase]
            self._run(top, "go", edit=[(mark, f"kill -9 $$; {mark}")])
            conf.unlink(missing_ok=True)
            conf.write_text(edited, encoding="utf-8")
            (etc / "new.inc").write_text("made since", encoding="utf-8")
            there = self._tree(etc, srv)
            (top / "did").write_text("", encoding="utf-8")
            look, _ = self._run(top)
            refused, did = self._run(top, "go")
            for said in (look.stdout, refused.stdout):
                assert "kea-dhcp4.conf: sudo diff " in said and "new.inc is new" in said and "files=now" in said, said
                assert "mine.inc" not in said.split("CHANGED in")[1]
            assert refused.returncode == 1 and did == "" and self._tree(etc, srv) == there, refused
            done, _ = self._run(top, "go", f"files={answer}")
            assert done.returncode == 0 and "\nDONE." in done.stdout, done
            kept = [p for p in (top / "root").glob("kea-way-back.done-*/**/*") if p.is_file() and not p.is_symlink()]
            texts = [p.read_text(encoding="utf-8", errors="replace") for p in kept]
            if answer == "now":
                assert conf.read_text(encoding="utf-8") == edited and not conf.is_symlink()
                assert (etc / "new.inc").read_text(encoding="utf-8") == "made since"
                assert (etc / "mine.inc").is_symlink() and (etc / "mine.inc").read_text(encoding="utf-8") == "m"
                assert any("eth1" in t for t in texts), "the copy of before is kept beside it"
            else:
                assert self._tree(etc, srv) == before
                assert "made since" in texts and edited in texts and "Kept, not deleted" in done.stdout

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("phase", ["copying", "put back"])
    def test_an_edit_outside_the_removal_is_simply_kept(self, tmp_path, phase):
        """Before the removal the next run copies what is there then; once the files are back it writes none of them."""
        etc, mark = self._host(tmp_path), self.PHASES[phase]
        self._run(tmp_path, "go", edit=[(mark, f"kill -9 $$; {mark}")])
        conf = etc / "kea-dhcp4.conf"
        edited = conf.read_text(encoding="utf-8").replace("eth1", "eth2")
        conf.write_text(edited, encoding="utf-8")
        done, _ = self._run(tmp_path, "go")
        assert done.returncode == 0 and "\nDONE." in done.stdout and "CHANGED in" not in done.stdout, done
        assert "eth2" in edited and conf.read_text(encoding="utf-8") == edited

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_a_file_a_package_brought_is_no_question(self, tmp_path):
        """ISC's own file where the purge deleted the operator's: nobody edited it."""
        etc = self._host(tmp_path)
        before = self._tree(etc)
        mark = self.PHASES["installed"]
        self._run(tmp_path, "go", edit=[(mark, f"kill -9 $$; {mark}")])
        (etc / "kea-dhcp4.conf").write_text("the packaged one", encoding="utf-8")
        digest = hashlib.md5(b"the packaged one", usedforsecurity=False).hexdigest()
        with (tmp_path / "conffiles").open("a", encoding="utf-8") as conffiles:
            conffiles.write(f"isc-kea-dhcp4 /etc/kea/kea-dhcp4.conf {digest}\n")
        done, _ = self._run(tmp_path, "go")
        assert done.returncode == 0 and self._tree(etc) == before, done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("phase", ["purged", "put back"])
    def test_another_version_installed_since_is_no_dead_end(self, tmp_path, phase):
        """The hold would stay on for good: a person put ISC's Kea back by hand in the version of the day, and every `go` stopped over it."""
        etc, mark = self._host(tmp_path), self.PHASES[phase]
        before = self._tree(etc)
        self._run(tmp_path, "go", edit=[(mark, f"kill -9 $$; {mark}")])
        (tmp_path / "state").write_text("".join(f"{p} ii 4\n" for p in self.ISC), encoding="utf-8")
        done, did = self._run(tmp_path, "go")
        assert done.returncode == 0 and "isc-kea-dhcp4 was installed since as 4, and stays" in done.stdout, done
        assert "INSTALL" not in did.split("PURGE")[-1] or phase == "put back"
        assert self._tree(etc) == before and "isc-kea-dhcp4-server" in (tmp_path / "on").read_text(encoding="utf-8")

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_files_now_keeps_the_leases_of_the_first_copy(self, tmp_path):
        """A second copy is made; a running lease that only the first one has is added before."""
        etc, mark = self._host(tmp_path), self.PHASES["installed"]
        self._run(tmp_path, "go", edit=[(mark, f"kill -9 $$; {mark}")])
        (etc / "new.inc").write_text("made since", encoding="utf-8")
        leases = tmp_path / "var" / "lib" / "kea" / "kea-leases4.csv"
        leases.write_text(leases.read_text("utf-8").split("\n")[0] + "\n10.0.0.9,02:09,,3600,4102444800\n", "utf-8")
        done, _ = self._run(tmp_path, "go", "files=now")
        assert done.returncode == 0, done
        assert "10.0.0.5," in leases.read_text("utf-8") and "10.0.0.9," in leases.read_text("utf-8")
        copies = [p for p in (tmp_path / "root").glob("kea-way-back.done-*/copy.*") if p.is_dir()]
        assert len(copies) == 2, "the first copy stays beside the second"

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("what", ["a line break", "a loop"])
    def test_a_name_it_cannot_handle_is_refused_by_the_look(self, tmp_path, what):
        etc = self._host(tmp_path)
        if what == "a loop":
            (etc / "loop").symlink_to("loop")
        else:
            (etc / "a\nb").write_text("x", encoding="utf-8")
        for words in ([], ["go"]):
            done, did = self._run(tmp_path, *words)
            assert done.returncode == 1 and "move it to another directory first" in done.stdout and did == "", done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_leases_here_says_that_kea_starts_with_none(self, tmp_path):
        self._host(tmp_path)
        (tmp_path / "var" / "lib" / "kea" / "kea-leases4.csv").unlink()
        done, _ = self._run(tmp_path, "go", "leases=here")
        assert done.returncode == 0 and "KEA-DHCP4 STARTS WITH NO LEASES" in done.stdout, done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_a_removal_that_removed_nothing_leaves_the_host_as_it_was(self, tmp_path):
        """(C3-1) dpkg's lock was taken in the last moment: the hold ends, what served serves again, and the next run makes its copy anew."""
        self._host(tmp_path)
        with (tmp_path / "state").open("a", encoding="utf-8") as state:
            state.write("kea-dhcp4-server ii 1\n")
        (tmp_path / "on").write_text("kea-dhcp4-server\n", encoding="utf-8")
        (tmp_path / "lock-late").write_text("", encoding="utf-8")
        cut, _ = self._run(tmp_path, "go")
        assert cut.returncode == 1 and "Nothing was removed" in cut.stdout and "No Kea daemon starts" not in cut.stdout
        assert "started again: kea-dhcp4-server" in cut.stdout.replace("  ", " "), cut
        assert (tmp_path / "on").read_text(encoding="utf-8") == "kea-dhcp4-server\n"
        leases = tmp_path / "var" / "lib" / "kea" / "kea-leases4.csv"
        with leases.open("a", encoding="utf-8") as f:
            f.write("10.0.0.7,02:07,,3600,4102444800\n")
        done, _ = self._run(tmp_path, "go")
        assert done.returncode == 0 and "\nDONE." in done.stdout and "10.0.0.7," in leases.read_text("utf-8"), done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_a_removal_that_removed_a_part_keeps_the_hold(self, tmp_path):
        """One package went and dpkg ended with an error: the host is between two Keas, and no daemon starts until the files are back."""
        self._host(tmp_path)
        (tmp_path / "on").write_text("kea-dhcp6-server\n", encoding="utf-8")
        part = 'eval "dpkg_() $(declare -f dpkg | tail -n +2)"; dpkg() { [ "$1" != --purge ] || { sed -i "/^kea-dhcp6-server /d" $T/state; return 1; }; dpkg_ "$@"; }'
        cut, _ = self._run(tmp_path, "go", stubs=part)
        assert cut.returncode == 1 and "dpkg did not remove them" in cut.stdout, cut
        assert "Nothing was removed" not in cut.stdout and "started again" not in cut.stdout, cut
        assert "No Kea daemon starts on this host" in cut.stdout and self._tells_the_way_out(cut), cut
        (tmp_path / "lock-late").write_text("", encoding="utf-8")
        again, _ = self._run(tmp_path, "go")
        assert again.returncode == 1 and "Nothing was removed" not in again.stdout, (
            "this run removed nothing; the one before did"
        )
        assert "No Kea daemon starts on this host" in again.stdout, again
        done, _ = self._run(tmp_path, "go")
        assert done.returncode == 0 and "\nDONE." in done.stdout, done

    @pytest.mark.parametrize("cut", ["not", "in the purge"])
    def test_only_the_profiles_of_the_removed_packages_are_unloaded(self, tmp_path, cut):
        """The distribution's AppArmor profiles are still in the kernel after the purge. The names come from its packages' own files, read before they go, never from a pattern."""
        self._host(tmp_path)
        d = tmp_path / "apparmor.d"
        d.mkdir()
        (d / "usr.sbin.kea-dhcp6").write_text("kea-dhcp6\n", encoding="utf-8")
        (d / "opt.stork").write_text("stork-kea-agent\n", encoding="utf-8")
        (tmp_path / "files-of-kea-dhcp6-server").write_text(f"/usr/sbin/kea-dhcp6\n{d}/usr.sbin.kea-dhcp6\n", "utf-8")
        (tmp_path / "files-of-stork").write_text(f"{d}/opt.stork\n", encoding="utf-8")
        if cut == "in the purge":
            (tmp_path / "kill-in-purge").write_text("", encoding="utf-8")
            first, _ = self._run(tmp_path, "go")
            assert first.returncode != 0
            (d / "usr.sbin.kea-dhcp6").unlink()
            (tmp_path / "files-of-kea-dhcp6-server").unlink()
        done, _ = self._run(tmp_path, "go")
        assert done.returncode == 0, done
        assert (tmp_path / "unloaded").read_text("utf-8").split() == ["kea-dhcp6"]

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_what_it_asks_of_apt_and_dpkg(self, tmp_path):
        """The words that keep a person's file and every package: what each does is run on three Ubuntu releases by tests/kea_compat/q291_way_back.sh."""
        self._host(tmp_path)
        (tmp_path / "kill-in-install").write_text("", encoding="utf-8")
        stubs = "eval \"$(declare -f dpkg | sed 's/exit 137/return 1/')\""
        self._run(tmp_path, "go", stubs=stubs)
        asked = (tmp_path / "asked").read_text(encoding="utf-8").split("\n")
        assert asked[0] == "update -q"
        keep = "-o Dpkg::Options::=--refuse-confnew -o Dpkg::Options::=--force-confold"
        assert f"install -y -f --no-remove -o APT::Get::AutomaticRemove=false {keep}" in asked, asked
        assert any(x.startswith("dpkg -i --refuse-confnew --force-confold /") for x in asked), asked
        assert (tmp_path / "did").read_text("utf-8").count("PURGE --purge --force-remove-reinstreq kea-common") == 1

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_a_second_name_of_a_file_is_said_in_the_look(self, tmp_path):
        etc = self._host(tmp_path)
        none, _ = self._run(tmp_path)
        assert "has another name too" not in none.stdout, none
        (etc / "linked.conf").write_text("x", encoding="utf-8")
        os.link(etc / "linked.conf", tmp_path / "elsewhere.conf")
        look, _ = self._run(tmp_path)
        assert "has another name too (a hard link), which is not put back: ./linked.conf" in look.stdout, look
        assert "hard link" in " ".join(self._section().replace(self._script(), "").split())

    def test_access_lists_and_attributes_are_copied_and_put_back(self):
        """That tar and cp then really keep them was measured on the three releases and is in every cell of q291_way_back.sh (the key file has an ACL and an attribute there)."""
        script = self._script()
        assert (
            'KEPT="--acls --xattrs"' in script
            and script.count("tar -h $KEPT ") == 1
            and script.count('tar -C "$n" $KEPT ') == 1
        )
        assert re.findall(r"(?<!sudo )\bcp -\S+", script) == [
            "cp --preserve=all"
        ]  # (`sudo cp` is printed for the person)

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_a_file_of_the_temporary_name_is_kept(self, tmp_path):
        """Beside the target of a link, where nothing else looks."""
        etc, srv = self._host(tmp_path), tmp_path / "srv"
        (etc / "kea-dhcp4.conf").rename(srv / "d.conf")
        (etc / "kea-dhcp4.conf").symlink_to(srv / "d.conf")
        (srv / "d.conf.kea-way-back").write_text("an operator's own", encoding="utf-8")
        done, _ = self._run(tmp_path, "go")
        assert done.returncode == 0 and "eth1" in (srv / "d.conf").read_text("utf-8"), done
        held = [p.read_text("utf-8") for p in (tmp_path / "root").glob("kea-way-back.done-*/kept/*kea-way-back*")]
        assert held == ["an operator's own"]

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_another_daemon_of_the_operators_that_does_not_run_is_a_stop(self, tmp_path):
        """A DHCP daemon that is down is caught by its port as well; the Control Agent only here."""
        etc = self._host(tmp_path)
        (etc / "kea-ctrl-agent.conf").write_text("an edited one", encoding="utf-8")
        with (tmp_path / "state").open("a", encoding="utf-8") as state:
            state.write("isc-kea-ctrl-agent rc 3\n")
        log = tmp_path / "history.log"
        log.write_text(
            log.read_text("utf-8").replace("(3), other", "(3), isc-kea-ctrl-agent:amd64 (3), other"), "utf-8"
        )
        (tmp_path / "wants" / "a.wants" / "isc-kea-ctrl-agent.service").write_text("", encoding="utf-8")
        stubs = 'eval "systemctl_() $(declare -f systemctl | tail -n +2)"; systemctl() { [ "$1 $2" = "restart isc-kea-ctrl-agent.service" ] || systemctl_ "$@"; }'
        done, _ = self._run(tmp_path, "go", stubs=stubs)
        assert done.returncode == 1 and "isc-kea-ctrl-agent.service DOES NOT RUN" in done.stdout, done
        assert "DONE" not in done.stdout and "Then go on with: sudo bash" in done.stdout.rstrip().split("\n")[-1], done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_a_link_that_is_made_again_gets_its_owner(self, tmp_path):
        etc = self._host(tmp_path)
        (etc / "current.key").symlink_to("keys/tls.key")
        mark = self.PHASES["installed"]
        self._run(tmp_path, "go", edit=[(mark, f"rm {etc}/current.key; kill -9 $$; {mark}")])
        done, _ = self._run(tmp_path, "go", stubs='chown() { echo "$*" >> $T/owners; }')
        assert done.returncode == 0 and os.readlink(etc / "current.key") == "keys/tls.key", done
        whose = f"{etc.owner()}:{etc.group()}"
        assert f"-h {whose} -- ./current.key" in (tmp_path / "owners").read_text("utf-8").split("\n")

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_one_at_a_time(self, tmp_path):
        self._host(tmp_path)
        hold = "import fcntl,sys,time; f = open(sys.argv[1], 'w'); fcntl.flock(f, fcntl.LOCK_EX); print('held', flush=True); time.sleep(100)"
        with subprocess.Popen([sys.executable, "-c", hold, str(tmp_path / "lock")], stdout=subprocess.PIPE) as other:
            try:
                other.stdout.readline()
                done, did = self._run(tmp_path, "go", stubs="unset -f flock")
            finally:
                other.kill()
        assert done.returncode == 1 and "it runs already" in done.stdout and did == "", done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_the_copy_is_for_root_alone(self, tmp_path):
        self._host(tmp_path)
        self._run(tmp_path, "go")
        (top,) = (tmp_path / "root").glob("kea-way-back.done-*")
        assert oct(top.stat().st_mode)[-3:] == "700"

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_a_lease_that_ran_out_is_not_missing(self, tmp_path):
        self._host(tmp_path)
        lib, mark = tmp_path / "var" / "lib" / "kea", self.PHASES["installed"]
        self._run(tmp_path, "go", edit=[(mark, f"kill -9 $$; {mark}")])
        text = (lib / "kea-leases4.csv").read_text("utf-8")
        (lib / "kea-leases4.csv").write_text("\n".join(x for x in text.split("\n") if "10.0.0.6" not in x), "utf-8")
        done, _ = self._run(tmp_path, "go")
        assert done.returncode == 0 and "only in the copy" not in done.stdout, done
        assert "10.0.0.6" not in (lib / "kea-leases4.csv").read_text("utf-8")

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_a_directory_that_cannot_be_right_is_not_read_through(self, tmp_path):
        """leases=/ read every file of the host, /proc too, before it was asked whether that directory could be right."""
        self._host(tmp_path)
        (tmp_path / "a\037b").write_text("", encoding="utf-8")
        for words in ([f"leases={tmp_path}"], ["go", f"leases={tmp_path}"]):
            no, did = self._run(tmp_path, *words)
            assert no.returncode == 1 and " in it, and " in no.stdout and "holds a file" not in no.stdout, no
            assert did == "", did

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("name", ["lib", "log"])
    def test_a_directory_that_is_gone_since_can_be_left_out(self, tmp_path, name):
        self._host(tmp_path)
        mark, srv = self.PHASES["installed"], tmp_path / "srv" / "gone"
        self._run(tmp_path, "go", "leases=here", edit=[(mark, f"kill -9 $$; {mark}")])
        word = "leases" if name == "lib" else "logs"
        for words in ([f"{word}={srv}"], ["go", f"{word}={srv}"]):
            no, _ = self._run(tmp_path, *words)
            assert (
                no.returncode == 1
                and f"no such directory. Give the directory the link led to, or leave {word}= out" in no.stdout
            ), no
        done, _ = self._run(tmp_path, "go")
        assert done.returncode == 0 and "\nDONE." in done.stdout, done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_a_kea_that_was_put_back_in_another_way_is_given_no_command(self, tmp_path):
        """There is none that gets further; the last lines say whether DHCP runs."""
        self._host(tmp_path)
        (tmp_path / "state").write_text("isc-kea-common ii 4\nisc-kea-dhcp4 ii 4\n", encoding="utf-8")
        for words in ([], ["go"]):
            no, did = self._run(tmp_path, *words)
            assert no.returncode == 1 and "this script has nothing to do here" in no.stdout and did == "", no
            last = no.stdout.rstrip().split("\n")[-1]
            assert "sudo bash" not in no.stdout.split("STOPPED")[1] and (
                "IS DOWN" in last or "runs and listens" in last
            ), no

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_the_log_directory_becomes_a_link_again(self, tmp_path):
        self._host(tmp_path)
        logs = tmp_path / "srv" / "logs"
        none, did = self._run(tmp_path, "go", f"logs={logs}")
        assert none.returncode == 1 and "there is no such directory" in none.stdout and did == "", none
        look, _ = self._run(tmp_path, f"logs={logs}")
        assert look.returncode == 1 and "there is no such directory" in look.stdout, "the look says it too"
        logs.mkdir()
        done, _ = self._run(tmp_path, "go", f"logs={logs}")
        assert done.returncode == 0 and os.readlink(tmp_path / "var" / "log" / "kea") == str(logs), done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_a_log_directory_the_removal_took_is_no_dead_end(self, tmp_path):
        """The same command goes on, whatever became of the directory it names."""
        self._host(tmp_path)
        log, mark = tmp_path / "var" / "log" / "kea", self.PHASES["purged"]
        self._run(tmp_path, "go", f"logs={log}", edit=[(mark, f"rmdir {log}; kill -9 $$; {mark}")])
        assert not log.exists()
        done, _ = self._run(tmp_path, "go", f"logs={log}")
        assert done.returncode == 0 and "\nDONE." in done.stdout, done

    def _refused(self, tmp_path, directory, *words, stubs=""):
        """Both passes refuse the link, no daemon is stopped, nothing is moved, and the question leaves nothing. Returns what `go` printed."""
        did, before = tmp_path / "did", self._tree(tmp_path / "etc", tmp_path / "var", tmp_path / "srv")
        was = did.read_text("utf-8") if did.exists() else ""
        for go in ([], ["go"]):
            no, now = self._run(tmp_path, *go, *words, stubs=stubs)
            assert no.returncode == 1 and now == was, no
            assert (
                f"systemd starts no service whose {directory} is a link (asked just now with a unit of its own)"
                in no.stdout
            ), no
            assert self._tree(tmp_path / "etc", tmp_path / "var", tmp_path / "srv") == before
        return no.stdout

    def _as_printed(self, tmp_path, said):
        """The copy a refusal prints, run as it stands, and the words of the command under it."""
        command = re.search(r"^STOPPED: .* instead: (.*)$", said, re.M).group(1)
        path = tmp_path / "printed.sh"
        path.write_text(f'T={tmp_path}\n{self.STUBS}\nsudo() {{ "$@"; }}\n{command}\n', encoding="utf-8")
        done = subprocess.run(["bash", str(path)], capture_output=True, text=True, timeout=60)
        assert (done.returncode, done.stderr) == (0, ""), (command, done)
        return command, shlex.split(re.search(r"sudo bash /root/kea-way-back\.sh (go.*)$", said, re.M).group(1))

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("phase", ["", "purged", "put back", "done"])
    def test_no_link_is_made_that_this_hosts_systemd_starts_nothing_over(self, tmp_path, phase):
        """(E28) On 22.04 and 26.04 a service whose state directory is a link does not start. The script made that link, left DHCP down and printed a command that did not help."""
        self._host(tmp_path)
        lib = tmp_path / "var" / "lib" / "kea"
        srv, word, whole = self._other_answer(tmp_path, "lib")
        (tmp_path / "no-links").write_text("", encoding="utf-8")
        if phase:
            mark = self.PHASES.get(phase)
            edit = [(mark, f"kill -9 $$; {mark}")] if mark else None
            first, _ = self._run(tmp_path, "go", "leases=here", edit=edit)
            assert first.returncode == (0 if phase == "done" else -9 if first.returncode < 0 else 137), first
        command, words = self._as_printed(tmp_path, self._refused(tmp_path, lib, word))
        assert words == ["go", "leases=here"], words
        assert ("systemctl restart isc-kea-dhcp4-server.service" in command) == (phase in ("put back", "done")), command
        done, _ = self._run(tmp_path, *words)
        assert done.returncode == 0 and ("Nothing to put back" if phase == "done" else "\nDONE.") in done.stdout, done
        assert not lib.is_symlink() and "10.0.0.8," in (lib / "kea-leases4.csv").read_text("utf-8")
        assert self._tree(srv) == whole and "isc-kea-dhcp4-server" in (tmp_path / "on").read_text("utf-8")
        aside = list(lib.parent.glob("kea.[0-9]*"))
        assert len(aside) == 1 and "10.0.0.5," in (aside[0] / "kea-leases4.csv").read_text("utf-8")

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_where_nothing_is_there_nothing_is_moved_away(self, tmp_path):
        self._host(tmp_path)
        lib = tmp_path / "var" / "lib" / "kea"
        srv, word, _ = self._other_answer(tmp_path, "lib")
        shutil.rmtree(lib)
        (tmp_path / "no-links").write_text("", encoding="utf-8")
        command, words = self._as_printed(tmp_path, self._refused(tmp_path, lib, word))
        assert command == f"sudo cp -a '{srv}' {lib}"
        done, _ = self._run(tmp_path, *words)
        assert done.returncode == 0 and "NO LEASES" not in done.stdout, done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("name", ["lib", "log"])
    def test_a_link_a_person_made_again_is_refused_too(self, tmp_path, name):
        self._host(tmp_path)
        d = tmp_path / "var" / name / "kea"
        d.rename(tmp_path / "srv" / "x")
        d.symlink_to(tmp_path / "srv" / "x")
        (tmp_path / "no-links").write_text("", encoding="utf-8")
        said = self._refused(tmp_path, d)
        if name == "log":
            assert f"changed for that. Take the link away: sudo rm {d}\n" in said, said
            d.unlink()
            words = ["go"]
        else:
            command, words = self._as_printed(tmp_path, said)
            assert command == f"sudo rm {d} && sudo cp -a '{tmp_path / 'srv' / 'x'}' {d}"
        done, _ = self._run(tmp_path, *words)
        assert done.returncode == 0 and "\nDONE." in done.stdout and not d.is_symlink(), done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_logs_are_left_out_where_no_link_can_be(self, tmp_path):
        self._host(tmp_path)
        srv, word, whole = self._other_answer(tmp_path, "log")
        (tmp_path / "no-links").write_text("", encoding="utf-8")
        said = self._refused(tmp_path, tmp_path / "var" / "log" / "kea", word)
        assert "changed for that. Leave logs= out.\n" in said, said
        assert said.rstrip().endswith("sudo bash /root/kea-way-back.sh go"), said
        done, _ = self._run(tmp_path, "go")
        assert done.returncode == 0 and self._tree(srv) == whole, done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_the_question_is_asked_of_systemd_and_leaves_nothing(self, tmp_path):
        self._host(tmp_path)
        _, word, _ = self._other_answer(tmp_path, "lib")
        for d in ("lib", "log"):  # what a killed run left
            (tmp_path / "var" / d / "kea-way-back.asks.to").mkdir()
            (tmp_path / "var" / d / "kea-way-back.asks").symlink_to("nowhere")
        look, _ = self._run(tmp_path, word, f"logs={tmp_path / 'srv'}")
        assert look.returncode == 0 and look.stdout.count("becomes a link to") == 2, look
        asked = (tmp_path / "questions").read_text("utf-8")
        assert [
            re.search(r"^ASK 60 -q --wait --collect -p (\w+)Directory=kea-way-back\.asks true$", x).group(1)
            for x in asked.splitlines()
        ] == [
            "State",
            "Logs",
        ], asked
        assert not list((tmp_path / "var").glob("*/kea-way-back*")), "the names of the question are gone"
        (tmp_path / "var" / "lib" / "kea-way-back.asks.to").mkdir()
        self._run(tmp_path, "leases=here")  # a run that asks nothing takes them away too
        assert not list((tmp_path / "var").glob("*/kea-way-back*"))

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize(
        "stub, why",
        [
            (
                'mkdir() { case "$*" in *kea-way-back.asks.to) echo "mkdir: No space left on device" >&2; return 1;; esac; command mkdir "$@"; }',
                "mkdir: No space left on device",
            ),
            (
                'systemd-run() { echo "Failed to connect to bus" >&2; return 1; }',
                "systemd-run: Failed to connect to bus",
            ),
            ("systemd-run() { return 127; }", "systemd-run: it ended with 127"),
            ("systemd-run() { return 124; }", "systemd-run: no answer in a minute"),
            ("systemd-run() { return 240; }", "systemd-run: it ended with 240"),  # the answer about a log directory
        ],
        ids=["no room", "no bus", "not there", "silent", "another answer"],
    )
    @pytest.mark.parametrize("phase", ["", "purged"])
    def test_a_question_that_could_not_be_asked_is_no_answer(self, tmp_path, stub, why, phase):
        """(C3-5-1) On 24.04 a full /var/log was taken for a no: a host that serves over its link was told that it does not, and to copy its leases."""
        self._host(tmp_path)
        srv, word, _ = self._other_answer(tmp_path, "lib")
        if phase:
            mark = self.PHASES[phase]
            self._run(tmp_path, "go", "leases=here", edit=[(mark, f"kill -9 $$; {mark}")])
        tops = (tmp_path / "etc", tmp_path / "var", tmp_path / "srv")
        before = self._tree(*tops)
        for go in ([], ["go"]):
            no, _ = self._run(tmp_path, *go, word, stubs=stub)
            stop = re.search(r"^STOPPED: .*$", no.stdout, re.M).group(0)
            assert no.returncode == 1 and "could not be asked whether it starts a service whose" in stop, no
            assert f": {why}. " in stop and "asked just now" not in stop and "sudo" not in stop, stop
            assert ("Nothing was changed." in stop) == (not phase), stop
            assert no.stdout.rstrip().endswith(f"sudo bash /root/kea-way-back.sh go {word}"), no.stdout
            assert self._tree(*tops) == before
        done, _ = self._run(tmp_path, "go", word)
        assert done.returncode == 0 and os.readlink(tmp_path / "var" / "lib" / "kea") == str(srv), done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("name", ["my leases", "it's", "a $b"])
    def test_a_directory_with_a_blank_is_one_word_to_the_end(self, tmp_path, name):
        """(C3-5-4) `leases=/srv/my leases` came back as `go leases leases=here`."""
        self._host(tmp_path)
        srv = tmp_path / "srv" / name
        shutil.copytree(tmp_path / "var" / "lib" / "kea", srv)
        (tmp_path / "srv" / "my logs").mkdir()
        logs = f"logs={tmp_path / 'srv' / 'my logs'}"
        full = "systemd-run() { return 1; }"
        no, _ = self._run(tmp_path, "go", f"leases={srv}", logs, stubs=full)
        again = re.search(r"sudo bash /root/kea-way-back\.sh (go.*)$", no.stdout, re.M).group(1)
        assert shlex.split(again) == ["go", f"leases={srv}", logs], again
        (tmp_path / "no-links").write_text("", encoding="utf-8")
        _, words = self._as_printed(
            tmp_path, self._refused(tmp_path, tmp_path / "var" / "lib" / "kea", f"leases={srv}", logs)
        )
        assert words == ["go", logs, "leases=here"], words
        said = self._refused(tmp_path, tmp_path / "var" / "log" / "kea", *words[1:])
        words = shlex.split(re.search(r"sudo bash /root/kea-way-back\.sh (go.*)$", said, re.M).group(1))
        assert words == ["go", "leases=here"], words
        done, _ = self._run(tmp_path, *words)
        assert done.returncode == 0 and "\nDONE." in done.stdout, done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("name", ["", "lib", "log"])
    def test_nothing_to_put_back_says_a_daemon_that_does_not_run(self, tmp_path, name):
        """(C3-5-3) Everything is installed, Kea is down, and the script said "Nothing to put back" with exit 0."""
        self._host(tmp_path)
        assert self._run(tmp_path, "go")[0].returncode == 0
        d = tmp_path / "var" / name / "kea"
        if name:
            d.rename(tmp_path / "srv" / "x")
            d.symlink_to(tmp_path / "srv" / "x")
            (tmp_path / "no-links").write_text("", encoding="utf-8")
            (tmp_path / "questions").unlink(missing_ok=True)
            serves, _ = self._run(tmp_path, "go")  # units changed for a link: it serves, and that is no alarm
            assert serves.returncode == 0 and "DOES NOT" not in serves.stdout and "starts no" not in serves.stdout
            assert "Nothing to put back" in serves.stdout and not (tmp_path / "questions").exists()
        (tmp_path / "on").write_text("", encoding="utf-8")
        down = "isc-kea-dhcp4-server.service DOES NOT RUN: sudo journalctl -u isc-kea-dhcp4-server.service -n 20"
        for go in ([], ["go"]):
            no, _ = self._run(tmp_path, *go)
            assert no.returncode == 1 and down in no.stdout, no
            assert ("Nothing to put back" in no.stdout) == (not name) and ("starts no service" in no.stdout) == bool(
                name
            )
        if not name:
            return
        command = re.search(r"^STOPPED: .* (?:instead|away): (.*)$", no.stdout, re.M).group(1)
        assert ("cp -a" in command) == (name == "lib") and command.startswith(f"sudo rm {d}"), command
        assert command.index("systemctl reset-failed isc-kea") < command.index("systemctl restart isc-kea"), command
        path = tmp_path / "printed.sh"
        path.write_text(f'T={tmp_path}\n{self.STUBS}\nsudo() {{ "$@"; }}\n{command}\n', encoding="utf-8")
        assert subprocess.run(["bash", str(path)], timeout=60).returncode == 0
        done, _ = self._run(tmp_path, "go")
        assert done.returncode == 0 and "Nothing to put back" in done.stdout and "DOES NOT" not in done.stdout, done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_a_daemon_without_a_file_of_the_operators_is_no_alarm_after_done(self, tmp_path):
        """ISC's packages set every daemon to start. One that never had a file does not run, and that is not said on each later run."""
        self._host(tmp_path)
        assert self._run(tmp_path, "go")[0].returncode == 0
        log = tmp_path / "history.log"
        log.write_text(log.read_text("utf-8").replace("(3), other", "(3), isc-kea-dhcp6:amd64 (3), other"), "utf-8")
        with (tmp_path / "state").open("a", encoding="utf-8") as state:
            state.write("isc-kea-dhcp6 ii 3\n")
        digest = hashlib.md5(b"packaged\n", usedforsecurity=False).hexdigest()
        (tmp_path / "conffiles").write_text(f"isc-kea-dhcp6 /etc/kea/kea-dhcp6.conf {digest}\n", encoding="utf-8")
        (tmp_path / "wants" / "a.wants" / "isc-kea-dhcp6-server.service").write_text("", encoding="utf-8")
        for text in ("packaged\n", "", None):
            conf = tmp_path / "etc" / "kea" / "kea-dhcp6.conf"
            conf.write_text(text, encoding="utf-8") if text is not None else conf.unlink()
            done, _ = self._run(tmp_path, "go")
            assert done.returncode == 0 and "DOES NOT RUN" not in done.stdout, done
        conf.write_text("an edited one", encoding="utf-8")
        down, _ = self._run(tmp_path, "go")
        assert down.returncode == 1 and "isc-kea-dhcp6-server.service DOES NOT RUN" in down.stdout, down

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_a_dhcp_daemon_that_is_down_is_seen_twice(self, tmp_path):
        """(C3-5-7) The list of the daemons and the list of the ports each stop on it alone."""
        self._host(tmp_path)
        done, _ = self._run(tmp_path, "go", stubs="touch $T/dead", edit=[("daemons_run || bad=1", "daemons_run")])
        assert done.returncode == 1 and "\nDONE." not in done.stdout and "a daemon does not run" in done.stdout, done

    def _other_answer(self, tmp_path, name):
        """The directory the lost link led to, whole, and the word for it."""
        srv = tmp_path / "srv" / name
        srv.mkdir()
        if name == "lib":
            (srv / "kea-leases4.csv").write_text(
                "address,hwaddr,client_id,valid_lifetime,expire\n10.0.0.8,02:08,,3600,4102444800\n", encoding="utf-8"
            )
        else:
            (srv / "kea-dhcp4.log").write_text("the old log", encoding="utf-8")
        return srv, f"{'leases' if name == 'lib' else 'logs'}={srv}", self._tree(srv)

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("phase", ["purging", "purged", "installed", "compared", "put back"])
    @pytest.mark.parametrize("name", ["lib", "log"])
    def test_another_answer_after_the_removal_began_is_taken(self, tmp_path, name, phase):
        """(C3-7) The first answer was wrong and the run was cut. Ignored without a word, it ended in DONE with a Kea that had no leases."""
        etc, d, mark = self._host(tmp_path), tmp_path / "var" / name / "kea", self.PHASES[phase]
        before = self._tree(etc)
        self._run(tmp_path, "go", "leases=here", edit=[(mark, f"kill -9 $$; {mark}")])
        srv, word, whole = self._other_answer(tmp_path, name)
        look, _ = self._run(tmp_path, word)
        assert look.returncode == 0 and f"/kea becomes a link to {srv} again" in look.stdout and not d.is_symlink(), (
            look
        )
        done, _ = self._run(tmp_path, "go", word)
        assert done.returncode == 0 and "\nDONE." in done.stdout and "NO LEASES" not in done.stdout, done
        assert os.readlink(d) == str(srv) and self._tree(srv) == whole and self._tree(etc) == before
        kept = list((tmp_path / "root").glob(f"kea-way-back.done-*/kept/*var_{name}_kea.*"))
        assert len(kept) == 1 and not kept[0].is_symlink(), kept
        if name == "lib":
            said = done.stdout.split("kea-dhcp4 gave out in the meantime (its file is ")[1].split("\n")
            assert said[1] == "      10.0.0.5 to 02:00" and " to " not in said[2], (
                "the running one, not the one that ran out"
            )
            assert "10.0.0.5," in (kept[0] / "kea-leases4.csv").read_text("utf-8")
        again, _ = self._run(tmp_path, "go", word)
        assert again.returncode == 0 and "no link is made" in again.stdout and "Nothing to put back" in again.stdout, (
            again
        )

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("word_again", [True, False])
    @pytest.mark.parametrize("phase", ["purged", "put back"])
    def test_a_cut_between_the_two_passes_of_another_answer(self, tmp_path, phase, word_again):
        """The files are back and the link is not: no daemon starts there."""
        self._host(tmp_path)
        lib, mark, between = tmp_path / "var" / "lib" / "kea", self.PHASES[phase], 'echo "Once more'
        self._run(tmp_path, "go", "leases=here", edit=[(mark, f"kill -9 $$; {mark}")])
        srv, word, whole = self._other_answer(tmp_path, "lib")
        b = tmp_path / "root" / "kea-way-back"
        cut, _ = self._run(tmp_path, "go", word, edit=[(between, f"kill -9 $$; {between}")])
        assert (
            cut.returncode == -9
            and not lib.is_symlink()
            and not (b / "purging").exists()
            and not (b / "put-back").exists()
        ), cut
        assert (b / "purging.again").exists()
        hold = tmp_path / "wants" / "isc-kea-dhcp4-server.service.d" / "kea-way-back.conf"
        condition = re.search(r"^ConditionPathExistsGlob=!(.+)$", hold.read_text("utf-8"), re.M).group(1)
        assert [p.name for p in pathlib.Path("/").glob(condition.lstrip("/"))] == ["purging.again"]
        wait = 'mkdir() { case "$*" in *kea-way-back/kept*) kill -TERM $$;; esac; command mkdir "$@"; }'
        stopped, _ = self._run(tmp_path, "go", word, stubs=wait)
        assert stopped.returncode == 1 and "No Kea daemon starts" in stopped.stdout, stopped
        done, did = self._run(tmp_path, "go", word if word_again else "leases=here")
        assert done.returncode == 0 and "\nDONE." in done.stdout and "isc-kea-dhcp4-server" in did, done
        assert lib.is_symlink() is word_again and self._tree(srv) == whole
        assert not list(tmp_path.glob("wants/*/kea-way-back.conf")), "no hold is left behind"

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_once_the_second_pass_has_the_files_back_nothing_holds_kea(self, tmp_path):
        """And the first pass does not say that Kea starts with no leases: the right ones come in the second."""
        self._host(tmp_path)
        lease = tmp_path / "var" / "lib" / "kea" / "kea-leases4.csv"
        lease.write_text("address,hwaddr,client_id,valid_lifetime,expire\n", encoding="utf-8")
        purged, back = self.PHASES["purged"], self.PHASES["put back"]
        self._run(tmp_path, "go", "leases=here", edit=[(purged, f"kill -9 $$; {purged}")])
        _, word, _ = self._other_answer(tmp_path, "lib")
        cut, _ = self._run(tmp_path, "go", word, edit=[(back, f"kill -9 $$; {back}")])
        assert cut.returncode == -9 and "Once more" in cut.stdout and "NO LEASES" not in cut.stdout, cut
        markers = [p.name for p in (tmp_path / "root" / "kea-way-back").glob("pu*") if p.name != "purge.log"]
        assert markers == ["put-back"], "a restart of the machine here starts Kea"

    def _again(self, tmp_path, *words):
        """A host between the two passes: the first answer was wrong, the right one came after the removal, and the run was cut there."""
        mark, between = self.PHASES["purged"], 'echo "Once more'
        self._run(tmp_path, "go", "leases=here", edit=[(mark, f"kill -9 $$; {mark}")])
        cut, _ = self._run(tmp_path, "go", *words, edit=[(between, f"kill -9 $$; {between}")])
        assert cut.returncode == -9 and (tmp_path / "root" / "kea-way-back" / "purging.again").exists(), cut

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("phase", ["installed", "compared", "put back", "between"])
    def test_another_version_that_a_person_installed_stays_in_the_second_pass_too(self, tmp_path, phase):
        """(C3-8) The look took it and the second pass refused it, with every daemon held and no word that led on."""
        self._host(tmp_path)
        srv, word, whole = self._other_answer(tmp_path, "lib")
        if phase == "between":
            self._again(tmp_path, word)
        else:
            mark = self.PHASES[phase]
            self._run(tmp_path, "go", "leases=here", edit=[(mark, f"kill -9 $$; {mark}")])
        state = tmp_path / "state"
        state.write_text(re.sub(r"(?m)^(isc-kea-\S+) \S+ 3$", r"\1 ii 4", state.read_text("utf-8")), encoding="utf-8")
        look, _ = self._run(tmp_path, word)
        assert look.returncode == 0 and "isc-kea-dhcp4 was installed since as 4, and stays" in look.stdout, look
        done, _ = self._run(tmp_path, "go", word)
        assert done.returncode == 0 and "\nDONE." in done.stdout, done
        assert os.readlink(tmp_path / "var" / "lib" / "kea") == str(srv) and self._tree(srv) == whole
        assert "isc-kea-dhcp4 ii 4" in state.read_text("utf-8")

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("phase", ["purged", "compared", "put back"])
    def test_another_log_directory_alone_asks_nothing_about_the_leases(self, tmp_path, phase):
        """(C3) That question was answered before the removal: the second pass asked it again, with DHCP down, and the look had not."""
        self._host(tmp_path)
        lib, mark = tmp_path / "var" / "lib" / "kea", self.PHASES[phase]
        (lib / "kea-leases4.csv").write_text("address,hwaddr,client_id,valid_lifetime,expire\n", encoding="utf-8")
        self._run(tmp_path, "go", "leases=here", edit=[(mark, f"kill -9 $$; {mark}")])
        srv, word, whole = self._other_answer(tmp_path, "log")
        look, _ = self._run(tmp_path, word)
        assert look.returncode == 0 and "WAS /var/lib/kea A LINK" not in look.stdout, look
        done, _ = self._run(tmp_path, "go", word)
        assert done.returncode == 0 and "\nDONE." in done.stdout and "STARTS WITH NO LEASES" in done.stdout, done
        assert os.readlink(tmp_path / "var" / "log" / "kea") == str(srv) and self._tree(srv) == whole

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("family", [4, 6])
    def test_an_address_that_two_clients_have_is_named(self, tmp_path, family):
        """(C3-9) A Kea with no leases gives from the start of the pool: what it gave out may be another client's in the right lease file."""
        script, late = self._script(), 4102444800
        lib, was = tmp_path / "lib", tmp_path / "was"
        lib.mkdir()
        was.mkdir()
        head, line = (
            ("address,hwaddr,client_id,valid_lifetime,expire", "{a},{c},{i},1,{e}")
            if family == 4
            else (
                "address,duid,valid_lifetime,expire,subnet_id,pref_lifetime,lease_type,iaid",
                "{a},{c},1,{e},1,1,0,{i}",
            )
        )
        rows = lambda *x: "\n".join([head] + [line.format(a=a, c=c, i=i, e=e) for a, c, i, e in x]) + "\n"  # noqa: E731
        (lib / "f").write_text(
            rows(("A1", "c1", 1, late), ("A2", "c2", 2, late), ("A3", "c3", 3, 9), ("A4", "c4", 4, late)), "utf-8"
        )
        (was / "f.1").write_text(rows(("A2", "c9", 9, late)), "utf-8")  # rotated: the newest line counts
        (was / "f").write_text(
            rows(
                ("A1", "c8", 1, late),
                ("A2", "c2", 2, late),
                ("A3", "c8", 3, late),
                ("A4", "c4", 9, late),
                ("A5", "c8", 5, late),
                ("A6", "c8", 6, 9),
            ),
            "utf-8",
        )
        functions = (
            script[script.index("\nrunning() {") : script.index("\nlost() {")]
            + script[script.index("\nbetween() {") : script.index("\nlines() {")]
        )
        out = subprocess.run(
            ["bash", "-c", f"LIB={lib}{functions}\nbetween {was} f"], capture_output=True, text=True, check=True
        ).stdout
        sep = " id " if family == 4 else " iaid "
        two = ": YOUR LEASE FILE HAS IT FOR ANOTHER CLIENT, {}. Renew the lease of the first, or two use one address"
        assert out.split("\n") == [
            f"      A1 to c8{sep}1" + two.format(f"c1{sep}1"),
            f"      A2 to c2{sep}2",
            f"      A3 to c8{sep}3",
            f"      A4 to c4{sep}9" + two.format(f"c4{sep}4"),
            f"      A5 to c8{sep}5",
            "",
        ]

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("after", ["link", "hold", "removal", "files", "start"])
    def test_what_was_given_out_is_named_also_where_the_run_was_cut_after_the_link(self, tmp_path, after):
        """(C3-9) The run that finished found the link in place and named no address."""
        self._host(tmp_path)
        _, word, _ = self._other_answer(tmp_path, "lib")
        self._again(tmp_path, word)
        at, cut = {
            "link": ("            copy; hold\n", "            kill -9 $$; copy; hold\n"),
            "hold": ("            copy; hold\n", "            copy; hold; kill -9 $$\n"),
            "removal": (
                "remove_the_distributions; install_iscs\n",
                "remove_the_distributions; install_iscs; kill -9 $$\n",
            ),
            "files": ("    start_and_check\n    trap", "    kill -9 $$; start_and_check\n    trap"),
            "start": ("    start_and_check\n    trap", "    start_and_check; kill -9 $$\n    trap"),
        }[after]
        first, _ = self._run(tmp_path, "go", word, edit=[(at, cut)])
        assert first.returncode == -9 and (tmp_path / "var" / "lib" / "kea").is_symlink(), first
        done, _ = self._run(tmp_path, "go", word)
        assert done.returncode == 0 and "\nDONE." in done.stdout, done
        assert done.stdout.count("\n      10.0.0.5 to 02:00\n") == 1, done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_the_same_answer_twice_with_another_between_names_each_lease_once(self, tmp_path):
        """A link that was put away is another directory's only where it does not lead to the one that is used."""
        self._host(tmp_path)
        srv, word, _ = self._other_answer(tmp_path, "lib")
        self._again(tmp_path, word)
        wrong, line = (
            tmp_path / "srv" / "wrong",
            "address,hwaddr,client_id,valid_lifetime,expire\n10.0.0.77,02:77,,1,4102444800\n",
        )
        wrong.mkdir()
        (wrong / "kea-leases4.csv").write_text(line, encoding="utf-8")
        for answer in (word, f"leases={wrong}"):
            cut, _ = self._run(
                tmp_path, "go", answer, edit=[("            copy; hold\n", "            kill -9 $$; copy; hold\n")]
            )
            assert cut.returncode == -9, cut
        done, _ = self._run(tmp_path, "go", word)
        assert done.returncode == 0 and os.readlink(tmp_path / "var" / "lib" / "kea") == str(srv), done
        assert done.stdout.count("10.0.0.5 to 02:00\n") == 1 and done.stdout.count("10.0.0.77 to 02:77\n") == 1, done
        assert "10.0.0.8 to" not in done.stdout, "a lease of the directory that is used was not given out in between"

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("phase", ["fresh", "purged", "compared", "put back"])
    def test_a_mounted_directory_is_refused_in_the_look(self, tmp_path, phase):
        """It cannot be moved out of the way: go found that out with DHCP stopped, and the same command stopped there for good."""
        self._host(tmp_path)
        _, word, _ = self._other_answer(tmp_path, "lib")
        mounted = 'mountpoint() { [[ "$*" == *var/lib/kea ]]; }'
        if phase != "fresh":
            mark = self.PHASES[phase]
            self._run(tmp_path, "go", stubs=mounted, edit=[(mark, f"kill -9 $$; {mark}")])
        for words in ([word], ["go", word]):
            no, did = self._run(tmp_path, *words, stubs=mounted)
            assert no.returncode == 1 and "is a mounted disk and cannot become a link" in no.stdout, no
        done, _ = self._run(tmp_path, "go", stubs=mounted)
        assert done.returncode == 0 and "\nDONE." in done.stdout, done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("phase", ["purged", "compared", "put back"])
    def test_the_look_says_what_the_second_pass_would_refuse(self, tmp_path, phase):
        """The lease file's name is the one of the operator's own file, also where the purge took that file."""
        etc, mark = self._host(tmp_path), self.PHASES[phase]
        conf, lib = etc / "kea-dhcp4.conf", tmp_path / "var" / "lib" / "kea"
        conf.write_text(conf.read_text("utf-8").replace('"memfile"', f'"memfile", "name": "{lib}/mine.csv"'), "utf-8")
        (lib / "kea-leases4.csv").rename(lib / "mine.csv")
        self._run(tmp_path, "go", edit=[(mark, f"kill -9 $$; {mark}")])
        srv, word, _ = self._other_answer(tmp_path, "lib")  # it has kea-leases4.csv, and that is not the name
        for words in ([word], ["go", word]):
            no, _ = self._run(tmp_path, *words)
            assert no.returncode == 1 and "mine.csv is not in it" in no.stdout and "Once more" not in no.stdout, no
        (srv / "kea-leases4.csv").rename(srv / "mine.csv")
        (srv / "two\nlines").write_text("", encoding="utf-8")
        for words in ([word], ["go", word]):
            no, _ = self._run(tmp_path, *words)
            assert no.returncode == 1 and f"{srv} holds a file" in no.stdout and "Once more" not in no.stdout, no
        (srv / "two\nlines").unlink()
        done, _ = self._run(tmp_path, "go", word)
        assert done.returncode == 0 and "\nDONE." in done.stdout, done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("between", [True, False])
    def test_a_daemon_that_a_person_started_by_hand_is_refused_in_the_look(self, tmp_path, between):
        self._host(tmp_path)
        _, word, _ = self._other_answer(tmp_path, "lib")
        if between:
            self._again(tmp_path, word)
        by_hand = (
            'pgrep() { case "$2" in "kea-dhcp[46]") echo 1;; *) return 1;; esac; }; ps() { echo " 1 kea-dhcp4 -c x"; }'
        )
        for words in ([word], ["go", word]):
            no, did = self._run(tmp_path, *words, stubs=by_hand)
            assert no.returncode == 1 and "systemd does not know:  1 kea-dhcp4 -c x. Stop it first" in no.stdout, no
        done, _ = self._run(tmp_path, "go", word)
        assert done.returncode == 0 and "\nDONE." in done.stdout, done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_the_second_pass_needs_room_too(self, tmp_path):
        self._host(tmp_path)
        _, word, _ = self._other_answer(tmp_path, "lib")
        mark = self.PHASES["put back"]
        self._run(tmp_path, "go", "leases=here", edit=[(mark, f"kill -9 $$; {mark}")])
        full = "df() { echo; echo a b c 1 e; }"
        for words in ([word], ["go", word]):
            no, _ = self._run(tmp_path, *words, stubs=full)
            assert no.returncode == 1 and "no room for the copy" in no.stdout and "Once more" not in no.stdout, no
        done, _ = self._run(tmp_path, "go", stubs=full)
        assert done.returncode == 0 and "\nDONE." in done.stdout, "without the word nothing is copied any more"

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_a_stop_between_the_passes_does_not_say_that_a_held_daemon_runs_again(self, tmp_path):
        self._host(tmp_path)
        _, word, _ = self._other_answer(tmp_path, "lib")
        self._again(tmp_path, word)
        (tmp_path / "on").write_text("isc-kea-dhcp4-server\n", encoding="utf-8")
        no, _ = self._run(tmp_path, "go", word, edit=[("copy; hold\n", 'stop "here"\n')])
        assert no.returncode == 1 and "started again" not in no.stdout and "No Kea daemon starts" in no.stdout, no

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_a_removal_that_fails_in_the_second_pass_keeps_the_hold(self, tmp_path):
        """ "Nothing was removed" lifts it only where the daemons that ran before are started again."""
        self._host(tmp_path)
        _, word, _ = self._other_answer(tmp_path, "lib")
        self._again(tmp_path, word)
        with (tmp_path / "state").open("a", encoding="utf-8") as state:
            state.write("kea-common ii 1\n")
        (tmp_path / "lock-late").write_text("", encoding="utf-8")
        no, _ = self._run(tmp_path, "go", word)
        assert no.returncode == 1 and "dpkg did not remove them" in no.stdout and "No Kea daemon starts" in no.stdout, (
            no
        )
        done, _ = self._run(tmp_path, "go", word)
        assert done.returncode == 0 and "\nDONE." in done.stdout, done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_files_with_nothing_to_choose_is_said(self, tmp_path):
        self._host(tmp_path)
        mark = self.PHASES["compared"]
        self._run(tmp_path, "go", edit=[(mark, f"kill -9 $$; {mark}")])
        look, _ = self._run(tmp_path, "files=now")
        assert look.returncode == 0 and "files=now changes nothing" in look.stdout, look

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("name", ["lib", "log"])
    def test_another_answer_after_done_is_taken(self, tmp_path, name):
        """(C3-7) The daemon serves without the leases by now: it is stopped and that is said, and nothing is merged."""
        self._host(tmp_path)
        d = tmp_path / "var" / name / "kea"
        first, _ = self._run(tmp_path, "go", "leases=here")
        assert first.returncode == 0 and "isc-kea-dhcp4-server" in (tmp_path / "on").read_text("utf-8"), first
        srv, word, whole = self._other_answer(tmp_path, name)
        look, _ = self._run(tmp_path, word)
        assert look.returncode == 0 and "becomes a link" in look.stdout and not d.is_symlink(), look
        done, did = self._run(tmp_path, "go", word)
        assert done.returncode == 0 and "\nDONE." in done.stdout, done
        assert "isc-kea-dhcp4-server SERVES NOW AND IS STOPPED" in done.stdout and did.count("PURGE") == 1, did
        assert os.readlink(d) == str(srv) and self._tree(srv) == whole

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_the_same_answer_again_is_no_new_one(self, tmp_path):
        """The removal took the link; the copy has it, and it comes back in one pass."""
        self._host(tmp_path)
        srv, word, whole = self._other_answer(tmp_path, "lib")
        lib, mark = tmp_path / "var" / "lib" / "kea", self.PHASES["purged"]
        self._run(tmp_path, "go", word, edit=[(mark, f"rm {lib}; kill -9 $$; {mark}")])
        done, _ = self._run(tmp_path, "go", word)
        assert done.returncode == 0 and "comes back as that link" in done.stdout and "Once more" not in done.stdout, (
            done
        )
        assert os.readlink(lib) == str(srv) and self._tree(srv) == whole

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_the_directory_itself_is_an_answer_also_when_the_removal_took_it(self, tmp_path):
        self._host(tmp_path)
        lib, mark = tmp_path / "var" / "lib" / "kea", self.PHASES["purged"]
        self._run(tmp_path, "go", f"leases={lib}", edit=[(mark, f"rm -r {lib}; kill -9 $$; {mark}")])
        done, _ = self._run(tmp_path, "go", f"leases={lib}")
        assert (
            done.returncode == 0
            and "\nDONE." in done.stdout
            and "10.0.0.5," in (lib / "kea-leases4.csv").read_text("utf-8")
        ), done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("phase", ["purged", "compared", "put back"])
    def test_the_question_is_not_asked_again_after_the_removal_began(self, tmp_path, phase):
        """`leases=` with the directory itself is no link to make; what was answered before the removal stays answered."""
        self._host(tmp_path)
        lib, mark = tmp_path / "var" / "lib" / "kea", self.PHASES[phase]
        (lib / "kea-leases4.csv").write_text("address,hwaddr,client_id,valid_lifetime,expire\n", encoding="utf-8")
        self._run(tmp_path, "go", "leases=here", edit=[(mark, f"kill -9 $$; {mark}")])
        done, _ = self._run(tmp_path, "go", f"leases={lib}")
        assert done.returncode == 0 and "\nDONE." in done.stdout, done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_another_answer_keeps_what_was_said_of_an_unused_daemon(self, tmp_path):
        etc, mark = self._host(tmp_path), self.PHASES["installed"]
        (etc / "kea-dhcp6.conf").unlink()
        log = tmp_path / "history.log"
        log.write_text(log.read_text("utf-8").replace("(3), other", "(3), isc-kea-dhcp6:amd64 (3), other"), "utf-8")
        with (tmp_path / "state").open("a", encoding="utf-8") as state:
            state.write("isc-kea-dhcp6 rc 3\n")
        (tmp_path / "wants" / "a.wants" / "isc-kea-dhcp6-server.service").write_text("", encoding="utf-8")
        self._run(tmp_path, "go", "unused=dhcp6", edit=[(mark, f"kill -9 $$; {mark}")])
        srv, word, _ = self._other_answer(tmp_path, "lib")
        done, _ = self._run(tmp_path, "go", word)
        assert done.returncode == 0 and "\nDONE." in done.stdout and "kea-dhcp6 was not started" in done.stdout, done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize(
        "word, phase", [("leases=here", "purged"), ("unused=dhcp6", "purged"), ("files=now", "put back")]
    )
    def test_a_word_that_comes_too_late_is_not_passed_over(self, tmp_path, word, phase):
        self._host(tmp_path)
        mark = self.PHASES[phase]
        self._run(tmp_path, "go", edit=[(mark, f"kill -9 $$; {mark}")])
        plain, _ = self._run(tmp_path)
        said, _ = self._run(tmp_path, word)
        assert "they change nothing now" in said.stdout and "they change nothing now" not in plain.stdout, said

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("word", ["leases=srv/l", "logs=srv/l", "leases=", "files=old", "unused=ca"])
    def test_a_word_it_does_not_know_is_a_stop(self, tmp_path, word):
        self._host(tmp_path)
        done, did = self._run(tmp_path, "go", word)
        assert done.returncode == 1 and f"what is {word}?" in done.stdout and did == "", done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_what_dpkg_holds_of_a_removed_package_goes_too(self, tmp_path):
        self._host(tmp_path)
        with (tmp_path / "state").open("a", encoding="utf-8") as state:
            state.write("kea-dhcp4-server rc 1\n")
        done, did = self._run(tmp_path, "go")
        assert done.returncode == 0 and "kea-dhcp4-server" in did.split("PURGE")[1].split("\n")[0], did

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_a_lease_directory_that_leads_nowhere_is_a_stop_in_the_look(self, tmp_path):
        self._host(tmp_path)
        lib = tmp_path / "var" / "lib" / "kea"
        lib.rename(tmp_path / "away")
        lib.symlink_to(tmp_path / "not-mounted")
        for words in ([], ["go"]):
            done, did = self._run(tmp_path, *words)
            assert done.returncode == 1 and "leads nowhere" in done.stdout and did == "" and lib.is_symlink(), done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("word, name", [("leases", "lib"), ("logs", "log")])
    def test_a_directory_is_never_made_a_link_to_itself(self, tmp_path, word, name):
        """(C3-6) The directory itself is a likely answer where the leases ARE there. A link to itself has no leases, and no later run came past it."""
        self._host(tmp_path)
        d = tmp_path / "var" / name / "kea"
        (d / "in").mkdir()
        (tmp_path / "other").symlink_to(d)
        (tmp_path / "other-in").symlink_to(d / "in")
        for given in (d / "in", f"{d}/../kea/in", tmp_path / "other-in", d.parent, tmp_path):
            if word == "leases":  # only the place is wrong, not what is in it
                (pathlib.Path(given) / "kea-leases4.csv").write_bytes((d / "kea-leases4.csv").read_bytes())
            before = self._tree(tmp_path / "var")
            for go in ([], ["go"]):
                done, did = self._run(tmp_path, *go, f"{word}={given}")
                assert done.returncode == 1 and "cannot be a link to it" in done.stdout and did == "", done
                assert self._tree(tmp_path / "var") == before
        (d.parent / "kea-leases4.csv").unlink(missing_ok=True)
        before = self._tree(tmp_path / "var")
        for given in (d, f"{d}/", tmp_path / "other"):
            look, did = self._run(tmp_path, f"{word}={given}")
            assert f"is what {d} is now: no link is made" in look.stdout and "becomes a link" not in look.stdout, look
            assert did == "" and self._tree(tmp_path / "var") == before
        done, _ = self._run(tmp_path, "go", f"{word}={d}")
        assert done.returncode == 0 and "\nDONE." in done.stdout and d.is_dir() and not d.is_symlink(), done
        assert "10.0.0.5," in (tmp_path / "var/lib/kea/kea-leases4.csv").read_text("utf-8")

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    def test_a_link_that_is_right_is_left_as_it_is_written(self, tmp_path):
        """The operator's link is there (a second run, or a removal that kept it) and led through another one: its words stay."""
        self._host(tmp_path)
        lib, srv = tmp_path / "var" / "lib" / "kea", tmp_path / "srv"
        lib.rename(srv / "l")
        (srv / "now").symlink_to("l")
        lib.symlink_to(srv / "now")
        for given in (lib, srv / "l"):
            look, _ = self._run(tmp_path, f"leases={given}")
            assert look.returncode == 0 and "no link is made" in look.stdout, look
        done, _ = self._run(tmp_path, "go", f"leases={lib}")
        assert done.returncode == 0 and os.readlink(lib) == str(srv / "now"), done

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("slash", ["", "/"])
    @pytest.mark.parametrize("name", ["lib", "log"])
    def test_a_host_an_earlier_text_left_with_a_link_to_itself_gets_out(self, tmp_path, name, slash):
        self._host(tmp_path)
        d, kept = tmp_path / "var" / name / "kea", tmp_path / "root" / "kea-way-back" / "kept"
        before = self._tree(d)
        kept.mkdir(parents=True)
        d.rename(kept / (str(d)[1:].replace("/", "_") + ".1798780116940548310"))
        d.symlink_to(f"{d}{slash}")
        look, did = self._run(tmp_path)
        assert os.readlink(d) == f"{d}{slash}" and did == "", "the look changes nothing"
        done, _ = self._run(tmp_path, "go", f"{'leases' if name == 'lib' else 'logs'}={d}")
        assert done.returncode == 0 and "\nDONE." in done.stdout and "led to itself" in done.stdout, done
        assert self._tree(d) == before

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("listens", [True, False])
    def test_ipv6_is_looked_for_on_its_own_port(self, tmp_path, listens):
        etc = self._host(tmp_path)
        (etc / "kea-dhcp6.conf").write_text('{"Dhcp6": {"interfaces-config": {"interfaces": ["eth1"]}}}', "utf-8")
        log = tmp_path / "history.log"
        log.write_text(log.read_text("utf-8").replace("(3), other", "(3), isc-kea-dhcp6:amd64 (3), other"), "utf-8")
        with (tmp_path / "state").open("a", encoding="utf-8") as state:
            state.write("isc-kea-dhcp6 rc 3\n")
        (tmp_path / "wants" / "a.wants" / "isc-kea-dhcp6-server.service").write_text("", encoding="utf-8")
        six = "echo x" if listens else ":"
        stubs = f"""pgrep() {{ case "$2" in kea-dhcp[46]) grep -qx "isc-$2-server" $T/on;; *) return 1;; esac; }}
ss() {{ case "$*" in *:67*) echo x;; *:547*) {six};; esac; }}"""
        done, _ = self._run(tmp_path, "go", "leases=here", stubs=stubs)
        assert (done.returncode == 0) is listens, done
        says = "kea-dhcp6 listens on port 547" if listens else "kea-dhcp6 LISTENS ON NO ADDRESS"
        assert says in done.stdout and "kea-dhcp4 listens on port 67" in done.stdout, done

    def test_the_script_deletes_nothing_of_the_hosts(self):
        """(R1) Every `rm` and every overwrite: its own unfinished parts, its own drop-ins and the names it asks systemd with. What stands in the way is moved by `aside`.
        What begins with `sudo` is printed for the person, never run."""
        script = self._script()
        assert sorted(re.findall(r"(?<!sudo )\brm\b[^;&|\n]*", script)) == [
            "rm $B/purging",
            "rm $B/purging.again",
            "rm -f $B/put-back",
            "rm -f /etc/systemd/system/*kea-*.service.d/kea-way-back.conf",
            "rm -rf $B/copy.part",
            "rm -rf $B/debs.part",
            "rm -rf $d $d.to",
            "rm -rf $d $d.to",
            "rm -rf ${LIB%/*}/kea-way-back.asks* ${LOG%/*}/kea-way-back.asks*",
        ]
        assert script.count("local d=${1%/*}/kea-way-back.asks ") == 1
        assert "sed -i" not in script and "truncate" not in script
        assert re.findall(r"(?<!sudo )\bcp\b[^;&|\n]*", script) == ['cp --preserve=all -- "$n/$p" "$t.kea-way-back" ']
        assert 'aside "$t"; aside "$t.kea-way-back"; mkdir -p -- "$(dirname -- "$t")"; cp --' in script

    def test_each_marker_is_written_after_what_it_says(self):
        """(R3) `purging` after the downloads, the copy and the hold; `put-back` after both comparisons. The phases above are cut at the same places."""
        script = self._script()
        assert script.count("touch $B/purging") == 1 and script.count("$B/${NEW:-put-back}; fi") == 1
        hold = script[script.index("\nhold() {") :]
        assert hold.index("kea-way-back.conf ||") < hold.index(
            "systemctl daemon-reload; sync; touch $B/purging; if [ -e $B/purging.again ]"
        )
        main = script[script.index("\nmain() {") :]
        steps = ["apt-get download", "systemctl stop $DAEMONS", "copy; hold", "remove_the_distributions; install_iscs"]
        steps += ["diff $B/copy/etc-kea.sums", "; check_the_leases\n", "sync; mv $B/purging $B/${NEW:-put-back}"]
        places = [main.index(x) for x in steps]
        assert places == sorted(places), places

    def test_one_list_says_which_daemons_the_script_cares_about(self):
        """(R4, C3-3) Every loop over the DHCP daemons and over the units asks `cares`, by `dhcp` or `units`."""
        script = self._script()
        assert (
            re.findall(r"for \w+ in 4 6\b", script) == ["for f in 4 6"]
            and "dhcp() { local f; for f in 4 6; do ! cares" in script
        )
        assert script.count("in $(dhcp)") == 6 and script.count("service.wants") == 0
        loops = [x for x in re.findall(r"for \w+ in ([^;]*);", script) if "units" in x or ".wants" in x]
        assert all(x == "$units" or x == "$(units)" or "isc-kea-*.service" in x for x in loops), loops
        readers = {f.split("(")[0] for f in re.split(r"\n(?=\w+\(\) \{)", script) if re.search(r"\$\{?SKIP", f)}
        assert readers == {"cares", "configurations", "start_and_check", "hold"}, readers

    @pytest.mark.skipif(sys.platform == "win32", reason="a real shell")
    @pytest.mark.parametrize("there", [True, False])
    def test_a_daemon_that_never_gave_out_a_lease_does_not_block_the_link(self, tmp_path, there):
        """(C3) ISC's `isc-kea` installs kea-dhcp6 too; where it never ran there is no kea-leases6.csv where the link led."""
        self._host(tmp_path)
        log = tmp_path / "history.log"
        log.write_text(log.read_text("utf-8").replace("(3), other", "(3), isc-kea-dhcp6:amd64 (3), other"), "utf-8")
        with (tmp_path / "state").open("a", encoding="utf-8") as state:
            state.write("isc-kea-dhcp6 rc 3\n")
        (tmp_path / "srv" / "leases").mkdir()
        if there:
            (tmp_path / "var" / "lib" / "kea" / "kea-leases4.csv").rename(
                tmp_path / "srv" / "leases" / "kea-leases4.csv"
            )
        done, _ = self._run(tmp_path, "go", f"leases={tmp_path / 'srv' / 'leases'}")
        assert ("\nDONE." in done.stdout) is there, done
        assert ("kea-leases6.csv is not in it" in done.stdout) is not there, done.stdout

    def test_the_helpers_sentence_names_the_section_that_is_there(self, helper):
        assert f"## {helper._WAY_BACK_SECTION} (" in self._section()

    def test_the_upgrade_notes_put_it_before_the_next_press_of_install(self):
        text = (ROOT / "docs" / "upgrading.md").read_text(encoding="utf-8")
        notes = text[text.index("## 7.4.4:") : text.index("## 7.4.3:")]
        assert notes.index("put it back before you press Install") < notes.index(
            "Update the helper on a Kea host before"
        )


# ── the whole tree: every line that changes packages with apt ───────────────────────────────────────────────────────────────────

CHANGING = {
    "install",
    "remove",
    "purge",
    "autoremove",
    "auto-remove",
    "upgrade",
    "dist-upgrade",
    "full-upgrade",
    "reinstall",
}
APT_NAMES = {"apt-get", "/usr/bin/apt-get", "apt", "/usr/bin/apt", "aptitude", "dpkg", "/usr/bin/dpkg"}
#: Python that RUNS on a person's host (Jen's box or a Kea host). Each argument list that changes packages is judged below.
RUNS_ON_A_HOST = ("jen-kea-helper", "jen-update-root.py", "run.py", "jen/", "tools/", "plugins/")
#: a path prefix that names apt for a reason other than running it on a person's host, and the reason
REVIEWED_ELSEWHERE = {
    "install.sh": "shell: judged line by line by tests/test_q290_x_apt.py (its one install is asked first and guarded by a DPkg hook, INSTALL-002)",
    "uninstall.sh": "shell: judged by tests/test_q290_x_apt.py",
    "Dockerfile": "builds an image: no host of a person",
    "docker/": "builds an image: no host of a person",
    ".github/": "prepares a CI runner or a container of a job",
    "tests/": "tests, their fixtures and recorded texts",
    "docs/": "prose: commands a person reads and types",
    "templates/": "pages: sentences a person reads",
    "plugins/network-discovery/templates/": "a page: a sentence a person reads",
    "CHANGELOG.md": "prose",
    "README.md": "prose",
    "plugins/README.md": "prose",
    "plugins/network-discovery/README.md": "prose",
    "plugins/network-discovery/CHANGELOG.md": "prose",
    "legacy/": "the retired monolith: never imported, never run, not in the release archive",
}
#: strings in host-run Python that NAME a package-changing apt command and do not run one: file -> why
REVIEWED_STRINGS = {
    "jen/routes/plugins.py": "advice flashed to the operator: (needed: sudo apt install ...)",
    "jen-update-root.py": "log lines and result sentences naming the apt-get install that failed",
    "plugins/network-discovery/plugin.py": "advice shown on the plugin's page when nmap is missing",
    "jen-kea-helper": "the op's own sentences and its docstring's history",
    "jen/services/kea_host.py": "a docstring: the state `refused` is 'apt would remove or change something'; the file runs no apt (the class above this one)",
    "jen/routes/settings/authoring.py": "a docstring: the same sentence about the state `refused`; the route calls kea_host.install_package",
}
_LINE = re.compile(
    r"(?<![\w/-])(apt-get|apt|aptitude)(?![\w-])[^|;&\n]*?(?<![\w-])(install|remove|purge|autoremove|upgrade|dist-upgrade|full-upgrade|reinstall)(?![\w-])|(?<![\w-])dpkg +(-i|-r|-P|--install|--remove|--purge)\b"
)


def _tree_files():
    skip = {".git", "__pycache__", "node_modules", ".ruff_cache", ".pytest_cache", "pass", ".venv", "venv"}
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file() or skip & set(path.relative_to(ROOT).parts):
            continue
        yield path


def _is_python(path):
    return path.suffix == ".py" or path.name == "jen-kea-helper"


def _host_run(rel):
    return any(rel == p or (p.endswith("/") and rel.startswith(p)) for p in RUNS_ON_A_HOST)


def _argument_lists(tree):
    """Every list or tuple literal with a word that changes packages and a sign that it is apt's: apt's name as a word, or apt's `-y`."""
    for node in ast.walk(tree):
        if isinstance(node, (ast.List, ast.Tuple)):
            words = [e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            if CHANGING & set(words) and (APT_NAMES & set(words) or "-y" in words or "-s" in words):
                yield node.lineno, words


class TestEveryPackageChangingAptLine:
    def test_every_argument_list_refuses_to_remove_or_is_a_dry_run(self):
        seen = {"no-remove": [], "dry run": []}
        for path in _tree_files():
            rel = path.relative_to(ROOT).as_posix()
            if not (_is_python(path) and _host_run(rel)):
                continue
            for lineno, words in _argument_lists(ast.parse(path.read_text(encoding="utf-8"))):
                where = f"{rel}:{lineno} {words}"
                if "-s" in words:
                    seen["dry run"].append(where)
                elif "--no-remove" in words:
                    seen["no-remove"].append(where)
                else:
                    raise AssertionError(f"an apt line that may remove a package: {where}")
                for never in (
                    "--allow-downgrades",
                    "--allow-remove-essential",
                    "--force-yes",
                    "--auto-remove",
                    "--allow-change-held-packages",
                ):
                    assert never not in words, where
        by_file = {kind: sorted({w.split(":")[0] for w in found}) for kind, found in seen.items()}
        assert by_file == {"no-remove": ["jen-kea-helper", "jen-update-root.py"], "dry run": ["jen-kea-helper"]}, seen
        assert len(seen["no-remove"]) == 3 and len(seen["dry run"]) == 1, seen

    def test_every_file_that_names_such_a_line_is_judged_or_reviewed(self):
        """The whole tree, never a file list: a new file that names a package-changing apt or dpkg command fails here until it is placed."""
        unplaced, strings = [], set()
        for path in _tree_files():
            rel = path.relative_to(ROOT).as_posix()
            try:
                text = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            if not _LINE.search(text):
                continue
            if any(rel == p or (p.endswith("/") and rel.startswith(p)) for p in REVIEWED_ELSEWHERE):
                continue
            if _is_python(path) and _host_run(rel):
                tree = ast.parse(text)
                if any(
                    isinstance(n, ast.Constant) and isinstance(n.value, str) and _LINE.search(n.value)
                    for n in ast.walk(tree)
                ):
                    strings.add(rel)
                continue  # its argument lists are judged by the test above; a comment runs nothing
            unplaced.append(rel)
        assert not unplaced, f"place each under RUNS_ON_A_HOST or REVIEWED_ELSEWHERE with the reason: {unplaced}"
        assert strings == set(REVIEWED_STRINGS), sorted(strings)

    def test_no_shell_string_in_host_run_python_runs_apt(self):
        """An apt command written as ONE string would slip past the argument-list test. In host-run Python no such string is handed to a shell."""
        bad = []
        for path in _tree_files():
            rel = path.relative_to(ROOT).as_posix()
            if not (_is_python(path) and _host_run(rel)):
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                shell = any(
                    k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value for k in node.keywords
                )
                name = ast.unparse(node.func)
                if not (shell or name in ("os.system", "os.popen") or name.endswith(("exec_command", "_legacy_ssh"))):
                    continue
                for inner in ast.walk(node):
                    if isinstance(inner, ast.Constant) and isinstance(inner.value, str) and _LINE.search(inner.value):
                        bad.append(f"{rel}:{node.lineno}")
        assert not bad, bad

    def test_control_the_old_helper_line_is_caught(self):
        """The line of builds up to 27, as it stood: the argument-list test raises on it."""
        old = 'for args in (["update", "-qq"], ["install", "-y", package]):\n    pass\n'
        found = list(_argument_lists(ast.parse(old)))
        assert found == [(1, ["install", "-y"])]
        assert "--no-remove" not in found[0][1] and "-s" not in found[0][1]
        old_legacy = (
            'f"sudo apt-get update -qq 2>&1 && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y {package} 2>&1"'
        )
        assert _LINE.search(old_legacy)

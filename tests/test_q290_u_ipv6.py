"""
tests/test_q290_u_ipv6.py
─────────────────────────
(Q290, row PY of the pass on 7.4.2) "Enable IPv6" asked whether `kea-dhcp6.conf` was there with `test -f` as the plain
SSH user. ISC's packages keep `/etc/kea` 0750 for Kea's own account, so the test failed for a file that was there and
Jen told the operator to author a new one. The question now goes through `kea_host.config_presence` (the helper's
`read-config`, which every build has), and it has three answers: there, not there, could not look. Only "there" enables.

Also: "Disable IPv6" stopped `kea-dhcp6-server` on every server on one press; it now asks first.
"""

import json
import os
import pathlib
import platform
import re
import subprocess  # nosec B404 - runs the shell and python the product sends, on a temp directory
import sys

import pytest

from jen import extensions
from tests._kea6_helpers import FakeSSHClient

posix_only = pytest.mark.skipif(platform.system() == "Windows", reason="POSIX shell semantics required")
not_root = pytest.mark.skipif(getattr(os, "geteuid", lambda: 1)() == 0, reason="root may look into any folder")


def _server(conf="/etc/kea/kea-dhcp4.conf", name="theelders"):
    return {"id": 1, "name": name, "ssh_host": "10.0.0.1", "ssh_user": "kea", "kea_conf": conf}


def _wire(monkeypatch, responses):
    """The product's real `helper_call` / `_legacy_ssh` / `_legacy_python3` over a scripted SSH channel."""
    import jen.services.kea6 as kea6

    fake = FakeSSHClient(responses)
    monkeypatch.setattr(kea6, "_connect_ssh", lambda server: fake)
    return fake


NO_HELPER = ("", "sudo: a password is required", 1)


class TestThreeAnswers:
    """PY, D-U10."""

    @pytest.mark.parametrize(
        "reply,state",
        [
            ({"ok": True, "config": {"Dhcp6": {}}, "sha256": "x"}, "there"),
            ({"ok": False, "error": "invalid-json", "detail": "Expecting value"}, "there"),
            ({"ok": False, "error": "symlink", "path": "/etc/kea/kea-dhcp6.conf"}, "there"),
            ({"ok": False, "error": "missing"}, "missing"),
            ({"ok": False, "error": "unreadable", "detail": "[Errno 5] Input/output error"}, "unknown"),
            ({"ok": False, "error": "unknown-op"}, "unknown"),
        ],
    )
    def test_what_the_helper_says(self, monkeypatch, reply, state):
        from jen.services import kea_host

        fake = _wire(monkeypatch, [(json.dumps(reply), "")])
        got, why = kea_host.config_presence(_server(), "dhcp6")
        assert got == state, (got, why)
        assert bool(why) == (state == "unknown"), why
        assert fake.calls == ["sudo -n /usr/local/sbin/jen-kea-helper read-config"], fake.calls
        assert json.loads(fake.stdin_writes[0]) == {"service": "dhcp6", "path": "/etc/kea/kea-dhcp6.conf"}

    def test_a_helper_that_answers_badly_is_not_a_missing_file(self, monkeypatch):
        from jen.services import kea_host

        _wire(monkeypatch, [("", "Traceback (most recent call last):\n  boom", 1)])
        state, why = kea_host.config_presence(_server(), "dhcp6")
        assert state == "unknown" and "answered badly" in why, (state, why)

    def test_a_host_that_cannot_be_reached_is_not_a_missing_file(self, monkeypatch):
        import jen.services.kea6 as kea6
        from jen.services import kea_host

        def refuse(server):
            raise OSError("connection refused")

        monkeypatch.setattr(kea6, "_connect_ssh", refuse)
        state, why = kea_host.config_presence(_server(), "dhcp6")
        assert state == "unknown" and why, (state, why)

    @pytest.mark.parametrize("answer", ["there", "missing"])
    def test_without_a_helper_the_ssh_user_looks(self, monkeypatch, answer):
        from jen.services import kea_host

        fake = _wire(monkeypatch, [NO_HELPER, (answer, "")])
        assert kea_host.config_presence(_server(), "dhcp6") == (answer, "")
        assert len(fake.calls) == 2 and "sudo" not in fake.calls[1], fake.calls

    def test_where_that_user_may_not_look_the_legacy_grant_does(self, monkeypatch):
        from jen.services import kea_host

        fake = _wire(monkeypatch, [NO_HELPER, ("unknown", ""), ("there", "")])
        assert kea_host.config_presence(_server(), "dhcp6") == ("there", "")
        assert fake.calls[2] == "base64 -d | sudo python3", fake.calls

    def test_and_with_no_grant_either_the_answer_is_unknown(self, monkeypatch):
        from jen.services import kea_host

        _wire(monkeypatch, [NO_HELPER, ("unknown", ""), ("", "sudo: a password is required", 1)])
        state, why = kea_host.config_presence(_server(), "dhcp6")
        assert state == "unknown" and "not installed" in why, (state, why)

    def test_a_folder_the_helper_does_not_read_is_looked_at_by_the_user(self, monkeypatch):
        from jen.services import kea_host

        _wire(monkeypatch, [(json.dumps({"ok": False, "error": "not-allowed"}), ""), ("there", "")])
        assert kea_host.config_presence(_server("/srv/kea/kea-dhcp4.conf"), "dhcp6") == ("there", "")


@posix_only
class TestTheShellAndPythonThatAreSent:
    """PY: the two commands a host without a helper is given, run for real."""

    def _run_for_real(self, monkeypatch, tmp_path, sudo_works):
        from jen.services import kea_host

        def shell(server, command, timeout=30):
            r = subprocess.run(["bash", "-c", command], capture_output=True, text=True)  # nosec B603 B607
            return r.stdout.strip(), r.stderr.strip(), r.returncode

        def python(server, script, timeout=30):
            if not sudo_works:
                return "", "sudo: a password is required", 1
            r = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)  # nosec B603
            return r.stdout.strip(), r.stderr.strip(), r.returncode

        def no_helper(*args, **kwargs):
            raise kea_host.HelperMissing("sudo: a password is required")

        monkeypatch.setattr(kea_host, "helper_call", no_helper)
        monkeypatch.setattr(kea_host, "_legacy_ssh", shell)
        monkeypatch.setattr(kea_host, "_legacy_python3", python)
        monkeypatch.setattr(kea_host, "record_helper_status", lambda *a: None)
        return kea_host.config_presence(_server(str(tmp_path / "kea" / "kea-dhcp4.conf")), "dhcp6")

    @pytest.mark.parametrize("sudo_works", [True, False])
    def test_a_folder_the_user_may_search(self, monkeypatch, tmp_path, sudo_works):
        (tmp_path / "kea").mkdir()
        assert self._run_for_real(monkeypatch, tmp_path, sudo_works) == ("missing", "")
        (tmp_path / "kea" / "kea-dhcp6.conf").write_text("{}", encoding="utf-8")
        assert self._run_for_real(monkeypatch, tmp_path, sudo_works) == ("there", "")

    def test_a_folder_that_is_not_there(self, monkeypatch, tmp_path):
        assert self._run_for_real(monkeypatch, tmp_path, True) == ("missing", "")

    @not_root
    def test_iscs_layout_the_file_is_there_and_the_user_may_not_look(self, monkeypatch, tmp_path):
        """The row itself: 7.4.2 answered "No ... kea-dhcp6.conf on this server" here."""
        kea = tmp_path / "kea"
        kea.mkdir()
        (kea / "kea-dhcp6.conf").write_text("{}", encoding="utf-8")
        kea.chmod(0o000)
        try:
            old = subprocess.run(  # nosec B603 B607 - what 7.4.2 sent
                ["bash", "-c", f"test -f {kea}/kea-dhcp6.conf && echo yes || echo no"], capture_output=True, text=True
            ).stdout.strip()
            state, why = self._run_for_real(monkeypatch, tmp_path, False)
        finally:
            kea.chmod(0o755)
        assert old == "no"
        assert state == "unknown" and why, (state, why)


class TestEnableSaysWhichOfTheThree:
    """PY, D-U10."""

    def _enable(self, monkeypatch, presence):
        from jen.services import kea6, kea_host

        monkeypatch.setattr(extensions, "KEA_SERVERS", [_server()])
        monkeypatch.setattr(kea_host, "config_presence", lambda server, service: presence)
        calls = []
        monkeypatch.setattr(
            kea_host, "service_action", lambda server, service, action: calls.append(action) or {"ok": True}
        )
        return kea6.set_ipv6_service_state(True)[0], calls

    def test_there(self, monkeypatch):
        result, calls = self._enable(monkeypatch, ("there", ""))
        assert result["ok"] and calls == ["enable"], result

    def test_not_there(self, monkeypatch):
        result, calls = self._enable(monkeypatch, ("missing", ""))
        assert not result["ok"] and calls == []
        assert result["message"].startswith("No /etc/kea/kea-dhcp6.conf on this server"), result

    def test_could_not_look(self, monkeypatch):
        result, calls = self._enable(monkeypatch, ("unknown", "the connection failed (TimeoutError)"))
        assert not result["ok"] and calls == []
        message = result["message"]
        assert message.startswith("Jen could not look for /etc/kea/kea-dhcp6.conf on this server"), message
        assert "TimeoutError" in message and "Author a starting config" not in message, message


class TestDisableAsksFirst:
    """PY, D-U12."""

    def _form(self, client, enabled):
        from jen.models.user import set_global_setting

        set_global_setting("ipv6_enabled", "true" if enabled else "false")
        try:
            page = client.get("/settings/kea").get_data(as_text=True)
        finally:
            set_global_setting("ipv6_enabled", "false")
        at = page.index('action="/settings/infrastructure/toggle-ipv6"')
        return page[at : page.index(">", at)]

    def test_the_disable_form_has_the_confirmation(self, logged_in_client, db):
        form = self._form(logged_in_client, True)
        assert "data-confirm=" in form and "kea-dhcp6-server is stopped and disabled on every Kea server" in form, form

    def test_the_enable_form_has_none(self, logged_in_client, db):
        assert "data-confirm" not in self._form(logged_in_client, False)


class TestNoOtherCodeAsksWhetherAKeaFileExists:
    """PY, R1: a `test -f` as the SSH user reads "I may not look" as "not there"; only `_presence_without_helper`, which
    asks whether it may look as well, sends one."""

    ASK = re.compile(r"\btest -[efr] |\[ -[efr] ")
    # (Q291, RK) the first is not PY's question. It looks for a daemon's BINARY in the system's own directories (`/usr/sbin`, `/usr/bin`,
    # `/usr/local/sbin`), which every user may search: measured as a plain SSH user on Ubuntu 22.04, 24.04 and 26.04 beside ISC's `_kea:_kea` 0750
    # binaries, where the `-x` this look had before read an installed daemon as missing. Its answer installs nothing by itself: the Install that
    # follows a "missing" asks dpkg as root first (`jen-kea-helper` build 28) and answers "already installed; nothing was run".
    REVIEWED = (
        'jen/services/kea_authoring.py: \'if command -v "$f" >/dev/null 2>&1 || [ -e "/usr/sbin/$f" ] || [ -e "/usr/bin/$f" ]',
        "jen/services/kea_host.py: f'if test -f",
    )

    def test_over_jen_and_the_plugins(self):
        root = pathlib.Path(__file__).resolve().parent.parent
        found = [
            f"{p.relative_to(root).as_posix()}: {line.strip()}"
            for folder in ("jen", "plugins")
            for p in sorted((root / folder).rglob("*.py"))
            for line in p.read_text(encoding="utf-8").splitlines()
            if self.ASK.search(line)
        ]
        assert len(found) == len(self.REVIEWED), found
        assert all(line.startswith(known) for line, known in zip(found, self.REVIEWED, strict=True)), found

    def test_it_sees_what_742_sent(self):
        assert self.ASK.search('ssh.exec_command(f"test -f {shlex.quote(kea6_conf)} && echo yes || echo no")')

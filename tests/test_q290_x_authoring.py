"""
tests/test_q290_x_authoring.py
──────────────────────────────
(Q290, rows QJ, QK and QR of the pass on 7.4.2)

QJ: "Author a starting config" took interfaces, the lease database, the hooks and the control-socket path from the sibling daemon's file and the Control
Agent's file with a `cat` as the plain SSH user. ISC's packages keep `/etc/kea` 0750 for Kea's own account, so both read as not there and the form opened
with none of them. The two reads now go through `kea_host.read_conf_file` (the helper's `read-config` first, the SSH user's `cat` where the helper gives no
file), and a file that is there and could not be read is named on the page.

QK: the two warnings and the banner that said Jen "is using" the legacy root `python3` path now say only that it falls back to it, which works only where the grant
exists.

QR: "Install helper" on a host with no helper and no grant refused without naming the by-hand command the QK sentence leaves the operator needing.

The helper here is the real `jen-kea-helper` run on a temporary folder; only the SSH channel is stood in.
"""

import html
import io
import json
import os
import re
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader

import pytest

from jen import extensions

HELPER_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "jen-kea-helper")


def _load_helper():
    loader = SourceFileLoader("jen_kea_helper_q290x", HELPER_FILE)
    module = module_from_spec(spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


class Host:
    """One Kea host behind the SSH channel: `helper` is "yes", "no" (sudo asks a password) or "garbage"; `cat` is what the SSH user may do: "read" or "denied"."""

    def __init__(self, folder, helper, helper_answers="yes", cat="denied"):
        self.folder, self.module, self.helper, self.cat = folder, helper, helper_answers, cat
        self.commands = []
        self.interfaces = "2: eth0    inet 10.0.0.5/24 scope global eth0\n"

    def exec_command(self, command, **_kwargs):
        self.commands.append(command)
        return _Stdin(self), _Stream(lambda: self._answer(command)[0]), _Stream(lambda: self._answer(command)[1])

    def _answer(self, command):
        if command.startswith("sudo -n /usr/local/sbin/jen-kea-helper "):
            if self.helper == "no":
                return "", "sudo: a password is required"
            if self.helper == "garbage":
                return "", "Traceback (most recent call last): boom"
            out, err = io.StringIO(), io.StringIO()
            self.module.main(["jen-kea-helper", command.split()[-1]], io.StringIO(self.payload), out, err)
            return out.getvalue(), err.getvalue()
        if " cat " in f" {command} ":
            path = command.split("cat ", 1)[1].split(" 2>")[0].strip("'")
            loud = "2>&1" in command
            if self.cat == "denied":
                return (f"cat: {path}: Permission denied\n" if loud else ""), ""
            if not os.path.exists(path):
                return (f"cat: {path}: No such file or directory\n" if loud else ""), ""
            with open(path, encoding="utf-8") as f:
                return f.read(), ""
        if command.startswith(
            "ip "
        ):  # `ip -4 addr` and `ip -6 addr`: the parser reads the interface name, not the address
            return self.interfaces, ""
        raise AssertionError(f"a command this test does not know: {command}")

    payload = ""

    def close(self):
        pass


class _Stdin:
    def __init__(self, host):
        self.host = host
        self.channel = self

    def write(self, data):
        self.host.payload = data

    def shutdown_write(self):
        pass


class _Stream:
    def __init__(self, read):
        self._read = read
        self.channel = self

    def read(self):
        return self._read().encode()

    def recv_exit_status(self):
        return 0


SIBLING = {
    "Dhcp4": {
        "interfaces-config": {"interfaces": ["vk0"]},
        "lease-database": {
            "type": "mysql",
            "host": "db.example",
            "name": "keadb",
            "user": "kea",
            "password": "not-a-real-one",
        },
        "hooks-libraries": [
            {"library": "/usr/lib/kea/hooks/libdhcp_mysql.so"},
            {"library": "/usr/lib/kea/hooks/libdhcp_lease_cmds.so"},
        ],
    }
}
CA = {
    "Control-agent": {
        "control-sockets": {"dhcp6": {"socket-type": "unix", "socket-name": "/var/run/kea/q290x-ca-kea6"}}
    }
}


@pytest.fixture
def folder(tmp_path):
    (tmp_path / "kea-dhcp4.conf").write_text(json.dumps(SIBLING), encoding="utf-8")
    (tmp_path / "kea-ctrl-agent.conf").write_text(json.dumps(CA), encoding="utf-8")
    return tmp_path


@pytest.fixture
def helper(monkeypatch, folder):
    module = _load_helper()
    monkeypatch.setattr(module, "_ALLOWED_CONF_DIRS", (str(folder),))
    return module


def _server(folder, name="q290x-kea"):
    return {
        "id": 1,
        "name": name,
        "ssh_host": "10.0.0.5",
        "ssh_user": "jen",
        "kea_conf": str(folder / "kea-dhcp4.conf"),
    }


def _wire(monkeypatch, host):
    import jen.services.kea6 as kea6

    monkeypatch.setattr(kea6, "_connect_ssh", lambda server: host)
    return host


class TestReadConfFile:
    """QJ, D-X1 to D-X3: the one read, over every answer the helper and the SSH user can give."""

    def _read(self, monkeypatch, folder, helper, name="kea-dhcp4.conf", **kw):
        from jen.services import kea_host

        monkeypatch.setattr(kea_host, "record_helper_status", lambda *a, **k: None)
        monkeypatch.setattr(
            kea_host, "_capture_baseline_or_external_change", lambda *a, **k: pytest.fail("this read writes no history")
        )
        host = _wire(monkeypatch, Host(folder, helper, **kw))
        return host, kea_host.read_conf_file(_server(folder), str(folder / name))

    def test_qj_the_helper_reads_what_the_ssh_user_cannot(self, monkeypatch, folder, helper):
        """QJ."""
        host, (cfg, why) = self._read(monkeypatch, folder, helper, helper_answers="yes", cat="denied")
        assert why == "ok" and cfg["Dhcp4"]["interfaces-config"]["interfaces"] == ["vk0"]
        assert not [c for c in host.commands if "cat " in c or "python3" in c], host.commands

    def test_qj_the_control_agent_file_is_read_by_the_helper_too(self, monkeypatch, folder, helper):
        """QJ, D-X2: read-config answers for a *.conf that is not a daemon's own."""
        _host, (cfg, why) = self._read(monkeypatch, folder, helper, name="kea-ctrl-agent.conf")
        assert why == "ok" and cfg["Control-agent"]["control-sockets"]["dhcp6"]["socket-name"].endswith("kea6")

    def test_qj_a_file_the_helper_says_is_not_there_is_missing_and_cat_is_not_asked(self, monkeypatch, folder, helper):
        """QJ, D-X3: a look that was allowed to see is believed."""
        host, got = self._read(monkeypatch, folder, helper, name="kea-dhcp6.conf")
        assert got == (None, "missing")
        assert not [c for c in host.commands if "cat " in c], host.commands

    def test_qj_a_file_with_comments_is_unreadable_not_missing(self, monkeypatch, folder, helper):
        """QJ, D-X3."""
        (folder / "kea-dhcp6.conf").write_text("// Kea takes comments\n{}\n", encoding="utf-8")
        _host, got = self._read(monkeypatch, folder, helper, name="kea-dhcp6.conf")
        assert got == (None, "unreadable")

    def test_qj_a_link_the_helper_will_not_follow_is_still_read_by_an_ssh_user_who_may(
        self, monkeypatch, folder, helper
    ):
        """QJ, rule R2: where the released read worked, it still does."""
        os.symlink(folder / "kea-dhcp4.conf", folder / "kea-dhcp6.conf")
        _host, (cfg, why) = self._read(monkeypatch, folder, helper, name="kea-dhcp6.conf", cat="read")
        assert why == "ok" and "Dhcp4" in cfg

    @pytest.mark.parametrize(
        "cat,made,expected", [("read", True, "ok"), ("read", False, "missing"), ("denied", True, "not-allowed")]
    )
    def test_qj_a_folder_the_helper_does_not_read_is_looked_at_as_the_ssh_user(
        self, monkeypatch, folder, helper, cat, made, expected
    ):
        """QJ."""
        other = folder / "elsewhere"
        other.mkdir()
        if made:
            (other / "kea-dhcp4.conf").write_text(json.dumps(SIBLING), encoding="utf-8")
        _host, (_cfg, why) = self._read(monkeypatch, folder, helper, name="elsewhere/kea-dhcp4.conf", cat=cat)
        assert why == expected

    @pytest.mark.parametrize("answers", ["no", "garbage"])
    @pytest.mark.parametrize(
        "cat,name,expected",
        [
            ("read", "kea-dhcp4.conf", "ok"),
            ("read", "kea-dhcp6.conf", "missing"),
            ("denied", "kea-dhcp4.conf", "no-helper"),
        ],
    )
    def test_qj_where_no_helper_answers_the_ssh_user_looks(
        self, monkeypatch, folder, helper, answers, cat, name, expected
    ):
        """QJ: a host with no helper and a readable folder is as before, and no legacy root-python session is opened."""
        host, (_cfg, why) = self._read(monkeypatch, folder, helper, name=name, helper_answers=answers, cat=cat)
        assert why == expected
        assert not [c for c in host.commands if "python3" in c], host.commands

    @pytest.mark.parametrize("answers", ["no", "garbage"])
    def test_qj_a_file_the_ssh_user_opened_that_is_not_plain_json_is_unreadable(
        self, monkeypatch, folder, helper, answers
    ):
        """QJ, D-X3: the SSH user read it, so the reason does not say it could not."""
        (folder / "kea-dhcp6.conf").write_text("// Kea takes comments\n{}\n", encoding="utf-8")
        _host, got = self._read(monkeypatch, folder, helper, name="kea-dhcp6.conf", helper_answers=answers, cat="read")
        assert got == (None, "unreadable")

    def test_qj_a_host_that_cannot_be_reached_is_not_a_missing_file(self, monkeypatch, folder):
        """QJ."""
        import jen.services.kea6 as kea6
        from jen.services import kea_host

        def refuse(server):
            raise OSError("connection refused")

        monkeypatch.setattr(kea6, "_connect_ssh", refuse)
        assert kea_host.read_conf_file(_server(folder), str(folder / "kea-dhcp4.conf")) == (None, "no-helper")

    def test_qj_a_bug_is_not_reported_as_an_ssh_failure(self, monkeypatch, folder):
        """QJ."""
        from jen.services import kea_host

        def broken(*a, **k):
            raise ValueError("a bug")

        monkeypatch.setattr(kea_host, "helper_call", broken)
        with pytest.raises(ValueError, match="a bug"):
            kea_host.read_conf_file(_server(folder), str(folder / "kea-dhcp4.conf"))


def _page(client, service):
    response = client.get(f"/settings/infrastructure/author-kea/{service}")
    assert response.status_code == 200
    return response.get_data(as_text=True)


def _value(page, field):
    return html.unescape(re.search(rf'name="{field}"[^>]*value="([^"]*)"', page).group(1))


def _warnings(page):
    return [
        html.unescape(m)
        for m in re.findall(r'alert-warning alert-flash"[^>]*>.*?<span class="alert-text">(.*?)</span>', page, re.S)
    ]


UNREAD_AUTODETECTED = (
    "The other daemon's file could not be read (see the warning above), so interfaces below were autodetected from "
    "this server's live network configuration. Review before continuing."
)
UNREAD_NOTHING = (
    "The other daemon's file could not be read (see the warning above) and no interfaces could be autodetected: "
    "fill in the interface names manually below."
)
MISSING_AUTODETECTED = (
    "No sibling Kea config found to pull settings from — interfaces below were autodetected from this server's "
    "live network config. Review before continuing."
)
MISSING_NOTHING = (
    "No sibling Kea config found and no interfaces could be autodetected — fill in the interface names manually below."
)


class TestThePageSaysWhichOfTheTwo:
    """QJ: "No sibling Kea config found" is said of a file that is not there, never of one that could not be read."""

    def _go(self, monkeypatch, client, folder, helper, interfaces=True, **kw):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [_server(folder)])
        monkeypatch.setattr(extensions, "SUBNET6_MAP", {})
        host = _wire(monkeypatch, Host(folder, helper, **kw))
        if not interfaces:
            host.interfaces = ""
        page = _page(client, "dhcp6")
        said = [s for s in (UNREAD_AUTODETECTED, UNREAD_NOTHING, MISSING_AUTODETECTED, MISSING_NOTHING) if s in page]
        return page, said

    @pytest.mark.parametrize("interfaces,expected", [(True, UNREAD_AUTODETECTED), (False, UNREAD_NOTHING)])
    def test_qj_an_unread_sibling(self, logged_in_client, monkeypatch, folder, helper, interfaces, expected):
        """QJ."""
        _page_text, said = self._go(
            monkeypatch, logged_in_client, folder, helper, interfaces, helper_answers="no", cat="denied"
        )
        assert said == [expected]

    @pytest.mark.parametrize("interfaces,expected", [(True, MISSING_AUTODETECTED), (False, MISSING_NOTHING)])
    def test_qj_a_missing_sibling_says_what_it_said(
        self, logged_in_client, monkeypatch, folder, helper, interfaces, expected
    ):
        """QJ, the control: the file truly is not there."""
        os.remove(folder / "kea-dhcp4.conf")
        _page_text, said = self._go(monkeypatch, logged_in_client, folder, helper, interfaces)
        assert said == [expected]

    def test_qj_a_found_sibling_says_neither(self, logged_in_client, monkeypatch, folder, helper):
        """QJ, the control."""
        page, said = self._go(monkeypatch, logged_in_client, folder, helper)
        assert said == [] and "Found an existing" in page

    def test_qj_an_unread_control_agent_file_is_not_an_unread_sibling(
        self, logged_in_client, monkeypatch, folder, helper
    ):
        """QJ: only the other daemon's file changes the sentence."""
        os.remove(folder / "kea-dhcp4.conf")
        (folder / "kea-ctrl-agent.conf").write_text("// comments\n{}\n", encoding="utf-8")
        page, said = self._go(monkeypatch, logged_in_client, folder, helper)
        assert said == [MISSING_AUTODETECTED] and "kea-ctrl-agent.conf on q290x-kea (" in html.unescape(page)


class TestTheAuthoringPage:
    """QJ: the real route, the pass's own cell."""

    def _go(self, monkeypatch, client, folder, helper, service="dhcp6", **kw):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [_server(folder)])
        monkeypatch.setattr(extensions, "SUBNET6_MAP", {})
        _wire(monkeypatch, Host(folder, helper, **kw))
        return _page(client, service)

    def test_qj_an_isc_host_prefills_interfaces_database_hooks_and_the_socket(
        self, logged_in_client, monkeypatch, folder, helper
    ):
        """QJ: the SSH user cannot open /etc/kea, the helper can."""
        page = self._go(monkeypatch, logged_in_client, folder, helper)
        assert _value(page, "interfaces") == "vk0"
        assert _value(page, "control_socket") == "/var/run/kea/q290x-ca-kea6"
        assert (_value(page, "db_host"), _value(page, "db_name")) == ("db.example", "keadb")
        assert "Hooks already loaded there: mysql, lease_cmds" in page
        assert "not-a-real-one" not in page
        assert not [w for w in _warnings(page) if "Jen could not read" in w]

    def test_qj_an_isc_host_without_a_helper_names_both_files_it_could_not_read(
        self, logged_in_client, monkeypatch, folder, helper
    ):
        """QJ, D-X3."""
        page = self._go(monkeypatch, logged_in_client, folder, helper, helper_answers="no", cat="denied")
        lines = [w for w in _warnings(page) if "Jen could not read" in w]
        why = "the Kea host helper did not answer and Jen's SSH user could not read it"
        assert lines == [
            f"Jen could not read {folder}/{name} on q290x-kea ({why}), so nothing was taken from it."
            for name in ("kea-dhcp4.conf", "kea-ctrl-agent.conf")
        ]
        assert _value(page, "control_socket") == "/run/kea/kea6-ctrl-socket"
        assert UNREAD_AUTODETECTED in page and "No sibling Kea config found" not in page
        assert not [w for w in _warnings(page) if "legacy" in w], (
            "a read that only fills in a form warns about no legacy path"
        )

    def test_qj_a_readable_folder_without_a_helper_prefills_as_before(
        self, logged_in_client, monkeypatch, folder, helper
    ):
        """QJ, rule R2: the distribution's layout."""
        page = self._go(monkeypatch, logged_in_client, folder, helper, helper_answers="no", cat="read")
        assert _value(page, "interfaces") == "vk0" and _value(page, "control_socket") == "/var/run/kea/q290x-ca-kea6"
        assert not [w for w in _warnings(page) if "Jen could not read" in w]

    @pytest.mark.parametrize("answers", ["yes", "no"])
    def test_qj_a_file_that_is_simply_missing_is_not_named(
        self, logged_in_client, monkeypatch, folder, helper, answers
    ):
        """QJ, D-X3."""
        os.remove(folder / "kea-dhcp4.conf")
        os.remove(folder / "kea-ctrl-agent.conf")
        page = self._go(monkeypatch, logged_in_client, folder, helper, helper_answers=answers, cat="read")
        assert not [w for w in _warnings(page) if "Jen could not read" in w]
        assert _value(page, "control_socket") == "/run/kea/kea6-ctrl-socket"

    def test_qj_a_sibling_with_comments_is_one_line(self, logged_in_client, monkeypatch, folder, helper):
        """QJ, D-X3: one line per file."""
        (folder / "kea-dhcp6.conf").write_text("/* Kea takes comments */\n{}\n", encoding="utf-8")
        page = self._go(monkeypatch, logged_in_client, folder, helper, service="dhcp4")
        assert [w for w in _warnings(page) if "Jen could not read" in w] == [
            f"Jen could not read {folder}/kea-dhcp6.conf on q290x-kea (it could not be opened or is not plain JSON), so nothing was taken from it."
        ]


def test_qj_the_command_that_reads_a_message_asks_for_it_untranslated():
    """QJ: a missing file is told from an unreadable one by its message, so `cat` runs in the C locale where the message is read."""
    from jen.services.kea_authoring import read_remote_json
    from tests._kea6_helpers import FakeSSHClient

    ssh = FakeSSHClient([("cat: /etc/kea/x.conf: No such file or directory\n", ""), ("{}", "")])
    errors: list = []
    assert read_remote_json(ssh, "/etc/kea/x.conf", errors=errors) is None and errors == []
    read_remote_json(ssh, "/etc/kea/x.conf")
    assert ssh.calls == ["LC_ALL=C cat /etc/kea/x.conf 2>&1", "cat /etc/kea/x.conf 2>/dev/null"]


class TestTheLegacyWarnings:
    """QK: a sentence that says only what Jen knows."""

    def test_qk_the_warning_of_a_helperless_call(self, app, monkeypatch):
        """QK, D-X5."""
        from flask import get_flashed_messages

        from jen.services import kea_host

        monkeypatch.setattr(kea_host, "record_helper_status", lambda *a, **k: None)
        with app.test_request_context():
            kea_host._flag_legacy({"id": 1, "name": "kea1"})
            assert get_flashed_messages() == [
                "kea1: the Kea host helper did not answer, so Jen falls back to the legacy root `python3` path, which works only where that sudoers grant exists. "
                "Install the helper from Settings → Kea → SSH."
            ]

    def test_qk_the_warning_of_the_check_button(self, logged_in_client, monkeypatch):
        """QK, D-X5."""
        from jen.services import kea_host

        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "kea1", "ssh_host": "10.0.0.1"}])
        monkeypatch.setattr(kea_host, "check_helper", lambda server: {"ok": False, "version": None, "code": "missing"})
        logged_in_client.post("/settings/infrastructure/check-kea-helper/1")
        with logged_in_client.session_transaction() as session:
            flashes = [m for _c, m in session.get("_flashes", [])]
        assert flashes == [
            "kea1: the helper did not answer. It is not installed, or the sudoers line is missing. "
            "Jen falls back to the legacy root python3 path for this host, which works only where that sudoers grant exists."
        ]

    @pytest.mark.parametrize("names,pronoun", [(["kea1"], "it"), (["kea1", "kea2"], "them")])
    def test_qk_the_banner(self, logged_in_client, monkeypatch, names, pronoun):
        """QK: the banner at the top of every page, for one host and for two."""
        from jen.services import kea_host

        servers = [{"id": i, "name": n, "ssh_host": f"10.0.0.{i}"} for i, n in enumerate(names, 1)]
        monkeypatch.setattr(extensions, "KEA_SERVERS", servers)
        monkeypatch.setattr(kea_host, "helper_status", dict)
        page = " ".join(logged_in_client.get("/about").get_data(as_text=True).split())
        assert (
            f"Jen falls back to the legacy root <code>python3</code> path for {pronoun}, which works only where that sudoers grant exists."
            in page
        )
        assert f"on {', '.join(names)} —" in page
        assert "Jen is using the legacy" not in page


class TestTheHelperInstallNamesTheWayOut:
    """QR: a refusal of "Install helper" carries the by-hand command."""

    def _install(self, monkeypatch, helper_version, reason):
        from jen.services import kea_host

        status = {"ok": False, "rc": 1, "reason": reason, "user_at_host": "kea@10.0.0.5", "summary": ""}
        answer = {"ok": helper_version is not None, "version": helper_version}
        monkeypatch.setattr(kea_host, "_helper_source", lambda: "x")
        monkeypatch.setattr(kea_host, "check_helper", lambda server: answer)
        monkeypatch.setattr(kea_host, "legacy_grant_status", lambda server: status)
        result = kea_host.install_helper({"id": 1, "name": "kea-a", "ssh_host": "10.0.0.5", "ssh_user": "kea"})
        assert result["code"] == "no-path"
        return result["detail"], kea_host._helper_download_command()

    def test_qr_no_helper_and_no_grant(self, monkeypatch):
        """QR."""
        detail, command = self._install(monkeypatch, None, "a password is required")
        assert detail.startswith("no legacy python3 grant to install through (probed as kea@10.0.0.5: ")
        # the file alone does not answer: on a real host with neither, "Check" said the helper did not answer until the sudoers line was there too
        assert detail.endswith(
            "needs no grant; without it, give the SSH user the helper's sudoers line (admin guide, Kea host helper) and copy the helper by hand: "
            + command
        )

    @pytest.mark.parametrize("reason", ["a password is required", "sorry, you must have a tty to run sudo"])
    def test_qr_the_sibling_branches_are_as_they_were(self, monkeypatch, reason):
        """QR, the control: a host that already has a helper."""
        detail, command = self._install(monkeypatch, 1, reason)
        assert detail.startswith("helper v1 is installed but v")
        assert detail.endswith(f"copy the helper by hand: {command}") and "without it" not in detail

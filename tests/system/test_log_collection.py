"""
tests/system/test_log_collection.py
────────────────────────────────────
(Q277) The part of the system suite's artifact that is code: what `stack.collect_kea_logs` copies out of a Kea node and what `stack.redact_kea_log` takes out of it.
Pure: no Docker. `docker exec <node> ...` is replaced by a function that runs the same `sh`/`tail` on a local directory standing in for /var/log/kea, so the
file listing, the 5 MB tail, the dropped partial line and the redaction are the real code and only the container boundary is stood in for. Not marked `system`:
it runs in the plain `pytest` run too.
"""

import os
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from tests.system import stack

CONFIG_LINE = (
    "2026-12-17 10:00:00.001 DEBUG [kea-dhcp6.dhcpsrv] DHCP6_CONFIG_RECEIVED received configuration: "
    '{ "Dhcp6": { "lease-database": { "type": "mysql", "user": "kea", "password": "kea_pw", "name": "kea6a" }, '
    '"hosts-database": { "password": "with \\"quote\\" inside", "type": "mysql" } } }\n'
)
PAIR_LINE = "2026-12-17 10:00:01.002 INFO [kea-dhcp6.dhcpsrv] DHCPSRV_MYSQL_DB opening MySQL lease database: host=mariadb name=kea6a password=kea_pw user=kea\n"


class TestRedaction:
    def test_a_password_in_a_logged_configuration_is_replaced(self):
        out = stack.redact_kea_log(CONFIG_LINE)
        assert "kea_pw" not in out and "inside" not in out
        assert '"password": "[redacted]"' in out
        assert '"user": "kea"' in out and '"name": "kea6a"' in out

    def test_a_password_pair_in_an_access_line_is_replaced(self):
        out = stack.redact_kea_log(PAIR_LINE)
        assert "kea_pw" not in out
        assert "password=[redacted]" in out and "user=kea" in out

    def test_a_line_without_a_password_is_unchanged(self):
        line = "2026-12-17 10:00:02.003 INFO [kea-dhcp6.dhcp6] DHCP6_STARTED Kea DHCPv6 server version 3.0.5 started\n"
        assert stack.redact_kea_log(line) == line


@pytest.fixture
def node(tmp_path, monkeypatch):
    """A directory standing in for /var/log/kea, and `docker exec <node> <cmd...>` run against it."""
    logdir = tmp_path / "node" / "var" / "log" / "kea"
    logdir.mkdir(parents=True)
    real_run = subprocess.run

    def fake_run(cmd, **kw):
        assert cmd[:3] == ["docker", "exec", "sys-kea-x"], cmd
        rest = [str(c).replace(stack.KEA_LOG_DIR, str(logdir).replace("\\", "/")) for c in cmd[3:]]
        if rest[0] == "sh":
            rest = [shutil.which("sh") or "sh", *rest[1:]]
        p = real_run(rest, **kw)
        # what the node would print names /var/log/kea, not the temp directory standing in for it
        p.stdout = p.stdout.replace(str(logdir).replace("\\", "/").encode(), stack.KEA_LOG_DIR.encode())
        return p

    monkeypatch.setattr(stack.subprocess, "run", fake_run)
    return logdir


@pytest.mark.skipif(shutil.which("sh") is None or shutil.which("tail") is None, reason="needs sh and tail on PATH")
class TestCollection:
    def test_every_file_of_the_directory_is_copied_and_redacted(self, node, tmp_path):
        (node / "kea-dhcp6.log").write_bytes((CONFIG_LINE + PAIR_LINE).encode("utf-8"))
        (node / "kea-dhcp6.stdout").write_bytes(b"started\n")
        dest = tmp_path / "out"
        written = stack.collect_kea_logs("sys-kea-x", dest)
        assert sorted(written) == ["kea-dhcp6.log", "kea-dhcp6.stdout"]
        text = (dest / "kea-dhcp6.log").read_bytes().decode("utf-8")
        assert "kea_pw" not in text and "[redacted]" in text
        assert (dest / "kea-dhcp6.stdout").read_bytes().decode("utf-8") == "started\n"

    def test_a_file_over_the_cap_is_cut_to_its_tail_and_the_cut_line_is_dropped(self, node, tmp_path):
        lines = [f"line {i:04d} " + "x" * 40 + "\n" for i in range(200)]
        (node / "kea-dhcp4.log").write_bytes(("".join(lines)).encode("utf-8"))
        dest = tmp_path / "out"
        stack.collect_kea_logs("sys-kea-x", dest, cap=1000)
        text = (dest / "kea-dhcp4.log").read_bytes().decode("utf-8")
        assert len(text.encode()) <= 1000
        assert text.endswith(lines[-1])
        assert text.startswith("line ")  # the partial first line is gone: it could hold half a password

    def test_a_cut_that_would_leave_half_a_password_leaves_none_of_it(self, node, tmp_path):
        filler = "y" * 30 + "\n"
        (node / "kea-dhcp6.log").write_bytes((filler * 5 + CONFIG_LINE + filler).encode("utf-8"))
        for cap in range(len(filler) + 1, len(CONFIG_LINE) + 3 * len(filler), 7):
            dest = tmp_path / f"out{cap}"
            stack.collect_kea_logs("sys-kea-x", dest, cap=cap)
            text = (dest / "kea-dhcp6.log").read_bytes().decode("utf-8")
            assert "kea_pw" not in text and 'pw"' not in text, (cap, text)

    def test_a_node_that_is_gone_is_a_note_not_an_error(self, tmp_path, monkeypatch):
        def gone(cmd, **kw):
            return subprocess.CompletedProcess(cmd, 1, b"", b"Error: No such container: sys-kea-x")

        monkeypatch.setattr(stack.subprocess, "run", gone)
        dest = tmp_path / "out"
        assert stack.collect_kea_logs("sys-kea-x", dest) == []
        assert "No such container" in (dest / "_collect.txt").read_bytes().decode("utf-8")

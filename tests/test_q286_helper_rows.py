# ruff: noqa: F811 - the fixtures `family`, `helper` and `host` are imported by name
"""
tests/test_q286_helper_rows.py
──────────────────────────────
Q286, row KH (INV-027, INV-028): three mutations of `jen-kea-helper`'s restore that 598 tests passed over.

  K4   a masked or removed unit whose process table could NOT BE LISTED (`_daemon_pids` answers None, "could not look") was closed as
       "not running" (`_daemon_pids(service) == []` -> `not _daemon_pids(service)`)
  K9   `_SYSTEMCTL_TIMEOUT_S = None`: no bound at all on a `systemctl` call
  K11  a FAILED unit with a daemon run by hand beside it: `unit_down` counted `inactive` alone

The hosts, the stand-in `systemctl` and the helper module are those of `tests/test_kea_helper_investigation.py`, for both daemons.

Pure: runs under `--noconftest`.
"""

import subprocess

import pytest

from tests.test_kea_helper_investigation import (  # noqa: F401  (pytest fixtures, used by name)
    FAM,
    _config,
    family,
    helper,
    host,
)


def test_kh_k4_a_masked_unit_whose_processes_could_not_be_listed_is_not_called_not_running(host, monkeypatch):
    """KH (INV-028): no unit and `_daemon_pids` answers None ("could not look", never "no process"): nothing is claimed, the session stays open."""
    host.write_config(_config())
    host.arm(-1)
    host.unit_states, host.main_pid = ["inactive"], 0
    monkeypatch.setattr(host.helper, "_resolve_unit", lambda service: None)
    monkeypatch.setattr(host.helper, "_daemon_pids", lambda service: None)
    out = host.tick()
    assert out["restored"] == [], out
    assert "no Kea unit was found on this host" in out["failed"][0]["error"]
    assert host.state()["restored_at"] is None, "the session was not closed on a process table nobody could read"


def test_kh_k9_every_systemctl_call_the_helper_makes_is_bounded(helper, monkeypatch):
    """KH (INV-027): the real `_run_bin` hands `subprocess.run` a timeout for `systemctl`, and a call that runs past it comes back as a failed one."""
    seen = []

    def fake_run(argv, **kw):
        seen.append(kw.get("timeout"))
        raise subprocess.TimeoutExpired(argv, kw.get("timeout"))

    monkeypatch.setattr(helper, "_find_bin", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(helper.subprocess, "run", fake_run)
    out = helper._run_bin("systemctl", ["is-active", "x"], capture_output=True, text=True)
    assert seen and isinstance(seen[0], (int, float)) and 0 < seen[0] <= 30, (
        f"a systemctl call with no time bound: {seen}"
    )
    assert out.returncode != 0 and "did not answer" in out.stderr


@pytest.mark.parametrize("unit_state", ["failed", "inactive"])
def test_kh_k11_a_stopped_unit_beside_a_daemon_run_by_hand_is_not_called_restored(host, monkeypatch, unit_state):
    """KH (INV-028): the unit is FAILED (or inactive), a process of the daemon that is not the unit's runs, and nothing shows it re-read the file.
    `try-restart` does nothing to such a unit, so the helper says the daemon was not told and keeps the session; it never claims a restore.
    `failed` is the mutation's case, `inactive` its control."""
    host.write_config(_config())
    host.arm(-1)
    host.unit_states, host.main_pid, host.stray_pids = [unit_state], 0, [777]
    host.socket_mode, host.reload_mode = "silent", "silent"
    out = host.tick()
    assert out["restored"] == [], out
    error = out["failed"][0]["error"]
    assert "is not running and was not started" in error and FAM.unit in error, error
    assert host.state()["restored_at"] is None

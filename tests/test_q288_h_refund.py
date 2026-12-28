# ruff: noqa: F811 - the fixtures `family`, `helper` and `host` are imported by name
"""
tests/test_q288_h_refund.py
───────────────────────────
Q288, lane H, the test gap of row MH: `jen-kea-helper` gives the one restart back when it cannot record it on disk; nothing failed when the refund was removed.

The hosts, the stand-in `systemctl` and the helper module are those of `tests/test_kea_helper_investigation.py`, for both daemons.

Pure: runs under `--noconftest`.
"""

from tests.test_kea_helper_investigation import (  # noqa: F401  (pytest fixtures, used by name)
    FAM,
    _config,
    family,
    helper,
    host,
)


class TestMH_TheRefundWhenTheBudgetCannotBeWritten:
    """MH (the pass on 7.4.0-beta.5): jen-kea-helper gives the restart back when it cannot record it; nothing failed when the refund was removed."""

    def test_mh__the_budget_comes_back_and_the_next_attempt_restarts_once(self, host, monkeypatch):
        host.write_config(_config())
        host.arm()
        host.reload_mode = host.socket_mode = "silent"  # the signal is not taken: the one restart decides
        real = host.helper._save_state
        refused = []

        def refuses_once(service, state):
            if state.get("restarts") and not refused:
                refused.append(state["restarts"])
                raise OSError(28, "No space left on device")
            return real(service, state)

        monkeypatch.setattr(host.helper, "_save_state", refuses_once)
        payload = {"service": FAM.service, "path": str(host.conf)}
        reply = host.op("investigation-disarm", dict(payload))
        assert reply["ok"] is False and "restart refused" in reply["detail"] and host.restarts() == [], reply
        assert host.state()["restarts"] == 0, "the restart that was not issued is not counted"
        host.op("investigation-disarm", dict(payload))
        assert len(host.restarts()) == 1, host.restarts()

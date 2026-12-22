"""
tests/kea_compat/test_q282_helper6.py
──────────────────────────────────────
(Q282, V5) The helper's build 23 `config-loaded` for a kea-dhcp6 FILE against the REAL daemon: the twin, for kea-dhcp6, of what
`test_log_levels.py::test_the_daemons_own_control_socket_answers_config_get` is for kea-dhcp4. The helper file itself is loaded (`jen-kea-helper`, the function `op_config_loaded` and the two it
calls, `_control_socket` and `_ask_daemon`), run against the job's own kea-dhcp6 of the write step (`kea6w`, `own_daemons.py`), whose configuration FILE is the one the runner reads.

The compat runner is not root and the daemon's socket is in a bind-mounted directory, so exactly two things are stood in, both ABOUT WHERE, never about what is asked or answered: the path wall
`_allowed_conf_path` (the file is in the job's directory, not `/etc/kea`) and the socket's path (the file names `/var/run/kea/kea6w-ctrl.sock` as the daemon sees it; the runner reaches the same
socket at KEA_COMPAT_SOCK6W). The section chosen by the service (`Dhcp6`), the socket spec built from the file, the question and the reading of the answer are the helper's own.

The control: the same file asked as kea-dhcp4 (what build 22 did for every service) finds no `Dhcp4` section, so no socket and `daemon: None`. Every test skips unless the daemon is configured
(KEA_COMPAT_URL6W, KEA_COMPAT_CONF6W and KEA_COMPAT_SOCK6W). A configuration is never printed whole.
"""

import json
import os

import pytest

from tests.kea_compat import own_daemons as own
from tests.kea_compat import test_log_levels as levels

pytestmark = pytest.mark.kea_write

SOCK = os.environ.get("KEA_COMPAT_SOCK6W", "")


@pytest.fixture
def daemon():
    if not (own.configured("dhcp6") and SOCK):
        pytest.skip(
            "KEA_COMPAT_URL6W / KEA_COMPAT_CONF6W / KEA_COMPAT_SOCK6W not set (the step 'Start kea-dhcp6 for the write step')"
        )
    d = own.Own("dhcp6")
    assert d.put_back()
    yield d
    d.put_back()


@pytest.fixture
def helper(monkeypatch, daemon):
    """The helper module, with the path wall and the socket's path stood in (see the module's note)."""
    module = levels._load_helper()
    real_socket = module._control_socket

    def socket_as_the_runner_reaches_it(config, strict=False, service="dhcp4"):
        spec, note = real_socket(config, strict=strict, service=service)
        if spec is not None and spec[0] == "unix":
            assert spec[1].endswith("kea6w-ctrl.sock"), spec  # the name the FILE gives, as the daemon sees it
            return ("unix", SOCK), note
        return spec, note

    monkeypatch.setattr(module, "_allowed_conf_path", lambda p: True)
    monkeypatch.setattr(module, "_control_socket", socket_as_the_runner_reaches_it)
    module.real_control_socket = real_socket
    return module


class TestTheHelperAsksKeaDhcp6OwnDaemon:
    def test_the_socket_is_found_in_the_dhcp6_section_and_not_in_the_dhcp4_one(self, helper, daemon):
        config = json.loads(daemon.file_text())
        spec, note = helper.real_control_socket(config, strict=True, service="dhcp6")
        assert spec is not None and spec[0] == "unix" and spec[1].endswith("kea6w-ctrl.sock"), (spec, note)
        again, why = helper.real_control_socket(config, strict=True, service="dhcp4")
        assert again is None and why == helper._NOTE_NO_SOCKET

    def test_config_loaded_for_dhcp6_carries_the_daemons_own_clock(self, helper, daemon):
        answer, _path = helper.op_config_loaded({"service": "dhcp6", "path": daemon.conf})
        assert answer["ok"] is True, {k: answer.get(k) for k in ("ok", "error")}
        own_answer = helper._ask_daemon(("unix", SOCK), "status-get")
        assert own_answer is not None and own_answer["result"] == 0
        assert answer["daemon"] is not None, answer["socket_note"]
        assert answer["socket_note"] == ""
        assert answer["daemon"]["pid"] == own_answer["arguments"]["pid"]
        for key in ("uptime", "reload"):
            assert isinstance(answer["daemon"][key], int) and not isinstance(answer["daemon"][key], bool), answer[
                "daemon"
            ]
        assert isinstance(answer["mtime"], int) and isinstance(answer["now"], int) and answer["size"] > 0
        assert answer["sha256"] == own.digest_of(daemon.file_text())

    def test_asked_as_kea_dhcp4_the_same_file_has_no_daemon_the_control(self, helper, daemon, monkeypatch):
        """What build 22 did for every service: the `Dhcp4` section of a kea-dhcp6 file is missing, so there is no socket and no proof."""
        monkeypatch.setattr(
            helper,
            "_control_socket",
            lambda config, strict=False, service="dhcp4": helper.real_control_socket(
                config, strict=strict, service="dhcp4"
            ),
        )
        answer, _path = helper.op_config_loaded({"service": "dhcp6", "path": daemon.conf})
        assert answer["ok"] is True
        assert answer["daemon"] is None and answer["socket_note"] == helper._NOTE_NO_SOCKET

    def test_a_config_set_resets_the_reload_clock_and_leaves_the_file_and_the_process_alone(self, helper, daemon):
        import time

        time.sleep(2.2)
        before, _ = helper.op_config_loaded({"service": "dhcp6", "path": daemon.conf})
        assert before["daemon"] is not None and before["daemon"]["reload"] >= 2, before["daemon"]
        reply = daemon.ask("config-set", json.loads(json.dumps(daemon.body0)))
        assert reply.get("result") == 0, own.brief(reply)
        after, _ = helper.op_config_loaded({"service": "dhcp6", "path": daemon.conf})
        assert after["daemon"]["pid"] == before["daemon"]["pid"]
        assert after["daemon"]["reload"] < before["daemon"]["reload"], (before["daemon"], after["daemon"])
        assert after["daemon"]["uptime"] >= before["daemon"]["uptime"]
        assert after["mtime"] == before["mtime"] and after["sha256"] == before["sha256"]

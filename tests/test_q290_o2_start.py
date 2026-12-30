# ruff: noqa: F811 - the fixtures are imported from the API tests and asked for by name
"""Q290, lane O (D-O7; row PN): the switch to Live API records what the daemon holds BEFORE it lets Kea write its file.

The switch's `config-write` makes the file newer than the daemon's start, and from then on the file says nothing about an option the daemon shows with no value: the FIRST change on Live API was
refused until Kea was restarted. Before the write the file is still the one the daemon started from, and the witness can record that (`kea_api_config.note_the_start`). Each test names its control.
"""

import ast
import copy
import pathlib

import pytest

from jen.services import kea_api_config as api
from jen.services import kea_transport_switch as switch
from tests import _kea_api_world as world
from tests.test_kea_api_config import (  # noqa: F401  (fixtures)
    SID,
    fake,
    file_proof_follows_the_read,
    probes,
    refusal,
    server,
    store,
)

ROOT = pathlib.Path(__file__).resolve().parent.parent
BYTES = "01040A000001"
ECHO = {
    "always-send": False,
    "code": 43,
    "csv-format": False,
    "data": "",
    "name": "vendor-encapsulated-options",
    "never-send": False,
    "space": "dhcp4",
}
CONSENTS = {"consent_rendering", "consent_unauthenticated", "discard_file_edit"}
NOT_STARTED = "has not started from its file since that file was last written"


def host_answers(monkeypatch):
    """What the switch asks of the Kea host beside the file, and the setting's writer, which a test must not run."""
    from jen import config as jen_config

    monkeypatch.setattr(
        "jen.services.kea_host.config_write_check",
        lambda s, svc: {
            "ok": True,
            "may_write": True,
            "includes": [],
            "mode": "0640",
            "account": {"name": "_kea", "uid": 100, "gid": 101},
        },
    )
    monkeypatch.setattr(jen_config.app_config, "write_value", lambda *a, **k: None)
    monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal_for", lambda *a, **k: "")


@pytest.fixture
def on_file(fake, server, store, monkeypatch):
    """A server on File over SSH whose daemon shows raw option 43 at subnet 1 with no value. The file says the same (and leaves the lifetime to Kea's default), and Kea's `config-write` moves
    its time, as a real one does. `on_file.start_from_the_file()` makes the daemon one that started from it."""
    assert fake.running["subnet4"][0]["id"] == 1, "the sentences below name subnet 1"
    fake.running["subnet4"][0]["option-data"] = [copy.deepcopy(ECHO)]
    fake.set_running(fake.running)
    fake.file = copy.deepcopy(fake.running)
    fake.host = world.host_reads_the_fakes_file(monkeypatch, fake, store, server_id=SID)
    clock = fake.host["clock"]
    answer = fake._answer

    def writes_move_the_time(command, arguments):
        reply = answer(command, arguments)
        if command == "config-write" and reply.get("result") == 0:
            clock.touch()
        return reply

    fake._answer = writes_move_the_time
    fake.start_from_the_file = lambda: setattr(clock, "started", clock.loaded_at)
    server["ssh_host"] = "10.0.0.5"
    server["config_transport"] = "file"
    host_answers(monkeypatch)
    return fake


def switch_to_api(server):
    result = switch.switch(server, "api", consents=CONSENTS, actor="root")
    if result["ok"]:
        server["config_transport"] = "api"  # (the setting's writer is stood in)
    return result


def first_change(fake, server):
    fake.commands.clear()
    cfg, digest = api.read(server, "dhcp4", capture=False)
    candidate = copy.deepcopy(cfg)
    candidate["Dhcp4"]["valid-lifetime"] = 7200
    return api.apply(server, "dhcp4", candidate, digest, "a change", before_cfg=cfg)


class TestTheSwitchRecordsWhatTheDaemonStartedFrom:
    def test_the_first_change_on_live_api_goes(self, on_file, server):
        """PN, D-O7."""
        on_file.start_from_the_file()
        assert switch_to_api(server)["ok"]
        vouch = api.stored_vouch(SID, "dhcp4")
        res = first_change(on_file, server)
        assert res["ok"], res
        assert on_file.commands.count("config-set") == 1
        assert vouch and vouch["way"] == "start", "recorded at the switch, before its write"

    def test_control_without_the_note_the_same_change_is_refused(self, on_file, server, monkeypatch):
        """D-O7, the control: `note_the_start` patched to do nothing, which is the switch as it was."""
        monkeypatch.setattr(api, "note_the_start", lambda *a, **k: None, raising=False)
        on_file.start_from_the_file()
        assert switch_to_api(server)["ok"]
        res = first_change(on_file, server)
        assert not res["ok"] and NOT_STARTED in res["detail"], res
        assert "config-set" not in on_file.commands

    def test_a_daemon_that_did_not_start_from_the_file_gets_no_record(self, on_file, server):
        """D-O7: the file was written after the start: the switch goes as before, nothing is recorded, and the first change is refused."""
        assert switch_to_api(server)["ok"]
        assert api.stored_vouch(SID, "dhcp4") is None
        res = first_change(on_file, server)
        assert not res["ok"] and NOT_STARTED in res["detail"], res

    def test_a_file_with_bytes_refuses_the_switch_and_records_nothing(self, on_file, server):
        """D-O7: the refusal of the switch's own `config-write` comes first."""
        on_file.file["subnet4"][0]["option-data"][0]["data"] = BYTES
        on_file.start_from_the_file()
        res = switch_to_api(server)
        assert not res["ok"] and "nothing was switched" in res["line"], res
        assert "config-write" not in on_file.commands and api.stored_vouch(SID, "dhcp4") is None


def test_every_write_of_the_switch_to_live_api_is_preceded_by_the_note():
    """D-O7: every `write_file(` in the to-Live-API direction of the switch (`_to_api`) has a `note_the_start(` before it in the same block, and the other direction has none."""
    tree = ast.parse((ROOT / "jen/services/kea_transport_switch.py").read_text(encoding="utf-8"))
    functions = {f.name: f for f in tree.body if isinstance(f, ast.FunctionDef)}

    def called(node):
        return {getattr(c.func, "attr", getattr(c.func, "id", "")) for c in ast.walk(node) if isinstance(c, ast.Call)}

    found = 0
    for node in ast.walk(functions["_to_api"]):
        for block in (getattr(node, "body", None), getattr(node, "orelse", None)):
            if not isinstance(block, list):
                continue
            noted = False
            for statement in block:
                if isinstance(statement, (ast.Assign, ast.Expr, ast.Return)):
                    names = called(statement)
                    if "write_file" in names:
                        assert noted, f"line {statement.lineno}: a write with no note before it"
                        found += 1
                    noted = noted or "note_the_start" in names
    assert found == sum(
        1
        for c in ast.walk(functions["_to_api"])
        if isinstance(c, ast.Call) and getattr(c.func, "attr", "") == "write_file"
    )
    assert found == 1
    assert "note_the_start" not in called(functions["_to_file"])

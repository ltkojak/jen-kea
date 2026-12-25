"""
tests/test_q283_k.py
────────────────────
Q283 lane K - the Jen side of investigation logging for kea-dhcp6: the pure config edit, the host client, the guard and the log path.

    TestTheConfigEditTakesAService       every investigation function of kea_config_edit for kea-dhcp6, and for kea-dhcp4 as it always was
    TestTheRestoreAgreesWithTheHelper    tests/vectors/investigation_restore.json run through `clear_investigation_logging(cfg, service=...)`
    TestTheHostClientTakesAService       investigation_arm / _disarm / _status send the service and its path; kea-dhcp6 needs build 24
    TestTheGuardAsksAboutKeaDhcp6        guard_kea_write asks the investigation question for a kea-dhcp6 write
    TestWhereKeaDhcp6WritesItsLog        logger_file_outputs, log_path_for, log_tail.path_for and [kea6] dhcp6_log_path
    TestNothingElseReadsTheDhcp6LogPath  the whole-tree guard of the definition

Pure: runs with `py -m pytest --noconftest tests/test_q283_k.py`.
"""

import ast
import copy
import json
import pathlib

import pytest

from jen import extensions
from jen.services import kea_config_edit as ed
from jen.services import kea_host, log_tail
from jen.services import kea_log_trace as klt

ROOT = pathlib.Path(__file__).resolve().parent.parent
UNTIL = "2099-01-01T00:00:00+00:00"
SECTION = {"dhcp4": "Dhcp4", "dhcp6": "Dhcp6"}
LOGGER = {"dhcp4": "kea-dhcp4", "dhcp6": "kea-dhcp6"}
FILE_OUT = {"output": "/var/log/kea/x.log", "maxsize": 1, "maxver": 1}


def _cfg(service, loggers=None):
    section = {"valid-lifetime": 3600}
    if loggers is not None:
        section["loggers"] = copy.deepcopy(loggers)
    return {SECTION[service]: section}


def _logger(service, severity="INFO", debuglevel=0, out=None, **extra):
    entry = {"name": LOGGER[service], "severity": severity, "debuglevel": debuglevel, **extra}
    if out is not None:
        entry["output-options"] = out
    return entry


class TestTheConfigEditTakesAService:
    def test_the_logger_of_each_service_is_named_for_its_daemon(self):
        assert ed.investigation_logger() == ed.INVESTIGATION_LOGGER == "kea-dhcp4"
        assert ed.investigation_logger("dhcp4") == "kea-dhcp4"
        assert ed.investigation_logger("dhcp6") == "kea-dhcp6"

    @pytest.mark.parametrize("service", ["dhcp4", "dhcp6"])
    def test_turning_on_an_existing_logger_records_what_to_put_back_and_turning_off_puts_it_back(self, service):
        before = _cfg(service, [_logger(service, out=[FILE_OUT]), {"name": "other", "severity": "INFO"}])
        on, code = ed.set_investigation_logging(before, UNTIL, service=service)
        assert code == "ok" and before == _cfg(service, before[SECTION[service]]["loggers"]), (
            "the argument is never mutated"
        )
        entry = on[SECTION[service]]["loggers"][0]
        assert (entry["severity"], entry["debuglevel"]) == ("DEBUG", 55)
        assert entry["output-options"] == [FILE_OUT], "its output is untouched"
        marker = ed.investigation_marker(on, service)
        assert marker == {"until": UNTIL, "restore": {"severity": "INFO", "debuglevel": 0}}
        assert ed.validate_investigation_marker(on, service) == ""
        off, code = ed.clear_investigation_logging(on, service=service)
        assert code == "ok" and off == before

    @pytest.mark.parametrize("service", ["dhcp4", "dhcp6"])
    def test_a_logger_that_did_not_exist_is_made_named_for_the_daemon_and_removed_again(self, service):
        before = _cfg(service, [{"name": LOGGER[service] + ".hosts", "severity": "INFO"}])
        on, code = ed.set_investigation_logging(before, UNTIL, service=service)
        assert code == "ok"
        names = [x["name"] for x in on[SECTION[service]]["loggers"]]
        assert names == [LOGGER[service] + ".hosts", LOGGER[service]]
        assert ed.investigation_marker(on, service)["restore"] == {"created": True}
        off, code = ed.clear_investigation_logging(on, service=service)
        assert code == "ok" and off == before

    def test_kea_dhcp6_does_not_keep_an_empty_loggers_list_it_refuses_to_start_on(self):
        # pass/q283/m6/FACTS.md F6: `"loggers": []` is a syntax error for kea-dhcp6 (`-t` exits 1, the daemon does not start)
        on, _ = ed.set_investigation_logging(_cfg("dhcp6"), UNTIL, service="dhcp6")
        assert on["Dhcp6"]["loggers"][0]["name"] == "kea-dhcp6"
        off, code = ed.clear_investigation_logging(on, service="dhcp6")
        assert code == "ok" and off == _cfg("dhcp6") and "loggers" not in off["Dhcp6"]

    def test_kea_dhcp4_does_not_keep_one_either(self):
        # lane H measured it after this file was written: `kea-dhcp4 -t` refuses `"loggers": []` as kea-dhcp6 does (3.0.5, 3.2.1, 3.3.4)
        on, _ = ed.set_investigation_logging(_cfg("dhcp4"), UNTIL)
        off, code = ed.clear_investigation_logging(on)
        assert code == "ok" and off == _cfg("dhcp4") and "loggers" not in off["Dhcp4"]

    @pytest.mark.parametrize("service, other", [("dhcp4", "dhcp6"), ("dhcp6", "dhcp4")])
    def test_one_daemons_edit_never_reads_or_touches_the_others_section_or_logger(self, service, other):
        # a Dhcp6 document handed to the dhcp4 functions, and conversely
        foreign = _cfg(
            other,
            [
                _logger(
                    other,
                    "DEBUG",
                    55,
                    **{"user-context": {"jen-investigation": {"until": UNTIL, "restore": {"created": True}}}},
                )
            ],
        )
        assert ed.investigation_marker(foreign, service) is None
        assert ed.validate_investigation_marker(foreign, service) == ""
        assert ed.clear_investigation_logging(foreign, service=service) == (foreign, "nochange")
        assert ed.set_investigation_logging(foreign, UNTIL, service=service)[1] == "unsupported", (
            "no section of its own to log from"
        )
        # F4: a logger of the other daemon's name in this daemon's section does nothing in Kea, so it is not the logger
        wrong = _cfg(service, [_logger(other, "DEBUG", 55)])
        assert ed.investigation_marker(wrong, service) is None
        on, code = ed.set_investigation_logging(wrong, UNTIL, service=service)
        assert code == "ok" and [x["name"] for x in on[SECTION[service]]["loggers"]] == [LOGGER[other], LOGGER[service]]

    @pytest.mark.parametrize("service", ["dhcp4", "dhcp6"])
    def test_extending_keeps_the_first_restore_and_a_damaged_marker_is_refused(self, service):
        on, _ = ed.set_investigation_logging(_cfg(service, [_logger(service, "WARN", 7)]), UNTIL, service=service)
        again, code = ed.set_investigation_logging(on, "2099-02-02T00:00:00+00:00", service=service)
        assert code == "ok" and ed.investigation_marker(again, service)["restore"] == {
            "severity": "WARN",
            "debuglevel": 7,
        }
        damaged = copy.deepcopy(on)
        damaged[SECTION[service]]["loggers"][0]["user-context"]["jen-investigation"]["restore"] = {}
        assert ed.validate_investigation_marker(damaged, service)
        assert ed.set_investigation_logging(damaged, UNTIL, service=service)[1] == "marker-invalid"
        assert ed.clear_investigation_logging(damaged, service=service) == (damaged, "marker-invalid")

    def test_the_defaults_are_the_ipv4_spelling_byte_for_byte(self):
        cfg = _cfg("dhcp4", [_logger("dhcp4")])
        assert ed.set_investigation_logging(cfg, UNTIL) == ed.set_investigation_logging(cfg, UNTIL, "dhcp4")
        assert ed._dhcp4_loggers(cfg, create=False) == ed._loggers(cfg, "dhcp4", create=False)
        assert ed.restore_problem({"created": True}) == ed.restore_problem({"created": True}, "dhcp6") == ""

    def test_the_log_output_card_helpers_stay_ipv4_only(self):
        # there is no kea-dhcp6 output card (Q283 D20): a Dhcp6 document reads as no logger at all
        cfg = _cfg("dhcp6", [_logger("dhcp6", out=[FILE_OUT])])
        assert ed.logger_marker_present(cfg) is False
        assert ed.logger_has_other_entries(cfg) is False


class TestTheRestoreAgreesWithTheHelper:
    """The vector file holds the restore twice-over: Jen's function and the helper's. Lane H gave it a `service` key and kea-dhcp6 twins."""

    CASES = json.loads((ROOT / "tests" / "vectors" / "investigation_restore.json").read_text(encoding="utf-8"))["cases"]

    @pytest.mark.parametrize("case", [c for c in CASES if c["both"]], ids=lambda c: c["name"])
    def test_jens_restore_gives_what_the_vector_says(self, case):
        service = case.get("service", "dhcp4")
        before = copy.deepcopy(case["before"])
        out, code = ed.clear_investigation_logging(before, service=service)
        assert before == case["before"], "not mutated"
        assert (
            out == case["after"]
        )  # exact since lane I: build 24 and Jen both drop a list the restore emptied, for both daemons
        assert code == ("nochange" if case["after"] == case["before"] else "ok")

    def test_every_case_without_a_service_is_kea_dhcp4(self):
        assert all(c.get("service", "dhcp4") in ("dhcp4", "dhcp6") for c in self.CASES)


class TestTheHostClientTakesAService:
    @pytest.fixture
    def wire(self, monkeypatch):
        sent, replies = [], []

        def helper_call(server, op, payload=None, timeout=60):
            sent.append((op, payload))
            reply = replies.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return reply

        monkeypatch.setattr(kea_host, "helper_call", helper_call)
        monkeypatch.setattr(kea_host, "record_helper_status", lambda *a, **k: None)
        monkeypatch.setattr(kea_host, "_flag_legacy", lambda server: None)
        monkeypatch.setattr(kea_host, "_conf_path", lambda server, service: f"/etc/kea/kea-{service}.conf")
        return sent, replies

    SERVER = {"id": 4, "name": "kea-d", "ssh_host": "10.0.0.4"}

    def test_the_pins(self):
        assert kea_host.INVESTIGATION_MIN_HELPER_BUILD == 18
        assert kea_host.INVESTIGATION6_MIN_HELPER_BUILD == 24
        assert kea_host.JEN_HELPER_SHIPPED_BUILD >= 24
        assert kea_host.investigation_min_build() == 18 and kea_host.investigation_min_build("dhcp6") == 24

    def test_arm_of_kea_dhcp6_sends_its_service_and_its_file(self, wire):
        sent, replies = wire
        replies.append({"ok": True, "timer": "systemd"})
        out = kea_host.investigation_arm(self.SERVER, UNTIL, {"created": True}, {"server_id": "4"}, service="dhcp6")
        assert sent == [
            (
                "investigation-arm",
                {
                    "service": "dhcp6",
                    "path": "/etc/kea/kea-dhcp6.conf",
                    "until": UNTIL,
                    "restore": {"created": True},
                    "jen": {"server_id": "4"},
                    "log_path": "",
                },
            )
        ]
        assert out["ok"] and out["timer"] == "systemd"

    def test_arm_disarm_and_status_without_a_service_are_kea_dhcp4_as_before(self, wire):
        sent, replies = wire
        replies.extend([{"ok": True}, {"ok": True}, {"ok": True}])
        kea_host.investigation_arm(self.SERVER, UNTIL, {"created": True})
        kea_host.investigation_disarm(self.SERVER)
        kea_host.investigation_status(self.SERVER)
        assert [(op, p["service"]) for op, p in sent] == [("investigation-arm", "dhcp4")] * 1 + [
            ("investigation-disarm", "dhcp4"),
            ("investigation-status", "dhcp4"),
        ]
        assert sent[1][1] == {"service": "dhcp4", "path": "/etc/kea/kea-dhcp4.conf"} and sent[2][1] == {
            "service": "dhcp4"
        }

    def test_disarm_and_status_of_kea_dhcp6(self, wire):
        sent, replies = wire
        replies.extend([{"ok": True, "restored": True}, {"ok": True, "armed": False}])
        assert kea_host.investigation_disarm(self.SERVER, "dhcp6")["restored"] is True
        assert kea_host.investigation_status(self.SERVER, "dhcp6")["armed"] is False
        assert sent == [
            ("investigation-disarm", {"service": "dhcp6", "path": "/etc/kea/kea-dhcp6.conf"}),
            ("investigation-status", {"service": "dhcp6"}),
        ]

    @pytest.mark.parametrize("op", ["arm", "disarm", "status"])
    def test_a_host_below_build_24_answers_old_naming_build_24_for_kea_dhcp6(self, wire, op):
        sent, replies = wire
        replies.append({"ok": False, "error": "not-allowed"})  # what builds 18 to 23 answer for `service: dhcp6`
        args = (self.SERVER, UNTIL, {"created": True}) if op == "arm" else (self.SERVER,)
        out = getattr(kea_host, f"investigation_{op}")(*args, service="dhcp6")
        assert out["ok"] is False and out["code"] == "old"
        assert "build 24" in out["detail"] and "Update helper" in out["detail"]

    def test_the_same_refusal_for_kea_dhcp4_is_still_an_error_not_old(self, wire):
        _sent, replies = wire
        replies.append({"ok": False, "error": "not-allowed"})
        out = kea_host.investigation_status(self.SERVER)
        assert out["code"] == "error"

    def test_an_unknown_op_names_the_floor_of_the_service(self, wire):
        _sent, replies = wire
        replies.extend([{"ok": False, "error": "unknown-op"}, {"ok": False, "error": "unknown-op"}])
        assert "build 18" in kea_host.investigation_status(self.SERVER)["detail"]
        assert "build 24" in kea_host.investigation_status(self.SERVER, "dhcp6")["detail"]


class TestARefusalOfThePathIsNotCalledAnOldHelper:
    """Q284 (FU, K5). A helper that knows kea-dhcp6 (build 24 or newer: its reply says its build) and answers `not-allowed` refused the PATH. Jen said "older than build 24 - press
    Update helper" for it, and no update changes a wall."""

    wire = TestTheHostClientTakesAService.wire
    SERVER = TestTheHostClientTakesAService.SERVER

    @pytest.mark.parametrize("build", [24, 25, 31])
    @pytest.mark.parametrize("op", ["arm", "disarm"])
    def test_a_host_at_build_24_or_newer_that_refuses_kea_dhcp6_refused_the_path(self, wire, monkeypatch, op, build):
        _sent, replies = wire
        monkeypatch.setattr(kea_host, "_conf_path", lambda server, service: "/etc/kea/dhcp4-prod.conf")
        replies.append({"ok": False, "error": "not-allowed", "helper_version": 7, "helper_build": build})
        args = (self.SERVER, UNTIL, {"created": True}) if op == "arm" else (self.SERVER,)
        out = getattr(kea_host, f"investigation_{op}")(*args, service="dhcp6")
        assert out["ok"] is False and out["code"] == "error" and out["reason"] == "not-allowed"
        assert out["detail"] == kea_host.HELPER_REFUSES_PATH.format(path="/etc/kea/dhcp4-prod.conf", daemon="kea-dhcp6")
        assert "/etc/kea/dhcp4-prod.conf" in out["detail"] and "nothing was changed" in out["detail"]
        assert "older than build" not in out["detail"] and "press Update helper" not in out["detail"]

    @pytest.mark.parametrize("build", [18, 22, 23, None, "25", True])
    def test_a_host_below_build_24_or_one_that_names_no_build_is_still_old(self, wire, build):
        _sent, replies = wire
        reply = {"ok": False, "error": "not-allowed", "helper_version": 7}
        if build is not None:
            reply["helper_build"] = build
        replies.append(reply)
        out = kea_host.investigation_disarm(self.SERVER, service="dhcp6")
        assert out["code"] == "old" and "build 24" in out["detail"] and "Update helper" in out["detail"]

    def test_kea_dhcp4s_refusal_reads_as_it_did(self, wire):
        _sent, replies = wire
        replies.append({"ok": False, "error": "not-allowed", "helper_version": 7, "helper_build": 25})
        out = kea_host.investigation_disarm(self.SERVER)
        assert out == {"ok": False, "code": "error", "detail": "not-allowed", "reason": "not-allowed"}


class TestTheGuardAsksAboutKeaDhcp6:
    SERVER = {"id": 4, "name": "kea-d", "ssh_host": "10.0.0.4"}

    @pytest.fixture
    def inv(self, monkeypatch):
        from jen.services import investigation_logging as _inv

        calls = []
        monkeypatch.setattr(
            _inv, "file_write_refusal", lambda server, cfg: calls.append(("dhcp4", cfg)) or "", raising=False
        )
        return _inv, calls

    def test_a_kea_dhcp6_write_is_asked_through_the_service_function_with_its_service(self, inv, monkeypatch):
        _inv, calls = inv
        monkeypatch.setattr(
            _inv,
            kea_host.DHCP6_REFUSAL_NAME,
            lambda server, cfg, service: calls.append((service, cfg)) or "no, the marker",
            raising=False,
        )
        assert kea_host.guard_kea_write(self.SERVER, {"Dhcp6": {}}, "dhcp6") == "no, the marker"
        assert calls == [("dhcp6", {"Dhcp6": {}})]

    def test_a_kea_dhcp6_write_whose_question_cannot_be_asked_is_refused(self, inv, monkeypatch):
        """(Q284, A7) Until Q284 a service without the function read as "no kea-dhcp6 session" and the write went out unjudged: the guard failed open. A question
        that cannot be asked is a refusal, and kea-dhcp4's stand-in is not asked in its place."""
        _inv, calls = inv
        monkeypatch.delattr(_inv, kea_host.DHCP6_REFUSAL_NAME, raising=False)
        said = kea_host.guard_kea_write(self.SERVER, {"Dhcp6": {}}, "dhcp6")
        assert said == kea_host.GUARD_UNASKED and "refused" in said and "Nothing was changed." in said
        assert calls == []
        with kea_host.investigation_writer(
            service="dhcp6"
        ):  # investigation logging's own write of that daemon is still the one way past
            assert kea_host.guard_kea_write(self.SERVER, {"Dhcp6": {}}, "dhcp6") == ""
        assert kea_host.guard_kea_write(self.SERVER, {"Dhcp4": {}}) == "", (
            "kea-dhcp4's question is still there, and answered"
        )

    def test_a_kea_dhcp4_write_still_goes_to_the_function_it_always_did(self, inv, monkeypatch):
        _inv, calls = inv
        monkeypatch.setattr(
            _inv, "file_write_refusal", lambda server, cfg: calls.append(("old", cfg)) or "refused", raising=False
        )
        assert kea_host.guard_kea_write(self.SERVER, {"Dhcp4": {}}) == "refused"
        assert calls == [("old", {"Dhcp4": {}})]

    def test_the_investigations_own_write_is_not_asked_about_the_daemon_it_writes(self, inv, monkeypatch):
        _inv, calls = inv
        monkeypatch.setattr(_inv, kea_host.DHCP6_REFUSAL_NAME, lambda *a: "refused", raising=False)
        with kea_host.investigation_writer():
            assert kea_host.guard_kea_write(self.SERVER, {"Dhcp4": {}}) == ""
        with kea_host.investigation_writer(service="dhcp6"):
            assert kea_host.guard_kea_write(self.SERVER, {"Dhcp6": {}}, "dhcp6") == ""
        assert calls == []

    def test_a_writer_block_of_one_daemon_does_not_let_a_write_of_the_second_past_the_guard(self, inv, monkeypatch):
        # (lane I, Part 0d) the flag was one boolean per thread: inside kea-dhcp4's block a write of kea-dhcp6's file could take kea-dhcp6's marker out unasked
        _inv, calls = inv
        monkeypatch.setattr(
            _inv, "file_write_refusal", lambda server, cfg: calls.append(("dhcp4", cfg)) or "no, kea-dhcp4's marker"
        )
        monkeypatch.setattr(
            _inv,
            kea_host.DHCP6_REFUSAL_NAME,
            lambda server, cfg, service: calls.append((service, cfg)) or "no, kea-dhcp6's marker",
            raising=False,
        )
        with kea_host.investigation_writer():
            assert kea_host.guard_kea_write(self.SERVER, {"Dhcp6": {}}, "dhcp6") == "no, kea-dhcp6's marker"
        with kea_host.investigation_writer(service="dhcp6"):
            assert kea_host.guard_kea_write(self.SERVER, {"Dhcp4": {}}) == "no, kea-dhcp4's marker"
        assert calls == [("dhcp6", {"Dhcp6": {}}), ("dhcp4", {"Dhcp4": {}})]

    def test_the_blocks_of_the_two_daemons_nest_and_each_is_restored_on_exit(self):
        flags = kea_host._investigation_writer
        with kea_host.investigation_writer(compare=True):
            with kea_host.investigation_writer(service="dhcp6"):
                assert (flags.on, flags.compare, flags.service) == (True, False, "dhcp6")
                assert kea_host._investigation_write("dhcp6") and not kea_host._investigation_write("dhcp4")
            assert (flags.on, flags.compare, flags.service) == (True, True, "dhcp4")
            assert kea_host._investigation_write("dhcp4") and not kea_host._investigation_write("dhcp6")
        assert not kea_host._investigation_write("dhcp4") and not kea_host._investigation_write("dhcp6")

    def test_nothing_reads_the_writer_flag_but_the_one_function(self):
        # whole tree: `_investigation_writer.on` decides nothing by itself any more - every reader that decides asks `_investigation_write(service)`
        found = []
        for path in sorted((ROOT / "jen").rglob("*.py")) + sorted((ROOT / "plugins").rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for fn in ast.walk(tree):
                if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                if fn.name in ("investigation_writer", "_investigation_write"):
                    continue
                for node in ast.walk(fn):
                    if (
                        isinstance(node, ast.Call)
                        and getattr(node.func, "id", "") == "getattr"
                        and len(node.args) >= 2
                        and getattr(node.args[0], "id", "") == "_investigation_writer"
                        and getattr(node.args[1], "value", "") in ("on", "service")
                    ) or (
                        isinstance(node, ast.Attribute)
                        and node.attr in ("on", "service")
                        and getattr(node.value, "id", "") == "_investigation_writer"
                    ):
                        found.append(f"{path.relative_to(ROOT).as_posix()}:{fn.name}:{node.lineno}")
        assert found == [], found

    def test_d2_is_not_asked(self, inv):
        _inv, calls = inv
        assert kea_host.guard_kea_write(self.SERVER, {"DhcpDdns": {}}, "d2") == "" and calls == []

    def test_the_investigation_service_has_the_function_the_guard_asks_for(self):
        from jen.services import investigation_logging as _inv

        assert callable(getattr(_inv, kea_host.DHCP6_REFUSAL_NAME, None))

    def test_a_kea_dhcp6_file_write_over_an_api_daemon_asks_the_compare_question_for_kea_dhcp6(self, monkeypatch):
        # `apply_config` already names the SERVICE of the write in both questions (Q282): `declared_transport(server, **_api._for(service))` and
        # `api_daemon_differs(server, service, ...)`; `investigation_writer(compare=True)` makes the answer mandatory. Nothing to change for kea-dhcp6.
        src = (ROOT / "jen" / "services" / "kea_host.py").read_text(encoding="utf-8")
        body = src.split("def apply_config(", 1)[1].split("\ndef ", 1)[0]
        assert "declared_transport(server, **_api._for(service))" in body
        assert "api_daemon_differs(\n            server,\n            service," in body


class TestWhereKeaDhcp6WritesItsLog:
    def test_the_loggers_own_file_is_read_per_service(self):
        cfg6 = _cfg("dhcp6", [_logger("dhcp6", out=[{"output": "stdout"}, {"output": "/var/log/kea/six.log"}])])
        cfg4 = _cfg("dhcp4", [_logger("dhcp4", out=[{"output": "/var/log/kea/four.log"}])])
        assert klt.logger_file_outputs(cfg6, "dhcp6") == ["/var/log/kea/six.log"]
        assert klt.logger_file_outputs(cfg6) == [], "a Dhcp6 document is no kea-dhcp4 config"
        assert klt.logger_file_outputs(cfg4) == klt.logger_file_outputs(cfg4, "dhcp4") == ["/var/log/kea/four.log"]
        assert klt.logger_file_outputs(cfg4, "dhcp6") == []
        assert klt.logger_file_outputs(None, "dhcp6") == []

    def test_a_logger_named_for_the_other_daemon_in_a_dhcp6_file_is_not_the_logger(self):
        # FACTS F4: Kea accepts it and does nothing with it
        cfg = _cfg(
            "dhcp6",
            [{"name": "kea-dhcp4", "output-options": [{"output": "/var/log/kea/no.log"}]}],
        )
        assert klt.logger_file_outputs(cfg, "dhcp6") == []

    def test_the_configured_path_is_the_fallback_per_service(self, monkeypatch):
        monkeypatch.setattr(extensions, "DHCP4_LOG", "/var/log/kea/kea-dhcp4.log")
        monkeypatch.setattr(extensions, "DHCP6_LOG", "/var/log/kea/mine6.log")
        stdout6 = _cfg("dhcp6", [_logger("dhcp6", out=[{"output": "stdout"}])])
        assert klt.log_path_for(stdout6, "dhcp6") == "/var/log/kea/mine6.log"
        assert klt.log_path_for(None, "dhcp6") == "/var/log/kea/mine6.log"
        assert klt.log_path_for(None) == "/var/log/kea/kea-dhcp4.log", "kea-dhcp4 is what it was"
        own = _cfg("dhcp6", [_logger("dhcp6", out=[{"output": "/var/log/kea/own6.log"}])])
        assert klt.log_path_for(own, "dhcp6") == "/var/log/kea/own6.log"
        assert klt.log_path_for(own) == "/var/log/kea/kea-dhcp4.log"
        monkeypatch.setattr(extensions, "DHCP6_LOG", "/srv/kea/six.log")  # not a path the helper would read
        assert klt.log_path_for(None, "dhcp6") == ""

    def test_the_default_is_the_packages_file_name(self):
        assert extensions.DHCP6_LOG == "/var/log/kea/kea-dhcp6.log"

    def test_log_tail_asks_the_service_and_keeps_each_answer_under_its_own_key(self, monkeypatch):
        server = {"id": 61, "name": "k", "ssh_host": "h", "ssh_user": "u", "kea_conf": "/etc/kea/kea-dhcp4.conf"}
        asked = []
        docs = {
            "dhcp4": _cfg("dhcp4", [_logger("dhcp4", out=[{"output": "/var/log/kea/four.log"}])]),
            "dhcp6": _cfg("dhcp6", [_logger("dhcp6", out=[{"output": "/var/log/kea/six.log"}])]),
        }

        def read(server, service="dhcp4"):
            asked.append(service)
            return docs[service]

        monkeypatch.setattr(log_tail, "_read_server_config", read)
        log_tail.clear()
        assert log_tail.path_for(server) == "/var/log/kea/four.log"
        assert log_tail.path_for(server, service="dhcp6") == "/var/log/kea/six.log"
        assert log_tail.path_for(server) == "/var/log/kea/four.log"
        assert log_tail.path_for(server, service="dhcp6") == "/var/log/kea/six.log"
        assert asked == ["dhcp4", "dhcp6"], "one read each, then the cache"
        monkeypatch.setattr(extensions, "DHCP6_LOG", "/var/log/kea/kea-dhcp6.log")
        assert log_tail.path_for(server, read=False, service="dhcp6") == "/var/log/kea/six.log"
        log_tail.clear()
        assert log_tail.path_for({**server, "id": 62}, read=False, service="dhcp6") == "/var/log/kea/kea-dhcp6.log"
        log_tail.clear()

    def test_a_one_argument_config_reader_still_answers_for_kea_dhcp4(self, monkeypatch):
        # the seam every older test replaces is `lambda server: ...`
        server = {"id": 63, "name": "k", "ssh_host": "h", "ssh_user": "u", "kea_conf": "/etc/kea/kea-dhcp4.conf"}
        monkeypatch.setattr(
            log_tail,
            "_read_server_config",
            lambda server: _cfg("dhcp4", [_logger("dhcp4", out=[{"output": "/var/log/kea/a.log"}])]),
        )
        log_tail.clear()
        assert log_tail.path_for(server) == "/var/log/kea/a.log"
        log_tail.clear()


class TestNothingElseReadsTheDhcp6LogPath:
    ALLOWED = {"jen/config.py", "jen/extensions.py", "jen/services/kea_log_trace.py"}

    def test_every_read_of_dhcp6_log_is_in_the_three_files(self):
        found = []
        for path in sorted((ROOT / "jen").rglob("*.py")):
            rel = path.relative_to(ROOT).as_posix()
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                hit = (
                    (isinstance(node, ast.Attribute) and node.attr == "DHCP6_LOG")
                    or (isinstance(node, ast.Name) and node.id == "DHCP6_LOG")
                    or (isinstance(node, ast.Constant) and node.value == "DHCP6_LOG")
                    or (isinstance(node, ast.alias) and node.name == "DHCP6_LOG")
                )
                if hit and rel not in self.ALLOWED:
                    found.append(f"{rel}:{getattr(node, 'lineno', '?')}")
        assert not found, f"the configured kea-dhcp6 log path is read outside log_path_for: {found}"

    def test_the_global_is_assigned_only_by_the_config_lifecycle(self):
        found = []
        for path in sorted((ROOT / "jen").rglob("*.py")):
            rel = path.relative_to(ROOT).as_posix()
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, (ast.Assign, ast.AnnAssign)):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    for t in targets:
                        name = t.attr if isinstance(t, ast.Attribute) else getattr(t, "id", "")
                        if name == "DHCP6_LOG" and rel not in ("jen/config.py", "jen/extensions.py"):
                            found.append(f"{rel}:{node.lineno}")
        assert not found, found

    def test_the_key_is_read_in_one_place_and_every_tree_use_of_either_key_is_listed(self):
        # the grep of the definition: `dhcp6_log_path` in jen/ is the config read, the settings route and form, nothing else
        users = sorted(
            p.relative_to(ROOT).as_posix()
            for p in list((ROOT / "jen").rglob("*.py")) + list((ROOT / "templates").rglob("*.html"))
            if "dhcp6_log_path" in p.read_text(encoding="utf-8")
        )
        assert (
            users
            == [
                "jen/config.py",
                "jen/extensions.py",
                "jen/routes/settings/infrastructure.py",
                "jen/routes/trace.py",  # (the merge with lane T) two sentences of a missing log name the setting to fill in; neither file reads it
                "jen/services/kea_log_trace.py",
                "jen/services/kea_log_trace6.py",
                "templates/settings_kea.html",
            ]
        )

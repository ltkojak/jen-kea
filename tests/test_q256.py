"""
tests/test_q256.py
──────────────────
Q256 - the rows of Opus's pass on v7.2.2 that are about what the Kea logging card SAYS (`kea_log_trace.change_log_output`, INV-017). None of them changes whether a
change stands; each makes a sentence or the audit row say what Jen read:

    BN6   a Control Agent that cannot reach kea-dhcp4 answers HTTP 200 for itself. Jen took that for the daemon's answer and said "did not find that line ... Check
          that the file is writable" of a daemon that was not there. The daemon's own two answers carry the value Jen sent; an answer without it is not the daemon's.
    BN8   a change that stands unchecked said nothing of the read Jen had just made, also when that read found the file gone.
    BN9   a put-back that found the previous logging already in place said so on the card, and the audit row still said "put back".
    BN10  "did not find that line in the last 1000 lines of the file, on any of 5 reads" was said when no read returned a file.
    BN13  a failed put-back with no line of its own read "failed: " and two spaces.
    BN14  a logger entry whose name is a list raised in the function Q255 removed; pinned here so that it stays a sentence.

The world is `tests/_q249_a_world.py`: a stateful fake Kea reached over real HTTP by the REAL `kea_command`, and `KeaHost.helper_call` for the helper. Nothing of
`kea_log_trace` is faked except where a test names it.
"""

import copy

import pytest

from jen import extensions
from jen.services import kea_changeset, kea_host
from jen.services import kea_config_edit as edit
from jen.services import kea_log_trace as klt
from tests._q249_a_world import FILE_LOGGER, PACKAGED, KeaHost, dhcp4, file_server, kea_writes_defaults
from tests.e2e._fake_kea_server import StatefulKeaServer

SID = 256  # a server id no other test file uses
LOG = "/var/log/kea/kea-dhcp4.log"
MB10 = 10 * 1024 * 1024
URL = f"/settings/infrastructure/kea-logging/{SID}"
UNPROVEN = f"Kea accepted the change on kea-a but Jen could not prove that it writes to {LOG}"
ASKED = f"Jen asked kea-dhcp4 on kea-a to write a line to {LOG}"
NO_ANSWER = (
    f"{ASKED} and kea-dhcp4 did not answer on any of 5 tries, so nothing could be proven. See the Kea Servers page."
)
NOT_FOUND = (
    f"{ASKED} and did not find that line in the last 1000 lines of the file, on any of 5 reads. "
    "Check that the file is writable by the account kea-dhcp4 runs as, and that nothing moved or replaced it meanwhile. "
    "A server that logs more lines than that between the ask and the read gives the same result."
)
NO_READ = f"{ASKED} and could not read that file over SSH on any of 5 tries (Permission denied), so nothing could be proven. See the Kea Servers page."
NOT_THERE = (
    f"{ASKED} and the file was not there on any of 5 reads: kea-dhcp4 did not create it. "
    "Check that the account kea-dhcp4 runs as may write that directory."
)
AGENT = "unable to forward command to the dhcp4 service: No such file or directory. The server is likely to be offline"


def entry(name="kea-dhcp4", severity="INFO", options=None):
    out = {"name": name, "severity": severity, "debuglevel": 0}
    if options is not None:
        out["output-options"] = copy.deepcopy(options)
    return out


def loggers_on(daemon, *entries):
    daemon.file = dhcp4(list(entries))
    daemon.running = kea_writes_defaults(dhcp4(list(entries)))


@pytest.fixture
def daemon():
    d = StatefulKeaServer(dhcp4([entry(options=[dict(PACKAGED)])]))
    d.expand = kea_writes_defaults
    d.running = kea_writes_defaults(d.running)
    d.start()
    yield d
    d.stop()


@pytest.fixture
def host(monkeypatch, daemon):
    h = KeaHost(daemon)
    monkeypatch.setattr(kea_host, "helper_call", h.helper_call)
    return h


def _forget(db):
    with db.cursor() as cur:
        cur.execute("DELETE FROM settings WHERE setting_key LIKE %s", (f"client_problems_%:{SID}",))
        cur.execute("DELETE FROM kea_config_revisions WHERE server_id=%s", (SID,))
        cur.execute("DELETE FROM audit_log WHERE action='KEA_LOG_OUTPUT'")
    db.commit()


@pytest.fixture
def server(monkeypatch, daemon, host, db):
    s = file_server(daemon, id=SID)
    monkeypatch.setattr(extensions, "KEA_SERVERS", [s])
    _forget(db)
    yield s
    klt.release_log_output(s)
    _forget(db)


@pytest.fixture(autouse=True)
def no_wait(monkeypatch):
    monkeypatch.setattr(klt, "_proof_sleep", lambda seconds: None)


def an_agent_answers_for_a_daemon_it_cannot_reach(daemon):
    """The Control Agent's own reply to a command it could not forward (ISC's text; HTTP 200, result 1, no value of Jen's in it). The daemon writes no line: it is not there."""
    real = daemon._answer

    def answer(command, arguments):
        asked_for_a_line = command.startswith(klt.PROOF_PREFIX) or (
            command == "config-test" and any(str(k).startswith(klt.PROOF_PREFIX) for k in arguments.get("Dhcp4") or {})
        )
        return {"result": 1, "text": AGENT} if asked_for_a_line else real(command, arguments)

    daemon._answer = answer
    daemon.on_command = None


class TestAnAnswerThatIsNotTheDaemons:
    """BN6."""

    def test_the_daemons_two_answers_carry_the_value(self, server, daemon, host):
        value = klt._proof_value()
        assert klt._ask_for_a_line(server, value, "command") is True
        assert klt._ask_for_a_line(server, value, "config-test") is True

    def test_the_agents_own_answer_is_not_an_answer(self, server, daemon, host):
        an_agent_answers_for_a_daemon_it_cannot_reach(daemon)
        value = klt._proof_value()
        assert klt._ask_for_a_line(server, value, "command") is False
        assert klt._ask_for_a_line(server, value, "config-test") is False

    def test_a_reply_with_no_text_is_not_an_answer(self, server, monkeypatch):
        from jen.services import kea

        monkeypatch.setattr(kea, "kea_command", lambda *a, **k: {"result": 1})
        assert klt._ask_for_a_line(server, klt._proof_value(), "command") is False

    def test_the_card_says_the_daemon_did_not_answer(self, server, daemon, host):
        an_agent_answers_for_a_daemon_it_cannot_reach(daemon)
        host.existing[LOG] = []
        out = klt.change_log_output(server, "file", LOG, MB10, 4)
        assert (out["ok"], out["code"]) == (False, "put-back"), out
        assert out["lines"] == [f"{UNPROVEN}, so the previous logging was put back. {NO_ANSWER}"]
        assert "writable" not in out["lines"][0]

    def test_the_control_a_daemon_that_answers_and_cannot_write_keeps_its_sentence(self, server, daemon, host):
        host.existing[LOG] = []
        host.unwritable.add(LOG)
        out = klt.change_log_output(server, "file", LOG, MB10, 4)
        assert out["lines"] == [f"{UNPROVEN}, so the previous logging was put back. {NOT_FOUND}"]


class TestWhatTheReadsReturned:
    """BN10."""

    def test_no_read_worked(self, server, daemon, host, monkeypatch):
        real = host.helper_call
        state = {"reads": 0}

        def helper(server, op, payload=None, timeout=60):
            if op == "tail-log":
                state["reads"] += 1
                if state["reads"] > 1:  # the read before the change works; every read of the proof fails
                    host.calls.append((op, dict(payload or {})))
                    return {"ok": False, "error": "denied", "detail": "Permission denied"}
            return real(server, op, payload, timeout)

        monkeypatch.setattr(kea_host, "helper_call", helper)
        host.existing[LOG] = []
        out = klt.change_log_output(server, "file", LOG, MB10, 4)
        assert (out["ok"], out["code"]) == (False, "put-back"), out
        assert out["lines"] == [f"{UNPROVEN}, so the previous logging was put back. {NO_READ}"]
        assert "did not find that line" not in out["lines"][0]

    def test_the_file_was_never_there(self, server, daemon, host):
        host.unwritable.add(LOG)  # Kea accepts the file and cannot make it
        out = klt.change_log_output(server, "file", LOG, MB10, 4)
        assert (out["ok"], out["code"]) == (False, "put-back"), out
        assert out["lines"] == [f"{UNPROVEN}, so the previous logging was put back. {NOT_THERE}"]

    def test_a_file_that_was_read_keeps_the_sentence(self, server, daemon, host):
        host.existing[LOG] = ["a line that was there"]
        host.unwritable.add(LOG)
        out = klt.change_log_output(server, "file", LOG, MB10, 4)
        assert out["lines"] == [f"{UNPROVEN}, so the previous logging was put back. {NOT_FOUND}"]


class TestAnUncheckedChangeSaysWhatItRead:
    """BN8: at FATAL a change that takes no output away from a file the logger already named stands unchecked."""

    def named_at_fatal(self, daemon):
        loggers_on(daemon, entry(severity="FATAL", options=[dict(FILE_LOGGER, output=LOG)]))

    def test_the_file_is_there_and_nothing_is_added(self, server, daemon, host):
        self.named_at_fatal(daemon)
        host.existing[LOG] = []
        out = klt.change_log_output(server, "both", LOG, MB10, 4)
        assert (out["ok"], out["code"]) == (True, "unchecked"), out
        assert out["lines"][-1].endswith("and this change takes no output away.")

    def test_the_file_is_gone(self, server, daemon, host):
        self.named_at_fatal(daemon)
        host.unwritable.add(LOG)  # the logger names it and Kea cannot make it: the read finds no file
        out = klt.change_log_output(server, "both", LOG, MB10, 4)
        assert (out["ok"], out["code"]) == (True, "unchecked"), out
        assert out["lines"][-1].endswith(
            f"and this change takes no output away. Jen did not find {LOG} when it read it just now."
        )


class TestAPutBackThatWroteNothing:
    """BN9: the audit row."""

    def audit(self, db):
        db.commit()
        with db.cursor() as cur:
            cur.execute("SELECT details FROM audit_log WHERE action='KEA_LOG_OUTPUT' ORDER BY id")
            return [row["details"] if isinstance(row, dict) else row[0] for row in cur.fetchall()]

    def post(self, client):
        return client.post(URL, data={"output": "file", "log_file": LOG, "rotate_mb": "10", "old_files": "4"})

    def test_already_in_place(self, logged_in_client, server, daemon, host, db, monkeypatch):
        host.writes_log = False
        before_file, before_running = copy.deepcopy(daemon.file), copy.deepcopy(daemon.running)

        def someone_restores_it(seconds):
            daemon.file, daemon.running = copy.deepcopy(before_file), copy.deepcopy(before_running)

        monkeypatch.setattr(klt, "_proof_sleep", someone_restores_it)
        self.post(logged_in_client)
        assert self.audit(db) == [
            f"kea-a: the system journal (stdout) -> the file {LOG} was accepted by Kea and not proven; "
            "the previous logging was already in place, so nothing was put back"
        ]

    def test_the_control_an_ordinary_put_back(self, logged_in_client, server, daemon, host, db):
        host.writes_log = False
        self.post(logged_in_client)
        assert self.audit(db) == [
            f"kea-a: the system journal (stdout) -> the file {LOG} was accepted by Kea, not proven, and put back"
        ]


class TestAFailedPutBackWithNoLines:
    """BN13."""

    def failing(self, monkeypatch, lines):
        real = kea_changeset.apply_change

        def apply_change(service, mutate, label, **kw):
            if label == "Kea logging put back":
                return _Failed(lines)
            return real(service, mutate, label, **kw)

        monkeypatch.setattr(kea_changeset, "apply_change", apply_change)

    def test_no_line_ends_at_failed(self, server, daemon, host, monkeypatch):
        host.writes_log = False
        self.failing(monkeypatch, [])
        out = klt.change_log_output(server, "file", LOG, MB10, 4)
        assert out["code"] == "put-back-failed", out
        assert (
            f"{UNPROVEN}, and putting the previous logging back failed. kea-a now writes its log to" in out["lines"][0]
        )
        assert "failed: " not in out["lines"][0] and "  " not in out["lines"][0]

    def test_a_line_is_kept_after_the_colon(self, server, daemon, host, monkeypatch):
        host.writes_log = False
        self.failing(monkeypatch, [("error", "kea-a: No space left on device")])
        out = klt.change_log_output(server, "file", LOG, MB10, 4)
        assert (
            f"{UNPROVEN}, and putting the previous logging back failed: kea-a: No space left on device. kea-a now writes its log to"
            in out["lines"][0]
        )


class _Failed:
    """What `change_log_output` reads of a change set that failed: its status and its lines."""

    status = "failed"
    last_code = ""

    def __init__(self, lines):
        self.lines = lines


class TestANameThatIsNotAString:
    """BN14: a File over SSH file can hold what Kea would refuse."""

    BAD = {"name": ["kea-dhcp4"], "severity": "INFO"}

    def test_nothing_raises(self):
        cfg = {"Dhcp4": dhcp4([entry(options=[dict(PACKAGED)]), dict(self.BAD)])}
        assert edit.logger_proof_asks(cfg) == ("command", "config-test")
        assert edit.logger_has_other_entries(cfg) is True
        assert edit.logger_severity_above_info(cfg) == ""

    def test_through_the_change(self, server, daemon, host):
        loggers_on(daemon, entry(options=[dict(PACKAGED)]), dict(self.BAD))
        out = klt.change_log_output(server, "file", LOG, MB10, 4)
        assert (out["ok"], out["code"]) == (True, "ok"), out

"""
tests/test_q255.py
──────────────────
Q255 - what Opus's pass on v7.2.2 found in the proof of a change of Kea's log output (`kea_log_trace.change_log_output`, INV-017), rows BN1 to BN3. Q253 chose the
line Jen asks for by the NAMES of the configuration's other logger entries. Kea honors names that rule did not hold, and an entry that diverts nothing counted too:

    BN2  the short name     Kea reads a logger entry named `commands` as `kea-dhcp4.commands` (and `dhcp4` as `kea-dhcp4.dhcp4`). Jen matched the full name only,
                            asked for the line that entry kept out of the file, and put a working change back.
    BN3  an entry that      an entry with no outputs and the main logger's severity diverts nothing, and still sent the change down the branch with no line:
         diverts nothing    a change that took an output away onto a file that was already there was put back. 7.2.1 proved it.
    BN1  what is assumed    with an entry that sends one asked line to the journal, a program on the Kea host that copies that line into the file proves the
                            change while Kea cannot write the file. Q255 does not close this (the maintainer, 2026-11-28); INV-017 says so and a test here
                            pins it, so that a change of it is seen.

The rule now: Jen holds no name of a Kea logger. Every line that can be written at the main logger's severity is asked for (the first try asks for the first
alone), either one is the proof, and only when none arrived AND the configuration has entries besides `kea-dhcp4` is the change judged as where no line can be asked.

The world is `tests/_q249_a_world.py`: a stateful fake Kea reached over real HTTP by the REAL `kea_command`, and `KeaHost.helper_call` for the helper. Nothing of
`kea_log_trace` is faked. What the fake does with a logger entry is what Opus measured on kea-dhcp4 3.0.5 and 3.2.1 (rows BM3, BN16).
"""

import ast
import copy
import pathlib

import pytest

from jen import extensions
from jen.services import kea_config_edit as edit
from jen.services import kea_host
from jen.services import kea_log_trace as klt
from tests._q249_a_world import FILE_LOGGER, PACKAGED, KeaHost, dhcp4, file_server, kea_writes_defaults
from tests.e2e._fake_kea_server import StatefulKeaServer

ROOT = pathlib.Path(__file__).resolve().parent.parent
SID = 255  # a server id no other test file uses
LOG = "/var/log/kea/kea-dhcp4.log"
MB10 = 10 * 1024 * 1024
URL = f"/settings/infrastructure/kea-logging/{SID}"
UNPROVEN = f"Kea accepted the change on kea-a but Jen could not prove that it writes to {LOG}"
ENTRIES = "Its configuration has logger entries besides kea-dhcp4, and no line Jen asked for was found in the last 1000 lines of the file"
NOT_FOUND = (
    f"Jen asked kea-dhcp4 on kea-a to write a line to {LOG} and did not find that line in the last 1000 lines of the file, on any of 5 reads. "
    "Check that the file is writable by the account kea-dhcp4 runs as, and that nothing moved or replaced it meanwhile. "
    "A server that logs more lines than that between the ask and the read gives the same result."
)
ALL_TRIES = ["command"] + [
    "command",
    "config-test",
] * 4  # what a change that finds no line sends at INFO: one line on the first try, both on the four after it
STDOUT = [{"output": "stdout"}]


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


def asked(daemon):
    """What the proof sent, in order: "command" for the command Kea does not know, "config-test" for the configuration test Kea refuses."""
    out = []
    for command, arguments in daemon.received:
        if command.startswith(klt.PROOF_PREFIX):
            out.append("command")
        elif command == "config-test" and any(k.startswith(klt.PROOF_PREFIX) for k in arguments.get("Dhcp4") or {}):
            out.append("config-test")
    return out


def running_outputs(daemon):
    main = next((x for x in daemon.running.get("loggers") or [] if x.get("name") == "kea-dhcp4"), None)
    return [o["output"] for o in (main or {}).get("output-options", [])]


def cfg_of(*entries):
    return {"Dhcp4": dhcp4(list(entries))}


class TestWhichLinesAreAskedFor:
    """`kea_config_edit.logger_proof_asks`: pure, and read from the severity alone."""

    @pytest.mark.parametrize(
        "severity, want",
        [
            ("INFO", ("command", "config-test")),
            ("DEBUG", ("command", "config-test")),
            ("debug", ("command", "config-test")),
            (
                "TRACE",
                ("command", "config-test"),
            ),  # a word Kea does not know is "anything else", as `logger_severity_above_info` reads it
            ("WARN", ("config-test",)),
            ("warn", ("config-test",)),
            ("ERROR", ("config-test",)),
            ("FATAL", ()),
            ("NONE", ()),
        ],
    )
    def test_from_the_severity(self, severity, want):
        assert edit.logger_proof_asks(cfg_of(entry(severity=severity))) == want
        assert set(want) <= set(edit.LOGGER_PROOF_ASKS)

    @pytest.mark.parametrize(
        "others",
        [
            ["kea-dhcp4.commands"],
            ["kea-dhcp4.dhcp4"],
            ["kea-dhcp4.commands", "kea-dhcp4.dhcp4"],
            ["commands", "dhcp4"],
            ["kea-dhcp4.leases", "anything-at-all"],
        ],
    )
    @pytest.mark.parametrize("severity", ["INFO", "WARN", "FATAL"])
    def test_no_other_entry_changes_it(self, severity, others):
        alone = edit.logger_proof_asks(cfg_of(entry(severity=severity)))
        with_others = cfg_of(
            entry(severity=severity), *[entry(name=n, severity="FATAL", options=STDOUT) for n in others]
        )
        assert edit.logger_proof_asks(with_others) == alone

    @pytest.mark.parametrize("cfg", [{}, None, {"Dhcp4": {}}, {"Dhcp4": dhcp4()}, {"Dhcp4": {"loggers": "x"}}])
    def test_a_configuration_with_no_logger_is_kea_at_info(self, cfg):
        assert edit.logger_proof_asks(cfg) == ("command", "config-test")

    def test_the_order_is_the_order_they_are_asked_in(self):
        assert edit.LOGGER_PROOF_ASKS == ("command", "config-test")


class TestOtherEntries:
    """`kea_config_edit.logger_has_other_entries`: pure. Any entry besides `kea-dhcp4`, whatever its name and whatever it holds."""

    @pytest.mark.parametrize(
        "loggers, want",
        [
            ([], False),
            ([entry()], False),
            ([entry(), entry()], False),
            ([entry(), entry(name="kea-dhcp4.commands")], True),
            ([entry(), entry(name="commands")], True),
            ([entry(name="kea-dhcp4.leases")], True),
            ([entry(), {"severity": "INFO"}], True),  # no name: Kea decides what it is, not Jen
            ([entry(), "x"], True),
            ([entry(), None], True),
        ],
    )
    def test_any_entry_besides_the_main_one(self, loggers, want):
        assert edit.logger_has_other_entries({"Dhcp4": dhcp4(loggers)}) is want

    @pytest.mark.parametrize(
        "cfg", [{}, None, "x", {"Dhcp4": {}}, {"Dhcp4": {"loggers": "x"}}, {"Dhcp4": {"loggers": None}}]
    )
    def test_a_configuration_with_no_list_has_none(self, cfg):
        assert edit.logger_has_other_entries(cfg) is False


class TestJenHoldsNoLoggerNames:
    """The whole tree, never a file list: the rule that kept being re-found was a NAME rule (Q253, then BN1 and BN2)."""

    @staticmethod
    def sources():
        return sorted((ROOT / "jen").rglob("*.py")) + sorted((ROOT / "plugins").rglob("*.py"))

    def test_no_string_in_the_product_is_the_name_of_a_logger_jen_asks_through(self):
        found = []
        for path in self.sources():
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Constant) and node.value in ("kea-dhcp4.commands", "kea-dhcp4.dhcp4"):
                    found.append((path.name, node.lineno))
        assert found == []

    def test_the_old_reading_is_gone_and_the_new_one_is_read_in_one_place(self):
        calls = {"logger_proof_asks(": [], "logger_has_other_entries(": []}
        for path in self.sources():
            text = path.read_text(encoding="utf-8")
            assert "logger_proof_ask(" not in text, path.name
            assert "LOGGER_PROOF_PARTS" not in text, path.name
            for name, where in calls.items():
                where += [path.name] * text.count(name) if path.name != "kea_config_edit.py" else []
        assert calls == {"logger_proof_asks(": ["kea_log_trace.py"], "logger_has_other_entries(": ["kea_log_trace.py"]}


class TestAnEntryThatKeepsOneLineOut:
    """BM3 and BN2. The first try asks for the command's line, which the entry keeps out of the file; the second asks for both and the other one arrives."""

    @pytest.mark.parametrize("name", ["kea-dhcp4.commands", "commands"])
    @pytest.mark.parametrize(
        "severity, options",
        [("WARN", None), ("INFO", STDOUT), ("DEBUG", STDOUT), ("FATAL", [{"output": "/var/log/kea/commands.log"}])],
    )
    def test_the_commands_logger_has_one_and_the_change_stands(self, server, daemon, host, name, severity, options):
        own = entry(name=name, severity=severity, options=options)
        loggers_on(daemon, entry(options=[dict(PACKAGED)]), own)
        out = klt.change_log_output(server, "file", LOG, MB10, 4)
        assert (out["ok"], out["code"]) == (True, "ok"), out
        assert out["lines"][-1] == f"Kea is writing to {LOG} on kea-a."
        assert asked(daemon) == ["command", "command", "config-test"]
        assert running_outputs(daemon) == [LOG]
        assert [x for x in daemon.file["loggers"] if x["name"] == name] == [
            own
        ]  # the entry of its own is left as it was

    @pytest.mark.parametrize("name", ["kea-dhcp4.dhcp4", "dhcp4"])
    @pytest.mark.parametrize("severity, options", [("FATAL", None), ("WARN", STDOUT)])
    def test_the_dhcp4_logger_has_one_and_the_first_line_is_enough(self, server, daemon, host, name, severity, options):
        loggers_on(daemon, entry(options=[dict(PACKAGED)]), entry(name=name, severity=severity, options=options))
        out = klt.change_log_output(server, "file", LOG, MB10, 4)
        assert (out["ok"], out["code"]) == (True, "ok"), out
        assert asked(daemon) == ["command"]

    def test_the_control_the_command_line_alone_would_not_have_arrived(self, server, daemon, host):
        """Inside the world: with the short-name entry the command's line is not in the file and the configuration test's is."""
        loggers_on(daemon, entry(options=[dict(PACKAGED)]), entry(name="commands", severity="WARN"))
        assert klt.change_log_output(server, "file", LOG, MB10, 4)["ok"] is True
        written = host.written[LOG]
        assert not any("COMMAND_RECEIVED" in line for line in written)
        assert any("DHCP4_PARSER_FAIL" in line for line in written)

    def test_a_plain_server_gets_no_error_line(self, server, daemon, host):
        """No other entry: the first try's one line is found, so the configuration test is never sent and Kea's log holds no ERROR line of Jen's making."""
        out = klt.change_log_output(server, "file", LOG, MB10, 4)
        assert (out["ok"], out["code"]) == (True, "ok"), out
        assert asked(daemon) == ["command"]
        assert not any("DHCP4_PARSER_FAIL" in line for line in host.written[LOG])


class TestAnEntryThatDivertsNothing:
    """BN3. Entries with no outputs and the main logger's severity: their lines reach the main logger's file. 7.2.2 put the first two back."""

    @pytest.mark.parametrize(
        "choice, before", [("file", [dict(PACKAGED), dict(FILE_LOGGER)]), ("file", [dict(PACKAGED)])]
    )
    @pytest.mark.parametrize("severity", ["INFO", "DEBUG"])
    def test_both_loggers_have_one_and_a_file_that_was_there_is_proven(
        self, server, daemon, host, severity, choice, before
    ):
        loggers_on(
            daemon,
            entry(severity=severity, options=before),
            entry(name="kea-dhcp4.commands", severity=severity),
            entry(name="kea-dhcp4.dhcp4", severity=severity),
        )
        host.existing[LOG] = []
        out = klt.change_log_output(server, choice, LOG, MB10, 4)
        assert (out["ok"], out["code"]) == (True, "ok"), out
        assert asked(daemon) == ["command"]

    @pytest.mark.parametrize("severity", ["WARN", "ERROR"])
    def test_the_dhcp4_logger_has_one_at_warn_and_error(self, server, daemon, host, severity):
        loggers_on(
            daemon, entry(severity=severity, options=[dict(PACKAGED)]), entry(name="kea-dhcp4.dhcp4", severity=severity)
        )
        host.existing[LOG] = []
        out = klt.change_log_output(server, "file", LOG, MB10, 4)
        assert (out["ok"], out["code"]) == (True, "ok"), out
        assert asked(daemon) == ["config-test"]


def both_kept_out(daemon, main):
    """Entries that keep BOTH asked lines out of the main logger's file: each of the two loggers writes to the journal alone."""
    loggers_on(daemon, main, entry(name="kea-dhcp4.commands", options=STDOUT), entry(name="dhcp4", options=STDOUT))


class TestNoLineArrivedAndThereAreOtherEntries:
    """Every line was asked for on every try and none is in the file. With entries besides `kea-dhcp4` Jen cannot tell an entry that keeps them out from a file
    Kea cannot write, so the change is judged as at FATAL and NONE: a file Kea made stands, a file its logger already named stands unchecked when no output is
    taken away, and anything else is put back."""

    def test_a_new_file_stands_on_kea_having_made_it(self, server, daemon, host):
        both_kept_out(daemon, entry(options=[dict(PACKAGED)]))
        out = klt.change_log_output(server, "file", LOG, MB10, 4)
        assert (out["ok"], out["code"], out["level"]) == (True, "created", "success"), out
        assert (
            out["lines"][-1]
            == f"Kea created {LOG} on kea-a. {ENTRIES}, so the file Kea made is the proof; it fills as Kea logs."
        )
        assert out["note"] == " (proven by the file Kea created: other logger entries)"
        assert asked(daemon) == ALL_TRIES

    def test_a_file_that_was_there_is_put_back(self, server, daemon, host):
        both_kept_out(daemon, entry(options=[dict(PACKAGED)]))
        host.existing[LOG] = []
        before = copy.deepcopy(daemon.file)
        out = klt.change_log_output(server, "file", LOG, MB10, 4)
        assert (out["ok"], out["code"]) == (False, "put-back"), out
        assert out["lines"] == [
            f"{UNPROVEN}, so the previous logging was put back. {ENTRIES}, so Jen has no line to go by, and {LOG} was already there, "
            "so Jen could not tell whether kea-dhcp4 may write it. Choose a file name that does not exist yet (Kea creates it, and that is the proof)."
        ]
        assert asked(daemon) == ALL_TRIES and daemon.file == before and running_outputs(daemon) == ["stdout"]

    def test_a_named_file_that_loses_no_output_stands_unchecked(self, server, daemon, host):
        both_kept_out(daemon, entry(options=[dict(FILE_LOGGER)]))
        host.existing[LOG] = []
        out = klt.change_log_output(server, "both", LOG, MB10, 4)
        assert (out["ok"], out["code"], out["level"]) == (True, "unchecked", "warning"), out
        assert out["lines"][-1] == (
            f"Kea accepted the change on kea-a. {ENTRIES}, so nothing Jen read shows that kea-dhcp4 writes it; {LOG} is a file its logger already named, "
            "and this change takes no output away."
        )
        assert out["note"] == " (not checked: other logger entries)"

    def test_a_file_kea_cannot_make_is_put_back(self, server, daemon, host):
        both_kept_out(daemon, entry(options=[dict(PACKAGED)]))
        host.writes_log = False
        out = klt.change_log_output(server, "file", LOG, MB10, 4)
        assert (out["ok"], out["code"]) == (False, "put-back"), out
        assert out["lines"] == [
            f"{UNPROVEN}, so the previous logging was put back. {ENTRIES}, so Jen has no line to go by, and {LOG} was not created, "
            "so Jen could not tell whether kea-dhcp4 may write there."
        ]

    def test_an_entry_that_diverts_nothing_and_a_file_kea_cannot_write_is_put_back(self, server, daemon, host):
        """The safe side of not reading what an entry does: an unwritable file that was already there is put back whatever the other entry holds."""
        loggers_on(daemon, entry(options=[dict(PACKAGED)]), entry(name="kea-dhcp4.leases", severity="DEBUG"))
        host.writes_log = False
        host.existing[LOG] = []
        out = klt.change_log_output(server, "file", LOG, MB10, 4)
        assert (out["ok"], out["code"]) == (False, "put-back"), out
        assert ENTRIES in out["lines"][0] and "was already there" in out["lines"][0]
        assert running_outputs(daemon) == ["stdout"]

    def test_with_no_other_entry_the_sentence_and_the_judgment_are_as_they_were(self, server, daemon, host):
        """The control: the same unwritable file with the main logger alone is put back with what Jen did and read, and a NEW file there does not stand on having
        been made (a line can be asked for, so nothing else is a proof)."""
        host.writes_log = False
        host.existing[LOG] = []
        out = klt.change_log_output(server, "file", LOG, MB10, 4)
        assert out["lines"] == [f"{UNPROVEN}, so the previous logging was put back. {NOT_FOUND}"]
        assert asked(daemon) == ALL_TRIES

    def test_a_daemon_that_does_not_answer_is_not_judged_by_its_entries(self, server, daemon, host, monkeypatch):
        both_kept_out(daemon, entry(options=[dict(PACKAGED)]))
        monkeypatch.setattr(klt, "_ask_for_a_line", lambda server, value, ask: False)
        out = klt.change_log_output(server, "file", LOG, MB10, 4)
        assert (out["ok"], out["code"]) == (False, "put-back"), out
        assert "kea-dhcp4 did not answer on any of 5 tries" in out["lines"][0] and ENTRIES not in out["lines"][0]


class TestWhatTheRegistryAssumes:
    """BN1. Not closed by Q255: stated in INV-017 and pinned here."""

    @staticmethod
    def inv_017():
        text = (ROOT / "docs/SAFETY_INVARIANTS.md").read_text(encoding="utf-8")
        end = text.index("### INV-018") if "### INV-018" in text else len(text)
        return " ".join(text[text.index("### INV-017") : end].split())

    def test_inv_017_states_the_case_and_no_longer_says_never(self):
        inv = self.inv_017()
        assert "never nowhere" not in inv
        assert "a logger entry that sends a line Jen asks for to the journal" in inv
        assert "logger_proof_asks" in inv and "logger_proof_ask`" not in inv

    def test_an_entry_on_the_journal_and_a_program_that_copies_its_line_proves_the_file_alone(
        self, server, daemon, host, monkeypatch
    ):
        """The limit as the world can model it: the `commands` logger has an entry of its own on the journal, Kea may not write the file, and a program rewrites
        every journal line into Kea's default shape and appends it to the file. The change to the file ALONE is proven, and the main logger then writes nowhere.
        (Measured on kea-dhcp4 3.0.5 and 3.2.1: BN1 of the pass on v7.2.2.)"""
        loggers_on(daemon, entry(options=[dict(PACKAGED)]), entry(name="commands", options=[dict(PACKAGED)]))
        host.writes_log = False
        host.existing[LOG] = []

        def rewritten(path):
            out = []
            for n, line in enumerate(host.journal):
                level, message = line[:5].strip(), line[6:]
                part = "commands" if message.startswith("COMMAND_RECEIVED") else "dhcp4"
                out.append(
                    f"2026-11-28 10:00:{n % 60:02d}.000 {level:<5} [kea-dhcp4.{part}/{daemon.pid}.140] {message}"
                )
            return out

        monkeypatch.setattr(host, "log_lines", rewritten)
        out = klt.change_log_output(server, "file", LOG, MB10, 4)
        assert (out["ok"], out["code"]) == (True, "ok"), out
        assert (
            running_outputs(daemon) == [LOG] and LOG not in host.written
        )  # the main logger names a file Kea wrote nothing to

    def test_without_such_an_entry_the_same_program_proves_nothing(self, server, daemon, host, monkeypatch):
        """The control: the main logger alone. The change drops the journal, so no asked line is written anywhere and there is nothing to copy."""
        host.writes_log = False
        host.existing[LOG] = []
        monkeypatch.setattr(host, "log_lines", lambda path: list(host.journal))
        out = klt.change_log_output(server, "file", LOG, MB10, 4)
        assert (out["ok"], out["code"]) == (False, "put-back"), out
        assert running_outputs(daemon) == ["stdout"]


class TestThroughTheCard:
    """The route, the flash and the audit row."""

    def post(self, client, **form):
        form.setdefault("log_file", LOG)
        form.setdefault("rotate_mb", "10")
        form.setdefault("old_files", "4")
        return client.post(URL, data=form)

    def audit(self, db):
        db.commit()
        with db.cursor() as cur:
            cur.execute("SELECT details FROM audit_log WHERE action='KEA_LOG_OUTPUT' ORDER BY id")
            return [row["details"] if isinstance(row, dict) else row[0] for row in cur.fetchall()]

    def test_a_short_name_entry_and_the_change_stands(self, logged_in_client, server, daemon, host, db):
        loggers_on(daemon, entry(options=[dict(PACKAGED)]), entry(name="commands", severity="WARN"))
        self.post(logged_in_client, output="file")
        assert self.audit(db) == [f"kea-a: the system journal (stdout) -> the file {LOG}"]

    def test_both_lines_kept_out_and_the_note_is_in_the_audit_row(self, logged_in_client, server, daemon, host, db):
        both_kept_out(daemon, entry(options=[dict(PACKAGED)]))
        self.post(logged_in_client, output="file")
        assert self.audit(db) == [
            f"kea-a: the system journal (stdout) -> the file {LOG} (proven by the file Kea created: other logger entries)"
        ]

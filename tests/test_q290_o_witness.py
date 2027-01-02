# ruff: noqa: F811 - the fixtures are imported from the API tests and asked for by name
"""Q290, lane O (CFG-017; row PN of the pass on 7.4.2): who knows what a daemon HOLDS where it shows an option with no value.

7.4.2 asked Kea's file. But Kea's own `config-write` writes "" there whatever the daemon holds, so the file an earlier release's change left was a second copy of the answer that hides the bytes,
and 7.4.2 erased the value at the next change. What a daemon holds is the last document committed to it, and Jen knows that in two cases only (`kea_api_config._Witness`): the daemon's last commit
is Jen's own `config-set` of a document that brought no such bytes, or the daemon has committed nothing since it started from a file that is older than that start.

The facts are measured on kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 (`pass/q290/k/FACTS.md`): the digest does not move with such bytes, and `status-get`'s `reload` restarts at every
configuration the daemon takes. The fakes answer as that Kea does: `StatefulKeaServer` counts `reload` from its last commit, and here the daemon also HOLDS bytes it does not show (`Truth`), so
"a value was erased" is observed and not inferred. Each test names its control.
"""

import ast
import copy
import pathlib
import random
import re

import pytest

from jen.services import dhcp_options as opts
from jen.services import kea_api_config as api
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
WHAT = "option 43 at subnet 1"
NOBODY = f"Kea reports {WHAT} with no value over its API"
HELD = f"Kea does not report the bytes of {WHAT} over its API"


def entry(data=""):
    return dict(ECHO, data=data)


def shown(section):
    """`section` as Kea reports it: the bytes of the raw option are not in the answer."""
    out = copy.deepcopy(section)
    for o in out["subnet4"][0].get("option-data") or []:
        if o.get("code") == 43:
            o["data"] = ""
    return out


def bytes_in(section):
    return next(
        (o.get("data") or "" for o in section["subnet4"][0].get("option-data") or [] if o.get("code") == 43), ""
    )


class Truth:
    """What the daemon HOLDS and does not show, kept beside the stateful fake: a `config-set` puts the bytes of its document there (Jen's documents carry none), a start or a reload the bytes of
    the file, and `config-get` answers "" either way. `erased` counts the times a `config-set` on the wire took bytes out."""

    def __init__(self, fake, clock):
        self.fake, self.clock, self.hidden, self.erased = fake, clock, "", 0
        answer = fake._answer

        def answered(command, arguments):
            before, brought = self.hidden, ""
            if command == "config-set" and isinstance(arguments.get(fake.key), dict):
                brought = bytes_in(arguments[fake.key])
                arguments = {fake.key: shown(arguments[fake.key])}
            reply = answer(command, arguments)
            if command == "config-set" and reply.get("result") == 0:
                self.erased += bool(before and not brought)
                self.hidden = brought
            return reply

        fake._answer = answered

    def another_program_sets(self, data):
        """A second writer's `config-set` of the document the daemon shows, with these bytes for the option (or none): the answer and the digest stay as they were. It comes later than
        a start's own first commit may (`BOOT_COMMIT_SECONDS`): a set inside that time is the registered limit, not this walk's subject."""
        self.clock.tick(3 * api.BOOT_COMMIT_SECONDS)
        self.fake.set_running(self.fake.running)
        self.hidden = data

    def kea_writes_its_file(self):
        """Kea's own `config-write`, by anybody: "" for the option whatever the daemon holds, and a new mtime."""
        self.fake.file = copy.deepcopy(self.fake.running)
        self.clock.seen_sha = self.clock._sha()
        self.clock.touch()

    def hand_edit(self, data):
        section = copy.deepcopy(self.fake.file)
        section["subnet4"][0]["option-data"] = [entry(data)]
        self.fake.file = section
        self.clock.seen_sha = self.clock._sha()
        self.clock.touch()

    def _takes_its_file(self):
        self.hidden = bytes_in(self.fake.file)
        self.fake.running = shown(self.fake.file)

    def restart(self):
        self.clock.restart()
        self.fake.pid += 1
        self._takes_its_file()

    def reload(self):
        self.clock.tick(3 * api.BOOT_COMMIT_SECONDS)
        self.clock.reload()
        self._takes_its_file()


@pytest.fixture
def kea(fake, server, store, monkeypatch):
    """A Live API server that Jen also reaches over SSH. Its daemon STARTED from its file, shows raw option 43 at subnet 1 with no value, and holds none; the file has none there either."""
    assert fake.running["subnet4"][0]["id"] == 1, "the sentences below name subnet 1"
    fake.running["subnet4"][0]["option-data"] = [entry()]
    fake.file = copy.deepcopy(fake.running)
    fake.host = world.host_reads_the_fakes_file(monkeypatch, fake, store, server_id=SID)
    clock = fake.host["clock"]
    clock.started = clock.loaded_at
    fake.truth = Truth(fake, clock)
    server["ssh_host"] = "10.0.0.5"
    return fake


def plan(server, lifetime=None):
    cfg, digest = api.read(server, "dhcp4", capture=False)
    candidate = copy.deepcopy(cfg)
    candidate["Dhcp4"]["valid-lifetime"] = lifetime or candidate["Dhcp4"].get("valid-lifetime", 4000) + 1
    return cfg, candidate, digest


def asked(server, lifetime=None):
    cfg, candidate, digest = plan(server, lifetime)
    return api.unreported_guard("dhcp4", cfg, candidate, server, digest=digest)


def jen_changes(server, kea, write=True):
    """A change of Jen's as the guard lets it through: THE sender of `config-set`, then Kea's `config-write`."""
    cfg, candidate, digest = plan(server)
    said = api.unreported_guard("dhcp4", cfg, candidate, server, digest=digest)
    if said:
        return said
    assert api._ok(api._set_until_answered(server, "dhcp4", candidate, digest))
    if write:
        kea.truth.kea_writes_its_file()
    return ""


class TestTheFileKeaWroteIsNoWitness:
    """PN."""

    @pytest.mark.parametrize(
        "summary",
        [
            "transport switched file -> api by admin",
            f"transport switched file -> api by admin{api.RENDERED_WHOLE}",
            "a change",
        ],
        ids=["a-switch-of-7.4.0", "a-switch-of-7.4.2", "an-ordinary-change"],
    )
    def test_bytes_an_earlier_release_saved_over_the_api_are_not_erased(self, kea, server, store, summary):
        """7.4.0 and 7.4.1 saved the bytes with `config-set`, and Kea's `config-write` put "" into the file. Whatever row Jen made of that file, it says nothing of the daemon. The third row
        is the gap of 7.4.2: only a SWITCH's file was doubted there, and the file of every ordinary change was believed."""
        kea.truth.another_program_sets(BYTES)
        kea.truth.kea_writes_its_file()
        sha = kea.host["sha"]({"Dhcp4": kea.file})
        store.record(SID, "dhcp4", {"Dhcp4": kea.file}, sha, summary, hash_kind="raw", source="rendering")
        kea.commands.clear()
        said = asked(server)
        assert said.startswith(NOBODY) and "nothing was sent" in said
        assert "has not started from its file since that file was last written" in said
        assert "or restart Kea on that host, which then runs what its file says" in said
        assert api.FILE_HAS_NONE.strip() in said, (
            "the file has no value there: the operator is told what a restart ends"
        )
        assert "config-set" not in kea.commands and kea.truth.hidden == BYTES and kea.truth.erased == 0

    def test_through_apply_nothing_is_sent(self, kea, server):
        kea.truth.another_program_sets(BYTES)
        kea.truth.kea_writes_its_file()
        kea.commands.clear()
        cfg, candidate, digest = plan(server)
        res = api.apply(server, "dhcp4", candidate, digest, "a change", before_cfg=cfg)
        assert (res["ok"], res["code"]) == (False, "guard") and res["detail"].startswith(NOBODY)
        assert "config-set" not in kea.commands and kea.truth.erased == 0

    def test_control_the_same_change_goes_where_the_daemon_started_from_that_file(self, kea, server):
        """The way out the sentence names: a restart. The daemon then runs what its file says, and the file says there is nothing."""
        kea.truth.another_program_sets(BYTES)
        kea.truth.kea_writes_its_file()
        kea.truth.restart()
        assert asked(server) == "" and kea.truth.hidden == ""
        assert api.stored_vouch(SID)["way"] == "start"

    def test_a_file_written_since_the_start_says_nothing_even_when_nothing_was_set(self, kea, server):
        kea.truth.kea_writes_its_file()
        assert "has not started from its file since that file was last written" in asked(server)

    def test_a_configuration_taken_since_the_start_ends_the_files_word(self, kea, server):
        """The file is older than the start, and somebody's `config-set` came after it: the file is what Kea started from, not what it holds."""
        kea.truth.another_program_sets(BYTES)
        said = asked(server)
        assert re.search(r"took a configuration \d+ s after it started, which Jen has no record of sending", said), said
        assert kea.truth.erased == 0

    def test_a_reload_is_not_a_start(self, kea, server):
        kea.truth.reload()
        assert "which Jen has no record of sending" in asked(server)

    @pytest.mark.parametrize("late,goes", [(api.BOOT_COMMIT_SECONDS, True), (api.BOOT_COMMIT_SECONDS + 1, False)])
    def test_the_first_commit_may_come_a_little_after_the_start(self, kea, server, late, goes):
        clock = kea.host["clock"]
        clock.started = clock.loaded_at - late
        assert (asked(server) == "") is goes

    def test_a_file_that_is_not_what_the_daemon_shows_is_not_its_witness(self, kea, server):
        """A `config-set` Kea answered 1 can leave the refused document in the daemon with `reload` untouched (F7): the clock alone is not the proof."""
        kea.running["valid-lifetime"] = 999
        assert "does not run what its file says" in asked(server)

    def test_what_only_the_daemon_runs_ends_the_files_word_too(self, kea, server):
        """(Q291) Another program's `config-set` in the first seconds after Kea's start brought an option of its own beside the bytes: everything the file says was still in the daemon, the file passed
        for what Kea holds, and the next change replaced the bytes with nothing and said success. Whole entries only: a single value more is read as in 7.4.3 (registered, CFG-017)."""
        kea.running.setdefault("option-data", []).append({"code": 42, "space": "dhcp4", "data": "10.0.0.9"})
        said = asked(server)
        assert "runs what its file does not hold (option 42)" in said, said

    def test_the_file_the_daemon_started_from_has_bytes(self, kea, server):
        kea.truth.hand_edit(BYTES)
        kea.truth.restart()
        said = asked(server)
        assert said.startswith(HELD) and kea.truth.hidden == BYTES

    def test_no_clock_from_the_host(self, kea, server):
        kea.host["clock"].has_op = False
        said = asked(server)
        assert "did not say when Kea started (that needs helper build 22)" in said
        assert "or update the helper on that host (Settings, Kea, SSH) and restart Kea there" in said

    def test_a_helper_that_is_new_enough_is_not_called_too_old(self, kea, server):
        """(Q291; reader A1, row A1-5) The helper answers no daemon numbers when Kea does not answer it, and when Kea's ages are below zero (its host's clock was set back). Neither is an
        old helper, and "that needs helper build 22" sent the operator to update one that was current."""
        clock = kea.host["clock"]
        clock.daemon, clock.helper_build = False, 28
        said = asked(server)
        assert said.startswith(NOBODY) and "that needs helper build" not in said
        assert "could not say when Kea started (Kea did not answer it, or the clock of that host was set back" in said
        assert (
            "update the helper" not in said
            and "or restart Kea on that host, which then runs what its file says" in said
        )

    def test_kea_dhcp6_needs_the_helper_that_reads_its_clock(self, kea, server, monkeypatch):
        """Build 22 answers kea-dhcp4's clock for a kea-dhcp6 file (Q282, T4): it is not kea-dhcp6's start."""
        monkeypatch.setattr(
            api._host,
            "read_config_proof",
            lambda s, svc, capture=True: (
                {"Dhcp6": {}},
                "x",
                {"helper_build": 22, "mtime": 1, "now": 100, "daemon": {"uptime": 50, "reload": 50}},
            ),
        )
        witness = api._Witness(server, "dhcp6", {"Dhcp6": {}}, "D")
        assert witness() is None and witness.why == "no-clock" and "helper build 23" in witness.why_not


class TestJensOwnSetIsTheWitness:
    def test_live_api_goes_on_change_after_change(self, kea, server):
        """What 7.4.2 used the file for. The first change is let through by the start; each later one by the set before it, although Kea has rewritten the file every time."""
        for _ in range(4):
            assert jen_changes(server, kea) == ""
        assert api.stored_vouch(SID)["way"] == "set" and kea.truth.erased == 0

    def test_another_programs_set_ends_it_though_the_digest_is_the_same(self, kea, server):
        """PT. The digest does not move with such bytes (F3, F8), so the digest alone would call this daemon Jen's."""
        assert jen_changes(server, kea) == ""
        digest = kea.digest()
        kea.truth.another_program_sets(BYTES)
        assert kea.digest() == digest
        said = jen_changes(server, kea)
        assert said.startswith(NOBODY) and kea.truth.hidden == BYTES and kea.truth.erased == 0

    def test_control_without_that_set_the_change_goes(self, kea, server):
        assert jen_changes(server, kea) == "" and jen_changes(server, kea) == ""

    def test_a_restart_on_a_file_with_bytes_ends_it(self, kea, server):
        assert jen_changes(server, kea) == ""
        kea.truth.hand_edit(BYTES)
        kea.truth.restart()
        assert jen_changes(server, kea).startswith(HELD) and kea.truth.erased == 0

    def test_a_reload_ends_it(self, kea, server):
        """Investigation logging reloads Kea's file: nobody knows until Kea is restarted or Jen has set a configuration again (registered under CFG-017)."""
        assert jen_changes(server, kea) == ""
        kea.truth.reload()
        assert jen_changes(server, kea).startswith(NOBODY)

    def test_a_server_with_no_ssh_goes_on_after_its_own_set(self, kea, server):
        assert jen_changes(server, kea) == ""
        server.pop("ssh_host")
        assert asked(server) == ""

    def test_control_a_server_with_no_ssh_and_no_set_of_jens(self, kea, server):
        server.pop("ssh_host")
        assert "Jen has no SSH host for this server and cannot look in Kea's file" in asked(server)

    def test_bytes_in_the_file_are_lost_by_the_write_that_follows(self, kea, server):
        """The daemon's answer is whole, and the file was given the bytes by hand since: `config-write` would replace them."""
        assert jen_changes(server, kea) == ""
        kea.truth.hand_edit(BYTES)
        assert asked(server).startswith(HELD)

    def test_control_a_settlement_that_writes_no_file_does_not_ask_the_file(self, kea, server):
        assert jen_changes(server, kea) == ""
        kea.truth.hand_edit(BYTES)
        cfg, digest = api.read(server, "dhcp4", capture=False)
        assert api._settlement_loss(server, "dhcp4", cfg, digest=digest, writes=False) == ("", [])
        assert api._settlement_loss(server, "dhcp4", cfg, digest=digest, writes=True)[0].startswith(HELD)

    def test_a_file_that_cannot_be_read_is_not_an_empty_one(self, kea, server, monkeypatch):
        assert jen_changes(server, kea) == ""
        monkeypatch.setattr(api._host, "read_config_versioned", lambda *a, **k: (None, None))
        assert "could not be read (check the SSH connection)" in asked(server)

    @pytest.mark.parametrize(
        "apart,same", [(0, True), (api.VOUCH_SLACK_SECONDS, True), (api.VOUCH_SLACK_SECONDS + 1, False)]
    )
    def test_one_commit_read_twice(self, kea, server, monkeypatch, apart, same):
        server.pop("ssh_host")
        cfg, digest = api.read(server, "dhcp4", capture=False)
        api._store_vouch(server, "dhcp4", digest, 1000.0, "set")
        monkeypatch.setattr(api, "_committed_at", lambda s, svc: 1000.0 + apart)
        assert (api._Witness(server, "dhcp4", cfg, digest)() is True) is same

    def test_a_refusal_over_another_programs_set_stays_one(self, kea, server):
        """QW (`pass/q290/O/GATE-2.md` item 3, on real Kea): a change refused over another program's set was let through on a later press and erased the value, because the reading of a commit
        by the clock moves by up to a second. (Q291, RF) A record 7.4.4 writes names the commit by Kea's own numbers, which do not move: every press is refused, and the record is gone."""
        assert jen_changes(server, kea) == ""
        kea.truth.another_program_sets(BYTES)
        for _press in range(3):
            assert jen_changes(server, kea).startswith(NOBODY)
        assert api.stored_vouch(SID) is None and kea.truth.hidden == BYTES and kea.truth.erased == 0

    def test_a_reading_later_than_a_record_with_no_numbers_of_keas_takes_it_away(self, kea, server, monkeypatch):
        """(Q291, RF; reader A1, row A1-1) A record 7.4.3 wrote has only a moment of Jen's clock, and is compared as 7.4.3 compared it: a reading LATER than the slack is a commit since, and
        the record goes, so that the next reading (which can move by a second) cannot let through what this one refused. The refusal says what Jen read and that it cannot tell a commit
        from a clock."""
        server.pop("ssh_host")
        cfg, digest = api.read(server, "dhcp4", capture=False)
        api._store_vouch(server, "dhcp4", digest, 1000.0, "set")
        readings = iter([1000.0 + api.VOUCH_SLACK_SECONDS + 1.3, 1000.0])
        monkeypatch.setattr(api, "_committed_at", lambda s, svc: next(readings))
        first = api._Witness(server, "dhcp4", cfg, digest)
        assert first() is None and "Jen cannot tell which" in first.why_not
        assert api.stored_vouch(SID) is None
        assert api._Witness(server, "dhcp4", cfg, digest)() is None

    def test_control_a_slow_answer_to_jens_own_set_keeps_the_record(self, kea, server, monkeypatch):
        """QW's control: a reading EARLIER than the record is Jen's own set answered late. It is refused, and the record stays for the reading that agrees."""
        server.pop("ssh_host")
        cfg, digest = api.read(server, "dhcp4", capture=False)
        api._store_vouch(server, "dhcp4", digest, 1000.0, "set")
        readings = iter([1000.0 - api.VOUCH_SLACK_SECONDS - 0.5, 1000.0])
        monkeypatch.setattr(api, "_committed_at", lambda s, svc: next(readings))
        assert api._Witness(server, "dhcp4", cfg, digest)() is None
        assert api.stored_vouch(SID) is not None
        assert api._Witness(server, "dhcp4", cfg, digest)() is True

    def test_through_the_guard_the_second_press_is_refused_too(self, kea, server, monkeypatch):
        """QW through the road a page takes: Jen's change, another program's bytes, and presses on which the clock would read the commit inside the slack. (Q291, RF) The clock is not asked."""
        assert jen_changes(server, kea) == ""
        record = api.stored_vouch(SID)["committed"]
        kea.truth.another_program_sets(BYTES)
        monkeypatch.setattr(api, "_committed_at", lambda s, svc: record)
        for _press in range(3):
            assert jen_changes(server, kea).startswith(NOBODY)
        assert kea.truth.hidden == BYTES and kea.truth.erased == 0

    @pytest.mark.parametrize(
        "sent, read, goes",
        [
            (990.0, 991.0, True),  # the answer came 10 s after the set went out, and Kea committed in the first second
            (990.0, 999.5, True),
            (
                None,
                991.0,
                False,
            ),  # the control: a record with no send time is judged by the answer's moment, as 7.4.3 was before this
            (
                990.0,
                990.0 - api.VOUCH_SLACK_SECONDS - 1,
                False,
            ),  # a commit from before the set went out is not that set
            (990.0, 1000.0 + api.VOUCH_SLACK_SECONDS + 1, False),
        ],
        ids=["a-slow-answer", "a-slow-set", "control-no-send-time", "before-the-set", "after-the-answer"],
    )
    def test_a_set_answered_late_is_still_jens_own(self, kea, server, monkeypatch, sent, read, goes):
        """QZ (`pass/q290/O/GATE-3.md`, a real Kea whose answer was held 5 s): the commit is between the moment the set went out and the moment its answer was read."""
        server.pop("ssh_host")
        cfg, digest = api.read(server, "dhcp4", capture=False)
        api._store_vouch(server, "dhcp4", digest, 1000.0, "set", sent)
        monkeypatch.setattr(api, "_committed_at", lambda s, svc: read)
        assert (api._Witness(server, "dhcp4", cfg, digest)() is True) is goes

    def test_the_sender_records_when_the_set_went_out(self, kea, server, monkeypatch):
        """QZ through THE sender: Kea's answer takes five seconds, and the next change goes although the daemon's commit reads four seconds before the answer."""
        clock = iter(range(1000, 100000, 5))
        monkeypatch.setattr(api, "_now", lambda: float(next(clock)))
        assert jen_changes(server, kea) == ""
        record = api.stored_vouch(SID)
        assert record["way"] == "set" and record["committed"] - record["sent"] == 5.0, record
        monkeypatch.setattr(api, "_committed_at", lambda s, svc: record["sent"] + 1.0)
        assert jen_changes(server, kea) == "" and kea.truth.erased == 0

    def test_a_record_of_another_digest_says_nothing(self, kea, server, monkeypatch):
        server.pop("ssh_host")
        cfg, digest = api.read(server, "dhcp4", capture=False)
        api._store_vouch(server, "dhcp4", "0" * 64, 1000.0, "set")
        monkeypatch.setattr(api, "_committed_at", lambda s, svc: 1000.0)
        assert api._Witness(server, "dhcp4", cfg, digest)() is None

    def test_a_daemon_that_does_not_say_when_it_committed(self, kea, server, monkeypatch):
        server.pop("ssh_host")
        cfg, digest = api.read(server, "dhcp4", capture=False)
        api._store_vouch(server, "dhcp4", digest, 1000.0, "set")
        monkeypatch.setattr(api, "_committed_at", lambda s, svc: None)
        assert api._Witness(server, "dhcp4", cfg, digest)() is None

    def test_without_the_digest_of_the_read_nobody_knows(self, kea, server):
        assert jen_changes(server, kea) == ""
        cfg, _digest = api.read(server, "dhcp4", capture=False)
        assert "was not read together with its digest" in api.unreported_guard("dhcp4", cfg, cfg, server)


class TestTheRecordItself:
    """The REAL `_store_vouch`, `stored_vouch` and `_forget_vouch` over a settings table of this test's own: every other test here reads a stand-in for them."""

    def test_what_is_written_is_what_is_read(self, monkeypatch):
        from jen.models import user

        monkeypatch.undo()  # the stand-ins this file's fixtures put in for the three functions go: the real ones are under test
        table = {}
        monkeypatch.setattr(user, "get_global_setting", lambda key, default=None: table.get(key, default))
        monkeypatch.setattr(user, "set_global_setting", lambda key, value: table.__setitem__(key, value) or True)
        server = {"id": 7}
        assert api._store_vouch(server, "dhcp6", "d" * 64, 1000.0004, "set", 990.0)
        assert list(table) == [api.vouch_key(7, "dhcp6")]
        record = api.stored_vouch(7, "dhcp6")
        assert (record["digest"], record["committed"], record["sent"], record["way"]) == (
            "d" * 64,
            1000.0,
            990.0,
            "set",
        )
        assert api.stored_vouch(7, "dhcp4") is None, "one record for each daemon"
        api._store_vouch(server, "dhcp6", "d" * 64, 1000.0, "start")
        assert "sent" not in api.stored_vouch(7, "dhcp6"), "a start has no moment it went out"
        api._store_vouch(server, "dhcp6", "d" * 64, 1000.0, "set", 1003.0)
        assert api.stored_vouch(7, "dhcp6")["sent"] == 1000.0, (
            "a clock that stepped back never puts the set after its answer"
        )
        api._forget_vouch(server, "dhcp6")
        assert api.stored_vouch(7, "dhcp6") is None


class TestTheSenderVouches:
    def test_a_document_that_brings_bytes_takes_the_record_away(self, kea, server):
        assert jen_changes(server, kea) == "" and api.stored_vouch(SID) is not None
        doc = {"Dhcp4": copy.deepcopy(kea.running)}
        doc["Dhcp4"]["subnet4"][0]["option-data"] = [entry(BYTES)]
        api._vouch_the_set(server, "dhcp4", doc, {"result": 0, "arguments": {"hash": "A" * 64}})
        assert api.stored_vouch(SID) is None

    def test_an_answer_with_no_digest_takes_the_record_away(self, kea, server):
        assert jen_changes(server, kea) == ""
        api._vouch_the_set(server, "dhcp4", {"Dhcp4": kea.running}, {"result": 0, "arguments": {}})
        assert api.stored_vouch(SID) is None

    def test_a_refused_set_records_nothing(self, kea, server):
        cfg, candidate, digest = plan(server)
        kea.set_fails = "refused"
        assert not api._ok(api._set_until_answered(server, "dhcp4", candidate, digest))
        assert api.stored_vouch(SID) is None

    def test_one_sender_and_one_place_that_vouches(self):
        """`_cmd(..., "config-set"` is written once under jen/ and plugins/, and the vouch is made there and nowhere else: a second sender would be a set nobody vouched for."""
        sends, vouches = [], []
        for path in [*ROOT.glob("jen/**/*.py"), *ROOT.glob("plugins/**/*.py")]:
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for fn in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
                for call in [n for n in ast.walk(fn) if isinstance(n, ast.Call)]:
                    name = getattr(call.func, "id", getattr(call.func, "attr", ""))
                    if name in ("_cmd", "kea_command") and any(
                        isinstance(a, ast.Constant) and a.value == "config-set" for a in call.args
                    ):
                        sends.append((path.name, fn.name))
                    if name == "_vouch_the_set":
                        vouches.append((path.name, fn.name))
        assert sends == [("kea_api_config.py", "_set_until_answered")]
        assert vouches == [("kea_api_config.py", "_set_until_answered")]

    def test_the_names_of_7_4_2_are_gone(self):
        source = (ROOT / "jen/services/kea_api_config.py").read_text(encoding="utf-8")
        for name in ("_DaemonFile", "_rendered_blind", "_SWITCH_ROW"):
            assert name not in source, name

    def test_every_caller_says_what_the_act_replaces(self):
        """`unreported_guard` outside its module is given the digest of the read (a `config-set`), or `over="file"` (a `config-write`): a caller with neither would be told "nobody knows" for ever."""
        found = []
        for path in ROOT.glob("jen/**/*.py"):
            if path.name == "kea_api_config.py":
                continue
            for call in [n for n in ast.walk(ast.parse(path.read_text(encoding="utf-8"))) if isinstance(n, ast.Call)]:
                if getattr(call.func, "attr", "") == "unreported_guard":
                    found.append((path.name, sorted(k.arg for k in call.keywords)))
        # (Q290, PU) four in the switch: its two writes, and the same two questions asked before it settles a waiting change
        assert sorted(found) == [("kea_changeset.py", ["digest"])] + [("kea_transport_switch.py", ["over"])] * 4


class TestWhatAPutBackLeavesOut:
    """QC, first part: the put-back sends the previous configuration as Kea reports it, and what that leaves out is asked BEFORE the change is sent."""

    def _deletes_the_option(self, kea, server):
        kea.truth.hand_edit(BYTES)
        kea.truth.restart()
        cfg, digest = api.read(server, "dhcp4", capture=False)
        candidate = copy.deepcopy(cfg)
        candidate["Dhcp4"]["subnet4"][0]["option-data"] = []
        return cfg, candidate, digest

    def test_after_a_refused_write(self, kea, server):
        cfg, candidate, digest = self._deletes_the_option(kea, server)
        kea.write_fails = "unable to open file /etc/kea/kea-dhcp4.conf for writing"
        res = api.apply(server, "dhcp4", candidate, digest, "x", before_cfg=cfg)
        assert (res["ok"], res["code"]) == (False, "write-failed"), res
        assert (
            f"; Jen applied the previous configuration again, without the bytes of {WHAT}, which Kea had not reported: restart Kea on that host, which reloads its file"
            in res["detail"]
        )

    def test_after_a_refused_set(self, kea, server):
        cfg, candidate, digest = self._deletes_the_option(kea, server)
        kea.set_fails = "refused"
        res = api.apply(server, "dhcp4", candidate, digest, "x", before_cfg=cfg)
        assert (
            f"Jen applied the previous configuration again, without the bytes of {WHAT}, which Kea had not reported"
            in res["detail"]
        )

    def test_control_nothing_is_said_where_nothing_was_held(self, kea, server):
        cfg, digest = api.read(server, "dhcp4", capture=False)
        candidate = copy.deepcopy(cfg)
        candidate["Dhcp4"]["subnet4"][0]["option-data"] = []
        kea.write_fails = "unable to open file"
        res = api.apply(server, "dhcp4", candidate, digest, "x", before_cfg=cfg)
        assert res["code"] == "write-failed" and "without the bytes" not in res["detail"]


# ── the walk: every order of the things that happen to a daemon and its file ───────────────────────────────────────────────────────

STEPS = (
    "jen",
    "jen-no-write",
    "another-bytes",
    "another-none",
    "kea-writes",
    "hand-bytes",
    "hand-none",
    "restart",
    "reload",
)


def walk(kea, server, seed, steps=14):
    """One seeded walk. The model beside it says who may know: the daemon's last commit was Jen's own set, or its start from a file not written since. I1: Jen never takes bytes out of the
    daemon, nor bytes out of the file by the write that follows. I2: where somebody knows and nothing would be lost, the change goes (a guard that refuses everything would pass I1)."""
    rng, truth = random.Random(seed), kea.truth
    last, file_since_start, log = "start", False, []
    for _ in range(steps):
        step = rng.choice(STEPS)
        log.append(step)
        if step == "another-bytes":
            truth.another_program_sets(BYTES)
            last = "another"
        elif step == "another-none":
            truth.another_program_sets("")
            last = "another"
        elif step == "kea-writes":
            truth.kea_writes_its_file()
            file_since_start = True
        elif step in ("hand-bytes", "hand-none"):
            truth.hand_edit(BYTES if step == "hand-bytes" else "")
            file_since_start = True
        elif step == "restart":
            truth.restart()
            last, file_since_start = "start", False
        elif step == "reload":
            truth.reload()
            last = "reload"
        else:
            hidden, in_file = truth.hidden, bytes_in(kea.file)
            knows = last == "jen" or (last == "start" and not file_since_start)
            said = jen_changes(server, kea, write=step == "jen")
            assert truth.erased == 0, f"I1 seed {seed}: bytes were taken out of the daemon after {log}"
            if not said:
                assert not hidden and not in_file, (
                    f"I1 seed {seed}: sent over bytes ({hidden!r}, file {in_file!r}) after {log}"
                )
                last = "jen"
                file_since_start = file_since_start or step == "jen"
            assert (said == "") is (knows and not hidden and not in_file), f"I2 seed {seed}: {said!r} after {log}"
    return log


class TestTheWalk:
    @pytest.mark.parametrize("seed", range(40))
    def test_no_order_of_events_takes_a_value(self, kea, server, seed):
        walk(kea, server, seed)

    def test_it_goes_red_without_the_commit_time(self, kea, server, monkeypatch):
        """The mutation check: a vouch that is believed whenever the digest agrees erases another program's bytes on some walk. (Q291, RF) The commit is named by Kea's own numbers."""
        monkeypatch.setattr(api, "_same_commit", lambda record, status: status is not None)
        with pytest.raises(AssertionError, match="I1|I2"):
            for seed in range(40):
                kea.truth.restart()
                walk(kea, server, seed)

    def test_it_goes_red_when_a_file_kea_wrote_is_believed(self, kea, server, monkeypatch):
        """The mutation check of PN itself: the file's word taken although it was written after the start."""
        real = api._host.read_config_proof

        def old_file(*a, **k):
            cfg, sha, times = real(*a, **k)
            return cfg, sha, dict(times, mtime=0, daemon=dict(times["daemon"], reload=times["daemon"]["uptime"]))

        monkeypatch.setattr(api._host, "read_config_proof", old_file)
        with pytest.raises(AssertionError, match="I1|I2"):
            for seed in range(40):
                kea.truth.restart()
                walk(kea, server, seed)


class TestTheReadersOfADocument:
    def test_brings_and_asked(self):
        section = {"subnet4": [{"id": 1, "option-data": [entry()]}, {"id": 2, "option-data": [entry(BYTES)]}]}
        assert [(x.where, x.why) for x in opts.asked(section)] == [("subnet 1", "unknown")]
        assert [(x.where, x.why) for x in opts.brings(section)] == [("subnet 2", "undefined")]

    def test_a_witness_that_says_the_answer_is_whole(self):
        section = {"subnet4": [{"id": 1, "option-data": [entry()]}]}
        assert opts.losses(section, section, "v4", lambda: True) == []
        assert [x.why for x in opts.losses(section, section, "v4", lambda: None)] == ["unknown"]

    def test_said_by(self):
        section = {
            "subnet4": [
                {"id": 1, "option-data": [entry()]},
                {"id": 2, "option-data": [entry()]},
                {"id": 3, "option-data": [entry()]},
            ]
        }
        file = {"subnet4": [{"id": 1, "option-data": [entry(BYTES)]}, {"id": 2, "option-data": [entry()]}]}
        lost = opts.asked(section)
        assert opts.said_by(file, section, lost) == {
            ("subnet 1", 43): True,
            ("subnet 2", 43): False,
            ("subnet 3", 43): None,
        }
        assert set(opts.said_by(None, section, lost).values()) == {None}

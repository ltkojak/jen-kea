# ruff: noqa: F811 - the fixtures are imported from the API tests and asked for by name
"""Q291, lane O (CFG-017; rows RJ, RF and RE of the pass on 7.4.3): three places where the witness of what a daemon HOLDS was not heeded, was lost, or was never asked.

RJ. Where nobody knew, a sub-option at the option's own level was taken as the reason Kea shows no value. Kea serves the option's own bytes and its sub-options together, so the next change
    erased the bytes and said success. The witness is heeded now, whatever stands beside the option.
RF. The daemon's last commit was named by a moment of Jen's clock. One answer three seconds late, or two hosts whose clocks moved three seconds apart, deleted the record, and the server took no
    change until Kea restarted. A commit is named by Kea's own numbers now (`pid`, `uptime - reload` of one `status-get`: `pass/q291/k/FACTS.md`).
RE. Turning investigation logging on reloads Kea's file, which ended a value only the running Kea held, with "investigation logging on" and no word of it. The turn-on asks the witness first,
    and a reload Jen itself made is recorded, so that logging does not leave the server refusing changes.

The fakes are those of `tests/test_q290_o_witness.py`: the daemon HOLDS bytes it does not show (`Truth`), so "a value was erased" is observed. Each test names its control.
"""

import ast
import copy
import pathlib

import pytest

from jen.services import dhcp_options as opts
from jen.services import kea_api_config as api
from jen.services import unreported_keep as keep
from tests.test_kea_api_config import (  # noqa: F401  (fixtures)
    SID,
    fake,
    file_proof_follows_the_read,
    probes,
    refusal,
    server,
    store,
)
from tests.test_q290_o_witness import (  # noqa: F401  (the fixture `kea`, and the daemon that holds what it does not show)
    BYTES,
    HELD,
    NOBODY,
    asked,
    entry,
    jen_changes,
    kea,
    plan,
)
from tests.test_q290_o_witness import shown as shown_as_kea_reports

ROOT = pathlib.Path(__file__).resolve().parent.parent
SUB = {"code": 6, "csv-format": False, "data": "08", "space": "vendor-encapsulated-options-space"}


def with_sub(kea):
    """The layout of row RJ: option 43 with no value shown AND one of its own sub-options, at subnet 1, in the daemon and in its file."""
    for section in (kea.running, kea.file):
        section["subnet4"][0]["option-data"] = [entry(), copy.deepcopy(SUB)]
    kea.host["clock"].seen_sha = kea.host["clock"]._sha()
    return kea


STAT = "subnet[1].total-addresses"


def made_now(server, service="dhcp4"):
    """What Jen reads right after its own `config-reload` (`_daemon_step`): the daemon's last commit, which nobody can sign."""
    return api.reload_made_now(server, service)


def signed_now(kea):
    """What Jen has from the Kea host's helper right after the host's own reload, where Kea's log says it was the only one."""
    return api.reload_made(host_says(kea))


def host_says(kea, signed=True) -> dict:
    """The `commit` the Kea host's helper (build 28) reads right after its own reload and keeps beside `restored_at`. `signed` False: it cannot say that the reload was the only
    configuration Kea took (a daemon that logs to no file)."""
    clock = kea.host["clock"]
    said = {
        "pid": kea.pid,
        "uptime": clock.t - clock.started,
        "reload": clock.t - clock.loaded_at,
        "now": clock.t,
    }
    return dict(said, **({"stat": {"name": STAT, "time": clock.stat_time()}} if signed else {"author": False}))


def another_program_sets_at_once(kea, data=BYTES, seconds=1):
    """Another program's `config-set` a moment after a reload: what Kea shows and its digest stay as they were, the daemon holds `data`, and its last commit is `seconds` younger than the
    reload: with 0 it has the reload's own number (Kea counts whole seconds), and only the statistic's time is another."""
    clock = kea.host["clock"]
    reloaded_at = clock.loaded_at
    kea.set_running(kea.running)
    kea.truth.hidden = data
    clock.loaded_at = reloaded_at + seconds


def restarted_in_its_container(kea, data=BYTES):
    """The file changed by hand and Kea restarted where the `pid` repeats (FACTS K5): a new start that has the numbers of the one before."""
    pid = kea.pid
    kea.truth.hand_edit(data)
    kea.truth.restart()
    kea.pid = pid
    return kea


def left_by_an_earlier_release(kea, hidden=BYTES):
    """What 7.4.0 left: the daemon holds bytes it does not show, Kea has written its file since it started (so the file says "" and is no witness), and Jen has no record."""
    kea.truth.kea_writes_its_file()
    kea.truth.hidden = hidden
    return kea


class TestASubOptionBesideItExplainsNothing:
    """RJ."""

    def test_the_bytes_are_not_erased(self, kea, server):
        left_by_an_earlier_release(with_sub(kea))
        kea.commands.clear()
        said = asked(server)
        assert said.startswith(NOBODY) and "nothing was sent" in said
        assert api.SUBS_STAY in said and api.SUBS_RESTART in said
        assert "delete it on the Options page" not in said, "deleting the option would stop its sub-options"
        cfg, candidate, digest = plan(server)
        res = api.apply(server, "dhcp4", candidate, digest, "a change", before_cfg=cfg)
        assert (res["ok"], res["code"]) == (False, "guard")
        assert "config-set" not in kea.commands and kea.truth.hidden == BYTES and kea.truth.erased == 0

    def test_control_the_same_option_alone_was_refused_before(self, kea, server):
        """The control of the pass's own table: 43 with no sub-option was refused by 7.4.3 too. The row above is the one it let through."""
        left_by_an_earlier_release(kea)
        assert asked(server).startswith(NOBODY) and api.SUBS_STAY not in asked(server)

    def test_the_way_out_works_and_the_sub_option_stays(self, kea, server):
        """The refusal says: restart Kea, which then runs what its file says. After it the change goes, the sub-option is still sent, and nothing was erased by Jen."""
        left_by_an_earlier_release(with_sub(kea))
        assert asked(server).startswith(NOBODY)
        kea.truth.restart()
        assert jen_changes(server, kea) == ""
        assert SUB in kea.running["subnet4"][0]["option-data"] and kea.truth.erased == 0

    def test_a_start_from_a_file_with_bytes_beside_the_sub_option(self, kea, server):
        """The first row of the pass's table: the bytes stood in Kea's file. The file the daemon started from says so, and the change is refused for bytes, not for doubt."""
        with_sub(kea)
        kea.file["subnet4"][0]["option-data"][0]["data"] = BYTES
        kea.host["clock"].seen_sha = kea.host["clock"]._sha()
        kea.truth.restart()
        assert kea.truth.hidden == BYTES
        said = asked(server)
        assert said.startswith(HELD) and kea.truth.erased == 0
        # (reader A1, row A1-3) and the way is not a page's delete, which would stop the sub-option
        assert api.SUBS_HELD in said and "elete that option on the Options page" not in said.replace(api.SUBS_HELD, "")

    @pytest.mark.parametrize("old", [True, False], ids=["an-old-helper", "a-new-one"])
    def test_a_file_that_cannot_be_read_and_a_helper_that_does_not_say(self, kea, server, monkeypatch, old):
        """The two other reasons nobody knows, beside a sub-option: neither is sent to a page's delete either. The helper is to be updated only where it is too old (reader B1)."""
        left_by_an_earlier_release(with_sub(kea))
        clock = kea.host["clock"]
        if old:
            clock.has_op = False
        else:
            clock.daemon, clock.helper_build = False, 28
        said = asked(server)
        assert said.startswith(NOBODY) and api.SUBS_STAY in said
        assert ("Update the helper on that host (Settings, Kea, SSH), restart Kea there" in said) is old
        assert (api.SUBS_RESTART in said) is not old
        monkeypatch.setattr(api._host, "read_config_proof", lambda s, svc, capture=True: (None, None, None))
        said = asked(server)
        assert said.startswith(NOBODY) and f"{api.SUBS_STAY} Try again when the file can be read." in said
        assert kea.truth.erased == 0

    def test_a_layout_jen_has_vouched_goes_on(self, kea, server):
        """The ordinary layout (sub-options only): after a start from a file that has no bytes there, change after change goes, as it did."""
        with_sub(kea)
        for _ in range(3):
            assert jen_changes(server, kea) == ""
        assert kea.truth.erased == 0

    def test_a_server_with_no_ssh_is_told_the_way_that_keeps_the_layout(self, kea, server):
        left_by_an_earlier_release(with_sub(kea))
        server.pop("ssh_host")
        said = asked(server)
        assert said.startswith(NOBODY) and api.SUBS_NO_SSH in said and kea.truth.erased == 0

    def test_several_such_places_are_sent_to_the_restart_too(self, kea, server):
        left_by_an_earlier_release(with_sub(kea))
        for section in (kea.running, kea.file):
            section["option-data"] = [entry(), copy.deepcopy(SUB)]
        kea.truth.kea_writes_its_file()
        said = asked(server)
        assert api.SUBS_RESTART in said and "switch this server to File over SSH" not in said

    def test_a_restore_onto_the_file_keeps_the_files_bytes_beside_a_sub_option(self):
        """R4 of the pass: `unreported_keep` asked `losses` with no witness, the entry was dropped for its sub-option, and the file's bytes were replaced by ""."""
        revision = {"Dhcp4": {"subnet4": [{"id": 1, "subnet": "10.0.0.0/24", "option-data": [entry(), dict(SUB)]}]}}
        on_host = copy.deepcopy(revision)
        on_host["Dhcp4"]["subnet4"][0]["option-data"][0] = {"code": 43, "csv-format": False, "data": BYTES}
        out, kept = keep.keep(revision, on_host, "dhcp4")
        assert out["Dhcp4"]["subnet4"][0]["option-data"][0]["data"] == BYTES and len(kept) == 1
        assert out["Dhcp4"]["subnet4"][0]["option-data"][1] == SUB
        assert keep.named(revision, "dhcp4") == "option 43 at subnet 1"

    def test_the_loss_says_that_sub_options_stand_beside_it(self):
        doc = {"subnet4": [{"id": 1, "option-data": [entry(), dict(SUB)]}]}
        (loss,) = opts.losses(doc, doc, "v4")
        assert (loss.why, loss.with_subs) == ("unknown", True)
        (alone,) = opts.losses(
            {"subnet4": [{"id": 1, "option-data": [entry()]}]}, {"subnet4": [{"id": 1, "option-data": [entry()]}]}
        )
        assert (alone.why, alone.with_subs) == ("unknown", False)

    def test_the_sub_options_account_for_it_only_where_the_daemon_is_known_not_to_show_it(self):
        """The one case the sub-options still explain: a layout being WRITTEN, at a place where the daemon shows no such option. Everywhere that cannot be said, the witness decides."""

        def nobody():
            return None

        candidate = {"subnet4": [{"id": 1, "option-data": [entry(), dict(SUB)]}]}
        writing = {"subnet4": [{"id": 1, "option-data": [dict(SUB)]}]}
        assert opts.losses(writing, candidate, "v4", nobody) == [], "the control: the daemon shows no option 43 there"
        # the running configuration was not read
        (unread,) = opts.losses(None, candidate, "v4", nobody)
        assert (unread.why, unread.with_subs) == ("unknown", True)
        # the candidate's place is one nothing names (a subnet with no id)
        nameless = {"subnet4": [{"subnet": "10.9.0.0/24", "option-data": [entry(), dict(SUB)]}]}
        (there,) = opts.losses(writing, nameless, "v4", nobody)
        assert (there.why, there.with_subs) == ("unknown", True)
        # the daemon shows the option with no value at a place nothing names: it may be this one
        shows = {"subnet4": [writing["subnet4"][0], {"subnet": "10.9.0.0/24", "option-data": [entry()]}]}
        (maybe,) = opts.losses(shows, candidate, "v4", nobody)
        assert (maybe.why, maybe.with_subs) == ("unknown", True)
        # a `never-send` entry without data is not an option shown with no value (Q289, NF)
        never = {"subnet4": [{"id": 1, "option-data": [{"code": 43, "never-send": True}, dict(SUB)]}]}
        assert opts.losses(never, candidate, "v4", nobody) == []


class TestACommitIsNamedByKeasOwnNumbers:
    """RF."""

    def test_the_record_names_the_commit(self, kea, server):
        kea.commands.clear()
        assert jen_changes(server, kea) == ""
        record = api.stored_vouch(SID)
        status = api._status(server, "dhcp4")
        assert (record["way"], record["pid"], record["commit"]) == ("set", status["pid"], status["commit"])
        assert kea.commands[kea.commands.index("config-set") + 1] == "status-get", "asked at once, before anything else"

    def test_a_server_with_no_such_option_is_sent_what_7_4_3_sent_it(self, kea, server):
        """The numbers are asked for only where the document has an option the daemon will show with no value. The sequence for every other server is held, unchanged from 7.4.3, by
        `tests/test_kea_api_config.py::TestApplyInOrder`, `tests/test_q282_transport6.py::TestApplyInOrder` and `tests/test_q252_b.py::TestStatusGetIsNeverAsked`; this is the same on the
        daemon of these tests, with its control beside it (the test above)."""
        for section in (kea.running, kea.file):
            section["subnet4"][0]["option-data"] = []
        kea.host["clock"].seen_sha = kea.host["clock"]._sha()
        kea.commands.clear()
        assert jen_changes(server, kea) == ""
        after = kea.commands[kea.commands.index("config-set") + 1 :]
        assert "status-get" not in after, after
        assert "pid" not in (api.stored_vouch(SID) or {})

    @pytest.mark.parametrize("ahead", [3, -3, 3600, -3600], ids=["3s-ahead", "3s-behind", "1h-ahead", "1h-behind"])
    def test_jens_clock_plays_no_part(self, kea, server, monkeypatch, ahead):
        """Row RF, first half: Jen's clock three seconds ahead for one press deleted the record, and the next presses were refused until Kea restarted."""
        assert jen_changes(server, kea) == ""
        clock = kea.host["clock"]
        monkeypatch.setattr(api, "_now", lambda: float(clock.t + ahead))
        for _press in range(3):
            assert jen_changes(server, kea) == ""
        assert kea.truth.erased == 0

    def test_an_answer_that_comes_late_plays_no_part(self, kea, server, monkeypatch):
        """Row RF, second half: ONE `status-get` held three seconds. The daemon's ages both grow by the wait, and their difference does not."""
        assert jen_changes(server, kea) == ""
        clock, real = kea.host["clock"], api._cmd

        def slow(server_, service, command, *a, **k):
            if command == "status-get":
                clock.tick(4)
            return real(server_, service, command, *a, **k)

        monkeypatch.setattr(api, "_cmd", slow)
        for _press in range(3):
            assert jen_changes(server, kea) == ""

    def test_control_a_record_without_the_numbers_is_compared_by_the_clock_until_it_fits(
        self, kea, server, monkeypatch
    ):
        """The control of the two above, and the record 7.4.3 left: it has only a moment of Jen's clock. The first reading that fits gives it Kea's numbers, and Jen's clock plays no part
        from then on."""
        monkeypatch.setattr(api, "_status_of", lambda *a, **k: None)  # the record as 7.4.3 wrote it
        assert jen_changes(server, kea) == ""
        assert "pid" not in api.stored_vouch(SID)
        assert asked(server) == ""
        assert api._names_a_commit(api.stored_vouch(SID)), "the first reading that fits gives the record Kea's numbers"
        clock = kea.host["clock"]
        monkeypatch.setattr(api, "_now", lambda: float(clock.t + 3600))
        assert asked(server) == ""

    def test_a_reading_later_than_such_a_record_takes_it_away_as_in_7_4_3(self, kea, server, monkeypatch):
        """Reader A1, row A1-1 ("refused, then sent"): another program sets the same document WITH bytes two Kea-seconds after Jen read its answer. The first press reads the commit 2.6 s
        after the record and refuses; kept, the record fit at the next press (2.0 s), and the bytes went with a success line. The record goes at the first press, as in 7.4.3 (QW), and the
        sentence says what Jen read and that it cannot tell a commit from a clock."""
        monkeypatch.setattr(api, "_status_of", lambda *a, **k: None)
        assert jen_changes(server, kea) == ""
        clock = kea.host["clock"]
        clock.loaded_at = int(api.stored_vouch(SID)["committed"]) + 2
        kea.truth.hidden = BYTES
        assert clock.t > clock.loaded_at
        monkeypatch.setattr(api, "_now", lambda: clock.t + 0.6)
        first = asked(server)
        assert first.startswith(NOBODY) and api.stored_vouch(SID) is None
        assert "names that change by the clock, and it does not fit" in first and "Jen cannot tell which" in first
        assert "before 7.4.4" not in first and "set them right" not in first
        monkeypatch.setattr(api, "_now", lambda: float(clock.t))
        assert jen_changes(server, kea).startswith(NOBODY)
        assert kea.truth.erased == 0 and kea.truth.hidden == BYTES

    def test_a_late_answer_does_not_take_such_a_record_away(self, kea, server, monkeypatch):
        """Row RF's first half, for a record without Kea's numbers: `status-get` answered four seconds late reads the commit as later than it was. The record stays, the press is refused,
        and the next answer that comes in time fits. (7.4.3 deleted the record, and the server took no change until Kea restarted.)"""
        monkeypatch.setattr(api, "_status_of", lambda *a, **k: None)
        assert jen_changes(server, kea) == ""
        clock, real = kea.host["clock"], api._committed_at

        def late(server_, service):
            at = real(server_, service)
            clock.tick(4)
            return at + 4

        monkeypatch.setattr(api, "_committed_at", late)
        assert asked(server).startswith(NOBODY) and api.stored_vouch(SID) is not None
        monkeypatch.setattr(api, "_committed_at", real)
        assert asked(server) == "" and api._names_a_commit(api.stored_vouch(SID))

    def test_a_record_gets_kea_numbers_only_when_two_readings_name_one_commit(self, kea, server, monkeypatch):
        """The commit compared by the clock must be the commit the numbers name: a daemon that committed between the two readings gives the record none."""
        monkeypatch.setattr(api, "_status_of", lambda *a, **k: None)
        assert jen_changes(server, kea) == ""
        real, moved = api._status, iter(range(100))

        def moving(server_, service):
            status = real(server_, service)
            return dict(status, commit=status["commit"] + next(moved))

        monkeypatch.setattr(api, "_status", moving)
        assert asked(server) == "" and "pid" not in api.stored_vouch(SID)

    def test_an_answer_that_does_not_come_is_never_the_same_commit(self, kea, server, monkeypatch):
        """The witness fails closed: with no answer to `status-get` the record vouches for nothing, and it is not taken away either."""
        assert jen_changes(server, kea) == ""
        monkeypatch.setattr(api, "_status", lambda s, svc: None)
        assert asked(server).startswith(NOBODY) and api.stored_vouch(SID) is not None

    def test_the_pid_is_part_of_the_name(self, kea, server):
        """On a host a restart is another process. A restart whose first commit happens to have the number of Jen's set is not that set."""
        clock = kea.host["clock"]
        clock.tick(60)
        assert jen_changes(server, kea) == ""
        record = api.stored_vouch(SID)
        assert record["commit"] > api.BOOT_COMMIT_SECONDS and "started" not in record
        assert not api._same_commit(record, {"pid": record["pid"] + 1, "commit": record["commit"]})
        kea.truth.hand_edit(BYTES)
        kea.truth.restart()  # the pid moves
        clock.loaded_at = clock.started + record["commit"]
        clock.t = clock.loaded_at + 5
        assert api._status(server, "dhcp4")["commit"] == record["commit"]
        cfg, digest = api.read(server, "dhcp4", capture=False)
        # (no file is read for a settlement: the record alone would decide)
        witness = api._Witness(server, "dhcp4", cfg, digest, writes=False)
        assert witness() is None and witness.why == "set-since"
        assert asked(server) != "" and kea.truth.erased == 0 and kea.truth.hidden == BYTES

    def test_one_reading_never_deletes_the_record(self, kea, server, monkeypatch):
        """A record goes only when a SECOND reading has also said that the daemon's last commit is another."""
        assert jen_changes(server, kea) == ""
        real, odd = api._status, iter([True])

        def once_another(server_, service):
            status = real(server_, service)
            return dict(status, commit=status["commit"] + 7) if next(odd, False) else status

        monkeypatch.setattr(api, "_status", once_another)
        assert asked(server).startswith(NOBODY)
        assert api.stored_vouch(SID) is not None
        assert asked(server) == ""

    def test_another_programs_set_takes_the_record_away_for_good(self, kea, server):
        assert jen_changes(server, kea) == ""
        kea.truth.another_program_sets(BYTES)
        assert asked(server).startswith(NOBODY) and api.stored_vouch(SID) is None
        assert asked(server).startswith(NOBODY) and kea.truth.erased == 0

    def test_a_restart_in_a_container_is_not_the_commit_of_a_set(self, kea, server):
        """FACTS K5: in a container the `pid` repeats. The record of a set still does not fit the new start, whose number is the start's own."""
        assert jen_changes(server, kea) == ""
        pid = kea.pid
        kea.truth.hand_edit(BYTES)
        kea.truth.restart()
        kea.pid = pid
        assert asked(server).startswith(HELD) and kea.truth.erased == 0

    def test_the_question_after_a_set_is_asked_again_and_then_given_up(self, kea, server, monkeypatch):
        calls = []
        monkeypatch.setattr(api, "_status", lambda s, svc: calls.append(1))
        assert api._status_of(server, "dhcp4", api._mono()) is None and len(calls) == api.STATUS_ATTEMPTS
        assert api._status_of(server, "dhcp4", None) is None and len(calls) == api.STATUS_ATTEMPTS

    def test_the_question_after_a_set_is_asked_until_it_is_answered(self, kea, server, monkeypatch):
        real, unanswered = api._status, iter([True, True])  # two questions go unanswered, and the third is answered
        monkeypatch.setattr(api, "_status", lambda s, svc: None if next(unanswered, False) else real(s, svc))
        sent = api._mono()
        kea.set_running(kea.running)
        assert api._status_of(server, "dhcp4", sent) is not None

    def test_a_commit_older_than_the_command_is_not_taken_for_it(self, kea, server):
        """The daemon's last commit must be no older than Jen's command, give or take the second that can turn (FACTS K4)."""
        clock = kea.host["clock"]
        sent = api._mono()
        clock.tick(5)
        assert api._status_of(server, "dhcp4", sent) is None, "the daemon committed nothing in those five seconds"
        sent = api._mono()
        kea.set_running(kea.running)
        assert api._status_of(server, "dhcp4", sent) is not None

    @pytest.mark.parametrize(
        "arguments",
        [
            None,
            {},
            {"pid": 9, "uptime": 50},
            {"pid": 9, "reload": 5},
            {"uptime": 50, "reload": 5},
            {"pid": 9, "uptime": 50, "reload": -2},
            {"pid": 9, "uptime": -3574, "reload": 0},
            {"pid": True, "uptime": 50, "reload": 5},
            {"pid": 9, "uptime": "50", "reload": 5},
        ],
        ids=[
            "none",
            "empty",
            "no-reload",
            "no-uptime",
            "no-pid",
            "reload-negative",
            "uptime-negative",
            "pid-bool",
            "text",
        ],
    )
    def test_numbers_that_name_nothing(self, arguments):
        """A negative age is what Kea answers after its host's clock was set back (FACTS K6): no name, so nobody knows."""
        assert api._commit_of(arguments) is None

    def test_the_numbers_of_one_answer(self):
        assert api._commit_of({"pid": 9, "uptime": 50, "reload": 5, "more": 1}) == {
            "pid": 9,
            "uptime": 50,
            "reload": 5,
            "commit": 45,
        }

    def test_the_real_record_carries_them_and_what_7_4_3_reads(self, monkeypatch):
        from jen.models import user

        monkeypatch.undo()  # the stand-ins of the fixtures go: the real three functions are under test
        table = {}
        monkeypatch.setattr(user, "get_global_setting", lambda key, default=None: table.get(key, default))
        monkeypatch.setattr(user, "set_global_setting", lambda key, value: table.__setitem__(key, value) or True)
        status = {"pid": 9, "uptime": 50, "reload": 5, "commit": 45}
        assert api._store_vouch({"id": 7}, "dhcp4", "d" * 64, 1000.0, "set", 990.0, status)
        record = api.stored_vouch(7, "dhcp4")
        assert (record["pid"], record["commit"]) == (9, 45) and api._names_a_commit(record)
        assert (record["committed"], record["sent"], record["digest"]) == (1000.0, 990.0, "d" * 64), "as 7.4.3 reads it"
        assert set(record) == {"at", "commit", "committed", "digest", "pid", "sent", "way"}, "the ages are not kept"
        stat = {"name": STAT, "time": "2026-12-31 07:18:27.000001"}
        assert api._store_vouch({"id": 7}, "dhcp4", "d" * 64, 1000.0, "reload", None, status, None, stat)
        held = api.stored_vouch(7, "dhcp4")
        assert held["stat"] == stat and set(held) == {"at", "commit", "committed", "digest", "pid", "stat", "way"}
        api._store_vouch({"id": 7}, "dhcp4", "d" * 64, 1000.0, "set", 990.0)
        assert not api._names_a_commit(api.stored_vouch(7, "dhcp4"))


class TestAStartIsNamedByItsSecond:
    """Reader A1, row A1-2 (a P1 this Q had made): a record of a START was `{pid, commit 0 or 1}`. Inside a container the `pid` repeats at every restart and a start's number is the same
    again, so the record of one start vouched for the next, from a file that had got bytes by hand in between - and Settle it now (no file read) erased them with a success line. 7.4.3
    refused. A record the next start could equal now says WHICH start: the second it began, by the Kea host's own clock."""

    def test_the_record_of_a_start_says_which_start(self, kea, server):
        assert asked(server) == ""
        record, clock = api.stored_vouch(SID), kea.host["clock"]
        assert record["way"] == "start" and api._names_a_commit(record)
        assert (record["pid"], record["commit"]) == (kea.pid, clock.loaded_at - clock.started)
        assert record["started"] == clock.started
        assert asked(server) == "", "and is believed for that start"

    @pytest.mark.parametrize("container", [True, False], ids=["the-pid-repeats", "control-the-pid-moves"])
    def test_a_restart_from_a_file_changed_by_hand_is_another_start(self, kea, server, store, container):
        """A1's own sequence. A change's answer is lost (a pending row with the digest of before), the operator writes raw bytes into Kea's file and restarts Kea. Settle it now sends the
        daemon its own configuration and reads no file: the record alone decided, and the bytes the daemon had just loaded went."""
        assert asked(server) == ""
        cfg, candidate, digest = plan(server)
        store.record(SID, "dhcp4", candidate, digest, "interrupted", hash_kind="kea", source="pending")
        if container:
            restarted_in_its_container(kea)
        else:
            kea.truth.hand_edit(BYTES)
            kea.truth.restart()
        now_cfg, now_digest = api.read(server, "dhcp4", capture=False)
        assert now_digest == digest, "the digest does not move with such bytes"
        assert api._Witness(server, "dhcp4", now_cfg, now_digest, writes=False)() is not True
        said, _lost = api._settlement_loss(server, "dhcp4", now_cfg, digest=now_digest, writes=False)
        assert said.startswith(HELD)
        kea.commands.clear()
        _lines, settled = api.settle_pending(server, "dhcp4")
        assert settled is False and "config-set" not in kea.commands
        assert kea.truth.erased == 0 and kea.truth.hidden == BYTES
        assert asked(server).startswith(HELD)

    def test_with_no_ssh_host_the_record_of_a_start_is_not_believed(self, kea, server):
        """Nobody can read the Kea host's clock, so nobody can say which start the daemon is in. (A record of a start is only ever made over SSH.)"""
        assert asked(server) == ""
        restarted_in_its_container(kea)
        server.pop("ssh_host")
        said = asked(server)
        assert said.startswith(NOBODY) and "Jen has no SSH host for this server" in said
        assert kea.truth.erased == 0 and kea.truth.hidden == BYTES

    def test_a_record_of_a_start_without_its_second_is_not_believed(self, kea, server):
        assert asked(server) == ""
        record = api.stored_vouch(SID)
        api._store_vouch(server, "dhcp4", record["digest"], record["committed"], "start", None, record)
        assert "started" not in api.stored_vouch(SID)
        restarted_in_its_container(kea)
        cfg, digest = api.read(server, "dhcp4", capture=False)
        # (asked as a settlement asks, with no file read beside the record: the record alone would decide)
        assert api._Witness(server, "dhcp4", cfg, digest, writes=False)() is not True
        assert asked(server).startswith(HELD) and kea.truth.erased == 0

    def test_a_reading_of_the_start_that_does_not_come_is_not_the_same_start(self, kea, server):
        assert asked(server) == ""
        assert api.stored_vouch(SID)["way"] == "start"
        kea.host["clock"].daemon = False  # the helper answers the file and no numbers of the daemon
        assert asked(server).startswith(NOBODY)
        kea.host["clock"].daemon = True
        assert asked(server) == "", "and the record was not taken away for it"

    def test_the_second_of_a_start_is_read_only_beside_the_commit_it_is_asked_for(self):
        """The helper's reading and `status-get` are two questions: a commit between them is another commit, and its reading says nothing of this record."""
        times = {"now": 1000, "daemon": {"pid": 9, "uptime": 100, "reload": 40}}
        assert api._started_of("dhcp4", times, {"pid": 9, "commit": 60}) == 900
        assert api._started_of("dhcp4", times, {"pid": 9, "commit": 61}) is None
        assert api._started_of("dhcp4", times, {"pid": 8, "commit": 60}) is None
        assert api._started_of("dhcp4", dict(times, now=None), {"pid": 9, "commit": 60}) is None
        assert api._started_of("dhcp4", None, {"pid": 9, "commit": 60}) is None
        # kea-dhcp6 from a helper that reads kea-dhcp4's clock (build 22)
        assert api._started_of("dhcp6", dict(times, helper_build=22), {"pid": 9, "commit": 60}) is None
        assert api._started_of("dhcp6", dict(times, helper_build=23), {"pid": 9, "commit": 60}) == 900

    def test_a_start_record_7_4_3_left_gets_numbers_only_with_its_second(self, kea, server, monkeypatch):
        """7.4.3 wrote a record of a start as a moment of Jen's clock. It is believed as 7.4.3 believed it, and is written again with Kea's numbers only when the second of the start can
        be read with them: numbers alone would be the record a container's next start equals."""
        cfg, digest = api.read(server, "dhcp4", capture=False)
        api._store_vouch(server, "dhcp4", digest, 1000.0, "start")
        monkeypatch.setattr(api, "_committed_at", lambda s, svc: 1000.0)
        real = api._started_now
        monkeypatch.setattr(api, "_started_now", lambda *a: None)  # nobody can read the Kea host's clock
        assert api._Witness(server, "dhcp4", cfg, digest, writes=False)() is True
        assert "pid" not in api.stored_vouch(SID)
        monkeypatch.setattr(api, "_started_now", real)
        assert api._Witness(server, "dhcp4", cfg, digest, writes=False)() is True
        record = api.stored_vouch(SID)
        assert api._names_a_commit(record) and record["started"] == kea.host["clock"].started

    def test_a_set_right_after_the_start_says_which_start_too(self, kea, server, monkeypatch):
        """A set within `BOOT_COMMIT_SECONDS` of the start has a number that a slow start's own first commit can have. (The fake's clock steps ten seconds at an event, so "right after"
        is made wide enough for it here.)"""
        monkeypatch.setattr(api, "BOOT_COMMIT_SECONDS", 100)
        assert jen_changes(server, kea) == ""
        record, clock = api.stored_vouch(SID), kea.host["clock"]
        assert record["way"] == "set" and record["commit"] <= api.BOOT_COMMIT_SECONDS
        assert record["started"] == clock.started
        assert jen_changes(server, kea) == "", "believed for that start"
        record = api.stored_vouch(SID)
        restarted_in_its_container(kea)
        clock.loaded_at = clock.started + record["commit"]
        clock.t = clock.loaded_at + 5
        assert api._same_commit(record, api._status(server, "dhcp4")), "the numbers alone would have fit"
        assert asked(server).startswith(HELD) and kea.truth.erased == 0 and kea.truth.hidden == BYTES

    @pytest.mark.parametrize(
        "moved,believed",
        [
            (0, True),
            (api.START_SLACK_SECONDS, True),
            (-api.START_SLACK_SECONDS, True),
            (api.START_SLACK_SECONDS + 1, False),
        ],
    )
    def test_two_readings_of_one_start_may_differ_by_a_few_seconds(self, kea, server, monkeypatch, moved, believed):
        """The helper reads the host's clock before it asks the daemon, and Kea counts whole seconds. A step of the Kea host's clock by more than the slack reads as another start, and
        the server is then refused until Kea restarts (registered, CFG-017)."""
        monkeypatch.setattr(api, "BOOT_COMMIT_SECONDS", 100)
        assert jen_changes(server, kea) == ""
        record = api.stored_vouch(SID)
        api._store_vouch(
            server, "dhcp4", record["digest"], record["committed"], "set", None, record, record["started"] + moved
        )
        assert (asked(server) == "") is believed


class TestAReloadIsAskedFirst:
    """RE."""

    def test_the_turn_on_is_refused_where_only_the_running_kea_may_hold_a_value(self, kea, server):
        left_by_an_earlier_release(kea)
        cfg, digest = api.read(server, "dhcp4", capture=False)
        said = api.reload_refusal(server, "dhcp4", cfg, digest)
        assert said.startswith("Kea on ") and "option 43 at subnet 1" in said
        assert "makes Kea read its file again" in said and "nothing was written" in said
        assert "has not started from its file since that file was last written" in said
        assert kea.truth.hidden == BYTES

    def test_control_a_daemon_that_runs_its_file(self, kea, server):
        cfg, digest = api.read(server, "dhcp4", capture=False)
        assert api.reload_refusal(server, "dhcp4", cfg, digest) == ""

    def test_control_a_daemon_whose_last_commit_is_jens_own_set(self, kea, server):
        assert jen_changes(server, kea) == ""
        cfg, digest = api.read(server, "dhcp4", capture=False)
        assert api.reload_refusal(server, "dhcp4", cfg, digest) == ""

    def test_it_is_asked_by_the_turn_on_and_by_nothing_else(self, kea, server, store, monkeypatch):
        """`api_daemon_differs` asks it with `must_answer` (the turn-on of investigation logging) and never without: turning logging off and the sweep are not asked."""
        monkeypatch.setattr(api, "declared_transport", lambda *a, **k: "api")
        monkeypatch.setattr(api, "pending_block", lambda *a, **k: "")
        real = api.file_proof
        monkeypatch.setattr(api, "file_proof", lambda *a, **k: dict(real(*a, **k), ok=True, how="rendering", why=""))
        left_by_an_earlier_release(kea)
        assert "makes Kea read its file again" in api.api_daemon_differs(server, "dhcp4", must_answer=True)
        assert api.api_daemon_differs(server, "dhcp4") == ""
        tree = ast.parse((ROOT / "jen/services/kea_api_config.py").read_text(encoding="utf-8"))
        callers = {
            fn.name
            for fn in ast.walk(tree)
            if isinstance(fn, ast.FunctionDef)
            for n in ast.walk(fn)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "reload_refusal"
        }
        assert callers == {"api_daemon_differs"}

    def test_the_kea_hosts_reload_is_recorded_and_the_next_change_goes(self, kea, server):
        """7.4.3: "a reload ends it: nobody knows until Kea is restarted or Jen has set a configuration again". Investigation logging is Jen's own reload, and locked the server."""
        assert jen_changes(server, kea) == ""
        kea.truth.reload()
        assert api.note_the_reload(server, "dhcp4", signed_now(kea)) is True
        assert api.stored_vouch(SID)["way"] == "reload" and api._names_a_commit(api.stored_vouch(SID))
        assert jen_changes(server, kea) == "" and kea.truth.erased == 0

    def test_control_a_reload_nobody_recorded(self, kea, server):
        assert jen_changes(server, kea) == ""
        kea.truth.reload()
        assert jen_changes(server, kea).startswith(NOBODY)

    def test_a_reload_of_a_file_with_bytes_is_not_recorded(self, kea, server):
        assert jen_changes(server, kea) == ""
        kea.truth.hand_edit(BYTES)
        kea.truth.reload()
        assert kea.truth.hidden == BYTES
        assert api.note_the_reload(server, "dhcp4", signed_now(kea)) is False
        assert jen_changes(server, kea) != "" and kea.truth.erased == 0

    @pytest.mark.parametrize("another", [1, 0, None], ids=["another-program", "in-the-same-second", "control-nobody"])
    def test_another_programs_commit_before_jen_reads_the_host_is_not_recorded_as_the_reload(
        self, kea, server, another
    ):
        """The gate's H1, 8 of 8 on real Kea. Jen reads the Kea host over SSH, seconds after the reload. Another program's `config-set` in those seconds, with bytes for the option, is the
        daemon's last commit then: it was recorded as the reload ("no older than Jen's request": it is younger), and Jen's next change erased the bytes, green. The record is written only
        on the commit the one who made the reload named."""
        assert jen_changes(server, kea) == ""
        kea.truth.reload()
        made = signed_now(kea)
        if another is not None:
            another_program_sets_at_once(kea, seconds=another)
            assert (signed_now(kea)["commit"] == made["commit"]) is (another == 0)
        assert api.note_the_reload(server, "dhcp4", made) is (another is None)
        if another is not None:
            assert api.stored_vouch(SID)["way"] == "set" and api.stored_loaded(SID) is None
            assert jen_changes(server, kea).startswith(NOBODY)
            assert kea.truth.hidden == BYTES and kea.truth.erased == 0
        else:
            assert jen_changes(server, kea) == ""

    @pytest.mark.parametrize("off", ["pid", "commit-later", "commit-earlier"])
    def test_the_commit_is_the_same_by_both_of_keas_numbers_and_exactly(self, kea, server, off):
        assert jen_changes(server, kea) == ""
        kea.truth.reload()
        made = signed_now(kea)
        made["pid"] += off == "pid"
        made["commit"] += {"pid": 0, "commit-later": 1, "commit-earlier": -1}[off]
        assert api.note_the_reload(server, "dhcp4", made) is False
        assert api.stored_loaded(SID) is None and asked(server).startswith(NOBODY)

    @pytest.mark.parametrize("another", [True, False], ids=["another-program", "control-nobody"])
    def test_a_commit_in_the_reloads_own_second_after_the_record_was_written(self, kea, server, another):
        """The record names its commit below the second too, and the witness asks for that: the numbers of `status-get` are the reload's own here."""
        assert jen_changes(server, kea) == ""
        kea.truth.reload()
        assert api.note_the_reload(server, "dhcp4", signed_now(kea)) is True
        held = api.stored_vouch(SID)
        assert held["stat"] == {"name": STAT, "time": kea.host["clock"].stat_time()}
        if not another:
            kea.commands.clear()
            assert asked(server) == "" and kea.commands.count("statistic-get") == 1, "asked once"
            return
        another_program_sets_at_once(kea, seconds=0)
        assert api._same_commit(held, api._status(server, "dhcp4")) is True, "the same number"
        assert jen_changes(server, kea).startswith(NOBODY)
        assert kea.truth.hidden == BYTES and kea.truth.erased == 0
        assert not api.stored_vouch(SID), "another commit: the record is taken away, as for another number"

    def test_a_statistic_nobody_answers_vouches_nothing_and_takes_nothing_away(self, kea, server, monkeypatch):
        assert jen_changes(server, kea) == ""
        kea.truth.reload()
        assert api.note_the_reload(server, "dhcp4", signed_now(kea)) is True
        real = api._stat_time
        monkeypatch.setattr(api, "_stat_time", lambda *a: None)
        assert asked(server).startswith(NOBODY) and api.stored_vouch(SID)["way"] == "reload"
        # one reading that says another time is not enough to take it away either
        said = iter(["2026-12-31 07:18:27.999999"])
        monkeypatch.setattr(api, "_stat_time", lambda *a: next(said, None) or real(*a))
        assert asked(server).startswith(NOBODY) and api.stored_vouch(SID)["way"] == "reload"
        monkeypatch.setattr(api, "_stat_time", real)
        assert asked(server) == ""

    @pytest.mark.parametrize(
        "bad", [None, "x", {}, {"name": STAT}, {"name": "pkt4-sent", "time": "2026-12-31 07:18:27.000001"}]
    )
    def test_a_record_with_a_statistic_nobody_can_read_is_not_believed(self, kea, server, monkeypatch, bad):
        assert jen_changes(server, kea) == ""
        kea.truth.reload()
        assert api.note_the_reload(server, "dhcp4", signed_now(kea)) is True
        held = dict(api.stored_vouch(SID), stat=bad)
        monkeypatch.setattr(api, "stored_vouch", lambda *a, **k: held)
        assert asked(server).startswith(NOBODY)

    def test_the_record_of_a_set_and_of_a_start_have_no_statistic_and_none_is_asked(self, kea, server):
        kea.commands.clear()
        assert jen_changes(server, kea) == "" and jen_changes(server, kea) == ""
        assert api.stored_vouch(SID)["way"] == "set" and "stat" not in api.stored_vouch(SID)
        kea.truth.restart()
        assert asked(server) == "" and "stat" not in api.stored_vouch(SID)
        assert "statistic-get" not in kea.commands

    @pytest.mark.parametrize(
        "reply,said",
        [
            (
                {"result": 0, "arguments": {STAT: [[90, "2026-12-31 01:47:12.631216"], [80, "2026-12-30 01:47:12.6"]]}},
                "2026-12-31 01:47:12.631216",
            ),
            ({"result": 0, "arguments": {STAT: [[90, "2026-12-31 01:47:12"]]}}, "2026-12-31 01:47:12"),
            ({"result": 0, "arguments": {}}, None),
            ({"result": 0, "arguments": {STAT: []}}, None),
            ({"result": 0, "arguments": {STAT: [[90]]}}, None),
            ({"result": 0, "arguments": {STAT: [[90, 5]]}}, None),
            ({"result": 0, "arguments": {STAT: [[90, "soon"]]}}, None),
            ({"result": 0, "arguments": {"subnet[2].total-addresses": [[90, "2026-12-31 01:47:12.631216"]]}}, None),
            ({"result": 1, "arguments": {STAT: [[90, "2026-12-31 01:47:12.631216"]]}}, None),
            ({"result": 0, "arguments": []}, None),
        ],
    )
    def test_keas_newest_sample_is_read_and_nothing_else(self, server, monkeypatch, reply, said):
        sent = []
        monkeypatch.setattr(api, "_cmd", lambda s, svc, c, a=None, timeout=None: sent.append((c, a)) or reply)
        assert api._stat_time(server, "dhcp4", STAT) == said and sent == [("statistic-get", {"name": STAT})]

    @pytest.mark.parametrize("made", [None, {}, {"pid": 7}, {"commit": 7}, {"pid": True, "commit": 7}, "no-stat"])
    def test_a_reload_nobody_named_is_not_recorded_and_nothing_is_asked(self, kea, server, made):
        """A Kea host on a helper before build 28, an answer that did not come: neither record, and not one command."""
        assert jen_changes(server, kea) == ""
        kea.truth.reload()
        if made == "no-stat":
            made = {k: v for k, v in signed_now(kea).items() if k != "stat"}
        kea.commands.clear()
        assert api.note_the_reload(server, "dhcp4", made) is False
        assert kea.commands == [] and api.stored_loaded(SID) is None
        assert asked(server).startswith(NOBODY)

    def test_what_names_a_commit_is_one_status_get(self, kea, server, monkeypatch):
        """`reload_made`: Kea's own two numbers, and from the Kea host the second the daemon started. Anything that is not such an answer names nothing."""
        stat = {"name": STAT, "time": "2026-12-31 07:18:27.000001"}
        said = {"pid": 7, "uptime": 500, "reload": 20, "now": 9000, "stat": stat}
        assert api.reload_made(said) == {"pid": 7, "commit": 480, "started": 8500, "stat": stat}
        assert api.reload_made({k: v for k, v in said.items() if k != "now"}) == {"pid": 7, "commit": 480, "stat": stat}
        for bad in (
            None,
            {},
            {"name": STAT},
            dict(stat, time="soon"),
            dict(stat, name="pkt4-sent"),
            dict(stat, time=5),
        ):
            assert api.reload_made(dict(said, stat=bad)) is None, bad
        for bad in (None, "x", [], {}, dict(said, pid=None), dict(said, uptime=-1), dict(said, reload="20")):
            assert api.reload_made(bad) is None, bad
        kea.commands.clear()
        made = made_now(server)
        assert made == {"pid": kea.pid, "commit": made["commit"], "author": False}, "Jen signs nothing (E15)"
        assert kea.commands == ["status-get"]
        asked_for = []
        monkeypatch.setattr(api, "_status", lambda *a: asked_for.append(a))
        assert made_now(server) is None and len(asked_for) == 1, (
            "and never again: a later answer may be of a later commit"
        )

    @pytest.mark.parametrize("signed", [True, False])
    @pytest.mark.parametrize("apart,recorded", [(0, True), (5, True), (6, False), (-6, False)])
    def test_a_container_that_started_again_since_the_hosts_reload(self, kea, server, apart, recorded, signed):
        """(A1-2) Inside a container the next start has the pid of the one before and, close to a start, the number too. The host's record says which second its daemon had started."""
        assert jen_changes(server, kea) == ""
        kea.truth.reload()
        kea.host["clock"].started = kea.host["clock"].loaded_at - 4  # that reload came four seconds after a start
        assert signed_now(kea)["commit"] <= api.BOOT_COMMIT_SECONDS
        said = host_says(kea, signed)
        said["now"] += apart
        assert api.START_SLACK_SECONDS == 5
        assert api.note_the_reload(server, "dhcp4", api.reload_made(said)) is (recorded and signed)
        assert (api.stored_loaded(SID) is not None) is recorded

    def test_control_far_from_a_start_the_two_numbers_are_enough(self, kea, server, monkeypatch):
        """A step of the Kea host's clock between the reload and Jen's reading is no other commit."""
        monkeypatch.setattr(api, "BOOT_COMMIT_SECONDS", 0)
        assert jen_changes(server, kea) == ""
        kea.truth.reload()
        said = dict(host_says(kea))
        said["now"] += 3600
        assert api.note_the_reload(server, "dhcp4", api.reload_made(said)) is True

    @pytest.mark.parametrize("signed", [True, False])
    def test_a_file_written_after_the_reload_is_not_recorded(self, kea, server, signed):
        assert jen_changes(server, kea) == ""
        kea.truth.reload()
        made = api.reload_made(host_says(kea, signed))
        kea.truth.hand_edit(BYTES)
        assert api.note_the_reload(server, "dhcp4", made) is False
        assert api.stored_loaded(SID) is None, "not even that the daemon has read it"

    @pytest.mark.parametrize(
        "newer,recorded", [(0, True), (1, True), (2, False)], ids=["same-second", "rounded-up", "newer"]
    )
    def test_the_file_may_read_one_second_newer_than_the_commit_and_no_more(self, kea, server, newer, recorded):
        """Reader A1, row A1-8. At a turn-off the Kea host's helper writes the file and reloads Kea at once. It answers the file's time rounded UP and Kea counts from the whole second of
        its commit, so a write at t+0.2 and a commit at t+0.5 read as a file one second NEWER than the commit: nothing was recorded (9 of 10 turn-offs on real Kea) and the server was
        refused until Kea restarted. One second is allowed; a file written later than that is not the file Kea took."""
        assert jen_changes(server, kea) == ""
        clock = kea.host["clock"]
        clock.tick(30)
        t0 = clock.t
        kea.running = copy.deepcopy(kea.file)  # Kea reads the file the helper has just written
        clock.seen_sha = clock._sha()
        clock.mtime, clock.loaded_at = t0 + newer, t0
        made = api.reload_made(host_says(kea))
        clock.t = t0 + 2
        assert api.note_the_reload(server, "dhcp4", made) is recorded
        assert (asked(server) == "") is recorded

    def a_session_ended_by_the_kea_host(self, kea):
        """What the gate measured on real Kea in 28 of 35 sessions (`pass/q291/O/GATE.md`, N3): the helper writes the file with the logger put back and reloads Kea at once, the file's
        time is answered rounded up, and so the file reads one second NEWER than the load of it. Returns the commit the host names."""
        clock = kea.host["clock"]
        clock.tick(30)
        t0 = clock.t
        kea.file["valid-lifetime"] = (
            kea.file.get("valid-lifetime", 4000) + 5
        )  # the helper's own writing of the file, not Kea's rendering
        kea.running = copy.deepcopy(kea.file)
        clock.seen_sha = clock._sha()
        clock.mtime, clock.loaded_at = t0 + 1, t0
        made = api.reload_made(host_says(kea))
        clock.t = t0 + 2
        return made

    @pytest.mark.parametrize(
        "recorded", [True, False], ids=["after-a-reload-logging-caused", "control-nobody-recorded-it"]
    )
    def test_a_file_loaded_in_the_second_it_was_written_is_one_the_daemon_has_loaded(self, kea, server, recorded):
        """The record of the option witness was written (A1-8), and the next change was refused all the same, by `file_proof`: "the file on kea-c was written at 02:06:33 and the daemon
        last loaded its configuration at 02:06:32; the daemon has not loaded that edit". It had. So in 7.4.3 and before, after every session on a Live API server, until Kea restarted."""
        assert jen_changes(server, kea) == ""
        made = self.a_session_ended_by_the_kea_host(kea)
        if recorded:
            assert api.note_the_reload(server, "dhcp4", made) is True
        proof = api.file_proof(server, "dhcp4", capture=False)
        if recorded:
            assert (proof["ok"], proof["how"]) == (True, "loaded"), proof["why"]
            assert jen_changes(server, kea) == ""
        else:
            assert (proof["ok"], proof["how"]) == (False, "none") and "the daemon has not loaded that edit" in proof[
                "why"
            ]

    def test_a_file_with_bytes_is_one_the_daemon_has_loaded_too(self, kea, server):
        """Whether the daemon loaded the file and whether a value would be lost are two questions: the first record is written where the second is not."""
        assert jen_changes(server, kea) == ""
        kea.file["subnet4"][0]["option-data"] = [entry(BYTES)]
        made = self.a_session_ended_by_the_kea_host(kea)
        kea.running = shown_as_kea_reports(kea.file)
        kea.truth.hidden = BYTES
        assert api.note_the_reload(server, "dhcp4", made) is False, "no vouch: the file has bytes"
        assert api.file_proof(server, "dhcp4", capture=False)["how"] == "loaded"
        assert asked(server).startswith(HELD) and kea.truth.erased == 0

    def test_that_record_answers_for_that_file_and_that_commit_only(self, kea, server):
        assert jen_changes(server, kea) == ""
        made = self.a_session_ended_by_the_kea_host(kea)
        assert api.note_the_reload(server, "dhcp4", made) is True
        _cfg, sha, times = api._host.read_config_proof(server, "dhcp4", capture=False)
        assert api._reloaded(SID, "dhcp4", sha, times) is True
        assert api._reloaded(SID, "dhcp4", "0" * 64, times) is False, "another file"
        assert api._reloaded(SID, "dhcp4", None, times) is False and api._reloaded(SID, "dhcp4", sha, None) is False
        assert api._reloaded(SID, "dhcp6", sha, times) is False and api._reloaded(None, "dhcp4", sha, times) is False
        daemon = times["daemon"]
        since = dict(times, daemon=dict(daemon, reload=daemon["reload"] - 1))
        assert api._reloaded(SID, "dhcp4", sha, since) is False, "the daemon took a configuration since"
        assert api._reloaded(SID, "dhcp4", sha, dict(times, daemon=dict(daemon, pid=daemon["pid"] + 1))) is False
        other_start = dict(
            times, now=times["now"] + 60, daemon=dict(daemon, uptime=daemon["uptime"], reload=daemon["reload"])
        )
        assert api._reloaded(SID, "dhcp4", sha, other_start) is False, (
            "a start in another second with the same numbers (a container)"
        )
        # the file changed by hand after it: its bytes are another file's, and the time decides again
        kea.truth.kea_writes_its_file()  # the same bytes written again: the same file
        assert api.file_proof(server, "dhcp4", capture=False)["how"] == "loaded"
        kea.truth.hand_edit(BYTES)
        proof = api.file_proof(server, "dhcp4", capture=False)
        assert proof["how"] == "none" and "the daemon has not loaded that edit" in proof["why"]

    def test_the_second_that_turned_between_the_two_clocks_is_read_again(self, kea, server, monkeypatch):
        """The helper reads its clock before it asks Kea. Where the second turns between the two, the commit reads one second early and the file two seconds newer: one more reading."""
        assert jen_changes(server, kea) == ""
        made = self.a_session_ended_by_the_kea_host(kea)
        real, early = api._host.read_config_proof, iter([True])

        def once_a_second_early(server_, service, capture=True):
            cfg, sha, times = real(server_, service, capture=capture)
            if next(early, False):
                times = dict(
                    times,
                    daemon=dict(
                        times["daemon"], reload=times["daemon"]["reload"] + 1, uptime=times["daemon"]["uptime"] + 1
                    ),
                )
            return cfg, sha, times

        monkeypatch.setattr(api._host, "read_config_proof", once_a_second_early)
        clock = kea.host["clock"]
        reads = clock.t  # (the fake host's clock steps one second at every reading of it)
        assert api.note_the_reload(server, "dhcp4", made) is True
        assert clock.t - reads == 2

    def test_the_ordinary_reload_is_read_once(self, kea, server):
        assert jen_changes(server, kea) == ""
        made = self.a_session_ended_by_the_kea_host(kea)
        clock = kea.host["clock"]
        reads = clock.t
        assert api.note_the_reload(server, "dhcp4", made) is True
        assert clock.t - reads == 1, "one reading on the Kea host"

    def test_a_file_the_daemon_does_not_show_is_not_recorded(self, kea, server):
        """Written in the second of the reload, so its time says nothing: what it says is compared with what the daemon shows."""
        assert jen_changes(server, kea) == ""
        kea.truth.reload()
        made = signed_now(kea)
        clock = kea.host["clock"]
        kea.file["valid-lifetime"] = kea.file.get("valid-lifetime", 4000) + 77
        clock.seen_sha = clock._sha()
        assert api.note_the_reload(server, "dhcp4", made) is False

    @pytest.mark.parametrize("build,recorded", [(22, False), (23, True)])
    def test_kea_dhcp6_is_recorded_only_from_a_helper_that_reads_its_clock(
        self, kea, server, monkeypatch, build, recorded
    ):
        """Build 22 answers kea-dhcp4's numbers for a kea-dhcp6 file (Q282, T4): they are not kea-dhcp6's commit."""
        doc = {"Dhcp6": {"subnet6": [], "valid-lifetime": 4000}}
        made = {"pid": 7, "commit": 500, "stat": {"name": "subnet[1].total-nas", "time": "2026-12-31 07:18:27.000001"}}
        monkeypatch.setattr(api, "_stat_time", lambda *a: made["stat"]["time"])
        monkeypatch.setattr(api, "_get", lambda s, svc: (copy.deepcopy(doc), "D" * 64, ""))
        monkeypatch.setattr(
            api._host,
            "read_config_proof",
            lambda s, svc, capture=True: (
                copy.deepcopy(doc),
                "x",
                {"helper_build": build, "mtime": 900, "now": 1000, "daemon": {"pid": 7, "uptime": 500, "reload": 0}},
            ),
        )
        assert api.note_the_reload(server, "dhcp6", made) is recorded
        assert (api.stored_vouch(SID, "dhcp6") is not None) is recorded

    def test_a_reload_the_kea_hosts_own_timer_made_is_recorded_by_the_hosts_record(self, kea, server):
        """Reader A1, row A1-9. At a deadline the Kea host's timer can be first, with Jen running: there is no command of Jen's. The host's record says which commit its reload was,
        however long ago."""
        assert jen_changes(server, kea) == ""
        kea.truth.reload()
        said = host_says(kea)
        kea.host["clock"].tick(45)  # Jen's sweep comes by later
        assert api.note_the_reload(server, "dhcp4", api.reload_made(said)) is True
        assert api.stored_vouch(SID)["way"] == "reload"
        assert jen_changes(server, kea) == "" and kea.truth.erased == 0

    @pytest.mark.parametrize(
        "who,recorded",
        [
            ("jen-asked-for-it", False),
            ("the-host-says-which", True),
            ("a-helper-before-build-28", False),
            ("the-host-restarted-kea", False),
            ("nobody-said-which", False),
        ],
    )
    def test_investigation_logging_leaves_the_server_taking_changes(self, kea, server, monkeypatch, who, recorded):
        """From what investigation logging calls after a reload down to the next change over the API. (No test went that far: with the hand-over taken out, every file stayed green.)"""
        from jen.services import investigation_logging as il

        monkeypatch.setattr(
            api, "record_daemon_after_file_change", lambda *a, **k: None
        )  # Config history's row: Jen's database
        assert il._declared_api(server) is True and il._reload_to_note(server) is True
        assert jen_changes(server, kea) == ""
        kea.truth.reload()
        reply = {"ok": True, "restored": True, "how": "reload", "commit": host_says(kea)}
        made = {
            "jen-asked-for-it": lambda: il._reload_made(server),
            "the-host-says-which": lambda: il._host_reload(reply),
            "a-helper-before-build-28": lambda: il._host_reload({k: v for k, v in reply.items() if k != "commit"}),
            "the-host-restarted-kea": lambda: il._host_reload(dict(reply, how="restart")),
            "nobody-said-which": lambda: None,
        }[who]()
        kea.host["clock"].tick(45)
        il._record_daemon_after_reload(server, made)
        if recorded:
            assert api.stored_vouch(SID)["way"] == "reload"
            assert jen_changes(server, kea) == "" and kea.truth.erased == 0
        else:
            assert asked(server).startswith(NOBODY)
            assert (api.stored_loaded(SID) is not None) is (who == "jen-asked-for-it"), (
                "the file is recorded, no commit"
            )

    def test_a_server_with_no_ssh_is_not_recorded(self, kea, server):
        made = signed_now(kea)
        server.pop("ssh_host")
        assert api.note_the_reload(server, "dhcp4", made) is False
        assert api.note_the_reload(None, "dhcp4", made) is False

    @pytest.mark.parametrize("hidden", [BYTES, ""], ids=["bytes", "no-value"])
    @pytest.mark.parametrize(
        "when,seconds",
        [("before-the-question", 0), ("before-the-question", 1), ("after-it", 0), ("after-it", 1), ("never", 0)],
    )
    def test_jens_own_reload_never_vouches(self, kea, server, monkeypatch, when, seconds, hidden):
        """(E15) `_daemon_step`: Kea answers the `config-reload` with 0 and the very next command is ONE `status-get`. Whoever committed around it, no vouch is written, so a server that shows an
        option with no value is refused and nothing is erased. (5 of 40 values were lost on real Kea when Jen vouched here, and no question can tell: Kea's log is not readable over the API.)"""
        from jen.services import investigation_logging as il

        monkeypatch.setattr(api, "record_daemon_after_file_change", lambda *a, **k: None)
        assert jen_changes(server, kea) == ""
        sent, real = [], api._kea.kea_command

        def kea_command(command, *a, **k):
            sent.append(command)
            if command == "config-reload":
                kea.truth.reload()
                if when == "before-the-question":
                    another_program_sets_at_once(kea, hidden, seconds)
                return {"result": 0, "text": "ok"}
            reply = real(command, *a, **k)
            if when == "after-it" and sent[1:] == ["status-get"]:
                another_program_sets_at_once(kea, hidden, seconds)
            return reply

        monkeypatch.setattr(il._kea, "kea_command", kea_command)
        assert il._daemon_step(server, True, allow_restart=False, record=True)["ok"] is True
        assert sent[:2] == ["config-reload", "status-get"] and "statistic-get" not in sent
        assert api.stored_vouch(SID)["way"] == "set", "the record of the change before; none of the reload"
        assert (api.stored_loaded(SID) is not None) is (when != "after-it" or seconds == 0)
        assert jen_changes(server, kea).startswith(NOBODY)
        assert kea.truth.hidden == (hidden if when != "never" else "") and kea.truth.erased == 0

    @pytest.mark.parametrize("session", [True, False])
    def test_a_refusal_during_a_session_says_what_a_restart_does_to_it(self, kea, server, session):
        """Measured on real Kea: the daemon starts at DEBUG again, for its file has the session. A sentence that sends a person to a restart says so, and only then."""
        assert jen_changes(server, kea) == ""
        if session:
            for section in (kea.running, kea.file):
                section["loggers"] = [
                    {"name": "kea-dhcp4", "severity": "DEBUG", "debuglevel": 55}
                    | {"user-context": {"jen-investigation": {"until": "2099-01-01T00:00:00+00:00"}}}
                ]
        kea.host["clock"].tick(30)
        kea.host["clock"].seen_sha = None
        kea.truth.reload()
        cfg, digest = api.read(server, "dhcp4", capture=False)
        for said in (asked(server), api.reload_refusal(server, "dhcp4", cfg, digest)):
            assert "restart Kea" in said and (api.SESSION_STAYS in said) is session
        assert ".." not in said and api._session_words("dhcp4", cfg, "delete it on the Options page") == ""

    @pytest.mark.parametrize("broken", ["the-write-mode", "the-question", "a-server-on-file", "not-asked-for"])
    def test_the_reload_never_waits_on_the_record_or_fails_for_it(self, kea, server, monkeypatch, broken):
        """DEBUG 55 has to come off: what cannot be asked costs the record and nothing else. A server whose changes do not go over the API is asked nothing."""
        from jen.services import investigation_logging as il

        sent = []

        def down(*a, **k):
            raise RuntimeError("the database is down")

        def kea_command(command, *a, **k):
            sent.append(command)
            if command == "status-get":
                raise RuntimeError("the socket is gone")
            return {"result": 0, "text": "ok"}

        monkeypatch.setattr(il._kea, "kea_command", kea_command)
        monkeypatch.setattr(api, "record_daemon_after_file_change", lambda *a, **k: None)
        if broken == "the-write-mode":
            monkeypatch.setattr(api, "declared_transport", down)
        elif broken == "a-server-on-file":
            monkeypatch.setattr(api, "declared_transport", lambda *a, **k: "file")
        step = il._daemon_step(server, True, allow_restart=False, record=broken != "not-asked-for")
        assert step == {"ok": True, "mode": "reload", "lines": ["Kea re-read its config without a restart."]}
        assert sent == ["config-reload", *(["status-get"] if broken == "the-question" else [])]
        assert api.stored_loaded(SID) is None

    def test_investigation_logging_hands_over_the_commit_of_a_reload_it_caused_only(self):
        """A commit is handed over for a `config-reload` of Jen's that Kea answered 0 (unsigned), and for the reload the Kea host made. No other step hands a commit over: a restart is a start (the file is
        the witness), and a reload that was not confirmed is not one."""
        tree = ast.parse((ROOT / "jen/services/investigation_logging.py").read_text(encoding="utf-8"))
        handed = {}
        for fn in ast.walk(tree):
            if not isinstance(fn, ast.FunctionDef):
                continue
            for n in ast.walk(fn):
                if (
                    isinstance(n, ast.Call)
                    and isinstance(n.func, ast.Name)
                    and n.func.id == "_record_daemon_after_reload"
                    and (len(n.args) > 1 or n.keywords)
                ):
                    assert not n.keywords
                    handed[fn.name] = tuple(ast.unparse(a) for a in n.args[1:])
        assert handed == {
            "_daemon_step": ("_reload_made(server) if noted else None",),
            "_restore_via_host": ("_host_reload(reply)",),
            # (reader A1, row A1-9) the Kea host's own timer was first: the commit in the host's record
            "_host_phase": ("_host_reload(status)",),
        }


class TestAReloadNobodyCanSign:
    """(E11) ISC's packages log to stdout, so the Kea host's helper cannot count the configurations Kea took: it says which commit is the last, and that nobody knows whose. Jen records that the
    daemon has read the file, and never the commit."""

    @pytest.fixture
    def ordinary(self, kea):
        """A server that shows every option with its value."""
        for section in (kea.running, kea.file):
            section["subnet4"][0].pop("option-data")
        kea.host["clock"].seen_sha = kea.host["clock"]._sha()
        return kea

    def ended(self, kea):
        TestAReloadIsAskedFirst().a_session_ended_by_the_kea_host(kea)
        return api.reload_made(host_says(kea, signed=False))

    def goes(self, server, kea):
        """The two questions of a change over the API: is Kea's file one the daemon has loaded, and does nothing get lost."""
        proof = api.file_proof(server, "dhcp4", capture=False)
        return (proof["how"], proof["why"]) if not proof["ok"] else (proof["how"], jen_changes(server, kea))

    def test_what_is_read_of_it(self, kea):
        said = host_says(kea, signed=False)
        made = api.reload_made(said)
        assert made["author"] is False and "stat" not in made and made["commit"] == said["uptime"] - said["reload"]
        for bad in (dict(said, author=True), dict(said, author=0), dict(said, author=None), dict(said, stat=None)):
            assert api.reload_made(bad) is None, bad

    @pytest.mark.parametrize("signed", [True, False, None], ids=["control-signed", "unsigned", "control-nothing-said"])
    def test_an_ordinary_server_takes_the_next_change(self, ordinary, server, signed):
        """It was refused in four sessions of five with ISC's own logger: the file reads a second newer than the load of it."""
        assert jen_changes(server, ordinary) == ""
        made = (
            self.ended(ordinary)
            if signed is False
            else TestAReloadIsAskedFirst().a_session_ended_by_the_kea_host(ordinary)
        )
        api.note_the_reload(server, "dhcp4", made if signed is not None else None)
        how, said = self.goes(server, ordinary)
        if signed is None:
            assert how == "none" and "the daemon has not loaded that edit" in said
        else:
            assert (how, said) == ("loaded", "")

    @pytest.mark.parametrize("hidden", ["", BYTES], ids=["none-there", "bytes-of-another-program"])
    @pytest.mark.parametrize("when", ["before-the-helper-asks", "same-second", "later", "after-the-record"])
    def test_a_value_kea_does_not_report_still_asks_the_witness(self, kea, server, hidden, when):
        """The loaded-file record is not its business: with no vouch the change is refused, whether there are bytes or not, and nothing is erased."""
        assert jen_changes(server, kea) == ""
        made = self.ended(kea)

        def act():
            another_program_sets_at_once(kea, data=hidden, seconds=when in ("later", "before-the-helper-asks"))

        if when == "before-the-helper-asks":
            act()
            made = api.reload_made(host_says(kea, signed=False))
        elif when != "after-the-record":
            act()
        assert api.note_the_reload(server, "dhcp4", made) is False
        assert api.stored_vouch(SID)["way"] == "set", "no vouch is written"
        assert (api.stored_loaded(SID) is None) is (when == "later"), "another number: not even the file"
        if when == "after-the-record":
            act()
        said = jen_changes(server, kea)
        assert said.startswith(NOBODY) and "restart Kea on that host" in said
        assert kea.truth.hidden == hidden and kea.truth.erased == 0

    def test_nothing_of_it_needs_the_statistic(self, kea, server):
        assert jen_changes(server, kea) == ""
        made = self.ended(kea)
        kea.commands.clear()
        api.note_the_reload(server, "dhcp4", made)
        assert api.stored_loaded(SID) and "statistic-get" not in kea.commands

    @pytest.mark.parametrize("when", ["before-the-record", "after-the-record"])
    @pytest.mark.parametrize("seconds", [0, 1])
    @pytest.mark.parametrize("what", ["a-value-of-the-file", "an-option-the-file-does-not-name"])
    def test_a_change_of_another_program_that_kea_shows_is_not_written_over(
        self, ordinary, server, when, seconds, what
    ):
        """A value that is no longer the file's is refused, as for every file. An option beside what the file says is in the configuration Jen reads and changes, so it stays."""
        assert jen_changes(server, ordinary) == ""
        made, clock = self.ended(ordinary), ordinary.host["clock"]
        option = [{"name": "domain-name", "data": "another.example"}]

        def another():
            at, running = clock.loaded_at, copy.deepcopy(ordinary.running)
            if what == "a-value-of-the-file":
                running["valid-lifetime"] += 77
            else:
                running["subnet4"][0]["option-data"] = option
            ordinary.set_running(running)
            clock.loaded_at = at + seconds

        if when == "before-the-record":
            another()
        api.note_the_reload(server, "dhcp4", made)
        if when == "after-the-record":
            another()
        how, said = self.goes(server, ordinary)
        if what == "a-value-of-the-file":
            assert how == "none" and (api.stored_loaded(SID) is not None) is (when == "after-the-record")
        else:
            assert (how, said) == ("loaded", "") and ordinary.running["subnet4"][0]["option-data"] == option

    def test_the_record_ends_with_the_next_edit(self, ordinary, server):
        assert jen_changes(server, ordinary) == ""
        api.note_the_reload(server, "dhcp4", self.ended(ordinary))
        assert api.file_proof(server, "dhcp4", capture=False)["how"] == "loaded"
        ordinary.host["clock"].tick(30)
        ordinary.truth.hand_edit("")
        ordinary.file["valid-lifetime"] = ordinary.running.get("valid-lifetime", 4000)
        assert api.file_proof(server, "dhcp4", capture=False)["how"] == "none", "an edit nobody loaded"


class TestAKeaHostWhoseHelperDoesNotNameItsReload:
    """(The gate's H1, decision 4 of lane O2) After a session on a helper before build 28 Jen records nothing, so the next change is refused as in 7.4.3. The refusal says that updating the
    helper ends it for the next session, and says so only where it looks like the end of one."""

    def ended(self, kea, server, build):
        assert jen_changes(server, kea) == ""
        TestAReloadIsAskedFirst().a_session_ended_by_the_kea_host(kea)
        kea.host["clock"].helper_build = build

    @pytest.mark.parametrize("build,said", [(27, True), (22, True), (None, True), (28, False), (29, False)])
    def test_the_two_refusals_name_the_helper(self, kea, server, build, said):
        self.ended(kea, server, build)
        note = api.OLD_HELPER_NOTE.format(host=server["name"], build=28)
        proof = api.file_proof(server, "dhcp4", capture=False)
        assert "the daemon has not loaded that edit" in proof["why"] and (note in proof["why"]) is said
        refused = asked(server)
        assert "restart Kea on that host" in refused, "the way out for this refusal is the one it was"
        assert refused.startswith(NOBODY) and (note in refused) is said

    @pytest.mark.parametrize("on", [True, False], ids=["still-on", "control-ended"])
    def test_a_session_that_is_still_on_is_not_called_ended(self, kea, server, on):
        self.ended(kea, server, 27)
        logger = {"name": "kea-dhcp4"}
        if on:
            logger["user-context"] = {"jen-investigation": {"until": "2099-01-01T00:00:00+00:00"}}
        for section in (kea.running, kea.file):
            section["loggers"] = [copy.deepcopy(logger)]
        clock = kea.host["clock"]
        clock.seen_sha = clock._sha()  # the file is the one Kea loaded: its time stands
        note = api.OLD_HELPER_NOTE.format(host=server["name"], build=28)
        assert (note in asked(server)) is not on
        assert (note in api.file_proof(server, "dhcp4", capture=False)["why"]) is not on

    @pytest.mark.parametrize("apart,said", [(-2, False), (-1, True), (3, True), (4, False)])
    def test_a_file_written_at_another_time_is_not_called_the_end_of_a_session(self, kea, server, apart, said):
        self.ended(kea, server, 27)
        clock = kea.host["clock"]
        clock.mtime = clock.loaded_at - apart
        assert ("a session of investigation logging can end this way" in asked(server)) is said


OTHER = "0104C0A8010B"  # another value than `BYTES`


def may_turn_on(server):
    """The question of the turn-on of investigation logging: "" or the refusal."""
    cfg, digest = api.read(server, "dhcp4", capture=False)
    return api.reload_refusal(server, "dhcp4", cfg, digest)


class TestAReloadIsAskedWhereTheFileHasAValueToo:
    """(E18, reader A4's row A4-3: value loss, real Kea.) The daemon holds bytes B another program set, Kea's file says A: the turn-on's reload put A in the place of B, with "investigation
    logging on". Every place the daemon shows with no value was passed where the FILE had one. Only a witness who knows that the daemon holds what the file says lets the reload go."""

    def daemon_and_file_differ(self, kea, held=BYTES, said=OTHER):
        kea.truth.hand_edit(said)
        kea.truth.restart()
        kea.truth.another_program_sets(held)
        return kea

    def test_the_running_value_is_not_replaced_by_the_files(self, kea, server):
        self.daemon_and_file_differ(kea)
        said = may_turn_on(server)
        assert "option 43 at subnet 1" in said and api.RELOAD_HELD.format(**api.TURNING_ON) in said
        assert "its file has no value there" not in said
        assert kea.truth.hidden == BYTES

    def test_control_the_daemon_runs_that_file(self, kea, server):
        """The witness knows: Kea started from this file, so the reload changes nothing."""
        kea.truth.hand_edit(OTHER)
        kea.truth.restart()
        assert may_turn_on(server) == ""
        kea.truth.reload()
        assert kea.truth.hidden == OTHER

    def test_the_way_out_for_the_files_value(self, kea, server):
        self.daemon_and_file_differ(kea)
        kea.truth.restart()
        assert may_turn_on(server) == "" and kea.truth.hidden == OTHER

    def test_the_way_out_for_the_running_value(self, kea, server):
        self.daemon_and_file_differ(kea)
        kea.truth.hand_edit(BYTES)
        assert "has a value there" in may_turn_on(server), "written, and not yet restarted"
        kea.truth.restart()
        assert may_turn_on(server) == "" and kea.truth.hidden == BYTES

    def test_a_server_with_both_kinds_of_place_says_which_is_which(self, kea, server):
        for section in (kea.running, kea.file):
            section["option-data"] = [*section.get("option-data", []), entry()]
        self.daemon_and_file_differ(kea)
        said = may_turn_on(server)
        assert "no value for option 43 at the global level, and has one for option 43 at subnet 1" in said, said
        assert "Make Kea's file on that host say what you want at each of these places" in said

    def test_a_place_the_file_has_no_entry_for_has_no_value_in_it(self, kea, server):
        kea.file["subnet4"][0]["option-data"] = []
        kea.host["clock"].seen_sha = kea.host["clock"]._sha()
        kea.truth.another_program_sets(BYTES)
        assert api.RELOAD_NONE.format(**api.TURNING_ON) in may_turn_on(server)

    def test_a_file_nobody_could_read_is_not_said_to_have_no_value(self, kea, server, monkeypatch):
        kea.truth.another_program_sets(BYTES)
        monkeypatch.setattr(api._host, "read_config_proof", lambda *a, **k: (None, None, None))
        assert api.RELOAD_UNREAD.format(**api.TURNING_ON) in may_turn_on(server)


class TestAnOlderCopyKeepsItsTime:
    """(E19, A4-5: value loss.) Kea started from a file with bytes; an older copy without them is put in its place with its old time (`cp -p`, `rsync -a`), Kea is not restarted, and Jen's next change
    took that file for the one Kea runs. `ctime`, which no copy sets back, says when it came there."""

    def replaced(self, kea, ctime=5):
        """The file as Kea started from it had `BYTES`; what stands there now has none, and its `mtime` is older than the start."""
        clock, old = kea.host["clock"], copy.deepcopy(kea.file)
        kea.truth.hand_edit(BYTES)
        kea.truth.restart()
        kea.file = old
        clock.seen_sha, clock.mtime = clock._sha(), clock.started - 500
        clock.ctime = None if ctime is None else clock.t + ctime
        return kea

    def test_the_bytes_are_kept(self, kea, server):
        self.replaced(kea)
        said = asked(server)
        assert said.startswith(NOBODY) and "was replaced, or its owner or mode was changed, at " in said
        assert jen_changes(server, kea) == said and kea.truth.hidden == BYTES and kea.truth.erased == 0
        assert may_turn_on(server) != ""

    def test_control_a_helper_that_does_not_say(self, kea, server):
        """The control, and the limit with a helper before build 28 (CFG-017): the bytes are erased, as in 7.4.3."""
        self.replaced(kea, ctime=None)
        assert jen_changes(server, kea) == "" and kea.truth.erased == 1

    def test_the_way_out(self, kea, server):
        """Kea restarted: it runs the file that is there, and says so."""
        self.replaced(kea)
        kea.truth.restart()
        assert jen_changes(server, kea) == "" and kea.truth.erased == 0

    def test_a_file_that_came_before_the_start_is_believed(self, kea, server):
        kea.truth.restart()
        clock = kea.host["clock"]
        clock.ctime = clock.started
        assert asked(server) == ""
        clock.ctime = clock.started + 1
        api._forget_vouch(server, "dhcp4")
        assert asked(server).startswith(NOBODY)

    @pytest.mark.parametrize(
        "times,when",
        [
            ({"mtime": 5, "ctime": 9}, 9),
            ({"mtime": 9, "ctime": 5}, 9),  # a time in the future given to the file by hand
            ({"mtime": 5, "ctime": None}, 5),
            ({"mtime": 5}, 5),
            ({"mtime": 5, "ctime": True}, 5),
            ({"mtime": None, "ctime": 9}, None),
        ],
    )
    def test_the_later_of_the_two_is_when_it_came_to_be(self, times, when):
        assert api._came_to_be(times) == when

    def test_the_proof_of_the_file_does_not_ask_it(self, kea, server):
        """A `chown` moves `ctime` and no content, and Jen's own "let Kea write its file" is one: `file_proof` compares what the file says with what the daemon shows, and keeps to `mtime`."""
        clock = kea.host["clock"]
        clock.ctime = clock.t + 5
        assert api.file_proof(server, "dhcp4", capture=False)["ok"] is True

    @pytest.mark.parametrize("late,vouched", [(0, True), (1, True), (2, False)])
    def test_a_reload_is_no_witness_of_a_file_that_came_after_it(self, kea, server, late, vouched):
        assert jen_changes(server, kea) == ""
        kea.truth.reload()
        made, clock = signed_now(kea), kea.host["clock"]
        clock.ctime = clock.loaded_at + late
        assert api.note_the_reload(server, "dhcp4", made) is vouched


class TestAFileOfAClockThatWasSetBack:
    """(Q291, B1-4; real Kea 3.0.5.) The Kea host's clock was set back an hour: Kea's file has a time that is not there yet, so no start of Kea is after it. The refusal named a restart, and the
    restart did not help, once or twice. It ended when the file was written again as it is and Kea restarted."""

    AHEAD = "lies ahead of the clock on kea-a, which was set back since: run `sudo touch /etc/kea/kea-dhcp4.conf` there first, then restart Kea)"

    def ahead(self, monkeypatch, seconds):
        real = api._host.read_config_proof

        def read(*a, **k):
            cfg, sha, times = real(*a, **k)
            return cfg, sha, {**times, "mtime": times["now"] + seconds, "ctime": times["now"] + seconds}

        monkeypatch.setattr(api._host, "read_config_proof", read)

    @pytest.mark.parametrize("seconds,said", [(3600, True), (2, True), (1, False)])
    def test_the_refusals_name_the_way_that_ends_them(self, kea, server, monkeypatch, seconds, said):
        """A file written this moment reads up to a second ahead, because its time is rounded up."""
        self.ahead(monkeypatch, seconds)
        change = asked(server)
        assert (
            change.startswith(NOBODY) and "has not started from its file" in change and (self.AHEAD in change) is said
        )
        proof = api.file_proof(server, "dhcp4", capture=False)
        assert proof["how"] == "none" and (self.AHEAD in proof["why"]) is said

    def test_a_helper_that_cannot_say_names_it_too(self, kea, server, monkeypatch):
        """While the clock stands behind Kea's last commit Kea counts below zero and the helper gives no clock of the daemon; the file's time is there."""
        self.ahead(monkeypatch, 3600)
        kea.host["clock"].daemon, kea.host["clock"].helper_build = False, 28
        change = asked(server)
        assert "could not say when Kea started" in change and self.AHEAD in change

    def test_a_restart_alone_leaves_it_and_the_two_steps_end_it(self, kea, server, monkeypatch):
        real = api._host.read_config_proof
        self.ahead(monkeypatch, 3600)
        kea.truth.restart()
        assert self.AHEAD in asked(server)
        monkeypatch.setattr(
            api._host, "read_config_proof", real
        )  # `touch`: the file has a time of the clock as it is now
        kea.host["clock"].touch()
        assert asked(server).startswith(NOBODY)
        kea.truth.restart()
        assert asked(server) == ""


class TestATurnOnThatDidNotTakeLeavesNoLock:
    """(E20, A4-4.) The turn-on writes Kea's file, Kea refuses the reload, Jen puts the file back: newer than anything the daemon loaded, so every change was refused until Kea restarted. The walk
    (`tests/test_investigation_model.py`) runs `turn_on` itself over it."""

    def proved(self, server, monkeypatch):
        monkeypatch.setattr(api, "declared_transport", lambda *a, **k: "api")
        monkeypatch.setattr(api, "pending_block", lambda *a, **k: "")
        held = {}
        assert api.api_daemon_differs(server, "dhcp4", must_answer=True, proved=held) == ""
        return held

    def written_and_put_back(self, kea, **left):
        """Two writes of the file, the second with the content before (and `left`): its bytes and its time are new."""
        kea.file = {**copy.deepcopy(kea.file), **left}
        clock = kea.host["clock"]
        clock.seen_sha = clock._sha()
        clock.touch()

    def test_the_next_change_goes(self, kea, server, monkeypatch):
        assert asked(server) == "", "and the start is on record"
        real, laid_out = api._host.read_config_proof, ["by Kea"]

        def read(*a, **k):
            """The file as it lies there: the same document in another layout has another sha256 (Jen's own rendering of a file Kea wrote)."""
            cfg, sha, times = real(*a, **k)
            return cfg, f"{laid_out[-1]}: {sha}", times

        monkeypatch.setattr(api._host, "read_config_proof", read)
        before, vouch = self.proved(server, monkeypatch), api.stored_vouch(SID)
        self.written_and_put_back(kea)
        laid_out.append("by Jen")
        proof = api.file_proof(server, "dhcp4", capture=False)
        assert proof["ok"] is False and "the daemon has not loaded that edit" in proof["why"], "the lock"
        assert api.note_the_put_back(server, "dhcp4", before) is True
        assert api.file_proof(server, "dhcp4", capture=False)["ok"] is True
        assert vouch["way"] == "start" and api.stored_vouch(SID) == vouch, (
            "never the vouch: it is judged by its own rule"
        )
        assert jen_changes(server, kea) == "" and kea.truth.erased == 0

    @pytest.mark.parametrize("since", ["a-commit", "a-restart", "another-content", "nothing-proved", "no-ssh"])
    def test_nothing_is_recorded_where_the_daemon_or_the_file_is_another(self, kea, server, monkeypatch, since):
        before = self.proved(server, monkeypatch)
        self.written_and_put_back(kea, **({"valid-lifetime": 77} if since == "another-content" else {}))
        if since == "a-commit":
            kea.truth.another_program_sets(BYTES)
        elif since == "a-restart":
            pid = kea.pid
            kea.host["clock"].tick(100)
            kea.truth.restart()
            kea.pid = (
                pid  # in its container: Kea's numbers are those of the start before, and only its second is another
            )
        elif since == "nothing-proved":
            before = {}
        elif since == "no-ssh":
            server["ssh_host"] = ""
        assert api.note_the_put_back(server, "dhcp4", before) is False
        assert api.stored_loaded(SID) is None

    def test_an_edit_after_it_is_still_refused(self, kea, server, monkeypatch):
        before = self.proved(server, monkeypatch)
        self.written_and_put_back(kea)
        assert api.note_the_put_back(server, "dhcp4", before) is True
        kea.truth.hand_edit(BYTES)
        assert api.file_proof(server, "dhcp4", capture=False)["ok"] is False

    def test_a_file_that_was_not_proved_gives_nothing_to_record(self, kea, server, monkeypatch):
        kea.truth.hand_edit(BYTES)
        monkeypatch.setattr(api, "declared_transport", lambda *a, **k: "api")
        monkeypatch.setattr(api, "pending_block", lambda *a, **k: "")
        held = {}
        assert "has not loaded that edit" in api.api_daemon_differs(server, "dhcp4", must_answer=True, proved=held)
        assert held["digest"] and not held["document"] and api.note_the_put_back(server, "dhcp4", held) is False


SECOND = 1_000_000_000


class TestAFileWrittenInTheSecondKeaStarted:
    """(E21, A4-2: 9 of 9 on real Kea.) The file's time is rounded up and Kea's start is rounded down, so a healthy server whose file was written less than a second before Kea started was refused every
    change. Both moments exact, from the Kea host, decide it; a file changed right after the start is still refused."""

    def same_second(self, kea, file_before=0.3):
        """Kea wrote its pid file at x.5; its configuration was complete `file_before` seconds earlier (later, where negative)."""
        clock = kea.host["clock"]
        kea.truth.restart()
        began = clock.started * SECOND + SECOND // 2
        clock.exact = (int(began - file_before * SECOND), began)
        clock.mtime = -(-clock.exact[0] // SECOND)
        return kea

    @pytest.mark.parametrize("empty", [True, False], ids=["an-option-with-no-value", "none"])
    def test_a_healthy_server_takes_changes(self, kea, server, empty):
        if not empty:
            for section in (kea.running, kea.file):
                section["subnet4"][0]["option-data"] = []
            kea.host["clock"].seen_sha = kea.host["clock"]._sha()
        self.same_second(kea)
        assert kea.host["clock"].mtime == kea.host["clock"].started + 1
        assert api.file_proof(server, "dhcp4", capture=False)["ok"] is True
        assert jen_changes(server, kea) == ""

    def test_control_a_helper_that_does_not_say(self, kea, server):
        self.same_second(kea)
        kea.host["clock"].exact = None
        assert "the daemon has not loaded that edit" in api.file_proof(server, "dhcp4", capture=False)["why"]
        assert asked(server).startswith(NOBODY)

    def test_an_edit_right_after_the_start_is_refused(self, kea, server):
        """The same rounded second, and Kea never read it: the attack on "take a file one second younger"."""
        kea.truth.hidden = BYTES
        self.same_second(kea, file_before=-0.2)
        kea.truth.hidden = BYTES
        assert kea.host["clock"].mtime == kea.host["clock"].started + 1
        assert api.file_proof(server, "dhcp4", capture=False)["ok"] is False
        assert asked(server).startswith(NOBODY) and may_turn_on(server) != ""
        assert kea.truth.hidden == BYTES and kea.truth.erased == 0

    TIMES = {"now": 1000, "file_ns": 899 * SECOND, "started_ns": 900 * SECOND}

    @pytest.mark.parametrize(
        "change,daemon,right",
        [
            ({}, {}, True),
            ({"file_ns": 900 * SECOND}, {}, False),
            ({"file_ns": 900 * SECOND - 1}, {}, True),
            ({"file_ns": None}, {}, None),
            ({"started_ns": None}, {}, None),
            ({"file_ns": True}, {}, None),
            ({"now": None}, {}, None),
            ({}, {"reload": 100 - api.BOOT_COMMIT_SECONDS}, True),
            ({}, {"reload": 99 - api.BOOT_COMMIT_SECONDS}, None),  # the last commit is not the start
            ({}, {"uptime": 103, "reload": 103}, None),  # the pid file is not as old as Kea says it is itself
            ({}, {"uptime": 97, "reload": 97}, None),
            ({}, {"uptime": 102, "reload": 102}, True),
            ({}, {"uptime": 98, "reload": 98}, True),
            ({}, None, None),
        ],
    )
    def test_when_the_two_moments_say_it(self, change, daemon, right):
        numbers = None if daemon is None else {"pid": 7, "uptime": 100, "reload": 100, **daemon}
        assert api._started_after_the_file({**self.TIMES, "daemon": numbers, **change}) is right

    @pytest.mark.parametrize(
        "touched,edited,taken", [(2, 1, True), (2.9, 1, True), (3, 1, False), (3, 2, False), (600, 300, False)]
    )
    def test_a_pid_file_touched_by_hand_reaches_less_than_three_seconds(self, touched, edited, taken):
        """The limit CFG-004 names: Kea started at 900, somebody touched its pid file `touched` seconds later, and the file was edited in between."""
        times = {
            "now": 1600,
            "file_ns": (900 + edited) * SECOND,
            "started_ns": int((900 + touched) * SECOND),
            "ctime": 900 + edited,
        }
        numbers = {"pid": 7, "uptime": 700, "reload": 700}
        assert (api._started_after_the_file({**times, "daemon": numbers}) is True) is taken
        assert api._loaded_since({**times, "daemon": numbers}, 900 + edited, 900) is taken

    @pytest.mark.parametrize(
        "change,commit,taken",
        [
            ({}, 1, False),  # opened at 900.98, edited at 900.99, committed at 901
            ({"file_ns": 900 * SECOND + 970_000_000}, 1, True),  # complete before Kea opened it
            ({"started_ns": None}, 1, True),  # an older helper: the whole seconds, as before
            ({"ctime": 950}, 1, True),  # `allow-config-write` at the switch to Live API: no word on the content
            ({"ctime": None}, 1, True),
            ({"mtime": 900}, 1, True),  # not the second of the load
            ({"mtime": 902}, 1, False),
            ({}, api.BOOT_COMMIT_SECONDS + 1, False),
            (
                {"mtime": 901 + api.BOOT_COMMIT_SECONDS},
                api.BOOT_COMMIT_SECONDS + 1,
                True,
            ),  # a load that is not the start
        ],
    )
    def test_the_second_of_the_load_is_the_exact_times_question(self, change, commit, taken):
        exact = {"file_ns": 900 * SECOND + 990_000_000, "started_ns": 900 * SECOND + 980_000_000}
        times = {"now": 1000, "mtime": 901, "ctime": change.get("mtime", 901), **exact, **change}
        times["daemon"] = {"pid": 7, "uptime": 100, "reload": 100 - commit}
        if commit > 1 and "mtime" not in change:
            times["mtime"] = times["ctime"] = 902 + commit
        assert api._loaded_since(times, times["mtime"], 900 + commit) is taken

    def test_an_edit_between_opening_and_commit_is_not_written_over(self, kea, server):
        """The whole path: the edit changes only bytes the daemon does not show, so nothing but the times says that Kea never read it."""
        clock = kea.host["clock"]
        kea.truth.restart()
        second = clock.started
        clock.loaded_at = second + 1
        kea.file["subnet4"][0]["option-data"] = [{"code": 43, "csv-format": False, "data": BYTES}]
        clock.seen_sha = clock._sha()  # written when the next lines say, not when the clock looks
        clock.exact = (second * SECOND + 990_000_000, second * SECOND + 980_000_000)
        clock.mtime = clock.ctime = second + 1
        said = api.file_proof(server, "dhcp4", capture=False)
        assert said["ok"] is False and "the daemon has not loaded that edit" in said["why"]
        clock.exact = None  # the control: what 7.4.3 and an older helper say
        assert api.file_proof(server, "dhcp4", capture=False)["ok"] is True

    def test_no_times_say_nothing(self):
        assert api._started_after_the_file(None) is None and api._came_to_be(None) is None


class TestHowLongAReadingMayTake:
    """(E21's round, the reader's mutation R05) After Jen's own set the daemon's last commit counts as Jen's only where it is no older than the command, plus the one second two whole numbers can
    turn by: with ten, a set of another program nine seconds BEFORE Jen's refused one would be recorded as Jen's."""

    @pytest.mark.parametrize(
        "since,took,right", [(0, 0.2, True), (1, 0.2, True), (2, 0.2, False), (3, 2.1, True), (4, 2.1, False)]
    )
    def test_the_commit_is_no_older_than_the_command(self, monkeypatch, server, since, took, right):
        monkeypatch.setattr(api, "_mono", lambda: 100.0 + took)
        monkeypatch.setattr(
            api, "_status", lambda *a: {"pid": 7, "uptime": 500, "reload": since, "commit": 500 - since}
        )
        assert (api._status_of(server, "dhcp4", 100.0) is not None) is right

# ruff: noqa: F811 - the fixtures are imported from the API tests and asked for by name
"""Q289, lane O (CFG-015, CFG-017): the ways out where a value Kea does not report stands in the way. Rows NF, NH, NI, OS, OC and OF of the pass on 7.4.1.

The daemon is the stateful fake of `tests/e2e/_fake_kea_server.py` holding what a real one answers: `running` is the daemon's configuration (`data` "" for such an option), `file` the file on its
host, and `config-write` puts the first over the second as Kea does. The same roads were walked on real kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4. Each test names its control.
"""

import copy
import re

import pytest

from jen.services import kea_api_config as api
from jen.services import kea_changeset as cs
from jen.services import kea_transport_switch as switch
from tests import _kea_api_world as world
from tests import _write_mode_render as card
from tests.test_kea_api_config import (  # noqa: F401  (fixtures)
    SID,
    fake,
    file_proof_follows_the_read,
    probes,
    refusal,
    server,
    store,
)
from tests.test_q286_changeset import settings  # noqa: F401
from tests.test_q288_c_unproved import recorded  # noqa: F401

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
GONE = "without the bytes of option 43 at subnet 1, which Kea had not reported"


@pytest.fixture
def held(fake, server, store, monkeypatch):
    """A Live API server whose daemon serves raw 43 at its first subnet and answers "" for it; Jen reads its file over SSH."""
    subnet = fake.running["subnet4"][0]["id"]
    assert subnet == 1, "the sentences below name subnet 1"
    file = copy.deepcopy(fake.running)
    fake.running["subnet4"][0]["option-data"] = [copy.deepcopy(ECHO)]
    fake.set_running(fake.running)
    file["subnet4"][0]["option-data"] = [dict(ECHO, data=BYTES)]
    fake.file = file
    fake.host = world.host_reads_the_fakes_file(monkeypatch, fake, store, server_id=SID)
    # (Q290) the daemon STARTED from this file and has taken no configuration since: only then is the file what it holds (`_Witness`)
    fake.host["clock"].started = fake.host["clock"].loaded_at
    server["ssh_host"] = "10.0.0.5"
    return fake


@pytest.fixture
def no_value(held):
    """The same, and the file has no value for the option either."""
    held.file["subnet4"][0]["option-data"] = [{"code": 43}]
    held.host["clock"].seen_sha = None
    held.host["clock"].observe()
    return held


def change(server, **kw):
    cfg, digest = api.read(server, "dhcp4", capture=False)
    candidate = copy.deepcopy(cfg)
    candidate["Dhcp4"]["valid-lifetime"] = 7200
    return api.apply(server, "dhcp4", candidate, digest, "a change", before_cfg=cfg, **kw)


def of_file(fake):
    return fake.file["subnet4"][0]["option-data"][0].get("data")


def pend(fake, server, store, *, arrived):
    """A change that was not finished: its record is there, and the daemon has it (`arrived`) or does not."""
    cfg, digest = api.read(server, "dhcp4", capture=False)
    candidate = copy.deepcopy(cfg)
    candidate["Dhcp4"]["valid-lifetime"] = 7200
    sha = fake.host["sha"]({"Dhcp4": fake.file})
    store.record(SID, "dhcp4", candidate, digest, "a change", hash_kind="kea", source="pending", file_sha256=sha)
    if arrived:
        fake.set_running(candidate["Dhcp4"])
    fake.commands.clear()


class TestAnOptionWithNoValue:
    """NF, D3."""

    def test_the_file_says_there_is_nothing_so_the_change_goes(self, no_value, server):
        res = change(server)
        assert res["ok"], res
        assert "config-set" in no_value.commands

    def test_control_the_file_has_bytes_so_nothing_is_sent(self, held, server):
        res = change(server)
        assert (res["ok"], res["code"]) == (False, "guard")
        assert res["detail"].startswith(f"Kea does not report the bytes of {WHAT} over its API")
        assert "config-set" not in held.commands and of_file(held) == BYTES

    def test_no_ssh_the_sentence_is_true_of_an_option_that_has_none(self, no_value, server):
        server.pop("ssh_host")
        said = change(server)["detail"]
        assert "it answers the same for an option that has none and for one whose bytes it does not report" in said
        assert "Jen has no SSH host for this server and cannot look in Kea's file" in said
        assert "If it is meant to have no value, delete it on the Options page" in said
        assert "config-set" not in no_value.commands

    def test_a_file_that_cannot_be_read_is_not_an_empty_one(self, held, server, monkeypatch):
        """D3: a read that failed answers nothing; it never lets the change through."""
        monkeypatch.setattr("jen.services.kea_host.read_config_proof", lambda *a, **k: (None, None, None))
        cfg, digest = api.read(server, "dhcp4", capture=False)
        said = api.unreported_guard("dhcp4", cfg, cfg, server, digest=digest)
        assert (
            "could not be read (check the SSH connection)" in said and "or try again when the file can be read" in said
        )

    @pytest.mark.parametrize("whole", ["", api.RENDERED_WHOLE], ids=["a-switch-of-7.4.0", "a-switch-of-7.4.2"])
    def test_a_file_a_switch_wrote_does_not_say_there_is_nothing(self, no_value, server, store, whole):
        """R2: a switch lets Kea write its file, and Kea writes "" for bytes the daemon still serves. (Q290, PN) 7.4.2 believed such a file when its own switch had written it, and the file
        of every ordinary change; no file Kea wrote is evidence until Kea has STARTED from it (`tests/test_q290_o_witness.py` holds the rule)."""
        clock = no_value.host["clock"]
        no_value.file = copy.deepcopy(no_value.running)
        clock.observe()
        sha = no_value.host["sha"]({"Dhcp4": no_value.file})
        summary = f"transport switched file -> api by admin{whole}"
        store.record(SID, "dhcp4", {"Dhcp4": no_value.file}, sha, summary, hash_kind="raw", source="rendering")
        cfg, digest = api.read(server, "dhcp4", capture=False)
        said = api.unreported_guard("dhcp4", cfg, cfg, server, digest=digest)
        assert "has not started from its file since that file was last written" in said
        assert "or restart Kea on that host, which then runs what its file says" in said
        clock.restart()
        assert api.unreported_guard("dhcp4", cfg, cfg, server, digest=digest) == "", "the way out the sentence names"


class TestTheWayTheSentenceNames:
    """OC, OF, D9: a way that works on this server, for the place the option is in."""

    @pytest.fixture
    def say(self, server):
        def fn(section, *, ssh=False, mode="api", file=None):
            doc = {"Dhcp4": section}
            srv = dict(server, config_transport=mode)
            if ssh:
                srv["ssh_host"] = "10.0.0.5"
            return api.unreported_guard("dhcp4", doc, doc, srv, digest="D")

        return fn

    def _sub(self, **more):
        return {"option-data": [], "subnet4": [{"id": 1, "subnet": "10.0.0.0/24", **more}]}

    def test_a_reservation_is_deleted_not_edited(self, say):
        said = say(self._sub(reservations=[{"hw-address": "aa:bb:cc:00:00:01", "option-data": [ECHO]}]))
        assert "Delete that reservation (add it again without the option if it is still needed)" in said
        assert "Options page" not in said

    def test_a_shared_networks_subnet_is_on_the_options_page(self, say):
        said = say({"shared-networks": [{"name": "n", "subnet4": [{"id": 7, "option-data": [ECHO]}]}]})
        assert "option 43 at subnet 7" in said and "delete it on the Options page" in said

    def test_82_cannot_be_saved_again(self, say):
        said = say(self._sub(**{"option-data": [dict(ECHO, code=82, name="dhcp-agent-options")]}))
        assert "option 82 at subnet 1" in said and "save" not in said

    def test_a_global_reservation(self, say):
        said = say({"reservations": [{"client-id": "01:02", "option-data": [ECHO]}]})
        assert "Delete that reservation" in said

    def test_two_places_are_not_ended_by_one_change(self, say):
        """A change over the API sends the whole configuration, so ending one of two is refused for the other: the sentence sends nobody to the Options page for it."""
        doc = {"option-data": [ECHO], "subnet4": [{"id": 1, "option-data": [ECHO]}]}
        assert "There is more than one" in say(doc) and "Options page" not in say(doc)
        assert "restart Kea" in say(doc) and "give option 43 its definition" in say(doc)

    def test_two_places_with_ssh(self, held, server):
        held.running["option-data"] = [copy.deepcopy(ECHO)]
        held.file["option-data"] = [dict(ECHO, data=BYTES)]
        doc = {"Dhcp4": held.running}
        said = api.unreported_guard("dhcp4", doc, doc, server, digest=held.digest())
        assert "switch this server to File over SSH on its Write mode card" in said

    @pytest.mark.parametrize(
        "defs,entry,words",
        [
            ([], ECHO, "has no definition of type binary for option 43"),
            (
                [{"code": 43, "space": "dhcp4", "type": "empty", "encapsulate": "x"}],
                ECHO,
                "with the type empty, for sub-options",
            ),
            ([{"code": 43, "space": "dhcp4", "type": "empty"}], ECHO, "Kea keeps no bytes for such an option"),
            ([], dict(ECHO, code=82), "Jen has no definition that changes that"),
        ],
        ids=["no-definition", "empty-encapsulate", "empty-alone", "82"],
    )
    def test_bytes_a_change_brings(self, server, defs, entry, words):
        """NE, D4: Kea would take them and not report them, so the next change would lose them: nothing is sent."""
        running = {"Dhcp4": self._sub(**{"option-data": []})}
        candidate = {"Dhcp4": self._sub(**{"option-data": [dict(entry, data=BYTES)]})}
        candidate["Dhcp4"]["option-def"] = defs
        said = api.unreported_guard("dhcp4", running, candidate, server)
        assert words in said and "nothing was sent" in said


class TestAWaitingChangeCanBeEnded:
    """NH, D7: the settlement still refuses, and one named consent ends it. The consent is for exactly what the card showed."""

    @pytest.mark.parametrize("arrived", [False, True], ids=["never-arrived", "live"])
    def test_without_the_box_it_waits_and_says_where_the_box_is(self, held, server, store, arrived):
        pend(held, server, store, arrived=arrived)
        lines, settled = api.settle_pending(server, "dhcp4")
        assert not settled and store.pending(SID, "dhcp4") is not None
        assert "Tick the box beside Settle it now on the server's Write mode card" in " ".join(lines)
        assert "config-set" not in held.commands and of_file(held) == BYTES

    def test_a_change_kea_never_got_ends_and_the_file_keeps_the_bytes(self, held, server, store):
        pend(held, server, store, arrived=False)
        offer = api.pending_replace(server, "dhcp4")
        assert offer["what"] == WHAT
        assert offer["label"] == (
            f"Settle it and take the bytes of {WHAT} out of the running Kea. Its file keeps them: restart Kea on that host afterward to serve them again."
        )
        lines, settled = api.settle_pending(server, "dhcp4", replace=offer["token"])
        assert settled and store.pending(SID, "dhcp4") is None
        assert GONE in " ".join(lines) and "restart Kea on that host to load its file" in " ".join(lines)
        assert "config-write" not in held.commands and of_file(held) == BYTES

    def test_a_change_kea_runs_is_finished_and_the_file_loses_them(self, held, server, store):
        pend(held, server, store, arrived=True)
        offer = api.pending_replace(server, "dhcp4")
        assert offer["label"] == (
            f"Finish it and replace the bytes of {WHAT} in the file with nothing. If the running Kea has them, they go out of it too."
        )
        lines, settled = api.settle_pending(server, "dhcp4", replace=offer["token"])
        assert settled and store.pending(SID, "dhcp4") is None and GONE in " ".join(lines)
        assert held.file == held.running and of_file(held) == ""

    def test_a_yes_for_one_option_never_covers_another(self, held, server, store):
        pend(held, server, store, arrived=False)
        for word in ("on", "option 43 at subnet 2", f"{WHAT} and client class x"):
            _lines, settled = api.settle_pending(server, "dhcp4", replace=word)
            assert not settled and "config-set" not in held.commands, word

    def test_no_box_where_nothing_would_be_lost(self, no_value, server, store):
        pend(no_value, server, store, arrived=False)
        assert api.pending_replace(server, "dhcp4") is None
        _lines, settled = api.settle_pending(server, "dhcp4")
        assert settled

    def test_nothing_waits_no_box(self, held, server):
        assert api.pending_replace(server, "dhcp4") is None

    def test_a_plain_change_gets_no_consent(self, held, server, store):
        """D7: no caller but the settlement: a change over a waiting one is refused, and so is a change with none waiting."""
        pend(held, server, store, arrived=False)
        res = change(server)
        assert not res["ok"] and "config-set" not in held.commands
        assert "replace" not in api.apply.__code__.co_varnames

    @pytest.mark.parametrize("mode", ["api", "file"])
    def test_the_card_shows_the_box_with_its_label(self, monkeypatch, mode):
        srv = dict(card.S_API if mode == "api" else card.S_FILE)
        label = f"Finish it and replace the bytes of {WHAT} in the file with nothing."
        offer = {"what": WHAT, "label": label, "token": "0123456789abcdef" * 2, "places": [WHAT]}
        _cards, html = card.render(
            monkeypatch, [srv], {srv["id"]: card.GOOD}, pending=True, pending_note="a change", replace=offer
        )
        boxes = re.findall(r'<label data-(settle|switch)-replace="[^"]*">(.*?)</label>', html, re.S)
        assert [k for k, _b in boxes].count("settle") == 1
        assert [k for k, _b in boxes].count("switch") == 1, "the panel of the mode it is not in"
        for _kind, body in boxes:
            assert (
                'name="replace_unreported"' in body and f'value="{offer["token"]}"' in body and offer["label"] in body
            )
            assert "checked" not in body

    def test_control_no_offer_no_box(self, monkeypatch):
        srv = dict(card.S_API)
        _cards, html = card.render(monkeypatch, [srv], {2: card.GOOD}, pending=True, pending_note="a change")
        assert "replace_unreported" not in html


@pytest.fixture
def quiet(monkeypatch):
    from jen import config as jen_config

    kept = []
    monkeypatch.setattr(jen_config.app_config, "write_value", lambda section, key, value, **k: kept.append(value))
    monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal_for", lambda *a, **k: "")
    return kept


class TestToFileOverSsh:
    """OS and the second way out of NH, D8."""

    def test_bytes_kea_does_not_report_are_no_difference(self, held, server, quiet):
        """OS: the file proof answered "none" for as long as the option was there, so the plain switch was refused too."""
        assert api.file_proof(server, "dhcp4", capture=False)["ok"] is True
        res = switch.switch(server, "file")
        assert res["ok"] and quiet == ["file"], res
        assert "config-write" not in held.commands and of_file(held) == BYTES

    def _edited(self, held):
        held.host["clock"].edit(dict(copy.deepcopy(held.file), **{"valid-lifetime": 4321}))

    def test_an_edit_and_no_discard_is_refused_and_says_what_the_box_does(self, held, server, quiet):
        self._edited(held)
        res = switch.switch(server, "file")
        assert not res["ok"] and res["needs"] == "discard_file_edit" and quiet == []
        assert (
            "take the file as it is (it holds a value Kea does not report over its API, so it is not overwritten)"
            in res["line"]
        )

    def test_with_the_discard_the_file_is_taken_as_it_is(self, held, server, quiet):
        self._edited(held)
        res = switch.switch(server, "file", consents={"discard_file_edit"})
        assert res["ok"] and quiet == ["file"], res
        assert "config-write" not in held.commands and "config-set" not in held.commands
        assert of_file(held) == BYTES and held.file["valid-lifetime"] == 4321
        assert "nothing in it was discarded" in res["line"] and WHAT in res["line"]
        assert "until its next restart: press Restart Kea for this server on the Servers page" in res["line"]
        assert "discard_file_edit" not in (res.get("consents") or []), (
            "nothing was discarded, so the audit row names no discard"
        )

    def test_control_a_file_with_nothing_hidden_is_overwritten_as_before(self, no_value, server, quiet):
        self._edited(no_value)
        res = switch.switch(server, "file", consents={"discard_file_edit"})
        assert res["ok"] and "config-write" in no_value.commands
        assert no_value.file == no_value.running and "taken as it is" not in res["line"]

    @pytest.mark.parametrize("arrived", [False, True], ids=["never-arrived", "live"])
    def test_a_waiting_change_is_ended_with_nothing_sent(self, held, server, store, quiet, arrived):
        pend(held, server, store, arrived=arrived)
        res = switch.switch(server, "file", consents={"discard_file_edit"})
        assert res["ok"] and res["dropped"], res
        assert "config-set" not in held.commands and "config-write" not in held.commands and of_file(held) == BYTES
        assert store.pending(SID, "dhcp4") is None and [r["source"] for r in store.rows].count("damaged") == 1
        assert "the unfinished change was ended with nothing sent and stays in Config history" in res["line"]

    @pytest.mark.parametrize("arrived", [False, True], ids=["never-arrived", "live"])
    def test_control_neither_box_leaves_it_waiting(self, held, server, store, quiet, arrived):
        pend(held, server, store, arrived=arrived)
        res = switch.switch(server, "file")
        assert not res["ok"] and quiet == [] and store.pending(SID, "dhcp4") is not None
        assert "config-set" not in held.commands and "keeps the file as it is and drops the change" in res["line"]

    def test_the_other_box_settles_first(self, held, server, store, quiet):
        pend(held, server, store, arrived=False)
        res = switch.switch(server, "file", replace=api.pending_replace(server, "dhcp4")["token"])
        assert res["ok"] and "config-set" in held.commands, res
        assert f"an unsettled change was settled first without the bytes of {WHAT}" in res["line"]
        assert of_file(held) == BYTES, "the change never arrived: its settlement writes no file"

    def test_the_record_is_pending_again_when_the_switch_does_not_come_about(
        self, held, server, store, quiet, monkeypatch
    ):
        pend(held, server, store, arrived=False)
        before = copy.deepcopy(store.pending(SID, "dhcp4"))
        monkeypatch.setattr(switch, "_to_file", lambda *a, **k: {"ok": False, "line": "no"})
        res = switch.switch(server, "file", consents={"discard_file_edit"})
        assert not res["ok"] and store.pending(SID, "dhcp4") == before

    def test_a_record_that_is_young_is_never_dropped(self, held, server, store, quiet, monkeypatch):
        """A slow Kea may still be applying the set: 120 seconds hold here as everywhere."""
        pend(held, server, store, arrived=False)
        monkeypatch.setattr(api, "_row_age_seconds", lambda row: 5.0)
        res = switch.switch(server, "file", consents={"discard_file_edit"})
        assert not res["ok"] and store.pending(SID, "dhcp4") is not None


class TestAStateIsPutBack:
    """NI, D6: a rollback is never refused for a value Kea does not report, and says what it could not put back."""

    def _before(self, fake):
        doc = {"Dhcp4": copy.deepcopy(fake.running)}
        doc["Dhcp4"]["subnet4"][0]["option-data"] = [copy.deepcopy(ECHO)]
        return doc

    def _saved(self, fake):
        """The daemon after 43 was deleted there: it reports the state as it is."""
        fake.running["subnet4"][0]["option-data"] = []
        fake.set_running(fake.running)

    def test_a_rollback_is_sent_and_says_it(self, fake, server):
        before = self._before(fake)
        self._saved(fake)
        cfg, digest = api.read(server, "dhcp4", capture=False)
        res = api.apply(server, "dhcp4", before, digest, "rollback", before_cfg=cfg, source="rollback")
        assert res["ok"] and "config-set" in fake.commands
        assert res["left_out"] == (
            f"put back without the bytes of {WHAT} (if it had any), which Kea had not reported; set them again if they are needed"
        )

    def test_control_a_change_with_the_same_document_is_refused(self, fake, server):
        before = self._before(fake)
        self._saved(fake)
        cfg, digest = api.read(server, "dhcp4", capture=False)
        res = api.apply(server, "dhcp4", before, digest, "x", before_cfg=cfg)
        assert (res["ok"], res["code"]) == (False, "guard") and "config-set" not in fake.commands

    def test_the_hosts_own_material_is_still_guarded(self, fake, server):
        before = self._before(fake)
        before["Dhcp4"]["control-sockets"] = [{"socket-type": "http", "socket-port": 9}]
        self._saved(fake)
        cfg, digest = api.read(server, "dhcp4", capture=False)
        res = api.apply(server, "dhcp4", before, digest, "rollback", before_cfg=cfg, source="rollback")
        assert res["code"] == "guard" and "config-set" not in fake.commands

    @pytest.mark.parametrize(
        "own,ok", [(True, True), (False, False)], ids=["a-revision-of-jen", "a-revision-jen-found"]
    )
    def test_a_restore_of_a_revision_jen_wrote(self, fake, server, own, ok):
        before = self._before(fake)
        self._saved(fake)
        cfg, digest = api.read(server, "dhcp4", capture=False)
        res = api.apply(server, "dhcp4", before, digest, "restore", before_cfg=cfg, source="restore", jens_own=own)
        assert res["ok"] is ok and bool(res.get("left_out")) is ok

    def test_a_restore_that_would_take_bytes_the_daemon_has_now_is_refused(self, held, server):
        """R2: what is lost there is lost by the restore, not by the past."""
        cfg, digest = api.read(server, "dhcp4", capture=False)
        candidate = copy.deepcopy(cfg)
        candidate["Dhcp4"]["valid-lifetime"] = 60
        res = api.apply(server, "dhcp4", candidate, digest, "restore", before_cfg=cfg, source="restore", jens_own=True)
        assert (res["ok"], res["code"]) == (False, "guard") and "config-set" not in held.commands

    def test_a_refused_change_that_is_put_back_names_what_is_gone(self, fake, server):
        """The sentence of `_after_a_set_failure`: Kea refused the set, and Jen sends the configuration before it again."""
        fake.running["subnet4"][0]["option-data"] = [copy.deepcopy(ECHO)]
        fake.set_running(fake.running)
        cfg, digest = api.read(server, "dhcp4", capture=False)
        candidate = copy.deepcopy(cfg)
        candidate["Dhcp4"]["subnet4"][0]["option-data"] = []
        fake.set_fails = "refused"
        res = api.apply(server, "dhcp4", candidate, digest, "x", before_cfg=cfg)
        assert not res["ok"]
        assert (
            f"Jen applied the previous configuration again, without the bytes of {WHAT} (if it had any), which Kea had not reported"
            in res["detail"]
        )

    def test_the_change_set_says_it_under_the_servers_name(self):
        lines = []
        t = type("T", (), {"name": "kea-a"})()
        cs._say_left_out(t, {"ok": True, "left_out": "put back without the bytes of x"}, lines)
        cs._say_left_out(t, {"ok": True}, lines)
        assert lines == [("warning", "⚠️ kea-a: put back without the bytes of x")]


class TestARollbackThatLeftItsRecord:
    """The gap `rolled_unproved_ids` (Q288, LZ): the notice of a rollback Kea never confirmed ends when ITS settlement finishes it, and not when the settlement removes it."""

    @pytest.mark.parametrize("finished,left", [(True, 0), (False, 1)], ids=["finished", "removed"])
    def test_it_ends_with_the_rollbacks_own_settlement(self, recorded, finished, left):
        result = cs.ChangeSetResult(
            "rollback_failed", "error", [], needs_hands=["kea-a"], needs_hands_ids=[1], rolled_unproved_ids=[1]
        )
        cs.record_outcome(result, "dhcp4", "a change")
        assert [i["rolled_unproved_ids"] for i in cs.unsettled_changes(strict=True)] == [[1]]
        cs.settled({"id": 1, "name": "kea-a"}, "dhcp4", {"Dhcp4": {}} if finished else None)
        assert len(cs.unsettled_changes(strict=True)) == left

    def test_control_the_settlement_of_another_server_leaves_it(self, recorded):
        result = cs.ChangeSetResult(
            "rollback_failed", "error", [], needs_hands=["kea-a"], needs_hands_ids=[1], rolled_unproved_ids=[1]
        )
        cs.record_outcome(result, "dhcp4", "a change")
        cs.settled({"id": 2, "name": "kea-b"}, "dhcp4", {"Dhcp4": {}})
        assert len(cs.unsettled_changes(strict=True)) == 1

# ruff: noqa: F811 - the fixtures are imported from the API tests and asked for by name
"""Q291, lane O (INV-016, decision E26; readers B1 and C1): a write that makes Kea read its file is refused where the running Kea has something its file does not hold.

What was wrong, also in 7.4.3: another program sends Kea a subnet or an option over the API and writes no file; somebody opens a page of Jen's, which records what Kea runs; investigation logging is
turned on. The question before the reload compared the daemon with the NEWEST recorded configuration, by then the other program's own, and a file that is Jen's last rendering was a proof by
itself. "Investigation logging on", and the subnet was gone. The older questions still decide first, as in 7.4.3; then the running configuration is compared with the file, one way, and that
comparison can only refuse. Where a comparison is the only ground, a superadmin may tick one box.

The fakes are those of `tests/test_q290_o_witness.py`. The comparison itself is held by `tests/test_q291_only_running.py`, on what real daemons answered."""

import copy
import pathlib

import pytest

from jen.services import kea_api_config as api
from jen.services import kea_config_edit as edit
from jen.services import kea_transport_switch as switch
from tests.test_kea_api_config import (  # noqa: F401  (fixtures)
    SID,
    fake,
    file_proof_follows_the_read,
    probes,
    refusal,
    server,
    store,
)
from tests.test_q290_o_witness import jen_changes as sent_by_jen
from tests.test_q290_o_witness import kea  # noqa: F401  (the fixture)

ROOT = pathlib.Path(__file__).resolve().parent.parent
ENDS = "Kea on kea-a runs what its file does not hold: "
NOT_LAST = "Kea on kea-a runs a configuration that is not the one Jen last recorded for it"
ADDED = {"id": 77, "subnet": "10.77.0.0/24", "pools": []}


@pytest.fixture(autouse=True)
def the_version(monkeypatch):
    monkeypatch.setattr(api, "daemon_version", lambda *a, **k: "3.0.5")


def jen_changes(server, kea):
    """One change of Jen's with its `config-write`, and the row its caller records: the file is Jen's own last rendering (proof `rendering`)."""
    said = sent_by_jen(server, kea)
    api.record_rendering_after_write(server, "dhcp4", "a change")
    assert api.file_proof(server, "dhcp4", capture=False)["how"] == "rendering"
    return said


def another_program_sets(kea, change):
    now = copy.deepcopy(kea.running)
    change(now)
    kea.set_running(now)


def a_page_is_opened(server):
    """What every page that reads Kea's configuration does: a configuration Jen did not write is a row "changed outside Jen"."""
    api.read(server, "dhcp4")
    assert api._rev.latest_of_kind(SID, "dhcp4", "kea")["source"] in api.NOT_JENS


def turn_on(server, proved=None):
    return api.api_daemon_differs(server, "dhcp4", must_answer=True, **({} if proved is None else {"proved": proved}))


CHANGES = {
    "a subnet": (lambda c: c["subnet4"].append(copy.deepcopy(ADDED)), "subnet 77 (10.77.0.0/24)"),
    "an option": (
        lambda c: (
            c["subnet4"][0]
            .setdefault("option-data", [])
            .append({"code": 42, "name": "ntp-servers", "space": "dhcp4", "data": "10.0.0.9", "csv-format": True})
        ),
        "option 42 at subnet",
    ),
    "a default the file leaves out": (
        lambda c: c.update({"decline-probation-period": 123}),
        "decline-probation-period",
    ),
}


@pytest.fixture
def plain(kea, server):
    """A server whose Kea shows no option without a value (those have a question and ways out of their own, `reload_refusal`), with a file that is Jen's own last rendering."""
    bare = copy.deepcopy(kea.running)
    bare["subnet4"][0].pop("option-data")
    kea.set_running(bare)
    kea.truth.kea_writes_its_file()
    assert jen_changes(server, kea) == ""
    ran = {"Dhcp4": copy.deepcopy(kea.running)}
    api._rev.record(SID, "dhcp4", ran, kea.digest(), "a change", hash_kind="kea", source="jen")
    assert turn_on(server) == ""
    return kea


class TestTheLastQuestionBeforeTheReload:
    """(B1-7.) Between the comparison and the reload lie the write of the file and the arming of the Kea host, seconds of SSH. The walk (`tests/test_investigation_model.py`, the fault "set between")
    runs `turn_on` itself over it."""

    def compared(self, kea, server):
        proved = {}
        assert api.api_daemon_differs(server, "dhcp4", must_answer=True, proved=proved) == ""
        return proved

    def test_nothing_moved(self, plain, server):
        assert api.moved_since(server, "dhcp4", self.compared(plain, server)) == ""

    def test_a_server_over_ssh_is_asked_nothing(self, plain, server):
        before = len(plain.commands)
        assert api.moved_since(server, "dhcp4", {}) == "" == api.moved_since(server, "dhcp4", None)
        assert len(plain.commands) == before

    def test_a_set_that_kea_shows(self, plain, server):
        proved = self.compared(plain, server)
        another_program_sets(plain, CHANGES["a subnet"][0])
        assert api.moved_since(server, "dhcp4", proved).startswith("Another program gave Kea on kea-a a configuration")

    def test_a_hook_command_that_moves_no_commit(self, plain, server):
        """`subnet4-add`: Kea's number of its last commit stays (`pass/q291/k/FACTS.md`); the digest does not."""
        proved = self.compared(plain, server)
        numbers = api._status(server, "dhcp4")
        plain.running["subnet4"].append(copy.deepcopy(ADDED))
        assert api._status(server, "dhcp4") == numbers
        assert api.moved_since(server, "dhcp4", proved).startswith("Another program gave Kea on kea-a a configuration")

    def test_a_set_that_kea_does_not_show(self, plain, server):
        """The digest stays; Kea's number of its last commit does not."""
        proved = self.compared(plain, server)
        digest = plain.digest()
        plain.truth.another_program_sets("0104C0A8010A")
        assert plain.digest() == digest
        assert api.moved_since(server, "dhcp4", proved).startswith("Another program gave Kea on kea-a a configuration")

    def test_a_kea_that_gave_no_times_is_asked_for_its_digest_alone(self, plain, server, monkeypatch):
        proved = dict(self.compared(plain, server), status=None)
        monkeypatch.setattr(api, "_status", lambda *a: None)
        assert api.moved_since(server, "dhcp4", proved) == ""
        another_program_sets(plain, CHANGES["a subnet"][0])
        assert api.moved_since(server, "dhcp4", proved).startswith("Another program gave Kea on kea-a a configuration")

    @pytest.mark.parametrize("silent", ["config-hash-get", "status-get"])
    def test_no_answer_is_not_the_same(self, plain, server, monkeypatch, silent):
        proved, real = self.compared(plain, server), api._cmd
        assert proved["digest"] and proved["status"]
        monkeypatch.setattr(
            api,
            "_cmd",
            lambda s, svc, c, *a, **k: {"result": 1, "text": "x"} if c == silent else real(s, svc, c, *a, **k),
        )
        assert "did not answer whether its configuration is still the one" in api.moved_since(server, "dhcp4", proved)


class TestATurnOnAsksWhatTheDaemonRuns:
    @pytest.mark.parametrize("what", sorted(CHANGES))
    def test_what_another_program_set_is_not_ended_once_a_page_was_opened(self, plain, server, what):
        """The one 7.4.3 let through."""
        change, place = CHANGES[what]
        another_program_sets(plain, change)
        a_page_is_opened(server)
        proved = {}
        said = turn_on(server, proved)
        assert said.startswith(ENDS) and place in said and "nothing was written" in said
        assert len(proved["asks"]["places"]) == 1 and proved["asks"]["places"][0].startswith(place)

    @pytest.mark.parametrize("what", sorted(CHANGES))
    def test_what_7_4_3_refused_is_refused(self, plain, server, what):
        """No page was opened: the digest Jen recorded decides, as it did; the sentence now names the place too."""
        another_program_sets(plain, CHANGES[what][0])
        assert api._rev.latest_of_kind(SID, "dhcp4", "kea")["sha256"] != plain.digest()
        assert turn_on(server).startswith(ENDS) and CHANGES[what][1] in turn_on(server)
        # asking it twice records nothing that would let the second one through
        assert turn_on(server).startswith(ENDS)

    def test_the_comparison_permits_nothing(self, plain, server, monkeypatch):
        """(R1) With a comparison that never sees a difference, everything the older questions refuse stays refused."""
        monkeypatch.setattr(api, "only_running", lambda *a: [])
        another_program_sets(plain, CHANGES["a subnet"][0])
        said = turn_on(server)
        assert said.startswith(NOT_LAST) and "Jen finds nothing in it that Kea's file does not hold" in said
        plain.truth.restart()
        plain.file["valid-lifetime"] = 61  # a hand edit, not loaded
        plain.host["clock"].tick()
        api._rev.record(SID, "dhcp4", {"Dhcp4": copy.deepcopy(plain.running)}, plain.digest(), "x", hash_kind="kea")
        proved = {}
        assert "the daemon has not loaded that edit" in turn_on(server, proved)
        assert "asks" not in proved, "a file Kea has not read has a way out of its own: a restart"

    def test_what_only_the_file_says_is_the_older_questions(self, plain, server):
        """Another program took a subnet OUT of the daemon. Nothing the daemon runs would end; without a page opened the digest refuses, as in 7.4.3, and with one it goes on, as in 7.4.3."""
        another_program_sets(plain, lambda c: c["subnet4"].pop(0))
        assert turn_on(server).startswith(NOT_LAST)
        a_page_is_opened(server)
        assert turn_on(server) == ""

    def test_the_writes_of_the_control_socket_forms_are_asked_too(self, plain, server):
        """They write the file and restart Kea. They have no box, so they are refused where the second way out is true: Kea's own configuration is on record and can be restored."""
        assert api.api_daemon_differs(server, "dhcp4") == ""
        another_program_sets(plain, CHANGES["a subnet"][0])
        assert "is not the one Jen last recorded" in api.api_daemon_differs(server, "dhcp4")
        a_page_is_opened(server)
        said = api.api_daemon_differs(server, "dhcp4")
        assert said.startswith(ENDS) and "restore revision #" in said and "superadmin" not in said

    def test_a_form_with_no_way_out_goes_on_as_in_7_4_3(self, plain, server, monkeypatch):
        another_program_sets(plain, CHANGES["a subnet"][0])
        a_page_is_opened(server)
        monkeypatch.setattr(api, "_the_way_to_keep_it", lambda *a: "")
        assert api.api_daemon_differs(server, "dhcp4") == "" and turn_on(server).startswith(ENDS)

    def test_the_revision_is_named_only_where_it_is_what_kea_runs(self, plain, server):
        another_program_sets(plain, CHANGES["a subnet"][0])
        assert "restore revision" not in turn_on(server), "the newest row is not what Kea runs"
        a_page_is_opened(server)
        newest = api._rev.latest_of_kind(SID, "dhcp4", "kea")
        assert newest["sha256"] == plain.digest() and f"restore revision #{newest['id']} on Servers" in turn_on(server)
        # and that way out works: the restore's `config-write` puts it in the file
        plain.truth.kea_writes_its_file()
        plain.truth.restart()
        assert turn_on(server) == "" and any(s["id"] == 77 for s in plain.running["subnet4"])

    def test_no_refusal_by_the_comparison_names_a_restart(self, plain, server):
        another_program_sets(plain, CHANGES["a subnet"][0])
        a_page_is_opened(server)
        assert "estart Kea" not in turn_on(server)

    def test_a_program_that_writes_the_file_too_is_refused_as_in_7_4_3(self, plain, server):
        """`config-set` and then `config-write` by another program: the file is newer than the last load. Its way out is a restart, and it works."""
        another_program_sets(plain, CHANGES["a subnet"][0])
        plain.truth.kea_writes_its_file()
        a_page_is_opened(server)
        assert "the daemon has not loaded that edit" in turn_on(server) and "restart Kea there" in turn_on(server)
        plain.truth.restart()
        a_page_is_opened(server)
        assert turn_on(server) == ""

    def test_an_option_with_no_value_keeps_its_own_question(self, kea, server):
        assert jen_changes(server, kea) == ""
        kea.truth.hand_edit("0104c0a8010a")
        assert "the daemon has not loaded that edit" in turn_on(server)

    def test_a_session_that_is_on_is_no_difference(self, plain, server):
        """Extending a session: its marker and its logger are on both sides, or on one. Anything else that differs is still named."""
        both = edit.set_investigation_logging({"Dhcp4": copy.deepcopy(plain.file)}, "2099-01-01T00:00:00+00:00")
        both = both[0] if isinstance(both, tuple) else both
        with_it = both["Dhcp4"]
        assert api.only_running(server, "dhcp4", {"Dhcp4": with_it}, {"Dhcp4": plain.running}) == []
        on = copy.deepcopy(plain.running)
        on.update({k: v for k, v in with_it.items() if v != plain.file.get(k)})
        assert api.only_running(server, "dhcp4", {"Dhcp4": plain.file}, {"Dhcp4": on}) == []
        CHANGES["a subnet"][0](on)
        assert api.only_running(server, "dhcp4", {"Dhcp4": plain.file}, {"Dhcp4": on}) == ["subnet 77 (10.77.0.0/24)"]

    def test_a_kea_that_does_not_say_its_version(self, plain, server, monkeypatch):
        """What Kea writes out by itself cannot be told from what another program set: everything is named, and there is the box."""
        plain.file.pop("valid-lifetime", None)
        ran = copy.deepcopy(plain.running)
        plain.truth.restart()
        plain.set_running(ran)
        monkeypatch.setattr(api, "daemon_version", lambda *a, **k: "")
        proved = {}
        assert "valid-lifetime" in turn_on(server, proved) and proved["asks"]["token"]

    def test_a_file_that_cannot_be_read_refuses_the_turn_on(self, plain, server, monkeypatch):
        monkeypatch.setattr(api._host, "read_config_proof", lambda s, svc, capture=True: (None, None, None))
        assert "could not be read" in turn_on(server)

    def test_a_configuration_jen_did_not_record_is_refused_whatever_the_file_says(self, plain, server, monkeypatch):
        """(R1) The older refusal stands where the file cannot be read, where it holds an edit Kea has not loaded, and where a value is one Kea does not report; that value is then named as well."""
        another_program_sets(plain, CHANGES["a subnet"][0])
        older = "is not the one Jen last recorded for it (the daemon"
        with monkeypatch.context() as m:
            m.setattr(api._host, "read_config_proof", lambda s, svc, capture=True: (None, None, None))
            proved = {}
            assert older in turn_on(server, proved) and "asks" not in proved
        with monkeypatch.context() as m:
            m.setattr(api, "reload_refusal", lambda *a: "Kea reports option 43 with no value")
            proved = {}
            said = turn_on(server, proved)
            assert older in said and said.endswith(". Kea reports option 43 with no value") and "asks" not in proved
        plain.file["valid-lifetime"] = 61  # a hand edit, not loaded
        plain.host["clock"].tick()
        proved = {}
        assert older in turn_on(server, proved) and "asks" not in proved

    def test_an_option_with_no_value_refuses_by_itself(self, plain, server, monkeypatch):
        """The comparison finds nothing and the older questions say yes: the option's own question still refuses, in its own words, and the forms of the control sockets do not ask it."""
        monkeypatch.setattr(api, "reload_refusal", lambda *a: "Kea reports option 43 with no value")
        proved = {}
        assert turn_on(server, proved) == "Kea reports option 43 with no value" and "asks" not in proved
        assert api.api_daemon_differs(server, "dhcp4") == ""

    def test_a_server_with_no_file_jen_can_reach_is_refused_nothing_for_that(self, plain, server, monkeypatch):
        """No SSH to the Kea host: there is no file to compare, and that is no refusal."""
        monkeypatch.setattr(api, "file_proof", lambda *a, **k: api._proof(True, "no-file", why="no SSH to the host"))
        assert turn_on(server) == ""

    def test_the_forms_refuse_what_they_refused_and_nothing_for_a_file_they_cannot_read(
        self, plain, server, monkeypatch
    ):
        """(R1) The forms of the control sockets: a file that is not what the daemon runs is refused though it was loaded, as in 7.4.3, and a file that cannot be read is no refusal, as in 7.4.3."""
        not_it = api._proof(False, "none", why="the two differ", loaded_since=True)
        monkeypatch.setattr(api, "file_proof", lambda *a, seen, **k: seen.update(file={"Dhcp4": plain.file}) or not_it)
        assert "runs a configuration its file does not carry (the two differ" in api.api_daemon_differs(server, "dhcp4")
        monkeypatch.setattr(
            api, "file_proof", lambda *a, **k: api._proof(False, "unreadable", why="it could not be read")
        )
        assert api.api_daemon_differs(server, "dhcp4") == "" and turn_on(server).startswith("it could not be read")

    def test_a_revision_with_no_number_is_not_named(self):
        row = {"id": 7, "sha256": "d"}
        assert "restore revision #7 on Servers" in api._the_way_to_keep_it(row, "d", True)
        for last, digest, takes in (
            (None, "d", True),
            (row, "e", True),
            (row, "d", False),
            (dict(row, id=None), "d", True),
        ):
            assert api._the_way_to_keep_it(last, digest, takes) == ""

    def test_a_restore_is_not_asked(self, plain, server):
        """It is one of the two ways out."""
        another_program_sets(plain, CHANGES["a subnet"][0])
        a_page_is_opened(server)
        assert api.api_daemon_differs(server, "dhcp4", restore=True) == ""


class TestTheBox:
    """(R3) The way out that is always true: one tick, for exactly what was shown."""

    def asked(self, kea, server, page=True):
        another_program_sets(kea, CHANGES["a subnet"][0])
        if page:
            a_page_is_opened(server)
        proved = {}
        assert turn_on(server, proved)
        return proved["asks"]

    @pytest.mark.parametrize("page", [False, True], ids=["no-page", "a-page-opened"])
    def test_with_the_box_it_goes_on_and_says_what_ended(self, plain, server, page):
        asks = self.asked(plain, server, page)
        proved = {"consent": asks["token"]}
        assert turn_on(server, proved) == "" and proved["ended"] == asks["places"] == ["subnet 77 (10.77.0.0/24)"]
        assert "asks" not in proved
        assert "subnet 77 (10.77.0.0/24)" in api.ends_audit(proved["ended"])

    def test_a_rotation_is_not_asked_who_recorded_it_and_is_asked_what_would_end(self, plain, server, monkeypatch):
        """(Q291) After Jen's own form set up the https socket Kea runs a configuration nobody recorded. A turn-on is declined for it as in 7.4.3; a rotation, which 7.4.3 never declined, only for what
        its restart would end."""
        ask = lambda words: api.api_daemon_differs(server, "dhcp4", must_answer=True, proved={}, words=words)  # noqa: E731
        real = api._rev.latest_of_kind
        other = lambda *a: {**(real(*a) or {"id": 1, "source": "jen"}), "sha256": "f" * 64}  # noqa: E731
        monkeypatch.setattr(api._rev, "latest_of_kind", other)
        assert NOT_LAST in ask(api.TURNING_ON) and ask(api.ROTATING) == ""
        another_program_sets(plain, CHANGES["a subnet"][0])
        assert "subnet 77 (10.77.0.0/24)" in ask(api.ROTATING)

    @pytest.mark.parametrize("edit", ["adds", "changes"])
    def test_a_rotation_is_not_asked_when_the_file_was_written(self, plain, server, edit):
        """(Q291, C1's L1) A file written after Kea's last load, as Jen's own form leaves it on a host that gives no exact start time: a turn-on is refused as in 7.4.3. The rotation's restart loads the
        edit, as in 7.4.3; where the edit takes the place of what Kea runs, that is named and has the box."""
        plain.file.update({"decline-probation-period": 61} if edit == "adds" else {"valid-lifetime": 61})
        plain.host["clock"].tick()
        assert "the daemon has not loaded that edit" in turn_on(server)
        proved = {}
        said = api.api_daemon_differs(server, "dhcp4", must_answer=True, proved=proved, words=api.ROTATING)
        assert proved["document"] == "", "nobody proved that file"
        if edit == "adds":
            assert said == "" and "asks" not in proved
        else:
            assert said.startswith(ENDS + "valid-lifetime. ") and proved["asks"]["places"] == ["valid-lifetime"]

    def test_it_stands_for_what_it_showed_and_nothing_else(self, plain, server):
        token = self.asked(plain, server)["token"]
        another_program_sets(plain, CHANGES["a default the file leaves out"][0])
        a_page_is_opened(server)
        proved = {"consent": token}
        said = turn_on(server, proved)
        assert "decline-probation-period" in said and "ended" not in proved and proved["asks"]["token"] != token

    def test_a_value_that_moved_makes_it_another(self, plain, server):
        """The same place, another value: the digest is in the token."""
        token = self.asked(plain, server)["token"]
        another_program_sets(plain, lambda c: c["subnet4"][-1].update({"valid-lifetime": 99}))
        a_page_is_opened(server)
        proved = {"consent": token}
        assert turn_on(server, proved) and proved["asks"]["token"] != token

    def test_a_file_that_moved_makes_it_another(self, plain, server):
        """The same running configuration and the same places, another file: what Kea would get in their place is not what the file said when the box was ticked. The rotation is the act where such a
        pair exists (a turn-on is refused for an edit Kea has not loaded)."""
        tokens = []
        for life in (61, 62):
            plain.file["valid-lifetime"] = life
            plain.host["clock"].tick()
            proved = {"consent": tokens[0] if tokens else ""}
            assert api.api_daemon_differs(server, "dhcp4", must_answer=True, proved=proved, words=api.ROTATING)
            assert proved["asks"]["places"] == ["valid-lifetime"] and "ended" not in proved
            tokens.append(proved["asks"]["token"])
        assert tokens[0] != tokens[1]

    def test_it_is_no_way_past_an_edit_kea_has_not_loaded(self, plain, server):
        token = self.asked(plain, server)["token"]
        plain.truth.kea_writes_its_file()
        proved = {"consent": token}
        assert "the daemon has not loaded that edit" in turn_on(server, proved) and "asks" not in proved

    def test_nor_past_a_value_kea_does_not_report(self, plain, server, monkeypatch):
        token = self.asked(plain, server)["token"]
        monkeypatch.setattr(api, "reload_refusal", lambda *a: "Kea reports option 43 with no value")
        proved = {"consent": token}
        assert "option 43 with no value" in turn_on(server, proved) and "asks" not in proved and "ended" not in proved

    def test_the_page_and_the_audit_row_carry_names_and_no_value(self, plain, server):
        """Secrets another program set, at every kind of place that can hold one."""

        def secrets(c):
            c["subnet4"][0]["option-data"] = [{"code": 66, "space": "dhcp4", "data": "MARK-1", "csv-format": True}]
            c["subnet4"][0]["user-context"] = {"MARK-2": "MARK-3"}
            c["subnet4"][0]["reservations"] = [{"hw-address": "0a:0b:0c:0d:0e:0f", "hostname": "MARK-4"}]
            c["hooks-libraries"] = [{"library": "/x/libdhcp_y.so", "parameters": {"MARK-5": "MARK-6"}}]
            c["lease-database"] = {"type": "mysql", "user": "MARK-7", "password": "MARK-8"}
            c["hosts-databases"] = [{"type": "mysql", "user": "MARK-9", "password": "MARK-10"}]
            c["control-sockets"] = [
                {"socket-type": "http", "socket-port": 1, "authentication": {"clients": [{"password": "MARK-11"}]}}
            ]
            c["client-classes"] = [{"name": "phones", "test": "option[60].text == 'MARK-12'"}]
            c["user-context"] = {"MARK-13": "MARK-14"}

        another_program_sets(plain, secrets)
        a_page_is_opened(server)
        proved = {}
        said = turn_on(server, proved)
        box = api.ends_box(proved["asks"], api.TURNING_ON)
        for text in (
            said,
            box["text"],
            box["places"],
            *proved["asks"]["places"],
            api.ends_audit(proved["asks"]["places"]),
        ):
            assert "MARK-" not in text, text
        assert "hook library libdhcp_y.so" in box["places"] and "client class phones" in box["places"]

    @pytest.mark.parametrize(
        "place, edit",
        [
            ("parameters", lambda c, v: c["hooks-libraries"][0]["parameters"].update({"who": v})),
            ("http-headers", lambda c, v: c["control-sockets"][0]["http-headers"][0].update({"value": v})),
            ("user-context", lambda c, v: c["user-context"].update({"note": v})),
            ("password", lambda c, v: c["lease-database"].update({"password": v})),
        ],
    )
    def test_the_older_sentence_names_such_a_place_too_and_not_its_value(self, plain, server, place, edit):
        """(E26, readers C1 and U) "the file says X, the daemon Y" of a file Kea has not read printed an authorization header and a hook's key. A plain number keeps its two values (the control)."""
        whole = {
            **copy.deepcopy(plain.running),
            "hooks-libraries": [{"library": "/x/libdhcp_y.so", "parameters": {"who": "MARK-1"}}],
            "control-sockets": [
                {"socket-type": "http", "socket-port": 1, "http-headers": [{"name": "X-Key", "value": "MARK-1"}]}
            ],
            "user-context": {"note": "MARK-1"},
            "lease-database": {"type": "mysql", "password": "MARK-1"},
        }
        edited = copy.deepcopy(whole)
        edit(edited, "MARK-2")
        said = api.difference_text({"Dhcp4": edited}, {"Dhcp4": whole}, "dhcp4")
        assert place in said and "MARK-" not in said, said
        edited = {**whole, "valid-lifetime": 4321}
        assert "the file says 4321" in api.difference_text({"Dhcp4": edited}, {"Dhcp4": whole}, "dhcp4")

    def test_a_restore_that_would_be_refused_is_not_named(self, plain, server):
        """A file a person wrote and Kea read; a program then changed one of its values and set another that the file leaves out. A restore first asks that the file is in the daemon, and would refuse: the box is the way."""
        plain.file["valid-lifetime"] = 61
        plain.host["clock"].tick()
        plain.truth.restart()

        another_program_sets(plain, lambda c: c.update({"decline-probation-period": 123, "valid-lifetime": 62}))
        a_page_is_opened(server)
        proved = {}
        said = turn_on(server, proved)
        assert "decline-probation-period" in said and "restore revision #" not in said and proved["asks"]["token"]
        another_program_sets(plain, lambda c: c.update({"valid-lifetime": 61}))
        a_page_is_opened(server)
        assert "restore revision #" in turn_on(server), api.file_proof(server, "dhcp4", capture=False)["why"]

    def test_a_long_list_is_cut_and_counted(self, plain, server):
        another_program_sets(
            plain, lambda c: c["subnet4"].extend({"id": n, "subnet": f"10.77.{n}.0/24"} for n in range(100, 120))
        )
        a_page_is_opened(server)
        proved = {}
        said = turn_on(server, proved)
        assert len(proved["asks"]["places"]) == 20 and f"and {20 - api.ENDS_PLACES} more" in said


class TestTheSwitchToFileOverSSH:
    def test_what_only_the_running_kea_has_is_named(self, plain, server):
        """From the switch on the file is what Jen restarts Kea on. The proof was Jen's own last rendering, and the switch said nothing."""
        another_program_sets(plain, CHANGES["a subnet"][0])
        said = switch._to_file(server, "api", set(), "admin")
        assert said["ok"] is False and said["needs"] == "discard_file_edit"
        assert "subnet 77 (10.77.0.0/24)" in said["line"]
        assert "restart Kea there" not in said["line"] and "on the server's card" in said["line"]
        assert said["line"].endswith("A restart of Kea there ends what only the running Kea has")

    def test_an_edit_kea_has_not_read_still_names_the_restart(self, plain, server):
        plain.file["valid-lifetime"] = 61
        plain.host["clock"].tick()
        said = switch._to_file(server, "api", set(), "admin")
        assert "restart Kea there, restore from Config history, or" in said["line"]

    def test_control_the_same_server_with_nothing_set_outside(self, plain, server):
        assert switch._to_file(server, "api", set(), "admin")["ok"] is True


def test_the_words_of_a_box_that_names_nothing_and_of_one_that_names_all():
    none = api.ends_box({"places": [], "token": "t"}, api.TURNING_ON)
    assert (
        none["places"] == ""
        and none["text"].startswith("Kea runs a configuration Jen has not recorded.")
        and none["token"] == "t"
    )
    some = api.ends_box({"places": ["a", "b"], "token": "t"}, api.TURNING_ON, 2)
    assert some["places"] == "a; b" and some["text"].startswith("Kea runs these and its file does not hold them.")
    assert api._places_in_words(["a", "b", "c"], 2) == "a; b; and 1 more"
    assert api.ends_audit([]).endswith("(nothing Jen can name)") and api.ends_audit(["a"]).endswith("(a)")

# ruff: noqa: F811 - the fixtures are imported from the API tests and asked for by name
"""Q290, lane O (CFG-018; rows PI, PU, QC, PV, QA and PF of the pass on 7.4.2): the consent for leaving a value out, the switch that checks before it sends, the settlement that asks the file
before it sends, and the small sentences beside them.

The daemon is the stateful fake holding what a real one answers: `running` is its configuration (`data` "" for such an option), `file` the file on its host. Each test names its control.
"""

import copy
import re

import pytest

from jen.services import dhcp_options as opts
from jen.services import kea_api_config as api
from jen.services import kea_transport_switch as switch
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
from tests.test_q289_o_ways import BYTES, ECHO, GONE, WHAT, held, no_value, of_file, pend, quiet  # noqa: F401
from tests.test_q290_o2_start import CONSENTS, host_answers

SETTLED_THEN_REFUSED = "an unsettled change was settled first ("
THEN = "); the switch itself was then refused: "


def box_of(server):
    """The value the card's box would post: the token, or (7.4.2 and the core) the words it showed."""
    offer = api.pending_replace(server, "dhcp4")
    return offer.get("token") or offer["what"]


def restarted_on(fake, file):
    """A person writes `file` on the host and restarts Kea: the daemon has started from it. What `config-get` shows is left as it is - the bytes are not in it."""
    clock = fake.host["clock"]
    clock.edit(file)
    clock.loaded()
    clock.started = clock.loaded_at


def five_subnets(fake, with_bytes):
    """Subnets 1 to 5 whose raw option 43 the daemon shows with no value; the file has bytes at `with_bytes`."""
    one = fake.running["subnet4"][0]
    subnets = [
        dict(copy.deepcopy(one), id=n, subnet=f"10.{n}.0.0/24", pools=[], **{"option-data": [copy.deepcopy(ECHO)]})
        for n in range(1, 6)
    ]
    running = dict(copy.deepcopy(fake.running), subnet4=subnets)
    fake.set_running(running)
    file = copy.deepcopy(running)
    for subnet in file["subnet4"]:
        if subnet["id"] in with_bytes:
            subnet["option-data"] = [dict(ECHO, data=BYTES)]
    return file


# ── D-O1: the box is a consent for exactly what the card showed ──────────────────────────────────────────────────


class TestTheBoxIsForWhatTheCardShowed:
    def test_four_places_are_not_another_four(self, held, server, store):
        """PI: the words of the box named three places and counted the rest, so four places and another four read the same and the yes was taken."""
        restarted_on(held, five_subnets(held, {1, 2, 3, 4}))
        pend(held, server, store, arrived=False)
        box = box_of(server)
        restarted_on(held, five_subnets(held, {1, 2, 3, 5}))
        held.commands.clear()
        lines, settled = api.settle_pending(server, "dhcp4", replace=box)
        assert not settled and "config-set" not in held.commands, lines
        assert "not what the card showed when the box was ticked" in " ".join(lines)

    def test_control_the_box_of_these_places_is_taken(self, held, server, store):
        """PI, the control: the same five subnets, the token of the state as it is."""
        restarted_on(held, five_subnets(held, {1, 2, 3, 4}))
        pend(held, server, store, arrived=False)
        lines, settled = api.settle_pending(server, "dhcp4", replace=box_of(server))
        assert settled and held.commands.count("config-set") == 1, lines
        for n in (1, 2, 3, 4):
            assert f"subnet {n}" in lines[0], lines

    def test_every_place_is_named_to_the_card(self, held, server, store):
        """PI: `what` names every place and `places` lists them."""
        restarted_on(held, five_subnets(held, {1, 2, 3, 4}))
        pend(held, server, store, arrived=False)
        offer = api.pending_replace(server, "dhcp4")
        assert offer["what"] == "option 43 at subnet 1, subnet 2, subnet 3, subnet 4"
        assert offer["places"] == [f"option 43 at subnet {n}" for n in (1, 2, 3, 4)]
        assert re.fullmatch("[0-9a-f]{32}", offer["token"])

    def test_the_card_that_offered_a_resend_is_no_yes_to_a_file_write(self, held, server, store):
        """PI: the change had not reached Kea when the box was ticked and has when it is posted: the same words, another act."""
        pend(held, server, store, arrived=False)
        box = box_of(server)
        cfg, _digest = api.read(server, "dhcp4", capture=False)
        held.set_running(dict(cfg["Dhcp4"], **{"valid-lifetime": 7200}))
        held.commands.clear()
        lines, settled = api.settle_pending(server, "dhcp4", replace=box)
        assert not settled and "config-set" not in held.commands and of_file(held) == BYTES, lines

    def test_a_token_is_of_one_record_one_daemon_one_act_and_those_places(self):
        """PI: each of the five things the token is made of changes it; the order of the losses does not."""
        row = {"id": 4, "sha256": "a" * 64}

        def lost(*ids, why="held"):
            return [opts.Loss({}, f"subnet {n}", 43, "subnet", why) for n in ids]

        base = api.replace_token(row, "D1", "change", lost(1, 2, 3, 4))
        assert base == api.replace_token(dict(row), "D1", "change", lost(4, 3, 2, 1))
        others = [
            api.replace_token(row, "D1", "change", lost(1, 2, 3, 5)),
            api.replace_token(row, "D1", "before", lost(1, 2, 3, 4)),
            api.replace_token(dict(row, id=5), "D1", "change", lost(1, 2, 3, 4)),
            api.replace_token(dict(row, sha256="b" * 64), "D1", "change", lost(1, 2, 3, 4)),
            api.replace_token(row, "D2", "change", lost(1, 2, 3, 4)),
            api.replace_token(row, "D1", "change", lost(1, 2, 3, 4, why="unknown")),
            api.replace_token(row, "D1", "change", lost(1, 2, 3)),
        ]
        assert base not in others and len(set(others)) == len(others)

    def test_another_daemon_digest_refuses_the_box(self, held, server, store):
        """PI: the token was read over one configuration of the daemon; another one is not what the card showed."""
        pend(held, server, store, arrived=False)
        box = box_of(server)
        cfg, digest = api.read(server, "dhcp4", capture=False)
        row = store.pending(SID, "dhcp4")
        kw = {"digest": digest, "writes": False, "row": row}
        assert api._settlement_loss(server, "dhcp4", cfg, box, **kw)[0] == ""
        kw["digest"] = "another"
        assert api._settlement_loss(server, "dhcp4", cfg, box, **kw)[0] == api.REPLACE_STALE

    def test_two_reservations_of_one_subnet_are_two_places(self):
        """PI: a reservation is named by its identifier."""
        doc = {
            "reservations": [{"client-id": "01:02", "option-data": [ECHO]}],
            "subnet4": [
                {
                    "id": 1,
                    "reservations": [
                        {"hw-address": "aa:bb:cc:00:00:01", "option-data": [ECHO]},
                        {"duid": "00:01:02", "option-data": [ECHO]},
                        {"circuit-id": "0A0B", "option-data": [ECHO]},
                        {"flex-id": "0C", "option-data": [ECHO]},
                    ],
                }
            ],
        }
        assert opts.lost_words(opts.losses(doc, doc), every=True) == (
            "option 43 at the global reservation 01:02, the reservation aa:bb:cc:00:00:01 in subnet 1, the reservation 00:01:02 in subnet 1, "
            "the reservation 0A0B in subnet 1, the reservation 0C in subnet 1"
        )

    @pytest.mark.parametrize(
        "allowed,words",
        [
            ({1}, "the reservation aa:bb:cc:00:00:01 in subnet 1, a reservation of subnet 2"),
            (set(), "a reservation of subnet 1, a reservation of subnet 2"),
        ],
        ids=["one-subnet", "none"],
    )
    def test_an_account_reads_the_identifiers_of_its_own_subnets_only(self, app, monkeypatch, allowed, words):
        """RBAC-002: a reservation's identifier is data of its subnet."""

        class Restricted:
            is_authenticated, all_subnets = True, False

            def can_access_subnet(self, subnet_id):
                return subnet_id in allowed

        doc = {
            "subnet4": [
                {"id": n, "reservations": [{"hw-address": f"aa:bb:cc:00:00:0{n}", "option-data": [ECHO]}]}
                for n in (1, 2)
            ]
        }
        lost = opts.losses(doc, doc)
        monkeypatch.setattr("flask_login.current_user", Restricted())
        with app.test_request_context("/"):
            assert opts.lost_words(lost) == f"option 43 at {words}"
        assert "aa:bb:cc:00:00:02" in opts.lost_words(lost), "control: outside a request the words are whole"


class TestTheAuditNamesEveryPlace:
    @pytest.mark.parametrize("service", ["dhcp4", "dhcp6"])
    def test_a_long_settlement_is_continued_not_cut(self, monkeypatch, service):
        """PI: the row was cut at 500 characters and the places after the cut were named nowhere."""
        from jen.routes.settings import kea_transport as route

        rows = []
        monkeypatch.setattr("jen.models.user.audit", lambda action, name, detail: rows.append((action, detail)))
        places = ", ".join(f"the reservation aa:bb:cc:00:00:{n:02d} in subnet 1" for n in range(40))
        route._audit_all("KEA_PENDING_CHANGE_SETTLED", "kea-a", service, f"without the bytes of option 43 at {places}")
        tail = "" if service == "dhcp4" else " kea-dhcp6"
        assert len(rows) > 3 and all(a == "KEA_PENDING_CHANGE_SETTLED" for a, _d in rows)
        assert all(len(d) <= 500 and d.endswith(tail) for _a, d in rows), [len(d) for _a, d in rows]
        assert [d.startswith("(continued) ") for _a, d in rows] == [False] + [True] * (len(rows) - 1)
        whole = " ".join(d.removeprefix("(continued) ").removesuffix(tail) for _a, d in rows)
        assert whole == f"without the bytes of option 43 at {places}", "every place, none cut in two"

    def test_a_short_one_is_one_row(self, monkeypatch):
        """PI, the control."""
        from jen.routes.settings import kea_transport as route

        rows = []
        monkeypatch.setattr("jen.models.user.audit", lambda *a: rows.append(a))
        route._audit_all("A", "n", "dhcp4", "a change of T was finished now")
        assert rows == [("A", "n", "a change of T was finished now")]


# ── D-O2: the switch checks everything before it sends anything ──────────────────────────────────────────────────


@pytest.fixture
def switching(held, monkeypatch, quiet):
    host_answers(monkeypatch)
    return held


class TestTheSwitchChecksBeforeItSends:
    @pytest.mark.parametrize("mode", ["off", "file"])
    def test_bytes_in_the_file_refuse_the_switch_before_the_settlement(self, switching, server, store, mode):
        """PU: the box ticked, a `config-set` took the bytes out of the running Kea and the switch then said nothing was sent."""
        pend(switching, server, store, arrived=False)
        server["config_transport"] = mode
        res = switch.switch(server, "api", consents=CONSENTS, replace=box_of(server))
        assert not res["ok"] and "nothing was switched" in res["line"], res
        assert "config-set" not in switching.commands and "config-write" not in switching.commands
        assert store.pending(SID, "dhcp4") is not None and of_file(switching) == BYTES
        if mode == "off":
            assert "Switch this server to File over SSH on its Write mode card first" in res["line"]
            assert "Options page" not in res["line"]

    def test_an_edited_file_with_the_discard_ticked_sends_nothing(self, switching, server, store):
        """PU (the second shape): the file was edited while the change waited; discard and replace ticked."""
        pend(switching, server, store, arrived=False)
        box = box_of(server)
        edited = copy.deepcopy(switching.file)
        edited["valid-lifetime"] = 1234
        switching.host["clock"].edit(edited)
        server["config_transport"] = "off"
        res = switch.switch(server, "api", consents=CONSENTS, replace=box)
        assert not res["ok"] and "config-set" not in switching.commands, res

    def test_a_switch_to_file_that_needs_the_discard_sends_nothing(self, switching, server, store):
        """PU: the settlement's set went out and the switch then asked for the discard box, saying nothing was changed."""
        pend(switching, server, store, arrived=False)
        box = box_of(server)
        edited = copy.deepcopy(switching.file)
        edited["valid-lifetime"] = 1234
        switching.host["clock"].edit(edited)
        res = switch.switch(server, "file", replace=box)
        assert not res["ok"] and res["needs"] == "discard_file_edit", res
        assert "config-set" not in switching.commands and store.pending(SID, "dhcp4") is not None

    def test_the_box_is_not_offered_by_a_switch_that_would_be_refused(self, switching, server, store):
        """PU: `SWITCH_WAY` sends the operator to a box that could only end in the same refusal."""
        pend(switching, server, store, arrived=False)
        server["config_transport"] = "off"
        res = switch.switch(server, "api", consents=CONSENTS)
        assert not res["ok"] and "nothing was switched" in res["line"], res
        assert api.SWITCH_WAY not in res["line"]

    def test_control_the_box_is_offered_where_only_the_waiting_change_stops_it(self, switching, server, store):
        """PU, the control: the file has no value there, so the switch's own `config-write` loses nothing."""
        switching.file["subnet4"][0]["option-data"] = [{"code": 43}]
        clock = switching.host["clock"]
        clock.edit(copy.deepcopy(switching.file))
        clock.loaded()
        clock.started = clock.loaded_at - 3600
        pend(switching, server, store, arrived=False)
        server["config_transport"] = "off"
        res = switch.switch(server, "api", consents=CONSENTS)
        assert not res["ok"] and api.SWITCH_WAY in res["line"], res
        assert "config-set" not in switching.commands

    def test_a_refusal_after_the_settlement_says_what_was_sent(self, switching, server, store):
        """PU: nothing to ask beforehand foresees a `config-write` Kea refuses; the line then says what was sent first."""
        switching.file["subnet4"][0]["option-data"] = [{"code": 43}]
        restarted_on(switching, copy.deepcopy(switching.file))
        pend(switching, server, store, arrived=False)
        switching.write_fails = "permission denied"
        server["config_transport"] = "off"
        res = switch.switch(server, "api", consents=CONSENTS)
        assert not res["ok"] and "config-set" in switching.commands, res
        assert res["line"].startswith(f"kea-a: {SETTLED_THEN_REFUSED}a change of "), res["line"]
        assert THEN in res["line"] and "refused to write its file" in res["line"]
        assert "nothing was changed" not in res["line"] and "nothing was sent" not in res["line"]
        assert res["settled_lines"] and "was removed" in res["settled_lines"][0]

    def test_control_nothing_waiting_nothing_said_as_sent(self, switching, server, store):
        """PU, the control: the same refusal with no waiting change."""
        switching.file["subnet4"][0]["option-data"] = [{"code": 43}]
        restarted_on(switching, copy.deepcopy(switching.file))
        switching.write_fails = "permission denied"
        server["config_transport"] = "off"
        res = switch.switch(server, "api", consents=CONSENTS)
        assert not res["ok"] and SETTLED_THEN_REFUSED not in res["line"] and "settled_lines" not in res, res


class TestAReadOnlyServerIsNotSentToTheOptionsPage:
    @pytest.mark.parametrize("ssh", [True, False], ids=["ssh", "no-ssh"])
    def test_the_way_out_is_one_it_can_take(self, server, monkeypatch, ssh):
        """PU: a Read-only server takes no change on any page."""
        monkeypatch.setattr("jen.services.kea_host.read_config_proof", lambda *a, **k: (None, None, None))
        doc = {"Dhcp4": {"subnet4": [{"id": 1, "option-data": [ECHO]}]}}
        srv = dict(server, config_transport="off", **({"ssh_host": "10.0.0.5"} if ssh else {}))
        said = api.unreported_guard("dhcp4", doc, doc, srv, digest="D")
        assert "Options page" not in said, said
        if ssh:
            assert "File over SSH on its Write mode card" in said
        else:
            assert "Delete that option from Kea's configuration file on that host and restart Kea" in said

    def test_a_reservation_of_a_read_only_server_with_no_ssh_is_deleted_in_the_file(self, server):
        """PU: no page deletes a reservation of a Read-only server either."""
        doc = {"Dhcp4": {"reservations": [{"hw-address": "aa:bb:cc:00:00:01", "option-data": [ECHO]}]}}
        said = api.unreported_guard("dhcp4", doc, doc, dict(server, config_transport="off"), digest="D")
        assert "from Kea's configuration file on that host and restart Kea" in said, said
        assert "Delete that reservation" not in said

    def test_control_a_live_api_server_is_sent_there(self, server):
        doc = {"Dhcp4": {"subnet4": [{"id": 1, "option-data": [ECHO]}]}}
        assert "Options page" in api.unreported_guard("dhcp4", doc, doc, server, digest="D")


# ── D-O3: a settlement asks the file before it sends ─────────────────────────────────────────────────────────────


class TestTheSettlementAsksTheFileFirst:
    def edited_and_restarted(self, held, server, store):
        """The change is in the daemon; a person then changed the bytes in the file, and Kea restarted on it: `config-get` shows the change as before."""
        pend(held, server, store, arrived=True)
        edited = copy.deepcopy(held.file)
        edited["valid-lifetime"] = 7200
        edited["subnet4"][0]["option-data"][0]["data"] = "01040A000002"
        restarted_on(held, edited)
        held.commands.clear()

    def test_nothing_is_sent_over_a_file_the_write_would_refuse(self, held, server, store):
        """QC: the set went out first, took the bytes out of the running Kea, and the write then refused; and the line said the daemon had not loaded an edit it had started on."""
        self.edited_and_restarted(held, server, store)
        lines, settled = api.settle_pending(server, "dhcp4", replace=box_of(server))
        assert not settled and "config-set" not in held.commands, (lines, held.commands)
        line = " ".join(lines)
        assert "is live and its file write waits" in line and "nothing was sent" in line
        assert "has not loaded that edit" not in line and "the daemon loaded a configuration at " in line
        assert store.pending(SID, "dhcp4") is not None
        kept = [r for r in store.rows if r["hash_kind"] == "raw" and "01040A000002" in r["config"]]
        assert kept, "the edit is in Config history"

    def test_control_the_discard_box_finishes_it(self, held, server, store):
        """QC, the control: the way the sentence names."""
        self.edited_and_restarted(held, server, store)
        lines, settled = api.settle_pending(server, "dhcp4", discard=True, replace=box_of(server))
        assert settled and held.commands.count("config-set") == 1, lines

    def test_a_write_kea_refuses_after_the_set_says_what_was_left_out(self, held, server, store):
        """QC: every line said after a `config-set` names what the operator's word let go."""
        pend(held, server, store, arrived=True)
        box = box_of(server)
        held.write_fails = "permission denied"
        lines, settled = api.settle_pending(server, "dhcp4", replace=box)
        assert not settled and "config-set" in held.commands, lines
        assert "its file write is not proved" in lines[0] and GONE in lines[0], lines


# ── D-O4: the switch to File over SSH says what only the running Kea may hold ────────────────────────────────────

ENDS_AT_THE_NEXT_RESTART = "a value the running Kea serves there is in no file and ends at its next restart"


class TestFileModeSaysWhatIsInNoFile:
    def test_a_daemon_that_did_not_start_from_that_file(self, no_value, server, store, quiet):
        """PV."""
        no_value.host["clock"].started = no_value.host["clock"].loaded_at - 3600
        res = switch.switch(server, "file")
        assert res["ok"], res
        assert (
            f"; Kea shows {WHAT} with no value and its file has none there: {ENDS_AT_THE_NEXT_RESTART}" in res["line"]
        )
        assert res["line"].endswith("Save that option again on the Options page first to keep it")

    def test_over_keas_own_rendering_the_proof_holds_and_it_is_still_said(self, held, server, store, quiet):
        """PV, as a real Kea showed it: an earlier release's switch wrote the file, so it is Kea's own rendering with "" in it and the file proof holds."""
        clock = held.host["clock"]
        clock.edit(copy.deepcopy(held.running))
        clock.loaded()
        clock.started = clock.loaded_at - 3600
        assert api.file_proof(server, "dhcp4", capture=False)["ok"], "no refusal of the switch leads here"
        res = switch.switch(server, "file")
        assert res["ok"] and ENDS_AT_THE_NEXT_RESTART in res["line"], res

    def test_control_over_that_rendering_a_daemon_that_started_from_it(self, held, server, store, quiet):
        """PV, the control of the above."""
        clock = held.host["clock"]
        clock.edit(copy.deepcopy(held.running))
        clock.loaded()
        clock.started = clock.loaded_at
        res = switch.switch(server, "file")
        assert res["ok"] and "with no value" not in res["line"], res

    @pytest.mark.parametrize(
        "code, name, ending",
        [
            (82, "dhcp-agent-options", ". Save that option again on the Options page first to keep it"),
            (
                43,
                "vendor-encapsulated-options",
                ". The Options page does not save a value there: if the value is needed, write it down before the next save and put it in Kea's file",
            ),
        ],
        ids=["82", "43-empty-type"],
    )
    def test_the_way_to_keep_it_is_one_the_options_page_has(self, held, server, store, quiet, code, name, ending):
        """PV, QX (`pass/q290/O/GATE-2.md` item 2). On File over SSH the page writes Kea's file, so it saves option 82 (measured on Kea 3.0.5 and 3.2.1; the line said "Jen cannot save a
        value there", in the mode the refusal over the API sends the operator to for it). An option defined with the type empty has no value to save."""
        entry = dict(ECHO, code=code, name=name)
        running = copy.deepcopy(held.running)
        running["subnet4"][0]["option-data"] = [entry]
        if code == 43:
            running["option-def"] = [{"code": 43, "name": name, "space": "dhcp4", "type": "empty", "encapsulate": "x"}]
        held.set_running(running)
        clock = held.host["clock"]
        clock.edit(copy.deepcopy(running))
        clock.loaded()
        clock.started = clock.loaded_at - 3600
        res = switch.switch(server, "file")
        assert res["ok"] and f"option {code} at subnet 1 with no value" in res["line"], res
        # (Q291; reader A1, row A1-12) a reload ends it too, and on File over SSH nothing asks before one
        assert res["line"].endswith(
            "ends at its next restart or reload, which the next save on File over SSH and turning investigation logging on make"
            + ending
        ), res
        assert "Jen cannot save a value there" not in res["line"]

    def test_with_two_of_them_the_first_save_is_told(self, held, server, store, quiet):
        """QX: the first save on File over SSH restarts Kea, which ends the value of the second."""
        running = copy.deepcopy(held.running)
        running["subnet4"][0]["option-data"] = [dict(ECHO), dict(ECHO, code=82, name="dhcp-agent-options")]
        held.set_running(running)
        clock = held.host["clock"]
        clock.edit(copy.deepcopy(running))
        clock.loaded()
        clock.started = clock.loaded_at - 3600
        res = switch.switch(server, "file")
        assert res["ok"] and "option 43 at subnet 1; option 82 at subnet 1 with no value" in res["line"], res
        assert res["line"].endswith(
            ". Write each value down, then save those options again on the Options page: the first save restarts Kea"
        ), res

    @pytest.mark.parametrize(
        "kind, code, name, empty_type, may",
        [
            ("subnet", 82, "dhcp-agent-options", False, True),
            ("subnet", 43, "vendor-encapsulated-options", False, True),
            ("subnet", 43, "vendor-encapsulated-options", True, False),
            ("reservation", 82, "dhcp-agent-options", False, False),
            ("subnet", "vendor-x.1", "", False, False),
            ("subnet", 82, "custom-82", False, False),
        ],
        ids=["82", "43", "empty-type", "a-reservation", "another-space", "a-code-the-page-refuses"],
    )
    def test_what_the_options_page_saves_on_file_over_ssh(self, kind, code, name, empty_type, may):
        """QX: the question of File over SSH is what the Options page takes, not what Kea reports over its API (`_may_save`, which answers False for option 82)."""
        entry = {"code": code, "name": name, "data": ""}
        x = opts.Loss(entry, "subnet 1", code, kind, "unknown", empty_type)
        assert api._may_save_on_file(x, {"subnet4": [{"id": 1, "option-data": [entry]}]}) is may
        if code == 82 and may:
            assert api._may_save(x, {}) is False, "the control: the API's question has another answer"

    def test_control_a_daemon_that_started_from_it(self, no_value, server, store, quiet):
        """PV, the control."""
        res = switch.switch(server, "file")
        assert res["ok"] and "with no value" not in res["line"], res

    def test_control_a_file_that_has_the_bytes(self, held, server, store, quiet):
        """PV: the value is in the file: nothing ends at a restart."""
        held.host["clock"].started = held.host["clock"].loaded_at - 3600
        res = switch.switch(server, "file")
        assert res["ok"] and ENDS_AT_THE_NEXT_RESTART not in res["line"], res


# ── D-O9 (row QL): a refusal that sends the operator to a restart says what the restart ends ─────────────────────


ENDS_WITH_A_RESTART = " Kea shows option 43 at subnet 1 with no value and its file has none there: a value the running Kea serves there is in no file, and a restart or a reload ends it"


def edited_after_the_load(fake):
    """A person edits the file on the host and Kea has neither restarted nor reloaded since."""
    edited = copy.deepcopy(fake.file)
    edited["valid-lifetime"] = 1234
    fake.host["clock"].edit(edited)


def proof_and_calls(fake, server, monkeypatch):
    """`file_proof`, and every remote call it made: the daemon's commands and the reads of the host."""
    from jen.services import kea_host

    reads = []
    with monkeypatch.context() as patched:
        real = kea_host.read_config_proof
        patched.setattr(kea_host, "read_config_proof", lambda *a, **k: (reads.append("proof"), real(*a, **k))[1])
        again = kea_host.read_config_versioned
        patched.setattr(kea_host, "read_config_versioned", lambda *a, **k: (reads.append("file"), again(*a, **k))[1])
        fake.commands.clear()
        proof = api.file_proof(server, "dhcp4", capture=False)
    return proof, reads + list(fake.commands)


class TestARestartIsNotOfferedWithoutSayingWhatItEnds:
    def test_an_edit_the_daemon_has_not_loaded(self, no_value, server, store, monkeypatch):
        """QL: "restart Kea there" ends a value that is in no file. No read and no call is added to the proof."""
        edited_after_the_load(no_value)
        proof, calls = proof_and_calls(no_value, server, monkeypatch)
        assert not proof["ok"] and "has not loaded that edit" in proof["why"], proof
        assert proof["why"].endswith(ENDS_WITH_A_RESTART), proof["why"]
        assert calls == ["proof", "config-get", "version-get"]

    def test_over_a_waiting_change_the_line_reads_on(self, no_value, server, store):
        """QL, the line of the gate: the settlement refused over the file."""
        pend(no_value, server, store, arrived=True)
        edited_after_the_load(no_value)
        lines, settled = api.settle_pending(server, "dhcp4", replace=box_of(server))
        assert not settled and f"{ENDS_WITH_A_RESTART}; nothing was sent" in lines[0], lines

    def test_control_no_option_is_shown_with_no_value(self, held, server, store, monkeypatch):
        """QL, the control: the same refusal over a configuration with no such option, with the same calls."""
        held.running["subnet4"][0]["option-data"] = []
        held.set_running(held.running)
        edited_after_the_load(held)
        proof, calls = proof_and_calls(held, server, monkeypatch)
        assert "has not loaded that edit" in proof["why"] and "with no value" not in proof["why"], proof
        assert calls == ["proof", "config-get", "version-get"]

    def test_control_the_file_has_the_bytes(self, held, server, store):
        """QL, the control: the restart keeps them."""
        edited_after_the_load(held)
        why = api.file_proof(server, "dhcp4", capture=False)["why"]
        assert "has not loaded that edit" in why and "with no value" not in why, why

    def test_control_jen_knows_what_the_daemon_holds(self, no_value, server, store):
        """QL, the control: Jen sent the very configuration the daemon runs, so nothing there is unknown."""
        _cfg, digest = api.read(server, "dhcp4", capture=False)
        assert api._store_vouch(server, "dhcp4", digest, api._committed_at(server, "dhcp4"), "set")
        edited_after_the_load(no_value)
        why = api.file_proof(server, "dhcp4", capture=False)["why"]
        assert "has not loaded that edit" in why and "with no value" not in why, why

    def test_control_the_daemon_started_from_that_file(self, no_value, server, store):
        """QL, the control: the proof is ok and says nothing."""
        edited = copy.deepcopy(no_value.file)
        restarted_on(no_value, edited)
        proof = api.file_proof(server, "dhcp4", capture=False)
        assert proof["ok"] and proof["why"] == "", proof


# ── D-O5: the audit row, the way out for two places, the box before the button ───────────────────────────────────


class TestTheSmallOnes:
    def test_the_discard_box_that_ended_a_change_is_not_ignored(self, held, server, store, quiet):
        """QA 1."""
        pend(held, server, store, arrived=False)
        res = switch.switch(server, "file", consents={"discard_file_edit"})
        assert res["ok"] and res["dropped"] and res["ignored"] == [], res
        assert res["settled_lines"] == ["the unfinished change was ended with nothing sent and stays in Config history"]

    def test_two_options_at_one_server_are_more_than_one(self, server):
        """QA 2: the running configuration has two; the candidate removes one, and that change is refused over the other."""
        option82 = dict(ECHO, code=82, name="dhcp-agent-options")
        running = {"Dhcp4": {"subnet4": [{"id": 1, "option-data": [ECHO, option82]}]}}
        candidate = {"Dhcp4": {"subnet4": [{"id": 1, "option-data": [ECHO]}]}}
        said = api.unreported_guard("dhcp4", running, candidate, server, digest="D")
        assert "There is more than one" in said and "Options page" not in said, said

    @pytest.mark.parametrize(
        "at_top, at_subnet, words, said",
        [
            (None, None, "FILE_HAS_NONE", True),
            ("absent", None, "FILE_HAS_NONE", True),
            (BYTES, None, "FILE_HAS_SOME", True),
            (BYTES, BYTES, "FILE_HAS_THEM", False),
        ],
        ids=["none", "no-entry", "some", "them"],
    )
    def test_with_two_places_the_first_save_is_told(self, held, server, at_top, at_subnet, words, said):
        """D-O8: saving one of them on File over SSH restarts Kea, which ends the rest."""
        running = copy.deepcopy(held.running)
        running["option-data"] = [copy.deepcopy(ECHO)]
        held.set_running(running)
        file = copy.deepcopy(running)
        for node, data in ((file, at_top), (file["subnet4"][0], at_subnet)):
            # (QY) "absent": the file has no entry for the option at that place, which is no value there either
            node["option-data"] = [] if data == "absent" else [dict(ECHO, data=data) if data else {"code": 43}]
        clock = held.host["clock"]
        clock.edit(file)
        clock.loaded()
        clock.started = clock.loaded_at - 3600
        doc = {"Dhcp4": running}
        line = api.unreported_guard("dhcp4", doc, doc, server, digest="D")
        assert "There is more than one" in line and getattr(api, words) in line, line
        assert (
            line.endswith(
                " The first save on File over SSH restarts Kea, so a value that is in no file ends with the first one you save: write each value down before that."
            )
            is said
        ), line

    def test_control_one_place_is_not_told_of_a_first_save(self, held, server):
        """D-O8, the control."""
        clock = held.host["clock"]
        clock.edit(copy.deepcopy(held.running))
        clock.loaded()
        clock.started = clock.loaded_at - 3600
        doc = {"Dhcp4": held.running}
        line = api.unreported_guard("dhcp4", doc, doc, server, digest="D")
        assert api.FILE_HAS_NONE.strip() in line and "The first save on File over SSH" not in line, line

    @pytest.mark.parametrize("mode", ["api", "file"])
    def test_the_box_comes_before_the_button(self, monkeypatch, mode):
        """QA 4; and with more than three places the card prints one per line."""
        srv = dict(card.S_API if mode == "api" else card.S_FILE)
        places = [f"option 43 at subnet {n}" for n in (1, 2, 3, 4)]
        offer = {"what": "w", "label": "Finish it", "token": "ab" * 16, "places": places}
        _cards, html = card.render(monkeypatch, [srv], {srv["id"]: card.GOOD}, pending=True, replace=offer)
        form = re.search(r'action="/settings/infrastructure/settle-pending-change/.*?</form>', html, re.S)[0]
        assert (
            form.index('name="discard_file_edit"')
            < form.index('name="replace_unreported"')
            < form.index("Settle it now<")
        )
        assert form.count("<li>option 43 at subnet ") == 4

    def test_control_three_places_are_in_the_label_only(self, monkeypatch):
        srv = dict(card.S_API)
        offer = {"what": "w", "label": "Finish it", "token": "ab" * 16, "places": ["a", "b", "c"]}
        _cards, html = card.render(monkeypatch, [srv], {srv["id"]: card.GOOD}, pending=True, replace=offer)
        assert "data-replace-places" not in html


# ── D-O6: four things a mutation left green ──────────────────────────────────────────────────────────────────────


class TestWhatAMutationLeftGreen:
    def rows(self, monkeypatch):
        found = []
        monkeypatch.setattr("jen.models.user.audit", lambda *a, **k: found.append(a))
        return found

    def test_the_settle_audit_names_the_ticked_box(self, logged_in_client, monkeypatch):
        """PF. Mutation: `replace_unreported ticked; ` taken out of the settle route's audit detail."""
        from jen import extensions

        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 3, "name": "kea-c"}])
        monkeypatch.setattr(
            "jen.services.kea_api_config.settle_pending", lambda *a, **k: (["a change was finished now"], True)
        )
        rows = self.rows(monkeypatch)
        logged_in_client.post(
            "/settings/infrastructure/settle-pending-change/3", data={"replace_unreported": "ab" * 16}
        )
        details = [r[2] for r in rows if r[0] == "KEA_PENDING_CHANGE_SETTLED"]
        assert details == ["replace_unreported ticked; a change was finished now"]

    @pytest.mark.parametrize("ok", [True, False], ids=["switched", "refused"])
    def test_the_switch_audit_names_what_the_settlement_left_out(self, logged_in_client, monkeypatch, ok):
        """PF and PU. Mutation: the `; settled ...` part taken out of the switch route's audit detail."""
        from jen import extensions

        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 3, "name": "kea-c"}])
        monkeypatch.setattr("jen.services.kea_api_config.stored_probe", lambda *a, **k: {"at": "T"})
        monkeypatch.setattr(
            "jen.services.kea_transport_switch.switch",
            lambda *a, **k: {
                "ok": ok,
                "level": "success" if ok else "error",
                "line": "said",
                "from": "api",
                "to": "file",
                "left_out": f"without the bytes of {WHAT}",
                "settled_lines": [f"a change of T was finished now, without the bytes of {WHAT}"],
            },
        )
        rows = self.rows(monkeypatch)
        logged_in_client.post("/settings/infrastructure/kea-transport/3", data={"transport": "file", "probe_at": "T"})
        settled = [r[2] for r in rows if r[0] == "KEA_PENDING_CHANGE_SETTLED"]
        assert settled == [
            f"by the switch to File over SSH, a change of T was finished now, without the bytes of {WHAT}"
            + ("" if ok else "; the switch was refused")
        ]
        switched = [r[2] for r in rows if r[0] == "KEA_TRANSPORT_SWITCHED"]
        assert len(switched) == (1 if ok else 0)
        if ok:
            assert f"; settled without the bytes of {WHAT}" in switched[0]

    def test_the_audit_of_an_ended_change_names_the_box(self, logged_in_client, monkeypatch):
        """QA 1: the row said `ignored: discard_file_edit` for the box that ended the change."""
        from jen import extensions

        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 3, "name": "kea-c"}])
        monkeypatch.setattr("jen.services.kea_api_config.stored_probe", lambda *a, **k: {"at": "T"})
        monkeypatch.setattr(
            "jen.services.kea_transport_switch.switch",
            lambda *a, **k: {
                "ok": True,
                "level": "success",
                "line": "said",
                "from": "api",
                "to": "file",
                "dropped": True,
            },
        )
        rows = self.rows(monkeypatch)
        logged_in_client.post("/settings/infrastructure/kea-transport/3", data={"transport": "file", "probe_at": "T"})
        switched = [r[2] for r in rows if r[0] == "KEA_TRANSPORT_SWITCHED"]
        assert "; ended the unfinished change: discard_file_edit" in switched[0] and "ignored" not in switched[0]

    def test_a_setting_that_cannot_be_saved_leaves_the_record_pending(self, held, server, store, quiet, monkeypatch):
        """PF. Mutation: `_api.unsettled_again(dropped)` taken out of the `except` around the setting's write."""
        pend(held, server, store, arrived=False)

        def fails(*a, **k):
            raise OSError("read-only")

        monkeypatch.setattr("jen.services.kea_transport_switch._write_setting", fails)
        res = switch.switch(server, "file", consents={"discard_file_edit"})
        assert not res["ok"] and "the setting could not be saved" in res["line"], res
        assert store.pending(SID, "dhcp4") is not None

    def test_sub_options_beside_a_class_that_defines_43_stop_nothing(self):
        """PF. Mutation: `if apart:` in `dhcp_options.definition43` made `if False:`."""
        space = "vendor-encapsulated-options-space"
        doc = {
            "option-def": [{"name": "x", "code": 1, "space": space, "type": "binary"}],
            "client-classes": [
                {
                    "name": "PXE",
                    "option-def": [
                        {"name": "vendor-encapsulated-options", "code": 43, "space": "dhcp4", "type": "empty"}
                    ],
                }
            ],
        }
        assert opts.definition43(doc) == "added"
        assert opts.definition43({"option-def": doc["option-def"]}) == "sub-options", "control: with no such class"


class TestTheBoxSaysInTheFileOfThePlacesTheFileHasBytesAt:
    """QY (`pass/q290/O/GATE-2.md`, the smaller rows): with bytes in the file at one place of five, the box read "replace the bytes of option 43 at subnet 1, ... subnet 5 in the file with
    nothing". "In the file" is said of the places the file has bytes at, and the rest are named with "if"."""

    def test_a_change_kea_runs(self, held, server, store):
        running = copy.deepcopy(held.running)
        running["option-data"] = [copy.deepcopy(ECHO)]
        held.set_running(running)
        held.file["option-data"] = [{"code": 43}]
        held.host["clock"].seen_sha = None
        held.host["clock"].observe()
        pend(held, server, store, arrived=True)
        offer = api.pending_replace(server, "dhcp4")
        assert offer["places"] == ["option 43 at the global level", "option 43 at subnet 1"]
        assert offer["label"] == (
            "Finish it and replace the bytes of option 43 at subnet 1 in the file with nothing. If the running Kea has them, they go out of it too. "
            "If option 43 at the global level has bytes in Kea's file or in the running Kea, they are replaced with nothing."
        )

    def test_control_with_bytes_at_every_place_the_label_is_as_it_was(self, held, server, store):
        pend(held, server, store, arrived=True)
        assert api.pending_replace(server, "dhcp4")["label"] == (
            f"Finish it and replace the bytes of {WHAT} in the file with nothing. If the running Kea has them, they go out of it too."
        )

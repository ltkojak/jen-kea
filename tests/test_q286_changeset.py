# ruff: noqa: F811 - the fixtures are imported from the change set's transport tests and asked for by name
"""Q286, lane S: rows JO, KA, KB, KC, KU, KV, KW, KY and the mutation survivors C7 and C18 of the pass on Q285 (`pass/reports/q285.md`).

The stand-in for a Live API server is the stateful fake of `tests/e2e/_fake_kea_server.py`, reached by the real `kea_command` over real HTTP, which loses a reply by going quiet; a File
server is the helper fake. Every row names its control: the same scene with the fix taken out (a constant set back, or a function put back to what it did). Runs under `--noconftest`.
"""

import copy
import json
from datetime import datetime, timedelta, timezone

import pytest

from jen import extensions
from jen.models import user
from jen.services import health, kea_host
from jen.services import kea_api_config as api
from jen.services import kea_changeset as cs
from jen.services import kea_config_edit as edit
from tests.test_kea_changeset_transports import (  # noqa: F401  (fixtures)
    FILE_SERVER,
    _quiet,
    api_server,
    daemon,
    helper,
    lifetime,
    probes,
    store,
)
from tests.test_q284_settlement import _heartbeat
from tests.test_q285_changeset import _lose_the_first_set, _pair, second  # noqa: F401

REAL_RECORD_OUTCOME = cs.record_outcome  # before the autouse fixture above replaces it

NEW_SUBNET = {"id": 9, "subnet": "10.9.0.0/24", "pools": [{"pool": "10.9.0.10 - 10.9.0.20"}]}


def add(block=NEW_SUBNET):
    return lambda cfg: edit.add_subnet4(cfg, copy.deepcopy(block))


def text_of(result):
    return " ".join(t for _kind, t in result.lines)


@pytest.fixture
def settings(monkeypatch):
    """Jen's settings table, in memory."""
    table: dict = {}

    def get(key, default=None, **_kw):
        return table.get(key, default)

    def update(key, fn):
        new = fn(table.get(key))
        if new is not None:
            table[key] = new
        return True

    monkeypatch.setattr(user, "get_global_setting", get)
    monkeypatch.setattr(user, "update_global_setting", update)
    monkeypatch.setattr(user, "audit", lambda *a, **k: None)
    return table


def _lose(f, command, times):
    """Every `command` sent after the first `config-set` goes unanswered `times` times, then is answered again. Armed when the set ARRIVES, so the sender picks the short wait for them."""
    on_set = f.hooks.get("config-set")
    armed: list = []

    def arm(fake):
        if on_set:
            on_set(fake)
        if not armed:
            armed.append(0)
            fake.hang[command] = "after"

    def count(fake):
        if armed:
            armed[0] += 1
            if armed[0] > times:
                fake.hang.pop(command, None)

    f.hooks["config-set"] = arm
    f.hooks[command] = count


class TestJOOneLostReadDoesNotSplitAPair:
    def _lose_step_seven(self, f):
        """The second server: the set is answered, and the read that proves it (step 7) is lost once."""
        _lose(f, "config-get", 1)

    def test_jo_one_lost_config_get_at_step_seven(self, daemon, second, helper, store):
        """Row JO. Control: `test_jo_control_one_attempt`."""
        self._lose_step_seven(second)
        result = cs.apply_change("dhcp4", lifetime(7200), "x", servers=_pair(daemon, second))
        assert result.status == "ok", (result.status, result.lines)
        assert daemon.running["valid-lifetime"] == second.running["valid-lifetime"] == 7200

    def test_jo_control_one_attempt(self, daemon, second, helper, store, monkeypatch):
        """Row JO's control: a read asked once, as before Q286, splits the pair."""
        monkeypatch.setattr(api, "READ_ATTEMPTS", 1)
        self._lose_step_seven(second)
        result = cs.apply_change("dhcp4", lifetime(7200), "x", servers=_pair(daemon, second))
        assert result.status == "rollback_failed"
        assert daemon.running != second.running

    @pytest.mark.parametrize("attempts, status", [(api.READ_ATTEMPTS, "ok"), (1, "rollback_failed")])
    def test_jo_a_lost_set_and_then_a_lost_digest_question(
        self, daemon, second, helper, store, monkeypatch, attempts, status
    ):
        """Row JO, two lost messages in a row. The second parameter is the control."""
        monkeypatch.setattr(api, "READ_ATTEMPTS", attempts)
        _lose_the_first_set(second)
        _lose(second, "config-hash-get", 1)
        result = cs.apply_change("dhcp4", lifetime(7200), "x", servers=_pair(daemon, second))
        assert result.status == status, (result.status, result.lines)


class TestKHSurvivors:
    def test_c7_an_unread_stop_reads_and_sends_nothing_more(self, daemon, second, helper, store):
        """Survivor C7 (row KH): `reply.get("stopped") != "changed"` turned into `not reply.get("stopped")` read the daemon and sent a second set after a digest that could not be read.
        Control: the mutation makes `config-get` follow the digest questions, which the last assertion refuses."""
        _lose_the_first_set(second)
        _lose(second, "config-hash-get", 99)
        result = cs.apply_change("dhcp4", lifetime(7200), "x", servers=_pair(daemon, second))
        assert result.status == "rollback_failed"
        after = second.commands[second.commands.index("config-set") :]
        assert after.count("config-set") == 1 and "config-get" not in after, after
        assert "Jen does not know what the daemon runs now." in text_of(result)
        assert text_of(result).count("nothing more was sent") == 1, text_of(result)  # (Q288, MU 10)

    def test_c18_the_not_proved_report_keeps_the_file_targets(self):
        """Survivor C18 (row KH): `files = []` left a File target that failed to roll back out of the NOT PROVED report. Control: that mutation fails the first assertion."""
        a = cs.Target(server={"id": 1}, name="kea-a", before_cfg={}, before_sha="x", transport="api")
        f = cs.Target(server={"id": 2}, name="kea-f", before_cfg={}, before_sha="y", transport="file")
        text = cs._not_proved_line([f, a], put_back=True)
        assert "ROLLBACK FAILED — kea-f" in text, text
        assert "NOT PROVED — kea-a" in text


class TestKAMakeTheChangeAgain:
    def test_ka_a_server_that_holds_exactly_the_object_is_done_there(self, daemon, second, helper, store):
        """Row KA: after a split pair, the server that already runs the new subnet no longer refuses the retry. Control: `test_ka_a_different_object_is_still_refused`, and the old code
        (no `wanted` on the code) answered "idexists" here."""
        daemon.running["subnet4"].append(copy.deepcopy(NEW_SUBNET))
        daemon.file = copy.deepcopy(daemon.running)
        result = cs.apply_change(
            "dhcp4", add(), "x", servers=_pair(daemon, second), code_messages={"idexists": "subnet 9 already exists"}
        )
        assert result.status == "ok", (result.status, result.lines)
        for f in (daemon, second):
            assert [s for s in f.running["subnet4"] if s["id"] == 9] == [NEW_SUBNET]
        assert "it already has exactly this" in text_of(result)

    def test_ka_a_different_object_is_still_refused(self, daemon, second, helper, store):
        """Row KA's control: the same id with another subnet is refused, and nothing is sent."""
        daemon.running["subnet4"].append(dict(NEW_SUBNET, subnet="10.99.0.0/24"))
        daemon.file = copy.deepcopy(daemon.running)
        result = cs.apply_change(
            "dhcp4", add(), "x", servers=_pair(daemon, second), code_messages={"idexists": "subnet 9 already exists"}
        )
        assert result.status == "aborted" and "subnet 9 already exists" in text_of(result)
        assert "config-set" not in daemon.commands + second.commands

    def test_ka_the_same_shared_network(self, daemon, helper, store):
        """Row KA, Add shared network: an identical empty network is done; one that holds subnets is another object and is refused."""
        daemon.running["shared-networks"] = [{"name": "lab", "subnet4": []}]
        daemon.file = copy.deepcopy(daemon.running)
        make = lambda cfg: edit.create_shared_network4(cfg, "lab")  # noqa: E731
        codes = {"exists": "network lab exists"}
        assert cs.apply_change("dhcp4", make, "x", servers=[api_server(daemon)], code_messages=codes).status == "ok"
        daemon.running["shared-networks"][0]["subnet4"] = [copy.deepcopy(NEW_SUBNET)]
        daemon.file = copy.deepcopy(daemon.running)
        assert (
            cs.apply_change("dhcp4", make, "x", servers=[api_server(daemon)], code_messages=codes).status == "aborted"
        )

    @pytest.mark.parametrize("name, written", [("Lab", True), ("", False)])
    def test_ka_one_server_settle_it_now_writes_jens_list(
        self, second, helper, store, settings, monkeypatch, name, written
    ):
        """Row KA, one server: the change was never proved, so Jen's own list was not written; Settle it now writes it once the daemon holds the object. The second parameter is the
        control (nothing owed): the list stays as it was, which is what every case did before."""
        server = api_server(second)
        monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
        monkeypatch.setattr(extensions, "SUBNET_MAP", {})
        monkeypatch.setattr(cs, "_form_value", lambda field: name if field == "name" else "")
        wrote = []
        monkeypatch.setattr("jen.config.write_subnets_config", wrote.append)
        _lose_the_first_set(second)
        _lose(second, "config-hash-get", api.READ_ATTEMPTS)
        result = cs.apply_change("dhcp4", add(), "x", servers=[server])
        assert result.status == "rollback_failed" and not wrote, (result.status, result.lines)
        assert cs.owed_here(4, 9) is written
        store.rows[-1]["age_seconds"] = api.PENDING_SETTLE_SECONDS + 1
        lines, settled = api.settle_pending(server, "dhcp4")
        assert settled, lines
        assert wrote == ([{9: {"name": "Lab", "cidr": "10.9.0.0/24"}}] if written else [])
        assert cs.owed_here(4, 9) is False


class TestKBAServerInNoPairErasesNothing:
    def test_kb_member_standalone_member(self, daemon, second, monkeypatch):
        """Row KB: the order member, standalone, member. The pair's second member still waits for the first. Control: the old code popped the one memory in `_pair_waits` for the standalone
        and put the standalone in its place, so the second member waited for nobody."""
        monkeypatch.setattr(api, "_pair_sleep", lambda seconds: None)
        clock = iter(range(0, 1000, 4))
        monkeypatch.setattr(api, "_pair_clock", lambda: float(next(clock)))
        member, standalone = api_server(daemon), dict(api_server(second), id=2, name="kea-s")
        _heartbeat(daemon, "waiting")
        _heartbeat(second, None)
        api._settlement_sent(member, "dhcp4", {"result": 0})
        assert api._pair_waits(standalone, "dhcp4") == ""
        api._settlement_sent(standalone, "dhcp4", {"result": 0})
        assert 1 in api._LAST_SETTLEMENT_SET["dhcp4"]
        _heartbeat(second, "hot-standby")  # the pair's other member, about to be settled
        assert "has not returned to its HA state" in api._pair_waits(dict(standalone, id=3, name="kea-b"), "dhcp4")


class TestKCTheLineSaysWhatWasSent:
    def test_kc_a_proving_set_that_was_never_sent(self, daemon, second, helper, store):
        """Row KC: the daemon showed the change, then moved before the set that would prove it: nothing was sent. Control: the old line said "the set that would have proved it was not
        answered either", which the second assertion refuses."""
        if "renew-timer" not in second.running:
            second.running["renew-timer"] = 900
            second.file = copy.deepcopy(second.running)
        before = second.running["renew-timer"]
        _lose_the_first_set(second)

        def digest_moves(fake):
            if "config-set" in fake.commands:
                fake.running["renew-timer"] = 111

        def shows_the_change(fake):
            if "config-set" in fake.commands:
                fake.running["renew-timer"] = before

        second.hooks["config-hash-get"] = digest_moves
        second.hooks["config-get"] = shows_the_change
        result = cs.apply_change("dhcp4", lifetime(7200), "x", servers=_pair(daemon, second))
        text = text_of(result)
        assert "so that set was never sent" in text, text
        assert "not answered either" not in text
        assert f"Jen keeps the record {api.PENDING_SETTLE_SECONDS} s" in text
        assert second.commands.count("config-set") == 1

    def test_kc_one_server_hears_nothing_of_servers_put_back(self, second, helper, store):
        """Row KC: with one server no sentence speaks of servers this change set put back. Control: the pair keeps the sentence (`tests/test_q285_changeset.py`)."""
        _lose_the_first_set(second)
        _lose(second, "config-hash-get", 99)
        result = cs.apply_change("dhcp4", lifetime(7200), "x", servers=[api_server(second)])
        text = text_of(result)
        assert "NOT PROVED" in text and "put back" not in text, text

    def test_kc_in_progress_says_how_long(self, daemon, store):
        """Row KC: "in progress" says how long is left. Control: the line before Q286 ended at "... it has had 120 s"."""
        server = api_server(daemon)
        cfg = {"Dhcp4": copy.deepcopy(daemon.running)}
        store.record(1, "dhcp4", cfg, "0" * 64, "x", hash_kind="kea", source="pending")
        store.rows[-1]["age_seconds"] = 20
        lines, settled = api.settle_pending(server, "dhcp4")
        assert settled is False and lines[0].endswith(f"(try again in {api.PENDING_SETTLE_SECONDS - 20} s)"), lines


class TestKUOneSentenceForOneIncident:
    def test_ku_not_proved_is_stored_as_that_and_goes_with_the_settlement(
        self, daemon, second, helper, store, settings, monkeypatch
    ):
        """Row KU. Control: without `settled` the incident stays (asserted before the settlement); the old record had no `not_proved`, so the banner said "could not be rolled back"."""
        monkeypatch.setattr(cs, "record_outcome", REAL_RECORD_OUTCOME)
        _lose_the_first_set(second)
        _lose(second, "config-hash-get", api.READ_ATTEMPTS)
        result = cs.apply_change("dhcp4", lifetime(7200), "x", servers=_pair(daemon, second))
        assert result.status == "rollback_failed"
        (incident,) = cs.attention()["incidents"]
        assert incident["unproved"] == ["kea-b"] and incident["not_proved"].startswith("🛑 NOT PROVED")
        assert health.__name__ and cs.unsettled_changes()
        store.rows[-1]["age_seconds"] = api.PENDING_SETTLE_SECONDS + 1
        lines, settled = api.settle_pending(_pair(daemon, second)[1], "dhcp4")
        assert settled, lines
        assert cs.attention() is None


class TestKVHealthAgreesWithTheBanner:
    def test_kv_health_is_not_ok_beside_a_rollback_failed_banner(self, settings):
        """Row KV. Control: with no incident the line is "ok", which is what it also said beside the banner before."""
        assert health._direct_socket_recovery({}).status == "ok"
        settings[cs.ATTENTION_KEY] = json.dumps(
            {
                "incidents": [
                    {
                        "status": "rollback_failed",
                        "service": "dhcp4",
                        "summary": "x",
                        "at": datetime.now(timezone.utc).isoformat(),
                        "needs_hands": ["kea-b"],
                        "needs_hands_ids": [2],
                    }
                ]
            }
        )
        check = health._direct_socket_recovery({})
        assert check.status == "fail" and "kea-b" in check.detail


class TestKWALostFileWrite:
    def _file_world(self, helper, lands):
        def apply(server, op, payload):
            if lands:
                helper.configs[(2, "dhcp4")] = copy.deepcopy(payload["config"])
                helper.shas[(2, "dhcp4")] = "sha-new"
            helper.responses["apply-config"] = lambda s, o, p: (
                helper.configs.update({(2, "dhcp4"): p["config"]})
                or {
                    "ok": True,
                    "sha256": "sha-back",
                    "helper_version": 2,
                }
            )
            raise kea_host.HelperError("the answer was lost")

        helper.responses["apply-config"] = apply

    def test_kw_a_write_that_landed_is_put_back(self, helper, store, monkeypatch):
        """Row KW, one server. Control: before Q286 the file kept the change and the report said "kea-b was never changed"; both assertions fail on that."""
        self._file_world(helper, lands=True)
        result = cs.apply_change("dhcp4", lifetime(7200), "x", servers=[FILE_SERVER])
        assert helper.configs[(2, "dhcp4")]["Dhcp4"].get("valid-lifetime") != 7200, result.lines
        assert "never changed" not in text_of(result)
        assert "its file holds the change, so it is put back" in text_of(result)

    def test_kw_never_changed_only_when_the_read_says_so(self, helper, store):
        """Row KW: a write that did not land says "was never changed", read back."""
        self._file_world(helper, lands=False)
        result = cs.apply_change("dhcp4", lifetime(7200), "x", servers=[FILE_SERVER])
        assert result.status == "aborted" or result.status == "rolled_back", result.lines
        assert "never changed" in text_of(result) or result.status == "aborted"

    def test_kw_an_unreadable_file_is_a_notice(self, helper, store, monkeypatch, settings):
        """Row KW: what the file holds is not known. Control: before Q286 nothing was stored and the line said "was never changed"."""
        monkeypatch.setattr(cs, "record_outcome", REAL_RECORD_OUTCOME)

        def apply(server, op, payload):
            helper.configs.pop((2, "dhcp4"))
            raise kea_host.HelperError("the answer was lost")

        helper.responses["apply-config"] = apply
        result = cs.apply_change("dhcp4", lifetime(7200), "x", servers=[FILE_SERVER])
        assert result.status == "rollback_failed", result.lines
        assert "NOT KNOWN for kea-b" in text_of(result) and "kea-dhcp4.conf" in text_of(result)
        (incident,) = cs.attention()["incidents"]
        assert incident["file_unknown"] == ["kea-b"]
        ok = cs.ChangeSetResult("ok", "ok", [], covered=["kea-b"], covered_ids=[2])
        assert cs._incident_cleared(incident, ok, "dhcp4") is False


class TestKYTheDaemonThatWasStartedByHand:
    def _attention(self, at):
        return {
            "incidents": [
                {"kind": "attention", "category": "config-restart-failed", "service": "dhcp4", "server_id": 1, "at": at}
            ]
        }

    @pytest.mark.parametrize("age, ended", [(3600, True), (1, False)])
    def test_ky_a_daemon_up_for_less_than_the_note_ends_it(self, daemon, monkeypatch, age, ended):
        """Row KY: the fake's `status-get` says it has been up 60 s. The second parameter is the control: a note younger than the process says the daemon never stopped."""
        from jen.routes import servers as routes

        resolved = []
        monkeypatch.setattr(cs, "resolve_attention", lambda *a, **k: resolved.append(a) or 1)
        monkeypatch.setattr(cs, "attention", lambda: "read again")
        at = (datetime.now(timezone.utc) - timedelta(seconds=age)).isoformat(timespec="seconds")
        note = self._attention(at)
        out = routes._end_restart_notes(note, [{"server": api_server(daemon)}])
        assert bool(resolved) is ended and (out == "read again") is ended

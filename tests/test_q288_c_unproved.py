# ruff: noqa: F811 - the fixtures are imported from the change set's tests and asked for by name
"""Q288, lane C: rows LZ, MD, MW and MU 10 of the pass on Q286 (`pass/reports/q286.md`), over the change set and the settlement.

The stand-in for a Live API server is the stateful fake of `tests/e2e/_fake_kea_server.py`, reached by the real `kea_command` over real HTTP, which loses a reply by going quiet; a File
server is the helper fake. Each test names its row and its control. The control of a fix is this file run against v7.4.0 unless the test says otherwise. Runs under `--noconftest`.
"""

import ast
import copy
import inspect
import json
from datetime import datetime, timezone

import pytest

from jen import extensions
from jen.services import health, kea_host
from jen.services import kea_api_config as api
from jen.services import kea_changeset as cs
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
from tests.test_q285_changeset import _lose_the_first_set, _pair, second  # noqa: F401
from tests.test_q286_changeset import _lose, settings  # noqa: F401

REAL_RECORD_OUTCOME = cs.record_outcome  # before the autouse fixture above replaces it


def text_of(result):
    return " ".join(t for _kind, t in result.lines)


@pytest.fixture
def recorded(monkeypatch, settings):
    """The real incident note, in the in-memory settings table."""
    monkeypatch.setattr(cs, "record_outcome", REAL_RECORD_OUTCOME)
    return settings


@pytest.fixture(autouse=True)
def _no_wait(monkeypatch):
    """(MW 1) The read-back waits for real in the product; a test never does."""
    monkeypatch.setattr(cs, "_read_back_sleep", lambda seconds: None, raising=False)


def _old_enough(store):
    store.rows[-1]["age_seconds"] = api.PENDING_SETTLE_SECONDS + 1


def _attention_note(settings, **note):
    settings[cs.ATTENTION_KEY] = json.dumps(
        {
            "incidents": [
                {
                    "kind": "attention",
                    "status": "config-api-unverified",
                    "category": "config-api-unverified",
                    "service": "dhcp4",
                    "server_id": 1,
                    "summary": "restore of revision #1",
                    "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    **note,
                }
            ]
        }
    )


class TestLZAnAnsweredChangeThatWasNotProved:
    """Row LZ: Kea answered the set; `config-write`, or the read that proves it, got no answer. The result left the pending record and was reported as a failed rollback, and settling it left the
    notice and Health's row."""

    @pytest.mark.parametrize("lost", ["config-write", "config-get"])
    def test_lz_the_second_of_a_pair(self, daemon, second, helper, store, recorded, lost):
        _lose(second, lost, max(api.WRITE_ATTEMPTS, api.READ_ATTEMPTS))
        result = cs.apply_change("dhcp4", lifetime(7200), "x", servers=_pair(daemon, second))
        text = text_of(result)
        assert result.status == "rollback_failed", (result.status, result.lines)
        assert "NOT PROVED — kea-b" in text and "config-set the previous revision" not in text, text
        assert "may or may not run it, and its file may or may not hold it" in text, text
        (incident,) = cs.attention()["incidents"]
        assert incident["unproved"] == ["kea-b"] and incident["not_proved"].startswith("🛑 NOT PROVED")
        assert health._direct_socket_recovery({}).status == "fail"
        second.hang.clear()
        second.hooks.clear()
        _old_enough(store)
        lines, settled = api.settle_pending(_pair(daemon, second)[1], "dhcp4")
        assert settled, lines
        assert cs.attention() is None, cs.attention()
        assert health._direct_socket_recovery({}).status == "ok"

    def test_lz_one_server(self, second, helper, store, recorded, monkeypatch):
        server = api_server(second)
        monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
        _lose(second, "config-get", api.READ_ATTEMPTS)
        result = cs.apply_change("dhcp4", lifetime(7200), "x", servers=[server])
        assert result.status == "rollback_failed", result.lines
        assert "NOT PROVED — kea-a" in text_of(result) and "put back" not in text_of(result), text_of(result)
        second.hang.clear()
        second.hooks.clear()
        _old_enough(store)
        lines, settled = api.settle_pending(server, "dhcp4")
        assert settled, lines
        assert cs.attention() is None and health._direct_socket_recovery({}).status == "ok"

    def test_lz_a_refused_change_keeps_its_line_and_its_notice_still_ends_with_the_settlement(
        self, daemon, second, helper, store, recorded
    ):
        """Kea refused the set and then the configuration before it too: the by-hand line stays (nothing to finish), and once Kea accepts a configuration again the settlement removes the record
        and the notice with it. Control: before Q288 no `unproved_ids` was stored for this change, so the notice stayed."""
        second.set_fails, second.set_fails_always = "no lease database", True
        result = cs.apply_change("dhcp4", lifetime(7200), "x", servers=_pair(daemon, second))
        text = text_of(result)
        assert result.status == "rollback_failed" and "NOT PROVED" not in text, text
        assert "need attention: ask the daemon what it runs" in text, text
        second.set_fails, second.set_fails_always = None, False
        _old_enough(store)
        lines, settled = api.settle_pending(_pair(daemon, second)[1], "dhcp4")
        assert settled, lines
        assert cs.attention() is None, cs.attention()

    def test_lz_a_change_that_was_never_sent_is_not_a_failed_rollback(self, daemon, second, helper, store, monkeypatch):
        """A record left by an earlier change that appears between the Plan and the apply refuses the second server before anything is sent. It was never changed; before Q288 it was
        listed as needing hands for this change."""
        asked = {"n": 0}
        real = api.pending_block

        def block(server, service, **kwargs):
            if server.get("id") == 2:
                asked["n"] += 1
                if asked["n"] > 1:
                    return "an earlier change on kea-b is unresolved"
            return real(server, service, **kwargs)

        monkeypatch.setattr(api, "pending_block", block)
        result = cs.apply_change("dhcp4", lifetime(7200), "x", servers=_pair(daemon, second))
        assert result.status == "aborted", (result.status, result.lines)
        assert "ROLLBACK FAILED" not in text_of(result) and not result.needs_hands

    def test_lz_a_server_the_change_set_did_not_reach_is_not_listed(self, daemon, second, helper, store, recorded):
        """The first server's change is not proved, so the set stops there: the one after it is sent nothing and is not listed as needing hands."""
        servers = [api_server(second), dict(api_server(daemon), id=2, name="kea-b")]
        _lose(second, "config-get", api.READ_ATTEMPTS)
        result = cs.apply_change("dhcp4", lifetime(7200), "x", servers=servers)
        assert result.status == "rollback_failed" and "NOT PROVED — kea-a" in text_of(result), result.lines
        assert "config-set" not in daemon.commands
        assert result.needs_hands == ["kea-a"] and result.needs_hands_ids == [1], result.needs_hands

    def test_lz_every_return_after_the_record_says_whether_it_stays(self):
        """Row LZ, the other roads: the record decides, so once `apply` has written it, each `return` either removes it (`_drop_pending`), says it stays (`_stays`) or is the success that finished
        it. A new return that does neither fails here."""
        function = ast.parse(inspect.getsource(api.apply)).body[0]
        written = next(
            n.lineno for n in ast.walk(function) if isinstance(n, ast.FunctionDef) and n.name == "_drop_pending"
        )
        nested = {
            id(inner)
            for n in ast.walk(function)
            if isinstance(n, ast.FunctionDef) and n is not function
            for inner in ast.walk(n)
        }
        returns = [
            n for n in ast.walk(function) if isinstance(n, ast.Return) and n.lineno > written and id(n) not in nested
        ]
        assert len(returns) >= 14, len(returns)
        for node in returns:
            call = node.value
            name = call.func.id if isinstance(call, ast.Call) and isinstance(call.func, ast.Name) else ""
            success = name == "_result" and isinstance(call.args[0], ast.Constant) and call.args[0].value is True
            assert name in ("_stays", "_drop_pending") or success, ast.unparse(node)


class TestMD:
    def test_md1_a_rollback_that_loses_the_answer_says_one_thing_of_that_file(self, helper, store):
        """Row MD 1: the write landed and its answer was lost, and so was the rollback's. Before Q288 the line also said "the file holds the change its write made" of the file it had just
        said nobody read."""

        def apply(server, op, payload):
            helper.configs[(2, "dhcp4")] = copy.deepcopy(payload["config"])
            helper.shas[(2, "dhcp4")] = "sha-new"
            raise kea_host.HelperError("the answer was lost")

        helper.responses["apply-config"] = apply
        result = cs.apply_change("dhcp4", lifetime(7200), "x", servers=[FILE_SERVER])
        text = text_of(result)
        assert result.status == "rollback_failed" and "which config the file holds is not known" in text, text
        assert "holds the change its write made" not in text, text

    def test_md2_a_notice_of_what_never_reached_the_file_ends_with_the_removal(self, settings):
        """Row MD 2: a restore Kea never answered, settled as "not in the daemon". The notice says the file does not hold it, so the settlement ends it. Control: the second assert, a notice
        whose write may have reached the file."""
        _attention_note(settings, file_untouched=True)
        cs.settled(api_server_stub(), "dhcp4", None)
        assert cs.attention() is None
        _attention_note(settings)
        cs.settled(api_server_stub(), "dhcp4", None)
        assert cs.attention() is not None

    def test_md2_a_refreshed_notice_keeps_the_stricter_of_the_two(self, settings):
        """A notice whose write may have reached the file is not made a harmless one by a later restore that sent nothing."""
        assert cs.record_attention(1, "dhcp4", "import", "config-api-unverified")
        assert cs.record_attention(1, "dhcp4", "restore", "config-api-unverified", file_untouched=True)
        (note,) = cs.attention()["incidents"]
        assert "file_untouched" not in note

    def test_md2_an_unanswered_restore_says_the_file_is_untouched(self, second, store):
        """The result of `apply` for a restore nobody answered carries `file_untouched`, which the route stores on its notice."""
        server = api_server(second)
        cfg = {"Dhcp4": copy.deepcopy(second.running)}
        cfg["Dhcp4"]["valid-lifetime"] = 7200
        second.hang = {"config-set": "before"}
        live, digest, _why = api._get(server, "dhcp4")
        res = api.apply(server, "dhcp4", cfg, digest, "restore of #1", source="restore", before_cfg=live)
        assert res["needs_hands"] and res.get("file_untouched") and res.get("record_stays"), res

    @pytest.mark.parametrize("how", ["settle", "next change"])
    def test_md3_finishing_a_split_change_says_which_servers_do_not_have_it(
        self, daemon, second, helper, store, recorded, how
    ):
        """Row MD 3: the second server kept the change and the first was put back. Finishing it (the button, or the next change of that daemon) turned everything green without a word."""
        _lose_the_first_set(second)
        _lose(second, "config-hash-get", api.READ_ATTEMPTS)
        result = cs.apply_change("dhcp4", lifetime(7200), "x", servers=_pair(daemon, second))
        assert result.status == "rollback_failed", result.lines
        second.hang.clear()
        second.hooks.clear()
        _old_enough(store)
        if how == "settle":
            lines, settled = api.settle_pending(_pair(daemon, second)[1], "dhcp4")
            assert settled, lines
            said = " ".join(lines)
        else:
            later = cs.apply_change("dhcp4", lifetime(5000), "y", servers=_pair(daemon, second))
            assert later.status == "ok", later.lines
            said = text_of(later)
        assert "had put kea-a back to what was there before" in said, said

    def test_md3_nothing_is_said_when_no_server_was_put_back(self, second, helper, store, recorded):
        """MD 3's control: one server, nothing was put back."""
        server = api_server(second)
        _lose_the_first_set(second)
        _lose(second, "config-hash-get", api.READ_ATTEMPTS)
        assert cs.apply_change("dhcp4", lifetime(7200), "x", servers=[server]).status == "rollback_failed"
        second.hang.clear()
        second.hooks.clear()
        _old_enough(store)
        lines, settled = api.settle_pending(server, "dhcp4")
        assert settled and "had put" not in " ".join(lines), lines
        assert not lines[0].endswith("."), lines  # (Q290, QT) and the one line ends as it always did

    def test_qt_the_two_sentences_of_a_settlement_are_two(self, daemon, second, helper, store, recorded):
        """(Q290, QT) The page prints a settlement's lines with a space between them: "... was finished now The change set had put ..." ran two sentences together."""
        _lose_the_first_set(second)
        _lose(second, "config-hash-get", api.READ_ATTEMPTS)
        assert cs.apply_change("dhcp4", lifetime(7200), "x", servers=_pair(daemon, second)).status == "rollback_failed"
        second.hang.clear()
        second.hooks.clear()
        _old_enough(store)
        lines, settled = api.settle_pending(_pair(daemon, second)[1], "dhcp4")
        assert settled and len(lines) == 2, lines
        assert lines[0].endswith(".") and lines[1].startswith("The change set had put kea-a back"), lines


def api_server_stub():
    return {"id": 1, "name": "kea-a"}


class TestMWTheReadBackOfALostWrite:
    def test_mw1_a_write_that_lands_late_is_found_and_put_back(self, helper, store, monkeypatch):
        """Row MW 1: the helper was still at its work when the file was read, so "never changed" was believed and the write landed afterward. Jen waits, asks the host to test (the
        helper's lock) and reads again. Control: before Q288 one read; the last assert fails on it."""
        pending: list = []

        def apply(server, op, payload):
            pending.append(copy.deepcopy(payload["config"]))
            helper.responses["apply-config"] = {"ok": True, "sha256": "sha-back", "helper_version": 2}
            raise kea_host.HelperError("the answer was lost")

        def wait(seconds):
            assert seconds == cs.READ_BACK_WAIT_SECONDS
            if pending:
                helper.configs[(2, "dhcp4")] = pending.pop()
                helper.shas[(2, "dhcp4")] = "sha-new"

        helper.responses["apply-config"] = apply
        monkeypatch.setattr(cs, "_read_back_sleep", wait, raising=False)
        result = cs.apply_change("dhcp4", lifetime(7200), "x", servers=[FILE_SERVER])
        text = text_of(result)
        assert "its file holds the change, so it is put back" in text and "never changed" not in text, text
        assert not pending
        assert helper.ops().count("test-config") == 2, helper.ops()  # the preflight, and the wait on the lock

    def test_mw1_a_write_that_never_lands_is_read_twice_and_said_unchanged(self, helper, store, monkeypatch):
        waits: list = []
        monkeypatch.setattr(cs, "_read_back_sleep", waits.append, raising=False)

        def apply(server, op, payload):
            raise kea_host.HelperError("the answer was lost")

        helper.responses["apply-config"] = apply
        result = cs.apply_change("dhcp4", lifetime(7200), "x", servers=[FILE_SERVER])
        assert waits == [cs.READ_BACK_WAIT_SECONDS] and result.status == "aborted", (waits, result.lines)

    def test_mw2_a_file_read_and_holding_something_else_is_not_called_unreadable(self, helper, store):
        """Row MW 2 (a): before Q288 "the file could not be read back" was said of a file that was read."""

        def apply(server, op, payload):
            helper.configs[(2, "dhcp4")] = {"Dhcp4": {"subnet4": []}}
            raise kea_host.HelperError("the answer was lost")

        helper.responses["apply-config"] = apply
        result = cs.apply_change("dhcp4", lifetime(7200), "x", servers=[FILE_SERVER])
        text = text_of(result)
        assert result.status == "rollback_failed" and "NOT KNOWN for kea-b" in text, text
        assert "holds neither this change nor what it had before" in text and "could not be read back" not in text

    def test_mw2_the_line_says_that_the_servers_changed_before_were_put_back(self, helper, store):
        """Row MW 2 (b): two File servers, the second's answer lost and its file unreadable."""
        first = {"id": 3, "name": "kea-c", "ssh_host": "10.0.0.3", "config_transport": "file"}
        helper.configs[(3, "dhcp4")] = copy.deepcopy(helper.configs[(2, "dhcp4")])
        helper.shas[(3, "dhcp4")] = "sha-c"

        def apply(server, op, payload):
            if server["id"] == 2:
                helper.configs.pop((2, "dhcp4"), None)
                raise kea_host.HelperError("the answer was lost")
            return {"ok": True, "sha256": "new-c", "helper_version": 2}

        helper.responses["apply-config"] = apply
        result = cs.apply_change("dhcp4", lifetime(7200), "x", servers=[first, FILE_SERVER])
        assert "The servers changed before it were put back: kea-c." in text_of(result), text_of(result)


class TestMUTheWords:
    def test_mu10_nothing_more_was_sent_is_said_once(self, second, helper, store):
        """Row MU 10: an unread digest said "so nothing more was sent" twice in one sentence."""
        _lose_the_first_set(second)
        _lose(second, "config-hash-get", 99)
        result = cs.apply_change("dhcp4", lifetime(7200), "x", servers=[api_server(second)])
        assert text_of(result).count("nothing more was sent") == 1, text_of(result)

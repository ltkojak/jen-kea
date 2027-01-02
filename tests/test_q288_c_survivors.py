# ruff: noqa: F811 - the fixtures are imported from the change set's tests and asked for by name
"""Q288, lane C: row MY of the pass on Q286 (`pass/reports/q286.md`): the seven mutations of the settlement and the Servers page that left `test_q286_changeset.py`, `_servers.py` and
`_merge.py` green. None is equivalent; each test below fails with its mutation in the product (each was run so) and passes without it. No product code changed for any of them.
"""

import copy
import json
import re

import pytest

from jen import extensions
from jen.models import user
from jen.services import kea_api_config as api
from jen.services import kea_changeset as cs
from jen.services import kea_host
from tests.test_kea_changeset_transports import (  # noqa: F401  (fixtures)
    _quiet,
    api_server,
    daemon,
    helper,
    lifetime,
    probes,
    store,
)
from tests.test_q285_changeset import _lose_the_first_set, _pair, second  # noqa: F401
from tests.test_q286_changeset import NEW_SUBNET, _lose, add, settings, text_of  # noqa: F401

REAL_RECORD_OUTCOME = cs.record_outcome  # before the autouse fixture above replaces it


def _old_enough(store):
    store.rows[-1]["age_seconds"] = api.PENDING_SETTLE_SECONDS + 1


class TestMY1AServerThatHoldsMore:
    def test_my1_it_is_not_counted_as_done(self, daemon, second, helper, store):
        """Mutation: `_is_the_change(...) is True` -> `is not False` in the Plan (a server that holds MORE than was asked counts as done: with lifetimes 3600 and 7000 on the two
        servers the change set said "ok"). The daemon holds the subnet with a lifetime of its own: refused, and nothing is sent."""
        daemon.running["subnet4"].append(dict(copy.deepcopy(NEW_SUBNET), **{"valid-lifetime": 7000}))
        daemon.file = copy.deepcopy(daemon.running)
        result = cs.apply_change(
            "dhcp4", add(), "x", servers=_pair(daemon, second), code_messages={"idexists": "subnet 9 already exists"}
        )
        assert result.status == "aborted" and "subnet 9 already exists" in text_of(result), result.lines
        assert "config-set" not in daemon.commands + second.commands


class TestMY2TwoWriteTargets:
    def test_my2_jens_list_is_not_written_at_a_settlement(self, daemon, second, helper, store, settings, monkeypatch):
        """Mutation: `len(targets) != 1` -> `len(targets) < 1` in `_write_owed_list`. With two write targets the other one may lack the subnet, so the list is not written."""
        servers = _pair(daemon, second)
        monkeypatch.setattr(extensions, "KEA_SERVERS", servers)
        monkeypatch.setattr(extensions, "SUBNET_MAP", {})
        monkeypatch.setattr(cs, "_form_value", lambda field: "Lab" if field == "name" else "")
        wrote: list = []
        monkeypatch.setattr("jen.config.write_subnets_config", wrote.append)
        _lose_the_first_set(second)
        _lose(second, "config-hash-get", api.READ_ATTEMPTS)
        result = cs.apply_change("dhcp4", add(), "x", servers=servers)
        assert result.status == "rollback_failed" and cs.owed_here(4, 9), result.lines
        _old_enough(store)
        lines, settled = api.settle_pending(servers[1], "dhcp4")
        assert settled, lines
        assert wrote == [] and cs.owed_here(4, 9)


class TestMY3HeldIsNotShown:
    def test_my3_a_proving_set_that_was_held_back_is_not_said_to_be_answered_for(self, second, helper, store):
        """Mutation: `dict(reply, proof="held", ...)` -> `dict(reply, shown=True)`. The set that would have proved the change got no answer and was not sent again, because the daemon
        had moved: what it runs now is not known, so the line must not say that it runs the change."""

        def after_the_proving_set(fake):
            if fake.commands.count("config-set") >= 2:
                fake.running["renew-timer"] = 111

        second.hang = {"config-set": "after"}
        second.hooks["config-hash-get"] = after_the_proving_set
        result = cs.apply_change("dhcp4", lifetime(7200), "x", servers=[api_server(second)])
        text = text_of(result)
        assert "so that set was not answered and not sent again" in text, text
        assert "it runs this change and nothing else" not in text
        assert "Where it does not, restore the revision you want from Config history" in text, text


class TestMY4ARestoreOverTheApiEndsTheNotice:
    def test_my4_the_unproved_change_is_over(self, app, settings, monkeypatch):
        """Mutation: the `settled(server, service, None)` of `_restore_over_api` removed. A restore that succeeded puts the daemon where it was asked: the notice of the change Kea never
        proved goes."""
        from jen.models import user as _user
        from jen.routes import servers as routes

        server = {"id": 1, "name": "kea-a", "api_url": "http://127.0.0.1:9/", "config_transport": "api"}
        settings[cs.ATTENTION_KEY] = json.dumps(
            {
                "incidents": [
                    {
                        "status": "rollback_failed",
                        "service": "dhcp4",
                        "summary": "x",
                        "at": "2026-01-01T00:00:00+00:00",
                        "needs_hands": ["kea-a"],
                        "needs_hands_ids": [1],
                        "unproved": ["kea-a"],
                        "unproved_ids": [1],
                        "not_proved": "NOT PROVED",
                    }
                ]
            }
        )
        monkeypatch.setattr(api, "read", lambda *a, **k: ({"Dhcp4": {}}, "d" * 64))
        monkeypatch.setattr(kea_host, "test_via_transport", lambda *a, **k: {"ok": True})
        monkeypatch.setattr(api, "apply", lambda *a, **k: {"ok": True, "code": "ok", "sha256": "e" * 64})
        monkeypatch.setattr(_user, "audit", lambda *a, **k: None)
        with app.test_request_context():
            routes._restore_over_api(server, 1, 5, "dhcp4", {"Dhcp4": {}}, "back")
        assert cs.attention() is None, cs.attention()


class TestARestoreOverTheApiSaysWhatItsWriteCouldNotDo:
    @pytest.mark.parametrize("note", ["", "Kea wrote its file, and Jen could not read it back"])
    def test_the_note_of_apply_is_shown_after_the_success(self, app, settings, monkeypatch, note):
        """(Q291, B1-5) Mutation: `if res.get("note"):` of `_restore_over_api` -> `if False:`. The restore stood, and the next change may be refused for what the note says."""
        from flask import get_flashed_messages

        from jen.models import user as _user
        from jen.routes import servers as routes

        server = {"id": 1, "name": "kea-a", "api_url": "http://127.0.0.1:9/", "config_transport": "api"}
        done = {"ok": True, "code": "ok", "sha256": "e" * 64, **({"note": note} if note else {})}
        monkeypatch.setattr(api, "read", lambda *a, **k: ({"Dhcp4": {}}, "d" * 64))
        monkeypatch.setattr(kea_host, "test_via_transport", lambda *a, **k: {"ok": True})
        monkeypatch.setattr(api, "apply", lambda *a, **k: done)
        monkeypatch.setattr(_user, "audit", lambda *a, **k: None)
        with app.test_request_context():
            routes._restore_over_api(server, 1, 5, "dhcp4", {"Dhcp4": {}}, "back")
            said = get_flashed_messages(with_categories=True)
        assert said[0][0] == "success" and said[1:] == ([("warning", f"kea-a: {note}.")] if note else [])


class TestMY5TheBannersFormSaysWhichDaemon:
    def test_my5_the_restart_form_of_the_notice_posts_the_service(self, logged_in_client, monkeypatch):
        """Mutation: the hidden `service` input of the banner's restart form removed. The page holds other inputs of that name, so the form itself is read."""
        sid = 7289
        server = {"id": sid, "name": "kea-q288", "ssh_host": "10.0.0.5", "ssh_user": "kea"}
        monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
        before = user.get_global_setting(cs.ATTENTION_KEY, "")
        six = user.get_global_setting("ipv6_enabled", "false")
        user.set_global_setting("ipv6_enabled", "true")
        try:
            cs.record_attention(sid, "dhcp6", "restore", "config-restart-failed", server_name="kea-q288")
            page = logged_in_client.get("/servers").data.decode()
        finally:
            user.set_global_setting("ipv6_enabled", six)
            user.set_global_setting(cs.ATTENTION_KEY, before)
        banner = page[page.index("incident-note") :]
        form = re.search(rf'<form method="POST" action="/servers/restart/{sid}".*?</form>', banner, re.S)
        assert form and 'name="service" value="dhcp6"' in form.group(0), form and form.group(0)


class TestMY6TheSettlementsSecondRead:
    def test_my6_one_lost_read_does_not_leave_the_change_unfinished(self, second, helper, store):
        """Mutation: the `_get_again` that verifies a settlement -> `_get`. The set is answered and the read that verifies it is lost once."""
        server = api_server(second)
        cfg = {"Dhcp4": copy.deepcopy(second.running)}
        second.running["valid-lifetime"] = 7200
        cfg["Dhcp4"]["valid-lifetime"] = 7200
        store.record(1, "dhcp4", cfg, "0" * 64, "x", hash_kind="kea", source="pending")
        _old_enough(store)
        _lose(second, "config-get", 1)
        lines, settled = api.settle_pending(server, "dhcp4")
        assert settled and "finished now" in " ".join(lines), lines


class TestMY7TheFileProofsSecondRead:
    def test_my7_one_lost_read_of_the_file_is_asked_again(self, monkeypatch):
        """Mutation: the second `read_config_proof` removed. One lost SSH answer must not read as a file that cannot be read."""
        answers = [(None, None, None), ({"Dhcp4": {}}, "abc", None)]
        monkeypatch.setattr(kea_host, "read_config_proof", lambda *a, **k: answers.pop(0))
        proof = api.file_proof({"name": "kea-a", "ssh_host": "h"}, "dhcp4", planned_sha="abc", capture=False)
        assert proof["ok"] and not answers, proof

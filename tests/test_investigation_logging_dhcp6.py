"""
tests/test_investigation_logging_dhcp6.py
──────────────────────────────────────────
7.4.0-beta.4 (Q283) - investigation logging for kea-dhcp6, the service's side: a session is a DAEMON's. The record key, the one server at a time rule with both daemons
of that server allowed, the IPv6 switch, helper build 24, a Read-only server, and what a person reads. The world is tests/_investigation_world.py's (each server has a
kea-dhcp6 fake beside its kea-dhcp4 one); the sequences nobody named are tests/test_investigation_model.py's; the pages are tests/test_investigation_logging_routes.py's.

    py -m pytest --noconftest tests/test_investigation_logging_dhcp6.py -q
"""

import ast
import copy
import json
import pathlib
import re
from datetime import timedelta

import pytest

from jen.services import investigation_logging as inv
from jen.services import kea_config_edit as ed
from jen.services import kea_host
from tests._investigation_world import NOW, kea_takes

pytest_plugins = ("tests._investigation_world",)

ROOT = pathlib.Path(__file__).resolve().parent.parent
MODULE = ROOT / "jen" / "services" / "investigation_logging.py"


def _half(world, setting):
    raw = world.store.get(setting, "")
    return json.loads(raw)["servers"] if raw else {}


def _stored(world):
    """The sessions the two settings hold, under the handles the module gives them in memory (`1`, `1:dhcp6`). (Q284, M2) What is STORED carries no such handle and
    no entry of the second daemon: that is asserted here, on every read any test of this file makes."""
    four, six = _half(world, inv.RECORD_KEY), _half(world, inv.RECORD6_KEY)
    assert not any(":" in key or "service" in e for key, e in four.items()), four
    assert all(key.isdigit() and e.get("service") == "dhcp6" for key, e in six.items()), six
    assert ":dhcp6" not in world.store.get(inv.RECORD_KEY, "") + world.store.get(inv.RECORD6_KEY, "")
    return {**four, **{inv._key(key, "dhcp6"): e for key, e in six.items()}}


def _store(world, sessions):
    """Write `sessions` (handles as `_stored` gives them) the way the module stores them."""
    text = inv._split(sessions)
    world.store[inv.RECORD_KEY], world.store[inv.RECORD6_KEY] = text["dhcp4"], text["dhcp6"]


def _at_debug(kea):
    section = kea.loaded[kea.section]
    entry = next((x for x in section.get("loggers") or [] if x.get("name") == f"kea-{kea.service}"), None)
    return bool(
        entry
        and entry.get("severity") == "DEBUG"
        and entry.get("debuglevel") == 55
        and "jen-investigation" in (entry.get("user-context") or {})
    )


def _untouched(kea, was):
    return (kea.file, kea.loaded, kea.helper_state, kea.writes) == was


def _snap(kea):
    return (copy.deepcopy(kea.file), copy.deepcopy(kea.loaded), copy.deepcopy(kea.helper_state), kea.writes)


@pytest.fixture
def v6(world):
    """The world with Jen's IPv6 switch on."""
    world.store["ipv6_enabled"] = "true"
    return world


def _python_files():
    for top in ("jen", "plugins"):
        yield from sorted((ROOT / top).rglob("*.py"))


class TestTheRecordKeyIsOne:
    """D9: kea-dhcp4's key is the server id it always was (so a record written by 7.3.2 reads as it did, with no migration) and kea-dhcp6's is `<id>:dhcp6` IN MEMORY
    only (Q284, M2: stored, a kea-dhcp6 session is in a setting of its own under the server id). The shape is made by `_key` and read by `_parse_key`, and by nothing
    else in the tree."""

    def test_kea_dhcp4s_key_is_the_id_as_text_and_kea_dhcp6s_adds_the_daemon(self):
        assert inv._key(2) == "2" and inv._key("2") == "2" and inv._key(2, "dhcp4") == "2"
        assert inv._key(2, "dhcp6") == "2:dhcp6"

    @pytest.mark.parametrize("server_id", [1, 2, 17, "3"])
    @pytest.mark.parametrize("service", ["dhcp4", "dhcp6"])
    def test_reading_a_key_is_the_inverse_of_making_it(self, server_id, service):
        assert inv._parse_key(inv._key(server_id, service)) == (str(server_id), service)

    def test_a_record_written_before_this_release_reads_as_kea_dhcp4s(self, world):
        world.store[inv.RECORD_KEY] = json.dumps(
            {
                "servers": {
                    "1": {
                        "name": "kea-a",
                        "until": (NOW + timedelta(minutes=5)).isoformat(),
                        "ssh_host": "10.0.0.1",
                        "file": "debug",
                        "daemon": "debug",
                    }
                }
            }
        )
        (row,) = inv.active()
        assert (row["key"], row["server_id"], row["service"]) == ("1", "1", "dhcp4")
        assert inv.by_server() == {"1": {"dhcp4": row}}

    def test_an_entry_of_one_daemon_in_the_other_daemons_setting_is_a_damaged_record(self, world):
        entry = {"name": "kea-a", "until": NOW.isoformat(), "file": "debug", "daemon": "debug", "service": "dhcp6"}
        plain = {k: v for k, v in entry.items() if k != "service"}
        for setting, servers, why in (
            (inv.RECORD_KEY, {"1": entry}, "a kea-dhcp6 entry in kea-dhcp4's setting"),
            (inv.RECORD_KEY, {"1:dhcp6": {**entry, "service": "dhcp4"}}, "a daemon that is not one"),
            (inv.RECORD_KEY, {"1:dhcp6": plain}, "the in-memory handle, stored"),
            (
                inv.RECORD_KEY,
                {"1:dhcp6": entry},
                "the shape Q283 wrote for a day and no release carried: not converted",
            ),
            (inv.RECORD6_KEY, {"1": plain}, "a kea-dhcp4 entry in kea-dhcp6's setting"),
            (inv.RECORD6_KEY, {"1:dhcp6": entry}, "the in-memory handle, stored"),
            (inv.RECORD6_KEY, {"kea-a": entry}, "kea-dhcp6's setting is keyed by the server's integer id"),
        ):
            world.store.pop(inv.RECORD_KEY, None), world.store.pop(inv.RECORD6_KEY, None)
            world.store[setting] = json.dumps({"servers": servers})
            record = inv._record()
            assert record["damaged"] and record["servers"] == {}, why
            assert record["raw6" if setting == inv.RECORD6_KEY else "raw"] == world.store[setting], why
        world.store.pop(inv.RECORD_KEY, None)
        world.store[inv.RECORD6_KEY] = json.dumps({"servers": {"1": entry}})
        record = inv._record()
        assert not record["damaged"] and list(record["servers"]) == ["1:dhcp6"] and record["has6"]

    def test_nothing_in_the_tree_makes_or_reads_the_key_but_the_one_pair(self):
        """The whole tree, never a file list: (a) the text `:dhcp6` is one constant in one place; (b) only `_key`, `_parse_key` and `_read_store` (which refuses a
        STORED key that carries it: Q284) read that constant; (c) every index into the record's `servers` map is a key the pair made - a name bound to one, `_key(...)` or
        `_key_of(...)`, never an id; (d) nothing turns a key into a number; (e) no file but the module opens the record's `servers` map; (f) no file that uses the service, and no template, spells a key (`jen/services/alerts.py` keeps alert states of its own under a text of the same shape; it does not read this record)."""
        constants, readers, indexes, bad_index, numbers, outside = [], {}, 0, [], [], []
        key_names = {"key", "mine", "other"}

        def index_ok(node):
            if isinstance(node, ast.Name):
                return node.id in key_names
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id in ("_key", "_key_of"):
                    return True
                return node.func.id == "str" and len(node.args) == 1 and index_ok(node.args[0])
            return False

        def is_servers(node):
            return (
                isinstance(node, ast.Subscript)
                and isinstance(node.slice, ast.Constant)
                and node.slice.value == "servers"
            )

        for path in _python_files():
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source)
            mine = path == MODULE
            uses = mine or "investigation_logging" in source
            recorded = set()  # names bound to `<module>._record()` in a file that is not the module
            for node in ast.walk(tree):
                # (the text itself, alone or as the literal tail of an f-string; a settings key of another module that merely ends so is not this record's)
                if uses and isinstance(node, ast.Constant) and node.value == ":dhcp6":
                    constants.append((path.relative_to(ROOT).as_posix(), node.lineno, node.value))
                if (
                    isinstance(node, ast.Assign)
                    and isinstance(node.value, ast.Call)
                    and isinstance(node.value.func, ast.Attribute)
                    and node.value.func.attr == "_record"
                ):
                    recorded |= {t.id for t in node.targets if isinstance(t, ast.Name)}
            if not mine:
                for node in ast.walk(tree):
                    if is_servers(node) and (
                        (isinstance(node.value, ast.Name) and node.value.id in recorded)
                        or (
                            isinstance(node.value, ast.Call)
                            and isinstance(node.value.func, ast.Attribute)
                            and node.value.func.attr == "_record"
                        )
                    ):
                        outside.append((path.relative_to(ROOT).as_posix(), node.lineno))
                continue
            for function in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
                for node in ast.walk(function):
                    if isinstance(node, ast.Name) and node.id == "_KEY6":
                        readers.setdefault(function.name, 0)
                        readers[function.name] += 1
            for node in ast.walk(tree):
                # record["servers"][X]
                if isinstance(node, ast.Subscript) and is_servers(node.value):
                    indexes += 1
                    if not index_ok(node.slice):
                        bad_index.append((node.lineno, ast.unparse(node)))
                # record["servers"].get(X) / .pop(X) / .setdefault(X, ...)
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr in ("get", "pop", "setdefault")
                    and is_servers(node.func.value)
                ):
                    indexes += 1
                    if not node.args or not index_ok(node.args[0]):
                        bad_index.append((node.lineno, ast.unparse(node)))
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id == "int"
                    and node.args
                    and (
                        (isinstance(node.args[0], ast.Name) and node.args[0].id in key_names)
                        or (
                            isinstance(node.args[0], ast.Subscript)
                            and isinstance(node.args[0].slice, ast.Constant)
                            and node.args[0].slice.value == "key"
                        )
                    )
                ):
                    numbers.append((node.lineno, ast.unparse(node)))
        module_source = MODULE.read_text(encoding="utf-8")
        calls = {
            name: len(re.findall(rf"(?<![A-Za-z_]){name}\(", module_source)) - 1  # (less its own `def`)
            for name in ("_key", "_parse_key", "_key_of")
        }
        print(
            f"RECORD KEY: {indexes} indexes into the servers map, all by a made key; calls in the module: {calls}; `_KEY6` read in {sorted(readers)}"
        )
        assert constants == [("jen/services/investigation_logging.py", constants[0][1], ":dhcp6")], constants
        assert set(readers) == {"_key", "_parse_key", "_read_store"}, readers
        assert indexes >= 10 and not bad_index, bad_index
        assert not numbers, numbers
        assert not outside, outside
        spelled = [
            p.relative_to(ROOT).as_posix()
            for p in sorted((ROOT / "templates").rglob("*.html"))
            if ":dhcp6" in p.read_text(encoding="utf-8")
        ]
        assert not spelled, spelled

    def test_the_rule_is_not_vacuous(self):
        """The same reading finds an index by an id when one is written."""
        tree = ast.parse('def f(record, server):\n    return record["servers"].get(str(server["id"]))\n')
        call = next(n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "get")
        assert isinstance(call.args[0], ast.Call) and call.args[0].func.id == "str"
        assert not isinstance(call.args[0].args[0], ast.Name), "an id read from the server is not a made key"


class TestASessionIsOneDaemons:
    """D10: on one server both daemons may be on, each with its own entry, deadline, marker, host record and restore; turning one off never touches the other."""

    def test_turning_kea_dhcp6_on_writes_kea_dhcp6s_file_and_arms_kea_dhcp6s_record_and_nothing_of_kea_dhcp4(self, v6):
        four, six = v6.daemons[1], v6.daemons6[1]
        was = _snap(four)
        out = inv.turn_on(v6.servers[0], 15, actor="alice", service="dhcp6")
        assert out["ok"], out
        assert _at_debug(six) and six.helper_state is not None and not six.helper_state["restored_at"]
        marker = ed.investigation_marker(six.file, service="dhcp6")
        assert marker["until"] == out["until"] == six.helper_state["until"]
        assert _untouched(four, was) and "host:arm" not in four.calls
        stored = _stored(v6)
        assert list(stored) == ["1:dhcp6"]
        assert stored["1:dhcp6"]["service"] == "dhcp6" and stored["1:dhcp6"]["conf"].endswith("kea-dhcp6.conf")
        assert stored["1:dhcp6"]["name"] == "kea-a (kea-dhcp6)"

    def test_both_daemons_of_one_server_are_on_each_until_its_own_deadline(self, v6):
        assert inv.turn_on(v6.servers[0], 5, service="dhcp6")["ok"]
        assert inv.turn_on(v6.servers[0], 60)["ok"]
        stored = _stored(v6)
        assert sorted(stored) == ["1", "1:dhcp6"]
        assert stored["1"]["until"] != stored["1:dhcp6"]["until"]
        assert v6.daemons[1].helper_state["until"] == stored["1"]["until"]
        assert v6.daemons6[1].helper_state["until"] == stored["1:dhcp6"]["until"]
        assert inv.by_server()["1"].keys() == {"dhcp4", "dhcp6"}

    @pytest.mark.parametrize("off, kept", [("dhcp6", "dhcp4"), ("dhcp4", "dhcp6")])
    def test_turning_one_off_leaves_the_second_on_untouched(self, v6, off, kept):
        assert inv.turn_on(v6.servers[0], 15, service="dhcp6")["ok"]
        assert inv.turn_on(v6.servers[0], 15)["ok"]
        fakes = {"dhcp4": v6.daemons[1], "dhcp6": v6.daemons6[1]}
        was = _snap(fakes[kept])
        out = inv.turn_off(v6.servers[0], actor="alice", **({} if off == "dhcp4" else {"service": off}))
        assert out["ok"], out
        assert not _at_debug(fakes[off]) and fakes[off].helper_state["restored_at"]
        assert _untouched(fakes[kept], was) and _at_debug(fakes[kept])
        assert list(_stored(v6)) == [inv._key(1, kept)]

    def test_the_sweep_restores_each_at_its_own_deadline(self, v6, monkeypatch):
        assert inv.turn_on(v6.servers[0], 5, service="dhcp6")["ok"]
        assert inv.turn_on(v6.servers[0], 60)["ok"]
        later = NOW + timedelta(minutes=6)
        monkeypatch.setattr(inv, "_now", lambda: later)
        was = _snap(v6.daemons[1])
        summary = inv.sweep(now=later)
        assert summary["restored"] == ["kea-a (kea-dhcp6)"], summary
        assert not _at_debug(v6.daemons6[1]) and _at_debug(v6.daemons[1])
        assert _untouched(v6.daemons[1], was) and list(_stored(v6)) == ["1"]

    @pytest.mark.parametrize("first", ["dhcp4", "dhcp6"])
    @pytest.mark.parametrize("second", ["dhcp4", "dhcp6"])
    def test_one_server_at_a_time_whichever_daemon_is_on(self, v6, first, second):
        assert inv.turn_on(v6.servers[0], 15, service=first)["ok"]
        was = (_snap(v6.daemons[2]), _snap(v6.daemons6[2]))
        out = inv.turn_on(v6.servers[1], 15, service=second)
        assert not out["ok"] and "one server at a time" in out["lines"][0], out
        assert "kea-a" in out["lines"][0]
        assert (_snap(v6.daemons[2]), _snap(v6.daemons6[2])) == was

    @pytest.mark.parametrize("service", ["dhcp4", "dhcp6"])
    def test_a_server_is_not_removed_while_either_daemon_is_on(self, v6, service):
        assert inv.turn_on(v6.servers[0], 15, service=service)["ok"]
        (row,) = inv.blocking_removal([1])
        assert row["server_id"] == "1"
        assert inv.blocking_removal([2]) == []
        assert inv.removal_refusal([1], actor="alice")

    def test_forgetting_one_daemons_entry_keeps_the_second(self, v6):
        assert inv.turn_on(v6.servers[0], 15, service="dhcp6")["ok"]
        assert inv.turn_on(v6.servers[0], 15)["ok"]
        stored = _stored(v6)
        stored["1:dhcp6"]["removed"] = True  # (the server was taken out of Jen by hand: Forget is then a person's word)
        _store(v6, stored)
        assert not inv.forget(1, actor="alice"), "kea-dhcp4's live entry is never forgotten: it is turned off"
        assert inv.forget(1, actor="alice", service="dhcp6")
        assert list(_stored(v6)) == ["1"] and _at_debug(v6.daemons[1])

    def test_a_write_of_one_daemons_file_is_refused_only_for_that_daemons_session(self, v6):
        assert inv.turn_on(v6.servers[0], 15, service="dhcp6")["ok"]
        server = v6.servers[0]
        clean6, _ = ed.clear_investigation_logging(copy.deepcopy(v6.daemons6[1].file), service="dhcp6")
        assert "kea-dhcp6" in inv.file_write_refusal_for(server, clean6, "dhcp6")
        assert inv.file_write_refusal_for(server, copy.deepcopy(v6.daemons[1].file), "dhcp4") == ""
        assert inv.file_write_refusal(server, copy.deepcopy(v6.daemons[1].file)) == ""
        assert inv.file_write_refusal_for(server, copy.deepcopy(v6.daemons6[1].file), "dhcp6") == ""

    def test_the_restore_of_a_logger_jen_created_leaves_a_file_kea_takes(self, v6):
        """Part 0a through the whole service: server 2's files have no `loggers` key; on, then off, and each file is the file it was."""
        four, six = v6.daemons[2], v6.daemons6[2]
        before = (copy.deepcopy(four.file), copy.deepcopy(six.file))
        assert "loggers" not in four.file["Dhcp4"] and "loggers" not in six.file["Dhcp6"]
        for service in ("dhcp4", "dhcp6"):
            assert inv.turn_on(v6.servers[1], 15, service=service)["ok"]
        for service in ("dhcp4", "dhcp6"):
            assert inv.turn_off(v6.servers[1], service=service)["ok"]
        assert (four.file, six.file) == before
        assert kea_takes(four.file, "dhcp4") and kea_takes(six.file, "dhcp6")
        assert four.refused_by_kea == 0 and six.refused_by_kea == 0


class TestKeaDhcp6NeedsJensIpv6Switch:
    """D11: the one opt-in switch gates turning ON; kea-dhcp6 also needs Jen's IPv6 switch to be turned on. A kea-dhcp6 session that exists is restored and shown
    whatever the switch says afterward."""

    SENTENCE = (
        "Investigation logging for kea-dhcp6 needs IPv6 switched on in Jen (Settings → Kea → Kea6 Control Plane). Nothing was changed. "
        "A kea-dhcp6 session that is already on is still shown, and is still put back at its deadline."
    )

    def test_with_the_switch_off_it_is_refused_in_these_words_and_nothing_is_asked_of_any_host(self, world):
        six, four = world.daemons6[1], world.daemons[1]
        out = inv.turn_on(world.servers[0], 15, actor="alice", service="dhcp6")
        assert out == {"ok": False, "mode": "", "lines": [self.SENTENCE], "until": ""}
        assert inv.IPV6_OFF == self.SENTENCE
        assert six.calls == [] and four.calls == [] and six.writes == 0 and _stored(world) == {}

    def test_kea_dhcp4_is_turned_on_as_ever_with_the_switch_off(self, world):
        assert inv.turn_on(world.servers[0], 15)["ok"]
        assert world.daemons6[1].calls == [], "nothing of kea-dhcp6 is read while IPv6 is off and it has no session"

    def test_the_opt_in_switch_refuses_kea_dhcp6_as_it_refuses_kea_dhcp4(self, v6):
        v6.store[inv.ENABLED_KEY] = "false"
        four = inv.turn_on(v6.servers[0], 15)
        six = inv.turn_on(v6.servers[0], 15, service="dhcp6")
        assert not six["ok"] and six["lines"] == four["lines"]

    def test_a_session_that_is_on_is_still_shown_after_the_switch_goes_off(self, v6):
        from jen.services import health

        assert inv.turn_on(v6.servers[0], 15, service="dhcp6")["ok"]
        v6.store["ipv6_enabled"] = "false"
        (row,) = inv.active()
        assert row["key"] == "1:dhcp6" and row["name"] == "kea-a (kea-dhcp6)"
        assert inv.by_server()["1"]["dhcp6"]["service"] == "dhcp6"
        assert "kea-a (kea-dhcp6)" in health._debug_logging_left_on({}).detail

    def test_and_is_still_turned_off_by_a_person(self, v6):
        assert inv.turn_on(v6.servers[0], 15, service="dhcp6")["ok"]
        v6.store["ipv6_enabled"] = "false"
        assert inv.turn_off(v6.servers[0], service="dhcp6")["ok"]
        assert not _at_debug(v6.daemons6[1]) and _stored(v6) == {}

    def test_and_is_still_put_back_by_the_sweep_at_its_deadline(self, v6, monkeypatch):
        assert inv.turn_on(v6.servers[0], 5, service="dhcp6")["ok"]
        v6.store["ipv6_enabled"] = "false"
        later = NOW + timedelta(minutes=6)
        monkeypatch.setattr(inv, "_now", lambda: later)
        summary = inv.sweep(now=later)
        assert summary["restored"] == ["kea-a (kea-dhcp6)"] and not _at_debug(v6.daemons6[1])
        assert _stored(v6) == {}

    def test_and_cannot_be_extended_or_turned_on_again_while_the_switch_is_off(self, v6):
        assert inv.turn_on(v6.servers[0], 5, service="dhcp6")["ok"]
        v6.store["ipv6_enabled"] = "false"
        assert inv.turn_on(v6.servers[0], 60, service="dhcp6")["lines"] == [self.SENTENCE]

    def test_a_service_that_is_neither_daemon_is_refused(self, v6):
        out = inv.turn_on(v6.servers[0], 15, service="d2")
        assert not out["ok"] and out["lines"] == ["Choose kea-dhcp4 or kea-dhcp6."]
        assert v6.daemons[1].calls == [] and v6.daemons6[1].calls == []


class TestKeaDhcp6NeedsHelperBuild24:
    """D12: the investigation ops take `dhcp6` from helper build 24 (`kea_host.investigation_min_build`)."""

    def test_the_two_floors(self):
        assert kea_host.investigation_min_build("dhcp4") == kea_host.INVESTIGATION_MIN_HELPER_BUILD == 18
        assert kea_host.investigation_min_build("dhcp6") == kea_host.INVESTIGATION6_MIN_HELPER_BUILD == 24
        assert kea_host.JEN_HELPER_SHIPPED_BUILD >= 24

    def test_build_23_is_refused_for_kea_dhcp6_with_the_build_and_the_button_and_nothing_is_written(self, v6):
        v6.daemons[1].build = 23
        six = v6.daemons6[1]
        out = inv.turn_on(v6.servers[0], 15, service="dhcp6")
        assert out["lines"] == [
            "The Kea host helper on kea-a must be build 24 or later to turn investigation logging on for kea-dhcp6 (it is build 23): "
            "Settings → Kea → SSH → Update helper, then try again. Nothing was changed."
        ], out["lines"]
        assert not out["ok"] and six.writes == 0 and six.helper_state is None and _stored(v6) == {}

    def test_build_23_still_turns_kea_dhcp4_on(self, v6):
        v6.daemons[1].build = 23
        assert inv.turn_on(v6.servers[0], 15)["ok"]


class TestAReadOnlyServerIsNotTurnedOn:
    """D13: logging's writes stay on the FILE path for both daemons, so a server that is Read-only in Jen cannot have it turned on for either."""

    @pytest.mark.parametrize("service", ["dhcp4", "dhcp6"])
    def test_it_is_refused_in_these_words_and_nothing_is_written(self, v6, service):
        v6.servers[0]["config_transport"] = "off"
        out = inv.turn_on(v6.servers[0], 15, service=service)
        assert out["lines"] == [
            "kea-a is Read-only in Jen (Settings → Kea → Write mode), and turning investigation logging on writes the daemon's configuration file. Nothing was changed."
        ], out["lines"]
        assert not out["ok"] and v6.daemons[1].writes == 0 and v6.daemons6[1].writes == 0 and _stored(v6) == {}

    def test_a_session_that_is_on_is_still_turned_off_after_the_server_became_read_only(self, v6):
        assert inv.turn_on(v6.servers[0], 15, service="dhcp6")["ok"]
        v6.servers[0]["config_transport"] = "off"
        out = inv.turn_off(v6.servers[0], service="dhcp6")
        assert not _at_debug(v6.daemons6[1]), out


class TestWhatAPersonReadsNamesTheDaemon:
    """Every sentence about a kea-dhcp6 session names kea-dhcp6: its logger, its section, its file and its unit - and kea-dhcp4's sentences are the ones they were."""

    def _row(self, v6, service, armed):
        assert inv.turn_on(v6.servers[0], 15, service=service)["ok"]
        (row,) = [r for r in inv.active() if r["service"] == service]
        return {**row, "armed": armed}

    def test_the_by_hand_edit_of_kea_dhcp6_names_its_logger_its_section_and_its_file(self, v6):
        row = self._row(v6, "dhcp6", armed=False)
        text = inv.by_hand(row)
        assert "`kea-dhcp6` entry of Dhcp6 → loggers" in text and "kea-dhcp6.conf" in text and "kea-dhcp4" not in text
        assert "restart kea-dhcp6" in inv.by_hand_daemon(row) and "kea-dhcp6.conf" in inv.by_hand_daemon(row)
        assert "`kea-dhcp6` logger" in inv.by_hand_running(row)
        assert "`kea-dhcp6` entry of Dhcp6 → loggers" in inv.by_hand_damaged(row)

    def test_the_by_hand_edit_of_kea_dhcp4_is_the_sentence_it_was(self, v6):
        row = self._row(v6, "dhcp4", armed=False)
        text = inv.by_hand(row)
        assert "`kea-dhcp4` entry of Dhcp4 → loggers" in text and "kea-dhcp6" not in text and "Dhcp6" not in text
        assert "restart kea-dhcp4" in inv.by_hand_daemon(row)

    def test_the_host_command_for_kea_dhcp6_says_it_puts_back_every_session_of_that_host(self, v6):
        row = self._row(v6, "dhcp6", armed=True)
        text = inv.by_hand(row)
        assert inv.HOST_COMMAND in text and "every session that host holds, kea-dhcp4's too if one is on" in text
        four = self._row(v6, "dhcp4", armed=True)
        assert inv.HOST_COMMAND in inv.by_hand(four) and "every session" not in inv.by_hand(four)

    def test_the_docs_give_the_same_command_and_name_both_daemons_files(self):
        """The by-hand lines of the two guides and the service's own: one command, and each daemon's logger and record by the name the service uses."""
        for name in ("admin-guide.md", "troubleshooting.md"):
            text = (ROOT / "docs" / name).read_text(encoding="utf-8")
            assert inv.HOST_COMMAND in text, name
            for word in ("kea-dhcp6", "investigation-dhcp6.json", "investigation-dhcp4.json", "Dhcp6"):
                assert word in text, (name, word)
            assert "every session" in text and "kea-dhcp6.conf" in text, name

    def test_the_helper_gate_of_kea_dhcp4_is_the_sentence_it_was(self, world):
        world.daemons[1].build = 17
        out = inv.turn_on(world.servers[0], 15)
        assert "must be build 18 or later" in out["lines"][0] and "kea-dhcp6" not in out["lines"][0]

    def test_health_names_the_logger_of_each_daemon_that_is_stuck(self, v6, monkeypatch):
        from jen.services import health

        assert inv.turn_on(v6.servers[0], 5, service="dhcp6")["ok"]
        later = NOW + timedelta(minutes=30)
        monkeypatch.setattr(inv, "_now", lambda: later)
        check = health._debug_logging_left_on({})
        assert check.status != "ok" and "kea-a (kea-dhcp6)" in check.detail
        assert "kea-dhcp6" in (check.fix_hint or "") and "kea-dhcp4" not in (check.fix_hint or "")


class TestTheRecoveryLooksAtKeaDhcp6:
    """A record that cannot be read is rebuilt from every daemon the sweep may act on: kea-dhcp6 too, when Jen's IPv6 switch is on or kea-dhcp6's own setting holds
    anything at all (Q284, M2), readable or not."""

    def _lose_the_record(self, v6):
        """Every half of the record that holds something becomes unreadable."""
        for setting in (inv.RECORD_KEY, inv.RECORD6_KEY):
            if v6.store.get(setting):
                v6.store[setting] = "{broken " + v6.store[setting]

    def test_a_kea_dhcp6_session_is_found_again_under_its_own_key(self, v6):
        assert inv.turn_on(v6.servers[0], 15, service="dhcp6")["ok"]
        self._lose_the_record(v6)
        assert inv._record()["damaged"]
        inv.sweep(now=NOW, full=True)
        stored = _stored(v6)
        assert list(stored) == ["1:dhcp6"] and stored["1:dhcp6"]["service"] == "dhcp6", stored

    def test_with_the_switch_off_an_unreadable_setting_of_kea_dhcp6_is_enough_to_look(self, v6):
        assert inv.turn_on(v6.servers[0], 15, service="dhcp6")["ok"]
        self._lose_the_record(v6)
        v6.store["ipv6_enabled"] = "false"
        inv.sweep(now=NOW, full=True)
        assert list(_stored(v6)) == ["1:dhcp6"]
        assert v6.store[inv.DAMAGED6_KEY].startswith("{broken ") and inv.DAMAGED_KEY not in v6.store, (
            "the unreadable half is kept where its own setting says"
        )

    def test_with_the_switch_off_kea_dhcp4s_half_unreadable_and_a_kea_dhcp6_session_stored_kea_dhcp6_is_looked_at(
        self, v6
    ):
        """(Q284) One half unreadable is the WHOLE record unreadable, and the rebuild must not lose the kea-dhcp6 session the readable half names."""
        assert inv.turn_on(v6.servers[0], 15, service="dhcp6")["ok"]
        v6.store[inv.RECORD_KEY] = "{broken"
        v6.store["ipv6_enabled"] = "false"
        assert inv._record()["damaged"] and inv._record()["servers"] == {}
        inv.sweep(now=NOW, full=True)
        assert list(_stored(v6)) == ["1:dhcp6"] and not inv._record()["damaged"]
        assert v6.store[inv.DAMAGED_KEY] == "{broken" and inv.DAMAGED6_KEY not in v6.store

    def test_a_kea_dhcp6_that_does_not_answer_keeps_the_record_damaged(self, v6):
        assert inv.turn_on(v6.servers[0], 15)["ok"]
        self._lose_the_record(v6)
        v6.daemons6[2].api_silent = True
        v6.servers[1]["api6_url"] = "http://10.0.0.2:8000"
        inv.sweep(now=NOW, full=True)
        assert inv._record()["damaged"], "a kea-dhcp6 Jen has an address for and could not ask may be the one at DEBUG"

    def test_with_the_switch_off_and_no_kea_dhcp6_named_no_kea_dhcp6_is_read(self, world):
        assert inv.turn_on(world.servers[0], 15)["ok"]
        world.store[inv.RECORD_KEY] = "{broken"
        inv.sweep(now=NOW, full=True)
        assert world.daemons6[1].calls == [] and world.daemons6[2].calls == []
        assert list(_stored(world)) == ["1"]

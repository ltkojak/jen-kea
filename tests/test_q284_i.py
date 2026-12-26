"""
tests/test_q284_i.py
─────────────────────
Q284, the investigation lane: what the pass on Q283 (commit 9909a599, never tagged) found in investigation logging for two daemons.

  I1 (FB)  kea-dhcp6's sessions are stored in a setting of their own (`investigation_logging6`), so the release before this one, and the stable one, read
           `investigation_logging` as their own record: no kea-dhcp6 entry, nothing refused. The two older readers are run here, from the text `git show` gave.
  I2 (FN)  a logger entry Jen creates carries an output (the forms and what the three Kea versions were measured to do: tests/vectors/investigation_output.json).
  I4 (GE)  kea-dhcp6's restore window at each of its four call sites; a session's fallback restart, Forget and the write mode are its own daemon's.

    py -m pytest --noconftest tests/test_q284_i.py -q
"""

import ast
import copy
import json
import logging
import pathlib
from datetime import datetime, timedelta

import pytest

from jen.services import investigation_logging as inv
from jen.services import kea_api_config as api
from jen.services import kea_changeset as cs
from jen.services import kea_config_edit as ed
from jen.services import kea_host
from jen.services import kea_transport_switch as switch
from tests import _kea_api_world as api_world
from tests._investigation_world import NOW, kea_takes
from tests.e2e._fake_kea_server import StatefulKeaServer

pytest_plugins = ("tests._investigation_world",)

ROOT = pathlib.Path(__file__).resolve().parent.parent
READERS = ROOT / "tests" / "vectors" / "investigation_record_readers"
OUTPUTS = json.loads((ROOT / "tests" / "vectors" / "investigation_output.json").read_text(encoding="utf-8"))


@pytest.fixture
def v6(world):
    world.store["ipv6_enabled"] = "true"
    return world


def _older_reader(release, world):
    """`_record` of an older release, run on this world's settings. The text is that release's own (`git show <release>:jen/services/investigation_logging.py`, the
    reader and the names it needs, never edited); what it calls and does not define is given here: the settings (this world's), `json`, a logger, and
    `kea_config_edit` for the two pure checks of an entry (`_parse_until`, `restore_problem`), which are today's."""
    user = type(
        "User",
        (),
        {
            "get_global_setting": staticmethod(lambda key, default="": world.store.get(key, default)),
            "settings_ever_loaded": staticmethod(lambda: True),
        },
    )
    space = {"json": json, "logger": logging.getLogger("older-reader"), "_edit": ed, "_user": user}
    text = (READERS / f"{release}.txt").read_text(encoding="utf-8")
    exec(compile(text, f"{release}.txt", "exec"), space)
    return space["_record"]


RELEASES = ("v7.3.2", "348a3dfd")  # the stable release, and 7.4.0-beta.3 (the beta before kea-dhcp6 had sessions)


class TestTheOlderReleasesReadTheRecordAsTheirOwn:
    """FB (M2): a box that goes back to the release it came from - an update that failed and was rolled back, a restored backup read by the older code - must find a
    record it can read. Until Q284 a kea-dhcp6 session was an entry `"<id>:dhcp6"` inside `investigation_logging`, which both older readers take for a kea-dhcp4
    session of a server that does not exist: every identity save and every Kea file write was then judged against it."""

    @pytest.mark.parametrize("release", RELEASES)
    def test_the_fixture_is_that_releases_reader(self, release):
        text = (READERS / f"{release}.txt").read_text(encoding="utf-8")
        names = {n.name for n in ast.parse(text).body if isinstance(n, ast.FunctionDef)}
        assert names == {"_record", "_valid_entry", "_is_legacy_entry"}
        assert "dhcp6" not in text and "investigation_logging6" not in text

    @pytest.mark.parametrize("release", RELEASES)
    @pytest.mark.parametrize("sessions", [("dhcp6",), ("dhcp6", "dhcp4"), ("dhcp4",)])
    def test_it_sees_no_kea_dhcp6_entry_and_nothing_it_cannot_read(self, v6, release, sessions):
        for service in sessions:
            assert inv.turn_on(v6.servers[0], 15, actor="alice", service=service)["ok"]
        record = _older_reader(release, v6)()
        assert not record.get("damaged") and not record.get("bad") and not record.get("unavailable"), record
        assert sorted(record["servers"]) == (["1"] if "dhcp4" in sessions else [])
        assert not any("service" in e or "kea-dhcp6" in json.dumps(e) for e in record["servers"].values())
        if "dhcp4" in sessions:
            assert (
                record["servers"]["1"] == inv._record()["servers"]["1"]
            )  # and kea-dhcp4's entry is, key for key, the one this release reads

    @pytest.mark.parametrize("release", RELEASES)
    def test_after_the_session_is_over_too(self, v6, release):
        assert inv.turn_on(v6.servers[0], 15, service="dhcp6")["ok"]
        assert inv.turn_off(v6.servers[0], service="dhcp6")["ok"]
        record = _older_reader(release, v6)()
        assert record["servers"] == {} and not record.get("damaged")

    @pytest.mark.parametrize("release", RELEASES)
    def test_control_the_shape_this_release_replaced_is_what_the_older_reader_trips_on(self, v6, release):
        """The measurement measures: the record as Q283 (commit 9909a599, never released) stored it (one setting, the daemon in the key) is read by the older code as a session of a server
        `1:dhcp6` - an entry it holds every later write against."""
        assert inv.turn_on(v6.servers[0], 15, service="dhcp6")["ok"]
        entry = json.loads(v6.store[inv.RECORD6_KEY])["servers"]["1"]
        v6.store[inv.RECORD_KEY] = json.dumps({"servers": {"1:dhcp6": entry}})
        record = _older_reader(release, v6)()
        assert "1:dhcp6" in record["servers"] or record.get("damaged")

    def test_kea_dhcp4s_setting_is_byte_for_byte_what_the_release_before_wrote(self, v6):
        """`investigation_logging` holds kea-dhcp4 only, exactly as before: the text with a kea-dhcp6 session beside it is the text without one."""
        assert inv.turn_on(v6.servers[0], 15, service="dhcp4")["ok"]
        alone = v6.store[inv.RECORD_KEY]
        assert inv.turn_on(v6.servers[0], 15, service="dhcp6")["ok"]
        assert v6.store[inv.RECORD_KEY] == alone and "dhcp6" not in alone
        assert json.loads(alone)["servers"]["1"].keys() == inv._record()["servers"]["1"].keys()

    def test_a_kea_dhcp4_change_does_not_write_kea_dhcp6s_setting_and_an_install_without_ipv6_never_has_it(self, world):
        assert inv.turn_on(world.servers[0], 15)["ok"] and inv.turn_off(world.servers[0])["ok"]
        assert inv.RECORD6_KEY not in world.store and inv.DAMAGED6_KEY not in world.store

    def test_the_export_carries_the_whole_settings_table_and_names_no_key(self):
        """Exported, backed up, restored: both settings are rows of `settings`, a table the export takes whole (no predicate, no key list), so the layer that
        carries the one carries the other. `tests/test_dbexport*.py` hold the table's own round trip."""
        from jen.services import dbexport

        assert "settings" in dbexport.JEN_TABLES and "settings" not in dbexport.KEA_TABLE_WHERE
        source = (ROOT / "jen" / "services" / "dbexport.py").read_text(encoding="utf-8")
        assert "investigation_logging" not in source

    def test_the_two_settings_are_named_in_one_module_of_the_whole_tree(self):
        """Persisted: the record's two settings are written by `investigation_logging` alone. Every .py file under jen/ and plugins/ is read; a string constant
        that is one of the four setting names anywhere else is a second reader or writer of the record."""
        names = {inv.RECORD_KEY, inv.RECORD6_KEY, inv.DAMAGED_KEY, inv.DAMAGED6_KEY}
        found, files = [], 0
        for top in ("jen", "plugins"):
            for path in sorted((ROOT / top).rglob("*.py")):
                files += 1
                for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                    if isinstance(node, ast.Constant) and node.value in names:
                        found.append((path.relative_to(ROOT).as_posix(), node.value))
        assert files > 150
        assert {f for f, _n in found} == {"jen/services/investigation_logging.py"}
        assert {inv.RECORD_KEY, inv.RECORD6_KEY} <= {n for _f, n in found}


class TestALoggerJenCreatesHasAnOutput:
    """FN: a daemon with no `kea-dhcp4` (`kea-dhcp6`) logger entry got one from Jen with no `output-options`, and Kea gives a named logger with no output NO
    destination: the session logged nothing at all, the INFO lines the daemon wrote before it included (measured on kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4,
    `pass/q284/i/out/`; the vector file carries the counts). The entry now carries one: the output of the daemon's own logger of another name when the file has
    one, in the spelling the file uses, else stderr - where each of the six daemons was measured to write with no logger entry at all."""

    CASES = OUTPUTS["cases"]

    def test_the_default_is_where_kea_writes_with_no_logger_entry(self):
        assert OUTPUTS["default"] == ed.INVESTIGATION_DEFAULT_OUTPUT == {"output": "stderr"}
        assert set(OUTPUTS["measured_on"]) == {"3.0.5", "3.2.1", "3.3.4"}

    @pytest.mark.parametrize("service", ["dhcp4", "dhcp6"])
    @pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
    def test_the_entry_and_the_restore(self, case, service):
        section, name = ed._SERVICE_SECTION[service], "kea-" + service
        text = json.dumps(case["section"]).replace("<daemon>", name)
        before = {section: json.loads(text)}
        was = copy.deepcopy(before)
        until = (NOW + timedelta(minutes=15)).isoformat(timespec="seconds")
        on, code = ed.set_investigation_logging(before, until, service)
        assert code == "ok" and before == was
        entry = next(x for x in on[section]["loggers"] if x.get("name") == name)
        expect = json.loads(json.dumps(case["entry_outputs"]).replace("<daemon>", name))
        assert {k: entry[k] for k in ("output-options", "output_options") if k in entry} == expect
        assert entry["severity"] == "DEBUG" and entry["debuglevel"] == 55
        assert kea_takes(on, service)
        others = [x for x in on[section]["loggers"] if x.get("name") != name]
        assert others == [x for x in was[section].get("loggers") or [] if x.get("name") != name]
        off, code = ed.clear_investigation_logging(on, service=service)
        assert code == "ok" and off == was
        assert json.dumps(off) == json.dumps(was)  # the same keys in the same order: the file is the file it was

    def test_a_logger_the_daemon_already_has_keeps_what_it_has(self):
        """Only an entry Jen CREATES is given an output; an existing one is the operator's, output or none."""
        for own in (
            {"name": "kea-dhcp4", "severity": "INFO"},
            {"name": "kea-dhcp4", "output-options": [{"output": "stdout"}]},
        ):
            on, _ = ed.set_investigation_logging(
                {"Dhcp4": {"loggers": [copy.deepcopy(own)]}}, "2026-12-01T00:00:00+00:00"
            )
            entry = on["Dhcp4"]["loggers"][0]
            assert entry.get("output-options") == own.get("output-options")

    def test_kea_dhcp4s_path_needs_nothing_of_ipv6(self):
        """M4: the fix stands in a tree with no kea-dhcp6 at all - `_created_output` reads the daemon's name from the table both daemons are in and nothing else."""
        tree = ast.parse((ROOT / "jen" / "services" / "kea_config_edit.py").read_text(encoding="utf-8"))
        fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_created_output")
        assert "dhcp6" not in ast.unparse(fn).replace('"""', "").split("prefix = ")[1]


def _near(world, service):
    """Server 1 with a session of `service` whose deadline is now."""
    assert inv.turn_on(world.servers[0], 15, service=service)["ok"]
    return NOW + timedelta(minutes=15)


class TestKeaDhcp6sRestoreWindow:
    """GE 1 (B9): `restore_window_for` answering "" always, and each of its four callers asking kea-dhcp4's question for kea-dhcp6, stayed green in every file and
    in the walk. Broken, a change over kea-dhcp6's own API at the deadline is sent on a configuration read before the host's restore and puts DEBUG 55 back over a
    session that has ended."""

    WINDOW = "the host is restoring logging at 2026-11-04T12:00:30+00:00; try again after it"

    @pytest.mark.parametrize("service, twin", [("dhcp6", "dhcp4"), ("dhcp4", "dhcp6")])
    def test_the_window_is_the_sessions_own_daemons(self, v6, service, twin):
        due = _near(v6, service)
        server = v6.servers[0]
        assert due.isoformat(timespec="seconds") in inv.restore_window_for(server, service, due)
        assert inv.restore_window_for(server, twin, due) == ""
        assert inv.restore_window_for(server, service, NOW) == ""  # fifteen minutes before the deadline is outside it
        assert "has not finished" in inv.restore_window_for(server, service, due + timedelta(hours=1))
        assert (inv.restore_window(server, due) != "") is (service == "dhcp4")

    @pytest.fixture
    def asked(self, monkeypatch):
        """kea-dhcp4's question answers "" and kea-dhcp6's the sentence: a caller that asks the wrong one for kea-dhcp6 writes."""
        calls = []
        monkeypatch.setattr(inv, "restore_window", lambda server, now=None: calls.append("dhcp4") or "")
        monkeypatch.setattr(
            inv, "restore_window_for", lambda server, service="dhcp4", now=None: calls.append(service) or self.WINDOW
        )
        monkeypatch.setattr(kea_host, "guard_kea_write", lambda server, cfg, service="dhcp4": "")
        return calls

    SERVER = {
        "id": 1,
        "name": "kea-a",
        "ssh_host": "10.0.0.1",
        "config_transport6": "api",
        "api6_url": "http://127.0.0.1:9",
    }

    def test_site_1_a_settlement_waits(self, asked):
        assert api._settlement_waits(self.SERVER, "dhcp6", {"Dhcp6": {}}, {"Dhcp6": {}}) == self.WINDOW
        assert asked == ["dhcp6"]

    def test_site_2_apply_sends_nothing(self, asked, monkeypatch):
        monkeypatch.setattr(
            api, "refresh_if_stale", lambda *a, **k: pytest.fail("the window is asked before the probe's facts")
        )
        monkeypatch.setattr(
            "jen.services.kea.kea_command", lambda *a, **k: pytest.fail("nothing is sent inside the window")
        )
        out = api.apply(self.SERVER, "dhcp6", {"Dhcp6": {}}, "h", "x")
        assert (out["ok"], out["code"], out["detail"]) == (False, "investigation-on", self.WINDOW)
        assert asked == ["dhcp6"]

    def test_site_3_the_change_set_asks_at_plan_and_writes_nothing(self, asked, monkeypatch):
        api_world.install_store(monkeypatch)
        api_world.install_probes(monkeypatch)
        api_world.install_wait(monkeypatch)
        monkeypatch.setattr(cs, "record_outcome", lambda *a, **k: None)
        daemon = StatefulKeaServer({"valid-lifetime": 3600, "subnet6": []}, key="Dhcp6")
        daemon.start()
        try:
            server = {
                "id": 1,
                "name": "kea-a",
                "api_url": daemon.url,
                "api6_url": daemon.url,
                "config_transport": "api",
                "config_transport6": "api",
            }

            def mutate(cfg):
                out = copy.deepcopy(cfg)
                out["Dhcp6"]["valid-lifetime"] = 7200
                return out, "ok"

            result = cs.apply_change("dhcp6", mutate, "x", servers=[server])
            assert (result.status, result.last_code) == ("aborted", "investigation-on"), result.lines
            assert self.WINDOW in " ".join(t for _k, t in result.lines)
            assert not any(c in daemon.commands for c in ("config-set", "config-write", "config-hash-get"))
            assert asked == ["dhcp6"]
        finally:
            daemon.stop()

    def test_site_4_the_switchs_config_write_waits(self, asked):
        assert (
            switch._write_guard(self.SERVER, "kea-a", {"Dhcp6": {}}, "dhcp6")
            == f"kea-a: {self.WINDOW}; nothing was changed"
        )
        assert switch._write_guard(self.SERVER, "kea-a", {"Dhcp4": {}}) == ""
        assert asked == ["dhcp6", "dhcp4"]

    def test_the_four_sites_are_all_there_are(self):
        """The whole tree: every call of either window function outside the module that defines them is one of the four, and each asks by the daemon."""
        sites = []
        for top in ("jen", "plugins"):
            for path in sorted((ROOT / top).rglob("*.py")):
                if path.name == "investigation_logging.py":
                    continue
                for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                    if isinstance(node, ast.IfExp) and "restore_window" in ast.unparse(node):
                        sites.append((path.name, ast.unparse(node)))
                    elif isinstance(node, ast.Attribute) and node.attr.startswith("restore_window"):
                        sites.append((path.name, node.attr))
        expression = "_inv.restore_window(server) if service == 'dhcp4' else _inv.restore_window_for(server, service)"
        assert sorted(s for s in sites if s[1] == expression) == [
            ("kea_api_config.py", expression),
            ("kea_api_config.py", expression),
            ("kea_changeset.py", expression),
            ("kea_transport_switch.py", expression),
        ]
        assert sorted(s[1] for s in sites if s[1] != expression) == ["restore_window"] * 4 + ["restore_window_for"] * 4


class TestWhatASessionDoesIsDoneToItsOwnDaemon:
    """GE 2 and 4 (B4, B5): which daemon a session's fallback restart reaches, whose file Forget reads and whose write mode the toggle reads were held by no test
    (`"dhcp4"` in place of the session's daemon at each of the four places stayed green in every file and in the walk)."""

    @staticmethod
    def _restarts(kea):
        return [c for c in kea.calls if c.startswith("restart:")]

    @pytest.mark.parametrize("service", ["dhcp6", "dhcp4"])
    def test_a_daemon_without_config_reload_is_the_one_restarted_at_turn_off(self, v6, legacy_entries, service):
        own = (v6.daemons6 if service == "dhcp6" else v6.daemons)[1]
        twin = (v6.daemons if service == "dhcp6" else v6.daemons6)[1]
        assert inv.turn_on(v6.servers[0], 15, service=service)["ok"]
        own.reload_ignored = True  # the file is put back and the daemon does not move ...
        assert not inv.turn_off(v6.servers[0], service=service)["ok"]
        assert self._restarts(own) == []
        own.commands = ["version-get"]  # ... and then no longer lists config-reload: the one restart of the entry
        inv.sweep(now=NOW + timedelta(minutes=1))
        assert self._restarts(own) == [f"restart:{service}"] and self._restarts(twin) == []

    @pytest.mark.parametrize("service", ["dhcp6", "dhcp4"])
    def test_a_refused_reload_at_turn_off_restarts_the_sessions_own_daemon(self, v6, legacy_entries, service):
        own = (v6.daemons6 if service == "dhcp6" else v6.daemons)[1]
        twin = (v6.daemons if service == "dhcp6" else v6.daemons6)[1]
        assert inv.turn_on(v6.servers[0], 15, service=service)["ok"]
        own.reload_result = 1
        out = inv.turn_off(v6.servers[0], service=service)
        assert out["ok"], out
        assert self._restarts(own) == [f"restart:{service}"] and self._restarts(twin) == []
        assert "restarted instead" in " ".join(str(line) for line in out.get("lines") or [out.get("message", "")])

    def test_forget_reads_the_file_of_the_entrys_own_daemon(self, v6):
        """An entry Jen has not been able to see for over an hour is forgotten only when ITS file no longer carries the marker: kea-dhcp4's file never did."""
        assert inv.turn_on(v6.servers[0], 15, service="dhcp6")["ok"]
        six, four = v6.daemons6[1], v6.daemons[1]
        handle = inv._key(1, "dhcp6")
        record = inv._record()
        record["servers"][handle].update(daemon="other", file="restored")
        assert inv._save(record)
        six.loaded = {
            "Dhcp6": {"loggers": [{"name": "kea-dhcp6", "severity": "WARN"}]}
        }  # the running daemon is at neither level
        assert (
            ed.investigation_marker(six.file, service="dhcp6") is not None
            and ed.investigation_marker(four.file) is None
        )
        assert not inv.forget(1, actor="alice", service="dhcp6"), "the marker is still in kea-dhcp6's file"
        assert handle in inv._record()["servers"]
        six.file, _ = ed.clear_investigation_logging(six.file, service="dhcp6")
        assert inv.forget(1, actor="alice", service="dhcp6")
        assert inv._record()["servers"] == {}

    @pytest.mark.parametrize(
        "modes, service, recorded",
        [
            ({"config_transport": "api"}, "dhcp6", False),  # kea-dhcp4 on Live API, kea-dhcp6 on the file path
            ({"config_transport": "api"}, "dhcp4", True),
            ({"config_transport6": "api"}, "dhcp6", True),
            ({"config_transport6": "api"}, "dhcp4", False),
        ],
    )
    def test_the_write_mode_read_is_the_sessions_own_daemons(self, v6, monkeypatch, modes, service, recorded):
        v6.servers[0].update(modes)
        seen = []
        monkeypatch.setattr(
            api,
            "record_daemon_after_file_change",
            lambda server, svc, what, source="jen": seen.append((server["id"], svc)),
        )
        monkeypatch.setattr(kea_host, "investigation_writer", inv._host.investigation_writer)
        assert inv._declared_api(inv._for_daemon(v6.servers[0], service)) is recorded
        inv._record_daemon_after_reload(inv._for_daemon(v6.servers[0], service))
        assert seen == ([(1, service)] if recorded else [])


class TestASentenceNamesThePlaceThatExists:
    """Lane X's rows: the contradiction sentence said "the kea-dhcp6 address, api6_url" for every server; the first server's is `[kea6] api_url`."""

    @pytest.mark.parametrize(
        "server_id, where", [("1", "Settings → Kea → Kea6 Control Plane"), ("2", "the server's IPv6 API URL")]
    )
    def test_the_contradiction_names_where_that_servers_kea_dhcp6_address_is_set(self, v6, server_id, where):
        row = {
            "name": "kea (kea-dhcp6)",
            "service": "dhcp6",
            "server_id": server_id,
            "contradiction": True,
            "ssh_host": "10.0.0.1",
        }
        text = inv.hand_text(row)
        assert "the kea-dhcp6 address, " in text and where in text and "api6_url" not in text
        assert "[kea] api_url" in inv.hand_text({**row, "service": "dhcp4", "name": "kea"})

    def test_the_ipv6_switch_is_named_by_its_section(self):
        assert "(Settings → Kea → Kea6 Control Plane)" in inv.IPV6_OFF and "Settings → Kea → IPv6" not in inv.IPV6_OFF


class TestTheRegistryNamesTestsThatFail:
    """GE 5 (B11): INV-022 named two tests that both pass with its rule broken (one restores through the host's stand-in, one puts its own broken function in the
    product's place). It names the two that judge `clear_investigation_logging` itself; this is the mutation that says so."""

    def test_inv_022_names_the_tests_that_judge_the_products_own_function(self):
        text = (ROOT / "docs" / "SAFETY_INVARIANTS.md").read_text(encoding="utf-8")
        entry = text.split("### INV-022 ")[1].split("\n### ")[0]
        assert (
            "tests/test_investigation_logging.py::TestSetAndClear::test_a_config_with_no_loggers_gets_an_entry_and_loses_it_again"
            in entry
        )
        assert (
            "tests/test_q284_i.py::TestTheRegistryNamesTestsThatFail::test_a_restore_that_leaves_an_empty_list_is_seen"
            in entry
        )
        assert "test_i18_is_red_when_a_restore_leaves_an_empty_loggers_list" not in entry

    @pytest.mark.parametrize("service", ["dhcp4", "dhcp6"])
    def test_a_restore_that_leaves_an_empty_list_is_seen(self, service):
        """The product's function on a file with no `loggers` key: the key is gone again and Kea takes the file. Then the rule broken in a COPY of the product's
        own source (the one condition made false) leaves `"loggers": []`, which this same check refuses: it is the product's line that is judged."""
        section = ed._SERVICE_SECTION[service]
        cfg = {section: {"valid-lifetime": 3600}}
        on, _ = ed.set_investigation_logging(cfg, "2026-12-01T00:00:00+00:00", service)
        off, code = ed.clear_investigation_logging(on, service=service)
        assert code == "ok" and off == cfg and kea_takes(off, service)
        source = (ROOT / "jen" / "services" / "kea_config_edit.py").read_text(encoding="utf-8")
        rule = "if not loggers and _section is not None:"
        assert source.count(rule) == 1
        broken = type(ed)("kea_config_edit_broken")
        broken.__dict__["__name__"] = "jen.services.kea_config_edit_broken"
        broken.__package__ = "jen.services"
        exec(compile(source.replace(rule, "if False:"), "kea_config_edit_broken.py", "exec"), broken.__dict__)
        left, _ = broken.clear_investigation_logging(on, service=service)
        assert left[section].get("loggers") == [] and not kea_takes(left, service)


def test_now_is_the_worlds_clock():
    assert isinstance(NOW, datetime) and NOW.tzinfo is not None

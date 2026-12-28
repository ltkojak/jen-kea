"""Q288 lane R, row MM items 1, 4 and 5: the plugin start order on an empty database, a copy this Jen cannot run, and a manifest that is no object.

The control of each is this file on 72b2d98f."""

import pytest

from jen.services import plugins as plugins_svc
from tests import test_q286_loader as loader
from tests.test_q286_loader import PID, _copy, _found

trees = loader.trees  # the three plugin trees of Q286's JX


class _Stop(Exception):
    pass


class TestJensMigrationsRunBeforeThePlugins:
    """MM 1. On an empty Jen database with plugins already enabled, their migrations recorded what they did into tables that did not exist yet."""

    def test_the_database_is_initialized_before_a_plugin_is_loaded(self, app, monkeypatch):
        import jen

        calls = []
        monkeypatch.setattr("jen.models.db.init_jen_db", lambda: calls.append("init_jen_db"))

        def load(_app):
            calls.append("load_plugins")
            raise _Stop

        monkeypatch.setattr("jen.services.plugins.load_plugins", load)
        with pytest.raises(_Stop):
            jen.create_app()
        assert calls == ["init_jen_db", "load_plugins"]


UNRUNNABLE = [
    pytest.param({"requires": "99.0.0"}, "Jen 99.0.0", id="requires_jen"),
    pytest.param({"plugin_api": 999}, "plugin API v999", id="plugin_api"),
]


class TestACopyThisJenCannotRunHidesNothing:
    """MM 4. A newer installed copy (what a rollback of Jen leaves after an update from the Plugins page) hid the bundled one; neither ran."""

    @pytest.mark.parametrize("extra,needs", UNRUNNABLE)
    @pytest.mark.parametrize("where", ["writable", "root"])
    def test_the_bundled_copy_runs(self, trees, where, extra, needs):
        bundled, root, writable = trees
        _copy(bundled, "1.10.1")
        _copy({"root": root, "writable": writable}[where], "1.11.0", **extra)
        found = _found()
        assert (found["version"], found["bundled"], found["version_ok"], found["api_ok"]) == (
            "1.10.1",
            True,
            True,
            True,
        )
        assert (found["installed_unrunnable"], found["installed_needs"], found["installed_older"]) == (
            "1.11.0",
            needs,
            "",
        )
        assert plugins_svc._plugin_dir(PID) == str(bundled / PID)

    def test_between_two_it_cannot_run_the_higher_is_still_shown(self, trees):
        bundled, _, writable = trees
        _copy(bundled, "1.10.1", requires="99.0.0")
        _copy(writable, "1.11.0", requires="99.0.0")
        assert (_found()["version"], _found()["version_ok"]) == ("1.11.0", False)

    def test_an_installed_copy_it_can_run_beats_a_bundled_one_it_cannot(self, trees):
        bundled, _, writable = trees
        _copy(bundled, "1.11.0", requires="99.0.0")
        _copy(writable, "1.10.0")
        assert (_found()["version"], _found()["bundled"]) == ("1.10.0", False)
        assert plugins_svc._plugin_dir(PID) == str(writable / PID)

    def test_removing_it_leaves_the_bundled_one_loaded_and_does_not_call_it_older(self, trees):
        bundled, _, writable = trees
        _copy(bundled, "1.10.1")
        _copy(writable, "1.11.0", requires="99.0.0")
        plugins_svc._loaded_plugins[PID] = {"id": PID, "version": "1.10.1"}
        ok, msg = plugins_svc.uninstall_plugin(PID)
        assert ok and msg == f"The installed copy of '{PID}' was removed; the built-in v1.10.1 keeps running."
        assert PID in plugins_svc.get_loaded_plugins() and not (writable / PID).exists()

    def test_the_plugins_page_says_which_runs(self, trees, logged_in_client, monkeypatch):
        bundled, _, writable = trees
        _copy(bundled, "1.10.1")
        _copy(writable, "1.11.0", requires="99.0.0")
        monkeypatch.setattr(plugins_svc, "fetch_registry", lambda *a, **k: ([], None))
        html = logged_in_client.get("/settings/plugins").get_data(as_text=True)
        assert "The installed v1.11.0 needs Jen 99.0.0; the bundled v1.10.1 is the one that would run." in html
        assert "is newer than the installed" not in html and "Jen version mismatch" not in html


class TestAManifestThatIsNoObject:
    """MM 5. `[]` or `null` as manifest.json: "Uninstall failed: 'list' object has no attribute 'get'" and the copy stayed."""

    def _broken(self, base, text):
        d = base / PID
        d.mkdir(parents=True, exist_ok=True)
        (d / "manifest.json").write_text(text, encoding="utf-8")
        return d

    @pytest.mark.parametrize("text", ["[]", "null", "3", '"x"', "", "{"])
    def test_the_installed_copy_can_be_removed_and_the_bundled_one_stays(self, trees, text):
        bundled, _, writable = trees
        _copy(bundled, "1.3.3")
        self._broken(writable, text)
        plugins_svc.enable_plugin(PID)
        plugins_svc._loaded_plugins[PID] = {"id": PID, "version": "1.3.3"}
        assert _found()["path"] == str(bundled / PID)
        ok, msg = plugins_svc.uninstall_plugin(PID)
        assert ok and msg == f"The installed copy of '{PID}' was removed; the built-in v1.3.3 keeps running.", msg
        assert not (writable / PID).exists() and PID in plugins_svc.get_loaded_plugins()

    def test_a_plugin_with_no_bundled_copy_is_removed_too(self, trees, monkeypatch):
        _, _, writable = trees
        self._broken(writable, "[]")
        monkeypatch.setattr(plugins_svc, "mark_plugin_uninstalled", lambda plugin_id: None)
        ok, msg = plugins_svc.uninstall_plugin(PID)
        assert ok and "uninstalled" in msg and not (writable / PID).exists()

    @pytest.mark.parametrize("text", ["[]", "null"])
    def test_the_plugins_page_names_it(self, trees, logged_in_client, monkeypatch, text):
        bundled, _, writable = trees
        _copy(bundled, "1.3.3")
        self._broken(writable, text)
        monkeypatch.setattr(plugins_svc, "fetch_registry", lambda *a, **k: ([], None))
        assert _found()["installed_unreadable"] is True
        html = logged_in_client.get("/settings/plugins").get_data(as_text=True)
        assert "An installed copy has a manifest Jen cannot read and is ignored; Uninstall removes it." in html

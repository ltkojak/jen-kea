"""
Q286 row JX (first half): of two copies of one plugin id the loader takes the HIGHER version, and on a tie the installed
one. Until v7.4.0-beta.5 the copy scanned last won whatever its version, so a DNS Sync, Host Watchdog or Network
Discovery installed earlier from the Plugins page kept running over the newer bundled one after an upgrade, and read
IPAM Lite's IPv6 rows as IPv4 rows.

Rule R3 - what each neighbor does when the bundled copy wins over an installed one is tested here: discovery, the
directory every other function asks for (`_plugin_dir`), the tables a backup takes, loading, the plugin migrations, an
uninstall (in process and by the root service), `consume_plugin_results`, an in-process install, and the registry's
"update available" on the Plugins page.
"""

import hashlib
import io
import json
import zipfile
from unittest.mock import MagicMock, patch

import pytest

from jen import extensions
from jen.services import plugins as plugins_svc

PID = "q286-jx"


def _copy(base, version, plugin_id=PID, requires="0.0.0", migrations=None, plugin_py=None, **extra):
    d = base / plugin_id
    d.mkdir(parents=True, exist_ok=True)
    manifest = {"id": plugin_id, "name": "JX", "version": version, "requires_jen": requires, **extra}
    if version is None:
        del manifest["version"]
    if migrations:
        manifest["db_migrations"] = migrations
    (d / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    if plugin_py:
        (d / "plugin.py").write_text(plugin_py, encoding="utf-8")
    return d


@pytest.fixture
def trees(tmp_path, monkeypatch):
    """The three plugin trees and the content dirs, all empty, under tmp_path."""
    bundled, root, writable = tmp_path / "bundled", tmp_path / "root", tmp_path / "writable"
    for base in (bundled, root, writable):
        base.mkdir()
    monkeypatch.setattr(extensions, "PLUGIN_DIR_BUNDLED", str(bundled))
    monkeypatch.setattr(extensions, "PLUGIN_DIR_ROOT", str(root))
    monkeypatch.setattr(extensions, "PLUGIN_DIR", str(writable))
    monkeypatch.setattr(extensions, "CONTENT_PLUGINS_ENABLED_DIR", str(tmp_path / "enabled"))
    monkeypatch.setattr(extensions, "CONTENT_PLUGIN_REQUESTS_DIR", str(tmp_path / "requests"))
    monkeypatch.setattr(plugins_svc, "_loaded_plugins", {})
    monkeypatch.setattr(plugins_svc, "_load_failed", {})
    return bundled, root, writable


def _found():
    return {p["id"]: p for p in plugins_svc.discover_plugins()}[PID]


class TestTheHigherVersionWins:
    @pytest.mark.parametrize("where", ["writable", "root"])
    def test_jx_a_newer_bundled_copy_beats_an_older_installed_one(self, trees, where):
        """JX."""
        bundled, root, writable = trees
        _copy(bundled, "1.3.3")
        _copy({"root": root, "writable": writable}[where], "1.3.2")
        found = _found()
        assert (found["version"], found["bundled"], found["root_owned"]) == ("1.3.3", True, False)
        assert found["installed_older"] == "1.3.2"
        assert found["path"] == str(bundled / PID)
        assert plugins_svc._plugin_dir(PID) == str(bundled / PID)

    @pytest.mark.parametrize(
        "bundled_v,root_v,writable_v,winner,older",
        [
            # JX, R2: every cell where the installed copy is not older is what v7.3.2 did (the last tree scanned won)
            ("1.3.3", None, "1.3.3", "writable", ""),
            ("1.3.3", "1.3.3", None, "root", ""),
            ("1.3.3", "1.3.3", "1.3.3", "writable", ""),
            ("1.3.3", None, "1.3.4", "writable", ""),
            ("1.3.3", "1.4.0", None, "root", ""),
            (None, "1.0.0", "1.0.0", "writable", ""),
            ("1.3.3", None, None, "bundled", ""),
            # where v7.3.2 was wrong (an older copy ran)
            ("1.3.3", None, "1.3.2", "bundled", "1.3.2"),
            ("1.3.3", "1.3.2", None, "bundled", "1.3.2"),
            ("1.3.3", "1.3.1", "1.3.2", "bundled", "1.3.2"),
            ("1.3.3", "1.3.2", "1.3.1", "bundled", "1.3.2"),
            ("1.10.0", None, "1.9.0", "bundled", "1.9.0"),
            ("2.0.0", None, "2.0.0-beta.1", "bundled", "2.0.0-beta.1"),
            # an installed copy newer than the bundled one still loses to a newer installed one in neither direction
            ("1.0.0", "1.5.0", "1.2.0", "root", ""),
            # a copy whose version cannot be read is the lowest there is
            ("1.0.0", None, "nightly", "bundled", "nightly"),
            ("nightly", None, "nightly", "writable", ""),
        ],
    )
    def test_jx_the_table(self, trees, bundled_v, root_v, writable_v, winner, older):
        """JX."""
        bases = dict(zip(("bundled", "root", "writable"), trees, strict=True))
        for name, version in (("bundled", bundled_v), ("root", root_v), ("writable", writable_v)):
            if version is not None:
                _copy(bases[name], version)
        found = _found()
        assert found["path"] == str(bases[winner] / PID)
        assert found["installed_older"] == older
        assert plugins_svc._plugin_dir(PID) == str(bases[winner] / PID)

    def test_jx_a_directory_with_no_readable_manifest_is_still_found(self, trees):
        """JX: `_plugin_dir` answered for such a directory before (enable and uninstall ask it) and still does."""
        _, _, writable = trees
        (writable / PID).mkdir()
        assert plugins_svc._plugin_dir(PID) == str(writable / PID)


_REGISTERS = "def register(app):\n    app.config.setdefault('jx_ran', []).append({version!r})\n"


class TestWhatEveryNeighborDoes:
    def test_jx_the_newer_bundled_register_is_the_one_that_runs(self, trees, monkeypatch):
        """JX."""
        from flask import Flask

        from jen.models import user as user_model

        bundled, _, writable = trees
        _copy(bundled, "1.3.3", plugin_py=_REGISTERS.format(version="1.3.3"))
        _copy(writable, "1.3.2", plugin_py=_REGISTERS.format(version="1.3.2"))
        plugins_svc.enable_plugin(PID)
        monkeypatch.setattr(user_model, "get_global_setting", lambda *a, **k: "")
        monkeypatch.setattr(user_model, "set_global_setting", lambda *a, **k: None)
        monkeypatch.setattr(plugins_svc, "self_heal_missing_tables", lambda manifest: [])
        app = Flask(__name__)
        plugins_svc.load_plugins(app)
        assert app.config["jx_ran"] == ["1.3.3"]

    def test_jx_the_tables_a_backup_takes_are_the_running_codes(self, trees):
        """JX: `_manifest_for_owned_tables` reads through `_plugin_dir`."""
        bundled, _, writable = trees
        one = {"version": 1, "sql": "CREATE TABLE IF NOT EXISTS q286_jx_a (id INT)"}
        two = {"version": 2, "sql": "CREATE TABLE IF NOT EXISTS q286_jx_b (id INT)"}
        _copy(bundled, "1.3.3", migrations=[one, two])
        _copy(writable, "1.3.2", migrations=[one])
        assert plugins_svc.owned_tables(PID) == ["q286_jx_a", "q286_jx_b"]
        assert plugins_svc.all_owned_tables()[PID] == ["q286_jx_a", "q286_jx_b"]

    def test_jx_uninstalling_the_older_writable_copy_leaves_the_bundled_one_running(self, trees):
        """JX."""
        bundled, _, writable = trees
        _copy(bundled, "1.3.3")
        _copy(writable, "1.3.2")
        plugins_svc.enable_plugin(PID)
        plugins_svc._loaded_plugins[PID] = {"id": PID, "version": "1.3.3"}
        ok, msg = plugins_svc.uninstall_plugin(PID)
        assert ok
        assert msg == f"The older installed copy of '{PID}' was removed; the built-in v1.3.3 keeps running."
        assert not (writable / PID).exists()
        assert plugins_svc._is_enabled(PID)
        assert PID in plugins_svc.get_loaded_plugins(), "the running bundled copy must stay loaded"
        assert _found()["installed_older"] == ""

    def test_jx_uninstalling_a_newer_writable_copy_is_as_before(self, trees):
        """JX control: the installed copy was the one running, so it is unloaded."""
        bundled, _, writable = trees
        _copy(bundled, "1.3.3")
        _copy(writable, "1.4.0")
        plugins_svc._loaded_plugins[PID] = {"id": PID, "version": "1.4.0"}
        ok, msg = plugins_svc.uninstall_plugin(PID)
        assert ok and "Restart Jen to fully remove" in msg
        assert PID not in plugins_svc.get_loaded_plugins()

    def test_jx_uninstalling_an_older_root_copy_asks_the_root_service(self, trees, monkeypatch):
        """JX."""
        bundled, root, _ = trees
        _copy(bundled, "1.3.3")
        _copy(root, "1.3.2")
        monkeypatch.setattr(plugins_svc, "is_systemd_host", lambda: True)
        monkeypatch.setattr(plugins_svc, "_start_plugin_install_unit", lambda: True)
        ok, _msg = plugins_svc.uninstall_plugin(PID)
        assert ok and plugins_svc.request_is_pending(PID, "remove")

    def _zip_of(self, version):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("manifest.json", json.dumps({"id": PID, "name": "JX", "version": version}))
        return buf.getvalue()

    @pytest.mark.parametrize(
        "downloaded,expected",
        [
            ("1.3.2", "v1.3.2 installed, but the built-in v1.3.3 is newer and is the one that runs."),
            ("1.3.3", "v1.3.3 installed. Restart Jen to activate."),
            ("1.4.0", "v1.4.0 installed. Restart Jen to activate."),
        ],
    )
    def test_jx_an_install_says_when_it_will_not_be_the_copy_that_runs(self, trees, monkeypatch, downloaded, expected):
        """JX."""
        bundled, _, _ = trees
        _copy(bundled, "1.3.3")
        body = self._zip_of(downloaded)
        monkeypatch.setattr(plugins_svc, "is_systemd_host", lambda: False)
        resp = MagicMock(status_code=200, content=body, headers={})
        entry = {"download_url": "https://example.invalid/x", "sha256": hashlib.sha256(body).hexdigest()}
        with patch.object(plugins_svc.requests, "get", return_value=resp):
            ok, msg = plugins_svc.install_plugin(PID, entry)
        assert ok and msg.endswith(expected), msg


class TestAgainstTheDatabase:
    def _cleanup(self, db):
        with db.cursor() as cur:
            cur.execute("DELETE FROM plugin_schema_migrations WHERE plugin_id=%s", (PID,))
            cur.execute("DELETE FROM plugin_tables WHERE plugin_id=%s", (PID,))
            cur.execute("DELETE FROM plugins WHERE id=%s", (PID,))
            cur.execute("DELETE FROM settings WHERE setting_key LIKE %s", (f"%:{PID}",))
            cur.execute("DROP TABLE IF EXISTS q286_jx_a")
            cur.execute("DROP TABLE IF EXISTS q286_jx_b")
        db.commit()

    MIGRATIONS = [
        {"version": 1, "description": "a", "sql": "CREATE TABLE IF NOT EXISTS q286_jx_a (id INT)"},
        {"version": 2, "description": "b", "sql": "CREATE TABLE IF NOT EXISTS q286_jx_b (id INT)"},
    ]

    def test_jx_the_bundled_copys_new_migrations_run_over_the_installed_ones(self, trees, db):
        """JX: `plugin_schema_migrations` is by version number, so only what is new runs."""
        from flask import Flask

        bundled, _, writable = trees
        self._cleanup(db)
        try:
            old = {"id": PID, "version": "1.3.2", "db_migrations": self.MIGRATIONS[:1]}
            assert plugins_svc.run_plugin_migrations(old) == (True, "", 1)
            _copy(writable, "1.3.2", migrations=self.MIGRATIONS[:1])
            _copy(bundled, "1.3.3", migrations=self.MIGRATIONS)
            plugins_svc.enable_plugin(PID)
            plugins_svc.load_plugins(Flask(__name__))
            assert plugins_svc._plugin_applied_versions(PID) == {1, 2}
            assert plugins_svc.get_loaded_plugins()[PID]["version"] == "1.3.3"
        finally:
            self._cleanup(db)

    def test_jx_a_root_install_result_older_than_the_bundled_copy_says_so(self, trees, db, tmp_path):
        """JX: `consume_plugin_results` reads the manifest that runs, and says what was installed is not it."""
        bundled, root, _ = trees
        self._cleanup(db)
        try:
            _copy(bundled, "1.3.3")
            _copy(root, "1.3.2")
            (tmp_path / "requests").mkdir()
            (tmp_path / "requests" / f"{PID}.install.result").write_text("ok\n")
            (result,) = plugins_svc.consume_plugin_results()
            assert result["detail"] == "installed v1.3.2, but the built-in v1.3.3 is newer and is the one that runs"
            assert plugins_svc._is_enabled(PID)
            with db.cursor() as cur:
                cur.execute("SELECT version FROM plugins WHERE id=%s", (PID,))
                assert cur.fetchone()["version"] == "1.3.3"
        finally:
            self._cleanup(db)

    def test_jx_a_root_removal_result_leaves_the_bundled_copy_enabled(self, trees, db, tmp_path):
        """JX."""
        bundled, _, _ = trees
        self._cleanup(db)
        try:
            _copy(bundled, "1.3.3")
            plugins_svc.enable_plugin(PID)
            (tmp_path / "requests").mkdir()
            (tmp_path / "requests" / f"{PID}.remove.result").write_text("ok\n")
            (result,) = plugins_svc.consume_plugin_results()
            assert result["detail"] == f"the built-in copy of '{PID}' is active again"
            assert plugins_svc._is_enabled(PID)
        finally:
            self._cleanup(db)

    @pytest.mark.parametrize(
        "registry_version,offered",
        [("1.3.2", False), ("1.3.3", False), ("1.4.0", True)],
    )
    def test_jx_the_plugins_page_says_which_copy_runs_and_offers_only_a_newer_one(
        self, trees, logged_in_client, registry_version, offered
    ):
        """JX."""
        bundled, _, writable = trees
        _copy(bundled, "1.3.3")
        _copy(writable, "1.3.2")
        entry = {"id": PID, "name": "JX", "version": registry_version, "requires_jen": "0.0.0"}
        with patch.object(plugins_svc, "fetch_registry", return_value=([dict(entry)], None)):
            html = logged_in_client.get("/settings/plugins").get_data(as_text=True)
        assert "Bundled v1.3.3 is newer than the installed v1.3.2 and is the one that would run." in html
        assert (f'action="/settings/plugins/update/{PID}"' in html) is offered
        with patch.object(plugins_svc, "fetch_registry", return_value=([dict(entry)], None)):
            plugins_svc.enable_plugin(PID)
            html = logged_in_client.get("/settings/plugins").get_data(as_text=True)
        assert "and is the one running." in html

    def test_jx_the_plugins_page_says_nothing_when_the_installed_copy_runs(self, trees, logged_in_client):
        """JX control."""
        bundled, _, writable = trees
        _copy(bundled, "1.3.3")
        _copy(writable, "1.3.3")
        with patch.object(plugins_svc, "fetch_registry", return_value=([], None)):
            html = logged_in_client.get("/settings/plugins").get_data(as_text=True)
        assert "is newer than the installed" not in html

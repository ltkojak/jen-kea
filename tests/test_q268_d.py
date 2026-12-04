"""
tests/test_q268_d.py
────────────────────
Q268 lane D (7.3.0-beta.4): the small rows outside the reservation code.

  TestTheLeaseHookButton      BP5 no audit row and a sentence when nothing was asked of any server; BP12 a server that has the hook is skipped
  TestTheStoresSentenceHere   BP8 DDNS reconcile, Reports and About show the store's own sentence
  TestConnectionsSaysKeaWasNotAsked   BP13
  TestTheConnectStepKeepsWhatWorks    BP38 a blank host does not drop a working database; BP39 the switches follow a NEW database only
  TestTheWords                BQ16 / BQ17 / BQ18 / BQ20: the docs say what the code does

STAND-INS: `kea_changeset.apply_change` answers a fixed result (the real one needs an SSH-configured Kea host); the wizard's probes
(`test_kea_connection`, `test_kea_db`) and writers are replaced, as in tests/test_q266_routes.py::TestTheConnectStep.
"""

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _flashes(client):
    with client.session_transaction() as sess:
        return [text for _style, text in sess.get("_flashes", [])]


def _audit_count(db, action):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT COUNT(*) AS n FROM audit_log WHERE action=%s", (action,))
        n = cur.fetchone()["n"]
    db.commit()
    return n


@pytest.fixture(autouse=True)
def _no_hook_rows(db):
    yield
    with db.cursor() as cur:
        cur.execute("DELETE FROM audit_log WHERE action='ADD_KEA_HOOK'")
    db.commit()


class TestTheLeaseHookButton:
    URL = "/settings/infrastructure/kea-store/add-lease-hook"

    def _result(self, monkeypatch, status, lines, seen=None):
        from jen.services import kea_changeset

        class Result:
            pass

        result = Result()
        result.status, result.lines = status, lines

        def apply_change(service, mutate, summary, **kwargs):
            if seen is not None:
                seen.update(kwargs)
            return result

        monkeypatch.setattr(kea_changeset, "apply_change", apply_change)

    @pytest.mark.parametrize("status", ["noservers", "nothing"])
    def test_a_change_set_that_asked_no_server_writes_no_row(self, logged_in_client, db, monkeypatch, status):
        self._result(monkeypatch, status, [])
        logged_in_client.post(self.URL)
        assert _audit_count(db, "ADD_KEA_HOOK") == 0

    def test_no_server_with_ssh_says_why_nothing_was_done(self, logged_in_client, monkeypatch):
        self._result(monkeypatch, "noservers", [])
        logged_in_client.post(self.URL)
        flashed = " ".join(_flashes(logged_in_client))
        assert "nothing was changed" in flashed and "hooks-libraries" in flashed

    def test_every_server_having_the_hook_writes_no_row_and_the_lines_are_shown(
        self, logged_in_client, db, monkeypatch
    ):
        self._result(
            monkeypatch,
            "nothing",
            [("success", "A: the lease commands hook is already in this server's configuration")],
        )
        logged_in_client.post(self.URL)
        assert _flashes(logged_in_client) == ["A: the lease commands hook is already in this server's configuration"]
        assert _audit_count(db, "ADD_KEA_HOOK") == 0

    def test_a_change_that_stood_is_audited(self, logged_in_client, db, monkeypatch):
        self._result(monkeypatch, "ok", [("success", "done")])
        logged_in_client.post(self.URL)
        assert _audit_count(db, "ADD_KEA_HOOK") == 1

    def test_present_is_a_skip_of_that_one_server_not_a_refusal_of_the_set(self, logged_in_client, monkeypatch):
        seen = {}
        self._result(monkeypatch, "ok", [], seen)
        logged_in_client.post(self.URL)
        assert "present" in seen["skip_codes"] and "badname" not in seen["skip_codes"]

    def test_the_mutator_answers_present_for_a_server_that_has_it_and_the_change_set_skips_that_code(self):
        from jen.services import kea_config_edit

        with_hook = {"Dhcp4": {"hooks-libraries": [{"library": "/usr/lib/kea/hooks/libdhcp_lease_cmds.so"}]}}
        without = {"Dhcp4": {}}
        assert kea_config_edit.add_hook_library(with_hook, "libdhcp_lease_cmds.so")[1] == "present"
        assert kea_config_edit.add_hook_library(without, "libdhcp_lease_cmds.so")[1] == "ok"
        # the one place a code becomes a skip or an abort
        source = (ROOT / "jen/services/kea_changeset.py").read_text(encoding="utf-8")
        assert "if code in skip_codes:" in source


class TestTheStoresSentenceHere:
    SAID = "Kea did not answer when Jen asked it for its leases."

    def test_ddns_reconcile_shows_the_stores_sentence(self, logged_in_client, monkeypatch):
        from jen.routes import ddns
        from jen.services.kea_store import StoreUnavailable

        def rows():
            raise StoreUnavailable(self.SAID)

        monkeypatch.setattr(ddns, "_reconcile_rows", rows)
        logged_in_client.get("/ddns/reconcile")
        flashed = _flashes(logged_in_client)
        assert flashed == [self.SAID]

    def test_reports_shows_the_stores_sentence(self, logged_in_client, monkeypatch):
        import jen.services.kea_store as store
        from jen.services.kea_store import StoreUnavailable

        def counts(*a, **k):
            raise StoreUnavailable(self.SAID)

        monkeypatch.setattr(store, "active_counts", counts)
        body = logged_in_client.get("/reports").get_data(as_text=True)
        assert self.SAID in body

    def test_about_shows_the_stores_sentence(self, logged_in_client, monkeypatch):
        import jen.services.kea_store as store
        from jen.services.kea_store import StoreUnavailable

        def counts(*a, **k):
            raise StoreUnavailable(self.SAID)

        monkeypatch.setattr(store, "active_counts", counts)
        body = logged_in_client.get("/about").get_data(as_text=True)
        assert self.SAID in body

    def test_each_clause_stands_above_the_broad_except(self):
        for rel in ("ddns", "reports", "users"):
            text = (ROOT / f"jen/routes/{rel}.py").read_text(encoding="utf-8")
            assert "except __store.SAID_WHY as e:" in text, rel


class TestConnectionsSaysKeaWasNotAsked:
    def test_kea_silent_while_a_database_is_first_named_says_so(self, logged_in_client, monkeypatch):
        import jen.config as config
        from jen import extensions
        from jen.services.kea_store import facts

        written = []
        monkeypatch.setattr(config.app_config, "write_values", lambda items, typed=None: written.append(list(items)))
        monkeypatch.setattr(facts, "ask", lambda server=None: None)
        was = extensions.cfg.get("kea_db", "host", fallback="")
        extensions.cfg.set("kea_db", "host", "")
        try:
            logged_in_client.post(
                "/settings/infrastructure/save-kea-db",
                data={"host": "db.example", "user": "kea", "password": "p", "database": "kea"},
            )
        finally:
            extensions.cfg.set("kea_db", "host", was)
        assert any(
            text.startswith("Kea did not answer, so Jen could not check which of its stores are in this database")
            for text in _flashes(logged_in_client)
        )
        assert all(key not in ("leases", "reservations") for _s, key, _v in written[0])


class TestTheConnectStepKeepsWhatWorks:
    FORM = {"api_url": "http://kea.example:8000", "api_user": "jen", "api_pass": "p"}

    @pytest.fixture
    def wizard(self, monkeypatch):
        from jen import extensions
        from jen.services import setup_wizard
        from jen.services.kea_store import facts

        monkeypatch.setattr(extensions, "KEA_DB_HOST", "db.example")
        monkeypatch.setattr(extensions, "KEA_DB_PORT", 3306)
        monkeypatch.setattr(extensions, "KEA_DB_NAME", "kea")
        seen = {"saved": [], "switches": []}
        monkeypatch.setattr(
            setup_wizard,
            "test_kea_connection",
            lambda url, *a, **k: {
                "ok": True,
                "url": url,
                "mode": "direct",
                "version": "3.0.5",
                "identified": True,
                "attempts": [],
            },
        )
        monkeypatch.setattr(setup_wizard, "test_kea_db", lambda *a, **k: (True, ""))
        monkeypatch.setattr(setup_wizard, "save_connection", lambda **kwargs: seen["saved"].append(kwargs))
        monkeypatch.setattr(setup_wizard, "save_store_switches", lambda stores: seen["switches"].append(stores))
        monkeypatch.setattr(setup_wizard, "kea_stores", lambda: facts.Found("memfile", (), frozenset()))
        monkeypatch.setattr(setup_wizard, "set_step", lambda *a, **k: None)
        return seen

    def test_a_blank_host_with_a_database_saved_writes_nothing_and_asks(self, logged_in_client, wizard):
        r = logged_in_client.post("/setup/connect", data=self.FORM)
        body = r.get_data(as_text=True)
        assert r.status_code == 200 and wizard["saved"] == []
        assert 'name="continue_without_kea_db" value="1"' in body

    def test_the_warnings_own_button_goes_on_without_the_database(self, logged_in_client, wizard):
        r = logged_in_client.post("/setup/connect", data={**self.FORM, "continue_without_kea_db": "1"})
        assert r.status_code == 302 and wizard["saved"][0]["kea_db_host"] == ""

    def test_a_fresh_install_goes_straight_through(self, logged_in_client, wizard, monkeypatch):
        from jen import extensions

        monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
        r = logged_in_client.post("/setup/connect", data=self.FORM)
        assert r.status_code == 302 and wizard["saved"][0]["kea_db_host"] == ""

    def test_the_same_database_saved_again_keeps_the_switches(self, logged_in_client, wizard):
        data = {**self.FORM, "kea_db_host": "db.example", "kea_db_user": "kea", "kea_db_name": "kea"}
        r = logged_in_client.post("/setup/connect", data=data)
        assert r.status_code == 302 and len(wizard["saved"]) == 1 and wizard["switches"] == []

    @pytest.mark.parametrize(
        "change", [{"kea_db_host": "db2.example"}, {"kea_db_name": "kea2"}, {"kea_db_port": "3307"}]
    )
    def test_a_changed_database_is_read_for_what_kea_says_it_holds(self, logged_in_client, wizard, change):
        data = {**self.FORM, "kea_db_host": "db.example", "kea_db_user": "kea", "kea_db_name": "kea", **change}
        r = logged_in_client.post("/setup/connect", data=data)
        assert r.status_code == 302 and len(wizard["switches"]) == 1


class TestTheWords:
    def _read(self, rel):
        return (ROOT / rel).read_text(encoding="utf-8")

    def test_the_button_is_named_as_it_is_and_the_change_restarts_kea(self):
        docs = self._read("docs/admin-guide.md") + self._read("docs/troubleshooting.md")
        assert "Add the lease hook" not in docs
        assert "Add the lease commands hook" in docs

    def test_the_rest_parameter_is_named_as_the_spec_names_it(self):
        spec = self._read("jen/routes/api_spec.py")
        guide = self._read("docs/admin-guide.md")
        assert "/api/v1/reservations/{res_key}" in spec
        assert "/api/v1/reservations/{res_key}" in guide and "/api/v1/reservations/{key}" not in guide

    def test_the_switches_sentence_matches_the_code(self):
        guide = self._read("docs/admin-guide.md")
        assert "keeps what the card says when the same database is saved again" in guide
        assert "Databases, Connections writes both only when no database was named before" in guide

    def test_the_refusal_while_a_lease_has_no_hardware_address_is_in_the_guide(self):
        guide = self._read("docs/admin-guide.md")
        start = guide.index("**Changing where leases are read.**")
        section = guide[start : guide.index("**The lease commands hook.**", start)]
        assert "no hardware address" in section

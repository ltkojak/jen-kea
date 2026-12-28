"""
tests/test_win_dhcp_import_wizard.py
─────────────────────────────────────
v5.24.0 (Q20) — the /subnets/import-windows/* wizard routes in
jen/routes/subnets.py: upload, review, preview, apply. win_dhcp_import.py's
own parser/mapper logic is exercised in tests/test_win_dhcp_import.py; this
file drives the same real fixture through the routes end-to-end (upload ->
review -> preview -> apply), with kea_host's helper faked the same way
tests/test_subnet_classes.py and tests/test_subnets.py already do.

Note: superadmin_required/admin_required REDIRECT (302 + flash), they never
return 403 — see tests/test_settings_blueprint.py's precedent. A
non-superadmin test here asserts the real redirect+flash, not a 403.
"""

import io

import pytest

from tests._import_plan import carrying_plan
from tests.conftest import restricted_client as _restricted_client

_FIXTURE_PATH = "tests/fixtures/windows-dhcp-export.xml"
_REAL_FIXTURE_PATH = "tests/fixtures/windows-dhcp-export-real.xml"
_BILLION_LAUGHS_PATH = "tests/fixtures/billion-laughs.xml"


@pytest.fixture(autouse=True)
def _forms_carry_their_plan(request, monkeypatch):
    """(Q286) a step's post carries the plan id, as the page's hidden field does."""
    if "logged_in_client" in request.fixturenames:
        carrying_plan(request.getfixturevalue("logged_in_client"), monkeypatch)


def _fixture_bytes():
    with open(_FIXTURE_PATH, "rb") as f:
        return f.read()


class TestWinDhcpImportWizard:
    _EMPTY_DHCP4 = {"Dhcp4": {"subnet4": [], "client-classes": [], "shared-networks": []}}

    def _wire(self, monkeypatch, dhcp4=None):
        from jen import extensions
        from jen.services import kea as kea_svc
        from jen.services import kea_host
        from tests._kea_host_fakes import FakeHelper

        dhcp4 = dhcp4 if dhcp4 is not None else self._EMPTY_DHCP4
        monkeypatch.setattr(
            extensions, "KEA_SERVERS", [{"id": 1, "name": "Kea A", "ssh_host": "10.0.0.5", "ssh_user": "kea"}]
        )
        monkeypatch.setattr(extensions, "SUBNET_MAP", {})
        monkeypatch.setattr("jen.config.write_subnets_config", lambda m: self._written.update(m))

        reservation_calls = []

        def _fake_kea_command(command, *a, **kw):
            if command == "version-get":
                return {"result": 0, "arguments": {"extended": "3.0.0"}}
            if command == "config-get":
                return {"result": 0, "arguments": dhcp4}
            if command == "reservation-add":
                reservation_calls.append(kw.get("arguments", {}).get("reservation"))
                return {"result": 0, "text": "added"}
            return {"result": 0, "arguments": dhcp4}

        monkeypatch.setattr(kea_svc, "kea_command", _fake_kea_command)
        monkeypatch.setattr(
            kea_svc,
            "get_active_kea_server",
            lambda: {"id": 1, "name": "Kea A", "api_url": "http://x", "api_user": "u", "api_pass": "p"},
        )
        fake = FakeHelper()
        fake.configs[(1, "dhcp4")] = dhcp4

        # v5.28.1 (Q26, B1) - unlike FakeHelper's usual static configs
        # (deliberately unmutated elsewhere, e.g. the kea_changeset
        # tests), a REAL host's config file IS overwritten by a
        # successful apply-config even when the daemon then fails to
        # restart - the retry route's sha-drift check needs that to be
        # true here too, or every retry would look like external drift.
        def _apply_resp(server, op, payload):
            fake.configs[(server.get("id"), payload.get("service"))] = payload.get("config")
            return {"ok": True, "backup": None}

        fake.responses["apply-config"] = _apply_resp
        fake.responses["service"] = {"ok": True, "unit": "kea-dhcp4-server", "state": "active"}
        fake.responses["test-config"] = {"ok": True}
        monkeypatch.setattr(kea_host, "helper_call", fake.helper_call)
        self._written = {}
        self._reservation_calls = reservation_calls
        return fake

    def _upload(self, client):
        return client.post(
            "/subnets/import-windows",
            data={"xml_file": (io.BytesIO(_fixture_bytes()), "export.xml")},
            content_type="multipart/form-data",
        )

    # ── access control ──────────────────────────────────────────────────

    def test_requires_login(self, client):
        r = client.get("/subnets/import-windows", follow_redirects=False)
        assert r.status_code in (301, 302, 308)

    def test_non_superadmin_redirected_with_flash(self, client, db, monkeypatch, mock_kea):
        c, _ = _restricted_client(client, db, allowed_subnets=None, role="admin", username="win_import_admin1")
        r = c.get("/subnets/import-windows", follow_redirects=True)
        assert r.status_code == 200
        assert (
            b"Superadmin access required for /subnets/import-windows." in r.data
        )  # Q248 (V47): a refusal names the page

    # ── upload (step 1) ─────────────────────────────────────────────────

    def test_upload_parses_and_redirects_to_review(self, logged_in_client, monkeypatch, mock_kea):
        self._wire(monkeypatch)
        r = self._upload(logged_in_client)
        assert r.status_code == 302
        assert "/subnets/import-windows/review" in r.headers["Location"]

        r2 = logged_in_client.get("/subnets/import-windows/review")
        assert r2.status_code == 200
        assert b"LAN" in r2.data
        assert b"Guest WiFi" in r2.data
        assert b"Solo Subnet" in r2.data

    def test_review_never_500s_on_a_scope_mapping_exception(self, logged_in_client, monkeypatch, mock_kea):
        """v5.28.0 (Q24, F3) — the actual bug: the real export's fields
        used to parse as empty strings and scope_to_subnet's IP
        arithmetic raised AddressValueError, 500ing this page. Any
        mapping exception now flashes and skips that row instead."""
        from jen.services import win_dhcp_import as win_import_mod

        self._wire(monkeypatch)
        self._upload(logged_in_client)
        monkeypatch.setattr(
            win_import_mod,
            "scope_to_subnet",
            lambda scope, jen_id: (_ for _ in ()).throw(ValueError("boom")),
        )
        r = logged_in_client.get("/subnets/import-windows/review", follow_redirects=True)
        assert r.status_code == 200
        assert b"could not be mapped" in r.data

    def test_upload_rejects_oversized_file(self, logged_in_client, monkeypatch, mock_kea):
        self._wire(monkeypatch)
        oversized = b"<DHCPServer></DHCPServer>" + b"a" * (5 * 1024 * 1024 + 1)
        r = logged_in_client.post(
            "/subnets/import-windows",
            data={"xml_file": (io.BytesIO(oversized), "export.xml")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        assert r.status_code == 200
        assert b"5 MB" in r.data

    def test_upload_billion_laughs_flashes_not_500(self, logged_in_client, monkeypatch, mock_kea):
        self._wire(monkeypatch)
        with open(_BILLION_LAUGHS_PATH, "rb") as f:
            data = f.read()
        r = logged_in_client.post(
            "/subnets/import-windows",
            data={"xml_file": (io.BytesIO(data), "export.xml")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        assert r.status_code == 200
        assert b"Could not parse" in r.data

    def test_review_without_token_redirects_to_upload(self, logged_in_client, monkeypatch, mock_kea):
        r = logged_in_client.get("/subnets/import-windows/review", follow_redirects=True)
        assert r.status_code == 200
        assert b"upload the export again" in r.data

    def test_token_expiry_sends_back_to_step_one(self, logged_in_client, monkeypatch, mock_kea):
        import time

        from jen.routes import subnets as subnets_mod

        self._wire(monkeypatch)
        self._upload(logged_in_client)
        for entry in subnets_mod._WIN_IMPORT_PLANS.values():
            entry["expires"] = time.time() - 1
        r = logged_in_client.get("/subnets/import-windows/review", follow_redirects=True)
        assert r.status_code == 200
        assert b"upload the export again" in r.data

    # ── preview (step 2) ────────────────────────────────────────────────

    def _review_form(self, include=("10.0.1.0", "10.0.3.0")):
        form = {"id_10.0.1.0": "50", "name_10.0.1.0": "LAN", "id_10.0.2.0": "51", "name_10.0.2.0": "Guest WiFi"}
        form.update({"id_10.0.3.0": "52", "name_10.0.3.0": "Solo Subnet"})
        for sid in include:
            form[f"include_{sid}"] = "1"
        return form

    def test_preview_runs_test_config_and_shows_diff(self, logged_in_client, monkeypatch, mock_kea):
        fake = self._wire(monkeypatch)
        self._upload(logged_in_client)
        r = logged_in_client.post("/subnets/import-windows/preview", data=self._review_form())
        assert r.status_code == 200
        assert b"Kea accepted this config" in r.data
        assert b"10.0.1.0/24" in r.data or b"10.0.1.0" in r.data
        assert "test-config" in fake.ops()

    def test_preview_missing_id_flashes_and_returns_to_review(self, logged_in_client, monkeypatch, mock_kea):
        self._wire(monkeypatch)
        self._upload(logged_in_client)
        form = self._review_form()
        form["id_10.0.1.0"] = ""
        r = logged_in_client.post("/subnets/import-windows/preview", data=form, follow_redirects=True)
        assert r.status_code == 200
        assert b"valid whole-number subnet ID" in r.data

    def test_preview_duplicate_ids_flashes(self, logged_in_client, monkeypatch, mock_kea):
        self._wire(monkeypatch)
        self._upload(logged_in_client)
        form = self._review_form()
        form["id_10.0.3.0"] = form["id_10.0.1.0"]
        r = logged_in_client.post("/subnets/import-windows/preview", data=form, follow_redirects=True)
        assert r.status_code == 200
        assert b"same subnet ID" in r.data

    def test_existing_cidr_is_skipped_and_reported(self, logged_in_client, monkeypatch, mock_kea):
        dhcp4 = {
            "Dhcp4": {
                "subnet4": [{"id": 99, "subnet": "10.0.3.0/24", "pools": []}],
                "client-classes": [],
                "shared-networks": [],
            }
        }
        self._wire(monkeypatch, dhcp4=dhcp4)
        self._upload(logged_in_client)
        r = logged_in_client.post("/subnets/import-windows/preview", data=self._review_form())
        assert r.status_code == 200
        assert b"already" in r.data.lower() or b"skip" in r.data.lower()

    # ── apply (step 3) ──────────────────────────────────────────────────

    def test_apply_writes_config_and_reservations(self, logged_in_client, monkeypatch, mock_kea):
        fake = self._wire(monkeypatch)
        self._upload(logged_in_client)
        logged_in_client.post("/subnets/import-windows/preview", data=self._review_form())
        r = logged_in_client.post("/subnets/import-windows/apply", follow_redirects=True)
        assert r.status_code == 200

        assert "apply-config" in fake.ops()
        applied_cfg = fake.payload_for("apply-config")["config"]
        applied_subnets = {s["subnet"] for s in applied_cfg["Dhcp4"]["subnet4"]}
        assert "10.0.1.0/24" in applied_subnets
        assert "10.0.3.0/24" in applied_subnets

        assert "service" in fake.ops()

        # LAN has 2 importable reservations (v5.28.0, Q24, F4 — Type
        # "Both" is imported like a plain DHCP reservation now; only
        # the non-MAC row is skipped).
        assert len(self._reservation_calls) == 2
        printer = next(r for r in self._reservation_calls if r["ip-address"] == "10.0.1.5")
        assert printer["hw-address"] == "00:11:22:33:44:55"
        nas = next(r for r in self._reservation_calls if r["ip-address"] == "10.0.1.6")
        assert nas["hw-address"] == "aa:bb:cc:dd:ee:ff"

        assert 50 in self._written or 52 in self._written

    def test_apply_without_preview_redirects_to_upload(self, logged_in_client, monkeypatch, mock_kea):
        self._wire(monkeypatch)
        self._upload(logged_in_client)
        r = logged_in_client.post("/subnets/import-windows/apply", follow_redirects=True)
        assert r.status_code == 200
        assert b"upload the export again" in r.data

    def test_apply_pushes_exactly_the_previewed_config(self, logged_in_client, monkeypatch, mock_kea):
        """v5.28.0 (Q24, C4) — apply must never re-run to_kea(); the
        applied payload has to be byte-identical to what preview already
        ran test_config() against."""
        fake = self._wire(monkeypatch)
        self._upload(logged_in_client)
        logged_in_client.post("/subnets/import-windows/preview", data=self._review_form())
        logged_in_client.post("/subnets/import-windows/apply", follow_redirects=True)
        assert fake.payload_for("test-config")["config"] == fake.payload_for("apply-config")["config"]

    def test_apply_refused_when_the_preview_config_test_failed(self, logged_in_client, monkeypatch, mock_kea):
        fake = self._wire(monkeypatch)
        fake.responses["test-config"] = {"ok": False, "error": "testerror", "detail": "bad config"}
        self._upload(logged_in_client)
        logged_in_client.post("/subnets/import-windows/preview", data=self._review_form())
        r = logged_in_client.post("/subnets/import-windows/apply", follow_redirects=True)
        assert r.status_code == 200
        assert b"Preview the import" in r.data
        assert "apply-config" not in fake.ops()

    def test_apply_refused_when_the_config_changed_since_preview(self, logged_in_client, monkeypatch, mock_kea):
        fake = self._wire(monkeypatch)
        self._upload(logged_in_client)
        logged_in_client.post("/subnets/import-windows/preview", data=self._review_form())
        # The live config moved underneath the preview (a different admin
        # edit, say) — apply must refuse rather than push a config that
        # was never actually tested against what's live now.
        fake.configs[(1, "dhcp4")] = {"Dhcp4": {**self._EMPTY_DHCP4["Dhcp4"], "valid-lifetime": 9999}}
        r = logged_in_client.post("/subnets/import-windows/apply", follow_redirects=True)
        assert r.status_code == 200
        assert b"changed since you previewed" in r.data
        assert "apply-config" not in fake.ops()

    def test_restart_failure_defers_reservations_until_the_retry_route(self, logged_in_client, monkeypatch, mock_kea):
        from jen.routes import subnets as subnets_mod

        fake = self._wire(monkeypatch)
        fake.responses["service"] = {"ok": False, "error": "systemctl failed", "detail": "unit not found"}
        self._upload(logged_in_client)
        logged_in_client.post("/subnets/import-windows/preview", data=self._review_form())
        r = logged_in_client.post("/subnets/import-windows/apply", follow_redirects=True)
        assert r.status_code == 200
        assert b"did not restart cleanly" in r.data
        assert self._reservation_calls == []  # deferred, not attempted against a stale-config Kea
        assert self._written == {}

        with logged_in_client.session_transaction() as sess:
            token = sess["win_import_token"]
        assert token in subnets_mod._WIN_IMPORT_PLANS  # the plan is kept, not popped

        r2 = logged_in_client.post("/subnets/import-windows/apply-reservations", follow_redirects=True)
        assert r2.status_code == 200
        # LAN has 2 importable reservations (v5.28.0, Q24, F4 — Type
        # "Both" is imported like a plain DHCP reservation now).
        assert len(self._reservation_calls) == 2
        assert 50 in self._written or 52 in self._written
        assert token not in subnets_mod._WIN_IMPORT_PLANS  # now finished and popped

    def test_q203_g2_a_failed_restart_after_the_import_is_a_durable_incident_and_a_restart_that_works_ends_it(
        self, logged_in_client, monkeypatch, mock_kea
    ):
        """Q203 second pass G2: the whole-config write of an import whose restart failed was a flash and an in-session plan state; Servers and Health read Jen's own note."""
        from jen.services import health, kea_changeset

        kea_changeset.acknowledge_recovery()
        try:
            fake = self._wire(monkeypatch)
            fake.responses["service"] = {"ok": False, "error": "systemctl failed", "detail": "unit not found"}
            self._upload(logged_in_client)
            logged_in_client.post("/subnets/import-windows/preview", data=self._review_form())
            logged_in_client.post("/subnets/import-windows/apply", follow_redirects=True)
            mine = [
                i for i in kea_changeset.recovery_incidents(strict=True) if i.get("category") == "config-restart-failed"
            ]
            assert len(mine) == 1 and mine[0]["service"] == "dhcp4" and "import" in mine[0]["summary"], mine
            row = health._direct_socket_recovery({})
            assert row.status == "fail" and "Kea did not restart on a configuration Jen wrote" in row.detail, (
                row.status,
                row.detail,
            )
            # a restart that works (the Servers button) ends it
            monkeypatch.setattr(
                "jen.services.kea_host.service_action", lambda srv, svc, act: {"ok": True, "detail": ""}
            )
            logged_in_client.post(f"/servers/restart/{mine[0]['server_id']}", follow_redirects=True)
            assert not [i for i in kea_changeset.recovery_incidents() if i.get("category") == "config-restart-failed"]
        finally:
            kea_changeset.acknowledge_recovery()

    NOT_RECORDED = "Jen could not record that the daemon is unproved; check it on the host."

    def _failed_restart_import(self, logged_in_client, monkeypatch):
        fake = self._wire(monkeypatch)
        fake.responses["service"] = {"ok": False, "error": "systemctl failed", "detail": "unit not found"}
        self._upload(logged_in_client)
        logged_in_client.post("/subnets/import-windows/preview", data=self._review_form())
        return logged_in_client.post("/subnets/import-windows/apply", follow_redirects=True)

    def test_q204_at7_a_store_that_refuses_the_note_is_said_in_the_flash_and_the_report(
        self, logged_in_client, monkeypatch, mock_kea
    ):
        """Q204 AT7 (M15 = the review's item 3): `import_windows_apply` discarded `record_attention`'s answer; its sibling, the restore, appends this sentence when the store refused. Same sentence, in the flash AND the
        report line; the plan state, the sha, the TTL and the reservation deferral are unchanged."""
        from jen.routes import subnets as subnets_mod
        from jen.services import kea_changeset

        kea_changeset.acknowledge_recovery()
        try:
            monkeypatch.setattr(kea_changeset, "record_attention", lambda *a, **k: False)
            r = self._failed_restart_import(logged_in_client, monkeypatch)
            body = r.get_data(as_text=True)
            assert body.count(self.NOT_RECORDED) >= 2, "the flash and the report line both say it"
            assert "Kea did not restart cleanly" in body
            assert self._reservation_calls == [], "reservations stay deferred"
            plan = list(subnets_mod._WIN_IMPORT_PLANS.values())[
                -1
            ]  # (the registry is module-level and outlives the test: this import is the newest)
            assert plan["state"] == "config_applied_restart_failed" and plan["reservation_rows"]
        finally:
            kea_changeset.acknowledge_recovery()

    def test_q204_at7_a_malformed_store_says_the_same_sentence(self, logged_in_client, monkeypatch, mock_kea):
        from jen.models.user import set_global_setting
        from jen.services import kea_changeset

        kea_changeset.acknowledge_recovery()
        try:
            set_global_setting(kea_changeset.ATTENTION_KEY, '{"incidents": [{}]}')  # a note the strict reader refuses
            r = self._failed_restart_import(logged_in_client, monkeypatch)
            assert self.NOT_RECORDED in r.get_data(as_text=True)
            assert self._reservation_calls == []
        finally:
            kea_changeset.acknowledge_recovery()

    def test_q204_at7_a_recorded_note_adds_no_sentence_and_a_second_failure_refreshes_the_one_incident(
        self, logged_in_client, monkeypatch, mock_kea
    ):
        from jen.services import kea_changeset

        kea_changeset.acknowledge_recovery()
        try:
            r = self._failed_restart_import(logged_in_client, monkeypatch)
            assert self.NOT_RECORDED not in r.get_data(as_text=True)
            mine = [
                i for i in kea_changeset.recovery_incidents(strict=True) if i.get("category") == "config-restart-failed"
            ]
            assert len(mine) == 1
            # a second failed restart of the same daemon is the same trouble: refreshed, never a duplicate
            assert kea_changeset.record_attention(
                mine[0]["server_id"],
                "dhcp4",
                mine[0]["summary"],
                "config-restart-failed",
                server_name=mine[0]["server_name"],
            )
            again = [
                i for i in kea_changeset.recovery_incidents(strict=True) if i.get("category") == "config-restart-failed"
            ]
            assert len(again) == 1
        finally:
            kea_changeset.acknowledge_recovery()

    def test_apply_reservations_right_after_preview_is_refused(self, logged_in_client, monkeypatch, mock_kea):
        """v5.28.1 (Q26, B1) — the retry route only exists for the
        restart-failure state; calling it straight after Preview (before
        Apply has ever run) must refuse, not silently add reservations
        against whatever the live config happens to be."""
        self._wire(monkeypatch)
        self._upload(logged_in_client)
        logged_in_client.post("/subnets/import-windows/preview", data=self._review_form())
        r = logged_in_client.post("/subnets/import-windows/apply-reservations", follow_redirects=True)
        assert r.status_code == 200
        assert b"hasn&#39;t been applied yet" in r.data or b"hasn't been applied yet" in r.data
        assert self._reservation_calls == []
        assert self._written == {}

    def test_apply_reservations_refused_when_the_subnets_are_gone(self, logged_in_client, monkeypatch, mock_kea):
        """v5.28.1 (Q26, B1), and since Q288 (MK) what the retry asks: are the subnets still there? A server whose
        configuration lost them after the apply gets no reservation, and the sentence says so."""
        fake = self._wire(monkeypatch)
        fake.responses["service"] = {"ok": False, "error": "systemctl failed", "detail": "unit not found"}
        self._upload(logged_in_client)
        logged_in_client.post("/subnets/import-windows/preview", data=self._review_form())
        logged_in_client.post("/subnets/import-windows/apply", follow_redirects=True)

        # Something removed the imported subnet from the primary's config after the apply.
        fake.configs[(1, "dhcp4")] = {"Dhcp4": {**self._EMPTY_DHCP4["Dhcp4"], "valid-lifetime": 12345}}

        r = logged_in_client.post("/subnets/import-windows/apply-reservations", follow_redirects=True)
        assert r.status_code == 200
        assert b"no reservation was added" in r.data
        assert self._reservation_calls == []
        assert self._written == {}

    def test_apply_twice_is_refused(self, logged_in_client, monkeypatch, mock_kea):
        """v5.28.1 (Q26, B1) — a second POST to Apply must be refused
        once the plan has moved past "previewed". A successful apply
        pops the plan immediately (nothing left to re-apply against —
        covered by test_apply_without_preview_redirects_to_upload's
        "expired" message for that case); this exercises the other
        surviving state, restart-failure, where the plan is deliberately
        kept around for the reservation retry, not for re-applying."""
        fake = self._wire(monkeypatch)
        fake.responses["service"] = {"ok": False, "error": "systemctl failed", "detail": "unit not found"}
        self._upload(logged_in_client)
        logged_in_client.post("/subnets/import-windows/preview", data=self._review_form())
        logged_in_client.post("/subnets/import-windows/apply", follow_redirects=True)
        first_apply_calls = fake.ops().count("apply-config")

        r2 = logged_in_client.post("/subnets/import-windows/apply", follow_redirects=True)
        assert r2.status_code == 200
        assert b"already written" in r2.data and b"Waiting Imports" in r2.data
        assert fake.ops().count("apply-config") == first_apply_calls


class TestWinDhcpImportWizardRealFixture:
    """v5.28.0 (Q24, F8) — the same upload->review->preview->apply flow
    as TestWinDhcpImportWizard, driven through the sanitized REAL
    Export-DhcpServer export instead of the hand-authored synthetic one
    (two scopes, 57 reservations, 53 importable — see
    win_dhcp_import.py's own module docstring and
    tests/test_win_dhcp_import.py::TestRealExportFixture for the exact
    numbers, computed by running the parser). A standalone class, not a
    subclass of TestWinDhcpImportWizard — its other test methods assume
    the synthetic fixture's scope names/ids and would break under
    this one's overridden _upload/_review_form."""

    _EMPTY_DHCP4 = {"Dhcp4": {"subnet4": [], "client-classes": [], "shared-networks": []}}

    def _wire(self, monkeypatch, dhcp4=None):
        from jen import extensions
        from jen.services import kea as kea_svc
        from jen.services import kea_host
        from tests._kea_host_fakes import FakeHelper

        dhcp4 = dhcp4 if dhcp4 is not None else self._EMPTY_DHCP4
        monkeypatch.setattr(
            extensions, "KEA_SERVERS", [{"id": 1, "name": "Kea A", "ssh_host": "10.0.0.5", "ssh_user": "kea"}]
        )
        monkeypatch.setattr(extensions, "SUBNET_MAP", {})
        monkeypatch.setattr("jen.config.write_subnets_config", lambda m: self._written.update(m))

        reservation_calls = []

        def _fake_kea_command(command, *a, **kw):
            if command == "version-get":
                return {"result": 0, "arguments": {"extended": "3.0.0"}}
            if command == "config-get":
                return {"result": 0, "arguments": dhcp4}
            if command == "reservation-add":
                reservation_calls.append(kw.get("arguments", {}).get("reservation"))
                return {"result": 0, "text": "added"}
            return {"result": 0, "arguments": dhcp4}

        monkeypatch.setattr(kea_svc, "kea_command", _fake_kea_command)
        monkeypatch.setattr(
            kea_svc,
            "get_active_kea_server",
            lambda: {"id": 1, "name": "Kea A", "api_url": "http://x", "api_user": "u", "api_pass": "p"},
        )
        fake = FakeHelper()
        fake.configs[(1, "dhcp4")] = dhcp4
        fake.responses["apply-config"] = {"ok": True, "backup": None}
        fake.responses["service"] = {"ok": True, "unit": "kea-dhcp4-server", "state": "active"}
        fake.responses["test-config"] = {"ok": True}
        monkeypatch.setattr(kea_host, "helper_call", fake.helper_call)
        self._written = {}
        self._reservation_calls = reservation_calls
        return fake

    def _upload(self, client):
        with open(_REAL_FIXTURE_PATH, "rb") as f:
            data = f.read()
        return client.post(
            "/subnets/import-windows",
            data={"xml_file": (io.BytesIO(data), "export.xml")},
            content_type="multipart/form-data",
        )

    def _review_form(self, include=("10.10.10.0", "10.10.30.0")):
        form = {"id_10.10.10.0": "50", "name_10.10.10.0": "LAN", "id_10.10.30.0": "51", "name_10.10.30.0": "IoT"}
        for sid in include:
            form[f"include_{sid}"] = "1"
        return form

    def test_apply_creates_two_subnets_and_53_reservations(self, logged_in_client, monkeypatch, mock_kea):
        fake = self._wire(monkeypatch)
        self._upload(logged_in_client)
        logged_in_client.post("/subnets/import-windows/preview", data=self._review_form())
        r = logged_in_client.post("/subnets/import-windows/apply", follow_redirects=True)
        assert r.status_code == 200

        applied_cfg = fake.payload_for("apply-config")["config"]
        applied_subnets = {s["subnet"] for s in applied_cfg["Dhcp4"]["subnet4"]}
        assert applied_subnets == {"10.10.10.0/23", "10.10.30.0/24"}

        assert len(self._reservation_calls) == 53

        row53 = next(r for r in self._reservation_calls if r["ip-address"] == "10.10.10.53")
        assert "option-data" in row53


class TestTheImportNamesItsWriteTarget:
    """Q219 BI4 (AD4): the import's preview, its confirm dialog and its flashes name the server the import goes to (`first_write_target`: the first server that takes changes) and say "restart it" only
    when that server's write mode is File over SSH - never "the primary Kea server", never a restart promised over a Live API server that is never restarted."""

    def _two(self, monkeypatch, second):
        from jen import extensions

        wizard = TestWinDhcpImportWizard()
        fake = wizard._wire(monkeypatch)
        fake.configs[(2, "dhcp4")] = fake.configs[(1, "dhcp4")]
        monkeypatch.setattr(
            extensions,
            "KEA_SERVERS",
            [
                {"id": 1, "name": "Kea A", "ssh_host": "10.0.0.5", "ssh_user": "kea", "config_transport": "off"},
                {"id": 2, "name": "Kea B", "ssh_host": "10.0.0.6", "ssh_user": "kea", **second},
            ],
        )
        return wizard, fake

    def test_a_file_second_server_is_named_and_restarted_in_the_preview_and_the_dialog(
        self, logged_in_client, monkeypatch, mock_kea
    ):
        wizard, fake = self._two(monkeypatch, {"config_transport": "file"})
        wizard._upload(logged_in_client)
        r = logged_in_client.post("/subnets/import-windows/preview", data=wizard._review_form())
        body = r.data.decode()
        assert r.status_code == 200 and "applied to Kea B" in body, body[:600]
        assert "Apply this import to Kea B, restart it, and add" in body
        assert "primary" not in body.lower().split("<h1")[1].split("</div>")[0]
        assert "Kea A" not in body.split("Preview Import")[1].split("Summary")[0]

    def test_the_apply_names_the_second_server_in_every_line(self, logged_in_client, monkeypatch, mock_kea):
        wizard, fake = self._two(monkeypatch, {"config_transport": "file"})
        wizard._upload(logged_in_client)
        logged_in_client.post("/subnets/import-windows/preview", data=wizard._review_form())
        fake.configs[(2, "dhcp4")] = {"Dhcp4": {**wizard._EMPTY_DHCP4["Dhcp4"], "valid-lifetime": 9999}}
        r = logged_in_client.post("/subnets/import-windows/apply", follow_redirects=True)
        assert b"The Kea config on Kea B changed since you previewed this import" in r.data
        assert b"primary" not in r.data.split(b"changed since you previewed")[0][-200:]

    def test_the_confirm_sentences_follow_the_targets_mode(self):
        from jen.routes import subnets

        target = {"id": 2, "name": "Kea B"}
        assert (
            subnets._import_apply_confirm([target], "file", 3)
            == "Apply this import to Kea B, restart it, and add 3 reservations? This is a live change."
        )
        api_text = subnets._import_apply_confirm([target], "api", 1)
        assert (
            api_text
            == "Apply this import to Kea B live over its API (no restart), and add 1 reservation? This is a live change."
        )
        assert subnets._import_target_name(None) == "the first server that takes changes"

    def test_no_import_line_says_the_primary_server(self):
        import pathlib

        root = pathlib.Path(__file__).resolve().parent.parent
        source = (root / "jen" / "routes" / "subnets.py").read_text(encoding="utf-8")
        start = source.index("def import_windows_apply") if "def import_windows_apply" in source else 0
        for text in (
            source[start:],
            *(
                (root / "templates" / name).read_text(encoding="utf-8")
                for name in ("import_windows_preview.html", "import_windows.html")
            ),
        ):
            assert "primary Kea server" not in text and "the primary server" not in text.replace(
                'never "the primary"', ""
            )


class TestAnImportedReservationsTextOptionInAHostsDatabase:
    """(Q283, E6) Kea's hosts database keeps a reservation option's `data` as written and reads it with no unescape (`pass/q283/e6/FACTS.md`: the escaped
    WDS boot file went to the client with every backslash doubled). The import's database call sends the database form (`dhcp_options.database_form`):
    plain text, or `csv-format` false hex for a text with a comma or a backslash. The configuration-file path keeps the escaped text."""

    BS = chr(92)
    VALUES = {
        "10.0.1.5": f"boot{BS}x64{BS}wdsnbp.com",
        "10.0.1.6": "a,b",
        "10.0.1.7": f"a{BS}b,c",
        "10.0.1.8": "pxelinux.0",
    }

    def _xml(self):
        from xml.sax.saxutils import escape

        rows = "".join(
            f'<Reservation IPAddress="{ip}" ClientId="00-11-22-33-44-{50 + n}" Name="h{n}" Type="Dhcp"><OptionValues>'
            f'<OptionValue OptionId="67"><Value>{escape(value)}</Value></OptionValue></OptionValues></Reservation>'
            for n, (ip, value) in enumerate(self.VALUES.items())
        )
        return (
            '<?xml version="1.0" encoding="utf-8"?><DHCPServer xmlns="http://schemas.microsoft.com/2011/01/DHCP"><IPv4><Scopes>'
            '<Scope ScopeId="10.0.1.0" SubnetMask="255.255.255.0" StartRange="10.0.1.10" EndRange="10.0.1.250" '
            f'LeaseDuration="8.00:00:00" Name="LAN" State="Active"><ExclusionRanges /><Reservations>{rows}</Reservations>'
            "</Scope></Scopes></IPv4><IPv6></IPv6></DHCPServer>"
        ).encode()

    def _apply(self, logged_in_client, monkeypatch):
        wizard = TestWinDhcpImportWizard()
        fake = wizard._wire(monkeypatch)
        logged_in_client.post(
            "/subnets/import-windows",
            data={"xml_file": (io.BytesIO(self._xml()), "export.xml")},
            content_type="multipart/form-data",
        )
        form = {"id_10.0.1.0": "50", "name_10.0.1.0": "LAN", "include_10.0.1.0": "1"}
        assert logged_in_client.post("/subnets/import-windows/preview", data=form).status_code == 200
        r = logged_in_client.post("/subnets/import-windows/apply", follow_redirects=True)
        assert r.status_code == 200
        return wizard, fake

    def test_the_database_gets_the_intended_bytes_and_never_the_escaped_text(
        self, logged_in_client, monkeypatch, mock_kea
    ):
        wizard, _fake = self._apply(logged_in_client, monkeypatch)
        sent = {r["ip-address"]: r for r in wizard._reservation_calls}
        assert set(sent) == set(self.VALUES)
        for ip, value in self.VALUES.items():
            (option,) = [o for o in sent[ip]["option-data"] if o["code"] == 67]
            if self.BS in value or "," in value:
                assert option["csv-format"] is False and bytes.fromhex(option["data"]) == value.encode(), (ip, option)
            else:
                assert option["csv-format"] is True and option["data"] == value, (ip, option)
        # the property of the row: no TEXT entry that reaches the database holds a backslash or a comma
        for r in wizard._reservation_calls:
            for o in r["option-data"]:
                if o["code"] == 67 and o["csv-format"]:
                    assert self.BS not in o["data"] and "," not in o["data"]

    def test_the_configuration_file_gets_the_escaped_text(self, logged_in_client, monkeypatch, mock_kea):
        from jen.services import dhcp_options
        from jen.services.kea_store import host_writes

        got = []
        monkeypatch.setattr(host_writes, "new_goes_to", lambda: host_writes.CONFIG)
        monkeypatch.setattr(host_writes, "config_add", lambda items, summary: (got.extend(items), (True, [], 0))[1])
        wizard, _fake = self._apply(logged_in_client, monkeypatch)
        assert wizard._reservation_calls == [] and len(got) == len(self.VALUES)
        for _subnet, row in got:
            (option,) = [o for o in row["option-data"] if o["code"] == 67]
            assert option["csv-format"] is True
            assert option["data"] == dhcp_options.text_to_kea(self.VALUES[row["ip-address"]])

"""
tests/test_settings_blueprint.py
────────────────────────────────
v5.6.1 — jen/routes/settings.py (2,060 lines) was split into a package
(jen/routes/settings/{alerts,infrastructure,authoring,branding,security,
updates}.py). All modules register on the one `bp`, so every endpoint
stays `settings.<fn>` and every `url_for("settings.…")` keeps resolving.

This is the guard: the full set of registered endpoints, frozen. A
dropped, renamed, or double-registered route fails here.
"""

EXPECTED_ENDPOINTS = {
    "settings.settings",
    "settings.settings_system",
    "settings.grafana_dashboard_json",  # v5.43.0 (Q44)
    "settings.save_update_channel",
    "settings.support_bundle",
    "settings.save_audit_retention",
    "settings.save_config_revision_keep",
    "settings.save_mfa_mode",
    "settings.settings_alerts",
    "settings.save_alert_channel",
    "settings.delete_alert_channel",
    "settings.test_alert_channel",
    "settings.save_alert_template",
    "settings.reset_alert_template",
    "settings.save_alert_global",
    "settings.settings_infrastructure",
    "settings.save_infra_kea",
    "settings.save_infra_kea_db",
    "settings.save_infra_kea6",
    "settings.save_infra_d2",
    "settings.probe_kea",
    # Q212: the per-server card's five routes (jen/routes/settings/kea_transport.py)
    "settings.probe_kea_config",
    "settings.switch_kea_transport",
    "settings.allow_config_write",
    "settings.deny_config_write",
    "settings.config_write_fixed",
    "settings.settle_pending_change",
    "settings.save_kea_logging",  # Q249: the Kea logging card's one route
    "settings.save_kea_store",  # Q266: where Kea's leases are read, by a checked change
    "settings.save_kea_store_hosts",  # Q268: where Kea's reservations are read, by a checked change beside the leases one
    "settings.add_lease_hook",  # Q266: Kea's lease hook, added over the file path
    "settings.setup_direct_socket",  # v5.29.0 (Q29)
    "settings.remove_direct_socket",  # v5.29.0 (Q29)
    "settings.rotate_kea_ca",  # v5.29.0 (Q29)
    "settings.prepare_kea_ca",  # v5.69.0-beta.23 (Q192)
    "settings.discard_prepared_kea_ca",  # v5.69.0-beta.23 (Q192)
    "settings.forget_stale_kea_records",  # v5.69.0-beta.28 (Q197)
    "settings.toggle_ipv6",
    "settings.toggle_investigation_logging",
    "settings.author_kea_config",
    "settings.author_kea_config_preview",
    "settings.author_kea_config_post",
    "settings.check_kea_binaries",
    "settings.check_config_drift_route",
    "settings.install_kea_binary",
    "settings.check_kea_helper",
    "settings.test_legacy_grant",
    "settings.install_kea_helper",
    "settings.remove_legacy_grant",
    "settings.save_infra_jen_db",
    "settings.save_infra_ssh",
    "settings.save_extra_servers",
    "settings.copy_primary_password",
    "settings.save_infra_ddns",
    "settings.save_ha_settings",
    "settings.restart_jen",
    "settings.save_ports",
    "settings.save_metrics_settings",
    "settings.generate_ssh_key",
    "settings.save_session_settings",
    "settings.save_rate_limit",
    "settings.clear_lockouts",
    "settings.save_oidc",
    "settings.upload_cert",
    "settings.remove_cert",
    "settings.upload_favicon",
    "settings.remove_favicon",
    "settings.settings_icons",
    "settings.upload_custom_icon",
    "settings.delete_custom_icon",
    "settings.upload_nav_logo",
    "settings.remove_nav_logo",
    "settings.save_nav_color",
    # v5.55.0 (Q63) — Appearance -> Theme: install default + custom palette.
    "settings.save_theme_default",
    "settings.save_theme_custom",
    "settings.remove_theme_custom",
    # Q265 - Appearance -> Login Page: the sign-in pages' look, saved and reset.
    "settings.save_login_look",
    "settings.reset_login_look",
    "settings.check_update",
    "settings.update_status",
    "settings.self_update",
    # v5.9.0 — Settings IA rework: the new group pages. settings_infrastructure
    # and settings_icons above are now 301 shims to settings_kea / settings_appearance.
    "settings.settings_kea",
    "settings.settings_security",
    "settings.settings_appearance",
}


def _settings_endpoints(app):
    return {r.endpoint for r in app.url_map.iter_rules() if r.endpoint.startswith("settings.")}


class TestSettingsBlueprintSplit:
    def test_every_expected_endpoint_is_registered(self, app):
        got = _settings_endpoints(app)
        assert EXPECTED_ENDPOINTS - got == set(), f"missing after split: {EXPECTED_ENDPOINTS - got}"

    def test_no_unexpected_settings_endpoint(self, app):
        got = _settings_endpoints(app)
        assert got - EXPECTED_ENDPOINTS == set(), f"unexpected endpoint(s): {got - EXPECTED_ENDPOINTS}"

    def test_helpers_still_importable_by_old_path(self):
        # test_kea6 (and its post-split successors) import these from the
        # package root; the __init__ re-exports them from .authoring.
        from jen.routes.settings import _parse_subnet_lines, _subnets_to_lines

        assert callable(_parse_subnet_lines)
        assert callable(_subnets_to_lines)

    def test_landing_route_renders_the_settings_grid(self, logged_in_client, mock_kea):
        """v5.9.0 — /settings is a landing page (a grid of the groups), no
        longer a redirect to the System tab."""
        r = logged_in_client.get("/settings")
        assert r.status_code == 200
        assert b"settings-grid" in r.data

    def test_landing_backup_hint_counts_files_not_contents(self):
        """v5.13.0 — the landing page must not decompress every backup
        just to show 'N backups'; it calls dbexport.backup_count()."""
        import inspect

        from jen.routes.settings import settings
        from jen.services import capabilities

        src = inspect.getsource(settings)
        assert "dbexport.backup_count()" in src
        assert "dbexport.list_backups()" not in src
        # v5.64.0 (Q83) — the same guard, followed to its new home: the landing
        # page reads Kea only through capabilities, whose version-get keeps
        # the 3 s timeout so an unreachable Kea can't stall the page.
        assert "capabilities" in src and "for_primary(" in src
        assert 'kea_command("version-get", server=server, timeout=3)' in inspect.getsource(capabilities._fetch_version)

    def test_a_route_from_each_split_module_responds(self, logged_in_client, mock_kea):
        # one GET route per module, smoke-level.
        import os

        from jen import extensions

        os.makedirs(extensions.ICONS_CUSTOM_DIR, exist_ok=True)
        for path in (
            "/settings/system",
            "/settings/alerts",
            "/settings/kea",
            "/settings/appearance",
            "/settings/security",
        ):
            assert logged_in_client.get(path).status_code == 200, path

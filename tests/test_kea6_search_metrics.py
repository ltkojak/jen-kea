"""
tests/test_kea6_search_metrics.py
─────────────────────────────────
DHCPv6 surfacing in cross-cutting features: global search, the Prometheus /metrics series, and plugin IPv6 notes.

Split out of the monolithic tests/test_kea6.py in v5.6.1.
"""

import configparser
from pathlib import Path

import pytest

from jen import extensions


class TestGlobalSearchV6:
    def test_v6_absent_from_results_when_disabled(self, logged_in_client, monkeypatch, db):
        from jen.models.user import _invalidate_settings_cache

        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "V6LAN", "cidr": "2001:db8::/64", "paired_subnet4_id": None}}
        )
        _invalidate_settings_cache()
        resp = logged_in_client.get("/search?q=findme")
        assert resp.status_code == 200
        assert b"IPv6 Leases" not in resp.data
        assert b"IPv6 Reservations" not in resp.data

    def test_v6_lease_found_when_enabled_superadmin(self, logged_in_client, monkeypatch, db):
        from jen.models.user import _invalidate_settings_cache, set_global_setting

        set_global_setting("ipv6_enabled", "true")
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "V6LAN", "cidr": "2001:db8::/64", "paired_subnet4_id": None}}
        )
        try:
            with db.cursor() as cur:
                cur.execute("DELETE FROM lease6")
                cur.execute(
                    """
                    INSERT INTO lease6 (address, duid, valid_lifetime, expire,
                        subnet_id, pref_lifetime, lease_type, iaid, prefix_len,
                        hostname, hwaddr, state)
                    VALUES (INET6_ATON('2001:db8::99'), %s, 3600, '2037-01-01 00:00:00',
                        1, 1800, 0, 1, 128, 'findable-host', NULL, 0)
                """,
                    (bytes.fromhex("00030001001a2b3c4d5e"),),
                )
            db.commit()
            _invalidate_settings_cache()
            resp = logged_in_client.get("/search?q=findable")
            assert resp.status_code == 200
            assert b"findable-host" in resp.data.replace(b"<mark>", b"").replace(
                b"</mark>", b""
            )  # Q208: the matched text is marked
            assert b"IPv6 Leases" in resp.data
        finally:
            set_global_setting("ipv6_enabled", "false")

    def test_v6_reservation_found_when_enabled(self, logged_in_client, monkeypatch, db):
        from jen.models.user import _invalidate_settings_cache, set_global_setting

        set_global_setting("ipv6_enabled", "true")
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "V6LAN", "cidr": "2001:db8::/64", "paired_subnet4_id": None}}
        )
        try:
            with db.cursor() as cur:
                cur.execute("DELETE FROM ipv6_reservations")
                cur.execute("DELETE FROM hosts WHERE dhcp6_subnet_id IS NOT NULL")
                cur.execute(
                    """
                    INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp6_subnet_id, hostname)
                    VALUES (%s, 1, 1, 'searchable-res')
                """,
                    (bytes.fromhex("00030001aabbccddeeff"),),
                )
                host_id = cur.lastrowid
                cur.execute(
                    """
                    INSERT INTO ipv6_reservations (address, prefix_len, type, dhcp6_iaid, host_id)
                    VALUES (INET6_ATON('2001:db8::50'), 128, 0, 1, %s)
                """,
                    (host_id,),
                )
            db.commit()
            _invalidate_settings_cache()
            resp = logged_in_client.get("/search?q=searchable-res")
            assert resp.status_code == 200
            assert b"searchable-res" in resp.data
            assert b"IPv6 Reservations" in resp.data
        finally:
            set_global_setting("ipv6_enabled", "false")

    def test_unpaired_v6_subnet_hidden_from_restricted_user(self, client, db, monkeypatch):
        """A restricted (non-all_subnets) user must not see results from
        an unpaired v6 subnet — there's no v4 subnet to inherit access
        from, so it's admin/all_subnets-only, not guessed at."""
        from jen.models.user import _invalidate_settings_cache, set_global_setting
        from tests.conftest import restricted_client

        set_global_setting("ipv6_enabled", "true")
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {5: {"name": "Unpaired", "cidr": "2001:db8:5::/64", "paired_subnet4_id": None}}
        )
        try:
            with db.cursor() as cur:
                cur.execute("DELETE FROM lease6")
                cur.execute(
                    """
                    INSERT INTO lease6 (address, duid, valid_lifetime, expire,
                        subnet_id, pref_lifetime, lease_type, iaid, prefix_len,
                        hostname, hwaddr, state)
                    VALUES (INET6_ATON('2001:db8:5::1'), %s, 3600, '2037-01-01 00:00:00',
                        5, 1800, 0, 1, 128, 'v6onlyresult', NULL, 0)
                """,
                    (bytes.fromhex("00030001001a2b3c4d5e"),),
                )
            db.commit()
            _invalidate_settings_cache()
            c, _uid = restricted_client(client, db, allowed_subnets=[1], role="viewer")
            resp = c.get("/search?q=v6onlyresult")
            assert resp.status_code == 200
            # The "IPv6 Leases" card only renders when results.leases6 is
            # non-empty — a reliable signal that avoids the false-positive
            # of the query text itself being echoed in the search box.
            assert b"IPv6 Leases" not in resp.data
        finally:
            set_global_setting("ipv6_enabled", "false")

    def test_paired_v6_subnet_visible_to_user_with_v4_access(self, client, db, monkeypatch):
        from jen.models.user import _invalidate_settings_cache, set_global_setting
        from tests.conftest import restricted_client

        set_global_setting("ipv6_enabled", "true")
        monkeypatch.setattr(extensions, "SUBNET_MAP", {1: {"name": "LAN", "cidr": "192.168.1.0/24"}})
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "LAN6", "cidr": "2001:db8:1::/64", "paired_subnet4_id": 1}}
        )
        try:
            with db.cursor() as cur:
                cur.execute("DELETE FROM lease6")
                cur.execute(
                    """
                    INSERT INTO lease6 (address, duid, valid_lifetime, expire,
                        subnet_id, pref_lifetime, lease_type, iaid, prefix_len,
                        hostname, hwaddr, state)
                    VALUES (INET6_ATON('2001:db8:1::1'), %s, 3600, '2037-01-01 00:00:00',
                        1, 1800, 0, 1, 128, 'paired-visible', NULL, 0)
                """,
                    (bytes.fromhex("00030001001a2b3c4d5e"),),
                )
            db.commit()
            _invalidate_settings_cache()
            c, _uid = restricted_client(client, db, allowed_subnets=[1], role="viewer")
            resp = c.get("/search?q=paired-visible")
            assert resp.status_code == 200
            assert b"paired-visible" in resp.data
        finally:
            set_global_setting("ipv6_enabled", "false")


class TestGlobalSearchV6ReservationsFilterBeforeTheyCap:
    """v5.67.0-beta.17 (Q131) — global search took the first 20 hosts of a v6 subnet and only THEN tested them, so a
    matching reservation that was the 21st host of its subnet was never found (the lease branch above it filtered in
    the reader and capped last). One kea6 predicate now filters every reservation of the subnet, then the list is
    capped at 20."""

    def _seed(self, db, count=25, hostname=lambda i: f"res-host-{i:02d}"):
        with db.cursor() as cur:
            cur.execute("DELETE FROM ipv6_reservations")
            cur.execute("DELETE FROM hosts WHERE dhcp6_subnet_id IS NOT NULL")
            for i in range(count):
                cur.execute(
                    "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp6_subnet_id, hostname) "
                    "VALUES (%s, 1, 1, %s)",
                    (bytes.fromhex("00030001aabbccdd") + bytes([0, i]), hostname(i)),
                )
                host_id = cur.lastrowid
                cur.execute(
                    "INSERT INTO ipv6_reservations (address, prefix_len, type, dhcp6_iaid, host_id) "
                    "VALUES (INET6_ATON(%s), 128, 0, 1, %s)",
                    (f"2001:db8::{i + 1:x}", host_id),
                )
        db.commit()

    def _search(self, logged_in_client, monkeypatch, q):
        from jen.models.user import _invalidate_settings_cache, set_global_setting

        set_global_setting("ipv6_enabled", "true")
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "V6LAN", "cidr": "2001:db8::/64", "paired_subnet4_id": None}}
        )
        try:
            _invalidate_settings_cache()
            resp = logged_in_client.get("/search", query_string={"q": q, "list": "1"})
            assert resp.status_code == 200
            return resp.data.replace(b"<mark>", b"").replace(b"</mark>", b"")  # Q208: the matched text is marked
        finally:
            set_global_setting("ipv6_enabled", "false")

    def test_the_25th_host_of_a_subnet_is_found_by_its_hostname(self, logged_in_client, monkeypatch, db):
        self._seed(db)
        page = self._search(logged_in_client, monkeypatch, "res-host-24")
        assert b"res-host-24" in page, "a matching reservation past the first 20 hosts must be found"
        assert b"res-host-23" not in page

    def test_the_25th_host_is_found_by_its_address_and_by_its_duid(self, logged_in_client, monkeypatch, db):
        self._seed(db)
        assert b"res-host-24" in self._search(logged_in_client, monkeypatch, "2001:db8::19")  # 25 == 0x19
        assert b"res-host-24" in self._search(logged_in_client, monkeypatch, "aabbccdd0018")  # DUID ends 00 18 (24)

    def test_a_search_that_matches_everything_still_shows_at_most_twenty(self, logged_in_client, monkeypatch, db):
        self._seed(db)
        page = self._search(logged_in_client, monkeypatch, "res-host")
        assert b"res-host-19" in page and b"res-host-20" not in page and b"res-host-24" not in page
        assert page.count(b"res-host-") == 20

    def test_the_expanded_spelling_finds_a_reservation_stored_compressed(self, logged_in_client, monkeypatch, db):
        self._seed(db, count=3)
        page = self._search(logged_in_client, monkeypatch, "2001:0db8:0000:0000:0000:0000:0000:0002")
        assert b"res-host-01" in page and b"res-host-00" not in page and b"res-host-02" not in page
        page = self._search(logged_in_client, monkeypatch, "2001:0db8")
        assert b"res-host-00" in page and b"res-host-02" in page

    def test_the_route_filters_through_the_kea6_predicate_before_it_caps(self):
        import inspect

        from jen.routes import search

        src = inspect.getsource(search)
        assert "__kea6._reservation6_matches(h, q)" in src
        assert "get_ipv6_reservations(subnet_id=sid)[:20]" not in src
        assert "matching[:20]" in src


class TestPrometheusMetricsV6:
    @pytest.fixture
    def metrics_open(self, monkeypatch):
        """v5.3.3 — /metrics now defaults to closed (401) without a
        configured metrics_token or explicit metrics_open=true. Every
        test in this class hits /metrics directly and needs to opt
        into the old open behavior to test what it actually intends to
        test — metric content/format, not access control (which has
        its own dedicated tests in test_dashboard.py). Two of these
        five tests didn't fail outright when this changed, since they
        assert specific text is ABSENT, and that's also (trivially,
        uselessly) true of a 401 page — but they were not actually
        testing what they claim to without this fixture."""

        from jen import extensions

        test_cfg = configparser.ConfigParser()
        test_cfg.read_dict({s: dict(extensions.cfg.items(s)) for s in extensions.cfg.sections()})
        if "server" not in test_cfg:
            test_cfg["server"] = {}
        test_cfg["server"]["metrics_open"] = "true"
        monkeypatch.setattr(extensions, "cfg", test_cfg)

    def test_ipv6_enabled_gauge_always_present_even_when_off(self, client, mock_kea, db, metrics_open):
        from jen.models.user import _invalidate_settings_cache

        _invalidate_settings_cache()
        r = client.get("/metrics")
        text = r.data.decode()
        assert "# TYPE jen_ipv6_enabled gauge" in text
        assert "jen_ipv6_enabled 0" in text

    def test_v6_subnet_metrics_absent_when_disabled(self, client, mock_kea, monkeypatch, db, metrics_open):
        from jen.models.user import _invalidate_settings_cache

        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "V6LAN", "cidr": "2001:db8::/64", "paired_subnet4_id": None}}
        )
        _invalidate_settings_cache()
        r = client.get("/metrics")
        text = r.data.decode()
        assert "jen_subnet6_active_leases" not in text
        assert "jen_subnet6_reserved_hosts" not in text
        assert "# TYPE jen_kea6_up" not in text

    def test_v6_subnet_metrics_present_when_enabled_and_configured(
        self, client, mock_kea, monkeypatch, db, metrics_open
    ):
        import jen.services.kea6 as kea6_module
        from jen.models.user import _invalidate_settings_cache, set_global_setting

        set_global_setting("ipv6_enabled", "true")
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "V6LAN", "cidr": "2001:db8::/64", "paired_subnet4_id": None}}
        )
        monkeypatch.setattr(kea6_module, "kea6_up_state", lambda *a, **kw: True)
        try:
            with db.cursor() as cur:
                cur.execute("DELETE FROM lease6")
                cur.execute(
                    """
                    INSERT INTO lease6 (address, duid, valid_lifetime, expire,
                        subnet_id, pref_lifetime, lease_type, iaid, prefix_len,
                        hostname, hwaddr, state)
                    VALUES (INET6_ATON('2001:db8::1'), %s, 3600, '2037-01-01 00:00:00',
                        1, 1800, 0, 1, 128, '', NULL, 0)
                """,
                    (bytes.fromhex("00030001001a2b3c4d5e"),),
                )
            db.commit()
            _invalidate_settings_cache()
            r = client.get("/metrics")
            text = r.data.decode()
            assert "# TYPE jen_subnet6_active_leases gauge" in text
            assert 'jen_subnet6_active_leases{subnet="V6LAN",cidr="2001:db8::/64",type="IA_NA"} 1' in text
            assert "# TYPE jen_subnet6_reserved_hosts gauge" in text
            assert "jen_ipv6_enabled 1" in text
            assert "jen_kea6_up 1" in text
        finally:
            set_global_setting("ipv6_enabled", "false")

    def test_a_v6_subnet_with_no_finite_pool_has_no_pool_sample_and_there_is_no_ratio(
        self, client, mock_kea, monkeypatch, db, metrics_open
    ):
        """(Q278) was `test_no_pool_size_or_utilization_metric_for_v6`: a /64 has no finite pool comparable to v4's, so a v6 subnet whose
        config names none has no pool SAMPLE. The two pool series exist now (their HELP and TYPE print, a sample only for a finite pool:
        `tests/test_q278_health_dash.py::TestMetrics` has one), and the per-server up gauge's too; there is still no utilization ratio."""
        from jen.models.user import _invalidate_settings_cache, set_global_setting

        set_global_setting("ipv6_enabled", "true")
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "V6LAN", "cidr": "2001:db8::/64", "paired_subnet4_id": None}}
        )
        try:
            _invalidate_settings_cache()
            r = client.get("/metrics")
            text = r.data.decode()
            for name in ("jen_subnet6_pool_size", "jen_subnet6_pool_used", "jen_kea6_server_up"):
                assert f"# TYPE {name} gauge" in text
            assert not [
                line
                for line in text.splitlines()
                if line.startswith(("jen_subnet6_pool_size{", "jen_subnet6_pool_used{"))
            ]
            assert "jen_subnet6_utilization_ratio" not in text
        finally:
            set_global_setting("ipv6_enabled", "false")

    def test_v4_metric_families_unaffected_by_v6_addition(self, client, mock_kea, monkeypatch, db, metrics_open):
        """Zero behavior change for the v4 path — every existing metric
        family must still be present and correctly formatted regardless
        of the v6 state."""
        from jen.models.user import _invalidate_settings_cache, set_global_setting

        set_global_setting("ipv6_enabled", "true")
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "V6LAN", "cidr": "2001:db8::/64", "paired_subnet4_id": None}}
        )
        try:
            _invalidate_settings_cache()
            r = client.get("/metrics")
            text = r.data.decode()
            for family in [
                "jen_subnet_active_leases",
                "jen_subnet_reserved_hosts",
                "jen_subnet_pool_size",
                "jen_subnet_utilization_ratio",
                "jen_alerts_sent_total",
                "jen_kea_up",
                "jen_server_up",
            ]:
                assert f"# HELP {family}" in text, f"missing HELP for {family}"
                assert f"# TYPE {family}" in text, f"missing TYPE for {family}"
        finally:
            set_global_setting("ipv6_enabled", "false")


class TestPluginIpv6Notes:
    def test_ipam_template_has_gated_note(self):
        content = Path("plugins/ipam/templates/ipam/index.html").read_text(encoding="utf-8")
        assert "{% if ipv6_enabled %}" in content
        assert "IPv4 addresses only" in content

    def test_network_discovery_template_has_gated_note(self):
        content = Path("plugins/network-discovery/templates/network_discovery/index.html").read_text(encoding="utf-8")
        assert "{% if ipv6_enabled %}" in content
        assert "IPv4 subnets only" in content

    def test_ipam_readme_documents_v4_only_scope(self):
        content = Path("plugins/ipam/README.md").read_text(encoding="utf-8")
        assert "IPv4 only" in content

    def test_network_discovery_readme_documents_v4_only_scope(self):
        content = Path("plugins/network-discovery/README.md").read_text(encoding="utf-8")
        assert "IPv4 only" in content

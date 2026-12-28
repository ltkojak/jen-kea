"""
tests/test_client_route.py
────────────────────────────
v5.63.0 (Q82) — GET /client: identifier resolution end to end (found,
not-found, ambiguous-hostname candidates, subnet-denied), each tab
renders without error, and Trace's gate is enforced the same way the
standalone /tools/trace page enforces it.
"""

import pytest

MAC = "aa:bb:cc:dd:ef:10"
MAC_HEX = "AABBCCDDEF10"
IP = "10.45.0.5"

CFG = {
    "valid-lifetime": 3600,
    "option-data": [{"name": "domain-name-servers", "data": "1.1.1.1"}],
    "subnet4": [{"id": 1, "subnet": "10.45.0.0/24", "pools": [{"pool": "10.45.0.2 - 10.45.0.200"}]}],
}


@pytest.fixture
def stub_config(monkeypatch):
    monkeypatch.setattr("jen.routes.client.dhcp4_config", lambda force=False: CFG)


def _clean(db):
    with db.cursor() as cur:
        cur.execute("DELETE FROM devices WHERE mac=%s", (MAC,))
        cur.execute("DELETE FROM lease4 WHERE HEX(hwaddr)=%s", (MAC_HEX,))
        cur.execute("DELETE FROM hosts WHERE HEX(dhcp_identifier)=%s", (MAC_HEX,))
    db.commit()


@pytest.fixture
def seeded(db):
    _clean(db)
    with db.cursor() as cur:
        cur.execute("INSERT INTO devices (mac, last_ip, last_subnet_id) VALUES (%s, %s, 1)", (MAC, IP))
        cur.execute(
            "INSERT INTO lease4 (address, hwaddr, subnet_id, valid_lifetime, expire, state) VALUES "
            "(inet_aton(%s), UNHEX(%s), 1, 3600, DATE_ADD(NOW(), INTERVAL 1 HOUR), 0)",
            (IP, MAC_HEX),
        )
    db.commit()
    yield
    _clean(db)


class TestNoIdentifier:
    def test_blank_form_renders(self, logged_in_client):
        r = logged_in_client.get("/client")
        assert r.status_code == 200
        assert b"Investigate a client" in r.data


class TestResolution:
    def test_found_mac_shows_tabs(self, logged_in_client, seeded):
        r = logged_in_client.get(f"/client?q={MAC}")
        assert r.status_code == 200
        body = r.data.decode()
        assert MAC in body
        for tab in ("Overview", "Explain", "Trace", "Timeline", "DNS", "Config"):
            assert tab in body

    def test_found_by_ip_resolves_the_holder(self, logged_in_client, seeded):
        r = logged_in_client.get(f"/client?q={IP}")
        assert r.status_code == 200
        assert MAC in r.data.decode()

    def test_not_found_shows_a_message(self, logged_in_client, db):
        _clean(db)
        r = logged_in_client.get("/client?q=aa:bb:cc:dd:ef:99")
        assert r.status_code == 200
        assert b"No client matched" in r.data

    def test_ambiguous_hostname_shows_candidates(self, logged_in_client, db):
        _clean(db)
        other = "aa:bb:cc:dd:ef:11"
        with db.cursor() as cur:
            cur.execute("INSERT INTO devices (mac, last_hostname, last_subnet_id) VALUES (%s, 'dupe-host', 1)", (MAC,))
            cur.execute(
                "INSERT INTO devices (mac, last_hostname, last_subnet_id) VALUES (%s, 'dupe-host', 1)", (other,)
            )
        db.commit()
        try:
            r = logged_in_client.get("/client?q=dupe-host")
            assert r.status_code == 200
            body = r.data.decode()
            assert "More than one client" in body
            assert MAC in body and other in body
        finally:
            with db.cursor() as cur:
                cur.execute("DELETE FROM devices WHERE mac IN (%s, %s)", (MAC, other))
            db.commit()


class TestSubnetRestriction:
    def test_restricted_viewer_outside_the_subnet_is_denied(self, client, db, seeded):
        from tests.conftest import restricted_client

        restricted_client(client, db, allowed_subnets=[999], role="viewer", username="_client_viewer")
        r = client.get(f"/client?q={MAC}")
        assert r.status_code == 200
        body = r.data.decode()
        # v5.65.2 (Q91 c): one answer for "denied" and "not found" - the page is no existence oracle
        assert "No client matched that identifier" in body
        assert "do not have access to this client" not in body
        assert IP not in body

    def test_restricted_viewer_inside_the_subnet_sees_it(self, client, db, seeded):
        from tests.conftest import restricted_client

        restricted_client(client, db, allowed_subnets=[1], role="viewer", username="_client_viewer2")
        r = client.get(f"/client?q={MAC}")
        assert r.status_code == 200
        assert IP in r.data.decode()


class TestTabs:
    def test_overview_tab_lists_leases_and_reservations(self, logged_in_client, seeded):
        r = logged_in_client.get(f"/client?q={MAC}&tab=overview")
        assert IP in r.data.decode()

    def test_explain_tab_embeds_via_htmx(self, logged_in_client, seeded):
        r = logged_in_client.get(f"/client?q={MAC}&tab=explain")
        assert b"hx-get=" in r.data
        assert b"/tools/explain?mac=" in r.data

    def test_timeline_tab_embeds_via_htmx(self, logged_in_client, seeded):
        r = logged_in_client.get(f"/client?q={MAC}&tab=timeline")
        assert b"hx-get=" in r.data
        assert b"/timeline?mac=" in r.data

    def test_trace_tab_embeds_via_htmx_for_an_unrestricted_admin(self, logged_in_client, seeded):
        r = logged_in_client.get(f"/client?q={MAC}&tab=trace")
        assert b"/tools/trace?mac=" in r.data

    def test_trace_tab_refuses_a_restricted_admin(self, client, db, seeded):
        from tests.conftest import restricted_client

        restricted_client(client, db, allowed_subnets=[1], role="admin", username="_client_trace_admin")
        r = client.get(f"/client?q={MAC}&tab=trace")
        assert r.status_code == 200
        assert b"Trace needs admin access to every subnet" in r.data

    def test_dns_tab_with_no_hostname_says_so(self, logged_in_client, seeded):
        r = logged_in_client.get(f"/client?q={MAC}&tab=dns")
        assert b"no named reservation or lease" in r.data

    def test_config_tab_shows_the_evaluation(self, logged_in_client, seeded, stub_config):
        r = logged_in_client.get(f"/client?q={MAC}&tab=config")
        assert r.status_code == 200
        assert b"Effective configuration" in r.data

    def test_an_invalid_tab_falls_back_to_overview(self, logged_in_client, seeded):
        r = logged_in_client.get(f"/client?q={MAC}&tab=nonsense")
        assert r.status_code == 200
        assert IP in r.data.decode()


class TestNavAndRowLinks:
    def test_nav_points_here(self):
        import pathlib

        repo = pathlib.Path(__file__).resolve().parent.parent
        assert '"url": "/client"' in (repo / "jen" / "routes" / "settings" / "nav.py").read_text(encoding="utf-8")

    def test_row_menus_offer_investigate(self):
        import pathlib

        repo = pathlib.Path(__file__).resolve().parent.parent
        # v5.68.0-beta.1 (Q134): the link is written by ONE macro (templates/_investigate.html), which each row
        # template imports and calls; tests/test_investigate_links.py guards every template that prints a MAC
        assert "/client?q=" in (repo / "templates" / "_investigate.html").read_text(encoding="utf-8")
        for name in ("_lease_rows.html", "_reservation_row.html", "_device_rows.html"):
            text = (repo / "templates" / name).read_text(encoding="utf-8")
            assert "import investigate_link" in text and "investigate_link(" in text, name


# ── v5.65.2 (Q91) ────────────────────────────────────────────────────────────

MAC_A = "aa:bb:cc:dd:ef:a1"
MAC_B = "aa:bb:cc:dd:ef:b1"
MAC_B_HEX = "AABBCCDDEFB1"
SHARED = "shared-printer"


@pytest.fixture
def shared_hostname(db):
    """The SAME hostname on a client in allowed subnet A (id 1) and one in denied subnet B (id 2)."""
    with db.cursor() as cur:
        cur.execute("DELETE FROM devices WHERE mac IN (%s, %s)", (MAC_A, MAC_B))
        cur.execute("DELETE FROM lease4 WHERE HEX(hwaddr)=%s", (MAC_B_HEX,))
        cur.execute(
            "INSERT INTO devices (mac, last_hostname, last_ip, last_subnet_id) VALUES "
            "(%s, %s, '10.45.0.21', 1), (%s, %s, '10.77.0.21', 2)",
            (MAC_A, SHARED, MAC_B, SHARED),
        )
        cur.execute(
            "INSERT INTO lease4 (address, hwaddr, subnet_id, valid_lifetime, expire, state, hostname) VALUES "
            "(inet_aton('10.77.0.21'), UNHEX(%s), 2, 3600, DATE_ADD(NOW(), INTERVAL 1 HOUR), 0, %s)",
            (MAC_B_HEX, SHARED),
        )
    db.commit()
    yield
    with db.cursor() as cur:
        cur.execute("DELETE FROM devices WHERE mac IN (%s, %s)", (MAC_A, MAC_B))
        cur.execute("DELETE FROM lease4 WHERE HEX(hwaddr)=%s", (MAC_B_HEX,))
    db.commit()


class TestAmbiguousHostnameIsJudgedPerCandidate:
    """The B MAC must be absent for the caller scoped to A and present for an unrestricted one
    (Q91 a / a-prime): the candidates list is `view.candidates`, each judged like a subject."""

    def test_unrestricted_caller_sees_both_candidates(self, logged_in_client, shared_hostname):
        body = logged_in_client.get(f"/client?q={SHARED}").data.decode()
        assert "More than one client" in body
        assert MAC_A in body and MAC_B in body

    def test_scoped_caller_never_sees_the_b_mac(self, client, db, shared_hostname):
        from tests.conftest import restricted_client

        restricted_client(client, db, allowed_subnets=[1], role="admin", username="_client_shared_a")
        r = client.get(f"/client?q={SHARED}")
        body = r.data.decode()
        assert r.status_code == 200
        assert MAC_B not in body and "10.77.0.21" not in body
        # the one client the caller CAN see resolves straight to it, so it is not "ambiguous" at all
        assert MAC_A in body and "More than one client" not in body

    def test_a_hostname_that_exists_only_in_b_reads_as_not_found(self, client, db):
        from tests.conftest import restricted_client

        with db.cursor() as cur:
            cur.execute("DELETE FROM devices WHERE mac=%s", (MAC_B,))
            cur.execute(
                "INSERT INTO devices (mac, last_hostname, last_subnet_id) VALUES (%s, 'only-in-b', 2)", (MAC_B,)
            )
        db.commit()
        try:
            restricted_client(client, db, allowed_subnets=[1], role="viewer", username="_client_only_b")
            body = client.get("/client?q=only-in-b").data.decode()
            assert "No client matched that identifier" in body and MAC_B not in body
        finally:
            with db.cursor() as cur:
                cur.execute("DELETE FROM devices WHERE mac=%s", (MAC_B,))
            db.commit()

    def test_the_template_renders_only_view_candidates(self):
        import pathlib

        text = (pathlib.Path(__file__).resolve().parent.parent / "templates" / "client.html").read_text(
            encoding="utf-8"
        )
        assert "subject.candidates" not in text and "view.candidates" in text


class TestNoSubnetGuess:
    """Q91 f: the Config and Explain tabs never evaluate an arbitrary subnet."""

    def test_a_device_only_client_gets_a_picker_and_no_evaluation(self, logged_in_client, db, stub_config):
        _clean(db)
        with db.cursor() as cur:
            cur.execute("INSERT INTO devices (mac, last_hostname) VALUES (%s, 'no-subnet-host')", (MAC,))
        db.commit()
        try:
            for tab in ("config", "explain"):
                body = logged_in_client.get(f"/client?q={MAC}&tab={tab}").data.decode()
                assert 'name="subnet"' in body and "Which subnet should this be evaluated against" in body
                assert "Effective configuration" not in body and "hx-get=" not in body
        finally:
            _clean(db)

    def test_choosing_a_subnet_evaluates_it_and_says_it_was_chosen(self, logged_in_client, db, stub_config):
        _clean(db)
        with db.cursor() as cur:
            cur.execute("INSERT INTO devices (mac, last_hostname) VALUES (%s, 'no-subnet-host')", (MAC,))
        db.commit()
        try:
            body = logged_in_client.get(f"/client?q={MAC}&tab=config&subnet=1").data.decode()
            assert "Effective configuration" in body and "chosen" in body
        finally:
            _clean(db)

    def test_the_picker_lists_only_accessible_subnets(self, client, db, stub_config, monkeypatch):
        from jen import extensions
        from tests.conftest import restricted_client

        monkeypatch.setattr(
            extensions,
            "SUBNET_MAP",
            {1: {"name": "Alpha-A", "cidr": "10.45.0.0/24"}, 2: {"name": "ZZ-Bravo-B", "cidr": "10.77.0.0/24"}},
        )
        _clean(db)
        with db.cursor() as cur:
            cur.execute("INSERT INTO devices (mac, last_hostname, last_subnet_id) VALUES (%s, 'h', 1)", (MAC,))
        db.commit()
        try:
            restricted_client(client, db, allowed_subnets=[1], role="admin", username="_client_picker")
            body = client.get(f"/client?q={MAC}&tab=config").data.decode()
            assert "ZZ-Bravo-B" not in body
        finally:
            _clean(db)

    def test_a_lease_still_fixes_the_subnet_without_a_picker(self, logged_in_client, seeded, stub_config):
        body = logged_in_client.get(f"/client?q={MAC}&tab=config").data.decode()
        assert "Effective configuration" in body and "from the current lease" in body
        assert "Which subnet should this be evaluated against" not in body


class TestSearchBoxHonesty:
    def test_the_box_names_every_kind_of_identifier_it_takes(self, logged_in_client):
        # v5.68.0-beta.1 (Q134 b): it takes IPv6 addresses and DUIDs now, so the label says so
        body = logged_in_client.get("/client").data.decode()
        assert "MAC, IP address, DUID or hostname" in body

    def test_an_ipv6_address_with_ipv6_off_is_answered_not_reported_as_no_match(self, logged_in_client):
        body = logged_in_client.get("/client?q=2001:db8::10").data.decode()
        assert "IPv6 is turned off in Jen" in body and "No client matched" not in body

    def test_a_duid_with_ipv6_off_is_answered_too(self, logged_in_client):
        body = logged_in_client.get("/client?q=duid:00010001aabbccddeeff0011").data.decode()
        assert "IPv6 is turned off in Jen" in body and "No client matched" not in body


class TestAlertLine:
    def test_the_matcher_is_word_bounded(self):
        from jen.routes.client import _alert_matcher

        m = _alert_matcher("", "10.0.0.5")
        assert m.search("lease 10.0.0.5 renewed") and m.search("10.0.0.5")
        assert not m.search("lease 10.0.0.50 renewed") and not m.search("host 110.0.0.5") and not m.search("10.0.0.5.7")
        mm = _alert_matcher("aa:bb:cc:dd:ef:10", "")
        assert mm.search("client AA:BB:CC:DD:EF:10 seen") and not mm.search("aa:bb:cc:dd:ef:100")

    def test_no_identifier_no_matcher(self):
        from jen.routes.client import _alert_matcher

        assert _alert_matcher("", "") is None

    def test_the_alert_line_is_judged_on_the_client_and_never_shows_the_message(self, client, db, seeded):
        from tests.conftest import restricted_client

        with db.cursor() as cur:
            cur.execute("DELETE FROM alert_log WHERE message LIKE %s", (f"%{IP}%",))
            cur.execute(
                "INSERT INTO alert_log (channel_type, alert_type, message, status) VALUES "
                "('telegram', 'zz_marker_alert', %s, 'sent'), ('telegram', 'zz_neighbor_alert', %s, 'sent')",
                (f"lease {IP} renewed", "lease 10.45.0.55 renewed"),
            )
        db.commit()
        try:
            # v5.68.0-beta.1 (Q134 d): alert_log rows carry no subnet, so the line is judged on the CLIENT. A caller
            # scoped to the client's own subnet sees the alert about their client (type, status, time) - not its message
            restricted_client(client, db, allowed_subnets=[1], role="viewer", username="_client_alert_viewer")
            scoped = client.get(f"/client?q={MAC}").data
            assert b"zz_marker_alert" in scoped and b"zz_neighbor_alert" not in scoped
            assert f"lease {IP} renewed".encode() not in scoped
            # a caller with no access to the client's subnet gets no client at all, so no alert line either
            nobody = client.application.test_client()
            restricted_client(nobody, db, allowed_subnets=[999], role="viewer", username="_client_alert_nobody")
            assert b"zz_marker_alert" not in nobody.get(f"/client?q={MAC}").data
            admin = client.application.test_client()
            restricted_client(admin, db, allowed_subnets=None, role="admin", username="_client_alert_admin")
            body = admin.get(f"/client?q={MAC}").data
            assert b"zz_marker_alert" in body and b"zz_neighbor_alert" not in body
        finally:
            with db.cursor() as cur:
                cur.execute("DELETE FROM alert_log WHERE alert_type IN ('zz_marker_alert', 'zz_neighbor_alert')")
            db.commit()


class TestAGlobalReservationOnlyClientIsFindable:
    """v5.65.8 (Q97 f) kept a reservation with no subnet for every caller; Q288 (MX, the maintainer's decision) gives its holder only to an account with every
    subnet. A client known ONLY by one is still findable by such an account (the view gate asks for more than a subnet id), and a limited one gets nothing of it."""

    G_MAC, G_HEX, G_HOST = "aa:bb:cc:dd:ef:20", "AABBCCDDEF20", "q97-global-only"

    def _seed(self, db):
        self._clean(db)
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
                "VALUES (UNHEX(%s), 0, 0, INET_ATON('10.45.9.20'), %s)",
                (self.G_HEX, self.G_HOST),
            )
        db.commit()

    def _clean(self, db):
        with db.cursor() as cur:
            cur.execute("DELETE FROM hosts WHERE HEX(dhcp_identifier)=%s", (self.G_HEX,))
            cur.execute("DELETE FROM devices WHERE mac=%s", (self.G_MAC,))
        db.commit()

    @pytest.mark.parametrize("by", ["mac", "hostname"])
    def test_a_restricted_viewer_gets_nothing_of_it(self, client, db, by):
        from tests.conftest import restricted_client

        self._seed(db)
        try:
            restricted_client(client, db, allowed_subnets=[1], role="viewer", username=f"_client_global_{by}")
            q = self.G_MAC if by == "mac" else self.G_HOST
            r = client.get(f"/client?q={q}")
            assert r.status_code == 200
            body = r.get_data(as_text=True)
            assert "10.45.9.20" not in body
            assert (self.G_HOST if by == "mac" else self.G_MAC) not in body, "neither the holder's name nor its MAC"
        finally:
            self._clean(db)

    @pytest.mark.parametrize("by", ["mac", "hostname"])
    def test_an_account_with_every_subnet_finds_it(self, logged_in_client, db, by):
        self._seed(db)
        try:
            r = logged_in_client.get(f"/client?q={self.G_MAC if by == 'mac' else self.G_HOST}")
            body = r.get_data(as_text=True)
            assert r.status_code == 200 and self.G_MAC in body and "10.45.9.20" in body
        finally:
            self._clean(db)


# ── v5.68.0-beta.2 (Q135): the Explain tab's inputs and the Overview's one line ───────────────────────────────────────


class TestExplainTabInputs:
    def test_the_embedded_explain_fetch_carries_the_identifier_and_what_was_typed(
        self, logged_in_client, seeded, stub_config
    ):
        body = logged_in_client.get(f"/client?q={MAC}&tab=explain&hostname=h1&vendor_class=Acme&auto=0").data.decode()
        assert "/tools/explain?" in body
        for part in ("mac=", "subnet=1", "embed_q=", "hostname=h1", "vendor_class=Acme", "auto=0"):
            assert part in body, part

    def test_an_input_the_form_does_not_know_is_not_forwarded(self, logged_in_client, seeded, stub_config):
        body = logged_in_client.get(f"/client?q={MAC}&tab=explain&bogus=1&hostname=h1").data.decode()
        assert "bogus" not in body

    def test_the_config_tab_evaluates_with_the_typed_inputs(self, logged_in_client, seeded, stub_config):
        body = logged_in_client.get(f"/client?q={MAC}&tab=config&vendor_class=Acme").data.decode()
        assert "Effective configuration" in body


class TestTheOverviewLine:
    def test_it_says_what_kea_would_do_and_links_to_why(self, logged_in_client, seeded, stub_config):
        body = logged_in_client.get(f"/client?q={MAC}&tab=overview").data.decode()
        assert "What Kea would do:" in body and "Would keep its current lease, 10.45.0.5." in body
        assert "tab=explain" in body

    def test_it_is_absent_when_kea_does_not_answer(self, logged_in_client, seeded, monkeypatch):
        monkeypatch.setattr("jen.routes.client.dhcp4_config", lambda force=False: None)
        assert "What Kea would do:" not in logged_in_client.get(f"/client?q={MAC}&tab=overview").data.decode()

    def test_it_is_absent_when_no_subnet_is_fixed(self, logged_in_client, db, stub_config):
        _clean(db)
        with db.cursor() as cur:
            cur.execute("INSERT INTO devices (mac, last_ip) VALUES (%s, %s)", (MAC, IP))
        db.commit()
        try:
            assert "What Kea would do:" not in logged_in_client.get(f"/client?q={MAC}&tab=overview").data.decode()
        finally:
            _clean(db)

    def test_a_failure_in_the_evaluation_never_breaks_the_page(
        self, logged_in_client, seeded, stub_config, monkeypatch
    ):
        def boom(*a, **k):
            raise RuntimeError("explain exploded")

        monkeypatch.setattr("jen.routes.client._explain_run", boom)
        r = logged_in_client.get(f"/client?q={MAC}&tab=overview")
        assert r.status_code == 200 and "What Kea would do:" not in r.data.decode()

    def test_a_scoped_user_gets_it_for_their_own_subnet(self, client, db, seeded, stub_config):
        from tests.conftest import restricted_client

        restricted_client(client, db, allowed_subnets=[1], role="viewer", username="_overview_line_viewer")
        assert "What Kea would do:" in client.get(f"/client?q={MAC}&tab=overview").data.decode()

    def test_the_overview_never_pays_for_a_log_round_trip(self, logged_in_client, seeded, stub_config, monkeypatch):
        seen = []

        def read_log(mac, *, allowed, fetch=True):
            seen.append(fetch)
            return {"classes": None, "query": None, "cid": None, "state": "not-fetched", "message": ""}

        monkeypatch.setattr("jen.services.explain_context.read_log", read_log)
        logged_in_client.get(f"/client?q={MAC}&tab=overview")
        assert seen and not any(seen), "the Overview asks for a log read only if one is already cached"

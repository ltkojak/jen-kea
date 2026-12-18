"""
tests/test_kea6_reservations.py
───────────────────────────────
DHCPv6 host reservations: the door's `reservations6()` (it was `kea6.get_ipv6_reservations()` until Q278), DUID normalization, the add/delete routes, and the v6 Reservations view.

Split out of the monolithic tests/test_kea6.py in v5.6.1.

(Q277) `kea6.add_v6_reservation` and `kea6.delete_v6_reservation` are gone: the writes are `kea_store.host6_writes`, whose commands (always
`operation-target: database`) are in `tests/test_q277_host6.py` and, through the pages, `tests/test_q277_page.py`. The two routes below are
driven against a kea-dhcp6 stand-in that answers the commands as a real one was measured to.
"""

import ipaddress

import pytest

from jen import extensions
from jen.services.kea_store import Scope
from tests._kea_hosts6_standin import Kea6WithHosts


def _hosts6(subnet_id=None):
    """(Q278) What `kea6.get_ipv6_reservations` answered (it had no caller but tests): the door's rows of one subnet, or of every subnet."""
    from jen.services import kea_store

    rows = kea_store.reservations6(scope=Scope.ALL, complete=True).rows
    return [row for row in rows if subnet_id is None or row["subnet_id"] == subnet_id]


class TestGetIpv6Reservations:
    def _insert_host_with_reservations(
        self, db, host_id_var="h1", duid=b"\x00\x03\x00\x01\x00\x1a\x2b\x3c\x4d\x5e", subnet_id=1, reservations=()
    ):
        with db.cursor() as cur:
            cur.execute(
                """
                INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type,
                    dhcp6_subnet_id, hostname)
                VALUES (%s, 1, %s, %s)
            """,
                (duid, subnet_id, f"host-{host_id_var}"),
            )
            host_id = cur.lastrowid
            for res in reservations:
                cur.execute(
                    """
                    INSERT INTO ipv6_reservations (address, prefix_len, type,
                        dhcp6_iaid, host_id)
                    VALUES (%(address)s, %(prefix_len)s, %(type)s, %(iaid)s, %(host_id)s)
                """,
                    {**res, "address": ipaddress.IPv6Address(res["address"]).packed, "host_id": host_id},
                )
        db.commit()
        return host_id

    def test_host_with_address_and_prefix_reservation(self, db, monkeypatch):
        """The core one-to-many case the plan calls out: a single device
        holding BOTH an IA_NA (address) and an IA_PD (delegated prefix)
        reservation at once."""
        import jen.models.db as db_mod

        monkeypatch.setattr(db_mod, "get_kea6_db", lambda: db)
        monkeypatch.setattr(db, "close", lambda: None)
        with db.cursor() as cur:
            cur.execute("DELETE FROM ipv6_reservations")
            cur.execute("DELETE FROM hosts WHERE dhcp6_subnet_id IS NOT NULL")
        db.commit()
        self._insert_host_with_reservations(
            db,
            subnet_id=1,
            reservations=[
                {"address": "2001:db8:1::10", "prefix_len": 128, "type": 0, "iaid": 1},
                {"address": "2001:db8:1:1000::", "prefix_len": 56, "type": 2, "iaid": 2},
            ],
        )
        results = _hosts6(subnet_id=1)
        assert len(results) == 1
        host = results[0]
        assert len(host["reservations"]) == 2
        types = {r["type_name"] for r in host["reservations"]}
        assert types == {"IA_NA", "IA_PD"}

    def test_filters_by_v6_subnet_not_v4(self, db, monkeypatch):
        """dhcp6_subnet_id and dhcp4_subnet_id are independent columns on
        the same hosts row — filtering must use the v6 one only."""
        import jen.models.db as db_mod

        monkeypatch.setattr(db_mod, "get_kea6_db", lambda: db)
        monkeypatch.setattr(db, "close", lambda: None)
        with db.cursor() as cur:
            cur.execute("DELETE FROM ipv6_reservations")
            cur.execute("DELETE FROM hosts WHERE dhcp6_subnet_id IS NOT NULL OR dhcp4_subnet_id IS NOT NULL")
            # A host with a v4-only reservation (dhcp6_subnet_id NULL) must
            # never appear in v6 results.
            cur.execute(
                """
                INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type,
                    dhcp4_subnet_id, dhcp6_subnet_id, hostname)
                VALUES (%s, 0, 1, NULL, 'v4-only-host')
            """,
                (b"\xaa\xbb\xcc\xdd\xee\xff",),
            )
        db.commit()
        self._insert_host_with_reservations(
            db,
            subnet_id=1,
            reservations=[{"address": "2001:db8:1::20", "prefix_len": 128, "type": 0, "iaid": 1}],
        )
        results = _hosts6(subnet_id=1)
        assert len(results) == 1
        assert results[0]["hostname"] == "host-h1"

    def test_no_reservations_table_rows_for_unreferenced_host(self, db, monkeypatch):
        import jen.models.db as db_mod

        monkeypatch.setattr(db_mod, "get_kea6_db", lambda: db)
        monkeypatch.setattr(db, "close", lambda: None)
        with db.cursor() as cur:
            cur.execute("DELETE FROM ipv6_reservations")
            cur.execute("DELETE FROM hosts WHERE dhcp6_subnet_id IS NOT NULL")
        db.commit()
        self._insert_host_with_reservations(db, subnet_id=3, reservations=[])
        results = _hosts6(subnet_id=3)
        assert len(results) == 1
        assert results[0]["reservations"] == []


class TestNormalizeDuid:
    def test_bare_hex_normalizes_to_colon_separated(self):
        from jen.services.kea6 import normalize_duid

        assert normalize_duid("00030001001a2b3c4d5e") == "00:03:00:01:00:1a:2b:3c:4d:5e"

    def test_already_colon_separated_passthrough(self):
        from jen.services.kea6 import normalize_duid

        assert normalize_duid("00:03:00:01:00:1a:2b:3c:4d:5e") == "00:03:00:01:00:1a:2b:3c:4d:5e"

    def test_uppercase_normalized_to_lowercase(self):
        from jen.services.kea6 import normalize_duid

        assert normalize_duid("00:03:00:01:AA:BB:CC:DD:EE:FF") == "00:03:00:01:aa:bb:cc:dd:ee:ff"

    def test_odd_length_hex_rejected(self):
        from jen.services.kea6 import normalize_duid

        with pytest.raises(ValueError):
            normalize_duid("0003000")

    def test_non_hex_rejected(self):
        from jen.services.kea6 import normalize_duid

        with pytest.raises(ValueError):
            normalize_duid("zzzz")

    def test_empty_rejected(self):
        from jen.services.kea6 import normalize_duid

        with pytest.raises(ValueError):
            normalize_duid("")


@pytest.fixture
def kea_dhcp6(monkeypatch):
    """(Q277) A kea-dhcp6 with a hosts database and no reservation in it, asked through the door's API engine; `.database` is what a Kea has stored."""
    from jen.services import kea, kea_store
    from jen.services.kea_store import host6

    server = {"id": 1, "name": "kea-1"}
    stand_in = Kea6WithHosts({"subnet6": [{"id": 1, "subnet": "2001:db8::/64"}]}, [])
    monkeypatch.setattr(kea, "kea_command", stand_in)
    monkeypatch.setattr(kea, "get_active_kea_server", lambda: server)
    monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
    monkeypatch.setattr(extensions, "KEA6_DB_HOST", "")
    monkeypatch.setattr(extensions, "KEA6_DB_WITHHELD", "")
    monkeypatch.setattr(kea_store, "_current_lease6_by_address", lambda scope: {})
    host6.drop6()
    yield stand_in
    host6.drop6()


@pytest.mark.usefixtures("ipv6_flag_on")
class TestAddReservation6Route:
    def test_requires_admin(self, client, db):
        from tests.conftest import restricted_client

        c, _uid = restricted_client(client, db, allowed_subnets=[], role="viewer")
        resp = c.get("/reservations/add6", follow_redirects=False)
        assert resp.status_code == 302

    def test_redirects_when_no_v6_subnets(self, logged_in_client, monkeypatch):
        monkeypatch.setattr(extensions, "SUBNET6_MAP", {})
        resp = logged_in_client.get("/reservations/add6", follow_redirects=False)
        assert resp.status_code == 302

    def test_no_subnet_id_opens_on_the_placeholder_not_the_first_option(self, logged_in_client, monkeypatch):
        """v5.66.0-beta.8 (Q110) — same placeholder treatment as the v4 form."""
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "V6LAN", "cidr": "2001:db8::/64", "paired_subnet4_id": None}}
        )
        resp = logged_in_client.get("/reservations/add6")
        assert resp.status_code == 200
        body = resp.data.decode()
        start = body.index('name="subnet_id"')
        select = body[start : body.index("</select>", start)]
        assert 'value="" selected' in select and "disabled" in select
        assert '<option value="1" selected' not in select

    def test_post_success_redirects_to_v6_reservations(self, logged_in_client, monkeypatch, kea_dhcp6):
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "V6LAN", "cidr": "2001:db8::/64", "paired_subnet4_id": None}}
        )
        resp = logged_in_client.post(
            "/reservations/add6",
            data={
                "subnet_id": "1",
                "duid": "00030001aabbccddeeff",
                "hostname": "my-host",
                "address": "2001:db8::10",
            },
            follow_redirects=False,
        )
        assert resp.status_code == 302
        assert "view=v6" in resp.headers["Location"]
        # (Q277) the command is kea-dhcp6's own, aimed at its hosts database
        sent = kea_dhcp6.sent("reservation-add")
        assert len(sent) == 1 and sent[0]["operation-target"] == "database"
        assert sent[0]["reservation"]["duid"] == "00:03:00:01:aa:bb:cc:dd:ee:ff"
        assert sent[0]["reservation"]["ip-addresses"] == ["2001:db8::10"]

    def test_post_rejects_invalid_subnet(self, logged_in_client, monkeypatch):
        """v5.66.0-beta.8 (Q110) — a failed v6 POST re-renders the form directly (400), the
        same treatment the v4 form got, and checks the CALLER's accessible map now, not the
        whole SUBNET6_MAP (ARCHITECTURE §2 — the v6 route had never checked this before)."""
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "V6LAN", "cidr": "2001:db8::/64", "paired_subnet4_id": None}}
        )
        resp = logged_in_client.post(
            "/reservations/add6",
            data={
                "subnet_id": "999",
                "duid": "00030001aabbccddeeff",
                "address": "2001:db8::10",
            },
        )
        assert resp.status_code == 400
        assert b"Subnet not found." in resp.data  # v5.69.0-beta.2 (Q171 fixup, G8)

    def test_post_rejects_missing_address_and_prefix(self, logged_in_client, monkeypatch):
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "V6LAN", "cidr": "2001:db8::/64", "paired_subnet4_id": None}}
        )
        resp = logged_in_client.post(
            "/reservations/add6",
            data={
                "subnet_id": "1",
                "duid": "00030001aabbccddeeff",
            },
        )
        assert resp.status_code == 400
        assert b"Specify an address" in resp.data

    def test_post_rejects_invalid_duid(self, logged_in_client, monkeypatch):
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "V6LAN", "cidr": "2001:db8::/64", "paired_subnet4_id": None}}
        )
        resp = logged_in_client.post(
            "/reservations/add6",
            data={
                "subnet_id": "1",
                "duid": "not-hex-zz",
                "address": "2001:db8::10",
            },
        )
        assert resp.status_code == 400
        assert b"DUID" in resp.data

    def test_kea_failure_surfaces_error_and_stays_on_form(self, logged_in_client, monkeypatch, kea_dhcp6):
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "V6LAN", "cidr": "2001:db8::/64", "paired_subnet4_id": None}}
        )
        kea_dhcp6.fail["reservation-add"] = {"result": 1, "text": "duplicate reservation"}
        resp = logged_in_client.post(
            "/reservations/add6",
            data={
                "subnet_id": "1",
                "duid": "00030001aabbccddeeff",
                "address": "2001:db8::10",
            },
        )
        assert resp.status_code == 400
        assert b"duplicate reservation" in resp.data

    def test_missing_subnet_id_is_refused_not_defaulted(self, logged_in_client, monkeypatch):
        """v5.66.0-beta.8 (Q110) — the old code defaulted a missing subnet_id to 0; an untouched
        form (the placeholder is never actually selectable) is refused instead."""
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "V6LAN", "cidr": "2001:db8::/64", "paired_subnet4_id": None}}
        )
        resp = logged_in_client.post(
            "/reservations/add6",
            data={"subnet_id": "", "duid": "00030001aabbccddeeff", "address": "2001:db8::10"},
        )
        assert resp.status_code == 400
        assert b"choose a subnet" in resp.data.lower()

    def test_a_failed_post_keeps_every_field(self, logged_in_client, monkeypatch):
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "V6LAN", "cidr": "2001:db8::/64", "paired_subnet4_id": None}}
        )
        resp = logged_in_client.post(
            "/reservations/add6",
            data={
                "subnet_id": "1",
                "duid": "not-hex-zz",
                "hostname": "my-host",
                "address": "2001:db8::10",
                "prefix": "2001:db8:1:1000::",
                "prefix_len": "56",
            },
        )
        assert resp.status_code == 400
        body = resp.data.decode()
        assert 'value="my-host"' in body
        assert ">2001:db8::10</textarea>" in body  # (Q277) the addresses are a box of their own
        assert 'value="2001:db8:1:1000::"' in body
        assert 'value="56"' in body
        assert '<option value="1" selected' in body


@pytest.mark.usefixtures("ipv6_flag_on")
class TestDeleteReservation6Route:
    def test_requires_admin(self, client, db):
        from tests.conftest import restricted_client

        c, _uid = restricted_client(client, db, allowed_subnets=[], role="viewer")
        resp = c.post("/reservations/delete6", data={"subnet_id": "1", "duid": "aabbcc"}, follow_redirects=False)
        assert resp.status_code == 302

    def test_success_calls_kea6_delete(self, logged_in_client, monkeypatch, kea_dhcp6):
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "V6LAN", "cidr": "2001:db8::/64", "paired_subnet4_id": None}}
        )
        kea_dhcp6.database.append(
            {"subnet-id": 1, "duid": "00:03:00:01:aa:bb:cc:dd:ee:ff", "ip-addresses": ["2001:db8::10"]}
        )
        resp = logged_in_client.post(
            "/reservations/delete6",
            data={
                "subnet_id": "1",
                "duid": "00030001aabbccddeeff",
            },
            follow_redirects=False,
        )
        assert resp.status_code == 302
        sent = kea_dhcp6.sent("reservation-del")
        assert len(sent) == 1
        assert sent[0]["subnet-id"] == 1 and sent[0]["identifier-type"] == "duid"
        assert sent[0]["identifier"] == "00:03:00:01:aa:bb:cc:dd:ee:ff" and sent[0]["operation-target"] == "database"
        assert kea_dhcp6.database == []


class TestReservationsV6View:
    def _insert_host_with_reservations(
        self, db, duid=b"\x00\x03\x00\x01\x00\x1a\x2b\x3c\x4d\x5e", subnet_id=1, hostname="v6-host", reservations=()
    ):
        with db.cursor() as cur:
            cur.execute(
                """
                INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type,
                    dhcp6_subnet_id, hostname)
                VALUES (%s, 1, %s, %s)
            """,
                (duid, subnet_id, hostname),
            )
            host_id = cur.lastrowid
            for res in reservations:
                cur.execute(
                    """
                    INSERT INTO ipv6_reservations (address, prefix_len, type,
                        dhcp6_iaid, host_id)
                    VALUES (%(address)s, %(prefix_len)s, %(type)s, %(iaid)s, %(host_id)s)
                """,
                    {**res, "address": ipaddress.IPv6Address(res["address"]).packed, "host_id": host_id},
                )
        db.commit()
        return host_id

    def test_segmented_control_absent_when_disabled(self, logged_in_client, monkeypatch, db):
        from jen.models.user import _invalidate_settings_cache

        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "V6LAN", "cidr": "2001:db8::/64", "paired_subnet4_id": None}}
        )
        _invalidate_settings_cache()
        resp = logged_in_client.get("/reservations")
        assert resp.status_code == 200
        assert b"segmented-control" not in resp.data

    @pytest.mark.usefixtures("ipv6_flag_on")
    def test_v6_view_redirects_when_no_v6_subnets(self, logged_in_client, monkeypatch, db):
        monkeypatch.setattr(extensions, "SUBNET6_MAP", {})
        resp = logged_in_client.get("/reservations?view=v6", follow_redirects=False)
        assert resp.status_code == 302

    @pytest.mark.usefixtures("ipv6_flag_on")
    def test_v6_view_renders_one_to_many_reservations(self, logged_in_client, monkeypatch, db):
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "V6LAN", "cidr": "2001:db8::/64", "paired_subnet4_id": None}}
        )
        with db.cursor() as cur:
            cur.execute("DELETE FROM ipv6_reservations")
            cur.execute("DELETE FROM hosts WHERE dhcp6_subnet_id IS NOT NULL")
        db.commit()
        self._insert_host_with_reservations(
            db,
            subnet_id=1,
            hostname="dual-res-host",
            reservations=[
                {"address": "2001:db8::10", "prefix_len": 128, "type": 0, "iaid": 1},
                {"address": "2001:db8:1000::", "prefix_len": 56, "type": 2, "iaid": 2},
            ],
        )
        resp = logged_in_client.get("/reservations?view=v6")
        assert resp.status_code == 200
        assert b"dual-res-host" in resp.data
        assert b"2001:db8::10" in resp.data
        assert b"2001:db8:1000::" in resp.data

    def test_v6_view_search_filters_by_hostname(self, logged_in_client, monkeypatch, db):
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "V6LAN", "cidr": "2001:db8::/64", "paired_subnet4_id": None}}
        )
        with db.cursor() as cur:
            cur.execute("DELETE FROM ipv6_reservations")
            cur.execute("DELETE FROM hosts WHERE dhcp6_subnet_id IS NOT NULL")
        db.commit()
        self._insert_host_with_reservations(
            db,
            subnet_id=1,
            hostname="findme",
            reservations=[{"address": "2001:db8::1", "prefix_len": 128, "type": 0, "iaid": 1}],
        )
        self._insert_host_with_reservations(
            db,
            subnet_id=1,
            hostname="zq-unlisted-v6-host",
            duid=b"\x00\x03\x00\x01\x99\x88\x77\x66\x55\xaa",
            reservations=[{"address": "2001:db8::2", "prefix_len": 128, "type": 0, "iaid": 1}],
        )
        resp = logged_in_client.get("/reservations?view=v6&search=findme")
        assert resp.status_code == 200
        assert b"findme" in resp.data
        assert b"zq-unlisted-v6-host" not in resp.data

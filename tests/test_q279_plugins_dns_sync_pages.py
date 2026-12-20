# ruff: noqa: F811 - the fixtures `plugin_app` and `seeded` are imported and asked for by name
"""
tests/test_q279_plugins_dns_sync_pages.py
─────────────────────────────────────────
Q279 (7.4.0-beta.2), the pages of DNS Sync 1.3.0 in a real app with every bundled plugin loaded (the plugin's own migrations run by Jen's runner):

  TestTheSwitchOnThePage        the control and the field exist only while IPv6 is on in Jen; a server that has the switch on with IPv6 off says what that means
  TestTheSwitchRoute            on needs IPv6 and clears the preview, off needs nothing, a server the caller may not manage is not found, a viewer is refused
  TestAaaaRecordsAreScoped      the records list and the Unbound export judge an AAAA record by the IPv4 subnet its IPv6 subnet is paired with
"""

import json
import re

import pytest

from jen import extensions
from tests.test_authz_matrix import _caller, seeded  # noqa: F401 - the two subnets, and a login by role
from tests.test_authz_matrix_plugins import plugin_app  # noqa: F401 - a second app with every bundled plugin enabled

pytestmark = pytest.mark.usefixtures("seeded")

TID = 9279
NAME = "q279d-pages"
SUBNET6 = {
    1: {"name": "a6", "cidr": "2001:db8:279:1::/64", "paired_subnet4_id": 1},
    2: {"name": "b6", "cidr": "2001:db8:279:2::/64", "paired_subnet4_id": 2},
    3: {"name": "u6", "cidr": "2001:db8:279:3::/64", "paired_subnet4_id": None},
}
LEDGER = [
    ("a4", "10.99.0.31", 4),
    ("a6", "2001:db8:279:1::31", 6),
    ("b6", "2001:db8:279:2::31", 6),
    ("u6", "2001:db8:279:3::31", 6),
]
OFF_NOTE = "IPv6 is off in Jen; AAAA records are left as they are."


@pytest.fixture
def pclient(plugin_app):
    return plugin_app.test_client()


@pytest.fixture
def target(plugin_app, db, monkeypatch):
    monkeypatch.setattr(extensions, "SUBNET6_MAP", dict(SUBNET6))
    with db.cursor() as cur:
        cur.execute("DELETE FROM ds_records WHERE target_id=%s", (TID,))
        cur.execute("DELETE FROM ds_targets WHERE id=%s", (TID,))
        cur.execute(
            "INSERT INTO ds_targets (id, name, kind, url, domain, sources, subnet_ids, enabled, previewed_at, publish_ipv6) "
            "VALUES (%s, %s, 'adguard', 'http://192.0.2.9', 'lan', 'leases,reservations', '[1, 2]', 1, UTC_TIMESTAMP(), 0)",
            (TID, NAME),
        )
        for name, ip, family in LEDGER:
            cur.execute(
                "INSERT INTO ds_records (target_id, name, ip, source, family) VALUES (%s, %s, %s, 'lease', %s)",
                (TID, name, ip, family),
            )
    db.commit()
    yield TID
    with db.cursor() as cur:
        cur.execute("DELETE FROM ds_records WHERE target_id=%s", (TID,))
        cur.execute("DELETE FROM ds_targets WHERE id=%s", (TID,))
    db.commit()


def _row(db):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT enabled, previewed_at, publish_ipv6 FROM ds_targets WHERE id=%s", (TID,))
        return cur.fetchone()


def _set(db, **columns):
    with db.cursor() as cur:
        for column, value in columns.items():
            cur.execute(f"UPDATE ds_targets SET {column}=%s WHERE id=%s", (value, TID))  # nosec B608 - fixed names of this file
    db.commit()


class TestTheSwitchOnThePage:
    def test_nothing_of_ipv6_shows_while_it_is_off(self, pclient, db, target):
        _caller(pclient, db, "superadmin")
        page = pclient.get("/network/dns-sync/").data.decode()
        assert NAME in page
        shown = re.sub(
            r"<script\b.*?</script>", "", page, flags=re.S
        )  # what a person reads; the script's own words are dormant
        assert "AAAA" not in shown and "Publish IPv6" not in shown and f"/targets/{TID}/ipv6" not in shown

    def test_the_control_and_the_field_show_while_it_is_on(self, pclient, db, target, ipv6_flag_on):
        _caller(pclient, db, "superadmin")
        page = pclient.get("/network/dns-sync/").data.decode()
        assert f"/targets/{TID}/ipv6" in page
        assert page.count("Publish IPv6 (AAAA) records") >= 2, "the add form's field and the control's own words"
        assert OFF_NOTE not in page

    def test_a_server_with_the_switch_on_says_what_off_in_jen_means(self, pclient, db, target):
        _set(db, publish_ipv6=1)
        _caller(pclient, db, "superadmin")
        page = pclient.get("/network/dns-sync/").data.decode()
        assert OFF_NOTE in page
        assert f"/targets/{TID}/ipv6" in page, "it can be turned off with IPv6 off"

    def test_the_add_form_sets_the_switch_only_while_ipv6_is_on(self, pclient, db, target, monkeypatch):
        _caller(pclient, db, "superadmin")
        body = {
            "name": "q279d-form",
            "kind": "pihole",
            "url": "http://192.0.2.10",
            "domain": "lan",
            "sources": "leases",
            "scope_all": "on",
            "publish_ipv6": "on",
        }
        try:
            pclient.post("/network/dns-sync/targets/add", data=body)
            with db.cursor() as cur:
                db.commit()
                cur.execute("SELECT publish_ipv6 FROM ds_targets WHERE name='q279d-form'")
                assert cur.fetchone()["publish_ipv6"] == 0, "a form posted while IPv6 is off turned the switch on"
                cur.execute("DELETE FROM ds_targets WHERE name='q279d-form'")
            db.commit()
            from jen.models.user import _invalidate_settings_cache, set_global_setting

            set_global_setting("ipv6_enabled", "true")
            _invalidate_settings_cache()
            pclient.post("/network/dns-sync/targets/add", data=body)
            with db.cursor() as cur:
                db.commit()
                cur.execute("SELECT publish_ipv6, enabled FROM ds_targets WHERE name='q279d-form'")
                row = cur.fetchone()
            assert (row["publish_ipv6"], row["enabled"]) == (1, 0)
        finally:
            from jen.models.user import _invalidate_settings_cache, set_global_setting

            set_global_setting("ipv6_enabled", "false")
            _invalidate_settings_cache()
            with db.cursor() as cur:
                cur.execute("DELETE FROM ds_targets WHERE name='q279d-form'")
            db.commit()


class TestTheSwitchRoute:
    def test_on_needs_ipv6_in_jen(self, pclient, db, target):
        _caller(pclient, db, "superadmin")
        pclient.post(f"/network/dns-sync/targets/{TID}/ipv6", data={"publish_ipv6": "1"})
        row = _row(db)
        assert row["publish_ipv6"] == 0 and row["previewed_at"] is not None

    def test_on_clears_the_preview_so_the_next_sync_waits_for_one(self, pclient, db, target, ipv6_flag_on):
        _caller(pclient, db, "superadmin")
        pclient.post(f"/network/dns-sync/targets/{TID}/ipv6", data={"publish_ipv6": "1"})
        row = _row(db)
        assert (row["publish_ipv6"], row["previewed_at"], row["enabled"]) == (1, None, 1)

    def test_off_needs_nothing_and_keeps_the_preview(self, pclient, db, target):
        _set(db, publish_ipv6=1)
        _caller(pclient, db, "superadmin")
        pclient.post(f"/network/dns-sync/targets/{TID}/ipv6", data={"publish_ipv6": "0"})
        row = _row(db)
        assert row["publish_ipv6"] == 0 and row["previewed_at"] is not None

    def test_a_server_the_caller_may_not_manage_is_left_alone(self, pclient, db, target, ipv6_flag_on):
        _caller(pclient, db, "admin_A")  # the server lists subnets 1 and 2; this account sees 1 only
        pclient.post(f"/network/dns-sync/targets/{TID}/ipv6", data={"publish_ipv6": "1"})
        row = _row(db)
        assert row["publish_ipv6"] == 0 and row["previewed_at"] is not None

    def test_a_viewer_is_refused(self, pclient, db, target, ipv6_flag_on):
        _caller(pclient, db, "viewer_A")
        pclient.post(f"/network/dns-sync/targets/{TID}/ipv6", data={"publish_ipv6": "1"})
        assert _row(db)["publish_ipv6"] == 0


class TestAaaaRecordsAreScoped:
    def test_the_records_list_names_the_type_of_an_aaaa_record_only(self, pclient, db, target):
        _caller(pclient, db, "superadmin")
        rows = json.loads(pclient.get(f"/network/dns-sync/targets/{TID}/records").data)["rows"]
        by_name = {r["name"]: r for r in rows}
        assert set(by_name) == {"a4", "a6", "b6", "u6"}, "an account that sees every subnet sees every record"
        assert "type" not in by_name["a4"] and by_name["a6"]["type"] == "AAAA"

    def test_an_aaaa_record_follows_the_pair_of_its_subnet(self, pclient, db, target):
        _caller(pclient, db, "admin_A")
        data = pclient.get(f"/network/dns-sync/targets/{TID}/records").data.decode()
        assert "a4" in data and "a6" in data, "its own subnet's records, the A and the AAAA"
        assert "b6" not in data, "an AAAA record in the IPv6 subnet paired with a subnet the account does not see"
        assert "u6" not in data, (
            "an AAAA record in an IPv6 subnet with no pair is for an account that sees every subnet"
        )

    def test_the_unbound_export_follows_the_same_rule_and_has_the_aaaa_lines(self, pclient, db, target):
        _caller(pclient, db, "superadmin")
        text = pclient.get(f"/network/dns-sync/targets/{TID}/export-unbound").data.decode()
        assert (
            'local-data: "a6.lan. IN AAAA 2001:db8:279:1::31"' in text
            and 'local-data: "a4.lan. IN A 10.99.0.31"' in text
        )
        _caller(pclient, db, "admin_A")
        text = pclient.get(f"/network/dns-sync/targets/{TID}/export-unbound").data.decode()
        assert "a6.lan" in text and "b6.lan" not in text and "u6.lan" not in text

    def test_the_count_on_the_page_is_what_the_caller_may_see(self, pclient, db, target):
        _caller(pclient, db, "admin_A")
        page = pclient.get("/network/dns-sync/").data.decode()
        assert f'data-id="{TID}"' in page
        match = re.search(rf'data-id="{TID}"[^>]*>(\d+)</a>', page)
        assert match and match.group(1) == "2"

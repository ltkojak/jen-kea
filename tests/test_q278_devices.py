"""
Q278, lane D: which device an IPv6 client is.

`device_duids` (migration 45) joins a DUID to a device. It is LEARNED from a lease on which kea-dhcp6 captured a hardware address, or MADE BY
HAND by an administrator; a MAC read out of a DUID-LL or DUID-LLT is OFFERED on the row and never applied by Jen alone. These tests run against the
real table, the real `lease6` table of the test database and the real pages: nothing at the boundary is faked except where a test counts a call.
"""

import logging
import pathlib

import pytest

from jen import extensions
from jen.services import alerts, client_subject, device_duids, devices_v6, kea_store
from jen.services import kea6 as kea6_module

MAC_A = "aa:bb:cc:dd:ee:01"
MAC_B = "aa:bb:cc:dd:ee:02"
MAC_HIDDEN = "aa:bb:cc:dd:ee:99"
DUID_EN = "0002" + "0000abcd" + "deadbeef"
DUID_EN2 = "0002" + "0000abcd" + "cafef00d"
DUID_LL_A = "00030001" + "aabbccddee01"  # names MAC_A
DUID_HIDDEN = "0002" + "0000abcd" + "0badc0de"
DUID_CAPTURED = "00030001" + "001a2b3c4d5e"  # a DUID-LL whose own MAC is NOT the hardware address Kea captured

NO_LEASE = "That DUID has no lease you can see."
NO_DEVICE = "That MAC address is not a device Jen knows."

SUBNETS4 = {1: {"name": "LAN", "cidr": "192.168.1.0/24"}, 2: {"name": "IOT", "cidr": "192.168.2.0/24"}}
SUBNETS6 = {
    1: {"name": "LAN6", "cidr": "2001:db8:1::/64", "paired_subnet4_id": 1},
    2: {"name": "IOT6", "cidr": "2001:db8:2::/64", "paired_subnet4_id": 2},
}


def _wipe(db):
    with db.cursor() as cur:
        cur.execute("DELETE FROM lease6")
        cur.execute("DELETE FROM device_duids")
        cur.execute("DELETE FROM devices")
    db.commit()


@pytest.fixture
def world(monkeypatch, db, ipv6_flag_on):
    """IPv6 on, two IPv4 subnets and two IPv6 subnets paired to them, and nothing in the tables this file writes."""
    monkeypatch.setattr(extensions, "SUBNET_MAP", dict(SUBNETS4))
    monkeypatch.setattr(extensions, "SUBNET6_MAP", {k: dict(v) for k, v in SUBNETS6.items()})
    _wipe(db)
    device_duids._unread_said = ""
    yield db
    device_duids._unread_said = ""
    _wipe(db)


def add_device(db, mac, name="", subnet=1):
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO devices (mac, last_ip, last_subnet_id, device_name) VALUES (%s, '192.168.1.5', %s, %s)",
            (mac, subnet, name or None),
        )
    db.commit()


def add_lease(db, address, duid, subnet=1, hwaddr=None, hostname="", lease_type=0, prefix_len=128):
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO lease6 (address, duid, valid_lifetime, expire, subnet_id, pref_lifetime, lease_type, iaid, prefix_len, hostname, hwaddr, state) "
            "VALUES (INET6_ATON(%s), %s, 3600, '2037-01-01 00:00:00', %s, 1800, %s, 1, %s, %s, %s, 0)",
            (
                address,
                bytes.fromhex(duid),
                subnet,
                lease_type,
                prefix_len,
                hostname,
                bytes.fromhex(hwaddr) if hwaddr else None,
            ),
        )
    db.commit()


def links(db):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT duid, mac, source FROM device_duids ORDER BY duid")
        return {r["duid"]: (r["mac"], r["source"]) for r in cur.fetchall()}


def page(client, url="/devices"):
    resp = client.get(url)
    assert resp.status_code == 200
    return resp.data.decode()


def post(client, path, **form):
    return client.post(path, data=form, follow_redirects=True)


# ── D1: the module ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestNormalize:
    def test_a_duid_is_lowercase_hex_with_no_separator(self):
        assert device_duids.normalize("00:03:00:01:AA:bb:CC:dd:EE:01") == "00030001aabbccddee01"
        assert device_duids.normalize(" 00 03 00 01 aa bb cc dd ee 01 ") == "00030001aabbccddee01"

    def test_anything_that_is_not_two_to_260_hex_characters_of_even_length_is_empty(self):
        for bad in ("", None, "a", "abc", "zz", "00:03:0g", "00-03-00-01", "ab" * 131):
            assert device_duids.normalize(bad) == "", bad

    def test_the_longest_duid_is_kept_whole(self):
        longest = "ab" * 130
        assert len(longest) == 260
        assert device_duids.normalize(longest.upper()) == longest

    def test_a_mac_is_six_bytes_with_colons(self):
        assert device_duids.normalize_mac(" AA:BB:CC:DD:EE:01 ") == MAC_A
        for bad in ("", None, "aabbccddee01", "aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:01:02", "aa:bb:cc:dd:ee:0g"):
            assert device_duids.normalize_mac(bad) == "", bad


class TestLearnLinkUnlink:
    def test_a_pair_whose_mac_is_a_device_is_learned_as_captured(self, world):
        add_device(world, MAC_A)
        assert device_duids.learn([(DUID_EN.upper(), MAC_A)]) == 1
        assert links(world) == {DUID_EN: (MAC_A, "captured")}

    def test_an_unknown_mac_is_not_learned(self, world):
        assert device_duids.learn([(DUID_EN, MAC_A)]) == 0
        assert links(world) == {}

    def test_a_pair_that_is_not_well_formed_is_not_learned(self, world):
        add_device(world, MAC_A)
        assert device_duids.learn([("zz", MAC_A), (DUID_EN, "aabbccddee01"), (None, None)]) == 0
        assert links(world) == {}

    def test_a_manual_link_survives_learn(self, world):
        add_device(world, MAC_A)
        add_device(world, MAC_B)
        device_duids.link(DUID_EN, MAC_B)
        with world.cursor() as cur:
            cur.execute("UPDATE device_duids SET last_seen='2020-01-01 00:00:00'")
        world.commit()
        assert device_duids.learn([(DUID_EN, MAC_A)]) == 0
        world.commit()
        with world.cursor() as cur:
            cur.execute("SELECT mac, source, last_seen FROM device_duids")
            row = cur.fetchone()
        assert (row["mac"], row["source"]) == (MAC_B, "manual")
        assert str(row["last_seen"]).startswith("2020-01-01")  # not even touched

    def test_the_longest_duid_is_learned_and_read_back(self, world):
        add_device(world, MAC_A)
        longest = "ab" * 130
        assert device_duids.learn([(longest, MAC_A)]) == 1
        assert device_duids.macs_for([longest.upper()]) == {longest: MAC_A}
        assert device_duids.duids_of(MAC_A) == [longest]

    def test_a_captured_row_that_moves_to_another_mac_takes_the_newest_capture_and_says_so_once(self, world, caplog):
        add_device(world, MAC_A)
        add_device(world, MAC_B)
        device_duids.learn([(DUID_EN, MAC_A)])
        with world.cursor() as cur:
            cur.execute("UPDATE device_duids SET last_seen='2020-01-01 00:00:00'")
        world.commit()
        with caplog.at_level(logging.INFO, logger="jen.services.device_duids"):
            assert device_duids.learn([(DUID_EN, MAC_B)]) == 1
        said = [r for r in caplog.records if r.levelno == logging.INFO and DUID_EN in r.getMessage()]
        assert len(said) == 1 and MAC_A in said[0].getMessage() and MAC_B in said[0].getMessage()
        world.commit()
        with world.cursor() as cur:
            cur.execute("SELECT mac, source, last_seen FROM device_duids")
            row = cur.fetchone()
        assert (row["mac"], row["source"]) == (MAC_B, "captured")
        assert not str(row["last_seen"]).startswith("2020-01-01")

    def test_the_same_capture_again_moves_last_seen_and_says_nothing(self, world, caplog):
        add_device(world, MAC_A)
        device_duids.learn([(DUID_EN, MAC_A)])
        with world.cursor() as cur:
            cur.execute("UPDATE device_duids SET last_seen='2020-01-01 00:00:00'")
        world.commit()
        with caplog.at_level(logging.INFO, logger="jen.services.device_duids"):
            assert device_duids.learn([(DUID_EN, MAC_A)]) == 1
        assert [r for r in caplog.records if DUID_EN in r.getMessage()] == []
        world.commit()
        with world.cursor() as cur:
            cur.execute("SELECT last_seen FROM device_duids")
            assert not str(cur.fetchone()["last_seen"]).startswith("2020-01-01")

    def test_link_replaces_a_captured_row_and_unlink_removes_any(self, world):
        add_device(world, MAC_A)
        add_device(world, MAC_B)
        device_duids.learn([(DUID_EN, MAC_A)])
        device_duids.link(DUID_EN, MAC_B)
        assert links(world) == {DUID_EN: (MAC_B, "manual")}
        assert device_duids.unlink(DUID_EN) is True
        assert device_duids.unlink(DUID_EN) is False
        assert links(world) == {}

    def test_link_refuses_what_is_not_a_duid_or_a_mac(self, world):
        with pytest.raises(ValueError):
            device_duids.link("zz", MAC_A)
        with pytest.raises(ValueError):
            device_duids.link(DUID_EN, "nope")

    def test_macs_for_answers_any_number_of_duids_in_chunks_of_500(self, world, monkeypatch):
        add_device(world, MAC_A)
        many = [f"{n:08x}" + "00" for n in range(1, 1201)]
        with world.cursor() as cur:
            cur.executemany(
                "INSERT INTO device_duids (duid, mac, source) VALUES (%s, %s, 'captured')", [(d, MAC_A) for d in many]
            )
        world.commit()
        sizes = []
        real = device_duids._chunks
        monkeypatch.setattr(device_duids, "_chunks", lambda items: [sizes.append(len(c)) or c for c in real(items)])
        found = device_duids.macs_for(many + ["not a duid"])
        assert found == dict.fromkeys(many, MAC_A)
        assert sizes == [500, 500, 200]


# ── D2: learning in the alert cycle ────────────────────────────────────────────────────────────────────────────────────────────────


def _inventory(mac="aa:bb:cc:dd:ee:01"):
    return [
        {
            "hwaddr": bytes.fromhex(mac.replace(":", "")),
            "ip": "192.168.1.5",
            "hostname": "h",
            "subnet_id": 1,
            "is_reserved": 0,
        }
    ]


def _cycle():
    """The two steps of one pass of the alert loop that this is about, in the loop's order: the devices are written, then the IPv6
    conditions read the IPv6 leases once and learn from that read."""
    result = alerts.update_device_inventory(_inventory())
    alerts.check_ipv6_conditions(alerts.new_lease6_state())
    return result


class TestTheAlertCycleLearns:
    def test_a_lease_with_a_captured_hardware_address_links_its_duid_to_the_device_the_cycle_just_wrote(self, world):
        add_lease(world, "2001:db8:1::5", DUID_CAPTURED, hwaddr="aabbccddee01")
        assert _cycle()["updated"] == 1  # the device is created in the same pass
        assert links(world) == {DUID_CAPTURED: (MAC_A, "captured")}

    def test_a_lease_with_no_hardware_address_or_a_mac_read_from_its_duid_learns_nothing(self, world):
        add_lease(
            world, "2001:db8:1::5", DUID_LL_A
        )  # DUID-LL: Jen can read aa:bb:cc:dd:ee:01 out of it; Kea captured nothing
        add_lease(world, "2001:db8:1::6", DUID_EN)
        _cycle()
        assert links(world) == {}

    def test_the_pass_reads_the_ipv6_leases_once_for_the_links_the_new_lease_and_the_pool_use(self, world, monkeypatch):
        add_lease(world, "2001:db8:1::5", DUID_CAPTURED, hwaddr="aabbccddee01")
        reads = []
        real = kea_store.lease6_page
        monkeypatch.setattr(kea_store, "lease6_page", lambda q, *, scope: reads.append(scope) or real(q, scope=scope))
        _cycle()
        assert reads == [kea_store.Scope.ALL]
        assert links(world) == {DUID_CAPTURED: (MAC_A, "captured")}

    def test_writing_the_devices_reads_no_ipv6_lease(self, world, monkeypatch):
        monkeypatch.setattr(kea_store, "lease6_page", lambda q, *, scope: pytest.fail("the IPv6 leases were read"))
        assert alerts.update_device_inventory(_inventory())["updated"] == 1

    def test_a_read_the_store_refused_learns_nothing_and_never_ends_the_pass(self, world, monkeypatch):
        def refused(q, *, scope):
            raise kea_store.StoreUnavailable("kea-dhcp6 did not answer.")

        add_lease(world, "2001:db8:1::5", DUID_CAPTURED, hwaddr="aabbccddee01")
        monkeypatch.setattr(kea_store, "lease6_page", refused)
        assert _cycle()["updated"] == 1 and links(world) == {}

    def test_a_failure_while_writing_the_links_is_logged_and_never_raised(self, world, monkeypatch):
        add_lease(world, "2001:db8:1::5", DUID_CAPTURED, hwaddr="aabbccddee01")

        def broken(pairs):
            raise RuntimeError("table is gone")

        monkeypatch.setattr(device_duids, "learn", broken)
        assert _cycle()["updated"] == 1


# ── D3: the Devices page ───────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestTheDevicesPage:
    def test_a_learned_link_puts_a_lease_with_no_hardware_address_on_the_device_row(self, logged_in_client, world):
        add_device(world, MAC_A, "Kitchen Tablet")
        device_duids.learn([(DUID_EN, MAC_A)])
        add_lease(world, "2001:db8:1::77", DUID_EN, hostname="")  # no hwaddr: before the link it was a DUID only row
        html = page(logged_in_client)
        assert "2001:db8:1::77" in html
        assert "DUID only" not in html

    def test_a_manual_link_does_the_same(self, logged_in_client, world):
        add_device(world, MAC_A, "Kitchen Tablet")
        device_duids.link(DUID_EN, MAC_A)
        add_lease(world, "2001:db8:1::78", DUID_EN)
        html = page(logged_in_client)
        assert "2001:db8:1::78" in html and "DUID only" not in html

    def test_the_link_is_put_before_the_hardware_address_on_the_lease(self, logged_in_client, world):
        add_device(world, MAC_A, "Kitchen Tablet")
        add_device(world, MAC_B, "Hall Speaker")
        device_duids.link(DUID_EN, MAC_B)
        add_lease(
            world, "2001:db8:1::79", DUID_EN, hwaddr="aabbccddee01"
        )  # Kea captured MAC_A, an administrator said MAC_B
        html = page(logged_in_client)
        row_b = html[html.index("Hall Speaker") :]
        assert "2001:db8:1::79" in row_b.split("</tr>")[0]
        row_a = html[html.index("Kitchen Tablet") :]
        assert "2001:db8:1::79" not in row_a.split("</tr>")[0]

    def test_a_link_to_a_device_that_is_gone_leaves_the_lease_on_a_duid_only_row(self, logged_in_client, world):
        with world.cursor() as cur:
            cur.execute("INSERT INTO device_duids (duid, mac, source) VALUES (%s, %s, 'manual')", (DUID_EN, MAC_A))
        world.commit()
        add_lease(world, "2001:db8:1::7a", DUID_EN)
        html = page(logged_in_client)
        assert "DUID only" in html and "2001:db8:1::7a" in html

    def test_a_duid_ll_whose_mac_is_a_device_stays_duid_only_and_is_offered_not_linked(self, logged_in_client, world):
        add_device(world, MAC_A, "Kitchen Tablet")
        add_lease(world, "2001:db8:1::7b", DUID_LL_A)
        html = page(logged_in_client)
        assert "DUID only" in html
        assert f"This DUID names {MAC_A}, which is Kitchen Tablet." in html
        assert links(world) == {}  # the visit wrote nothing: only a click does
        assert 'action="/devices/duid/link"' in html

    def test_an_offer_is_not_made_for_a_mac_that_is_no_device(self, logged_in_client, world):
        add_lease(world, "2001:db8:1::7c", DUID_LL_A)
        assert "This DUID names" not in page(logged_in_client)

    def test_a_duid_only_row_has_investigate_and_an_admin_has_the_link_form(self, logged_in_client, world):
        add_lease(world, "2001:db8:1::7d", DUID_EN)
        html = page(logged_in_client)
        assert f"/client?q=duid%3A{DUID_EN}" in html
        assert 'action="/devices/duid/link"' in html and 'name="mac"' in html

    def test_a_viewer_gets_investigate_and_no_form(self, client, world):
        from tests.conftest import restricted_client

        restricted_client(client, world, [1, 2], role="viewer", username="viewer1")
        add_device(world, MAC_A, "Kitchen Tablet")
        add_lease(world, "2001:db8:1::7e", DUID_LL_A)
        html = page(client)
        assert f"/client?q=duid%3A{DUID_LL_A}" in html
        assert f"This DUID names {MAC_A}, which is Kitchen Tablet." in html
        assert "/devices/duid/link" not in html and "/devices/duid/unlink" not in html

    def test_the_page_reads_the_ipv6_leases_once_per_visit(self, logged_in_client, world, monkeypatch):
        add_device(world, MAC_A, "Kitchen Tablet")
        add_lease(world, "2001:db8:1::7f", DUID_EN)
        add_lease(world, "2001:db8:1::80", DUID_CAPTURED, hwaddr="aabbccddee01")
        reads = []
        real = kea6_module.list_lease6
        monkeypatch.setattr(kea6_module, "list_lease6", lambda *a, **k: reads.append(k) or real(*a, **k))
        html = page(logged_in_client)
        assert "2001:db8:1::7f" in html and "2001:db8:1::80" in html
        assert len(reads) == 1

    def test_ipv6_off_is_the_page_it_always_was(self, logged_in_client, world, monkeypatch):
        from jen.models.user import _invalidate_settings_cache, set_global_setting

        add_lease(world, "2001:db8:1::81", DUID_EN)
        set_global_setting("ipv6_enabled", "false")
        _invalidate_settings_cache()
        reads = []
        real = kea6_module.list_lease6
        monkeypatch.setattr(kea6_module, "list_lease6", lambda *a, **k: reads.append(k) or real(*a, **k))
        html = page(logged_in_client)
        assert reads == [] and "DUID only" not in html and "/devices/duid/" not in html


class TestTheIpv6View:
    def test_every_row_has_investigate_and_the_link_form(self, logged_in_client, world):
        add_lease(world, "2001:db8:1::90", DUID_EN, hostname="iot-bulb")
        html = page(logged_in_client, "/devices?view=v6")
        assert "iot-bulb" in html
        assert f"/client?q=duid%3A{DUID_EN}" in html
        assert 'action="/devices/duid/link"' in html and 'value="v6"' in html

    def test_a_linked_row_names_its_device_and_a_manual_link_has_unlink(self, logged_in_client, world):
        add_device(world, MAC_A, "Kitchen Tablet")
        device_duids.link(DUID_EN, MAC_A)
        add_lease(world, "2001:db8:1::91", DUID_EN)
        html = page(logged_in_client, "/devices?view=v6")
        assert f"Linked to Kitchen Tablet ({MAC_A})" in html
        assert 'action="/devices/duid/unlink"' in html

    def test_a_learned_link_is_named_and_has_no_unlink(self, logged_in_client, world):
        add_device(world, MAC_A, "Kitchen Tablet")
        device_duids.learn([(DUID_EN, MAC_A)])
        add_lease(world, "2001:db8:1::92", DUID_EN)
        html = page(logged_in_client, "/devices?view=v6")
        assert f"Linked to Kitchen Tablet ({MAC_A})" in html
        assert "/devices/duid/unlink" not in html

    def test_a_duid_ll_row_carries_the_offer(self, logged_in_client, world):
        add_device(world, MAC_A, "Kitchen Tablet")
        add_lease(world, "2001:db8:1::93", DUID_LL_A)
        html = page(logged_in_client, "/devices?view=v6")
        assert f"This DUID names {MAC_A}, which is Kitchen Tablet." in html

    def test_the_view_reads_the_leases_once(self, logged_in_client, world, monkeypatch):
        add_lease(world, "2001:db8:1::94", DUID_EN)
        reads = []
        real = kea6_module.list_lease6
        monkeypatch.setattr(kea6_module, "list_lease6", lambda *a, **k: reads.append(k) or real(*a, **k))
        page(logged_in_client, "/devices?view=v6")
        assert len(reads) == 1


class TestTheRoutes:
    def test_link_then_unlink_with_the_sentences_and_the_audit(self, logged_in_client, world):
        add_device(world, MAC_A, "Kitchen Tablet")
        add_lease(world, "2001:db8:1::a0", DUID_EN)
        resp = post(logged_in_client, "/devices/duid/link", duid=DUID_EN.upper(), mac=MAC_A.upper(), back="devices")
        assert resp.status_code == 200 and "Linked." in resp.data.decode()
        assert links(world) == {DUID_EN: (MAC_A, "manual")}
        resp = post(logged_in_client, "/devices/duid/unlink", duid=DUID_EN, back="devices")
        assert "Unlinked." in resp.data.decode()
        assert links(world) == {}
        with world.cursor() as cur:
            cur.execute(
                "SELECT action, entity, details FROM audit_log WHERE action LIKE %s ORDER BY id", ("%DEVICE_DUID",)
            )
            rows = cur.fetchall()
        assert [r["action"] for r in rows] == ["LINK_DEVICE_DUID", "UNLINK_DEVICE_DUID"]
        assert DUID_EN in rows[0]["details"] and MAC_A in rows[0]["details"] and rows[0]["entity"] == MAC_A

    def test_a_mac_that_is_not_a_device_is_refused_with_the_sentence(self, logged_in_client, world):
        add_lease(world, "2001:db8:1::a1", DUID_EN)
        for bad in (MAC_A, "nonsense", ""):  # MAC_A is well formed but no device here
            resp = post(logged_in_client, "/devices/duid/link", duid=DUID_EN, mac=bad)
            assert NO_DEVICE in resp.data.decode(), bad
        assert links(world) == {}

    def test_a_duid_with_no_lease_is_refused_with_the_sentence(self, logged_in_client, world):
        add_device(world, MAC_A)
        for bad in (DUID_EN, "zz", ""):
            resp = post(logged_in_client, "/devices/duid/link", duid=bad, mac=MAC_A)
            assert NO_LEASE in resp.data.decode(), bad
        assert links(world) == {}

    def test_an_expired_lease_is_no_lease(self, logged_in_client, world):
        add_device(world, MAC_A)
        add_lease(world, "2001:db8:1::a2", DUID_EN)
        with world.cursor() as cur:
            cur.execute("UPDATE lease6 SET expire='2001-01-01 00:00:00'")
        world.commit()
        assert NO_LEASE in post(logged_in_client, "/devices/duid/link", duid=DUID_EN, mac=MAC_A).data.decode()

    def test_the_redirect_goes_back_to_the_page_it_came_from_and_only_to_those(self, logged_in_client, world):
        add_device(world, MAC_A)
        add_lease(world, "2001:db8:1::a3", DUID_EN)
        for back, where in (
            ("v6", "/devices?view=v6"),
            ("client", f"/client?q=duid%3A{DUID_EN}"),
            ("devices", "/devices"),
            ("https://evil.example/", "/devices"),
        ):
            resp = logged_in_client.post(
                "/devices/duid/link", data={"duid": DUID_EN, "mac": MAC_A, "back": back}, follow_redirects=False
            )
            assert resp.status_code == 302 and resp.headers["Location"].endswith(where), back

    def test_a_viewer_cannot_link_or_unlink(self, client, world):
        from tests.conftest import restricted_client

        restricted_client(client, world, [1, 2], role="viewer", username="viewer2")
        add_device(world, MAC_A)
        add_lease(world, "2001:db8:1::a4", DUID_EN)
        device_duids.link(DUID_EN, MAC_A)
        for path in ("/devices/duid/link", "/devices/duid/unlink"):
            resp = client.post(path, data={"duid": DUID_EN, "mac": MAC_B})
            assert resp.status_code == 302 and "/devices" not in resp.headers["Location"]
        assert links(world) == {DUID_EN: (MAC_A, "manual")}

    def test_both_routes_are_login_and_admin_routes(self):
        import jen.routes.devices as devices_module

        src = pathlib.Path(devices_module.__file__).read_text(encoding="utf-8")
        for name in ("link_duid", "unlink_duid"):
            head = src[: src.index(f"def {name}(")].rsplit("@bp.route", 1)[1]
            assert "@login_required" in head and "@_admin_required" in head, name


class TestRestrictedAccounts:
    """A restricted account (IPv4 subnet 1 only: IPv6 subnet 1 through its pairing) never sees, links or unlinks what is in subnet 2."""

    def _setup(self, world):
        add_device(world, MAC_A, "Kitchen Tablet", subnet=1)
        add_device(world, MAC_HIDDEN, "Boiler Controller", subnet=2)
        add_lease(world, "2001:db8:1::b0", DUID_EN, subnet=1)
        add_lease(world, "2001:db8:2::b0", DUID_HIDDEN, subnet=2)

    def test_a_duid_the_caller_cannot_see_is_answered_as_one_that_does_not_exist(self, client, world):
        from tests.conftest import restricted_client

        self._setup(world)
        restricted_client(client, world, [1])
        hidden = post(client, "/devices/duid/link", duid=DUID_HIDDEN, mac=MAC_A)
        absent = post(client, "/devices/duid/link", duid=DUID_EN2, mac=MAC_A)
        assert NO_LEASE in hidden.data.decode() and NO_LEASE in absent.data.decode()
        assert hidden.status_code == absent.status_code == 200
        assert links(world) == {}
        # and Unlink, even of a link that exists
        device_duids.link(DUID_HIDDEN, MAC_HIDDEN)
        assert NO_LEASE in post(client, "/devices/duid/unlink", duid=DUID_HIDDEN).data.decode()
        assert links(world) == {DUID_HIDDEN: (MAC_HIDDEN, "manual")}

    def test_a_device_the_caller_cannot_see_is_answered_as_a_mac_that_is_no_device(self, client, world):
        from tests.conftest import restricted_client

        self._setup(world)
        restricted_client(client, world, [1])
        hidden = post(client, "/devices/duid/link", duid=DUID_EN, mac=MAC_HIDDEN)
        absent = post(client, "/devices/duid/link", duid=DUID_EN, mac=MAC_B)
        assert NO_DEVICE in hidden.data.decode() and NO_DEVICE in absent.data.decode()
        assert links(world) == {}

    def test_an_unplaced_device_is_for_an_unrestricted_account_only(self, client, world):
        from tests.conftest import restricted_client

        self._setup(world)
        with world.cursor() as cur:
            cur.execute("UPDATE devices SET last_subnet_id=NULL WHERE mac=%s", (MAC_A,))
        world.commit()
        restricted_client(client, world, [1])
        assert NO_DEVICE in post(client, "/devices/duid/link", duid=DUID_EN, mac=MAC_A).data.decode()
        assert links(world) == {}

    def test_a_link_to_a_device_the_caller_cannot_see_is_not_removed_by_it(self, client, world):
        from tests.conftest import restricted_client

        self._setup(world)
        add_lease(world, "2001:db8:1::b1", DUID_EN2, subnet=1)
        device_duids.link(DUID_EN2, MAC_HIDDEN)  # a visible DUID, linked to a device in subnet 2
        restricted_client(client, world, [1])
        assert NO_DEVICE in post(client, "/devices/duid/unlink", duid=DUID_EN2).data.decode()
        assert links(world) == {DUID_EN2: (MAC_HIDDEN, "manual")}

    def test_what_the_caller_may_see_it_may_link(self, client, world):
        from tests.conftest import restricted_client

        self._setup(world)
        restricted_client(client, world, [1])
        assert "Linked." in post(client, "/devices/duid/link", duid=DUID_EN, mac=MAC_A).data.decode()
        assert links(world) == {DUID_EN: (MAC_A, "manual")}
        assert "Unlinked." in post(client, "/devices/duid/unlink", duid=DUID_EN).data.decode()

    def test_the_devices_page_shows_no_duid_of_a_hidden_subnet_linked_or_not(self, client, world):
        from tests.conftest import restricted_client

        self._setup(world)
        device_duids.link(DUID_HIDDEN, MAC_A)  # linked to a device the caller CAN see
        restricted_client(client, world, [1])
        html = page(client)
        assert "2001:db8:1::b0" in html  # its own subnet's DUID is there
        assert "2001:db8:2::b0" not in html and DUID_HIDDEN not in html and "Boiler Controller" not in html

    def test_the_ipv6_view_shows_no_duid_of_a_hidden_subnet_linked_or_not(self, client, world):
        from tests.conftest import restricted_client

        self._setup(world)
        device_duids.link(DUID_HIDDEN, MAC_A)
        restricted_client(client, world, [1])
        html = page(client, "/devices?view=v6")
        assert "2001:db8:1::b0" in html
        assert "2001:db8:2::b0" not in html and DUID_HIDDEN not in html

    def test_a_link_to_a_device_the_caller_cannot_see_is_not_followed_or_named(self, client, world):
        from tests.conftest import restricted_client

        self._setup(world)
        device_duids.link(DUID_EN, MAC_HIDDEN)  # the DUID is visible, the device is not
        restricted_client(client, world, [1])
        html = page(client)
        assert "DUID only" in html and "2001:db8:1::b0" in html  # the lease is still there, on a DUID only row
        assert "Boiler Controller" not in html and MAC_HIDDEN not in html
        html6 = page(client, "/devices?view=v6")
        assert "Boiler Controller" not in html6 and MAC_HIDDEN not in html6 and "Linked to" not in html6

    def test_an_offer_does_not_name_a_device_the_caller_cannot_see(self, client, world):
        from tests.conftest import restricted_client

        self._setup(world)
        add_lease(world, "2001:db8:1::b2", "00030001" + MAC_HIDDEN.replace(":", ""), subnet=1)
        restricted_client(client, world, [1])
        html = page(client)
        assert "2001:db8:1::b2" in html and "This DUID names" not in html and "Boiler Controller" not in html


class TestTheGroupingOfOneRead:
    """`devices_v6.correlate` is pure: it groups the leases a visit already read."""

    def _lease(self, address, duid, mac="", source="", subnet=1):
        return {
            "address": address,
            "duid_hex": duid.upper(),
            "mac": mac,
            "mac_source": source,
            "lease_type_name": "IA_NA",
            "prefix_len": 128,
            "subnet_id": subnet,
            "hostname": "",
            "expire": None,
        }

    def test_link_then_hardware_address_then_duid_only(self):
        leases = [
            self._lease("2001:db8::1", DUID_EN, "aa:bb:cc:dd:ee:02", "hwaddr"),
            self._lease("2001:db8::2", DUID_EN2),
            self._lease("2001:db8::3", DUID_LL_A, MAC_A, "duid"),
        ]
        links_ = {DUID_EN: {"mac": MAC_B, "source": "manual", "device_name": ""}}
        by_mac, only = devices_v6.correlate(leases, links_)
        assert {mac: [a["address"] for a in addrs] for mac, addrs in by_mac.items()} == {MAC_B: ["2001:db8::1"]}
        assert [(row["duid"], [a["address"] for a in row["addresses"]]) for row in only] == [
            (DUID_EN2, ["2001:db8::2"]),
            (DUID_LL_A, ["2001:db8::3"]),
        ]

    def test_the_mac_inside_a_duid_is_never_a_join(self):
        by_mac, only = devices_v6.correlate([self._lease("2001:db8::3", DUID_LL_A, MAC_A, "duid")], {})
        assert by_mac == {} and len(only) == 1


# ── D4: the Investigation page ─────────────────────────────────────────────────────────────────────────────────────────────────────


class TestTheInvestigationPage:
    def test_the_link_comes_first_then_the_captured_hardware_address_then_the_mac_in_the_duid(self):
        leases = [{"mac_source": "hwaddr", "mac": "de:ad:be:ef:00:01"}]
        assert client_subject.mac_from_v6(leases, DUID_LL_A, MAC_B) == (MAC_B, "link")
        assert client_subject.mac_from_v6(leases, DUID_LL_A) == ("de:ad:be:ef:00:01", "hwaddr")
        assert client_subject.mac_from_v6([], DUID_LL_A) == (MAC_A, "duid")
        assert client_subject.mac_from_v6([], DUID_EN) == ("", "")

    def test_a_duid_subject_resolves_its_device_through_the_link(self, world):
        add_device(world, MAC_A, "Kitchen Tablet")
        device_duids.link(DUID_EN, MAC_A)
        add_lease(world, "2001:db8:1::c0", DUID_EN)
        subject = client_subject.resolve("duid:" + DUID_EN)
        assert (subject.mac, subject.mac_source, subject.link_mac) == (MAC_A, "link", MAC_A)
        assert subject.device["device_name"] == "Kitchen Tablet"

    def test_the_page_shows_the_device_of_a_linked_duid(self, logged_in_client, world):
        add_device(world, MAC_A, "Kitchen Tablet")
        device_duids.link(DUID_EN, MAC_A)
        add_lease(world, "2001:db8:1::c1", DUID_EN)
        html = page(logged_in_client, f"/client?q=duid:{DUID_EN}")
        assert "Kitchen Tablet" in html and MAC_A in html and "the device this DUID is linked to" in html

    def test_a_duid_that_is_not_linked_resolves_as_it_always_did(self, world):
        add_device(world, MAC_A, "Kitchen Tablet")
        add_lease(world, "2001:db8:1::c2", DUID_LL_A)
        subject = client_subject.resolve("duid:" + DUID_LL_A)
        assert (subject.mac, subject.mac_source, subject.link_mac) == (MAC_A, "duid", "")

    def test_a_mac_subject_lists_its_duids_and_their_leases(self, logged_in_client, world):
        add_device(world, MAC_A, "Kitchen Tablet")
        device_duids.link(DUID_EN, MAC_A)
        add_lease(world, "2001:db8:1::c3", DUID_EN, subnet=1)
        add_lease(
            world, "2001:db8:1::c4", DUID_CAPTURED, hwaddr="aabbccddee01"
        )  # a lease Kea captured the MAC on: still listed as before
        subject = client_subject.resolve(MAC_A)
        assert [(link["duid"], link["source"]) for link in subject.duid_links] == [(DUID_EN, "manual")]
        assert sorted(a["address"] for a in subject.leases6) == ["2001:db8:1::c3", "2001:db8:1::c4"]
        html = page(logged_in_client, f"/client?q={MAC_A}")
        assert "2001:db8:1::c3" in html and "2001:db8:1::c4" in html
        assert 'id="client-duid-links"' in html and DUID_EN in html and "an administrator" in html
        assert 'action="/devices/duid/unlink"' in html

    def test_a_mac_with_no_link_is_unchanged(self, world):
        add_device(world, MAC_A, "Kitchen Tablet")
        add_lease(world, "2001:db8:1::c5", DUID_CAPTURED, hwaddr="aabbccddee01")
        subject = client_subject.resolve(MAC_A)
        assert subject.duid_links == []
        assert [a["address"] for a in subject.leases6] == ["2001:db8:1::c5"]
        assert all("duid_hex" not in a for a in subject.leases6)

    def test_a_restricted_account_is_not_told_of_a_duid_whose_leases_it_may_not_see(self, client, world):
        from tests.conftest import restricted_client

        add_device(world, MAC_A, "Kitchen Tablet", subnet=1)
        device_duids.link(DUID_HIDDEN, MAC_A)
        add_lease(world, "2001:db8:2::c6", DUID_HIDDEN, subnet=2)
        restricted_client(client, world, [1])
        html = page(client, f"/client?q={MAC_A}")
        assert DUID_HIDDEN not in html and "2001:db8:2::c6" not in html and 'id="client-duid-links"' not in html

    def test_a_restricted_account_does_not_learn_a_mac_through_a_duid_it_can_see(self, client, world):
        from tests.conftest import restricted_client

        add_device(world, MAC_HIDDEN, "Boiler Controller", subnet=2)
        device_duids.link(DUID_EN, MAC_HIDDEN)
        add_lease(world, "2001:db8:1::c7", DUID_EN, subnet=1)
        restricted_client(client, world, [1])
        html = page(client, f"/client?q=duid:{DUID_EN}")
        assert "2001:db8:1::c7" in html  # the DUID's own lease is visible to it
        assert MAC_HIDDEN not in html and "Boiler Controller" not in html

    def test_a_restricted_account_given_a_duid_found_only_in_a_hidden_subnet_still_learns_nothing(self, client, world):
        from tests.conftest import restricted_client

        add_device(world, MAC_A, "Kitchen Tablet", subnet=1)
        device_duids.link(DUID_HIDDEN, MAC_A)
        add_lease(world, "2001:db8:2::c8", DUID_HIDDEN, subnet=2)
        restricted_client(client, world, [1])
        html = page(client, f"/client?q=duid:{DUID_HIDDEN}")
        assert MAC_A not in html and "Kitchen Tablet" not in html and "2001:db8:2::c8" not in html


# ── D5: the six layers ─────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestSixLayers:
    """Where a link is true. LIVE: `device_duids` read on each visit (TestTheDevicesPage, TestTheInvestigationPage). PERSISTED: the table, written by
    `learn` (the cycle) and `link` (the route). DERIVED: the device's addresses on the Devices row, the Investigation page's MAC and its listed DUIDs;
    nothing is cached. DELIVERED: the pages above. RESTORED and EXPORTED: below. A device removed from the inventory keeps its links, as the plugin
    tables keyed by a MAC keep theirs: the link then holds for the device when it is seen again, and a page that finds no device row for a link
    ignores it (TestTheDevicesPage::test_a_link_to_a_device_that_is_gone_leaves_the_lease_on_a_duid_only_row)."""

    def test_the_table_is_in_the_export_and_a_restore_brings_every_row_back(self, world, tmp_path, monkeypatch):
        from jen.services import dbexport

        # the export dials `extensions.JEN_DB_NAME` itself; a test that ran before this one can leave it pointing elsewhere, so it is set to the database this test writes
        with world.cursor() as cur:
            cur.execute("SELECT DATABASE() AS name")
            monkeypatch.setattr(extensions, "JEN_DB_NAME", cur.fetchone()["name"])
        assert "device_duids" in dbexport.JEN_TABLES
        add_device(world, MAC_A)
        add_device(world, MAC_B)
        longest = "ab" * 130
        device_duids.learn([(DUID_EN, MAC_A), (longest, MAC_A)])
        device_duids.link(DUID_EN2, MAC_B)
        before = links(world)
        assert len(before) == 3
        with world.cursor() as cur:
            cur.execute("SELECT duid, mac, source, first_seen, last_seen FROM device_duids ORDER BY duid")
            rows_before = cur.fetchall()
        path = tmp_path / "jen.json.gz"
        meta = dbexport.write_jen_export(str(path), tables=["device_duids"])
        assert meta["row_counts"] == {"device_duids": 3}
        with world.cursor() as cur:
            cur.execute("DELETE FROM device_duids")
        world.commit()
        assert links(world) == {}
        results = dbexport.import_jen(path.read_bytes(), tables_to_restore=["device_duids"], strict=True)
        assert any("device_duids" in line for line in results), results
        assert links(world) == before
        with world.cursor() as cur:
            cur.execute("SELECT duid, mac, source, first_seen, last_seen FROM device_duids ORDER BY duid")
            assert cur.fetchall() == rows_before

    def test_removing_a_device_keeps_its_links(self, logged_in_client, world):
        add_device(world, MAC_A, "Kitchen Tablet")
        device_duids.link(DUID_EN, MAC_A)
        with world.cursor() as cur:
            cur.execute("SELECT id FROM devices WHERE mac=%s", (MAC_A,))
            device_id = cur.fetchone()["id"]
        world.commit()
        logged_in_client.post(f"/devices/delete/{device_id}")
        assert links(world) == {DUID_EN: (MAC_A, "manual")}

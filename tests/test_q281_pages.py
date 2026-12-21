# ruff: noqa: F811, F401 - the fixtures are imported and asked for by name
"""
tests/test_q281_pages.py
────────────────────────
(Q281, lane F1) The rows of the pass on Q280 that are about what a page draws and says:

  TestASuperadminSeesEachPairedSubnetOnce  DK: the new standalone card does not draw a paired subnet twice for a caller who sees its IPv4 pair
  TestTheHiddenPairIsNotNamed              DK's P3: the IPv6 list of the API keys and Users pages names a pair only to a caller who may see it
  TestTheApiKeysScope                      DZ R3: "All subnets" is a stored NULL and nothing else; `[]` and a value that cannot be read are no subnet
  TestSharedNetworksOfARestrictedCaller    R2 and the relay in words: a network is shown (and offered in the Move select) only to a caller who sees a subnet in it
  TestTheLooksAndHints                     the PD heading's space, the hints that IPv6 boxes alone make a key and an account
"""

import copy
import json
from pathlib import Path

import pytest

from jen import extensions
from tests.test_ipv6_access import V4, V6, world
from tests.test_q280_scope6 import _login, _row, made, v6on
from tests.test_q280_subnets6 import V4 as V4N
from tests.test_q280_subnets6 import V6 as V6N
from tests.test_q280_subnets6 import _base
from tests.test_q280_subnets6 import world as net_world


class TestASuperadminSeesEachPairedSubnetOnce:
    def test_subnets_page_and_dashboard_draw_each_subnet_once(self, logged_in_client, world, mock_kea):
        html = logged_in_client.get("/subnets").data.decode()
        for sid in V6:
            assert html.count(f'href="/subnets/edit6/{sid}"') == 1, sid
        dash = logged_in_client.get("/").data.decode()
        for sid in V6:
            assert dash.count(f'id="stat6-meta-{sid}"') == 1, sid

    def test_a_caller_who_sees_the_ipv4_pair_has_the_subnet_inside_that_card_and_only_there(
        self, client, db, made, world, mock_kea, monkeypatch
    ):
        # the kea config the Subnets page reads holds IPv4 subnet 1, so its card is drawn for a caller who may see it
        monkeypatch.setattr(
            "jen.services.kea.kea_command",
            lambda *a, **k: {
                "result": 0,
                "arguments": {
                    "Dhcp4": {"subnet4": [{"id": 1, "subnet": "192.168.1.0/24"}, {"id": 2, "subnet": "192.168.2.0/24"}]}
                },
            },
        )
        _login(client, db, made, "sees_pair", [1, 2], None)
        html = client.get("/subnets").data.decode()
        assert html.count('href="/subnets/edit6/10"') == 1, (
            "subnet 10 is paired with 1, which the caller sees: one card, inside it"
        )
        assert html.count('href="/subnets/edit6/3"') == 1


class TestTheHiddenPairIsNotNamed:
    def test_the_api_keys_page_does_not_name_a_pair_the_caller_may_not_see(self, client, db, made, v6on):
        _login(client, db, made, "keys_hidden", [], [10])
        html = client.get("/settings/api-keys").data.decode()
        assert "V6-ALLOWED-PAIRED-10" in html, "the subnet the caller was given is offered"
        assert "paired with an IPv4 subnet you do not have" in html
        assert "LAN-A" not in html, "the IPv4 subnet the caller may not see is named"

    def test_a_pair_the_caller_sees_is_named(self, client, db, made, v6on):
        _login(client, db, made, "keys_seen", [1], [10])
        html = client.get("/settings/api-keys").data.decode()
        assert "paired with LAN-A" in html

    def test_a_superadmin_sees_every_name(self, logged_in_client, v6on):
        html = logged_in_client.get("/settings/api-keys").data.decode()
        assert "paired with LAN-A" in html and "not paired" in html

    def test_the_users_page_is_a_superadmin_page_and_names_the_pair(self, logged_in_client, v6on):
        html = logged_in_client.get("/settings/users").data.decode()
        assert "paired with LAN-A" in html


def _key_row(html, name):
    for chunk in html.split("<tr>"):
        if f"<strong>{name}</strong>" in chunk:
            return chunk
    raise AssertionError(f"no row for the key {name}")


class TestTheApiKeysScope:
    @pytest.fixture(autouse=True)
    def wiped(self, db):
        def wipe():
            with db.cursor() as cur:
                cur.execute("DELETE FROM api_keys WHERE name LIKE 'q281k_%%'")
            db.commit()

        wipe()
        yield
        wipe()

    def _make(self, client, db, name, stored, six=None):
        client.post("/settings/api-keys/create", data={"name": name, "subnet_ids": ["1"], "subnet6_ids": ["5"]})
        with db.cursor() as cur:
            cur.execute("UPDATE api_keys SET subnet_access=%s, subnet6_access=%s WHERE name=%s", (stored, six, name))
        db.commit()

    @pytest.mark.parametrize(
        "stored,words",
        [
            (None, "All subnets"),
            ("[]", "No IPv4 subnet"),
            ('"abc"', "Scope not readable (no subnet)"),
            ("5", "Scope not readable (no subnet)"),
            ("[true]", "Scope not readable (no subnet)"),
            ("[1]", "LAN-A"),
            (
                '["1"]',
                "LAN-A",
            ),  # the key's own reader (`key_subnet_ids`) reads this as subnet 1, so the page names subnet 1
        ],
    )
    def test_each_scope_reads_as_what_it_is(self, logged_in_client, db, v6on, stored, words):
        name = f"q281k_{abs(hash(str(stored))) % 10000}"
        self._make(logged_in_client, db, name, stored, "[5]")
        row = _key_row(logged_in_client.get("/settings/api-keys").data.decode(), name)
        assert words in row
        for wrong in ("All subnets", "No IPv4 subnet", "Scope not readable"):
            if wrong not in words:
                assert wrong not in row, f"{stored!r} reads {wrong!r}"

    def test_the_ipv6_line_is_beside_each(self, logged_in_client, db, v6on):
        for i, stored in enumerate((None, "[]", '"abc"')):
            name = f"q281k_line{i}"
            self._make(logged_in_client, db, name, stored, "[5]")
            row = _key_row(logged_in_client.get("/settings/api-keys").data.decode(), name)
            assert "IPv6: V6-HIDDEN-UNPAIRED-5" in row, stored

    def test_with_ipv6_off_a_key_with_no_subnet_still_says_so(self, logged_in_client, db, v6on, monkeypatch):
        self._make(logged_in_client, db, "q281k_off", "[]", "[5]")
        from jen.services import kea6

        monkeypatch.setattr(kea6, "is_ipv6_enabled", lambda: False)
        row = _key_row(logged_in_client.get("/settings/api-keys").data.decode(), "q281k_off")
        assert "No IPv4 subnet" in row and "All subnets" not in row and "IPv6:" not in row


NET = {"ip-addresses": ["2001:db8:ffff::70", "2001:db8:ffff::71"]}


@pytest.fixture
def relay_world(net_world):
    for sid in (1, 2):
        cfg = _base()
        cfg["Dhcp6"]["shared-networks"][0]["relay"] = copy.deepcopy(NET)
        net_world.put(sid, cfg, f"sha-{sid}")
    return net_world


class TestSharedNetworksOfARestrictedCaller:
    def test_the_relay_is_read_in_words(self, logged_in_client, relay_world):
        html = logged_in_client.get("/subnets").data.decode()
        assert "relay 2001:db8:ffff::70, 2001:db8:ffff::71" in html
        assert "ip-addresses" not in html and "&#34;" not in html.split("Shared network: campus")[1].split("</h3>")[0]

    def test_a_superadmin_sees_every_network_and_may_move_into_each(self, logged_in_client, relay_world):
        html = logged_in_client.get("/subnets").data.decode()
        assert "Shared network: campus" in html and "Shared network: lab" in html
        assert 'value="lab"' in html and 'value="campus"' in html

    def test_a_caller_who_sees_no_subnet_of_a_network_sees_neither_it_nor_its_words(
        self, client, db, made, relay_world
    ):
        _login(client, db, made, "r2_none", [1], None)
        html = client.get("/subnets").data.decode()
        assert 'href="/subnets/edit6/5"' in html, "the caller's own IPv6 subnet is there"
        for gone in (
            "Shared network: campus",
            "Shared network: lab",
            "vlan70",
            "ffff::70",
            'value="campus"',
            'value="lab"',
        ):
            assert gone not in html, gone

    def test_a_caller_who_sees_a_subnet_in_a_network_sees_it_and_is_offered_only_it(
        self, client, db, made, relay_world
    ):
        _login(client, db, made, "r2_some", [1], [6])
        html = client.get("/subnets").data.decode()
        assert "Shared network: campus" in html and "interface-id vlan70" in html
        assert "relay 2001:db8:ffff::70, 2001:db8:ffff::71" in html
        assert "V6-SIX" in html
        assert "Shared network: lab" not in html and 'value="lab"' not in html
        assert 'value="campus"' in html, "the Move select offers the network the caller sees"


class TestTheLooksAndHints:
    def test_the_pd_heading_has_room_below_it(self, logged_in_client, net_world):
        html = logged_in_client.get("/subnets/edit6/6").data.decode()
        assert '<legend class="stat-label u-fdf33f">Prefix delegation pools</legend>' in html
        css = (Path(__file__).resolve().parent.parent / "static" / "css" / "ui-classes.css").read_text(encoding="utf-8")
        assert ".u-fdf33f.u-fdf33f{margin-bottom:8px}" in css

    def test_the_api_keys_hint_says_ipv6_boxes_alone_make_a_key(self, logged_in_client, v6on):
        html = logged_in_client.get("/settings/api-keys").data.decode()
        assert "With nothing ticked in either list no key is created" in html
        assert "IPv6 boxes alone make a key with no IPv4 subnet" in html

    def test_the_api_keys_hint_is_what_it_was_with_ipv6_off(self, logged_in_client, monkeypatch):
        monkeypatch.setattr(extensions, "SUBNET6_MAP", {})
        html = logged_in_client.get("/settings/api-keys").data.decode()
        assert "With nothing ticked no key is created" in html and "IPv6 boxes" not in html

    def test_the_users_hint_says_the_same_of_an_account(self, logged_in_client, v6on):
        html = logged_in_client.get("/settings/users").data.decode()
        assert html.count("IPv6 boxes alone make an account with no IPv4 subnet") == 2

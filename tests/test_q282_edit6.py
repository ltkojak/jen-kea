# ruff: noqa: F811, F401 - the fixtures are imported and asked for by name
"""
tests/test_q282_edit6.py
────────────────────────
(Q282, lane M) The IPv6 Edit page and the Subnets page, the rows of the grade of the pass on Q281:

  TestAnUntouchedFieldIsNotWritten      EF = R3: the DNS list is read the same way on both sides of the comparison (a file's `a, b` and `a,b,` are one list); the
                                        guide's sentence "a field you left as it was is not written to any server" is true of every field of the page, on two
                                        servers that hold DIFFERENT values (EQ M01 and M03); the address pool's hint
  TestATypedInheritedValueIsWritten     EQ M07: an operator who types the value a lifetime inherits pins it on the subnet
  TestAForgedOpenedWritesNothing          EQ M11: an `opened` equal to an out-of-range posted lifetime writes nothing
  TestAPairedSubnetInANetworkHasACard   EQ M17: DK's loop inside an IPv6 shared network
  TestTheApiKeysStoredScope             EQ M20: a stored scope that is empty text

The worlds are the ones of `tests/test_q281_f2.py` (two Kea hosts whose kea-dhcp6.conf really change) and `tests/test_q281_pages.py`.
"""

import copy
import json

import pytest

from jen import extensions
from tests.test_q280_scope6 import _login, made, v6on
from tests.test_q280_subnets6 import world as net_world
from tests.test_q281_f2 import LONG, _cfg, _page, _subnet, _writes, world
from tests.test_q281_pages import _key_row


def _dns(value):
    return [{"name": "dns-servers", "code": 23, "space": "dhcp6", "csv-format": True, "data": value}]


def _files(w):
    return [copy.deepcopy(w.fake.configs[(host, "dhcp6")]) for host in (1, 2)]


class TestAnUntouchedFieldIsNotWritten:
    @pytest.mark.parametrize(
        "raw",
        [
            "2001:db8::53, 2001:db8::54",  # a space after the comma: Kea holds a list as it was written (FACTS A3 of Q281)
            "2001:db8::53,",  # a trailing comma
            " 2001:db8::53 ,2001:db8::54 ,",
            "2001:db8::53,2001:db8::54",  # the spelling the page writes: it was never a change
        ],
    )
    def test_a_dns_list_the_file_holds_as_it_was_written_is_not_a_change(self, logged_in_client, world, raw):
        for host in (1, 2):
            _subnet(world, host)["option-data"] = _dns(raw)
        data, _fields, _page_html = _page(logged_in_client)
        assert data["dns_servers"] == [raw], "the page shows the list as the file holds it"
        before = _files(world)
        r = logged_in_client.post("/subnets/edit6/5", data=data)
        assert r.status_code == 302
        assert _writes(world) == 0 and not world.calls("restart") and not world.calls("service")
        assert _files(world) == before, "no server's file is touched"

    def test_two_servers_with_different_lists_each_keep_their_own(self, logged_in_client, world):
        _subnet(world, 1)["option-data"] = _dns("2001:db8::53, 2001:db8::54")
        _subnet(world, 2)["option-data"] = _dns("2001:db8::99,")
        data, _fields, _page_html = _page(logged_in_client)
        before = _files(world)
        logged_in_client.post("/subnets/edit6/5", data=data)
        assert _writes(world) == 0 and _files(world) == before

    def test_a_list_typed_in_another_spelling_is_the_same_list(self, logged_in_client, world):
        for host in (1, 2):
            _subnet(world, host)["option-data"] = _dns("2001:db8::53, 2001:db8::54")
        data, _fields, _page_html = _page(logged_in_client)
        data["dns_servers"] = ["2001:db8::53,2001:db8::54"]
        before = _files(world)
        logged_in_client.post("/subnets/edit6/5", data=data)
        assert _writes(world) == 0 and _files(world) == before

    def test_a_list_that_is_changed_is_still_written_to_every_server(self, logged_in_client, world):
        for host in (1, 2):
            _subnet(world, host)["option-data"] = _dns("2001:db8::53, 2001:db8::54")
        data, _fields, _page_html = _page(logged_in_client)
        data["dns_servers"] = ["2001:db8::53, 2001:db8::55"]
        logged_in_client.post("/subnets/edit6/5", data=data)
        for host in (1, 2):
            assert _subnet(world, host)["option-data"][0]["data"] == "2001:db8::53,2001:db8::55", host

    def _different(self, world):
        """Host 1 and host 2 hold DIFFERENT values for every field the page edits; the page reads host 1."""
        for host, valid, preferred, renew, rebind, dns in (
            (1, 5000, 4000, 1100, 2100, "2001:db8::53, 2001:db8::54"),
            (2, 6000, 4500, 1200, 2200, "2001:db8::99,"),
        ):
            s = _subnet(world, host)
            s["valid-lifetime"], s["preferred-lifetime"] = valid, preferred
            s["renew-timer"], s["rebind-timer"] = renew, rebind
            s["option-data"] = _dns(dns)

    def test_an_untouched_save_writes_no_field_to_any_server(self, logged_in_client, world):
        """(EK, EQ M01 and M03) The admin guide says a field you left as it was is not written to any server. Two servers that hold DIFFERENT values for
        every field: the page shows host 1's, the post carries them back, and neither file changes."""
        self._different(world)
        data, _fields, _page_html = _page(logged_in_client)
        assert data["valid_lifetime"] == ["5000"] and data["dns_servers"] == ["2001:db8::53, 2001:db8::54"]
        before = _files(world)
        r = logged_in_client.post("/subnets/edit6/5", data=data)
        assert r.status_code == 302
        assert _writes(world) == 0 and not world.calls("restart")
        assert _files(world) == before

    def test_a_pool_only_save_leaves_each_servers_lifetimes_and_list_as_they_were(self, logged_in_client, world):
        """(EQ M01 and M03) The pool is the one field the operator changed. It is written to both servers; host 2's lifetimes and DNS list are not
        replaced by host 1's, which is what writing a field equal to `opened` would do."""
        self._different(world)
        data, _fields, _page_html = _page(logged_in_client)
        data["pool"] = ["2001:db8:5::300-2001:db8:5::3ff"]
        before = _files(world)
        logged_in_client.post("/subnets/edit6/5", data=data)
        assert _writes(world) == 2
        for host in (1, 2):
            s, was = _subnet(world, host), before[host - 1]["Dhcp6"]["subnet6"][0]
            assert s["pools"] == [{"pool": "2001:db8:5::300-2001:db8:5::3ff"}], host
            assert {k: v for k, v in s.items() if k != "pools"} == {k: v for k, v in was.items() if k != "pools"}, host
        assert _subnet(world, 2)["valid-lifetime"] == 6000 and _subnet(world, 2)["option-data"] == _dns("2001:db8::99,")

    def test_the_address_pools_hint_says_a_changed_list_goes_to_every_server(self, logged_in_client, world):
        """(EF) With two pools the hint no longer says the rest is "preserved as-is when you save": a primary pool that is changed carries the list
        to every server as the page shows it."""
        _subnet(world, 1)["pools"] = [
            {"pool": "2001:db8:5::100-2001:db8:5::1ff"},
            {"pool": "2001:db8:5::400-2001:db8:5::4ff"},
        ]
        html = logged_in_client.get("/subnets/edit6/5").data.decode()
        hint = html.split('id="f-pool-hint3"', 1)[1].split("</div>", 1)[0]
        assert "This subnet has 2 pools in Kea." in hint
        assert "A pool list you change here is written to every Kea server as this page shows it." in hint
        assert "preserved as-is" not in hint


class TestATypedInheritedValueIsWritten:
    def test_the_value_a_lifetime_inherits_is_written_when_the_operator_types_it(self, logged_in_client, world):
        """(EQ M07) The global section sets 4000 and the subnet sets none: the input is empty and its placeholder says `inherited: 4000`. An operator who
        types 4000 pins it on the subnet, on every server; `opened` holds the subnet's OWN value (empty), not the inherited one."""
        data, _fields, _page_html = _page(logged_in_client)
        assert data["valid_lifetime"] == [""]
        assert json.loads(data["opened"][0])["valid_lifetime"] == ""
        data["valid_lifetime"] = ["4000"]
        logged_in_client.post("/subnets/edit6/5", data=data)
        for host in (1, 2):
            assert _subnet(world, host)["valid-lifetime"] == 4000, host


class TestAForgedOpenedWritesNothing:
    def test_an_opened_that_equals_an_out_of_range_lifetime_writes_nothing(self, logged_in_client, world):
        """(EQ M11) `opened` is trusted for nothing but "leave as is". A post whose `opened` equals its own out-of-range lifetime is "leave as is": the
        value is read by no check and written to no server (3.0.5 wraps a lifetime over 4294967295: row DL of Q280)."""
        data, _fields, _page_html = _page(logged_in_client)
        opened = json.loads(data["opened"][0])
        opened["valid_lifetime"] = LONG
        data["opened"] = [json.dumps(opened)]
        data["valid_lifetime"] = [LONG]
        before = _files(world)
        r = logged_in_client.post("/subnets/edit6/5", data=data)
        assert r.status_code == 302
        assert _writes(world) == 0 and _files(world) == before
        for host in (1, 2):
            assert "valid-lifetime" not in _subnet(world, host), host

    def test_the_same_value_with_an_honest_opened_is_refused_by_name(self, logged_in_client, world):
        data, _fields, _page_html = _page(logged_in_client)
        data["valid_lifetime"] = [LONG]
        before = _files(world)
        logged_in_client.post("/subnets/edit6/5", data=data)
        assert _writes(world) == 0 and _files(world) == before
        with logged_in_client.session_transaction() as sess:
            assert "A lifetime is at most 4294967295 seconds." in [m for _c, m in sess["_flashes"]]


class TestAPairedSubnetInANetworkHasACard:
    """(EQ M17, DK) An IPv6 subnet paired with an IPv4 subnet the caller does not see is drawn on its own. When it sits in a shared network, the
    network's own loop draws it: the loop's condition is "its pair is not drawn for this caller", not "it has no pair"."""

    @pytest.fixture
    def paired_in_a_network(self, net_world, monkeypatch):
        # IPv6 subnet 6 sits in the shared network `campus` (the world's file); it is paired with IPv4 subnet 2
        monkeypatch.setitem(extensions.SUBNET6_MAP, 6, {**extensions.SUBNET6_MAP[6], "paired_subnet4_id": 2})
        return net_world

    def test_a_caller_who_does_not_see_the_pair_has_the_subnet_in_the_network_once(
        self, client, db, made, paired_in_a_network
    ):
        _login(client, db, made, "q282_m17_a", [1], [6])
        html = client.get("/subnets").data.decode()
        assert html.count('href="/subnets/edit6/6"') == 1, (
            "subnet 6 has its card: the pair is not drawn for this caller"
        )
        card = html.split('href="/subnets/edit6/6"')[0]
        assert "Shared network: campus" in card, "the card is under its network's heading"
        assert "No subnets in this network yet." not in html

    def test_a_superadmin_has_it_once(self, logged_in_client, paired_in_a_network):
        html = logged_in_client.get("/subnets").data.decode()
        assert html.count('href="/subnets/edit6/6"') == 1


class TestTheApiKeysStoredScope:
    """(EQ M20) "All subnets" is a stored NULL and nothing else. A stored scope that is empty text is no list: it reads as no subnet."""

    @pytest.fixture(autouse=True)
    def wiped(self, db):
        def wipe():
            with db.cursor() as cur:
                cur.execute("DELETE FROM api_keys WHERE name LIKE 'q282k_%%'")
            db.commit()

        wipe()
        yield
        wipe()

    def test_empty_text_is_not_all_subnets(self, logged_in_client, db, v6on, monkeypatch):
        logged_in_client.post("/settings/api-keys/create", data={"name": "q282k_empty", "subnet_ids": ["1"]})
        # a JSON column refuses empty text (MariaDB's implicit json_valid check, error 4025): the one way to hold it is a row edited by hand with the
        # check off for this connection. MySQL has no such switch, and there the state cannot exist.
        with db.cursor() as cur:
            try:
                cur.execute("SET check_constraint_checks=0")
            except Exception:
                pytest.skip("this server has no way to hold empty text in a JSON column")
            try:
                cur.execute("UPDATE api_keys SET subnet_access='' WHERE name=%s", ("q282k_empty",))
            finally:
                cur.execute("SET check_constraint_checks=1")
        db.commit()
        row = _key_row(logged_in_client.get("/settings/api-keys").data.decode(), "q282k_empty")
        assert "Scope not readable (no subnet)" in row and "All subnets" not in row

"""
tests/test_q281_f2.py
─────────────────────
Q281 (lane F2): the edit page and the engine rows of the pass on Q280.

DN and DM: the IPv6 edit page writes only what the operator changed. The page carries what it was opened with (`opened`), a field equal to it is
not written, and a value the subnet inherits is a placeholder, never the input's value. The R5 case of the pass (two servers whose pools differ,
a lifetime-only save) is a test here.
DL: a lifetime is at most 4294967295, a zone id is no part of a prefix. R6: a prefix is stored canonical. DM's third finding: every IPv6 write
route says why when no server takes a change to kea-dhcp6.conf. DR: a key's list with a bool in it is no subnet. M85: `session_subnets`.

The Kea hosts are `tests/_author_world.World`, as in `tests/test_q280_subnets6.py`.
"""

import copy
import html.parser
import json
from types import SimpleNamespace

import pytest

from jen import extensions
from tests._author_world import World

V4 = {1: {"name": "LAN-A", "cidr": "192.168.1.0/24"}}
V6 = {5: {"name": "V6-FIVE", "cidr": "2001:db8:5::/64", "paired_subnet4_id": None}}

LONG = "4294967296"  # one more than a lifetime can be


def _cfg(host):
    """Host 1 and host 2 hold subnet 5 with different address pools and PD pools: two servers that are not an HA pair. The global section sets the
    lifetimes, the subnet sets none of its own."""
    s5 = {"id": 5, "subnet": "2001:db8:5::/64", "pools": [{"pool": "2001:db8:5::100-2001:db8:5::1ff"}]}
    s5["pd-pools"] = [{"prefix": "2001:db8:6000::", "prefix-len": 48, "delegated-len": 56, "pool-id": 4}]
    if host == 2:
        s5["pools"] = [{"pool": "2001:db8:5::200-2001:db8:5::2ff"}]
        s5["pd-pools"].append({"prefix": "2001:db8:6100::", "prefix-len": 48, "delegated-len": 60, "pool-id": 9})
    return {
        "Dhcp6": {
            "interfaces-config": {"interfaces": []},
            "valid-lifetime": 4000,
            "preferred-lifetime": 3000,
            "renew-timer": 1000,
            "rebind-timer": 2000,
            "subnet6": [s5],
        }
    }


@pytest.fixture
def world(monkeypatch, db, mock_kea, ipv6_flag_on):
    w = World(monkeypatch)
    monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal", lambda server, cfg: "")
    monkeypatch.setattr(
        "jen.services.investigation_logging.file_write_refusal_for", lambda server, cfg, service="dhcp4": ""
    )
    w.fake.responses["service"] = {"ok": True, "unit": "kea-dhcp6-server", "state": "active"}
    for sid in (1, 2):
        w.put(sid, _cfg(sid), f"sha-{sid}")
    monkeypatch.setattr(extensions, "SUBNET_MAP", copy.deepcopy(V4))
    monkeypatch.setattr(extensions, "SUBNET6_MAP", copy.deepcopy(V6))
    # kea-dhcp6 answers `config-get` with what host 1's file holds now: the page reads ONE server
    monkeypatch.setattr(
        "jen.services.kea6.kea6_command",
        lambda command, arguments=None, server=None: {
            "result": 0,
            "arguments": {"Dhcp6": w.fake.configs[(1, "dhcp6")]["Dhcp6"]},
        },
    )
    return w


class _Form(html.parser.HTMLParser):
    """The fields of `#edit-subnet-form` as a browser posts them: every named input with the value the page put in it, nothing inside a `<template>`."""

    def __init__(self):
        super().__init__()
        self.inside, self.template, self.fields = False, 0, []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "template":
            self.template += 1
        if tag == "form":
            self.inside = a.get("id") == "edit-subnet-form"
        if not self.inside or self.template:
            return
        if tag == "input" and a.get("name") and a.get("type") not in ("submit", "button", "checkbox"):
            self.fields.append((a["name"], a.get("value") or "", a.get("placeholder") or ""))

    def handle_endtag(self, tag):
        if tag == "template":
            self.template -= 1
        if tag == "form":
            self.inside = False


def _page(client, subnet_id=5):
    page = client.get(f"/subnets/edit6/{subnet_id}").data.decode()
    form = _Form()
    form.feed(page)
    data = {}
    for name, value, _placeholder in form.fields:
        data.setdefault(name, []).append(value)
    data.pop("csrf_token", None)
    return data, form.fields, page


def _subnet(w, host):
    return w.fake.configs[(host, "dhcp6")]["Dhcp6"]["subnet6"][0]


def _writes(w):
    return len(w.calls("apply-config"))


class TestTheEditPageWritesOnlyWhatWasChanged:
    def test_a_lifetime_only_save_leaves_the_other_servers_pools_byte_for_byte(self, logged_in_client, world):
        # (DN, reader R's R5) two servers whose address pools and PD pools differ; the page read host 1
        data, _fields, _page_html = _page(logged_in_client)
        data["valid_lifetime"] = ["7200"]
        before2 = copy.deepcopy(_subnet(world, 2))
        logged_in_client.post("/subnets/edit6/5", data=data)
        h1, h2 = _subnet(world, 1), _subnet(world, 2)
        assert h1["valid-lifetime"] == 7200 and h2["valid-lifetime"] == 7200
        assert h2["pools"] == before2["pools"] == [{"pool": "2001:db8:5::200-2001:db8:5::2ff"}]
        assert h2["pd-pools"] == before2["pd-pools"]
        assert {k: v for k, v in h2.items() if k != "valid-lifetime"} == before2
        assert {k: v for k, v in h1.items() if k != "valid-lifetime"} == _cfg(1)["Dhcp6"]["subnet6"][0]

    def test_an_untouched_save_is_nothing_to_change_and_no_restart(self, logged_in_client, world):
        data, _fields, _page_html = _page(logged_in_client)
        r = logged_in_client.post("/subnets/edit6/5", data=data)
        assert r.status_code == 302
        assert _writes(world) == 0 and not world.calls("restart") and not world.calls("service")
        assert [_cfg(1), _cfg(2)] == [world.fake.configs[(1, "dhcp6")], world.fake.configs[(2, "dhcp6")]]

    def test_a_pd_only_save_pins_no_lifetime(self, logged_in_client, world, db):
        data, _fields, _page_html = _page(logged_in_client)
        data["pd_delegated_len"] = ["60"]
        logged_in_client.post("/subnets/edit6/5", data=data)
        for host in (1, 2):
            s = _subnet(world, host)
            for key in ("valid-lifetime", "preferred-lifetime", "renew-timer", "rebind-timer"):
                assert key not in s, (host, key)
        assert _subnet(world, 1)["pd-pools"] == [
            {"prefix": "2001:db8:6000::", "prefix-len": 48, "delegated-len": 60, "pool-id": 4}
        ], "its `pool-id` is kept (Q291, E16)"
        # host 2 is written the same list (the operator changed it), and its address pool stays its own
        assert _subnet(world, 2)["pools"] == [{"pool": "2001:db8:5::200-2001:db8:5::2ff"}]

    def test_an_inherited_lifetime_is_a_placeholder_and_is_not_written(self, logged_in_client, world):
        data, fields, page = _page(logged_in_client)
        by_name = {name: (value, placeholder) for name, value, placeholder in fields}
        for name, global_value in (
            ("valid_lifetime", "4000"),
            ("preferred_lifetime", "3000"),
            ("renew_timer", "1000"),
            ("rebind_timer", "2000"),
        ):
            value, placeholder = by_name[name]
            assert value == "", f"{name} must not carry the inherited value"
            assert placeholder == f"inherited: {global_value}"
        assert "(inherited, left as it is unless you enter a value)" in page
        # a save that changes the pool alone writes the pool and no lifetime
        data["pool"] = ["2001:db8:5::300-2001:db8:5::3ff"]
        logged_in_client.post("/subnets/edit6/5", data=data)
        for host in (1, 2):
            s = _subnet(world, host)
            assert s["pools"] == [{"pool": "2001:db8:5::300-2001:db8:5::3ff"}]
            assert not any(k.endswith(("lifetime", "timer")) for k in s), host

    def test_a_value_the_subnet_sets_itself_is_the_inputs_value(self, logged_in_client, world):
        for host in (1, 2):
            world.fake.configs[(host, "dhcp6")]["Dhcp6"]["subnet6"][0]["valid-lifetime"] = 5000
        data, fields, _page_html = _page(logged_in_client)
        assert data["valid_lifetime"] == ["5000"]
        # leaving it as it is is nothing to change; changing it writes it
        assert logged_in_client.post("/subnets/edit6/5", data=data).status_code == 302
        assert _writes(world) == 0
        data["valid_lifetime"] = ["6000"]
        logged_in_client.post("/subnets/edit6/5", data=data)
        assert _subnet(world, 1)["valid-lifetime"] == 6000 and _subnet(world, 2)["valid-lifetime"] == 6000

    def test_a_dns_list_equal_to_the_opened_one_is_not_written_and_a_changed_one_is(self, logged_in_client, world):
        for host in (1, 2):
            world.fake.configs[(host, "dhcp6")]["Dhcp6"]["subnet6"][0]["option-data"] = [
                {"name": "dns-servers", "code": 23, "space": "dhcp6", "csv-format": True, "data": "2001:db8::53"}
            ]
        data, _fields, _page_html = _page(logged_in_client)
        assert data["dns_servers"] == ["2001:db8::53"]
        logged_in_client.post("/subnets/edit6/5", data=data)
        assert _writes(world) == 0
        data["dns_servers"] = ["2001:db8::53,2001:db8::54"]
        logged_in_client.post("/subnets/edit6/5", data=data)
        assert _subnet(world, 2)["option-data"][0]["data"] == "2001:db8::53,2001:db8::54"

    def test_the_preview_lists_exactly_what_will_be_written(self, logged_in_client, world):
        data, _fields, _page_html = _page(logged_in_client)
        assert logged_in_client.post("/subnets/edit6/5/preview", data=data).get_json()["no_changes"] is True
        data["valid_lifetime"] = ["7200"]
        answer = logged_in_client.post("/subnets/edit6/5/preview", data=data).get_json()
        assert [d["field"] for d in answer["diff"]] == ["Valid Lifetime"]
        assert answer["diff"][0]["new"] == "7200"
        assert _writes(world) == 0

    def test_a_post_with_no_opened_field_keeps_the_earlier_meaning(self, logged_in_client, world):
        # a script, or a page opened before this release: every non-empty field is written as it always was
        logged_in_client.post("/subnets/edit6/5", data={"valid_lifetime": "7200", "preferred_lifetime": "3600"})
        assert _subnet(world, 1)["valid-lifetime"] == 7200 and _subnet(world, 1)["preferred-lifetime"] == 3600

    @pytest.mark.parametrize("garbage", ["", "nonsense", "[1]", '{"pool": 1}', json.dumps({"pool": ""})])
    def test_an_opened_field_that_cannot_be_read_is_no_opened_field(self, logged_in_client, world, garbage):
        logged_in_client.post("/subnets/edit6/5", data={"valid_lifetime": "7200", "opened": garbage})
        assert _subnet(world, 1)["valid-lifetime"] == 7200

    def test_a_page_that_could_not_read_kea_posts_nothing_it_did_not_show(self, logged_in_client, world, monkeypatch):
        monkeypatch.setattr("jen.services.kea6.kea6_command", lambda *a, **k: {"result": 1, "text": "down"})
        data, _fields, page = _page(logged_in_client)
        assert "pd_rows_present" not in data and "could not be read" in page

    def test_the_page_says_a_changed_pool_list_goes_to_every_server(self, logged_in_client, world, monkeypatch):
        """(DN) The rows are one server's; a list that is changed is written to every server as shown. The page says so where the rows are, and
        not where it shows no rows."""
        sentence = "A pool list you change here is written to every Kea server as this page shows it."
        assert sentence in _page(logged_in_client)[2]
        monkeypatch.setattr("jen.services.kea6.kea6_command", lambda *a, **k: {"result": 1, "text": "down"})
        assert sentence not in _page(logged_in_client)[2]


class TestLifetimesAreAtMost32Bits:
    def test_the_one_check(self):
        from jen.services.text import MAX_LIFETIME, lifetime_error

        assert MAX_LIFETIME == 4294967295
        assert lifetime_error("", "Valid Lifetime") is None
        assert lifetime_error("4294967295", "Valid Lifetime") is None
        assert lifetime_error("1", "Valid Lifetime") is None
        assert lifetime_error("4294967296", "Valid Lifetime") == "A lifetime is at most 4294967295 seconds."
        assert lifetime_error("9" * 25, "Valid Lifetime") == "A lifetime is at most 4294967295 seconds."
        for bad in ("0", "-5", "+5", "abc", "1.5", "\uff15"):
            assert lifetime_error(bad, "Renew Timer") == "Renew Timer must be a positive integer (seconds).", bad

    @pytest.mark.parametrize("field", ["valid_lifetime", "preferred_lifetime", "renew_timer", "rebind_timer"])
    def test_ipv6_edit_and_its_preview_refuse_it(self, logged_in_client, world, field):
        r = logged_in_client.post("/subnets/edit6/5", data={field: LONG})
        assert r.status_code == 302 and _writes(world) == 0
        with logged_in_client.session_transaction() as sess:
            assert "A lifetime is at most 4294967295 seconds." in [m for _c, m in sess["_flashes"]]
        answer = logged_in_client.post("/subnets/edit6/5/preview", data={field: LONG})
        assert answer.status_code == 400 and answer.get_json()["error"] == "A lifetime is at most 4294967295 seconds."

    def test_the_largest_one_is_written(self, logged_in_client, world):
        logged_in_client.post("/subnets/edit6/5", data={"valid_lifetime": "4294967295"})
        assert _subnet(world, 1)["valid-lifetime"] == 4294967295

    @pytest.mark.parametrize("field", ["valid_lifetime", "preferred_lifetime", "renew_timer", "rebind_timer"])
    def test_ipv6_add_refuses_it(self, logged_in_client, world, field):
        data = {"subnet_id": "9", "name": "Guest", "cidr": "2001:db8:9::/64", field: LONG}
        r = logged_in_client.post("/subnets/add6", data=data)
        assert r.status_code == 302 and _writes(world) == 0
        with logged_in_client.session_transaction() as sess:
            assert "A lifetime is at most 4294967295 seconds." in [m for _c, m in sess["_flashes"]]

    @pytest.mark.parametrize("field", ["valid_lifetime", "renew_timer", "rebind_timer"])
    def test_ipv4_add_refuses_it(self, logged_in_client, db, mock_kea, monkeypatch, field):
        monkeypatch.setattr(extensions, "SUBNET_MAP", copy.deepcopy(V4))
        data = {
            "subnet_id": "9",
            "name": "Guest",
            "cidr": "10.9.0.0/24",
            "pool": "10.9.0.10-10.9.0.200",
            field: LONG,
        }
        r = logged_in_client.post("/subnets/add", data=data)
        assert r.status_code == 302
        with logged_in_client.session_transaction() as sess:
            assert "A lifetime is at most 4294967295 seconds." in [m for _c, m in sess["_flashes"]]

    @pytest.mark.parametrize("field", ["valid_lifetime", "renew_timer", "rebind_timer"])
    def test_ipv4_edit_refuses_it(self, logged_in_client, db, mock_kea, monkeypatch, field):
        monkeypatch.setattr(extensions, "SUBNET_MAP", copy.deepcopy(V4))
        r = logged_in_client.post("/subnets/edit/1", data={field: LONG})
        assert r.status_code == 302
        with logged_in_client.session_transaction() as sess:
            assert "A lifetime is at most 4294967295 seconds." in [m for _c, m in sess["_flashes"]]


class TestAPrefixIsCanonical:
    def test_a_prefix_typed_in_another_spelling_is_stored_and_written_canonical(self, logged_in_client, world):
        r = logged_in_client.post(
            "/subnets/add6", data={"subnet_id": "9", "name": "Guest", "cidr": "2001:DB8:9:0::/64", "pool": ""}
        )
        assert r.status_code == 302
        for host in (1, 2):
            blocks = [s for s in world.fake.configs[(host, "dhcp6")]["Dhcp6"]["subnet6"] if s["id"] == 9]
            assert [b["subnet"] for b in blocks] == ["2001:db8:9::/64"]
        assert world.subnet_writes, "Jen's own record was written"
        record = world.subnet_writes[-1]
        assert record[9]["cidr"] == "2001:db8:9::/64"

    def test_a_zone_id_in_a_subnet_prefix_is_refused(self, logged_in_client, world):
        logged_in_client.post("/subnets/add6", data={"subnet_id": "9", "name": "Guest", "cidr": "fe80::%eth0/64"})
        assert _writes(world) == 0 and world.subnet_writes == []

    def test_a_zone_id_in_a_delegated_prefix_is_refused_by_the_edit_page(self, logged_in_client, world):
        data, _fields, _page_html = _page(logged_in_client)
        data["pd_prefix"] = ["fe80::%eth0"]
        data["pd_prefix_len"] = ["64"]
        data["pd_delegated_len"] = ["64"]
        data["pd_excluded_prefix"] = [""]
        data["pd_excluded_len"] = [""]
        r = logged_in_client.post("/subnets/edit6/5", data=data)
        assert r.status_code == 302 and _writes(world) == 0
        with logged_in_client.session_transaction() as sess:
            assert any("is not an IPv6 network address" in m for _c, m in sess["_flashes"])

    def test_the_excluded_prefix_rule_reaches_the_edit_page(self, logged_in_client, world):
        data, _fields, _page_html = _page(logged_in_client)
        data["pd_excluded_prefix"] = ["2001:db8:6000:100::", ""]
        data["pd_excluded_len"] = ["64", ""]
        data["pd_prefix"] = data["pd_prefix"][:1]
        logged_in_client.post("/subnets/edit6/5", data=data)
        assert _writes(world) == 0


class TestNoServerSaysWhy:
    """DM: with no server that takes a change to kea-dhcp6.conf, a POST is told so and nothing is written (the six routes said nothing)."""

    @pytest.fixture
    def no_target(self, world, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "api-only", "api_url": "http://127.0.0.1:1"}])
        monkeypatch.setattr("jen.routes.subnets._dhcp6_write_targets", lambda: False)
        return world

    @pytest.mark.parametrize(
        "path, data",
        [
            ("/subnets/add6", {"subnet_id": "9", "name": "Guest", "cidr": "2001:db8:9::/64"}),
            ("/subnets/delete6/5", {}),
            ("/subnets/move6/5", {"shared_network": ""}),
            ("/subnets/shared-networks6/add", {"name": "lab"}),
            ("/subnets/shared-networks6/delete", {"name": "lab"}),
            ("/subnets/edit6/5", {"valid_lifetime": "7200"}),
        ],
    )
    def test_each_post_flashes_the_sentence_and_redirects(self, logged_in_client, no_target, path, data):
        from jen.routes.subnets import _NO_DHCP6_TARGET

        r = logged_in_client.post(path, data=data)
        assert r.status_code == 302
        with logged_in_client.session_transaction() as sess:
            assert [m for _c, m in sess["_flashes"]] == [_NO_DHCP6_TARGET], path
        assert _writes(no_target) == 0 and no_target.subnet_writes == []

    def test_the_preview_says_why_in_its_one_row(self, logged_in_client, no_target):
        answer = logged_in_client.post("/subnets/edit6/5/preview", data={"valid_lifetime": "7200"}).get_json()
        assert answer["all_passed"] is False
        assert "none has an SSH host" in answer["servers"][0]["message"]

    def test_with_a_target_the_sentence_is_not_flashed(self, logged_in_client, world):
        from jen.routes.subnets import _NO_DHCP6_TARGET

        logged_in_client.post("/subnets/edit6/5", data={"valid_lifetime": "7200"})
        with logged_in_client.session_transaction() as sess:
            assert _NO_DHCP6_TARGET not in [m for _c, m in sess.get("_flashes", [])]


class TestAKeysListWithABoolIsNoSubnet:
    @pytest.mark.parametrize(
        "stored, expected",
        [
            ("[true]", set()),
            ("[1, true]", set()),
            ("[false]", set()),
            ([True], set()),
            ("[1, 2]", {1, 2}),
            ("[]", set()),
            (None, None),
            ("not json", set()),
        ],
    )
    def test_key_subnet_ids(self, stored, expected):
        from jen.services.api_auth import key_subnet_ids

        assert key_subnet_ids({"subnet_access": stored}) == expected

    def test_a_key_stored_as_true_reads_no_subnet_where_the_accounts_reader_does_too(self):
        from jen.models.user import read_subnet_scope
        from jen.services.api_auth import filter_subnet_ids, key_subnet6_ids

        row = {"subnet_access": "[true]", "subnet6_access": "[true]"}
        assert filter_subnet_ids(row, [1, 2, 3]) == []
        assert key_subnet6_ids(row) == set() and read_subnet_scope("[true]") == []


class TestSessionSubnets:
    def test_an_account_with_every_subnet_has_none(self, monkeypatch):
        # (M85) None is "every subnet"; a narrowed set here would narrow a superadmin's Timeline to the pair rule
        from jen.services import access

        monkeypatch.setattr(
            access,
            "current_user",
            SimpleNamespace(all_subnets=True, subnet6_access_list=(7,), accessible_subnet_ids=lambda subnet_map: {1}),
        )
        monkeypatch.setattr(extensions, "SUBNET_MAP", copy.deepcopy(V4))
        assert access.session_subnets() is None

    def test_an_account_with_some_has_its_ids_and_its_own_ipv6_ids(self, monkeypatch):
        from jen.services import access

        user = SimpleNamespace(
            all_subnets=False,
            subnet6_access_list=(7,),
            accessible_subnet_ids=lambda subnet_map: {1},
        )
        monkeypatch.setattr(access, "current_user", user)
        monkeypatch.setattr(extensions, "SUBNET_MAP", copy.deepcopy(V4))
        got = access.session_subnets()
        assert set(got) == {1} and got.own6 == frozenset({7})

"""
tests/test_q286_import_plans.py
────────────────────────────────
(Q286) The import wizard's plan handling (rows JH, JT, JU, KV), the `interface` of an imported or hand-made IPv6 subnet (JQ), the sentence about
dropped reservation options (JV), the move routes' missing field (JE) and a deleted subnet's id leaving the grants (JB).

Two or one Kea hosts whose config files really change (`tests/_author_world.World`); SSH, the helper and the restart are stand-ins. Every form
posts the plan id of the page it was made from, as the templates do.
"""

import copy
import io
import json
import pathlib
import re

import pytest

from jen import extensions
from jen.routes import subnets as routes
from tests._author_world import A, B, World
from tests._import_plan import previewed

ROOT = pathlib.Path(__file__).resolve().parent.parent
ISC6 = ROOT / "tests/fixtures/isc6/dhcpd6-basic.conf"

ISC4 = b"""
default-lease-time 600;
subnet 10.20.0.0 netmask 255.255.255.0 {
    range 10.20.0.50 10.20.0.60;
    host one { hardware ethernet 00:11:22:33:44:01; fixed-address 10.20.0.10; }
    host two { hardware ethernet 00:11:22:33:44:02; fixed-address 10.20.0.11; }
}
"""


def _base6():
    return {"Dhcp6": {"interfaces-config": {"interfaces": []}, "subnet6": [{"id": 5, "subnet": "2001:db8:5::/64"}]}}


def _base4():
    return {"Dhcp4": {"subnet4": [], "client-classes": [], "shared-networks": []}}


def _restart_ok(server, op, payload):
    return {"ok": True, "unit": "kea", "state": "active"}


@pytest.fixture
def world(monkeypatch, db, mock_kea, ipv6_flag_on):
    from jen.services.kea_store import host6_writes, host_writes

    w = World(monkeypatch)
    monkeypatch.setattr(routes, "_WIN_IMPORT_PLANS", {})
    monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal", lambda server, cfg: "")
    monkeypatch.setattr(
        "jen.services.investigation_logging.file_write_refusal_for", lambda server, cfg, service="dhcp4": ""
    )
    w.fake.responses["service"] = _restart_ok
    for sid in (1, 2):
        w.put(sid, _base6(), f"sha6-{sid}")
        w.fake.configs[(sid, "dhcp4")] = _base4()
        w.fake.shas[(sid, "dhcp4")] = f"sha4-{sid}"
    monkeypatch.setattr(extensions, "SUBNET6_MAP", {5: {"name": "V6-FIVE", "cidr": "2001:db8:5::/64"}})
    monkeypatch.setattr(extensions, "SUBNET_MAP", {})
    w.subnet4_writes = []
    monkeypatch.setattr("jen.config.write_subnets_config", lambda m: w.subnet4_writes.append(m))
    monkeypatch.setattr(
        "jen.services.kea6.kea6_command",
        lambda command, arguments=None, server=None: {
            "result": 0,
            "arguments": {"Dhcp6": w.fake.configs[((server or A)["id"], "dhcp6")]["Dhcp6"]},
        },
    )
    monkeypatch.setattr(host6_writes, "new_goes_to6", lambda: host6_writes.CONFIG)
    monkeypatch.setattr(host_writes, "new_goes_to", lambda: host_writes.CONFIG)
    w.database = []
    monkeypatch.setattr(host6_writes, "kea_add6", lambda r: w.database.append(r) or {"result": 0, "text": "added"})
    return w


def _servers(monkeypatch, *which):
    monkeypatch.setattr(extensions, "KEA_SERVERS", [dict(s) for s in which])


def _subnets6(w, server):
    return {s["id"]: s for s in w.fake.configs[(server, "dhcp6")]["Dhcp6"]["subnet6"]}


def _upload6(client, data=None):
    r = client.post(
        "/subnets/import-isc6",
        data={"conf_file": (io.BytesIO(data or ISC6.read_bytes()), "dhcpd6.conf")},
        content_type="multipart/form-data",
    )
    return r.headers["Location"].split("plan=")[1]


def _upload4(client, data=ISC4):
    r = client.post(
        "/subnets/import-isc",
        data={"conf_file": (io.BytesIO(data), "dhcpd.conf")},
        content_type="multipart/form-data",
    )
    return r.headers["Location"].split("plan=")[1]


def _form6(plan, keys=("s1", "s2"), first=60, **extra):
    form = {"plan_id": plan, "server_options": "1", "classes": "1"}
    for n, key in enumerate(keys):
        form.update({f"id_{key}": str(first + n), f"name_{key}": f"six{n}", f"include_{key}": "1"})
    form.update(extra)
    return form


def _form4(plan, first=30):
    return {
        "plan_id": plan,
        "server_options": "1",
        "classes": "1",
        "include_10.20.0.0": "1",
        "id_10.20.0.0": str(first),
        "name_10.20.0.0": "lan20",
    }


def _preview6(client, plan, **kw):
    return client.post("/subnets/import-isc6/preview", data=_form6(plan, **kw), follow_redirects=True)


def _apply6(client, plan):
    return client.post(
        "/subnets/import-isc6/apply", data={"plan_id": plan, "previewed": previewed(plan)}, follow_redirects=True
    )


def _rows(w, server):
    return [r for s in _subnets6(w, server).values() for r in s.get("reservations") or []]


def _text(response):
    return response.data.decode()


class TestAllWriteTargets:
    def test_JH_two_servers_take_the_subnets_and_every_reservation_together(self, logged_in_client, world, db):
        """JH: a two-server import used to write the subnets to the first server and lose every file reservation."""
        plan = _upload6(logged_in_client)
        r = _preview6(logged_in_client, plan)
        assert "kea-a and kea-b" in _text(r) and "Apply this import to kea-a and kea-b" in _text(r)
        r = _apply6(logged_in_client, plan)
        body = _text(r)
        assert "Import Complete" in body and "Reservations: 2 added, 0 failed." in body, body
        for server in (1, 2):
            assert set(_subnets6(world, server)) == {5, 60, 61}, server
            assert len(_rows(world, server)) == 2, server
        assert routes._WIN_IMPORT_PLANS == {}

    def test_JH_two_servers_take_an_ipv4_import_too(self, logged_in_client, world):
        """JH, the IPv4 importer (the same in stable)."""
        plan = _upload4(logged_in_client)
        logged_in_client.post("/subnets/import-isc/preview", data=_form4(plan))
        r = logged_in_client.post(
            "/subnets/import-isc/apply", data={"plan_id": plan, "previewed": previewed(plan)}, follow_redirects=True
        )
        assert "Reservations: 2 added, 0 failed." in _text(r)
        for server in (1, 2):
            (subnet,) = world.fake.configs[(server, "dhcp4")]["Dhcp4"]["subnet4"]
            assert subnet["id"] == 30 and len(subnet["reservations"]) == 2, server

    def test_JH_servers_that_would_not_take_the_same_import_get_nothing_and_say_which(self, logged_in_client, world):
        """JH: kea-b already holds one of the prefixes, so the set cannot be the same on both: nothing anywhere."""
        world.fake.configs[(2, "dhcp6")]["Dhcp6"]["subnet6"].append({"id": 9, "subnet": "2001:db8:0:2::/64"})
        before = {s: copy.deepcopy(world.fake.configs[(s, "dhcp6")]) for s in (1, 2)}
        plan = _upload6(logged_in_client)
        r = _preview6(logged_in_client, plan)
        body = _text(r)
        assert "kea-a and kea-b would not take the same import" in body and "already exists" in body
        assert re.search(r"<button[^>]*disabled", body)
        r = _apply6(logged_in_client, plan)
        assert "passing config test" in _text(r)
        assert {s: world.fake.configs[(s, "dhcp6")] for s in (1, 2)} == before and world.subnet_writes == []

    def test_JH_a_second_server_that_refuses_the_write_leaves_the_first_as_it_was(self, logged_in_client, world):
        """JH: the usual rollback; nothing is recorded in Jen."""
        before = copy.deepcopy(world.fake.configs)
        plan = _upload6(logged_in_client)
        _preview6(logged_in_client, plan)
        world.fail_apply = {2}
        r = _apply6(logged_in_client, plan)
        assert "The import was not applied" in _text(r)
        assert world.fake.configs == before and world.subnet_writes == []

    def test_JH_a_restart_that_fails_on_one_of_two_servers_puts_both_back_and_can_be_applied_again(
        self, logged_in_client, world
    ):
        before = copy.deepcopy(world.fake.configs)
        plan = _upload6(logged_in_client)
        _preview6(logged_in_client, plan)
        world.fake.responses["service"] = lambda server, op, payload: (
            {"ok": False, "error": "restart-failed", "detail": "boom"}
            if payload.get("action") == "restart" and server["id"] == 2
            else {"ok": True, "unit": "kea", "state": "active"}
        )
        r = _apply6(logged_in_client, plan)
        # (Q288, MQ) kea-b never starts again, so the change set could not finish putting it back and the line says what that leaves open
        assert "Jen recorded nothing of this import" in _text(r) and world.subnet_writes == []
        assert {s: world.fake.configs[(s, "dhcp6")] for s in (1, 2)} == {s: before[(s, "dhcp6")] for s in (1, 2)}
        world.fake.responses["service"] = _restart_ok
        _preview6(logged_in_client, plan)
        assert "Import Complete" in _text(_apply6(logged_in_client, plan))
        assert len(_rows(world, 1)) == 2 and len(_rows(world, 2)) == 2

    def test_JH_a_hosts_database_gets_each_reservation_once_and_both_files_get_the_subnets(
        self, logged_in_client, world, monkeypatch
    ):
        from jen.services.kea_store import host6_writes

        monkeypatch.setattr(host6_writes, "new_goes_to6", lambda: host6_writes.DATABASE)
        plan = _upload6(logged_in_client)
        _preview6(logged_in_client, plan)
        r = _apply6(logged_in_client, plan)
        assert "Reservations: 2 added, 0 failed." in _text(r)
        assert len(world.database) == 2 and set(_subnets6(world, 2)) == {5, 60, 61}
        assert _rows(world, 1) == [] and _rows(world, 2) == []

    def test_JH_reservations_are_counted_not_sentences_and_wait_to_be_added(self, logged_in_client, world, monkeypatch):
        """JH: two reservations refused in one change set are two, the import is not complete, and they wait on their own page."""
        from jen.services.kea_store import host6_writes

        _servers(monkeypatch, A)
        real = host6_writes.config_add6
        monkeypatch.setattr(
            host6_writes, "config_add6", lambda items, summary: (False, [("error", "kea-a: no")], "error")
        )
        plan = _upload6(logged_in_client)
        _preview6(logged_in_client, plan)
        r = _apply6(logged_in_client, plan)
        body = _text(r)
        assert "Import Not Complete" in body and "Reservations: 0 added, 2 failed." in body, body
        assert "Add the reservations now" in body
        waiting = _text(logged_in_client.get("/subnets/import-waiting"))
        assert "2 reservations waiting" in waiting and f'value="{plan}"' in waiting
        monkeypatch.setattr(host6_writes, "config_add6", real)
        r = logged_in_client.post(
            "/subnets/import-isc6/apply-reservations", data={"plan_id": plan}, follow_redirects=True
        )
        assert "Import Complete" in _text(r) and len(_rows(world, 1)) == 2
        assert routes._WIN_IMPORT_PLANS == {}


class TestTheServerThatWasConfirmed:
    def _previewed(self, client, monkeypatch):
        _servers(monkeypatch, A)
        plan = _upload6(client)
        _preview6(client, plan)
        return plan

    def test_JT_a_first_writable_server_that_changed_is_refused_with_a_true_sentence(
        self, logged_in_client, world, monkeypatch
    ):
        plan = self._previewed(logged_in_client, monkeypatch)
        _servers(monkeypatch, B)
        before = copy.deepcopy(world.fake.configs)
        r = _apply6(logged_in_client, plan)
        assert "You confirmed kea-a, and Jen would now write kea-b. Nothing was written." in _text(r)
        assert world.fake.configs == before

    def test_JT_an_address_that_moved_is_refused(self, logged_in_client, world, monkeypatch):
        plan = self._previewed(logged_in_client, monkeypatch)
        _servers(monkeypatch, {**A, "ssh_host": "10.0.0.99"})
        before = copy.deepcopy(world.fake.configs)
        r = _apply6(logged_in_client, plan)
        assert "The address or configuration file of kea-a changed" in _text(r)
        assert world.fake.configs == before

    def test_JT_a_form_with_no_plan_id_writes_nothing(self, logged_in_client, world, monkeypatch):
        self._previewed(logged_in_client, monkeypatch)
        before = copy.deepcopy(world.fake.configs)
        for url in ("/subnets/import-isc6/apply", "/subnets/import-isc6/apply-reservations"):
            r = logged_in_client.post(url, data={}, follow_redirects=True)
            assert "expired" in _text(r), url
        assert world.fake.configs == before

    def test_JT_two_tabs_each_apply_what_they_showed(self, logged_in_client, world, monkeypatch):
        """JT (two tabs): tab 1's Apply writes tab 1's subnets, not the ones tab 2 previewed last."""
        _servers(monkeypatch, A)
        first = _upload6(logged_in_client)
        _preview6(logged_in_client, first, first=60)
        second = _upload6(logged_in_client)
        _preview6(logged_in_client, second, first=70)
        _apply6(logged_in_client, first)
        assert set(_subnets6(world, 1)) == {5, 60, 61}

    def test_JT_another_account_cannot_act_on_a_plan(self, client, db, logged_in_client, world, monkeypatch):
        from tests.conftest import restricted_client

        plan = self._previewed(logged_in_client, monkeypatch)
        other, _ = restricted_client(client, db, allowed_subnets=None, role="superadmin", username="import_other")
        before = copy.deepcopy(world.fake.configs)
        r = other.post(
            "/subnets/import-isc6/apply", data={"plan_id": plan, "previewed": previewed(plan)}, follow_redirects=True
        )
        assert "expired" in _text(r) and world.fake.configs == before


def _restart_fails(server, op, payload):
    if payload.get("action") == "restart":
        return {"ok": False, "error": "restart-failed", "detail": "boom"}
    return {"ok": True, "unit": "kea", "state": "active"}


class TestAWaitingPlan:
    def _failed_restart(self, client, world, monkeypatch):
        _servers(monkeypatch, A)
        world.fake.responses["service"] = _restart_fails
        plan = _upload4(client)
        client.post("/subnets/import-isc/preview", data=_form4(plan))
        r = client.post(
            "/subnets/import-isc/apply", data={"plan_id": plan, "previewed": previewed(plan)}, follow_redirects=True
        )
        assert "did not restart cleanly" in _text(r) and "Import Not Complete" in _text(r)
        world.fake.responses["service"] = _restart_ok
        return plan

    def _retry(self, client, plan):
        return client.post("/subnets/import-isc/apply-reservations", data={"plan_id": plan}, follow_redirects=True)

    def test_JU_preview_again_after_a_failed_restart_keeps_the_reservations(self, logged_in_client, world, monkeypatch):
        """JU: a second Preview used to say the subnet exists and replace the pending reservations with none."""
        plan = self._failed_restart(logged_in_client, world, monkeypatch)
        r = logged_in_client.post("/subnets/import-isc/preview", data=_form4(plan), follow_redirects=True)
        assert "already written to kea-a" in _text(r) and "Waiting Imports" in _text(r)
        assert len(routes._WIN_IMPORT_PLANS[plan]["reservation_rows"]) == 2
        r = self._retry(logged_in_client, plan)
        assert "Reservations: 2 added, 0 failed." in _text(r)

    def test_JU_apply_again_and_review_lead_to_the_waiting_page(self, logged_in_client, world, monkeypatch):
        plan = self._failed_restart(logged_in_client, world, monkeypatch)
        for r in (
            logged_in_client.post(
                "/subnets/import-isc/apply", data={"plan_id": plan, "previewed": previewed(plan)}, follow_redirects=True
            ),
            logged_in_client.get(f"/subnets/import-isc/review?plan={plan}", follow_redirects=True),
        ):
            assert "Waiting Imports" in _text(r) and "Nothing has been written" not in _text(r)

    def test_JU_a_second_upload_of_either_family_does_not_orphan_it(self, logged_in_client, world, monkeypatch):
        """JU: one token a session used to let an IPv6 upload orphan a waiting IPv4 import."""
        plan = self._failed_restart(logged_in_client, world, monkeypatch)
        _upload6(logged_in_client)
        second = _upload4(logged_in_client)
        assert second != plan
        upload_page = _text(logged_in_client.get("/subnets/import-isc"))
        assert "waiting imports page" in upload_page
        assert plan in _text(logged_in_client.get("/subnets/import-waiting"))
        assert "Reservations: 2 added, 0 failed." in _text(self._retry(logged_in_client, plan))


class TestTheReviewPage:
    def test_KV_an_id_kea_already_has_is_refused_on_the_review_page_with_the_form_kept(self, logged_in_client, world):
        """KV: it was found one page late, as "could not add subnet 6 (idexists)", with Confirm enabled."""
        world.fake.configs[(1, "dhcp6")]["Dhcp6"]["subnet6"].append({"id": 61, "subnet": "2001:db8:99::/64"})
        world.fake.configs[(2, "dhcp6")]["Dhcp6"]["subnet6"].append({"id": 61, "subnet": "2001:db8:99::/64"})
        plan = _upload6(logged_in_client)
        form = _form6(plan, name_s1="kept-name")
        del form["include_s2"]
        form["include_s2"] = "1"
        r = logged_in_client.post("/subnets/import-isc6/preview", data=form, follow_redirects=True)
        body = _text(r)
        assert "Subnet ID 61 is already used by kea-a&#39;s kea-dhcp6 for 2001:db8:99::/64" in body, body
        assert "Review Import" in body and "Confirm &amp; Apply" not in body
        assert 'value="kept-name"' in body and 'value="60"' in body and 'value="61"' in body

    def test_KV_a_refused_form_keeps_ticks_and_values(self, logged_in_client, world):
        plan = _upload6(logged_in_client)
        form = _form6(plan, name_s1="kept-name", id_s2="abc")
        del form["classes"]
        r = logged_in_client.post("/subnets/import-isc6/preview", data=form, follow_redirects=True)
        body = _text(r)
        assert "needs a valid whole-number subnet ID" in body and 'value="kept-name"' in body

    def test_JV_the_dropped_options_sentence_is_on_the_preview(self, logged_in_client, world, monkeypatch):
        from jen.services.kea_store import host6_writes

        monkeypatch.setattr(host6_writes, "new_goes_to6", lambda: host6_writes.DATABASE)
        text = ISC6.read_bytes().replace(
            b"fixed-address6 2001:db8:0:1::127;",
            b"fixed-address6 2001:db8:0:1::127; option dhcp6.name-servers 2001:db8::1;",
        )
        plan = _upload6(logged_in_client, text)
        body = _text(_preview6(logged_in_client, plan))
        assert "1 reservation had options of their own" in body and "will not be imported" in body

    def test_JQ_the_review_page_has_an_interface_column_and_writes_it(self, logged_in_client, world):
        plan = _upload6(logged_in_client)
        review = _text(logged_in_client.get(f"/subnets/import-isc6/review?plan={plan}"))
        assert 'name="iface_s1" value=""' in review and "not behind a relay" in review
        _preview6(logged_in_client, plan, iface_s1="eth9")
        _apply6(logged_in_client, plan)
        for server in (1, 2):
            assert _subnets6(world, server)[60]["interface"] == "eth9"
            assert "interface" not in _subnets6(world, server)[61]

    def test_JQ_an_interface_kea_would_not_take_is_refused(self, logged_in_client, world):
        plan = _upload6(logged_in_client)
        r = _preview6(logged_in_client, plan, iface_s1="eth0; rm")
        assert "Invalid interface name" in _text(r)


class TestTheSubnetForms:
    def _add(self, client, **extra):
        data = {"subnet_id": "70", "name": "new", "cidr": "2001:db8:70::/64", **extra}
        return client.post("/subnets/add6", data=data, follow_redirects=True)

    def test_JQ_add_writes_the_interface(self, logged_in_client, world):
        self._add(logged_in_client, interface="eth1")
        assert _subnets6(world, 1)[70]["interface"] == "eth1" and _subnets6(world, 2)[70]["interface"] == "eth1"

    def test_JQ_add_refuses_a_bad_interface(self, logged_in_client, world):
        r = self._add(logged_in_client, interface="a b")
        assert "Invalid interface name" in _text(r) and 70 not in _subnets6(world, 1)

    def test_JQ_edit_writes_removes_and_leaves_alone(self, logged_in_client, world):
        opened = {
            "pool": "",
            "preferred_lifetime": "",
            "valid_lifetime": "",
            "renew_timer": "",
            "rebind_timer": "",
            "dns_servers": "",
            "pd_pools": [],
            "interface": "",
        }
        url = "/subnets/edit6/5"
        logged_in_client.post(url, data={"interface": "eth2", "opened": json.dumps(opened)})
        assert _subnets6(world, 1)[5]["interface"] == "eth2"
        logged_in_client.post(url, data={"interface": "eth2", "opened": json.dumps({**opened, "interface": "eth2"})})
        assert _subnets6(world, 1)[5]["interface"] == "eth2"
        logged_in_client.post(url, data={"interface": "", "opened": json.dumps({**opened, "interface": "eth2"})})
        assert "interface" not in _subnets6(world, 1)[5]

    @pytest.mark.parametrize("url", ["/subnets/move6/5", "/subnets/move/30"])
    def test_JE_a_move_form_without_the_field_moves_nothing(self, logged_in_client, world, monkeypatch, url):
        monkeypatch.setattr(extensions, "SUBNET_MAP", {30: {"name": "lan", "cidr": "10.30.0.0/24"}})
        for sid in (1, 2):
            world.fake.configs[(sid, "dhcp4")] = {
                "Dhcp4": {
                    "shared-networks": [{"name": "net", "subnet4": [{"id": 30, "subnet": "10.30.0.0/24"}]}],
                    "subnet4": [],
                }
            }
            world.fake.configs[(sid, "dhcp6")] = {
                "Dhcp6": {"shared-networks": [{"name": "net", "subnet6": [{"id": 5, "subnet": "2001:db8:5::/64"}]}]}
            }
        before = copy.deepcopy(world.fake.configs)
        r = logged_in_client.post(url, data={}, follow_redirects=True)
        assert "nothing was moved" in _text(r) and world.fake.configs == before


def _grants(db, table, column, ident):
    db.commit()
    with db.cursor() as cur:
        cur.execute(f"SELECT {column} AS g FROM {table} WHERE id=%s", (ident,))  # nosec B608 - test literals
        value = cur.fetchone()["g"]
    return None if value is None else json.loads(value)


def _account(db, name, v4, v6):
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO users (username, password, role, subnet_access, subnet6_access) VALUES (%s, 'x', 'viewer', %s, %s)",
            (name, v4, v6),
        )
        user = cur.lastrowid
        cur.execute(
            "INSERT INTO api_keys (name, key_hash, key_prefix, created_by, subnet_access, subnet6_access) "
            "VALUES (%s, %s, 'p', 1, %s, %s)",
            (name, name, v4, v6),
        )
        key = cur.lastrowid
    db.commit()
    return user, key


class TestAGrantLeavesWithItsSubnet:
    def test_JB_a_deleted_ipv6_subnet_leaves_the_grants_of_users_and_keys(self, logged_in_client, world, db):
        """JB: the id stayed in the lists, and a new subnet with that id was theirs."""
        user, key = _account(db, "jb6", "[]", "[5, 7]")
        whole, _ = _account(db, "jb6-all", None, "[5]")
        r = logged_in_client.post("/subnets/delete6/5", follow_redirects=True)
        assert r.status_code == 200 and 5 not in _subnets6(world, 1)
        assert _grants(db, "users", "subnet6_access", user) == [7]
        assert _grants(db, "api_keys", "subnet6_access", key) == [7]
        assert _grants(db, "users", "subnet6_access", whole) == []
        assert _grants(db, "users", "subnet_access", user) == []  # the IPv4 list is another numbering
        assert _grants(db, "users", "subnet_access", whole) is None

    def test_JB_a_deleted_ipv4_subnet_leaves_the_grants_and_no_grant_becomes_every_subnet(
        self, logged_in_client, world, db, monkeypatch
    ):
        monkeypatch.setattr(extensions, "SUBNET_MAP", {30: {"name": "lan", "cidr": "10.30.0.0/24"}})
        for sid in (1, 2):
            world.fake.configs[(sid, "dhcp4")] = {"Dhcp4": {"subnet4": [{"id": 30, "subnet": "10.30.0.0/24"}]}}
        user, key = _account(db, "jb4", "[30]", "[30]")
        r = logged_in_client.post("/subnets/delete/30", follow_redirects=True)
        assert r.status_code == 200 and world.fake.configs[(1, "dhcp4")]["Dhcp4"]["subnet4"] == []
        assert _grants(db, "users", "subnet_access", user) == [] and _grants(db, "api_keys", "subnet_access", key) == []
        assert _grants(db, "users", "subnet6_access", user) == [30]

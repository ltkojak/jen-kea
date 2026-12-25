"""
tests/test_q281_classes6.py
───────────────────────────
Q281 (lane C): client classes for kea-dhcp6 on the classes pages (`/subnets/classes?family=v6` and its sub-routes). The routes, the access rule, the audit rows, the
read-only and could-not-read states and the IPv4 document left alone, through the change set to two Kea hosts whose kea-dhcp6.conf really changes
(`tests/_author_world.World`, as `tests/test_q281_options6.py`). The engine and the rule builder have their own pure file, `tests/test_q281_classes6_pure.py`.
"""

import copy
import json

import pytest

from jen import extensions
from jen.routes.subnets import _NO_DHCP6_TARGET
from tests._author_world import World

V4 = {1: {"name": "LAN-A", "cidr": "192.168.1.0/24"}}
V6 = {
    5: {"name": "V6-FIVE", "cidr": "2001:db8:5::/64", "paired_subnet4_id": 1},
    6: {"name": "V6-SIX", "cidr": "2001:db8:6::/64", "paired_subnet4_id": None},
    7: {"name": "V6-SEVEN", "cidr": "2001:db8:7::/64", "paired_subnet4_id": None},
}
POOL = "2001:db8:5::100-2001:db8:5::1ff"
PD = {"prefix": "2001:db8:5000::", "prefix-len": 48, "delegated-len": 56}


def _opt(code, name, data):
    return {"name": name, "code": code, "space": "dhcp6", "csv-format": True, "data": data}


def _base():
    return {
        "Dhcp6": {
            "interfaces-config": {"interfaces": []},
            "valid-lifetime": 4000,
            "client-classes": [
                {
                    "name": "cpe",
                    "test": "member('KNOWN')",
                    "option-data": [_opt(23, "dns-servers", "2001:db8::53")],
                    "user-context": {"owner": "hand"},
                    "comment": "kept",
                },
                {"name": "voip", "test": "vendor-class[4491].exists"},
            ],
            "subnet6": [
                {"id": 5, "subnet": "2001:db8:5::/64", "pools": [{"pool": POOL}], "pd-pools": [copy.deepcopy(PD)]},
                {"id": 7, "subnet": "2001:db8:7::/64"},
            ],
            "shared-networks": [
                {"name": "campus", "subnet6": [{"id": 6, "subnet": "2001:db8:6::/64"}]},
                {"name": "lab", "subnet6": []},
            ],
        }
    }


def _base4():
    return {
        "Dhcp4": {
            "client-classes": [{"name": "printers", "test": "option[60].hex == 'HP'"}],
            "subnet4": [{"id": 1, "subnet": "192.168.1.0/24", "client-classes": ["printers"]}],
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
        w.put(sid, _base(), f"sha-{sid}")
    monkeypatch.setattr(extensions, "SUBNET_MAP", copy.deepcopy(V4))
    monkeypatch.setattr(extensions, "SUBNET6_MAP", copy.deepcopy(V6))
    w.reads = []  # every command sent to kea-dhcp6 over the API
    w.answer = None  # a test sets a reply (or an exception) to stand in for the daemon

    def kea6_command(command, arguments=None, server=None):
        w.reads.append(command)
        if isinstance(w.answer, Exception):
            raise w.answer
        if w.answer is not None:
            return w.answer
        return {"result": 0, "arguments": {"Dhcp6": w.fake.configs[(1, "dhcp6")]["Dhcp6"]}}

    monkeypatch.setattr("jen.services.kea6.kea6_command", kea6_command)
    return w


def _dhcp6(w, server=1):
    return w.fake.configs[(server, "dhcp6")]["Dhcp6"]


def _unchanged(w):
    return all(w.fake.configs[(sid, "dhcp6")] == _base() for sid in (1, 2))


def _names(w, server=1):
    return [c["name"] for c in _dhcp6(w, server)["client-classes"]]


def _audits(db, action):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT entity, details FROM audit_log WHERE action=%s ORDER BY id", (action,))
        return [(r["entity"], r["details"]) for r in cur.fetchall()]


def _flashes(client):
    with client.session_transaction() as sess:
        return [msg for _cat, msg in sess.get("_flashes", [])]


def _ipv6_off():
    from jen.models.user import _invalidate_settings_cache, set_global_setting

    set_global_setting("ipv6_enabled", "false")
    _invalidate_settings_cache()


def _save(client, name="edge", guided=None, **more):
    form = {"family": "v6", "is_new": "1", "orig_name": "", "name": name, "mode": "guided", "combinator": "all"}
    rules = guided or [("vendor_class_ent", "equals", "4491")]
    form["rule_field"] = [r[0] for r in rules]
    form["rule_op"] = [r[1] for r in rules]
    form["rule_value"] = [r[2] for r in rules]
    form.update(more)
    return client.post("/subnets/classes/save", data=form)


def _edit_save(client, name, **more):
    form = {
        "family": "v6",
        "is_new": "0",
        "orig_name": name,
        "mode": "advanced",
        "test": "option[16].exists",
    }
    form.update(more)
    return client.post("/subnets/classes/save", data=form)


def _delete(client, name):
    return client.post("/subnets/classes/delete", data={"family": "v6", "name": name})


def _reorder(client, name, direction):
    return client.post("/subnets/classes/reorder", data={"family": "v6", "name": name, "direction": direction})


def _attach(client, name, level, key, mode="guard", attach=True):
    data = {"family": "v6", "name": name, "scope_level": level, "scope_key": key, "mode": mode}
    if attach:
        data["attach"] = "1"
    return client.post("/subnets/classes/attach", data=data)


def _preview(client, name="edge", value="4491", **more):
    data = {
        "family": "v6",
        "is_new": "1",
        "name": name,
        "mode": "guided",
        "combinator": "all",
        "rule_field": "vendor_class_ent",
        "rule_op": "equals",
        "rule_value": value,
    }
    data.update(more)
    return client.post("/subnets/classes/preview", data=data)


# ── the pages ───────────────────────────────────────────────────────────────


class TestThePages:
    def test_the_list_shows_the_ipv6_classes_the_switch_and_no_boot_column(self, logged_in_client, world):
        r = logged_in_client.get("/subnets/classes?family=v6")
        html = r.get_data(as_text=True)
        assert r.status_code == 200
        assert "cpe" in html and "voip" in html and "member(&#39;KNOWN&#39;)" in html
        assert "printers" not in html  # an IPv4 class is not on the IPv6 half
        assert 'name="family"' in html and 'value="v6"' in html
        assert "IPv6" in html and "segmented-control" in html
        assert "Boot fields" not in html
        assert "family=v6" in html  # the links of the page keep the half
        assert world.reads == ["config-get"]

    def test_the_switch_is_not_drawn_with_ipv6_off_and_the_ipv4_page_is_what_it_was(
        self, logged_in_client, world, monkeypatch
    ):
        monkeypatch.setattr(
            "jen.routes.subnets._live_dhcp4_cfg",
            lambda: {"client-classes": [{"name": "printers", "test": "option[60].hex == 'HP'"}]},
        )
        html = logged_in_client.get("/subnets/classes").get_data(as_text=True)
        assert "printers" in html and "Boot fields" in html and "cpe" not in html
        assert 'name="family"' not in html and world.reads == []
        _ipv6_off()
        html = logged_in_client.get("/subnets/classes").get_data(as_text=True)
        assert "segmented-control" not in html and "printers" in html

    def test_a_builtin_is_shown_with_no_edit_and_no_delete(self, logged_in_client, world):
        for sid in (1, 2):
            _dhcp6(world, sid)["client-classes"].append({"name": "ALL"})
        html = logged_in_client.get("/subnets/classes?family=v6").get_data(as_text=True)
        assert "built-in" in html
        assert "name=ALL" not in html

    def test_the_references_column_counts_ipv6_attachments_including_a_pd_pool(self, logged_in_client, world):
        for sid in (1, 2):
            d = _dhcp6(world, sid)
            d["subnet6"][0]["pd-pools"][0]["client-classes"] = ["cpe"]
            d["subnet6"][1]["client-classes"] = ["cpe"]
        html = logged_in_client.get("/subnets/classes?family=v6").get_data(as_text=True)
        assert "subnet 7, prefix-delegation pool" in html or "prefix-delegation pool 2001:db8:5000::/48" in html

    def test_the_edit_page_draws_the_ipv6_fields_and_no_boot_card(self, logged_in_client, world):
        html = logged_in_client.get("/subnets/classes/edit?family=v6&name=cpe").get_data(as_text=True)
        assert "Dhcp6.client-classes" in html
        assert "vendor_class_ent" in html and "relay_interface_id" in html and "duid" in html
        assert "pkt4.mac" not in html and "circuit_id" not in html and "mac_oui" not in html
        assert "next_server" not in html and "boot_file_name" not in html and "server_hostname" not in html
        assert "dns-servers" in html  # its option row (lane O's table, family v6, level class)
        assert 'name="family" value="v6"' in html

    def test_the_new_page_draws_the_same_fields(self, logged_in_client, world):
        html = logged_in_client.get("/subnets/classes/new?family=v6").get_data(as_text=True)
        assert "vendor_class_data" in html and "Dhcp6.client-classes" in html and "next_server" not in html
        assert "Save class" in html

    def test_the_attach_table_lists_subnets_address_pools_and_networks_and_no_pd_pool(self, logged_in_client, world):
        html = logged_in_client.get("/subnets/classes/edit?family=v6&name=cpe").get_data(as_text=True)
        for label in ("V6-FIVE", "V6-SEVEN", "V6-SIX", "Shared network: campus", "Shared network: lab", POOL):
            assert label in html
        assert "2001:db8:5000::" not in html
        assert html.count('name="scope_level"') == 2 * 6  # two checkboxes (guard, additional) for each of six scopes

    def test_the_attached_state_is_read_from_the_document(self, logged_in_client, world):
        for sid in (1, 2):
            _dhcp6(world, sid)["subnet6"][1]["client-classes"] = ["cpe"]
        html = logged_in_client.get("/subnets/classes/edit?family=v6&name=cpe").get_data(as_text=True)
        assert 'aria-label="Guard: V6-SEVEN" checked' in html
        assert 'aria-label="Guard: V6-FIVE" checked' not in html

    def test_a_class_that_is_not_there_and_a_builtin_go_back_to_the_list_with_the_half(self, logged_in_client, world):
        r = logged_in_client.get("/subnets/classes/edit?family=v6&name=ghost")
        assert r.status_code == 302 and "family=v6" in r.headers["Location"]
        assert any("No class named" in f for f in _flashes(logged_in_client))
        for sid in (1, 2):
            _dhcp6(world, sid)["client-classes"].append({"name": "KNOWN", "test": "x"})
        r = logged_in_client.get("/subnets/classes/edit?family=v6&name=KNOWN")
        assert r.status_code == 302 and "family=v6" in r.headers["Location"]

    def test_a_class_with_a_hand_edited_expression_opens_in_advanced_mode(self, logged_in_client, world):
        for sid in (1, 2):
            _dhcp6(world, sid)["client-classes"][1]["user-context"] = {
                "jen": {
                    "builder": {
                        "rules": [{"field": "vendor_class_ent", "op": "equals", "value": "9"}],
                        "combinator": "all",
                        "negate": False,
                    },
                    "v": 1,
                }
            }
        html = logged_in_client.get("/subnets/classes/edit?family=v6&name=voip").get_data(as_text=True)
        assert "doesn't match its saved guided rules" in html or "doesn&#39;t match its saved guided rules" in html

    def test_family_is_ipv4_for_any_value_that_is_not_v6(self, logged_in_client, world):
        r = logged_in_client.get("/subnets/classes?family=garbage")
        assert r.status_code == 200 and world.reads == []


class TestIpv6Off:
    def test_every_ipv6_half_is_404_and_nothing_is_sent(self, logged_in_client, world):
        _ipv6_off()
        for path in (
            "/subnets/classes?family=v6",
            "/subnets/classes/new?family=v6",
            "/subnets/classes/edit?family=v6&name=cpe",
        ):
            assert logged_in_client.get(path).status_code == 404
        assert _save(logged_in_client).status_code == 404
        assert _delete(logged_in_client, "cpe").status_code == 404
        assert _reorder(logged_in_client, "cpe", "down").status_code == 404
        assert _attach(logged_in_client, "cpe", "subnet", "7").status_code == 404
        assert _preview(logged_in_client).status_code == 404
        assert _unchanged(world) and world.reads == [] and world.fake.calls == []


class TestCouldNotRead:
    @pytest.mark.parametrize(
        "answer, fragment",
        [
            ({"result": 1, "text": "forwarding socket is gone"}, "forwarding socket is gone"),
            ({"result": 0, "arguments": {}}, "no Dhcp6 section"),
            (RuntimeError("secret-driver-text"), "could not be read"),
        ],
    )
    def test_an_unreadable_kea_dhcp6_is_a_page_that_says_so_and_never_none(
        self, logged_in_client, world, answer, fragment
    ):
        world.answer = answer
        html = logged_in_client.get("/subnets/classes?family=v6").get_data(as_text=True)
        assert "could not be read" in html and fragment in html
        assert "No client classes defined" not in html and "+ New class" not in html
        assert "secret-driver-text" not in html
        r = logged_in_client.get("/subnets/classes/edit?family=v6&name=cpe")
        assert r.status_code == 302 and "family=v6" in r.headers["Location"]
        # (Q282, EH) the list page this redirects to says it: the redirect carries no second sentence
        assert _flashes(logged_in_client) == []
        r = logged_in_client.get("/subnets/classes/new?family=v6")
        assert r.status_code == 302


class TestNoServerTakesTheChange:
    @pytest.fixture(autouse=True)
    def api_only(self, monkeypatch, world):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "api-only", "api_url": "http://x"}])

    def test_the_pages_are_read_only_with_the_sentence(self, logged_in_client, world):
        html = logged_in_client.get("/subnets/classes?family=v6").get_data(as_text=True)
        assert _NO_DHCP6_TARGET.split(":")[0] in html
        assert "cpe" in html  # it still reads
        assert "+ New class" not in html and "/subnets/classes/delete" not in html
        html = logged_in_client.get("/subnets/classes/edit?family=v6&name=cpe").get_data(as_text=True)
        assert _NO_DHCP6_TARGET.split(":")[0] in html
        assert "Save class" not in html and "Set option" not in html and "disabled" in html

    def test_every_post_flashes_the_same_sentence_and_changes_nothing(self, logged_in_client, world):
        calls = [
            _save(logged_in_client),
            _edit_save(logged_in_client, "cpe"),
            _delete(logged_in_client, "cpe"),
            _reorder(logged_in_client, "cpe", "down"),
            _attach(logged_in_client, "cpe", "subnet", "7"),
        ]
        for r in calls:
            assert r.status_code == 302 and "family=v6" in r.headers["Location"]
            assert _flashes(logged_in_client)[-1] == _NO_DHCP6_TARGET
        assert _unchanged(world) and world.fake.calls == []

    def test_the_preview_says_the_same_in_its_own_row(self, logged_in_client, world):
        html = _preview(logged_in_client).get_data(as_text=True)
        assert "data-no-write-target" in html and "dhcp6 is changed over SSH" in html
        assert world.fake.calls == []


# ── writes ──────────────────────────────────────────────────────────────────


class TestSave:
    def test_a_new_class_is_written_to_both_hosts_audited_and_the_ipv4_audit_is_empty(
        self, logged_in_client, world, db
    ):
        r = _save(logged_in_client, "edge")
        assert r.status_code == 302 and "name=edge" in r.headers["Location"] and "family=v6" in r.headers["Location"]
        for sid in (1, 2):
            c = _dhcp6(world, sid)["client-classes"][-1]
            assert c["name"] == "edge" and c["test"] == "vendor-class[4491].exists"
            assert c["user-context"]["jen"]["builder"]["rules"] == [
                {"field": "vendor_class_ent", "op": "equals", "value": "4491"}
            ]
            assert set(c) == {"name", "test", "user-context"}
        assert _audits(db, "SAVE_CLASS6") == [("edge", "new")]
        assert _audits(db, "SAVE_DHCP_CLASS") == []

    def test_the_rest_of_the_document_is_as_it_was(self, logged_in_client, world):
        _save(logged_in_client, "edge")
        for sid in (1, 2):
            expected = _base()
            got = copy.deepcopy(world.fake.configs[(sid, "dhcp6")])
            added = got["Dhcp6"]["client-classes"].pop()
            assert added["name"] == "edge"
            assert got == expected

    def test_an_edit_keeps_what_the_form_does_not_own_byte_for_byte(self, logged_in_client, world, db):
        r = _edit_save(logged_in_client, "cpe", test="option[39].exists")
        assert r.status_code == 302
        for sid in (1, 2):
            c = _dhcp6(world, sid)["client-classes"][0]
            assert c["test"] == "option[39].exists"
            assert c["option-data"] == [_opt(23, "dns-servers", "2001:db8::53")] and c["comment"] == "kept"
            assert c["user-context"] == {
                "owner": "hand"
            }  # an advanced save drops the form's own "jen" key and keeps the rest
            assert list(c)[:2] == ["name", "test"]
        assert _names(world) == ["cpe", "voip"]
        assert _audits(db, "SAVE_CLASS6") == [("cpe", "edit")]

    def test_a_new_class_never_replaces_one_of_that_name(self, logged_in_client, world, db):
        _save(logged_in_client, "cpe")
        assert any('A class named "cpe" already exists' in f for f in _flashes(logged_in_client))
        assert _unchanged(world) and _audits(db, "SAVE_CLASS6") == []

    def test_drop_and_the_vendor_class_names_are_ordinary_names_for_ipv6(self, logged_in_client, world):
        for name in ("DROP", "VENDOR_CLASS_foo", "HA_x"):
            assert _save(logged_in_client, name).status_code == 302
        assert _names(world) == ["cpe", "voip", "DROP", "VENDOR_CLASS_foo", "HA_x"]

    def test_the_old_only_key_is_never_written(self, logged_in_client, world):
        for sid in (1, 2):
            _dhcp6(world, sid)["client-classes"][1]["only-if-required"] = True
        _edit_save(logged_in_client, "voip", only_additional="1")
        c = _dhcp6(world)["client-classes"][1]
        assert c["only-in-additional-list"] is True and "only-if-required" not in c

    def test_boot_fields_posted_for_ipv6_are_ignored(self, logged_in_client, world):
        _save(logged_in_client, "edge", next_server="10.0.0.5", boot_file_name="pxe", server_hostname="h")
        for sid in (1, 2):
            c = _dhcp6(world, sid)["client-classes"][-1]
            assert "next-server" not in c and "boot-file-name" not in c and "server-hostname" not in c

    def test_only_additional_uses_the_key_the_document_has_and_warns_when_unattached(self, logged_in_client, world):
        _save(logged_in_client, "edge", only_additional="1")
        c = _dhcp6(world)["client-classes"][-1]
        assert c.get("only-in-additional-list") is True or c.get("only-if-required") is True
        assert any("never evaluate it" in f for f in _flashes(logged_in_client))

    def test_a_builtin_name_a_bad_name_and_a_bad_rule_are_refused_before_kea_is_touched(
        self, logged_in_client, world, db
    ):
        for name, fragment in (("KNOWN", "built-in"), ("9bad", "Invalid class name"), ("a b", "Invalid class name")):
            _save(logged_in_client, name)
            assert any(fragment in f for f in _flashes(logged_in_client)), name
        _save(logged_in_client, "edge", guided=[("vendor_class_ent", "equals", "x")])
        assert any("enterprise number" in f for f in _flashes(logged_in_client))
        _save(logged_in_client, "edge", guided=[("mac", "equals", "00:11:22:33:44:55")])  # an IPv4 field
        assert any("unknown field" in f for f in _flashes(logged_in_client))
        assert _unchanged(world) and world.fake.calls == [] and _audits(db, "SAVE_CLASS6") == []

    def test_a_failing_second_host_puts_the_first_back_and_audits_nothing(self, logged_in_client, world, db):
        world.fail_apply = {2}
        _save(logged_in_client, "edge")
        assert _unchanged(world) and _audits(db, "SAVE_CLASS6") == []

    def test_a_save_in_the_ipv4_half_still_writes_dhcp4_only(self, logged_in_client, world, db, monkeypatch):
        monkeypatch.setattr("jen.routes.subnets._apply_dhcp4_change", lambda *a, **k: pytest.fail("never reached"))
        # the ipv4 route is the pre-Q281 one: with no `family`, nothing here goes to dhcp6
        r = logged_in_client.post(
            "/subnets/classes/save",
            data={"is_new": "1", "name": "!!", "mode": "advanced", "test": "x"},
        )
        assert r.status_code == 302 and "family" not in r.headers["Location"]
        assert _unchanged(world) and _audits(db, "SAVE_CLASS6") == []


class TestDelete:
    def test_delete_takes_the_class_off_both_hosts_and_audits_it(self, logged_in_client, world, db):
        r = _delete(logged_in_client, "voip")
        assert r.status_code == 302 and "family=v6" in r.headers["Location"]
        for sid in (1, 2):
            assert _names(world, sid) == ["cpe"]
        assert _audits(db, "DELETE_CLASS6") == [("voip", "")] or _audits(db, "DELETE_CLASS6")[0][0] == "voip"
        assert _audits(db, "DELETE_DHCP_CLASS") == []

    def test_a_builtin_and_a_ghost_are_refused_with_their_sentences(self, logged_in_client, world, db):
        for sid in (1, 2):
            _dhcp6(world, sid)["client-classes"].append({"name": "ALL", "test": "x"})
        _delete(logged_in_client, "ALL")
        assert any("built-in class and cannot be deleted" in f for f in _flashes(logged_in_client))
        _delete(logged_in_client, "ghost")
        assert any("is not in the live Kea config" in f for f in _flashes(logged_in_client))
        assert _audits(db, "DELETE_CLASS6") == []

    @pytest.mark.parametrize(
        "where, label",
        [
            ("subnet", "subnet 7"),
            ("pool", f"pool {POOL} of subnet 5"),
            ("pd", "prefix-delegation pool 2001:db8:5000::/48"),
            ("network", "shared network lab"),
            ("member", "class child (member)"),
            ("reservation", "reservation 01:02:03 of subnet 7"),
            ("global-reservation", "global reservation 0a:0b"),
        ],
    )
    def test_a_class_something_names_is_refused_with_what_names_it(self, logged_in_client, world, db, where, label):
        for sid in (1, 2):
            d = _dhcp6(world, sid)
            if where == "subnet":
                d["subnet6"][1]["client-classes"] = ["voip"]
            elif where == "pool":
                d["subnet6"][0]["pools"][0]["evaluate-additional-classes"] = ["voip"]
            elif where == "pd":
                d["subnet6"][0]["pd-pools"][0]["client-class"] = "voip"
            elif where == "network":
                d["shared-networks"][1]["client-classes"] = ["voip"]
            elif where == "reservation":
                d["subnet6"][1]["reservations"] = [{"duid": "01:02:03", "client-classes": ["voip"]}]
            elif where == "global-reservation":
                d["reservations"] = [{"duid": "0a:0b", "client-classes": ["voip"]}]
            else:
                d["client-classes"].append({"name": "child", "test": "member('voip')"})
        before = copy.deepcopy(world.fake.configs)
        _delete(logged_in_client, "voip")
        assert any("is still referenced by" in f and label in f for f in _flashes(logged_in_client)), _flashes(
            logged_in_client
        )
        assert world.fake.configs == before and _audits(db, "DELETE_CLASS6") == []


class TestReorder:
    def test_down_and_up_on_both_hosts_and_the_boundaries(self, logged_in_client, world, db):
        r = _reorder(logged_in_client, "cpe", "down")
        assert r.status_code == 302 and "family=v6" in r.headers["Location"]
        for sid in (1, 2):
            assert _names(world, sid) == ["voip", "cpe"]
        _reorder(logged_in_client, "cpe", "down")
        assert any("already at the bottom" in f for f in _flashes(logged_in_client))
        _reorder(logged_in_client, "cpe", "up")
        assert _names(world) == ["cpe", "voip"]
        _reorder(logged_in_client, "cpe", "up")
        assert any("already at the top" in f for f in _flashes(logged_in_client))
        assert _audits(db, "REORDER_CLASS6") == [("cpe", "down"), ("cpe", "up")]
        assert _audits(db, "REORDER_DHCP_CLASS") == []

    def test_a_bad_direction_and_a_ghost(self, logged_in_client, world, db):
        r = _reorder(logged_in_client, "cpe", "sideways")
        assert r.status_code == 302 and "family=v6" in r.headers["Location"]
        assert any("Invalid reorder direction" in f for f in _flashes(logged_in_client))
        _reorder(logged_in_client, "ghost", "up")
        assert any("is not in the live Kea config" in f for f in _flashes(logged_in_client))
        assert _unchanged(world) and _audits(db, "REORDER_CLASS6") == []


SCOPES = [
    ("subnet", "7", lambda d: d["subnet6"][1]),
    ("subnet", "6", lambda d: d["shared-networks"][0]["subnet6"][0]),
    ("pool", f"5:{POOL}", lambda d: d["subnet6"][0]["pools"][0]),
    ("shared-network", "campus", lambda d: d["shared-networks"][0]),
    ("shared-network", "lab", lambda d: d["shared-networks"][1]),
]


class TestAttach:
    @pytest.mark.parametrize("level, key, pick", SCOPES)
    @pytest.mark.parametrize(
        "mode, new_key", [("guard", "client-classes"), ("additional", "evaluate-additional-classes")]
    )
    def test_attach_and_detach_on_both_hosts(self, logged_in_client, world, db, level, key, pick, mode, new_key):
        r = _attach(logged_in_client, "cpe", level, key, mode)
        assert r.status_code == 302 and "name=cpe" in r.headers["Location"] and "family=v6" in r.headers["Location"]
        for sid in (1, 2):
            holder = pick(_dhcp6(world, sid))
            attached = [v for k, v in holder.items() if k in (new_key, "client-class", "require-client-classes")]
            assert attached and "cpe" in json.dumps(attached)
        assert _audits(db, "ATTACH_CLASS6")[-1][0] == "cpe"
        assert f"mode={mode} attach=True" in _audits(db, "ATTACH_CLASS6")[-1][1]
        _attach(logged_in_client, "cpe", level, key, mode, attach=False)
        assert _unchanged(world)
        assert "attach=False" in _audits(db, "ATTACH_CLASS6")[-1][1]
        assert _audits(db, "ATTACH_DHCP_CLASS") == []

    def test_a_class_that_is_not_defined_is_refused_and_a_dead_name_can_be_detached(self, logged_in_client, world, db):
        _attach(logged_in_client, "ghost", "subnet", "7")
        assert any('class "ghost" is not defined' in f for f in _flashes(logged_in_client))
        assert _unchanged(world) and _audits(db, "ATTACH_CLASS6") == []
        for sid in (1, 2):
            _dhcp6(world, sid)["subnet6"][1]["client-classes"] = ["ghost"]
        _attach(logged_in_client, "ghost", "subnet", "7", attach=False)
        for sid in (1, 2):
            assert "client-classes" not in _dhcp6(world, sid)["subnet6"][1]

    def test_a_file_with_the_old_names_is_migrated_for_the_container_written_and_detaches_under_either(
        self, logged_in_client, world
    ):
        for sid in (1, 2):
            _dhcp6(world, sid)["subnet6"][1]["client-class"] = "voip"
        _attach(logged_in_client, "cpe", "subnet", "7")
        for sid in (1, 2):
            assert _dhcp6(world, sid)["subnet6"][1]["client-classes"] == ["voip", "cpe"]
            assert "client-class" not in _dhcp6(world, sid)["subnet6"][1]
        _attach(logged_in_client, "cpe", "subnet", "7", attach=False)
        _attach(logged_in_client, "voip", "subnet", "7", attach=False)
        for sid in (1, 2):
            assert "client-classes" not in _dhcp6(world, sid)["subnet6"][1]

    def test_a_scope_that_is_not_there_a_pd_pool_and_a_bad_target_are_refused(self, logged_in_client, world, db):
        _attach(logged_in_client, "cpe", "subnet", "99")
        assert any("not found in the live Kea config" in f for f in _flashes(logged_in_client))
        _attach(logged_in_client, "cpe", "pool", "5:2001:db8:5000::")
        assert any("not found in the live Kea config" in f for f in _flashes(logged_in_client))
        r = _attach(logged_in_client, "cpe", "global", "")
        assert r.status_code == 302 and "family=v6" in r.headers["Location"]
        assert any("Invalid attachment target" in f for f in _flashes(logged_in_client))
        r = _attach(logged_in_client, "cpe", "subnet", "7", mode="sideways")
        assert any("Invalid attachment target" in f for f in _flashes(logged_in_client))
        assert _unchanged(world) and _audits(db, "ATTACH_CLASS6") == []

    def test_an_attached_pd_pool_is_kept_when_the_subnet_is_attached(self, logged_in_client, world):
        for sid in (1, 2):
            _dhcp6(world, sid)["subnet6"][0]["pd-pools"][0]["client-classes"] = ["voip"]
        _attach(logged_in_client, "cpe", "subnet", "5")
        for sid in (1, 2):
            d = _dhcp6(world, sid)["subnet6"][0]
            assert d["pd-pools"][0]["client-classes"] == ["voip"] and d["client-classes"] == ["cpe"]


class TestTheIpv4DocumentIsLeftAlone:
    def test_a_write_to_dhcp6_does_not_touch_a_dhcp4_section_in_the_same_file(self, logged_in_client, world):
        for sid in (1, 2):
            world.fake.configs[(sid, "dhcp6")]["Dhcp4"] = _base4()["Dhcp4"]
        before = copy.deepcopy(world.fake.configs[(1, "dhcp6")]["Dhcp4"])
        _save(logged_in_client, "edge")
        _attach(logged_in_client, "edge", "subnet", "7")
        _delete(logged_in_client, "voip")
        assert world.fake.configs[(1, "dhcp6")]["Dhcp4"] == before


class TestThePreview:
    def test_the_preview_shows_the_expression_and_tests_the_document_with_the_class_in_it(
        self, logged_in_client, world
    ):
        r = _preview(logged_in_client)
        html = r.get_data(as_text=True)
        assert r.status_code == 200 and "vendor-class[4491].exists" in html
        assert "Kea accepted this config with the class inserted" in html
        tests = world.calls("test-config")
        assert tests and all(p["service"] == "dhcp6" for _sid, p in tests)
        assert tests[0][1]["config"]["Dhcp6"]["client-classes"][-1]["name"] == "edge"
        assert _unchanged(world)  # a preview writes nothing

    def test_a_rejection_by_kea_is_shown(self, logged_in_client, world):
        world.fail_test = {1, 2}
        html = _preview(logged_in_client).get_data(as_text=True)
        assert "Kea rejected this config" in html

    def test_a_bad_rule_and_a_builtin_name_are_the_errors_and_nothing_is_tested(self, logged_in_client, world):
        html = _preview(logged_in_client, value="abc").get_data(as_text=True)
        assert "enterprise number" in html
        html = _preview(logged_in_client, name="KNOWN").get_data(as_text=True)
        assert "built-in class name" in html
        assert world.calls("test-config") == []

    def test_a_scoped_admin_is_refused(self, client, db, world):
        c = _scoped(client, db, allowed=[1])
        r = _preview(c)
        assert r.status_code == 403 and world.calls("test-config") == []


# ── access ──────────────────────────────────────────────────────────────────


def _scoped(client, db, allowed=(), own6=None, role="admin", name="c6"):
    from tests.conftest import restricted_client

    c, uid = restricted_client(client, db, list(allowed), role=role, username=name)
    if own6 is not None:
        with db.cursor() as cur:
            cur.execute("UPDATE users SET subnet6_access=%s WHERE id=%s", (json.dumps(own6), uid))
        db.commit()
        with c.session_transaction() as sess:
            sess["_user_cache"] = {**sess["_user_cache"], "subnet6_access": own6}
    return c


class TestAccess:
    def test_a_scoped_admin_is_refused_on_every_route_and_nothing_is_read_or_written(self, client, db, world):
        c = _scoped(client, db, allowed=[1])
        for path in (
            "/subnets/classes?family=v6",
            "/subnets/classes/new?family=v6",
            "/subnets/classes/edit?family=v6&name=cpe",
        ):
            r = c.get(path)
            assert r.status_code == 302 and r.headers["Location"].endswith("/subnets")
            assert any("need access to all subnets" in f for f in _flashes(c))
        for r in (
            _save(c),
            _edit_save(c, "cpe"),
            _delete(c, "cpe"),
            _reorder(c, "cpe", "down"),
            _attach(c, "cpe", "subnet", "5"),
        ):
            assert r.status_code == 302 and r.headers["Location"].endswith("/subnets")
        assert _unchanged(world) and world.reads == [] and world.fake.calls == []

    def test_a_scoped_admin_with_an_own_ipv6_id_is_refused_too(self, client, db, world):
        c = _scoped(client, db, own6=[5], name="c6own")
        assert c.get("/subnets/classes?family=v6").status_code == 302
        assert _attach(c, "cpe", "subnet", "5").status_code == 302
        assert _unchanged(world)

    def test_a_viewer_is_turned_away_from_every_route(self, client, db, world):
        c = _scoped(client, db, allowed=[1], role="viewer", name="c6viewer")
        assert c.get("/subnets/classes?family=v6").status_code == 302
        for r in (_save(c), _delete(c, "cpe"), _reorder(c, "cpe", "down"), _attach(c, "cpe", "subnet", "5")):
            assert r.status_code == 302
        assert _unchanged(world) and world.fake.calls == []

    def test_an_every_subnet_admin_who_is_not_a_superadmin_sees_the_class_it_saved_and_every_scope(
        self, client, db, world
    ):
        from tests.conftest import restricted_client

        full, _uid = restricted_client(client, db, None, role="admin", username="c6full")
        assert _save(full, "edge").status_code == 302
        assert _names(world) == ["cpe", "voip", "edge"]
        html = full.get("/subnets/classes?family=v6").get_data(as_text=True)
        assert "edge" in html and "cpe" in html
        html = full.get("/subnets/classes/edit?family=v6&name=edge").get_data(as_text=True)
        for label in ("V6-FIVE", "V6-SIX", "V6-SEVEN", "Shared network: campus"):
            assert label in html

    def test_the_superadmin_sees_and_saves(self, logged_in_client, world):
        assert _save(logged_in_client, "edge").status_code == 302
        assert "edge" in logged_in_client.get("/subnets/classes?family=v6").get_data(as_text=True)

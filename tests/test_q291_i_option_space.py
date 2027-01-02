"""(Q291, RT) An option-data entry is its option SPACE and its code. Until 7.4.3 the IPv4 half of Jen matched the code (or the name) alone, so setting
DNS servers (6) wrote over sub-option 6 of `vendor-encapsulated-options-space` at that level, and an edit of a reservation dropped it. Measured on real
Kea 3.0.5, 3.2.1 and 3.3.4 (`pass/q291/I/cells/space3.py`): `config-get` answers an entry written with no `space` with the family's own written out."""

import copy
import pathlib
import re

import pytest

from jen.services import config_doctor, dhcp6_import, kea6, subnet_context
from jen.services import dhcp_options as opts
from jen.services import kea_config_edit as edit
from jen.services.kea_store import host_set, host_writes

VENDOR = "vendor-encapsulated-options-space"
SUB4 = {"name": "boot-control", "code": 6, "space": VENDOR, "csv-format": False, "data": "08"}
SUB6 = {"name": "my-sub", "code": 24, "space": "vendor-4491", "csv-format": False, "data": "0A0B0C"}
POOL4, POOL6 = "10.0.0.10-10.0.0.20", "2001:db8::10-2001:db8::20"
LEVELS = [("global", None), ("shared-network", "n"), ("subnet", 1), ("pool", "pool"), ("class", "c")]


def _cfg(family, level, *entries):
    """(configuration, the list at `level`) with `entries` there."""
    top, key, net, pool = (
        ("Dhcp6", "subnet6", "2001:db8::/64", POOL6) if family == "v6" else ("Dhcp4", "subnet4", "10.0.0.0/24", POOL4)
    )
    subnet = {"id": 1, "subnet": net, "pools": [{"pool": pool}]}
    network, klass = {"name": "n", key: [subnet]}, {"name": "c"}
    section = {"shared-networks": [network], "client-classes": [klass]}
    node = {
        "global": section,
        "shared-network": network,
        "subnet": subnet,
        "pool": subnet["pools"][0],
        "class": klass,
    }[level]
    node["option-data"] = [copy.deepcopy(e) for e in entries]
    return {top: section}


def _at(cfg, level):
    ((top, section),) = cfg.items()
    network = section["shared-networks"][0]
    subnet = network["subnet6" if top == "Dhcp6" else "subnet4"][0]
    node = {
        "global": section,
        "shared-network": network,
        "subnet": subnet,
        "pool": subnet["pools"][0],
        "class": section["client-classes"][0],
    }[level]
    return node["option-data"]


def _key(level, key, family):
    return (1, POOL6 if family == "v6" else POOL4) if level == "pool" else key


class TestSettingAndRemovingOnTheOptionsPage:
    """`set_option4`/`remove_option4` and their IPv6 twins at each level. Codes 15 and 24: 6 and 23 at a subnet are the Edit form's (below)."""

    CASES = [
        ("v4", 6, "domain-name-servers", "10.9.9.9", "10.8.8.8", SUB4),
        ("v4", 15, "domain-name", "a.example", "b.example", dict(SUB4, code=15)),
        ("v6", 24, "domain-search", "a.example", "b.example", SUB6),
    ]

    @pytest.mark.parametrize("family,code,name,first,second,sub", CASES)
    @pytest.mark.parametrize("level,key", LEVELS)
    def test_RT_a_set_an_edit_and_a_remove_leave_the_sub_option(
        self, family, code, name, first, second, sub, level, key
    ):
        if level == "subnet" and code == 6:
            pytest.skip("the Options page refuses 6 at a subnet: TestTheEditSubnetForm")
        set_, remove = (
            (edit.set_option6, edit.remove_option6) if family == "v6" else (edit.set_option4, edit.remove_option4)
        )
        cfg, key = _cfg(family, level, sub), _key(level, key, family)
        for value in (first, second):
            cfg, said = set_(cfg, level, key, code, name, value)
            assert said == "ok" and _at(cfg, level)[0] == sub, "the sub-option as it was"
            assert [(o["space"], o["code"], o["data"]) for o in _at(cfg, level)[1:]] == [
                (opts.SPACE[family], code, value)
            ]
        cfg, said = remove(cfg, level, key, code)
        assert said == "ok" and _at(cfg, level) == [sub]
        assert remove(cfg, level, key, code)[1] == "notfound", "a second press does not take the sub-option"

    @pytest.mark.parametrize("level,key", LEVELS)
    def test_RT_the_sub_option_is_removed_by_its_space_and_the_standard_one_stays(self, level, key):
        dns = {"name": "domain-name-servers", "code": 6, "space": "dhcp4", "data": "10.0.0.1"}
        for entries in ([dns, SUB4], [SUB4, dns]):
            cfg, said = edit.remove_option4(_cfg("v4", level, *entries), level, _key(level, key, "v4"), 6, space=VENDOR)
            assert said == "ok" and _at(cfg, level) == [dns]

    def test_RT_the_space_named_or_left_out_is_the_familys_own(self):
        for entry in (
            {"code": 15, "data": "a"},
            {"code": 15, "space": "dhcp4", "data": "a"},
            {"name": "domain-name", "data": "a"},
        ):
            for space in (None, "dhcp4"):
                cfg, said = edit.remove_option4(_cfg("v4", "global", entry), "global", None, 15, space=space)
                assert said == "ok" and _at(cfg, "global") == [], (entry, space)

    def test_RT_an_entry_with_another_code_is_not_the_option_whatever_its_name(self):
        held = {"name": "mine", "code": 224, "csv-format": False, "data": "01"}
        cfg, said = edit.set_option4(_cfg("v4", "global", held), "global", None, 225, "mine", "02", csv_format=False)
        assert said == "ok" and [(o["code"], o["data"]) for o in _at(cfg, "global")] == [(224, "01"), (225, "02")]

    def test_RT_a_name_only_a_definition_knows_has_that_definitions_code(self):
        """The file may name the entry; the page posts the code Kea answers. In the family's own space and in another one."""
        for space in ("dhcp4", "PXE"):
            cfg = _cfg("v4", "global", {"name": "mine", "space": space, "data": "a"})
            cfg["Dhcp4"]["option-def"] = [{"name": "mine", "code": 224, "space": space, "type": "string"}]
            assert edit.remove_option4(cfg, "global", None, 225, space=space)[1] == "notfound"
            out, said = edit.remove_option4(cfg, "global", None, 224, space=space)
            assert said == "ok" and _at(out, "global") == []
        cfg = _cfg("v4", "global", {"name": "mine", "data": "a"})
        cfg["Dhcp4"]["option-def"] = [{"name": "mine", "code": 224, "type": "string"}]
        out, said = edit.set_option4(cfg, "global", None, 224, "typed-otherwise", "b")
        assert said == "ok" and [o["data"] for o in _at(out, "global")] == ["b"], "one entry of the one option"

    def test_RT_a_class_reads_its_names_with_its_own_definitions(self):
        cfg = _cfg("v4", "class", {"name": "mine", "space": "PXE", "data": "a"})
        cfg["Dhcp4"]["client-classes"][0]["option-def"] = [
            {"name": "mine", "code": 8, "space": "PXE", "type": "string"}
        ]
        assert edit.remove_option4(cfg, "class", "c", 8, space="PXE")[1] == "ok"

    def test_RT_a_name_nobody_knows_is_replaced_by_its_name(self):
        cfg, said = edit.set_option4(
            _cfg("v4", "global", {"name": "mine", "data": "a"}), "global", None, 224, "mine", "b"
        )
        assert said == "ok" and [o["data"] for o in _at(cfg, "global")] == ["b"]
        known = {"name": "root-path", "data": "/srv"}  # 17: a custom code somebody gives that name is another option
        cfg, said = edit.set_option4(_cfg("v4", "global", known), "global", None, 224, "root-path", "b")
        assert said == "ok" and _at(cfg, "global")[0] == known and len(_at(cfg, "global")) == 2
        other = {"name": "mine", "space": VENDOR, "data": "a"}
        cfg, said = edit.set_option4(_cfg("v4", "global", other), "global", None, 224, "mine", "b")
        assert said == "ok" and _at(cfg, "global")[0] == other and len(_at(cfg, "global")) == 2


class TestTheEditSubnetForm:
    """`patch_subnet4`/`patch_subnet6`: routers (3) and DNS servers (6, 23) at a subnet."""

    @pytest.mark.parametrize("code,field", [(3, "routers"), (6, "dns")])
    @pytest.mark.parametrize("sub_csv", [True, False])
    def test_RT_the_sub_option_stays_and_the_option_is_added(self, code, field, sub_csv):
        sub = {
            "name": "s",
            "code": code,
            "space": VENDOR,
            "csv-format": sub_csv,
            "data": "192.0.2.1" if sub_csv else "08",
        }
        value = {"routers": "", "dns": "", field: "10.0.0.1"}
        cfg = _cfg("v4", "subnet", sub)
        cfg, changed = edit.patch_subnet4(cfg, 1, "", [], "", "", "", value["routers"], value["dns"])
        assert changed and _at(cfg, "subnet")[0] == sub
        assert [(o["space"], o["code"], o["data"]) for o in _at(cfg, "subnet")[1:]] == [("dhcp4", code, "10.0.0.1")]
        again, changed = edit.patch_subnet4(cfg, 1, "", [], "", "", "", value["routers"], value["dns"])
        assert not changed and again == cfg

    def test_RT_the_same_for_a_sub_option_named_like_the_option(self):
        sub = {"name": "routers", "space": VENDOR, "data": "192.0.2.1"}
        cfg, _changed = edit.patch_subnet4(_cfg("v4", "subnet", sub), 1, "", [], "", "", "", "10.0.0.1", "")
        assert _at(cfg, "subnet")[0] == sub and len(_at(cfg, "subnet")) == 2

    def test_RT_the_same_for_kea_dhcp6(self):
        sub = dict(SUB6, code=23)
        cfg, changed = edit.patch_subnet6(_cfg("v6", "subnet", sub), 1, "", [], "", "", "", "", "2001:db8::53")
        assert changed and _at(cfg, "subnet")[0] == sub
        assert [(o["space"], o["data"]) for o in _at(cfg, "subnet")[1:]] == [("dhcp6", "2001:db8::53")]

    def test_RT_control_the_familys_own_entry_is_changed_in_place(self):
        for own in (
            {"code": 6, "data": "10.0.0.9"},
            {"name": "domain-name-servers", "space": "dhcp4", "data": "10.0.0.9"},
        ):
            cfg, changed = edit.patch_subnet4(_cfg("v4", "subnet", SUB4, own), 1, "", [], "", "", "", "", "10.0.0.1")
            assert changed and _at(cfg, "subnet") == [SUB4, dict(own, data="10.0.0.1")]


class TestWhatThePagesRead:
    def test_RT_the_value_of_a_field_is_the_familys_own_option(self):
        node = {
            "option-data": [dict(SUB4, name="domain-name-servers", data="192.0.2.1"), {"code": 6, "data": "10.0.0.1"}]
        }
        assert opts.value_at(node, 6) == "10.0.0.1" and opts.value_at(node, 3) == ""
        assert opts.value_at({"option-data": [dict(SUB6, code=23)]}, 23, "v6") == ""
        twice = {"option-data": [{"code": 6, "data": "10.0.0.1"}, {"code": 6, "data": "10.0.0.2"}]}
        assert opts.value_at(twice, 6) == "10.0.0.1", "the one Kea sends"

    def test_RT_a_row_of_another_space_says_so_and_takes_nothing_from_the_catalog(self):
        section = {
            "option-data": [
                {"name": "routers", "space": VENDOR, "data": "x"},
                {"code": 6, "space": VENDOR, "data": "y"},
                {"code": 6, "data": "z"},
            ]
        }
        rows = opts.options_at(section, "global", None)
        assert [(r["code"], r["name"], r.get("space")) for r in rows] == [
            (None, "routers", VENDOR),
            (6, "code 6", VENDOR),
            (6, "domain-name-servers", None),
        ]
        section["subnet4"] = [{"id": 1, "subnet": "10.0.0.0/24"}]
        shown = {(r["code"], r["data"]): r.get("space") for r in opts.effective_options(section, 1)}
        assert shown == {(None, "x"): VENDOR, (6, "y"): VENDOR, (6, "z"): None}

    def test_RT_the_gateway_and_the_dns_servers_of_a_subnet(self, monkeypatch):
        monkeypatch.setattr("jen.extensions.SUBNET_MAP", {1: {"name": "a", "cidr": "10.0.0.0/24"}})
        monkeypatch.setattr("jen.extensions.SUBNET6_MAP", {1: {"name": "b", "cidr": "2001:db8::/64"}})
        cfg = _cfg(
            "v4",
            "subnet",
            dict(SUB4, code=3, data="10.0.0.9"),
            {"code": 3, "data": "10.0.0.1"},
            dict(SUB4, data="10.0.0.8"),
        )
        got = subnet_context.subnet_context(1, cfg["Dhcp4"], with_notes=False)
        assert got["gateways"] == ["10.0.0.1"] and got["dns"] == []
        monkeypatch.setattr("jen.services.kea6.is_ipv6_enabled", lambda: True)
        cfg = _cfg("v6", "subnet", dict(SUB6, code=23, data="2001:db8::9"))
        assert subnet_context.subnet6_context(1, cfg["Dhcp6"])["dns"] == []

    def test_RT_the_edit_form_of_an_ipv6_subnet(self, monkeypatch):
        cfg = _cfg("v6", "subnet", dict(SUB6, code=23, name="dns-servers", data="2001:db8::9"))
        monkeypatch.setattr(kea6, "kea_command", lambda *a, **kw: {"result": 0, "arguments": cfg})
        monkeypatch.setattr(kea6, "is_ipv6_enabled", lambda: True)
        assert kea6.get_subnet6_kea_data(1)["dns_servers"] == ""

    def test_RT_the_doctor_compares_the_gateways(self):
        subnets = [
            {"id": n, "subnet": f"10.0.{n}.0/24", "option-data": [{"code": 3, "space": VENDOR, "data": f"0{n}"}]}
            for n in (1, 2)
        ]
        section = {"shared-networks": [{"name": "n", "subnet4": subnets}]}
        assert config_doctor._check_shared_network_asymmetry(section) == []
        for n, subnet in enumerate(subnets):
            subnet["option-data"].append({"code": 3, "data": f"10.0.0.{n}"})
        assert len(config_doctor._check_shared_network_asymmetry(section)) == 1


class TestAReservation:
    """`host_set` and `host_writes`: the DNS field is option 6 of dhcp4, and an edit keeps every other option."""

    DNS = {"name": "domain-name-servers", "code": 6, "space": "dhcp4", "data": "10.0.0.1"}

    @pytest.mark.parametrize(
        "sub",
        [SUB4, dict(SUB4, name="domain-name-servers"), {"name": "domain-name-servers", "space": VENDOR, "data": "x"}],
    )
    def test_RT_an_edit_keeps_the_sub_option(self, sub):
        raw = {"hw-address": "aa:bb:cc:00:00:01", "option-data": [sub, self.DNS]}
        assert host_writes.edited(raw, "h", "10.0.0.2")["option-data"] == [
            sub,
            dict(self.DNS, data="10.0.0.2"),
        ]
        assert host_writes.edited(raw, "h", "")["option-data"] == [sub]

    def test_RT_the_field_shows_option_6_of_dhcp4(self):
        raw = {
            "hw-address": "aa:bb:cc:00:00:01",
            "ip-address": "10.0.0.9",
            "option-data": [dict(SUB4, data="192.0.2.1")],
        }
        assert host_set.row_of(raw, 1, "config")["dns_override"] == ""
        raw["option-data"].append(self.DNS)
        assert host_set.row_of(raw, 1, "config")["dns_override"] == "10.0.0.1"

    def test_RT_a_name_only_option_of_another_space_is_not_shown_as_6(self):
        raw = {
            "option-data": [
                {"name": "domain-name-servers", "space": VENDOR, "data": "x"},
                {"name": "domain-name-servers", "data": "y"},
            ]
        }
        assert [(o["code"], o.get("space")) for o in host_set._options_of(raw)] == [(None, VENDOR), (6, None)]

    def test_RT_the_field_of_a_row_of_the_hosts_table(self):
        class Table:
            def hosts_whole(self):
                row = {"host_id": 1, "ip": "10.0.0.9", "ipv4_address": 1, "hostname": "", "mac_hex": "AA", "id_type": 0}
                self.given = [{**row, "subnet_id": 1, "classes": ""}]

            def host_options_whole(self):
                sub = {"host_id": 1, "code": 6, "formatted_value": "192.0.2.1", "value_hex": None, "space": VENDOR}
                self.given = [sub, {**sub, "formatted_value": "10.0.0.1", "space": "dhcp4"}][: self.many]

            def fetchall(self):
                return self.given

        table = Table()
        for table.many, shown in ((1, ""), (2, "10.0.0.1")):
            assert host_set.rows_of_table(table)[0]["dns_override"] == shown

    def test_RT_the_edit_over_keas_commands_carries_it(self):
        from jen.routes import reservations

        kept = reservations._carried({"option-data": [SUB4, self.DNS, {"code": 6, "data": "x"}]})
        assert kept["option-data"] == [SUB4]

    def test_RT_the_statements_that_read_the_field_read_the_space(self, db):
        """The five statements of the hosts database, on the table itself."""
        from jen.services.kea_store import sql_engine

        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
                "VALUES (UNHEX('AABBCC291001'), 0, 1, INET_ATON('10.0.0.91'), 'rt')"
            )
            host_id = cur.lastrowid
            for space, value in ((VENDOR, "192.0.2.1"), ("dhcp4", "10.0.0.1"), (None, "10.0.0.1"), ("", "10.0.0.1")):
                cur.execute("DELETE FROM dhcp4_options WHERE host_id=%s", (host_id,))
                cur.execute(
                    "INSERT INTO dhcp4_options (code, formatted_value, space, host_id, scope_id, client_classes) VALUES (6, %s, %s, %s, 3, '')",
                    (value, space, host_id),
                )
                st = sql_engine.Statements(db, cur)
                found = []
                for ask in (
                    lambda s: s.reservations_dns_and_notes_by_host_1("%s", [host_id]),
                    lambda s: s.reservations_edit_reservation_1(host_id),
                    lambda s: s.reservations_edit_reservation_post_2(host_id),
                    lambda s: s.reservations_bulk_export_reservations_1(host_id),
                ):
                    ask(st)
                    found.append([r["formatted_value"] for r in cur.fetchall()])
                assert found == [[] if space == VENDOR else ["10.0.0.1"]] * 4, space
                st.client_subject_load_reservations4_1({"host_id": host_id})
                assert [r["space"] for r in cur.fetchall()] == [space]
            cur.execute("DELETE FROM dhcp4_options WHERE host_id=%s", (host_id,))
            cur.execute("DELETE FROM hosts WHERE host_id=%s", (host_id,))
        db.commit()

    def test_RT_explain_is_given_the_space(self, monkeypatch):
        """A vendor's sub-option of a reservation took the place of the subnet's DNS servers in Explain."""
        from jen.services import client_subject, dhcp_explain

        class Cursor:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            cursor = lambda self: self  # noqa: E731

            def client_subject_load_reservations4_2(self, **_kw):
                self.given = [
                    {"host_id": 1, "subnet_id": 1, "identifier_type": 0, "identifier": "AA", "ip": "", "hostname": ""}
                ]

            def client_subject_load_reservations4_1(self, r):
                self.given = [
                    {"code": 6, "formatted_value": "x", "value_hex": None, "space": VENDOR},
                    {"code": 7, "formatted_value": None, "value_hex": "08", "space": VENDOR},
                    {"code": 15, "formatted_value": "y", "value_hex": None, "space": "dhcp4"},
                ]

            def fetchall(self):
                return self.given

        monkeypatch.setattr(client_subject._store, "require_config_rows", lambda: None)
        monkeypatch.setattr(client_subject._store, "statements", lambda **_kw: Cursor())
        (row,) = client_subject.load_reservations4("aa")
        assert [o.get("space") for o in row["options"]] == [VENDOR, VENDOR, None]
        merged = dhcp_explain._merge_options(
            [("subnet", [{"code": 6, "data": "10.0.0.1"}]), ("reservation", row["options"])]
        )
        assert [(o["data"], o["source"]) for o in merged if o["name"] == "domain-name-servers"] == [
            ("10.0.0.1", "subnet")
        ]

    def test_RT_the_identifier_repair_lists_dhcp4_options_only(self, db):
        from jen.services import kea_identifiers

        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
                "VALUES (UNHEX('AABBCC291002'), 0, 1, INET_ATON('10.0.0.92'), 'rt2')"
            )
            host_id = cur.lastrowid
            for space in (VENDOR, "dhcp4"):
                cur.execute(
                    "INSERT INTO dhcp4_options (code, value, space, host_id, scope_id, client_classes) VALUES (6, '0a000001', %s, %s, 3, '')",
                    (space, host_id),
                )
        db.commit()
        try:
            assert len([c for c in kea_identifiers.find_option_candidates(db) if c["host_id"] == host_id]) == 1
        finally:
            with db.cursor() as cur:
                cur.execute("DELETE FROM dhcp4_options WHERE host_id=%s", (host_id,))
                cur.execute("DELETE FROM hosts WHERE host_id=%s", (host_id,))
            db.commit()


class TestAnImportIntoKeaDhcp6:
    def test_RT_a_server_option_is_held_back_by_the_option_and_not_by_a_sub_option(self):
        """A sub-option NAMED like the option held the import of the option back: the server's DNS servers were not written."""
        plan = dhcp6_import.Plan6("isc6", server_options={23: "2001:db8::53"})
        for held, written in (
            ({"name": "dns-servers", "code": 9, "space": "vendor-4491", "data": "x"}, True),
            ({"name": "dns-servers", "data": "2001:db8::1"}, False),
        ):
            cfg, *_rest = dhcp6_import.to_kea6(plan, {"Dhcp6": {"option-data": [held]}}, {}, {"server_options": True})
            now = cfg["Dhcp6"]["option-data"]
            assert now[0] == held and len(now) == (2 if written else 1), held


class TestThePage:
    """The Options page: a sub-option's row posts its space, and pressing its Delete never takes the standard option of the same code."""

    OWN = {"name": "domain-name-servers", "code": 6, "space": "dhcp4", "csv-format": True, "data": "10.0.0.1"}

    def _wire(self, monkeypatch, *entries, level="global"):
        from tests import test_subnet_options

        cfg = copy.deepcopy(test_subnet_options.TestDhcpOptionsRoutes._DHCP4)
        node = cfg["Dhcp4"] if level == "global" else cfg["Dhcp4"]["subnet4"][0]
        node["option-data"] = [copy.deepcopy(e) for e in entries]
        return test_subnet_options.TestDhcpOptionsRoutes()._wire(monkeypatch, cfg)

    def test_RT_the_row_posts_its_space_and_the_sub_option_alone_is_removed(
        self, logged_in_client, monkeypatch, mock_kea, db
    ):
        fake = self._wire(monkeypatch, self.OWN, SUB4)
        page = logged_in_client.get("/subnets/options").get_data(as_text=True)
        forms = [f for f in re.findall(r"<form.*?</form>", page, re.S) if "/subnets/options/remove" in f]
        assert [re.findall(r'name="space" value="([^"]*)"', f) for f in forms] == [["dhcp4"], [VENDOR]]
        assert f"Remove boot-control (code 6, option space {VENDOR}) from this level?" in page
        assert "Remove domain-name-servers (code 6) from this level?" in page
        r = logged_in_client.post(
            "/subnets/options/remove",
            data={"level": "global", "key": "", "code": "6", "space": VENDOR},
            follow_redirects=True,
        )
        assert f"remove option code 6 of option space {VENDOR} at global" in r.get_data(as_text=True)
        assert fake.payload_for("apply-config")["config"]["Dhcp4"]["option-data"] == [self.OWN]
        with db.cursor() as cur:
            cur.execute("SELECT details FROM audit_log WHERE action='REMOVE_DHCP_OPTION' ORDER BY id DESC LIMIT 1")
            assert cur.fetchone()["details"].endswith(f"code=6 space={VENDOR}")

    def test_RT_control_the_standard_row_removes_the_standard_option(self, logged_in_client, monkeypatch, mock_kea):
        fake = self._wire(monkeypatch, SUB4, self.OWN)
        form = {"level": "global", "key": "", "code": "6", "space": "dhcp4"}
        logged_in_client.post("/subnets/options/remove", data=form)
        assert fake.payload_for("apply-config")["config"]["Dhcp4"]["option-data"] == [SUB4]

    def test_RT_a_sub_option_at_a_subnet_is_not_the_edit_forms_field(self, logged_in_client, monkeypatch, mock_kea):
        fake = self._wire(monkeypatch, SUB4, level="subnet")
        page = logged_in_client.get("/subnets/options?level=subnet&key=10").get_data(as_text=True)
        assert "managed by Edit form" not in page and f'name="space" value="{VENDOR}"' in page
        logged_in_client.post(
            "/subnets/options/remove", data={"level": "subnet", "key": "10", "code": "6", "space": VENDOR}
        )
        assert fake.payload_for("apply-config")["config"]["Dhcp4"]["subnet4"][0]["option-data"] == []

    def test_RT_the_edit_form_and_the_pages_show_the_familys_own_value(self, logged_in_client, monkeypatch, mock_kea):
        from jen.routes import subnets

        named = {"name": "routers", "code": 9, "space": VENDOR, "csv-format": True, "data": "192.0.2.77"}
        self._wire(monkeypatch, named, {"code": 6, "data": "10.0.10.53"}, level="subnet")
        with logged_in_client.application.test_request_context():
            got = subnets._get_subnet_kea_data(10)
        assert got["routers"] == "" and got["dns_servers"] == "10.0.10.53"


class TestTheWholeTree:
    """Whole tree, never a list of files: an option is looked for by `dhcp_options.is_option` (or `entry_key`), which read the space."""

    ROOT = pathlib.Path(__file__).resolve().parent.parent
    BY_HAND = re.compile(
        r"""\.get\(["'](?:name|code)["']\)\s*==\s*(?:["'](?:routers|domain-name-servers|dns-servers)["']|(?:3|6|23)\b)|\[["']code["']\]\s*==\s*(?:3|6|23)\b"""
    )
    #: rows of `effective_options`, passed over first when they carry a `space`
    REVIEWED = {"jen/services/subnet_context.py": 3}

    def test_RT_no_option_is_matched_by_its_code_or_name_alone(self):
        found = {}
        for top in ("jen", "plugins"):
            for path in sorted((self.ROOT / top).rglob("*.py")):
                n = len([line for line in path.read_text(encoding="utf-8").splitlines() if self.BY_HAND.search(line)])
                if n:
                    found[path.relative_to(self.ROOT).as_posix()] = n
        assert found == self.REVIEWED

    def test_RT_control_the_pattern_finds_what_was_there(self):
        for line in (
            'if o.get("name") == "routers" or o.get("code") == 3:',
            'next((o for o in mine if option["code"] == 6), None)',
            'if opt.get("name") == "dns-servers":',
        ):
            assert self.BY_HAND.search(line), line
        assert not self.BY_HAND.search('if d.get("code") == 60:')

    def test_RT_every_statement_that_names_code_6_names_the_space(self):
        text = "".join(p.read_text(encoding="utf-8") for p in sorted((self.ROOT / "jen").rglob("*.py")))
        named = re.findall(r"\bcode ?= ?6\b(?! *$)[^\n]{0,60}", text)
        named = [n for n in named if n.startswith("code=6")]
        # (A5-4) five: `reservation_dns_entries` reads every entry of option 6 of one reservation, in dhcp4's own space like the four before it
        assert len(named) == 5 and all("space" in n for n in named), named

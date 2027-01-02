"""(Q291, E13, E14) An entry of `option-data` with `client-classes` is for the clients of those classes. Until 7.4.3 Jen took it for the option itself:
setting the option wrote over it, dropped its classes and said "ok" (measured with kea-dhcp4: the class lost its own DNS server). Jen has no field for
such an entry, so it is never changed, and a set acts on the entry for every client. Measured on Kea 3.0.5, 3.2.1 and 3.3.4 in both families
(`pass/q291/I/cells/order5.py`): Kea sends a client of the class the class's entry in either order. (E14) A post with no `space` comes from a page
drawn before the update."""

import copy
import itertools

import pytest

from jen.services import config_doctor, dhcp6_import, kea6, subnet_context
from jen.services import dhcp_options as opts
from jen.services import kea_config_edit as edit
from jen.services.kea_store import host_set, host_writes
from tests.test_q291_i_option_space import LEVELS, SUB4, SUB6, VENDOR, _at, _cfg, _key

TAGGED = {
    "v4": {
        "code": 6,
        "name": "domain-name-servers",
        "data": "10.9.0.1",
        "client-classes": ["phones"],
        "never-send": False,
    },
    "v6": {"code": 23, "name": "dns-servers", "data": "2001:db8::a", "client-classes": ["phones"], "always-send": True},
}
OLD_PAGE = "This page was opened before Jen was updated; reload it and try again."


def _twin(family, **more):
    """The untagged entry of the same option."""
    value = "2001:db8::b" if family == "v6" else "10.9.0.2"
    entry = {k: v for k, v in TAGGED[family].items() if k in ("code", "name")}
    return {**entry, "space": opts.SPACE[family], "csv-format": True, "data": value, **more}


class TestWhatAnEntryIsFor:
    def test_E13_the_ways_the_classes_are_held(self):
        for held, said in (
            ({}, []),
            ({"client-classes": []}, []),
            ({"client-classes": ["a", "b"]}, ["a", "b"]),
            ({"client_classes": None}, []),
            ({"client_classes": ""}, []),
            ({"client_classes": "[  ]"}, []),
            ({"client_classes": '[ "phones", "a b" ]'}, ["phones", "a b"]),
            ({"client_classes": "phones"}, ["phones"]),
        ):
            assert opts.only_for(held) == said, held
        assert opts.only_for(None) == []

    def test_E13_it_is_not_the_option(self):
        for family, code in (("v4", 6), ("v6", 23)):
            assert not opts.is_option(TAGGED[family], code, family)
            assert opts.is_option(dict(TAGGED[family], **{"client-classes": []}), code, family), "control: for everyone"


class TestSetEditAndRemove:
    @pytest.mark.parametrize("family", ["v4", "v6"])
    @pytest.mark.parametrize("level,key", LEVELS)
    def test_E13_a_tagged_entry_is_kept_where_it_stands(self, family, level, key):
        code, name = TAGGED[family]["code"], TAGGED[family]["name"]
        new = "2001:db8::c" if family == "v6" else "10.9.0.3"
        set_, remove = (
            (edit.set_option6, edit.remove_option6) if family == "v6" else (edit.set_option4, edit.remove_option4)
        )
        tagged, second = TAGGED[family], dict(TAGGED[family], data="x", **{"client-classes": ["more"]})
        key = _key(level, key, family)
        for entries in ([tagged], [tagged, _twin(family)], [_twin(family), tagged], [tagged, _twin(family), second]):
            cfg = _cfg(family, level, *entries)
            if (
                level == "subnet"
            ):  # a Set of this code there is refused: the Edit Subnet form writes it; Delete takes it out at every level (B2-F13)
                patch = edit.patch_subnet6 if family == "v6" else edit.patch_subnet4
                out, changed = patch(cfg, 1, "", [], "", "", "", "", new)
                assert changed
            else:
                out, said = set_(cfg, level, key, code, name, new)
                assert said == "ok"
            now = _at(out, level)
            expected = [e if "client-classes" in e else _twin(family, data=new) for e in entries]
            assert now == (expected if len(entries) > 1 else [tagged, _twin(family, data=new)])
            left, said = remove(out, level, key, code)
            assert said == "ok" and _at(left, level) == [e for e in now if "client-classes" in e]
            assert remove(left, level, key, code)[1] == "notfound", "a second press does not take the class's value"

    def test_E13_a_name_nobody_knows_for_a_class_is_not_the_option(self):
        held = {"name": "mine", "data": "a", "client-classes": ["phones"]}
        cfg, said = edit.set_option4(_cfg("v4", "global", held), "global", None, 224, "mine", "01", csv_format=False)
        assert said == "ok" and _at(cfg, "global")[0] == held and len(_at(cfg, "global")) == 2

    def test_E13_a_sub_option_for_a_class_is_not_removed_by_its_space(self):
        sub = dict(SUB4, **{"client-classes": ["phones"]})
        assert edit.remove_option4(_cfg("v4", "global", sub), "global", None, 6, space=VENDOR)[1] == "notfound"

    def test_E13_a_server_option_of_an_import_is_written_beside_it(self):
        plan = dhcp6_import.Plan6("isc6", server_options={23: "2001:db8::53"})
        cfg, *_rest = dhcp6_import.to_kea6(
            plan, {"Dhcp6": {"option-data": [TAGGED["v6"]]}}, {}, {"server_options": True}
        )
        assert cfg["Dhcp6"]["option-data"][0] == TAGGED["v6"] and len(cfg["Dhcp6"]["option-data"]) == 2

    def test_E13_the_same_for_the_ipv4_import(self):
        from jen.services import win_dhcp_import as w

        plan = w.Plan(server_options={6: "10.0.0.53"})
        for held, many in ((TAGGED["v4"], 2), (_twin("v4"), 1)):
            cfg, *_rest = w.to_kea(plan, {"Dhcp4": {"option-data": [held]}}, {}, {"server_options": True})
            assert cfg["Dhcp4"]["option-data"][0] == held and len(cfg["Dhcp4"]["option-data"]) == many


class TestWhatThePagesRead:
    def test_E13_the_fields_show_the_value_for_every_client(self, monkeypatch):
        for order in ([TAGGED["v4"], _twin("v4")], [_twin("v4"), TAGGED["v4"]]):
            assert opts.value_at({"option-data": order}, 6) == "10.9.0.2"
        assert opts.value_at({"option-data": [TAGGED["v4"]]}, 6) == ""
        cfg = _cfg("v6", "subnet", TAGGED["v6"])
        monkeypatch.setattr(kea6, "kea_command", lambda *a, **kw: {"result": 0, "arguments": cfg})
        monkeypatch.setattr(kea6, "is_ipv6_enabled", lambda: True)
        assert kea6.get_subnet6_kea_data(1)["dns_servers"] == ""

    @pytest.mark.parametrize("family", ["v4", "v6"])
    def test_E13_a_row_of_its_own_that_names_the_classes(self, family):
        cfg = _cfg(family, "subnet", TAGGED[family], _twin(family))
        section = next(iter(cfg.values()))
        rows = opts.options_at(section, "subnet", 1, family)
        assert [r.get("classes") for r in rows] == [["phones"], None]
        shown = {tuple(r.get("classes", ())): r["data"] for r in opts.effective_options(section, 1, family=family)}
        assert shown == {("phones",): TAGGED[family]["data"], (): _twin(family)["data"]}

    def test_E13_a_value_for_everyone_at_a_narrower_level_hides_the_classs_value(self):
        """Measured: with the class's value at global and a value for every client at the subnet, the class gets the subnet's."""
        cfg = _cfg("v4", "subnet", _twin("v4"))["Dhcp4"]
        cfg["option-data"] = [TAGGED["v4"]]
        assert [(r["data"], r.get("classes")) for r in opts.effective_options(cfg, 1)] == [("10.9.0.2", None)]
        cfg = _cfg("v4", "subnet", TAGGED["v4"])["Dhcp4"]
        cfg["option-data"] = [_twin("v4")]
        shown = [(r["data"], r.get("classes")) for r in opts.effective_options(cfg, 1)]
        assert sorted(shown) == [("10.9.0.1", ["phones"]), ("10.9.0.2", None)], "each of them is sent to somebody"

    def test_E13_the_dns_servers_of_a_subnet(self, monkeypatch):
        monkeypatch.setattr("jen.extensions.SUBNET_MAP", {1: {"name": "a", "cidr": "10.0.0.0/24"}})
        monkeypatch.setattr("jen.extensions.SUBNET6_MAP", {1: {"name": "b", "cidr": "2001:db8::/64"}})
        monkeypatch.setattr("jen.services.kea6.is_ipv6_enabled", lambda: True)
        got = subnet_context.subnet_context(1, _cfg("v4", "subnet", TAGGED["v4"])["Dhcp4"], with_notes=False)
        assert got["dns"] == []
        assert subnet_context.subnet6_context(1, _cfg("v6", "subnet", TAGGED["v6"])["Dhcp6"])["dns"] == []

    def test_E13_the_doctor_does_not_call_a_global_value_unused(self):
        subnet = {"id": 1, "subnet": "10.0.0.0/24", "option-data": [TAGGED["v4"]]}
        section = {"option-data": [_twin("v4")], "subnet4": [subnet]}
        assert config_doctor._check_global_option_shadowed(section) == [], "every client outside the class gets it"
        subnet["option-data"] = [_twin("v4", data="10.0.0.9")]
        assert len(config_doctor._check_global_option_shadowed(section)) == 1


class TestAReservation:
    def test_E13_an_edit_keeps_it(self):
        from jen.routes import reservations

        raw = {"hw-address": "aa:bb:cc:00:00:01", "ip-address": "10.0.0.9"}
        for order in itertools.permutations([TAGGED["v4"], _twin("v4"), SUB4]):
            held = dict(raw, **{"option-data": list(order)})
            kept = [e for e in order if e != _twin("v4")]
            # (E16) the entry for everyone gets the new value where it stands
            assert host_writes.edited(held, "h", "10.0.0.2")["option-data"] == [
                e if e in kept else {**e, "data": "10.0.0.2"} for e in order
            ]
            assert host_writes.edited(held, "h", "")["option-data"] == kept
            assert reservations._carried(held)["option-data"] == kept
            assert host_set.row_of(held, 1, "config")["dns_override"] == "10.9.0.2"
        assert host_set.row_of(dict(raw, **{"option-data": [TAGGED["v4"]]}), 1, "config")["dns_override"] == ""

    def test_E13_the_statements_and_the_rows_of_a_hosts_database(self, db):
        """Kea 3.3 writes the classes as JSON text and `[  ]` for none; 3.0 leaves NULL (a column the test table does not allow: '' here)."""
        from jen.services import kea_identifiers
        from jen.services.kea_store import sql_engine

        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
                "VALUES (UNHEX('AABBCC291003'), 0, 1, INET_ATON('10.0.0.93'), 'e13')"
            )
            host_id = cur.lastrowid
        try:
            for held, shown in (("", True), ("[  ]", True), ('[ "phones" ]', False), ('[ "phones", "a b" ]', False)):
                with db.cursor() as cur:
                    cur.execute("DELETE FROM dhcp4_options WHERE host_id=%s", (host_id,))
                    cur.execute(
                        "INSERT INTO dhcp4_options (code, value, formatted_value, space, host_id, scope_id, client_classes) "
                        "VALUES (6, '0a000001', '10.0.0.1', 'dhcp4', %s, 3, %s)",
                        (host_id, held),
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
                        found.append(len(cur.fetchall()))
                    assert found == [int(shown)] * 4, held
                    (row,) = [r for r in host_set.rows_of_table(_Holder(st, cur)) if r["host_id"] == host_id]
                    assert row["dns_override"] == ("10.0.0.1" if shown else ""), held
                candidates = [c for c in kea_identifiers.find_option_candidates(db) if c["host_id"] == host_id]
                assert len(candidates) == int(shown), "the repair changes no entry of a class"
        finally:
            with db.cursor() as cur:
                cur.execute("DELETE FROM dhcp4_options WHERE host_id=%s", (host_id,))
                cur.execute("DELETE FROM hosts WHERE host_id=%s", (host_id,))
            db.commit()


class _Holder:
    def __init__(self, statements, cur):
        self.hosts_whole, self.host_options_whole, self.fetchall = (
            statements.hosts_whole,
            statements.host_options_whole,
            cur.fetchall,
        )


@pytest.fixture
def options_page(logged_in_client, monkeypatch, mock_kea):
    """`wire(*entries, level=)`, `press(what, **form)` -> (page text, the option list sent or None when nothing was written)."""
    from tests import test_subnet_options

    class Page:
        client = logged_in_client

        def wire(self, *entries, level="global"):
            cfg = copy.deepcopy(test_subnet_options.TestDhcpOptionsRoutes._DHCP4)
            node = cfg["Dhcp4"] if level == "global" else cfg["Dhcp4"]["subnet4"][0]
            node["option-data"] = [copy.deepcopy(e) for e in entries]
            self.fake = test_subnet_options.TestDhcpOptionsRoutes()._wire(monkeypatch, cfg)

        def press(self, what, **form):
            r = logged_in_client.post(
                f"/subnets/options/{what}", data={"level": "global", "key": "", **form}, follow_redirects=True
            )
            sent = [p for _server, op, p in self.fake.calls if op == "apply-config"]
            return r.get_data(as_text=True), (sent[-1]["config"]["Dhcp4"]["option-data"] if sent else None)

    return Page()


class TestThePage:
    def test_E13_a_row_with_its_classes_and_no_button(self, options_page):
        options_page.wire(TAGGED["v4"], _twin("v4"))
        page = options_page.client.get("/subnets/options").get_data(as_text=True)
        assert "sent only to clients of class phones" in page and "for named classes, not edited here" in page
        assert page.count('action="/subnets/options/remove"') == 1, "the entry for every client has its Delete"
        assert page.count("10.9.0.1") == 1 and page.count("10.9.0.2") == 1

    def test_E13_at_a_subnet_it_is_not_the_edit_forms_field(self, options_page):
        options_page.wire(TAGGED["v4"], level="subnet")
        page = options_page.client.get("/subnets/options?level=subnet&key=10").get_data(as_text=True)
        assert "managed by Edit form" not in page and "only class phones" in page

    def test_E13_a_set_and_a_delete_keep_it(self, options_page):
        options_page.wire(TAGGED["v4"], _twin("v4"))
        _text, sent = options_page.press("set", code="6", data="10.9.0.3", space="dhcp4")
        assert sent == [TAGGED["v4"], _twin("v4", data="10.9.0.3")]
        options_page.wire(TAGGED["v4"], _twin("v4"))
        _text, sent = options_page.press("remove", code="6", space="dhcp4")
        assert sent == [TAGGED["v4"]]

    def test_E14_the_forms_post_their_space(self, options_page):
        options_page.wire(_twin("v4"), SUB4)
        page = options_page.client.get("/subnets/options").get_data(as_text=True)
        assert page.count('name="space" value="dhcp4"') == 2 and page.count(f'name="space" value="{VENDOR}"') == 1

    @pytest.mark.parametrize("what,form", [("set", {"data": "10.9.0.3"}), ("remove", {})])
    def test_E14_an_old_page_is_refused_where_it_cannot_say_which(self, options_page, what, form):
        for entries in ([SUB4, _twin("v4")], [_twin("v4"), dict(SUB4, **{"client-classes": ["phones"]})]):
            options_page.wire(*entries)
            text, sent = options_page.press(what, code="6", **form)
            assert OLD_PAGE in text and sent is None

    def test_E14_with_one_entry_of_the_code_it_acts_as_before(self, options_page):
        options_page.wire(_twin("v4"), dict(SUB4, code=7))
        text, sent = options_page.press("set", code="6", data="10.9.0.3")
        assert OLD_PAGE not in text and sent == [_twin("v4", data="10.9.0.3"), dict(SUB4, code=7)]
        options_page.wire(_twin("v4"), dict(SUB4, code=7))
        assert options_page.press("remove", code="6")[1] == [dict(SUB4, code=7)]

    @pytest.mark.parametrize("what,form", [("set", {"data": "10.9.0.3"}), ("remove", {})])
    def test_A5_6_an_old_page_is_refused_where_the_class_has_the_entry_or_a_vendor_the_number(
        self, options_page, what, form
    ):
        """That page drew each of these as a row of the option with an Edit and a Delete, and posts the same from every one: the code alone."""
        for entries in ([TAGGED["v4"], _twin("v4")], [_twin("v4"), TAGGED["v4"]], [TAGGED["v4"]], [SUB4]):
            options_page.wire(*entries)
            text, sent = options_page.press(what, code="6", **form)
            assert OLD_PAGE in text and sent is None


class TestAnOldPageOfTheIpv6Half:
    @pytest.mark.parametrize("family", ["v4", "v6"])
    @pytest.mark.parametrize("level,key", LEVELS)
    def test_A5_6_what_a_page_from_before_could_not_name(self, family, level, key):
        key = _key(level, key, family)
        own, tagged = _twin(family), TAGGED[family]
        code = own["code"]
        other = dict(SUB6 if family == "v6" else SUB4, code=code)
        ask = lambda *entries: edit.unseen_by_an_old_page(  # noqa: E731
            _cfg(family, level, *entries), level, key, {code}, family
        )
        assert ask(tagged, own) and ask(own, tagged) and ask(tagged) and ask(other) and ask(own, other)
        assert not ask(own) and not ask() and not ask(own, dict(other, code=77), dict(tagged, code=78))
        assert not edit.unseen_by_an_old_page(_cfg(family, level), "pool", (9, "x"), {code}, family)

    def test_E14_a_name_is_read_with_its_code(self):
        cfg = _cfg("v4", "global", {"name": "domain-name-servers", "data": "10.0.0.1"}, SUB4)
        assert edit.unseen_by_an_old_page(cfg, "global", None, {6})

    def test_E13_E14_the_routes(self, logged_in_client, monkeypatch):
        """The two IPv6 routes hand the change set a mutation that refuses an old page and keeps a class's entry."""
        from jen.routes import subnets

        monkeypatch.setattr("jen.services.kea6.is_ipv6_enabled", lambda: True)
        monkeypatch.setattr(subnets, "_dhcp6_write_targets", lambda: [{"id": 1}])
        got = []
        held = [dict(SUB6, code=23), TAGGED["v6"], _twin("v6")]

        def apply(mutate, _done, messages, **_kw):
            cfg = _cfg("v6", "global", *held)
            out, said = mutate(cfg)
            got.append((said, _at(out, "global"), messages.get(said)))
            return type("R", (), {"last_code": said, "status": "nothing"})()

        monkeypatch.setattr(subnets, "_apply_dhcp6_change", apply)
        base = {"family": "v6", "level": "global", "key": "", "code": "23"}
        logged_in_client.post("/subnets/options/set", data={**base, "data": "2001:db8::c"})
        logged_in_client.post("/subnets/options/remove", data=base)
        for entries in ([TAGGED["v6"], _twin("v6")], [TAGGED["v6"]]):  # (A5-6)
            held[:] = entries
            logged_in_client.post("/subnets/options/set", data={**base, "data": "2001:db8::c"})
            logged_in_client.post("/subnets/options/remove", data=base)
        assert [(said, message) for said, _now, message in got] == [("stale", OLD_PAGE)] * 6
        got.clear()
        held[:] = [_twin("v6")]
        logged_in_client.post("/subnets/options/set", data={**base, "data": "2001:db8::c"})
        assert [now for _said, now, _m in got] == [[_twin("v6", data="2001:db8::c")]], "one plain entry: as before"
        got.clear()
        held[:] = [dict(SUB6, code=23), TAGGED["v6"], _twin("v6")]
        logged_in_client.post("/subnets/options/set", data={**base, "data": "2001:db8::c", "space": "dhcp6"})
        logged_in_client.post("/subnets/options/remove", data={**base, "space": "dhcp6"})
        assert [now for _said, now, _m in got] == [
            [dict(SUB6, code=23), TAGGED["v6"], _twin("v6", data="2001:db8::c")],
            [dict(SUB6, code=23), TAGGED["v6"]],
        ]

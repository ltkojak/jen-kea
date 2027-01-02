"""(Q291, B2-F7, B2-F8) A form is drawn from one server and saved to every one: it writes the fields a person changed, over the configuration each server had when the page was opened.

Two hosts with a file each (`tests/_author_world.World`: a write changes the file and its digest); the pages are the real ones and are posted as a browser posts them."""

import copy
import html.parser
import json

import pytest

from jen import extensions
from jen.services import kea_classes, kea_config_edit, opened_form
from jen.services.kea_store import host6_writes, host_writes
from tests import test_q281_ddns6 as _q281

world = _q281.world  # two hosts, kea-dhcp4 and kea-dhcp6

FAMILIES = ["v4", "v6"]
DAEMON = {"v4": ("Dhcp4", "dhcp4"), "v6": ("Dhcp6", "dhcp6")}
NAMING = {
    "dhcp-ddns": {"enable-updates": False, "server-port": 53001},
    "ddns-qualifying-suffix": "one.test",
}
NAMING_2 = {
    "dhcp-ddns": {"enable-updates": True, "server-ip": "127.0.0.9", "server-port": 53777, "max-queue-size": 77},
    "ddns-send-updates": False,
    "ddns-qualifying-suffix": "two.test",
    "ddns-generated-prefix": "gen",
    "ddns-override-client-update": True,
    "hostname-char-set": "[^a-z]",
}


class _Form(html.parser.HTMLParser):
    """The fields a browser posts of the form that holds `marker`."""

    def __init__(self, marker):
        super().__init__()
        self.marker, self.fields, self.on, self.done = marker, {}, False, None
        self.select = self.area = None

    def _put(self, name, value):
        self.fields.setdefault(name, []).append(value)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self.on, self.fields = True, {}
        if not self.on:
            return
        if tag == "input" and a.get("name") and "disabled" not in a:
            if a.get("type") not in ("checkbox", "radio") or "checked" in a:
                self._put(a["name"], a.get("value") or "")
        elif tag == "select" and a.get("name"):
            self.select = [a["name"], None]
        elif tag == "option" and self.select and (self.select[1] is None or "selected" in a):
            self.select[1] = a.get("value") or ""
        elif tag == "textarea" and a.get("name"):
            self.area = [a["name"], ""]

    def handle_data(self, data):
        if self.area:
            self.area[1] += data

    def handle_endtag(self, tag):
        if tag == "select" and self.select:
            self._put(self.select[0], self.select[1] or "")
            self.select = None
        elif tag == "textarea" and self.area:
            self._put(*self.area)
            self.area = None
        elif tag == "form" and self.on:
            self.on = False
            if self.marker in self.fields and self.done is None:
                self.done = self.fields


def _posted_by(page, marker):
    f = _Form(marker)
    f.feed(page)
    assert f.done, f"no form with {marker}"
    return f.done


def _section(world, sid, family):
    daemon, service = DAEMON[family]
    return world.fake.configs[(sid, service)][daemon]


def _saw(world, family):
    return [copy.deepcopy(_section(world, sid, family)) for sid in (1, 2)]


def _wrote(world):
    return [sid for sid, _p in world.calls("apply-config")]


def _somebody_writes(world, sid, family, change):
    change(_section(world, sid, family))
    world.fake.shas[(sid, DAEMON[family][1])] += "-changed"


@pytest.mark.parametrize("family", FAMILIES)
class TestB2F7DdnsNaming:
    @pytest.fixture
    def naming(self, logged_in_client, world, ipv6_flag_on, family):
        for sid, knobs in ((1, NAMING), (2, NAMING_2)):
            _section(world, sid, family).pop("dhcp-ddns", None)
            _section(world, sid, family).update(copy.deepcopy(knobs))
        url = "/ddns?tab=naming" + ("&family=v6" if family == "v6" else "")

        class Naming:
            def opened(self):
                return _posted_by(logged_in_client.get(url).get_data(as_text=True), "ddns-qualifying-suffix")

            def save(self, fields):
                return logged_in_client.post("/ddns/naming/save", data=fields, follow_redirects=True).get_data(
                    as_text=True
                )

        return Naming()

    def test_a_save_of_nothing_writes_nothing_and_says_so(self, naming, world, family):
        was = _saw(world, family)
        page = naming.save(naming.opened())
        assert (_saw(world, family), _wrote(world)) == (was, [])
        assert page.count("nothing to change") == 2

    @pytest.mark.parametrize(
        "field,typed,where,value",
        [
            ("ddns-update-on-renew", "1", (), True),
            ("ddns-qualifying-suffix", "new.test", (), "new.test"),
            ("server-port", "53555", ("dhcp-ddns",), 53555),
            ("server-ip", "127.0.0.4", ("dhcp-ddns",), "127.0.0.4"),
            ("enable-updates", "1", ("dhcp-ddns",), True),
            ("ddns-replace-client-name", "always", (), "always"),
            ("hostname-char-replacement", "x", (), "x"),
        ],
    )
    def test_one_field_is_written_to_both_and_nothing_else(self, naming, world, family, field, typed, where, value):
        wanted = _saw(world, family)
        for section in wanted:
            at = section
            for key in where:
                at = at[key]
            at[field] = value
        naming.save({**naming.opened(), field: [typed]})
        assert _saw(world, family) == wanted
        # a server that has the value already is not written and not restarted
        assert _wrote(world) == ([1] if field == "enable-updates" else [1, 2])

    @pytest.mark.parametrize("sid", [1, 2])
    def test_a_configuration_written_since_the_page_was_opened_is_not_written_over(self, naming, world, family, sid):
        fields = naming.opened()
        _somebody_writes(world, sid, family, lambda s: s.update({"ddns-generated-prefix": "theirs"}))
        was = _saw(world, family)
        page = naming.save({**fields, "ddns-qualifying-suffix": ["mine.test"]})
        assert _saw(world, family) == was
        assert "the config on this server changed since you opened the form" in page

    def test_an_old_page_is_refused_where_the_servers_differ_and_taken_where_they_are_alike(
        self, naming, world, family
    ):
        fields = {k: v for k, v in naming.opened().items() if k != "opened" and not k.startswith("base_sha_")}
        was = _saw(world, family)
        page = naming.save({**fields, "ddns-qualifying-suffix": ["mine.test"]})
        assert (_saw(world, family), _wrote(world)) == (was, [])
        assert opened_form.OLD_PAGE in page
        # alike in the form's fields: what one file leaves out and the other writes as Kea's default is the same
        second = _section(world, 2, family)
        for key in NAMING_2:
            del second[key]
        second.update({**copy.deepcopy(NAMING), "ddns-send-updates": True, "valid-lifetime": 77})
        naming.save({**fields, "ddns-qualifying-suffix": ["mine.test"]})
        assert [s["ddns-qualifying-suffix"] for s in _saw(world, family)] == ["mine.test"] * 2

    def test_C2_C14_the_format_the_form_has_no_field_for_is_written_to_no_server(self, naming, world, family):
        was = _saw(world, family)
        page = naming.save({**naming.opened(), "ncr-format": ["TEXT"]})
        assert (_saw(world, family), _wrote(world)) == (was, [])
        assert page.count("nothing to change") == 2

    def test_C2_C17_an_old_page_is_refused_where_the_conflict_mode_differs_under_its_older_name(
        self, naming, world, family
    ):
        fields = {k: v for k, v in naming.opened().items() if k != "opened" and not k.startswith("base_sha_")}
        second = _section(world, 2, family)
        for key in NAMING_2:
            del second[key]
        second.update({**copy.deepcopy(NAMING), "ddns-use-conflict-resolution": False})
        was = _saw(world, family)
        page = naming.save({**fields, "ddns-qualifying-suffix": ["mine.test"]})
        assert (_saw(world, family), _wrote(world)) == (was, [])
        assert opened_form.OLD_PAGE in page

    def test_a_field_left_alone_is_not_held_to_the_forms_rules(self, naming, world, family):
        _section(world, 1, family)["hostname-char-set"] = "(?i)[^a-z]"  # (no pattern of Kea's)
        page = naming.save({**naming.opened(), "ddns-qualifying-suffix": ["mine.test"]})
        assert _section(world, 1, family)["ddns-qualifying-suffix"] == "mine.test", page


RULES = {
    "v4": [{"field": "vendor_class", "op": "equals", "value": "phone"}],
    "v6": [{"field": "vendor_class_data", "op": "equals", "value": "9:phone"}],
}


@pytest.mark.parametrize("family", FAMILIES)
class TestB2F8TheClassForm:
    @pytest.fixture
    def cls(self, logged_in_client, world, ipv6_flag_on, family, monkeypatch):
        one = {"name": "phones", "test": "option[60].exists"}
        two = {"name": "phones", "test": "option[77].exists", "user-context": {"comment": "two"}}
        if family == "v4":
            two.update({"next-server": "10.9.0.99", "boot-file-name": "two"})
        two["only-if-required" if family == "v4" else "only-in-additional-list"] = True
        for sid, c in ((1, one), (2, two)):
            _section(world, sid, family)["client-classes"] = [{"name": "first", "test": "member('KNOWN')"}, c]
        monkeypatch.setattr(
            "jen.services.kea.kea_command",
            lambda command, *a, **k: {"result": 0, "arguments": copy.deepcopy(world.fake.configs[(1, "dhcp4")])},
        )
        fam = {"family": "v6"} if family == "v6" else {}

        class Cls:
            def held(self):
                return [copy.deepcopy(_section(world, sid, family)["client-classes"][1]) for sid in (1, 2)]

            def opened(self):
                page = logged_in_client.get("/subnets/classes/edit", query_string={"name": "phones", **fam})
                fields = _posted_by(page.get_data(as_text=True), "orig_name")
                # the rows of the rule builder are drawn by the page's script, from what the class holds
                for rule in (json.loads(fields["opened"][0])["builder"] or {}).get("rules") or []:
                    for part in ("field", "op", "value"):
                        fields.setdefault(f"rule_{part}", []).append(rule[part])
                return fields

            def save(self, fields):
                r = logged_in_client.post("/subnets/classes/save", data=fields, follow_redirects=True)
                return r.get_data(as_text=True)

        return Cls()

    def test_a_save_of_nothing_writes_nothing_and_says_so(self, cls, world, family):
        was = cls.held()
        page = cls.save(cls.opened())
        assert (cls.held(), _wrote(world)) == (was, [])
        assert page.count("nothing to change") == 2

    def test_the_expression_is_written_to_both_and_nothing_else(self, cls, world, family):
        was = cls.held()
        cls.save({**cls.opened(), "test": ["option[61].exists"]})
        assert cls.held() == [{**c, "test": "option[61].exists"} for c in was]

    def test_the_box_is_written_to_both_and_nothing_else(self, cls, world, family):
        one, two = cls.held()
        cls.save({**cls.opened(), "only_additional": ["1"]})
        two.pop("only-if-required", None)
        assert cls.held() == [{**one, "only-in-additional-list": True}, {**two, "only-in-additional-list": True}]

    def test_a_boot_field_is_written_to_both_and_nothing_else(self, cls, world, family):
        if family == "v6":
            assert "next_server" not in cls.opened()
            return
        was = cls.held()
        cls.save({**cls.opened(), "next_server": ["10.9.0.1"]})
        assert cls.held() == [{**c, "next-server": "10.9.0.1"} for c in was]

    @pytest.mark.parametrize("sid", [1, 2])
    def test_a_class_written_since_the_page_was_opened_is_not_written_over(self, cls, world, family, sid):
        fields = cls.opened()
        _somebody_writes(world, sid, family, lambda s: s["client-classes"][1].update({"test": "option[99].exists"}))
        was = cls.held()
        page = cls.save({**fields, "test": ["option[61].exists"]})
        assert cls.held() == was
        assert "changed since you opened this form" in page

    def test_an_old_page_is_refused_where_the_servers_differ_and_taken_where_they_are_alike(self, cls, world, family):
        fields = {k: v for k, v in cls.opened().items() if k != "opened" and not k.startswith("base_sha_")}
        fields["test"] = ["option[61].exists"]
        was = cls.held()
        page = cls.save(fields)
        assert (cls.held(), _wrote(world)) == (was, [])
        assert opened_form.OLD_PAGE in page
        # what a file written by Kea says and one written by hand leaves out is no difference
        kea = {"option-data": [], **({"next-server": "0.0.0.0"} if family == "v4" else {})}
        _section(world, 2, family)["client-classes"][1] = {**was[0], **kea}
        cls.save(fields)
        assert [c["test"] for c in cls.held()] == ["option[61].exists"] * 2

    def test_a_server_without_the_class_gets_it_whole_with_a_change_and_not_without(self, cls, world, family):
        del _section(world, 2, family)["client-classes"][1]
        cls.save(cls.opened())
        assert len(_section(world, 2, family)["client-classes"]) == 1
        cls.save({**cls.opened(), "only_additional": ["1"]})
        assert _section(world, 2, family)["client-classes"][1] == {
            "name": "phones",
            "test": "option[60].exists",
            "only-in-additional-list": True,
        }

    def test_C2_C03_an_old_page_is_taken_where_one_server_has_no_such_class(self, cls, world, family):
        fields = {k: v for k, v in cls.opened().items() if k != "opened" and not k.startswith("base_sha_")}
        del _section(world, 2, family)["client-classes"][1]
        page = cls.save({**fields, "test": ["option[61].exists"]})
        assert opened_form.OLD_PAGE not in page
        assert [c["test"] for c in cls.held()] == ["option[61].exists"] * 2

    def test_C2_C13_a_save_one_server_refused_is_no_save_in_the_audit_log(self, cls, world, family, db):
        def saved():
            db.commit()
            with db.cursor() as cur:
                cur.execute("SELECT COUNT(*) AS n FROM audit_log WHERE action IN ('SAVE_DHCP_CLASS', 'SAVE_CLASS6')")
                return cur.fetchone()["n"]

        fields, before, was = {**cls.opened(), "test": ["option[61].exists"]}, saved(), cls.held()
        world.fail_apply = {2}
        cls.save(fields)
        assert (cls.held(), saved()) == (was, before)
        world.fail_apply = set()
        cls.save({**cls.opened(), "test": ["option[61].exists"]})
        assert saved() == before + 1

    def test_guided_rules_left_alone_are_no_change_and_go_with_their_expression(self, cls, world, family):
        built = {"rules": RULES[family], "combinator": "all", "negate": False}
        expr = kea_classes.build_expression(built["rules"], "all", False, family)
        for sid in (1, 2):
            held = _section(world, sid, family)["client-classes"][1]
            held.update({"test": expr, "user-context": {"jen": {"builder": built, "v": 1}}})
        was = cls.held()
        fields = cls.opened()
        assert fields["mode"] == ["guided"]
        cls.save(fields)
        assert (cls.held(), _wrote(world)) == (was, [])
        # the same expression typed in Advanced: the rules go, where the expression is that one
        _section(world, 2, family)["client-classes"][1]["test"] = "option[88].exists"
        was = cls.held()
        cls.save({**cls.opened(), "mode": ["advanced"], "test": [expr]})
        assert "user-context" not in cls.held()[0] and cls.held()[1] == was[1]


class TestB2F7TheEditSubnetPageOfAnEarlierJen:
    """The IPv4 page of 7.4.3 posted no `opened`: its save writes every field."""

    def test_it_is_refused_where_the_servers_differ_and_taken_where_they_are_alike(
        self, logged_in_client, world, monkeypatch
    ):
        def subnet(sid):
            return _section(world, sid, "v4")["subnet4"][0]

        for sid, life in ((1, 1000), (2, 2000)):
            _section(world, sid, "v4")["subnet4"] = [
                {"id": 1, "subnet": "192.168.1.0/24", "pools": [], "valid-lifetime": life}
            ]
        monkeypatch.setattr(
            "jen.services.kea.kea_command",
            lambda command, *a, **k: {"result": 0, "arguments": copy.deepcopy(world.fake.configs[(1, "dhcp4")])},
        )
        fields = _posted_by(logged_in_client.get("/subnets/edit/1").get_data(as_text=True), "dns_servers")
        del fields["opened"]
        fields["renew_timer"] = ["333"]
        was = _saw(world, "v4")
        said = logged_in_client.post("/subnets/edit/1/preview", data=fields).get_json()
        assert [s["message"] == opened_form.OLD_PAGE for s in said["servers"]] == [False, True]
        page = logged_in_client.post("/subnets/edit/1", data=fields, follow_redirects=True).get_data(as_text=True)
        assert (_saw(world, "v4"), _wrote(world)) == (was, [])
        assert opened_form.OLD_PAGE in page
        subnet(2)["valid-lifetime"] = 1000
        logged_in_client.post("/subnets/edit/1", data=fields)
        assert [subnet(sid)["renew-timer"] for sid in (1, 2)] == [333, 333]

    def test_C2_C11_two_spellings_of_one_pool_are_alike(self, logged_in_client, world, monkeypatch):
        for sid, pool in ((1, "192.168.1.10 - 192.168.1.20"), (2, "192.168.1.10-192.168.1.20")):
            _section(world, sid, "v4")["subnet4"] = [{"id": 1, "subnet": "192.168.1.0/24", "pools": [{"pool": pool}]}]
        monkeypatch.setattr(
            "jen.services.kea.kea_command",
            lambda command, *a, **k: {"result": 0, "arguments": copy.deepcopy(world.fake.configs[(1, "dhcp4")])},
        )
        fields = _posted_by(logged_in_client.get("/subnets/edit/1").get_data(as_text=True), "dns_servers")
        del fields["opened"]
        logged_in_client.post("/subnets/edit/1", data={**fields, "renew_timer": ["333"]})
        assert [_section(world, sid, "v4")["subnet4"][0].get("renew-timer") for sid in (1, 2)] == [333, 333]


class TestB2F8AReservationOfTheFile:
    ONE = {"hw-address": "00:11:22:33:44:55", "ip-address": "10.0.0.5", "hostname": "one"}
    TWO = {
        **ONE,
        "hostname": "two",
        "client-classes": ["phones"],
        "option-data": [{"code": 6, "data": "10.0.0.7"}, {"code": 15, "data": "two.test"}],
    }

    def test_each_server_keeps_what_was_not_changed(self):
        def cfg(held):
            return {"Dhcp4": {"subnet4": [{"id": 1, "subnet": "10.0.0.0/24", "reservations": [copy.deepcopy(held)]}]}}

        def saved(held, hostname, dns):
            out, code = kea_config_edit.replace_reservation4(
                cfg(held), 1, "hw-address", "001122334455", lambda r: host_writes.edited(r, hostname, dns)
            )
            return out["Dhcp4"]["subnet4"][0]["reservations"][0], code

        assert saved(self.ONE, None, None) == (self.ONE, "nochange")
        assert saved(self.TWO, None, None) == (self.TWO, "nochange")
        assert saved(self.TWO, "new", None) == ({**self.TWO, "hostname": "new"}, "ok")
        got = saved(self.TWO, None, "10.0.0.8")[0]
        assert got == {
            **self.TWO,
            "option-data": [{"code": 6, "data": "10.0.0.8"}, {"code": 15, "data": "two.test"}],
        }

    def test_each_server_keeps_what_was_not_changed_in_ipv6(self):
        two = {
            "duid": "01:02:03:04",
            "hostname": "two",
            "ip-addresses": ["2001:db8::2"],
            "prefixes": ["2001:db8:2::/48"],
            "client-classes": ["phones"],
        }
        cfg = {"Dhcp6": {"subnet6": [{"id": 1, "subnet": "2001:db8::/64", "reservations": [two]}]}}

        def saved(*fields):
            out, code = kea_config_edit.replace_reservation6(
                cfg, 1, "duid", "01020304", lambda r: host6_writes.edited6(r, *fields)
            )
            return out["Dhcp6"]["subnet6"][0]["reservations"][0], code

        assert saved(None, None, None) == (two, "nochange")
        assert saved("new", None, None) == ({**two, "hostname": "new"}, "ok")
        assert saved(None, ["2001:db8::9"], None) == ({**two, "ip-addresses": ["2001:db8::9"]}, "ok")
        assert saved(None, None, []) == ({k: v for k, v in two.items() if k != "prefixes"}, "ok")

    def test_the_ipv6_form_says_which_field_was_changed(self, logged_in_client, ipv6_flag_on, monkeypatch):
        from types import SimpleNamespace

        from jen.routes import reservations

        row = {
            "key": "r6:1:duid:01020304",
            "subnet_id": 1,
            "id_name": "duid",
            "identifier_hex": "01020304",
            "hostname": "one",
            "addresses": ["2001:db8::1"],
            "prefixes": [],
            "source": host6_writes.CONFIG,
            "reservations": [{"excluded_prefix": ""}],
            "raw": {"duid": "01:02:03:04"},
        }
        got = []
        monkeypatch.setattr(reservations, "_row6", lambda key: dict(row))
        monkeypatch.setattr("jen.services.kea_store.reservations6", lambda **k: SimpleNamespace(rows=[]))
        monkeypatch.setattr("jen.services.reservations6_ops.addresses6", lambda text, *a, **k: ([text], []))
        monkeypatch.setattr("jen.services.reservations6_ops.prefixes6", lambda text: ([], []))
        monkeypatch.setattr("jen.services.reservations6_ops.taken_errors6", lambda *a, **k: [])
        monkeypatch.setattr(host6_writes, "config_is_writable6", lambda: True)
        monkeypatch.setattr(
            host6_writes, "config_replace6", lambda row, new, summary: got.append(new) or (False, [], "stop")
        )
        logged_in_client.post(f"/reservations/edit6/{row['key']}", data={"hostname": "new", "addresses": "2001:db8::1"})
        there = {"duid": "01:02:03:04", "hostname": "two", "ip-addresses": ["2001:db8::2"], "prefixes": ["a::/64"]}
        assert got[0](there) == {**there, "hostname": "new"}
        logged_in_client.post(f"/reservations/edit6/{row['key']}", data={"hostname": "one", "addresses": "2001:db8::9"})
        assert got[1](there) == {**there, "ip-addresses": ["2001:db8::9"]}

    def test_the_ipv4_form_says_which_field_was_changed(self, logged_in_client, monkeypatch):
        from jen.routes import reservations

        host = {"host_id": None, "subnet_id": 1, "ip": "10.0.0.5", "hostname": "one"}
        got = []
        monkeypatch.setattr("jen.services.kea_store.require_config_rows", lambda: None)
        monkeypatch.setattr(reservations, "_host_of_key", lambda cur, key: dict(host))
        monkeypatch.setattr(reservations, "_dns_of", lambda cur, host: "10.0.0.6")
        monkeypatch.setattr(reservations, "_source_of", lambda host: host_writes.CONFIG)
        monkeypatch.setattr(
            host_writes, "config_replace", lambda host, new, summary: got.append(new) or (False, [], "stop")
        )
        drawn = {"hostname": "one", "dns_override": "10.0.0.6"}
        for typed in ({"hostname": "new"}, {"dns_override": "10.0.0.8"}, {}):
            logged_in_client.post("/reservations/edit/1~hw-address~001122334455", data={**drawn, **typed})
        dns = {**self.TWO, "option-data": [{"code": 6, "data": "10.0.0.8"}, {"code": 15, "data": "two.test"}]}
        assert [new(copy.deepcopy(self.TWO)) for new in got] == [{**self.TWO, "hostname": "new"}, dns, self.TWO]


def test_the_values_of_a_page_are_read_and_compared():
    assert opened_form.read({"opened": "[1]"}) == opened_form.read({"opened": "nope"}) == opened_form.read({}) == {}
    assert opened_form.changed({"a": 1, "b": False}, {"a": 1, "b": True}) == {"b"}
    assert opened_form.changed({"a": 1, "b": 2}, {}) == {"a", "b"}


@pytest.mark.parametrize("family", FAMILIES)
class TestB2F13TheDnsServersOfASubnetCanBeRemoved:
    """The Edit Subnet page writes nothing for an emptied field; the Options page takes the option out of every server."""

    CODES = {"v4": [(3, "10.0.0.1"), (6, "10.0.0.53")], "v6": [(23, "2001:db8::53")]}

    @pytest.fixture
    def subnet(self, world, monkeypatch, ipv6_flag_on, family):
        daemon, service = DAEMON[family]
        sid = 1 if family == "v4" else next(iter(extensions.SUBNET6_MAP))
        cidr = "192.168.1.0/24" if family == "v4" else extensions.SUBNET6_MAP[sid]["cidr"]
        own = [{"code": code, "data": data} for code, data in self.CODES[family]]
        code, data = self.CODES[family][-1]
        kept = [
            {"code": code, "data": data, "client-classes": ["phones"]},
            {"code": code, "space": "vendor-4491", "data": data},
        ]
        for server in (1, 2):
            _section(world, server, family)[f"subnet{family[1]}"] = [
                {"id": sid, "subnet": cidr, "pools": [], "option-data": copy.deepcopy([*own, *kept])}
            ]
        monkeypatch.setattr(
            "jen.services.kea.kea_command",
            lambda command, *a, **k: {"result": 0, "arguments": copy.deepcopy(world.fake.configs[(1, "dhcp4")])},
        )
        monkeypatch.setattr(
            "jen.services.kea6.kea6_command",
            lambda command, *a, **k: {"result": 0, "arguments": copy.deepcopy(world.fake.configs[(1, "dhcp6")])},
        )

        def options():
            return [_section(world, server, family)[f"subnet{family[1]}"][0]["option-data"] for server in (1, 2)]

        return {
            "id": sid,
            "options": options,
            "kept": kept,
            "url": f"/subnets/edit{'6' if family == 'v6' else ''}/{sid}",
        }

    def _delete_forms(self, client, subnet, family):
        fam = "&family=v6" if family == "v6" else ""
        page = client.get(f"/subnets/options?level=subnet&key={subnet['id']}{fam}").get_data(as_text=True)
        forms = []
        for part in page.split('action="/subnets/options/remove"')[1:]:
            forms.append(_posted_by("<form>" + part.split(">", 1)[1], "code"))
        return page, forms

    def test_delete_takes_it_out_of_every_server_and_leaves_the_entries_beside_it(
        self, logged_in_client, subnet, world, family
    ):
        page, forms = self._delete_forms(logged_in_client, subnet, family)
        assert "managed by Edit form" in page and "Edit form →" in page
        own = "dhcp" + family[1]
        mine = [f for f in forms if f["space"] == [own]]
        assert [int(f["code"][0]) for f in mine] == [code for code, _data in self.CODES[family]]
        for form in mine:
            logged_in_client.post("/subnets/options/remove", data=form)
        assert subnet["options"]() == [subnet["kept"]] * 2

    def test_a_page_of_an_earlier_jen_removes_nothing_where_an_entry_stands_beside(
        self, logged_in_client, subnet, world, family
    ):
        _page, forms = self._delete_forms(logged_in_client, subnet, family)
        form = {k: v for k, v in forms[-1].items() if k != "space"} | {"code": [str(self.CODES[family][-1][0])]}
        was = copy.deepcopy(subnet["options"]())
        said = logged_in_client.post("/subnets/options/remove", data=form, follow_redirects=True).get_data(as_text=True)
        assert opened_form.OLD_PAGE in said and subnet["options"]() == was

    def test_a_set_is_still_the_edit_pages(self, logged_in_client, subnet, world, family):
        code, data = self.CODES[family][-1]
        form = {"level": "subnet", "key": subnet["id"], "code": code, "data": data, "space": "dhcp" + family[1]}
        form |= {"family": "v6"} if family == "v6" else {}
        said = logged_in_client.post("/subnets/options/set", data=form, follow_redirects=True).get_data(as_text=True)
        assert "managed by the Edit Subnet form" in said and _wrote(world) == []

    def test_an_emptied_field_writes_nothing_and_the_page_says_where_to_remove_it(
        self, logged_in_client, subnet, world, family
    ):
        page = logged_in_client.get(subnet["url"]).get_data(as_text=True)
        link = f'href="/subnets/options?level=subnet&amp;key={subnet["id"]}' + (
            "&amp;family=v6" if family == "v6" else ""
        )
        said = f"Emptying this field changes nothing. To remove the option, delete it on the <a {link}"
        assert page.count(said) == len(self.CODES[family])
        fields = _posted_by(page, "dns_servers")
        assert fields["dns_servers"] == [self.CODES[family][-1][1]]
        fields["dns_servers"] = [""]
        if family == "v4":
            fields["routers"] = [""]
        was = copy.deepcopy(subnet["options"]())
        logged_in_client.post(subnet["url"], data=fields)
        assert (subnet["options"](), _wrote(world)) == (was, [])

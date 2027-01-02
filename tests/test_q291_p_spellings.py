"""Q291 lane P (rows B2-F1, B2-F2, B2-F3; CFG-020, CFG-021): what Kea's file may spell two ways is one thing to Jen, and a new class is a new class.

TestF1AttachReadsBothSpellings    `client-class` and `client-classes`, `require-client-classes` and `evaluate-additional-classes`: attach and detach
TestF2APoolIsItsRange             the options page and the class page find a pool that the file spells another way than Kea answers it
TestF2ASubnetIsItsPrefix          the importers, the drift check and Jen's own list compare two prefixes, never two texts
TestF3ANewClassReplacesNothing    "New class" with a name that exists is refused in both families; an edit still edits
TestTheRoutes                     the same through the pages, on a host whose file changes
"""

import copy

import pytest

from jen.services import config_drift, setup_wizard
from jen.services import dhcp_options as opts
from jen.services import kea_config_edit as edit
from jen.services import kea_config_view as view

OLD = {"guard": "client-class", "additional": "require-client-classes"}
NEW = {"guard": "client-classes", "additional": "evaluate-additional-classes"}
LEVELS = {"subnet": 1, "pool": (1, "10.77.0.100-10.77.0.150"), "shared-network": "net"}


def _cfg(level, **held):
    """One subnet with one pool, in a shared network when that is the level; `held` stands on the level's own object."""
    pool = {"pool": "10.77.0.100 - 10.77.0.150", "user-context": {"note": "pool"}}
    subnet = {"id": 1, "subnet": "10.77.0.0/24", "pools": [pool]}
    if level != "shared-network":
        (pool if level == "pool" else subnet).update(held)
        return {"Dhcp4": {"subnet4": [subnet]}}
    return {"Dhcp4": {"subnet4": [], "shared-networks": [{"name": "net", "subnet4": [subnet], **held}]}}


def _at(cfg, level):
    d = cfg["Dhcp4"]
    if level == "shared-network":
        return d["shared-networks"][0]
    return d["subnet4"][0]["pools"][0] if level == "pool" else d["subnet4"][0]


def _classes(container):
    return {k: v for k, v in container.items() if k in (*OLD.values(), *NEW.values())}


@pytest.mark.parametrize("level", sorted(LEVELS))
class TestF1AttachReadsBothSpellings:
    def _run(self, level, held, name, mode="guard", attach=True):
        cfg = _cfg(level, **held)
        kept = copy.deepcopy(cfg)
        after, code = edit.attach_class4(cfg, name, level, LEVELS[level], mode=mode, attach=attach)
        assert code == "ok" and cfg == kept
        return _classes(_at(after, level))

    def test_a_second_guard_keeps_the_first(self, level):
        """Until 7.4.3: `"client-class": "lab"`, and the phones client got no answer."""
        assert self._run(level, {"client-class": "phones"}, "lab") == {"client-classes": ["phones", "lab"]}

    @pytest.mark.parametrize("mode", ["guard", "additional"])
    def test_the_list_of_either_spelling_is_added_to_and_written_under_the_newer_name(self, level, mode):
        held = {"guard": "a", "additional": ["a", "b"]}[mode]
        names = ["a"] if mode == "guard" else ["a", "b"]
        assert self._run(level, {OLD[mode]: held}, "c", mode) == {NEW[mode]: [*names, "c"]}
        assert self._run(level, {NEW[mode]: names}, "c", mode) == {NEW[mode]: [*names, "c"]}
        assert self._run(level, {OLD[mode]: held}, "a", mode) == {NEW[mode]: names}, "attached twice"

    def test_the_other_list_of_the_object_stays_as_it_is_spelled(self, level):
        held = {"client-class": "a", "require-client-classes": ["b"]}
        assert self._run(level, held, "c") == {"client-classes": ["a", "c"], "require-client-classes": ["b"]}

    @pytest.mark.parametrize("mode", ["guard", "additional"])
    @pytest.mark.parametrize("spelling", [OLD, NEW])
    def test_a_detach_takes_one_name_and_the_last_takes_the_key(self, level, mode, spelling):
        if (mode, spelling) != ("guard", OLD):  # the older guard holds one name only
            assert self._run(level, {spelling[mode]: ["a", "b"]}, "a", mode, False) == {NEW[mode]: ["b"]}
        only = "a" if (mode, spelling) == ("guard", OLD) else ["a"]
        assert self._run(level, {spelling[mode]: only}, "a", mode, False) == {}

    def test_a_detach_of_a_class_that_is_not_there_keeps_the_one_that_is(self, level):
        assert self._run(level, {"client-class": "a"}, "b", "guard", False) == {"client-classes": ["a"]}

    def test_a_file_with_the_newer_name_elsewhere_never_gets_both_in_one_object(self, level):
        """Kea refuses an object with both names of a pair ("cannot specify both")."""
        cfg = _cfg(level, **{"client-class": "a", "require-client-classes": ["b"]})
        cfg["Dhcp4"]["subnet4"].append({"id": 2, "client-classes": ["x"], "evaluate-additional-classes": ["y"]})
        for mode in ("guard", "additional"):
            cfg, _code = edit.attach_class4(cfg, "c", level, LEVELS[level], mode=mode)
        assert _classes(_at(cfg, level)) == {"client-classes": ["a", "c"], "evaluate-additional-classes": ["b", "c"]}


SPELLINGS = [
    ("10.77.0.100 - 10.77.0.150", "10.77.0.100-10.77.0.150"),
    ("10.77.0.128 - 10.77.0.191", "10.77.0.128/26"),
    ("10.77.0.128 / 26", "10.77.0.128/26"),
    (" 10.77.0.7-10.77.0.7 ", "10.77.0.7/32"),
    ("2001:DB8:77:0::1000 - 2001:db8:77::1FFF", "2001:db8:77::1000/116"),
]


class TestF2APoolIsItsRange:
    @pytest.mark.parametrize("in_file,answered", SPELLINGS)
    def test_every_edit_and_every_read_of_a_pool_finds_it(self, in_file, answered):
        v6 = ":" in answered
        key, section = ("subnet6", "Dhcp6") if v6 else ("subnet4", "Dhcp4")
        code, data = (24, "a.test") if v6 else (15, "a.test")
        held = {"pool": in_file, "option-data": [{"code": code, "data": data}]}
        cfg = {
            section: {
                key: [{"id": 1, "pools": [{"pool": "10.0.0.1-10.0.0.2"}, held]}],
                "client-classes": [{"name": "a"}],
            }
        }
        pool = lambda c: c[section][key][0]["pools"][1]  # noqa: E731
        fam = "6" if v6 else "4"
        scope = (1, answered)

        after, said = getattr(edit, f"set_option{fam}")(cfg, "pool", scope, code, None, "b.test")
        assert (said, pool(after)["option-data"][0]["data"], len(pool(after)["option-data"])) == ("ok", "b.test", 1)
        after, said = getattr(edit, f"remove_option{fam}")(cfg, "pool", scope, code)
        assert said == "ok" and not pool(after).get("option-data")
        after, said = getattr(edit, f"attach_class{fam}")(cfg, "a", "pool", scope)
        assert said == "ok" and pool(after)["client-classes"] == ["a"]
        assert pool(after)["pool"] == in_file, "the file keeps the operator's spelling"
        assert opts._container_for_level(cfg[section], "pool", scope, "v6" if v6 else "v4")[0] is held
        assert opts.same_pool(in_file, answered) and opts.same_pool(answered, in_file)

    def test_a_pool_of_another_range_is_not_it(self):
        cfg = _cfg("pool")
        for text in ("10.77.0.100-10.77.0.151", "10.77.0.100", "", "x"):
            assert edit.attach_class4(cfg, "a", "pool", (1, text))[1] == "notfound"

    @pytest.mark.parametrize("answered", ["10.77.0.100-10.77.0.150", "10.77.0.100 -10.77.0.150"])
    def test_the_effective_view_of_a_pool_names_its_own_option(self, answered):
        cfg = _cfg("pool", **{"option-data": [{"code": 15, "data": "a.test"}]})["Dhcp4"]
        rows = opts.effective_options(cfg, 1, answered)
        assert [r["source"] for r in rows if r["code"] == 15] == ["pool"]


class TestF2ASubnetIsItsPrefix:
    def test_the_one_comparison(self):
        assert view.prefix_text("10.77.0.0 / 24") == view.prefix_text(" 10.77.0.0/24") == "10.77.0.0/24"
        assert view.prefix_text("10.77.0.1/24") == "10.77.0.0/24"
        assert view.prefix_text("2001:DB8:0::/64") == "2001:db8::/64"
        assert (view.prefix_text(None), view.prefix_text("not one")) == ("", "notone")

    def test_an_import_skips_a_subnet_kea_has_in_another_spelling(self):
        from jen.services import isc_dhcp_import as isc4
        from tests.test_q286_merge import _map4

        text = "subnet 10.77.0.0 netmask 255.255.255.0 { range 10.77.0.10 10.77.0.20; }\n"
        cfg, _r, declared, report = _map4(
            isc4.parse_config(text.encode()), {"Dhcp4": {"subnet4": [{"id": 9, "subnet": "10.77.0.0 / 24"}]}}
        )
        assert [s["id"] for s in cfg["Dhcp4"]["subnet4"]] == [9] and not declared
        assert any("already exists in Kea" in line for line in report)

    def test_no_drift_between_two_spellings_of_one_subnet_and_drift_between_two_subnets(self):
        listed = {1: {"name": "One", "cidr": "10.77.0.0/24"}}
        assert config_drift.detect_subnet_drift(listed, {1: "10.77.0.1/24"}) == []
        assert [i["type"] for i in config_drift.detect_subnet_drift(listed, {1: "10.77.1.0/24"})] == ["cidr_mismatch"]

    def test_the_setup_wizard_keeps_the_name_of_a_subnet_kea_spells_with_host_bits(self):
        assert setup_wizard._same_network("10.77.0.0/24", "10.77.0.1/24")
        assert not setup_wizard._same_network("10.77.0.0/24", "10.77.0.0/25")

    def test_a_waiting_import_finds_its_subnet_in_the_file(self):
        from jen.routes import subnets

        held = subnets._taken_ids({"Dhcp4": {"subnet4": [{"id": 1, "subnet": "10.77.0.0 / 24"}]}}, "dhcp4")
        assert held == {1: "10.77.0.0/24"}
        entry = {"subnets_to_declare": {1: {"cidr": "10.77.0.0/24"}, 2: {"cidr": "10.78.0.0/24"}}}
        assert list(subnets._still_to_declare(entry, {1: {"cidr": "10.77.0.0 / 24"}})) == [2]


@pytest.mark.parametrize("family", ["4", "6"])
class TestF3ANewClassReplacesNothing:
    HELD = {"name": "phones", "test": "option[60].exists", "next-server": "10.9.0.77", "boot-file-name": "pxe.0"}

    def _cfg(self, family):
        return {f"Dhcp{family}": {"client-classes": [{"name": "a"}, dict(self.HELD)]}}

    def test_a_new_class_of_a_name_that_exists_changes_nothing(self, family):
        cfg = self._cfg(family)
        asked = {"name": "phones", "test": "option[61].exists"}
        after, code = getattr(edit, f"upsert_class{family}")(cfg, asked, new=True)
        assert code == "exists" and after == self._cfg(family)
        # what "make the change again" after a split pair compares a server with (KA)
        assert code.wanted[f"Dhcp{family}"]["client-classes"] == [{"name": "a"}, asked]

    def test_a_new_class_of_a_new_name_is_added_and_an_edit_edits(self, family):
        upsert = getattr(edit, f"upsert_class{family}")
        after, code = upsert(self._cfg(family), {"name": "b"}, new=True)
        assert (code, [c["name"] for c in after[f"Dhcp{family}"]["client-classes"]]) == ("ok", ["a", "phones", "b"])
        after, code = upsert(self._cfg(family), {"name": "phones", "test": "x"})
        assert (code, after[f"Dhcp{family}"]["client-classes"][1]) == ("ok", {"name": "phones", "test": "x"})


class TestTheRoutes:
    @pytest.fixture
    def kea(self, logged_in_client, monkeypatch):
        from jen import extensions
        from tests._author_world import A, World

        world = World(monkeypatch)
        world.fake.responses["service"] = {"ok": True, "unit": "kea-dhcp4-server", "state": "active"}
        for name in ("file_write_refusal", "file_write_refusal_for"):
            monkeypatch.setattr(f"jen.services.investigation_logging.{name}", lambda *a, **k: "")
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{**A, "kea_conf": "/etc/kea/kea-dhcp4.conf"}])
        monkeypatch.setattr(extensions, "SUBNET_MAP", {1: {"name": "One", "cidr": "10.77.0.0/24"}})
        files = world.fake.configs
        doc = _cfg("pool", **{"option-data": [{"code": 15, "name": "domain-name", "data": "a.test"}]})
        doc["Dhcp4"]["interfaces-config"] = {"interfaces": []}
        doc["Dhcp4"]["client-classes"] = [
            {"name": "phones", "test": "option[60].exists", "next-server": "10.9.0.77", "boot-file-name": "pxe.0"},
            {"name": "lab", "test": "option[77].exists", "only-if-required": True},
        ]
        doc["Dhcp4"]["subnet4"][0]["client-class"] = "phones"
        files[(1, "dhcp4")] = doc
        world.fake.shas[(1, "dhcp4")] = "sha-1"
        monkeypatch.setattr(
            "jen.services.kea.kea_command",
            lambda command, *a, **k: {"result": 0, "arguments": copy.deepcopy(files[(1, "dhcp4")])},
        )

        def post(url, **form):
            r = logged_in_client.post(url, data=form, follow_redirects=True)
            return files[(1, "dhcp4")]["Dhcp4"], r.get_data(as_text=True)

        return post

    def test_attach_on_the_class_page_keeps_the_guard_of_the_older_name(self, kea):
        form = {"name": "lab", "scope_level": "subnet", "scope_key": "1", "mode": "guard"}
        now, _page = kea("/subnets/classes/attach", **form, attach="1")
        assert _classes(now["subnet4"][0]) == {"client-classes": ["phones", "lab"]}
        now, _page = kea("/subnets/classes/attach", **form, attach="0")
        assert _classes(now["subnet4"][0]) == {"client-classes": ["phones"]}

    def test_the_pages_find_the_pool_by_the_spelling_kea_answers(self, kea):
        key = "1:10.77.0.100-10.77.0.150"
        now, page = kea(
            "/subnets/classes/attach", name="lab", scope_level="pool", scope_key=key, mode="guard", attach="1"
        )
        assert now["subnet4"][0]["pools"][0]["client-classes"] == ["lab"], page
        now, _page = kea("/subnets/options/remove", level="pool", key=key, code="15", space="dhcp4")
        assert not now["subnet4"][0]["pools"][0].get("option-data")

    def test_a_new_class_of_a_name_that_exists_is_refused_with_the_sentence(self, kea):
        form = {"name": "phones", "mode": "advanced", "test": "option[61].exists"}
        now, page = kea("/subnets/classes/save", is_new="1", **form)
        assert now["client-classes"][0]["test"] == "option[60].exists"
        assert "A class named &#34;phones&#34; already exists: edit it instead." in page
        now, _page = kea("/subnets/classes/save", is_new="0", orig_name="phones", **form, next_server="10.9.0.77")
        assert (now["client-classes"][0]["test"], now["client-classes"][0]["next-server"]) == (
            "option[61].exists",
            "10.9.0.77",
        )

    def test_a_class_saved_with_the_box_ticked_has_the_newer_name_only(self, kea):
        form = {
            "is_new": "0",
            "orig_name": "lab",
            "mode": "advanced",
            "test": "option[77].exists",
            "only_additional": "1",
        }
        now, _page = kea("/subnets/classes/save", **form)
        lab = now["client-classes"][1]
        assert lab.get("only-in-additional-list") is True and "only-if-required" not in lab

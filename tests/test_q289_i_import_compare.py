"""
tests/test_q289_i_import_compare.py
───────────────────────────────────
(Q289, lane I; row NK) An import into two servers that would end the same is taken: a file Kea wrote itself beside a hand-written one, two servers on
Live API of which one already holds what the file brings, and Kea's older key names beside the new ones. Two servers that would end different are
still refused, and the refusal names the first setting that differs with both values.

The written-out forms are real kea-dhcp4 3.0.5 replies (`config-get` after `config-set`, which is what `config-write` puts into the file), and the
recorded pairs under `tests/vectors/` are real 3.0.5, 3.2.1 and 3.3.4 replies of both daemons.
"""

# the `world` fixture is imported from the Q286 file and named by the tests, which is what F811 flags
# ruff: noqa: F811

import copy

import pytest

from jen.routes import subnets as routes
from jen.services import import_compare
from tests._author_world import A, B
from tests.test_q286_import_plans import _form4, _restart_ok, _servers, _text, _upload4, world  # noqa: F401
from tests.test_q288_i_imports import DHCP4, V4, _apply, _cfg, _preview
from tests.test_q288_j6_import_compare import RECORDED, _defaults, _pair

# ── what kea-dhcp4 3.0.5 writes out for what a person wrote in two lines ──────────────────────────────────────────────────

HAND_CLASS = {"name": "voip", "test": "option[60].text == 'phone'"}
KEA_CLASS = dict(
    HAND_CLASS,
    **{"boot-file-name": "", "next-server": "0.0.0.0", "server-hostname": "", "option-data": [], "option-def": []},
)
HAND_NET = {"name": "campus"}
KEA_NET = {
    "name": "campus",
    "allocator": "iterative",
    "cache-threshold": 0.25,
    "calculate-tee-times": False,
    "max-valid-lifetime": 600,
    "min-valid-lifetime": 600,
    "option-data": [],
    "relay": {"ip-addresses": []},
    "store-extended-info": False,
    "t1-percent": 0.5,
    "t2-percent": 0.875,
    "valid-lifetime": 600,
}


# the globals a file Kea wrote holds beside them: `config-get` of the same daemon
KEA_TOP = {
    "allocator": "iterative",
    "authoritative": False,
    "boot-file-name": "",
    "cache-threshold": 0.25,
    "calculate-tee-times": False,
    "next-server": "0.0.0.0",
    "server-hostname": "",
    "store-extended-info": False,
    "t1-percent": 0.5,
    "t2-percent": 0.875,
    "valid-lifetime": 600,
}


def _four(*values, version="3.0.5", service="dhcp4", defaults=True):
    """The differences between two whole `Dhcp4` sections that the import left as they are, everything of the second compared."""
    configs = [{"Dhcp4": copy.deepcopy(v)} for v in values]
    paths = _defaults(version, service) if defaults else None
    # what an importer's file brings is objects, never a global setting
    brought = {k: v for k, v in configs[1]["Dhcp4"].items() if isinstance(v, (list, dict))}
    return import_compare.differences(
        configs, configs, {"Dhcp4": brought}, service, [paths] * len(configs), versions=[version] * len(configs)
    )


def _sec(**more):
    return dict({"valid-lifetime": 600}, **more)


class TestAFileKeaWroteItself:
    @pytest.mark.parametrize(
        "hand,written",
        [
            (_sec(**{"client-classes": [HAND_CLASS]}), dict(KEA_TOP, **{"client-classes": [KEA_CLASS]})),
            (_sec(**{"shared-networks": [HAND_NET]}), dict(KEA_TOP, **{"shared-networks": [KEA_NET]})),
        ],
        ids=["class", "shared-network"],
    )
    @pytest.mark.parametrize("swapped", [False, True], ids=["hand-first", "kea-first"])
    def test_NK_is_the_same_as_the_hand_written_one(self, hand, written, swapped):
        """NK, the first shape: both servers on File over SSH, one file written by Kea. 7.4.1 refused it."""
        sides = (written, hand) if swapped else (hand, written)
        assert _four(*sides) == []

    def test_NK_control_it_is_the_recorded_defaults_that_answer(self):
        """NK control: 7.4.1 gave a File pair none, and then the same two read as different."""
        sides = (_sec(**{"client-classes": [HAND_CLASS]}), _sec(**{"client-classes": [KEA_CLASS]}))
        assert [key for key, _ in _four(*sides, defaults=False)] == [("class", "voip")]

    def test_NK_an_option_definition_without_its_space_is_the_one_kea_writes(self):
        """NK: Kea writes the space and `array` into every definition."""
        hand = {"name": "vendor-encapsulated-options", "code": 43, "type": "binary"}
        written = dict(hand, space="dhcp4", array=False, encapsulate="", **{"record-types": ""})
        assert _four({"option-def": [hand]}, {"option-def": [written]}) == []

    @pytest.mark.parametrize("title,service,version,sent,got", RECORDED, ids=[row[0] for row in RECORDED])
    def test_NK_a_real_reply_beside_what_the_person_wrote_is_no_difference(self, title, service, version, sent, got):
        """NK: both ways round, both servers judged as File servers, on every recorded reply of both daemons and three versions."""
        running, written = _pair(service, sent, got)
        section = {"dhcp4": "Dhcp4", "dhcp6": "Dhcp6"}[service]
        paths = _defaults(version, service)
        for sides in ((running, written), (written, running)):
            configs = [{section: side} for side in sides]
            assert import_compare.differences(configs, configs, {section: written}, service, [paths, paths]) == []


class TestTwoServersThatReallyDiffer:
    """NK's danger is the other error. Kea's defaults are judged with what BOTH servers have in force."""

    @staticmethod
    def _inherited(key, value, theirs):
        """kea-a says at its network (and globally) `value`; kea-b's network says nothing and its global is `theirs` (None: nothing)."""
        ours = {key: value, "shared-networks": [dict(HAND_NET, **{key: value})]}
        other = {"shared-networks": [HAND_NET]}
        if theirs is not None:
            other[key] = theirs
        return ours, other

    @pytest.mark.parametrize(
        "key,value,theirs",
        [
            ("t1-percent", 0.4, 0.6),
            ("t1-percent", 0.4, None),
            ("cache-threshold", 0.1, None),
            ("next-server", "10.0.0.7", None),
            ("boot-file-name", "g.0", "h.0"),
            ("valid-lifetime", 600, 900),
            ("calculate-tee-times", True, None),
        ],
    )
    @pytest.mark.parametrize("swapped", [False, True], ids=["a-first", "b-first"])
    def test_NK_a_value_the_other_server_does_not_have_in_force_is_a_difference(self, key, value, theirs, swapped):
        ours, other = self._inherited(key, value, theirs)
        found = _four(*((other, ours) if swapped else (ours, other)))
        assert [item for item, _ in found] == [("network", "campus")], found

    @pytest.mark.parametrize("key,value", [("t1-percent", 0.4), ("cache-threshold", 0.1)])
    def test_NK_control_the_same_global_on_both_is_no_difference(self, key, value):
        ours, other = self._inherited(key, value, value)
        assert _four(ours, other) == []

    def test_NK_a_value_written_as_empty_is_still_what_that_server_holds(self):
        """NK: `""` at a network overrides the global, and the comparison leaves `""` out of the object: the in-force question reads it."""
        ours = {
            "ddns-qualifying-suffix": "a.x",
            "shared-networks": [dict(HAND_NET, **{"ddns-qualifying-suffix": "a.x"})],
        }
        other = {"ddns-qualifying-suffix": "a.x", "shared-networks": [dict(HAND_NET, **{"ddns-qualifying-suffix": ""})]}
        assert [item for item, _ in _four(ours, other)] == [("network", "campus")]

    def test_NK_a_lifetime_bound_follows_the_other_servers_lifetime(self):
        ours = {"valid-lifetime": 600, "shared-networks": [dict(HAND_NET, **{"min-valid-lifetime": 600})]}
        other = {"valid-lifetime": 900, "shared-networks": [HAND_NET]}
        assert [item for item, _ in _four(ours, other)] == [("network", "campus")]
        assert _four(ours, {"valid-lifetime": 600, "shared-networks": [HAND_NET]}) == []

    def test_NK_control_the_api_server_of_a_mixed_pair_is_judged_like_the_file_one(self):
        """(Q290, PJ) JEN-QA-032: the verdict does not depend on which server is read over the API. 7.4.1 and 7.4.2 took this pair in one order."""
        ours, other = self._inherited("t1-percent", 0.4, 0.6)
        for pair in ((ours, other), (other, ours)):
            assert [item for item, _ in _four(*pair)] == [("network", "campus")]

    @pytest.mark.parametrize("key", ["ddns-qualifying-suffix", "ddns-generated-prefix", "hostname-char-set"])
    @pytest.mark.parametrize("swapped", [False, True], ids=["a-first", "b-first"])
    def test_NK_an_empty_value_against_one_inherited_from_the_global_is_a_difference(self, key, swapped):
        """NK: `""` at a network turns the global off. 7.4.1 refused this pair only for the other keys a file Kea wrote holds."""
        ours = {key: "a.x", "shared-networks": [HAND_NET]}
        other = {key: "a.x", "shared-networks": [dict(HAND_NET, **{key: ""})]}
        found = _four(*((other, ours) if swapped else (ours, other)))
        assert [item for item, _ in found] == [("network", "campus")], found
        said = import_compare.describe(found, ["kea-a", "kea-b"], "dhcp4")
        # (Q290, PR) the value in force and its level are printed, never "not set" for a setting that is in force
        assert key in said and '"", from the shared network' in said and "a.x, from the global level" in said, said

    @pytest.mark.parametrize("key", ["boot-file-name", "server-hostname"])
    def test_NK_control_an_empty_boot_field_is_not_set(self, key):
        """NK: kea takes `""` for a boot field as not set and inherits (`config-get` drops it), so it is no difference."""
        ours = {key: "g.0", "shared-networks": [HAND_NET]}
        other = {key: "g.0", "shared-networks": [dict(HAND_NET, **{key: ""})]}
        assert _four(ours, other) == []

    def test_NK_control_an_empty_value_where_nothing_is_inherited_is_no_difference(self):
        other = {"shared-networks": [dict(HAND_NET, **{"ddns-qualifying-suffix": ""})]}
        assert _four({"shared-networks": [HAND_NET]}, other) == []
        ours = {"next-server": "10.0.0.7", "client-classes": [HAND_CLASS]}
        cls = {"next-server": "10.0.0.7", "client-classes": [dict(HAND_CLASS, **{"server-hostname": ""})]}
        assert _four(ours, cls) == []


class TestKeasOlderNames:
    PHONE = {"name": "old", "test": "member('ALL')"}

    def _cfg(self, where, attach, only=None):
        cls = dict(self.PHONE, **(only or {}))
        subnet = {"id": 1, "subnet": "10.0.0.0/24", "pools": [{"pool": "10.0.0.10-10.0.0.20"}]}
        network = dict(HAND_NET, subnet4=[subnet])
        {"pool": subnet["pools"][0], "subnet": subnet, "network": network}[where].update(attach)
        return {"client-classes": [cls], "shared-networks": [network]}

    @pytest.mark.parametrize("where", ["pool", "subnet", "network"])
    @pytest.mark.parametrize(
        "old,new",
        [
            ({"client-class": "old"}, {"client-classes": ["old"]}),
            ({"require-client-classes": ["old"]}, {"evaluate-additional-classes": ["old"]}),
        ],
        ids=["guard", "additional"],
    )
    def test_NK_are_the_new_names(self, where, old, new):
        """NK, the third shape: a file with `client-class` beside a daemon that answers `client-classes`. 7.4.1 refused it."""
        assert _four(self._cfg(where, old), self._cfg(where, new)) == []

    @pytest.mark.parametrize("where", ["pool", "subnet", "network"])
    def test_NK_control_another_class_under_the_old_name_is_a_difference(self, where):
        sides = (self._cfg(where, {"client-class": "old"}), self._cfg(where, {"client-classes": ["new"]}))
        assert _four(*sides) != []

    def test_NK_only_if_required_is_only_in_additional_list(self):
        sides = (
            self._cfg("subnet", {}, {"only-if-required": True}),
            self._cfg("subnet", {}, {"only-in-additional-list": True}),
        )
        assert _four(*sides) == []
        assert _four(sides[0], self._cfg("subnet", {})) != []
        assert _four(self._cfg("subnet", {}, {"only-if-required": False}), self._cfg("subnet", {})) == []

    def test_NK_control_kea_33_does_not_read_the_older_names(self):
        """NK: kea 3.3 refuses a file that holds one (asked of the real daemons), so there it is not the new one."""
        old = self._cfg("subnet", {}, {"only-if-required": True})
        new = self._cfg("subnet", {}, {"only-in-additional-list": True})
        assert [item for item, _ in _four(old, new, version="3.3.4")] == [("class", "old")]

    def test_NK_what_a_person_keeps_under_user_context_is_not_renamed_but_is_compared(self):
        """(Q290, PO) compared now; a key named like Kea's older class keys stays the person's own."""
        a = self._cfg("subnet", {"user-context": {"client-class": "x"}})
        assert [item for item, _ in _four(a, self._cfg("subnet", {}))] == [("subnet", 1)]
        renamed = self._cfg("subnet", {"user-context": {"client-classes": ["x"]}})
        assert [item for item, _ in _four(a, renamed)] == [("subnet", 1)]


class TestASubnetsInterface:
    def _cfg(self, interface, **more):
        return {"subnet4": [dict({"id": 30, "subnet": "10.20.0.0/24", "interface": interface}, **more)]}

    def test_NK_two_cards_are_no_difference(self):
        """NK (R4's second half): a pair's hosts name their cards differently, as for a shared network."""
        assert _four(self._cfg("eth0"), self._cfg("ens18")) == []

    def test_NK_control_the_rest_of_the_subnet_is_still_compared(self):
        sides = (self._cfg("eth0"), self._cfg("ens18", **{"next-server": "10.0.0.5"}))
        assert [item for item, _ in _four(*sides)] == [("subnet", 30)]


def _said(*values, **kw):
    return import_compare.describe(_four(*values, **kw), ["kea-a", "kea-b"], "dhcp4")


class TestTheRefusalNamesTheSetting:
    def test_NK_a_class_setting_with_both_values(self):
        said = _said(
            {"client-classes": [HAND_CLASS]}, {"client-classes": [dict(KEA_CLASS, **{"next-server": "10.0.0.5"})]}
        )
        assert said == "the class 'voip' (next-server: kea-a: not set; kea-b: 10.0.0.5)"

    def test_NK_a_class_test(self):
        other = dict(HAND_CLASS, test="option[60].text == 'printer'")
        said = _said({"client-classes": [HAND_CLASS]}, {"client-classes": [other]})
        assert said == (
            "the class 'voip' (test: kea-a: option[60].text == 'phone'; kea-b: option[60].text == 'printer')"
        )

    def test_NK_a_setting_inside_a_pool_is_named_by_the_pool(self):
        def cfg(tftp):
            pool = {"pool": "10.0.0.10-10.0.0.20", "option-data": [{"code": 66, "data": tftp}]}
            return {"subnet4": [{"id": 1, "subnet": "10.0.0.0/24", "pools": [pool]}]}

        assert _said(cfg("a.example"), cfg("b.example")) == (
            # (Q291, RL, D-I3) an option is named by Kea's name and its code
            "subnet 1 (pool 10.0.0.10-10.0.0.20, option tftp-server-name (66), data: kea-a: a.example; kea-b: b.example)"
        )

    def test_NK_two_lists_of_options_are_named_as_lists(self):
        def cfg(*codes):
            return {"client-classes": [dict(HAND_CLASS, **{"option-data": [{"code": c, "data": "x"} for c in codes]})]}

        # (Q291, RL, D-I3) each by Kea's name and its code
        assert _said(cfg(66), cfg(67)) == (
            "the class 'voip' (option-data: kea-a: option tftp-server-name (66); kea-b: option boot-file-name (67))"
        )

    def test_NK_the_lifetime_is_named_before_its_bounds(self):
        def cfg(seconds):
            keys = ("valid-lifetime", "min-valid-lifetime", "max-valid-lifetime")
            return {"shared-networks": [dict(HAND_NET, **dict.fromkeys(keys, seconds))]}

        assert _said(cfg(600), cfg(900)) == (
            "the shared network 'campus' (valid-lifetime: kea-a: 600, from the shared network; kea-b: 900, from the shared network)"
        )

    def test_NK_a_password_is_not_printed(self):
        def cfg(password):
            return {"hosts-database": {"type": "mysql", "password": password}}

        said = _said(cfg("first-secret"), cfg("second-secret"))
        assert "secret" not in said and said == "the setting hosts-database (with a different password)", said

    def test_NK_two_values_that_print_alike_are_not_shown_as_a_difference(self):
        long = "a" * 100
        said = _said(
            {"client-classes": [dict(HAND_CLASS, **{"boot-file-name": long + "1"})]},
            {"client-classes": [dict(HAND_CLASS, **{"boot-file-name": long + "2"})]},
        )
        assert said == "the class 'voip' (with a different boot-file-name)"


# ── through the routes ────────────────────────────────────────────────────────────────────────────────────────────────────

TWO_SUBNETS = DHCP4 + b"subnet 10.21.0.0 netmask 255.255.255.0 { range 10.21.0.50 10.21.0.60; }\n"


def _version(monkeypatch, documents=None, answers=True):
    """The daemons over the API: `version-get` answers 3.0.5 (`answers` False: nothing), `config-get` the document of the server."""

    def daemon(command, service="dhcp4", arguments=None, server=None, **kw):
        if command == "config-get" and documents:
            return {"result": 0, "arguments": dict(copy.deepcopy(documents[server["id"]]), hash="0" * 64)}
        if not answers:
            return {"result": 1, "text": "unreachable", "transport": True}
        return {"result": 0, "text": "3.0.5", "arguments": {"extended": "3.0.5"}}

    monkeypatch.setattr("jen.services.kea.kea_command", daemon)


def _hold(world, *classes):
    for sid, cls in zip((1, 2), classes, strict=True):
        _cfg(world, sid, V4)["client-classes"] = [copy.deepcopy(cls)]


class TestThroughTheImportPages:
    def test_NK_a_pair_one_of_whose_files_kea_wrote_takes_the_import(self, logged_in_client, world, monkeypatch):
        """NK, reader R's cell i1. 7.4.1: "They would end different in the class 'voip' (with different settings)"."""
        _servers(monkeypatch, A, B)
        _version(monkeypatch)
        _hold(world, HAND_CLASS, KEA_CLASS)
        plan = V4.upload(logged_in_client, DHCP4)
        body = _text(_preview(logged_in_client, V4, plan))
        assert "would not take the same import" not in body, body
        assert "Import Complete" in _text(_apply(logged_in_client, V4, plan))
        assert _cfg(world, 1, V4)["subnet4"] and _cfg(world, 1, V4)["subnet4"] == _cfg(world, 2, V4)["subnet4"]

    def test_NK_control_a_class_that_differs_is_refused_and_the_setting_named(
        self, logged_in_client, world, monkeypatch
    ):
        _servers(monkeypatch, A, B)
        _version(monkeypatch)
        _hold(world, HAND_CLASS, dict(KEA_CLASS, **{"next-server": "10.0.0.5"}))
        before = copy.deepcopy(world.fake.configs)
        plan = V4.upload(logged_in_client, DHCP4)
        body = _text(_preview(logged_in_client, V4, plan))
        assert "would not take the same import" in body, body
        assert "(next-server: kea-a: not set; kea-b: 10.0.0.5)" in body, body
        _apply(logged_in_client, V4, plan)
        assert world.fake.configs == before

    def test_NK_control_with_no_daemon_to_ask_the_pair_is_refused_as_before(self, logged_in_client, world, monkeypatch):
        """The defaults are the running daemon's version: a File server whose daemon does not answer is compared as written."""
        _servers(monkeypatch, A, B)
        _version(monkeypatch, answers=False)
        _hold(world, HAND_CLASS, KEA_CLASS)
        plan = V4.upload(logged_in_client, DHCP4)
        assert "would not take the same import" in _text(_preview(logged_in_client, V4, plan))

    def test_NK_a_subnet_on_both_with_two_cards_does_not_stop_the_import(self, logged_in_client, world, monkeypatch):
        """NK (R4's second half), reader R's cell i4: subnet 30 is on both, `eth0` and `ens18`; the import adds another."""
        _servers(monkeypatch, A, B)
        _version(monkeypatch)
        for sid, card in ((1, "eth0"), (2, "ens18")):
            _cfg(world, sid, V4)["subnet4"] = [{"id": 30, "subnet": "10.20.0.0/24", "interface": card, "pools": []}]
        plan = V4.upload(logged_in_client, TWO_SUBNETS)
        form = dict(_form4(plan), **{"include_10.21.0.0": "1", "id_10.21.0.0": "31", "name_10.21.0.0": "lan21"})
        body = _text(logged_in_client.post(f"{V4.url}/preview", data=form, follow_redirects=True))
        assert "would not take the same import" not in body, body
        assert "Import Complete" in _text(_apply(logged_in_client, V4, plan))
        assert [s["id"] for s in _cfg(world, 2, V4)["subnet4"]] == [30, 31]

    @pytest.mark.parametrize(
        "of_b",
        [
            # as the importer writes the file's `match if option vendor-class-identifier = "phone"`
            {"client-classes": [dict(KEA_CLASS, test="option[60].hex == 'phone'")]},
            {"shared-networks": [KEA_NET]},
        ],
        ids=["class", "shared-network"],
    )
    def test_NK_two_live_api_servers_one_of_which_already_holds_it(self, logged_in_client, world, monkeypatch, of_b):
        """NK, the second shape (reader I, i4). 7.4.1 gave two API servers no defaults and refused."""
        live = [dict(s, api_url=f"http://{s['name']}.invalid:8000", config_transport="api") for s in (A, B)]
        plain = dict(KEA_TOP, **{"subnet4": [], "client-classes": [], "shared-networks": []})
        documents = {1: {"Dhcp4": dict(plain)}, 2: {"Dhcp4": dict(plain, **of_b)}}
        _version(monkeypatch, documents)
        monkeypatch.setattr("jen.services.kea_host.test_via_transport", lambda *a, **kw: {"ok": True, "detail": ""})
        _servers(monkeypatch, *live)
        source = (
            DHCP4
            if "client-classes" in of_b
            else b"default-lease-time 600;\nshared-network campus { subnet 10.20.0.0 netmask 255.255.255.0 "
            b"{ range 10.20.0.50 10.20.0.60; } }\n"
        )
        plan = V4.upload(logged_in_client, source)
        body = _text(_preview(logged_in_client, V4, plan))
        assert "would not take the same import" not in body, body
        assert "This is exactly what would be applied to kea-a and kea-b" in body, body
        assert set(routes._WIN_IMPORT_PLANS[plan]["candidates"]) == {1, 2}

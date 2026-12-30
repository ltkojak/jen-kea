"""
tests/test_q290_i_pages.py
──────────────────────────
(Q290, lane I) The comparison through the import pages: the refusal's sentences for two orders of client classes (PP), for `user-context` (PO), for a
server whose Kea version Jen did not get (PR) and for a Live API server beside a File one (PJ), and the two parts of the route that no test held
(PS: the daemons' versions are passed on, and each server's own lines are named).

Two Kea hosts whose config files really change (`tests/_author_world.World`); SSH, the helper, the restart and the daemons' API are stand-ins.
"""

# the `world` fixture is imported from the Q286 file and named by the tests, which is what F811 flags
# ruff: noqa: F811

import copy
import html

from tests._author_world import A, B
from tests.test_q286_import_plans import _servers, _text, world  # noqa: F401  (the world fixture and its steps)
from tests.test_q288_i_imports import DHCP4, V4, _apply, _cfg, _preview
from tests.test_q289_i_import_compare import HAND_CLASS, KEA_TOP, _hold, _version

REFUSED = "would not take the same import"
TWO_CLASSES = b"""default-lease-time 600;
class "voip" { match if option vendor-class-identifier = "phone"; }
class "pxe" { match if option vendor-class-identifier = "PXEClient"; }
subnet 10.20.0.0 netmask 255.255.255.0 { pool { range 10.20.0.50 10.20.0.60; allow members of "voip"; } }
"""
PXE_CLASS = {"name": "pxe", "test": "option[60].text == 'PXEClient'"}


def _refusal(client, world, data=DHCP4):
    """The preview's page for an upload of `data`, and that Apply writes nothing when it says refused."""
    before = copy.deepcopy(world.fake.configs)
    plan = V4.upload(client, data)
    body = html.unescape(_text(_preview(client, V4, plan)))
    if REFUSED in body:
        _apply(client, V4, plan)
        assert world.fake.configs == before
    return body


def test_PP_two_orders_of_the_classes_the_file_brings_are_refused_with_a_way_out(logged_in_client, world, monkeypatch):
    _servers(monkeypatch, A, B)
    _version(monkeypatch)
    _cfg(world, 1, V4)["client-classes"] = [dict(HAND_CLASS), dict(PXE_CLASS)]
    _cfg(world, 2, V4)["client-classes"] = [dict(PXE_CLASS), dict(HAND_CLASS)]
    body = _refusal(logged_in_client, world, TWO_CLASSES)
    assert "the order of the client classes (kea-a: voip, then pxe; kea-b: pxe, then voip)" in body, body
    assert "Put these classes in one order in the client-classes list" in body, body


def test_PP_control_one_order_is_taken(logged_in_client, world, monkeypatch):
    _servers(monkeypatch, A, B)
    _version(monkeypatch)
    for sid in (1, 2):
        _cfg(world, sid, V4)["client-classes"] = [dict(HAND_CLASS), dict(PXE_CLASS)]
    assert REFUSED not in _refusal(logged_in_client, world, TWO_CLASSES)


def test_PO_a_limit_on_one_servers_class_is_refused(logged_in_client, world, monkeypatch):
    _servers(monkeypatch, A, B)
    _version(monkeypatch)
    _hold(world, HAND_CLASS, dict(HAND_CLASS, **{"user-context": {"limits": {"rate-limit": "1 packet per hour"}}}))
    body = _refusal(logged_in_client, world)
    assert REFUSED in body and "1 packet per hour" in body, body


def test_PR_a_server_whose_version_jen_did_not_get_is_said_so(logged_in_client, world, monkeypatch):
    _servers(monkeypatch, A, B)
    _version(monkeypatch, answers=False)
    _cfg(world, 1, V4)["t1-percent"] = 0.4
    body = _refusal(logged_in_client, world)
    assert REFUSED in body and "Jen got no Kea version from kea-a and kea-b" in body, body
    assert "kea-a: 0.4, from the global level; kea-b: not known" in body, body


def test_PR_control_with_the_versions_the_sentence_is_not_there(logged_in_client, world, monkeypatch):
    _servers(monkeypatch, A, B)
    _version(monkeypatch)
    _cfg(world, 1, V4)["t1-percent"] = 0.4
    body = _refusal(logged_in_client, world)
    assert "kea-a: 0.4, from the global level; kea-b: 0.5, Kea's default" in body, body
    assert "Jen got no Kea version" not in body, body


def test_PJ_a_live_api_server_beside_a_file_one_is_judged_alike(logged_in_client, world, monkeypatch):
    """JEN-QA-032: the Live API server's `config-get` says another `t1-percent` than the File server's file."""
    live = {"id": 1, "name": "kea-a", "api_url": "http://kea-a.invalid:8000", "config_transport": "api"}
    plain = dict(KEA_TOP, **{"subnet4": [], "client-classes": [], "shared-networks": []})
    _version(monkeypatch, {1: {"Dhcp4": dict(plain, **{"t1-percent": 0.4})}})
    monkeypatch.setattr("jen.services.kea_host.test_via_transport", lambda *a, **kw: {"ok": True, "detail": ""})
    _cfg(world, 2, V4)["t1-percent"] = 0.6
    _servers(monkeypatch, live, B)
    body = _refusal(logged_in_client, world)
    assert REFUSED in body and "t1-percent: kea-a: 0.4, from the global level; kea-b: 0.6" in body, body


def test_PS_the_daemons_versions_reach_the_comparison(logged_in_client, world, monkeypatch):
    """PS (the route passes no `versions=`): a 3.0 daemon reads `only-if-required` as `only-in-additional-list`, so the two are one class."""
    _servers(monkeypatch, A, B)
    _version(monkeypatch)
    _hold(
        world,
        dict(HAND_CLASS, **{"only-if-required": True}),
        dict(HAND_CLASS, **{"only-in-additional-list": True}),
    )
    assert REFUSED not in _refusal(logged_in_client, world)


def test_PS_each_servers_own_lines_are_named(logged_in_client, world, monkeypatch):
    """PS (`On kea-b:` left out): what only one server's mapper says is said of that server."""
    _servers(monkeypatch, A, B)
    _version(monkeypatch)
    _cfg(world, 2, V4)["option-data"] = [dict(V4.other_dns)]
    body = _refusal(logged_in_client, world)
    assert REFUSED in body and "On kea-b:" in body, body


def test_PJ_the_way_out_a_server_set_to_read_only_is_not_compared(logged_in_client, world, monkeypatch):
    """PJ, the way out `docs/troubleshooting.md` names: two servers differ; with one set to Read-only the same upload is previewed and written to the
    one that takes changes, and only to it."""
    reader = {"id": 2, "name": "kea-b", "config_transport": "off"}
    _servers(monkeypatch, A, B)
    _version(monkeypatch)
    _cfg(world, 1, V4)["t1-percent"] = 0.4
    assert REFUSED in _refusal(logged_in_client, world)
    _servers(monkeypatch, A, reader)
    before = copy.deepcopy(world.fake.configs)
    plan = V4.upload(logged_in_client, DHCP4)
    assert REFUSED not in html.unescape(_text(_preview(logged_in_client, V4, plan)))
    _apply(logged_in_client, V4, plan)
    changed = [sid for sid, made in world.fake.configs.items() if made != before[sid]]
    assert len(changed) == 1, changed

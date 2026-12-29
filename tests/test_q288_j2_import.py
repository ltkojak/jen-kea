# ruff: noqa: F811 - the fixtures are imported from the import tests and asked for by name
"""Q288, join j9 (rows LK and MG's join): with the two mappers of one release, a one-server import of a file that gives one address to two hosts leaves the second
out, says so, and writes the subnet with the first. So the route's own check (`_clashes`) finds nothing left to refuse in this file. Control: a server that allows one address twice gets both."""

import copy

import pytest

from jen import extensions
from tests._author_world import A
from tests.test_q288_i_imports import (  # noqa: F401  (the world fixture and the wizard's steps)
    DHCP4,
    FAMILIES,
    V4,
    _apply,
    _cfg,
    _preview,
    _restart_ok,
    _servers,
    _text,
    _upload4,
    world,
)

SAYS = {"v4": "holds an address an earlier one has - not imported", "v6": "not imported"}


@pytest.mark.parametrize("family", FAMILIES, ids=["v4", "v6"])
class TestOneAddressTwiceInTheFile:
    def test_LK_the_second_host_is_left_out_and_said_and_the_first_is_written(
        self, logged_in_client, world, monkeypatch, family
    ):
        _servers(monkeypatch, A)
        plan = family.upload(logged_in_client, family.twice)
        body = _text(_preview(logged_in_client, family, plan))
        assert SAYS[family.family] in body and "two" in body and "collides with" not in body, body
        assert "Import Complete" in _text(_apply(logged_in_client, family, plan))
        written = [r for s in _cfg(world, 1, family)[family.list_key] for r in s.get("reservations") or []]
        assert [r.get("hostname") for r in written] == ["one"], written


def test_LK_control_a_server_that_allows_one_address_twice_gets_both_hosts(logged_in_client, world, monkeypatch):
    family = V4
    _servers(monkeypatch, A)
    _cfg(world, 1, family)["ip-reservations-unique"] = False
    plan = family.upload(logged_in_client, family.twice)
    body = _text(_preview(logged_in_client, family, plan))
    assert SAYS["v4"] not in body and "collides with" not in body, body
    assert "Import Complete" in _text(_apply(logged_in_client, family, plan))
    written = [r for s in _cfg(world, 1, family)[family.list_key] for r in s.get("reservations") or []]
    assert sorted(r.get("hostname") for r in written) == ["one", "two"], written


#: (join j18) the other answers of the change set's `_file_state` for a lost write, through the import's own page. `new` is lane I's test; `both` is `new` (and needs a
#: candidate equal to what the server holds). Control for all: lane I's `new` case, where the file is put back.
LOST = {
    "old": "The import was not applied",
    "neither": "holds neither this change nor what it had before",
    "unknown": "the file could not be read back",
}


@pytest.mark.parametrize("state", LOST)
def test_MQ_every_answer_about_a_lost_write_reaches_the_import_page(logged_in_client, world, monkeypatch, state):
    from jen.services import kea_changeset as cs

    monkeypatch.setattr(cs, "_read_back_sleep", lambda seconds: None)
    _servers(monkeypatch, A)
    plan = _upload4(logged_in_client, DHCP4)
    _preview(logged_in_client, V4, plan)
    before = copy.deepcopy(world.fake.configs[(1, "dhcp4")])
    real, lost = world._apply, []

    def lose(server, op, payload):
        if state != "old":
            real(server, op, payload)
        if state == "neither":
            world.fake.configs[(1, "dhcp4")] = {"Dhcp4": {"subnet4": [], "valid-lifetime": 1}}
        if state == "unknown":
            world.fake.configs.pop((1, "dhcp4"))  # the read back is answered "missing"
        lost.append(True)
        raise RuntimeError("the connection went away")

    world.fake.responses["apply-config"] = lose
    body = _text(_apply(logged_in_client, V4, plan))
    assert lost and LOST[state] in body and "Import Complete" not in body, body
    assert ("a server may still hold part of it" in body) == (state != "old"), body
    assert extensions.SUBNET_MAP == {} and world.subnet4_writes == []
    if state == "old":
        assert world.fake.configs[(1, "dhcp4")] == before


@pytest.mark.parametrize("unreported", [True, False], ids=["unreported", "control"])
def test_CFG_017_the_options_table_says_a_value_is_not_reported(app, unreported):
    from flask import render_template

    row = {"code": 43, "name": "vendor-encapsulated-options", "data": "", "csv_format": False}
    if unreported:
        row["unreported"] = True
    with app.test_request_context("/subnets/options"):
        page = render_template(
            "_dhcp_options_table.html", level="global", key="", rows=[row], catalog=[], family="v4", read_only=True
        )
    # (Q289, D9) the words are true of an option that has no value too
    assert ("Kea shows no value for this option: it has none, or Kea does not report it." in page) is unreported

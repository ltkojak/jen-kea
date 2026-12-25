"""
tests/test_q280_config6_vectors.py
───────────────────────────────────
(Q280, lane S) `tests/vectors/q280_config6.json` is what `tests/kea_compat/test_q280_config6.py` gives a real kea-dhcp6: for each step an operator takes on the Subnets page, the FORM posted
and the engine CALL the route made. This file keeps that vector true to the routes: it posts every form to the route through the Flask test client (the Kea hosts are
`tests/_author_world.World`, as in `tests/test_q280_subnets6.py`), spies on the six engine functions the routes call, and fails when a route hands the engine anything but what the vector
says, or when the document the hosts end up with is not the replay of the vector's calls on its base. A route that changes a block (a key dropped, a pool written another way) fails here
on every machine, and the real-Kea file then proves the recorded block, not a retyped one.

Needs the suite's database (Linux). The refused cases are pinned to the engine's own codes where the engine refuses first.
"""

import copy

import pytest

from jen import extensions
from jen.services import kea_config_edit as edit
from tests._author_world import World
from tests.kea_compat import config6_vector as vec

VECTOR = vec.load()
V4 = {1: {"name": "LAN-A", "cidr": "192.168.1.0/24"}, 2: {"name": "LAN-B", "cidr": "192.168.2.0/24"}}
V6 = {
    5: {"name": "V6-FIVE", "cidr": "2001:db8:5::/64", "paired_subnet4_id": 1},
    6: {"name": "V6-SIX", "cidr": "2001:db8:6::/64", "paired_subnet4_id": None},
    7: {"name": "V6-SEVEN", "cidr": "2001:db8:7::/64", "paired_subnet4_id": 2},
}
REAL = {name: getattr(edit, name) for name in vec.ENGINE}


@pytest.fixture
def world(monkeypatch, db, mock_kea, ipv6_flag_on):
    w = World(monkeypatch)
    monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal", lambda server, cfg: "")
    monkeypatch.setattr(
        "jen.services.investigation_logging.file_write_refusal_for", lambda server, cfg, service="dhcp4": ""
    )
    w.fake.responses["service"] = {"ok": True, "unit": "kea-dhcp6-server", "state": "active"}
    for sid in (1, 2):
        w.put(sid, {"Dhcp6": copy.deepcopy(VECTOR["base"])}, f"sha-{sid}")
    monkeypatch.setattr(extensions, "SUBNET_MAP", copy.deepcopy(V4))
    monkeypatch.setattr(extensions, "SUBNET6_MAP", copy.deepcopy(V6))
    monkeypatch.setattr(
        "jen.services.kea6.kea6_command",
        lambda command, arguments=None, server=None: {
            "result": 0,
            "arguments": {"Dhcp6": w.fake.configs[(1, "dhcp6")]["Dhcp6"]},
        },
    )
    monkeypatch.setattr("jen.services.kea6.count_reservations6_by_subnet", lambda ids=None: {i: {} for i in ids or []})
    monkeypatch.setattr("jen.services.kea6.count_lease6_by_subnet", lambda ids=None: {i: {} for i in ids or []})
    return w


class TestTheRoutesMakeTheRecordedCalls:
    def test_every_step_hands_the_engine_the_recorded_call_and_leaves_the_replayed_document(
        self, logged_in_client, world, monkeypatch
    ):
        seen = []

        def spy(name):
            def wrapper(cfg, *args, **kwargs):
                seen.append({"function": name, "args": copy.deepcopy(list(args)), "kwargs": copy.deepcopy(kwargs)})
                return REAL[name](cfg, *args, **kwargs)

            monkeypatch.setattr(edit, name, wrapper)

        for name in vec.ENGINE:
            spy(name)
        replay = copy.deepcopy(VECTOR["base"])
        for step in VECTOR["steps"]:
            del seen[:]
            response = logged_in_client.post(step["post"], data=step["form"])
            assert response.status_code == 302, step["name"]
            if world.subnet_writes:
                # the record Jen keeps, as the route wrote it: the next route reads it back
                monkeypatch.setattr(extensions, "SUBNET6_MAP", copy.deepcopy(world.subnet_writes[-1]))
            distinct = [c for i, c in enumerate(seen) if c not in seen[:i]]
            assert distinct == [step["call"]], step["name"]
            replay, code = vec.apply_call(replay, step["call"])
            assert code == "ok", step["name"]
            assert world.fake.configs[(1, "dhcp6")]["Dhcp6"] == replay, step["name"]
            assert world.fake.configs[(2, "dhcp6")] == world.fake.configs[(1, "dhcp6")], step["name"]


class TestTheVector:
    def test_it_names_only_engine_functions_and_every_step_has_a_form_and_a_route(self):
        for step in VECTOR["steps"]:
            assert step["call"]["function"] in vec.ENGINE
            assert step["post"].startswith("/subnets/") and isinstance(step["form"], dict)
        names = [s["name"] for s in VECTOR["steps"]] + [c["name"] for c in VECTOR["refused"]]
        assert len(names) == len(set(names))

    def test_the_steps_cover_what_the_proof_is_for(self):
        functions = {s["call"]["function"] for s in VECTOR["steps"]}
        assert functions == set(vec.ENGINE)
        pools = [
            pool
            for s in VECTOR["steps"]
            if s["call"]["function"] == "add_subnet6"
            for pool in s["call"]["args"][0].get("pd-pools", [])
        ]
        assert any("excluded-prefix" in p for p in pools) and any("excluded-prefix" not in p for p in pools)

    def test_the_documents_the_page_refuses_are_made_and_the_engine_codes_hold(self):
        base = VECTOR["base"]
        for case in VECTOR["refused"]:
            doc = vec.refused_document(base, case)
            assert doc != base or not case["ops"], case["name"]
            if case.get("engine_code"):
                assert vec.apply_call(base, case["engine_code"]["op"])[1] == case["engine_code"]["code"]

    def test_it_holds_no_secret(self):
        text = vec.PATH.read_text(encoding="utf-8").lower()
        assert "password" not in text and '"user"' not in text

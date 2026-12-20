# ruff: noqa: F811, F401 - the fixtures `world`, `api_world`, `sql_world`, `either` are imported and asked for by name
"""
tests/test_q280_scope6_api.py
──────────────────────────────
(Q280) An IPv6 subnet's own access scope for an API KEY: the six IPv6 REST routes against the Q279 world (kea-dhcp6 stand-ins on both engines). The rule is
the one of `tests/test_q280_rule.py`: every subnet, or the pair, or the key's own list (`api_keys.subnet6_access`); NULL, `[]` and a value that cannot be
read are none; subnet 0 is for a key with every subnet alone. The topology is `tests/test_q277_page.py`'s: v6 10 paired 1, v6 3 paired 2, v6 2 paired 3,
v6 1 unpaired. It is a file of its own because the Q279 world's `world` fixture is not the Q143 `world` of `tests/test_q280_scope6.py`.
"""

import hashlib
import json

import pytest

from jen import extensions
from jen.services import api_auth
from tests.test_q279_api6 import (
    D_ALPHA,
    K_H1,
    K_H2,
    V6,
    _new,
    api_world,
    either,
    hexed,
    sql_world,
    world,
)

KEY_CASES = {
    "pair_only": ("[1, 2]", None, {10, 3}),
    "own_unpaired": ("[1, 2]", "[1]", {10, 3, 1}),
    "own_paired_with_a_denied_v4_subnet": ("[1]", "[2]", {10, 2}),
    "own_only_of_the_v6_numbering": ("[3]", "[1]", {2, 1}),
    "zero": ("[1, 2]", "[0]", {10, 3}),
    "unreadable_string": ("[1, 2]", '"abc"', {10, 3}),
    "unreadable_number": ("[1, 2]", "5", {10, 3}),
    "unreadable_mixed": ("[1, 2]", '[1, "x"]', {10, 3}),
    "unreadable_bool": ("[1, 2]", "[true]", {10, 3}),
    "every_subnet": (None, "[2]", {10, 3, 2, 1}),
    "no_ipv4_subnet_at_all": ("[]", "[1]", {1}),
}


def _raw(name):
    return f"jen_q280a_{name}_probe_key"


def _auth(name):
    return {"Authorization": f"Bearer {_raw(name)}", "Content-Type": "application/json"}


@pytest.fixture
def kkeys(db):
    """One key per case (`write` on), made with the stored text the column would hold."""

    def wipe():
        with db.cursor() as cur:
            cur.execute("DELETE FROM api_keys WHERE name LIKE 'q280a_%%'")
        db.commit()

    wipe()
    api_auth._write_hits.clear()
    for name, (v4, v6, _want) in KEY_CASES.items():
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO api_keys (name, key_hash, key_prefix, created_by, subnet_access, subnet6_access, can_write) "
                "VALUES (%s, %s, %s, 1, %s, %s, 1)",
                (f"q280a_{name}", hashlib.sha256(_raw(name).encode()).hexdigest(), "q280a", v4, v6),
            )
    db.commit()
    yield
    wipe()
    api_auth._write_hits.clear()


@pytest.fixture(params=sorted(KEY_CASES))
def kcase(request):
    return request.param


class TestAnApiKey:
    def test_the_scope_function_is_the_rule(self, kkeys, kcase, monkeypatch):
        from jen.services import access

        monkeypatch.setattr(extensions, "SUBNET6_MAP", {k: dict(v) for k, v in V6.items()})
        v4, v6, want = KEY_CASES[kcase]
        row = {"id": 1, "name": "k", "subnet_access": v4, "subnet6_access": v6, "can_write": 1}
        assert set(access.subnet6_map_for_key(row)) == want
        assert access.scope6_for_key(row).subnets == frozenset(want)
        assert 0 not in access.scope6_for_key(row).subnets
        assert (0 in access.scope6_for_key(row, with_global=True).subnets) is (v4 is None)

    def test_the_subnets_the_leases_and_the_reservations_of_a_key(self, client, either, kkeys, kcase):
        _v4, _v6, want = KEY_CASES[kcase]
        got = client.get("/api/v1/subnets6", headers=_auth(kcase)).get_json()
        assert {row["id"] for row in got["subnets"]} == want and got["count"] == len(want)
        leases = client.get("/api/v1/leases6", headers=_auth(kcase)).get_json()
        assert {row["subnet_id"] for row in leases["leases"]} <= want
        reservations = client.get("/api/v1/reservations6", headers=_auth(kcase)).get_json()
        assert {row["subnet_id"] for row in reservations["reservations"] if row["subnet_id"] is not None} <= want

    def test_a_key_is_answered_about_the_leases_of_a_duid_only_in_a_visible_subnet(self, client, either, kkeys, kcase):
        _v4, _v6, want = KEY_CASES[kcase]
        r = client.get("/api/v1/leases6/" + hexed(D_ALPHA), headers=_auth(kcase))
        assert (r.status_code == 200) is (10 in want), f"{kcase}: {r.status_code}"

    def test_a_hidden_subnet_filter_is_the_same_answer_as_one_that_is_not_there(self, client, either, kkeys, kcase):
        _v4, _v6, want = KEY_CASES[kcase]
        unknown = client.get("/api/v1/leases6", headers=_auth(kcase), query_string={"subnet": "99"})
        for sid in set(V6) - want:
            r = client.get("/api/v1/leases6", headers=_auth(kcase), query_string={"subnet": str(sid)})
            assert r.status_code == unknown.status_code == 400 and r.get_json() == unknown.get_json(), f"{kcase} {sid}"
        for sid in want:
            assert (
                client.get("/api/v1/leases6", headers=_auth(kcase), query_string={"subnet": str(sid)}).status_code
                == 200
            )

    def test_a_reservation_is_made_and_deleted_in_an_own_subnet_and_refused_in_a_hidden_one(
        self, client, api_world, kkeys
    ):
        # the key `own_paired_with_a_denied_v4_subnet` has the v4 list [1] and the own list [2]: v6 subnet 2 is its by id
        name = "own_paired_with_a_denied_v4_subnet"
        r = client.post(
            "/api/v1/reservations6",
            data=json.dumps(_new(subnet_id=2, addresses=["2001:db8:277:c::20"])),
            headers=_auth(name),
        )
        assert r.status_code == 201, r.get_data(as_text=True)
        assert api_world.kea.sent("reservation-add")[-1]["reservation"]["subnet-id"] == 2
        refused_before = len(api_world.kea.sent("reservation-add"))
        r = client.post(
            "/api/v1/reservations6",
            data=json.dumps(_new(subnet_id=3, addresses=["2001:db8:277:b::20"])),
            headers=_auth(name),
        )
        assert r.status_code != 201 and len(api_world.kea.sent("reservation-add")) == refused_before
        # the same write by the key that only has the pair is refused
        r = client.post(
            "/api/v1/reservations6",
            data=json.dumps(_new(subnet_id=2, addresses=["2001:db8:277:c::21"])),
            headers=_auth("pair_only"),
        )
        assert r.status_code != 201 and len(api_world.kea.sent("reservation-add")) == refused_before
        # a delete: its own subnet, then a hidden one
        assert client.delete(f"/api/v1/reservations6/{K_H2}", headers=_auth(name)).status_code == 200
        assert client.delete(f"/api/v1/reservations6/{K_H1}", headers=_auth(name)).status_code in (400, 404)
        assert client.delete(f"/api/v1/reservations6/{K_H1}", headers=_auth("pair_only")).status_code in (400, 404)

    @pytest.mark.parametrize("path", ["/api/v1/subnets", "/api/v1/leases", "/api/v1/reservations", "/api/v1/devices"])
    def test_a_key_with_no_ipv4_subnet_is_answered_nothing_by_the_ipv4_routes_and_never_an_error(
        self, client, either, kkeys, path
    ):
        # `no_ipv4_subnet_at_all` is the list [] of IPv4 subnets and the IPv6 subnet 1 by its own id
        r = client.get(path, headers=_auth("no_ipv4_subnet_at_all"))
        assert r.status_code in (200, 403, 404), f"{path}: {r.status_code}"
        if r.status_code == 200:
            body = r.get_json()
            rows = [v for v in body.values() if isinstance(v, list)] if isinstance(body, dict) else [body]
            assert all(not rows_ for rows_ in rows), f"{path}: {body}"

    def test_the_own_list_is_never_read_as_an_ipv4_list(self, client, either, kkeys):
        # `own_only_of_the_v6_numbering` lists the IPv4 subnet 3 and the IPv6 subnet 1: it has the IPv6 subnet 2 (paired with 3) and 1, never 10 or 3
        got = client.get("/api/v1/subnets6", headers=_auth("own_only_of_the_v6_numbering")).get_json()
        assert {row["id"] for row in got["subnets"]} == {2, 1}

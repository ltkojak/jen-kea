# ruff: noqa: F811 - the fixtures `world` and `file_only` are imported from the Q277 page tests and asked for by name
"""
tests/test_q279_api6.py
───────────────────────
Q279 (lane R): IPv6 in the REST API. `GET /api/v1/subnets6`, `/leases6`, `/leases6/<duid>`, `/reservations6`, `POST /reservations6`,
`DELETE /reservations6/<key>`, and the `kea6` object `GET /api/v1/servers` and `/api/v1/health/kea` carry while IPv6 is on.

The rules each class holds (the registry entries are KEASTORE-029, -030, -031, RBAC-002, RBAC-006 and RBAC-007):

  TestIpv6Off                  every IPv6 route answers 404 `IPv6 is off in Jen.` after the key check, and nothing is sent to kea-dhcp6
  TestAKeyReachesIpv6OnlyThroughThePair
                               a key limited to IPv4 subnets sees an IPv6 subnet only through its paired IPv4 subnet: the v4 id 1 and the v6 id 1
                               are two things, an unpaired subnet and subnet 0 are for a key with every subnet
  TestSubnets6, TestLeases6, TestLeases6OfOneDuid, TestReservations6
                               the 200 shapes, on the SQL engine (Kea's tables) and on the API engine (kea-dhcp6 itself)
  TestAReadThatCouldNotBeMade  kea-dhcp6 silent, the file's part of the reservations unread, a database the account was not given: a 503 with the
                               store's sentence, a figure that was not read is null, never an empty answer or a zero
  TestCreate, TestDelete       the writes, the refusals, a write then a read, one answer for a hidden object and one that is not there
  TestServers                  `kea6` beside each server while IPv6 is on, from the cache (nothing is asked of Kea), and an IPv4-only install's
                               answers are what they were

The topology and the stand-in kea-dhcp6 are `tests/test_q277_page.py`'s (v4 subnets 1, 2, 3; IPv6 subnets 10 (paired 1), 3 (paired 2), 2
(paired 3), 1 (unpaired)). A key limited to v4 subnets 1 and 2 therefore sees IPv6 subnets 10 and 3 and NOT the IPv6 subnets numbered 1 and 2.
"""

import copy
import datetime
import hashlib
import ipaddress
import json
import time

import pytest

from jen import extensions
from jen.models.db import jen_db
from jen.services import api_auth, kea, kea_store
from jen.services.kea_store import api_engine6, host6
from tests._kea_hosts6_standin import Kea6WithHosts
from tests._kea_leases6_standin import Kea6InMemory, lease6
from tests.test_api_key_authorization import _insert_api_key
from tests.test_q277_page import (  # noqa: F401  (fixtures and the topology the Q277 page tests built)
    D_ALPHA,
    D_BETA,
    D_GLOBAL,
    D_H1,
    D_H2,
    D_H3,
    HIDDEN,
    K_ALPHA,
    K_BETA,
    K_GLOBAL,
    K_H1,
    K_H2,
    K_H3,
    K_MAC,
    MAC,
    SERVER,
    V4,
    V6,
    _database,
    _dhcp6,
    _set_ipv6,
    _tables,
    duid,
    file_only,
    hexed,
    world,
)

SILENT = {"result": -1, "text": "timed out", "transport": "timeout"}
OFF = "IPv6 is off in Jen."

RAW = {
    "rw": "jen_q279r_rw_probe_key",
    "ro": "jen_q279r_ro_probe_key",
    "scoped12": "jen_q279r_scoped12_probe_key",
    "scoped3": "jen_q279r_scoped3_probe_key",
    "none": "jen_q279r_none_probe_key",
}
IPV6_PATHS = [
    ("GET", "/api/v1/subnets6"),
    ("GET", "/api/v1/leases6"),
    ("GET", "/api/v1/leases6/00030001000000000201"),
    ("GET", "/api/v1/reservations6"),
    ("POST", "/api/v1/reservations6"),
    ("DELETE", "/api/v1/reservations6/6~10~duid~00030001000000000201"),
]

D_B3, D_OLD = duid(0x30), duid(0x31)
HEX_ALPHA = hexed(D_ALPHA).upper()
# address, IPv6 subnet, DUID, lease type (0 address, 2 prefix), prefix length, IAID, hostname, minutes until the lease ends (negative: past it)
LEASES = [
    ("2001:db8:277:a::10", 10, D_ALPHA, 0, 128, 1, "alpha", 300),
    ("2001:db8:277:f000::", 10, D_ALPHA, 2, 56, 2, "alpha", 300),
    ("2001:db8:277:a::40", 10, D_OLD, 0, 128, 3, "old-lease", -30),
    ("2001:db8:277:b::5", 3, D_B3, 0, 128, 4, "bee", 120),
    ("2001:db8:277:c::5", 2, D_H2, 0, 128, 5, "hidden-two-lease", 100),
    ("2001:db8:277:d::5", 1, D_H1, 0, 128, 6, "hidden-one-lease", 100),
]
LEASE_HIDDEN = ["2001:db8:277:c::5", "2001:db8:277:d::5", "hidden-two-lease", "hidden-one-lease"]
LEASE_KEYS = {
    "address",
    "prefix_len",
    "lease_type",
    "duid",
    "iaid",
    "mac",
    "mac_source",
    "hostname",
    "subnet_id",
    "subnet_name",
    "obtained",
    "expires",
    "valid_lifetime",
    "expired",
}
RESERVATION_KEYS = {
    "key",
    "subnet_id",
    "subnet_name",
    "identifier_type",
    "identifier",
    "hostname",
    "addresses",
    "prefixes",
    "source",
}
SUBNET_KEYS = {
    "id",
    "name",
    "cidr",
    "paired_subnet4_id",
    "active",
    "reserved",
    "na_capacity",
    "na_used",
    "na_pct",
    "pd_capacity",
    "pd_used",
    "pd_pct",
    "not_read",
}


# ── keys ──────────────────────────────────────────────────────────────────────


def _key_row(db, name, raw, can_write, subnet_access=None):
    key_id = _insert_api_key(db, name, created_by=1, subnet_access=subnet_access)
    with db.cursor() as cur:
        cur.execute(
            "UPDATE api_keys SET key_hash=%s, can_write=%s WHERE id=%s",
            (hashlib.sha256(raw.encode()).hexdigest(), can_write, key_id),
        )
    db.commit()
    return key_id


def _wipe_keys(db):
    with db.cursor() as cur:
        cur.execute("DELETE FROM api_keys WHERE name LIKE 'q279r_%%'")
        cur.execute("DELETE FROM audit_log WHERE details LIKE '[api-key:q279r_%%'")
        cur.execute("DELETE FROM reservation_notes WHERE res_key LIKE '6~%%'")
    db.commit()


@pytest.fixture
def keys(db):
    """Five keys: every subnet and may write (`rw`), every subnet read only (`ro`), the v4 subnets 1 and 2 (`scoped12`: the IPv6 subnets 10 and 3
    through their pairs), the v4 subnet 3 (`scoped3`: IPv6 subnet 2), and a v4 subnet that is not there (`none`)."""
    _wipe_keys(db)
    api_auth._write_hits.clear()
    ids = {
        "rw": _key_row(db, "q279r_rw", RAW["rw"], 1),
        "ro": _key_row(db, "q279r_ro", RAW["ro"], 0),
        "scoped12": _key_row(db, "q279r_scoped12", RAW["scoped12"], 1, subnet_access=[1, 2]),
        "scoped3": _key_row(db, "q279r_scoped3", RAW["scoped3"], 1, subnet_access=[3]),
        "none": _key_row(db, "q279r_none", RAW["none"], 1, subnet_access=[999]),
    }
    yield ids
    _wipe_keys(db)
    api_auth._write_hits.clear()


def _h(name):
    return {"Authorization": f"Bearer {RAW[name]}", "Content-Type": "application/json"}


def _get(client, path, who="rw", **query):
    return client.get(path, headers=_h(who), query_string=query)


def _post(client, body, who="rw", path="/api/v1/reservations6"):
    return client.post(path, data=json.dumps(body), headers=_h(who))


def _delete(client, key, who="rw"):
    return client.delete(f"/api/v1/reservations6/{key}", headers=_h(who))


def _audits(db, action):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT details FROM audit_log WHERE action=%s AND details LIKE '[api-key:q279r_%%'", (action,))
        return [r["details"] for r in cur.fetchall()]


# ── the two worlds ────────────────────────────────────────────────────────────


def _api_leases():
    now = int(time.time())
    out = []
    for address, subnet, who, kind, plen, iaid, host, minutes in LEASES:
        out.append(
            lease6(
                address,
                who,
                subnet,
                host,
                kind="IA_PD" if kind == 2 else "IA_NA",
                prefix_len=plen if kind == 2 else None,
                iaid=iaid,
                cltt=now + minutes * 60 - 3600,
                valid_lft=3600,
            )
        )
    return out


@pytest.fixture
def api_world(world, monkeypatch):
    """kea-dhcp6 holds everything: the configuration file's reservations and a hosts database (`world`), and its leases (the in-memory stand-in)."""
    leases = Kea6InMemory(_api_leases())
    world.kea.fallback = leases
    world.lease_stand_in = leases
    world.engine = "api"
    monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_LEASES", False)
    api_engine6.SNAPSHOT6.drop()
    yield world
    api_engine6.SNAPSHOT6.drop()


@pytest.fixture
def sql_world(db, monkeypatch, real_config_reservations):
    """Kea's own tables hold the leases and the database's reservations; kea-dhcp6 is asked for the configuration file's."""
    import jen.models.db as db_mod

    _set_ipv6(True)
    monkeypatch.setattr(extensions, "SUBNET_MAP", {k: dict(v) for k, v in V4.items()})
    monkeypatch.setattr(extensions, "SUBNET6_MAP", {k: dict(v) for k, v in V6.items()})
    monkeypatch.setattr(extensions, "KEA_SERVERS", [SERVER])
    stand = Kea6WithHosts(_dhcp6(), None)
    monkeypatch.setattr(kea, "kea_command", stand)
    monkeypatch.setattr(kea, "get_active_kea_server", lambda: SERVER)
    monkeypatch.setattr(db_mod, "get_kea6_db", lambda: db)
    monkeypatch.setattr(db, "close", lambda: None)
    monkeypatch.setattr(extensions, "KEA6_DB_HOST", "db.example")
    monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_LEASES", True)
    monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_HOSTS", True)
    monkeypatch.setattr(extensions, "KEA6_DB_WITHHELD", "")
    _tables(
        db,
        [
            (10, D_BETA, "beta", [("2001:db8:277:a::11", 128, 0)]),
            (2, D_H3, "hidden-db", [("2001:db8:277:c::11", 128, 0)]),
            (10, D_ALPHA, "shadowed-copy", [("2001:db8:277:a::dead", 128, 0)]),
        ],
    )
    with db.cursor() as cur:
        cur.execute("DELETE FROM lease6")
        for address, subnet, who, kind, plen, iaid, host, minutes in LEASES:
            ends = datetime.datetime.utcnow() + datetime.timedelta(minutes=minutes)
            cur.execute(
                "INSERT INTO lease6 (address, duid, valid_lifetime, expire, subnet_id, pref_lifetime, lease_type, iaid, prefix_len, "
                "hostname, hwaddr, state) VALUES (%s, %s, 3600, %s, %s, 1800, %s, %s, %s, %s, NULL, 0)",
                (
                    ipaddress.IPv6Address(address).packed,
                    bytes.fromhex(hexed(who)),
                    ends.strftime("%Y-%m-%d %H:%M:%S"),
                    subnet,
                    kind,
                    iaid,
                    plen,
                    host,
                ),
            )
    db.commit()
    host6.drop6()
    assert kea_store.engine6() == kea_store.SQL and kea_store.engine6_hosts() == kea_store.SQL
    yield _SqlWorld(stand)
    _tables(db, [])
    with db.cursor() as cur:
        cur.execute("DELETE FROM lease6")
    db.commit()
    host6.drop6()
    _set_ipv6(False)


class _SqlWorld:
    def __init__(self, stand):
        self.kea = stand
        self.engine = "sql"


@pytest.fixture(params=["sql", "api"])
def either(request, real_config_reservations):
    """The same data on both engines: Kea's tables (`sql`), kea-dhcp6 itself (`api`). `.kea` is the stand-in kea-dhcp6 in both."""
    return request.getfixturevalue("sql_world" if request.param == "sql" else "api_world")


def _silence(found, *commands):
    """kea-dhcp6 does not answer `commands` (every command of its when none are named)."""
    commands = commands or ("config-get", "reservation-get-page", "lease6-get-page", "lease6-get", "reservation-get")
    for command in commands:
        found.kea.fail[command] = SILENT
        if getattr(found.kea, "fallback", None) is not None:
            found.kea.fallback.fail[command] = SILENT
    host6.drop6()
    api_engine6.SNAPSHOT6.drop()


def _leases_of(body):
    return [row["address"] for row in body["leases"]]


# ── IPv6 off ──────────────────────────────────────────────────────────────────


class TestIpv6Off:
    """A key is judged first (a bad key is a 401 whatever else is true); then, while IPv6 is off, every route of this file is a 404 with one sentence,
    and kea-dhcp6 is sent nothing."""

    @pytest.fixture
    def off(self, world, keys):
        _set_ipv6(False)
        return world

    @pytest.mark.parametrize("method, path", IPV6_PATHS)
    def test_a_good_key_is_a_404_with_the_sentence_and_kea_is_sent_nothing(self, client, off, method, path):
        r = client.open(path, method=method, data="{}", headers=_h("rw"))
        assert r.status_code == 404 and r.get_json() == {"error": OFF}
        assert off.kea.calls == []

    @pytest.mark.parametrize("method, path", IPV6_PATHS)
    def test_a_bad_key_is_still_a_401(self, client, off, method, path):
        r = client.open(path, method=method, data="{}", headers={"Authorization": "Bearer jen_nope"})
        assert r.status_code == 401
        assert client.open(path, method=method, data="{}").status_code == 401

    def test_a_read_only_key_is_refused_a_write_before_the_switch_is_asked(self, client, off):
        assert _post(client, {"subnet_id": 10}, who="ro").status_code == 403
        assert _delete(client, K_ALPHA, who="ro").status_code == 403

    def test_the_switch_is_read_each_time_not_when_the_app_started(self, client, world, keys):
        _set_ipv6(True)
        assert _get(client, "/api/v1/subnets6").status_code == 200
        _set_ipv6(False)
        assert _get(client, "/api/v1/subnets6").status_code == 404

    def test_the_document_is_served_while_it_is_off(self, client, off):
        assert client.get("/api/v1/openapi.json").status_code == 200


# ── the scope of a key ────────────────────────────────────────────────────────


class TestAKeyReachesIpv6OnlyThroughThePair:
    """RBAC-007. `scoped12` lists the IPv4 subnets 1 and 2: it sees the IPv6 subnets paired with them, 10 and 3. The IPv6 subnets NUMBERED 1 and 2
    are another subnet each (1 is unpaired, 2 is paired with the IPv4 subnet 3): the key never sees them."""

    def test_the_scope_functions_are_the_one_rule(self, keys, monkeypatch):
        from jen.services import access

        monkeypatch.setattr(extensions, "SUBNET6_MAP", {k: dict(v) for k, v in V6.items()})
        every = {"id": 1, "name": "k", "subnet_access": None, "can_write": 1}
        paired = {"id": 2, "name": "k", "subnet_access": "[1, 2]", "can_write": 1}
        broken = {"id": 3, "name": "k", "subnet_access": "not json", "can_write": 1}
        assert set(access.subnet6_map_for_key(every)) == {10, 3, 2, 1}
        assert set(access.subnet6_map_for_key(paired)) == {10, 3}
        assert set(access.subnet6_map_for_key(broken)) == set()  # a stored value that cannot be read is no subnet
        assert access.scope6_for_key(every).subnets == frozenset({10, 3, 2, 1})
        assert access.scope6_for_key(paired).subnets == frozenset({10, 3})
        assert access.scope6_for_key(every, with_global=True).subnets == frozenset({10, 3, 2, 1, 0})
        assert access.scope6_for_key(paired, with_global=True).subnets == frozenset({10, 3})
        assert access.scope6_for_key(broken, with_global=True).subnets == frozenset()

    def test_the_subnets_of_a_paired_key(self, client, either, keys):
        body = _get(client, "/api/v1/subnets6", "scoped12").get_json()
        assert sorted(row["id"] for row in body["subnets"]) == [3, 10] and body["count"] == 2
        assert {row["paired_subnet4_id"] for row in body["subnets"]} == {1, 2}

    def test_the_v4_id_that_equals_a_v6_id_opens_nothing(self, client, either, keys):
        r = _get(client, "/api/v1/subnets6", "scoped12")
        text = r.get_data(as_text=True)
        for token in ("V6-HIDDEN-ONE", "V6-HIDDEN-TWO", "2001:db8:277:c::", "2001:db8:277:d::"):
            assert token not in text
        unknown = _get(client, "/api/v1/leases6", "scoped12", subnet="99")
        assert unknown.status_code == 400
        # the IPv6 subnets named 1 and 2, by name and by number: the answer an unknown subnet gets
        for name in ("V6-HIDDEN-ONE", "V6-HIDDEN-TWO", "1", "2"):
            for path in ("/api/v1/leases6", "/api/v1/reservations6"):
                filtered = _get(client, path, "scoped12", subnet=name)
                assert filtered.status_code == 400 and filtered.get_json() == unknown.get_json()

    def test_a_key_of_the_v4_subnet_three_sees_the_v6_subnet_two_alone(self, client, either, keys):
        assert [row["id"] for row in _get(client, "/api/v1/subnets6", "scoped3").get_json()["subnets"]] == [2]
        found = _get(client, "/api/v1/reservations6", "scoped3").get_json()
        assert {row["hostname"] for row in found["reservations"]} == {"hidden-two", "hidden-db"}

    def test_a_key_with_no_subnet_it_can_see_is_answered_with_nothing_not_an_error(self, client, either, keys):
        assert _get(client, "/api/v1/subnets6", "none").get_json() == {"subnets": [], "count": 0}
        assert _get(client, "/api/v1/leases6", "none").get_json() == {"leases": [], "count": 0, "total": 0}
        assert _get(client, "/api/v1/reservations6", "none").get_json() == {
            "reservations": [],
            "count": 0,
            "total": 0,
        }
        assert _get(client, "/api/v1/leases6/" + hexed(D_ALPHA), "none").status_code == 404

    def test_the_global_reservations_are_for_a_key_with_every_subnet(self, client, either, keys):
        every = _get(client, "/api/v1/reservations6", "rw").get_json()["reservations"]
        mine = _get(client, "/api/v1/reservations6", "scoped12").get_json()["reservations"]
        assert "global-host" in [row["hostname"] for row in every]
        assert "global-host" not in [row["hostname"] for row in mine]
        assert all(row["subnet_id"] is not None for row in mine)

    def test_a_key_never_sees_a_hidden_object_in_any_answer(self, client, either, keys):
        for path in ("/api/v1/subnets6", "/api/v1/leases6", "/api/v1/reservations6"):
            r = _get(client, path, "scoped12", limit=1000, expired="1")
            assert r.status_code == 200
            text = r.get_data(as_text=True).lower()
            for group in (*HIDDEN.values(), LEASE_HIDDEN):
                for token in group:
                    assert token.lower() not in text, (path, token)
            for token in (K_GLOBAL, K_H1, K_H2, K_H3):
                assert token not in text


# ── the answers ───────────────────────────────────────────────────────────────


class TestSubnets6:
    def test_the_shape_and_the_figures(self, client, either, keys):
        r = _get(client, "/api/v1/subnets6")
        assert r.status_code == 200
        body = r.get_json()
        assert body["count"] == 4 and {row["id"] for row in body["subnets"]} == {10, 3, 2, 1}
        by_id = {row["id"]: row for row in body["subnets"]}
        assert set(by_id[10]) == SUBNET_KEYS
        assert by_id[10]["name"] == "V6-SEE-TEN" and by_id[10]["cidr"] == V6[10]["cidr"]
        assert by_id[10]["paired_subnet4_id"] == 1 and by_id[1]["paired_subnet4_id"] is None
        # two leases of subnet 10 are current (an address and a prefix; the third is past its end), one of subnet 3
        assert by_id[10]["active"] == 2 and by_id[3]["active"] == 1 and by_id[1]["active"] == 1
        # reservations: alpha (file) and beta (database) in 10, a shadowed database copy of alpha not counted
        assert by_id[10]["reserved"] == 2 and by_id[3]["reserved"] == 1
        assert by_id[10]["not_read"] == []
        # no pool of a finite size is configured: those figures do not exist, and are null, never 0
        for figure in ("na_capacity", "na_used", "na_pct", "pd_capacity", "pd_used", "pd_pct"):
            assert by_id[10][figure] is None

    def test_a_pool_of_a_finite_size_has_its_use(self, client, either, keys):
        stand = either.kea
        for subnet in stand.dhcp6["subnet6"]:
            if subnet["id"] == 10:
                subnet["pools"] = [{"pool": "2001:db8:277:a::10 - 2001:db8:277:a::2f"}]
                subnet["pd-pools"] = [{"prefix": "2001:db8:277:f000::", "prefix-len": 52, "delegated-len": 56}]
        host6.drop6()
        row = next(r for r in _get(client, "/api/v1/subnets6").get_json()["subnets"] if r["id"] == 10)
        assert row["na_capacity"] == 32 and row["na_used"] == 1 and row["na_pct"] == pytest.approx(3.1, abs=0.1)
        assert row["pd_capacity"] == 16 and row["pd_used"] == 1 and row["pd_pct"] == pytest.approx(6.2, abs=0.1)

    def test_a_figure_that_was_not_read_is_null_with_its_sentence_and_the_answer_is_still_a_200(
        self, client, either, keys
    ):
        _silence(either)
        r = _get(client, "/api/v1/subnets6")
        assert r.status_code == 200
        for row in r.get_json()["subnets"]:
            # the reservations are asked of kea-dhcp6's file on both engines; the leases are Kea's table on one of them
            assert row["reserved"] is None
            assert (row["active"] is None) == (either.engine == "api")
            assert row["not_read"] and all(isinstance(text, str) and text for text in row["not_read"])
            assert (len(row["not_read"]) == 2) or either.engine == "sql" or row["not_read"][0]
            for figure in ("na_capacity", "pd_capacity"):
                assert row[figure] is None


class TestLeases6:
    def test_the_shape_on_both_engines(self, client, either, keys):
        r = _get(client, "/api/v1/leases6")
        assert r.status_code == 200
        body = r.get_json()
        assert body["total"] == 5 and body["count"] == 5
        assert sorted(_leases_of(body)) == sorted(
            [
                "2001:db8:277:a::10",
                "2001:db8:277:f000::",
                "2001:db8:277:b::5",
                "2001:db8:277:c::5",
                "2001:db8:277:d::5",
            ]
        )
        for row in body["leases"]:
            assert set(row) == LEASE_KEYS
        by_address = {row["address"]: row for row in body["leases"]}
        a = by_address["2001:db8:277:a::10"]
        assert a["lease_type"] == "IA_NA" and a["prefix_len"] == 128 and a["duid"] == HEX_ALPHA
        assert a["subnet_id"] == 10 and a["subnet_name"] == "V6-SEE-TEN" and a["hostname"] == "alpha"
        assert a["valid_lifetime"] == 3600 and a["expired"] is False and a["iaid"] == 1
        assert a["mac"] == "00:00:00:00:02:01" and a["mac_source"] == "duid"
        datetime.datetime.fromisoformat(a["obtained"])
        datetime.datetime.fromisoformat(a["expires"])
        p = by_address["2001:db8:277:f000::"]
        assert p["lease_type"] == "IA_PD" and p["prefix_len"] == 56

    def test_the_filters_and_the_page(self, client, either, keys):
        assert _get(client, "/api/v1/leases6", expired="1").get_json()["total"] == 6
        expired = [r for r in _get(client, "/api/v1/leases6", expired="1").get_json()["leases"] if r["expired"]]
        assert [r["address"] for r in expired] == ["2001:db8:277:a::40"]
        assert _leases_of(_get(client, "/api/v1/leases6", type="pd").get_json()) == ["2001:db8:277:f000::"]
        assert len(_get(client, "/api/v1/leases6", type="na").get_json()["leases"]) == 4
        assert _get(client, "/api/v1/leases6", type="ta").status_code == 400
        assert _leases_of(_get(client, "/api/v1/leases6", search="bee").get_json()) == ["2001:db8:277:b::5"]
        by_id = _get(client, "/api/v1/leases6", subnet="3").get_json()
        by_name = _get(client, "/api/v1/leases6", subnet="V6-SEE-THREE").get_json()
        assert by_id == by_name and by_id["total"] == 1
        assert _get(client, "/api/v1/leases6", subnet="nope").status_code == 400
        first = _get(client, "/api/v1/leases6", limit=2, page=1).get_json()
        second = _get(client, "/api/v1/leases6", limit=2, page=2).get_json()
        third = _get(client, "/api/v1/leases6", limit=2, page=3).get_json()
        assert (first["count"], second["count"], third["count"]) == (2, 2, 1)
        assert first["total"] == second["total"] == third["total"] == 5
        assert len(set(_leases_of(first) + _leases_of(second) + _leases_of(third))) == 5
        assert (
            _get(client, "/api/v1/leases6", limit="x", page="y").status_code == 200
        )  # as the IPv4 route: a bad number is the default

    def test_a_huge_page_is_an_empty_page_on_both_engines(self, client, either, keys):
        # (Q280) `page` is capped as `limit` is: the SQL engine's OFFSET never leaves the database's range
        for path in ("/api/v1/leases6", "/api/v1/reservations6"):
            normal = _get(client, path).get_json()
            r = _get(client, path, page="99999999999999999999")
            assert r.status_code == 200
            body = r.get_json()
            assert body["count"] == 0 and body["total"] == normal["total"] and normal["total"] > 0

    def test_a_key_sees_only_the_leases_of_its_subnets(self, client, either, keys):
        body = _get(client, "/api/v1/leases6", "scoped12").get_json()
        assert body["total"] == 3 and {r["subnet_id"] for r in body["leases"]} == {10, 3}
        assert _get(client, "/api/v1/leases6", "scoped12", expired="1").get_json()["total"] == 4


class TestLeases6OfOneDuid:
    def test_both_leases_of_one_client(self, client, either, keys):
        r = _get(client, "/api/v1/leases6/" + hexed(D_ALPHA))
        assert r.status_code == 200
        body = r.get_json()
        assert body["duid"] == HEX_ALPHA
        assert sorted(row["lease_type"] for row in body["leases"]) == ["IA_NA", "IA_PD"]
        for row in body["leases"]:
            assert set(row) == LEASE_KEYS and row["duid"] == HEX_ALPHA

    def test_a_duid_with_colons_and_in_any_case_is_the_same_client(self, client, either, keys):
        first = _get(client, "/api/v1/leases6/" + hexed(D_ALPHA))
        assert first.status_code == 200
        plain = first.get_json()
        assert _get(client, "/api/v1/leases6/" + D_ALPHA).get_json() == plain
        assert _get(client, "/api/v1/leases6/" + hexed(D_ALPHA).upper()).get_json() == plain

    @pytest.mark.parametrize("text", ["nothex", "0003000", "zz:zz", "-"])
    def test_a_duid_that_is_not_whole_hex_is_a_400(self, client, either, keys, text):
        assert _get(client, "/api/v1/leases6/" + text).status_code == 400

    def test_no_lease_a_hidden_lease_and_an_expired_one_are_one_answer(self, client, either, keys):
        absent = _get(client, "/api/v1/leases6/00030001deadbeefdead", "scoped12")
        hidden = _get(client, "/api/v1/leases6/" + hexed(D_H2), "scoped12")
        expired = _get(client, "/api/v1/leases6/" + hexed(D_OLD), "scoped12")
        assert absent.status_code == hidden.status_code == expired.status_code == 404
        assert absent.get_json() == hidden.get_json() == expired.get_json()
        assert (
            _get(client, "/api/v1/leases6/" + hexed(D_H2), "rw").status_code == 200
        )  # the key with every subnet sees it

    def test_a_key_sees_the_leases_of_its_subnets_of_one_client_alone(self, client, either, keys):
        body = _get(client, "/api/v1/leases6/" + hexed(D_ALPHA), "scoped12").get_json()
        assert {row["subnet_id"] for row in body["leases"]} == {10}


class TestReservations6:
    def test_the_shape_and_what_is_listed(self, client, either, keys):
        r = _get(client, "/api/v1/reservations6")
        assert r.status_code == 200
        body = r.get_json()
        # the file's alpha, beta of the database, by-mac, hidden-two and hidden-db, hidden-one, and the global one; the database's copy of alpha is
        # shadowed by the file's and is not a second reservation
        assert body["total"] == body["count"] == 7
        assert sorted(row["hostname"] for row in body["reservations"]) == sorted(
            ["alpha", "beta", "by-mac", "hidden-two", "hidden-db", "hidden-one", "global-host"]
        )
        for row in body["reservations"]:
            assert set(row) == RESERVATION_KEYS and "raw" not in row
        by_name = {row["hostname"]: row for row in body["reservations"]}
        a = by_name["alpha"]
        assert a["key"] == K_ALPHA and a["subnet_id"] == 10 and a["subnet_name"] == "V6-SEE-TEN"
        assert a["identifier_type"] == "duid" and a["identifier"] == D_ALPHA
        assert a["addresses"] == ["2001:db8:277:a::10"] and a["prefixes"] == [] and a["source"] == "config"
        assert by_name["beta"]["source"] == "database"
        m = by_name["by-mac"]
        assert m["key"] == K_MAC and m["identifier_type"] == "hw-address" and m["identifier"] == MAC
        assert m["prefixes"] == ["2001:db8:277:f000::/56"] and m["addresses"] == []
        g = by_name["global-host"]
        assert g["subnet_id"] is None and g["subnet_name"] == "Global" and g["key"] == K_GLOBAL
        subnets = [row["subnet_id"] or 0 for row in body["reservations"]]
        assert subnets == sorted(subnets)

    def test_the_filters_and_the_page(self, client, either, keys):
        assert {
            r["hostname"] for r in _get(client, "/api/v1/reservations6", subnet="V6-SEE-TEN").get_json()["reservations"]
        } == {
            "alpha",
            "beta",
        }
        assert _get(client, "/api/v1/reservations6", subnet="10").get_json()["total"] == 2
        assert (
            _get(client, "/api/v1/reservations6", subnet="0").status_code == 400
        )  # subnet 0 is not a subnet to filter by
        assert [
            r["hostname"] for r in _get(client, "/api/v1/reservations6", search="by-mac").get_json()["reservations"]
        ] == ["by-mac"]
        assert _get(client, "/api/v1/reservations6", search="2001:db8:277:a::11").get_json()["total"] == 1
        first = _get(client, "/api/v1/reservations6", limit=3, page=1).get_json()
        last = _get(client, "/api/v1/reservations6", limit=3, page=3).get_json()
        assert (first["count"], first["total"], last["count"], last["total"]) == (3, 7, 1, 7)

    def test_a_key_sees_only_the_reservations_of_its_subnets(self, client, either, keys):
        body = _get(client, "/api/v1/reservations6", "scoped12").get_json()
        assert {r["hostname"] for r in body["reservations"]} == {"alpha", "beta", "by-mac"} and body["total"] == 3


class TestAReadThatCouldNotBeMade:
    """KEASTORE-029, -030, -031: a read that could not be made is the store's sentence in a 503, never an empty list; a count is null, not 0."""

    @pytest.mark.parametrize("path", ["/api/v1/leases6", "/api/v1/leases6/00030001000000000201"])
    def test_silent_kea_dhcp6_is_a_503_on_the_leases(self, client, api_world, keys, path):
        _silence(api_world)
        r = _get(client, path)
        assert r.status_code == 503 and r.get_json()["error"]

    @pytest.mark.parametrize("path", ["/api/v1/leases6", "/api/v1/leases6/00030001000000000201"])
    def test_the_leases_of_kea_s_table_do_not_wait_on_kea_dhcp6(self, client, sql_world, keys, path):
        _silence(sql_world)
        assert _get(client, path).status_code == 200

    def test_a_database_the_account_was_not_given_is_a_503(self, client, sql_world, keys, monkeypatch):
        monkeypatch.setattr(extensions, "KEA6_DB_WITHHELD", "[kea6_db] has no password in Jen's configuration.")
        r = _get(client, "/api/v1/leases6")
        assert r.status_code == 503 and "password" in r.get_json()["error"]
        assert _get(client, "/api/v1/reservations6").status_code == 503

    def test_the_files_part_of_the_reservations_unread_is_a_503_on_the_table_engine(self, client, sql_world, keys):
        _silence(sql_world, "config-get")
        r = _get(client, "/api/v1/reservations6")
        assert r.status_code == 503
        assert r.get_json()["error"] and "reservations" not in r.get_json()
        for who in ("scoped12", "scoped3"):
            assert _get(client, "/api/v1/reservations6", who).status_code == 503

    def test_kea_dhcp6_silent_is_a_503_on_the_reservations_of_the_api_engine(self, client, api_world, keys):
        _silence(api_world, "config-get", "reservation-get-page")
        r = _get(client, "/api/v1/reservations6")
        assert r.status_code == 503 and r.get_json()["error"]

    def test_the_text_of_a_503_carries_no_driver_text_or_credential(self, client, sql_world, keys):
        _silence(sql_world, "config-get")
        r = _get(client, "/api/v1/reservations6")
        assert r.status_code == 503
        text = r.get_data(as_text=True).lower()
        for word in ("traceback", "password=", "pymysql", "errno"):
            assert word not in text


# ── the writes ────────────────────────────────────────────────────────────────


def _new(**over):
    body = {
        "subnet_id": 10,
        "identifier_type": "duid",
        "identifier": duid(9),
        "hostname": "newhost",
        "addresses": ["2001:db8:277:a::20"],
    }
    body.update(over)
    return body


class TestCreate:
    def test_to_the_hosts_database_then_a_read(self, client, api_world, keys, db):
        r = _post(client, _new(prefixes=["2001:db8:277:f100::/56"]))
        assert r.status_code == 201, r.get_data(as_text=True)
        row = r.get_json()
        assert set(row) == RESERVATION_KEYS
        assert row["key"] == kea_store.reservation_key6(10, "duid", hexed(duid(9))) and row["source"] == "database"
        assert row["subnet_id"] == 10 and row["subnet_name"] == "V6-SEE-TEN" and row["identifier"] == duid(9)
        assert row["addresses"] == ["2001:db8:277:a::20"] and row["prefixes"] == ["2001:db8:277:f100::/56"]
        sent = api_world.kea.sent("reservation-add")
        assert len(sent) == 1 and sent[0]["operation-target"] == "database"
        assert sent[0]["reservation"]["subnet-id"] == 10 and sent[0]["reservation"]["duid"] == duid(9)
        listed = _get(client, "/api/v1/reservations6").get_json()
        assert row in listed["reservations"] and listed["total"] == 8
        assert _audits(db, "ADD_RESERVATION6") == ["[api-key:q279r_rw] subnet=10 hostname=newhost"]

    def test_to_the_configuration_file_when_there_is_no_hosts_database(self, client, file_only, keys):
        r = _post(client, _new(identifier_type="hw-address", identifier="aa:bb:cc:dd:ee:09", hostname="filed"))
        assert r.status_code == 201, r.get_data(as_text=True)
        assert r.get_json()["source"] == "config" and r.get_json()["identifier"] == "aa:bb:cc:dd:ee:09"
        assert [s for s, _m in file_only.changes] == ["dhcp6"] and file_only.write_commands() == []
        assert "filed" in file_only.hostnames_in_file()
        assert "filed" in [r["hostname"] for r in _get(client, "/api/v1/reservations6").get_json()["reservations"]]

    def test_a_hostname_alone_is_a_reservation(self, client, api_world, keys):
        r = _post(client, _new(addresses=[], hostname="only-a-name"))
        assert r.status_code == 201 and r.get_json()["addresses"] == []

    @pytest.mark.parametrize(
        "over, fragment",
        [
            ({"subnet_id": "10"}, "subnet_id (integer)"),
            ({"subnet_id": True}, "subnet_id (integer)"),
            ({"subnet_id": None}, "subnet_id (integer)"),
            ({"addresses": "2001:db8:277:a::20"}, "addresses must be a list of strings"),
            ({"prefixes": [5]}, "prefixes must be a list of strings"),
            ({"identifier_type": "flex-id"}, "Choose DUID or hardware address."),
            ({"identifier_type": None}, "Choose DUID or hardware address."),
            ({"identifier": "xyz"}, "The identifier must be hex"),
            ({"identifier": None}, "The identifier must be hex"),
            ({"identifier_type": "hw-address", "identifier": "00030001"}, "A hardware address is 6 bytes"),
            ({"hostname": "bad host!"}, "Invalid hostname"),
            ({"addresses": ["2001:db8:999::1"]}, "is not inside V6-SEE-TEN (2001:db8:277:a::/64)"),
            ({"addresses": ["10.0.0.1"]}, "Invalid address: 10.0.0.1"),
            ({"addresses": ["fe80::1%eth0"]}, "Invalid address"),
            ({"prefixes": ["2001:db8::/200"]}, "Invalid prefix"),
            ({"addresses": [], "hostname": ""}, "Specify an address, a prefix or a hostname."),
        ],
    )
    def test_the_refusals_are_the_pages_sentences(self, client, api_world, keys, over, fragment):
        r = _post(client, _new(**over))
        assert r.status_code == 400 and fragment in r.get_json()["error"], r.get_json()
        assert api_world.write_commands() == []

    def test_the_same_sentences_as_the_page(self, client, logged_in_client, api_world, keys):
        page = logged_in_client.post(
            "/reservations/add6",
            data={"subnet_id": "10", "id_type": "duid", "identifier": duid(9), "addresses": "2001:db8:999::1"},
        )
        import html

        assert "2001:db8:999::1 is not inside V6-SEE-TEN (2001:db8:277:a::/64)" in html.unescape(
            page.get_data(as_text=True)
        )
        assert (
            "2001:db8:999::1 is not inside V6-SEE-TEN (2001:db8:277:a::/64)"
            in _post(client, _new(addresses=["2001:db8:999::1"])).get_json()["error"]
        )

    def test_a_client_or_an_address_that_is_taken_is_a_409_and_nothing_is_sent(self, client, api_world, keys):
        same_client = _post(client, _new(identifier=D_ALPHA, addresses=["2001:db8:277:a::21"]))
        assert same_client.status_code == 409 and "already has a reservation" in same_client.get_json()["error"]
        same_address = _post(client, _new(addresses=["2001:db8:277:a::10"]))
        assert (
            same_address.status_code == 409 and "is already reserved in this subnet" in same_address.get_json()["error"]
        )
        assert api_world.write_commands() == []

    def test_an_unknown_subnet_and_one_the_key_may_not_see_are_one_answer(self, client, api_world, keys):
        unknown = _post(client, _new(subnet_id=999), "scoped12")
        hidden = _post(
            client, _new(subnet_id=2, addresses=["2001:db8:277:c::77"]), "scoped12"
        )  # the IPv6 subnet 2, of the v4 subnet 3
        unpaired = _post(client, _new(subnet_id=1, addresses=["2001:db8:277:d::77"]), "scoped12")
        zero = _post(client, _new(subnet_id=0), "rw")
        assert unknown.status_code == hidden.status_code == unpaired.status_code == zero.status_code == 404
        assert unknown.get_json() == hidden.get_json() == unpaired.get_json() == zero.get_json()
        assert api_world.write_commands() == []
        assert _post(client, _new(subnet_id=2, addresses=["2001:db8:277:c::77"]), "rw").status_code == 201

    def test_a_key_with_no_write_flag_a_missing_key_and_the_rate_limit(self, client, api_world, keys, monkeypatch):
        assert _post(client, _new(), "ro").status_code == 403
        assert client.post("/api/v1/reservations6", data=json.dumps(_new())).status_code == 401
        assert _post(client, "[]").status_code == 400  # a body that is not a JSON object
        monkeypatch.setattr(api_auth, "WRITE_RATE_PER_MINUTE", 2)
        api_auth._write_hits.clear()
        codes = [
            _post(client, _new(identifier=duid(40 + n), addresses=[f"2001:db8:277:a::{0x40 + n:x}"])).status_code
            for n in range(3)
        ]
        assert codes == [201, 201, 429]

    def test_kea_refusing_is_a_502_and_one_that_did_not_answer_says_so(self, client, api_world, keys):
        api_world.kea.fail["reservation-add"] = {"result": 1, "text": "Database duplicate entry error"}
        refused = _post(client, _new())
        assert refused.status_code == 502 and "Database duplicate entry error" in refused.get_json()["error"]
        assert "transport" not in refused.get_json()
        api_world.kea.fail["reservation-add"] = SILENT
        silent = _post(client, _new())
        assert silent.status_code == 502 and silent.get_json()["transport"] == "timeout"

    def test_a_file_that_cannot_be_written_is_a_409_with_the_sentence(self, client, file_only, keys):
        from jen.services.kea_store import host6_writes

        file_only.writable = False
        r = _post(client, _new())
        assert r.status_code == 409 and r.get_json()["error"] == host6_writes.NO_FILE_WRITE6
        assert file_only.changes == []

    def test_a_change_set_that_did_not_apply_is_a_409_with_its_lines(self, client, file_only, keys):
        file_only.kea.dhcp6["subnet6"] = [
            s for s in file_only.kea.dhcp6["subnet6"] if s["id"] != 10
        ]  # Kea's file has no such subnet
        host6.drop6()
        r = _post(client, _new())
        assert r.status_code == 409 and "not changed" in r.get_json()["error"]

    def test_a_read_that_cannot_be_made_refuses_the_write_with_the_sentence(self, client, api_world, keys):
        _silence(api_world, "config-get", "reservation-get-page")
        r = _post(client, _new())
        assert r.status_code == 503 and r.get_json()["error"]
        assert api_world.write_commands() == []


class TestDelete:
    def test_a_database_reservation_then_a_read(self, client, api_world, keys, db):
        r = _delete(client, K_BETA)
        assert r.status_code == 200 and r.get_json() == {"deleted": K_BETA}
        sent = api_world.kea.sent("reservation-del")
        assert len(sent) == 1 and sent[0]["operation-target"] == "database" and sent[0]["subnet-id"] == 10
        assert "beta" not in [x["hostname"] for x in _get(client, "/api/v1/reservations6").get_json()["reservations"]]
        assert _audits(db, "DELETE_RESERVATION6") == [f"[api-key:q279r_rw] key={K_BETA}"]

    def test_a_note_clean_up_that_fails_after_kea_deleted_is_a_200_with_its_audit_row(
        self, client, api_world, keys, db, monkeypatch, caplog
    ):
        # (Q280) the delete already happened in kea-dhcp6; the note is Jen's own annotation and the next delete cleans it
        def boom(*args, **kwargs):
            raise RuntimeError("Jen's database refused the note")

        monkeypatch.setattr("jen.services.reservation_notes.forget", boom)
        with caplog.at_level("ERROR"):
            r = _delete(client, K_BETA)
        assert r.status_code == 200 and r.get_json() == {"deleted": K_BETA}
        assert len(api_world.kea.sent("reservation-del")) == 1
        assert _audits(db, "DELETE_RESERVATION6") == [f"[api-key:q279r_rw] key={K_BETA}"]
        # (Q281, M63) the failure is not silent: the log says which note stayed, by its key and the kind of error, with no text of the error
        assert f"The note of {K_BETA} was not removed: RuntimeError" in caplog.text
        assert "Jen's database refused the note" not in caplog.text

    def test_a_reservation_of_the_file_is_one_change_set_and_a_database_copy_that_remains_is_said(
        self, client, api_world, keys
    ):
        r = _delete(client, K_ALPHA)  # the file's alpha; the database holds a copy of the client, which Kea uses now
        assert r.status_code == 200 and r.get_json() == {"deleted": K_ALPHA, "copy_remains": True}
        assert [s for s, _m in api_world.changes] == ["dhcp6"] and api_world.write_commands() == []
        left = [x for x in _get(client, "/api/v1/reservations6").get_json()["reservations"] if x["key"] == K_ALPHA]
        assert [x["hostname"] for x in left] == ["shadowed-copy"] and left[0]["source"] == "database"

    def test_hidden_shadowed_missing_and_not_a_key_are_one_answer(self, client, api_world, keys):
        answers = {
            "hidden": _delete(client, K_H2, "scoped12"),
            "hidden-database-row": _delete(client, K_H3, "scoped12"),
            "unpaired": _delete(client, K_H1, "scoped12"),
            "global": _delete(client, K_GLOBAL, "scoped12"),
            "missing": _delete(client, kea_store.reservation_key6(10, "duid", "00030001ffffffffffff"), "scoped12"),
            "not a key": _delete(client, "nonsense", "scoped12"),
            "a v4 key": _delete(client, "10~hw-address~aabbccddeeff", "scoped12"),
        }
        assert {name: r.status_code for name, r in answers.items()} == dict.fromkeys(answers, 404)
        asked = {
            "hidden": K_H2,
            "hidden-database-row": K_H3,
            "unpaired": K_H1,
            "global": K_GLOBAL,
            "missing": kea_store.reservation_key6(10, "duid", "00030001ffffffffffff"),
            "not a key": "nonsense",
            "a v4 key": "10~hw-address~aabbccddeeff",
        }
        bodies = {answers[name].get_json()["error"].replace(asked[name][:80], "<key>") for name in answers}
        assert bodies == {"No reservation with key <key>."}
        assert api_world.write_commands() == [] and api_world.changes == []

    def test_the_global_reservation_is_for_a_key_with_every_subnet(self, client, api_world, keys):
        assert _delete(client, K_GLOBAL, "rw").status_code == 200
        assert [s for s, _m in api_world.changes] == ["dhcp6"]

    def test_a_read_only_key_and_a_key_that_is_missing(self, client, api_world, keys):
        assert _delete(client, K_BETA, "ro").status_code == 403
        assert client.delete(f"/api/v1/reservations6/{K_BETA}").status_code == 401
        assert api_world.write_commands() == []

    def test_kea_refusing_is_a_502_and_a_read_that_cannot_be_made_a_503(self, client, api_world, keys):
        api_world.kea.fail["reservation-del"] = {"result": 1, "text": "database is read only"}
        refused = _delete(client, K_BETA)
        assert refused.status_code == 502 and "database is read only" in refused.get_json()["error"]
        api_world.kea.fail["reservation-del"] = SILENT
        silent = _delete(client, K_BETA)
        assert silent.status_code == 502 and silent.get_json()["transport"] == "timeout"
        api_world.kea.fail.clear()
        _silence(api_world, "config-get", "reservation-get-page")
        assert _delete(client, K_BETA).status_code == 503

    def test_a_write_then_a_read_of_both_sides(self, client, api_world, keys):
        made = _post(client, _new()).get_json()
        assert _delete(client, made["key"]).get_json() == {"deleted": made["key"]}
        assert made["key"] not in [x["key"] for x in _get(client, "/api/v1/reservations6").get_json()["reservations"]]


# ── servers ───────────────────────────────────────────────────────────────────


class TestServers:
    @pytest.fixture
    def spy(self, mock_kea, monkeypatch):
        """Every service a command was sent to; a command to kea-dhcp6 is a failure of the test."""
        seen = []
        server = {"id": 1, "name": "Test Kea", "api_url": "http://localhost:18000"}
        monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
        answer = kea.kea_command

        def watch(command, service="dhcp4", *a, **kw):
            seen.append(service)
            return answer(command, service, *a, **kw)

        monkeypatch.setattr(kea, "kea_command", watch)
        kea._HEALTH_CACHE.clear()
        yield seen
        kea._HEALTH_CACHE.clear()

    def _both(self, client):
        servers = _get(client, "/api/v1/servers").get_json()
        health = _get(client, "/api/v1/health/kea").get_json()
        return servers, health

    def test_an_install_with_ipv6_off_is_answered_as_it_was(self, client, keys, spy):
        _set_ipv6(False)
        servers, health = self._both(client)
        assert set(servers["servers"][0]) == {
            "id",
            "name",
            "role",
            "up",
            "ha_state",
            "ha_partner_unreachable",  # (Q284, H) added for kea-dhcp4 too: additive, Kea's own word stays in ha_state
            "version",
            "packet_health",
        }
        assert health["servers"] and all(
            set(each) == {"name", "up", "version", "checked_at"} for each in health["servers"]
        )
        before = _get(client, "/api/v1/servers").get_data()
        _set_ipv6(True)
        self._both(client)
        _set_ipv6(False)
        assert _get(client, "/api/v1/servers").get_data() == before  # byte for byte
        assert "dhcp6" not in spy

    def test_while_it_is_on_each_server_has_its_kea_dhcp6_from_the_cache_and_nothing_is_asked(self, client, keys, spy):
        _set_ipv6(True)
        try:
            servers, health = self._both(client)
            unknown = {"configured": None, "up": None, "version": None, "checked_at": None}
            assert servers["servers"][0]["kea6"] == {
                **unknown,
                "ha_state": None,
                "ha_partner_unreachable": False,  # (Q284, H)
            }  # (Q282) the object of /servers also carries kea-dhcp6's HA state
            assert all(each["kea6"] == unknown for each in health["servers"]) and health["servers"]
            kea._HEALTH_CACHE[("dhcp6", 1)] = {
                "configured": True,
                "up": True,
                "version": "3.0.5",
                "text": "",
                "at": time.time(),
            }
            servers, health = self._both(client)
            for got, fields in (
                (
                    servers["servers"][0]["kea6"],
                    {"configured", "up", "version", "checked_at", "ha_state", "ha_partner_unreachable"},
                ),
                (health["servers"][0]["kea6"], {"configured", "up", "version", "checked_at"}),
            ):
                assert set(got) == fields
                assert (
                    got["configured"] is True and got["up"] is True and got["version"] == "3.0.5" and got["checked_at"]
                )
            assert "dhcp6" not in spy
        finally:
            _set_ipv6(False)

    def test_a_server_with_no_kea_dhcp6_address_is_not_configured_and_never_down(self, client, keys, spy):
        _set_ipv6(True)
        try:
            kea._HEALTH_CACHE[("dhcp6", 1)] = {
                "configured": False,
                "up": None,
                "version": None,
                "text": "",
                "at": time.time(),
            }
            got = _get(client, "/api/v1/servers").get_json()["servers"][0]["kea6"]
            assert got["configured"] is False and got["up"] is None
        finally:
            _set_ipv6(False)


class TestTheDocument:
    def test_every_new_path_is_documented_with_its_methods(self):
        from jen.routes.api_spec import build_spec

        paths = build_spec("x")["paths"]
        assert set(paths["/api/v1/reservations6"]) == {"get", "post"}
        assert set(paths["/api/v1/reservations6/{res_key}"]) == {"delete"}
        for path in ("/api/v1/subnets6", "/api/v1/leases6", "/api/v1/leases6/{duid}"):
            assert set(paths[path]) == {"get"}
        description = build_spec("x")["info"]["description"]
        assert "Nothing that edits a Kea configuration file" not in description
        assert "configuration file" in description

    def test_the_responses_of_the_new_reads_match_their_schemas(self, client, api_world, keys):
        from jen.routes.api_spec import build_spec

        spec = build_spec("x")
        schemas = spec["components"]["schemas"]
        for path, schema in (
            ("/api/v1/subnets6", "Subnet6List"),
            ("/api/v1/leases6", "Lease6List"),
            ("/api/v1/reservations6", "Reservation6List"),
            ("/api/v1/leases6/" + hexed(D_ALPHA), "Lease6ByDuid"),
        ):
            body = _get(client, path).get_json()
            assert set(body) <= set(schemas[schema]["properties"]), (
                path,
                set(body) - set(schemas[schema]["properties"]),
            )
            (list_key,) = [k for k, v in schemas[schema]["properties"].items() if v.get("type") == "array"]
            item_schema = schemas[schemas[schema]["properties"][list_key]["items"]["$ref"].rsplit("/", 1)[1]]
            for row in body[list_key]:
                assert set(row) == set(item_schema["properties"]), (path, set(row) ^ set(item_schema["properties"]))
        created = _post(client, _new()).get_json()
        assert set(created) == set(schemas["Reservation6"]["properties"])
        assert set(schemas["Reservation6Create"]["required"]) <= set(schemas["Reservation6Create"]["properties"])
        assert set(_delete(client, created["key"]).get_json()) <= set(schemas["Reservation6Deleted"]["properties"])


_unused = (
    copy,
    jen_db,
    D_GLOBAL,
)  # the names above are the Q277 page tests' topology, imported so that a reader finds them here

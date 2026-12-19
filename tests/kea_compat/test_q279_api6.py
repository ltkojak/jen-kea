"""
tests/kea_compat/test_q279_api6.py
──────────────────────────────────
(Q279) Jen's IPv6 REST routes against REAL kea-dhcp6: `GET /api/v1/subnets6`, `/leases6`, `/leases6/<duid>`, `/reservations6`, `POST /api/v1/reservations6` and
`DELETE /api/v1/reservations6/<key>`, driven through a Flask test client with nothing faked between the route and the daemon.

The daemon is the one `tests/kea_compat/kea6_config.py` builds (`KEA_COMPAT_URL6`), and the two others of the leg: the kea-dhcp6 on a lease file (`KEA_COMPAT_URL6F`, fixture
`kea6f`) and the one started with no hook library (`KEA_COMPAT_URL6N`, fixture `kea6n`). What a route answers is compared with what the TEST asks the daemon with its own plain HTTP
request (`lease6-get-all`, `reservation-get`, `config-get`, `statistic-get-all`), never with what Jen asked. The leases and the one reservation a read needs are put there through Kea's
own commands; the reservation a write test needs is put there by the route and found by the daemon's own `reservation-get`.

STAND-INS, the only ones: this job has no database of Jen's own (the PostgreSQL legs have no MariaDB at all), so (1) the lookup of an API key, which is a row of Jen's `api_keys`
table, is `jen.routes.api._api_auth` answering for four named bearer tokens with the row `api_auth` would return (`id`, `name`, `subnet_access`, `can_write`); (2) the audit row is
`jen.routes.api.audit`, which records what it was given; (3) the note table a delete forgets is `jen.models.db.jen_db`, a connection that takes every statement and returns no row; and
(4) the switch `ipv6_enabled`, a row of Jen's settings, is `kea6.is_ipv6_enabled` returning True, as the neighbors do. The Flask app is the `api` blueprint alone: the request pipeline
(sessions, CSRF) is not what is asked. Everything from the route through `kea_store`, `reservations6_ops`, `host6_writes` and `kea_command` to the daemon is Jen's own code.

  - `TestTheRoutesOnTheLegsDaemon` runs against the leg's database daemon (`KEA_COMPAT_URL6`). In the workflow's second run of the IPv6 files (`KEA_COMPAT_URL6` is the lease-file daemon)
    it skips, with a reason that names the lease file.
  - `TestARoutesDaemonThatDoesNotAnswer` runs in every run: a port nothing listens on.
  - `TestTheRoutesOnAKeaDhcp6OnALeaseFile` and `TestTheRoutesOnAKeaDhcp6WithNoHookLibrary` ask the daemons of the leg that have no hosts database whatever `KEA_COMPAT_URL6` is.

Every lease and reservation a test adds is deleted after the test, on a pass and on a failure, and the module deletes what an earlier crashed run left, so the file runs twice in a row and in
any order. Kea's sentences are not matched: results, keys, status codes and Jen's own sentences are.
"""

import base64
import contextlib
import json
import os
import socket
import urllib.request

import pytest
from flask import Flask

from jen import extensions
from jen.routes import api as api_routes
from jen.services import kea as kea_svc
from jen.services import kea6 as kea6_svc
from jen.services import kea_store
from jen.services.kea_store import api_engine6, host6, host6_writes
from jen.services.kea_store.model import reservation_key6

URL6 = os.environ.get("KEA_COMPAT_URL6", "")
URL6F = os.environ.get("KEA_COMPAT_URL6F", "")
USER = os.environ.get("KEA_COMPAT_USER", "")
PASS = os.environ.get("KEA_COMPAT_PASS", "")

# True in the workflow's second run of the IPv6 files, the one pointed at the kea-dhcp6 on a LEASE FILE
LEASE_FILE_RUN = bool(URL6) and URL6F == URL6
# True in the workflow's run against the daemon started with no hook library (`KEA_COMPAT_NO_LEASE_CMDS=1`): there is no hook for a database or for a lease to be put in
NO_HOOK_RUN = os.environ.get("KEA_COMPAT_NO_LEASE_CMDS", "") == "1"

pytestmark = [
    pytest.mark.kea_compat,
    pytest.mark.skipif(not URL6, reason="KEA_COMPAT_URL6 not set - the kea-dhcp6 half of the real-Kea suite"),
    # the routes ask the door for kea-dhcp6's configuration file's reservations: tests/conftest.py makes that inert unless a test names this
    pytest.mark.usefixtures("real_config_reservations"),
]
needs_database = pytest.mark.skipif(
    LEASE_FILE_RUN or NO_HOOK_RUN,
    reason="this kea-dhcp6 keeps its leases in a lease file (and in the third run has no hook library at all) and has no hosts database: Kea refuses a reservation-add into a database it does not have",
)

SERVER = {"id": 1, "name": "the compat kea-dhcp6", "api6_url": URL6, "api6_user": USER, "api6_pass": PASS}

#: Jen's two numberings: the daemon's IPv6 subnets 1, 2 and 3 are paired with IPv4 subnets 11 and 12 and one is not paired (`[subnets6]`'s third field)
V6 = {
    1: {"name": "compat6-one", "cidr": "2001:db8:1::/64", "paired_subnet4_id": 11},
    2: {"name": "compat6-two", "cidr": "2001:db8:2::/64", "paired_subnet4_id": 12},
    3: {"name": "compat6-three", "cidr": "2001:db8:3::/64", "paired_subnet4_id": None},
}
V4 = {11: {"name": "compat4-eleven", "cidr": "192.0.2.0/24"}, 12: {"name": "compat4-twelve", "cidr": "198.51.100.0/24"}}

#: the four keys the stand-in lookup knows (`id`, `name`, `subnet_access` as `api_auth` returns it, `can_write`)
KEYS = {
    "jen-q279p-all-rw": {"id": 7901, "name": "q279p-all-rw", "subnet_access": None, "can_write": 1},
    "jen-q279p-all-ro": {"id": 7902, "name": "q279p-all-ro", "subnet_access": None, "can_write": 0},
    "jen-q279p-twelve": {"id": 7903, "name": "q279p-twelve", "subnet_access": "[12]", "can_write": 1},
    "jen-q279p-none": {"id": 7904, "name": "q279p-none", "subnet_access": "[]", "can_write": 1},
}

#: what the module's leases and reservations carry in their identifiers: a DUID or a MAC over 02:79 (Q279; the DUIDs also carry ab:cd, so that a test of letter case has letters to fold), which no other module of this suite uses
MINE = "0279"
EXTRA = []  # (address, kind) of every lease a test added: deleted after the test
ADDED = []  # (subnet, identifier type name, identifier hex) of every reservation a test may have added: deleted after the test
AUDITS = []  # (action, entity, details) the stand-in `audit` was given


def duid(n) -> str:
    return f"00:03:00:01:02:79:ab:cd:00:{n:02x}"


def duid_hex(n) -> str:
    return duid(n).replace(":", "").upper()


def ask(command, arguments=None, url=None):
    """One command to the daemon by plain HTTP, Kea's own reply: what the TEST asks, nothing of Jen's client in between."""
    body = {"command": command}
    if arguments is not None:
        body["arguments"] = arguments
    request = urllib.request.Request(  # nosec B310 - the compat job's own loopback daemon
        url or URL6, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}
    )
    if USER:
        request.add_header("Authorization", "Basic " + base64.b64encode(f"{USER}:{PASS}".encode()).decode())
    with urllib.request.urlopen(request, timeout=60) as response:  # nosec B310
        reply = json.loads(response.read())
    return reply[0] if isinstance(reply, list) else reply


def add_lease(n, address, subnet, kind="IA_NA", url=None, **extra):
    """Add one lease through Kea, registered for deletion after the test. `extra` is Kea's own argument names."""
    arguments = {
        "ip-address": address,
        "subnet-id": subnet,
        "duid": duid(n),
        "iaid": n,
        "type": kind,
        "valid-lft": 3600,
    }
    arguments.update(extra)
    EXTRA.append((address, kind, url or URL6))
    reply = ask("lease6-add", arguments, url=url)
    assert reply.get("result") == 0, (address, reply.get("text"))


def add_reservation(subnet, id_name, hexed, hostname="", addresses=()):
    """Add one reservation through Kea's own `reservation-add` (the hosts database), registered for deletion after the test."""
    ADDED.append((subnet, id_name, hexed))
    reservation = {"subnet-id": subnet, id_name: hexed, "hostname": hostname, "ip-addresses": list(addresses)}
    reply = ask("reservation-add", {"reservation": reservation, "operation-target": "database"})
    assert reply.get("result") == 0, (hexed, reply.get("text"))


def kea_get(subnet, id_name, hexed, url=None, target="database") -> dict:
    """`reservation-get` asked by the test (of the hosts database, or of the file's reservations when `target` is None)."""
    arguments = {"subnet-id": subnet, "identifier-type": id_name, "identifier": hexed}
    if target:
        arguments["operation-target"] = target
    return ask("reservation-get", arguments, url=url)


def kea_leases(url=None) -> list:
    reply = ask("lease6-get-all", url=url)
    assert reply.get("result") in (0, 3), reply.get("text")
    return list((reply.get("arguments") or {}).get("leases") or [])


def kea_database_reservations() -> list:
    """Every reservation of kea-dhcp6's hosts DATABASE as the test walks it itself (source 1 alone, as test_reservations6.py does)."""
    out = []
    arguments = {"limit": 100, "from": 0, "source-index": 1}
    for _ in range(200):
        reply = ask("reservation-get-page", dict(arguments))
        if reply.get("result") == 3:
            break
        assert reply.get("result") == 0, reply.get("text")
        hosts = reply["arguments"]["hosts"]
        if not hosts:
            break
        out.extend(hosts)
        following = reply["arguments"]["next"]
        arguments = {**arguments, "from": following["from"], "source-index": following["source-index"]}
    return out


def kea_file_reservations(url=None) -> dict:
    """`{subnet id: [reservation objects]}` of kea-dhcp6's own `config-get`: the reservations of its configuration file."""
    reply = ask("config-get", url=url)
    assert reply.get("result") == 0, reply.get("text")
    return {s["id"]: list(s.get("reservations") or []) for s in reply["arguments"]["Dhcp6"]["subnet6"]}


def delete_ours():
    """Everything of this module in the daemons, found by what it carries, and whatever a test registered."""
    while EXTRA:
        address, kind, url = EXTRA.pop()
        with contextlib.suppress(Exception):
            ask("lease6-del", {"ip-address": address, "type": kind}, url=url)
    while ADDED:
        subnet, id_name, hexed = ADDED.pop()
        with contextlib.suppress(Exception):
            ask(
                "reservation-del",
                {"subnet-id": subnet, "identifier-type": id_name, "identifier": hexed, "operation-target": "database"},
            )
    if LEASE_FILE_RUN or NO_HOOK_RUN or not URL6:
        return
    with contextlib.suppress(Exception):
        for raw in kea_database_reservations():
            name = next((n for n in ("duid", "hw-address") if n in raw), "")
            if name and MINE in raw[name].replace(":", "").lower():
                ask(
                    "reservation-del",
                    {
                        "subnet-id": raw["subnet-id"],
                        "identifier-type": name,
                        "identifier": raw[name],
                        "operation-target": "database",
                    },
                )


def forget():
    """What Jen kept of kea-dhcp6: its configuration, its leases, its probes."""
    api_engine6.SNAPSHOT6.drop()
    host6.drop6()
    kea_store.drop_reservations6()
    kea_svc._HEALTH_CACHE.clear()


class NoJenDatabase:
    """The stand-in for Jen's own database (see the module's note): takes every statement, finds no row."""

    def cursor(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, *args, **kwargs):
        return 0

    def fetchone(self):
        return None

    def fetchall(self):
        return []

    def commit(self):
        return None


@contextlib.contextmanager
def no_jen_database():
    yield NoJenDatabase()


def key_of(headers):
    token = (headers.get("Authorization") or "")[len("Bearer ") :].strip()
    row = KEYS.get(token)
    return dict(row) if row else None


@pytest.fixture(scope="module", autouse=True)
def jen_at_kea6():
    """Jen pointed at the compat kea-dhcp6 and nothing else: direct mode, the one server, `[kea6_db]` blank (so the engines are the API ones), the IPv6 subnets and their
    pairs, and the four stand-ins of the module's note. The write functions send to dhcp6 with no server (`kea_command(..., server=None)`), which is the `[kea6]` globals."""
    names = (
        "KEA_CONNECTION_MODE",
        "KEA_SERVERS",
        "SUBNET_MAP",
        "SUBNET6_MAP",
        "KEA6_API_URL",
        "KEA6_API_USER",
        "KEA6_API_PASS",
        "KEA6_API_WITHHELD",
        "KEA6_DB_HOST",
        "KEA6_DB_HOLDS_HOSTS",
        "KEA6_DB_HOLDS_LEASES",
        "KEA6_DB_WITHHELD",
        "KEA6_DB_PORT",
        "KEA6_DB_USER",
        "KEA6_DB_PASS",
        "KEA6_DB_NAME",
        "KEA6_DB_SSL_CA",
        "KEA_DB_HOST",
        "KEA_DB_PORT",
        "KEA_DB_USER",
        "KEA_DB_PASS",
        "KEA_DB_NAME",
        "KEA_DB_SSL_CA",
    )
    saved = {name: getattr(extensions, name, None) for name in names}
    real_server = kea_svc.get_active_kea_server
    real_enabled = kea6_svc.is_ipv6_enabled
    real_auth, real_audit = api_routes._api_auth, api_routes.audit
    import jen.models.db as jen_models_db

    real_jen_db = jen_models_db.jen_db
    extensions.KEA_CONNECTION_MODE = "direct"
    extensions.KEA_SERVERS = [SERVER]
    extensions.SUBNET_MAP = {k: dict(v) for k, v in V4.items()}
    extensions.SUBNET6_MAP = {k: dict(v) for k, v in V6.items()}
    extensions.KEA6_API_URL, extensions.KEA6_API_USER, extensions.KEA6_API_PASS = URL6, USER, PASS
    extensions.KEA6_API_WITHHELD = ""
    extensions.KEA6_DB_HOST, extensions.KEA6_DB_HOLDS_HOSTS, extensions.KEA6_DB_HOLDS_LEASES = "", True, True
    extensions.KEA6_DB_WITHHELD = ""
    kea_svc.get_active_kea_server = lambda: SERVER
    kea6_svc.is_ipv6_enabled = lambda: True
    api_routes._api_auth = lambda: key_of(__import__("flask").request.headers)
    api_routes.audit = lambda action, entity, details="": AUDITS.append((action, entity, details))
    jen_models_db.jen_db = no_jen_database
    forget()
    try:
        delete_ours()
        yield
    finally:
        try:
            delete_ours()
        finally:
            kea_svc.get_active_kea_server = real_server
            kea6_svc.is_ipv6_enabled = real_enabled
            api_routes._api_auth, api_routes.audit = real_auth, real_audit
            jen_models_db.jen_db = real_jen_db
            for name, value in saved.items():
                setattr(extensions, name, value)
            forget()


@pytest.fixture(autouse=True)
def _after_each():
    """A test's leases and reservations go after the test, on a pass and on a failure, and Jen's reading of Kea is forgotten both before and after."""
    forget()
    del AUDITS[:]
    yield
    try:
        delete_ours()
    finally:
        forget()


@pytest.fixture(scope="module")
def client(jen_at_kea6):
    app = Flask("q279p-api6")
    app.config["TESTING"] = True
    app.register_blueprint(api_routes.bp)
    return app.test_client()


def call(client, method, path, key="jen-q279p-all-rw", body=None):
    """`(status, JSON body)` of one request. Jen's caches are dropped first: a lease or a reservation the test put in the daemon is read, not remembered."""
    forget()
    headers = {"Authorization": f"Bearer {key}"} if key else {}
    reply = client.open(path, method=method, headers=headers, json=body)
    return reply.status_code, reply.get_json()


def point_at(monkeypatch, url):
    """Jen's kea-dhcp6 address for one test: the server's and the `[kea6]` one the write functions use."""
    monkeypatch.setitem(SERVER, "api6_url", url)
    monkeypatch.setattr(extensions, "KEA6_API_URL", url)
    forget()


def closed_port_url() -> str:
    with socket.socket() as hold:
        hold.bind(("127.0.0.1", 0))
        return f"http://127.0.0.1:{hold.getsockname()[1]}/"


# ── the leg's database daemon: every route against what the daemon holds ────────────────────────────────────────────────────────────────────


@needs_database
class TestTheRoutesOnTheLegsDaemon:
    def seed(self):
        add_lease(1, "2001:db8:1::7901", 1, hostname="q279p-one")
        add_lease(1, "2001:db8:8000:7900::", 1, kind="IA_PD", **{"prefix-len": 56})
        add_lease(2, "2001:db8:2::7902", 2)
        add_lease(3, "2001:db8:3::7903", 3, hostname="q279p-three")

    def test_subnets6_lists_the_daemons_subnets_with_the_counts_the_daemon_holds(self, client):
        self.seed()
        add_reservation(1, "duid", duid_hex(11), "q279p-res-one", ["2001:db8:1::7911"])
        status, body = call(client, "GET", "/api/v1/subnets6")
        assert status == 200, body
        assert body["count"] == 3 and [s["id"] for s in body["subnets"]] == sorted(s["id"] for s in body["subnets"])
        by_id = {s["id"]: s for s in body["subnets"]}
        assert {i: (s["name"], s["cidr"], s["paired_subnet4_id"]) for i, s in by_id.items()} == {
            i: (v["name"], v["cidr"], v["paired_subnet4_id"]) for i, v in V6.items()
        }
        # the counts are the daemon's own: its current leases per subnet (the daemon's `lease6-get-all`), its reservations per subnet (file plus database)
        leases = {1: 0, 2: 0, 3: 0}
        for lease in kea_leases():
            if lease.get("state", 0) == 0 and lease["subnet-id"] in leases:
                leases[lease["subnet-id"]] += 1
        assert {i: s["active"] for i, s in by_id.items()} == leases, body
        reserved = {i: len(rows) for i, rows in kea_file_reservations().items()}
        for raw in kea_database_reservations():
            reserved[raw["subnet-id"]] = reserved.get(raw["subnet-id"], 0) + 1
        assert {i: s["reserved"] for i, s in by_id.items()} == {i: reserved.get(i, 0) for i in V6}, body
        assert all(s["not_read"] == [] for s in by_id.values()), body

    def test_the_capacity_of_a_pool_is_the_daemons_own_total(self, client):
        status, body = call(client, "GET", "/api/v1/subnets6")
        assert status == 200, body
        statistics = ask("statistic-get-all")["arguments"]
        by_id = {s["id"]: s for s in body["subnets"]}
        for subnet, card in by_id.items():
            if card.get("na_capacity") is not None:
                assert card["na_capacity"] == statistics[f"subnet[{subnet}].total-nas"][0][0], card
            if card.get("pd_capacity") is not None:
                assert card["pd_capacity"] == statistics[f"subnet[{subnet}].total-pds"][0][0], card
        assert any(card.get("na_capacity") for card in by_id.values()), (
            "at least one pool of the daemon is of a finite size"
        )

    def test_leases6_lists_the_current_leases_the_daemon_holds(self, client):
        self.seed()
        status, body = call(client, "GET", "/api/v1/leases6?search=" + MINE)
        assert status == 200, body
        mine = {row["address"]: row for row in body["leases"]}
        assert set(mine) == {"2001:db8:1::7901", "2001:db8:8000:7900::", "2001:db8:2::7902", "2001:db8:3::7903"}, body
        assert body["total"] == 4 == body["count"]
        one = mine["2001:db8:1::7901"]
        held = ask("lease6-get", {"ip-address": "2001:db8:1::7901", "type": "IA_NA"})["arguments"]
        assert one["duid"] == held["duid"].replace(":", "").upper() == duid_hex(1)
        assert (one["lease_type"], one["iaid"], one["subnet_id"], one["subnet_name"]) == ("IA_NA", 1, 1, "compat6-one")
        assert one["hostname"] == "q279p-one" and one["valid_lifetime"] == held["valid-lft"] == 3600
        assert one["expired"] is False and one["obtained"] and one["expires"]
        prefix = mine["2001:db8:8000:7900::"]
        assert (prefix["lease_type"], prefix["prefix_len"]) == ("IA_PD", 56)
        # the filters: type, subnet by id and by name, a page of one and the next page
        _, pd = call(client, "GET", "/api/v1/leases6?type=pd&search=" + MINE)
        assert [row["address"] for row in pd["leases"]] == ["2001:db8:8000:7900::"]
        _, by_name = call(client, "GET", "/api/v1/leases6?subnet=compat6-two&search=" + MINE)
        assert [row["address"] for row in by_name["leases"]] == ["2001:db8:2::7902"]
        _, by_id = call(client, "GET", "/api/v1/leases6?subnet=3&search=" + MINE)
        assert [row["address"] for row in by_id["leases"]] == ["2001:db8:3::7903"]
        _, first = call(client, "GET", "/api/v1/leases6?limit=1&page=1&search=" + MINE)
        _, second = call(client, "GET", "/api/v1/leases6?limit=1&page=2&search=" + MINE)
        assert first["count"] == second["count"] == 1 and first["total"] == second["total"] == 4
        assert first["leases"][0]["address"] != second["leases"][0]["address"]
        assert call(client, "GET", "/api/v1/leases6?subnet=nowhere")[0] == 400
        assert call(client, "GET", "/api/v1/leases6?type=ta")[0] == 400

    def test_a_lease_that_is_past_its_end_is_listed_only_when_asked_for(self, client):
        import time

        add_lease(4, "2001:db8:3::7904", 3, **{"valid-lft": 3600, "expire": int(time.time()) - 600})
        _, plain = call(client, "GET", "/api/v1/leases6?search=" + MINE)
        assert "2001:db8:3::7904" not in [row["address"] for row in plain["leases"]]
        _, all_of_them = call(client, "GET", "/api/v1/leases6?expired=1&search=" + MINE)
        row = next(r for r in all_of_them["leases"] if r["address"] == "2001:db8:3::7904")
        assert row["expired"] is True

    def test_leases6_of_one_duid(self, client):
        self.seed()
        status, body = call(client, "GET", "/api/v1/leases6/" + duid(1))
        assert status == 200, body
        assert body["duid"] == duid_hex(1)
        assert {row["address"] for row in body["leases"]} == {"2001:db8:1::7901", "2001:db8:8000:7900::"}
        # the DUID in the other spellings a person types, and one nothing holds
        assert call(client, "GET", "/api/v1/leases6/" + duid_hex(1).lower())[1]["duid"] == duid_hex(1)
        assert call(client, "GET", "/api/v1/leases6/" + duid(99))[0] == 404
        assert call(client, "GET", "/api/v1/leases6/not-a-duid")[0] == 400

    def test_reservations6_lists_the_file_and_the_database_with_their_sources(self, client):
        add_reservation(1, "duid", duid_hex(11), "q279p-res-one", ["2001:db8:1::7911"])
        add_reservation(3, "hw-address", "02790000000c", "q279p-res-mac", ["2001:db8:3::7912"])
        status, body = call(client, "GET", "/api/v1/reservations6")
        assert status == 200, body
        rows = {row["hostname"]: row for row in body["reservations"]}
        assert {"cfg-printer", "cfg-router", "q279p-res-one", "q279p-res-mac"} <= set(rows), sorted(rows)
        assert rows["cfg-printer"]["source"] == "config" and rows["cfg-printer"]["subnet_id"] == 2
        assert rows["cfg-router"]["addresses"] == ["2001:db8:2::11", "2001:db8:2::12"]
        assert rows["cfg-router"]["prefixes"] == ["2001:db8:9000::/56"]
        one = rows["q279p-res-one"]
        assert one["source"] == "database" and one["subnet_id"] == 1 and one["subnet_name"] == "compat6-one"
        assert (one["identifier_type"], one["identifier"]) == ("duid", duid(11))
        assert one["key"] == reservation_key6(1, "duid", duid_hex(11).lower()) and one["addresses"] == [
            "2001:db8:1::7911"
        ]
        assert "raw" not in one
        assert body["total"] == body["count"] == len(body["reservations"])
        # a filter by subnet and a search
        _, in_two = call(client, "GET", "/api/v1/reservations6?subnet=2")
        assert {row["hostname"] for row in in_two["reservations"]} >= {"cfg-printer", "cfg-router"}
        assert all(row["subnet_id"] == 2 for row in in_two["reservations"])
        _, found = call(client, "GET", "/api/v1/reservations6?search=q279p-res-mac")
        assert [row["hostname"] for row in found["reservations"]] == ["q279p-res-mac"]

    def test_a_reservation_posted_is_the_daemons_and_deleted_it_is_gone(self, client):
        new = {
            "subnet_id": 1,
            "identifier_type": "duid",
            "identifier": duid(21),
            "hostname": "q279p-posted",
            "addresses": ["2001:db8:1::7921"],
            "prefixes": ["2001:db8:8000:7a00::/56"],
        }
        ADDED.append((1, "duid", duid_hex(21).lower()))
        status, body = call(client, "POST", "/api/v1/reservations6", body=new)
        assert status == 201, body
        key = reservation_key6(1, "duid", duid_hex(21).lower())
        assert body["key"] == key and body["source"] == "database" and body["subnet_id"] == 1
        assert body["addresses"] == ["2001:db8:1::7921"] and body["prefixes"] == ["2001:db8:8000:7a00::/56"]
        # the daemon's own answers
        held = kea_get(1, "duid", duid_hex(21).lower())
        assert held["result"] == 0, held
        host = held["arguments"]
        assert host["hostname"] == "q279p-posted" and host["ip-addresses"] == ["2001:db8:1::7921"]
        assert host["prefixes"] == ["2001:db8:8000:7a00::/56"]
        assert any(r.get("duid", "").replace(":", "").upper() == duid_hex(21) for r in kea_database_reservations()), (
            "the hosts database walk shows it"
        )
        # the list shows it, the audit has it
        _, listed = call(client, "GET", "/api/v1/reservations6")
        assert key in [row["key"] for row in listed["reservations"]]
        assert [a[0] for a in AUDITS] == ["ADD_RESERVATION6"] and "[api-key:q279p-all-rw]" in AUDITS[0][2]
        # delete it
        status, gone = call(client, "DELETE", "/api/v1/reservations6/" + key)
        assert status == 200 and gone == {"deleted": key}, gone
        assert kea_get(1, "duid", duid_hex(21).lower())["result"] == 3
        _, after = call(client, "GET", "/api/v1/reservations6")
        assert key not in [row["key"] for row in after["reservations"]]
        assert [a[0] for a in AUDITS] == ["ADD_RESERVATION6", "DELETE_RESERVATION6"]
        # one answer for one that is not there
        status, again = call(client, "DELETE", "/api/v1/reservations6/" + key)
        assert status == 404 and "No reservation" in again["error"]

    def test_a_client_the_file_reserves_is_refused_and_the_daemon_is_not_written(self, client):
        before = ask("reservation-get-page", {"limit": 100, "from": 0, "source-index": 1})
        taken = {
            "subnet_id": 2,
            "identifier_type": "duid",
            "identifier": "00:03:00:01:02:bb:00:00:00:01",
            "hostname": "q279p-taken",
            "addresses": ["2001:db8:2::7931"],
        }
        status, body = call(client, "POST", "/api/v1/reservations6", body=taken)
        assert status == 409 and body["error"], body
        assert kea_get(2, "duid", "0003000102bb00000001")["result"] == 3, "nothing was written to the database"
        assert ask("reservation-get-page", {"limit": 100, "from": 0, "source-index": 1}) == before
        assert call(client, "POST", "/api/v1/reservations6", body={**taken, "addresses": ["2001:db8:9::1"]})[0] == 400
        assert [a for a in AUDITS if a[0] == "ADD_RESERVATION6"] == []

    def test_a_key_that_reads_only_cannot_write_and_a_request_with_no_key_is_refused(self, client):
        new = {"subnet_id": 1, "identifier_type": "duid", "identifier": duid(22), "addresses": ["2001:db8:1::7922"]}
        ADDED.append((1, "duid", duid_hex(22).lower()))
        assert call(client, "POST", "/api/v1/reservations6", key="jen-q279p-all-ro", body=new)[0] == 403
        assert call(client, "POST", "/api/v1/reservations6", key="jen-q279p-nonsense", body=new)[0] == 401
        assert call(client, "GET", "/api/v1/reservations6", key=None)[0] == 401
        assert kea_get(1, "duid", duid_hex(22).lower())["result"] == 3

    def test_a_key_limited_to_one_ipv4_subnet_sees_only_the_ipv6_subnet_paired_with_it(self, client):
        self.seed()
        add_reservation(1, "duid", duid_hex(11), "q279p-res-one", ["2001:db8:1::7911"])
        key = "jen-q279p-twelve"
        status, subnets = call(client, "GET", "/api/v1/subnets6", key=key)
        assert status == 200 and [s["id"] for s in subnets["subnets"]] == [2], subnets
        _, leases = call(client, "GET", "/api/v1/leases6?search=" + MINE, key=key)
        assert [row["address"] for row in leases["leases"]] == ["2001:db8:2::7902"] and leases["total"] == 1
        _, reservations = call(client, "GET", "/api/v1/reservations6", key=key)
        assert {row["hostname"] for row in reservations["reservations"]} == {"cfg-printer", "cfg-router"}
        # a lease of a subnet the key may not see answers as one that is not there; a subnet it may not see is as one that does not exist
        assert call(client, "GET", "/api/v1/leases6/" + duid(1), key=key)[0] == 404
        assert call(client, "GET", "/api/v1/leases6?subnet=1", key=key)[0] == 400
        new = {"subnet_id": 1, "identifier_type": "duid", "identifier": duid(23), "addresses": ["2001:db8:1::7923"]}
        ADDED.append((1, "duid", duid_hex(23).lower()))
        refused = call(client, "POST", "/api/v1/reservations6", key=key, body=new)
        assert refused[0] in (400, 404), refused
        assert kea_get(1, "duid", duid_hex(23).lower())["result"] == 3
        mine_key = reservation_key6(1, "duid", duid_hex(11).lower())
        assert call(client, "DELETE", "/api/v1/reservations6/" + mine_key, key=key)[0] == 404
        assert kea_get(1, "duid", duid_hex(11).lower())["result"] == 0, (
            "the reservation the key could not see is still there"
        )
        # a key with no subnet at all sees no IPv6 subnet
        _, none = call(client, "GET", "/api/v1/subnets6", key="jen-q279p-none")
        assert none["subnets"] == [] and none["count"] == 0


# ── a daemon that does not answer ───────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestARoutesDaemonThatDoesNotAnswer:
    def test_every_read_of_a_lease_or_a_reservation_is_a_503_with_a_sentence_and_never_a_200(self, client, monkeypatch):
        point_at(monkeypatch, closed_port_url())
        for path in ("/api/v1/leases6", "/api/v1/leases6/" + duid(1), "/api/v1/reservations6"):
            status, body = call(client, "GET", path)
            assert status == 503, (path, status, body)
            assert body["error"].strip() and "Traceback" not in body["error"], (path, body)
            assert USER not in body["error"] or not USER, "the sentence carries no credential"
            assert PASS not in body["error"] or not PASS, "the sentence carries no credential"

    def test_the_subnets_are_listed_and_what_was_not_read_is_null_with_its_reason(self, client, monkeypatch):
        point_at(monkeypatch, closed_port_url())
        status, body = call(client, "GET", "/api/v1/subnets6")
        assert status == 200 and body["count"] == 3, body
        for card in body["subnets"]:
            assert card["active"] is None and card["reserved"] is None, card
            assert card["not_read"] and all(sentence.strip() for sentence in card["not_read"]), card

    def test_a_write_is_refused_and_says_why(self, client, monkeypatch):
        point_at(monkeypatch, closed_port_url())
        new = {"subnet_id": 1, "identifier_type": "duid", "identifier": duid(24), "addresses": ["2001:db8:1::7924"]}
        status, body = call(client, "POST", "/api/v1/reservations6", body=new)
        assert status == 503 and body["error"].strip(), body
        assert [a for a in AUDITS if a[0] == "ADD_RESERVATION6"] == []
        status, body = call(
            client, "DELETE", "/api/v1/reservations6/" + reservation_key6(1, "duid", duid_hex(24).lower())
        )
        assert status in (404, 503) and body["error"].strip(), body


# ── the daemon with no hosts database: the lease file ───────────────────────────────────────────────────────────────────────────────────────


@pytest.fixture
def at_the_lease_file_daemon(kea6f, monkeypatch):
    """Jen pointed at the leg's SECOND daemon (a lease file, the lease commands loaded, no hosts database) for one test."""
    point_at(monkeypatch, kea6f)
    monkeypatch.setattr(extensions, "KEA6_DB_HOST", "")
    return kea6f


class TestTheRoutesOnAKeaDhcp6OnALeaseFile:
    def test_the_leases_and_the_files_reservations_are_what_the_routes_answer(self, client, at_the_lease_file_daemon):
        url = at_the_lease_file_daemon
        add_lease(5, "2001:db8:3::7905", 3, url=url, hostname="q279p-filed")
        status, leases = call(client, "GET", "/api/v1/leases6?search=" + MINE)
        assert status == 200 and [row["address"] for row in leases["leases"]] == ["2001:db8:3::7905"], leases
        assert leases["leases"][0]["duid"] == duid_hex(5) and leases["leases"][0]["hostname"] == "q279p-filed"
        status, reservations = call(client, "GET", "/api/v1/reservations6")
        assert status == 200, reservations
        assert {row["key"] for row in reservations["reservations"]} == {
            reservation_key6(2, "duid", "0003000102bb00000001"),
            reservation_key6(2, "hw-address", "02bb00000002"),
        }
        assert {row["source"] for row in reservations["reservations"]} == {"config"}
        status, subnets = call(client, "GET", "/api/v1/subnets6")
        assert status == 200, subnets
        assert {s["id"]: s["reserved"] for s in subnets["subnets"]} == {1: 0, 2: 2, 3: 0}
        assert {s["id"]: s["active"] for s in subnets["subnets"]}[3] >= 1

    def test_a_reservation_has_no_place_to_go_and_the_route_says_so_and_adds_nothing(
        self, client, at_the_lease_file_daemon
    ):
        """A daemon with no hosts database keeps new reservations in its configuration file, which Jen changes over SSH: this compat job has no SSH to a Kea host, so the sentence is the one a
        Jen with no SSH setup gives."""
        url = at_the_lease_file_daemon
        new = {"subnet_id": 1, "identifier_type": "duid", "identifier": duid(25), "addresses": ["2001:db8:1::7925"]}
        status, body = call(client, "POST", "/api/v1/reservations6", body=new)
        assert status == 409 and host6_writes.NO_FILE_WRITE6 in body["error"], body
        assert kea_get(1, "duid", duid_hex(25).lower(), url=url, target=None)["result"] == 3
        assert [a for a in AUDITS if a[0] == "ADD_RESERVATION6"] == []

    def test_a_reservation_of_the_file_is_not_deleted_through_the_route(self, client, at_the_lease_file_daemon):
        url = at_the_lease_file_daemon
        status, body = call(
            client, "DELETE", "/api/v1/reservations6/" + reservation_key6(2, "duid", "0003000102bb00000001")
        )
        assert status != 200 and body["error"].strip(), (status, body)
        assert kea_get(2, "duid", "0003000102bb00000001", url=url, target=None)["result"] == 0, (
            "the daemon still has it"
        )
        assert [a for a in AUDITS if a[0] == "DELETE_RESERVATION6"] == []


# ── the daemon with no hook library at all ──────────────────────────────────────────────────────────────────────────────────────────────────


@pytest.fixture
def at_the_daemon_with_no_hooks(kea6n, monkeypatch):
    """Jen pointed at the THIRD daemon of the leg (no hook library at all, a lease file, no hosts database) for one test."""
    point_at(monkeypatch, kea6n)
    monkeypatch.setattr(extensions, "KEA6_DB_HOST", "")
    return kea6n


class TestTheRoutesOnAKeaDhcp6WithNoHookLibrary:
    def test_the_lease_routes_are_a_503_that_names_the_missing_hook(self, client, at_the_daemon_with_no_hooks):
        sentence = api_engine6.NO_HOOK.format(server=SERVER["name"])
        for path in ("/api/v1/leases6", "/api/v1/leases6/" + duid(1)):
            status, body = call(client, "GET", path)
            assert status == 503 and body["error"] == sentence, (path, status, body)
            assert "libdhcp_lease_cmds.so" in body["error"]

    def test_the_files_reservations_are_what_the_route_answers(self, client, at_the_daemon_with_no_hooks):
        status, body = call(client, "GET", "/api/v1/reservations6")
        assert status == 200, body
        assert {row["key"] for row in body["reservations"]} == {
            reservation_key6(2, "duid", "0003000102bb00000001"),
            reservation_key6(2, "hw-address", "02bb00000002"),
        }
        assert {row["source"] for row in body["reservations"]} == {"config"}

    def test_the_subnets_are_listed_and_the_lease_count_says_why_it_was_not_read(
        self, client, at_the_daemon_with_no_hooks
    ):
        status, body = call(client, "GET", "/api/v1/subnets6")
        assert status == 200 and body["count"] == 3, body
        for card in body["subnets"]:
            assert card["active"] is None, card
            assert api_engine6.NO_HOOK.format(server=SERVER["name"]) in card["not_read"], card
        assert {s["id"]: s["reserved"] for s in body["subnets"]} == {1: 0, 2: 2, 3: 0}

    def test_a_reservation_has_no_place_to_go_here_either(self, client, at_the_daemon_with_no_hooks):
        new = {"subnet_id": 1, "identifier_type": "duid", "identifier": duid(26), "addresses": ["2001:db8:1::7926"]}
        status, body = call(client, "POST", "/api/v1/reservations6", body=new)
        assert status == 409 and host6_writes.NO_FILE_WRITE6 in body["error"], body
        # no `host_cmds` here: `reservation-get` answers result 2, so the witness is the daemon's own `config-get`
        assert not [r for r in kea_file_reservations(url=at_the_daemon_with_no_hooks)[1] if "duid" in r]

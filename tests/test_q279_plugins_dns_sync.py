# ruff: noqa: F811 - the fixtures `tables`, `adguard` and `ds_tables` are imported from earlier tests and asked for by name
"""
tests/test_q279_plugins_dns_sync.py
───────────────────────────────────
Q279 (7.4.0-beta.2), Jen's side of DNS Sync 1.3.0: the BUNDLED copy, run against the real database driver, the real `jen.plugin_api` over
Kea's own tables (IPv4 and IPv6) and real local HTTP servers.

  TestTheSwitchOffIsTheLastReleasesRequests   with "Publish IPv6 (AAAA) records" off DNS Sync sends the requests 1.2.1 sent, to both providers, byte for byte
  TestAaaaRecords                             the switch on: A and AAAA written, a second sync writes nothing, a lease that went removes only its own AAAA,
                                              a foreign AAAA is never touched, the switch off removes what Jen wrote, IA_PD and IA_TA never, the pair of the subnet
  TestAFailedSourceNamesItself                (BU2) each source of the two families that cannot be read stops the sync, removes nothing and is named
  TestA200ThatIsNotTheServersList             (BU17) both providers: a 200 that is not the list is a failed read, the real empty list is an empty server
  TestIpv6OffInJen                            the switch on and IPv6 off: no IPv6 source is read, the AAAA records stay, the note says so
  TestTheMigrations                           the ledger's four statements and the switch's one: twice, interrupted after each, with rows from before
  TestALedgerWriteThatFails                   a write the database refuses is a failed sync with its sentence, not a log line

STAND-INS, named where used: the DNS servers are real local HTTP servers that speak the endpoints DNS Sync calls (`AdGuard6`, `PiHole`: the real AdGuard
Home was measured by lane F of Q279, `pass/q279/f/FACTS.md`; a real Pi-hole was never available, so `PiHole` is BUILT FROM DOCUMENTATION); Kea is its own
tables in the test database read through the door's SQL engine (no kea-dhcp6 and no kea-dhcp4 is asked: with no Kea server configured there is no file
to miss). The database, the driver, `jen.plugin_api` and the plugin's own code are real.
"""

import importlib.util
import json
import os
import sys
import time
import urllib.parse
from pathlib import Path

import pymysql
import pytest

from jen import extensions
from jen.services import kea_store
from jen.services import plugins as plugins_svc
from jen.services.kea_store import host6
from jen.services.kea_store.model import StoreUnavailable
from tests.test_q271 import NET_A, SUBNET_A, SUBNET_B, tables  # noqa: F401
from tests.test_q272_plugins import (  # noqa: F401
    AdGuard,
    Dns,
    _all,
    _connect,
    _exec,
    _load,
    _one,
    adguard,
    serve,
)

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = json.loads((ROOT / "plugins" / "dns-sync" / "manifest.json").read_text(encoding="utf-8"))
JSON_TYPE = {"Content-Type": "application/json"}
SCOPE_A = f"[{SUBNET_A}]"

# IPv6 subnets of this file (their own numbering): A is paired with the IPv4 subnet A, B with the IPv4 subnet B, U has no pair
S6_A, S6_B, S6_U = 2791, 2792, 2793
PREFIX_A, PREFIX_B, PREFIX_U = "2001:db8:279:a", "2001:db8:279:b", "2001:db8:279:c"
SUBNET6_MAP = {
    S6_A: {"name": "q279d-a", "cidr": f"{PREFIX_A}::/64", "paired_subnet4_id": SUBNET_A},
    S6_B: {"name": "q279d-b", "cidr": f"{PREFIX_B}::/64", "paired_subnet4_id": SUBNET_B},
    S6_U: {"name": "q279d-u", "cidr": f"{PREFIX_U}::/64", "paired_subnet4_id": None},
}
DUID_ONE = "000300012790000000a1"
DUID_TWO = "000300012790000000a2"
DUID_RES = "000300012790000000a3"
DUID_FAR = "000300012790000000a4"

V4_WORLD = {"one-a": f"{NET_A}.10", "res-a": f"{NET_A}.50"}
V6_WORLD = {"one-a": f"{PREFIX_A}::10", "res-a": f"{PREFIX_A}::50", "v6only": f"{PREFIX_A}::30"}


# ── the stand-ins ─────────────────────────────────────────────────────────────


class AdGuard6(AdGuard):
    """AdGuard Home as `tests/test_q272_plugins.AdGuard` answers it, with one more knob: `list_answer` replaces the answer to
    `GET /control/rewrite/list` with (status, headers, body bytes), to say what a proxy, a login page or an error looks like."""

    def __init__(self):
        super().__init__()
        self.list_answer = None

    def answer(self, request):
        if self.list_answer is not None and request["method"] == "GET" and request["path"] == "/control/rewrite/list":
            return self.list_answer
        return super().answer(request)

    def writes(self):
        return [r for r in self.log if r["method"] != "GET"]


@pytest.fixture
def adguard6():
    fake = AdGuard6()
    with serve(fake.answer) as served:
        fake.served = served
        yield fake


class PiHole:
    """STAND-IN for Pi-hole 6, BUILT FROM DOCUMENTATION (the plugin's own docstring quotes the OpenAPI source it sends by): `POST /api/auth`,
    `GET /api/config/dns/hosts`, `PUT` and `DELETE /api/config/dns/hosts/<url-encoded "ip name">`, `DELETE /api/auth`. `hosts_answer` replaces
    the answer to the list with (status, headers, body bytes). Never run against a real Pi-hole."""

    PREFIX = "/api/config/dns/hosts/"

    def __init__(self):
        self.hosts = []
        self.hosts_answer = None
        self.served = None

    def answer(self, request):
        method, path = request["method"], request["path"]
        if (method, path) == ("POST", "/api/auth"):
            body = {"session": {"valid": True, "sid": "SYNTHETIC_TEST_SECRET", "message": "ok", "validity": 1800}}
            return 200, JSON_TYPE, json.dumps(body).encode()
        if (method, path) == ("DELETE", "/api/auth"):
            return 204, {}, b""
        if (method, path) == ("GET", "/api/config/dns/hosts"):
            if self.hosts_answer is not None:
                return self.hosts_answer
            return 200, JSON_TYPE, json.dumps({"config": {"dns": {"hosts": list(self.hosts)}}, "took": 0.001}).encode()
        if path.startswith(self.PREFIX) and method in ("PUT", "DELETE"):
            line = urllib.parse.unquote(path[len(self.PREFIX) :])
            if method == "PUT":
                if line not in self.hosts:
                    self.hosts.append(line)
                return 201, {}, b""
            if line in self.hosts:
                self.hosts.remove(line)
            return 204, {}, b""
        return 404, {}, b"{}"

    @property
    def log(self):
        return self.served.log

    @property
    def url(self):
        return self.served.url

    def writes(self):
        return [r for r in self.log if r["method"] in ("PUT", "DELETE") and r["path"] != "/api/auth"]


@pytest.fixture
def pihole():
    fake = PiHole()
    with serve(fake.answer) as served:
        fake.served = served
        yield fake


def wire(log):
    """What a server was sent, as comparable text: method, path, the body and the headers that carry a credential or a type."""
    out = []
    for request in log:
        headers = {k: v for k, v in request["headers"].items() if k in ("authorization", "x-ftl-sid", "content-type")}
        body = json.loads(request["body"]) if request["body"] else None
        out.append((request["method"], request["path"], body, sorted(headers.items())))
    return out


# ── the schema and the worlds ────────────────────────────────────────────────

_TOLERATED = {1060, 1061, 1091}  # what `jen.services.plugins.run_plugin_migrations` records as already in effect


def apply_migrations(conn, versions=None):
    """The manifest's migrations in version order, each as the runner treats it: a plain statement, and 1060, 1061 and 1091 are
    already in effect."""
    assert set(plugins_svc._DDL_ALREADY_IN_EFFECT) == _TOLERATED, (
        "the runner's tolerated codes moved: this helper must follow"
    )
    for migration in sorted(MANIFEST["db_migrations"], key=lambda m: m["version"]):
        if versions is not None and migration["version"] not in versions:
            continue
        try:
            _exec(conn, migration["sql"])
        except pymysql.err.MySQLError as e:
            if e.args[0] not in _TOLERATED:
                raise


@pytest.fixture(scope="module")
def ds_tables(app):
    """`ds_targets` and `ds_records` at the manifest's last version, from a clean start; dropped at the end."""
    conn = _connect()
    for table in ("ds_records", "ds_targets"):
        _exec(conn, f"DROP TABLE IF EXISTS {table}")
    apply_migrations(conn)
    yield
    for table in ("ds_records", "ds_targets"):
        _exec(conn, f"DROP TABLE IF EXISTS {table}")
    conn.close()


class Dns6(Dns):
    """The loaded plugin and the rows this test made, with the 1.3.0 switch and ledger family."""

    def add(self, url, sources="leases,reservations", subnet_ids=SCOPE_A, kind="adguard", domain="lan", publish_ipv6=0):
        tid = super().add(url, sources, subnet_ids, kind, domain)
        _exec(self.db, "UPDATE ds_targets SET publish_ipv6=%s WHERE id=%s", (publish_ipv6, tid))
        return tid

    def ledger(self, tid, name, ip, source="lease", family=4):
        _exec(
            self.db,
            "INSERT INTO ds_records (target_id, name, ip, source, family) VALUES (%s, %s, %s, %s, %s)",
            (tid, name, ip, source, family),
        )

    def rows(self, tid):
        return sorted(
            (r["name"], r["family"], r["ip"], r["source"])
            for r in _all(self.db, "SELECT name, family, ip, source FROM ds_records WHERE target_id=%s", (tid,))
        )

    def switch(self, tid, on):
        _exec(self.db, "UPDATE ds_targets SET publish_ipv6=%s WHERE id=%s", (1 if on else 0, tid))

    def target(self, tid):
        return _one(self.db, "SELECT * FROM ds_targets WHERE id=%s", (tid,))


@pytest.fixture
def dns(app, ds_tables):
    conn = _connect()
    found = Dns6(_load("dns-sync"), conn)
    yield found
    for tid in found.targets:
        _exec(conn, "DELETE FROM ds_records WHERE target_id=%s", (tid,))
        _exec(conn, "DELETE FROM ds_targets WHERE id=%s", (tid,))
    conn.close()


def _insert_lease6(db, address, duid, subnet_id, hostname, kind=0, prefix_len=128, mac=None, seconds=3600):
    import ipaddress

    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO lease6 (address, duid, valid_lifetime, expire, subnet_id, pref_lifetime, lease_type, iaid, prefix_len, hostname, "
            "hwaddr, state) VALUES (%s, %s, 7200, FROM_UNIXTIME(%s), %s, 3600, %s, 1, %s, %s, %s, 0)",
            (
                ipaddress.IPv6Address(address).packed,
                bytes.fromhex(duid),
                int(time.time()) + seconds,
                subnet_id,
                kind,
                prefix_len,
                hostname or None,
                bytes.fromhex(mac) if mac else None,
            ),
        )
    db.commit()


def _insert_host6(db, duid, subnet_id, hostname, entries):
    import ipaddress

    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp6_subnet_id, hostname, dhcp6_client_classes) VALUES (%s, 1, %s, %s, '')",
            (bytes.fromhex(duid), subnet_id, hostname),
        )
        host_id = cur.lastrowid
        for address, prefix_len, kind in entries:
            cur.execute(
                "INSERT INTO ipv6_reservations (address, prefix_len, type, dhcp6_iaid, host_id) VALUES (%s, %s, %s, NULL, %s)",
                (ipaddress.IPv6Address(address).packed, prefix_len, kind, host_id),
            )
    db.commit()


def _wipe6(db):
    ids = (S6_A, S6_B, S6_U)
    with db.cursor() as cur:
        cur.execute("DELETE FROM lease6 WHERE subnet_id IN (%s, %s, %s)", ids)
        cur.execute(
            "DELETE r FROM ipv6_reservations r JOIN hosts h ON h.host_id = r.host_id WHERE h.dhcp6_subnet_id IN (%s, %s, %s)",
            ids,
        )
        cur.execute("DELETE FROM hosts WHERE dhcp6_subnet_id IN (%s, %s, %s)", ids)
    db.commit()


@pytest.fixture
def world6(db, monkeypatch, tables):
    """Kea's IPv6 side, in the test database, read by the door's SQL engine, with Jen's switch for IPv6 OFF (a test that wants it on asks
    for `ipv6_flag_on` too). Two subnets paired with the IPv4 subnets of `tables`, one with no pair.

    leases: `one-a` twice (the same client; the lowest address is the record), `v6only`, `res-a` (the lease of the client that also has a
    reservation under that name), an IA_PD, an IA_TA, `lonely` in the unpaired subnet, `far` in subnet B.
    reservations: `res-a` with two addresses (the first is the record)."""
    import jen.models.db as db_mod

    _wipe6(db)
    _insert_lease6(db, f"{PREFIX_A}::20", DUID_ONE, S6_A, "one-a")
    _insert_lease6(db, f"{PREFIX_A}::10", DUID_ONE, S6_A, "one-a")
    _insert_lease6(db, f"{PREFIX_A}::30", DUID_TWO, S6_A, "v6only")
    _insert_lease6(db, f"{PREFIX_A}::51", DUID_RES, S6_A, "res-a")
    _insert_lease6(db, f"{PREFIX_A}:8100::", DUID_ONE, S6_A, "pd-host", kind=2, prefix_len=56)
    _insert_lease6(db, f"{PREFIX_A}::40", DUID_TWO, S6_A, "temp-host", kind=1)
    _insert_lease6(db, f"{PREFIX_U}::10", DUID_FAR, S6_U, "lonely")
    _insert_lease6(db, f"{PREFIX_B}::10", DUID_FAR, S6_B, "far")
    _insert_host6(db, DUID_RES, S6_A, "res-a", [(f"{PREFIX_A}::50", 128, 0), (f"{PREFIX_A}::51", 128, 0)])
    monkeypatch.setattr(db_mod, "get_kea6_db", lambda: db)
    monkeypatch.setattr(db, "close", lambda: None)
    monkeypatch.setattr(extensions, "KEA6_DB_HOST", "db.example")
    monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_LEASES", True)
    monkeypatch.setattr(extensions, "KEA6_DB_HOLDS_HOSTS", True)
    monkeypatch.setattr(extensions, "KEA6_DB_WITHHELD", "")
    monkeypatch.setattr(extensions, "KEA_SERVERS", [])  # no Kea to ask: no configuration file to miss
    monkeypatch.setattr(extensions, "SUBNET6_MAP", dict(SUBNET6_MAP))
    host6.drop6()
    assert kea_store.engine6() == kea_store.SQL
    yield db
    host6.drop6()
    _wipe6(db)


@pytest.fixture
def v6(world6, ipv6_flag_on):
    """`world6` with IPv6 on in Jen."""
    return world6


def dns_names(adguard):
    """The records an AdGuard stand-in holds as `{(name, answer)}`, `lan` taken off."""
    return {(domain[: -len(".lan")], answer) for domain, answer in adguard.rewrites}


def delete_bodies(adguard):
    return sorted((json.loads(r["body"])["domain"], json.loads(r["body"])["answer"]) for r in adguard.deletes())


# ── the switch off is the last release ────────────────────────────────────────

GOLDEN = ROOT / "tests" / "vectors" / "q279_dns_sync_1_2_1_requests.json"


def _plugin_for(dns, record):
    """The bundled plugin; when RECORDING (`Q279_RECORD=1`, `Q279_OLD_DNS_SYNC=<1.2.1 plugin.py>`) the released 1.2.1 file instead."""
    if not record:
        return dns.mod
    path = os.environ["Q279_OLD_DNS_SYNC"]
    spec = importlib.util.spec_from_file_location("q279_dns_sync_old", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["q279_dns_sync_old"] = module
    spec.loader.exec_module(module)
    return module


class TestTheSwitchOffIsTheLastReleasesRequests:
    """`tests/vectors/q279_dns_sync_1_2_1_requests.json` is what DNS Sync 1.2.1 SENT to each server for one world (two syncs), recorded by running that
    release's own file against these stand-ins (`Q279_RECORD=1 Q279_OLD_DNS_SYNC=<its plugin.py>`). 1.3.0 with the switch off sends the same."""

    def _run(self, dns, server, kind):
        record = os.environ.get("Q279_RECORD") == "1"
        dns.mod = _plugin_for(dns, record)
        tid = dns.add(server.url, kind=kind)
        dns.sync(tid)
        first = wire(server.log)
        dns.sync(tid)
        return {"first": first, "second": wire(server.log)[len(first) :], "ledger": dns.rows(tid)}

    def _check(self, name, got):
        if os.environ.get("Q279_RECORD") == "1":
            known = json.loads(GOLDEN.read_text(encoding="utf-8")) if GOLDEN.exists() else {}
            known[name] = json.loads(json.dumps(got))
            GOLDEN.write_text(json.dumps(known, indent=1, sort_keys=True) + "\n", encoding="utf-8")
            return
        known = json.loads(GOLDEN.read_text(encoding="utf-8"))
        assert json.loads(json.dumps(got)) == known[name]

    def test_adguard_home(self, dns, tables, adguard6):
        got = self._run(dns, adguard6, "adguard")
        assert {(m, p) for m, p, _b, _h in map(tuple, got["first"])} >= {("POST", "/control/rewrite/add")}
        assert got["second"] == [("GET", "/control/rewrite/list", None, got["second"][0][3])]
        self._check("adguard", got)

    def test_pihole(self, dns, tables, pihole):
        got = self._run(dns, pihole, "pihole")
        assert any(m == "PUT" for m, _p, _b, _h in map(tuple, got["first"]))
        self._check("pihole", got)

    def test_nothing_of_ipv6_is_asked_with_the_switch_off(self, dns, tables, adguard6, monkeypatch):
        """The switch off and no AAAA record in the ledger: Jen is never asked about IPv6, so a store that raises for it changes nothing."""
        from jen.services import plugin_store

        def asked(*a, **k):
            raise AssertionError("IPv6 was asked about")

        for name in ("leases6", "reservations6", "ipv6_enabled", "subnet6_map"):
            monkeypatch.setattr(plugin_store, name, asked)
        monkeypatch.setattr(dns.mod, "_ipv6_enabled", asked)
        monkeypatch.setattr(dns.mod, "_leases6", asked)
        monkeypatch.setattr(dns.mod, "_reservations6", asked)
        tid = dns.add(adguard6.url)
        dns.sync(tid)
        assert dns_names(adguard6) == {("one-a", V4_WORLD["one-a"]), ("res-a", V4_WORLD["res-a"])}
        assert dns.last_error(tid) in (None, "")


# ── AAAA records ──────────────────────────────────────────────────────────────


class TestAaaaRecords:
    def _on(self, dns, adguard6, **kw):
        return dns.add(adguard6.url, publish_ipv6=1, **kw)

    def test_a_and_aaaa_are_written_then_a_second_sync_writes_nothing(self, dns, v6, adguard6):
        tid = self._on(dns, adguard6)
        dns.sync(tid)
        want = set(V4_WORLD.items()) | set(V6_WORLD.items())
        assert dns_names(adguard6) == want
        assert dns.last_error(tid) in (None, "")
        assert dns.rows(tid) == sorted(
            [(n, 4, ip, "lease" if n == "one-a" else "reservation") for n, ip in V4_WORLD.items()]
            + [
                ("one-a", 6, V6_WORLD["one-a"], "lease"),
                ("res-a", 6, V6_WORLD["res-a"], "reservation"),
                ("v6only", 6, V6_WORLD["v6only"], "lease"),
            ]
        )
        before = len(adguard6.log)
        dns.sync(tid)
        assert [r["method"] for r in adguard6.log[before:]] == ["GET"], "a second sync wrote something"

    def test_the_reservations_first_address_wins_and_the_lowest_lease_address(self, dns, v6, adguard6):
        tid = self._on(dns, adguard6)
        desired, _src, _skipped = dns.mod._desired6_for_target(dns.target(tid))
        assert desired["res-a"] == f"{PREFIX_A}::50", (
            "the reservation's first address is the record, not its second or the client's lease"
        )
        assert desired["one-a"] == f"{PREFIX_A}::10", "the lowest of the lease addresses is the record"

    def test_a_delegated_prefix_a_temporary_address_and_a_subnet_with_no_pair_are_never_records(
        self, dns, v6, adguard6
    ):
        tid = self._on(dns, adguard6, subnet_ids=f"[{SUBNET_A}, {SUBNET_B}]")
        dns.sync(tid)
        names = {n for n, _ip in dns_names(adguard6)}
        assert "pd-host" not in names and "temp-host" not in names and "lonely" not in names
        assert ("far", f"{PREFIX_B}::10") in dns_names(adguard6), (
            "subnet B is paired with the IPv4 subnet B, which this server lists"
        )

    def test_the_scope_is_the_pair_of_the_ipv6_subnet(self, dns, v6, adguard6):
        tid = self._on(dns, adguard6)  # lists the IPv4 subnet A only
        dns.sync(tid)
        assert ("one-a", V6_WORLD["one-a"]) in dns_names(adguard6)
        assert not any(name == "far" for name, _ip in dns_names(adguard6))

    def test_a_lease_that_went_removes_only_its_own_aaaa(self, dns, v6, adguard6):
        tid = self._on(dns, adguard6)
        dns.sync(tid)
        with v6.cursor() as cur:
            cur.execute("DELETE FROM lease6 WHERE hostname=%s", ("v6only",))
        v6.commit()
        adguard6.log.clear()
        dns.sync(tid)
        assert delete_bodies(adguard6) == [("v6only.lan", V6_WORLD["v6only"])]
        assert ("v6only", V6_WORLD["v6only"]) not in dns_names(adguard6)
        assert ("one-a", V4_WORLD["one-a"]) in dns_names(adguard6) and ("one-a", V6_WORLD["one-a"]) in dns_names(
            adguard6
        )

    def test_a_foreign_aaaa_is_never_changed_or_removed(self, dns, v6, adguard6):
        foreign = [("one-a.lan", f"{PREFIX_A}::77"), ("elsewhere.lan", "2001:db8::99")]
        adguard6.rewrites.update(foreign)
        tid = self._on(dns, adguard6)
        dns.sync(tid)
        assert ("one-a", V6_WORLD["one-a"]) in dns_names(adguard6), (
            "Jen wrote its own AAAA record beside the foreign one"
        )
        with v6.cursor() as cur:
            cur.execute("DELETE FROM lease6 WHERE subnet_id=%s", (S6_A,))
        v6.commit()
        dns.sync(tid)  # every lease is gone: every AAAA of Jen's goes
        dns.switch(tid, False)
        dns.sync(tid)
        for pair in foreign:
            assert pair in adguard6.rewrites, f"{pair} was removed"
        assert not any(
            json.loads(r["body"])["answer"] in (f"{PREFIX_A}::77", "2001:db8::99") for r in adguard6.deletes()
        )

    def test_a_foreign_aaaa_of_the_wanted_pair_is_left_and_not_ledgered(self, dns, v6, adguard6):
        adguard6.rewrites.add(("v6only.lan", V6_WORLD["v6only"]))
        tid = self._on(dns, adguard6)
        dns.sync(tid)
        assert ("one-a", 6, V6_WORLD["one-a"], "lease") in dns.rows(tid)
        assert not any(row[0] == "v6only" for row in dns.rows(tid)), (
            "a record somebody else made was taken into the ledger"
        )

    def test_the_switch_off_removes_the_aaaa_records_jen_wrote_and_keeps_the_a_records(self, dns, v6, adguard6):
        tid = self._on(dns, adguard6)
        dns.sync(tid)
        dns.switch(tid, False)
        adguard6.log.clear()
        dns.sync(tid)
        assert delete_bodies(adguard6) == sorted((f"{n}.lan", ip) for n, ip in V6_WORLD.items())
        assert dns_names(adguard6) == set(V4_WORLD.items())
        assert [row for row in dns.rows(tid) if row[1] == 6] == []

    def test_the_switch_off_removes_them_with_ipv6_off_in_jen_and_asks_nothing_of_it(
        self, dns, world6, adguard6, monkeypatch
    ):
        tid = dns.add(adguard6.url, publish_ipv6=0)
        for name, ip in V6_WORLD.items():
            dns.ledger(tid, name, ip, family=6)
            adguard6.rewrites.add((f"{name}.lan", ip))
        monkeypatch.setattr(dns.mod, "_leases6", lambda: (_ for _ in ()).throw(AssertionError("IPv6 leases were read")))
        dns.sync(tid)
        assert not {r for r in adguard6.rewrites if ":" in r[1]}

    def test_an_a_record_and_an_aaaa_record_of_one_name_are_two_ledger_rows(self, dns, v6, adguard6):
        tid = self._on(dns, adguard6)
        dns.sync(tid)
        rows = [row for row in dns.rows(tid) if row[0] == "one-a"]
        assert [(r[1], r[2]) for r in rows] == [(4, V4_WORLD["one-a"]), (6, V6_WORLD["one-a"])]

    def test_an_ipv6_address_is_stored_and_compared_compressed_and_in_lower_case(self, dns, v6, adguard6):
        tid = self._on(dns, adguard6)
        adguard6.rewrites.add(
            ("v6only.lan", V6_WORLD["v6only"].upper().replace("::", ":0:0::"))
        )  # the same address as the server spells it
        dns.sync(tid)
        assert ("one-a", 6, V6_WORLD["one-a"], "lease") in dns.rows(tid)
        assert all(row[2] == row[2].lower() and ":0:0:" not in row[2] for row in dns.rows(tid))
        assert not any(row[0] == "v6only" for row in dns.rows(tid)), (
            "the server's own spelling of the wanted address was not read as the same address"
        )

    def test_pihole_takes_the_aaaa_lines_too(self, dns, v6, pihole):
        pihole.hosts.append("2001:DB8:0:0::99 foreign")  # a line of somebody's own: read, never removed
        tid = dns.add(pihole.url, kind="pihole", publish_ipv6=1)
        dns.sync(tid)
        assert f"{V6_WORLD['one-a']} one-a" in pihole.hosts and f"{V4_WORLD['one-a']} one-a" in pihole.hosts
        dns.switch(tid, False)
        dns.sync(tid)
        assert f"{V6_WORLD['one-a']} one-a" not in pihole.hosts
        assert "2001:DB8:0:0::99 foreign" in pihole.hosts
        assert any(r["method"] == "DELETE" and "%3A%3A" in r["path"] for r in pihole.log), (
            "an IPv6 line is deleted by its url-encoded text"
        )

    def test_the_preview_lists_the_aaaa_half_apart(self, dns, v6, adguard6):
        tid = self._on(dns, adguard6)
        plan, *_rest = dns.mod._plan_for_target(dns.target(tid))
        assert sorted(plan["v6"]["add"]) == sorted(V6_WORLD.items())
        assert [n for n, _ip in plan["add"]] == ["one-a", "res-a"] or sorted(plan["add"]) == sorted(V4_WORLD.items())

    def test_the_unbound_export_has_an_aaaa_line(self, dns, v6, adguard6):
        tid = self._on(dns, adguard6)
        dns.sync(tid)
        rows = _all(dns.db, "SELECT name, ip, family FROM ds_records WHERE target_id=%s", (tid,))
        text = dns.mod.unbound_export(
            {r["name"]: r["ip"] for r in rows if r["family"] == 4},
            "lan",
            {r["name"]: r["ip"] for r in rows if r["family"] == 6},
        )
        assert (
            f'local-data: "one-a.lan. IN AAAA {V6_WORLD["one-a"]}"' in text
            and f'local-data: "one-a.lan. IN A {V4_WORLD["one-a"]}"' in text
        )


# ── BU2 ───────────────────────────────────────────────────────────────────────


class TestAFailedSourceNamesItself:
    """Each source that cannot be read stops the sync (no request but the list), removes nothing and is named on the row."""

    def _stopped(self, dns, server, tid, sentence):
        dns.sync(tid)
        assert dns.last_error(tid) == sentence
        assert not [r for r in server.log if r["method"] != "GET"], (
            "a sync that could not read a source wrote to the DNS server"
        )
        assert server.log == [] or all(r["path"] == "/control/rewrite/list" for r in server.log)

    def _seed(self, dns, server):
        tid = dns.add(server.url, publish_ipv6=1)
        dns.ledger(tid, "one-a", V4_WORLD["one-a"])
        dns.ledger(tid, "gone", f"{NET_A}.99")
        dns.ledger(tid, "v6gone", f"{PREFIX_A}::99", family=6)
        server.rewrites.update({("gone.lan", f"{NET_A}.99"), ("v6gone.lan", f"{PREFIX_A}::99")})
        return tid

    def test_the_ipv4_leases(self, dns, v6, adguard6, monkeypatch):
        def refused(*a, **k):
            raise StoreUnavailable("Kea's database did not answer")

        monkeypatch.setattr(kea_store, "active_leases_of_subnet", refused)
        tid = self._seed(dns, adguard6)
        self._stopped(
            dns, adguard6, tid, "Jen could not read Kea's leases, so nothing was changed; the details are in Jen's log."
        )

    def test_the_ipv4_reservations(self, dns, v6, adguard6, monkeypatch):
        def refused(*a, **k):
            raise StoreUnavailable("kea-dhcp4 did not answer")

        monkeypatch.setattr(kea_store, "refuse_if_file_may_hold", refused)
        tid = self._seed(dns, adguard6)
        self._stopped(
            dns,
            adguard6,
            tid,
            "Jen could not read Kea's reservations, so nothing was changed; the details are in Jen's log.",
        )

    def test_the_ipv6_leases(self, dns, v6, adguard6, monkeypatch):
        def refused(*a, **k):
            raise StoreUnavailable("kea-dhcp6 did not answer")

        monkeypatch.setattr(kea_store, "lease6_page", refused)
        tid = self._seed(dns, adguard6)
        self._stopped(
            dns,
            adguard6,
            tid,
            "Jen could not read Kea's IPv6 leases, so nothing was changed; the details are in Jen's log.",
        )

    def test_the_ipv6_reservations(self, dns, v6, adguard6, monkeypatch):
        def refused(*a, **k):
            raise StoreUnavailable("kea-dhcp6's file part was not read")

        monkeypatch.setattr(kea_store, "reservations6", refused)
        tid = self._seed(dns, adguard6)
        self._stopped(
            dns,
            adguard6,
            tid,
            "Jen could not read Kea's IPv6 reservations, so nothing was changed; the details are in Jen's log.",
        )

    def test_ipams_entries(self, dns, tables, adguard6):
        with dns.db.cursor() as cur:
            cur.execute("SHOW TABLES LIKE 'ipam_static_entries'")
            if cur.fetchone():
                pytest.skip("IPAM's table exists in this database: the missing-table case cannot be made")
            cur.execute(
                "CREATE TABLE ipam_static_entries (id INT)"
            )  # it exists, and has none of the columns the read names
        try:
            tid = dns.add(adguard6.url, sources="ipam")
            dns.ledger(tid, "gone", f"{NET_A}.99")
            adguard6.rewrites.add(("gone.lan", f"{NET_A}.99"))
            self._stopped(
                dns,
                adguard6,
                tid,
                "Jen could not read IPAM's entries, so nothing was changed; the details are in Jen's log.",
            )
        finally:
            _exec(dns.db, "DROP TABLE IF EXISTS ipam_static_entries")

    def test_the_sentence_never_carries_keas_own_words(self, dns, v6, adguard6, monkeypatch):
        def refused(*a, **k):
            raise StoreUnavailable("secret-host-name did not answer")

        monkeypatch.setattr(kea_store, "lease6_page", refused)
        tid = self._seed(dns, adguard6)
        dns.sync(tid)
        assert "secret-host-name" not in (dns.last_error(tid) or "")


# ── BU17 ──────────────────────────────────────────────────────────────────────

NOT_THE_LIST = "answered, but not with its list of local DNS records, so nothing was changed"


class TestA200ThatIsNotTheServersList:
    ADGUARD = {
        "a login page": (200, {"Content-Type": "text/html"}, b"<html><body>Sign in</body></html>"),
        "an empty body": (200, {}, b""),
        "an object": (200, JSON_TYPE, b'{"error": "unauthorized"}'),
        "a string": (200, JSON_TYPE, b'"ok"'),
        "null": (200, JSON_TYPE, b"null"),  # a real AdGuard Home with no rewrite answers [], never null (FACTS.md Q1)
    }
    PIHOLE = {
        "a login page": (200, {"Content-Type": "text/html"}, b"<html><body>Sign in</body></html>"),
        "an empty body": (200, {}, b""),
        "an empty object": (200, JSON_TYPE, b"{}"),
        "a list": (200, JSON_TYPE, b"[]"),
        "no hosts": (200, JSON_TYPE, b'{"config": {"dns": {}}}'),
    }

    @pytest.mark.parametrize("label", sorted(ADGUARD))
    def test_adguard_home(self, dns, tables, adguard6, label):
        adguard6.list_answer = self.ADGUARD[label]
        tid = dns.add(adguard6.url)
        dns.ledger(tid, "gone", f"{NET_A}.99")
        dns.sync(tid)
        assert NOT_THE_LIST in (dns.last_error(tid) or ""), dns.last_error(tid)
        assert adguard6.writes() == [], f"{label} was read as an empty server and the sync wrote to it"
        assert dns.rows(tid) == [("gone", 4, f"{NET_A}.99", "lease")]

    @pytest.mark.parametrize("label", sorted(PIHOLE))
    def test_pihole(self, dns, tables, pihole, label):
        pihole.hosts_answer = self.PIHOLE[label]
        tid = dns.add(pihole.url, kind="pihole")
        dns.ledger(tid, "gone", f"{NET_A}.99")
        dns.sync(tid)
        assert NOT_THE_LIST in (dns.last_error(tid) or ""), dns.last_error(tid)
        assert pihole.writes() == [], f"{label} was read as an empty server and the sync wrote to it"
        assert dns.rows(tid) == [("gone", 4, f"{NET_A}.99", "lease")]

    def test_the_real_empty_answer_is_an_empty_server(self, dns, tables, adguard6, pihole):
        """The control: the same worlds with the answer a server really gives when it holds nothing."""
        adguard6.list_answer = (200, JSON_TYPE, b"[]")
        tid = dns.add(adguard6.url)
        dns.sync(tid)
        assert dns_names(adguard6) == {("one-a", V4_WORLD["one-a"]), ("res-a", V4_WORLD["res-a"])}
        pihole.hosts_answer = (200, JSON_TYPE, json.dumps({"config": {"dns": {"hosts": []}}}).encode())
        tid = dns.add(pihole.url, kind="pihole")
        dns.sync(tid)
        assert sorted(pihole.hosts) == sorted(f"{ip} {n}" for n, ip in V4_WORLD.items())

    def test_what_a_real_adguard_home_with_no_rewrite_answers(self, dns, tables, adguard6):
        adguard6.list_answer = (200, JSON_TYPE, EMPTY_ADGUARD_ANSWER)
        tid = dns.add(adguard6.url)
        dns.sync(tid)
        assert dns_names(adguard6) == {("one-a", V4_WORLD["one-a"]), ("res-a", V4_WORLD["res-a"])}


EMPTY_ADGUARD_ANSWER = b"[]\n"  # what AdGuard Home v1.0.2 answers with no rewrite: measured, pass/q279/f/FACTS.md Q1


# ── IPv6 off in Jen ───────────────────────────────────────────────────────────


class TestIpv6OffInJen:
    def test_no_ipv6_source_is_read_and_the_aaaa_records_stay(self, dns, world6, adguard6, monkeypatch):
        reads = []

        def asked(*a, **k):
            reads.append(1)
            raise AssertionError("an IPv6 source was read")

        monkeypatch.setattr(kea_store, "lease6_page", asked)
        monkeypatch.setattr(kea_store, "reservations6", asked)
        tid = dns.add(adguard6.url, publish_ipv6=1)
        for name, ip in V6_WORLD.items():
            dns.ledger(tid, name, ip, family=6)
            adguard6.rewrites.add((f"{name}.lan", ip))
        dns.sync(tid)
        assert reads == []
        assert {r for r in adguard6.rewrites if ":" in r[1]} == {(f"{n}.lan", ip) for n, ip in V6_WORLD.items()}
        assert delete_bodies(adguard6) == []
        assert len([row for row in dns.rows(tid) if row[1] == 6]) == 3
        assert dns_names(adguard6) >= {("one-a", V4_WORLD["one-a"]), ("res-a", V4_WORLD["res-a"])}, (
            "the IPv4 half still syncs"
        )

    def test_the_preview_says_so(self, dns, world6, adguard6):
        tid = dns.add(adguard6.url, publish_ipv6=1)
        plan, *_rest = dns.mod._plan_for_target(dns.target(tid))
        assert plan["ipv6_note"] == "IPv6 is off in Jen; AAAA records are left as they are."
        assert "v6" not in plan


# ── the migrations ────────────────────────────────────────────────────────────


def _columns(db):
    return {
        r["COLUMN_NAME"]: r
        for r in _all(
            db,
            "SELECT COLUMN_NAME, COLUMN_TYPE, COLUMN_DEFAULT FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='ds_records'",
        )
    }


def _unique_keys(db):
    return {
        r["INDEX_NAME"]
        for r in _all(
            db,
            "SELECT INDEX_NAME FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='ds_records' AND NON_UNIQUE=0",
        )
        if r["INDEX_NAME"] != "PRIMARY"
    }


class TestTheMigrations:
    VERSIONS = [m["version"] for m in MANIFEST["db_migrations"]]

    @pytest.fixture
    def old_schema(self, app):
        """The tables as 1.2.1 left them (migrations 1 and 2) with rows in them."""
        conn = _connect()
        for table in ("ds_records", "ds_targets"):
            _exec(conn, f"DROP TABLE IF EXISTS {table}")
        apply_migrations(conn, versions={1, 2})
        _exec(conn, "INSERT INTO ds_targets (name, kind, url) VALUES ('q279d-mig', 'adguard', 'http://x')")
        tid = _one(conn, "SELECT id FROM ds_targets WHERE name='q279d-mig'")["id"]
        _exec(
            conn,
            "INSERT INTO ds_records (target_id, name, ip, source) VALUES (%s, 'nas', '10.0.0.5', 'lease'), (%s, 'tv', '10.0.0.6', 'reservation')",
            (tid, tid),
        )
        yield conn, tid
        for table in ("ds_records", "ds_targets"):
            _exec(conn, f"DROP TABLE IF EXISTS {table}")
        apply_migrations(conn)  # the module's tables are the whole list again
        conn.close()

    def _final(self, conn, tid):
        cols = _columns(conn)
        assert cols["family"]["COLUMN_TYPE"].startswith("tinyint") and str(cols["family"]["COLUMN_DEFAULT"]) == "4"
        assert cols["ip"]["COLUMN_TYPE"] == "varchar(45)"
        assert _unique_keys(conn) == {"ux_target_name_family"}
        assert _columns(conn) and "publish_ipv6" in {
            r["COLUMN_NAME"]
            for r in _all(
                conn,
                "SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='ds_targets'",
            )
        }
        rows = _all(conn, "SELECT name, ip, family FROM ds_records WHERE target_id=%s ORDER BY name", (tid,))
        assert [(r["name"], r["ip"], r["family"]) for r in rows] == [("nas", "10.0.0.5", 4), ("tv", "10.0.0.6", 4)], (
            "rows from before were changed"
        )
        _exec(
            conn,
            "INSERT INTO ds_records (target_id, name, ip, source, family) VALUES (%s, 'nas', %s, 'lease', 6)",
            (tid, "2001:db8:279:a:ffff:ffff:ffff:ffff"),
        )
        with pytest.raises(pymysql.err.IntegrityError):
            _exec(
                conn,
                "INSERT INTO ds_records (target_id, name, ip, source, family) VALUES (%s, 'nas', '10.0.0.7', 'lease', 4)",
                (tid,),
            )
        _exec(conn, "DELETE FROM ds_records WHERE target_id=%s AND family=6", (tid,))
        assert _one(conn, "SELECT publish_ipv6 FROM ds_targets WHERE id=%s", (tid,))["publish_ipv6"] == 0

    def test_the_whole_list_on_a_ledger_with_rows(self, old_schema):
        conn, tid = old_schema
        apply_migrations(conn)
        self._final(conn, tid)

    def test_the_whole_list_twice(self, old_schema):
        conn, tid = old_schema
        apply_migrations(conn)
        apply_migrations(conn)
        self._final(conn, tid)

    @pytest.mark.parametrize("stop", [3, 4, 5, 6, 7])
    def test_interrupted_after_each_statement_and_run_again(self, old_schema, stop):
        conn, tid = old_schema
        apply_migrations(conn, versions=set(range(3, stop + 1)))  # the runner died after statement `stop`
        # the rows of before still read, and an A record can still be written, at every point
        _exec(
            conn, "INSERT INTO ds_records (target_id, name, ip, source) VALUES (%s, 'mid', '10.0.0.9', 'lease')", (tid,)
        )
        _exec(conn, "DELETE FROM ds_records WHERE name='mid'")
        apply_migrations(conn)  # the next start runs everything again; what was applied is in effect already
        self._final(conn, tid)

    def test_every_statement_is_one_plain_statement_with_no_if_exists(self):
        for migration in MANIFEST["db_migrations"]:
            sql = migration["sql"]
            assert (
                ";" not in sql.rstrip(";")
                and "IF NOT EXISTS" not in sql.upper().replace("CREATE TABLE IF NOT EXISTS", "")
                and "IF EXISTS" not in sql.upper()
            )
        assert list(range(1, len(self.VERSIONS) + 1)) == self.VERSIONS


# ── a ledger write that fails ─────────────────────────────────────────────────


class TestALedgerWriteThatFails:
    def test_a_write_the_database_refuses_is_a_failed_sync(self, dns, v6, adguard6):
        """The ledger as 1.2.1 left it has `ip VARCHAR(15)`: an AAAA record's address does not fit, the INSERT is refused, and 1.2.1 logged that and
        went on, leaving the record on the server and out of the ledger."""
        _exec(dns.db, "ALTER TABLE ds_records MODIFY COLUMN ip VARCHAR(15) NOT NULL")
        try:
            tid = dns.add(adguard6.url, publish_ipv6=1)
            dns.sync(tid)
            assert dns.last_error(tid).startswith(dns.mod._LEDGER_WRITE_FAILED), dns.last_error(tid)
            assert "Data too long" not in (dns.last_error(tid) or "")
        finally:
            _exec(dns.db, "DELETE FROM ds_records")
            _exec(dns.db, "ALTER TABLE ds_records MODIFY COLUMN ip VARCHAR(45) NOT NULL")

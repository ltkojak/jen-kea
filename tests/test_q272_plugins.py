# ruff: noqa: F811 - the fixtures `both`, `tables` and `from_kea` are imported from earlier tests and asked for by name
"""
tests/test_q272_plugins.py
──────────────────────────
Q272 (7.3.0-beta.8), Jen's side of the two plugin releases: DNS Sync 1.2.1 and Presence 1.3.1, the BUNDLED copies, run against the real
database driver, the real `jen.plugin_api` and real local servers.

  TestSyncWhileKeaDoesNotAnswer   the outside review's finding 2, end to end: a record of a reservation kept in Kea's configuration FILE is
                                  never deleted from the DNS server while Kea does not answer; the plain sources are both in the plan
  TestTheIpamSourceOnTheRealDriver  `_ipam_for_subnets` with pymysql's own errors: 1146 is "IPAM Lite is not installed", every other failure
                                  stops the sync; a target that does not use IPAM never reads its table
  TestAMalformedSavedScope        a `ds_targets.subnet_ids` that is NULL or not a list removes nothing; `[]` is the operator's own choice
  TestDnsSyncNeverFollowsARedirect  `_http_call`, 301/302/303/307/308, plain and over TLS, the credential header stays with server A
  TestPresenceNeverFollowsARedirect `_http_post_json`, the same
  TestPresenceReadsLeasesOnce     `_current_ip_hostname_bulk` is one call of `jen.plugin_api.leases4_of_macs`, on Kea's tables and from Kea
  TestAMeasurement                10,000 leases, 1,000 tracked clients: printed, not asserted (`JEN_Q272_MEASURE=1`, read with `-s`)

STAND-INS, named where used: the DNS server is a real local HTTP server that speaks the three AdGuard Home endpoints the plugin calls (the real
AdGuard Home and Pi-hole are the plugin repositories' own concern); Kea is `tests/test_q269_n.YesWorld` / `tests/test_q268_b.World` (its
`config-get` and lease commands are fakes over the test database, `go_down` makes `config-get` answer a transport failure); the database, the
driver, `jen.plugin_api` and the plugins' own code are real. The certificate of the TLS server is made here with `cryptography`.
"""

import contextlib
import datetime
import importlib.util
import ipaddress
import json
import os
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pymysql
import pytest

from jen import plugin_api
from jen.services import kea_store
from jen.services.kea_store import sql_engine
from tests.conftest import TEST_DB
from tests.test_q267 import api_keys, kea, world  # noqa: F401
from tests.test_q268_b import EAST, EAST_NET, WEST, WEST_NET
from tests.test_q269_n import yes_world  # noqa: F401
from tests.test_q271 import (  # noqa: F401
    MAC_ONE,
    MAC_TWO,
    NET_A,
    NET_B,
    _lease,
    from_kea,
    tables,
)
from tests.test_q272 import DB_ONLY, DB_ONLY_HEX, both  # noqa: F401

ROOT = Path(__file__).resolve().parent.parent
CODES = [301, 302, 303, 307, 308]
BASIC = {"Authorization": "Basic U1lOVEhFVElDX1RFU1RfU0VDUkVU"}
SID = {"X-FTL-SID": "SYNTHETIC_TEST_SECRET"}
BEARER = "SYNTHETIC_TEST_SECRET"
SCOPE = f"[{EAST}]"


# ── the loader and the tables ────────────────────────────────────────────────


def _load(plugin_id):
    """The bundled `plugins/<id>/plugin.py`, imported the plain way: its top level imports only `jen.plugin_api`."""
    name = "q272_" + plugin_id.replace("-", "_")
    spec = importlib.util.spec_from_file_location(name, ROOT / "plugins" / plugin_id / "plugin.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _connect():
    conn = pymysql.connect(**TEST_DB, cursorclass=pymysql.cursors.DictCursor)
    with conn.cursor() as cur:
        cur.execute("SET SESSION lock_wait_timeout=10")
    return conn


def _one(db, sql, params=()):
    db.commit()
    with db.cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchone()


def _all(db, sql, params=()):
    db.commit()
    with db.cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchall()


def _exec(db, sql, params=()):
    with db.cursor() as cur:
        cur.execute(sql, params)
    db.commit()


@pytest.fixture(scope="module")
def ds_tables(app):
    """`ds_targets` and `ds_records`, from the plugin's own manifest migrations; dropped at the end when this module made them."""
    manifest = json.loads((ROOT / "plugins" / "dns-sync" / "manifest.json").read_text(encoding="utf-8"))
    conn = _connect()
    existing = {next(iter(r.values())) for r in _all(conn, "SHOW TABLES")}
    made = []
    for migration in manifest["db_migrations"]:
        try:
            _exec(conn, migration["sql"])
        except pymysql.err.MySQLError as e:  # (Q279) as the runner does
            if e.args[0] not in (1060, 1061, 1091):
                raise
    for table in ("ds_targets", "ds_records"):
        if table not in existing:
            made.append(table)
    yield
    for table in made:
        with contextlib.suppress(Exception):
            _exec(conn, f"DROP TABLE IF EXISTS {table}")
    conn.close()


class Dns:
    """The loaded DNS Sync plugin and the rows this test made in its two tables."""

    def __init__(self, module, db):
        self.mod = module
        self.db = db
        self.targets = []

    def add(self, url, sources="reservations", subnet_ids=SCOPE, kind="adguard", domain="lan"):
        """A target that is enabled and previewed, so a sync acts on it. `subnet_ids` is the raw JSON text (None is SQL NULL)."""
        name = f"q272-{len(self.targets)}-{time.monotonic_ns()}"
        _exec(
            self.db,
            "INSERT INTO ds_targets (name, kind, url, domain, sources, subnet_ids, enabled, previewed_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, 1, UTC_TIMESTAMP())",
            (name, kind, url, domain, sources, subnet_ids),
        )
        tid = _one(self.db, "SELECT id FROM ds_targets WHERE name=%s", (name,))["id"]
        self.targets.append(tid)
        return tid

    def ledger(self, tid, name, ip, source="reservation"):
        _exec(
            self.db,
            "INSERT INTO ds_records (target_id, name, ip, source) VALUES (%s, %s, %s, %s)",
            (tid, name, ip, source),
        )

    def ledger_names(self, tid):
        return sorted(r["name"] for r in _all(self.db, "SELECT name FROM ds_records WHERE target_id=%s", (tid,)))

    def last_error(self, tid):
        return _one(self.db, "SELECT last_error FROM ds_targets WHERE id=%s", (tid,))["last_error"]

    def target(self, tid):
        return self.mod._load_target(tid)

    def sync(self, tid):
        self.mod._sync_one_target(tid)


@pytest.fixture
def dns(app, ds_tables):
    conn = _connect()
    found = Dns(_load("dns-sync"), conn)
    yield found
    for tid in found.targets:
        _exec(conn, "DELETE FROM ds_records WHERE target_id=%s", (tid,))
        _exec(conn, "DELETE FROM ds_targets WHERE id=%s", (tid,))
    conn.close()


@pytest.fixture(scope="module")
def presence_module():
    return _load("presence")


# ── real local servers ───────────────────────────────────────────────────────


class Served:
    def __init__(self, server, scheme):
        self.server = server
        self.log = []
        self.url = f"{scheme}://127.0.0.1:{server.server_address[1]}"


@contextlib.contextmanager
def serve(answer, cert=None):
    """A real `ThreadingHTTPServer` on 127.0.0.1, port 0, in a daemon thread. `answer(request)` returns (status, headers, body bytes);
    every request is recorded in `.log` as {method, path, headers, body}. With `cert` (certfile, keyfile) it speaks TLS."""
    served = None

    class Handler(BaseHTTPRequestHandler):
        def _go(self):
            size = int(self.headers.get("Content-Length") or 0)
            request = {
                "method": self.command,
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": self.rfile.read(size) if size else b"",
            }
            served.log.append(request)
            status, headers, body = answer(request)
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = do_PUT = do_DELETE = _go

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    if cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(*cert)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    served = Served(server, "https" if cert else "http")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield served
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)


def _redirecting(code, to):
    return lambda request: (code, {"Location": to + "/landed"}, b"")


def _ok(request):
    return 200, {"Content-Type": "application/json"}, b"{}"


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    """A self-signed certificate for 127.0.0.1 and localhost, made with `cryptography`: (certfile, keyfile)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "q272-test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    folder = tmp_path_factory.mktemp("q272tls")
    certfile, keyfile = folder / "cert.pem", folder / "key.pem"
    certfile.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    keyfile.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return str(certfile), str(keyfile)


class AdGuard:
    """STAND-IN for AdGuard Home: the three endpoints DNS Sync calls (`GET /control/rewrite/list`, `POST /control/rewrite/add`,
    `POST /control/rewrite/delete`) over a set of (domain, answer) pairs; every request is in `.log`."""

    def __init__(self):
        self.rewrites = set()
        self.cm = None
        self.served = None

    def answer(self, request):
        path = request["path"]
        if request["method"] == "GET" and path == "/control/rewrite/list":
            body = [{"domain": d, "answer": a, "enabled": True} for d, a in sorted(self.rewrites)]
            return 200, {"Content-Type": "application/json"}, json.dumps(body).encode()
        if request["method"] == "POST" and path in ("/control/rewrite/add", "/control/rewrite/delete"):
            entry = json.loads(request["body"] or b"{}")
            pair = (entry.get("domain"), entry.get("answer"))
            if path.endswith("/add"):
                self.rewrites.add(pair)
            else:
                self.rewrites.discard(pair)
            return 200, {"Content-Type": "application/json"}, b"{}"
        return 404, {}, b"{}"

    @property
    def log(self):
        return self.served.log

    @property
    def url(self):
        return self.served.url

    def deletes(self):
        return [r for r in self.log if r["path"].endswith("/delete")]


@pytest.fixture
def adguard():
    fake = AdGuard()
    with serve(fake.answer) as served:
        fake.served = served
        yield fake


# ── A ────────────────────────────────────────────────────────────────────────

FILE_NAME, FILE_IP = "cfg-one", f"{EAST_NET}.50"


class TestSyncWhileKeaDoesNotAnswer:
    """The world is `YesWorld`: reservations are read from Kea's `hosts` table AND from Kea's configuration file. STAND-IN: Kea's `config-get`."""

    def _target(self, dns, adguard):
        tid = dns.add(adguard.url, "reservations", SCOPE)
        dns.ledger(tid, FILE_NAME, FILE_IP)
        adguard.rewrites.add((f"{FILE_NAME}.lan", FILE_IP))
        return tid

    def test_a_reservation_only_in_the_database_and_one_only_in_the_file_are_both_wanted(self, both, dns, adguard):
        tid = self._target(dns, adguard)
        desired, source_by_name, _skipped = dns.mod._desired_for_target(dns.target(tid))
        assert desired[FILE_NAME] == FILE_IP, "the configuration file's reservation is missing from the plan"
        assert desired[DB_ONLY] == f"{EAST_NET}.151", "the database's reservation is missing from the plan"
        assert source_by_name[FILE_NAME] == source_by_name[DB_ONLY] == "reservation"

    def test_no_delete_while_kea_does_not_answer_and_none_after_it_is_back(self, both, dns, adguard):
        tid = self._target(dns, adguard)
        both.go_down()
        dns.sync(tid)
        assert adguard.deletes() == [], "a record of a reservation kept in the file was deleted from the DNS server"
        assert (f"{FILE_NAME}.lan", FILE_IP) in adguard.rewrites
        assert FILE_NAME in dns.ledger_names(tid), "the ledger row was removed"
        assert dns.last_error(tid) == dns.mod.source_failed_text("reservations")[:300]
        assert adguard.log == [], (
            "a source that could not be read must stop the sync before it asks the DNS server anything"
        )

        both.come_back()
        dns.sync(tid)
        assert adguard.deletes() == [], "a delete after Kea answered again"
        assert FILE_NAME in dns.ledger_names(tid), "the record is still wanted"
        assert (f"{FILE_NAME}.lan", FILE_IP) in adguard.rewrites
        assert dns.last_error(tid) in ("", None)
        assert (f"{DB_ONLY}.lan", f"{EAST_NET}.151") in adguard.rewrites, (
            "the database's reservation is added once Kea answers"
        )

    def test_the_plan_of_a_down_kea_is_the_nothing_plan_with_the_sentence(self, both, dns, adguard):
        tid = self._target(dns, adguard)
        both.go_down()
        plan, desired, _src, ledger, _skipped, remote_error = dns.mod._plan_for_target(dns.target(tid))
        assert remote_error == dns.mod.source_failed_text("reservations")
        assert plan["remove"] == [] and plan["add"] == [] and desired == {} and ledger == {}


# ── B ────────────────────────────────────────────────────────────────────────

LABELED = (
    "CREATE TABLE ipam_static_entries (id INT AUTO_INCREMENT PRIMARY KEY, ip VARCHAR(15), label VARCHAR(100), "
    "subnet_id INT, subnet_kind VARCHAR(10), entry_status VARCHAR(10))"
)
UNLABELED = (
    "CREATE TABLE ipam_static_entries (id INT AUTO_INCREMENT PRIMARY KEY, ip VARCHAR(15), "
    "subnet_id INT, subnet_kind VARCHAR(10), entry_status VARCHAR(10))"
)


@contextlib.contextmanager
def ipam_table(db, create_sql=None):
    """`ipam_static_entries` as `create_sql` makes it (absent when None). One that was there is put aside and put back."""
    aside = "q272_aside_ipam_static_entries"
    present = any(next(iter(r.values())) == "ipam_static_entries" for r in _all(db, "SHOW TABLES"))
    if present:
        _exec(db, f"DROP TABLE IF EXISTS {aside}")
        _exec(db, f"RENAME TABLE ipam_static_entries TO {aside}")
    try:
        if create_sql:
            _exec(db, create_sql)
        yield
    finally:
        _exec(db, "DROP TABLE IF EXISTS ipam_static_entries")
        if present:
            _exec(db, f"RENAME TABLE {aside} TO ipam_static_entries")


def _ipam_row(db, ip, label, subnet_id=EAST, status="static", kind="kea"):
    _exec(
        db,
        "INSERT INTO ipam_static_entries (ip, label, subnet_id, subnet_kind, entry_status) VALUES (%s, %s, %s, %s, %s)",
        (ip, label, subnet_id, kind, status),
    )


class TestTheIpamSourceOnTheRealDriver:
    """No stand-in: the real pymysql errors from the real server (1146 for an absent table, 1054 for an absent column, 2013 or 2006 for a
    connection the server killed, and a connection closed before the statement)."""

    def test_the_table_is_absent_so_ipam_lite_is_not_installed(self, dns):
        with ipam_table(dns.db, None):
            assert list(dns.mod._ipam_for_subnets([EAST])) == []

    def test_the_table_is_present_and_empty(self, dns):
        with ipam_table(dns.db, LABELED):
            assert list(dns.mod._ipam_for_subnets([EAST])) == []

    def test_a_valid_static_row_in_the_subnet_is_wanted_and_the_others_are_not(self, dns, adguard):
        with ipam_table(dns.db, LABELED):
            _ipam_row(dns.db, f"{EAST_NET}.77", "ipamhost")
            _ipam_row(dns.db, f"{EAST_NET}.78", "other-subnet", subnet_id=WEST)
            _ipam_row(dns.db, f"{EAST_NET}.79", "", status="static")
            _ipam_row(dns.db, f"{EAST_NET}.80", "free-entry", status="free")
            rows = dns.mod._ipam_for_subnets([EAST])
            assert [(r["ip"], r["hostname"], r["subnet_id"]) for r in rows] == [(f"{EAST_NET}.77", "ipamhost", EAST)]
            tid = dns.add(adguard.url, "ipam", SCOPE)
            desired, source_by_name, _skipped = dns.mod._desired_for_target(dns.target(tid))
            assert desired == {"ipamhost": f"{EAST_NET}.77"} and source_by_name == {"ipamhost": "ipam"}

    def test_a_table_without_the_label_column_is_error_1054_and_stops_the_sync(self, dns, adguard):
        with ipam_table(dns.db, UNLABELED):
            with pytest.raises(pymysql.err.OperationalError) as raised, dns.db.cursor() as cur:
                cur.execute("SELECT label FROM ipam_static_entries")
            assert raised.value.args[0] == 1054, "the stand-in table must make the real server answer 1054"
            with pytest.raises(dns.mod._SourceFailed):
                dns.mod._ipam_for_subnets([EAST])
            self._nothing_is_removed(dns, adguard)

    @pytest.mark.parametrize("how", ["killed", "closed", "get_db_fails"])
    def test_a_lost_closed_or_unobtainable_connection_stops_the_sync(self, dns, adguard, monkeypatch, how):
        real = dns.mod._get_db

        def get_db():
            """Good for every caller but the IPAM read: the target, the ledger and the result are read and written normally."""
            if sys._getframe(1).f_code.co_name != "_ipam_for_subnets":
                return real()
            if how == "get_db_fails":
                raise pymysql.err.OperationalError(2003, "Can't connect to MySQL server")
            if how == "closed":
                conn = real()
                conn.close()
                return conn
            # a plain driver connection: the pool pings and silently replaces a connection the server killed, which hides the failure
            conn = pymysql.connect(**TEST_DB, cursorclass=pymysql.cursors.DictCursor)
            cid = next(iter(_one(conn, "SELECT CONNECTION_ID()").values()))
            _exec(dns.db, f"KILL {int(cid)}")
            return conn

        with ipam_table(dns.db, LABELED):
            _ipam_row(dns.db, f"{EAST_NET}.77", "ipamhost")
            monkeypatch.setattr(dns.mod, "_get_db", get_db)
            with pytest.raises(dns.mod._SourceFailed):
                dns.mod._ipam_for_subnets([EAST])
            self._nothing_is_removed(dns, adguard)

    def _nothing_is_removed(self, dns, adguard):
        """With a record in the ledger and on the server: the plan is the nothing-plan with the sentence, and a real sync touches nothing."""
        tid = dns.add(adguard.url, "ipam", SCOPE)
        dns.ledger(tid, "ipamhost", f"{EAST_NET}.77", source="ipam")
        adguard.rewrites.add(("ipamhost.lan", f"{EAST_NET}.77"))
        plan, _desired, _src, _ledger, _skipped, remote_error = dns.mod._plan_for_target(dns.target(tid))
        assert remote_error == dns.mod.source_failed_text("ipam")
        assert plan["remove"] == [] and plan["add"] == []
        dns.sync(tid)
        assert adguard.log == [] and adguard.deletes() == []
        assert dns.ledger_names(tid) == ["ipamhost"]
        assert dns.last_error(tid) == dns.mod.source_failed_text("ipam")[:300]

    def test_a_target_that_does_not_use_ipam_never_reads_its_table(self, both, dns, adguard):
        with ipam_table(dns.db, UNLABELED):
            tid = dns.add(adguard.url, "leases,reservations", SCOPE)
            plan, desired, _src, _ledger, _skipped, remote_error = dns.mod._plan_for_target(dns.target(tid))
            assert remote_error is None
            assert desired[FILE_NAME] == FILE_IP and desired[DB_ONLY] == f"{EAST_NET}.151"
            assert [item[0] for item in plan["add"]].count(FILE_NAME) <= 1


# ── C ────────────────────────────────────────────────────────────────────────


class TestAMalformedSavedScope:
    """The column is JSON: NULL and a valid JSON text that is not a list are what a hand edit or an old row can leave."""

    @pytest.mark.parametrize("saved", [None, "{}"], ids=["NULL", "object"])
    def test_a_scope_that_is_not_a_list_removes_nothing_and_says_so(self, dns, adguard, saved):
        tid = dns.add(adguard.url, "reservations", saved)
        dns.ledger(tid, FILE_NAME, FILE_IP)
        adguard.rewrites.add((f"{FILE_NAME}.lan", FILE_IP))
        dns.sync(tid)
        assert adguard.log == [], "the sync asked the DNS server something from a scope it could not read"
        assert dns.ledger_names(tid) == [FILE_NAME]
        assert dns.last_error(tid) == dns.mod._SCOPE_INVALID[:300]
        assert (f"{FILE_NAME}.lan", FILE_IP) in adguard.rewrites

    def test_an_empty_list_is_the_operators_own_choice_and_removes_the_record(self, dns, adguard):
        tid = dns.add(adguard.url, "reservations", "[]")
        dns.ledger(tid, FILE_NAME, FILE_IP)
        adguard.rewrites.add((f"{FILE_NAME}.lan", FILE_IP))
        dns.sync(tid)
        assert len(adguard.deletes()) == 1
        assert json.loads(adguard.deletes()[0]["body"]) == {"domain": f"{FILE_NAME}.lan", "answer": FILE_IP}
        assert dns.ledger_names(tid) == []
        assert (f"{FILE_NAME}.lan", FILE_IP) not in adguard.rewrites


# ── D ────────────────────────────────────────────────────────────────────────


class TestDnsSyncNeverFollowsARedirect:
    @pytest.mark.parametrize("code", CODES)
    @pytest.mark.parametrize("method", ["GET", "POST"])
    @pytest.mark.parametrize("headers", [BASIC, SID], ids=["basic", "ftl-sid"])
    def test_a_redirect_is_an_error_and_server_b_hears_nothing(self, dns, code, method, headers):
        with serve(_ok) as b, serve(lambda request: _redirecting(code, b.url)(request)) as a:  # noqa: SIM117 - the answers below are read after both servers have stopped
            with pytest.raises(dns.mod._SyncError) as raised:
                dns.mod._http_call(method, a.url + "/control/rewrite/list", headers=dict(headers), body={"x": 1})
        assert f"HTTP {code}" in str(raised.value) and "redirect" in str(raised.value)
        assert "landed" not in str(raised.value) and b.url not in str(raised.value)
        assert len(a.log) == 1 and b.log == [], "the redirect was followed"

    @pytest.mark.parametrize("headers, name", [(BASIC, "Authorization"), (SID, "X-FTL-SID")], ids=["basic", "ftl-sid"])
    def test_a_direct_answer_works_and_server_a_saw_the_credential(self, dns, headers, name):
        with serve(_ok) as a:
            status, parsed = dns.mod._http_call("GET", a.url + "/x", headers=dict(headers))
        assert (status, parsed) == (200, {}) and a.log[0]["headers"][name.lower()] == headers[name]

    @pytest.mark.parametrize("code", CODES)
    def test_over_tls_a_redirect_to_plain_http_is_an_error(self, dns, certificate, code):
        with serve(_ok) as b, serve(lambda request: _redirecting(code, b.url)(request), cert=certificate) as a:  # noqa: SIM117 - the answers below are read after both servers have stopped
            with pytest.raises(dns.mod._SyncError):
                dns.mod._http_call("GET", a.url + "/x", headers=dict(BASIC), allow_self_signed=True)
        assert len(a.log) == 1 and b.log == []

    @pytest.mark.parametrize("headers, name", [(BASIC, "Authorization"), (SID, "X-FTL-SID")], ids=["basic", "ftl-sid"])
    def test_over_tls_a_direct_answer_works_and_server_a_saw_the_credential(self, dns, certificate, headers, name):
        with serve(_ok, cert=certificate) as a:
            status, _parsed = dns.mod._http_call("GET", a.url + "/x", headers=dict(headers), allow_self_signed=True)
        assert status == 200 and a.log[0]["headers"][name.lower()] == headers[name]


class TestPresenceNeverFollowsARedirect:
    @pytest.fixture
    def trust(self, monkeypatch, certificate):
        """The plugin has no allow-self-signed option, so the made certificate is trusted for the default context of this test."""
        real = ssl.create_default_context

        def trusting(*args, **kwargs):
            context = real(*args, **kwargs)
            context.load_verify_locations(certificate[0])
            return context

        monkeypatch.setattr(ssl, "create_default_context", trusting)

    @pytest.mark.parametrize("code", CODES)
    def test_a_redirect_is_an_error_and_server_b_hears_nothing(self, presence_module, code):
        with serve(_ok) as b, serve(lambda request: _redirecting(code, b.url)(request)) as a:  # noqa: SIM117 - the answers below are read after both servers have stopped
            with pytest.raises(presence_module._PresenceError) as raised:
                presence_module._http_post_json(a.url + "/hook", {"state": "home"}, BEARER)
        assert f"HTTP {code}" in str(raised.value) and "redirect" in str(raised.value)
        assert "landed" not in str(raised.value) and b.url not in str(raised.value)
        assert len(a.log) == 1 and b.log == []

    @pytest.mark.parametrize("code", CODES)
    def test_over_tls_a_redirect_to_plain_http_is_an_error(self, presence_module, certificate, trust, code):
        with serve(_ok) as b, serve(lambda request: _redirecting(code, b.url)(request), cert=certificate) as a:  # noqa: SIM117 - the answers below are read after both servers have stopped
            with pytest.raises(presence_module._PresenceError):
                presence_module._http_post_json(a.url + "/hook", {"state": "home"}, BEARER)
        assert len(a.log) == 1 and b.log == []

    def test_over_tls_a_direct_answer_works_and_server_a_saw_the_bearer(self, presence_module, certificate, trust):
        with serve(_ok, cert=certificate) as a:
            presence_module._http_post_json(a.url + "/hook", {"state": "home"}, BEARER)
        assert a.log[0]["headers"]["authorization"] == f"Bearer {BEARER}"
        assert json.loads(a.log[0]["body"]) == {"state": "home"}

    def test_a_direct_answer_over_plain_http_works(self, presence_module):
        with serve(_ok) as a:
            presence_module._http_post_json(a.url + "/hook", {"state": "home"}, BEARER)
        assert a.log[0]["headers"]["authorization"] == f"Bearer {BEARER}"


# ── E ────────────────────────────────────────────────────────────────────────


def _tracked(size):
    """`size` tracked addresses: the two clients that hold a lease and the rest that hold none."""
    return ["aa:bb:cc:71:00:01", "AA-BB-CC-71-00-02"] + [
        f"aa:bb:cc:75:{n >> 8:02x}:{n & 255:02x}" for n in range(size - 2)
    ]


class TestPresenceReadsLeasesOnce:
    @pytest.mark.parametrize("size", [50, 250, 1000])
    def test_one_call_of_the_engine_and_none_for_one_client(self, app, tables, presence_module, monkeypatch, size):
        calls = []
        real = sql_engine.active_leases_of_macs
        monkeypatch.setattr(sql_engine, "active_leases_of_macs", lambda macs: calls.append(list(macs)) or real(macs))
        monkeypatch.setattr(sql_engine, "active_leases_of_mac", lambda mac: pytest.fail("one read for each client"))
        macs = _tracked(size)
        found = presence_module._current_ip_hostname_bulk(macs)
        assert found == {macs[0]: (f"{NET_B}.10", "one-b"), macs[1]: (f"{NET_A}.11", "")}, (
            "the newest lease is the answer"
        )
        assert len(calls) == 1 and len(calls[0]) == size

    def test_kea_database_away_is_an_empty_answer_and_strict_raises_and_nobody_is_marked_away(
        self, app, tables, presence_module, monkeypatch
    ):
        from jen.models import db as db_module

        def away(*args, **kwargs):
            raise pymysql.err.OperationalError(2003, "Can't connect to MySQL server")

        macs = _tracked(50)
        monkeypatch.setattr(db_module, "get_kea_db", away)
        assert presence_module._current_ip_hostname_bulk(macs) == {}
        with pytest.raises(presence_module._LeaseLookupFailed):
            presence_module._current_ip_hostname_bulk(macs, strict=True)
        assert presence_module._has_active_lease(macs[0]) is True, "an unreadable lease store marked a client away"

    def test_readable_store_has_active_lease_answers_the_truth(self, app, tables, presence_module):
        assert presence_module._has_active_lease("aa:bb:cc:71:00:01") is True
        assert presence_module._has_active_lease("aa:bb:cc:71:00:03") is False  # its only lease is past its expiry

    @pytest.mark.parametrize("size", [50, 1000])
    def test_from_kea_it_is_one_read_of_the_leases_and_no_command_for_one_client(
        self, from_kea, db, presence_module, size
    ):
        _lease(db, f"{EAST_NET}.110", MAC_ONE, EAST, "one-east", seconds_left=600)
        _lease(db, f"{WEST_NET}.110", MAC_ONE, WEST, "one-west", seconds_left=3000)
        _lease(db, f"{EAST_NET}.111", MAC_TWO, EAST, None)
        kea_store.drop_lease_snapshot()
        del from_kea.kea.calls[:]
        macs = _tracked(size)
        found = presence_module._current_ip_hostname_bulk(macs)
        asked = [call[0] for call in from_kea.kea.calls if call[0].startswith("lease4-")]
        assert asked and "lease4-get-by-hw-address" not in asked, asked
        assert found == {macs[0]: (f"{WEST_NET}.110", "one-west"), macs[1]: (f"{EAST_NET}.111", "")}
        self.__class__._asked = getattr(self.__class__, "_asked", {})
        self.__class__._asked[size] = len(asked)
        if len(self._asked) == 2:
            assert self._asked[50] == self._asked[1000], (
                "the number of reads of the leases depends on the number of tracked clients"
            )


# ── F ────────────────────────────────────────────────────────────────────────

MEASURE_SUBNET = 27299


@pytest.mark.skipif(
    os.environ.get("JEN_Q272_MEASURE") != "1", reason="a measurement: set JEN_Q272_MEASURE=1 and read it with -s"
)
class TestAMeasurement:
    def test_ten_thousand_leases_one_thousand_tracked_clients(self, app, db, presence_module):
        def wipe():
            _exec(db, "DELETE FROM lease4 WHERE subnet_id=%s", (MEASURE_SUBNET,))

        wipe()
        try:
            base = int(ipaddress.ip_address("10.72.0.0"))
            for start in range(0, 10000, 1000):
                rows = range(start, start + 1000)
                sql = (
                    "INSERT INTO lease4 (address, hwaddr, valid_lifetime, expire, subnet_id, state) VALUES "
                    + ", ".join(["(%s, UNHEX(%s), 7200, NOW() + INTERVAL 1 HOUR, %s, 0)"] * 1000)
                )
                params = []
                for n in rows:
                    params += [base + n, f"AABBCC73{n:04X}", MEASURE_SUBNET]
                _exec(db, sql, params)
            macs = [f"aa:bb:cc:73:{n >> 8:02x}:{n & 255:02x}" for n in range(100)] + [
                f"aa:bb:cc:74:{n >> 8:02x}:{n & 255:02x}" for n in range(900)
            ]
            started = time.perf_counter()
            bulk = presence_module._current_ip_hostname_bulk(macs)
            bulk_seconds = time.perf_counter() - started
            started = time.perf_counter()
            each = {}
            for mac in macs:
                rows = plugin_api.leases4_of_mac(mac)
                if rows:
                    each[mac] = (rows[0].get("ip"), rows[0].get("hostname"))
            each_seconds = time.perf_counter() - started
            print(f"\nQ272 MEASURE bulk (one read, 1,000 tracked, 10,000 leases): {bulk_seconds:.3f} s")
            print(
                f"Q272 MEASURE per client (1,000 calls of leases4_of_mac, what Presence 1.3.0 did): {each_seconds:.3f} s"
            )
            assert len(bulk) == 100 and bulk == each
        finally:
            wipe()

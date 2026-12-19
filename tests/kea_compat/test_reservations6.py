"""
tests/kea_compat/test_reservations6.py
──────────────────────────────────────
(Q277) Jen's IPv6 reservations against REAL kea-dhcp6, with nothing faked between Jen's door (`kea_store.reservations6`, `reservation6_by_key`), its write functions
(`host6_writes.kea_add6`, `kea_update6`, `kea_get6`, `kea_delete6`) and the daemon. The expectations are the ones `pass/q277/k/FACTS6.md` measured on kea-dhcp6 3.0.5, 3.2.1 and
3.3.4 (the records are named in each test).

The daemon is the one `tests/kea_compat/kea6_config.py` builds (`KEA_COMPAT_URL6`): its own database as lease AND hosts database, the `host_cmds` hook, and ONE reservation
pair in its configuration FILE (subnet 2: `FILE_RESERVATIONS`). Jen is pointed at it the way a deployment is: a server whose `api6_url` is that socket, direct mode, `[kea6_db]`
blank, so `kea_store.engine6_hosts()` is `API` (Jen asks kea-dhcp6 for the database's reservations with `reservation-get-page`). What Jen reads is checked against what the TEST
asks Kea with its own plain HTTP request, never against what Jen asked.

  - the module runs against the database daemon (`KEA_COMPAT_URL6`): tests 1 to 6. In the workflow's second run of the IPv6 files (KEA_COMPAT_URL6 is the lease-file daemon) they
    skip, with a reason that names the lease file.
  - `TestAKeaDhcp6OnALeaseFile` runs in both runs: it asks the second daemon (`KEA_COMPAT_URL6F`, a lease file, no hosts database) whatever KEA_COMPAT_URL6 is.
  - `TestBothEnginesOnOneRealKea` reads the same reservations a second way, from the `hosts` and `ipv6_reservations` tables of the database kea-dhcp6 keeps them in, and needs
    KEA_COMPAT_DB_HOST (the PostgreSQL legs have none).

These tests WRITE to kea-dhcp6's hosts DATABASE through Kea's own commands. They change no file and no running configuration, so they carry the marker `kea_compat`, not
`kea_write` (that step recreates the daemon with a writable /etc/kea; nothing here needs it). Every reservation a test adds is deleted after the test, on a pass and on a
failure, and the module deletes what an earlier crashed run left, so the file runs twice in a row and in any order. Kea's sentences are not matched: results, keys and Jen's own
sentences are.
"""

import base64
import json
import os
import urllib.request

import pymysql
import pymysql.cursors
import pytest

from jen import extensions
from jen.services import kea as kea_svc
from jen.services import kea6 as kea6_svc
from jen.services import kea_store, plugin_store
from jen.services.kea_store import host6, host6_writes
from jen.services.kea_store.model import Scope, reservation_key6

URL6 = os.environ.get("KEA_COMPAT_URL6", "")
URL6F = os.environ.get("KEA_COMPAT_URL6F", "")
USER = os.environ.get("KEA_COMPAT_USER", "")
PASS = os.environ.get("KEA_COMPAT_PASS", "")
DB_HOST = os.environ.get("KEA_COMPAT_DB_HOST", "")
DB_PORT = int(os.environ.get("KEA_COMPAT_DB_PORT", "3306") or 3306)
DB_USER = os.environ.get("KEA_COMPAT_DB_USER", "kea")
DB_PASS = os.environ.get("KEA_COMPAT_DB_PASS", "kea_pw")
DB_NAME = os.environ.get("KEA_COMPAT_DB_NAME", "kea")

# True in the workflow's second run of the IPv6 files, the one pointed at the kea-dhcp6 on a LEASE FILE
LEASE_FILE_RUN = bool(URL6) and URL6F == URL6

pytestmark = [
    pytest.mark.kea_compat,
    pytest.mark.skipif(not URL6, reason="KEA_COMPAT_URL6 not set - the kea-dhcp6 half of the real-Kea suite"),
    # the compat run needs the door to ask kea-dhcp6 for its configuration file's reservations: tests/conftest.py makes that inert unless a test names this
    pytest.mark.usefixtures("real_config_reservations"),
]
needs_database = pytest.mark.skipif(
    LEASE_FILE_RUN,
    reason="this kea-dhcp6 keeps its leases in a lease file and has no hosts database: there is no hosts table, and Kea refuses a reservation-add into a database it does not have",
)
needs_mysql = pytest.mark.skipif(
    LEASE_FILE_RUN or not DB_HOST,
    reason=(
        "this kea-dhcp6 has no hosts database (a lease file): there is no hosts table for Jen's SQL engine to read"
        if LEASE_FILE_RUN
        else "KEA_COMPAT_DB_HOST not set - the MySQL half of the real-Kea suite (the PostgreSQL legs have none)"
    ),
)

EVERY = Scope.ALL
SERVER = {"id": 1, "name": "the compat kea-dhcp6", "api6_url": URL6, "api6_user": USER, "api6_pass": PASS}
#: what the module's reservations carry in their identifiers: a DUID or a MAC with 77:7a (Q277, lane T) in it, which no other module of this suite uses
MINE = "02:77:7a"
ADDED = []  # (subnet, identifier type name, identifier hex) of every reservation a test may have added: deleted after the test

#: the two reservations the daemon's configuration FILE holds (subnet 2), as the keys Jen gives them
FILE_KEYS = {
    reservation_key6(2, "duid", "0003000102bb00000001"),
    reservation_key6(2, "hw-address", "02bb00000002"),
}


def duid_hex(n) -> str:
    return f"0003000102777a0000{n:02x}"


def mac_hex(n) -> str:
    return f"02777a0000{n:02x}"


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


def kea_get(subnet, id_name, hexed) -> dict:
    """`reservation-get` of the DATABASE's copy, asked by the test."""
    return ask(
        "reservation-get",
        {
            "subnet-id": subnet,
            "identifier-type": id_name,
            "identifier": hexed,
            "operation-target": "database",
        },
    )


def kea_database_walk() -> list:
    """Every reservation of kea-dhcp6's hosts DATABASE as the test walks it itself (the cursor FACTS6 K1.1b measured: source 1 alone)."""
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


def _delete(subnet, id_name, hexed):
    ask(
        "reservation-del",
        {"subnet-id": subnet, "identifier-type": id_name, "identifier": hexed, "operation-target": "database"},
    )


def put(subnet, id_name, hexed, hostname="", addresses=(), prefixes=(), expect=0, **extra):
    """Add one reservation through JEN's write function, registered for deletion after the test. `extra` is Kea's own key names (`client-classes`, `option-data`...)."""
    reservation = {
        **host6_writes.reservation6(id_name, hexed, hostname, addresses, prefixes),
        "subnet-id": subnet,
        **extra,
    }
    ADDED.append((subnet, id_name, hexed))
    reply = host6_writes.kea_add6(reservation)
    assert reply.get("result") == expect, (hexed, reply.get("text"))
    return reply


def mine(rows):
    return [row for row in rows if MINE.replace(":", "") in row["identifier_hex"].lower()]


def rows_now():
    return kea_store.reservations6(scope=EVERY, fresh=True, whole=True).rows


def delete_ours():
    """Everything of this module in the hosts database, found by what it carries, and whatever a test registered."""
    if LEASE_FILE_RUN or not URL6:
        return
    for raw in kea_database_walk():
        found = next((raw[name] for name in ("duid", "hw-address", "flex-id") if name in raw), "")
        if MINE in found.lower():
            name = next(name for name in ("duid", "hw-address", "flex-id") if name in raw)
            _delete(raw["subnet-id"], name, found)
    while ADDED:
        _delete(*ADDED.pop())
    host6.drop6()


@pytest.fixture(scope="module", autouse=True)
def jen_at_kea6():
    """Jen pointed at the compat kea-dhcp6 and nothing else: direct mode, the one server, `[kea6_db]` blank (so the engine is the API one). The write functions send
    to dhcp6 with no server (`kea_command(..., server=None)`), which is the `[kea6]` globals: set to the same socket."""
    names = (
        "KEA_CONNECTION_MODE",
        "KEA_SERVERS",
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
    extensions.KEA_CONNECTION_MODE = "direct"
    extensions.KEA_SERVERS = [SERVER]
    extensions.KEA6_API_URL, extensions.KEA6_API_USER, extensions.KEA6_API_PASS = URL6, USER, PASS
    extensions.KEA6_API_WITHHELD = ""
    extensions.KEA6_DB_HOST, extensions.KEA6_DB_HOLDS_HOSTS, extensions.KEA6_DB_WITHHELD = "", True, ""
    kea_svc.get_active_kea_server = lambda: SERVER
    host6.drop6()
    try:
        delete_ours()
        yield
    finally:
        try:
            delete_ours()
        finally:
            kea_svc.get_active_kea_server = real_server
            for name, value in saved.items():
                setattr(extensions, name, value)
            host6.drop6()


@pytest.fixture(autouse=True)
def _after_each():
    """A test's reservations go after the test, on a pass and on a failure, and Jen's reading of Kea's configuration is forgotten both before and after."""
    host6.drop6()
    yield
    try:
        delete_ours()
    finally:
        host6.drop6()


@pytest.fixture(scope="module")
def database_daemon(jen_at_kea6):
    """The leg's daemon is the one with a hosts database and `host_cmds`: a leg whose daemon lacks either FAILS here, it is not skipped."""
    if LEASE_FILE_RUN:
        pytest.skip(needs_database.kwargs["reason"])
    configuration = ask("config-get")["arguments"]["Dhcp6"]
    assert configuration.get("hosts-databases") or configuration.get("hosts-database"), (
        "kea-dhcp6 of this leg names no hosts database"
    )
    assert any("host_cmds" in str(hook.get("library")) for hook in configuration.get("hooks-libraries") or []), (
        "kea-dhcp6 of this leg loads no host_cmds hook"
    )
    return configuration


# ── what Jen lists of a database's reservations ─────────────────────────────────────────────────────────────────────────────────────────────


@needs_database
class TestJenListsWhatKeaHolds:
    @pytest.mark.parametrize(
        "case",
        [
            pytest.param(
                {
                    "subnet": 2,
                    "id_name": "duid",
                    "hexed": duid_hex(1),
                    "hostname": "q277t-by-duid",
                    "addresses": ["2001:db8:2::7701"],
                },
                id="duid and an address",
            ),
            pytest.param(
                {
                    "subnet": 2,
                    "id_name": "hw-address",
                    "hexed": mac_hex(2),
                    "hostname": "Q277t-By-Mac.Example.org",
                    "addresses": ["2001:db8:2::7702"],
                    "prefixes": ["2001:db8:9100::/56"],
                },
                id="hw-address, an address and a prefix",
            ),
            pytest.param(
                {"subnet": 3, "id_name": "duid", "hexed": duid_hex(3), "hostname": "q277t-name-only"},
                id="a hostname only",
            ),
            pytest.param(
                {
                    "subnet": 1,
                    "id_name": "duid",
                    "hexed": duid_hex(4),
                    "addresses": ["2001:db8:1::7704", "2001:db8:1::7705"],
                },
                id="two addresses and no hostname",
            ),
        ],
    )
    def test_kea_add6_then_reservations6_lists_it_with_the_row_host6_describes(self, database_daemon, case):
        subnet, id_name, hexed = case["subnet"], case["id_name"], case["hexed"]
        put(subnet, id_name, hexed, case.get("hostname", ""), case.get("addresses", ()), case.get("prefixes", ()))
        listed = [row for row in rows_now() if row["identifier_hex"] == hexed.upper() and row["subnet_id"] == subnet]
        assert len(listed) == 1, [row["key"] for row in rows_now()]
        row = listed[0]
        asked = kea_get(subnet, id_name, hexed)
        assert asked["result"] == 0, asked.get("text")
        # the row IS the one host6 describes for what Kea itself answers for that client
        assert dict(row) == host6.row6_of(asked["arguments"], subnet, host6.DATABASE)
        assert row["key"] == reservation_key6(subnet, id_name, hexed)
        assert (row["id_name"], row["identifier_hex"], row["subnet_id"]) == (id_name, hexed.upper(), subnet)
        assert row["id_type"] == {"hw-address": 0, "duid": 1}[id_name]
        assert row["hostname"] == case.get("hostname", "")
        assert row["addresses"] == tuple(case.get("addresses", ()))
        assert row["prefixes"] == tuple(case.get("prefixes", ()))
        assert (row["source"], row["shadowed"], row["host_id"]) == ("database", False, None)
        assert [entry["type"] for entry in row["reservations"]] == [0] * len(row["addresses"]) + [2] * len(
            row["prefixes"]
        )

    def test_it_is_read_by_its_key_too(self, database_daemon):
        put(2, "duid", duid_hex(5), "q277t-by-key", ["2001:db8:2::7706"])
        key = reservation_key6(2, "duid", duid_hex(5))
        row = kea_store.reservation6_by_key(key, scope=EVERY, fresh=True)
        assert row is not None and row["hostname"] == "q277t-by-key" and row["source"] == "database"
        assert kea_store.reservation6_by_key(reservation_key6(2, "duid", duid_hex(6)), scope=EVERY, fresh=True) is None


# ── the page walk ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────


@needs_database
class TestThePageWalk:
    def test_every_reservation_is_listed_once_and_none_of_the_files_is_listed_as_a_database_row(
        self, database_daemon, monkeypatch
    ):
        # `reservation-get-page` begins with the configuration FILE's reservations unless the walk starts at the first database (FACTS6 K1.1)
        monkeypatch.setattr(host6, "HOST_PAGE_LIMIT", 2)
        for n, subnet in ((1, 1), (2, 2), (3, 3), (4, 1), (5, 2)):
            put(subnet, "duid", duid_hex(10 + n), f"q277t-page-{n}", [f"2001:db8:{subnet}::77{n:02d}"])
        sent = []
        real = kea_svc.kea_command

        def spy(command, service="dhcp4", arguments=None, server=None, timeout=10):
            sent.append((command, dict(arguments or {})))
            return real(command, service, arguments, server=server, timeout=timeout)

        monkeypatch.setattr(kea_svc, "kea_command", spy)
        rows = rows_now()
        pages = [arguments for command, arguments in sent if command == "reservation-get-page"]
        assert len(pages) >= 3, "five reservations, two to a page: the walk took more than one page"
        assert pages[0] == {"limit": 2, "from": 0, "source-index": 1}
        ours = mine(rows)
        assert sorted(row["hostname"] for row in ours) == [f"q277t-page-{n}" for n in range(1, 6)]
        keys = [row["key"] for row in rows]
        assert len(keys) == len(set(keys)), "a reservation is listed twice"
        # the daemon's configuration file reserves two clients: each is listed once, as the FILE's
        for key in FILE_KEYS:
            held = [row for row in rows if row["key"] == key]
            assert [row["source"] for row in held] == ["config"], held
        assert {row["key"] for row in rows if row["source"] == "database"} >= {row["key"] for row in ours}
        assert FILE_KEYS.isdisjoint(row["key"] for row in rows if row["source"] == "database")

    def test_the_file_rows_are_what_the_job_wrote(self, database_daemon):
        rows = {row["key"]: row for row in rows_now() if row["source"] == "config"}
        assert set(rows) >= FILE_KEYS
        printer = rows[reservation_key6(2, "duid", "0003000102bb00000001")]
        assert (printer["hostname"], printer["addresses"], printer["subnet_id"]) == (
            "cfg-printer",
            ("2001:db8:2::10",),
            2,
        )
        router = rows[reservation_key6(2, "hw-address", "02bb00000002")]
        assert router["addresses"] == ("2001:db8:2::11", "2001:db8:2::12")
        assert router["prefixes"] == ("2001:db8:9000::/56",) and router["raw"]["user-context"] == {
            "comment": "from the file"
        }


# ── writes ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────


@needs_database
class TestWrites:
    def test_an_update_of_the_edited_reservation_keeps_what_was_not_edited_and_a_delete_removes_it(
        self, database_daemon
    ):
        classes, options = ["KNOWN"], [{"name": "dns-servers", "data": "2001:db8:2::1"}]
        put(
            2,
            "duid",
            duid_hex(20),
            "q277t-before",
            ["2001:db8:2::7720"],
            [],
            **{"client-classes": classes, "option-data": options, "user-context": {"comment": "kept"}},
        )
        key = reservation_key6(2, "duid", duid_hex(20))
        row = kea_store.reservation6_by_key(key, scope=EVERY, fresh=True)
        assert row is not None and row["classes"] == "KNOWN"
        new = {
            **host6_writes.edited6(row["raw"], "q277t-after", list(row["addresses"]), list(row["prefixes"])),
            "subnet-id": 2,
        }
        reply = host6_writes.kea_update6(new)
        assert reply["result"] == 0, reply.get("text")
        now = kea_get(2, "duid", duid_hex(20))
        assert now["result"] == 0, now.get("text")
        kept = now["arguments"]
        assert kept["hostname"] == "q277t-after" and kept["ip-addresses"] == ["2001:db8:2::7720"]
        assert kept["client-classes"] == ["KNOWN"]
        assert [(o["name"], o["data"]) for o in kept["option-data"]] == [("dns-servers", "2001:db8:2::1")]
        assert kept["user-context"] == {"comment": "kept"}
        # Jen's own read agrees, and the update is delete plus add: the identity is the key, never a row id
        again = kea_store.reservation6_by_key(key, scope=EVERY, fresh=True)
        assert again["hostname"] == "q277t-after" and again["host_id"] is None
        gone = host6_writes.kea_delete6(2, "duid", duid_hex(20))
        assert gone["result"] == 0, gone.get("text")
        assert kea_store.reservation6_by_key(key, scope=EVERY, fresh=True) is None
        assert kea_get(2, "duid", duid_hex(20))["result"] == 3

    def test_an_update_kea_refuses_leaves_the_original_gone(self, database_daemon):
        """FACTS6 K1.3 f: an update is a delete and an add, and when the add is refused (an address another DATABASE reservation holds) the original is NOT put back. The page's
        recovery path (read after a failed update, put the old reservation back) is pinned to that real answer, and to Kea accepting the old reservation again."""
        assert database_daemon.get("ip-reservations-unique") is not False
        put(2, "duid", duid_hex(30), "q277t-victim", ["2001:db8:2::7730"])
        put(2, "duid", duid_hex(31), "q277t-holder", ["2001:db8:2::7731"])
        original = kea_get(2, "duid", duid_hex(30))["arguments"]
        key = reservation_key6(2, "duid", duid_hex(30))
        row = kea_store.reservation6_by_key(key, scope=EVERY, fresh=True)
        wanted = {**host6_writes.edited6(row["raw"], "q277t-victim", ["2001:db8:2::7731"], []), "subnet-id": 2}
        reply = host6_writes.kea_update6(wanted)
        assert reply["result"] == 1 and not reply.get("transport") and not reply.get("said_by_jen"), reply
        assert kea_get(2, "duid", duid_hex(30))["result"] == 3, "the original is gone"
        assert kea_store.reservation6_by_key(key, scope=EVERY, fresh=True) is None
        holder = kea_store.reservation6_by_key(reservation_key6(2, "duid", duid_hex(31)), scope=EVERY, fresh=True)
        assert holder is not None and holder["addresses"] == ("2001:db8:2::7731",), "the other reservation is untouched"
        # the recovery: what Jen read before the update goes back, and Kea takes it
        back = host6_writes.kea_add6(original)
        assert back["result"] == 0, back.get("text")
        restored = kea_get(2, "duid", duid_hex(30))
        assert restored["result"] == 0 and restored["arguments"] == original

    def test_kea_accepts_in_its_database_an_address_and_a_client_the_file_reserves(self, database_daemon):
        """FACTS6 K1.4 a and b: Kea checks nothing against its configuration FILE, so `taken6` is the only guard."""
        rows = rows_now()
        printer_hex = "0003000102BB00000001"
        # the guard sees both before anything is written
        assert host6.taken6(rows, 2, "duid", duid_hex(40).upper(), ["2001:db8:2::10"], [], True) == (
            False,
            ["2001:db8:2::10"],
        )
        assert host6.taken6(rows, 2, "duid", printer_hex, ["2001:db8:2::7740"], [], True) == (True, [])
        put(2, "duid", duid_hex(40), "q277t-same-address-as-the-file", ["2001:db8:2::10"])
        put(2, "duid", printer_hex.lower(), "q277t-same-client-as-the-file", ["2001:db8:2::7741"])
        listed = rows_now()
        copy = next(row for row in listed if row["hostname"] == "q277t-same-client-as-the-file")
        assert copy["source"] == "database" and copy["shadowed"] is True, "Kea uses the file's; Jen says so"
        same = [row for row in listed if row["key"] == reservation_key6(2, "duid", printer_hex.lower())]
        assert sorted(row["source"] for row in same) == ["config", "database"]
        assert kea_store.reservation6_by_key(copy["key"], scope=EVERY, fresh=True)["source"] == "config"
        # deleting the database copy leaves the file's reservation where it is
        assert host6_writes.kea_delete6(2, "duid", printer_hex.lower())["result"] == 0
        after = [row for row in rows_now() if row["key"] == copy["key"]]
        assert [row["source"] for row in after] == ["config"]


# ── the two engines ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────


def _connect():
    return pymysql.connect(
        host=DB_HOST,
        port=DB_PORT,
        user=DB_USER,
        password=DB_PASS,
        database=DB_NAME,
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=True,
        charset="utf8mb4",
        init_command="SET time_zone = '+00:00'",
    )


def _comparable(rows):
    """What both engines must agree on: everything but the table's own row ids and Kea's own object (as `tests/test_q277_engine.py::_comparable` does)."""
    out = []
    for row in rows:
        entries = [
            {k: v for k, v in entry.items() if k not in ("reservation_id", "iaid")} for entry in row["reservations"]
        ]
        out.append(
            {k: v for k, v in row.items() if k not in ("host_id", "raw", "reservations")} | {"reservations": entries}
        )
    return out


@pytest.fixture(scope="module")
def sql_side(database_daemon):
    """`[kea6_db]` pointed at the database kea-dhcp6 keeps its reservations in (skips when it is not MySQL/MariaDB)."""
    kind = ((database_daemon.get("hosts-databases") or [{}])[0] or {}).get("type")
    if kind != "mysql":
        pytest.skip(
            f"kea-dhcp6 keeps its reservations in a {kind or 'unknown'} store, not in MySQL/MariaDB: no table for Jen's SQL engine"
        )
    from jen.models.db import reset_kea_pools

    extensions.KEA_DB_HOST, extensions.KEA_DB_PORT = DB_HOST, DB_PORT
    extensions.KEA_DB_USER, extensions.KEA_DB_PASS = DB_USER, DB_PASS
    extensions.KEA_DB_NAME, extensions.KEA_DB_SSL_CA = DB_NAME, ""
    extensions.KEA6_DB_HOST, extensions.KEA6_DB_PORT = DB_HOST, DB_PORT
    extensions.KEA6_DB_USER, extensions.KEA6_DB_PASS = DB_USER, DB_PASS
    extensions.KEA6_DB_NAME, extensions.KEA6_DB_SSL_CA = DB_NAME, ""
    reset_kea_pools()
    yield
    reset_kea_pools()


def _both(function):
    """`(answer of the SQL engine, answer of the API engine)` for the same data in the same database."""
    out = []
    for holds in (True, False):
        extensions.KEA6_DB_HOLDS_HOSTS = holds
        host6.drop6()
        assert kea_store.engine6_hosts() == (kea_store.SQL if holds else kea_store.API)
        out.append(function())
    return out


@needs_mysql
class TestBothEnginesOnOneRealKea:
    def _seed(self):
        put(
            2,
            "duid",
            duid_hex(50),
            "q277t-sql-rich",
            ["2001:db8:2::7750", "2001:db8:2::7751"],
            ["2001:db8:9200::/56"],
            **{"client-classes": ["KNOWN"]},
        )
        put(2, "hw-address", mac_hex(51), "Q277t-Sql-Mixed.Example.org", ["2001:db8:2::7752"])
        put(3, "duid", duid_hex(52), "q277t-sql-name-only")
        put(1, "duid", duid_hex(53), "", ["2001:db8:1::7753"])
        put(0, "duid", duid_hex(54), "q277t-sql-global", ["2001:db8:ffff::7754"])

    def test_the_rows_are_the_same_on_both_engines(self, sql_side):
        self._seed()
        from_table, from_kea = _both(lambda: _comparable(rows_now()))
        assert from_table == from_kea
        ours = [row for row in from_kea if MINE.replace(":", "") in row["identifier_hex"].lower()]
        assert len(ours) == 5, "two engines that both listed nothing would be alike"
        assert {row["source"] for row in from_kea} == {"database", "config"}
        assert {row["key"] for row in from_kea if row["source"] == "config"} >= FILE_KEYS

    def test_the_counts_and_a_key_are_the_same_on_both_engines(self, sql_side):
        self._seed()
        from_table, from_kea = _both(lambda: kea_store.reservation6_counts(scope=EVERY))
        assert from_table == from_kea and from_kea
        key = reservation_key6(2, "duid", duid_hex(50))
        by_table, by_kea = _both(lambda: _comparable([kea_store.reservation6_by_key(key, scope=EVERY, fresh=True)]))
        assert by_table == by_kea and by_kea[0]["hostname"] == "q277t-sql-rich"

    def test_a_row_the_table_holds_is_the_row_kea_gives(self, sql_side):
        """The table's own rows, read by the test with plain SQL, are the rows Jen lists from it (the same identifier bytes, the same address text)."""
        self._seed()
        extensions.KEA6_DB_HOLDS_HOSTS = True
        host6.drop6()
        with _connect() as connection, connection.cursor() as cursor:
            cursor.execute(
                "SELECT HEX(dhcp_identifier) AS hexed, dhcp_identifier_type AS id_type, dhcp6_subnet_id AS subnet, hostname FROM hosts "
                "WHERE dhcp6_subnet_id IS NOT NULL AND HEX(dhcp_identifier) LIKE %s ORDER BY host_id",
                ("%777A00%",),
            )
            table = cursor.fetchall()
        listed = mine(rows_now())
        assert sorted((r["hexed"], r["id_type"], r["subnet"], r["hostname"] or "") for r in table) == sorted(
            (row["identifier_hex"], row["id_type"], row["subnet_id"], row["hostname"]) for row in listed
        )
        assert len(table) == 5


# ── a kea-dhcp6 on a lease file ─────────────────────────────────────────────────────────────────────────────────────────────────────────────


@pytest.fixture
def at_the_lease_file_daemon(kea6f, monkeypatch):
    """Jen pointed at the SECOND daemon of the leg (a lease file, no hosts database, `host_cmds` loaded) for one test."""
    monkeypatch.setitem(SERVER, "api6_url", kea6f)
    monkeypatch.setattr(extensions, "KEA6_API_URL", kea6f)
    monkeypatch.setattr(extensions, "KEA6_DB_HOST", "")
    host6.drop6()
    return kea6f


class TestAKeaDhcp6OnALeaseFile:
    def test_the_files_reservations_are_listed_and_a_new_one_goes_to_the_file(
        self, at_the_lease_file_daemon, monkeypatch
    ):
        url = at_the_lease_file_daemon
        sent = []
        real = kea_svc.kea_command

        def spy(command, service="dhcp4", arguments=None, server=None, timeout=10):
            sent.append(command)
            return real(command, service, arguments, server=server, timeout=timeout)

        monkeypatch.setattr(kea_svc, "kea_command", spy)
        configuration = ask("config-get", url=url)["arguments"]["Dhcp6"]
        assert not (configuration.get("hosts-databases") or configuration.get("hosts-database")), (
            "this daemon has no hosts database"
        )
        assert kea_store.engine6_hosts() == kea_store.API
        assert host6_writes.new_goes_to6() == host6_writes.CONFIG
        rows = rows_now()
        assert {row["key"] for row in rows} == FILE_KEYS, [row["key"] for row in rows]
        assert {row["source"] for row in rows} == {"config"}
        by_key = {row["key"]: row for row in rows}
        assert by_key[reservation_key6(2, "duid", "0003000102bb00000001")]["hostname"] == "cfg-printer"
        assert by_key[reservation_key6(2, "hw-address", "02bb00000002")]["addresses"] == (
            "2001:db8:2::11",
            "2001:db8:2::12",
        )
        assert "reservation-get-page" not in sent, (
            "a daemon with no hosts database is never asked for a page of its database"
        )
        assert "config-get" in sent

    def test_kea_add6_answers_keas_own_refusal_and_adds_nothing(self, at_the_lease_file_daemon):
        """FACTS6 K1.2 (nodb): `reservation-add` with `operation-target: database` and no hosts database is result 1 (the sentence differs by version and is not matched)."""
        url = at_the_lease_file_daemon
        before = [row["key"] for row in rows_now()]
        reply = host6_writes.kea_add6(
            {
                **host6_writes.reservation6("duid", duid_hex(60), "q277t-nowhere", ["2001:db8:2::7760"], []),
                "subnet-id": 2,
            }
        )
        assert reply.get("result") == 1, reply
        assert not reply.get("transport") and not reply.get("said_by_jen"), "it is Kea's answer, not Jen's"
        assert [row["key"] for row in rows_now()] == before
        assert (
            ask("reservation-get", {"subnet-id": 2, "identifier-type": "duid", "identifier": duid_hex(60)}, url=url)[
                "result"
            ]
            == 3
        )


# ── what a plugin reads ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────


def as_a_plugin_reads_it(row) -> dict:
    """The door's row of a reservation as `plugin_api.reservations6` gives it: six keys, `subnet_id` None for kea-dhcp6's global ones (the door says 0)."""
    return {
        "addresses": tuple(row["addresses"]),
        "prefixes": tuple(row["prefixes"]),
        "hostname": row["hostname"],
        "ident_hex": row["identifier_hex"],
        "ident_type": row["id_type"],
        "subnet_id": row["subnet_id"] or None,
    }


def in_one_order(rows) -> list:
    return sorted(rows, key=lambda row: (row["ident_hex"], row["subnet_id"] or 0, row["hostname"]))


@pytest.fixture
def ipv6_is_on(monkeypatch):
    monkeypatch.setattr(kea6_svc, "is_ipv6_enabled", lambda: True)


@needs_database
class TestAPluginReadsWhatTheDoorReads:
    """(Q279) `plugin_api.reservations6` against this daemon (its hosts database AND its configuration file): every row the door lists that the file
    does not shadow, in a plugin's shape, and a global reservation's `subnet_id` is None."""

    def test_every_reservation_is_the_doors_row_in_a_plugins_shape(self, database_daemon, ipv6_is_on):
        put(
            2,
            "duid",
            duid_hex(70),
            "q279t-plugin-rich",
            ["2001:db8:2::7770", "2001:db8:2::7771"],
            ["2001:db8:9300::/56"],
        )
        put(2, "hw-address", mac_hex(71), "Q279t-Plugin-Mac.Example.org", ["2001:db8:2::7772"])
        put(0, "duid", duid_hex(72), "q279t-plugin-global", ["2001:db8:ffff::7773"])
        door = [as_a_plugin_reads_it(row) for row in rows_now() if not row["shadowed"]]
        got = plugin_store.reservations6()
        assert in_one_order(got) == in_one_order(door)
        assert all(
            set(row) == {"addresses", "prefixes", "hostname", "ident_hex", "ident_type", "subnet_id"} for row in got
        )
        by_name = {row["hostname"]: row for row in got}
        assert by_name["q279t-plugin-global"]["subnet_id"] is None
        assert by_name["q279t-plugin-rich"]["prefixes"] == ("2001:db8:9300::/56",)
        assert (
            by_name["q279t-plugin-rich"]["ident_type"] == 1
            and by_name["Q279t-Plugin-Mac.Example.org"]["ident_type"] == 0
        )
        assert {"cfg-printer"} <= set(by_name), "the configuration file's reservations are in the answer"

    def test_a_daemon_that_does_not_answer_is_a_raise_and_the_door_s_rows_are_not_the_answer(
        self, database_daemon, ipv6_is_on, monkeypatch
    ):
        put(2, "duid", duid_hex(73), "q279t-plugin-silent", ["2001:db8:2::7774"])
        monkeypatch.setitem(SERVER, "api6_url", "http://127.0.0.1:1/")
        host6.drop6()
        with pytest.raises(kea_store.StoreUnavailable):
            plugin_store.reservations6()


class TestAPluginReadsAKeaDhcp6OnALeaseFile:
    """(Q279) A daemon with no hosts database: the answer is the configuration file's reservations, as the door lists them."""

    def test_the_files_reservations_are_the_answer(self, at_the_lease_file_daemon, ipv6_is_on):
        got = plugin_store.reservations6()
        assert in_one_order(got) == in_one_order([as_a_plugin_reads_it(row) for row in rows_now()])
        assert sorted(row["hostname"] for row in got)[0] == "cfg-printer" and len(got) == len(FILE_KEYS)
        assert {row["subnet_id"] for row in got} == {2}


@pytest.fixture
def at_the_daemon_with_no_hooks(kea6n, monkeypatch):
    """Jen pointed at the THIRD daemon of the leg (no hook library at all, a lease file, no hosts database) for one test."""
    monkeypatch.setitem(SERVER, "api6_url", kea6n)
    monkeypatch.setattr(extensions, "KEA6_API_URL", kea6n)
    monkeypatch.setattr(extensions, "KEA6_DB_HOST", "")
    host6.drop6()
    return kea6n


class TestAPluginReadsAKeaDhcp6WithNoHookLibrary:
    """(Q279) With no `host_cmds` there is no command for a hosts database, and this daemon has none: `config-get` is built in, so the answer is the configuration
    file's reservations and not a raise. (Unrun when written: the first compat run says whether the daemon answers so; the expectation comes from the code, not from a run.)"""

    def test_the_files_reservations_are_the_answer(self, at_the_daemon_with_no_hooks, ipv6_is_on):
        got = plugin_store.reservations6()
        assert len(got) == len(FILE_KEYS) and {row["subnet_id"] for row in got} == {2}
        assert in_one_order(got) == in_one_order([as_a_plugin_reads_it(row) for row in rows_now()])

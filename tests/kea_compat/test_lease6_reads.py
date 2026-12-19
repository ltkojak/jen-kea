"""
tests/kea_compat/test_lease6_reads.py
─────────────────────────────────────
(Q276) Jen's IPv6 lease engine against ONE real kea-dhcp6, with nothing faked between Jen's door (`kea_store.lease6_page` and its three neighbors) and the daemon.

The daemon is the one `tests/kea_compat/kea6_config.py` builds (the `lease_cmds` hook, the control socket on `KEA_COMPAT_URL6`). Jen is pointed at it the way
a deployment is: a server whose `api6_url`, `api6_user` and `api6_pass` are that socket, direct mode, and `[kea6_db]` blank, so `kea_store.engine6()` is `API`.
The leases are put there through Kea itself (`lease6-add`), so every lease is one Kea wrote, and what Jen reads is compared with what the TEST asks Kea with
its own plain HTTP request (`lease6-get-all`, `lease6-get`), never with what Jen asked.

`TestBothEnginesOnOneRealKea` reads the same leases a second way, from the `lease6` table of the database kea-dhcp6 keeps them in, with Jen's SQL engine, and
compares the two. It skips unless the leg's kea-dhcp6 keeps its leases in MySQL/MariaDB and `KEA_COMPAT_DB_HOST` names it (the PostgreSQL legs have no such
host, a lease-file daemon has no database). The one difference the design names is asserted as a difference: a lease that never expires is current where Jen
asks Kea, and Kea's own table row for it carries the renewal moment in `expire`, so the SQL reading calls it not current.

`TestARealKeaDhcp6WithoutTheHook` runs only against a daemon started WITHOUT `lease_cmds` (`KEA_COMPAT_NO_LEASE_CMDS=1`): the compat job starts one daemon with
the hook, so it skips there; the proof on the test machine starts the other (`pass/q276/k/`), and the file's other classes skip itself on it.

Every test skips unless KEA_COMPAT_URL6 is set. Every lease this module adds is deleted after the test that added it (the seeded ones after the module), on a
pass and on a failure, so the file runs twice in a row and in any order. Kea's sentences are not matched: results, keys and Jen's own sentences are.
"""

import ast
import base64
import datetime
import ipaddress
import json
import math
import os
import pathlib
import time
import urllib.request

import pymysql
import pymysql.cursors
import pytest

from jen import extensions
from jen.services import kea as kea_svc
from jen.services import kea6 as kea6_svc
from jen.services import kea_store, plugin_store
from jen.services.kea_store import api_engine6
from jen.services.kea_store.model import INFINITE_LIFETIME, LEASE6_SORTS, Lease6Query, Scope, StoreUnavailable

URL6 = os.environ.get("KEA_COMPAT_URL6", "")
USER = os.environ.get("KEA_COMPAT_USER", "")
PASS = os.environ.get("KEA_COMPAT_PASS", "")
NO_HOOK = os.environ.get("KEA_COMPAT_NO_LEASE_CMDS", "") == "1"
DB_HOST = os.environ.get("KEA_COMPAT_DB_HOST", "")
DB_PORT = int(os.environ.get("KEA_COMPAT_DB_PORT", "3306") or 3306)
DB_USER = os.environ.get("KEA_COMPAT_DB_USER", "kea")
DB_PASS = os.environ.get("KEA_COMPAT_DB_PASS", "kea_pw")
DB_NAME = os.environ.get("KEA_COMPAT_DB_NAME", "kea")
RESULTS = os.environ.get("KEA_COMPAT_RESULTS", "")
VERSION = os.environ.get("KEA_COMPAT_VERSION", "unknown")

pytestmark = [
    pytest.mark.kea_compat,
    pytest.mark.skipif(not URL6, reason="KEA_COMPAT_URL6 not set - the kea-dhcp6 half of the real-Kea suite"),
]
needs_hook = pytest.mark.skipif(
    NO_HOOK, reason="this daemon was started without lease_cmds (KEA_COMPAT_NO_LEASE_CMDS=1)"
)
needs_no_hook = pytest.mark.skipif(not NO_HOOK, reason="KEA_COMPAT_NO_LEASE_CMDS is not 1: this daemon has the hook")
# (Q277) True in the workflow's second run of this file, the one pointed at the kea-dhcp6 on a LEASE FILE (`KEA_COMPAT_URL6` is `KEA_COMPAT_URL6F` there)
LEASE_FILE_RUN = bool(URL6) and os.environ.get("KEA_COMPAT_URL6F", "") == URL6
needs_mysql = pytest.mark.skipif(
    not DB_HOST,
    reason=(
        "this kea-dhcp6 keeps its leases in a lease file (memfile), not a database: there is no lease6 table for Jen's SQL engine to read"
        if LEASE_FILE_RUN
        else "KEA_COMPAT_DB_HOST not set - the MySQL half of the real-Kea suite (the PostgreSQL legs and a lease-file daemon have none)"
    ),
)

EVERY = Scope.ALL
FACTS = {}
SERVER = {"id": 1, "name": "the compat kea-dhcp6", "api6_url": URL6, "api6_user": USER, "api6_pass": PASS}
#: a DUID fragment every lease of this module has (`duid(n)` below: 02:76 is Q276) and no other module's lease has: the search that selects "ours"
MINE_DUIDS = "0276000000"

TYPE_NUMBERS = {"IA_NA": 0, "IA_TA": 1, "IA_PD": 2}
ROW_KEYS = {
    "address",
    "duid_hex",
    "mac",
    "mac_source",
    "valid_lifetime",
    "expire",
    "obtained",
    "subnet_id",
    "pref_lifetime",
    "lease_type",
    "lease_type_name",
    "iaid",
    "prefix_len",
    "hostname",
    "state",
    "expired",
    "expires_soon",
}

# n, address, subnet, kind, prefix length, hostname as sent, hardware address, state, valid lifetime, seconds until the end (None: it was just made), current?
# No two end at the same second, and none ends within ten minutes of the hour the "expires soon" filter draws.
SEEDS = [
    {
        "n": 1,
        "address": "2001:db8:1::2761",
        "subnet": 1,
        "hostname": "Q276-Alpha.Example.org",
        "hw": "02:76:aa:00:00:01",
        "valid": 5400,
    },
    {"n": 2, "address": "2001:db8:2::2762", "subnet": 2, "valid": 1800},
    {"n": 3, "address": "2001:db8:3::2763", "subnet": 3, "hostname": "q276-gamma", "valid": 86400},
    {
        "n": 4,
        "address": "2001:db8:3::2764",
        "subnet": 3,
        "hostname": "q276-expired",
        "valid": 3600,
        "ends_in": -600,
        "current": False,
    },
    {
        "n": 5,
        "address": "2001:db8:1::2765",
        "subnet": 1,
        "hostname": "q276-declined",
        "valid": 3600,
        "state": 1,
        "current": False,
    },
    {"n": 6, "address": "2001:db8:8000:2700::", "subnet": 1, "kind": "IA_PD", "plen": 56, "valid": 7200},
    {
        "n": 7,
        "address": "2001:db8:8000:2800::",
        "subnet": 1,
        "kind": "IA_PD",
        "plen": 56,
        "hostname": "q276-pd-two",
        "valid": 14400,
    },
]
OURS = {s["address"] for s in SEEDS}
EXTRA = []  # (address, kind) of every lease a test added beyond the seeds: deleted after the test


def number(address) -> int:
    return int(ipaddress.IPv6Address(address))


def duid(n) -> str:
    """A DUID-LL over a made-up MAC (02:76:00:00:00:nn), in the range of this module."""
    return f"00:03:00:01:02:76:00:00:00:{n:02x}"


def ask(command, arguments=None):
    """One command to the daemon by plain HTTP, Kea's own reply: what the TEST asks, nothing of Jen's client in between."""
    body = {"command": command}
    if arguments is not None:
        body["arguments"] = arguments
    request = urllib.request.Request(  # nosec B310 - the compat job's own loopback daemon
        URL6, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}
    )
    if USER:
        request.add_header("Authorization", "Basic " + base64.b64encode(f"{USER}:{PASS}".encode()).decode())
    with urllib.request.urlopen(request, timeout=60) as response:  # nosec B310
        reply = json.loads(response.read())
    return reply[0] if isinstance(reply, list) else reply


def kea_all() -> list:
    """Every lease kea-dhcp6 holds, asked by the test with `lease6-get-all`."""
    reply = ask("lease6-get-all")
    assert reply.get("result") in (0, 3), reply.get("text")
    return list((reply.get("arguments") or {}).get("leases") or [])


def kea_one(address, kind="IA_NA"):
    return ask("lease6-get", {"ip-address": address, "type": kind})


def add(n, address, subnet, kind="IA_NA", **extra):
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
    EXTRA.append((address, kind))
    reply = ask("lease6-add", arguments)
    assert reply.get("result") == 0, (address, reply.get("text"))
    return reply


def seed_arguments(seed, now) -> dict:
    arguments = {
        "ip-address": seed["address"],
        "subnet-id": seed["subnet"],
        "duid": duid(seed["n"]),
        "iaid": seed["n"],
        "type": seed.get("kind", "IA_NA"),
        "valid-lft": seed["valid"],
        "preferred-lft": seed["valid"] // 2,
        "state": seed.get("state", 0),
    }
    if seed.get("plen"):
        arguments["prefix-len"] = seed["plen"]
    if seed.get("hostname"):
        arguments["hostname"] = seed["hostname"]
    if seed.get("hw"):
        arguments["hw-address"] = seed["hw"]
    if "ends_in" in seed:
        arguments["expire"] = (
            now + seed["ends_in"]
        )  # Kea sets cltt = expire - valid-lft (measured: `lease6-add` takes `expire`)
    return arguments


def delete_ours():
    for seed in SEEDS:
        ask("lease6-del", {"ip-address": seed["address"], "type": seed.get("kind", "IA_NA")})
    while EXTRA:
        address, kind = EXTRA.pop()
        ask("lease6-del", {"ip-address": address, "type": kind})


@pytest.fixture(scope="module", autouse=True)
def jen_at_kea6():
    """Jen pointed at the compat kea-dhcp6 and nothing else: direct mode, the one server, `[kea6_db]` blank (so the engine is the API one)."""
    names = (
        "KEA_CONNECTION_MODE",
        "KEA_SERVERS",
        "KEA6_DB_HOST",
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
    extensions.KEA6_DB_HOST, extensions.KEA6_DB_HOLDS_LEASES, extensions.KEA6_DB_WITHHELD = "", True, ""
    kea_svc.get_active_kea_server = lambda: SERVER
    api_engine6.SNAPSHOT6.drop()
    yield
    kea_svc.get_active_kea_server = real_server
    for name, value in saved.items():
        setattr(extensions, name, value)
    api_engine6.SNAPSHOT6.drop()
    if RESULTS and FACTS:
        out = os.path.join(os.path.dirname(RESULTS), f"leases6-{VERSION}.json")
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(FACTS, fh, indent=1, sort_keys=True, default=str)


@pytest.fixture(scope="module")
def seeded(jen_at_kea6):
    """The seven leases of this module in Kea, put there by Kea; deleted after the module."""
    delete_ours()
    now = int(time.time())
    try:
        for seed in SEEDS:
            reply = ask("lease6-add", seed_arguments(seed, now))
            assert reply.get("result") == 0, (seed["address"], reply.get("text"))
        api_engine6.SNAPSHOT6.drop()
        yield now
    finally:
        delete_ours()
        api_engine6.SNAPSHOT6.drop()


@pytest.fixture(autouse=True)
def _after_each():
    """A test's own extra leases go after the test, on a pass and on a failure, and Jen's reading of Kea is forgotten both before and after."""
    api_engine6.SNAPSHOT6.drop()
    yield
    while EXTRA:
        address, kind = EXTRA.pop()
        ask("lease6-del", {"ip-address": address, "type": kind})
    api_engine6.SNAPSHOT6.drop()


def current(seed) -> bool:
    return seed.get("current", True)


def ours(rows):
    return [row for row in rows if row["address"] in OURS]


def mine(**query):
    """Jen's answer for the leases of this module only (the search is the DUID fragment): `lease6_page(...)` over every subnet."""
    scope = query.pop("scope", EVERY)
    return kea_store.lease6_page(Lease6Query(search=MINE_DUIDS, **query), scope=scope)


# ── what Jen reads from a real kea-dhcp6 ────────────────────────────────────────────────────────────────────────────────────────────────────


@needs_hook
class TestJenReadsARealKeaDhcp6:
    def test_the_engine_is_the_one_that_asks_kea(self, seeded):
        assert kea_store.engine6() == kea_store.API

    def test_it_lists_exactly_what_was_added_addresses_and_prefixes(self, seeded):
        page = mine(show_expired=True)
        assert [row["address"] for row in page.rows] == [
            s["address"] for s in sorted(SEEDS, key=lambda s: number(s["address"]))
        ]
        assert page.total == len(SEEDS)
        by_address = {row["address"]: row for row in page.rows}
        for seed in SEEDS:
            row = by_address[seed["address"]]
            kind = seed.get("kind", "IA_NA")
            assert set(row) == ROW_KEYS
            assert row["lease_type_name"] == kind and row["lease_type"] == TYPE_NUMBERS[kind]
            assert row["prefix_len"] == seed.get("plen", 128)
            assert row["duid_hex"] == duid(seed["n"]).replace(":", "").upper()
            assert row["iaid"] == seed["n"] and row["subnet_id"] == seed["subnet"]
            assert row["valid_lifetime"] == seed["valid"] and row["pref_lifetime"] == seed["valid"] // 2
            assert row["hostname"] == seed.get("hostname", "").lower(), (
                "Kea lowercases a hostname, and Jen shows what Kea holds"
            )
            assert row["state"] == seed.get("state", 0)
            assert row["expired"] is (not current(seed))
            if seed.get("hw"):
                assert (row["mac"], row["mac_source"]) == (seed["hw"], "hwaddr")
            else:
                assert (row["mac"], row["mac_source"]) == (f"02:76:00:00:00:{seed['n']:02x}", "duid")

    def test_what_is_not_current_is_listed_only_when_asked_for(self, seeded):
        page = mine()
        assert [row["address"] for row in page.rows] == [
            s["address"] for s in sorted(SEEDS, key=lambda s: number(s["address"])) if current(s)
        ]
        assert page.total == sum(1 for s in SEEDS if current(s))
        FACTS["current"] = [row["address"] for row in page.rows]

    def test_the_end_and_the_moment_it_was_made_are_kea_s_cltt_and_lifetime(self, seeded):
        for seed in SEEDS:
            raw = kea_one(seed["address"], seed.get("kind", "IA_NA"))["arguments"]
            row = {r["address"]: r for r in mine(show_expired=True).rows}[seed["address"]]
            epoch = datetime.timezone.utc
            assert row["obtained"] == datetime.datetime.fromtimestamp(raw["cltt"], epoch).replace(tzinfo=None)
            assert row["expire"] == datetime.datetime.fromtimestamp(raw["cltt"] + raw["valid-lft"], epoch).replace(
                tzinfo=None
            )
            if "ends_in" in seed:
                assert abs(raw["cltt"] + raw["valid-lft"] - (seeded + seed["ends_in"])) <= 1

    @pytest.mark.parametrize("sort", LEASE6_SORTS)
    @pytest.mark.parametrize("desc", [False, True])
    def test_each_sort_key_in_both_directions(self, seeded, sort, desc):
        raw = {lease["ip-address"]: lease for lease in kea_all() if lease["ip-address"] in OURS}
        keys = {
            "type": lambda a: TYPE_NUMBERS[raw[a]["type"]],
            "address": lambda a: number(a),
            "hostname": lambda a: (raw[a].get("hostname") or "").upper(),
            "duid": lambda a: raw[a]["duid"].replace(":", "").upper(),
            "iaid": lambda a: raw[a]["iaid"],
            "subnet": lambda a: raw[a]["subnet-id"],
            "obtained": lambda a: raw[a]["cltt"],
            "expires": lambda a: raw[a]["cltt"] + raw[a]["valid-lft"],
        }
        expected = sorted(raw, key=number)  # rows of one key stay in address order, in both directions
        expected.sort(key=keys[sort], reverse=desc)
        assert [row["address"] for row in mine(show_expired=True, sort=sort, desc=desc).rows] == expected

    def test_every_page_of_a_walk_at_the_limit_of_two_is_read_once(self, seeded, monkeypatch):
        sent = []
        real = kea_svc.kea_command

        def recording(command, service="dhcp4", arguments=None, **kwargs):
            sent.append((command, dict(arguments or {})))
            return real(command, service, arguments, **kwargs)

        monkeypatch.setattr(kea_svc, "kea_command", recording)
        monkeypatch.setattr(api_engine6, "LEASE_PAGE_LIMIT", 2)
        api_engine6.SNAPSHOT6.drop()
        reading = api_engine6.SNAPSHOT6.leases(fresh=True)
        every = sorted((lease["ip-address"] for lease in kea_all()), key=number)
        assert [lease.address for lease in reading.rows] == every, "every lease Kea holds, once, in address order"
        assert len({lease.address for lease in reading.rows}) == len(reading.rows)
        pages = [arguments for command, arguments in sent if command == "lease6-get-page"]
        assert len(pages) == len(every) // 2 + 1, "the walk ends on the short (or empty) page"
        assert pages[0] == {"from": "start", "limit": 2}
        assert all(arguments["limit"] == 2 for arguments in pages)
        assert [arguments["from"] for arguments in pages[1:]] == [every[i] for i in range(1, len(every), 2)][
            : len(pages) - 1
        ]
        assert "lease6-get-all" not in {command for command, _ in sent}
        FACTS["walk"] = {"leases": len(every), "pages_at_2": len(pages)}

    def test_the_list_pages_walk_every_lease_once(self, seeded):
        whole = mine(show_expired=True)
        seen = []
        for page_number in range(1, math.ceil(whole.total / 2) + 1):
            page = mine(show_expired=True, per_page=2, page=page_number)
            assert page.total == whole.total and len(page.rows) <= 2
            seen += [row["address"] for row in page.rows]
        assert seen == [row["address"] for row in whole.rows]
        assert mine(show_expired=True, per_page=2, page=math.ceil(whole.total / 2) + 1).rows == []

    def test_the_counts_are_the_current_leases_per_subnet_and_type(self, seeded):
        now = time.time()
        expected = {}
        for lease in kea_all():
            alive = lease["valid-lft"] == INFINITE_LIFETIME or lease["cltt"] + lease["valid-lft"] > now
            if lease.get("state", 0) == 0 and alive:
                key = (lease["subnet-id"], TYPE_NUMBERS[lease["type"]])
                expected[key] = expected.get(key, 0) + 1
        found = kea_store.active_lease6_counts(scope=EVERY)
        assert {(row["subnet_id"], row["lease_type"]): row["cnt"] for row in found} == expected
        assert [(row["subnet_id"], row["lease_type"]) for row in found] == sorted(expected)
        assert expected[(1, 2)] >= 2 and expected[(2, 0)] >= 1 and expected[(3, 0)] >= 1, (
            "this module's leases are in the counts"
        )
        # (the scope is applied now) a restricted account counts its own subnet only
        assert {row["subnet_id"] for row in kea_store.active_lease6_counts(scope=Scope.of([2]))} == {2}
        assert kea_store.active_lease6_counts(scope=Scope.of([99])) == []

    def test_search_by_address_by_fragment_by_hostname_and_by_duid(self, seeded):
        def found(**query):
            return [
                row["address"]
                for row in ours(kea_store.lease6_page(Lease6Query(show_expired=True, **query), scope=EVERY).rows)
            ]

        assert found(search="2001:db8:3::2763") == ["2001:db8:3::2763"], "a whole address selects the lease at it"
        assert found(search="2001:0DB8:3:0:0:0:0:2763") == ["2001:db8:3::2763"], "in any spelling"
        assert found(search="::2762") == [], (
            "`::2762` is a whole address (::0.0.39.98), so it selects the lease AT it: none"
        )
        assert found(search=":2::2762") == ["2001:db8:2::2762"]
        assert found(search=":db8:1::276") == ["2001:db8:1::2761", "2001:db8:1::2765"]
        assert found(search="8000:2800") == ["2001:db8:8000:2800::"]
        assert found(search="Q276-ALPHA") == ["2001:db8:1::2761"], "a hostname, without regard to case"
        assert found(search="q276-pd") == ["2001:db8:8000:2800::"]
        assert found(search="00:03:00:01:02:76:00:00:00:03") == ["2001:db8:3::2763"], "a DUID with its colons"
        assert found(duid_hex="00:03:00:01:02:76:00:00:00:06") == ["2001:db8:8000:2700::"]
        assert found(address="2001:0db8:8000:2700:0:0:0:0") == ["2001:db8:8000:2700::"]
        assert found(address="not an address") == []
        assert found(search="q276-nobody") == []
        assert found(lease_type=2, search=MINE_DUIDS) == ["2001:db8:8000:2700::", "2001:db8:8000:2800::"]

    def test_expiring_selects_the_lease_that_ends_within_the_hour(self, seeded):
        page = mine(expiring=True)
        assert [row["address"] for row in page.rows] == ["2001:db8:2::2762"]
        assert mine().expiring_soon == 1

    def test_a_scope_of_one_subnet_never_returns_another_subnet_s_leases(self, seeded):
        for subnet in (1, 2, 3):
            rows = kea_store.lease6_page(Lease6Query(show_expired=True), scope=Scope.of([subnet])).rows
            assert rows and {row["subnet_id"] for row in rows} == {subnet}
            expected = {s["address"] for s in SEEDS if s["subnet"] == subnet}
            assert expected <= {row["address"] for row in rows}
            assert not (OURS - expected) & {row["address"] for row in rows}
        nobody = kea_store.lease6_page(Lease6Query(show_expired=True), scope=Scope.of([99]))
        assert (nobody.rows, nobody.total) == ([], 0)
        # a search that names another subnet's lease, and a lease asked for by its address, are not found outside the scope
        assert kea_store.lease6_page(Lease6Query(search="2001:db8:3::2763"), scope=Scope.of([1])).rows == []
        assert kea_store.lease6_page(Lease6Query(address="2001:db8:3::2763"), scope=Scope.of([1])).rows == []
        assert kea_store.lease6_page(Lease6Query(address="2001:db8:3::2763"), scope=Scope.of([3])).total == 1
        with pytest.raises(ValueError):
            kea_store.lease6_page(Lease6Query(subnet_id=3), scope=Scope.of([1]))
        assert kea_store.lease6_page(Lease6Query(subnet_id=3, search=MINE_DUIDS), scope=Scope.of([3])).total == 1, (
            "subnet 3 holds one current lease of this module (the expired one is not current)"
        )

    def test_what_kea_lowercases_is_recorded(self, seeded):
        FACTS["hostname_stored"] = kea_one("2001:db8:1::2761")["arguments"]["hostname"]
        assert FACTS["hostname_stored"] == "q276-alpha.example.org"

    def test_a_lease_that_never_expires_is_current_and_its_end_is_136_years_on(self, seeded):
        address = "2001:db8:3::2766"
        add(8, address, 3, **{"valid-lft": INFINITE_LIFETIME, "hostname": "q276-forever"})
        api_engine6.SNAPSHOT6.drop()
        cltt = kea_one(address)["arguments"]["cltt"]
        row = {r["address"]: r for r in mine().rows}[address]
        assert row["expired"] is False and row["valid_lifetime"] == INFINITE_LIFETIME and row["expires_soon"] == 0
        assert row["expire"] == datetime.datetime.fromtimestamp(
            cltt + INFINITE_LIFETIME, datetime.timezone.utc
        ).replace(tzinfo=None)
        assert kea_store.lease6_to_release(address, scope=EVERY)["hostname"] == "q276-forever"
        assert {(r["subnet_id"], r["lease_type"]) for r in kea_store.active_lease6_counts(scope=EVERY)} >= {(3, 0)}

    def test_a_lease_that_is_past_its_end_is_not_current_and_cannot_be_released(self, seeded):
        assert kea_store.lease6_to_release("2001:db8:3::2764", scope=EVERY) is None
        assert kea_store.lease6_to_release("2001:db8:1::2765", scope=EVERY) is None, "a declined lease is not current"
        assert kea_store.lease6_to_release("2001:db8:3::2763", scope=EVERY)["subnet_id"] == 3

    def test_the_second_read_comes_from_the_reading(self, seeded, monkeypatch):
        sent = []
        real = kea_svc.kea_command
        monkeypatch.setattr(
            kea_svc, "kea_command", lambda command, *a, **k: (sent.append(command), real(command, *a, **k))[1]
        )
        mine()
        mine(sort="hostname")
        kea_store.active_lease6_counts(scope=EVERY)
        assert sent.count("lease6-get-page") >= 1
        walks = sent.count("lease6-get-page")
        mine(sort="iaid", desc=True)
        assert sent.count("lease6-get-page") == walks, "the second read came from the reading"


@needs_hook
class TestJenReleasesOnARealKeaDhcp6:
    def test_an_address_is_released_and_gone_from_kea_and_from_the_next_read(self, seeded):
        address = "2001:db8:3::2790"
        add(40, address, 3, hostname="q276-release-me")
        api_engine6.SNAPSHOT6.drop()
        assert address in {row["address"] for row in mine().rows}
        found = kea_store.lease6_to_release(address, scope=EVERY)
        assert found == {
            "address": address,
            "subnet_id": 3,
            "lease_type": 0,
            "prefix_len": 128,
            "duid_hex": duid(40).replace(":", "").upper(),
            "hostname": "q276-release-me",
        }
        released = kea_store.release_lease6(address, scope=EVERY)
        assert released == 1 and released.warning == "" and [s["result"] for s in released.servers] == [0]
        assert kea_one(address)["result"] == 3, "Kea's own lease6-get says the lease is gone"
        assert address not in {row["address"] for row in mine(show_expired=True).rows}, "the reading was dropped"
        again = kea_store.release_lease6(address, scope=EVERY)
        assert again == 0 and [s["result"] for s in again.servers] == [3]
        assert kea_store.lease6_to_release(address, scope=EVERY) is None

    def test_a_delegated_prefix_is_released_by_its_own_address(self, seeded):
        prefix = "2001:db8:8000:2900::"
        add(41, prefix, 1, "IA_PD", **{"prefix-len": 56})
        api_engine6.SNAPSHOT6.drop()
        found = kea_store.lease6_to_release(prefix, scope=EVERY)
        assert found["lease_type"] == 2 and found["prefix_len"] == 56 and found["address"] == prefix
        assert kea_one(prefix, "IA_PD")["result"] == 0
        assert ask("lease6-get", {"ip-address": prefix})["result"] == 3, (
            "Kea does not find a prefix without its type: Jen must send it"
        )
        assert kea_store.release_lease6(prefix, scope=EVERY) == 1
        assert kea_one(prefix, "IA_PD")["result"] == 3
        assert prefix not in {row["address"] for row in mine(show_expired=True).rows}
        assert kea_store.release_lease6(prefix, scope=EVERY) == 0

    def test_a_release_deletes_the_lease_at_the_address_it_named_and_no_other(self, seeded):
        before = {lease["ip-address"] for lease in kea_all()}
        address = "2001:db8:3::2791"
        add(42, address, 3)
        # the same DUID and a neighbor address: only the named one goes
        add(42, "2001:db8:3::2792", 3, iaid=43)
        assert kea_store.release_lease6("2001:DB8:3:0:0:0:0:2791", scope=EVERY) == 1
        after = {lease["ip-address"] for lease in kea_all()}
        assert after == before | {"2001:db8:3::2792"}

    def test_text_that_is_not_an_address_releases_nothing(self, seeded):
        before = {lease["ip-address"] for lease in kea_all()}
        assert kea_store.release_lease6("not an address", scope=EVERY) == 0
        assert kea_store.lease6_to_release("not an address", scope=EVERY) is None
        assert {lease["ip-address"] for lease in kea_all()} == before

    def test_a_release_that_kea_refuses_deletes_nothing_and_says_so(self, seeded, monkeypatch):
        address = "2001:db8:3::2793"
        add(44, address, 3)
        real = kea_svc.kea_command

        def refusing(command, *args, **kwargs):
            if command == "lease6-del":
                return {"result": 1, "text": "refused for the test"}
            return real(command, *args, **kwargs)

        monkeypatch.setattr(kea_svc, "kea_command", refusing)
        with pytest.raises(StoreUnavailable) as raised:
            kea_store.release_lease6(address, scope=EVERY)
        assert "kea-dhcp6" in raised.value.sentence
        monkeypatch.undo()
        assert kea_one(address)["result"] == 0, "the lease stands"


# ── a daemon with no lease commands ─────────────────────────────────────────────────────────────────────────────────────────────────────────


@needs_no_hook
class TestARealKeaDhcp6WithoutTheHook:
    """kea-dhcp6 started without `lease_cmds` answers every lease command with result 2; Jen says so and never shows an empty list."""

    def test_kea_answers_result_2(self):
        for command, arguments in (
            ("lease6-get-page", {"from": "start", "limit": 10}),
            ("lease6-get", {"ip-address": "2001:db8:3::1", "type": "IA_NA"}),
            ("lease6-del", {"ip-address": "2001:db8:3::1", "type": "IA_NA"}),
        ):
            assert ask(command, arguments).get("result") == 2, command

    def test_every_read_of_jen_raises_with_the_sentence_that_names_the_hook(self):
        sentence = api_engine6.NO_HOOK.format(server=SERVER["name"])
        assert "libdhcp_lease_cmds.so" in sentence and "kea-dhcp6" in sentence
        calls = (
            lambda: kea_store.lease6_page(Lease6Query(), scope=EVERY),
            lambda: kea_store.active_lease6_counts(scope=EVERY),
            lambda: kea_store.lease6_to_release("2001:db8:3::1", scope=EVERY),
            lambda: kea_store.release_lease6("2001:db8:3::1", scope=EVERY),
        )
        for call in calls:
            api_engine6.SNAPSHOT6.drop()
            with pytest.raises(StoreUnavailable) as raised:
                call()
            assert raised.value.sentence == sentence
        assert api_engine6.SNAPSHOT6.facts() is None, "a failed walk is never kept"

    def test_every_read_a_plugin_has_raises_with_that_sentence_and_none_answers_an_empty_list(self, monkeypatch):
        """(Q279) `plugin_api.leases6` and its two neighbors over this daemon: the sentence that names the missing hook, never `[]`."""
        monkeypatch.setattr(kea6_svc, "is_ipv6_enabled", lambda: True)
        sentence = api_engine6.NO_HOOK.format(server=SERVER["name"])
        for call in (
            plugin_store.leases6,
            lambda: plugin_store.leases6_of_subnet(1),
            lambda: plugin_store.leases6_of_duid(duid(1)),
        ):
            api_engine6.SNAPSHOT6.drop()
            with pytest.raises(StoreUnavailable) as raised:
                call()
            assert raised.value.sentence == sentence


# ── what a plugin reads ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────


def as_a_plugin_reads_it(row) -> dict:
    """The door's row of a lease as `plugin_api.leases6` gives it: eight keys, the hardware address only where Kea captured it."""
    return {
        "address": row["address"],
        "prefix_len": row["prefix_len"],
        "lease_type": row["lease_type_name"],
        "duid_hex": row["duid_hex"],
        "iaid": row["iaid"],
        "mac_hex": row["mac"].replace(":", "").upper() if row["mac_source"] == "hwaddr" else "",
        "hostname": row["hostname"],
        "subnet_id": row["subnet_id"],
    }


@needs_hook
class TestAPluginReadsWhatTheDoorReads:
    """(Q279) `plugin_api.leases6`, `leases6_of_subnet` and `leases6_of_duid` against this daemon (and, in the run on the lease-file daemon, that
    one): the rows are the door's, as a plugin is given them. The same file runs against both daemons, so both stores are asked."""

    @pytest.fixture(autouse=True)
    def _ipv6_is_on(self, monkeypatch):
        monkeypatch.setattr(kea6_svc, "is_ipv6_enabled", lambda: True)

    def test_every_current_lease_is_the_door_s_row_in_a_plugin_s_shape(self, seeded):
        got = {row["address"]: row for row in plugin_store.leases6() if row["address"] in OURS}
        door = {row["address"]: as_a_plugin_reads_it(row) for row in mine(show_expired=True).rows if not row["expired"]}
        assert got == door
        assert set(got) == {seed["address"] for seed in SEEDS if current(seed)}
        assert all(
            set(row) == {"address", "prefix_len", "lease_type", "duid_hex", "iaid", "mac_hex", "hostname", "subnet_id"}
            for row in got.values()
        )
        assert (
            got["2001:db8:1::2761"]["mac_hex"] == "0276AA000001"
        )  # the one lease Kea was given a hardware address for
        assert {row["mac_hex"] for address, row in got.items() if address != "2001:db8:1::2761"} == {""}
        assert got["2001:db8:8000:2700::"]["lease_type"] == "IA_PD" and got["2001:db8:8000:2700::"]["prefix_len"] == 56

    def test_one_subnet_and_one_duid(self, seeded):
        in_one = {row["address"] for row in plugin_store.leases6_of_subnet(1) if row["address"] in OURS}
        assert in_one == {seed["address"] for seed in SEEDS if seed["subnet"] == 1 and current(seed)}
        found = plugin_store.leases6_of_duid(duid(1).replace(":", "-"))
        assert [row["address"] for row in found] == ["2001:db8:1::2761"]
        assert plugin_store.leases6_of_duid("00:03:00:01:02:76:00:00:00:ee") == []

    def test_a_daemon_that_does_not_answer_is_a_raise(self, seeded, monkeypatch):
        monkeypatch.setitem(SERVER, "api6_url", "http://127.0.0.1:1/")
        api_engine6.SNAPSHOT6.drop()
        with pytest.raises(StoreUnavailable):
            plugin_store.leases6()


# ── both engines on one real Kea ────────────────────────────────────────────────────────────────────────────────────────────────────────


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


@pytest.fixture(scope="module")
def sql_side(jen_at_kea6):
    """`[kea6_db]` pointed at the database kea-dhcp6 keeps its leases in (skips when it keeps them elsewhere)."""
    section = ask("config-get").get("arguments", {}).get("Dhcp6", {})
    kind = (section.get("lease-database") or {}).get("type")
    if kind != "mysql":
        pytest.skip(
            f"kea-dhcp6 keeps its leases in a {kind or 'unknown'} store, not in MySQL/MariaDB: there is no table for Jen's SQL engine to read"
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


def _plain(value):
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    if isinstance(value, datetime.datetime):
        return int(value.replace(tzinfo=datetime.timezone.utc).timestamp())
    return value


def _answer(engine_is_sql, name, args, kwargs):
    extensions.KEA6_DB_HOLDS_LEASES = engine_is_sql
    api_engine6.SNAPSHOT6.drop()
    found = getattr(kea_store, name)(*args, **kwargs)
    if name == "lease6_page":
        found = {"rows": list(found.rows), "total": found.total, "expiring_soon": found.expiring_soon}
    return _plain(found)


def _both(name, args, kwargs):
    """The database's answer, Kea's, and the database's again. Kea reclaims a lease that is past its end on a timer of its own; when that happens
    between two reads the database's two answers differ, and the three are read again."""
    for _ in range(5):
        before = _answer(True, name, args, kwargs)
        from_kea = _answer(False, name, args, kwargs)
        after = _answer(True, name, args, kwargs)
        if before == after:
            return before, from_kea
        time.sleep(2)
    pytest.fail(f"{name}: Kea's database gave two different answers five times in a row")


#: the reads of the door -> the calls they are compared on (`TestEveryLease6FunctionIsCompared` holds the names to the door's own list)
CALLS = {
    "lease6_page": [
        ((Lease6Query(search=MINE_DUIDS),), {"scope": EVERY}),
        ((Lease6Query(search=MINE_DUIDS, show_expired=True),), {"scope": EVERY}),
        ((Lease6Query(search=MINE_DUIDS, show_expired=True, lease_type=2),), {"scope": EVERY}),
        ((Lease6Query(search=MINE_DUIDS, show_expired=True, subnet_id=3),), {"scope": EVERY}),
        ((Lease6Query(search=MINE_DUIDS, expiring=True),), {"scope": EVERY}),
        ((Lease6Query(search=MINE_DUIDS, show_expired=True, sort="expires", desc=True),), {"scope": EVERY}),
        ((Lease6Query(search=MINE_DUIDS, show_expired=True, sort="duid"),), {"scope": EVERY}),
        (
            (Lease6Query(search=MINE_DUIDS, show_expired=True, sort="iaid", desc=True, per_page=2, page=2),),
            {"scope": EVERY},
        ),
        ((Lease6Query(search=MINE_DUIDS, show_expired=True, sort="subnet"),), {"scope": Scope.of([1, 3])}),
        ((Lease6Query(search="2001:db8:3::2763"),), {"scope": EVERY}),
        ((Lease6Query(search="q276-gamma"),), {"scope": EVERY}),
        ((Lease6Query(address="2001:db8:8000:2700::"),), {"scope": EVERY}),
        ((Lease6Query(duid_hex="00:03:00:01:02:76:00:00:00:02", show_expired=True),), {"scope": EVERY}),
        ((Lease6Query(search=MINE_DUIDS, show_expired=True),), {"scope": Scope.of([99])}),
    ],
    "active_lease6_counts": [((), {"scope": EVERY}), ((), {"scope": Scope.of([1])}), ((), {"scope": Scope.of([99])})],
    "lease6_to_release": [
        (("2001:db8:3::2763",), {"scope": EVERY}),
        (("2001:db8:8000:2800::",), {"scope": EVERY}),
        (("2001:db8:3::2764",), {"scope": EVERY}),
        (("2001:db8:3::dead",), {"scope": EVERY}),
    ],
}
WRITES = {"release_lease6"}


@needs_hook
@needs_mysql
class TestBothEnginesOnOneRealKea:
    @pytest.mark.parametrize("name", sorted(CALLS))
    def test_every_call_of_a_read_is_answered_alike(self, seeded, sql_side, name):
        for args, kwargs in CALLS[name]:
            from_database, from_kea = _both(name, args, kwargs)
            assert from_kea == from_database, (
                f"{name}{args}{kwargs}: Kea itself answers {from_kea!r}, its database {from_database!r}"
            )

    def test_the_answers_are_not_empty_ones(self, seeded, sql_side):
        """Two engines that both answered nothing would be alike."""
        from_database, from_kea = _both(
            "lease6_page", (Lease6Query(search=MINE_DUIDS, show_expired=True),), {"scope": EVERY}
        )
        assert from_kea["total"] == len(SEEDS) and len(from_kea["rows"]) == len(SEEDS)
        assert {row["address"] for row in from_kea["rows"]} == OURS
        assert {row["mac_source"] for row in from_kea["rows"]} == {"hwaddr", "duid"}
        counts = _both("active_lease6_counts", (), {"scope": EVERY})[1]
        assert {(row["subnet_id"], row["lease_type"]) for row in counts} >= {(1, 0), (1, 2), (2, 0), (3, 0)}
        assert _both("lease6_to_release", ("2001:db8:3::2763",), {"scope": EVERY})[1]["hostname"] == "q276-gamma"

    def test_a_release_on_either_engine_deletes_the_lease_in_kea(self, seeded, sql_side):
        for engine_is_sql, n, address in ((True, 50, "2001:db8:3::27a0"), (False, 51, "2001:db8:3::27a1")):
            add(n, address, 3)
            extensions.KEA6_DB_HOLDS_LEASES = engine_is_sql
            api_engine6.SNAPSHOT6.drop()
            assert kea_store.release_lease6(address, scope=EVERY) == 1
            assert kea_one(address)["result"] == 3, f"engine_is_sql={engine_is_sql}"
            assert kea_store.release_lease6(address, scope=EVERY) == 0
        prefix = "2001:db8:8000:2a00::"
        for engine_is_sql in (True, False):
            add(52, prefix, 1, "IA_PD", **{"prefix-len": 56})
            extensions.KEA6_DB_HOLDS_LEASES = engine_is_sql
            api_engine6.SNAPSHOT6.drop()
            assert kea_store.release_lease6(prefix, scope=EVERY) == 1
            assert kea_one(prefix, "IA_PD")["result"] == 3, f"prefix, engine_is_sql={engine_is_sql}"

    def test_the_moment_a_lease_that_never_expires_was_obtained_is_its_renewal_on_both_engines(self, seeded, sql_side):
        address = "2001:db8:3::27b1"
        add(61, address, 3, **{"valid-lft": INFINITE_LIFETIME})
        cltt = kea_one(address)["arguments"]["cltt"]
        query = (Lease6Query(search="0276000000", show_expired=True, subnet_id=3),)
        from_database, from_kea = _both("lease6_page", query, {"scope": EVERY})
        assert {r["address"]: r["obtained"] for r in from_kea["rows"]}[address] == cltt
        assert {r["address"]: r["obtained"] for r in from_database["rows"]}[address] == cltt

    def test_a_lease_that_never_expires_is_current_from_kea_and_not_in_keas_table_row(self, seeded, sql_side):
        """The named difference, on a row a real Kea wrote."""
        address = "2001:db8:3::27b0"
        add(60, address, 3, **{"valid-lft": INFINITE_LIFETIME, "hostname": "q276-forever-sql"})
        cltt = kea_one(address)["arguments"]["cltt"]
        with _connect() as c, c.cursor() as cur:
            cur.execute(
                "SELECT valid_lifetime, UNIX_TIMESTAMP(expire) AS expire, UNIX_TIMESTAMP(NOW()) AS now, state FROM lease6 WHERE address = INET6_ATON(%s)",
                (address,),
            )
            row = cur.fetchone()
        FACTS["never_expires"] = {"row": {k: int(v) for k, v in row.items()}, "cltt": cltt}
        assert row["valid_lifetime"] == INFINITE_LIFETIME
        assert int(row["expire"]) == cltt and int(row["expire"]) <= int(row["now"]), (
            "Kea writes the renewal moment in `expire` for it"
        )
        query = (Lease6Query(search="0276000000", show_expired=True, subnet_id=3),)
        from_database, from_kea = _both("lease6_page", query, {"scope": EVERY})
        sql_row = {r["address"]: r for r in from_database["rows"]}[address]
        api_row = {r["address"]: r for r in from_kea["rows"]}[address]
        assert api_row["expired"] is False and sql_row["expired"] is True
        assert api_row["expire"] == cltt + INFINITE_LIFETIME and sql_row["expire"] == cltt
        same = ("expired", "expire", "expires_soon", "obtained")
        assert {k: v for k, v in api_row.items() if k not in same} == {
            k: v for k, v in sql_row.items() if k not in same
        }
        FACTS["never_expires"]["obtained"] = {"api": api_row["obtained"], "sql": sql_row["obtained"]}
        assert api_row["obtained"] == cltt
        default_sql, default_kea = _both(
            "lease6_page", (Lease6Query(search="0276000000", subnet_id=3),), {"scope": EVERY}
        )
        assert address in {r["address"] for r in default_kea["rows"]} and address not in {
            r["address"] for r in default_sql["rows"]
        }
        release_sql, release_kea = _both("lease6_to_release", (address,), {"scope": EVERY})
        assert release_sql is None and release_kea["hostname"] == "q276-forever-sql"


# ── the table is the door's list ────────────────────────────────────────────────────────────────────────────────────────────────────────────


def _door_functions() -> set:
    tree = ast.parse(pathlib.Path(kea_store.__file__).read_text(encoding="utf-8"))
    return {
        node.name
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and not node.name.startswith("_")
        and "lease6" in node.name
        and node.name not in ("lease6_snapshot_facts", "drop_lease6_snapshot", "lease6_reservation_key")
    }


def _named_by_a_test(class_names) -> set:
    """The `kea_store.<name>` calls inside the test methods of the classes of this file that are named."""
    tree = ast.parse(pathlib.Path(__file__).read_text(encoding="utf-8"))
    found = set()
    for cls in (n for n in tree.body if isinstance(n, ast.ClassDef) and n.name in class_names):
        for fn in (n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")):
            for node in ast.walk(fn):
                if (
                    isinstance(node, ast.Attribute)
                    and isinstance(node.value, ast.Name)
                    and node.value.id == "kea_store"
                ):
                    found.add(node.attr)
    return found


class TestEveryLease6FunctionIsCompared:
    def test_the_door_s_lease6_functions_are_the_four_this_file_names(self):
        assert _door_functions() == {"lease6_page", "active_lease6_counts", "lease6_to_release", "release_lease6"}

    def test_each_is_named_by_a_test_against_the_real_daemon(self):
        assert _door_functions() <= _named_by_a_test({"TestJenReadsARealKeaDhcp6", "TestJenReleasesOnARealKeaDhcp6"})

    def test_each_read_is_in_the_table_the_two_engines_are_compared_on_and_each_write_has_its_own_test(self):
        assert _door_functions() - WRITES == set(CALLS)
        assert _door_functions() & WRITES <= _named_by_a_test({"TestBothEnginesOnOneRealKea"})

"""
tests/kea_compat/test_lease_reads.py
────────────────────────────────────
Q265 - Jen's two lease engines against ONE real kea-dhcp4 that keeps its leases in MySQL, with nothing faked.

The compat daemon has `lease-database` of type `mysql` and the `lease_cmds` hook. So the same leases can be read two ways at the same moment: by
Jen's SQL engine straight from Kea's `lease4` table, and by Jen's API engine through Kea's own lease commands. Every lease function of the door is
asked both ways and the answers are compared. The leases are put there through Kea itself (`lease4-add`), so every row is one Kea wrote.

What is recorded for the job summary and for `docs/ARCHITECTURE.md` (in `leases-<version>.json` beside the other results): the keys of a lease as
this version returns it, that Kea lowercases a hostname, the database row of a lease that never expires, how the last page of `lease4-get-page`
ends, and what `lease4-get-by-state` answers.

The named differences of the engines (the registry's KEASTORE-010) are asserted as differences, not hidden: a lease that never expires is current
where leases are read from Kea, and its database row is not.

Every test skips unless KEA_COMPAT_URL is set. The rows that compare the two engines or read Kea's table skip unless KEA_COMPAT_DB_HOST is set too
(the MySQL legs of kea-compat.yml set both). (Q269, R35) On the PostgreSQL legs there is no such host - Jen has no driver for that database - and the
rows that remain are the API engine alone: what Kea itself answers (`TestWhatKeaAnswers`) and `TestTheApiEngineAloneOnAnyStore`, which holds the
same expectations the comparison holds, on the one engine every store has.
"""

import calendar
import datetime
import decimal
import inspect
import ipaddress
import json
import os
import time

import pymysql
import pymysql.cursors
import pytest

from jen import extensions
from jen.services import kea as kea_svc
from jen.services import kea_store
from jen.services.kea_store import api_engine, sql_engine
from jen.services.kea_store.model import INFINITE_LIFETIME, LeaseQuery, Scope

DB_HOST = os.environ.get("KEA_COMPAT_DB_HOST", "")
DB_PORT = int(os.environ.get("KEA_COMPAT_DB_PORT", "3306") or 3306)
DB_USER = os.environ.get("KEA_COMPAT_DB_USER", "kea")
DB_PASS = os.environ.get("KEA_COMPAT_DB_PASS", "kea_pw")
DB_NAME = os.environ.get("KEA_COMPAT_DB_NAME", "kea")
RESULTS = os.environ.get("KEA_COMPAT_RESULTS", "")
VERSION = os.environ.get("KEA_COMPAT_VERSION", "unknown")

pytestmark = [
    pytest.mark.kea_compat,
    pytest.mark.skipif(not os.environ.get("KEA_COMPAT_URL"), reason="KEA_COMPAT_URL not set - the real-Kea suite"),
]
needs_mysql = pytest.mark.skipif(
    not DB_HOST,
    reason="KEA_COMPAT_DB_HOST not set - the MySQL half of the real-Kea suite (the PostgreSQL legs have none)",
)

SUBNET = 1  # the compat daemon's one subnet, 10.99.0.0/24
NET = "10.99.0"
EVERY, MINE, NOT_MINE = Scope.ALL, Scope.of([SUBNET]), Scope.of([SUBNET + 1])

# (last octet, hardware address, hostname, state, seconds until its end, valid lifetime): no two leases end or were renewed at the same second,
# and each is at least ten minutes from every boundary a read draws (the hour of "expires soon", the windows of "recent")
LEASES = [
    (31, "02:65:00:00:00:31", "q265-alpha", 0, 3000, 3600),
    (32, "02:65:00:00:00:32", "Q265-Printer-Hall", 0, 80000, 86400),
    (33, "02:65:00:00:00:33", "q265-charlie", 0, 1800, 7200),
    (34, "02:65:00:00:00:34", "", 0, 9000, 14400),  # no hostname
    (35, "02:65:00:00:00:35", "q265-declined", 1, 50000, 86400),
    (36, "02:65:00:00:00:36", "q265-reclaimed", 2, -1200, 3600),
    (37, "02:65:00:00:00:99", "q265-roamer", 0, 20000, 43200),
    (
        38,
        "02:65:00:00:00:99",
        "q265-roamer",
        0,
        -900,
        3600,
    ),  # the same client's earlier lease, past its end, not reclaimed when added
]
FOREVER = (39, "02:65:00:00:00:39", "q265-bootp")
FACTS = {}


def _ask(command, arguments=None):
    return kea_svc.kea_command(command, "dhcp4", arguments)


def _delete_ours():
    for last in [row[0] for row in LEASES] + [FOREVER[0]]:
        _ask("lease4-del", {"ip-address": f"{NET}.{last}"})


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


@pytest.fixture(scope="module", autouse=True)
def the_leases():
    """Jen pointed at the compat database and the compat daemon, and the leases of this module in Kea, put there by Kea."""
    names = (
        "KEA_DB_HOST",
        "KEA_DB_PORT",
        "KEA_DB_USER",
        "KEA_DB_PASS",
        "KEA_DB_NAME",
        "KEA_DB_SSL_CA",
        "KEA_DB_HOLDS_LEASES",
        "KEA_SERVERS",
    )
    saved = {name: getattr(extensions, name, None) for name in names}
    extensions.KEA_DB_HOST, extensions.KEA_DB_PORT = DB_HOST, DB_PORT
    extensions.KEA_DB_USER, extensions.KEA_DB_PASS = DB_USER, DB_PASS
    extensions.KEA_DB_NAME, extensions.KEA_DB_SSL_CA = DB_NAME, ""
    real_server = kea_svc.get_active_kea_server
    compat_server = {
        "id": 1,
        "name": "the compat Kea",
        "api_url": extensions.KEA_API_URL,
        "api_user": extensions.KEA_API_USER,
        "api_pass": extensions.KEA_API_PASS,
    }
    kea_svc.get_active_kea_server = lambda: compat_server
    from jen.models.db import reset_kea_pools

    reset_kea_pools()
    _delete_ours()
    now = int(time.time())
    for last, mac, name, state, left, lifetime in LEASES:
        arguments = {
            "ip-address": f"{NET}.{last}",
            "hw-address": mac,
            "subnet-id": SUBNET,
            "valid-lft": lifetime,
            "expire": now + left,
            "state": state,
        }
        if name:
            arguments["hostname"] = name
        if last == 37:
            arguments["client-id"] = "01:02:65:00:00:00:99"
            arguments["user-context"] = {"ISC": {"relay-info": {"remote-id": "q265"}}}
        reply = _ask("lease4-add", arguments)
        assert reply.get("result") == 0, (last, reply.get("text"))
    yield
    _delete_ours()
    api_engine.SNAPSHOT.drop()
    kea_svc.get_active_kea_server = real_server
    for name, value in saved.items():
        setattr(extensions, name, value)
    reset_kea_pools()
    if RESULTS and FACTS:
        out = os.path.join(os.path.dirname(RESULTS), f"leases-{VERSION}.json")
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(FACTS, fh, indent=1, sort_keys=True, default=str)


def _plain(value, key=None):
    """An answer of either engine as plain data: a moment as epoch seconds, bytes as hex, a user context as what it says. The one thing made equal
    here is the second named difference: no hostname is NULL in the database's answer and "" in Kea's."""
    if isinstance(value, dict):
        return {k: _plain(v, k) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v, key) for v in value]
    if isinstance(value, datetime.datetime):
        return calendar.timegm(value.timetuple())
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if isinstance(value, decimal.Decimal):
        return int(value)
    if key == "hostname" and value is None:
        return ""
    if key == "user_context" and isinstance(value, str):
        return json.loads(value)
    return value


def _ours(answer):
    """Only what this module put there: another test's or another client's lease in the daemon is not this comparison's."""
    if isinstance(answer, list):
        return [
            row for row in answer if not isinstance(row, dict) or "ip" not in row or row["ip"].startswith(f"{NET}.3")
        ]
    return answer


#: reads whose statement has no order: compared as sets
UNORDERED = {
    "active_leases_named",
    "lease_expiries",
    "not_active_lease_names",
    "leased_addresses_between",
    "active_leases_of_subnet",
    "search_leases",
    "active_lease_rows",
    "active_lease_rows_with_reserved",
}
#: (Q269, BR35) the lease halves of the two engines that are NOT functions of the door: a holder of `statements()` reaches them through `lease_count_on`,
#: `lease_rows_on` and `held_rows_on`. They are compared on the engines' own modules, with the engine chosen the way `_answer` chooses it.
ENGINE_ONLY = {
    "active_count",
    "dynamic_count",
    "active_lease_rows",
    "active_lease_rows_with_reserved",
    "active_holders",
}
FIRST = int(ipaddress.IPv4Address(f"{NET}.0"))  # an address as a number is FIRST + its last octet


def _n(last):
    return FIRST + last


#: every lease READ of the door -> the calls it is compared on. `TestEveryFunctionIsCompared` holds this to the engine's own list of functions.
CALLS = {
    "active_subnet_of_mac": [(("026500000099",), {"scope": EVERY}), (("0265000000FF",), {"scope": EVERY})],
    "active_leases_of_mac": [(("026500000099",), {"scope": EVERY}), (("026500000036",), {"scope": EVERY})],
    # (Q272) several hardware addresses in one read: `{hex: [rows, newest first]}`; one with two leases, one with one, one with none
    "active_leases_of_macs": [
        ((["026500000099", "026500000036", "0265000000FF"],), {"scope": EVERY}),
        ((["026500000031"],), {"scope": EVERY}),
        (([],), {"scope": EVERY}),
    ],
    "active_leases_at": [
        ((f"{NET}.37",), {"scope": EVERY}),
        ((f"{NET}.38",), {"scope": EVERY}),
        ((f"{NET}.250",), {"scope": EVERY}),
    ],
    "active_holder_hex": [((f"{NET}.31",), {"scope": EVERY}), ((f"{NET}.35",), {"scope": EVERY})],
    "active_leases_named": [
        (("q265-roamer",), {"scope": EVERY}),
        (("Q265-ALPHA",), {"scope": EVERY}),
        (("q265-printer-hall",), {"scope": EVERY}),
    ],
    "active_count_in_range": [
        ((SUBNET, _n(31), _n(34)), {"scope": EVERY}),
        ((SUBNET, _n(35), _n(38)), {"scope": EVERY}),
    ],
    "active_lease_at": [((f"{NET}.32",), {"scope": EVERY}), ((f"{NET}.36",), {"scope": EVERY})],
    "active_hostname_at": [((f"{NET}.34",), {"scope": EVERY}), ((f"{NET}.32",), {"scope": EVERY})],
    "declined_leases": [((50,), {"scope": EVERY})],
    "lease_expiries": [(((_n(31), _n(36), _n(38), _n(250)),), {"scope": EVERY})],
    "recent_active_leases": [((50,), {"scope": EVERY}), ((2,), {"scope": MINE}), ((50,), {"scope": NOT_MINE})],
    "active_counts": [(([SUBNET, SUBNET + 1],), {"scope": EVERY}), (([SUBNET, SUBNET + 1],), {"scope": NOT_MINE})],
    "pool_use": [((SUBNET, [{"pool": f"{NET}.30 - {NET}.33"}, {"pool": f"{NET}.36/30"}]), {"scope": EVERY})],
    "leases_for_api": [
        ((None, "", "", 100), {"scope": EVERY}),
        ((SUBNET, "0099", "", 100), {"scope": MINE}),
        ((None, "", "PRINTER", 100), {"scope": EVERY}),
        ((None, "", "", 2), {"scope": EVERY}),
        ((None, "", "", 100), {"scope": NOT_MINE}),
    ],
    "newest_lease_of_mac": [(("026500000099",), {"scope": EVERY}), (("026500000036",), {"scope": EVERY})],
    "newest_lease_of_device": [(("026500000099",), {"scope": EVERY}), (("0265000000FF",), {"scope": EVERY})],
    "recent_active_leases_since": [((1200,), {"scope": EVERY}), ((40000,), {"scope": MINE})],
    "active_named_leases": [((), {"scope": EVERY}), ((), {"scope": NOT_MINE})],
    "not_active_lease_names": [((), {"scope": EVERY})],
    "leased_addresses_between": [((_n(30), _n(40)), {"scope": EVERY})],
    "lease_page": [
        ((LeaseQuery(search="q265"),), {"scope": EVERY}),
        ((LeaseQuery(search="q265", show_expired=True, sort="ip", desc=False),), {"scope": EVERY}),
        ((LeaseQuery(search="q265", sort="hostname", desc=False),), {"scope": EVERY}),
        ((LeaseQuery(search="q265", sort="mac", desc=True),), {"scope": EVERY}),
        ((LeaseQuery(search="q265", sort="obtained", desc=False),), {"scope": MINE}),
        ((LeaseQuery(search="02:65:00:00:00:3", sort="ip", desc=False, per_page=2, page=2),), {"scope": EVERY}),
        ((LeaseQuery(subnet_id=SUBNET, search="q265", expiring=True),), {"scope": EVERY}),
        ((LeaseQuery(search="q265"),), {"scope": NOT_MINE}),
    ],
    "active_lease_to_release": [((f"{NET}.31",), {"scope": EVERY}), ((f"{NET}.38",), {"scope": EVERY})],
    "active_leases_of_subnet": [((SUBNET,), {"scope": EVERY})],
    "search_leases": [
        (("q265-roamer",), {"scope": EVERY}),
        (("65:00:00:00:36",), {"scope": EVERY}),
        (("q265",), {"scope": NOT_MINE}),
    ],
    # (Q269, BR35) the five halves the alert loop, the pool and reservation pages and the dynamic count read, on the engines' own modules
    "active_count": [((SUBNET,), {}), ((SUBNET + 1,), {})],
    "dynamic_count": [
        ((SUBNET, frozenset()), {}),
        ((SUBNET, frozenset({"026500000031", "026500000099"})), {}),
        ((SUBNET + 1, frozenset({"026500000031"})), {}),
    ],
    "active_lease_rows": [((), {})],
    "active_lease_rows_with_reserved": [
        ((frozenset(),), {}),
        ((frozenset({(SUBNET, "026500000031"), (SUBNET, "026500000099"), (SUBNET + 1, "026500000032")}),), {}),
    ],
    "active_holders": [((), {})],
}
WRITES = {"delete_stale_leases", "release_lease"}


def _answer(engine_is_sql, name, args, kwargs):
    extensions.KEA_DB_HOLDS_LEASES = engine_is_sql
    api_engine.SNAPSHOT.drop()
    if name in ENGINE_ONLY:
        found = getattr(sql_engine if engine_is_sql else api_engine, name)(*args, **kwargs)
        if isinstance(
            found, dict
        ):  # `active_holders`: `{address: (expire, hardware address)}`, only this module's addresses
            found = {ip: row for ip, row in found.items() if ip.startswith(f"{NET}.3")}
        return _unordered(name, _plain(_ours(list(found)) if isinstance(found, (list, tuple)) else found))
    found = getattr(kea_store, name)(*args, **kwargs)
    if name == "lease_page":
        found = {"rows": _ours(list(found.rows)), "total": found.total, "expiring_soon": found.expiring_soon}
    elif name in ("active_counts",):
        found = dict(found)
    else:
        found = _ours(list(found)) if isinstance(found, (list, tuple)) else found
    return _unordered(name, _plain(found))


def _unordered(name, found):
    if name in UNORDERED and isinstance(found, list):
        found = sorted(found, key=lambda row: json.dumps(row, sort_keys=True))
    return found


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


@needs_mysql
class TestBothEnginesAnswerAlikeOnARealKea:
    @pytest.mark.parametrize("name", sorted(CALLS))
    def test_every_call_of_a_read_is_answered_alike(self, name):
        for args, kwargs in CALLS[name]:
            from_database, from_kea = _both(name, args, kwargs)
            assert from_kea == from_database, (
                f"{name}{args}: Kea itself answers {from_kea!r}, its database {from_database!r}"
            )

    def test_the_answers_are_not_empty_ones(self):
        """Two engines that both answered nothing would be alike."""
        from_database, from_kea = _both(
            "lease_page",
            (LeaseQuery(search="02:65:00:00:00", show_expired=True, sort="ip", desc=False),),
            {"scope": EVERY},
        )
        assert from_kea["total"] == len(LEASES) and len(from_kea["rows"]) == len(LEASES)
        assert [row["ip"] for row in from_kea["rows"]] == [f"{NET}.{row[0]}" for row in LEASES]
        assert _both("active_counts", ([SUBNET],), {"scope": EVERY})[1][SUBNET] >= 5
        # the reads that are asked by number: a wrong number would compare two empty answers (this file's first run did)
        in_range = _both("leased_addresses_between", (_n(30), _n(40)), {"scope": EVERY})[1]
        assert [row["address"] - FIRST for row in in_range] == [31, 32, 33, 34, 35, 37], (
            "every lease row not past its end, in any state"
        )
        assert _both("active_count_in_range", (SUBNET, _n(31), _n(34)), {"scope": EVERY})[1] == 4
        # (Q269, BR35) the five halves that are not functions of the door answer something too
        assert _both("active_count", (SUBNET,), {})[1] >= 5
        assert _both("dynamic_count", (SUBNET, frozenset({"026500000031", "026500000099"})), {})[1] >= 3
        rows = _both("active_lease_rows", (), {})[1]
        assert {f"{NET}.{last}" for last in (31, 32, 33, 34, 37)} <= {row["ip"] for row in rows}
        reserved = _both("active_lease_rows_with_reserved", (frozenset({(SUBNET, "026500000031")}),), {})[1]
        assert [row["is_reserved"] for row in reserved if row["ip"] == f"{NET}.31"] == [1]
        assert [row["is_reserved"] for row in reserved if row["ip"] == f"{NET}.32"] == [0]
        holders = _both("active_holders", (), {})[1]
        assert holders[f"{NET}.31"][1] == "026500000031" and f"{NET}.36" not in holders
        several = _both("active_leases_of_macs", (["026500000031", "0265000000FF"],), {"scope": EVERY})[1]
        assert list(several) == ["026500000031"] and several["026500000031"][0]["ip"] == f"{NET}.31"
        expiries = _both("lease_expiries", ((_n(31), _n(36), _n(38), _n(250)),), {"scope": EVERY})[1]
        assert [row["ip"] for row in expiries] == [f"{NET}.31", f"{NET}.36", f"{NET}.38"]


class TestEveryFunctionIsCompared:
    def test_the_table_is_the_door_s_lease_reads(self):
        functions = {
            name
            for name, found in vars(api_engine).items()
            if inspect.isfunction(found)
            and found.__module__ == api_engine.__name__
            and not name.startswith("_")
            and hasattr(sql_engine, name)
        }
        assert functions - WRITES == set(CALLS)
        assert set(CALLS) >= ENGINE_ONLY and functions >= ENGINE_ONLY, (
            "the engine-only halves are in the table AND in the engines"
        )


class TestTheApiEngineAloneOnAnyStore:
    """(Q269, R35, R50) What the comparison holds about the API engine's own answers, asked of the API engine only: the same rows on a Kea whose leases are
    in MySQL, in PostgreSQL or in a lease file. Every expected value is the one `TestBothEnginesAnswerAlikeOnARealKea` and `TestALeaseThatNeverExpires`
    assert about `from_kea`, taken from the table of leases above."""

    def test_the_answers_are_not_empty_ones(self):
        page = _answer(
            False,
            "lease_page",
            (LeaseQuery(search="02:65:00:00:00", show_expired=True, sort="ip", desc=False),),
            {"scope": EVERY},
        )
        assert page["total"] == len(LEASES) and [row["ip"] for row in page["rows"]] == [
            f"{NET}.{row[0]}" for row in LEASES
        ]
        assert _answer(False, "active_counts", ([SUBNET],), {"scope": EVERY})[SUBNET] >= 5
        in_range = _answer(False, "leased_addresses_between", (_n(30), _n(40)), {"scope": EVERY})
        assert [row["address"] - FIRST for row in in_range] == [31, 32, 33, 34, 35, 37]
        assert _answer(False, "active_count_in_range", (SUBNET, _n(31), _n(34)), {"scope": EVERY}) == 4
        expiries = _answer(False, "lease_expiries", ((_n(31), _n(36), _n(38), _n(250)),), {"scope": EVERY})
        assert [row["ip"] for row in expiries] == [f"{NET}.31", f"{NET}.36", f"{NET}.38"]
        assert _answer(False, "active_count", (SUBNET,), {}) >= 5
        rows = _answer(False, "active_lease_rows", (), {})
        assert {f"{NET}.{last}" for last in (31, 32, 33, 34, 37)} <= {row["ip"] for row in rows}
        holders = _answer(False, "active_holders", (), {})
        assert holders[f"{NET}.31"][1] == "026500000031" and f"{NET}.36" not in holders

    def test_a_client_with_two_leases_has_one_current_and_the_newest_is_found(self):
        current = _answer(False, "active_leases_of_mac", ("026500000099",), {"scope": EVERY})
        assert [row["ip"] for row in current] == [f"{NET}.37"]
        newest = _answer(False, "newest_lease_of_mac", ("026500000099",), {"scope": EVERY})
        # "newest" is the lease that ends last (`ORDER BY expire DESC` in the table's SQL, `api_engine._newest_first`): the roamer's current lease (.37), not
        # its earlier one (.38), which was renewed later and has ended. Both engines answer .37 (`TestBothEnginesAnswerAlikeOnARealKea`).
        assert newest is not None and newest["ip"] == f"{NET}.37"
        assert _answer(False, "active_lease_at", (f"{NET}.36",), {"scope": EVERY}) is None, (
            "a reclaimed lease is not current"
        )
        assert _answer(False, "active_lease_at", (f"{NET}.250",), {"scope": EVERY}) is None

    def test_a_lease_that_never_expires_is_current_and_its_end_is_136_years_on(self):
        last, mac, name = FOREVER
        ip = f"{NET}.{last}"
        reply = _ask(
            "lease4-add",
            {
                "ip-address": ip,
                "hw-address": mac,
                "subnet-id": SUBNET,
                "valid-lft": INFINITE_LIFETIME,
                "hostname": name,
            },
        )
        assert reply.get("result") == 0, reply.get("text")
        try:
            cltt = _ask("lease4-get", {"ip-address": ip})["arguments"]["cltt"]
            assert _answer(False, "active_lease_at", (ip,), {"scope": EVERY})["mac_hex"] == mac.replace(":", "").upper()
            taken = [
                row["address"]
                for row in _answer(False, "leased_addresses_between", (_n(last), _n(last)), {"scope": EVERY})
            ]
            assert taken == [_n(last)]
            assert _answer(False, "lease_expiries", ((_n(last),),), {"scope": EVERY}) == [
                {"ip": ip, "ts": cltt + INFINITE_LIFETIME}
            ]
        finally:
            _ask("lease4-del", {"ip-address": ip})


@needs_mysql
class TestALeaseThatNeverExpires:
    """The first named difference, on a row a real Kea wrote."""

    def test_it_is_current_from_kea_and_not_in_keas_database_row(self):
        last, mac, name = FOREVER
        ip = f"{NET}.{last}"
        reply = _ask(
            "lease4-add",
            {
                "ip-address": ip,
                "hw-address": mac,
                "subnet-id": SUBNET,
                "valid-lft": INFINITE_LIFETIME,
                "hostname": name,
            },
        )
        assert reply.get("result") == 0, reply.get("text")
        try:
            with _connect() as c, c.cursor() as cur:
                cur.execute(
                    "SELECT valid_lifetime, UNIX_TIMESTAMP(expire) AS expire, UNIX_TIMESTAMP(NOW()) AS now, state FROM lease4 WHERE address = INET_ATON(%s)",
                    (ip,),
                )
                row = cur.fetchone()
            from_kea = (_ask("lease4-get", {"ip-address": ip}).get("arguments")) or {}
            FACTS["never_expires"] = {
                "row": {k: int(v) for k, v in row.items()},
                "lease": {k: from_kea.get(k) for k in ("cltt", "valid-lft", "state")},
            }
            assert row["valid_lifetime"] == INFINITE_LIFETIME
            assert int(row["expire"]) <= int(row["now"]), (
                "Kea writes the renewal moment in `expire` for it: the row reads as past its end"
            )
            assert int(row["expire"]) == from_kea["cltt"]
            assert _answer(True, "active_lease_at", (ip,), {"scope": EVERY}) is None
            assert _answer(False, "active_lease_at", (ip,), {"scope": EVERY})["mac_hex"] == mac.replace(":", "").upper()
            # an address it holds is taken on both engines (Use next free, BO10 of the pass on 7.3.0-beta.1)
            for engine_is_sql in (True, False):
                taken = [
                    row["address"]
                    for row in _answer(
                        engine_is_sql, "leased_addresses_between", (_n(last), _n(last)), {"scope": EVERY}
                    )
                ]
                assert taken == [_n(last)]
            # its end: Kea's database row says the moment it was renewed, Kea itself says 136 years on. The same difference, read as a moment
            assert _answer(True, "lease_expiries", ((_n(last),),), {"scope": EVERY}) == [
                {"ip": ip, "ts": int(row["expire"])}
            ]
            assert _answer(False, "lease_expiries", ((_n(last),),), {"scope": EVERY}) == [
                {"ip": ip, "ts": from_kea["cltt"] + INFINITE_LIFETIME}
            ]
        finally:
            _ask("lease4-del", {"ip-address": ip})


class TestWhatKeaAnswers:
    """The facts the engine is written on, recorded per version."""

    def test_a_lease_as_this_kea_returns_it(self):
        lease = _ask("lease4-get", {"ip-address": f"{NET}.37"})["arguments"]
        FACTS["lease_keys"] = sorted(lease)
        assert {"ip-address", "hw-address", "hostname", "subnet-id", "valid-lft", "cltt", "state"} <= set(lease)
        assert "expire" not in lease, "no `expire` in a lease: it is cltt + valid-lft"
        assert (
            lease["client-id"] == "01:02:65:00:00:00:99"
            and lease["user-context"]["ISC"]["relay-info"]["remote-id"] == "q265"
        )
        plain = _ask("lease4-get", {"ip-address": f"{NET}.31"})["arguments"]
        assert "client-id" not in plain or not plain["client-id"]

    def test_kea_lowercases_a_hostname(self):
        lease = _ask("lease4-get", {"ip-address": f"{NET}.32"})["arguments"]
        FACTS["hostname_stored"] = lease["hostname"]
        assert lease["hostname"] == "q265-printer-hall"

    def test_the_pages_ascend_and_the_last_one_says_so(self):
        seen, start, pages = [], "start", []
        for _ in range(50):
            reply = _ask("lease4-get-page", {"from": start, "limit": 3})
            leases = (reply.get("arguments") or {}).get("leases") or []
            pages.append(
                {
                    "result": reply.get("result"),
                    "count": (reply.get("arguments") or {}).get("count"),
                    "got": len(leases),
                }
            )
            seen += [lease["ip-address"] for lease in leases]
            if len(leases) < 3:
                break
            start = leases[-1]["ip-address"]
        FACTS["page_walk"] = pages
        numbers = [tuple(int(part) for part in ip.split(".")) for ip in seen]
        assert numbers == sorted(numbers) and len(set(seen)) == len(seen)
        assert {f"{NET}.{row[0]}" for row in LEASES} <= set(seen)
        assert pages[-1]["result"] in (0, 3)

    def test_nothing_found_is_result_3(self):
        assert _ask("lease4-get", {"ip-address": f"{NET}.250"}).get("result") == 3
        assert _ask("lease4-get-by-hw-address", {"hw-address": "02:65:00:00:00:ff"}).get("result") == 3
        assert _ask("lease4-get-by-hostname", {"hostname": "q265-nobody"}).get("result") == 3

    def test_what_get_by_state_answers_is_recorded_and_not_used(self):
        reply = _ask("lease4-get-by-state", {"state": 1})
        FACTS["get_by_state"] = {"result": reply.get("result"), "text": str(reply.get("text"))[:120]}
        assert reply.get("result") in (0, 1, 2, 3)

    def test_jens_walk_reads_them_at_the_one_limit(self):
        extensions.KEA_DB_HOLDS_LEASES = False
        reading = api_engine.SNAPSHOT.leases(fresh=True)
        FACTS["walk"] = {
            "leases": len(reading.rows),
            "seconds": round(reading.seconds, 4),
            "limit": api_engine.LEASE_PAGE_LIMIT,
        }
        assert {f"{NET}.{row[0]}" for row in LEASES} <= {lease.ip for lease in reading.rows}

"""
tests/test_q268_rows.py
───────────────────────
Q268: `host_rows.HostRows` answers what the table's statements answer.

Every reader of reservations runs NAMED statements of `sql_engine.Statements`. `HostRows` is that class with each reservation statement written a
second time over rows. Here the SAME `hosts` and `dhcp4_options` tables are read both ways, over one connection, and the answers are compared:

  TestParity                  every reservation statement, with a matrix of arguments, on the plain `Statements` and on
                              `HostRows(base, lambda: host_set.rows_of_table(base))`: the same rows (as a set where the statement has no ORDER BY;
                              in the same order of the sort key where it has one - rows the order leaves equal may come in either order)
  TestTheOrderOfEqualRows     the first named difference: rows an order leaves equal come by address, then by identifier
  TestShadowed                the second named difference: a database row its file twin shadows is listed, never counted
  TestNoTable                 `HostRows(None, ...)`: every reservation statement answers from rows; a lease statement and `hosts_whole` raise
  TestTheWholeClass           every method of `Statements` that mentions `hosts` or `dhcp4_options` is overridden or left to the table on purpose
  TestTheConditions           the caller's WHERE fragments: the closed table, and a fragment it does not know raising ValueError

The data set is this file's own (subnets 61 and 62 are the account's, 63 is not), and is the same for every case.
"""

import inspect
import ipaddress
import json
import re

import pytest

from jen.routes.leases import V4_RESERVATION
from jen.services import access
from jen.services.kea_store import host_rows, host_set, sql_engine
from jen.services.kea_store.host_rows import HostRows
from jen.services.kea_store.model import StoreUnavailable

# (name, identifier type, IPv4 subnet or None, address or None, hostname or None, identifier hex)
HOSTS = [
    ("alpha-upper", 0, 61, "10.61.0.10", "Alpha", "AABBCC610010"),
    ("alpha-lower", 0, 61, "10.61.0.11", "alpha", "AABBCC610011"),
    ("bravo", 0, 62, "10.62.0.10", "bravo", "AABBCC620010"),
    ("duid", 1, 61, "10.61.0.20", "duid-res", "00010001AABBCC6100"),
    ("circuit", 2, 62, "10.62.0.20", "circ_res", "616263"),
    ("client-id", 3, 61, "10.61.0.30", "cid-res", "01AABBCC610010"),
    ("flex", 4, 63, "10.63.0.10", "flex-res", "F1E2"),
    ("global", 0, 0, "10.60.0.5", "global-res", "AABBCC610010"),
    ("ipv6-only", 1, None, None, "six", "00010001AABBCC6199"),
    ("no-address", 0, 61, None, "noaddr", "AABBCC610040"),
    ("zero-address", 0, 61, "0.0.0.0", "zeroaddr", "AABBCC610041"),
    ("hostname-null", 0, 62, "10.62.0.50", None, "AABBCC620050"),
    ("hostname-empty", 0, 62, "10.62.0.51", "", "AABBCC620051"),
    ("same-address-61", 0, 61, "10.61.0.99", "twin-a", "AABBCC610099"),
    ("same-address-62", 0, 62, "10.62.0.99", "twin-b", "AABBCC620099"),
    ("same-client-two-subnets", 0, 62, "10.62.0.77", "roamer", "AABBCC610010"),
    ("same-address-other-subnet", 0, 62, "10.61.0.99", "twin-c", "AABBCC620098"),
]
CLASSES = {"alpha-upper": "a,b"}
# (host name, code, formatted value, value hex)
OPTIONS = [
    ("alpha-upper", 6, "10.61.0.2", None),
    ("alpha-upper", 42, "10.0.0.1", None),
    ("bravo", 6, "10.62.0.2, 10.62.0.3", None),
    ("client-id", 43, None, "0102"),
]
SUBNETS = [61, 62, 63, 0, 64, 999]
MACS = [
    "AABBCC610010",
    "aabbcc610010",
    "AaBbCc610010",
    "AABBCC620010",
    "616263",
    "01AABBCC610010",
    "DEADBEEF",
    "",
    "00010001AABBCC6100",
]
IDS = {}


@pytest.fixture(autouse=True)
def _the_data_set(request):
    if "db" not in request.fixturenames:
        yield
        return
    db = request.getfixturevalue("db")
    _clean(db)
    with db.cursor() as cur:
        for name, kind, subnet, ip, hostname, hexed in HOSTS:
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, dhcp6_subnet_id, ipv4_address, hostname, dhcp4_client_classes) "
                "VALUES (UNHEX(%s), %s, %s, %s, INET_ATON(%s), %s, %s)",
                (hexed, kind, subnet, 61 if subnet is None else None, ip, hostname, CLASSES.get(name)),
            )
            IDS[name] = cur.lastrowid
        for name, code, formatted, value_hex in OPTIONS:
            cur.execute(
                "INSERT INTO dhcp4_options (code, value, formatted_value, space, persistent, host_id, scope_id, client_classes) "
                "VALUES (%s, UNHEX(%s), %s, 'dhcp4', 0, %s, 3, '[]')",
                (code, value_hex, formatted, IDS[name]),
            )
    db.commit()
    yield
    _clean(db)


def _clean(db):
    with db.cursor() as cur:
        cur.execute("DELETE FROM lease4")
        cur.execute("DELETE FROM dhcp4_options")
        cur.execute("DELETE FROM hosts")
    db.commit()


@pytest.fixture
def both(db):
    base = sql_engine.Statements(db)
    rows = HostRows(base, lambda: host_set.rows_of_table(base))
    yield base, rows
    # the cursors are the test's own


def _number(ip):
    return int(ipaddress.IPv4Address(ip or "0.0.0.0"))


def _project(rows, cols):
    return [{col: row[col] for col in cols} for row in rows]


def _as_set(rows):
    return sorted(json.dumps(row, sort_keys=True, default=str) for row in rows)


# ── the shapes of WHERE the six callers build ────────────────────────────────


class _Account:
    all_subnets = False

    def __init__(self, ids):
        self._ids = ids

    def accessible_subnet_ids(self, subnet_map):
        return list(self._ids)


def _restricted(monkeypatch, ids, alias, column="dhcp4_subnet_id", where=None, params=None):
    monkeypatch.setattr(access, "current_user", _Account(ids))
    return access.add_subnet_restriction(list(where or []), list(params or []), alias, column)


def shapes(monkeypatch, alias):
    """`(where, params)` as a caller of `alias` builds it (alias "" is the REST list's: its own IN, with no alias)."""
    prefix = f"{alias}." if alias else ""
    out = [([f"{prefix}dhcp4_subnet_id > 0"], [])]
    out.append(([f"{prefix}dhcp4_subnet_id > 0", f"{prefix}dhcp4_subnet_id=%s"], [61]))
    out.append(([f"{prefix}dhcp4_subnet_id > 0", f"{prefix}dhcp4_subnet_id=%s"], [999]))
    for ids in ([61], [61, 62], [63], [999], []):
        if alias:
            out.append(_restricted(monkeypatch, ids, alias, where=[f"{prefix}dhcp4_subnet_id > 0"]))
        elif ids:
            marks = ",".join(["%s"] * len(ids))
            out.append(([f"{prefix}dhcp4_subnet_id > 0", f"{prefix}dhcp4_subnet_id IN ({marks})"], list(ids)))
        else:
            out.append(([f"{prefix}dhcp4_subnet_id > 0", "1=0"], []))
    if alias:
        where, params = _restricted(monkeypatch, [61, 62], alias, where=[f"{prefix}dhcp4_subnet_id > 0"])
        out.append((where + [f"{prefix}dhcp4_subnet_id=%s"], params + [62]))
    return out


def search_shapes(monkeypatch, alias):
    prefix = f"{alias}." if alias else ""
    fragment = (
        f"(inet_ntoa({prefix}ipv4_address) LIKE %s OR {prefix}hostname LIKE %s OR HEX({prefix}dhcp_identifier) LIKE %s)"
    )
    out = []
    for text in (
        "alpha",
        "ALPHA",
        "10.61",
        "aabb",
        "AABBCC6100",
        "a_pha",
        "twin",
        "circ_",
        "zzz",
        "",
        "0.0.0.0",
        "10.6",
    ):
        like = f"%{text}%"
        base = [f"{prefix}dhcp4_subnet_id > 0", fragment]
        out.append((base, [like, like, like.replace(":", "")]))
        if alias:
            where, params = _restricted(monkeypatch, [62], alias, where=base, params=[like, like, like])
            out.append((where, params))
    return out


# ── the statements and what each takes ───────────────────────────────────────

ALL = object()


class Case:
    def __init__(self, name, calls, cols, order=None, first=None):
        self.name, self.calls, self.cols, self.order, self.first = name, calls, cols, order, first


def _sorted_by_ip(row):
    return _number(row.get("ip"))


def cases(monkeypatch):
    out = []

    def add(*args, **kwargs):
        out.append(Case(*args, **kwargs))

    for name in (
        "api_api_v1_subnets_1",
        "dashboard_api_stats_1",
        "dashboard_prometheus_metrics_3",
        "subnets_subnets_1",
        "subnets_delete_subnet_1",
        "alerts_take_lease_snapshot_1",
        "alerts_build_daily_summary_1",
    ):
        add(name, [((subnet,), {}) for subnet in SUBNETS], ["cnt"])
    add("dashboard_api_top_devices_1", [((mac,), {}) for mac in MACS], ["subnet_id"])
    add(
        "devices_devices_1",
        [
            ((",".join(["%s"] * len(group)),), {"mac_hexes": group})
            for group in (["AABBCC610010"], ["aabbcc610010", "AABBCC620010"], MACS, ["616263"], ["DEADBEEF"])
        ],
        ["host_id", "mac_hex", "ip", "subnet_id"],
        order=lambda r: r["host_id"],
    )
    add(
        "leases_leases_1",
        [
            ((",".join(["%s"] * len(group)), V4_RESERVATION), {"mac_hexes": group})
            for group in (["AABBCC610010"], ["aabbcc610010", "AABBCC620010"], MACS, ["616263"], ["DEADBEEF"])
        ],
        ["mac_hex", "subnet_id"],
    )
    for name in ("leases_release_lease_1", "leases_bulk_release_leases_1"):
        add(name, [((V4_RESERVATION, {"mac_hex": mac}), {}) for mac in MACS + [None]], ["subnet_id"])
    add("reserved_subnets_of_client_id", [((mac,), {}) for mac in MACS], ["subnet_id"])
    add(
        "alerts_check_stale_reservation_alerts_1",
        [
            (({"mac": mac},), {})
            for mac in ("aa:bb:cc:61:00:10", "AA:BB:CC:61:00:11", "aa:bb:cc:62:00:10", "de:ad:be:ef:00:00", "61:62:63")
        ],
        ["ip", "hostname", "dhcp4_subnet_id"],
        first=True,
    )
    add(
        "client_subject_client_subnet_for_mac_1",
        [((mac,), {}) for mac in MACS],
        ["subnet_id"],
        first="one-of",
    )
    pairs = [
        ("AABBCC610010", "01AABBCC610010"),
        ("aabbcc610010", "01aabbcc610010"),
        ("AABBCC620010", ""),
        ("", "01AABBCC610010"),
        ("", ""),
        (None, None),
        ("DEADBEEF", "DEADBEEF"),
        ("AABBCC610041", ""),
    ]
    add(
        "client_subject_load_reservations4_2",
        [((hw, cid), {}) for hw, cid in pairs],
        ["host_id", "subnet_id", "identifier_type", "identifier", "ip", "hostname"],
    )
    add(
        "client_subject_macs_for_hostname_2",
        [((name,), {}) for name in ("alpha", "ALPHA", "Alpha", "bravo", "nobody", "circ_res", "global-res")],
        ["h", "subnet_id"],
    )
    add("reserved_hw_of_subnet", [((subnet,), {}) for subnet in SUBNETS], ["mac_hex"])
    add("reserved_hw_by_subnet", [((), {})], ["subnet_id", "mac_hex"])
    add("reserved_addresses_by_hw", [((), {})], ["res_mac_hex", "ip", "subnet_id"])
    add("v4_reservations_by_hw", [((V4_RESERVATION,), {})], ["mac_hex", "subnet_id"])
    # the lists
    add(
        "api_api_v1_reservations_1",
        [((), {"where": w, "params": p, "limit": 1000}) for w, p in shapes(monkeypatch, "")],
        ["ip", "hostname", "mac_hex", "subnet_id", "id_type"],
        order=_sorted_by_ip,
    )
    add(
        "ddns_reconcile_rows_1",
        [((), {"where": w + ["hosts.hostname != ''"], "params": p}) for w, p in shapes(monkeypatch, "hosts")],
        ["ip", "hostname"],
        order=_sorted_by_ip,
    )
    add(
        "search_global_search_2",
        [((), {"where": w, "params": p}) for w, p in search_shapes(monkeypatch, "h")],
        ["ip", "hostname", "mac_hex", "subnet_id"],
    )
    add(
        "reservations_reservations_2",
        [((), {"where": w, "params": p}) for w, p in shapes(monkeypatch, "h") + search_shapes(monkeypatch, "h")],
        ["cnt"],
    )
    sorts = {
        "h.ipv4_address": _sorted_by_ip,
        "COALESCE(h.hostname, '')": lambda r: (r["hostname"] or "").lower(),
        "h.dhcp_identifier": lambda r: r["mac_hex"],
        "h.dhcp4_subnet_id": lambda r: r["subnet_id"],
    }
    for sort_col, order in sorts.items():
        add(
            "reservations_without_leases",
            [
                ((), {"sort_col": sort_col, "direction": direction, "where": w, "params": p})
                for direction in ("asc", "desc")
                for w, p in shapes(monkeypatch, "h")[:3] + search_shapes(monkeypatch, "h")[:4]
            ],
            ["host_id", "ip", "hostname", "mac_hex", "subnet_id", "id_type"],
            order=order,
        )
    add(
        "reservations_export_reservations_1",
        [((), {})],
        ["host_id", "ip", "hostname", "mac_hex", "subnet_id", "id_type"],
        order=_sorted_by_ip,
    )
    add("health_doctor_hosts_1", [((), {})], ["subnet_id", "identifier_type", "identifier", "ip", "hostname"])
    add(
        "reservations_next_free_address_1",
        [
            ((_number(a), _number(b)), {})
            for a, b in (
                ("10.61.0.0", "10.61.0.255"),
                ("10.62.0.0", "10.62.0.255"),
                ("10.61.0.99", "10.61.0.99"),
                ("10.99.0.0", "10.99.0.9"),
            )
        ],
        ["ipv4_address"],
    )
    add("leases_ipmap_1", [((subnet,), {}) for subnet in SUBNETS], ["ip", "hostname", "mac_hex"])
    return out


class TestParity:
    def _one(self, both, case, args, kwargs, ids):
        base, rows = both
        getattr(base, case.name)(*args, **kwargs)
        sql = base.fetchall()
        getattr(rows, case.name)(*args, **kwargs)
        mine = rows.fetchall()
        return _project(sql, case.cols), _project(mine, case.cols)

    def test_the_matrix_is_not_a_token_one(self, monkeypatch):
        assert sum(len(case.calls) for case in cases(monkeypatch)) > 250

    @pytest.mark.parametrize(
        "name",
        sorted(
            {
                "api_api_v1_subnets_1",
                "dashboard_api_stats_1",
                "dashboard_prometheus_metrics_3",
                "subnets_subnets_1",
                "subnets_delete_subnet_1",
                "alerts_take_lease_snapshot_1",
                "alerts_build_daily_summary_1",
                "dashboard_api_top_devices_1",
                "devices_devices_1",
                "leases_leases_1",
                "leases_release_lease_1",
                "leases_bulk_release_leases_1",
                "reserved_subnets_of_client_id",
                "alerts_check_stale_reservation_alerts_1",
                "client_subject_client_subnet_for_mac_1",
                "client_subject_load_reservations4_2",
                "client_subject_macs_for_hostname_2",
                "reserved_hw_of_subnet",
                "reserved_hw_by_subnet",
                "reserved_addresses_by_hw",
                "v4_reservations_by_hw",
                "api_api_v1_reservations_1",
                "ddns_reconcile_rows_1",
                "search_global_search_2",
                "reservations_reservations_2",
                "reservations_without_leases",
                "reservations_export_reservations_1",
                "health_doctor_hosts_1",
                "reservations_next_free_address_1",
                "leases_ipmap_1",
            }
        ),
    )
    def test_each_statement_alone(self, both, monkeypatch, name):
        """The same matrix, one statement per test, so a difference names its statement."""
        failures = []
        for case in [c for c in cases(monkeypatch) if c.name == name]:
            for args, kwargs in case.calls:
                sql, mine = self._one(both, case, args, kwargs, IDS)
                if case.first == "one-of":
                    wanted = {row["subnet_id"] for row in _all_subnet_candidates(both, args[0])}
                    ok = len(sql) == len(mine) and all(r["subnet_id"] in wanted for r in sql + mine)
                elif case.first:
                    ok = sql == mine
                elif case.order is None:
                    ok = _as_set(sql) == _as_set(mine)
                else:
                    ok = _as_set(sql) == _as_set(mine) and [case.order(r) for r in sql] == [case.order(r) for r in mine]
                if not ok:
                    failures.append((args, kwargs, sql, mine))
        assert not failures, f"{len(failures)} differ, the first: {failures[0]}"

    def test_the_limit_of_the_rest_list_is_the_first_rows_by_address(self, both):
        base, rows = both
        where, params = ["dhcp4_subnet_id > 0"], []
        base.api_api_v1_reservations_1(where=where, params=params, limit=3)
        sql = [_number(r["ip"]) for r in base.fetchall()]
        rows.api_api_v1_reservations_1(where=where, params=params, limit=3)
        mine = [_number(r["ip"]) for r in rows.fetchall()]
        assert sql == mine and len(mine) == 3

    def test_the_search_is_limited_to_twenty(self, both, db):
        with db.cursor() as cur:
            for i in range(25):
                cur.execute(
                    "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
                    "VALUES (UNHEX(%s), 0, 64, INET_ATON(%s), %s)",
                    (f"AABBCC6400{i:02X}", f"10.64.0.{i + 1}", f"bulk-{i}"),
                )
        db.commit()
        base, rows = both
        where, params = ["h.dhcp4_subnet_id > 0", "h.dhcp4_subnet_id=%s"], [64]
        base.search_global_search_2(where=where, params=params)
        sql = base.fetchall()
        rows.search_global_search_2(where=where, params=params)
        assert len(sql) == 20 and len(rows.fetchall()) == 20

    def test_the_statements_that_take_one_row_id(self, both):
        base, rows = both
        failures = []
        for host_id in sorted(IDS.values()) + [999999]:
            for name in ("api_api_v1_reservation_delete_1", "reservations_delete_reservation_1"):
                getattr(base, name)(host_id)
                sql = _project(base.fetchall(), ["ip", "mac_hex", "subnet_id"])
                getattr(rows, name)(host_id)
                mine = _project(rows.fetchall(), ["ip", "mac_hex", "subnet_id"])
                if sql != mine:
                    failures.append((name, host_id, sql, mine))
            base.reservations_host_present_1(host_id)
            sql = list(base.fetchall())
            rows.reservations_host_present_1(host_id)
            if sql != rows.fetchall():
                failures.append(("reservations_host_present_1", host_id))
            for name in (
                "reservations_edit_reservation_1",
                "reservations_edit_reservation_post_2",
                "reservations_bulk_export_reservations_1",
            ):
                getattr(base, name)(host_id)
                sql = _project(base.fetchall(), ["formatted_value"])
                getattr(rows, name)(host_id)
                mine = _project(rows.fetchall(), ["formatted_value"])
                if sql != mine:
                    failures.append((name, host_id, sql, mine))
        assert not failures, failures[:3]

    def test_every_dns_entry_of_a_row_with_the_classes_it_is_for(self, both, db):
        """(Q291) `client_classes` is the table's text in one and a list in the other: `only_for` reads both."""
        from jen.services import dhcp_options

        base, rows = both
        with db.cursor() as cur:
            for text, space, classes in (
                ("10.0.0.9", "dhcp4", '[ "phones" ]'),
                (None, "dhcp4", ""),
                ("x", "vendor-1", ""),
            ):
                cur.execute(
                    "INSERT INTO dhcp4_options (code, value, formatted_value, space, persistent, host_id, scope_id, client_classes) "
                    "VALUES (6, UNHEX('0A000009'), %s, %s, 0, %s, 3, %s)",
                    (text, space, IDS["bravo"], classes),
                )
        db.commit()
        for host_id in sorted(IDS.values()) + [999999]:
            got = []
            for store in (base, rows):
                store.reservation_dns_entries(host_id)
                got.append([(row["formatted_value"] or "", dhcp_options.only_for(row)) for row in store.fetchall()])
            assert got[0] == got[1], host_id
            if host_id == IDS["bravo"]:
                assert got[0][-2:] == [("10.0.0.9", ["phones"]), ("", [])]

    @pytest.mark.parametrize("group", ["every", "one", "unknown", "mixed"])
    def test_the_statements_that_take_a_list_of_row_ids(self, both, group):
        base, rows = both
        ids = {
            "every": sorted(IDS.values()),
            "one": [IDS["bravo"]],
            "unknown": [999999],
            "mixed": [IDS["alpha-upper"], 999999, IDS["ipv6-only"]],
        }[group]
        marks = ",".join(["%s"] * len(ids))
        base.reservations_dns_and_notes_by_host_1(marks, ids)
        sql = _project(base.fetchall(), ["host_id", "formatted_value"])
        rows.reservations_dns_and_notes_by_host_1(marks, ids)
        assert sql == _project(rows.fetchall(), ["host_id", "formatted_value"])
        cols = ["host_id", "subnet_id", "id_type", "mac_hex"]
        base.reservation_keys_of_hosts(marks, ids)
        sql = _project(base.fetchall(), cols)
        rows.reservation_keys_of_hosts(marks, ids)
        assert _as_set(sql) == _as_set(_project(rows.fetchall(), cols))

    def test_a_row_id_of_none_is_no_row_on_both(self, both):
        base, rows = both
        for name in ("reservations_host_present_1", "reservations_delete_reservation_1"):
            getattr(base, name)(None)
            sql = list(base.fetchall())
            getattr(rows, name)(None)
            assert sql == rows.fetchall() == []

    def test_the_client_classes_column_is_the_tables_own(self, both):
        """FOUND: the table answers NULL for a reservation with no client classes, the rows answer "" (`rows_of_table`: `host["classes"] or ""`)."""
        base, rows = both
        base.client_subject_load_reservations4_2("AABBCC610010", "01AABBCC610010")
        sql = {r["host_id"]: r["dhcp4_client_classes"] for r in base.fetchall()}
        rows.client_subject_load_reservations4_2("AABBCC610010", "01AABBCC610010")
        mine = {r["host_id"]: r["dhcp4_client_classes"] for r in rows.fetchall()}
        assert sql == mine

    def test_an_empty_hostname_is_not_a_null_one(self, both):
        """FOUND: `hostname=''` matches an empty hostname and not a NULL one; the rows match both (`(row["hostname"] or "")`)."""
        base, rows = both
        base.client_subject_macs_for_hostname_2("")
        sql = _as_set(_project(base.fetchall(), ["h", "subnet_id"]))
        rows.client_subject_macs_for_hostname_2("")
        assert sql == _as_set(_project(rows.fetchall(), ["h", "subnet_id"]))

    @pytest.mark.parametrize("first, last", [(0, 0), (0, 167772160)])
    def test_a_reservation_of_the_zero_address_is_in_a_range_that_holds_zero(self, both, first, last):
        """FOUND: `ipv4_address BETWEEN 0 AND ...` returns the row whose address is 0; the rows leave it out (`row["ipv4_address"] and ...`)."""
        base, rows = both
        base.reservations_next_free_address_1(first, last)
        sql = _as_set(_project(base.fetchall(), ["ipv4_address"]))
        rows.reservations_next_free_address_1(first, last)
        assert sql == _as_set(_project(rows.fetchall(), ["ipv4_address"]))

    def test_the_statements_that_take_an_address(self, both):
        base, rows = both
        failures = []
        addresses = ["10.61.0.10", "10.61.0.99", "10.62.0.99", "10.99.9.9", "", "10.61.0.0"]
        for ip in addresses:
            for name in ("api_api_v1_reservation_create_1", "reservations_add_reservation_post_1"):
                getattr(base, name)(ip)
                sql = sorted(r["host_id"] for r in base.fetchall())
                getattr(rows, name)(ip)
                mine = sorted(r["host_id"] for r in rows.fetchall())
                if sql != mine:
                    failures.append((name, ip, sql, mine))
            for subnet_id in SUBNETS:
                base.reservations_reservation_present_1(subnet_id, ip)
                sql = list(base.fetchall())
                rows.reservations_reservation_present_1(subnet_id, ip)
                if sql != rows.fetchall():
                    failures.append(("reservations_reservation_present_1", subnet_id, ip))
                base.reservations_import_reservations_3(ip, subnet_id)
                sql = sorted(r["host_id"] for r in base.fetchall())
                rows.reservations_import_reservations_3(ip, subnet_id)
                mine = sorted(r["host_id"] for r in rows.fetchall())
                if sql != mine:
                    failures.append(("reservations_import_reservations_3", ip, subnet_id, sql, mine))
                base.reservations_edit_reservation_post_1({"subnet_id": subnet_id, "ip": ip})
                sql = sorted(r["host_id"] for r in base.fetchall())
                rows.reservations_edit_reservation_post_1({"subnet_id": subnet_id, "ip": ip})
                mine = sorted(r["host_id"] for r in rows.fetchall())
                if sql != mine:
                    failures.append(("reservations_edit_reservation_post_1", ip, subnet_id, sql, mine))
        assert not failures, failures[:4]

    @pytest.mark.parametrize(
        "name",
        ["api_api_v1_reservation_create_1", "reservations_add_reservation_post_1"],
    )
    def test_the_zero_address_is_found_by_the_statements_that_look_an_address_up(self, both, name):
        """FOUND (the same difference as the range): `inet_ntoa(ipv4_address)='0.0.0.0'` matches the row whose address is 0; the rows' `_at` leaves it out."""
        base, rows = both
        getattr(base, name)("0.0.0.0")
        sql = sorted(r["host_id"] for r in base.fetchall())
        getattr(rows, name)("0.0.0.0")
        assert sql == sorted(r["host_id"] for r in rows.fetchall())

    def test_the_statements_that_take_a_key(self, both):
        base, rows = both
        cols = ["host_id", "ip", "hostname", "mac_hex", "subnet_id", "id_type"]
        failures = []
        for subnet_id in SUBNETS:
            for id_type in range(5):
                for mac in MACS + ["F1E2", "f1e2"]:
                    base.reservation_by_key(subnet_id, id_type, mac)
                    sql = _project(base.fetchall(), cols)
                    rows.reservation_by_key(subnet_id, id_type, mac)
                    mine = _project(rows.fetchall(), cols)
                    if sql != mine:
                        failures.append((subnet_id, id_type, mac, sql, mine))
                    base.reservations_import_reservations_2(mac, subnet_id)
                    sql = sorted(r["host_id"] for r in base.fetchall())
                    rows.reservations_import_reservations_2(mac, subnet_id)
                    mine = sorted(r["host_id"] for r in rows.fetchall())
                    if sql != mine:
                        failures.append(("import_2", subnet_id, mac, sql, mine))
        assert not failures, failures[:4]

    def test_the_options_of_each_reservation_the_way_the_client_page_reads_them(self, both):
        base, rows = both
        failures = []
        for hw, cid in (("AABBCC610010", "01AABBCC610010"), ("AABBCC620010", ""), ("", "01AABBCC610010")):
            base.client_subject_load_reservations4_2(hw, cid)
            sql_rows = base.fetchall()
            rows.client_subject_load_reservations4_2(hw, cid)
            mine_rows = rows.fetchall()
            for r in sql_rows:
                base.client_subject_load_reservations4_1(r)
                sql = _as_set(_project(base.fetchall(), ["code", "formatted_value", "value_hex"]))
                match = next(m for m in mine_rows if m["host_id"] == r["host_id"])
                rows.client_subject_load_reservations4_1(match)
                mine = _as_set(_project(rows.fetchall(), ["code", "formatted_value", "value_hex"]))
                if sql != mine:
                    failures.append((hw, cid, r["host_id"], sql, mine))
        assert not failures, failures[:3]

    def test_the_lease_statements_that_are_not_reads_of_a_reservation_run_on_the_table(self, both, db):
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO lease4 (address, hwaddr, valid_lifetime, expire, subnet_id, hostname, state) "
                "VALUES (INET_ATON('10.61.0.200'), UNHEX('AABBCC610010'), 3600, NOW() + INTERVAL 2 HOUR, 61, 'leased', 0)"
            )
        db.commit()
        base, rows = both
        for name in ("alerts_take_lease_snapshot_3", "alerts_build_daily_summary_2"):
            for subnet_id in (61, 62):
                getattr(base, name)(subnet_id)
                sql = base.fetchone()
                getattr(rows, name)(subnet_id)
                assert rows.fetchone() == sql
        base.alerts_check_alerts_1()
        sql = base.fetchall()
        rows.alerts_check_alerts_1()
        assert rows.fetchall() == sql and len(sql) == 1


def _all_subnet_candidates(both, mac):
    base, _rows = both
    base.reserved_hw_by_subnet()
    return [r for r in base.fetchall() if str(mac).upper() == r["mac_hex"] and r["subnet_id"] and r["subnet_id"] > 0]


# ── the first named difference ───────────────────────────────────────────────


def _row(subnet, mac, ip, hostname, id_type=0, source="database", shadowed=False, host_id=None):
    row = host_set.row_of(
        {host_rows_names()[id_type]: mac, "ip-address": ip, "hostname": hostname}
        if ip
        else {host_rows_names()[id_type]: mac, "hostname": hostname},
        subnet,
        source,
    )
    row["shadowed"] = shadowed
    row["host_id"] = host_id
    return row


def host_rows_names():
    from jen.services.kea_store.model import IDENTIFIER_TYPES

    return IDENTIFIER_TYPES


class TestTheOrderOfEqualRows:
    def test_rows_an_order_leaves_equal_come_by_address_then_identifier(self):
        rows = [
            _row(1, "aa:03", "10.0.0.9", "Same"),
            _row(1, "aa:02", "10.0.0.5", "same"),
            _row(1, "aa:01", "10.0.0.5", "SAME"),
            _row(1, "aa:04", "10.0.0.1", "other-name"),
        ]
        found = HostRows(None, lambda: rows)
        found.reservations_without_leases("COALESCE(h.hostname, '')", "asc", ["h.dhcp4_subnet_id > 0"], [])
        assert [r["mac_hex"] for r in found.fetchall()] == ["AA04", "AA01", "AA02", "AA03"]

    def test_descending_reverses_the_order_whole(self):
        rows = [_row(1, "aa:01", "10.0.0.5", "x"), _row(1, "aa:02", "10.0.0.5", "x"), _row(1, "aa:03", "10.0.0.7", "y")]
        found = HostRows(None, lambda: rows)
        found.reservations_without_leases("COALESCE(h.hostname, '')", "desc", ["h.dhcp4_subnet_id > 0"], [])
        assert [r["hostname"] for r in found.fetchall()] == ["y", "x", "x"]

    def test_an_order_the_list_does_not_have_is_refused(self):
        found = HostRows(None, lambda: [_row(1, "aa:01", "10.0.0.5", "x")])
        with pytest.raises(ValueError):
            found.reservations_without_leases("h.hostname; DROP TABLE hosts", "asc", ["h.dhcp4_subnet_id > 0"], [])

    def test_a_reservation_with_no_address_sorts_with_the_zero_address(self):
        rows = [_row(1, "aa:02", "10.0.0.5", "x"), _row(1, "aa:01", None, "y")]
        found = HostRows(None, lambda: rows)
        found.reservations_without_leases("h.ipv4_address", "asc", ["h.dhcp4_subnet_id > 0"], [])
        assert [r["mac_hex"] for r in found.fetchall()] == ["AA01", "AA02"]


# ── the second named difference ──────────────────────────────────────────────


class TestShadowed:
    @staticmethod
    def _found():
        rows = [
            _row(1, "aa:01", "10.0.0.5", "db-copy", shadowed=True, host_id=5),
            _row(1, "aa:01", "10.0.0.6", "file-copy", source="config"),
            _row(1, "aa:02", "10.0.0.7", "db-only", host_id=6),
        ]
        return HostRows(None, lambda: rows)

    def test_it_is_counted_by_nothing(self):
        found = self._found()
        found.subnets_subnets_1(1)
        assert found.fetchone() == {"cnt": 2}
        found.reserved_hw_of_subnet(1)
        assert sorted(r["mac_hex"] for r in found.fetchall()) == ["AA01", "AA02"]
        found.v4_reservations_by_hw(V4_RESERVATION)
        assert len(found.fetchall()) == 2
        found.health_doctor_hosts_1()
        assert [r["hostname"] for r in found.fetchall()] == ["file-copy", "db-only"]
        found.reserved_addresses_by_hw()
        assert len(found.fetchall()) == 2
        found.client_subject_load_reservations4_2("AA01", "")
        assert [r["hostname"] for r in found.fetchall()] == ["file-copy"]

    def test_it_is_on_the_list_the_count_of_the_list_and_the_export(self):
        found = self._found()
        found.reservations_reservations_2(["h.dhcp4_subnet_id > 0"], [])
        assert found.fetchone() == {"cnt": 3}
        found.reservations_without_leases("h.ipv4_address", "asc", ["h.dhcp4_subnet_id > 0"], [])
        assert [(r["hostname"], r["shadowed"]) for r in found.fetchall()] == [
            ("db-copy", True),
            ("file-copy", False),
            ("db-only", False),
        ]
        found.reservations_export_reservations_1()
        assert len(found.fetchall()) == 3

    def test_a_key_names_the_file_copy_and_an_address_check_sees_both(self):
        found = self._found()
        found.reservation_by_key(1, 0, "aa01")
        assert [r["hostname"] for r in found.fetchall()] == ["file-copy"]
        found.reservations_next_free_address_1(_number("10.0.0.0"), _number("10.0.0.255"))
        assert len(found.fetchall()) == 3, "an address a shadowed row names is not free either"
        found.reservations_add_reservation_post_1("10.0.0.5")
        assert len(found.fetchall()) == 1

    def test_the_rows_are_loaded_once(self):
        calls = []
        found = HostRows(None, lambda: calls.append(1) or [_row(1, "aa:01", "10.0.0.5", "x")])
        found.subnets_subnets_1(1)
        found.reserved_hw_by_subnet()
        found.health_doctor_hosts_1()
        assert len(calls) == 1


# ── no table ─────────────────────────────────────────────────────────────────


class TestNoTable:
    def _rows(self):
        return [
            _row(1, "aa:01", "10.0.0.5", "alpha", source="config"),
            _row(0, "aa:02", "10.0.0.6", "global", source="config"),
            _row(2, "aa:00", None, "cid", id_type=3, source="config"),
        ]

    def test_every_overridden_statement_answers_the_same_with_and_without_a_table(self, db):
        rows = self._rows()
        base = sql_engine.Statements(db)
        with_table, without = HostRows(base, lambda: rows), HostRows(None, lambda: rows)
        calls = {
            "subnets_subnets_1": ((1,), {}),
            "reserved_hw_by_subnet": ((), {}),
            "health_doctor_hosts_1": ((), {}),
            "reservations_export_reservations_1": ((), {}),
            "reservation_by_key": ((1, 0, "aa01"), {}),
            "reservations_without_leases": (
                (),
                {"sort_col": "h.ipv4_address", "direction": "asc", "where": ["h.dhcp4_subnet_id > 0"], "params": []},
            ),
            "reservations_reservations_2": ((), {"where": ["h.dhcp4_subnet_id > 0"], "params": []}),
            "api_api_v1_reservations_1": ((), {"where": ["dhcp4_subnet_id > 0"], "params": [], "limit": 5}),
            "reservations_add_reservation_post_1": (("10.0.0.5",), {}),
            "client_subject_macs_for_hostname_2": (("alpha",), {}),
        }
        for name, (args, kwargs) in calls.items():
            getattr(with_table, name)(*args, **kwargs)
            first = with_table.fetchall()
            getattr(without, name)(*args, **kwargs)
            second = without.fetchall()
            assert first == second and first, name

    def test_with_no_table_at_all_nothing_is_run(self):
        found = HostRows(None, lambda: self._rows())
        found.subnets_subnets_1(1)
        assert found.rowcount == 1
        assert found.fetchone() == {"cnt": 1}
        found.commit()
        found.rollback()
        found.close()

    @pytest.mark.parametrize(
        "name, args",
        [
            ("alerts_take_lease_snapshot_3", (1,)),
            ("alerts_build_daily_summary_2", (1,)),
            ("alerts_check_alerts_1", ()),
            ("hosts_whole", ()),
            ("host_options_whole", ()),
            ("pool_use", (1, [])),
        ],
    )
    def test_a_lease_statement_and_the_whole_table_raise(self, name, args):
        found = HostRows(None, list)
        with pytest.raises(StoreUnavailable) as caught:
            getattr(found, name)(*args)
        assert caught.value.sentence

    def test_the_insert_is_refused_with_its_sentence(self):
        found = HostRows(None, list)
        with pytest.raises(StoreUnavailable) as caught:
            found.reservations_import_reservations_1("AA", 1, "10.0.0.1", "x")
        assert caught.value.sentence == host_rows.NOT_A_READ

    @pytest.mark.parametrize(
        "name, kwargs",
        [
            (
                "reservations_reservations_1",
                {"sort_col": "h.ipv4_address", "direction": "asc", "limit_clause": "", "where": ["1=1"], "params": []},
            ),
            ("dashboard_api_stats_2", {"subnet_id": 1}),
            ("alerts_take_lease_snapshot_2", {"subnet_id": 1}),
            ("alerts_check_alerts_2", {}),
            ("client_problems_held_rows_1", {"MAX_DB_ROWS": 5}),
        ],
    )
    def test_a_statement_that_joins_the_lease_table_is_the_doors_and_is_refused(self, name, kwargs):
        with pytest.raises(ValueError):
            getattr(HostRows(None, list), name)(**kwargs)

    def test_a_cursor_with_no_table_cannot_run_anything(self):
        cursor = host_rows._NoTable()
        with pytest.raises(StoreUnavailable):
            cursor.execute("SELECT 1")
        assert cursor.fetchone() is None and cursor.fetchall() == []


# ── the class, whole ─────────────────────────────────────────────────────────

_INFRASTRUCTURE = {
    "cursor",
    "over",
    "fetchone",
    "fetchall",
    "rowcount",
    "lastrowid",
    "commit",
    "rollback",
    "close",
    "pool_use",
}


def _statements_of(cls):
    return {
        name: member
        for name, member in cls.__dict__.items()
        if not name.startswith("_")
        and callable(member)
        and not isinstance(member, (classmethod, staticmethod, property))
    }


def _is_generated(member):
    """A wrapper `host_rows` generated for a statement it does not write itself (its docstring says which `Statements` method it runs)."""
    return (getattr(member, "__doc__", None) or "").startswith("`Statements.")


def _written(cls=HostRows):
    return {name: member for name, member in _statements_of(cls).items() if not _is_generated(member)}


class TestTheWholeClass:
    def test_every_public_statement_of_statements_is_in_host_rows(self):
        missing = [
            name
            for name in _statements_of(sql_engine.Statements)
            if name not in _INFRASTRUCTURE and name not in vars(HostRows)
        ]
        assert not missing, f"a statement of Statements that HostRows neither writes nor wraps: {missing}"

    def test_the_generated_wrappers_are_the_lease_statements_database_identity_and_what_is_left_to_the_table(self):
        statements = _statements_of(sql_engine.Statements)
        generated = {name for name, member in _statements_of(HostRows).items() if _is_generated(member)}
        lease_only = {
            name
            for name, member in statements.items()
            if name not in _INFRASTRUCTURE
            and name not in _written()
            and not re.search(r"\bhosts\b|dhcp4_options|ipv6_reservations", inspect.getsource(member))
        }
        assert generated == lease_only | {"database_identity"} | host_rows.LEFT_TO_THE_TABLE

    def test_a_statement_that_reads_a_reservation_table_is_written_or_left_to_the_table(self):
        """The guard: a new reservation statement nobody wrote for rows is a generated wrapper, and fails here."""
        missing = []
        for name, member in _statements_of(sql_engine.Statements).items():
            if name in _INFRASTRUCTURE:
                continue
            if (
                re.search(r"\bhosts\b|dhcp4_options", inspect.getsource(member))
                and _is_generated(vars(HostRows)[name])
                and name not in host_rows.LEFT_TO_THE_TABLE
            ):
                missing.append(name)
        assert not missing, f"read a reservation table and answer from it in HostRows: {missing}"

    def test_a_generated_wrapper_clears_the_answer_a_reservation_statement_left(self, both):
        base, rows = both
        rows.reservations_export_reservations_1()
        assert rows.fetchone() is not None  # fetched partly: the rest of the rows are the leftover
        assert rows._answer
        rows.database_identity()
        found = rows.fetchall()
        assert len(found) == 1 and set(found[0]) == {"ident"}, found
        assert rows._answer is None

    def test_what_is_left_to_the_table_exists_and_mentions_a_table(self):
        listed = host_rows.LEFT_TO_THE_TABLE
        statements = _statements_of(sql_engine.Statements)
        assert listed <= set(statements), f"listed but not a statement: {sorted(listed - set(statements))}"
        for name in listed:
            assert re.search(r"\bhosts\b|dhcp4_options|ipv6_reservations", inspect.getsource(statements[name])), name
            assert _is_generated(vars(HostRows)[name]), f"{name} is both overridden and left to the table"

    def test_every_override_is_a_statement_of_the_class_it_stands_for(self):
        statements = set(_statements_of(sql_engine.Statements))
        own = {name for name in _written() if name not in _INFRASTRUCTURE | {"base", "rows", "used"}}
        assert not own - statements, f"overridden but no statement of that name: {sorted(own - statements)}"

    def test_the_ipv6_statements_are_the_ones_left(self):
        assert {
            "kea6_count_reservations6_by_subnet_1",
            "kea6_get_ipv6_reservations_1",
            "kea6_get_ipv6_reservations_2",
            "hosts_whole",
            "host_options_whole",
        } == host_rows.LEFT_TO_THE_TABLE

    def test_every_override_has_a_case_in_the_parity_matrix_or_is_named_here(self, monkeypatch):
        covered = {case.name for case in cases(monkeypatch)} | {
            # run by their own tests in TestParity
            "api_api_v1_reservation_create_1",
            "api_api_v1_reservation_delete_1",
            "reservations_add_reservation_post_1",
            "reservations_bulk_export_reservations_1",
            "reservations_delete_reservation_1",
            "reservations_dns_and_notes_by_host_1",
            "reservations_edit_reservation_1",
            "reservations_edit_reservation_post_1",
            "reservations_edit_reservation_post_2",
            "reservations_host_present_1",
            "reservations_import_reservations_2",
            "reservations_import_reservations_3",
            "reservations_reservation_present_1",
            "reservation_by_key",
            "reservation_keys_of_hosts",
            "reservation_dns_entries",
            "client_subject_load_reservations4_1",
            # the lease statements that run on the table, and the ones that are refused
            "alerts_take_lease_snapshot_3",
            "alerts_build_daily_summary_2",
            "alerts_check_alerts_1",
            "hosts_whole",
            "host_options_whole",
            "reservations_import_reservations_1",
            "reservations_reservations_1",
            "dashboard_api_stats_2",
            "alerts_take_lease_snapshot_2",
            "alerts_check_alerts_2",
            "client_problems_held_rows_1",
        }
        own = {name for name in _written() if name not in _INFRASTRUCTURE | {"base", "rows", "used"}}
        assert own <= covered, f"no parity case for: {sorted(own - covered)}"


# ── the conditions ───────────────────────────────────────────────────────────


class TestTheConditions:
    KNOWN = [
        ("dhcp4_subnet_id > 0", []),
        ("h.dhcp4_subnet_id > 0", []),
        ("hosts.dhcp4_subnet_id>0", []),
        ("dhcp4_subnet_id=%s", [61]),
        ("h.dhcp4_subnet_id = %s", [61]),
        ("h.dhcp4_subnet_id IN (%s)", [61]),
        ("h.dhcp4_subnet_id IN (%s,%s,%s)", [61, 62, 63]),
        ("dhcp4_subnet_id IN (%s, %s)", [61, 62]),
        ("1=0", []),
        ("hostname != ''", []),
        ("hosts.hostname != ''", []),
        (
            "(inet_ntoa(h.ipv4_address) LIKE %s OR h.hostname LIKE %s OR HEX(h.dhcp_identifier) LIKE %s)",
            ["%a%", "%a%", "%A%"],
        ),
        (
            "(inet_ntoa(ipv4_address) LIKE %s OR hostname LIKE %s OR HEX(dhcp_identifier) LIKE %s)",
            ["%a%", "%a%", "%A%"],
        ),
    ]

    @pytest.mark.parametrize("fragment, values", KNOWN)
    def test_a_fragment_the_callers_build_is_read(self, fragment, values):
        found = host_rows.conditions([fragment], values)
        assert len(found) == 1 and callable(found[0])

    def test_whitespace_in_a_fragment_is_not_a_difference(self):
        assert host_rows.conditions(["  h.dhcp4_subnet_id   IN  (%s,\n %s) ".replace("IN  (", "IN (")], [1, 2])

    @pytest.mark.parametrize(
        "fragment",
        [
            "dhcp4_subnet_id >= 0",
            "dhcp4_subnet_id > 1",
            "dhcp4_subnet_id = 61",
            "dhcp4_subnet_id=%s OR 1=1",
            "1=1",
            "hostname = 'x'",
            "hostname != 'x'",
            "dhcp4_subnet_id IN ()",
            "dhcp4_subnet_id IN (%s",
            "dhcp4_subnet_id IN (61)",
            "1=0 OR 1=1",
            "",
            "h.hostname LIKE %s",
            "a.b.dhcp4_subnet_id > 0",
            "dhcp4_subnet_id > 0; DROP TABLE hosts",
        ],
    )
    def test_a_fragment_it_does_not_know_raises_and_is_never_every_row(self, fragment):
        with pytest.raises(ValueError):
            host_rows.conditions([fragment], [61, 62, 63])

    @pytest.mark.parametrize(
        "fragment, values",
        [
            ("dhcp4_subnet_id=%s", []),
            ("dhcp4_subnet_id IN (%s,%s)", [1]),
            ("(inet_ntoa(h.ipv4_address) LIKE %s OR h.hostname LIKE %s OR HEX(h.dhcp_identifier) LIKE %s)", ["a", "b"]),
        ],
    )
    def test_too_few_values_raise(self, fragment, values):
        with pytest.raises(ValueError):
            host_rows.conditions([fragment], values)

    @pytest.mark.parametrize(
        "fragment, values",
        [
            ("dhcp4_subnet_id > 0", [1]),
            ("dhcp4_subnet_id=%s", [1, 2]),
            ("dhcp4_subnet_id IN (%s,%s)", [1, 2, 3]),
            ("1=0", ["x"]),
        ],
    )
    def test_too_many_values_raise(self, fragment, values):
        with pytest.raises(ValueError):
            host_rows.conditions([fragment], values)

    def test_the_values_go_to_the_fragments_in_order(self):
        rows = [
            _row(61, "aa:01", "10.0.0.1", "x"),
            _row(62, "aa:02", "10.0.0.2", "y"),
            _row(63, "aa:03", "10.0.0.3", "z"),
        ]
        tests = host_rows.conditions(
            ["h.dhcp4_subnet_id > 0", "h.dhcp4_subnet_id IN (%s,%s)", "h.dhcp4_subnet_id=%s"], [61, 62, 62]
        )
        assert [r["subnet_id"] for r in rows if all(t(r) for t in tests)] == [62]

    def test_no_condition_is_every_row_only_because_the_caller_said_none(self):
        assert host_rows.conditions([], []) == []

    def test_one_that_is_never_matches_nothing(self):
        (never,) = host_rows.conditions(["1=0"], [])
        assert never(_row(1, "aa:01", "10.0.0.1", "x")) is False

    def test_an_ipv6_only_row_is_in_no_subnet(self):
        row = _row(1, "aa:01", "10.0.0.1", "x")
        row["subnet_id"] = None
        for fragment, values in (
            ("dhcp4_subnet_id > 0", []),
            ("dhcp4_subnet_id=%s", [0]),
            ("dhcp4_subnet_id IN (%s)", [0]),
        ):
            (test,) = host_rows.conditions([fragment], values)
            assert not test(row)

    def test_the_search_is_like_sql_like(self):
        (test,) = host_rows.conditions(
            ["(inet_ntoa(h.ipv4_address) LIKE %s OR h.hostname LIKE %s OR HEX(h.dhcp_identifier) LIKE %s)"],
            ["%10.0.0.1%", "%AlPhA%", "%zz%"],
        )
        assert (
            test(_row(1, "aa:01", "10.0.0.1", "x"))
            and test(_row(1, "aa:01", "10.0.0.2", "an ALPHA"))
            and not test(_row(1, "aa:01", "10.0.0.2", None))
        )

    def test_every_shape_a_caller_builds_is_known(self, monkeypatch):
        for alias in ("", "h", "hosts"):
            for where, params in shapes(monkeypatch, alias):
                host_rows.conditions(where, params)
        for alias in ("h", ""):
            for where, params in search_shapes(monkeypatch, alias):
                host_rows.conditions(where, params)

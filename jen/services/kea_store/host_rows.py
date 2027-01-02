"""
jen/services/kea_store/host_rows.py
───────────────────────────────────
Q268 (7.3.0-beta.4) - the reservation statements of the door, answered from rows and not from a table.

Every reader of reservations holds `kea_store.statements()` and runs NAMED statements on it (`sql_engine.Statements`): a count per subnet,
the hardware addresses reserved in a subnet, the list's page, a reservation by its key. `HostRows` is that same class with each statement
that reads the reservation tables written a second time, in Python, over the rows of `host_set`: the reservations of Kea's configuration
file, and of a hosts database, wherever it is. So a caller cannot tell where Kea keeps a reservation, and none of them changed for this.

What it answers is what the statement answers on a `hosts` table that held the same reservations:

  - names and hexadecimal text are compared without regard to case, as the table's collation compares them
  - a statement with an order gives it; rows the order leaves equal come by address, then by identifier
  - a database reservation that the configuration file also holds (`shadowed`) is on the Reservations list and in its export, marked, and
    is left out of every count and every "is this client reserved" answer: Kea uses the file's

Six statements take conditions their caller wrote as SQL (`where`, `params`): the list's subnet filter, the account's subnets, a search.
They are read by `_FRAGMENTS`, a closed table. A condition that is not in it raises ValueError: it is never read as "every row"
(KEASTORE-017).

A statement that reads the LEASE table is not answered here. Where the holder has a connection to Kea's database it runs there; the four
that JOIN the two tables are the door's (`kea_store.lease_count_on` and the three beside it), which read each half where it is.

Only `jen.services.kea_store` builds one.
"""

import re

from jen.services.kea_store import sql_engine as _sql
from jen.services.kea_store.model import StoreUnavailable

NO_TABLE = "Reservations are not rows of a database table on this install: Kea is asked for them."
JOINED = "this statement joins the reservation table to the lease table: ask the door's function for it"
NOT_A_READ = "A reservation is added, changed and removed through Kea on this install, never by a statement."


class _NoTable:
    """The cursor under `HostRows` on an install with no connection to Kea's database: nothing can be run on it."""

    rowcount = 0
    lastrowid = None

    def execute(self, sql, params=None):
        raise StoreUnavailable(NO_TABLE)

    def fetchone(self):
        return None

    def fetchall(self):
        return []

    def close(self):
        return None


# ── the conditions a caller writes ───────────────────────────────────────────


def _like(pattern):
    from jen.services.kea_store import api_engine

    return api_engine._like(pattern)


def _subnet_above_zero(params):
    return lambda row: row["subnet_id"] is not None and row["subnet_id"] > 0


def _subnet_is(params):
    wanted = int(params[0])
    return lambda row: row["subnet_id"] == wanted


def _subnet_in(params):
    wanted = {int(value) for value in params}
    return lambda row: row["subnet_id"] in wanted


def _never(params):
    return lambda row: False


def _named(params):
    return lambda row: bool(row["hostname"])


def _search(params):
    by_ip, by_name, by_hex = (_like(str(value)) for value in params)
    return lambda row: by_ip(row["ip"]) or by_name(row["hostname"]) or by_hex(row["mac_hex"])


_COLUMN = r"(?:\w+\.)?"
#: (the whole fragment, how many values it takes or None for "one per %s", what it keeps)
_FRAGMENTS = (
    (re.compile(_COLUMN + r"dhcp4_subnet_id\s*>\s*0"), 0, _subnet_above_zero),
    (re.compile(_COLUMN + r"dhcp4_subnet_id\s*=\s*%s"), 1, _subnet_is),
    (re.compile(_COLUMN + r"dhcp4_subnet_id IN \(%s(?:,\s*%s)*\)"), None, _subnet_in),
    (re.compile(r"1=0"), 0, _never),
    (re.compile(_COLUMN + r"hostname != ''"), 0, _named),
    (
        re.compile(
            r"\(inet_ntoa\("
            + _COLUMN
            + r"ipv4_address\) LIKE %s OR "
            + _COLUMN
            + r"hostname LIKE %s OR HEX\("
            + _COLUMN
            + r"dhcp_identifier\) LIKE %s\)"
        ),
        3,
        _search,
    ),
)


def conditions(where, params) -> list:
    """The caller's conditions as functions of a row. Raises ValueError for one this module does not know, and when the values do not
    match the conditions that take them."""
    values = list(params)
    out = []
    for fragment in where:
        text = " ".join(str(fragment).split())
        for pattern, takes, build in _FRAGMENTS:
            if pattern.fullmatch(text):
                count = text.count("%s") if takes is None else takes
                if len(values) < count:
                    raise ValueError("a condition of a reservation statement has fewer values than it takes")
                out.append(build(values[:count]))
                values = values[count:]
                break
        else:
            raise ValueError(f"a condition of a reservation statement that Jen cannot read from Kea: {text[:80]!r}")
    if values:
        raise ValueError("a reservation statement was given more values than its conditions take")
    return out


#: The list's four orders, by the text its route sends (`reservations.sort_map`).
_ORDERS = {
    "h.ipv4_address": lambda row: row["ipv4_address"] or 0,
    "COALESCE(h.hostname, '')": lambda row: (row["hostname"] or "").casefold(),
    "h.dhcp_identifier": lambda row: row["mac_hex"],
    "h.dhcp4_subnet_id": lambda row: -1 if row["subnet_id"] is None else row["subnet_id"],
}


def _by_address(rows) -> list:
    return sorted(rows, key=lambda row: (row["ipv4_address"] or 0, row["mac_hex"]))


def _same_hex(left, right) -> bool:
    return (left or "").upper() == (right or "").upper()


class HostRows(_sql.Statements):
    """`sql_engine.Statements` whose reservation statements are answered from rows. `base` is the holder's statements on Kea's database, or
    None where there is none to connect to; `load` gives the rows (called once, at the first reservation statement)."""

    def __init__(self, base, load):
        super().__init__(getattr(base, "_conn", None), getattr(base, "_cur", None) if base is not None else _NoTable())
        self._base = base
        self._load = load
        self._held = None
        self._answer = None

    # ── the rows, and a statement's answer ───────────────────────────────────

    @property
    def base(self):
        """The holder's statements on Kea's database, or None: what `host_set.rows_of_table` reads the table through."""
        return self._base

    def rows(self) -> list:
        """Every reservation, a database row its configuration file twin shadows included."""
        if self._held is None:
            self._held = list(self._load())
        return self._held

    def used(self) -> list:
        """The reservations Kea uses: every row but a shadowed one."""
        return [row for row in self.rows() if not row["shadowed"]]

    def _give(self, rows) -> None:
        self._answer = list(rows)

    def _count(self, rows) -> None:
        self._give([{"cnt": sum(1 for _ in rows)}])

    def fetchone(self):
        if self._answer is None:
            return self._cur.fetchone()
        return self._answer.pop(0) if self._answer else None

    def fetchall(self):
        if self._answer is None:
            return self._cur.fetchall()
        found, self._answer = self._answer, []
        return found

    @property
    def rowcount(self):
        return self._cur.rowcount if self._answer is None else len(self._answer)

    def commit(self):
        if self._conn is not None:
            self._conn.commit()

    def rollback(self):
        if self._conn is not None:
            self._conn.rollback()

    def close(self):
        return None  # the cursor is the base's, and the base closes it

    def _on_table(self, name, *args, **kwargs):
        """A statement that is not a reservation read: run on Kea's database where the holder has one."""
        self._answer = None
        return getattr(_sql.Statements, name)(self, *args, **kwargs)

    def pool_use(self, subnet_id, pools) -> int:
        if self._base is None:
            raise StoreUnavailable(NO_TABLE)
        return self._base.pool_use(subnet_id, pools)

    # ── counts of one subnet ─────────────────────────────────────────────────

    def _count_in(self, subnet_id) -> None:
        wanted = int(subnet_id)
        self._count(row for row in self.used() if row["subnet_id"] == wanted)

    def api_api_v1_subnets_1(self, sid):
        self._count_in(sid)

    def dashboard_api_stats_1(self, subnet_id):
        self._count_in(subnet_id)

    def dashboard_prometheus_metrics_3(self, subnet_id):
        self._count_in(subnet_id)

    def subnets_subnets_1(self, subnet_id):
        self._count_in(subnet_id)

    def subnets_delete_subnet_1(self, subnet_id):
        self._count_in(subnet_id)

    def alerts_take_lease_snapshot_1(self, subnet_id):
        self._count_in(subnet_id)

    def alerts_build_daily_summary_1(self, subnet_id):
        self._count_in(subnet_id)

    # ── by hardware address or client identifier ─────────────────────────────

    def _by_hw(self, mac_hex) -> list:
        """The IPv4 reservations by hardware address of one address (`leases.V4_RESERVATION`)."""
        return [
            row
            for row in self.used()
            if row["id_type"] == 0 and row["subnet_id"] is not None and _same_hex(row["mac_hex"], mac_hex)
        ]

    def _by_hws(self, mac_hexes) -> list:
        wanted = {str(value or "").upper() for value in mac_hexes}
        return [
            row
            for row in self.used()
            if row["id_type"] == 0 and row["subnet_id"] is not None and row["mac_hex"].upper() in wanted
        ]

    def dashboard_api_top_devices_1(self, mac_hex):
        self._give({"subnet_id": row["subnet_id"]} for row in self._by_hw(mac_hex))

    def devices_devices_1(self, marks, mac_hexes):
        self._give(
            {
                "host_id": row["host_id"],
                "mac_hex": row["mac_hex"],
                "ip": row["ip"],
                "subnet_id": row["subnet_id"],
                "key": row["key"],
            }
            for row in self._by_hws(mac_hexes)
        )

    def leases_leases_1(self, placeholders, V4_RESERVATION, mac_hexes):
        self._give({"mac_hex": row["mac_hex"], "subnet_id": row["subnet_id"]} for row in self._by_hws(mac_hexes))

    def leases_release_lease_1(self, V4_RESERVATION, row):
        self._give({"subnet_id": found["subnet_id"]} for found in self._by_hw(row["mac_hex"] or ""))

    def leases_bulk_release_leases_1(self, V4_RESERVATION, row):
        self._give({"subnet_id": found["subnet_id"]} for found in self._by_hw(row["mac_hex"] or ""))

    def reserved_subnets_of_client_id(self, client_id_hex):
        self._give(
            {"subnet_id": row["subnet_id"]}
            for row in self.used()
            if row["id_type"] == 3 and row["subnet_id"] is not None and _same_hex(row["mac_hex"], client_id_hex)
        )

    def alerts_check_stale_reservation_alerts_1(self, row):
        found = self._by_hw(row["mac"].replace(":", ""))[:1]
        self._give({"ip": r["ip"], "hostname": r["hostname"], "dhcp4_subnet_id": r["subnet_id"]} for r in found)

    def client_subject_client_subnet_for_mac_1(self, hexed):
        found = [row for row in self._by_hw(hexed) if row["subnet_id"] > 0][:1]
        self._give({"subnet_id": row["subnet_id"]} for row in found)

    def client_subject_load_reservations4_2(self, hw_hex, cid_hex):
        self._give(
            {
                "host_id": row["host_id"],
                "subnet_id": row["subnet_id"],
                "identifier_type": row["id_type"],
                "identifier": row["mac_hex"],
                "ip": row["ip"],
                "hostname": row["hostname"],
                "dhcp4_client_classes": row["classes"],
                "options": row["options"],
                "source": row["source"],
            }
            for row in self.used()
            if row["subnet_id"] is not None
            and (
                (row["id_type"] == 0 and _same_hex(row["mac_hex"], hw_hex or ""))
                or (row["id_type"] == 3 and _same_hex(row["mac_hex"], cid_hex or ""))
            )
            and row["mac_hex"]
        )

    def client_subject_load_reservations4_1(self, r):
        # the reservation's options travel with the row `client_subject_load_reservations4_2` gave
        self._give(dict(option) for option in r.get("options") or [])

    def client_subject_macs_for_hostname_2(self, hostname):
        wanted = (hostname or "").casefold()
        self._give(
            {"h": row["mac_hex"], "subnet_id": row["subnet_id"]}
            for row in self.used()
            if row["id_type"] == 0
            and row["subnet_id"] is not None
            and row["hostname"] is not None
            and row["hostname"].casefold() == wanted
        )

    def reserved_hw_of_subnet(self, subnet_id):
        wanted = int(subnet_id)
        self._give(
            {"mac_hex": row["mac_hex"]} for row in self.used() if row["id_type"] == 0 and row["subnet_id"] == wanted
        )

    def reserved_hw_by_subnet(self):
        self._give(
            {"subnet_id": row["subnet_id"], "mac_hex": row["mac_hex"]}
            for row in self.used()
            if row["id_type"] == 0 and row["subnet_id"] is not None
        )

    def reserved_addresses_by_hw(self):
        self._give(
            {"res_mac_hex": row["mac_hex"], "ip": row["ip"], "subnet_id": row["subnet_id"]}
            for row in self.used()
            if row["id_type"] == 0 and row["ipv4_address"]
        )

    def v4_reservations_by_hw(self, V4_RESERVATION):
        self._give(
            {"mac_hex": row["mac_hex"], "subnet_id": row["subnet_id"]}
            for row in self.used()
            if row["id_type"] == 0 and row["subnet_id"] is not None
        )

    # ── lists ────────────────────────────────────────────────────────────────

    def _kept(self, rows, where, params) -> list:
        tests = conditions(where, params)
        return [row for row in rows if all(test(row) for test in tests)]

    def api_api_v1_reservations_1(self, where, params, limit):
        found = _by_address(self._kept(self.used(), where, params))[: int(limit)]
        self._give(dict(row) for row in found)

    def ddns_reconcile_rows_1(self, where, params):
        self._give(
            {"ip": row["ip"], "hostname": row["hostname"]}
            for row in _by_address(self._kept(self.used(), where, params))
        )

    def search_global_search_2(self, where, params):
        found = _by_address(self._kept(self.used(), where, params))[:20]
        self._give(
            {"ip": row["ip"], "hostname": row["hostname"], "mac_hex": row["mac_hex"], "subnet_id": row["subnet_id"]}
            for row in found
        )

    def leases_ipmap_1(self, subnet_filter):
        wanted = int(subnet_filter)
        self._give(
            {"ip": row["ip"], "hostname": row["hostname"], "mac_hex": row["mac_hex"]}
            for row in self.used()
            if row["subnet_id"] == wanted
        )

    def reservations_reservations_2(self, where, params):
        self._count(self._kept(self.rows(), where, params))

    def reservations_without_leases(self, sort_col, direction, where, params):
        if sort_col not in _ORDERS:
            raise ValueError(f"an order of the Reservations list that Jen cannot give from Kea: {sort_col!r}")
        found = _by_address(self._kept(self.rows(), where, params))
        found.sort(key=_ORDERS[sort_col], reverse=str(direction).lower() == "desc")
        self._give(dict(row) for row in found)

    def reservations_export_reservations_1(self):
        self._give(
            dict(row) for row in _by_address(self.rows()) if row["subnet_id"] is not None and row["subnet_id"] > 0
        )

    def health_doctor_hosts_1(self):
        self._give(
            {
                "subnet_id": row["subnet_id"],
                "identifier_type": row["id_type"],
                "identifier": row["mac_hex"],
                "ip": row["ip"],
                "hostname": row["hostname"],
            }
            for row in self.used()
        )

    def reservations_next_free_address_1(self, first, last):
        self._give(
            {"ipv4_address": row["ipv4_address"]}
            for row in self.rows()
            if row["ipv4_address"] is not None and int(first) <= row["ipv4_address"] <= int(last)
        )

    # ── one reservation ──────────────────────────────────────────────────────

    def reservation_by_key(self, subnet_id, id_type, identifier_hex):
        """The reservation a key names: the configuration file's when both stores hold it, which is the one Kea uses."""
        found = [
            row
            for row in self.rows()
            if row["subnet_id"] == int(subnet_id)
            and row["id_type"] == int(id_type)
            and _same_hex(row["mac_hex"], identifier_hex)
        ]
        found.sort(key=lambda row: row["shadowed"])
        self._give(dict(row) for row in found[:1])

    def _of_host_id(self, host_id) -> list:
        if host_id is None:
            return []
        return [row for row in self.rows() if row["host_id"] is not None and row["host_id"] == int(host_id)]

    def _at(self, ip, subnet_id=None) -> list:
        return [
            row for row in self.rows() if row["ip"] == ip and (subnet_id is None or row["subnet_id"] == int(subnet_id))
        ]

    def api_api_v1_reservation_create_1(self, ip):
        self._give({"host_id": row["host_id"], "key": row["key"]} for row in self._at(ip))

    def reservations_add_reservation_post_1(self, ip):
        self._give({"host_id": row["host_id"], "key": row["key"]} for row in self._at(ip))

    def reservations_edit_reservation_post_1(self, host):
        self._give({"host_id": row["host_id"], "key": row["key"]} for row in self._at(host["ip"], host["subnet_id"]))

    def reservations_reservation_present_1(self, subnet_id, ip):
        self._give({"present": 1} for row in self._at(ip, subnet_id)[:1])

    def reservations_import_reservations_2(self, mac_bytes, subnet_id):
        wanted = int(subnet_id)
        self._give(
            {"host_id": row["host_id"], "key": row["key"]}
            for row in self._by_hw(mac_bytes)
            if row["subnet_id"] == wanted
        )

    def reservations_import_reservations_3(self, ip, subnet_id):
        self._give({"host_id": row["host_id"], "key": row["key"]} for row in self._at(ip, subnet_id))

    def reservations_host_present_1(self, host_id):
        self._give({"present": 1} for row in self._of_host_id(host_id)[:1])

    def _row_of_host_id(self, host_id):
        self._give(
            {"ip": row["ip"], "mac_hex": row["mac_hex"], "subnet_id": row["subnet_id"]}
            for row in self._of_host_id(host_id)
        )

    def api_api_v1_reservation_delete_1(self, host_id):
        self._row_of_host_id(host_id)

    def reservations_delete_reservation_1(self, host_id):
        self._row_of_host_id(host_id)

    def reservation_keys_of_hosts(self, marks, host_ids):
        wanted = {int(host_id) for host_id in host_ids if host_id is not None}
        self._give(
            {
                "host_id": row["host_id"],
                "subnet_id": row["subnet_id"],
                "id_type": row["id_type"],
                "mac_hex": row["mac_hex"],
            }
            for row in self.rows()
            if row["host_id"] is not None and row["host_id"] in wanted
        )

    # ── the DNS servers option of a reservation, by the table's row id ───────

    def _dns_of_host_ids(self, host_ids, with_id: bool) -> None:
        wanted = {int(host_id) for host_id in host_ids if host_id is not None}
        out = []
        for row in self.rows():
            if row["host_id"] is None or row["host_id"] not in wanted or not row["dns_override"]:
                continue
            found = {"formatted_value": row["dns_override"]}
            if with_id:
                found["host_id"] = row["host_id"]
            out.append(found)
        self._give(out)

    def reservations_dns_and_notes_by_host_1(self, marks, host_ids):
        self._dns_of_host_ids(host_ids, True)

    def reservations_edit_reservation_1(self, host_id):
        self._dns_of_host_ids([host_id], False)

    def reservation_dns_entries(self, host_id):
        self._give(
            dict(entry)
            for row in self.rows()
            if row["host_id"] is not None and row["host_id"] == host_id
            for entry in row["dns_entries"]
        )

    def reservations_edit_reservation_post_2(self, host_id):
        self._dns_of_host_ids([host_id], False)

    def reservations_bulk_export_reservations_1(self, host_id):
        self._dns_of_host_ids([host_id], False)

    # ── what is not answered from rows ───────────────────────────────────────

    def reservations_import_reservations_1(self, mac_bytes, subnet_id, ip, hostname):
        raise StoreUnavailable(NOT_A_READ)

    def reservations_reservations_1(self, sort_col, direction, limit_clause, where, params):
        raise ValueError(JOINED)

    def dashboard_api_stats_2(self, subnet_id):
        raise ValueError(JOINED)

    def alerts_take_lease_snapshot_2(self, subnet_id):
        raise ValueError(JOINED)

    def alerts_check_alerts_2(self):
        raise ValueError(JOINED)

    def client_problems_held_rows_1(self, MAX_DB_ROWS):
        raise ValueError(JOINED)


def _left_to_the_table(name):
    def run(self, *args, **kwargs):
        return self._on_table(name, *args, **kwargs)

    run.__name__ = name
    run.__doc__ = (
        f"`Statements.{name}`, run on Kea's database where the holder has a connection: it reads no IPv4 reservation."
    )
    return run


# Every statement of `Statements` that is not written above is run on the table, through `_on_table`, which also forgets the answer a
# reservation statement left: the holder's next fetch is then the table's own. (A statement added to `Statements` later that READS
# reservations must be written above; `tests/test_q268_rows.py` fails until it is.)
_PROTOCOL = {
    "over",
    "cursor",
    "fetchone",
    "fetchall",
    "rowcount",
    "lastrowid",
    "commit",
    "rollback",
    "close",
    "pool_use",
}
for _name, _member in vars(_sql.Statements).items():
    if _name.startswith("_") or _name in _PROTOCOL or _name in vars(HostRows) or not callable(_member):
        continue
    setattr(HostRows, _name, _left_to_the_table(_name))


#: The statements `HostRows` leaves to the table on purpose: they read no reservation of IPv4 (the IPv6 ones are run on `statements6()`).
LEFT_TO_THE_TABLE = frozenset(
    {
        "kea6_count_reservations6_by_subnet_1",
        "kea6_get_ipv6_reservations_1",
        "kea6_get_ipv6_reservations_2",
        "hosts_whole",
        "host_options_whole",
    }
)

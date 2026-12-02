"""
jen/services/kea_store/no_database.py
─────────────────────────────────────
Q266 (7.3.0-beta.2) - the reservation statements of a caller that reads reservations BESIDE leases, on an install with no Kea database.

The dashboard, Subnets, the Leases page, Devices, search, the alert loop and the Problems sweep each hold `kea_store.statements()` to count or
mark reservations next to the leases they show. On an install whose `[kea_db]` holds nothing Jen reads there is no database to hold a
connection to, and no database reservation to find: Kea has no hosts database there. `NoReservations` is what such a caller is handed
(`kea_store.statements(beside_leases=True)`): every statement of `sql_engine.Statements` that only READS the reservation tables answers what an
empty table answers (a count of 0, no row), and nothing else can be run through it:

  - a statement that reads the lease table raises: on such an install leases are read from Kea, through the door's own functions
    (`lease_count_on`, `lease_rows_on`, `pool_use_on`, `held_rows_on`), never from a table
  - a statement that writes raises: there is nothing to write to

Reservations in Kea's configuration file are not read here, as they are not read on an install with a database either; that is the work of
the reservation half (7.3.0-beta.3). The pages that ARE the reservations (the Reservations list, add, edit, delete, import, export, the REST
reservation routes) do not take this: they are refused with a sentence (`kea_store.available("hosts")`).

It opens nothing and dials nothing.
"""

import contextlib

from jen.services.kea_store import sql_engine as _sql
from jen.services.kea_store.model import StoreUnavailable

NOT_A_READ = "This install has no Kea database, so there is no reservation table to change."
LEASE_TABLE = "This install reads Kea's leases from Kea itself: its lease table is not read."

_TABLE_WORDS = ("lease4", "lease6")


class _NoRows:
    """A cursor over reservation tables that hold nothing. `execute` judges the statement it is handed by its own text."""

    rowcount = 0
    lastrowid = None

    def __init__(self):
        self._count = False

    def execute(self, sql, params=None):
        text = " ".join(str(sql).split()).lower()
        if not text.startswith("select "):
            raise StoreUnavailable(NOT_A_READ)
        if any(word in text for word in _TABLE_WORDS):
            raise StoreUnavailable(LEASE_TABLE)
        # an aggregate with no GROUP BY answers one row over an empty table; every such statement of the engine names its count `cnt`
        self._count = text.startswith("select count(*) as cnt ") and " group by " not in text

    def fetchone(self):
        return {"cnt": 0} if self._count else None

    def fetchall(self):
        return [{"cnt": 0}] if self._count else []

    def close(self):
        return None


class NoReservations(_sql.Statements):
    """`sql_engine.Statements` with no connection under it."""

    def __init__(self):
        super().__init__(None, _NoRows())

    def commit(self):
        return None

    def rollback(self):
        return None

    def pool_use(self, subnet_id, pools) -> int:
        raise StoreUnavailable(LEASE_TABLE)


@contextlib.contextmanager
def statements():
    yield NoReservations()

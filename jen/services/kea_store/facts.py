"""
jen/services/kea_store/facts.py
───────────────────────────────
Q266 (7.3.0-beta.2) - what Kea itself says about where it keeps its leases and its reservations, set beside what `jen.config` tells Jen.

Jen reads each half with the engine `[kea_db]` names (`kea_store.engine()`), and never with the one Kea's answer would suggest (KEASTORE-006):
the same `jen.config` gives the same pages with Kea down. Kea's answer is used for three things, all here:

  - `detect(dhcp4)`: Kea's own `lease-database` and `hosts-database(s)` types and its hook libraries, from a `config-get` reply. Nothing else of
    the reply is kept: those sections carry the database's password, which is never returned, stored or logged
  - `mismatches(info, found)`: sentences for Health and for the card under Settings -> Kea when the two do not agree
  - `switches(found)`: the `[kea_db] leases` / `reservations` values an operator's own save writes (the setup wizard's Connect step, and
    Databases -> Connections when a database is first named), so a database that holds only one of the two is not read for both

No Flask, no database. `detect` is pure; the functions that ask Kea say so in their names.
"""

import datetime
import os
from dataclasses import dataclass

from jen.services.kea_store.model import API, SQL

LEASE_HOOK = "libdhcp_lease_cmds.so"
HOST_HOOK = "libdhcp_host_cmds.so"

#: Kea's own default when `lease-database` is not in its configuration.
DEFAULT_LEASE_STORE = "memfile"

#: How a page names each of Kea's store types.
STORE_NAMES = {"memfile": "a lease file (memfile)", "mysql": "a MySQL database", "postgresql": "a PostgreSQL database"}


@dataclass(frozen=True)
class Found:
    """What a Kea server said: its lease store's type, the types of its hosts databases (none: reservations are in its configuration file
    only), and the file names of the hook libraries it loads."""

    leases: str
    hosts: tuple
    hooks: frozenset


def store_name(kind: str) -> str:
    return STORE_NAMES.get(kind, f"a store of type {kind}")


def detect(dhcp4) -> Found | None:
    """`Found` from the `Dhcp4` section of a `config-get` reply, or None when that is not a section."""
    if not isinstance(dhcp4, dict):
        return None
    lease_db = dhcp4.get("lease-database")
    leases = str(lease_db.get("type") or DEFAULT_LEASE_STORE) if isinstance(lease_db, dict) else DEFAULT_LEASE_STORE
    hosts = []
    single = dhcp4.get("hosts-database")
    many = dhcp4.get("hosts-databases")
    for entry in ([single] if isinstance(single, dict) else []) + (list(many) if isinstance(many, list) else []):
        if isinstance(entry, dict) and entry.get("type"):
            hosts.append(str(entry["type"]))
    hooks = set()
    libraries = dhcp4.get("hooks-libraries")
    for entry in libraries if isinstance(libraries, list) else []:
        if isinstance(entry, dict) and entry.get("library"):
            hooks.add(os.path.basename(str(entry["library"])))
    return Found(leases.lower(), tuple(kind.lower() for kind in hosts), frozenset(hooks))


def ask(server=None) -> Found | None:
    """`detect` over the active server's (or `server`'s) running configuration, or None when Kea did not give one."""
    from jen.services import kea as _kea

    reply = _kea.kea_command("config-get", "dhcp4", server=server or _kea.get_active_kea_server())
    if reply.get("result") != 0 or not isinstance(reply.get("arguments"), dict):
        return None
    return detect(reply["arguments"].get("Dhcp4"))


LEASES_NOT_IN_MYSQL = (
    "Jen reads Kea's leases from the database in [kea_db], and Kea says it keeps them in {store}: the pages show that database's "
    "lease table, not Kea's leases. Change where Jen reads them under Settings, Kea, Where Kea keeps its data."
)
LEASE_HOOK_MISSING = (
    "Jen reads Kea's leases from Kea itself, and Kea does not load the "
    + LEASE_HOOK
    + " hook library: no page can show a lease "
    "until it does."
)
HOSTS_NOT_IN_MYSQL = (
    "Jen reads Kea's reservations from the database in [kea_db], and Kea names no MySQL hosts database: that database's hosts table "
    "is not Kea's. Change where Jen reads them under Settings, Kea, Where Kea keeps its data."
)
HOST_HOOK_MISSING = (
    "Kea keeps reservations in a database and does not load the "
    + HOST_HOOK
    + " hook library: Jen cannot add, change or remove "
    "one, and where it asks Kea for them it cannot list them."
)


def mismatches(info, found: Found) -> list:
    """`(severity, sentence)` for each way `jen.config` and Kea's own answer disagree: "fail" where a page shows something false or nothing,
    "warn" where something Kea has is not shown."""
    out = []
    if info.leases == SQL and found.leases != "mysql":
        out.append(("fail", LEASES_NOT_IN_MYSQL.format(store=store_name(found.leases))))
    if info.leases == API and LEASE_HOOK not in found.hooks:
        out.append(("fail", LEASE_HOOK_MISSING))
    if info.hosts == SQL and "mysql" not in found.hosts:
        out.append(("warn", HOSTS_NOT_IN_MYSQL))
    if info.hosts == API and found.hosts and HOST_HOOK not in found.hooks:
        # where reservations are read from Kea's database the hook's absence is the hooks check's own row
        out.append(("fail", HOST_HOOK_MISSING))
    return out


def switches(found: Found) -> list:
    """The `[kea_db]` items an operator's save of a database writes beside it: the database is read for the half Kea keeps in MySQL."""
    return [
        ("kea_db", "leases", "yes" if found.leases == "mysql" else "no"),
        ("kea_db", "reservations", "yes" if "mysql" in found.hosts else "no"),
    ]


# ── the card under Settings -> Kea, and the checked change of where leases are read ─────────────────────────────────────────────────────────

ALREADY = "Jen already reads Kea's leases from there. Nothing was changed."
NOW_FROM_KEA = "Jen now reads Kea's leases from Kea itself: {count} read just now."
NOW_FROM_DATABASE = "Jen now reads Kea's leases from Kea's database ([kea_db]): its lease table holds {count}."
KEA_REFUSED = "Nothing was changed: Jen could not read Kea's leases from Kea itself. {why}"
NO_DATABASE = (
    "Nothing was changed: no Kea database is connected. Enter it under Databases, Connections first; Jen then reads from it what Kea "
    "says it keeps there."
)
KEA_DID_NOT_SAY = (
    "Nothing was changed: Kea did not give its configuration, so Jen could not check where it keeps its leases."
)
KEA_NOT_MYSQL = "Nothing was changed: Kea says it keeps its leases in {store}, not in a MySQL database, so they are not in [kea_db]."
TABLE_UNREADABLE = (
    "Nothing was changed: Jen could not read the lease table in Kea's database ([kea_db]). The reason is in Jen's log."
)


def card() -> dict:
    """What the "Where Kea keeps its data" card shows: what `jen.config` tells Jen to read, what Kea says, the hooks this install needs and
    whether Kea loads each, the disagreements, and Jen's last reading of the leases. It asks Kea once (`config-get`) and keeps no secret."""
    from jen import extensions
    from jen.services import kea_store

    info = kea_store.engine()
    found = ask()
    needed = kea_store.required_hooks()
    reading = kea_store.snapshot_facts()
    return {
        "leases": info.leases,
        "hosts": info.hosts,
        "has_database": bool((extensions.KEA_DB_HOST or "").strip()),
        "database": f"{extensions.KEA_DB_HOST}:{extensions.KEA_DB_PORT}/{extensions.KEA_DB_NAME}",
        "kea_answered": found is not None,
        "kea_leases": store_name(found.leases) if found else "",
        "kea_hosts": [store_name(kind) for kind in found.hosts] if found else [],
        "hooks": [
            {"library": library, "why": why, "loaded": bool(found and library in found.hooks)}
            for library, why in needed.items()
        ],
        "lease_hook_missing": bool(found) and LEASE_HOOK in needed and LEASE_HOOK not in found.hooks,
        "mismatches": mismatches(info, found) if found else [],
        "config_reservations": _config_reservation_count(),
        "reading": reading,
        "reading_at": (
            datetime.datetime.fromtimestamp(reading["at"], datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            if reading
            else ""
        ),
    }


def _config_reservation_count():
    """How many reservations Kea's configuration file holds, or None when Kea did not say."""
    from jen.services.kea_store import host_set
    from jen.services.kea_store.model import StoreUnavailable

    try:
        return len(host_set.config_part().rows)
    except StoreUnavailable:
        return None


HOSTS_ALREADY = "Jen already reads Kea's reservations from there. Nothing was changed."
HOSTS_NOW_FROM_KEA = "Jen now asks Kea itself for its reservations: {count} read just now."
HOSTS_NOW_FROM_DATABASE = (
    "Jen now reads Kea's reservations from Kea's database ([kea_db]): its hosts table holds {count}."
)
HOSTS_KEA_REFUSED = "Nothing was changed: Jen could not read Kea's reservations from Kea itself. {why}"
HOSTS_KEA_NOT_MYSQL = "Nothing was changed: Kea names no MySQL hosts database, so its reservations are not in [kea_db]. Jen asks Kea for them."
HOSTS_TABLE_UNREADABLE = (
    "Nothing was changed: Jen could not read the hosts table in Kea's database ([kea_db]). The reason is in Jen's log."
)


def change_hosts(target: str) -> tuple:
    """(Q268) Change where Jen reads Kea's database reservations to `target` (`model.SQL`: Kea's database; `model.API`: Kea itself).
    `(changed, sentence)`. A CHECKED change, as `change_leases` is: the place it changes to must answer NOW, and for the database Kea
    itself must name a MySQL hosts database, or nothing is written. This is the one writer of `[kea_db] reservations` after setup."""
    import logging

    from jen import extensions
    from jen.config import app_config
    from jen.services import kea_store
    from jen.services.kea_store import host_set, sql_engine
    from jen.services.kea_store.model import StoreUnavailable

    if target not in (SQL, API):
        raise ValueError(f"unknown place to read reservations from: {target!r}")
    if kea_store.engine().hosts == target:
        return False, HOSTS_ALREADY
    if target == API:
        try:
            count = len(host_set.read(fresh=True).rows)
        except StoreUnavailable as error:
            return False, HOSTS_KEA_REFUSED.format(why=error.sentence)
        sentence = HOSTS_NOW_FROM_KEA.format(count=_plural_reservations(count))
    else:
        if not (extensions.KEA_DB_HOST or "").strip():
            return False, NO_DATABASE
        found = ask()
        if found is None:
            return False, KEA_DID_NOT_SAY
        if "mysql" not in found.hosts:
            return False, HOSTS_KEA_NOT_MYSQL
        try:
            count = sql_engine.host_table_rows()
        except Exception as error:
            logging.getLogger(__name__).error(f"the hosts table in [kea_db] could not be read: {type(error).__name__}")
            return False, HOSTS_TABLE_UNREADABLE
        sentence = HOSTS_NOW_FROM_DATABASE.format(count=_plural_reservations(count))
    app_config.write_values([("kea_db", "reservations", "yes" if target == SQL else "no")])
    host_set.drop()
    return True, sentence


def _plural_reservations(count: int) -> str:
    return "1 reservation" if count == 1 else f"{count} reservations"


def change_leases(target: str) -> tuple:
    """Change where Jen reads Kea's leases to `target` (`model.SQL`: Kea's database; `model.API`: Kea itself). `(changed, sentence)`.

    A CHECKED change: the place it changes to must answer NOW, and for the database Kea itself must say its leases are there, or nothing is
    written and the sentence says why. Kea's answer is the test of the operator's choice and never the choice (KEASTORE-006): this is the one
    writer of `[kea_db] leases` after setup, it runs on a superadmin's own request, and what it writes is what they asked for."""
    import logging

    from jen import extensions
    from jen.config import app_config
    from jen.services import kea_store
    from jen.services.kea_store import api_engine, sql_engine
    from jen.services.kea_store.model import StoreUnavailable

    if target not in (SQL, API):
        raise ValueError(f"unknown place to read leases from: {target!r}")
    if kea_store.engine().leases == target:
        return False, ALREADY
    if target == API:
        try:
            count = len(api_engine.SNAPSHOT.leases(fresh=True).rows)
        except StoreUnavailable as error:
            return False, KEA_REFUSED.format(why=error.sentence)
        sentence = NOW_FROM_KEA.format(count=count)
    else:
        if not (extensions.KEA_DB_HOST or "").strip():
            return False, NO_DATABASE
        found = ask()
        if found is None:
            return False, KEA_DID_NOT_SAY
        if found.leases != "mysql":
            return False, KEA_NOT_MYSQL.format(store=store_name(found.leases))
        try:
            count = sql_engine.lease_table_rows()
        except Exception as error:
            logging.getLogger(__name__).error(f"the lease table in [kea_db] could not be read: {type(error).__name__}")
            return False, TABLE_UNREADABLE
        sentence = NOW_FROM_DATABASE.format(count=count)
    app_config.write_values([("kea_db", "leases", "yes" if target == SQL else "no")])
    api_engine.SNAPSHOT.drop()
    return True, sentence

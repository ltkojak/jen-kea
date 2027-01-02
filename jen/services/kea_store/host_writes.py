"""
jen/services/kea_store/host_writes.py
─────────────────────────────────────
Q268 (7.3.0-beta.4) - adding, changing and removing a reservation, wherever Kea keeps it.

A reservation is written where Kea reads it from:

  - in a hosts DATABASE: Kea's own host commands (`reservation-add`, `reservation-del`, `reservation-get`, `reservation-update`; the
    `host_cmds` hook library), as Jen has always written one. `kea_add`, `kea_delete`, `kea_get` and `kea_update` send them, and they are
    the only functions in Jen that do. EVERY ONE names its store, `"operation-target": "database"` (Q270, `pass/q270/k/FACTS.md` K1, K2,
    K3): with no target `reservation-get` answers the CONFIGURATION FILE's copy when a client is in both stores, with `database` it
    answers the database's copy (result 3 for a file-only client), and `reservation-del`, `reservation-add` and `reservation-update`
    accept the argument on kea-dhcp4 3.0.5, 3.2.1 and 3.3.4. The argument sits beside the others, not inside `reservation`. A write of a
    database reservation reads, changes, checks and puts back in the DATABASE only: the file's copy is never taken for the database's.
    `reservation-update` replaces the WHOLE reservation (what is not sent is dropped), and when Kea refuses its add half the row is gone
    (FACTS.md K3 f): a caller that sends one reads again afterward.
  - in Kea's CONFIGURATION FILE: Jen's own change set (`kea_changeset.apply_change`), which plans, tests, writes, verifies, records a
    revision in Config history and puts back, on every server and on either transport. ONE change set per thing a person did, however
    many reservations it carries (KEASTORE-016). Never `reservation-add` with `operation-target: memory`: that changes the running
    configuration outside the change set, which then reads its own work as a stranger's.

A new reservation goes to the hosts database where Kea has one, else to the configuration file (`new_goes_to`). An existing one is
changed and removed where it is (`row["source"]`).

After any write Jen forgets what it read of Kea's configuration (`host_set.drop`).
"""

import copy
import logging

from jen.services.kea_store import host_set as _hosts
from jen.services.kea_store.model import IDENTIFIER_TYPES, SQL

logger = logging.getLogger(__name__)

CONFIG = _hosts.CONFIG
DATABASE = _hosts.DATABASE
#: The value of Kea's `operation-target` argument that names the hosts database.
DATABASE_TARGET = "database"

#: What a page says, before a save, about a reservation that is kept in the configuration file.
APPLIES_WHOLE_CONFIG = (
    "This reservation is kept in Kea's configuration file. Saving applies Kea's whole configuration, and Kea answers no DHCP "
    "request while it does: a moment on most networks, about half a second with 50,000 leases and up to two seconds with 200,000."
)
RESTARTS_KEA = (
    "This reservation is kept in Kea's configuration file, and Jen changes that file on the Kea server and restarts Kea: clients "
    "wait while it starts."
)

CONFIG_CODES = {
    "exists": "the configuration file already reserves that client or that address in that subnet",
    "nosubnet": "Kea's configuration has no such subnet",
    "invalid": "the reservation has no identifier Kea knows",
    "notfound": "the reservation was not in Kea's configuration file",
    "nochange": "nothing to change",
}


def new_goes_to() -> str:
    """Where a NEW reservation is written: "database" where `[kea_db]` holds Kea's reservations or Kea's own configuration names a hosts
    database, else "config". Raises `StoreUnavailable` when that cannot be told (Kea did not answer on an install that must ask it)."""
    from jen.services import kea_store

    if kea_store.engine().hosts == SQL:
        return DATABASE
    return DATABASE if _hosts.config_part().has_database else CONFIG


def saving_restarts_kea() -> bool:
    """Whether a change of the configuration file restarts Kea on the server it is first written to (the File transport) or is applied
    live (the API transport)."""
    from jen.services import kea_changeset

    target = kea_changeset.first_write_target("dhcp4")
    return bool(target) and kea_changeset._transport(target, "dhcp4") == "file"


def notice_for_config() -> str:
    """The sentence a form shows beside Save for a reservation that is, or will be, in the configuration file."""
    try:
        return RESTARTS_KEA if saving_restarts_kea() else APPLIES_WHOLE_CONFIG
    except Exception as error:
        logger.warning(f"the transport of the first Kea server could not be told: {type(error).__name__}")
        return APPLIES_WHOLE_CONFIG


# ── a hosts database, through Kea's own commands ─────────────────────────────


def _send(command: str, arguments: dict) -> dict:
    from jen.services import kea as _kea

    reply = _kea.kea_command(command, arguments=arguments)
    _hosts.drop()
    return reply


def kea_add(reservation: dict) -> dict:
    """`reservation-add` of one reservation (with its `subnet-id`) to the database. Kea's reply, as `kea_command` gives it."""
    return _send("reservation-add", {"reservation": reservation, "operation-target": DATABASE_TARGET})


def kea_update(reservation: dict) -> dict:
    """`reservation-update` of one database reservation with the WHOLE reservation (FACTS.md K3). Kea's reply."""
    return _send("reservation-update", {"reservation": reservation, "operation-target": DATABASE_TARGET})


def kea_delete(subnet_id: int, id_type: str, identifier: str) -> dict:
    """`reservation-del` of one client in one subnet. Kea's reply."""
    return _send(
        "reservation-del",
        {
            "subnet-id": subnet_id,
            "identifier-type": id_type,
            "identifier": identifier,
            "operation-target": DATABASE_TARGET,
        },
    )


def kea_get(subnet_id: int, id_type: str, identifier: str) -> dict:
    """`reservation-get` of one client in one subnet, in the DATABASE: Kea's reply, whose `arguments` is the database's reservation
    (result 3 for a client only the file holds)."""
    from jen.services import kea as _kea

    return _kea.kea_command(
        "reservation-get",
        arguments={
            "subnet-id": subnet_id,
            "identifier-type": id_type,
            "identifier": identifier,
            "operation-target": DATABASE_TARGET,
        },
    )


# ── the configuration file, through the change set ───────────────────────────


def _apply(mutate, summary: str):
    """One change set. `(applied, lines, code)`: whether Kea now has the change, the lines to show, the last code of the mutation."""
    from jen.services import kea_changeset

    result = kea_changeset.apply_change("dhcp4", mutate, summary, code_messages=CONFIG_CODES)
    _hosts.drop()
    applied = result.status == "ok"
    return applied, list(result.lines), result.last_code


def config_add(items, summary: str):
    """Add reservations to the configuration file in ONE change set. `items`: `(subnet_id, reservation)` each. `(applied, lines, code)`."""
    from jen.services import kea_config_edit

    wanted = [(int(subnet_id), copy.deepcopy(reservation)) for subnet_id, reservation in items]
    return _apply(lambda cfg: kea_config_edit.add_reservations4(cfg, wanted), summary)


def config_replace(row: dict, new, summary: str):
    """Put `new` in the place of the configuration file's reservation `row` (a row of `host_set`). `(applied, lines, code)`.
    (Q291, B2-F8) `new` is a function where only some of it changes: it is given the reservation as each server holds it."""
    from jen.services import kea_config_edit

    id_name = IDENTIFIER_TYPES[row["id_type"]]
    return _apply(
        lambda cfg: kea_config_edit.replace_reservation4(cfg, row["subnet_id"], id_name, row["mac_hex"], new), summary
    )


def config_delete_found(rows, summary: str):
    """(Q269, BR40) Remove the configuration file's reservations `rows` (rows of `host_set`) in ONE change set. `(applied, lines, code, found)`:
    `found` is the rows the change set found in the file and removed (on any server it was applied to), in the order given. A row the file
    did not hold is not in it: it was not deleted, and the caller does not count it or forget its note."""
    from jen.services import kea_config_edit

    rows = list(rows)
    targets = [(row["subnet_id"], IDENTIFIER_TYPES[row["id_type"]], row["mac_hex"]) for row in rows]
    held: set = set()
    ran: list = []

    def mutate(cfg):
        ran.append(True)
        for target in targets:
            if kea_config_edit.delete_reservations4(cfg, [target])[1] == "ok":
                held.add(target)
        return kea_config_edit.delete_reservations4(cfg, targets)

    applied, lines, code = _apply(mutate, summary)
    if not applied:
        return applied, lines, code, []
    if not ran:  # a change set that never asked the mutation (a stand-in): nothing says which were found, so all were
        return applied, lines, code, rows
    return applied, lines, code, [row for row, target in zip(rows, targets, strict=True) if target in held]


def config_delete(rows, summary: str):
    """Remove the configuration file's reservations `rows` (rows of `host_set`) in ONE change set. `(applied, lines, code)`."""
    applied, lines, code, _found = config_delete_found(rows, summary)
    return applied, lines, code


def edited(raw: dict, hostname: str | None, dns: str | None) -> dict:
    """The configuration file's reservation `raw` with the two things the edit form changes: its hostname, and its domain-name-servers
    option ("" removes either, None leaves it as it is). Everything else it carries (its identifier, address, classes, boot fields, every other option, its
    user context) is kept as it is, and so is what the DNS entry carries beside its value (Q291, E16)."""
    from jen.services import dhcp_options

    out = copy.deepcopy(raw)
    out.pop("subnet-id", None)
    if hostname:
        out["hostname"] = hostname
    elif hostname is not None:
        out.pop("hostname", None)
    if dns is None:
        return out
    options = dhcp_options.with_dns(out.get("option-data"), dns)
    if options:
        out["option-data"] = options
    else:
        out.pop("option-data", None)
    return out

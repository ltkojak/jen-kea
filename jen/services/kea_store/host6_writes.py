"""
jen/services/kea_store/host6_writes.py
──────────────────────────────────────
Q277 (7.4.0-beta.1) - adding, changing and removing an IPv6 reservation, wherever kea-dhcp6 keeps it. The twin of `host_writes.py`.

A reservation is written where Kea reads it from:

  - in a hosts DATABASE: kea-dhcp6's own host commands (`reservation-add`, `reservation-del`, `reservation-get`, `reservation-update`;
    the `host_cmds` hook library). `kea_add6`, `kea_delete6`, `kea_get6` and `kea_update6` send them, and they are the only functions in
    Jen that send one to dhcp6. EVERY ONE names its store, `"operation-target": "database"`, beside the other arguments and never inside
    `reservation`: with no target a `reservation-get` answers the configuration file's copy of a client that is in both stores, and
    with no hosts database a `reservation-add` with `memory` changes the RUNNING configuration outside Jen's change set. Until Q277
    Jen sent none (`kea6.add_v6_reservation`). `reservation-update` replaces the WHOLE reservation: a caller that sends one reads again
    afterward.
  - in kea-dhcp6's CONFIGURATION FILE: Jen's own change set (`kea_changeset.apply_change("dhcp6", ...)`), ONE per thing a person did,
    however many reservations it carries (KEASTORE-016). The change set writes kea-dhcp6's file over SSH and restarts kea-dhcp6, or (Q282) hands the change to a kea-dhcp6 that is on Live API
    with no restart: a server with neither an SSH host nor kea-dhcp6 on Live API is no write target, and the pages say so (`NO_FILE_WRITE6`).

A new reservation goes to the hosts database where there is one, else to the configuration file (`new_goes_to6`). An existing one is
changed and removed where it is (`row["source"]`).

After any write Jen forgets what it read of kea-dhcp6's configuration (`host6.drop6`).
"""

import copy
import logging

from jen.services.kea_store import host6 as _hosts
from jen.services.kea_store.model import SQL

logger = logging.getLogger(__name__)

CONFIG = _hosts.CONFIG
DATABASE = _hosts.DATABASE
#: The value of Kea's `operation-target` argument that names the hosts database.
DATABASE_TARGET = "database"

#: What a page says, before a save, about a reservation that is kept in kea-dhcp6's configuration file.
RESTARTS_KEA6 = (
    "This reservation is kept in kea-dhcp6's configuration file, and Jen changes that file on the Kea server: it restarts kea-dhcp6 on a server changed over SSH "
    "(clients wait while it starts); a server on Live API takes it with no restart."
)
NO_FILE_WRITE6 = (
    "kea-dhcp6 keeps its reservations in its configuration file here, and Jen changes that file over SSH or over the API, and neither is set up for "
    "the Kea server (Settings, Kea; its Write mode card). The reservation can be read and not changed."
)

CONFIG_CODES = {
    "exists": "kea-dhcp6's configuration file already reserves that client, or one of those addresses or prefixes, in that subnet",
    "nosubnet": "kea-dhcp6's configuration has no such subnet",
    "invalid": "the reservation has no identifier Kea knows",
    "notfound": "the reservation was not in kea-dhcp6's configuration file",
    "nochange": "nothing to change",
}


def new_goes_to6() -> str:
    """Where a NEW IPv6 reservation is written: "database" where `[kea6_db]` holds the reservations or kea-dhcp6's own configuration
    names a hosts database, else "config". Raises `StoreUnavailable` when that cannot be told."""
    from jen.services import kea_store

    if kea_store.engine6_hosts() == SQL:
        return DATABASE
    return DATABASE if _hosts.config_part6().has_database else CONFIG


def config_is_writable6() -> bool:
    """Whether a change of kea-dhcp6's configuration file has a server to be written to (one with SSH that is not Read-only)."""
    from jen.services import kea_changeset

    return kea_changeset.first_write_target("dhcp6") is not None


def notice_for_config6() -> str:
    """The sentence a form shows beside Save for a reservation that is, or will be, in kea-dhcp6's configuration file."""
    try:
        return RESTARTS_KEA6 if config_is_writable6() else NO_FILE_WRITE6
    except Exception as error:
        logger.warning(f"the write target of kea-dhcp6's configuration could not be told: {type(error).__name__}")
        return RESTARTS_KEA6


# ── a hosts database, through kea-dhcp6's own commands ───────────────────────


def _send(command: str, arguments: dict) -> dict:
    from jen.services import kea as _kea

    reply = _kea.kea_command(command, "dhcp6", arguments)
    _hosts.drop6()
    return reply


def kea_add6(reservation: dict) -> dict:
    """`reservation-add` of one reservation (with its `subnet-id`) to the database. Kea's reply, as `kea_command` gives it."""
    return _send("reservation-add", {"reservation": reservation, "operation-target": DATABASE_TARGET})


def kea_update6(reservation: dict) -> dict:
    """`reservation-update` of one database reservation with the WHOLE reservation. Kea's reply."""
    return _send("reservation-update", {"reservation": reservation, "operation-target": DATABASE_TARGET})


def _named(subnet_id: int, id_name: str, identifier: str) -> dict:
    return {
        "subnet-id": subnet_id,
        "identifier-type": id_name,
        "identifier": identifier,
        "operation-target": DATABASE_TARGET,
    }


def kea_delete6(subnet_id: int, id_name: str, identifier: str) -> dict:
    """`reservation-del` of one client in one subnet. Kea's reply."""
    return _send("reservation-del", _named(subnet_id, id_name, identifier))


def kea_get6(subnet_id: int, id_name: str, identifier: str) -> dict:
    """`reservation-get` of one client in one subnet, in the DATABASE: Kea's reply, whose `arguments` is the database's reservation."""
    from jen.services import kea as _kea

    return _kea.kea_command("reservation-get", "dhcp6", _named(subnet_id, id_name, identifier))


# ── the configuration file, through the change set ───────────────────────────


def _apply(mutate, summary: str):
    """One change set. `(applied, lines, code)`: whether Kea now has the change, the lines to show, the last code of the mutation."""
    from jen.services import kea_changeset

    result = kea_changeset.apply_change("dhcp6", mutate, summary, code_messages=CONFIG_CODES)
    _hosts.drop6()
    return result.status == "ok", list(result.lines), result.last_code


def config_add6(items, summary: str):
    """Add reservations to kea-dhcp6's configuration file in ONE change set. `items`: `(subnet_id, reservation)` each.
    `(applied, lines, code)`."""
    from jen.services import kea_config_edit

    wanted = [(int(subnet_id), copy.deepcopy(reservation)) for subnet_id, reservation in items]
    return _apply(lambda cfg: kea_config_edit.add_reservations6(cfg, wanted), summary)


def config_replace6(row: dict, new, summary: str):
    """Put `new` in the place of the configuration file's reservation `row` (a row of `host6`). `(applied, lines, code)`.
    (Q291, B2-F8) `new` is a function where only some of it changes: it is given the reservation as each server holds it."""
    from jen.services import kea_config_edit

    return _apply(
        lambda cfg: kea_config_edit.replace_reservation6(
            cfg, row["subnet_id"], row["id_name"], row["identifier_hex"], new
        ),
        summary,
    )


def config_delete6(rows, summary: str):
    """Remove the configuration file's reservations `rows` (rows of `host6`) in ONE change set. `(applied, lines, code, found)`:
    `found` is the rows the change set found in the file and removed, in the order given. A row the file did not hold is not in it:
    it was not deleted, and the caller does not count it or forget its note."""
    from jen.services import kea_config_edit

    rows = list(rows)
    targets = [(row["subnet_id"], row["id_name"], row["identifier_hex"]) for row in rows]
    held: set = set()
    ran: list = []

    def mutate(cfg):
        ran.append(True)
        for target in targets:
            if kea_config_edit.delete_reservations6(cfg, [target])[1] == "ok":
                held.add(target)
        return kea_config_edit.delete_reservations6(cfg, targets)

    applied, lines, code = _apply(mutate, summary)
    if not applied:
        return applied, lines, code, []
    if not ran:  # a change set that never asked the mutation (a stand-in): nothing says which were found, so all were
        return applied, lines, code, rows
    return applied, lines, code, [row for row, target in zip(rows, targets, strict=True) if target in held]


# ── what a form builds ───────────────────────────────────────────────────────


def reservation6(id_name: str, identifier_hex: str, hostname: str, addresses, prefixes) -> dict:
    """A NEW reservation as Kea takes one, without a `subnet-id`: the identifier as colon-separated lowercase bytes, `ip-addresses`
    and `prefixes` only when there are some, `hostname` only when there is one."""
    text = str(identifier_hex).lower()
    out = {id_name: ":".join(text[i : i + 2] for i in range(0, len(text), 2))}
    if addresses:
        out["ip-addresses"] = list(addresses)
    if prefixes:
        out["prefixes"] = list(prefixes)
    if hostname:
        out["hostname"] = hostname
    return out


def edited6(raw: dict, hostname: str | None, addresses, prefixes) -> dict:
    """Kea's own reservation `raw` with the three things the edit form changes: its hostname, its addresses and its prefixes (None leaves one as it is).
    Everything else it carries (its identifier, classes, options, user context) is kept as it is. A reservation that carries
    `excluded-prefixes` keeps its `prefixes` as they are (Kea pairs the two lists by position): the form refuses a change of them
    before it calls this. `subnet-id` is dropped: the caller puts it back for a database reservation."""
    out = copy.deepcopy(raw)
    out.pop("subnet-id", None)
    if hostname:
        out["hostname"] = hostname
    elif hostname is not None:
        out.pop("hostname", None)
    if addresses:
        out["ip-addresses"] = list(addresses)
    elif addresses is not None:
        out.pop("ip-addresses", None)
    if prefixes is not None and not out.get("excluded-prefixes"):
        if prefixes:
            out["prefixes"] = list(prefixes)
        else:
            out.pop("prefixes", None)
    return out

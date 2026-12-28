"""
jen/services/kea_store/api_engine6.py
─────────────────────────────────────
Q276 (a step toward 7.4.0-beta.1) - the reads of Kea's IPv6 leases from kea-dhcp6 ITSELF, through its lease commands (the `lease_cmds` hook
library), and the one write: a release.

It stands beside `api_engine.py` (IPv4) and follows its rules. Every function has the name and the arguments of the function of the same name in
`sql_engine.py` and answers the rows `lease6.py` describes, so no caller of the door knows which engine answered. Where the two differ is what
KEASTORE-010 names for IPv4: a lease that never expires is current here and not in Kea's database row; names are compared without regard to case.

How leases are read: every list, count and search comes from ONE reading of every lease (`SNAPSHOT6`), walked with `lease6-get-page` in pages of
`LEASE_PAGE_LIMIT`; `lease6-get-all` is never sent. The lease at ONE address is asked for by key (`lease6-get`). Kea finds a delegated prefix
only when the command names its type, so an address is asked for as an address and then as a prefix (measured on kea-dhcp6 3.0.5, 3.2.1 and
3.3.4: `tests/vectors/lease6_replies.json`).

"Current" is judged on Jen's clock (`model.is_active`), never from Kea's statistics: `stat-lease6-get` changed its meaning between Kea 3.0 and 3.2.

A read that could not be made raises `StoreUnavailable` with a sentence a page may show. It is never an empty answer.

Only `jen.services.kea_store` calls this module. It is the only module that sends a `lease6-` command.
"""

import ipaddress
import logging
import time

from jen.services import kea as _kea
from jen.services.kea_store import lease6 as _rows
from jen.services.kea_store import snapshot as _snapshot
from jen.services.kea_store.api_engine import Released, _every_server, _name, _not_reached
from jen.services.kea_store.model import Lease6, StoreUnavailable, is_active

logger = logging.getLogger(__name__)

#: The one `limit` Jen sends with `lease6-get-page`.
LEASE_PAGE_LIMIT = 1000
#: The most pages one reading takes: ten million leases. A walk longer than that is a walk that is not ending.
MAX_PAGES = 10000

HOOK = "libdhcp_lease_cmds.so"

NO_SERVER = "No Kea server is configured, so Jen cannot ask kea-dhcp6 for its leases."
NO_HOOK = (
    "Kea's lease commands are not loaded in kea-dhcp6 on {server}: this install reads Kea's IPv6 leases from kea-dhcp6 itself, and that needs the "
    + HOOK
    + " hook library in kea-dhcp6's configuration."
)
NO_ANSWER = "kea-dhcp6 ({server}) did not answer when Jen asked it for its leases: {text}"
REFUSED = (
    "kea-dhcp6 ({server}) refused the command Jen reads its leases with ({command}). The details are in Jen's log."
)
NOT_READABLE = (
    "kea-dhcp6 ({server}) answered {command} with something Jen cannot read as leases. The details are in Jen's log."
)
WRITE_REFUSED = "kea-dhcp6 ({server}) refused to delete a lease ({command}). The details are in Jen's log."

_TYPE_NUMBERS = {"IA_NA": 0, "IA_TA": 1, "IA_PD": 2}


class _NoAnswer(StoreUnavailable):
    """(Q277, BY7) kea-dhcp6 did not answer (a reply with `transport`): a release tells a silent server from one that answered."""


class _NoAddress(StoreUnavailable):
    """(Q277, BY7) Jen's own sentence: this server has no kea-dhcp6 address to send to, so nothing was sent and there is nothing there to
    hold a lease. A server whose kea-dhcp6 has an address and a credential Jen was not given is NOT this: it may hold the lease, and a
    release names it with Jen's sentence."""


def _now() -> float:
    """Jen's clock, read in one place."""
    return time.time()


def _server() -> dict:
    # (Q288, LS) the server kea-dhcp6 itself says is serving: one Kea host runs both daemons, and either of them can be stopped without the other
    server = _kea.get_active_kea6_server()
    if not server:
        raise StoreUnavailable(NO_SERVER)
    return server


def _reply(command: str, arguments: dict, server: dict, refused: str = REFUSED):
    """kea-dhcp6's reply to a lease command when it is one Jen can act on: result 0 (done, or found) or result 3 (nothing matched). Anything
    else raises `StoreUnavailable`: no answer, a reply Jen made up itself because kea-dhcp6 has no address here (its own sentence is shown),
    the hook not loaded (result 2), or a refusal."""
    reply = _kea.kea_command(command, "dhcp6", arguments, server=server)
    result = reply.get("result")
    if reply.get("transport"):
        raise _NoAnswer(NO_ANSWER.format(server=_name(server), text=str(reply.get("text") or "no answer")))
    if reply.get("no_address"):
        raise _NoAddress(str(reply.get("text") or NO_SERVER))
    if reply.get("said_by_jen"):
        raise StoreUnavailable(str(reply.get("text") or NO_SERVER))
    if result == 2:
        raise StoreUnavailable(NO_HOOK.format(server=_name(server)))
    if result not in (0, 3) or isinstance(result, bool):
        logger.error(f"kea-dhcp6 refused {command}: result {result!r}: {str(reply.get('text'))[:300]}")
        raise StoreUnavailable(refused.format(server=_name(server), command=command))
    return reply


def _ask(command: str, arguments: dict, server: dict):
    """Kea's `arguments` for a lease command, or None when it answered that nothing matched (result 3)."""
    reply = _reply(command, arguments, server)
    if reply.get("result") == 3:
        return None
    found = reply.get("arguments")
    if not isinstance(found, dict):
        logger.error(f"kea-dhcp6's answer to {command} has no arguments")
        raise StoreUnavailable(NOT_READABLE.format(server=_name(server), command=command))
    return found


def _lease(raw, server: dict, command: str) -> Lease6:
    """One lease of a reply as a `model.Lease6`. A lease Jen cannot read is an error of the whole read: a lease left out would be a count that
    is wrong."""
    try:
        lease_type = _TYPE_NUMBERS[raw["type"]]
        context = raw.get("user-context")
        return Lease6(
            address=str(ipaddress.IPv6Address(raw["ip-address"])),
            lease_type=lease_type,
            prefix_len=int(raw["prefix-len"]) if lease_type == 2 else int(raw.get("prefix-len", 128)),
            duid=str(raw.get("duid") or "").replace(":", "").lower(),
            iaid=int(raw["iaid"]),
            mac=str(raw.get("hw-address") or "").lower(),
            hostname=str(raw.get("hostname") or ""),
            subnet_id=int(raw["subnet-id"]),
            state=int(raw.get("state", 0)),
            cltt=int(raw["cltt"]),
            valid_lft=int(raw["valid-lft"]),
            preferred_lft=int(raw.get("preferred-lft", 0)),
            user_context=context if isinstance(context, dict) else None,
        )
    except (KeyError, TypeError, ValueError) as error:
        logger.error(f"a lease in kea-dhcp6's answer to {command} could not be read: {type(error).__name__}")
        raise StoreUnavailable(NOT_READABLE.format(server=_name(server), command=command)) from None


def _leases_of(found, server: dict, command: str) -> list:
    if found is None:
        return []
    rows = found.get("leases")
    if not isinstance(rows, list):
        logger.error(f"kea-dhcp6's answer to {command} has no list of leases")
        raise StoreUnavailable(NOT_READABLE.format(server=_name(server), command=command))
    return [_lease(raw, server, command) for raw in rows]


def _number(address: str) -> int:
    return int(ipaddress.IPv6Address(address))


def _walk_every_lease() -> tuple:
    """Every lease kea-dhcp6 holds, addresses and delegated prefixes, in ascending address order: the one place `lease6-get-page` is sent,
    with the one limit."""
    server = _server()
    command = "lease6-get-page"
    out = []
    start, last_number = "start", -1
    for _ in range(MAX_PAGES):
        page = _leases_of(_ask(command, {"from": start, "limit": LEASE_PAGE_LIMIT}, server), server, command)
        for lease in page:
            number = _number(lease.address)
            if number <= last_number:
                logger.error("kea-dhcp6's pages of leases did not come in ascending address order")
                raise StoreUnavailable(NOT_READABLE.format(server=_name(server), command=command))
            last_number = number
            out.append(lease)
        if len(page) < LEASE_PAGE_LIMIT:
            return tuple(out)
        start = page[-1].address
    logger.error(f"kea-dhcp6 holds more leases than Jen reads ({MAX_PAGES * LEASE_PAGE_LIMIT})")
    raise StoreUnavailable(NOT_READABLE.format(server=_name(server), command=command))


#: The one reading of every IPv6 lease in this process (`tests/conftest.py` forgets it between tests).
SNAPSHOT6 = _snapshot.LeaseSnapshot(_walk_every_lease)


def _all(fresh: bool = False):
    return SNAPSHOT6.leases(fresh=fresh)


def _at(address: str, server: dict):
    """The lease at an address, in any state, or None: asked for as an address, then as a delegated prefix. `address` is canonical text."""
    for type_name in _rows.COMMAND_TYPES:
        found = _ask("lease6-get", {"ip-address": address, "type": type_name}, server)
        if found is not None:
            return _lease(found, server, "lease6-get")
    return None


# ── the reads ────────────────────────────────────────────────────────────────


def lease6_page(query, scope):
    """The IPv6 leases a `Lease6Query` selects, from the reading of every lease."""
    now = _now()
    selected = []
    wanted_duid = query.duid_hex.replace(":", "").strip().lower() if query.duid_hex else ""
    wanted_address = None
    if query.address:
        wanted_address = _rows.whole_address(query.address)
        if wanted_address is None:
            return _rows.page_of([], query, searched=False)
    reading = _all()
    if wanted_address is not None:
        candidates = [lease for lease in (reading.by_address.get(wanted_address),) if lease is not None]
    elif query.subnet_id is not None:
        candidates = reading.by_subnet.get(query.subnet_id, ())
    else:
        candidates = reading.rows
    for lease in candidates:
        if query.subnet_id is not None:
            if lease.subnet_id != query.subnet_id:
                continue
        elif not scope.allows(lease.subnet_id):
            continue
        if not query.show_expired and not is_active(lease, now):
            continue
        if query.lease_type is not None and lease.lease_type != query.lease_type:
            continue
        if wanted_duid and lease.duid != wanted_duid:
            continue
        selected.append(_rows.row_of_lease(lease, now))
    return _rows.page_of(selected, query, searched=False)


def active_lease6_counts(scope) -> list:
    """The count of current leases per subnet and lease type, of the scope's subnets."""
    now = _now()
    counts: dict = {}
    for lease in _all().rows:
        if scope.allows(lease.subnet_id) and is_active(lease, now):
            key = (lease.subnet_id, lease.lease_type)
            counts[key] = counts.get(key, 0) + 1
    return [
        {"subnet_id": subnet_id, "lease_type": lease_type, "cnt": cnt}
        for (subnet_id, lease_type), cnt in sorted(counts.items())
    ]


def lease6_to_release(address: str):
    """The current lease at an address (any spelling of it), or None: what a release reads before it decides."""
    canonical = _rows.whole_address(address)
    if canonical is None:
        return None
    lease = _at(canonical, _server())
    if lease is None or not is_active(lease, _now()):
        return None
    return {
        "address": lease.address,
        "subnet_id": lease.subnet_id,
        "lease_type": lease.lease_type,
        "prefix_len": lease.prefix_len,
        "duid_hex": lease.duid.upper(),
        "hostname": lease.hostname,
    }


# ── the one write ────────────────────────────────────────────────────────────
# `lease6-del`, sent from `_delete` alone, with the lease's type: Kea answers "not found" for a delegated prefix deleted without it. As for IPv4
# (Q269), Kea's HA copies the leases clients make and never a lease command, so where more than one server is configured the delete goes to EVERY
# server, the active one first.


def _delete(address: str, type_name: str, server: dict) -> bool:
    """`lease6-del` for one address or prefix: True when kea-dhcp6 deleted a lease, False when it held none there."""
    arguments = {"ip-address": address, "type": type_name}
    return _reply("lease6-del", arguments, server, refused=WRITE_REFUSED).get("result") == 0


def release_lease6(address: str, skip=()) -> int:
    """Deletes the lease at an address, on every server. 1 when kea-dhcp6 deleted it (on any server), 0 when the active server holds none
    there (or `address` is not one). A `Released`, as the IPv4 release returns. A fault of the ACTIVE server raises and nothing else is
    asked: the release did not happen."""
    canonical = _rows.whole_address(address)
    if canonical is None:
        return 0
    active = _server()
    try:
        lease = _at(canonical, active)
        if lease is None:
            return Released(0, [{"name": _name(active), "result": 3}], "")
        type_name = _rows.TYPE_NAMES.get(lease.lease_type)
        if type_name not in _rows.COMMAND_TYPES:
            return Released(0, [{"name": _name(active), "result": 3}], "")
        answers = []
        refused = []  # (name, sentence) of a server that answered with a refusal or with something Jen cannot read
        for server in _every_server(active):
            name = _name(server)
            if server is active or server == active:
                answers.append({"name": name, "result": 0 if _delete(canonical, type_name, server) else 3})
            elif name in skip:
                answers.append({"name": name, "result": None})
            else:
                try:
                    answers.append({"name": name, "result": 0 if _delete(canonical, type_name, server) else 3})
                except _NoAddress as error:
                    # (Q277, BY7) Jen sent nothing: a server with no kea-dhcp6 address is not asked, not counted and not named
                    logger.info(f"lease6-del for {canonical} was not sent to {name}: {error.sentence}")
                except _NoAnswer as error:
                    logger.warning(f"lease6-del for {canonical} did not reach {name}: {error.sentence}")
                    answers.append({"name": name, "result": None})
                except StoreUnavailable as error:
                    # (Q277, BY7) it answered, and what it answered is its own sentence, not "did not answer"
                    logger.warning(f"lease6-del for {canonical} was not done on {name}: {error.sentence}")
                    answers.append({"name": name, "result": None})
                    refused.append((name, error.sentence))
    finally:
        SNAPSHOT6.drop()
    deleted_on = [a["name"] for a in answers if a["result"] == 0]
    refused_names = [name for name, _ in refused]
    missed = [a["name"] for a in answers if a["result"] is None and a["name"] not in refused_names]
    warning = _not_reached(deleted_on, missed, many=False)
    if refused:
        done = f"The lease was deleted on {', '.join(deleted_on)}." if deleted_on else "Nothing was deleted."
        said = " ".join(f"{name}: {sentence}" for name, sentence in refused)
        warning = f"{warning} {said}" if warning else f"{done} {said}"
    return Released(1 if deleted_on else 0, answers, warning)

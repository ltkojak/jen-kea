"""
jen/services/reservations6_ops.py
─────────────────────────────────
(Q279) What an IPv6 reservation Add and Delete DECIDE, in one place for the page (`jen/routes/reservations.py`) and the REST API
(`jen/routes/api.py`). Until Q279 this lived in the page's route module and flashed as it went.

Nothing here flashes, redirects or reads the request. A caller hands in what it parsed, the subnets and the `Scope` the account or the key may
act on, and a list to collect the lines a change set gave; it gets `(ok, value, status)` back:

  - `ok` True: `value` is the row (`add6`: the reservation as it was made; `delete6`: `{"row", "remains"}`).
  - `ok` False: `value` is a `Refusal`, a sentence (a `str`) that also carries what the page needs to draw the form again (`errors`,
    `notice`, `id_type`) and, where Kea itself refused or did not answer, its reply (`reply`). `status` is the one the REST API answers
    with: 400 a field, 404 a subnet or reservation that is not there (or not the caller's: one answer), 409 a client or an address that is
    taken or a configuration file that was not changed, 422 a delete Kea did not carry out, 502 Kea refused, 503 a read that could not
    be made (the store's own sentence). The page ignores the status and shows the sentence as it always did.

The checks, the order they are made in, the Kea commands and every sentence are what the page's Add and Delete had: `tests/test_q277_page.py`
and `tests/test_q278_b_rows.py` are the page's tests of them, `tests/test_q279_api6.py` the REST routes'.
"""

import ipaddress
import logging
import re

import jen.models.db as __db
import jen.services.auth as __auth
import jen.services.kea as __kea
import jen.services.kea_store as __store
import jen.services.kea_store.host6 as __host6
import jen.services.kea_store.host6_writes as __writes6
import jen.services.reservation_notes as __notes
from jen import extensions

logger = logging.getLogger(__name__)

V6_ID_TYPES = ("duid", "hw-address")

#: (Q278, BZ18) What a delete says when the reservation it removed from kea-dhcp6's configuration file also exists in the hosts database: the client
#: still has one, the database's, and it is the one Kea uses now.
DATABASE_COPY_REMAINS6 = (
    "A copy of this reservation in the hosts database remains, and it is the one kea-dhcp6 uses now."
)

NOT_FOUND6 = "Reservation not found."
NOT_DELETED6 = "kea-dhcp6 did not delete the reservation."
CONFIG_NOT_CHANGED6 = "kea-dhcp6's configuration was not changed."


class Refusal(str):
    """A sentence for a caller that wants one, with what a form needs to be drawn again. `errors` are what the page flashes: a sentence, or a
    `(field, sentence)` pair where it belongs to one input. `reply` is Kea's reply where Kea refused or did not answer, else None."""

    errors: list
    notice: str
    reply: object
    id_type: str


def refusal(errors, *, sentence=None, notice="", reply=None, id_type="duid") -> Refusal:
    errors = list(errors)
    if sentence is None:
        sentence = "; ".join(item[1] if isinstance(item, tuple) else str(item) for item in errors)
    out = Refusal(sentence)
    out.errors, out.notice, out.reply, out.id_type = errors, notice, reply, id_type
    return out


def colons(identifier_hex) -> str:
    """An identifier as colon-separated lowercase bytes."""
    text = (identifier_hex or "").lower()
    return ":".join(text[i : i + 2] for i in range(0, len(text), 2))


def identifier6(row) -> str:
    """A reservation's identifier as colon-separated lowercase bytes."""
    return colons(row.get("identifier_hex"))


def subnet6_name(subnet_id) -> str:
    """The name of an IPv6 subnet for a row of a list: "Global" for subnet 0, the configured name, else the number."""
    if subnet_id == 0:
        return "Global"
    return extensions.SUBNET6_MAP.get(subnet_id, {}).get("name") or str(subnet_id)


def kea_text(reply) -> str:
    return __kea.failed_call_text(reply, "Kea error", "Unknown error")


MAX_ITEMS6 = 1000  # (Q280) the REST list's own limit; kea-dhcp6's reservations hold a handful of addresses and prefixes
TOO_MANY6 = "At most {n} items can be given in one box."


def words6(text) -> list:
    """The items of a box that takes one address (or prefix) per line or several separated by commas or spaces, each once, in the order typed
    (Q280: a dict keeps the order and tests membership in constant time, so a long box costs a long box and no more)."""
    return list(dict.fromkeys(item for item in re.split(r"[\s,]+", text or "") if item))


def addresses6(text, subnet_id, known=()) -> tuple:
    """`(canonical addresses, errors)` of a box of addresses. One that is not an IPv6 address is an error; one outside the subnet's prefix is an
    error too, unless the subnet is 0 (the global reservations) or the address is one the reservation already had (`known`: a value Kea loaded
    from its own file stays editable)."""
    out, errors = [], []
    network = None
    cidr = extensions.SUBNET6_MAP.get(subnet_id, {}).get("cidr") if subnet_id else None
    if cidr:
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            network = None
    items = words6(text)
    if len(items) > MAX_ITEMS6:
        return [], [TOO_MANY6.format(n=MAX_ITEMS6)]
    seen = set()
    for item in items:
        try:
            address = __host6.canonical_address(item)
        except ValueError:
            errors.append(f"Invalid address: {item}")
            continue
        if network is not None and address not in known and ipaddress.IPv6Address(address) not in network:
            errors.append(f"{address} is not inside {subnet6_name(subnet_id)} ({cidr})")
            continue
        if address not in seen:
            seen.add(address)
            out.append(address)
    return out, errors


def prefixes6(text) -> tuple:
    """`(canonical prefixes `address/length`, errors)` of a box with one prefix per line (or several separated by commas or spaces)."""
    out, errors = [], []
    items = words6(text)
    if len(items) > MAX_ITEMS6:
        return [], [TOO_MANY6.format(n=MAX_ITEMS6)]
    seen = set()
    for item in items:
        try:
            prefix = __host6.canonical_prefix(item)
        except ValueError:
            errors.append(f"Invalid prefix: {item} (an address, a slash and a length from 1 to 128)")
            continue
        if prefix not in seen:
            seen.add(prefix)
            out.append(prefix)
    return out, errors


def taken_errors6(found, subnet_id, id_name, identifier_hex, addresses, prefixes, except_key=None, index=None) -> list:
    """The refusals of a client or an address another IPv6 reservation of the subnet already holds. `found` is one whole read
    (`kea_store.reservations6(whole=True)`): its rows, and kea-dhcp6's `ip-reservations-unique` as that read had it (where it is false,
    Kea lets two clients reserve one address, and so does Jen). (Q278) `index` stands in for the read's rows (`host6.Taken6Index`: an
    import adds its own rows to it as it goes, and asks it once per row of the file)."""
    if index is None:
        client, held = __host6.taken6(
            found.rows,
            subnet_id,
            id_name,
            identifier_hex,
            addresses,
            prefixes,
            ip_unique=found.ip_unique,
            except_key=except_key,
        )
    else:
        client, held = index.taken(
            subnet_id, id_name, identifier_hex, addresses, prefixes, ip_unique=found.ip_unique, except_key=except_key
        )
    errors = []
    if client:
        errors.append(("identifier", "That client already has a reservation in this subnet."))
    for item in held:
        errors.append(("addresses", f"{item} is already reserved in this subnet."))
    return errors


# ── Add ──────────────────────────────────────────────────────────────────────


def add6(
    *,
    subnet_raw,
    id_type,
    identifier,
    hostname,
    addresses_text,
    prefix,
    prefix_len_raw,
    notes,
    visible6,
    lines,
    prefixes_text=None,
) -> tuple:
    """Adds an IPv6 reservation: an address (IA_NA), a delegated prefix (IA_PD), or both on one client, written where kea-dhcp6 keeps new ones
    (its hosts database through its own commands, else its configuration file through the change set). `visible6` is the map of the IPv6
    subnets the caller may see ({id: info}): a subnet outside it is "Subnet not found.", as one that does not exist. `lines` collects the
    lines a change set gave. On success the row: `key`, `subnet_id`, `subnet_name`, `identifier_type`, `identifier` (colon-separated lowercase),
    `identifier_hex`, `hostname`, `addresses`, `prefixes`, `source` ("database" or "config"). The form gives one prefix as `prefix` and
    `prefix_len_raw`; the REST API gives any number as `prefixes_text` (each `address/length`), and then `prefix` is not read."""
    notice = ""
    target = None
    target_error = None
    try:
        target = __writes6.new_goes_to6()
        if target == __writes6.CONFIG:
            notice = __writes6.notice_for_config6()
    except __store.SAID_WHY as e:
        target_error = e.sentence

    def refuse(*errors, status=400, reply=None, sentence=None):
        return False, refusal(errors, sentence=sentence, notice=notice, reply=reply, id_type=id_type), status

    if target_error:
        return refuse(target_error, status=503)
    if not subnet_raw:
        return refuse(("subnet_id", "Choose a subnet."))
    try:
        subnet_id = int(subnet_raw)
    except (TypeError, ValueError):
        return refuse(("subnet_id", "Invalid subnet."))
    # checked against the CALLER's accessible map, not the whole SUBNET6_MAP: a subnet-restricted caller cannot add to a subnet it cannot see
    if subnet_id not in visible6:
        return refuse(("subnet_id", "Subnet not found."), status=404)

    errors = []
    if id_type not in V6_ID_TYPES:
        errors.append(("id_type", "Choose DUID or hardware address."))
        id_type = "duid"
    identifier_hex = ""
    try:
        identifier_hex = __store.normalize_identifier(identifier)
        if id_type == "hw-address" and len(identifier_hex) != 12:
            errors.append(("identifier", "A hardware address is 6 bytes (12 hex digits)."))
    except ValueError:
        errors.append(("identifier", "The identifier must be hex, with or without colons."))
    if hostname and not __auth.valid_hostname(hostname):
        errors.append(("hostname", f"Invalid hostname: {hostname}"))
    addresses, address_errors = addresses6(addresses_text, subnet_id)
    errors += [("addresses", message) for message in address_errors]
    prefixes = []
    if prefixes_text is not None:
        prefixes, prefix_errors = prefixes6(prefixes_text)
        errors += [("prefix", message) for message in prefix_errors]
    elif prefix:
        if not prefix_len_raw:
            errors.append(("prefix_len", "Prefix length is required when reserving a prefix."))
        elif not re.fullmatch(r"[0-9]{1,3}", prefix_len_raw) or not 1 <= int(prefix_len_raw) <= 128:
            errors.append(("prefix_len", "Prefix length must be between 1 and 128."))
        else:
            prefixes, prefix_errors = prefixes6(f"{prefix}/{int(prefix_len_raw)}" if "/" not in prefix else prefix)
            errors += [("prefix", message) for message in prefix_errors]
    if not addresses and not prefixes and not hostname and not errors:
        errors.append("Specify an address, a prefix or a hostname.")
    if errors:
        return refuse(*errors)

    # before anything is sent: every reservation kea-dhcp6 has, read whole. A client or an address another one holds in this subnet is
    # refused here, and a read that could not be made refuses the Add with the store's sentence
    try:
        found = __store.reservations6(scope=__store.Scope.ALL, whole=True)
    except __store.SAID_WHY as e:
        return refuse(e.sentence, status=503)
    taken = taken_errors6(found, subnet_id, id_type, identifier_hex.upper(), addresses, prefixes)
    if taken:
        return refuse(*taken, status=409)

    new = __writes6.reservation6(id_type, identifier_hex, hostname, addresses, prefixes)
    summary = f"IPv6 reservation for {identifier_hex.lower()} added"
    if target == __writes6.DATABASE:
        reply = __writes6.kea_add6({"subnet-id": subnet_id, **new})
        if reply.get("result") != 0:
            return refuse(kea_text(reply), status=502, reply=reply)
    else:
        if not __writes6.config_is_writable6():
            return refuse(__writes6.NO_FILE_WRITE6, status=409)
        applied, got, _code = __writes6.config_add6([(subnet_id, new)], summary)
        lines.extend(got)
        if not applied:
            return refuse(status=409, sentence="; ".join(text for _style, text in got) or CONFIG_NOT_CHANGED6)
    key = __store.reservation_key6(subnet_id, id_type, identifier_hex)
    if notes:
        try:
            with __db.jen_db() as jdb:
                __notes.save(jdb, key, notes)
                jdb.commit()
        except Exception as e:
            logger.error(f"The note of {key} was not saved: {type(e).__name__}")
    __store.drop_reservations6()
    return (
        True,
        {
            "key": key,
            "subnet_id": subnet_id,
            "subnet_name": visible6[subnet_id].get("name") or str(subnet_id),
            "identifier_type": id_type,
            "identifier": colons(identifier_hex),
            "identifier_hex": identifier_hex,
            "hostname": hostname,
            "addresses": list(addresses),
            "prefixes": list(prefixes),
            "source": "database" if target == __writes6.DATABASE else "config",
        },
        201,
    )


# ── Delete ───────────────────────────────────────────────────────────────────


def row6(key, scope):
    """The IPv6 reservation `key` names, or None: text that is no key, a key of no reservation, a reservation of a subnet `scope` does not allow
    (subnet 0 for a restricted caller), and a database row the configuration file shadows are ONE answer. Raises the store's refusal."""
    # (Q278) whole: the row decides a write, and without the file's part a database row the file shadows would pass for the one Kea uses
    row = __store.reservation6_by_key(key, scope=__store.Scope.ALL, fresh=True, whole=True)
    if row is None or row.get("shadowed") or not scope.allows(row["subnet_id"]):
        return None
    return row


def database_copies6(rows) -> set:
    """(Q278, BZ18) The keys among `rows` (rows of the configuration file) whose reservation ALSO exists in the hosts database: deleting the
    file's copy leaves that one standing. From the reading the caller's whole read just made (nothing is asked again)."""
    wanted = {row["key"] for row in rows if row["source"] == __writes6.CONFIG and row["key"]}
    if not wanted:
        return set()
    return {
        row["key"]
        for row in __store.reservations6(scope=__store.Scope.ALL, complete=True).rows
        if row["key"] in wanted and row["source"] != __writes6.CONFIG
    }


def delete6_rows(rows, summary, replies=None) -> tuple:
    """Deletes the IPv6 reservations `rows` (rows of the store) where kea-dhcp6 keeps them: one `reservation-del` each for the database's, ONE
    change set for all of the configuration file's. `(removed, failed, lines)`: the rows that are gone, how many were not deleted, and the lines
    the change set gave. A database row Kea says was already gone counts as removed (the note is forgotten all the same). `replies`, when given,
    collects the replies of Kea that refused."""
    removed, failed, lines = [], 0, []
    in_file = [row for row in rows if row["source"] == __writes6.CONFIG]
    for row in rows:
        if row["source"] == __writes6.CONFIG:
            continue
        reply = __writes6.kea_delete6(row["subnet_id"], row["id_name"], identifier6(row))
        if reply.get("result") in (0, 3):
            removed.append(row)
        else:
            failed += 1
            lines.append(("error", kea_text(reply)))
            if replies is not None:
                replies.append(reply)
            logger.error(f"IPv6 reservation {row['key']} was not deleted: {kea_text(reply)}")
    if in_file:
        applied, lines, _code, found = __writes6.config_delete6(in_file, summary)
        if applied:
            gone = {id(row) for row in found}
            removed += [row for row in in_file if id(row) in gone]
            failed += sum(1 for row in in_file if id(row) not in gone)
        else:
            failed += len(in_file)
    return removed, failed, lines


def delete6(res_key, scope, lines) -> tuple:
    """Deletes the IPv6 reservation `res_key` names, if `scope` may act on it. `(True, {"row", "remains"}, 200)` when it is gone (`remains`: the
    hosts database holds a copy of it that Kea uses now; its note stays with that copy), `(False, Refusal, 404)` for a key that names nothing
    this caller may act on (one answer for all of them), `(False, Refusal, 422)` when Kea did not delete it (`reply` is Kea's reply where Kea
    refused one), `(False, Refusal, 503)` for a read that could not be made. `lines` collects the lines a change set gave."""
    try:
        row = row6(res_key, scope)
        if row is None:
            return False, refusal([NOT_FOUND6], sentence=NOT_FOUND6), 404
        # (Q278, BZ18) known before the delete: the file's copy of a pair is the one Kea uses, and the database's stays when it is deleted
        remains = bool(database_copies6([row]))
        replies: list = []
        removed, _failed, got = delete6_rows(
            [row], f"IPv6 reservation for {row['identifier_hex'].lower()} deleted", replies
        )
        lines.extend(got)
        if removed:
            if not remains:  # a note belongs to the reservation: it stays with the copy that is still there
                try:
                    with __db.jen_db() as jdb:
                        __notes.forget(jdb, res_key)
                        jdb.commit()
                except Exception as e:
                    # (Q280) Kea has deleted it: the answer is that it is gone, whatever Jen's own database says
                    logger.error(f"The note of {res_key} was not removed: {type(e).__name__}")
            return True, {"row": row, "remains": remains}, 200
        why = " ".join(text for _style, text in got) or NOT_DELETED6
        return False, refusal([why], sentence=why, reply=replies[0] if replies else None), 422
    except __store.SAID_WHY as e:
        return False, refusal([e.sentence], sentence=e.sentence), 503

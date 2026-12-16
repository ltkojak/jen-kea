"""
jen/services/plugin_store.py
────────────────────────────
v7.3.0-beta.7 (Q271, R41) - what a plugin asks about Kea's leases and reservations: four reads, each through the door
(`jen.services.kea_store`), so the answer is the same wherever Kea keeps them (its MySQL tables, a database it reaches itself, a lease file, its
configuration file). `jen.plugin_api` re-exports them. Until this release six plugins ran their own statements on Kea's MySQL tables, which
answer nothing on an install that has no such tables.

The rules of these four:

- A row is a plain dict with a fixed set of keys (below). Nothing of the engine shows: no row id, no bytes, no driver type.
- A store that could not be read RAISES (the door's `StoreUnavailable`, or the database driver's own error). An empty list means "asked, none".
  (v7.3.0-beta.8, Q272) That holds for a PART of a store too: `reservations4()` raises where Kea's configuration file may hold reservations
  and Kea did not answer for it. In beta.7 it answered the database's rows alone, and a plugin that removes what is no longer reserved
  (DNS sync) removed the records of the file's reservations.
- They answer for every subnet (`Scope.ALL`): a plugin judges each row's subnet with `plugin_api.can_access_subnet`, as it did the rows of its
  own statements. That is the plugin contract since v5.65.2, and `tests/test_authz_matrix_plugins.py` holds each plugin to it.

A lease: `ip` (str), `hostname` (str, "" when none), `mac_hex` (hex in capitals, "" when the lease has no hardware address), `subnet_id` (int).
A reservation: `ip` (str, "" when it names no address), `hostname` (str), `ident_hex` (hex in capitals), `ident_type` (int: 0 is a hardware
address), `subnet_id` (int, or None for a global reservation).
"""

from jen.services import kea_store as _store

_NO_ADDRESS = ("", "0.0.0.0")  # nosec B104 - the text of "no address" in a row of Kea's reservations, compared and never bound


def _hex(value) -> str:
    if not value:
        return ""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex().upper()
    return str(value).replace(":", "").replace("-", "").upper()


def _lease(row, subnet_id=None, mac_hex=None) -> dict:
    return {
        "ip": row["ip"],
        "hostname": row.get("hostname") or "",
        "mac_hex": mac_hex if mac_hex is not None else _hex(row.get("mac_hex") or row.get("hwaddr")),
        "subnet_id": int(subnet_id if subnet_id is not None else row["subnet_id"]),
    }


def leases4() -> list:
    """Every current IPv4 lease."""
    with _store.statements(beside_leases=True) as db:
        rows = _store.lease_rows_on(db, "alerts_check_alerts_1")
    return [_lease(row) for row in rows if row.get("ip")]


def leases4_of_subnet(subnet_id) -> list:
    """The current IPv4 leases of one subnet."""
    subnet_id = int(subnet_id)
    # Scope.ALL: a plugin judges the subnet itself (the module's docstring)
    rows = _store.active_leases_of_subnet(subnet_id, scope=_store.Scope.ALL)
    return [_lease(row, subnet_id=subnet_id) for row in rows if row.get("ip")]


def leases4_of_mac(mac) -> list:
    """The current IPv4 leases of one hardware address, the newest first. `mac` is hex with `:` or `-` between the bytes or with nothing
    between them, in either case of letters; any other spelling answers `[]`."""
    mac_hex = _hex(mac)
    if not mac_hex:
        return []
    # Scope.ALL: a plugin judges the subnet itself (the module's docstring)
    rows = _store.active_leases_of_mac(mac_hex, scope=_store.Scope.ALL)
    return [_lease(row, mac_hex=mac_hex) for row in rows if row.get("ip")]


def leases4_of_macs(macs) -> dict:
    """(v7.3.0-beta.8, Q272) The current IPv4 leases of several hardware addresses in ONE read of the store: `{mac_hex: [lease, ...]}`, each
    list the newest first. `macs` is spelled as for `leases4_of_mac`; a key is hex in capitals; an address with no current lease is absent."""
    # Scope.ALL: a plugin judges the subnet itself (the module's docstring)
    found = _store.active_leases_of_macs([_hex(mac) for mac in macs], scope=_store.Scope.ALL)
    return {mac_hex: [_lease(row, mac_hex=mac_hex) for row in rows if row.get("ip")] for mac_hex, rows in found.items()}


def reservations4() -> list:
    """Every IPv4 reservation Kea has: the rows of its database and the ones in its configuration file (the one Kea uses, where both hold it).

    (Q272) It is every one or it raises: `refuse_if_file_may_hold()` asks Kea for its file before the read, and `refuse_if_kea_stopped()` asks
    that Kea still answers after it (Q275, BW7: one `config-get` and one `version-get` per call, not two `config-get`s), so a Kea that stopped
    answering between the two is caught as well. (Q273, BU10) An earlier read that showed no reservation in the file answers nothing: a file that
    cannot be read now may hold one, so Kea's database alone is never given as the whole answer. (Q274, BV13) Each asking is of Kea NOW,
    never a reading of the file kept from earlier, so the second one does see a Kea that stopped during the read."""
    _store.refuse_if_file_may_hold()
    with _store.statements(beside_leases=True) as db:
        db.health_doctor_hosts_1()
        rows = list(db.fetchall())
    _store.refuse_if_kea_stopped()
    out = []
    for row in rows:
        ip = row.get("ip") or ""
        subnet_id = row.get("subnet_id")
        out.append(
            {
                "ip": "" if ip in _NO_ADDRESS else str(ip),
                "hostname": row.get("hostname") or "",
                "ident_hex": _hex(row.get("identifier")),
                "ident_type": int(row.get("identifier_type") or 0),
                "subnet_id": int(subnet_id) if subnet_id else None,
            }
        )
    return out

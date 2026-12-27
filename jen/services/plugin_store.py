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

v7.4.0-beta.5 (Q286, JA) - who holds a GLOBAL reservation is for a caller who has every subnet (RBAC-008). For anyone else, both reservation reads
still give the row, so that its address counts as taken, with `hostname` and `ident_hex` empty, `ident_type` 0 and `"withheld": True` (the key is
there only then). The rule is applied here, once, for every plugin. Whom a read is for: by default the request's caller (the API key of an API
request, else the signed-in account; neither sees nothing of the holder), and OUTSIDE a request - a periodic job or a thread, which answers nobody -
every subnet. `scope=EVERY_SUBNET` says "Jen's own job, no one is being answered"; `scope=SOME_SUBNETS` says "for someone who does not have them all".

v7.4.0-beta.2 (Q279) - the same for IPv6, under the same three rules: `leases6`, `leases6_of_subnet`, `leases6_of_duid`, `reservations6`, and
beside them `ipv6_enabled`, `subnet6_map` and `subnet6_for_ip`. A subnet id of an IPv6 row is an IPv6 subnet id (its own numbering: judge it
with `plugin_api.can_access_subnet6`, never `can_access_subnet`). While IPv6 is off in Jen each of the four reads RAISES: "off" is never an
empty list, so a plugin that removes what its source no longer holds cannot read the switch as "none". Ask `ipv6_enabled()` first.

An IPv6 lease: `address` (str, the compressed form; of a delegated prefix, the prefix's address), `prefix_len` (int: 128 for an address),
`lease_type` ("IA_NA", "IA_TA" or "IA_PD"), `duid_hex` (hex in capitals, "" when none), `iaid` (int), `mac_hex` (hex in capitals: the hardware
address kea-dhcp6 CAPTURED for the client, "" when it captured none; a MAC that could be read out of the DUID is never given here),
`hostname` (str), `subnet_id` (int).
An IPv6 reservation: `addresses` (tuple of str), `prefixes` (tuple of "address/length"), `hostname` (str), `ident_hex` (hex in capitals),
`ident_type` (int: 0 a hardware address, 1 a DUID, 2 a circuit id, 3 a client id, 4 a flex id), `subnet_id` (int, or None for a global one).
"""

from jen.services import kea_store as _store

_NO_ADDRESS = ("", "0.0.0.0")  # nosec B104 - the text of "no address" in a row of Kea's reservations, compared and never bound

#: (Q286, JA) The two values a reservation read's `scope` takes; None is "the request's caller" (the module's docstring).
EVERY_SUBNET = "every"
SOME_SUBNETS = "some"


def _holder_is_withheld(scope) -> bool:
    """May this read's reader NOT see who holds a global reservation? A scope that is none of the three is refused."""
    if scope == EVERY_SUBNET:
        return False
    if scope == SOME_SUBNETS:
        return True
    if scope is not None:
        raise ValueError("scope is None, EVERY_SUBNET or SOME_SUBNETS")
    from flask import g, has_request_context

    if not has_request_context():
        return False
    key = g.get("api_key")
    if key:
        from jen.services.api_auth import key_subnet_ids

        return key_subnet_ids(key) is not None
    from flask_login import current_user

    return not (current_user.is_authenticated and current_user.all_subnets)


def _withheld(row: dict) -> dict:
    """A global reservation with its holder left out: the address stays, `withheld` says why the rest is empty."""
    return dict(row, hostname="", ident_hex="", ident_type=0, withheld=True)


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


def reservations4(scope=None) -> list:
    """Every IPv4 reservation Kea has: the rows of its database and the ones in its configuration file (the one Kea uses, where both hold it).

    (Q272) It is every one or it raises: `refuse_if_file_may_hold()` asks Kea for its file before the read, and `refuse_if_kea_stopped()` asks
    that Kea still answers after it (Q275, BW7: one `config-get` and one `version-get` per call, not two `config-get`s), so a Kea that stopped
    answering between the two is caught as well. (Q273, BU10) An earlier read that showed no reservation in the file answers nothing: a file that
    cannot be read now may hold one, so Kea's database alone is never given as the whole answer. (Q274, BV13) Each asking is of Kea NOW,
    never a reading of the file kept from earlier, so the second one does see a Kea that stopped during the read.

    (Q286) `scope` says whom the read is for: a global reservation's holder is left out unless it is for someone with every subnet."""
    withhold = _holder_is_withheld(scope)
    _store.refuse_if_file_may_hold()
    with _store.statements(beside_leases=True) as db:
        db.health_doctor_hosts_1()
        rows = list(db.fetchall())
    _store.refuse_if_kea_stopped()
    out = []
    for row in rows:
        ip = row.get("ip") or ""
        subnet_id = row.get("subnet_id")
        entry = {
            "ip": "" if ip in _NO_ADDRESS else str(ip),
            "hostname": row.get("hostname") or "",
            "ident_hex": _hex(row.get("identifier")),
            "ident_type": int(row.get("identifier_type") or 0),
            "subnet_id": int(subnet_id) if subnet_id else None,
        }
        out.append(_withheld(entry) if withhold and entry["subnet_id"] is None else entry)
    return out


# ── IPv6 (v7.4.0-beta.2, Q279) ───────────────────────────────────────────────────

#: What each IPv6 read raises while IPv6 is off in Jen (Settings, Kea).
IPV6_IS_OFF = "IPv6 is off in Jen."


def ipv6_enabled() -> bool:
    """Is IPv6 on in Jen (Settings, Kea)? While it is off the four IPv6 reads below raise."""
    from jen.services import kea6 as _kea6

    return bool(_kea6.is_ipv6_enabled())


def _ipv6_or_raise() -> None:
    if not ipv6_enabled():
        raise _store.StoreUnavailable(IPV6_IS_OFF)


def subnet6_map() -> dict:
    """`{subnet id: {"name", "cidr", "paired_subnet4_id"}}` for every IPv6 subnet Jen knows: a copy, unfiltered (judge a subnet with
    `plugin_api.can_access_subnet6`). `paired_subnet4_id` is the IPv4 subnet the operator paired it with, or None. It is what is CONFIGURED,
    whether or not IPv6 is on."""
    from jen import extensions as _extensions

    return {int(sid): dict(info) for sid, info in _extensions.SUBNET6_MAP.items()}


def subnet6_for_ip(address) -> int | None:
    """The id of the IPv6 subnet whose prefix contains `address`, or None: text that is not an IPv6 address, or one in no subnet Jen knows.
    Where two prefixes contain it, the longer one."""
    import ipaddress

    try:
        addr = ipaddress.IPv6Address(str(address).strip().split("%", 1)[0])
    except ValueError:
        return None
    best = None
    for sid, info in subnet6_map().items():
        try:
            net = ipaddress.IPv6Network(info["cidr"], strict=False)
        except (KeyError, ValueError):
            continue
        if addr in net and (best is None or net.prefixlen > best[0]):
            best = (net.prefixlen, sid)
    return best[1] if best else None


def _lease6(row) -> dict:
    return {
        "address": row["address"],
        "prefix_len": int(row.get("prefix_len") or 128),
        "lease_type": row.get("lease_type_name") or "?",
        "duid_hex": _hex(row.get("duid_hex")),
        "iaid": int(row.get("iaid") or 0),
        "mac_hex": _hex(row.get("mac")) if row.get("mac_source") == "hwaddr" else "",
        "hostname": row.get("hostname") or "",
        "subnet_id": int(row["subnet_id"]),
    }


def _leases6(query) -> list:
    _ipv6_or_raise()
    # Scope.ALL: a plugin judges the subnet itself (the module's docstring)
    rows = _store.lease6_page(query, scope=_store.Scope.ALL).rows
    return [_lease6(row) for row in rows if row.get("address")]


def leases6() -> list:
    """Every current IPv6 lease: addresses and delegated prefixes."""
    return _leases6(_store.Lease6Query())


def leases6_of_subnet(subnet6_id) -> list:
    """The current IPv6 leases of one IPv6 subnet."""
    return _leases6(_store.Lease6Query(subnet_id=int(subnet6_id)))


def leases6_of_duid(duid) -> list:
    """The current IPv6 leases of one DUID. `duid` is hex with `:` or `-` between the bytes or with nothing between them, in either case of
    letters; any other spelling answers `[]`."""
    duid_hex = _hex(duid)
    if not duid_hex or len(duid_hex) % 2 or any(c not in "0123456789ABCDEF" for c in duid_hex):
        _ipv6_or_raise()
        return []
    return _leases6(_store.Lease6Query(duid_hex=duid_hex))


def reservations6(scope=None) -> list:
    """Every IPv6 reservation kea-dhcp6 has: the rows of its database and the ones in its configuration file (the one kea-dhcp6 uses, where
    both hold it). It is every one or it raises: kea-dhcp6 is asked for its file NOW (`whole=True`, KEASTORE-031), so the database's rows
    alone are never given as the whole answer. (Q286) `scope` as for `reservations4`."""
    _ipv6_or_raise()
    withhold = _holder_is_withheld(scope)
    # Scope.ALL: a plugin judges the subnet itself (the module's docstring)
    rows = _store.reservations6(scope=_store.Scope.ALL, fresh=True, whole=True).rows
    out = []
    for row in rows:
        if row.get("shadowed"):
            continue
        subnet_id = row.get("subnet_id")
        entry = {
            "addresses": tuple(row.get("addresses") or ()),
            "prefixes": tuple(row.get("prefixes") or ()),
            "hostname": row.get("hostname") or "",
            "ident_hex": _hex(row.get("identifier_hex")),
            "ident_type": int(row.get("id_type") or 0),
            "subnet_id": int(subnet_id) if subnet_id else None,
        }
        out.append(_withheld(entry) if withhold and entry["subnet_id"] is None else entry)
    return out

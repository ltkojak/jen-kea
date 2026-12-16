"""
jen/services/kea_store/lease6.py
────────────────────────────────
Q276 (a step toward 7.4.0-beta.1) - what an IPv6 lease is as a ROW, the same from both engines, and the pure work both do on rows.

No Flask, no database, no Kea. The SQL engine (`sql_engine.lease6_page`) and the engine that asks kea-dhcp6 itself (`api_engine6`) each turn
what they read into the row below, so no caller of the door knows which one answered:

  address          canonical compressed text ("2001:db8::10"); for a delegated prefix, the prefix's address
  duid_hex         the DUID as hex in capitals, "" when there is none
  mac, mac_source  the hardware address ("aa:bb:..."), and where it came from: "hwaddr" (Kea captured it), "duid" (read out of a DUID-LL or
                   DUID-LLT by Jen), "" (none)
  valid_lifetime, pref_lifetime, iaid, prefix_len, subnet_id, state, lease_type, lease_type_name
  expire, obtained naive datetimes in UTC, as the database gives them
  hostname         "" when there is none
  expired          not current (`state` is not 0, or its end is past)
  expires_soon     1 when it ends within the hour, else 0

The helpers that turn Kea's columns into text (`addr_text`, `mac_of`, `mac_from_duid`) lived in `jen/services/kea6.py` until Q276; that module
still exports them under the names its callers and tests use.
"""

import contextlib
import datetime
import ipaddress

from jen.services.kea_store.model import INFINITE_LIFETIME, LEASE6_SORTS, Lease6, LeasePage, is_active

TYPE_NAMES = {0: "IA_NA", 1: "IA_TA", 2: "IA_PD"}

#: Kea's name for a lease type in a command (`"type": ...`). IA_TA is never sent: Kea 3.2 and later refuse it.
COMMAND_TYPES = ("IA_NA", "IA_PD")

SOON_SECONDS = 3600


def addr_text(value):
    """The text of an IPv6 address column (v5.67.0-beta.16, Q130): Kea 3.x stores lease6.address and
    ipv6_reservations.address/excluded_prefix as BINARY(16), which the driver hands back as sixteen raw bytes. 16 bytes become the
    canonical compressed text (`2001:db8::10`); a str is returned unchanged (a text-era schema, or a driver that already decoded it);
    None stays None."""
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        if len(raw) == 16:
            return str(ipaddress.IPv6Address(raw))
        return raw.decode("ascii", "replace")  # not an address's width: somebody's text in a byte column
    return value


def colon_mac(hex_str: str) -> str:
    """`AABBCC...` as `aa:bb:cc:...`."""
    if not hex_str:
        return ""
    return ":".join(hex_str[i : i + 2] for i in range(0, len(hex_str), 2)).lower()


def mac_from_duid(duid_hex: str):
    """The hardware address inside a DUID-LL or DUID-LLT (RFC 8415 section 11), or None: a DUID-EN and a DUID-UUID carry none, and a
    link-layer address that is not six bytes is not guessed at. Never raises."""
    if not duid_hex or len(duid_hex) < 4:
        return None
    try:
        duid_type = int(duid_hex[0:4], 16)
    except ValueError:
        return None
    if duid_type == 1:  # DUID-LLT: type(2) + hw-type(2) + time(4) + address
        ll = duid_hex[16:]
    elif duid_type == 3:  # DUID-LL: type(2) + hw-type(2) + address
        ll = duid_hex[8:]
    else:
        return None
    if len(ll) != 12:
        return None
    return colon_mac(ll)


def mac_of(hwaddr_hex: str, duid_hex: str):
    """The hardware address Kea captured for the lease when it has one, else the one inside the DUID, else None."""
    if hwaddr_hex:
        return colon_mac(hwaddr_hex)
    return mac_from_duid(duid_hex)


def whole_address(text):
    """The canonical text of `text` when it is a whole IPv6 address, else None."""
    try:
        return str(ipaddress.IPv6Address(str(text).strip()))
    except ValueError:
        return None


def spellings(text) -> list:
    """The compressed and the expanded (`2001:0db8:0000:...`) lowercase spelling of an IPv6 address given as text: what a fragment search
    is matched against."""
    text = text or ""
    found = [text.lower()]
    with contextlib.suppress(ValueError):
        found.append(ipaddress.IPv6Address(text).exploded)
    return found


def _when(moment: int) -> datetime.datetime:
    """A moment as the database gave one: a naive datetime in UTC."""
    return datetime.datetime.fromtimestamp(moment, datetime.timezone.utc).replace(tzinfo=None)


def row_of_lease(lease: Lease6, now: float) -> dict:
    """The row of a `Lease6` (a lease kea-dhcp6 answered), judged on Jen's clock at `now` (epoch seconds)."""
    duid_hex = lease.duid.upper()
    hwaddr_hex = lease.mac.replace(":", "").upper()
    mac = mac_of(hwaddr_hex, duid_hex) or ""
    end = lease.cltt + lease.valid_lft
    return {
        "address": lease.address,
        "duid_hex": duid_hex,
        "mac": mac,
        "mac_source": "hwaddr" if hwaddr_hex else ("duid" if mac else ""),
        "valid_lifetime": lease.valid_lft,
        "expire": _when(end),
        "obtained": _when(lease.cltt),
        "subnet_id": lease.subnet_id,
        "pref_lifetime": lease.preferred_lft,
        "lease_type": lease.lease_type,
        "lease_type_name": TYPE_NAMES.get(lease.lease_type, "?"),
        "iaid": lease.iaid,
        "prefix_len": lease.prefix_len,
        "hostname": lease.hostname or "",
        "state": lease.state,
        "expired": not is_active(lease, now),
        "expires_soon": 1 if (lease.valid_lft != INFINITE_LIFETIME and end <= now + SOON_SECONDS) else 0,
    }


def row_of_sql(row: dict) -> dict:
    """The row of a `lease6` row of Kea's database as `sql_engine` selected it (`duid_hex`, `hwaddr_hex`, `past_expiry`, `soon`)."""
    duid_hex = row["duid_hex"] or ""
    mac = mac_of(row["hwaddr_hex"], duid_hex) or ""
    return {
        "address": addr_text(row["address"]),
        "duid_hex": duid_hex,
        "mac": mac,
        "mac_source": "hwaddr" if row["hwaddr_hex"] else ("duid" if mac else ""),
        "valid_lifetime": row["valid_lifetime"],
        "expire": row["expire"],
        "obtained": row["obtained"],
        "subnet_id": row["subnet_id"],
        "pref_lifetime": row["pref_lifetime"],
        "lease_type": row["lease_type"],
        "lease_type_name": TYPE_NAMES.get(row["lease_type"], "?"),
        "iaid": row["iaid"],
        "prefix_len": row["prefix_len"],
        "hostname": row["hostname"] or "",
        "state": row["state"],
        "expired": (row["state"] or 0) != 0 or bool(row["past_expiry"]),
        "expires_soon": 1 if row["soon"] else 0,
    }


def search_predicate(search: str):
    """The search of the IPv6 leases, over a finished row. A search that is a whole address selects the lease AT that address, or one
    whose hostname or DUID hex holds the text as typed; any other text is a substring, without regard to case, of the address in either
    spelling, of the hostname, or of the DUID hex (a typed colon is ignored there)."""
    needle = (search or "").strip().lower()
    duid_needle = needle.replace(":", "")
    exact = whole_address(needle)

    def in_names(row) -> bool:
        return needle in (row["hostname"] or "").lower() or (
            bool(duid_needle) and duid_needle in (row["duid_hex"] or "").lower()
        )

    if exact is not None:
        return lambda row: row["address"] == exact or in_names(row)
    return lambda row: any(needle in text for text in spellings(row["address"])) or in_names(row)


def _number(row) -> int:
    try:
        return int(ipaddress.IPv6Address(row["address"]))
    except ValueError:
        return 0


_FIRST = datetime.datetime.min

SORT_KEYS = {
    "type": lambda row: row["lease_type"] or 0,
    "address": _number,
    "hostname": lambda row: (row["hostname"] or "").upper(),
    "duid": lambda row: row["duid_hex"] or "",
    "iaid": lambda row: row["iaid"] or 0,
    "subnet": lambda row: row["subnet_id"] or 0,
    "obtained": lambda row: row["obtained"] or _FIRST,
    "expires": lambda row: row["expire"] or _FIRST,
}

assert tuple(SORT_KEYS) == LEASE6_SORTS  # nosec B101 - the two lists are one list, checked at import


def page_of(rows: list, query, *, searched: bool) -> LeasePage:
    """The answer for `query` from finished rows that already passed its subnet, type, state, DUID and address conditions and the caller's
    scope: the search (unless `searched`), the Expiring filter, the two counts, the sort and the cut. Rows of one sort key come in address
    order, in both directions."""
    if query.search and not searched:
        match = search_predicate(query.search)
        rows = [row for row in rows if match(row)]
    if query.expiring and not query.show_expired:
        rows = [row for row in rows if row["expires_soon"]]
    total = len(rows)
    expiring_soon = 0 if query.show_expired else sum(1 for row in rows if row["expires_soon"])
    rows = sorted(rows, key=_number)
    rows.sort(key=SORT_KEYS[query.sort], reverse=bool(query.desc))  # stable: rows of one key stay in address order
    if query.per_page:
        offset = (max(1, query.page) - 1) * query.per_page
        rows = rows[offset : offset + query.per_page]
    return LeasePage(rows, total, expiring_soon)

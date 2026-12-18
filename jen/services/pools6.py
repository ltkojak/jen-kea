"""
jen/services/pools6.py
──────────────────────
(Q278) What an IPv6 pool IS and how big a subnet's pools are, ONCE: the IPv6 twin of `pools.py`.

Until Q278 nothing in Jen read the size of an IPv6 pool: `lease6_history` had no pool column and no IPv6 figure was a percentage, on
the reasoning that a /64 has no finite pool. Most address pools are that large, but not all (a range of a few hundred addresses is
common), and a prefix-delegation pool is nearly always small: a /48 delegated as /56 holds 256 prefixes and can run out.

  parse_pool6(text)            (first, last) as ints for `a - b`, `a-b` or a prefix (`2001:db8::/112`); None when it cannot be read
  address_ranges(pools)        the parsed, sorted and MERGED ranges of a subnet's `pools` list (strings or {"pool": text} dicts)
  address_pool_size(pools)     the number of addresses in the union of the pools (an exact int; it may be 2**64 and more)
  pd_pool_size(pd_pool)        delegated prefixes one `pd-pools` entry holds: 2 ** (delegated-len - prefix-len); None when unreadable
  pd_ranges(pd_pools)          (first, last, delegated-len) of each readable `pd-pools` entry
  capacity6(subnet)            `Capacity6(na, pd)` of one `subnet6` object of kea-dhcp6's configuration
  capacities6(dhcp6)           {subnet id: Capacity6} over a whole `Dhcp6` object, shared networks included
  use6(leases, subnet)         `(addresses, prefixes)`: current leases of the subnet that sit INSIDE its pools

A capacity is FINITE when it is at least 1 and at most `FINITE_MAX`. Only a finite capacity has a percentage: `Capacity6.na` / `.pd`
are the size then and None otherwise (no pool, a pool Jen cannot read, or more than `FINITE_MAX`). `na_total` / `pd_total` are the
exact sizes whatever they are (0 with no readable pool), for a page that prints them.

An `excluded-prefix` of a PD pool does not make the pool smaller: it is a part of ONE delegated prefix that the client is told to keep
off its own links (RFC 6603), and that prefix is still delegated.

A lease outside every pool (a reservation's address, a prefix reserved outside the PD pools) never consumes pool capacity, as on IPv4.

Pure: no Flask, no database, no Kea. The caller reads `config-get` and the leases.
"""

import ipaddress
from typing import NamedTuple

#: the largest pool Jen gives a percentage for: 2**20 addresses (a /108) or delegated prefixes
FINITE_MAX = 1_048_576


class Capacity6(NamedTuple):
    """`na`: addresses in the subnet's address pools when that is finite, else None. `pd`: delegated prefixes in its PD pools when
    that is finite, else None. `na_total` / `pd_total`: the exact sizes (0 where no pool could be read)."""

    na: int | None
    pd: int | None
    na_total: int = 0
    pd_total: int = 0


def _addr(value):
    text = str(value).strip()
    if "%" in text:
        # a zone (`fe80::1%eth0`) is never part of a pool; Python's parser would take it
        return None
    try:
        return ipaddress.IPv6Address(text)
    except (ValueError, TypeError):
        return None


def parse_pool6(text) -> tuple[int, int] | None:
    """(first, last) address of a kea-dhcp6 address pool as integers - `a - b`, `a-b` (spaces optional) or a prefix - or None when it
    cannot be read: anything unparseable, and a range whose first address is above its last."""
    text = str(text or "").strip()
    if not text:
        return None
    if "-" in text:
        first, last = (_addr(part) for part in text.split("-", 1))
        if first is None or last is None or int(first) > int(last):
            return None
        return int(first), int(last)
    if "/" not in text:
        return None
    try:
        net = ipaddress.IPv6Network(text, strict=False)
    except ValueError:
        return None
    return int(net.network_address), int(net.broadcast_address)


def _pool_text(pool) -> str:
    if isinstance(pool, dict):
        return str(pool.get("pool") or "")
    return str(pool or "")


def _listed(value) -> list:
    return value if isinstance(value, list) else []


def address_ranges(pools) -> list[tuple[int, int]]:
    """The subnet's address pools as sorted, non-overlapping (first, last) integer ranges. Pools that cannot be read are left out;
    overlapping or touching ones are merged (Kea refuses overlapping pools; a merged union cannot count an address twice)."""
    parsed = sorted(r for r in (parse_pool6(_pool_text(p)) for p in _listed(pools)) if r is not None)
    merged: list[list[int]] = []
    for first, last in parsed:
        if merged and first <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], last)
        else:
            merged.append([first, last])
    return [(a, b) for a, b in merged]


def address_pool_size(pools) -> int:
    """Addresses in the union of `pools`; 0 when there is no readable pool."""
    return sum(last - first + 1 for first, last in address_ranges(pools))


def _length(value) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 128:
        return None
    return value


def _pd_range(pd_pool) -> tuple[int, int, int] | None:
    if not isinstance(pd_pool, dict):
        return None
    prefix = _addr(pd_pool.get("prefix"))
    prefix_len, delegated_len = _length(pd_pool.get("prefix-len")), _length(pd_pool.get("delegated-len"))
    if prefix is None or prefix_len is None or delegated_len is None or delegated_len < prefix_len:
        return None
    net = ipaddress.IPv6Network((int(prefix), prefix_len), strict=False)
    return int(net.network_address), int(net.broadcast_address), delegated_len


def pd_ranges(pd_pools) -> list[tuple[int, int, int]]:
    """(first address, last address, delegated-len) of each readable entry of a subnet's `pd-pools`."""
    return [r for r in (_pd_range(p) for p in _listed(pd_pools)) if r is not None]


def pd_pool_size(pd_pool) -> int | None:
    """Prefixes one `pd-pools` entry can delegate: 2 ** (delegated-len - prefix-len). None when the entry cannot be read (no prefix,
    a length that is not 1 to 128, a delegated length shorter than the pool's own)."""
    found = _pd_range(pd_pool)
    if found is None:
        return None
    first, last, delegated_len = found
    return (last - first + 1) >> (128 - delegated_len)


def _finite(total: int, every_pool_read: bool) -> int | None:
    return total if every_pool_read and 1 <= total <= FINITE_MAX else None


def capacity6(subnet) -> Capacity6:
    """The capacity of one `subnet6` object. A subnet with a pool Jen cannot read has no finite capacity of that kind: a percentage
    over part of the pools would be too high."""
    if not isinstance(subnet, dict):
        return Capacity6(None, None)
    pools, pd_pools = _listed(subnet.get("pools")), _listed(subnet.get("pd-pools"))
    na_total = address_pool_size(pools)
    na_read = all(parse_pool6(_pool_text(p)) is not None for p in pools)
    sizes = [pd_pool_size(p) for p in pd_pools]
    pd_read = all(size is not None for size in sizes)
    pd_total = sum(size for size in sizes if size is not None)
    return Capacity6(_finite(na_total, na_read), _finite(pd_total, pd_read), na_total, pd_total)


def capacities6(dhcp6) -> dict:
    """{subnet id: Capacity6} of every `subnet6` of a `Dhcp6` object, those inside `shared-networks` included. A subnet with no
    integer id is left out."""
    from jen.services.kea_config_view import iter_subnet6

    out = {}
    for subnet, _shared_network in iter_subnet6(dhcp6):
        subnet_id = subnet.get("id")
        if isinstance(subnet_id, int) and not isinstance(subnet_id, bool):
            out[subnet_id] = capacity6(subnet)
    return out


def use6(leases, subnet) -> tuple[int, int]:
    """`(addresses, prefixes)` of `leases` that sit inside the pools of `subnet` (a `subnet6` object). A lease is a row of the door
    (`lease_type` 0 IA_NA, 1 IA_TA, 2 IA_PD; `address`; `prefix_len`; `subnet_id`); rows of another subnet are not counted. An address
    lease counts when its address is in an address pool; a prefix lease when its prefix is in a PD pool with that delegated length."""
    if not isinstance(subnet, dict):
        return 0, 0
    subnet_id = subnet.get("id")
    ranges, delegated = address_ranges(subnet.get("pools")), pd_ranges(subnet.get("pd-pools"))
    addresses = prefixes = 0
    for lease in leases or ():
        if lease.get("subnet_id") != subnet_id:
            continue
        address = _addr(lease.get("address"))
        if address is None:
            continue
        value = int(address)
        if lease.get("lease_type") == 2:
            if any(first <= value <= last and lease.get("prefix_len") == length for first, last, length in delegated):
                prefixes += 1
        elif any(first <= value <= last for first, last in ranges):
            addresses += 1
    return addresses, prefixes


def percent(used: int, capacity: int | None) -> float | None:
    """`used` over a finite capacity as a percentage with one decimal, or None where there is no finite capacity."""
    if not capacity:
        return None
    return round(used * 100.0 / capacity, 1)

"""
jen/services/ipv6_cards.py
──────────────────────────
(Q276) The IPv6 figures the dashboard, the Subnets page and `/metrics` print for a set of IPv6 subnets, from ONE lease read.

A count that could not be read is `None` with the store's sentence beside it, never a zero: the page prints "Not read" (the sentence as its
title) where the figure would be. The reserved figure is the reservation half's, from ONE read of the reservations (Q277: it was one
read per subnet, of Kea's tables only): it is `None` where they could not be read, while the lease figure is still shown.

(Q278) A card of a subnet with a FINITE pool also carries the use of its pools (`na_*` addresses, `pd_*` delegated prefixes), from ONE
`kea_store.pool6_use`. When the lease read got no answer from kea-dhcp6 itself, the page's other reads of that daemon are not made (`read_counts`):
each would wait as long as the first. A refusal of Kea's IPv6 database by the driver has its own sentence (`DATABASE_NOT_READ`).
"""

import logging

import pymysql

import jen.services.kea6 as __kea6
import jen.services.kea_store as __store
from jen.services import pools6 as __pools6
from jen.services.access import paired_v4_id

logger = logging.getLogger(__name__)

#: (Q278, BZ14) What a page says when the driver refused Kea's IPv6 database: the door's one sentence. The driver's text is logged, never shown.
DATABASE_NOT_READ = __store.IPV6_DATABASE_NOT_READ


def _read_leases(subnet_ids) -> tuple:
    """`(counts, sentence, silent)`: what `read_lease_counts` answers, and whether the read failed because kea-dhcp6 itself did not answer
    (`kea_store.kea6_did_not_answer`): the page that asked must not ask the same daemon a second question and wait as long again."""
    try:
        return __kea6.count_lease6_by_subnet(list(subnet_ids)), "", False
    except __store.SAID_WHY as e:
        logger.warning(f"IPv6 lease counts not read: {e}")
        return None, e.sentence, __store.kea6_did_not_answer(e)
    except pymysql.err.MySQLError as e:
        logger.error(f"IPv6 lease counts not read: {e}")
        return None, DATABASE_NOT_READ, False
    except Exception as e:
        logger.error(f"IPv6 lease counts not read: {e}")
        return None, "", False


def read_lease_counts(subnet_ids) -> tuple:
    """`({subnet id: {"IA_NA": n, "IA_TA": n, "IA_PD": n}}, "")` from ONE read of the current IPv6 leases of exactly those subnets, or
    `(None, sentence)` when they could not be read (the sentence is "" where the store gave none)."""
    counts, why, _silent = _read_leases(subnet_ids)
    return counts, why


def read_reserved_counts(subnet_ids) -> tuple:
    """(Q277) `({subnet id: clients with a reservation there}, "")` from ONE read of the IPv6 reservations of exactly those subnets,
    wherever kea-dhcp6 keeps them, or `(None, sentence)` when they could not be read. A database reservation the configuration file
    also holds is counted once."""
    wanted = [subnet_id for subnet_id in subnet_ids if isinstance(subnet_id, int) and not isinstance(subnet_id, bool)]
    try:
        # (Q278) a count: every reservation or none (`complete`), so the figure is Not read. where the file's part was not read
        rows = __store.reservations6(scope=__store.Scope.of(wanted), complete=True).rows
    except __store.SAID_WHY as e:
        logger.warning(f"IPv6 reservation counts not read: {e}")
        return None, e.sentence
    except pymysql.err.MySQLError as e:
        # (Q278, BZ14) a wrong `[kea6_db]` password is the driver's error: it said nothing and now says why
        logger.error(f"IPv6 reservation counts not read: {e}")
        return None, DATABASE_NOT_READ
    except Exception as e:
        logger.error(f"IPv6 reservation counts not read: {e}")
        return None, ""
    out = dict.fromkeys(wanted, 0)
    for row in rows:
        if not row["shadowed"] and row["subnet_id"] in out:
            out[row["subnet_id"]] += 1
    return out, ""


def read_counts(subnet_ids) -> tuple:
    """(Q278, BZ19 item 11) The two reads of every IPv6 page, in one place: `(counts, active_why, reserved_counts, reserved_why, silent)`. When the
    lease read got no answer from kea-dhcp6 itself the reservation read is NOT made (it would ask the same daemon and wait as long again): its
    figure is None with the lease read's sentence, and `silent` is True so the caller leaves its other reads of the daemon out as well. Every
    other combination reads as it always did."""
    counts, active_why, silent = _read_leases(subnet_ids)
    if silent:
        return counts, active_why, None, active_why, True
    reserved_counts, reserved_why = read_reserved_counts(subnet_ids)
    return counts, active_why, reserved_counts, reserved_why, False


def read_pool_use(subnet_ids) -> dict:
    """(Q278) `{subnet id: {"na": capacity or None, "pd": capacity or None, "na_used": n, "pd_used": n}}` from ONE `kea_store.pool6_use` of exactly
    those subnets (only a subnet with a finite pool is in it), or `{}` with ONE warning where the read was refused: a use that was not read has
    no figure and the count figures are unaffected."""
    wanted = [subnet_id for subnet_id in subnet_ids if isinstance(subnet_id, int) and not isinstance(subnet_id, bool)]
    if not wanted:
        return {}
    try:
        return __store.pool6_use(scope=__store.Scope.of(wanted))
    except __store.SAID_WHY as e:
        logger.warning(f"IPv6 pool use not read: {e}")
    except Exception as e:
        logger.warning(f"IPv6 pool use not read: {type(e).__name__}")
    return {}


def subnet6_cards(visible: dict) -> list:
    """One card per subnet of `visible` ({id: info}, the caller's own map): `id`, `name`, `cidr`, `paired_v4_id`, `active` (the number of
    current leases of every type, or None) and `reserved` (or None). `active_why` / `reserved_why` (the store's sentence) are present only
    where their figure is None and the store gave one, so a card of figures that were read has the keys it always had.

    (Q278) A card of a subnet with a FINITE pool also has `na_capacity`, `na_used`, `na_pct` and/or `pd_capacity`, `pd_used`, `pd_pct`: the keys
    of a kind are there only when the subnet has a finite pool of that kind (`pools6`), from ONE `kea_store.pool6_use` over the visible subnets."""
    counts, active_why, reserved_counts, why, silent = read_counts(visible)
    use = {} if silent else read_pool_use(visible)
    cards = []
    for subnet_id, info in visible.items():
        reserved = None if reserved_counts is None else reserved_counts.get(subnet_id, 0)
        card = {
            "id": subnet_id,
            "name": info["name"],
            "cidr": info["cidr"],
            "paired_v4_id": paired_v4_id(subnet_id),
            "active": None if counts is None else sum(counts.get(subnet_id, {}).values()),
            "reserved": reserved,
        }
        if counts is None and active_why:
            card["active_why"] = active_why
        if reserved is None and why:
            card["reserved_why"] = why
        for kind in ("na", "pd"):
            capacity = use.get(subnet_id, {}).get(kind)
            if capacity:
                used = use[subnet_id][f"{kind}_used"]
                card[f"{kind}_capacity"] = capacity
                card[f"{kind}_used"] = used
                card[f"{kind}_pct"] = __pools6.percent(used, capacity)
        cards.append(card)
    return cards


def totals(cards: list) -> dict:
    """The sums over a list of cards. A total of figures one of which was not read is not read."""

    def total(key):
        if any(c[key] is None for c in cards):
            return None, next((c[f"{key}_why"] for c in cards if c[key] is None and c.get(f"{key}_why")), "")
        return sum(c[key] for c in cards), ""

    active, active_why = total("active")
    reserved, reserved_why = total("reserved")
    out = {"active": active, "reserved": reserved, "subnet_count": len(cards)}
    if active_why:
        out["active_why"] = active_why
    if reserved_why:
        out["reserved_why"] = reserved_why
    return out

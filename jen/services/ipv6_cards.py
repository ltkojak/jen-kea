"""
jen/services/ipv6_cards.py
──────────────────────────
(Q276) The IPv6 figures the dashboard, the Subnets page and `/metrics` print for a set of IPv6 subnets, from ONE lease read.

A count that could not be read is `None` with the store's sentence beside it, never a zero: the page prints "Not read" (the sentence as its
title) where the figure would be. The reserved figure is the reservation half's, from ONE read of the reservations (Q277: it was one
read per subnet, of Kea's tables only): it is `None` where they could not be read, while the lease figure is still shown.
"""

import logging

import jen.services.kea6 as __kea6
import jen.services.kea_store as __store
from jen.services.access import paired_v4_id

logger = logging.getLogger(__name__)


def read_lease_counts(subnet_ids) -> tuple:
    """`({subnet id: {"IA_NA": n, "IA_TA": n, "IA_PD": n}}, "")` from ONE read of the current IPv6 leases of exactly those subnets, or
    `(None, sentence)` when they could not be read (the sentence is "" where the store gave none)."""
    try:
        return __kea6.count_lease6_by_subnet(list(subnet_ids)), ""
    except __store.SAID_WHY as e:
        logger.warning(f"IPv6 lease counts not read: {e}")
        return None, e.sentence
    except Exception as e:
        logger.error(f"IPv6 lease counts not read: {e}")
        return None, ""


def read_reserved_counts(subnet_ids) -> tuple:
    """(Q277) `({subnet id: clients with a reservation there}, "")` from ONE read of the IPv6 reservations of exactly those subnets,
    wherever kea-dhcp6 keeps them, or `(None, sentence)` when they could not be read. A database reservation the configuration file
    also holds is counted once."""
    wanted = [subnet_id for subnet_id in subnet_ids if isinstance(subnet_id, int) and not isinstance(subnet_id, bool)]
    try:
        rows = __store.reservations6(scope=__store.Scope.of(wanted)).rows
    except __store.SAID_WHY as e:
        logger.warning(f"IPv6 reservation counts not read: {e}")
        return None, e.sentence
    except Exception as e:
        logger.error(f"IPv6 reservation counts not read: {e}")
        return None, ""
    out = dict.fromkeys(wanted, 0)
    for row in rows:
        if not row["shadowed"] and row["subnet_id"] in out:
            out[row["subnet_id"]] += 1
    return out, ""


def subnet6_cards(visible: dict) -> list:
    """One card per subnet of `visible` ({id: info}, the caller's own map): `id`, `name`, `cidr`, `paired_v4_id`, `active` (the number of
    current leases of every type, or None) and `reserved` (or None). `active_why` / `reserved_why` (the store's sentence) are present only
    where their figure is None and the store gave one, so a card of figures that were read has the keys it always had."""
    counts, active_why = read_lease_counts(visible)
    reserved_counts, why = read_reserved_counts(visible)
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

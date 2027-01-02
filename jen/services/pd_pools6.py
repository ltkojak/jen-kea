"""
jen/services/pd_pools6.py
─────────────────────────
(Q280) The prefix-delegation pools of an IPv6 subnet as the pages take them: rows of text in a form, checked here BEFORE Kea is asked, and the
`pd-pools` entries `kea_config_edit.set_pd_pools6` writes. Pure: no Flask, no Kea, no database.

A row has five fields: `prefix`, `prefix_len`, `delegated_len` and, optionally, `excluded_prefix` and `excluded_len`. A row with every field
empty is not a row (the page keeps one empty row to add with). Kea's own `kea-dhcp6 -t` is the final judge of a configuration; this checks
what Jen can say in a sentence: the prefix is a network address of its length, the delegated length is not shorter than the pool's and is at
most 128, an excluded prefix lies inside the FIRST delegated prefix of the pool (`prefix/delegated-len`, Kea's own rule) and is longer than the
delegated length, and no two pools of one subnet overlap.
"""

import ipaddress

from jen.services.text import whole

#: A subnet's form carries at most this many PD pool rows.
MAX_ROWS = 100

#: The form fields of a row, in the order a row reads.
FIELDS = ("prefix", "prefix_len", "delegated_len", "excluded_prefix", "excluded_len")

#: The form's field names: each is posted once per row, so `getlist` returns the rows column by column.
FORM_NAMES = {name: f"pd_{name}" for name in FIELDS}

#: Posted by a page that shows the rows: the rows are the subnet's whole list. A post without it leaves the PD pools as they are.
PRESENT = "pd_rows_present"


def _every_row(form) -> list:
    """The rows of a submitted form, the empty ones too. A column shorter than the others is read as empty text for the missing rows."""
    columns = {name: [str(v).strip() for v in form.getlist(FORM_NAMES[name])] for name in FIELDS}
    count = max((len(c) for c in columns.values()), default=0)
    return [{name: (columns[name][i] if i < len(columns[name]) else "") for name in FIELDS} for i in range(count)]


def rows_from_form(form) -> list:
    """The rows of a submitted form, each a dict of the five fields as stripped text, empty rows left out."""
    return [row for row in _every_row(form) if any(row.values())]


def opened_as(form, opened) -> list:
    """(Q291, E16) For each row `rows_from_form` returns, the pool of `opened` (the list the page was drawn with, in its order) that row showed, or
    None for a row that was added. A removed row is posted empty, so the rows after it keep their places."""
    return [opened[i] if i < len(opened) else None for i, row in enumerate(_every_row(form)) if any(row.values())]


def _whole(text, low, high):
    number = whole(str(text).strip())
    return number if number is not None and low <= number <= high else None


def _network(prefix, length):
    if "%" in str(prefix):
        return None  # (Q281) a zone id (`fe80::%eth0`) is no part of a prefix: Kea reads `fe80::`, and Jen's record would spell it a third way
    try:
        return ipaddress.IPv6Network(f"{str(prefix).strip()}/{length}", strict=True)
    except ValueError:
        return None


def validate(rows) -> tuple:
    """`(pools, None)` or `(None, sentence)`. `pools` is the list `set_pd_pools6` takes, each `{"prefix", "prefix-len", "delegated-len"}` (the
    prefix as the compressed address) with `excluded-prefix` and `excluded-prefix-len` when the row has them. The sentence names the row by its
    position, counted from 1 over the rows that are not empty."""
    if len(rows) > MAX_ROWS:
        return None, f"A subnet takes at most {MAX_ROWS} prefix delegation pools."
    pools = []
    networks = []
    for position, row in enumerate(rows, start=1):
        where = f"Prefix delegation pool {position}"
        prefix_len = _whole(row.get("prefix_len", ""), 1, 128)
        if not row.get("prefix", "").strip():
            return None, f"{where}: the prefix is required."
        if prefix_len is None:
            return None, f"{where}: the prefix length must be a whole number from 1 to 128."
        network = _network(row["prefix"], prefix_len)
        if network is None:
            return None, (
                f"{where}: {row['prefix'].strip()}/{prefix_len} is not an IPv6 network address "
                "(the prefix must have no bits set beyond its length)."
            )
        delegated = _whole(row.get("delegated_len", ""), 1, 128)
        if delegated is None:
            return None, f"{where}: the delegated length must be a whole number from 1 to 128."
        if delegated < prefix_len:
            return (
                None,
                f"{where}: the delegated length ({delegated}) cannot be shorter than the prefix length ({prefix_len}).",
            )
        entry = {"prefix": str(network.network_address), "prefix-len": prefix_len, "delegated-len": delegated}

        excluded = row.get("excluded_prefix", "").strip()
        excluded_len_text = row.get("excluded_len", "").strip()
        if excluded or excluded_len_text:
            if not excluded or not excluded_len_text:
                return None, f"{where}: an excluded prefix needs both the prefix and its length."
            excluded_len = _whole(excluded_len_text, 1, 128)
            if excluded_len is None:
                return None, f"{where}: the excluded prefix length must be a whole number from 1 to 128."
            if excluded_len <= delegated:
                return None, (
                    f"{where}: the excluded prefix length ({excluded_len}) must be longer than "
                    f"the delegated length ({delegated})."
                )
            excluded_network = _network(excluded, excluded_len)
            if excluded_network is None:
                return None, f"{where}: {excluded}/{excluded_len} is not an IPv6 network address."
            first = ipaddress.IPv6Network((network.network_address, delegated))
            if not excluded_network.subnet_of(first):
                return None, (
                    f"{where}: the excluded prefix {excluded_network} is not inside the first delegated prefix {first} "
                    f"of the pool {network} (Kea takes the excluded prefix out of the first delegated prefix)."
                )
            entry["excluded-prefix"] = str(excluded_network.network_address)
            entry["excluded-prefix-len"] = excluded_len

        for earlier, other in enumerate(networks, start=1):
            if network.overlaps(other):
                return None, f"{where}: {network} overlaps prefix delegation pool {earlier} ({other})."
        networks.append(network)
        pools.append(entry)
    return pools, None


def describe(pools) -> str:
    """One line for a list of pools, for a diff and an audit row: `2001:db8:8000::/48 -> /56`, an excluded prefix after ` excl `."""
    if not pools:
        return "(none)"
    parts = []
    for pool in pools:
        text = f"{pool.get('prefix')}/{pool.get('prefix-len')} to /{pool.get('delegated-len')}"
        if pool.get("excluded-prefix"):
            text += f" excluding {pool['excluded-prefix']}/{pool.get('excluded-prefix-len')}"
        parts.append(text)
    return "; ".join(parts)


def _shown(pd_pools) -> list:
    """The entries of Kea's `pd-pools` that are a row of the page, in their order."""
    return [
        entry
        for entry in (pd_pools if isinstance(pd_pools, list) else [])
        if isinstance(entry, dict) and all(k in entry for k in ("prefix", "prefix-len", "delegated-len"))
    ]


def also_held(pd_pools) -> list:
    """(Q291, E16) For each row of `rows_of`, what its pool holds beside the row's fields, in words ("" for nothing)."""
    from jen.services.kea_classes import PD_POOL_FIELDS, also_holds

    return [also_holds(entry, PD_POOL_FIELDS) for entry in _shown(pd_pools)]


def rows_of(pd_pools) -> list:
    """The page's rows for a subnet's `pd-pools` as Kea has them (entries that are not dicts, or lack the three identity keys, are left out:
    they are shown by `skipped`). Each row is the dict `rows_from_form` makes."""
    rows = []
    for entry in _shown(pd_pools):
        rows.append(
            {
                "prefix": str(entry["prefix"]),
                "prefix_len": str(entry["prefix-len"]),
                "delegated_len": str(entry["delegated-len"]),
                "excluded_prefix": str(entry.get("excluded-prefix") or ""),
                "excluded_len": str(entry.get("excluded-prefix-len") or ""),
            }
        )
    return rows


def skipped(pd_pools) -> int:
    """How many entries of Kea's `pd-pools` `rows_of` cannot show. A page that cannot show one does not offer to replace the list."""
    if not isinstance(pd_pools, list):
        return 0
    return len(pd_pools) - len(rows_of(pd_pools))


def same(left, right) -> bool:
    """True when two lists of pools (as `validate` makes them, or as Kea has them) are the same pools in the same order, comparing the prefix as an
    address."""

    def key(pool):
        try:
            excluded = pool.get("excluded-prefix")
            return (
                str(ipaddress.IPv6Address(str(pool.get("prefix")).strip())),
                int(pool.get("prefix-len")),
                int(pool.get("delegated-len")),
                str(ipaddress.IPv6Address(str(excluded).strip())) if excluded else "",
                int(pool.get("excluded-prefix-len") or 0),
            )
        except (ValueError, TypeError):
            return ("?", repr(pool))

    return [key(p) for p in left or []] == [key(p) for p in right or []]

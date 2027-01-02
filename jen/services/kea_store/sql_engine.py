"""
jen/services/kea_store/sql_engine.py
────────────────────────────────────
Q261 (a step toward 7.3.0-beta.1) - the reads of Kea's leases from Kea's MySQL database, moved here from the modules that wrote them.

Each function is ONE statement that was at a call site, with its text unchanged, and returns what the cursor returned there: the move changes where
a read is written, never what it answers (`tests/test_q259.py` is the record of every answer). The functions are statement-shaped on purpose; folding
them into fewer, wider ones changes SQL text, and that is the work of the release that adds a second engine.

Only `jen.services.kea_store` calls this module. A driver's error leaves here as it is: the callers that judge a failure by its type keep doing so.
"""

import contextlib

from jen.models import db as _db
from jen.services.leases_sql import ACTIVE_LEASE4, ACTIVE_LEASE6, NOT_ACTIVE_LEASE4, active_lease4


def restrict(where: list, params: list, scope, alias: str = "l", column: str = "subnet_id"):
    """`access.add_subnet_restriction` for a `Scope`: nothing for every subnet, `1=0` for the scope of no subnet, else `alias.column IN (...)` with the
    ids in ascending order. `tests/test_kea_store.py` holds the two equal for every kind of account."""
    if not scope.every_subnet:
        ids = sorted(scope.subnets)
        if not ids:
            where.append("1=0")
        else:
            placeholders = ",".join(["%s"] * len(ids))
            where.append(f"{alias}.{column} IN ({placeholders})")
            params.extend(ids)
    return where, params


def active_subnet_of_mac(mac_hex: str):
    """From `client_subject.client_subnet_for_mac`: the subnet of the newest current lease of a hardware address."""
    with _db.kea_db() as db, db.cursor() as cur:
        cur.execute(
            f"SELECT subnet_id FROM lease4 WHERE HEX(hwaddr)=%s AND {ACTIVE_LEASE4} "  # nosec B608 - a fixed constant
            "ORDER BY expire DESC LIMIT 1",
            (mac_hex,),
        )
        return cur.fetchone()


def active_leases_of_mac(mac_hex: str) -> list:
    """From `client_subject.load_leases4`, the hardware-address form: every current lease of it, newest first."""
    with _db.kea_db() as db, db.cursor() as cur:
        cur.execute(
            "SELECT inet_ntoa(address) AS ip, subnet_id, IFNULL(hostname,'') AS hostname, expire, "
            "valid_lifetime, HEX(client_id) AS client_id, user_context "
            f"FROM lease4 WHERE HEX(hwaddr)=%s AND {ACTIVE_LEASE4} ORDER BY expire DESC",  # nosec B608 - a fixed constant
            (mac_hex,),
        )
        return list(cur.fetchall())


#: (Q272) how many hardware addresses one statement of `active_leases_of_macs` names
MACS_PER_STATEMENT = 500


def active_leases_of_macs(mac_hexes) -> dict:
    """(Q272) `active_leases_of_mac` for several hardware addresses (hex in capitals), one statement for every `MACS_PER_STATEMENT` of them:
    `{hex: [rows, newest first]}`. A plugin that follows hundreds of clients asked once for each, and each was a scan of the table."""
    out: dict = {}
    with _db.kea_db() as db, db.cursor() as cur:
        for start in range(0, len(mac_hexes), MACS_PER_STATEMENT):
            part = list(mac_hexes[start : start + MACS_PER_STATEMENT])
            marks = ",".join(["%s"] * len(part))
            cur.execute(
                "SELECT HEX(hwaddr) AS mac_hex, inet_ntoa(address) AS ip, subnet_id, IFNULL(hostname,'') AS hostname, expire, "
                "valid_lifetime, HEX(client_id) AS client_id, user_context "
                f"FROM lease4 WHERE HEX(hwaddr) IN ({marks}) AND {ACTIVE_LEASE4} ORDER BY expire DESC",  # nosec B608 - a fixed constant and %s placeholders
                part,
            )
            for row in cur.fetchall():
                out.setdefault(row.pop("mac_hex"), []).append(row)
    return out


def active_leases_at(ip: str) -> list:
    """From `client_subject.load_leases4`, the address form: the current lease at this address."""
    with _db.kea_db() as db, db.cursor() as cur:
        cur.execute(
            "SELECT inet_ntoa(address) AS ip, subnet_id, IFNULL(hostname,'') AS hostname, expire, "
            "valid_lifetime, HEX(client_id) AS client_id, user_context "
            f"FROM lease4 WHERE address=inet_aton(%s) AND {ACTIVE_LEASE4}",  # nosec B608 - a fixed constant
            (ip,),
        )
        return list(cur.fetchall())


def active_holder_hex(ip: str):
    """From `client_subject.mac_from_ip`: the hardware address (hex) of the current lease at this address."""
    with _db.kea_db() as db, db.cursor() as cur:
        cur.execute(
            f"SELECT HEX(hwaddr) AS mac_hex FROM lease4 WHERE address=inet_aton(%s) AND {ACTIVE_LEASE4}",  # nosec B608 - a fixed constant
            (ip,),
        )
        return cur.fetchone()


def active_leases_named(hostname: str) -> list:
    """From `client_subject.macs_for_hostname`: the hardware address (hex) and subnet of every current lease with this hostname."""
    with _db.kea_db() as db, db.cursor() as cur:
        cur.execute(
            f"SELECT HEX(hwaddr) AS h, subnet_id FROM lease4 WHERE hostname=%s AND {ACTIVE_LEASE4}",  # nosec B608 - a fixed constant
            (hostname,),
        )
        return cur.fetchall()


def active_count_in_range(subnet_id: int, first: int, last: int) -> int:
    """From `explain_context.pool_used`: how many current leases of a subnet lie from `first` to `last` (addresses as numbers)."""
    with _db.kea_db() as db, db.cursor() as cur:
        cur.execute(
            f"SELECT COUNT(*) AS n FROM lease4 WHERE subnet_id=%s AND {ACTIVE_LEASE4} "  # nosec B608 - a fixed constant
            "AND address BETWEEN %s AND %s",
            (subnet_id, first, last),
        )
        return int(cur.fetchone()["n"])


def active_lease_at(ip: str):
    """From `explain_context.holder_of`: the hardware address (hex), expiry and subnet of the current lease at this address."""
    with _db.kea_db() as db, db.cursor() as cur:
        cur.execute(
            "SELECT HEX(hwaddr) AS mac_hex, expire, subnet_id FROM lease4 "
            f"WHERE address=INET_ATON(%s) AND {ACTIVE_LEASE4} LIMIT 1",  # nosec B608 - a fixed constant
            (ip,),
        )
        return cur.fetchone()


def active_hostname_at(ip: str):
    """From `fingerprint.client_hostname`: the hostname of the current lease at this address."""
    with _db.kea_db() as db, db.cursor() as cur:
        cur.execute(
            f"SELECT hostname FROM lease4 WHERE inet_ntoa(address)=%s AND {ACTIVE_LEASE4} ORDER BY expire DESC LIMIT 1",  # nosec B608 - a fixed constant
            (ip,),
        )
        return cur.fetchone()


def declined_leases(limit: int) -> list:
    """From `client_problems._declined_rows`: leases in state 1 whose expiry is ahead, newest first."""
    with _db.kea_db() as db, db.cursor() as cur:
        cur.execute(
            "SELECT INET_NTOA(address) AS ip, HEX(hwaddr) AS mac_hex, subnet_id FROM lease4 "
            "WHERE state=1 AND expire > NOW() ORDER BY expire DESC LIMIT %s",
            (limit,),
        )
        return list(cur.fetchall())


def lease_expiries(addresses: tuple) -> list:
    """From `client_problems._lease_expiries`: the address and expiry (epoch seconds) of the lease rows at these addresses (numbers), in any state."""
    marks = ",".join(["%s"] * len(addresses))
    with _db.kea_db() as db, db.cursor() as cur:
        cur.execute(
            f"SELECT INET_NTOA(address) AS ip, UNIX_TIMESTAMP(expire) AS ts FROM lease4 WHERE address IN ({marks})",  # nosec B608 - %s placeholders only
            tuple(addresses),
        )
        return cur.fetchall()


def recent_active_leases(limit: int, scope) -> list:
    """From `setup_wizard.recent_leases`: the `limit` most recently obtained current leases of the scope's subnets."""
    with _db.kea_db() as conn:
        where, params = restrict([active_lease4("l")], [], scope, "l", "subnet_id")
        with conn.cursor() as cur:
            cur.execute(
                f"""
                    SELECT inet_ntoa(l.address) AS ip, l.hostname,
                           HEX(l.hwaddr) AS mac_hex, l.subnet_id,
                           (l.expire - INTERVAL l.valid_lifetime SECOND) AS obtained
                    FROM lease4 l
                    WHERE {" AND ".join(where)}
                    ORDER BY (l.expire - INTERVAL l.valid_lifetime SECOND) DESC
                    LIMIT %s
                    """,  # nosec B608 - the clause is `restrict`'s own text with %s placeholders, and a fixed constant
                (*params, limit),
            )
            return cur.fetchall()


# ── Q262: the lease statements of the routes, and the two lease tables of IPv6 ─────────────────────────────────────────────────────────────────

#: "expires within the hour": the condition the Leases page's summary counts with, on the one clock every connection runs in (UTC).
EXPIRING_SOON = "l.expire <= NOW() + INTERVAL 1 HOUR"

#: The sort keys of the Leases page and the expression each orders by.
LEASE_SORTS = {
    "ip": "l.address",
    "hostname": "COALESCE(l.hostname, '')",  # (Q205 AU10: NULL and an empty name sort together)
    "mac": "l.hwaddr",
    "subnet": "l.subnet_id",
    "obtained": "(l.expire - INTERVAL l.valid_lifetime SECOND)",
    "expires": "l.expire",
}


def active_counts(subnet_ids) -> dict:
    """From the per-subnet loops of `api_v1_subnets`, `api_stats`, `/metrics`, Reports, the Subnets page, the subnet delete check and About:
    `{subnet_id: count}` of current leases, one statement per subnet on one connection."""
    out = {}
    with _db.kea_db() as db, db.cursor() as cur:
        for subnet_id in subnet_ids:
            cur.execute(
                f"SELECT COUNT(*) as cnt FROM lease4 WHERE {ACTIVE_LEASE4} AND subnet_id=%s",  # nosec B608 - a fixed constant
                (subnet_id,),
            )
            out[subnet_id] = cur.fetchone()["cnt"]
    return out


def pool_use(subnet_id, pools) -> int:
    """`pools.consumption` on a connection of the door's own: the current leases of a subnet inside the union of its pools. The statement is that
    function's (the alert loop still hands it a cursor of its own)."""
    from jen.services import pools as _pools

    with _db.kea_db() as db, db.cursor() as cur:
        return _pools.consumption(cur, subnet_id, pools)


def leases_for_api(subnet_id, mac_like: str, hostname_like: str, limit: int, scope) -> list:
    """From `api_v1_leases`: current leases of the scope's subnets, optionally of one subnet, by part of a hardware address or of a hostname,
    newest expiry first."""
    with _db.kea_db() as db, db.cursor() as cur:
        where = [active_lease4("l")]
        params = []
        where, params = restrict(where, params, scope, "l", "subnet_id")
        if subnet_id is not None:
            where.append("l.subnet_id=%s")
            params.append(subnet_id)
        if mac_like:
            where.append("HEX(l.hwaddr) LIKE %s")
            params.append("%" + mac_like + "%")
        if hostname_like:
            where.append("l.hostname LIKE %s")
            params.append("%" + hostname_like + "%")
        cur.execute(
            "SELECT inet_ntoa(l.address) AS ip, l.hostname, HEX(l.hwaddr) AS mac_hex, "
            "l.subnet_id, (l.expire - INTERVAL l.valid_lifetime SECOND) AS obtained, "
            "l.expire AS expires, l.valid_lifetime "
            "FROM lease4 l WHERE " + " AND ".join(where) + " ORDER BY l.expire DESC LIMIT %s",  # nosec B608 - fixed fragments and %s placeholders
            params + [limit],
        )
        return cur.fetchall()


def newest_lease_of_mac(mac_hex: str):
    """From `api_v1_lease_by_mac`: the newest lease row of a hardware address, in any state."""
    with _db.kea_db() as db, db.cursor() as cur:
        cur.execute(
            "SELECT inet_ntoa(l.address) AS ip, l.hostname, HEX(l.hwaddr) AS mac_hex, "
            "l.subnet_id, (l.expire - INTERVAL l.valid_lifetime SECOND) AS obtained, "
            "l.expire AS expires, l.valid_lifetime, l.state "
            "FROM lease4 l WHERE HEX(l.hwaddr)=%s ORDER BY l.expire DESC LIMIT 1",
            (mac_hex,),
        )
        return cur.fetchone()


def newest_lease_of_device(mac_hex: str):
    """From `api_v1_device_by_mac`: the newest lease row of a device's hardware address, in any state."""
    with _db.kea_db() as kdb, kdb.cursor() as kcur:
        kcur.execute(
            "SELECT inet_ntoa(address) AS ip, hostname, state, subnet_id, "
            "(expire - INTERVAL valid_lifetime SECOND) AS obtained, expire AS expires "
            "FROM lease4 WHERE HEX(hwaddr)=%s ORDER BY expire DESC LIMIT 1",
            (mac_hex,),
        )
        return kcur.fetchone()


def recent_active_leases_since(window_seconds: int, scope) -> list:
    """From the dashboard and its recent-leases widget: the 50 most recently obtained current leases of the scope's subnets, obtained inside the
    window."""
    with _db.kea_db() as db:
        where, params = (
            [
                active_lease4("l"),
                "(l.expire - INTERVAL l.valid_lifetime SECOND) > (NOW() - INTERVAL %s SECOND)",
            ],
            [window_seconds],
        )
        where, params = restrict(where, params, scope, "l", "subnet_id")
        with db.cursor() as cur:
            cur.execute(
                f"""
                    SELECT inet_ntoa(l.address) AS ip, l.hostname,
                           HEX(l.hwaddr) AS mac_hex, l.subnet_id,
                           (l.expire - INTERVAL l.valid_lifetime SECOND) AS obtained
                    FROM lease4 l
                    WHERE {" AND ".join(where)}
                    ORDER BY (l.expire - INTERVAL l.valid_lifetime SECOND) DESC
                    LIMIT 50
                """,  # nosec B608 - fixed fragments, `restrict`'s clause and %s placeholders
                params,
            )
            return cur.fetchall()


def active_named_leases(scope) -> list:
    """From `ddns._reconcile_rows`: the address and hostname of every current lease that has a hostname, of the scope's subnets, by address."""
    with _db.kea_db() as db, db.cursor() as cur:
        where, params = [active_lease4("l"), "l.hostname != ''"], []
        where, params = restrict(where, params, scope, "l", "subnet_id")
        cur.execute(
            f"SELECT inet_ntoa(l.address) AS ip, l.hostname FROM lease4 l WHERE {' AND '.join(where)} ORDER BY l.address",  # nosec B608 - fixed fragments and %s placeholders
            params,
        )
        return cur.fetchall()


def not_active_lease_names() -> list:
    """From `ddns._reconcile_rows`: the subnet and hostname of every lease row that is not current and has a hostname."""
    with _db.kea_db() as db, db.cursor() as cur:
        cur.execute(
            f"SELECT DISTINCT subnet_id, hostname FROM lease4 WHERE {NOT_ACTIVE_LEASE4} AND hostname != ''"  # nosec B608 - a fixed constant
        )
        return cur.fetchall()


def leased_addresses_between(first: int, last: int) -> list:
    """From `reservations._next_free_address`: the addresses (numbers) from `first` to `last` that a lease row not past its expiry holds, in any
    state. (Q265, BO10) A lease that never expires is one of them: Kea writes its `expire` as the moment it was renewed, which is always past, and
    Use next free offered its address."""
    with _db.kea_db() as db, db.cursor() as cur:
        cur.execute(
            "SELECT address FROM lease4 WHERE address BETWEEN %s AND %s AND (expire > NOW() OR valid_lifetime = 4294967295)",
            (first, last),
        )
        return cur.fetchall()


def lease_page(query, scope):
    """From the Leases page: the count of the filtered set, how many of it expire within the hour, and the page of rows. `query` is a
    `model.LeaseQuery`; the three statements are the page's own, built in the order it built them."""
    from jen.services.kea_store.model import LeasePage

    with _db.kea_db() as db, db.cursor() as cur:
        where = []
        params = []
        if not query.show_expired:
            where.append(active_lease4("l"))
        if query.subnet_id is not None:
            where.append("l.subnet_id=%s")
            params.append(query.subnet_id)
        else:
            where, params = restrict(where, params, scope, "l", "subnet_id")
        if query.minutes is not None:
            where.append("FROM_UNIXTIME(l.expire) >= DATE_SUB(NOW(), INTERVAL %s MINUTE)")
            params.append(query.minutes)
        if query.search:
            where.append("(inet_ntoa(l.address) LIKE %s OR l.hostname LIKE %s OR HEX(l.hwaddr) LIKE %s)")
            s = f"%{query.search}%"
            params += [s, s, s.replace(":", "")]
        if query.expiring:
            where.append(EXPIRING_SOON)
        for condition, values in query.conditions:
            where.append(condition)
            params += list(values)
        where_str = " AND ".join(where) if where else "1=1"
        cur.execute(f"SELECT COUNT(*) as cnt FROM lease4 l WHERE {where_str}", params)  # nosec B608 - fixed fragments and %s placeholders
        total = cur.fetchone()["cnt"]
        expiring_soon = 0
        if not query.show_expired and total:
            cur.execute(
                f"SELECT COUNT(*) as cnt FROM lease4 l WHERE {where_str} AND {EXPIRING_SOON}",  # nosec B608 - fixed fragments and %s placeholders
                params,
            )
            expiring_soon = cur.fetchone()["cnt"]
        if query.per_page:
            offset = (query.page - 1) * query.per_page
            limit_clause = f"LIMIT {int(query.per_page)} OFFSET {int(offset)}"
        else:
            limit_clause = ""
        sort_col = LEASE_SORTS[query.sort]
        direction = "desc" if query.desc else "asc"
        cur.execute(
            f"""
                    SELECT inet_ntoa(l.address) AS ip, l.hostname,
                           HEX(l.hwaddr) AS mac_hex, l.subnet_id, l.state,
                           l.expire,
                           (l.expire - INTERVAL l.valid_lifetime SECOND) AS obtained,
                           l.expire AS expires,
                           ({EXPIRING_SOON}) AS expires_soon
                    FROM lease4 l WHERE {where_str}
                    ORDER BY {sort_col} {direction}
                    {limit_clause}
                """,  # nosec B608 - fixed fragments, a key of LEASE_SORTS, two whole numbers and %s placeholders
            params,
        )
        return LeasePage(list(cur.fetchall()), total, expiring_soon)


def delete_stale_leases(scope) -> int:
    """From `leases.delete_stale_leases`: deletes the lease rows of the scope's subnets that Kea has moved out of state 0, and commits. The count."""
    where, params = ["state != 0"], []
    where, params = restrict(where, params, scope, "", "subnet_id")
    # `restrict` prefixes the column with "{alias}.", which is wrong for this unaliased single-table DELETE: strip the "." an empty alias leaves
    where = [w.lstrip(".") for w in where]
    with _db.kea_db() as db:
        with db.cursor() as cur:
            cur.execute(f"DELETE FROM lease4 WHERE {' AND '.join(where)}", params)  # nosec B608 - fixed fragments and %s placeholders
            deleted = cur.rowcount
        db.commit()
    return deleted


def active_lease_to_release(ip: str):
    """From `leases.release_lease` and `bulk_release_leases`: the subnet and hardware address (hex) of the current lease at an address."""
    with _db.kea_db() as db, db.cursor() as cur:
        cur.execute(
            f"SELECT subnet_id, HEX(hwaddr) AS mac_hex, IFNULL(HEX(client_id), '') AS client_id_hex FROM lease4 WHERE inet_ntoa(address)=%s AND {ACTIVE_LEASE4}",  # nosec B608 - a fixed constant
            (ip,),
        )
        return cur.fetchone()


def release_lease(ip: str, skip=()) -> int:  # `skip` is the API engine's (servers of a pair); one database has none
    """From `leases.release_lease` and `bulk_release_leases`: deletes the lease row at an address, and commits. How many rows. (Q266) It used to
    set the row's state to 1, which is Kea's DECLINED: Kea kept the address out of its pool until the old lease ran out, and Jen's own Problems
    page listed it as an address a client had refused. A released lease is a lease that is gone, here as where leases are read from Kea."""
    with _db.kea_db() as db:
        with db.cursor() as cur:
            cur.execute("DELETE FROM lease4 WHERE inet_ntoa(address)=%s", (ip,))
            affected = cur.rowcount
        db.commit()
    return affected


def lease_table_rows() -> int:
    """(Q266) How many rows Kea's lease table holds in `[kea_db]`: what the change of where Jen reads leases asks before it saves "the database".
    A database that cannot be reached, or one with no such table, raises the driver's own error."""
    with _db.kea_db() as db, db.cursor() as cur:
        cur.execute("SELECT COUNT(*) AS cnt FROM lease4")
        return int(cur.fetchone()["cnt"])


def host_table_rows() -> int:
    """(Q268) How many rows the reservation table holds: what the checked change of where reservations are read reports."""
    with _db.kea_db() as db, db.cursor() as cur:
        cur.execute("SELECT COUNT(*) AS cnt FROM hosts")
        return int(cur.fetchone()["cnt"])


def lease_rows_without_hwaddr() -> int:
    """(Q267, BP1) How many rows of the lease table in `[kea_db]` have a NULL hardware address. kea-dhcp4 3.0.5 and 3.2.1 abort when a lease
    command returns such a lease (`lease4-get`, `lease4-get-page`), so the Kea engine asks this before it asks Kea (`api_engine._ask`).
    Kea's own commands write no such row. A database that cannot be reached, or one with no such table, raises the driver's own error."""
    with _db.kea_db() as db, db.cursor() as cur:
        cur.execute("SELECT COUNT(*) AS cnt FROM lease4 WHERE hwaddr IS NULL")
        return int(cur.fetchone()["cnt"])


# ── (Q268) the lease half of the statements that JOIN the two tables, for a holder whose reservations are not read from the table ──────────
# Each has the name and the answer of the function of `api_engine` it stands beside (`kea_store.lease_count_on` and the three next to it
# call whichever engine reads the leases). The joined statements of `Statements` stay as they were, for an install whose reservations are
# all in this database.


def active_count(subnet_id) -> int:
    return active_counts([subnet_id])[subnet_id]


def dynamic_count(subnet_id, reserved_hexes) -> int:
    """The current leases of a subnet whose hardware address is none of `reserved_hexes` (hex, capitals)."""
    with _db.kea_db() as db, db.cursor() as cur:
        cur.execute(
            f"SELECT HEX(hwaddr) AS mac_hex FROM lease4 WHERE {ACTIVE_LEASE4} AND subnet_id=%s",  # nosec B608 - a fixed constant
            (subnet_id,),
        )
        return sum(1 for row in cur.fetchall() if not row["mac_hex"] or row["mac_hex"] not in reserved_hexes)


def active_lease_rows(fresh: bool = False) -> list:
    """Every current lease as the alert loop reads it (`Statements.alerts_check_alerts_1`). The table is always read now."""
    with _db.kea_db() as db, db.cursor() as cur:
        cur.execute(
            "SELECT inet_ntoa(l.address) AS ip, l.hwaddr, IFNULL(l.hostname,'') AS hostname, l.subnet_id "
            f"FROM lease4 l WHERE {active_lease4('l')}"  # nosec B608 - a fixed constant
        )
        return list(cur.fetchall())


def active_lease_rows_with_reserved(reserved, fresh: bool = False) -> list:
    """The same rows with `is_reserved`: 1 when `(subnet id, hardware address as hex in capitals)` is in `reserved`, else 0."""
    out = active_lease_rows()
    for row in out:
        row["is_reserved"] = (
            1 if row["hwaddr"] and (row["subnet_id"], bytes(row["hwaddr"]).hex().upper()) in reserved else 0
        )
    return out


def active_holders() -> dict:
    """`{address: (expire, hardware address as hex in capitals)}` of every current lease: what a list of reservations joins to."""
    with _db.kea_db() as db, db.cursor() as cur:
        cur.execute(
            f"SELECT inet_ntoa(address) AS ip, expire, HEX(hwaddr) AS mac_hex FROM lease4 WHERE {ACTIVE_LEASE4}"  # nosec B608 - a fixed constant
        )
        return {row["ip"]: (row["expire"], row["mac_hex"] or "") for row in cur.fetchall()}


def active_leases_of_subnet(subnet_id) -> list:
    """From the IP map: the address, hostname and hardware address (hex) of every current lease of one subnet."""
    with _db.kea_db() as db, db.cursor() as cur:
        cur.execute(
            f"SELECT inet_ntoa(address) AS ip, hostname, HEX(hwaddr) AS mac_hex FROM lease4 WHERE {ACTIVE_LEASE4} AND subnet_id=%s",  # nosec B608 - a fixed constant
            (subnet_id,),
        )
        return cur.fetchall()


def search_leases(text: str, scope) -> list:
    """From the global search: up to 20 lease rows of the scope's subnets, in any state, whose address, hostname or hardware address holds `text`."""
    s = f"%{text}%"
    s_mac = s.replace(":", "")
    where, params = (
        ["(inet_ntoa(l.address) LIKE %s OR l.hostname LIKE %s OR HEX(l.hwaddr) LIKE %s)"],
        [s, s, s_mac],
    )
    where, params = restrict(where, params, scope, "l", "subnet_id")
    with _db.kea_db() as kdb, kdb.cursor() as cur:
        cur.execute(
            f"""
                            SELECT inet_ntoa(l.address) AS ip,
                                   l.hostname,
                                   HEX(l.hwaddr) AS mac_hex,
                                   l.subnet_id,
                                   l.expire, l.state
                            FROM lease4 l
                            WHERE {" AND ".join(where)}
                            LIMIT 20
                        """,  # nosec B608 - fixed fragments, `restrict`'s clause and %s placeholders
            params,
        )
        return cur.fetchall()


#: (Q276) The moment an IPv6 lease was obtained or last renewed. For a lease that never expires (`valid_lifetime` 4294967295) Kea's row keeps
#: that moment in `expire` itself, as `model.cltt_of_row` says for IPv4: found on a real kea-dhcp6 on MariaDB by the compatibility tests.
OBTAINED6 = "(CASE WHEN valid_lifetime = 4294967295 THEN expire ELSE expire - INTERVAL valid_lifetime SECOND END)"

#: (Q276) The sort keys of the IPv6 Leases list and the expression each orders by. Rows of one key come in address order.
#: (Q277, BY19) The hostname is ordered by the bytes of its upper-cased text, whatever collation the column has: the API engine's key is
#: `upper()` in Python, which is code point order, and MySQL 8's default collation (utf8mb4_0900_ai_ci) puts `_` before `-`, `.`, digits and letters.
LEASE6_SORTS = {
    "type": "lease_type",
    "address": "address",
    "hostname": "CAST(UPPER(COALESCE(hostname, '')) AS BINARY)",
    "duid": "duid",
    "iaid": "iaid",
    "subnet": "subnet_id",
    "obtained": OBTAINED6,
    "expires": "expire",
}
EXPIRING_SOON6 = "expire <= NOW() + INTERVAL 1 HOUR"

_LEASE6_COLUMNS = f"""address, HEX(duid) AS duid_hex, HEX(hwaddr) AS hwaddr_hex,
                       valid_lifetime, expire,
                       {OBTAINED6} AS obtained,
                       subnet_id, pref_lifetime, lease_type, iaid, prefix_len,
                       hostname, state, (expire <= NOW()) AS past_expiry,
                       ({EXPIRING_SOON6}) AS soon"""


def lease6_page(query, scope):
    """(Q276) The IPv6 leases a `model.Lease6Query` selects, from `lease6` in `[kea6_db]`: the conditions `kea6.list_lease6` built until Q276
    (the current-lease predicate, a subnet, a type, a DUID, an address, a search that is a whole address), with the caller's scope in the
    statement. The sort and the cut are in the statement too, except for a search that is a fragment: the address column is binary, so a
    fragment is matched in Python against the text of every row the other conditions leave, and that answer is sorted and cut there."""
    from jen.services.kea_store import lease6 as _rows
    from jen.services.kea_store.model import LeasePage

    where, params = [], []
    if not query.show_expired:
        where.append(ACTIVE_LEASE6)
    if query.subnet_id is not None:
        where.append("subnet_id=%s")
        params.append(query.subnet_id)
    else:
        where, params = restrict(where, params, scope, "lease6", "subnet_id")
    if query.lease_type is not None:
        where.append("lease_type=%s")
        params.append(query.lease_type)
    if query.duid_hex:
        where.append("HEX(duid) = %s")
        params.append(query.duid_hex.replace(":", "").strip().upper())
    if query.address:
        canonical = _rows.whole_address(query.address)
        if canonical is None:
            return LeasePage([], 0, 0)
        where.append("address = INET6_ATON(%s)")
        params.append(canonical)
    fragment = False
    if query.search:
        exact = _rows.whole_address(query.search)
        if exact is not None:
            s = f"%{query.search}%"
            duid_like = s.replace(":", "")
            if duid_like.strip("%"):
                where.append("(address = INET6_ATON(%s) OR hostname LIKE %s OR HEX(duid) LIKE %s)")
                params += [exact, s, duid_like]
            else:
                # (Q277, BY10) `::` is an address and no part of a DUID: with its colons removed nothing is left, and `LIKE '%%'` matches every
                # lease that has a DUID (the API engine's `search_predicate` has the same guard)
                where.append("(address = INET6_ATON(%s) OR hostname LIKE %s)")
                params += [exact, s]
        else:
            fragment = True
    if query.expiring and not query.show_expired:
        where.append(EXPIRING_SOON6)
    where_str = " AND ".join(where) if where else "1=1"
    with _db.kea6_db() as db, db.cursor() as cur:
        if fragment:
            cur.execute(
                f"SELECT {_LEASE6_COLUMNS} FROM lease6 WHERE {where_str} ORDER BY address",  # nosec B608 - fixed fragments, `restrict`'s clause and %s placeholders
                params,
            )
            return _rows.page_of([_rows.row_of_sql(row) for row in cur.fetchall()], query, searched=False)
        cur.execute(f"SELECT COUNT(*) AS cnt FROM lease6 WHERE {where_str}", params)  # nosec B608 - fixed fragments, `restrict`'s clause and %s placeholders
        total = cur.fetchone()["cnt"]
        expiring_soon = 0
        if not query.show_expired and total:
            cur.execute(
                f"SELECT COUNT(*) AS cnt FROM lease6 WHERE {where_str} AND {EXPIRING_SOON6}",  # nosec B608 - fixed fragments, `restrict`'s clause and %s placeholders
                params,
            )
            expiring_soon = cur.fetchone()["cnt"]
        limit_clause = ""
        if query.per_page:
            offset = (max(1, query.page) - 1) * query.per_page
            limit_clause = f"LIMIT {int(query.per_page)} OFFSET {int(offset)}"
        order = f"{LEASE6_SORTS[query.sort]} {'DESC' if query.desc else 'ASC'}"
        if query.sort != "address":
            order += ", address ASC"
        cur.execute(
            f"SELECT {_LEASE6_COLUMNS} FROM lease6 WHERE {where_str} ORDER BY {order} {limit_clause}",  # nosec B608 - fixed fragments, a key of LEASE6_SORTS, two whole numbers and %s placeholders
            params,
        )
        return LeasePage([_rows.row_of_sql(row) for row in cur.fetchall()], total, expiring_soon)


def active_lease6_counts(scope) -> list:
    """From `kea6.count_lease6_by_subnet`: the count of current lease6 rows per subnet and lease type, (Q276) of the scope's subnets."""
    where, params = restrict([ACTIVE_LEASE6], [], scope, "lease6", "subnet_id")
    with _db.kea6_db() as db, db.cursor() as cur:
        cur.execute(
            f"SELECT subnet_id, lease_type, COUNT(*) AS cnt FROM lease6 WHERE {' AND '.join(where)} GROUP BY subnet_id, lease_type",  # nosec B608 - a fixed constant, `restrict`'s clause and %s placeholders
            params,
        )
        return cur.fetchall()


def lease6_to_release(address: str):
    """(Q276) The current lease at an IPv6 address (any spelling of it), or None: what a release reads before it decides."""
    from jen.services.kea_store import lease6 as _rows

    canonical = _rows.whole_address(address)
    if canonical is None:
        return None
    with _db.kea6_db() as db, db.cursor() as cur:
        cur.execute(
            f"SELECT address, subnet_id, lease_type, prefix_len, HEX(duid) AS duid_hex, hostname FROM lease6 WHERE address = INET6_ATON(%s) AND {ACTIVE_LEASE6}",  # nosec B608 - a fixed constant
            (canonical,),
        )
        row = cur.fetchone()
    if not row:
        return None
    return {
        "address": _rows.addr_text(row["address"]),
        "subnet_id": row["subnet_id"],
        "lease_type": row["lease_type"],
        "prefix_len": row["prefix_len"],
        "duid_hex": row["duid_hex"] or "",
        "hostname": row["hostname"] or "",
    }


def release_lease6(
    address: str, skip=()
) -> int:  # `skip` is the API engine's (servers of a pair); one database has none
    """(Q276) Deletes the lease6 row at an address, and commits. How many rows: a released lease is a lease that is gone, as for IPv4."""
    from jen.services.kea_store import lease6 as _rows

    canonical = _rows.whole_address(address)
    if canonical is None:
        return 0
    with _db.kea6_db() as db:
        with db.cursor() as cur:
            cur.execute("DELETE FROM lease6 WHERE address = INET6_ATON(%s)", (canonical,))
            affected = cur.rowcount
        db.commit()
    return affected


# ── Q263: the reservation half, the alert loop's reads, and what was left of the lease tables ────────────────────────────────────────────────
# `Statements` is one connection to Kea's database that can run only the statements below, each moved here from the module named in its
# docstring with its text unchanged. The caller holds it as it held its connection and its cursor (`with kea_store.statements() as db`,
# `db.cursor()`, `fetchone()`, `fetchall()`, `rowcount`, `commit()`), so each statement runs where it ran, in the order it ran, in the
# transaction it ran in. It has no `execute`: a statement that is not here cannot be run through it.


class Statements:
    def __init__(self, conn, cursor=None):
        self._conn = conn
        self._cur = cursor if cursor is not None else conn.cursor()

    @classmethod
    def over(cls, cursor):
        """The named statements on a cursor the caller already holds (a function that is handed a cursor): `cursor` itself when it is one of these
        already. It opens nothing and owns nothing: no `commit`, and closing it is the holder's."""
        return cursor if isinstance(cursor, cls) else cls(None, cursor)

    # the caller's `with db.cursor() as cur:` is this same object
    def cursor(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def fetchone(self):
        return self._cur.fetchone()

    def fetchall(self):
        return self._cur.fetchall()

    @property
    def rowcount(self):
        return self._cur.rowcount

    @property
    def lastrowid(self):
        return self._cur.lastrowid

    def commit(self):
        self._conn.commit()

    def rollback(self):
        self._conn.rollback()

    def close(self):
        self._cur.close()

    def pool_use(self, subnet_id, pools) -> int:
        """`pools.consumption` on this connection (the history snapshot's use of it)."""
        from jen.services import pools as _pools

        return _pools.consumption(self._cur, subnet_id, pools)

    def api_api_v1_subnets_1(self, sid):
        """From `api.api_v1_subnets`."""
        self._cur.execute("SELECT COUNT(*) as cnt FROM hosts WHERE dhcp4_subnet_id=%s", (sid,))

    def api_api_v1_reservations_1(self, where, params, limit):
        """From `api.api_v1_reservations`."""
        self._cur.execute(
            "SELECT inet_ntoa(ipv4_address) AS ip, hostname, "  # nosec B608 - the statement as it was at its call site: the caller's fixed fragments and %s placeholders
            "HEX(dhcp_identifier) AS mac_hex, dhcp4_subnet_id AS subnet_id, dhcp_identifier_type AS id_type "
            "FROM hosts WHERE " + " AND ".join(where) + " ORDER BY ipv4_address LIMIT %s",
            params + [limit],
        )

    def api_api_v1_reservation_create_1(self, ip):
        """From `api.api_v1_reservation_create`."""
        self._cur.execute("SELECT host_id FROM hosts WHERE inet_ntoa(ipv4_address)=%s", (ip,))

    def api_api_v1_reservation_delete_1(self, host_id):
        """From `api.api_v1_reservation_delete`."""
        self._cur.execute(
            "SELECT inet_ntoa(ipv4_address) AS ip, HEX(dhcp_identifier) AS mac_hex, dhcp4_subnet_id AS subnet_id "
            "FROM hosts WHERE host_id=%s",
            (host_id,),
        )

    def dashboard_api_stats_1(self, subnet_id):
        """From `dashboard.api_stats`."""
        self._cur.execute("SELECT COUNT(*) as cnt FROM hosts WHERE dhcp4_subnet_id=%s", (subnet_id,))

    def dashboard_api_stats_2(self, subnet_id):
        """From `dashboard.api_stats`."""
        self._cur.execute(
            f"""
                        SELECT COUNT(*) as cnt FROM lease4 l
                        LEFT JOIN hosts h ON h.dhcp4_subnet_id=l.subnet_id
                            AND h.dhcp_identifier=l.hwaddr AND h.dhcp_identifier_type=0
                        WHERE {active_lease4("l")} AND l.subnet_id=%s AND h.host_id IS NULL
                    """,  # nosec B608 - the statement as it was at its call site: the caller's fixed fragments and %s placeholders
            (subnet_id,),
        )

    def dashboard_api_top_devices_1(self, mac_hex):
        """From `dashboard.api_top_devices`."""
        self._cur.execute(
            "SELECT dhcp4_subnet_id AS subnet_id FROM hosts WHERE HEX(dhcp_identifier)=%s AND dhcp_identifier_type=0 AND dhcp4_subnet_id IS NOT NULL",
            (mac_hex,),
        )

    def dashboard_prometheus_metrics_3(self, subnet_id):
        """From `dashboard.prometheus_metrics`."""
        self._cur.execute("SELECT COUNT(*) as cnt FROM hosts WHERE dhcp4_subnet_id=%s", (subnet_id,))

    def ddns_reconcile_rows_1(self, where, params):
        """From `ddns._reconcile_rows`."""
        self._cur.execute(
            f"SELECT inet_ntoa(ipv4_address) AS ip, hostname FROM hosts WHERE {' AND '.join(where)} ORDER BY ipv4_address",  # nosec B608 - the statement as it was at its call site: the caller's fixed fragments and %s placeholders
            params,
        )

    def devices_devices_1(self, marks, mac_hexes):
        """From `devices.devices`."""
        self._cur.execute(
            f"SELECT host_id, HEX(dhcp_identifier) AS mac_hex, inet_ntoa(ipv4_address) AS ip, dhcp4_subnet_id AS subnet_id "  # nosec B608 - %s placeholders only
            # (Q249) an IPv4 reservation, the rule of the Leases list (`leases.V4_RESERVATION`): an IPv6 reservation's row has no IPv4 subnet id, a global one has 0
            # (Q257) by hardware address: identifier type 0
            f"FROM hosts WHERE HEX(dhcp_identifier) IN ({marks}) AND dhcp_identifier_type=0 AND dhcp4_subnet_id IS NOT NULL ORDER BY host_id",
            mac_hexes,
        )

    def leases_leases_1(self, placeholders, V4_RESERVATION, mac_hexes):
        """From `leases.leases`."""
        self._cur.execute(
            f"SELECT HEX(dhcp_identifier) AS mac_hex, dhcp4_subnet_id AS subnet_id FROM hosts WHERE HEX(dhcp_identifier) IN ({placeholders}) "  # nosec B608 - the statement as it was at its call site: the caller's fixed fragments and %s placeholders
            f"AND {V4_RESERVATION.format(h='')}",
            mac_hexes,
        )

    def leases_release_lease_1(self, V4_RESERVATION, row):
        """From `leases.release_lease`."""
        self._cur.execute(
            f"SELECT dhcp4_subnet_id AS subnet_id FROM hosts WHERE HEX(dhcp_identifier)=%s AND {V4_RESERVATION.format(h='')}",  # nosec B608 - a fixed constant
            (row["mac_hex"] or "",),
        )

    def reserved_subnets_of_client_id(self, client_id_hex):
        """(Q266, BO26) The subnets in which a client identifier has an IPv4 reservation: what a release asks beside `leases_release_lease_1`,
        which asks for the hardware address. Kea gives a client reserved by its identifier the reserved address again, as it does one reserved
        by its hardware address."""
        self._cur.execute(
            "SELECT dhcp4_subnet_id AS subnet_id FROM hosts WHERE HEX(dhcp_identifier)=%s AND dhcp_identifier_type=3 AND dhcp4_subnet_id IS NOT NULL",
            (client_id_hex,),
        )

    def leases_bulk_release_leases_1(self, V4_RESERVATION, row):
        """From `leases.bulk_release_leases`."""
        self._cur.execute(
            f"SELECT dhcp4_subnet_id AS subnet_id FROM hosts WHERE HEX(dhcp_identifier)=%s AND {V4_RESERVATION.format(h='')}",  # nosec B608 - a fixed constant
            (row["mac_hex"] or "",),
        )

    def leases_ipmap_1(self, subnet_filter):
        """From `leases.ipmap`."""
        self._cur.execute(
            "SELECT inet_ntoa(ipv4_address) AS ip, hostname, HEX(dhcp_identifier) AS mac_hex FROM hosts WHERE dhcp4_subnet_id=%s",
            (subnet_filter,),
        )

    def reservations_dns_and_notes_by_host_1(self, marks, host_ids):
        """From `reservations._dns_and_notes_by_host`."""
        self._cur.execute(
            f"SELECT host_id, formatted_value FROM dhcp4_options WHERE host_id IN ({marks}) AND code=6 AND COALESCE(NULLIF(space, ''), 'dhcp4')='dhcp4' AND REPLACE(REPLACE(COALESCE(client_classes, ''), ' ', ''), '[]', '')='' ORDER BY option_id",  # nosec B608 - %s placeholders only
            list(host_ids),
        )

    def reservations_reservations_1(self, sort_col, direction, limit_clause, where, params):
        """From `reservations.reservations`."""
        # (Q291) Rows its order leaves equal come by address, then by identifier, as the two readers of Kea give them (`host_rows._by_address`):
        # without that the database may give them in another order at every read, and a page of the list with them.
        self._cur.execute(
            f"""
                        SELECT h.host_id, inet_ntoa(h.ipv4_address) AS ip,
                               h.hostname, HEX(h.dhcp_identifier) AS mac_hex,
                               h.dhcp4_subnet_id AS subnet_id, h.dhcp_identifier_type AS id_type,
                               l.expire AS lease_expire, HEX(l.hwaddr) AS lease_mac_hex
                        FROM hosts h
                        LEFT JOIN lease4 l ON l.address = h.ipv4_address
                            AND {active_lease4("l")}
                        WHERE {" AND ".join(where)}
                        ORDER BY {sort_col} {direction}, h.ipv4_address, h.dhcp_identifier
                        {limit_clause}
                    """,  # nosec B608 - the statement as it was at its call site: the caller's fixed fragments and %s placeholders
            params,
        )

    def reservations_reservations_2(self, where, params):
        """From `reservations.reservations`."""
        self._cur.execute(f"SELECT COUNT(*) as cnt FROM hosts h WHERE {' AND '.join(where)}", params)  # nosec B608 - the statement as it was at its call site: the caller's fixed fragments and %s placeholders

    def reservations_next_free_address_1(self, first, last):
        """From `reservations._next_free_address`."""
        self._cur.execute("SELECT ipv4_address FROM hosts WHERE ipv4_address BETWEEN %s AND %s", (first, last))

    def reservations_add_reservation_post_1(self, ip):
        """From `reservations.add_reservation_post`."""
        self._cur.execute("SELECT host_id FROM hosts WHERE inet_ntoa(ipv4_address)=%s", (ip,))

    def reservations_edit_reservation_1(self, host_id):
        """From `reservations.edit_reservation`."""
        self._cur.execute(
            "SELECT formatted_value FROM dhcp4_options WHERE host_id=%s AND code=6 AND COALESCE(NULLIF(space, ''), 'dhcp4')='dhcp4' AND REPLACE(REPLACE(COALESCE(client_classes, ''), ' ', ''), '[]', '')=''",
            (host_id,),
        )

    def reservation_dns_entries(self, host_id):
        """(Q291, A5-4) Every option 6 of dhcp4 of one reservation, the ones for named classes too: what the edit form's field cannot draw."""
        self._cur.execute(
            "SELECT formatted_value, client_classes FROM dhcp4_options WHERE host_id=%s AND code=6 AND COALESCE(NULLIF(space, ''), 'dhcp4')='dhcp4' ORDER BY option_id",
            (host_id,),
        )

    def reservations_host_present_1(self, host_id):
        """From `reservations._host_present`."""
        self._cur.execute("SELECT 1 AS present FROM hosts WHERE host_id=%s", (host_id,))

    def reservations_reservation_present_1(self, subnet_id, ip):
        """From `reservations._reservation_present`."""
        self._cur.execute(
            "SELECT 1 AS present FROM hosts WHERE dhcp4_subnet_id=%s AND inet_ntoa(ipv4_address)=%s LIMIT 1",
            (subnet_id, ip),
        )

    def reservations_edit_reservation_post_1(self, host):
        """From `reservations.edit_reservation_post`."""
        self._cur.execute(
            "SELECT host_id FROM hosts WHERE dhcp4_subnet_id=%s AND inet_ntoa(ipv4_address)=%s",
            (host["subnet_id"], host["ip"]),
        )

    def reservations_edit_reservation_post_2(self, host_id):
        """From `reservations.edit_reservation_post`."""
        self._cur.execute(
            "SELECT formatted_value FROM dhcp4_options WHERE host_id=%s AND code=6 AND COALESCE(NULLIF(space, ''), 'dhcp4')='dhcp4' AND REPLACE(REPLACE(COALESCE(client_classes, ''), ' ', ''), '[]', '')='' ORDER BY option_id LIMIT 1",
            (host_id,),
        )

    def reservations_delete_reservation_1(self, host_id):
        """From `reservations.delete_reservation`."""
        self._cur.execute(
            "SELECT inet_ntoa(ipv4_address) AS ip, HEX(dhcp_identifier) AS mac_hex, dhcp4_subnet_id AS subnet_id FROM hosts WHERE host_id=%s",
            (host_id,),
        )

    def reservation_by_key(self, subnet_id, id_type, identifier_hex):
        """(Q267) The one reservation a key names (`model.reservation_key`): Kea's own unique index is the IPv4 subnet, the identifier's type
        and the identifier. `id_type` is the number of `hosts.dhcp_identifier_type`."""
        self._cur.execute(
            "SELECT host_id, inet_ntoa(ipv4_address) AS ip, hostname, HEX(dhcp_identifier) AS mac_hex, dhcp4_subnet_id AS subnet_id, "
            "dhcp_identifier_type AS id_type FROM hosts WHERE dhcp4_subnet_id=%s AND dhcp_identifier_type=%s AND dhcp_identifier=UNHEX(%s)",
            (subnet_id, id_type, identifier_hex),
        )

    def reservation_keys_of_hosts(self, marks, host_ids):
        """(Q267) The three parts of the key of each of `host_ids`: what a note kept by row id is moved to its key with, and what an old
        URL that carries a row id is redirected with."""
        self._cur.execute(
            f"SELECT host_id, dhcp4_subnet_id AS subnet_id, dhcp_identifier_type AS id_type, HEX(dhcp_identifier) AS mac_hex FROM hosts WHERE host_id IN ({marks})",  # nosec B608 - %s placeholders only
            list(host_ids),
        )

    def database_identity(self):
        """(Q268, BQ1) Which database this connection reads: `host:port/schema` as the server itself names them. A note's key is read in one database; the
        identity beside it is how a later read knows the database `[kea_db]` names has changed. One row, one column: `ident`."""
        self._cur.execute("SELECT CONCAT(@@hostname, ':', @@port, '/', DATABASE()) AS ident")

    def reservations_export_reservations_1(self):
        """From `reservations.export_reservations`."""
        self._cur.execute(
            "SELECT host_id, inet_ntoa(ipv4_address) AS ip, hostname, HEX(dhcp_identifier) AS mac_hex, dhcp4_subnet_id AS subnet_id, dhcp_identifier_type AS id_type FROM hosts WHERE dhcp4_subnet_id > 0 ORDER BY ipv4_address"
        )

    def reservations_import_reservations_1(self, mac_bytes, subnet_id, ip, hostname):
        """From `reservations.import_reservations`."""
        self._cur.execute(
            """INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id,
                                       ipv4_address, hostname, dhcp4_client_classes, dhcp6_client_classes)
                                       VALUES (UNHEX(%s), 0, %s, INET_ATON(%s), %s, '', '')""",  # type 0 = hw-address (1 is a DUID: a MAC stored as one never matches a client)
            (mac_bytes, subnet_id, ip, hostname),
        )

    def reservations_import_reservations_2(self, mac_bytes, subnet_id):
        """From `reservations.import_reservations`."""
        self._cur.execute(
            "SELECT host_id FROM hosts WHERE dhcp_identifier=UNHEX(%s) AND dhcp_identifier_type=0 AND dhcp4_subnet_id=%s",
            (mac_bytes, subnet_id),
        )

    def reservations_import_reservations_3(self, ip, subnet_id):
        """From `reservations.import_reservations`."""
        self._cur.execute(
            "SELECT host_id FROM hosts WHERE inet_ntoa(ipv4_address)=%s AND dhcp4_subnet_id=%s", (ip, subnet_id)
        )

    def reservations_bulk_export_reservations_1(self, host_id):
        """From `reservations.bulk_export_reservations`."""
        self._cur.execute(
            "SELECT formatted_value FROM dhcp4_options WHERE host_id=%s AND code=6 AND COALESCE(NULLIF(space, ''), 'dhcp4')='dhcp4' AND REPLACE(REPLACE(COALESCE(client_classes, ''), ' ', ''), '[]', '')=''",
            (host_id,),
        )

    def search_global_search_2(self, where, params):
        """From `search.global_search`."""
        self._cur.execute(
            f"""
                            SELECT inet_ntoa(h.ipv4_address) AS ip,
                                   h.hostname,
                                   HEX(h.dhcp_identifier) AS mac_hex,
                                   h.dhcp4_subnet_id AS subnet_id
                            FROM hosts h
                            WHERE {" AND ".join(where)}
                            LIMIT 20
                        """,  # nosec B608 - the statement as it was at its call site: the caller's fixed fragments and %s placeholders
            params,
        )

    def subnets_subnets_1(self, subnet_id):
        """From `subnets.subnets`."""
        self._cur.execute("SELECT COUNT(*) as cnt FROM hosts WHERE dhcp4_subnet_id=%s", (subnet_id,))

    def subnets_delete_subnet_1(self, subnet_id):
        """From `subnets.delete_subnet`."""
        self._cur.execute("SELECT COUNT(*) as cnt FROM hosts WHERE dhcp4_subnet_id=%s", (subnet_id,))

    def alerts_take_lease_snapshot_1(self, subnet_id):
        """From `alerts.take_lease_snapshot`."""
        self._cur.execute("SELECT COUNT(*) as cnt FROM hosts WHERE dhcp4_subnet_id=%s", (subnet_id,))

    def alerts_take_lease_snapshot_2(self, subnet_id):
        """From `alerts.take_lease_snapshot`."""
        self._cur.execute(
            f"""
                        SELECT COUNT(*) as cnt FROM lease4 l
                        LEFT JOIN hosts h ON h.dhcp4_subnet_id=l.subnet_id
                            AND h.dhcp_identifier=l.hwaddr AND h.dhcp_identifier_type=0
                        WHERE {active_lease4("l")} AND l.subnet_id=%s AND h.host_id IS NULL
                    """,  # nosec B608 - the statement as it was at its call site: the caller's fixed fragments and %s placeholders
            (subnet_id,),
        )

    def alerts_take_lease_snapshot_3(self, subnet_id):
        """From `alerts.take_lease_snapshot`."""
        self._cur.execute(
            f"SELECT COUNT(*) as cnt FROM lease4 WHERE {ACTIVE_LEASE4} AND subnet_id=%s",  # nosec B608 - a fixed constant
            (subnet_id,),
        )

    def alerts_build_daily_summary_1(self, subnet_id):
        """From `alerts._build_daily_summary`."""
        self._cur.execute("SELECT COUNT(*) as cnt FROM hosts WHERE dhcp4_subnet_id=%s", (subnet_id,))

    def alerts_build_daily_summary_2(self, subnet_id):
        """From `alerts._build_daily_summary`."""
        self._cur.execute(
            f"SELECT COUNT(*) as cnt FROM lease4 WHERE {ACTIVE_LEASE4} AND subnet_id=%s",  # nosec B608 - a fixed constant
            (subnet_id,),
        )

    def alerts_check_stale_reservation_alerts_1(self, row):
        """From `alerts.check_stale_reservation_alerts`."""
        self._cur.execute(
            "SELECT inet_ntoa(ipv4_address) AS ip, hostname, dhcp4_subnet_id FROM hosts WHERE dhcp_identifier=UNHEX(%s) AND dhcp_identifier_type=0 "
            # (Q257) a client reserved in two places is told with its first reservation, the one the Devices list shows, every time: no order was any row
            "AND dhcp4_subnet_id IS NOT NULL ORDER BY host_id LIMIT 1",
            (row["mac"].replace(":", ""),),
        )

    def alerts_check_alerts_1(self):
        """From `alerts.check_alerts`."""
        self._cur.execute(
            f"""
                            SELECT inet_ntoa(l.address) AS ip, l.hwaddr,
                                   IFNULL(l.hostname,'') AS hostname, l.subnet_id
                            FROM lease4 l WHERE {active_lease4("l")}
                        """  # nosec B608 - the statement as it was at its call site: the caller's fixed fragments and %s placeholders
        )

    def alerts_check_alerts_2(self):
        """From `alerts.check_alerts`."""
        self._cur.execute(
            f"""
                            SELECT inet_ntoa(l.address) AS ip, l.hwaddr,
                                   IFNULL(l.hostname,'') AS hostname, l.subnet_id,
                                   (h.host_id IS NOT NULL) AS is_reserved
                            FROM lease4 l
                            LEFT JOIN hosts h ON h.dhcp4_subnet_id=l.subnet_id
                                AND h.dhcp_identifier=l.hwaddr AND h.dhcp_identifier_type=0
                            WHERE {active_lease4("l")}
                        """  # nosec B608 - the statement as it was at its call site: the caller's fixed fragments and %s placeholders
        )

    def client_problems_held_rows_1(self, MAX_DB_ROWS):
        """From `client_problems._held_rows`."""
        self._cur.execute(
            "SELECT HEX(h.dhcp_identifier) AS res_mac_hex, INET_NTOA(h.ipv4_address) AS ip, h.dhcp4_subnet_id AS subnet_id, "
            "HEX(l.hwaddr) AS holder_hex FROM hosts h JOIN lease4 l ON l.address = h.ipv4_address "
            "WHERE h.dhcp_identifier_type=0 AND h.ipv4_address IS NOT NULL AND h.ipv4_address <> 0 "
            f"AND {active_lease4('l')} AND l.hwaddr <> h.dhcp_identifier LIMIT %s",  # nosec B608 - a fixed constant
            (MAX_DB_ROWS,),
        )

    def client_subject_client_subnet_for_mac_1(self, hexed):
        """From `client_subject.client_subnet_for_mac`."""
        self._cur.execute(
            "SELECT dhcp4_subnet_id AS subnet_id FROM hosts WHERE dhcp_identifier_type=0 "
            "AND HEX(dhcp_identifier)=%s AND dhcp4_subnet_id > 0 LIMIT 1",
            (hexed,),
        )

    def client_subject_load_reservations4_1(self, r):
        """From `client_subject.load_reservations4`."""
        self._cur.execute(
            "SELECT code, formatted_value, HEX(value) AS value_hex, space FROM dhcp4_options WHERE host_id=%s",
            (r["host_id"],),
        )

    def client_subject_load_reservations4_2(self, hw_hex, cid_hex):
        """From `client_subject.load_reservations4`."""
        self._cur.execute(
            "SELECT host_id, dhcp4_subnet_id AS subnet_id, dhcp_identifier_type AS identifier_type, "
            "HEX(dhcp_identifier) AS identifier, inet_ntoa(ipv4_address) AS ip, hostname, dhcp4_client_classes "
            # (Q250) only an IPv4 reservation: a row with an IPv4 subnet id (0 is Kea's global one). Kea keeps an IPv6 reservation in this table with the id
            # NULL; read here it became subnet 0 below, a "global IPv4 reservation" that `authorize` keeps for everyone, and Explain matched it as one.
            "FROM hosts WHERE dhcp4_subnet_id IS NOT NULL AND ((HEX(dhcp_identifier)=%s AND dhcp_identifier_type=0) "
            "OR (HEX(dhcp_identifier)=%s AND dhcp_identifier_type=3))",
            (hw_hex or "", cid_hex or ""),
        )

    def client_subject_macs_for_hostname_2(self, hostname):
        """From `client_subject.macs_for_hostname`."""
        self._cur.execute(
            "SELECT HEX(dhcp_identifier) AS h, dhcp4_subnet_id AS subnet_id FROM hosts "
            "WHERE hostname=%s AND dhcp_identifier_type=0 AND dhcp4_subnet_id IS NOT NULL",
            (hostname,),
        )

    def health_doctor_hosts_1(self):
        """From `health._doctor_hosts`."""
        self._cur.execute(
            "SELECT dhcp4_subnet_id AS subnet_id, dhcp_identifier_type AS identifier_type, "
            "HEX(dhcp_identifier) AS identifier, inet_ntoa(ipv4_address) AS ip, hostname FROM hosts"
        )

    # ── (Q265) the reservation half alone of a statement above that joins the lease table: what the door reads here when the leases themselves
    # are read from Kea. Each is the joined statement's own reservation conditions, and nothing of the lease table.

    def reserved_hw_of_subnet(self, subnet_id):
        """The reservation half of `dashboard_api_stats_2` and `alerts_take_lease_snapshot_2`: the hardware addresses reserved in one subnet."""
        self._cur.execute(
            "SELECT HEX(dhcp_identifier) AS mac_hex FROM hosts WHERE dhcp4_subnet_id=%s AND dhcp_identifier_type=0",
            (subnet_id,),
        )

    def reserved_hw_by_subnet(self):
        """The reservation half of `alerts_check_alerts_2`: every hardware address reserved in a subnet, with the subnet."""
        self._cur.execute(
            "SELECT dhcp4_subnet_id AS subnet_id, HEX(dhcp_identifier) AS mac_hex FROM hosts "
            "WHERE dhcp_identifier_type=0 AND dhcp4_subnet_id IS NOT NULL"
        )

    def reserved_addresses_by_hw(self):
        """The reservation half of `client_problems_held_rows_1`: every reservation by hardware address that names an address."""
        self._cur.execute(
            "SELECT HEX(h.dhcp_identifier) AS res_mac_hex, INET_NTOA(h.ipv4_address) AS ip, h.dhcp4_subnet_id AS subnet_id FROM hosts h "
            "WHERE h.dhcp_identifier_type=0 AND h.ipv4_address IS NOT NULL AND h.ipv4_address <> 0"
        )

    def reservations_without_leases(self, sort_col, direction, where, params):
        """The reservation half of `reservations_reservations_1`: the list's rows in its order, every one of them (the lease columns, the Active
        filter and the page are worked out by the door from Kea's leases)."""
        self._cur.execute(
            f"""
                        SELECT h.host_id, inet_ntoa(h.ipv4_address) AS ip,
                               h.hostname, HEX(h.dhcp_identifier) AS mac_hex,
                               h.dhcp4_subnet_id AS subnet_id, h.dhcp_identifier_type AS id_type
                        FROM hosts h
                        WHERE {" AND ".join(where)}
                        ORDER BY {sort_col} {direction}, h.ipv4_address, h.dhcp_identifier
                    """,  # nosec B608 - the caller's fixed fragments and %s placeholders, as `reservations_reservations_1`
            params,
        )

    def v4_reservations_by_hw(self, V4_RESERVATION):
        """The reservation half of the Leases page's Reserved filter (`leases.RESERVED_ANY`, `RESERVED_VISIBLE`): every IPv4 reservation by hardware
        address, with its subnet. The caller keeps the ones its account counts (`access.sees_reservation_in`)."""
        self._cur.execute(
            f"SELECT HEX(dhcp_identifier) AS mac_hex, dhcp4_subnet_id AS subnet_id FROM hosts WHERE {V4_RESERVATION.format(h='')}"  # nosec B608 - a fixed constant
        )

    # ── (Q268) the reservation table read whole: what `host_set.rows_of_table` builds its rows from, on an install that has reservations
    # in this database AND in Kea's configuration file

    def hosts_whole(self):
        """Every row of `hosts`, by row id, with the columns every reservation statement above gives."""
        self._cur.execute(
            "SELECT host_id, inet_ntoa(ipv4_address) AS ip, ipv4_address, hostname, HEX(dhcp_identifier) AS mac_hex, "
            "dhcp_identifier_type AS id_type, dhcp4_subnet_id AS subnet_id, dhcp4_client_classes AS classes FROM hosts ORDER BY host_id"
        )

    def host_options_whole(self):
        """Every IPv4 option of a reservation, in the order the options of one reservation were written."""
        self._cur.execute(
            "SELECT host_id, code, formatted_value, HEX(value) AS value_hex, space, client_classes FROM dhcp4_options WHERE host_id IS NOT NULL ORDER BY option_id"
        )

    def kea6_count_reservations6_by_subnet_1(self):
        """From `kea6.count_reservations6_by_subnet`."""
        self._cur.execute(
            "SELECT h.dhcp6_subnet_id AS subnet_id, r.type AS rtype, COUNT(*) AS cnt FROM hosts h "
            "JOIN ipv6_reservations r ON r.host_id = h.host_id WHERE h.dhcp6_subnet_id IS NOT NULL "
            "GROUP BY h.dhcp6_subnet_id, r.type"
        )

    def kea6_get_ipv6_reservations_1(self, placeholders, hosts_by_id):
        """From `kea6.get_ipv6_reservations`."""
        self._cur.execute(
            f"""
                    SELECT reservation_id, address, prefix_len, type,
                           dhcp6_iaid, host_id, excluded_prefix, excluded_prefix_len
                    FROM ipv6_reservations WHERE host_id IN ({placeholders})
                """,  # nosec B608 - the statement as it was at its call site: the caller's fixed fragments and %s placeholders
            list(hosts_by_id.keys()),
        )

    def kea6_get_ipv6_reservations_2(self, where_str, params):
        """From `kea6.get_ipv6_reservations`."""
        self._cur.execute(
            f"""
                SELECT host_id, HEX(dhcp_identifier) AS duid_hex,
                       dhcp_identifier_type, dhcp6_subnet_id, hostname,
                       dhcp6_client_classes
                FROM hosts WHERE {where_str}
                ORDER BY host_id
            """,  # nosec B608 - the statement as it was at its call site: the caller's fixed fragments and %s placeholders
            params,
        )


#: (Q265) The statements of `Statements` that read the lease table, and what each answers: the door runs them for a holder
#: (`kea_store.lease_count_on`, `lease_rows_on`, `pool_use_on`, `held_rows_on`, `reservation_page_on`), so that the same call is answered from
#: Kea itself on an install whose leases are not in this database. `tests/test_q265_engine.py` holds this list to the class, both ways.
LEASE_STATEMENTS = {
    "alerts_take_lease_snapshot_3": "active_count",
    "alerts_build_daily_summary_2": "active_count",
    "dashboard_api_stats_2": "dynamic_count",
    "alerts_take_lease_snapshot_2": "dynamic_count",
    "alerts_check_alerts_1": "active_rows",
    "alerts_check_alerts_2": "active_rows_with_reserved",
    "pool_use": "pool_use",
    "client_problems_held_rows_1": "held_rows",
    "reservations_reservations_1": "reservation_page",
}


def reservation_status_condition(status: str):
    """From `reservations.reservations`: the condition the list's Active and Inactive filters add, or None for every reservation. "Active" is a
    reservation whose address has a current lease."""
    active_lease_exists = f"EXISTS (SELECT 1 FROM lease4 l WHERE l.address=h.ipv4_address AND {active_lease4('l')})"  # nosec B608 - a fixed constant
    if status == "active":
        return active_lease_exists
    if status == "inactive":
        return f"NOT {active_lease_exists}"
    return None


@contextlib.contextmanager
def statements(fresh: bool = False):
    """One `Statements` on a connection to Kea's database, closed and returned to the pool as `kea_db()` returns its own. `fresh` is `kea_db`'s."""
    with _db.kea_db(fresh=True) if fresh else _db.kea_db() as conn:
        session = Statements(conn)
        try:
            yield session
        finally:
            session.close()


@contextlib.contextmanager
def statements6():
    """The same on the IPv6 database (`kea6_db()`)."""
    with _db.kea6_db() as conn:
        session = Statements(conn)
        try:
            yield session
        finally:
            session.close()

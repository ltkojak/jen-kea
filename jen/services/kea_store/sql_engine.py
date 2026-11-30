"""
jen/services/kea_store/sql_engine.py
────────────────────────────────────
Q261 (a step toward 7.3.0-beta.1) - the reads of Kea's leases from Kea's MySQL database, moved here from the modules that wrote them.

Each function is ONE statement that was at a call site, with its text unchanged, and returns what the cursor returned there: the move changes where
a read is written, never what it answers (`tests/test_q259.py` is the record of every answer). The functions are statement-shaped on purpose; folding
them into fewer, wider ones changes SQL text, and that is the work of the release that adds a second engine.

Only `jen.services.kea_store` calls this module. A driver's error leaves here as it is: the callers that judge a failure by its type keep doing so.
"""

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
    """From `reservations._next_free_in`: the addresses (numbers) from `first` to `last` that a lease row not past its expiry holds, in any state."""
    with _db.kea_db() as db, db.cursor() as cur:
        cur.execute("SELECT address FROM lease4 WHERE address BETWEEN %s AND %s AND expire > NOW()", (first, last))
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
            f"SELECT subnet_id, HEX(hwaddr) AS mac_hex FROM lease4 WHERE inet_ntoa(address)=%s AND {ACTIVE_LEASE4}",  # nosec B608 - a fixed constant
            (ip,),
        )
        return cur.fetchone()


def release_lease(ip: str) -> int:
    """From `leases.release_lease` and `bulk_release_leases`: marks the lease row at an address released (state 1), and commits. How many rows."""
    with _db.kea_db() as db:
        with db.cursor() as cur:
            cur.execute("UPDATE lease4 SET state=1 WHERE inet_ntoa(address)=%s", (ip,))
            affected = cur.rowcount
        db.commit()
    return affected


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


def lease6_rows(where_str: str, params: list) -> list:
    """From `kea6.list_lease6`: the lease6 rows its filters select, by address. `where_str` is the clause that function builds from its own fixed
    fragments (the current-lease predicate, a subnet, a type, a DUID, an address, a search) and `params` their values."""
    with _db.kea6_db() as db, db.cursor() as cur:
        cur.execute(
            f"""
                SELECT address, HEX(duid) AS duid_hex, HEX(hwaddr) AS hwaddr_hex,
                       valid_lifetime, expire,
                       (expire - INTERVAL valid_lifetime SECOND) AS obtained,
                       subnet_id, pref_lifetime, lease_type, iaid, prefix_len,
                       hostname, state, (expire <= NOW()) AS past_expiry
                FROM lease6 WHERE {where_str}
                ORDER BY address
            """,  # nosec B608 - `kea6.list_lease6`'s fixed fragments and %s placeholders
            params,
        )
        return cur.fetchall()


def active_lease6_counts() -> list:
    """From `kea6.count_lease6_by_subnet`: the count of current lease6 rows per subnet and lease type."""
    with _db.kea6_db() as db, db.cursor() as cur:
        cur.execute(
            f"SELECT subnet_id, lease_type, COUNT(*) AS cnt FROM lease6 WHERE {ACTIVE_LEASE6} GROUP BY subnet_id, lease_type"  # nosec B608 - a fixed constant
        )
        return cur.fetchall()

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
from jen.services.leases_sql import ACTIVE_LEASE4, active_lease4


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

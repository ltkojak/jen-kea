"""
tests/_kea_leases_standin.py
────────────────────────────
Q265 - a stand-in for a Kea that keeps its leases in the `lease4` table of the test database and answers the lease commands Jen sends from it.

That is what a real kea-dhcp4 with its MySQL lease backend and the `lease_cmds` hook does, so ONE seeded table can be read two ways in one test: by
Jen's SQL engine straight from the table, and by Jen's API engine through this. `KeaWithLeases(db)` is called as `kea_command` is
(`command, service, arguments, server=, timeout=`) and answers as Kea 3.0.5 was measured to (`pass/q73-plan/measure/FINDINGS.md`, section 2):

  lease4-get-page            `{"leases": [...], "count": n}` in ascending address order, after `from` ("start" or an address), at most `limit`;
                             result 3 with an empty list when there is none
  lease4-get                 the lease as `arguments`, or result 3
  lease4-get-by-hw-address   `{"leases": [...]}`, or result 3
  lease4-get-by-hostname     the same, the name compared without regard to case

A lease has `ip-address`, `hw-address`, `hostname`, `subnet-id`, `valid-lft`, `cltt`, `state`, `fqdn-fwd`, `fqdn-rev`, and `client-id` and
`user-context` only when set. There is no `expire`: it is `cltt + valid-lft`, and for a lease that never expires (`valid-lft` 4294967295) Kea's
database row keeps the renewal moment in `expire`.

  lease4-del                 (Q266) deletes the lease at `ip-address`: result 0 "IPv4 lease deleted.", or result 3 when there is none

Every command sent is kept in `.calls`. Any other command goes to `fallback` when one is given, else it is answered "not supported" (result 2), which
is Kea's answer for a command of a hook that is not loaded. `.fail[command] = reply` makes one command answer that reply.
"""

INFINITE = 4294967295

_SELECT = (
    "SELECT INET_NTOA(address) AS ip, address AS number, HEX(hwaddr) AS mac, HEX(client_id) AS cid, valid_lifetime, "
    "UNIX_TIMESTAMP(expire) AS expire, subnet_id, hostname, state, user_context FROM lease4"
)


def _colons(hexed):
    hexed = (hexed or "").lower()
    return ":".join(hexed[i : i + 2] for i in range(0, len(hexed), 2))


def as_kea(row) -> dict:
    """One row of `lease4` as Kea's API gives a lease. A lease that is already in Kea's shape (the in-memory Kea's) is given as it is."""
    import json

    if "ip-address" in row:
        return dict(row)
    lifetime = int(row["valid_lifetime"])
    expire = int(row["expire"])
    lease = {
        "ip-address": row["ip"],
        "hw-address": _colons(row["mac"]),
        "hostname": row["hostname"] or "",
        "subnet-id": int(row["subnet_id"]),
        "valid-lft": lifetime,
        "cltt": expire if lifetime == INFINITE else expire - lifetime,
        "state": int(row["state"]),
        "fqdn-fwd": False,
        "fqdn-rev": False,
    }
    if row["cid"]:
        lease["client-id"] = _colons(row["cid"])
    if row["user_context"]:
        lease["user-context"] = json.loads(row["user_context"])
    return lease


class KeaWithLeases:
    def __init__(self, db, fallback=None):
        self.db = db
        self.fallback = fallback
        self.calls = []
        self.fail = {}

    def _rows(self, where="", params=()):
        self.db.commit()  # this connection's next read sees what the test, or Jen, has written since
        with self.db.cursor() as cur:
            cur.execute(f"{_SELECT} {where} ORDER BY address", params)  # nosec B608 - the stand-in's own fixed fragments
            rows = list(cur.fetchall())
        self.db.commit()
        return rows

    def _delete(self, ip) -> bool:
        with self.db.cursor() as cur:
            cur.execute("DELETE FROM lease4 WHERE address = INET_ATON(%s)", (ip,))
            gone = cur.rowcount
        self.db.commit()
        return bool(gone)

    def __call__(self, command, *args, **kwargs):
        # called as `kea_command(command, service, arguments, server=, timeout=)` is, and handed on to the fallback exactly as it was called
        arguments = kwargs["arguments"] if "arguments" in kwargs else (args[1] if len(args) > 1 else None)
        arguments = arguments or {}
        self.calls.append((command, dict(arguments)))
        if command in self.fail:
            return self.fail[command]
        if command == "lease4-get-page":
            start, limit = arguments["from"], int(arguments["limit"])
            if start == "start":
                rows = self._rows()
            else:
                rows = self._rows("WHERE address > INET_ATON(%s)", (start,))
            rows = rows[:limit]
            leases = [as_kea(row) for row in rows]
            if not leases:
                return {"result": 3, "text": "0 IPv4 lease(s) found.", "arguments": {"leases": [], "count": 0}}
            return {
                "result": 0,
                "text": f"{len(leases)} IPv4 lease(s) found.",
                "arguments": {"leases": leases, "count": len(leases)},
            }
        if command == "lease4-del":
            if self._delete(arguments["ip-address"]):
                return {"result": 0, "text": "IPv4 lease deleted."}
            return {"result": 3, "text": "IPv4 lease not found."}
        if command == "lease4-get":
            rows = self._rows("WHERE address = INET_ATON(%s)", (arguments["ip-address"],))
            if not rows:
                return {"result": 3, "text": "Lease not found."}
            return {"result": 0, "text": "IPv4 lease found.", "arguments": as_kea(rows[0])}
        if command == "lease4-get-by-hw-address":
            rows = self._rows("WHERE HEX(hwaddr) = %s", (arguments["hw-address"].replace(":", "").upper(),))
        elif command == "lease4-get-by-hostname":
            rows = self._rows("WHERE LOWER(hostname) = LOWER(%s)", (arguments["hostname"],))
        elif self.fallback is not None:
            return self.fallback(command, *args, **kwargs)
        else:
            return {"result": 2, "text": f"'{command}' command not supported."}
        if not rows:
            return {"result": 3, "text": "0 IPv4 lease(s) found.", "arguments": {"leases": []}}
        return {
            "result": 0,
            "text": f"{len(rows)} IPv4 lease(s) found.",
            "arguments": {"leases": [as_kea(row) for row in rows]},
        }

    def limits(self) -> set:
        """Every `limit` a `lease4-get-page` carried."""
        return {arguments["limit"] for command, arguments in self.calls if command == "lease4-get-page"}


class KeaInMemory(KeaWithLeases):
    """The same Kea with its leases in a list of this process: `leases` are dicts as Kea's API gives them (`lease(...)` makes one). No database."""

    def __init__(self, leases=(), fallback=None):
        super().__init__(None, fallback)
        self.leases = list(leases)

    def _delete(self, ip) -> bool:
        before = len(self.leases)
        self.leases = [found for found in self.leases if found["ip-address"] != ip]
        return len(self.leases) != before

    def _rows(self, where="", params=()):
        import ipaddress

        rows = sorted(self.leases, key=lambda found: int(ipaddress.IPv4Address(found["ip-address"])))
        if where.startswith("WHERE address > "):
            after = int(ipaddress.IPv4Address(params[0]))
            return [found for found in rows if int(ipaddress.IPv4Address(found["ip-address"])) > after]
        if where.startswith("WHERE address = "):
            return [found for found in rows if found["ip-address"] == params[0]]
        if where.startswith("WHERE HEX(hwaddr)"):
            return [found for found in rows if found["hw-address"].replace(":", "").upper() == params[0]]
        if where.startswith("WHERE LOWER(hostname)"):
            return [found for found in rows if found["hostname"].lower() == params[0].lower()]
        return rows


def lease(ip, mac, subnet_id, hostname="", state=0, cltt=0, valid_lft=3600, client_id=None, user_context=None) -> dict:
    """One lease as Kea's API gives it."""
    found = {
        "ip-address": ip,
        "hw-address": mac,
        "hostname": hostname,
        "subnet-id": subnet_id,
        "valid-lft": valid_lft,
        "cltt": cltt,
        "state": state,
        "fqdn-fwd": False,
        "fqdn-rev": False,
    }
    if client_id:
        found["client-id"] = client_id
    if user_context is not None:
        found["user-context"] = user_context
    return found

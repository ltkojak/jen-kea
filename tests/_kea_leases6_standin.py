"""
tests/_kea_leases6_standin.py
─────────────────────────────
Q276 - a stand-in for a kea-dhcp6 that keeps its leases in the `lease6` table of the test database and answers the lease commands Jen sends
from it. The IPv6 twin of `tests/_kea_leases_standin.py`: ONE seeded table can be read two ways in one test, by Jen's SQL engine straight from
the table and by `api_engine6` through this.

It answers as kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 were measured to (`pass/q74-plan/measure/FINDINGS6.md`; the same replies are
`tests/vectors/lease6_replies.json`, which `tests/test_q276_engine.py::TestTheStandInAnswersAsKeaDoes` holds this file to):

  lease6-get-page   `{"leases": [...], "count": n}` in ascending address order, after `from` ("start" or an address), at most `limit`; result 3
                    with an empty list when there is none
  lease6-get        by `ip-address` and `type` (`IA_NA` when no type is sent): the lease as `arguments`, or result 3 "Lease not found.". A
                    delegated prefix is found only with `"type": "IA_PD"`
  lease6-del        the same key: result 0 "IPv6 lease deleted.", or result 3 "IPv6 lease not found."

A lease has `ip-address`, `duid`, `iaid`, `type`, `subnet-id`, `valid-lft`, `preferred-lft`, `cltt`, `state`, `hostname`, `fqdn-fwd`,
`fqdn-rev`, `prefix-len` only on a delegated prefix, and `hw-address` only when Kea captured one. There is no `expire`: it is
`cltt + valid-lft`, and for a lease that never expires (`valid-lft` 4294967295) Kea's database row keeps the renewal moment in `expire`.

Every command sent is kept in `.calls`. Any other command goes to `fallback` when one is given, else it is answered "not supported" (result 2).
`.fail[command] = reply` makes one command answer that reply. A command for a service that is not `dhcp6` goes to the fallback too: this is
kea-dhcp6 and nothing else.
"""

import ipaddress

INFINITE = 4294967295
TYPES = {0: "IA_NA", 1: "IA_TA", 2: "IA_PD"}

_SELECT = (
    "SELECT address, HEX(duid) AS duid, HEX(hwaddr) AS mac, valid_lifetime, UNIX_TIMESTAMP(expire) AS expire, subnet_id, "
    "pref_lifetime, lease_type, iaid, prefix_len, hostname, state FROM lease6"
)


def _colons(hexed):
    hexed = (hexed or "").lower()
    return ":".join(hexed[i : i + 2] for i in range(0, len(hexed), 2))


def _number(lease) -> int:
    return int(ipaddress.IPv6Address(lease["ip-address"]))


def as_kea(row) -> dict:
    """One row of `lease6` as kea-dhcp6's API gives a lease. A lease that is already in Kea's shape is given as it is."""
    if "ip-address" in row:
        return dict(row)
    lifetime = int(row["valid_lifetime"])
    expire = int(row["expire"])
    lease = {
        "ip-address": str(ipaddress.IPv6Address(bytes(row["address"]))),
        "duid": _colons(row["duid"]),
        "iaid": int(row["iaid"]),
        "type": TYPES[int(row["lease_type"])],
        "subnet-id": int(row["subnet_id"]),
        "valid-lft": lifetime,
        "preferred-lft": int(row["pref_lifetime"] or 0),
        "cltt": expire if lifetime == INFINITE else expire - lifetime,
        "state": int(row["state"] or 0),
        "hostname": row["hostname"] or "",
        "fqdn-fwd": False,
        "fqdn-rev": False,
    }
    if int(row["lease_type"]) == 2:
        lease["prefix-len"] = int(row["prefix_len"])
    if row["mac"]:
        lease["hw-address"] = _colons(row["mac"])
    return lease


class Kea6WithLeases:
    def __init__(self, db, fallback=None):
        self.db = db
        self.fallback = fallback
        self.calls = []
        self.fail = {}

    def _leases(self) -> list:
        self.db.commit()  # this connection's next read sees what the test, or Jen, has written since
        with self.db.cursor() as cur:
            cur.execute(f"{_SELECT} ORDER BY address")  # nosec B608 - the stand-in's own fixed text
            rows = list(cur.fetchall())
        self.db.commit()
        return [as_kea(row) for row in rows]

    def _delete(self, address) -> None:
        with self.db.cursor() as cur:
            cur.execute("DELETE FROM lease6 WHERE address = %s", (ipaddress.IPv6Address(address).packed,))
        self.db.commit()

    def _at(self, arguments):
        wanted = str(ipaddress.IPv6Address(arguments["ip-address"]))
        type_name = arguments.get("type", "IA_NA")
        for lease in self._leases():
            if lease["ip-address"] == wanted and lease["type"] == type_name:
                return lease
        return None

    def __call__(self, command, *args, **kwargs):
        # called as `kea_command(command, service, arguments, server=, timeout=)` is, and handed on to the fallback exactly as it was called
        service = kwargs["service"] if "service" in kwargs else (args[0] if args else "dhcp4")
        arguments = kwargs["arguments"] if "arguments" in kwargs else (args[1] if len(args) > 1 else None)
        arguments = arguments or {}
        if service != "dhcp6":
            if self.fallback is not None:
                return self.fallback(command, *args, **kwargs)
            return {"result": 2, "text": f"'{command}' command not supported."}
        self.calls.append((command, dict(arguments)))
        if command in self.fail:
            return self.fail[command]
        if command == "lease6-get-page":
            start, limit = arguments["from"], int(arguments["limit"])
            leases = self._leases()
            if start != "start":
                after = int(ipaddress.IPv6Address(start))
                leases = [lease for lease in leases if _number(lease) > after]
            leases = leases[:limit]
            if not leases:
                return {"result": 3, "text": "0 IPv6 lease(s) found.", "arguments": {"leases": [], "count": 0}}
            return {
                "result": 0,
                "text": f"{len(leases)} IPv6 lease(s) found.",
                "arguments": {"leases": leases, "count": len(leases)},
            }
        if command == "lease6-get":
            lease = self._at(arguments)
            if lease is None:
                return {"result": 3, "text": "Lease not found."}
            return {"result": 0, "text": "IPv6 lease found.", "arguments": lease}
        if command == "lease6-del":
            lease = self._at(arguments)
            if lease is None:
                return {"result": 3, "text": "IPv6 lease not found."}
            self._delete(lease["ip-address"])
            return {"result": 0, "text": "IPv6 lease deleted."}
        if self.fallback is not None:
            return self.fallback(command, *args, **kwargs)
        return {"result": 2, "text": f"'{command}' command not supported."}

    def sent(self, command) -> list:
        """The arguments of every `command` sent, in order."""
        return [arguments for name, arguments in self.calls if name == command]


class Kea6InMemory(Kea6WithLeases):
    """The same kea-dhcp6 with its leases in a list of this process: `leases` are dicts as Kea's API gives them (`lease6(...)` makes one)."""

    def __init__(self, leases=(), fallback=None):
        super().__init__(None, fallback)
        self.leases = list(leases)

    def _leases(self) -> list:
        return sorted((dict(lease) for lease in self.leases), key=_number)

    def _delete(self, address) -> None:
        self.leases = [lease for lease in self.leases if lease["ip-address"] != address]


def lease6(
    address,
    duid,
    subnet_id,
    hostname="",
    kind="IA_NA",
    prefix_len=None,
    iaid=1,
    state=0,
    cltt=0,
    valid_lft=3600,
    mac=None,
) -> dict:
    """One lease as kea-dhcp6's API gives it."""
    found = {
        "ip-address": address,
        "duid": duid,
        "iaid": iaid,
        "type": kind,
        "subnet-id": subnet_id,
        "valid-lft": valid_lft,
        "preferred-lft": min(valid_lft, 3000),
        "cltt": cltt,
        "state": state,
        "hostname": hostname,
        "fqdn-fwd": False,
        "fqdn-rev": False,
    }
    if kind == "IA_PD":
        found["prefix-len"] = 56 if prefix_len is None else prefix_len
    if mac:
        found["hw-address"] = mac
    return found

"""
tests/_kea_hosts6_standin.py
────────────────────────────
Q277 - a stand-in for a kea-dhcp6 and its reservations, in memory: the ones of its configuration file (`.dhcp6`, a `Dhcp6` section) and,
when it has a hosts database, that database's (`.database`, a list of reservations as Kea gives them, each with its `subnet-id`; None
for a kea-dhcp6 with no hosts database).

It answers the commands Jen sends to dhcp6 for reservations the way a real kea-dhcp6 was measured to (`pass/q277/k/FACTS6.md`,
`pass/q74-plan/measure/FINDINGS6.md` section 6):

  config-get             `{"Dhcp6": ...}`, with `hosts-database` when there is one
  reservation-get-page   pages of `limit` through source 0 (the configuration file) and then source 1 (the database), each reply with
                         `next: {"from": n, "source-index": s}`; result 3 with no hosts when the walk is over
  reservation-get        by `subnet-id`, `identifier-type`, `identifier`: with `operation-target: database` the database's copy only
                         (result 3 for a client only the file holds); with no target the file's copy first
  reservation-add        with `operation-target: database`: result 1 when there is no hosts database, when the database already has
                         that client in that subnet, or (unless `ip-reservations-unique` is false) one of its addresses or prefixes
  reservation-update     replaces the WHOLE database reservation; result 1 when the database has no such client
  reservation-del        result 0 when the database had it, result 3 when it did not

A write with any target but `database` raises AssertionError: Jen never sends one. Every command is kept in `.calls`. A command for a
service that is not `dhcp6` goes to `fallback` when one is given. `.fail[command] = reply` makes one command answer that reply.
"""

import copy

IDENTIFIERS = ("hw-address", "duid", "circuit-id", "client-id", "flex-id")


def _bare(text) -> str:
    return str(text).replace(":", "").replace(" ", "").lower()


def _identity(reservation):
    for name in IDENTIFIERS:
        if name in reservation:
            return name, _bare(reservation[name])
    return None, None


def _held(reservation) -> set:
    return set(reservation.get("ip-addresses") or []) | set(reservation.get("prefixes") or [])


class Kea6WithHosts:
    def __init__(self, dhcp6=None, database=None, fallback=None):
        self.dhcp6 = dhcp6 if dhcp6 is not None else {"subnet6": [{"id": 1, "subnet": "2001:db8:1::/64"}]}
        self.database = database
        self.fallback = fallback
        self.calls = []
        self.fail = {}

    # ── what it holds ──
    def file_reservations(self) -> list:
        out = [dict(r, **{"subnet-id": 0}) for r in self.dhcp6.get("reservations") or []]
        subnets = list(self.dhcp6.get("subnet6") or [])
        for network in self.dhcp6.get("shared-networks") or []:
            subnets += list(network.get("subnet6") or [])
        for subnet in subnets:
            out += [dict(r, **{"subnet-id": subnet["id"]}) for r in subnet.get("reservations") or []]
        return out

    def _find(self, rows, arguments):
        for row in rows:
            name, hexed = _identity(row)
            if (
                row.get("subnet-id") == arguments["subnet-id"]
                and name == arguments["identifier-type"]
                and hexed == _bare(arguments["identifier"])
            ):
                return row
        return None

    # ── the commands ──
    def _config_get(self):
        section = copy.deepcopy(self.dhcp6)
        if self.database is not None:
            section["hosts-database"] = {"type": "mysql", "name": "kea6", "user": "kea", "password": "not-shown"}
        return {"result": 0, "arguments": {"Dhcp6": section}}

    def _page(self, arguments):
        limit = int(arguments["limit"])
        source = int(arguments.get("source-index", 0))
        start = int(arguments.get("from", 0))
        sources = [self.file_reservations(), list(self.database or [])]
        while source < len(sources):
            rows = sources[source][start : start + limit]
            if rows:
                return {
                    "result": 0,
                    "text": f"{len(rows)} IPv6 host(s) found.",
                    "arguments": {
                        "count": len(rows),
                        "hosts": copy.deepcopy(rows),
                        "next": {"from": start + len(rows), "source-index": source},
                    },
                }
            source, start = source + 1, 0
        return {"result": 3, "text": "0 IPv6 host(s) found.", "arguments": {"count": 0, "hosts": []}}

    def _conflict(self, reservation, except_row=None) -> bool:
        name, hexed = _identity(reservation)
        unique = self.dhcp6.get("ip-reservations-unique") is not False
        for row in self.database or []:
            if row is except_row or row.get("subnet-id") != reservation.get("subnet-id"):
                continue
            if _identity(row) == (name, hexed):
                return True
            if unique and _held(row) & _held(reservation):
                return True
        return False

    def _write(self, command, arguments):
        assert arguments.get("operation-target") == "database", f"Jen sent {command} without operation-target: database"
        if self.database is None:
            return {"result": 1, "text": "Host database not available, cannot add host."}
        if command == "reservation-del":
            row = self._find(self.database, arguments)
            if row is None:
                return {"result": 3, "text": "Host not deleted (not found)."}
            self.database.remove(row)
            return {"result": 0, "text": "Host deleted."}
        reservation = copy.deepcopy(arguments["reservation"])
        name, hexed = _identity(reservation)
        if name is None or "subnet-id" not in reservation:
            return {"result": 1, "text": "invalid reservation"}
        named = {"subnet-id": reservation["subnet-id"], "identifier-type": name, "identifier": hexed}
        if command == "reservation-add":
            if self._conflict(reservation):
                return {"result": 1, "text": "Database duplicate entry error"}
            self.database.append(reservation)
            return {"result": 0, "text": "Host added."}
        row = self._find(self.database, named)
        if row is None:
            return {"result": 1, "text": "Host not updated (not found)."}
        if self._conflict(reservation, except_row=row):
            # Kea deletes the row and then fails to add the new one: the reservation is GONE
            self.database.remove(row)
            return {"result": 1, "text": "Database duplicate entry error"}
        self.database[self.database.index(row)] = reservation
        return {"result": 0, "text": "Host updated."}

    def __call__(self, command, *args, **kwargs):
        service = kwargs["service"] if "service" in kwargs else (args[0] if args else "dhcp4")
        arguments = kwargs["arguments"] if "arguments" in kwargs else (args[1] if len(args) > 1 else None)
        arguments = arguments or {}
        if service != "dhcp6":
            if self.fallback is not None:
                return self.fallback(command, *args, **kwargs)
            return {"result": 2, "text": f"'{command}' command not supported."}
        self.calls.append((command, copy.deepcopy(arguments)))
        if command in self.fail:
            return self.fail[command]
        if command == "config-get":
            return self._config_get()
        if command == "reservation-get-page":
            return self._page(arguments)
        if command == "reservation-get":
            rows = list(self.database or [])
            if arguments.get("operation-target") != "database":
                rows = self.file_reservations() + rows
            row = self._find(rows, arguments)
            if row is None:
                return {"result": 3, "text": "Host not found."}
            return {"result": 0, "text": "Host found.", "arguments": copy.deepcopy(row)}
        if command in ("reservation-add", "reservation-update", "reservation-del"):
            return self._write(command, arguments)
        if self.fallback is not None:
            return self.fallback(command, *args, **kwargs)
        return {"result": 2, "text": f"'{command}' command not supported."}

    def sent(self, command) -> list:
        """The arguments of every `command` sent, in order."""
        return [arguments for name, arguments in self.calls if name == command]

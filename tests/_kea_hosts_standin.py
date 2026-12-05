"""
tests/_kea_hosts_standin.py
───────────────────────────
Q268 - a stand-in for a Kea that keeps its RESERVATIONS somewhere Jen does not read them from directly, and answers the commands Jen reads and writes them with.

It serves the SAME seeded `hosts` and `dhcp4_options` rows `tests/test_q263.py` records, in one of two ways (`mode`):

  "database"   Kea has a MySQL hosts database and the `host_cmds` hook. `config-get` answers a `Dhcp4` that names that database and holds NO reservation.
               `reservation-get-page` pages through the `hosts` table in `host_id` order as Kea's own reservation dicts (`limit`, `from`, `source-index`;
               `next` when a page is full); `reservation-add`, `reservation-del` and `reservation-get` act on the same rows, so a write leaves the table as
               Kea's own command would: result 0, 3 for a client that is not there, 1 for a client Kea already has, 4 for an address the subnet already reserves.
  "config"     Kea has no hosts database. The reservations are INSIDE `config-get` (the global ones under `Dhcp4.reservations`, the others under their
               subnet's `reservations`), built once from the seeded rows. The configuration is `self.helper`'s (`tests/_kea_host_fakes.FakeHelper`): the
               change set's own `apply-config` replaces it, so the next `config-get` answers what the change set wrote. The host commands are answered
               "not supported" (result 2, a hook that is not loaded) and are listed in `.refused`: Jen sends none of them to a Kea like this.

Every command sent is kept in `.calls`. `reservation-get-page` and `config-get` are counted and are NOT passed to `fallback` (the record's `_kea_reply`
lists every command it is sent, and a read that the record never made is not a difference of an answer); every other command goes to `fallback`.
"""

import copy
import json
import re

from jen.services.kea_store.model import IDENTIFIER_TYPES
from tests._kea_host_fakes import FakeHelper

HOST_HOOK = "/usr/lib/x86_64-linux-gnu/kea/hooks/libdhcp_host_cmds.so"
LEASE_HOOK = "/usr/lib/x86_64-linux-gnu/kea/hooks/libdhcp_lease_cmds.so"

_COLUMNS = (
    "SELECT host_id, HEX(dhcp_identifier) AS ident, dhcp_identifier_type AS kind, dhcp4_subnet_id AS subnet, INET_NTOA(ipv4_address) AS ip, "
    "ipv4_address AS number, hostname, dhcp4_client_classes AS classes FROM hosts WHERE dhcp4_subnet_id IS NOT NULL"
)


def _colons(hexed):
    hexed = (hexed or "").lower()
    return ":".join(hexed[i : i + 2] for i in range(0, len(hexed), 2))


def _bare(text):
    return re.sub(r"[^0-9a-f]", "", str(text).lower())


def _option_of(code, formatted):
    option = {"code": int(code), "data": formatted, "space": "dhcp4", "csv-format": True, "always-send": False}
    if int(code) == 6:
        option["name"] = "domain-name-servers"
    return option


def reservation_of(row, options) -> dict:
    """One row of `hosts` (and its `dhcp4_options` rows) as Kea's API gives a reservation, without a `subnet-id`."""
    found = {IDENTIFIER_TYPES[int(row["kind"])]: _colons(row["ident"])}
    if row["number"]:
        found["ip-address"] = row["ip"]
    if row["hostname"]:
        found["hostname"] = row["hostname"]
    if row["classes"]:
        found["client-classes"] = [name for name in str(row["classes"]).split(",") if name]
    if options:
        found["option-data"] = [_option_of(o["code"], o["formatted_value"]) for o in options]
    return found


class KeaWithHosts:
    def __init__(self, db, mode, fallback=None):
        assert mode in ("database", "config"), mode
        self.db = db
        self.mode = mode
        self.fallback = fallback
        self.calls = []
        self.fail = {}
        self.page_calls = []  # the arguments of every reservation-get-page
        self.config_gets = 0
        self.refused = []  # a host command sent to a Kea that has no hosts database
        self.helper = FakeHelper()
        if mode == "config":
            self._hand_over_the_rows()

    # ── the rows of the table ────────────────────────────────────────────────

    def _select(self, where="", params=()):
        self.db.commit()  # this connection's next read sees what the test, or Jen, has written since
        with self.db.cursor() as cur:
            cur.execute(f"{_COLUMNS} {where} ORDER BY host_id", params)  # nosec B608 - the stand-in's own fixed fragments
            rows = list(cur.fetchall())
            options = {}
            if rows:
                cur.execute(
                    "SELECT host_id, code, formatted_value FROM dhcp4_options WHERE host_id IS NOT NULL ORDER BY option_id"
                )
                for option in cur.fetchall():
                    options.setdefault(option["host_id"], []).append(option)
        self.db.commit()
        return rows, options

    def table_reservations(self, where="", params=()):
        """`[(host_id, subnet id, reservation)]` of the table, by host id."""
        rows, options = self._select(where, params)
        return [(row["host_id"], int(row["subnet"]), reservation_of(row, options.get(row["host_id"]))) for row in rows]

    # ── world B: the same reservations in the configuration ───────────────────

    def _hand_over_the_rows(self):
        base = self.fallback("config-get", "dhcp4")["arguments"]["Dhcp4"]
        cfg = copy.deepcopy(base)
        cfg["lease-database"] = {"type": "mysql", "name": "kea", "host": "db.example"}
        cfg["hooks-libraries"] = [{"library": LEASE_HOOK}]
        self.seeded = 0
        for _host_id, subnet_id, reservation in self.table_reservations():
            self.seeded += 1
            if subnet_id == 0:
                cfg.setdefault("reservations", []).append(reservation)
                continue
            subnet = next(s for s in cfg["subnet4"] if s["id"] == subnet_id)
            subnet.setdefault("reservations", []).append(reservation)
        self.helper.configs[(1, "dhcp4")] = {"Dhcp4": cfg}
        self.helper.responses["test-config"] = {"ok": True}
        self.helper.responses["apply-config"] = self._apply
        self.helper.responses["service"] = {"ok": True, "unit": "kea-dhcp4-server", "state": "active"}

    def _apply(self, server, op, payload):
        self.helper.configs[(1, "dhcp4")] = copy.deepcopy(payload["config"])
        return {"ok": True, "backup": None}

    @property
    def dhcp4(self):
        return self.helper.configs[(1, "dhcp4")]["Dhcp4"]

    def reservations_in_config(self) -> list:
        """`[(subnet id, reservation)]` of the configuration the stand-in holds now: global first, then each subnet's in the file's order."""
        out = [(0, r) for r in self.dhcp4.get("reservations") or []]
        for subnet in self.dhcp4.get("subnet4") or []:
            out += [(subnet["id"], r) for r in subnet.get("reservations") or []]
        return out

    # ── what config-get answers ──────────────────────────────────────────────

    def _config_get(self, *args, **kwargs):
        self.config_gets += 1
        if self.mode == "config":
            return {"result": 0, "arguments": {"Dhcp4": copy.deepcopy(self.dhcp4)}}
        reply = self.fallback("config-get", *args, **kwargs)
        cfg = copy.deepcopy(reply["arguments"]["Dhcp4"])
        cfg["lease-database"] = {"type": "mysql", "name": "kea", "host": "db.example"}
        cfg["hosts-database"] = {"type": "mysql", "name": "kea", "host": "db.example"}
        cfg["hooks-libraries"] = [{"library": LEASE_HOOK}, {"library": HOST_HOOK}]
        return {"result": 0, "arguments": {"Dhcp4": cfg}}

    # ── the host commands of a hosts database ────────────────────────────────

    def _page(self, arguments):
        self.page_calls.append(dict(arguments))
        limit = int(arguments["limit"])
        after = int(arguments["from"]) if arguments.get("from") not in (None, "start", 0, "0") else 0
        rows = list(self.table_reservations("AND host_id > %s", (after,)))[:limit]
        if not rows:
            return {"result": 3, "text": "0 IPv4 host(s) found.", "arguments": {"hosts": [], "count": 0}}
        hosts = [{**reservation, "subnet-id": subnet} for _host_id, subnet, reservation in rows]
        out = {"hosts": hosts, "count": len(hosts)}
        # every page of a real Kea that holds a reservation says which source it came from (lane K of Q268); the read ends on result 3
        out["next"] = {"from": rows[-1][0], "source-index": 1}
        return {"result": 0, "text": f"{len(hosts)} IPv4 host(s) found.", "arguments": out}

    def _find(self, arguments):
        kind = IDENTIFIER_TYPES.index(arguments["identifier-type"])
        rows = self.table_reservations(
            "AND dhcp4_subnet_id = %s AND dhcp_identifier_type = %s AND HEX(dhcp_identifier) = %s",
            (arguments["subnet-id"], kind, _bare(arguments["identifier"]).upper()),
        )
        return kind, rows

    def _add(self, arguments):
        res = arguments["reservation"]
        name = next((n for n in IDENTIFIER_TYPES if n in res), None)
        if name is None:
            return {"result": 1, "text": "no identifier"}
        subnet = int(res["subnet-id"])
        kind = IDENTIFIER_TYPES.index(name)
        ident = _bare(res[name]).upper()
        if self._find({"subnet-id": subnet, "identifier-type": name, "identifier": ident})[1]:
            return {"result": 1, "text": "Database duplicate entry error"}
        if res.get("ip-address") and self.table_reservations(
            "AND dhcp4_subnet_id = %s AND ipv4_address = INET_ATON(%s)", (subnet, res["ip-address"])
        ):
            return {"result": 4, "text": "Host entry already exists for this address"}
        with self.db.cursor() as cur:
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname, dhcp4_client_classes) "
                "VALUES (UNHEX(%s), %s, %s, INET_ATON(%s), %s, %s)",
                (
                    ident,
                    kind,
                    subnet,
                    res.get("ip-address"),
                    res.get("hostname") or None,
                    ",".join(res.get("client-classes") or []) or None,
                ),
            )
            host_id = cur.lastrowid
            for option in res.get("option-data") or []:
                code = option.get("code") or (6 if option.get("name") == "domain-name-servers" else None)
                cur.execute(
                    "INSERT INTO dhcp4_options (code, value, formatted_value, space, persistent, host_id, scope_id, client_classes) "
                    "VALUES (%s, NULL, %s, 'dhcp4', 0, %s, 3, '[]')",
                    (code, option.get("data"), host_id),
                )
        self.db.commit()
        return {"result": 0, "text": "Host added."}

    def _delete(self, arguments):
        _kind, rows = self._find(arguments)
        if not rows:
            return {"result": 3, "text": "Host not deleted (not found)."}
        with self.db.cursor() as cur:
            for host_id, _subnet, _res in rows:
                cur.execute("DELETE FROM dhcp4_options WHERE host_id = %s", (host_id,))
                cur.execute("DELETE FROM hosts WHERE host_id = %s", (host_id,))
        self.db.commit()
        return {"result": 0, "text": "Host deleted."}

    # ── the door ─────────────────────────────────────────────────────────────

    def __call__(self, command, *args, **kwargs):
        arguments = kwargs["arguments"] if "arguments" in kwargs else (args[1] if len(args) > 1 else None)
        arguments = arguments or {}
        self.calls.append((command, json.loads(json.dumps(arguments, default=str))))
        if command in self.fail:
            return self.fail[command]
        if command == "config-get":
            return self._config_get(*args, **kwargs)
        if command in (
            "reservation-get-page",
            "reservation-add",
            "reservation-del",
            "reservation-get",
            "reservation-update",
        ) and (self.mode == "config"):
            self.refused.append((command, arguments))
            return {"result": 2, "text": f"'{command}' command not supported."}
        if command == "reservation-get-page":
            return self._page(arguments)
        if command in ("reservation-add", "reservation-del", "reservation-get", "reservation-update"):
            self.fallback(command, *args, **kwargs)  # the record's own list of what Kea was sent
            if command == "reservation-update":
                # (Q270, FACTS.md K3) the whole reservation replaces the row: Kea does a delete and an add
                res = arguments["reservation"]
                name = next((n for n in IDENTIFIER_TYPES if n in res), None)
                if (
                    name is None
                    or self._delete({"subnet-id": res["subnet-id"], "identifier-type": name, "identifier": res[name]})[
                        "result"
                    ]
                    != 0
                ):
                    return {"result": 1, "text": "Host not updated (not found)."}
                reply = self._add(arguments)
                return reply if reply["result"] != 0 else {"result": 0, "text": "Host updated."}
            if command == "reservation-add":
                return self._add(arguments)
            if command == "reservation-del":
                return self._delete(arguments)
            _kind, rows = self._find(arguments)
            if not rows:
                return {"result": 3, "text": "Host not found."}
            return {"result": 0, "text": "Host found.", "arguments": {**rows[0][2], "subnet-id": rows[0][1]}}
        return self.fallback(command, *args, **kwargs)

    def sent(self, name):
        return [a for c, a in self.calls if c == name]

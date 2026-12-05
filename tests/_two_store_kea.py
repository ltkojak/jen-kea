"""
tests/_two_store_kea.py
───────────────────────
Q270 lane R - ONE stand-in kea-dhcp4 for the tests of "a reservation is read, changed, checked and put back in ONE store": a REAL local HTTP server (never a
mocked `urlopen`) that keeps TWO stores of reservations, the configuration FILE's (`file`) and a hosts DATABASE's (`database`, a list: Kea's schema has no
unique index on the address, so two rows may sit at one address), and answers the host commands the way real kea-dhcp4 3.0.5, 3.2.1 and 3.3.4 answered them
(`pass/q270/k/FACTS.md`, measured on MySQL and PostgreSQL; every behavior below names its cell).

  reservation-get      K1  no target / `all`: the FILE's copy when the client is in both stores, else the database's; `database`: the database's copy only
                           (result 3 "Host not found." for a client only the file holds); `memory`: the file's copy only. A database reply carries no `host-id`
  reservation-del      K2  no target / `database`: the database's row (result 3 "Host not deleted (not found)." for a file-only client, the file's copy untouched)
  reservation-add      K2  no target / `database`: the database; `memory`: the file's copy. Refused with result 1 when `refuse_add` is set (a text, or a callable(reservation) -> text or None), and with
                           "Database duplicate entry error" for a second row of the same client in the subnet, or (switch true or absent) at an address another row holds
  reservation-update   K3  no target / `database`: replaces the WHOLE reservation (what is not sent is dropped); "Host not updated (not found)." (result 1) for a
                           client the database does not hold; the add half refused ("Database duplicate entry error", K3 f, or `refuse_update`) leaves the row GONE
  reservation-get-page K4  page 1 the file's reservations (source-index 0), then the database's (source-index 1); `operation-target` is not read at all
  config-get           the running Dhcp4 section: the file's reservations by subnet, `ip-reservations-unique` when it is not None, a hosts database and host_cmds

Switches: `ip_unique` (None absent, True, False), `hosts_database`, `refuse_add`, `refuse_update`, and `lose[command] = "before" | "after" | "late"` (`lose_on[command]` names which ordinals of that command, else every one): the reply is never
sent (the connection is closed); "before" does not run the command, "after" runs it, "late" runs it `late_delay` seconds later (a Kea that answers the command after
Jen has given up). `received` holds every command with its arguments, lost ones too.
"""

import copy
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    from jen.services.kea_config_edit import identifier_bytes
except ImportError:  # the trees before Q270 kept the rule in `kea_api_config`, and before Q270 lane T nowhere (so the stand-in also runs against them, as a control)
    try:
        from jen.services.kea_api_config import identifier_bytes
    except ImportError:

        def identifier_bytes(value):
            return value.replace(":", "").upper() if isinstance(value, str) else None


ID_TYPES = ("hw-address", "duid", "circuit-id", "client-id", "flex-id")
DUPLICATE = "Database duplicate entry error"


def _identity(reservation):
    """`(subnet-id, identifier type, bytes as hex)` of a reservation or None."""
    for name in ID_TYPES:
        if name in reservation:
            return reservation.get("subnet-id"), name, identifier_bytes(reservation[name])
    return None


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def do_POST(self):
        fake = self.server.fake
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        command, arguments = body.get("command"), copy.deepcopy(body.get("arguments") or {})
        with fake.lock:
            fake.received.append((command, copy.deepcopy(arguments)))
            nth = sum(1 for name, _a in fake.received if name == command)
            mode = fake.lose.get(command)
            if mode and fake.lose_on.get(command) and nth not in fake.lose_on[command]:
                mode = None
            if mode == "before":
                self.close_connection = True
                return
            if mode == "late":
                threading.Timer(fake.late_delay, fake.run, (command, arguments)).start()
                self.close_connection = True
                return
            reply = fake.run(command, arguments)
        if mode == "after":
            self.close_connection = True
            return
        data = json.dumps([reply]).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class TwoStoreKea:
    def __init__(self, subnets=None):
        self.lock = threading.RLock()
        self.file: list = []  # the configuration file's reservations, each with its `subnet-id`
        self.database: list = []  # the hosts database's rows, each with its `subnet-id`
        self.subnets = subnets or {7: "10.77.0.0/24"}
        self.ip_unique = None
        self.hosts_database = True
        self.refuse_add = None
        self.refuse_update = None  # the add half of an update is refused: the row is gone (K3 f)
        self.reject_update = None  # an update refused BEFORE it touches the row (the row is kept)
        self.hooks: dict = {}  # {command: callable(fake)} run when that command arrives, before it is answered
        self.script_pages: list = []  # replies to `reservation-get-page` served in order, in place of the stores (a page of a source Jen must leave out)
        self.lose: dict = {}
        self.lose_on: dict = {}  # {command: {1-based ordinals of that command to lose}}; a command not named here is lost every time
        self.late_delay = 0.3
        self.received: list = []
        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._httpd.daemon_threads = True
        self._httpd.fake = self
        self.url = f"http://127.0.0.1:{self._httpd.server_port}/"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._httpd.shutdown()
        self._httpd.server_close()

    # what a test reads
    def sent(self, command):
        return [arguments for name, arguments in self.received if name == command]

    def stores(self):
        """BOTH stores, exactly: the assertion every scenario ends with."""
        with self.lock:
            return {"file": copy.deepcopy(self.file), "database": copy.deepcopy(self.database)}

    # the commands
    def _find(self, store, subnet, id_type, hexed):
        return [
            i
            for i, row in enumerate(store)
            if row.get("subnet-id") == subnet
            and id_type in row
            and hexed is not None
            and identifier_bytes(row[id_type]) == hexed
        ]

    @staticmethod
    def _target(arguments):
        return arguments.get("operation-target")

    def run(self, command, arguments):
        with self.lock:
            if command in self.hooks:
                self.hooks[command](self)
            return getattr(self, "_" + (command or "").replace("-", "_"), self._unknown)(arguments)

    def _unknown(self, arguments):
        return {"result": 0, "arguments": {}}

    def _which(self, arguments):
        """The stores a get or a delete reads, in order (FACTS K1, K2)."""
        target = self._target(arguments)
        if target == "database":
            return [self.database]
        if target == "memory":
            return [self.file]
        if target == "all":
            return [self.file, self.database]
        return [self.file, self.database]

    def _reservation_get(self, arguments):
        subnet, id_type = arguments.get("subnet-id"), arguments.get("identifier-type")
        hexed = identifier_bytes(arguments.get("identifier"))
        for store in self._which(arguments):
            found = self._find(store, subnet, id_type, hexed)
            if found:
                return {"result": 0, "text": "Host found.", "arguments": copy.deepcopy(store[found[0]])}
        return {"result": 3, "text": "Host not found."}

    def _reservation_del(self, arguments):
        subnet, id_type = arguments.get("subnet-id"), arguments.get("identifier-type")
        hexed = identifier_bytes(arguments.get("identifier"))
        target = self._target(arguments)
        stores = {"memory": [self.file], "all": [self.file, self.database]}.get(target, [self.database])
        for store in stores:
            found = self._find(store, subnet, id_type, hexed)
            if found:
                del store[found[0]]
                return {"result": 0, "text": "Host deleted."}
        return {"result": 3, "text": "Host not deleted (not found)."}

    def _would_duplicate(self, store, reservation):
        """K3 f: Kea's own refusal of an add to the database."""
        subnet, id_type, hexed = _identity(reservation)
        if self._find(store, subnet, id_type, hexed):
            return True
        address = reservation.get("ip-address")
        return bool(
            self.ip_unique is not False
            and address
            and any(row.get("subnet-id") == subnet and row.get("ip-address") == address for row in store)
        )

    def _reservation_add(self, arguments):
        reservation = copy.deepcopy(arguments.get("reservation") or {})
        target = self._target(arguments)
        if target not in (None, "database", "memory", "all", "default"):
            return {
                "result": 1,
                "text": f"The 'operation-target' value ({target}) is not within expected set: (memory, database, all, default)",
            }
        refused = self.refuse_add(reservation) if callable(self.refuse_add) else self.refuse_add
        if refused:
            return {"result": 1, "text": refused}
        store = self.file if target == "memory" else self.database
        if self._would_duplicate(store, reservation):
            return {"result": 1, "text": DUPLICATE}
        store.append(reservation)
        return {"result": 0, "text": "Host added."}

    def _reservation_update(self, arguments):
        reservation = copy.deepcopy(arguments.get("reservation") or {})
        store = self.file if self._target(arguments) == "memory" else self.database
        subnet, id_type, hexed = _identity(reservation)
        found = self._find(store, subnet, id_type, hexed)
        if not found:
            return {"result": 1, "text": "Host not updated (not found)."}
        if self.reject_update:
            return {"result": 1, "text": self.reject_update}
        del store[found[0]]  # Kea's update is a delete and an add: when the add is refused the row is gone (K3 f)
        if self.refuse_update:
            return {"result": 1, "text": self.refuse_update}
        if self._would_duplicate(store, reservation):
            return {"result": 1, "text": DUPLICATE}
        store.append(reservation)
        return {"result": 0, "text": "Host updated."}

    def _reservation_get_page(self, arguments):
        if self.script_pages:
            return copy.deepcopy(self.script_pages.pop(0))
        limit = int(arguments.get("limit") or 1000)
        start, source = int(arguments.get("from") or 0), int(arguments.get("source-index") or 0)
        sources = [self.file, self.database]
        while source < len(sources) and start >= len(sources[source]):
            source, start = source + 1, 0
        if source >= len(sources):
            return {"result": 3, "text": "0 IPv4 host(s) found.", "arguments": {"hosts": [], "count": 0}}
        hosts = copy.deepcopy(sources[source][start : start + limit])
        return {
            "result": 0,
            "text": f"{len(hosts)} IPv4 host(s) found.",
            "arguments": {
                "hosts": hosts,
                "count": len(hosts),
                "next": {"from": start + len(hosts), "source-index": source},
            },
        }

    def dhcp4(self):
        subnets = []
        top = [{k: v for k, v in r.items() if k != "subnet-id"} for r in self.file if r.get("subnet-id") == 0]
        for subnet_id, cidr in self.subnets.items():
            mine = [
                {k: v for k, v in r.items() if k != "subnet-id"} for r in self.file if r.get("subnet-id") == subnet_id
            ]
            subnets.append({"id": subnet_id, "subnet": cidr, "pools": [], "reservations": mine})
        cfg = {
            "subnet4": subnets,
            "hooks-libraries": [
                {"library": "/usr/lib/kea/hooks/libdhcp_host_cmds.so"},
                {"library": "/usr/lib/kea/hooks/libdhcp_lease_cmds.so"},
            ],
            "lease-database": {"type": "memfile"},
        }
        if top:
            cfg["reservations"] = top
        if self.hosts_database:
            cfg["hosts-database"] = {"type": "mysql", "name": "kea", "host": "db.example"}
        if self.ip_unique is not None:
            cfg["ip-reservations-unique"] = self.ip_unique
        return cfg

    def _config_get(self, arguments):
        return {"result": 0, "arguments": {"Dhcp4": self.dhcp4()}}

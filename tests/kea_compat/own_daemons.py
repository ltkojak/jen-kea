"""
tests/kea_compat/own_daemons.py
────────────────────────────────
(Q282) The daemons the compatibility job starts for the steps that WRITE or that need a pair, each its own container and its own port, apart from the leg's daemons the read-only rows
use: `kea4w` (kea-dhcp4, :8024) and `kea6w` (kea-dhcp6, :8036) for the configuration-over-the-API rows (a refused `config-set` is followed by the previous configuration, the API-only guard,
the round trip over kea-dhcp6; `test_q282_writes.py` and row 10 of `test_config_write.py`), and `kea6ha` a, b (kea-dhcp6, :8046 and :8056, the peers' HA listeners :8501 and :8502) for the HA
readers (`test_q282_ha6.py`). Pure: builds a dict, prints JSON when run as a script (`python -m tests.kea_compat.own_daemons <kea4w|kea6w|kea6ha-a|kea6ha-b>`; the same environment variables as
`kea6_config`).

Every daemon keeps its leases in a PERSISTED lease file of its own (the measurement of a refused `config-set` that leaves the daemon with no lease manager used a persisted file: `pass/q282/s2`
part F), opens no DHCP socket (`"interfaces": []`), and answers over HTTP with the job's basic-authentication files and, beside it, on a unix socket. Only `lease_cmds` is loaded (the one hook
the "does it serve" question needs); the HA pair loads `stat_cmds` and `libdhcp_ha.so` as well.

The daemons are the test's to change: the config directory is mounted read-write and its file is made writable for any account, so that a `config-write` is never a question of who the daemon
runs as. A test that changes one puts it back (`Own.put_back`).
"""

import base64
import copy
import hashlib
import json
import os
import urllib.error
import urllib.request

from tests.kea_compat import kea_config

HOOKS_DIR = os.environ.get("KEA_COMPAT_HOOKS_DIR") or kea_config.HOOKS_DIR
HTTP_PORTS = {"kea4w": 8024, "kea6w": 8036, "kea6ha-a": 8046, "kea6ha-b": 8056}
HA_PORTS = {"kea6ha-a": 8501, "kea6ha-b": 8502}
#: the address a lease the test adds has: inside the subnet, outside the pool
LEASE4 = {"ip-address": "10.77.0.50", "hw-address": "1a:1b:1c:1d:1e:1f", "subnet-id": 1}
LEASE6 = {"ip-address": "2001:db8:77::50", "duid": "1a:1b:1c:1d:1e:ff", "iaid": 1, "subnet-id": 1}
TIMINGS = {"heartbeat-delay": 2000, "max-response-delay": 5000, "max-ack-delay": 1000, "max-unacked-clients": 0}
SERVICES = ("dhcp4", "dhcp6")
SECTION = {"dhcp4": "Dhcp4", "dhcp6": "Dhcp6"}


def _control_sockets(name, http_port, auth_dir, socket_dir):
    return [
        {"socket-type": "unix", "socket-name": f"{socket_dir}/{name}-ctrl.sock"},
        {
            "socket-type": "http",
            "socket-address": "127.0.0.1",
            "socket-port": http_port,
            "authentication": {
                "type": "basic",
                "realm": "kea-compat",
                "directory": auth_dir,
                "clients": [{"user-file": "jen-api.user", "password-file": "jen-api.pw"}],
            },
        },
    ]


def build(
    which,
    auth_dir="/etc/kea",
    socket_dir="/var/run/kea",
    lease_dir="/var/lib/kea",
    hooks_dir=HOOKS_DIR,
    http_port=None,
    severity="INFO",
) -> dict:
    """The configuration of `which` (a key of `HTTP_PORTS`)."""
    if which not in HTTP_PORTS:
        raise ValueError(f"not one of the own daemons: {which}")
    port = http_port or HTTP_PORTS[which]
    libraries = [{"library": f"{hooks_dir}/libdhcp_lease_cmds.so"}]
    if which == "kea4w":
        return {
            "Dhcp4": {
                "interfaces-config": {"interfaces": []},
                "control-sockets": _control_sockets(which, port, auth_dir, socket_dir),
                "lease-database": {
                    "type": "memfile",
                    "persist": True,
                    "name": f"{lease_dir}/{which}-leases4.csv",
                    "lfc-interval": 0,
                },
                "hooks-libraries": libraries,
                "valid-lifetime": 3600,
                "subnet4": [
                    {"id": 1, "subnet": "10.77.0.0/24", "pools": [{"pool": "10.77.0.100 - 10.77.0.200"}]},
                ],
                "loggers": [{"name": "kea-dhcp4", "output-options": [{"output": "stdout"}], "severity": severity}],
            }
        }
    pair = which.startswith("kea6ha")
    identifier = {"kea6w": "02aa00000004", "kea6ha-a": "02aa00000005", "kea6ha-b": "02aa00000006"}[which]
    cfg = {
        "Dhcp6": {
            "interfaces-config": {"interfaces": []},
            "server-id": {"type": "LL", "htype": 1, "identifier": identifier, "persist": False},
            "control-sockets": _control_sockets(which, port, auth_dir, socket_dir),
            "lease-database": {
                "type": "memfile",
                "persist": True,
                "name": f"{lease_dir}/{which}-leases6.csv",
                "lfc-interval": 0,
            },
            "hooks-libraries": libraries,
            "valid-lifetime": 3600,
            "preferred-lifetime": 1800,
            "subnet6": [
                {"id": 1, "subnet": "2001:db8:77::/64", "pools": [{"pool": "2001:db8:77::1000 - 2001:db8:77::1fff"}]},
            ],
            "loggers": [{"name": "kea-dhcp6", "output-options": [{"output": "stdout"}], "severity": severity}],
        }
    }
    if pair:
        me = "a" if which.endswith("-a") else "b"
        names = {"a": "ha6a", "b": "ha6b"}
        cfg["Dhcp6"]["hooks-libraries"] += [
            {"library": f"{hooks_dir}/libdhcp_stat_cmds.so"},
            {
                "library": f"{hooks_dir}/libdhcp_ha.so",
                "parameters": {
                    "high-availability": [
                        {
                            "this-server-name": names[me],
                            "mode": "hot-standby",
                            "peers": [
                                {
                                    "name": "ha6a",
                                    "url": f"http://127.0.0.1:{HA_PORTS['kea6ha-a']}/",
                                    "role": "primary",
                                },
                                {
                                    "name": "ha6b",
                                    "url": f"http://127.0.0.1:{HA_PORTS['kea6ha-b']}/",
                                    "role": "standby",
                                },
                            ],
                            **TIMINGS,
                        }
                    ]
                },
            },
        ]
    return cfg


def digest_of(text: bytes) -> str:
    return hashlib.sha256(text).hexdigest()


# ── what a test asks of a daemon of its own ─────────────────────────────────────────────────────────────────────────────


def _env(service):
    return {"dhcp4": ("KEA_COMPAT_URL4W", "KEA_COMPAT_CONF4W"), "dhcp6": ("KEA_COMPAT_URL6W", "KEA_COMPAT_CONF6W")}[
        service
    ]


def configured(service) -> bool:
    return all(os.environ.get(name) for name in _env(service))


def post(url, command, arguments=None, timeout=60):
    """Kea's own reply to one command by plain HTTP, the test's own client (none of Jen's in between). A fault is a `{"result": -1, "transport": True}`."""
    body = {"command": command}
    if arguments is not None:
        body["arguments"] = arguments
    request = urllib.request.Request(  # nosec B310 - the compat job's own loopback daemon
        url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}
    )
    user, password = os.environ.get("KEA_COMPAT_USER", ""), os.environ.get("KEA_COMPAT_PASS", "")
    if user:
        request.add_header("Authorization", "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode())
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # nosec B310
            reply = json.loads(response.read())
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"result": -1, "text": f"{type(exc).__name__}", "transport": True}
    reply = reply[0] if isinstance(reply, list) and reply else reply
    return reply if isinstance(reply, dict) else {"result": -1, "text": "not an object", "transport": True}


def brief(reply):
    """A reply for an assertion message: the result and Kea's sentence, never the arguments (a `config-get` reply can carry a password)."""
    return {"result": reply.get("result"), "text": str(reply.get("text", ""))[:300]}


def jens_modules(monkeypatch):
    """(Q212, Q282) The product's own transport module against a real daemon. The compatibility job has no Jen database, so the revision store and the stored probe are the in-memory stand-ins
    the unit tests use, and the investigation questions (which read Jen's settings) answer "nothing owed". Returns `(kea_api_config, the store)`."""
    from jen.services import kea_api_config as api
    from tests import _kea_api_world as world

    store = world.install_store(monkeypatch)
    world.install_probes(monkeypatch)
    monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal", lambda server, cfg: "")
    monkeypatch.setattr(
        "jen.services.investigation_logging.file_write_refusal_for", lambda server, cfg, service="dhcp4": ""
    )
    monkeypatch.setattr("jen.services.investigation_logging.restore_window", lambda server, now=None: "")
    return api, store


class Own:
    """One of the job's own daemons of a service: the address, the file, the document it started with, and the way back to it."""

    def __init__(self, service):
        self.service = service
        self.section = SECTION[service]
        url_name, conf_name = _env(service)
        self.url, self.conf = os.environ[url_name], os.environ[conf_name]
        self.lease = LEASE4 if service == "dhcp4" else LEASE6
        self.lease_command = "lease4-get-all" if service == "dhcp4" else "lease6-get-all"
        with open(self.conf, "rb") as fh:
            self.file_bytes = fh.read()
        reply = self.ask("config-get")
        assert reply.get("result") == 0, f"{service}: the daemon did not answer config-get: {brief(reply)}"
        self.body0 = {self.section: copy.deepcopy(reply["arguments"][self.section])}
        self.hash0 = reply["arguments"]["hash"]
        self.mode = os.stat(self.conf).st_mode & 0o777

    # the wire
    def ask(self, command, arguments=None):
        return post(self.url, command, arguments)

    def server(self):
        """The server dict Jen's transport takes for this daemon (the one address is given for both families; the other family's is a closed port)."""
        if self.service == "dhcp4":
            return {
                "id": 1,
                "name": "kea4w-compat",
                "api_url": self.url,
                "api_user": os.environ.get("KEA_COMPAT_USER", ""),
                "api_pass": os.environ.get("KEA_COMPAT_PASS", ""),
            }
        return {
            "id": 1,
            "name": "kea6w-compat",
            "api_url": "http://127.0.0.1:9/",
            "api6_url": self.url,
            "api6_user": os.environ.get("KEA_COMPAT_USER", ""),
            "api6_pass": os.environ.get("KEA_COMPAT_PASS", ""),
        }

    # what it holds
    def digest(self):
        reply = self.ask("config-hash-get")
        return (reply.get("arguments") or {}).get("hash") if reply.get("result") == 0 else None

    def section_now(self):
        reply = self.ask("config-get")
        if reply.get("result") != 0:
            return None
        return reply["arguments"].get(self.section)

    def canonical_now(self):
        section = self.section_now()
        return None if section is None else json.dumps(section, sort_keys=True)

    def file_text(self):
        with open(self.conf, "rb") as fh:
            return fh.read()

    # does it serve: a lease command answers (a result 0 listing, or 3 for none), and "no current lease manager" is the daemon that cannot
    def serving(self):
        reply = self.ask(self.lease_command)
        return reply.get("result") in (0, 3) and "lease manager" not in str(reply.get("text", "")), reply

    def leases(self):
        reply = self.ask(self.lease_command)
        return sorted(x.get("ip-address") for x in (reply.get("arguments") or {}).get("leases", []) if x)

    def add_lease(self):
        if self.lease["ip-address"] in self.leases():
            return
        command = "lease4-add" if self.service == "dhcp4" else "lease6-add"
        reply = self.ask(command, dict(self.lease))
        assert reply.get("result") == 0, f"{self.service}: {command}: {brief(reply)}"

    # the way back: the daemon on the document it started with, the file on the bytes it started with
    def put_back_the_file(self):
        tmp = self.conf + ".restore"
        with open(tmp, "wb") as fh:
            fh.write(self.file_bytes)
        os.chmod(tmp, 0o666)  # the daemon writes this file in place, whoever it runs as
        os.replace(tmp, self.conf)

    def put_back(self):
        """True when the daemon runs the document it started with again (the digest of the start) and serves, and the file has its first bytes."""
        if (
            self.digest() != self.hash0 or not self.serving()[0]
        ):  # a refusal at the commit leaves the old digest and no lease manager
            self.ask("config-set", copy.deepcopy(self.body0))
        self.put_back_the_file()
        return self.digest() == self.hash0 and self.serving()[0]


if __name__ == "__main__":
    import sys

    print(
        json.dumps(
            build(
                sys.argv[1],
                auth_dir=os.environ.get("OWN_AUTH_DIR", "/etc/kea"),
                socket_dir=os.environ.get("OWN_SOCKET_DIR", "/var/run/kea"),
                lease_dir=os.environ.get("OWN_LEASE_DIR", "/var/lib/kea"),
                hooks_dir=os.environ.get("OWN_HOOKS_DIR", HOOKS_DIR),
            ),
            indent=2,
        )
    )

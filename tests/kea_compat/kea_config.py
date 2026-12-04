"""
tests/kea_compat/kea_config.py
───────────────────────────────
Q50 — the one Kea configuration the real-Kea compatibility job boots each
Kea version with. Pure: builds a dict, prints JSON when run as a script
(`python -m tests.kea_compat.kea_config > kea-dhcp4.conf`).

Shape: one subnet (10.99.0.0/24, id 1, reached through a relay so no
interface has to match), MySQL lease and host backends on the job's
MariaDB, the two hooks Jen's reservation/lease paths need (host_cmds,
lease_cmds), and both control sockets — unix and http — that a current
Jen deployment can be pointed at (control-sockets is a list from Kea
2.7.2 on; the singular `control-socket` it replaces is gone in 3.x).
"""

import json
import os

HOOKS_DIR = "/usr/lib/kea/hooks"
API_USER = "jen"
API_PASS = "jen_api_pw"

#: (Q268) The two reservations the job's configuration FILE holds in subnet 1 when `reservations=True`: one by hardware address with a DNS option,
#: one by client identifier. Outside the pool, in addresses and identifiers no other module of this suite uses.
FILE_RESERVATIONS = [
    {
        "hw-address": "aa:bb:cc:99:00:01",
        "ip-address": "10.99.0.50",
        "hostname": "compat-file-hw",
        "option-data": [{"name": "domain-name-servers", "data": "10.99.0.2"}],
    },
    {"client-id": "01:aa:bb:cc:99:00:02", "ip-address": "10.99.0.51", "hostname": "compat-file-cid"},
]


#: (Q269, R35) The database the daemon keeps its leases and reservations in: `mysql` (the default) or `pgsql`, from $KEA_COMPAT_DB_KIND. The PostgreSQL
#: legs of kea-compat.yml run the same rows against it; Jen has no driver for it and reads and writes through Kea.
DB_KINDS = {"mysql": ("mysql", "libdhcp_mysql.so"), "pgsql": ("postgresql", "libdhcp_pgsql.so")}


def db_kind() -> str:
    kind = os.environ.get("KEA_COMPAT_DB_KIND", "mysql") or "mysql"
    if kind not in DB_KINDS:
        raise ValueError(f"KEA_COMPAT_DB_KIND must be one of {sorted(DB_KINDS)}, not {kind!r}")
    return kind


def db_type() -> str:
    """The `type` Kea's configuration names for this leg's database."""
    return DB_KINDS[db_kind()][0]


def build(
    db_host="127.0.0.1",
    db_name="kea",
    db_user="kea",
    db_pass="kea_pw",
    http_port=8004,
    severity="INFO",
    debuglevel=None,
    probe=False,
    ddns=False,
    forms=False,
    reservations=False,
) -> dict:
    """`severity`/`debuglevel` set the kea-dhcp4 logger (the log-level probe, Q135, boots one daemon per level);
    `probe=True` adds what that probe needs on top of the compat config: two client classes whose tests read the
    vendor and user class options, and `store-extended-info` so the relay-agent options reach the lease row.
    `ddns=True` (v5.68.0-beta.9, Q144) turns DNS updates on toward a kea-dhcp-ddns that is NOT running, so the daemon logs its own
    DHCP4_DDNS_REQUEST_SEND_FAILED line - the probe records what that line carries."""
    backend = {"type": db_type(), "host": db_host, "name": db_name, "user": db_user, "password": db_pass}
    cfg = {
        "Dhcp4": {
            # udp sockets + no hard failure when an interface can't be
            # opened: a CI runner's NICs are none of this job's business.
            "interfaces-config": {
                "interfaces": ["*"],
                "dhcp-socket-type": "udp",
                "service-sockets-require-all": False,
                "service-sockets-max-retries": 0,
            },
            "control-sockets": [
                {"socket-type": "unix", "socket-name": "/var/run/kea/kea4-ctrl.sock"},
                {
                    "socket-type": "http",
                    "socket-address": "127.0.0.1",
                    "socket-port": http_port,
                    # Kea 3.2+ refuses an http control socket with neither
                    # TLS nor authentication ("Unsecured HTTP control channel"); clear-text
                    # user/password are refused too, hence the two files
                    # (3.0 resolves them against `directory`, default /).
                    "authentication": {
                        "type": "basic",
                        "realm": "kea-compat",
                        "directory": "/etc/kea",
                        "clients": [{"user-file": "jen-api.user", "password-file": "jen-api.pw"}],
                    },
                },
            ],
            "lease-database": dict(backend),
            "hosts-database": dict(backend),
            "hooks-libraries": [
                # Kea 3.0+ ships its database backends as hooks: without
                # libdhcp_mysql the daemon has no "mysql" lease/host type
                # (libdhcp_pgsql on a PostgreSQL leg, Q269).
                {"library": f"{HOOKS_DIR}/{DB_KINDS[db_kind()][1]}"},
                {"library": f"{HOOKS_DIR}/libdhcp_lease_cmds.so"},
                {"library": f"{HOOKS_DIR}/libdhcp_host_cmds.so"},
            ],
            "valid-lifetime": 3600,
            "subnet4": [
                {
                    "id": 1,
                    "subnet": "10.99.0.0/24",
                    "pools": [{"pool": "10.99.0.100 - 10.99.0.200"}],
                    "relay": {"ip-addresses": ["10.99.0.1"]},
                    "option-data": [{"name": "routers", "data": "10.99.0.1"}],
                }
            ],
            "loggers": [
                {
                    "name": "kea-dhcp4",
                    "output-options": [{"output": "stdout"}],
                    "severity": severity,
                    **({"debuglevel": debuglevel} if debuglevel is not None else {}),
                }
            ],
        }
    }
    if reservations:
        cfg["Dhcp4"]["subnet4"][0]["reservations"] = json.loads(json.dumps(FILE_RESERVATIONS))
    if probe:
        dhcp4 = cfg["Dhcp4"]
        dhcp4["store-extended-info"] = True
        dhcp4["client-classes"] = [
            {"name": "jen-probe-vendor", "test": "substring(option[60].hex,0,9) == 'jen-probe'"},
            {"name": "jen-probe-user", "test": "option[77].hex == 0x086a656e2d75736572"},
        ]
    if forms:
        # v5.68.0-beta.10 (Q145, verify first): ONE class per way a person (or Jen's rule builder) could write a test on option 77 and on
        # the relay's circuit id - so the probe can record which of them real Kea matches for a length-prefixed client, for a raw one,
        # and for a circuit id that is not text.
        cfg["Dhcp4"].setdefault("client-classes", [])
        cfg["Dhcp4"]["client-classes"] += [
            {"name": "q145-u77-text", "test": "option[77].hex == 'jen-user'"},
            {"name": "q145-u77-lp", "test": "option[77].hex == 0x086a656e2d75736572"},
            {"name": "q145-u77-raw-hex", "test": "option[77].hex == 0x6a656e2d75736572"},
            {"name": "q145-u77-sub0", "test": "substring(option[77].hex,0,8) == 'jen-user'"},
            {"name": "q145-u77-sub1", "test": "substring(option[77].hex,1,8) == 'jen-user'"},
            {"name": "q145-circuit-text", "test": "relay4[1].hex == 'eth0/1/7'"},
            {"name": "q145-circuit-hex", "test": "relay4[1].hex == 0x657468302f312f37"},
            {"name": "q145-circuit-bin", "test": "relay4[1].hex == 0xdeadbeef"},
        ]
        # ...and the same questions written by Jen's own rule builder (jen/services/kea_classes.py), so that the compat test can prove the
        # builder, real Kea and Explain agree about every one of them
        from jen.services import kea_classes

        for name, field, op, value in (
            ("q145-b-plain-eq", "user_class", "equals", "jen-user"),
            ("q145-b-plain-sw", "user_class", "starts_with", "jen"),
            ("q145-b-lp-eq", "user_class_lp", "equals", "jen-user"),
            ("q145-b-lp-sw", "user_class_lp", "starts_with", "jen"),
        ):
            cfg["Dhcp4"]["client-classes"].append(
                {"name": name, "test": kea_classes.build_expression([{"field": field, "op": op, "value": value}])}
            )
    if ddns:
        dhcp4 = cfg["Dhcp4"]
        dhcp4["dhcp-ddns"] = {
            "enable-updates": True,
            "server-ip": "127.0.0.1",
            "server-port": 53001,
            "sender-ip": "127.0.0.1",
            "sender-port": 0,
            "max-queue-size": 1024,
            "ncr-protocol": "UDP",
            "ncr-format": "JSON",
        }
        dhcp4["ddns-send-updates"] = True
        dhcp4["ddns-override-client-update"] = True
        dhcp4["ddns-qualifying-suffix"] = "probe.example.org"
    return cfg


if __name__ == "__main__":
    print(
        json.dumps(
            build(
                db_host=os.environ.get("KEA_DB_HOST", "127.0.0.1"),
                db_pass=os.environ.get("KEA_DB_PASS", "kea_pw"),
                reservations=True,
            ),
            indent=2,
        )
    )

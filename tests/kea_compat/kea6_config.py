"""
tests/kea_compat/kea6_config.py
────────────────────────────────
(Q275) The one kea-dhcp6 configuration the real-Kea compatibility job boots each Kea version with: the twin of `kea_config.py`. Pure: builds a dict, prints JSON
when run as a script (`python -m tests.kea_compat.kea6_config > kea-dhcp6.conf`).

Shape: three subnets (2001:db8:1::/64 with a pool and a prefix-delegation pool, 2001:db8:2::/64 with two reservations in the file, 2001:db8:3::/64 with a pool),
the leg's own database as lease and hosts database, the hooks the lease and reservation commands need (`lease_cmds`, `host_cmds`, `stat_cmds`), and the
daemon's HTTP control socket on 8006 with the same basic-auth user as the dhcp4 one. A FIXED `server-id` and `interfaces: []`: a daemon that opens no socket
needs an identifier it need not make from an interface (3.0.5 stops without it when only `lo` exists), and a compat job or a test machine has no
DHCP traffic to answer. `backend` is `mysql`, `pgsql` (the leg's `KEA_COMPAT_DB_KIND`) or `memfile` (no database: the form the test machine runs).
"""

import json
import os

from tests.kea_compat.kea_config import DB_KINDS, HOOKS_DIR, db_kind

SERVER_ID = "02aa00000001"
#: (Q276) The second kea-dhcp6 of a leg keeps its leases in a file: `KEA6_BACKEND=memfile KEA6_HTTP_PORT=8016 KEA6_SERVER_ID=02aa00000002 python -m tests.kea_compat.kea6_config`.
#: Another port and another server-id than the first daemon's.
SERVER_ID_LEASE_FILE = "02aa00000002"
HTTP_PORT_LEASE_FILE = 8016
#: (Q278) The third kea-dhcp6 of a leg has NO hook library at all (no `lease_cmds`, no `host_cmds`, no `stat_cmds`) and keeps its leases in a file:
#: `KEA6_BACKEND=memfile KEA6_HTTP_PORT=8026 KEA6_SERVER_ID=02aa00000003 KEA6_HOOKS=none python -m tests.kea_compat.kea6_config`.
SERVER_ID_NO_HOOKS = "02aa00000003"
HTTP_PORT_NO_HOOKS = 8026

#: The two reservations the configuration FILE holds in subnet 2 (the measurement's own, FINDINGS6 section 6): one by duid, one by hw-address with two
#: addresses, a prefix, an option and a user-context.
FILE_RESERVATIONS = [
    {"duid": "00:03:00:01:02:bb:00:00:00:01", "ip-addresses": ["2001:db8:2::10"], "hostname": "cfg-printer"},
    {
        "hw-address": "02:bb:00:00:00:02",
        "ip-addresses": ["2001:db8:2::11", "2001:db8:2::12"],
        "prefixes": ["2001:db8:9000::/56"],
        "hostname": "cfg-router",
        "option-data": [{"name": "dns-servers", "data": "2001:db8:2::1"}],
        "user-context": {"comment": "from the file"},
    },
]


def build(
    db_host="127.0.0.1",
    db_name="kea",
    db_user="kea",
    db_pass="kea_pw",
    http_port=8006,
    severity="INFO",
    backend=None,
    auth_dir="/etc/kea",
    socket_dir="/var/run/kea",
    hooks_dir=HOOKS_DIR,
    server_id=SERVER_ID,
    hooks=True,
) -> dict:
    """`backend` None means the leg's database (`KEA_COMPAT_DB_KIND`); `memfile` keeps the leases in the daemon's own file and has no hosts database and no
    database hook. `hooks=False` (Q278) loads no hook library at all and is only for `memfile`: a database needs its own hook. `auth_dir` is where `jen-api.user` and `jen-api.pw` are (the dhcp4 daemon's own files are shared)."""
    backend = backend or db_kind()
    if not hooks and backend != "memfile":
        raise ValueError("a daemon with no hook libraries can only keep its leases in a file (memfile)")
    libraries = []
    cfg = {
        "Dhcp6": {
            "interfaces-config": {"interfaces": []},
            "server-id": {"type": "LL", "htype": 1, "identifier": server_id, "persist": False},
            "control-sockets": [
                {"socket-type": "unix", "socket-name": f"{socket_dir}/kea6-ctrl.sock"},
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
            ],
            "valid-lifetime": 3600,
            "preferred-lifetime": 1800,
            "subnet6": [
                {
                    "id": 1,
                    "subnet": "2001:db8:1::/64",
                    "pools": [{"pool": "2001:db8:1::1000 - 2001:db8:1::ffff"}],
                    "pd-pools": [{"prefix": "2001:db8:8000::", "prefix-len": 48, "delegated-len": 56}],
                },
                {
                    "id": 2,
                    "subnet": "2001:db8:2::/64",
                    "pools": [{"pool": "2001:db8:2::1000 - 2001:db8:2::1fff"}],
                    "reservations": json.loads(json.dumps(FILE_RESERVATIONS)),
                },
                {"id": 3, "subnet": "2001:db8:3::/64", "pools": [{"pool": "2001:db8:3::1:0 - 2001:db8:3::ff:ffff"}]},
            ],
            "loggers": [{"name": "kea-dhcp6", "output-options": [{"output": "stdout"}], "severity": severity}],
        }
    }
    d6 = cfg["Dhcp6"]
    if backend == "memfile":
        d6["lease-database"] = {"type": "memfile", "persist": False}
    else:
        if backend not in DB_KINDS:
            raise ValueError(f"backend must be memfile or one of {sorted(DB_KINDS)}, not {backend!r}")
        store = {
            "type": DB_KINDS[backend][0],
            "host": db_host,
            "name": db_name,
            "user": db_user,
            "password": db_pass,
        }
        d6["lease-database"] = dict(store)
        d6["hosts-database"] = dict(store)
        libraries.append({"library": f"{hooks_dir}/{DB_KINDS[backend][1]}"})
    if hooks:
        libraries += [
            {"library": f"{hooks_dir}/libdhcp_{name}.so"} for name in ("lease_cmds", "host_cmds", "stat_cmds")
        ]
    d6["hooks-libraries"] = libraries
    return cfg


if __name__ == "__main__":
    print(
        json.dumps(
            build(
                db_host=os.environ.get("KEA_DB_HOST", "127.0.0.1"),
                db_pass=os.environ.get("KEA_DB_PASS", "kea_pw"),
                backend=os.environ.get("KEA6_BACKEND") or None,
                http_port=int(os.environ.get("KEA6_HTTP_PORT", "8006")),
                server_id=os.environ.get("KEA6_SERVER_ID", SERVER_ID),
                auth_dir=os.environ.get("KEA6_AUTH_DIR", "/etc/kea"),
                socket_dir=os.environ.get("KEA6_SOCKET_DIR", "/var/run/kea"),
                hooks_dir=os.environ.get("KEA6_HOOKS_DIR", HOOKS_DIR),
                hooks=os.environ.get("KEA6_HOOKS", "") != "none",
            ),
            indent=2,
        )
    )

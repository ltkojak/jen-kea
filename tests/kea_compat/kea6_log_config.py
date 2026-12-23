"""
tests/kea_compat/kea6_log_config.py
────────────────────────────────────
(Q283) The configuration of the ONE kea-dhcp6 of the compatibility job that hears a DHCPv6 client: `kea6l`, for `tests/kea_compat/test_log_levels6.py`. Pure: builds a dict,
prints JSON when run as a script (`python -m tests.kea_compat.kea6_log_config > kea-dhcp6.conf`).

Every other kea-dhcp6 of the job opens no DHCP socket (`"interfaces": []`). This one listens on `jen283s`, the server's end of a veth pair whose two ends are both inside the
daemon's own network namespace (`tests/kea_compat/dhcp6_wire.py`): the container is started with `--network none`, so the namespace has `lo` and that pair and no link to
anything. The daemon is therefore reached on its UNIX control socket only (no HTTP socket: nothing outside the namespace could connect to one), and it logs to a FILE, which is
what Jen reads on a Kea host.

Shape: a fixed `server-id`, leases in memory, one subnet selected by the interface with an address pool and a delegated-prefix pool, and one class that matches the vendor
class the client of `dhcp6_wire.py` sends, so that the class list of debuglevel 45 has a class of the file in it.
"""

import json
import os

SERVER_IF = "jen283s"
SERVER_ID = "02aa00000007"
SUBNET = "2001:db8:283::/64"
POOL = "2001:db8:283::1000 - 2001:db8:283::1fff"
PD_PREFIX = "2001:db8:8283::"
CLASS = "jen-probe6-vendor"
ENTERPRISE = 4491
SOCKET_NAME = "kea6l-ctrl.sock"
LOG_NAME = "kea-dhcp6.log"


def logger(severity="INFO", debuglevel=None, log_dir="/var/log/kea") -> dict:
    entry = {"name": "kea-dhcp6", "output-options": [{"output": f"{log_dir}/{LOG_NAME}"}], "severity": severity}
    if debuglevel is not None:
        entry["debuglevel"] = debuglevel
    return entry


def build(severity="INFO", debuglevel=None, socket_dir="/var/run/kea", log_dir="/var/log/kea") -> dict:
    return {
        "Dhcp6": {
            "interfaces-config": {"interfaces": [SERVER_IF]},
            "server-id": {"type": "LL", "htype": 1, "identifier": SERVER_ID, "persist": False},
            "control-sockets": [{"socket-type": "unix", "socket-name": f"{socket_dir}/{SOCKET_NAME}"}],
            "lease-database": {"type": "memfile", "persist": False},
            "valid-lifetime": 3600,
            "preferred-lifetime": 1800,
            "client-classes": [{"name": CLASS, "test": f"vendor-class[{ENTERPRISE}].exists"}],
            "subnet6": [
                {
                    "id": 1,
                    "subnet": SUBNET,
                    "interface": SERVER_IF,
                    "pools": [{"pool": POOL}],
                    "pd-pools": [{"prefix": PD_PREFIX, "prefix-len": 48, "delegated-len": 56}],
                }
            ],
            "loggers": [logger(severity, debuglevel, log_dir)],
        }
    }


if __name__ == "__main__":
    print(
        json.dumps(
            build(
                socket_dir=os.environ.get("KEA6L_SOCKET_DIR", "/var/run/kea"),
                log_dir=os.environ.get("KEA6L_LOG_DIR", "/var/log/kea"),
            ),
            indent=2,
        )
    )

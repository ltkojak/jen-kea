"""
tests/system/stack.py
──────────────────────
Q84 — driving the real stack: `docker compose` to build and start it,
`docker exec` to run things inside it. Nothing here imports Jen; the
Jen-side scenarios run as small scripts INSIDE the `sys-jen` container
(`jen_py`), against the real MariaDB and the real Kea hosts.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COMPOSE_DIR = Path(__file__).resolve().parent / "compose"
COMPOSE_FILE = COMPOSE_DIR / "docker-compose.yml"
#: (Q269, R51) The stack's variant: "" is the stack every scenario before 27 runs on (Kea's leases in memfile with `persist` off, a `kea` database in MariaDB that Jen reads);
#: "leasefile" is the lease-file stack, `SYS_VARIANT=leasefile`: both Kea hosts keep their leases in a persisted memfile and name NO database at all, and Jen's `[kea_db]` host
#: is blank. `docker-compose.leasefile.yml` is laid over the first file; `tests/system/test_leasefile.py` is the only module that runs on it.
VARIANT = os.environ.get("SYS_VARIANT", "")
LEASEFILE = VARIANT == "leasefile"
COMPOSE_FILES = [COMPOSE_FILE] + ([COMPOSE_DIR / "docker-compose.leasefile.yml"] if LEASEFILE else [])
WORK = Path(os.environ.get("SYS_WORK") or (ROOT / "system-work")).resolve()

JEN = "sys-jen"
MARIADB = "sys-mariadb"
KEA_A = "sys-kea-a"
KEA_B = "sys-kea-b"
DNS = "sys-dns"
UPDATER = "sys-updater"
MOSQUITTO = "sys-mosquitto"

JEN_URL = "http://127.0.0.1:5050"
ADMIN_USER = "admin"
ADMIN_PASSWORD = os.environ.get("SYS_ADMIN_PASSWORD", "sys-Adm1n-Pass!")

KEA_CONF = "/etc/kea/kea-dhcp4.conf"
KEA_LOG = "/var/log/kea/kea-dhcp4.log"
#: (Q275) kea-dhcp6 on each default-stack node: its configuration file (written by prepare_workdir beside kea-dhcp4's), its own http control socket (the twin of the
#: :8004 one, which is what `[kea6] api_url` names), its log, and the database it keeps leases and reservations in (Kea's own schema, made by the node's entrypoint).
KEA6_CONF = "/etc/kea/kea-dhcp6.conf"
KEA6_PORT = 8006
KEA6_LOG = "/var/log/kea/kea-dhcp6.log"
KEA6_DB = {"kea-a": "kea6a", "kea-b": "kea6b"}
KEA6_SERVER_ID = {"kea-a": "02aa00000a01", "kea-b": "02aa00000b01"}

# each Kea host's config as the harness first wrote it (filled by the `stack` fixture)
BASELINE: dict = {}


# ── processes ─────────────────────────────────────────────────────────────


def run(cmd, *, check=True, timeout=300, input=None, env=None) -> subprocess.CompletedProcess:
    p = subprocess.run(
        [str(c) for c in cmd],
        capture_output=True,
        text=True,
        timeout=timeout,
        input=input,
        env={**os.environ, **(env or {})},
    )
    if check and p.returncode != 0:
        raise RuntimeError(
            f"{' '.join(map(str, cmd))[:300]}\nexit {p.returncode}\nstdout: {p.stdout[-2000:]}\nstderr: {p.stderr[-2000:]}"
        )
    return p


def compose(*args, check=True, timeout=900) -> subprocess.CompletedProcess:
    return run(
        ["docker", "compose", *[part for f in COMPOSE_FILES for part in ("-f", f)], *args],
        check=check,
        timeout=timeout,
        env={"SYS_WORK": str(WORK)},
    )


def dexec(container, *cmd, user=None, workdir=None, input=None, check=True, timeout=180) -> subprocess.CompletedProcess:
    args = ["docker", "exec"]
    if input is not None:
        args.append("-i")
    if user:
        args += ["-u", user]
    if workdir:
        args += ["-w", workdir]
    return run([*args, container, *cmd], check=check, timeout=timeout, input=input)


def dexec_bg(container, *cmd, user=None) -> subprocess.Popen:
    """A long-running `docker exec` the scenario watches and later reaps."""
    args = ["docker", "exec"]
    if user:
        args += ["-u", user]
    return subprocess.Popen([*args, container, *cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def sh(container, script, **kw) -> subprocess.CompletedProcess:
    return dexec(container, "sh", "-c", script, **kw)


def write_jen_config(text) -> None:
    """(Q278) Rewrite the live jen.config from inside the Jen container, as root and in place. Once Jen has written it, it is www-data's own private file and the runner
    cannot open it; `cat >` keeps its owner and mode, so Jen still reads it."""
    dexec(JEN, "sh", "-c", "cat > /etc/jen/jen.config", user="root", input=text)


def file_exists(container, path) -> bool:
    return dexec(container, "test", "-e", path, check=False).returncode == 0


#: (Q277) the most of one Kea log file the artifact carries (the tail), and the directory the daemons of a Kea node write in
KEA_LOG_CAP = 5 * 1024 * 1024
KEA_LOG_DIR = "/var/log/kea"
_PASSWORD_JSON = re.compile(r'("password"\s*:\s*")(?:[^"\\]|\\.)*(")', re.IGNORECASE)
_PASSWORD_PAIR = re.compile(r"(\bpassword\s*=\s*)[^\s,;\"']+", re.IGNORECASE)


def redact_kea_log(text: str) -> str:
    """(Q277) A Kea log line that carries its configuration (the DHCP4_CONFIG_RECEIVED line at a debug level) names the database password as `"password": "..."`, and
    a database access line may name it as `password=...`: both values are replaced before a log leaves the node."""
    return _PASSWORD_PAIR.sub(r"\1[redacted]", _PASSWORD_JSON.sub(r"\1[redacted]\2", text))


def collect_kea_logs(container, dest: Path, *, cap: int = KEA_LOG_CAP) -> list:
    """(Q277) Copy every file of /var/log/kea in `container` into `dest/<name>`: the last `cap` bytes of it, redacted. Never raises (it runs in a `finally`, and a node
    that is gone is a note in `dest/_collect.txt`, not a second failure). Returns the names written."""
    dest.mkdir(parents=True, exist_ok=True)
    written = []
    try:
        listing = subprocess.run(
            ["docker", "exec", container, "sh", "-c", f'for f in {KEA_LOG_DIR}/*; do [ -f "$f" ] && echo "$f"; done'],
            capture_output=True,
            timeout=60,
        )
        names = [n for n in listing.stdout.decode("utf-8", "replace").splitlines() if n.startswith(KEA_LOG_DIR + "/")]
        if listing.returncode != 0 or not names:
            (dest / "_collect.txt").write_text(
                f"no files read from {KEA_LOG_DIR} in {container} (exit {listing.returncode}): "
                f"{listing.stderr.decode('utf-8', 'replace')[-300:]}\n",
                encoding="utf-8",
            )
        for path in names:
            try:
                p = subprocess.run(
                    ["docker", "exec", container, "tail", "-c", str(cap), path], capture_output=True, timeout=120
                )
                data = p.stdout
                if len(data) >= cap and b"\n" in data:
                    data = data.split(b"\n", 1)[
                        1
                    ]  # the cut fell inside a line: drop the partial one, it could hold half a password
                text = redact_kea_log(data.decode("utf-8", "replace"))
                (dest / os.path.basename(path)).write_bytes(
                    text.encode("utf-8")
                )  # bytes: no newline translation on any host
                written.append(os.path.basename(path))
            except Exception as e:  # one unreadable file never costs the others
                (dest / (os.path.basename(path) + ".error.txt")).write_text(
                    f"{type(e).__name__}: {e}\n", encoding="utf-8"
                )
    except Exception as e:
        (dest / "_collect.txt").write_text(f"{type(e).__name__}: {e}\n", encoding="utf-8")
    return written


def wait_for(predicate, *, timeout=60, interval=0.5, what="condition"):
    end = time.monotonic() + timeout
    last = None
    while time.monotonic() < end:
        try:
            last = predicate()
            if last:
                return last
        except Exception as e:  # a probe that raises is "not yet"
            last = e
        time.sleep(interval)
    raise AssertionError(f"timed out after {timeout}s waiting for {what} (last: {last!r})")


# ── the Jen-side scripts ────────────────────────────────────────────────────

PRELUDE = """
import json, os, sys, time
sys.path.insert(0, "/opt/jen")
os.chdir("/opt/jen")
from jen import create_app, extensions
app = create_app()
def emit(obj):
    print("@@ " + json.dumps(obj, default=str), flush=True)
"""


def parse_emitted(stdout: str) -> list:
    return [json.loads(line[3:]) for line in stdout.splitlines() if line.startswith("@@ ")]


def jen_py(code, *, user="www-data", timeout=300, check=True):
    """Run `code` in a fresh Python process inside the Jen container (real
    config, real MariaDB, real SSH keys). Returns (emitted-objects, result)."""
    p = dexec(JEN, "python3", "-", user=user, input=PRELUDE + "\n" + code, check=check, timeout=timeout)
    return parse_emitted(p.stdout), p


def jen_py_bg(code, *, user="www-data") -> subprocess.Popen:
    args = ["docker", "exec", "-i", "-u", user, JEN, "python3", "-"]
    p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    p.stdin.write(PRELUDE + "\n" + code)
    p.stdin.close()
    p.stdin = None  # communicate() would otherwise try to flush the closed pipe
    return p


# ── the workdir the containers mount ──────────────────────────────────────


def kea_config(name: str, http_port=8004) -> dict:
    return {
        "Dhcp4": {
            "interfaces-config": {
                "interfaces": ["*"],
                "dhcp-socket-type": "udp",
                "service-sockets-require-all": False,
                "service-sockets-max-retries": 0,
            },
            "control-sockets": [
                {
                    "socket-type": "http",
                    "socket-address": "0.0.0.0",
                    "socket-port": http_port,
                    "authentication": {
                        "type": "basic",
                        "realm": "kea-system",
                        "directory": "/etc/kea",
                        "clients": [{"user-file": "jen-api.user", "password-file": "jen-api.pw"}],
                    },
                }
            ],
            "lease-database": (
                {"type": "memfile", "persist": True, "name": "/var/lib/kea/kea-leases4.csv"}
                if LEASEFILE
                else {"type": "memfile", "persist": False}
            ),
            "hooks-libraries": [
                {"library": "/usr/lib/kea/hooks/libdhcp_lease_cmds.so"},
                {"library": "/usr/lib/kea/hooks/libdhcp_host_cmds.so"},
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
                    "output-options": [{"output": KEA_LOG}],
                    "severity": "INFO",
                }
            ],
        }
    }


def kea6_config(name: str) -> dict:
    """(Q275) The kea-dhcp6 of one default-stack node: no interface at all (nothing to open a DHCPv6 socket on, so nothing ever answers a client), a fixed `server-id`
    (without it kea-dhcp6 on a host with no usable interface stops with "unable to find suitable interface for generating a DUID-LLT": Q74 plan FINDINGS6 section 0), one
    interface-less subnet, MariaDB as the lease and the host store (the backend is a hook library from Kea 3.0, so it is the first hook), and the same two command hooks and
    the same kind of control channel as kea-dhcp4's (http with basic authentication, the same two files)."""
    if LEASEFILE:
        return kea6_lease_file_config(name)
    database = {"type": "mysql", "host": "mariadb", "name": KEA6_DB[name], "user": "kea", "password": "kea_pw"}
    return {
        "Dhcp6": {
            "interfaces-config": {"interfaces": []},
            "server-id": {"type": "LL", "htype": 1, "identifier": KEA6_SERVER_ID[name], "persist": False},
            "control-sockets": [
                {
                    "socket-type": "http",
                    "socket-address": "0.0.0.0",
                    "socket-port": KEA6_PORT,
                    "authentication": {
                        "type": "basic",
                        "realm": "kea-system",
                        "directory": "/etc/kea",
                        "clients": [{"user-file": "jen-api.user", "password-file": "jen-api.pw"}],
                    },
                }
            ],
            "lease-database": dict(database),
            "hosts-database": dict(database),
            "hooks-libraries": [
                {"library": "/usr/lib/kea/hooks/libdhcp_mysql.so"},
                {"library": "/usr/lib/kea/hooks/libdhcp_lease_cmds.so"},
                {"library": "/usr/lib/kea/hooks/libdhcp_host_cmds.so"},
            ],
            "valid-lifetime": 3600,
            "subnet6": [
                {
                    "id": 1,
                    "subnet": "2001:db8:1::/64",
                    "pools": [{"pool": "2001:db8:1::100 - 2001:db8:1::1ff"}],
                }
            ],
            "loggers": [
                {
                    "name": "kea-dhcp6",
                    "output-options": [{"output": KEA6_LOG}],
                    "severity": "INFO",
                }
            ],
        }
    }


#: (Q276) The lease-file stack's kea-dhcp6 subnet: the one Jen's `[subnets6]` names, a pool, and a delegated-prefix pool of /52 handing out /56s (scenario 34).
KEA6_LF_SUBNET = "2001:db8:276::/64"
KEA6_LF_LEASE_FILE = "/var/lib/kea/kea-leases6.csv"


def kea6_lease_file_config(name: str) -> dict:
    """(Q276) The kea-dhcp6 of one LEASE-FILE-stack node: what an install with no Kea database runs. Leases in a persisted memfile, NO hosts database and no database hook (so the
    hooks are the three command libraries), no interface and a fixed `server-id` as on the default stack (`kea6_config` above), one subnet with a pool and a delegated-prefix pool, and
    the same kind of control channel as kea-dhcp4's (http with basic authentication, the same two files)."""
    return {
        "Dhcp6": {
            "interfaces-config": {"interfaces": []},
            "server-id": {"type": "LL", "htype": 1, "identifier": KEA6_SERVER_ID[name], "persist": False},
            "control-sockets": [
                {
                    "socket-type": "http",
                    "socket-address": "0.0.0.0",
                    "socket-port": KEA6_PORT,
                    "authentication": {
                        "type": "basic",
                        "realm": "kea-system",
                        "directory": "/etc/kea",
                        "clients": [{"user-file": "jen-api.user", "password-file": "jen-api.pw"}],
                    },
                }
            ],
            "lease-database": {"type": "memfile", "persist": True, "name": KEA6_LF_LEASE_FILE},
            "hooks-libraries": [
                {"library": "/usr/lib/kea/hooks/libdhcp_lease_cmds.so"},
                {"library": "/usr/lib/kea/hooks/libdhcp_host_cmds.so"},
                {"library": "/usr/lib/kea/hooks/libdhcp_stat_cmds.so"},
            ],
            "valid-lifetime": 3600,
            "subnet6": [
                {
                    "id": 1,
                    "subnet": KEA6_LF_SUBNET,
                    "pools": [{"pool": "2001:db8:276::1000-2001:db8:276::1fff"}],
                    "pd-pools": [{"prefix": "2001:db8:276:8000::", "prefix-len": 52, "delegated-len": 56}],
                }
            ],
            "loggers": [
                {
                    "name": "kea-dhcp6",
                    "output-options": [{"output": KEA6_LOG}],
                    "severity": "INFO",
                }
            ],
        }
    }


def jen_config(*, server2_url="http://kea-b:8004/", server2_kea6=False) -> str:
    # (Q269, R51) on the lease-file stack Kea has no database and Jen is told so: `host` blank is "no account"
    kea_db = (
        "[kea_db]\nhost =\n"
        if LEASEFILE
        else "[kea_db]\nhost = mariadb\nuser = kea\npassword = kea_pw\ndatabase = kea\n"
    )
    # (Q275) what Jen needs to reach kea-dhcp6 on the primary: its control socket, its database (Kea's own schema, a database of its own: `[kea6_db]`, not `[kea_db]`'s
    # trimmed tables) and the v6 subnet map the v6 pages and routes list from. IPv6 itself stays OFF in this stack (the `ipv6_enabled` row); scenario 33 switches it on for
    # itself. (Q276) The lease-file stack gets the same `[kea6]` and a `[subnets6]` of its own and NO `[kea6_db]`: its `[kea_db]` has no host, so IPv6 leases are read from
    # kea-dhcp6 itself; scenario 34 switches IPv6 on.
    kea6 = (
        f"""[kea6]
api_url = http://kea-a:{KEA6_PORT}/
api_user = jen
api_pass = jen_api_pw

[subnets6]
1 = v6lan, {KEA6_LF_SUBNET}

"""
        if LEASEFILE
        else f"""[kea6]
api_url = http://kea-a:{KEA6_PORT}/
api_user = jen
api_pass = jen_api_pw

[kea6_db]
host = mariadb
user = kea
password = kea_pw
database = {KEA6_DB["kea-a"]}

[subnets6]
1 = System6, 2001:db8:1::/64

"""
    )
    # (Q278) scenario 36 gives the second host a kea-dhcp6 address of its own (`[kea_server_2] api6_*`: in direct mode a server has none unless it is written), so that "kea-dhcp6 on
    # one host stopped, the other not" has two daemons Jen asks. Every other scenario runs the stack's default, where kea-b has no kea-dhcp6 address.
    server2_v6 = (
        f"api6_url = http://kea-b:{KEA6_PORT}/\napi6_user = jen\napi6_pass = jen_api_pw\n" if server2_kea6 else ""
    )
    return f"""[kea]
name = kea-a
role = primary
ha_mode =
connection_mode = direct
api_url = http://kea-a:8004/
api_user = jen
api_pass = jen_api_pw
dhcp4_log_path = {KEA_LOG}

[kea_server_2]
name = kea-b
role = standby
api_url = {server2_url}
api_pass = jen_api_pw
ssh_host = kea-b
ssh_user = keaadmin
kea_conf = {KEA_CONF}
{server2_v6}
[jen]
credential_model = explicit

[kea_ssh]
host = kea-a
user = keaadmin
key_path = /etc/jen/ssh/jen_rsa
kea_conf = {KEA_CONF}

{kea_db}
[jen_db]
host = mariadb
user = jen
password = jen_pw
database = jen

[server]
http_port = 5050

[subnets]
1 = System, 10.99.0.0/24

{kea6}"""


def _open(path: Path, mode: int):
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, mode)


def prepare_workdir():
    """Everything the containers mount, written before `compose up`. Modes are
    deliberately loose: the containers run as different users (www-data in Jen,
    root in the Kea hosts) and this is a throwaway CI directory."""
    if WORK.exists():
        shutil.rmtree(WORK, ignore_errors=True)
    for sub in (
        "keys",
        "jen-etc",
        "jen-etc/ssh",
        "jen-etc/ssl",
        "jen-etc/backups",
        "kea-a",
        "kea-b",
        "results",
        "mosquitto",
        "mosquitto/certs",
    ):
        _open(WORK / sub, 0o777)

    key = WORK / "keys" / "jen_rsa"
    run(["ssh-keygen", "-q", "-t", "rsa", "-b", "2048", "-m", "PEM", "-N", "", "-f", key, "-C", "jen-system-tests"])
    os.chmod(key, 0o644)  # www-data in the Jen container must be able to read it
    os.chmod(WORK / "keys" / "jen_rsa.pub", 0o644)
    shutil.copy(key, WORK / "jen-etc" / "ssh" / "jen_rsa")
    os.chmod(WORK / "jen-etc" / "ssh" / "jen_rsa", 0o666)

    (WORK / "jen-etc" / "jen.config").write_text(jen_config(), encoding="utf-8")
    os.chmod(WORK / "jen-etc" / "jen.config", 0o666)

    for node in ("kea-a", "kea-b"):
        d = WORK / node
        (d / "kea-dhcp4.conf").write_text(json.dumps(kea_config(node), indent=2), encoding="utf-8")
        # (Q275) the default stack's nodes also run kea-dhcp6, and (Q276) so do the lease-file stack's, on a lease file
        (d / "kea-dhcp6.conf").write_text(json.dumps(kea6_config(node), indent=2), encoding="utf-8")
        (d / "jen-api.user").write_text("jen", encoding="utf-8")
        (d / "jen-api.pw").write_text("jen_api_pw", encoding="utf-8")
        for f in d.iterdir():
            os.chmod(f, 0o644)

    _prepare_mosquitto()


# ── mosquitto (scenario 13, Q101) ──────────────────────────────────────────────

MOSQ_USER = "jenuser"
MOSQ_PASS = "jen_mqtt_pw"
MOSQ_ANON_PORT = 1883
MOSQ_AUTH_PORT = 1884
MOSQ_TLS_PORT = 8883


def _prepare_mosquitto():
    """Three listeners on the one broker (mosquitto.conf's `per_listener_settings true`
    isolates AUTH per listener, not the topic namespace - a subscriber on the anonymous
    listener still sees what is published via the password or TLS listener): anonymous
    (1883), username/password (1884, the passwd file mosquitto_passwd itself must hash - run
    via a throwaway `docker run` of the same broker image, since there is no mosquitto_passwd
    binary on the host), and TLS (8883) against a throwaway self-signed CA (openssl, the same
    tool ssh-keygen above stands in for - both are "verified once, thrown away every run")."""
    mosq = WORK / "mosquitto"
    certs = mosq / "certs"

    # --user matches the container to the host's own uid:gid, so the passwd file it writes is
    # owned by whoever is running this harness, not root or the image's own mosquitto user - the
    # os.chmod() right after this needs to own the file to change its mode at all (bit CI learned
    # the hard way: PermissionError, "Operation not permitted", on a file docker run had left
    # root-owned).
    run(
        [
            "docker",
            "run",
            "--rm",
            "--user",
            f"{os.getuid()}:{os.getgid()}",
            "-v",
            f"{mosq}:/out",
            "eclipse-mosquitto:2",
            "mosquitto_passwd",
            "-b",
            "-c",
            "/out/passwd",
            MOSQ_USER,
            MOSQ_PASS,
        ]
    )
    os.chmod(mosq / "passwd", 0o644)

    run(
        [
            "openssl",
            "req",
            "-x509",
            "-nodes",
            "-newkey",
            "rsa:2048",
            "-days",
            "2",
            "-keyout",
            str(certs / "ca.key"),
            "-out",
            str(certs / "ca.pem"),
            "-subj",
            "/CN=jen-system-tests-mosquitto-ca",
        ]
    )
    run(
        [
            "openssl",
            "req",
            "-nodes",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(certs / "server.key"),
            "-out",
            str(certs / "server.csr"),
            "-subj",
            "/CN=mosquitto",
        ]
    )
    run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(certs / "server.csr"),
            "-CA",
            str(certs / "ca.pem"),
            "-CAkey",
            str(certs / "ca.key"),
            "-CAcreateserial",
            "-out",
            str(certs / "server.pem"),
            "-days",
            "2",
        ]
    )
    for f in certs.iterdir():
        os.chmod(f, 0o644)

    (mosq / "mosquitto.conf").write_text(
        f"""per_listener_settings true

listener {MOSQ_ANON_PORT}
allow_anonymous true

listener {MOSQ_AUTH_PORT}
allow_anonymous false
password_file /mosquitto/config/passwd

listener {MOSQ_TLS_PORT}
allow_anonymous true
cafile /mosquitto/certs/ca.pem
certfile /mosquitto/certs/server.pem
keyfile /mosquitto/certs/server.key

persistence false
log_dest stdout
""",
        encoding="utf-8",
    )
    os.chmod(mosq / "mosquitto.conf", 0o644)


def mosquitto_up() -> bool:
    """The broker answers on its plain anonymous listener - `docker exec`'s own mosquitto_sub,
    one message with a short timeout, no error means it connected."""
    r = dexec(
        MOSQUITTO,
        "mosquitto_sub",
        "-h",
        "localhost",
        "-p",
        str(MOSQ_ANON_PORT),
        "-t",
        "$SYS/broker/version",
        "-C",
        "1",
        "-W",
        "5",
        check=False,
    )
    return r.returncode == 0


# ── the Jen web UI (real HTTP to gunicorn) ─────────────────────────────────


class Web:
    """A logged-in browser-ish session against the real Jen: cookie jar,
    CSRF token scraping, redirects followed."""

    def __init__(self, base=JEN_URL):
        import re

        import requests

        self._re = re
        self.base = base
        self.s = requests.Session()

    def _token(self, html):
        m = self._re.search(r'name="csrf_token"\s+value="([^"]+)"', html) or self._re.search(
            r'value="([^"]+)"\s+name="csrf_token"', html
        )
        return m.group(1) if m else ""

    def login(self, user=ADMIN_USER, password=ADMIN_PASSWORD):
        r = self.s.get(f"{self.base}/login", timeout=20)
        r = self.s.post(
            f"{self.base}/login",
            data={"username": user, "password": password, "csrf_token": self._token(r.text)},
            timeout=20,
        )
        if "/login" in r.url:
            raise AssertionError(f"login failed: {r.status_code} {r.url}")
        return self

    def get(self, path, **kw):
        kw.setdefault("timeout", 60)
        return self.s.get(f"{self.base}{path}", **kw)

    def post(self, path, data=None, page=None, **kw):
        """POST with a CSRF token scraped from `page` (a path to GET first)."""
        kw.setdefault("timeout", 120)
        r = self.s.get(f"{self.base}{page or path}", timeout=30)
        payload = dict(data or {})
        payload["csrf_token"] = self._token(r.text)
        return self.s.post(f"{self.base}{path}", data=payload, **kw)


def jen_healthy() -> bool:
    try:
        with urllib.request.urlopen(f"{JEN_URL}/api/v1/health", timeout=5) as r:
            return r.status == 200 and bool(json.loads(r.read()).get("jen_version"))
    except (urllib.error.URLError, OSError, ValueError):
        return False


def wait_jen_healthy(timeout=120):
    return wait_for(jen_healthy, timeout=timeout, interval=1.0, what="Jen answering /api/v1/health")


# ── the Kea hosts ─────────────────────────────────────────────────────────────


def kea_sha(container) -> str:
    return dexec(container, "sha256sum", KEA_CONF).stdout.split()[0]


def kea_conf_bytes(container) -> str:
    return dexec(container, "cat", KEA_CONF).stdout


def kea_running(container) -> bool:
    return dexec(container, "/usr/local/bin/keactl", "running", check=False).returncode == 0


def sshd_running(container) -> bool:
    """The listener, by its pidfile (its process title is rewritten, so `pgrep -x sshd` never matches it)."""
    return sh(container, "kill -0 $(cat /run/sshd.pid)", check=False).returncode == 0


def sshd_stop(container):
    """Stop the listener: new connections are refused; nothing else on the host changes."""
    sh(container, "kill $(cat /run/sshd.pid)")
    wait_for(lambda: not sshd_running(container), timeout=15, what=f"sshd stopped on {container}")


def kea_answers(host, port=8004) -> bool:
    """Does the daemon itself answer, over its own http control socket?"""
    r = kea_command(host, "version-get", port)
    return bool(r) and r.get("result") == 0


# ── HA (scenario 8 only) ──────────────────────────────────────────────────────


def ha_kea_config(node: str, ips: dict) -> dict:
    """The baseline config plus the HA hook: kea-a primary, kea-b standby,
    hot-standby, each peer's dedicated HA listener on :8005. Kea's HA hook takes
    peer URLs as ADDRESSES (a hostname is refused: "Failed to convert string to address")."""
    cfg = kea_config(node)
    cfg["Dhcp4"]["hooks-libraries"].append(
        {
            "library": "/usr/lib/kea/hooks/libdhcp_ha.so",
            "parameters": {
                "high-availability": [
                    {
                        "this-server-name": node,
                        "mode": "hot-standby",
                        "heartbeat-delay": 3000,
                        "max-response-delay": 6000,
                        "max-ack-delay": 2000,
                        "max-unacked-clients": 0,
                        "multi-threading": {
                            "enable-multi-threading": True,
                            "http-dedicated-listener": True,
                            "http-listener-threads": 2,
                            "http-client-threads": 2,
                        },
                        "peers": [
                            {"name": "kea-a", "url": f"http://{ips['kea-a']}:8005/", "role": "primary"},
                            {"name": "kea-b", "url": f"http://{ips['kea-b']}:8005/", "role": "standby"},
                        ],
                    }
                ]
            },
        }
    )
    return cfg


def kea_command(host, command, port=8004, arguments=None):
    """One command to a daemon's own http control socket, from inside the
    Jen container. Returns the parsed reply (or None when it does not answer).
    (Q269) `arguments` is the command's arguments, for the lease and reservation commands."""
    p = dexec(
        JEN,
        "curl",
        "-s",
        "-m",
        "6",
        "-u",
        "jen:jen_api_pw",
        "-H",
        "Content-Type: application/json",
        "-d",
        json.dumps({"command": command, **({"arguments": arguments} if arguments else {})}),
        f"http://{host}:{port}/",
        check=False,
    )
    try:
        out = json.loads(p.stdout)
    except ValueError:
        return None
    return out[0] if isinstance(out, list) and out else out


def ha_state(host):
    r = kea_command(host, "status-get")
    try:
        return r["arguments"]["high-availability"][0]["ha-servers"]["local"]["state"]
    except (TypeError, KeyError, IndexError):
        return None


def container_ip(container) -> str:
    return run(
        ["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", container]
    ).stdout.strip()


def sentinel_wait(container, path, timeout=120):
    """Block until `path` exists inside `container` (a scenario's Jen-side
    script parks itself there so the harness can break something first)."""
    return wait_for(lambda: file_exists(container, path), timeout=timeout, interval=0.5, what=f"{path} in {container}")

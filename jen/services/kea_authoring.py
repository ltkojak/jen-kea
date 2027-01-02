"""
jen/services/kea_authoring.py
──────────────────────────────
v5.1 — "Author a starting config" for kea-dhcp4.conf / kea-dhcp6.conf.

This is deliberately NOT the same operation as editing an existing
subnet (jen/routes/subnets.py's patch scripts, or kea6.py's
build_subnet6_patch_script()) — those touch one subnet block inside an
existing, working file whose interfaces/HA/hooks/lease-database Jen
never has to understand. This module writes a WHOLE new file, so it has
to get those things right itself, and gets them wrong more expensively
than a bad subnet edit does (kea-dhcp4/6 -t only proves the file
parses, not that it binds anything useful or that Jen's own commands
will work against it).

Design principle, per direct instruction: prefer pulling real values
from an already-working sibling config over autodetecting or asking —
if kea-dhcp4.conf already exists and is genuinely running, generating
kea-dhcp6.conf should reuse its interfaces and DB connection info
rather than re-guessing. Autodetection (reading live interface
addresses over SSH) is the fallback for a truly from-scratch host with
neither protocol configured yet, not the default path.

Deliberately excluded from generation, always:
  - HA peer configuration. A peer relationship encodes real state
    (which server is primary, heartbeat timing) that's much more
    expensive to get wrong than a subnet block — matches the
    "don't guess at things a bad guess is expensive for" principle
    already applied to SSH TOFU and subnet pairing elsewhere in Jen.
    If HA is wanted, add it to the generated file by hand afterward.
  - Anything beyond host_cmds/lease_cmds in hooks-libraries. These two
    are the ones Jen's own command usage actually depends on
    (reservation-add/del needs host_cmds; lease6-get-all style reads
    benefit from lease_cmds) — not a guess at what the operator's
    broader setup might want.
"""

import json
import logging
import os
import posixpath
import re
import shlex

from jen import extensions
from jen.services import kea_says as __kea_says
from jen.services.secret_keys import is_secret_key, without_credentials
from jen.services.text import is_whole

logger = logging.getLogger(__name__)

REQUIRED_HOOKS = ["host_cmds", "lease_cmds"]

#: (Q270, BS5) Kea 3 loads its MySQL backend as a hook: a config that names a MySQL lease or hosts database lists this library, once, by bare file name
#: (`kea-dhcp4 -t` takes one: measured on 3.0.5, `pass/q266/f7_noble.txt`). Without it 3.0.5 passes `-t` and then refuses to start ("unknown database type: mysql").
MYSQL_BACKEND_HOOK = "libdhcp_mysql.so"

#: (Q269, R40) What a config with NO Kea database needs: Jen reads the leases and the hosts database through Kea (`lease4-get-page`, `reservation-get-page`,
#: `stat-lease4-get`), so the three command libraries are loaded, by bare file name (`kea-dhcp4 -t` takes one: measured on 3.0.5, `pass/q266/f7_noble.txt`).
MEMFILE_HOOKS = ["libdhcp_lease_cmds.so", "libdhcp_host_cmds.so", "libdhcp_stat_cmds.so"]
MEMFILE_LEASE_DATABASE = {"type": "memfile", "persist": True, "lfc-interval": 3600}


def has_lease_database(lease_db: dict) -> bool:
    """Whether the store a config is authored for is a MySQL database: `[kea_db]` (or the form) names a host. Else Kea's own lease file (memfile)."""
    return bool(str((lease_db or {}).get("host") or "").strip())


# Kea's own documented defaults (see the ARM) — used only when nothing
# more specific (a sibling config, or the operator's own input) exists.
DEFAULT_TIMERS = {
    "dhcp4": {"valid-lifetime": 86400, "renew-timer": 43200, "rebind-timer": 75600},
    "dhcp6": {"preferred-lifetime": 3000, "valid-lifetime": 7200, "renew-timer": 1000, "rebind-timer": 2000},
}

SIBLING_SERVICE = {"dhcp4": "dhcp6", "dhcp6": "dhcp4"}
SIBLING_DHCP_KEY = {"dhcp4": "Dhcp6", "dhcp6": "Dhcp4"}
DHCP_KEY = {"dhcp4": "Dhcp4", "dhcp6": "Dhcp6"}


_CONF_FILENAMES = {"dhcp4": "kea-dhcp4.conf", "dhcp6": "kea-dhcp6.conf", "d2": "kea-dhcp-ddns.conf"}


def conf_path_for(server: dict, service: str) -> str:
    """
    The path of `service`'s config file on `server` - the one definition every read, write, removal, revert and helper payload goes through.

    The server's configured `kea_conf` IS the dhcp4 file, whatever it is called (v5.69.0-beta.3, Q172: a host whose file is `kea-dhcp4-prod.conf` used to be
    read, written and rolled back as `kea-dhcp4.conf` - a file that does not exist there, or worse one that does). dhcp6 and D2's `kea-dhcp-ddns.conf`
    (v5.23.0, Q19) are the siblings in the same directory, under Kea's own file names - see jen/services/kea6.py's _kea6_conf_path(), the same rule.
    """
    kea4_conf = server.get("kea_conf") or extensions.KEA_CONF
    if service == "dhcp4":
        return kea4_conf
    dirname = posixpath.dirname(kea4_conf)  # a path on the Kea host: always POSIX, whatever Jen runs on
    filename = _CONF_FILENAMES.get(service, "kea-dhcp6.conf")
    return posixpath.join(dirname, filename)


def ca_conf_path_for(server: dict) -> str:
    """The Control Agent's own config file — conventionally sits next to
    kea-dhcp4.conf. Read (not written) to discover the control-socket
    path each service is expected to use, so a freshly-authored config
    is actually reachable through the same CA Jen already talks to."""
    kea4_conf = server.get("kea_conf") or extensions.KEA_CONF
    return posixpath.join(posixpath.dirname(kea4_conf), "kea-ctrl-agent.conf")


def kea_text(raw: bytes) -> str:
    """(Q291) A Kea configuration file's bytes as text, one character for each byte: the helper's `_kea_document` says why, and this is its twin for a host without the helper."""
    return raw.decode("latin-1")


def read_remote_json(ssh, path: str, errors: list | None = None):
    """cat a remote JSON file over SSH and parse it. Returns None if the
    file doesn't exist or isn't valid JSON — never raises, since "the
    file isn't there" is an expected, common outcome here (that's
    exactly the case this whole module exists to help with), not an
    error condition.

    `errors` (v5.69.0-beta.3, Q172) - pass a list and a file that IS there but could not be used (permission denied, not valid JSON) is told apart from
    one that is not: the reason is appended and None still returned, so the caller that offers to create an absent file can refuse for an unreadable one.
    (Without it the command keeps `2>/dev/null` and every failure reads as absent, which is what the sibling-config probes want.)"""
    try:
        # path is validated on save (valid_remote_path) — quoted here too,
        # defense-in-depth, since it's interpolated into a remote shell.
        redirect = "2>/dev/null" if errors is None else "2>&1"
        # (Q290, QJ) `LC_ALL=C` where the message is read: a translated "No such file or directory" would tell a missing file as one that could not be read
        locale = "" if errors is None else "LC_ALL=C "
        _, stdout, _ = ssh.exec_command(f"{locale}cat {shlex.quote(path)} {redirect}")
        raw = kea_text(stdout.read())
        if not raw.strip():
            return None
        if errors is not None and raw.startswith("cat: "):
            if "No such file or directory" not in raw:
                errors.append((raw.strip().splitlines() or [""])[0][:300])
            return None
        return json.loads(raw)
    except ValueError as e:  # not valid JSON (json.JSONDecodeError)
        logger.warning(f"read_remote_json({path}): {e}")
        if errors is not None:
            errors.append(f"not valid JSON: {e}")
        return None
    except Exception as e:
        logger.warning(f"read_remote_json({path}): {e}")
        if errors is not None:
            errors.append(f"could not be read ({type(e).__name__})")
        return None


def detect_ca_socket_path(ssh, server: dict, service: str, read=None):
    """
    Read the Control Agent's own config to find the control-socket path
    it expects for `service` — the CA proxies Jen's API commands to
    kea-dhcp4/6 over this exact unix socket, so a generated config must
    use the same path or Jen's own commands against the new service
    will silently fail to route anywhere. Returns None if the CA config
    isn't found or doesn't mention this service (both real, expected
    outcomes — the caller falls back to a conventional default path).

    `read` (Q290, QJ): `path -> parsed file or None`, the Kea host's way of reading it (the helper first); without it the SSH user's `cat` on `ssh`.
    """
    path = ca_conf_path_for(server)
    cfg = read(path) if read else read_remote_json(ssh, path)
    if not cfg:
        return None
    try:
        sockets = cfg["Control-agent"]["control-sockets"]
        return sockets[service]["socket-name"]
    except (KeyError, TypeError):
        return None


def detect_sibling_config(ssh, server: dict, target_service: str, read=None) -> dict:
    """
    The preferred source of truth per the design principle above: if
    the OTHER protocol's config already exists and is real, pull
    interfaces and lease-database connection info from it rather than
    autodetecting or asking. Returns a dict with `found` (bool) plus
    whatever fields were actually extractable — always returns a valid
    dict shape, callers don't need to null-check individual keys.
    `read` as for detect_ca_socket_path (Q290, QJ).
    """
    result = {
        "found": False,
        "interfaces": [],
        "lease_db_type": "",
        "lease_db_host": "",
        "lease_db_name": "",
        "hooks": [],
    }
    sibling_service = SIBLING_SERVICE[target_service]
    sibling_path = conf_path_for(server, sibling_service)
    cfg = read(sibling_path) if read else read_remote_json(ssh, sibling_path)
    if not cfg:
        return result
    try:
        section = cfg[SIBLING_DHCP_KEY[target_service]]
    except (KeyError, TypeError):
        return result

    result["found"] = True
    result["interfaces"] = section.get("interfaces-config", {}).get("interfaces", [])
    lease_db = section.get("lease-database", {})
    result["lease_db_type"] = lease_db.get("type", "")
    result["lease_db_host"] = lease_db.get("host", "")
    result["lease_db_name"] = lease_db.get("name", "")
    result["hooks"] = [
        os.path.basename(h.get("library", "")).replace("libdhcp_", "").replace(".so", "")
        for h in section.get("hooks-libraries", [])
        if isinstance(h, dict) and h.get("library")
    ]
    return result


def autodetect_interfaces(ssh, service: str) -> list:
    """
    Fallback ONLY — used when detect_sibling_config() found nothing to
    inherit from (a genuinely from-scratch host with neither protocol
    configured yet). Reads live interface addresses over SSH rather
    than asking blind. Returns interface names with a global-scope
    address in the relevant family, excluding loopback; never raises —
    an empty list just means the operator fills interfaces in by hand.
    """
    family = "-6" if service == "dhcp6" else "-4"
    try:
        _, stdout, _ = ssh.exec_command(f"ip {family} addr show scope global 2>/dev/null")
        out = stdout.read().decode()
        interfaces = []
        for line in out.splitlines():
            line = line.strip()
            if line and is_whole(line[0]) and ":" in line:
                name = line.split(":")[1].strip().split("@")[0]
                if name and name != "lo" and name not in interfaces:
                    interfaces.append(name)
        return interfaces
    except Exception as e:
        logger.warning(f"autodetect_interfaces: {e}")
        return []


def autodetect_addresses(ssh) -> list:
    """v5.10.2 — global-scope IP addresses on the Kea host, for the
    'bind the control API here' picker in direct-mode authoring. One
    exec_command; never raises (`[]` on any failure, same contract as
    autodetect_interfaces). Loopback / link-local are dropped."""
    try:
        _, stdout, _ = ssh.exec_command(
            "ip -4 -o addr show scope global 2>/dev/null; ip -6 -o addr show scope global 2>/dev/null"
        )
        out = stdout.read().decode()
        addrs = []
        for line in out.splitlines():
            parts = line.split()
            # "2: eth0    inet 10.0.0.5/24 brd ..." → parts[2] == "inet", parts[3] == "10.0.0.5/24"
            if len(parts) >= 4 and parts[2] in ("inet", "inet6"):
                ip = parts[3].split("/")[0]
                if ip in ("127.0.0.1", "::1") or ip.startswith("fe80") or ip in addrs:
                    continue
                addrs.append(ip)
        return addrs
    except Exception as e:
        logger.warning(f"autodetect_addresses: {e}")
        return []


def redact_secrets(cfg: dict) -> dict:
    """Deep copy of a Kea config with every dict value whose key looks
    like a credential (jen.services.secret_keys.is_secret_key - the one
    definition, shared with the support bundle, Q204 AT4) replaced by "********". For
    the browser preview and the config-history diff/download: the
    server needs the real lease-database / control-socket / HA-peer
    passwords to run `kea-dhcpX -t` or apply the config, the human
    reviewing it does not. Generic so it covers hosts-database(s),
    control-sockets auth clients, HA peers, and whatever comes next —
    never a key like `password-file`, which names a path, not a value.

    (Q229, AO25) A secret is also masked by where it SITS: a string value that carries an http(s) address with user-info (`"url": "http://ha:secret@10.0.0.9:8000/"`) comes back
    without it (`secret_keys.without_userinfo`, the definition the support bundle uses). The key `url` is no credential's name, so the password inside it reached the Config
    history diff an admin reads while the `lease-database` password beside it was masked."""
    if isinstance(cfg, dict):
        return {k: ("********" if is_secret_key(k) else redact_secrets(v)) for k, v in cfg.items()}
    if isinstance(cfg, list):
        return [redact_secrets(v) for v in cfg]
    if isinstance(cfg, str) and "://" in cfg:
        # (Q230, AP9 and the beta.15 review's #2) the user-info of an address of ANY scheme, and the value of a query parameter that is named like a secret: `without_userinfo`
        # reads http(s) only, so `ldap://u:pw@h` and `https://h/hook?token=...` reached the diff
        return without_credentials(cfg)
    return cfg


def _pool_for_cidr(cidr: str) -> str:
    """Whole-CIDR default pool (network address through broadcast/last
    address) — a conservative starting point the operator can narrow
    later via Jen's existing subnet-edit flow. Not attempting to carve
    out gateway/reserved ranges automatically; that's an edit, not an
    authoring decision."""
    import ipaddress

    net = ipaddress.ip_network(cidr, strict=False)
    if net.version == 4:
        hosts = list(net.hosts())
        if not hosts:
            return f"{net.network_address}-{net.broadcast_address}"
        return f"{hosts[0]}-{hosts[-1]}"
    # v6: whole /64 (or whatever prefix) as a range, first host through last.
    first = net.network_address + 1
    last = net.broadcast_address
    return f"{first}-{last}"


def socket_port_from_url(url: str):
    """Pull the explicit port out of a direct-mode api_url
    (``http://host:8004`` → 8004) for the authored control-socket entry.
    Returns None when the URL has no explicit port or doesn't parse —
    direct mode requires one, so the caller turns None into an error
    rather than guessing 8000/8006 (v5.10.2)."""
    from urllib.parse import urlparse

    try:
        return urlparse(url).port
    except ValueError:
        return None


# v5.29.0 (Q29) — the conventional per-daemon http control-socket ports:
# ISC's own example uses 8004 for kea-dhcp4; Jen's docs use 8006 for
# kea-dhcp6 and 53001 for kea-dhcp-ddns (the CA's own default is 8000,
# which is exactly what a daemon socket must NOT collide with).
DIRECT_SOCKET_DEFAULT_PORTS = {"dhcp4": 8004, "dhcp6": 8006, "d2": 53001}


def build_control_socket(scheme: str, address: str, port, user: str, password: str, tls: dict | None = None) -> dict:
    """The http/https entry of a daemon's `control-sockets` list — the ONE
    shape Jen ever writes for it (v5.29.0, Q29: shared between the
    author-from-blank flow below and kea_config_edit.set_control_socket,
    which adds the same entry to an existing config). Key order is part
    of the contract: the authored output is diffed and revision-recorded
    verbatim, so it must not shift between the two callers.

      scheme    "http" | "https"
      address   IP literal the daemon binds (never 0.0.0.0 — the caller
                refuses that; never a hostname — Kea binds an address)
      port      int, or a string the caller already validated as one
      user / password   the basic-auth client Jen will present
      tls       https only: {trust_anchor, cert_file, key_file,
                cert_required} — paths on the KEA host
    """
    entry = {
        "socket-type": scheme,
        "socket-address": address,
        "socket-port": int(port),
        "authentication": {
            "type": "basic",
            "realm": "kea",
            "clients": [{"user": user, "password": password}],
        },
    }
    if scheme == "https":
        entry.update(
            {
                "trust-anchor": tls["trust_anchor"],
                "cert-file": tls["cert_file"],
                "key-file": tls["key_file"],
                "cert-required": bool(tls["cert_required"]),
            }
        )
    return entry


def referenced_tls_paths(cfg, tls: dict) -> list:
    """The `tls_paths` a config needs checked before it is written (Q203 AS2): `[(path, "file"), ...]` for each of Jen's three certificate files (`tls`: what `kea_tls.remote_tls_paths(service)`
    answers) that a control-socket entry anywhere in `cfg` names as its `trust-anchor`, `cert-file` or `key-file` - what the setup passes for the same files. A path outside Jen's own directory is not
    Jen's to check, and a config that names none returns nothing."""
    import posixpath
    import re

    def canonical(path):
        # (Q204 AT8 c) posixpath.normpath keeps exactly two leading slashes (`//etc/kea` is POSIX's own implementation-defined root); Linux resolves `//etc/kea` to `/etc/kea`
        return re.sub(r"^/{2,}", "/", posixpath.normpath(path))

    by_key = {"trust-anchor": tls["trust_anchor"], "cert-file": tls["cert_file"], "key-file": tls["key_file"]}
    named: set = set()

    def walk(node):
        if isinstance(node, dict):
            for k, v in node.items():
                # (second pass G4: the daemon resolves `/etc/kea/tls/dhcp4/../dhcp4//ca.crt` to the same file, so the match is on the normalized path)
                if k in by_key and isinstance(v, str) and canonical(v) == canonical(by_key[k]):
                    named.add(by_key[k])
                else:
                    walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(cfg)
    return [(p, "file") for p in by_key.values() if p in named]


def build_new_kea_config(
    service: str,
    interfaces: list,
    lease_db: dict,
    control_socket_path: str,
    subnets: dict,
    hooks_dir: str = "/usr/lib/x86_64-linux-gnu/kea/hooks",
    api_socket: dict = None,
) -> dict:
    """
    Build a complete Dhcp4/Dhcp6 config dict from scratch. `subnets` is
    Jen's own SUBNET_MAP/SUBNET6_MAP shape ({id: {"name","cidr",...}}) —
    subnet IDs in the generated file match Jen's own stored IDs, the
    same convention every other part of Jen already relies on.
    `lease_db` carries host/user/password/name — password comes from
    Jen's own extensions.KEA_DB_PASS/KEA6_DB_PASS (Jen already knows
    it), never re-asked or left as a placeholder.

    `api_socket` (v5.10.1, reworked v5.10.2) — when Jen is in
    `connection_mode = direct` (Kea 3.2 removed the Control Agent), the
    generated config must expose the daemon's own command socket or Jen
    can't reach it after it's running. Pass a dict with:
      scheme    "http" | "https" — the scheme Jen will actually dial
      address   IP literal to bind (never a hostname; Kea binds it)
      port      int, parsed from the API URL
      user / password   basic-auth credentials
      tls       (https only) {trust_anchor, cert_file, key_file, cert_required}
    and the config gets a `control-sockets` LIST: the unix socket (still
    needed for kea-shell / some hooks) plus the http/https entry. When
    None (the `ca` default) the list holds the unix socket alone. (Q291,
    B2-F9) Until 7.4.3 that was the older singular `control-socket` map,
    which Kea 3.3 refuses; every Kea 3 takes the list.
    """
    timers = DEFAULT_TIMERS[service]
    with_database = has_lease_database(lease_db)
    if with_database:
        hooks_libraries = [{"library": os.path.join(hooks_dir, f"libdhcp_{h}.so")} for h in REQUIRED_HOOKS]
        if str(lease_db.get("type") or "mysql").lower() == "mysql":
            hooks_libraries.append({"library": MYSQL_BACKEND_HOOK})
    else:
        hooks_libraries = [{"library": name} for name in MEMFILE_HOOKS]

    subnet_blocks = []
    for sid, info in subnets.items():
        pool = _pool_for_cidr(info["cidr"])
        if service == "dhcp4":
            subnet_blocks.append(
                {
                    "id": sid,
                    "subnet": info["cidr"],
                    "pools": [{"pool": pool}],
                }
            )
        else:
            subnet_blocks.append(
                {
                    "id": sid,
                    "subnet": info["cidr"],
                    "pools": [{"pool": pool}],
                }
            )

    if api_socket:
        # socket-address is an operator-chosen IP (the bind-address
        # picker in the authoring form, never a Jen-side default) —
        # written into the Kea daemon's OWN config, not a bind Jen
        # performs. See the authoring route + the form's warnings.
        entry = build_control_socket(
            api_socket["scheme"],
            api_socket["address"],
            api_socket["port"],
            api_socket["user"],
            api_socket["password"],
            tls=api_socket["tls"] if api_socket["scheme"] == "https" else None,
        )
        control = {
            "control-sockets": [
                {"socket-type": "unix", "socket-name": control_socket_path},
                entry,
            ]
        }
    else:
        control = {"control-sockets": [{"socket-type": "unix", "socket-name": control_socket_path}]}

    section = {
        "interfaces-config": {"interfaces": interfaces},
        **control,
        "lease-database": (
            {
                "type": lease_db.get("type", "mysql"),
                "host": lease_db["host"],
                "user": lease_db["user"],
                "password": lease_db["password"],
                "name": lease_db["name"],
            }
            if with_database
            else dict(MEMFILE_LEASE_DATABASE)
        ),
        "hooks-libraries": hooks_libraries,
        **timers,
    }
    if service == "dhcp4":
        section["subnet4"] = subnet_blocks
        return {"Dhcp4": section}
    else:
        section["subnet6"] = subnet_blocks
        return {"Dhcp6": section}


#: (Q291) the package that carries each Kea daemon: ISC's name, then the distribution's (the twin of `_KEA_PACKAGES` in `jen-kea-helper`)
KEA_DAEMON_PACKAGES = {
    "dhcp4": ("isc-kea-dhcp4", "kea-dhcp4-server"),
    "dhcp6": ("isc-kea-dhcp6", "kea-dhcp6-server"),
    "d2": ("isc-kea-dhcp-ddns", "kea-dhcp-ddns-server"),
}
_KEA_DAEMON_BINARY = {"dhcp4": "kea-dhcp4", "dhcp6": "kea-dhcp6", "d2": "kea-dhcp-ddns"}
DPKG_QUERY_FORMAT = (
    "${Package}\\t${Status}\\t${Version}\\n"  # dpkg-query turns `\t` and `\n` into the characters itself
)
_DEB_VERSION_RE = re.compile(r"[0-9][0-9A-Za-z.+~:-]{0,127}")


def dpkg_installed(text: str, names) -> dict | None:
    """(Q291, RX) What "installed" means, in the one place Jen's Python reads dpkg (the twin of `_dpkg_installed` in `jen-kea-helper`, held to the same
    answers by `tests/vectors/q291_u_dpkg_status.json`). `text` is dpkg-query's answer in `DPKG_QUERY_FORMAT`; the result is `{name: version}` of the
    packages whose state word is `installed` and whose error word is `ok`, whatever the selection word says (`hold ok installed` is installed). A package
    removed with its settings kept (`deinstall ok config-files`: `dpkg -s` exits 0 for it), a half installed one and one dpkg does not know are not
    installed. None when a line is not in that form: an answer that cannot be read is no answer."""
    out = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) != 3 or parts[0] not in names:
            return None
        words = parts[1].split()
        if len(words) != 3:
            return None
        if words[1] == "ok" and words[2] == "installed":
            if not _DEB_VERSION_RE.fullmatch(parts[2]):
                return None
            out[parts[0]] = parts[2]
    return out


def _dpkg_half_done(text: str, names) -> dict:
    """`{name: "<dpkg's three status words>"}` for the packages dpkg holds in a state between installed and removed (unpacked, half-configured, ...)."""
    out = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) == 3 and parts[0] in names:
            words = parts[1].split()
            if len(words) == 3 and words[2] not in ("installed", "not-installed", "config-files"):
                out[parts[0]] = parts[1]
    return out


def detect_installed_kea_services(ssh) -> dict:
    """Is each Kea daemon on this host? `{"dhcp4": {...}, "dhcp6": {...}, "d2": {...}}`, each
    `{"state": "there" | "missing" | "unknown", "package": str, "version": str, "note": str, "why": str}`. Asked as Jen's SSH user: no root, no helper.

    (Q291, RK and RX) Two questions in one round trip. (1) Is the daemon's file on the host: on `$PATH` (`command -v`), or in `/usr/sbin`, `/usr/bin` or
    `/usr/local/sbin`. The look is `test -e`, never `test -x`: ISC's packages install `/usr/sbin/kea-dhcp4` as `_kea:_kea` mode 0750, which Jen's SSH user
    may see and may not run, and on Ubuntu 24.04 and 26.04 the shell's `command -v` does not report it either, so the earlier `-x` look read an installed
    and running Kea as missing (v5.1.21 added the fixed directories because a non-login `$PATH` often lacks `/usr/sbin`). That file is the answer: "there"
    when it is found, "missing" when the host said it is not, "unknown" when the host said neither - never "missing" for an answer that did not come.
    (2) What dpkg says of the packages that carry the daemons (`dpkg_installed`): the installed one's name and version are shown beside the answer, and a
    package dpkg holds half installed is noted. A host with no dpkg, or a Kea that no package put there, has an answer all the same."""
    names = [name for pair in KEA_DAEMON_PACKAGES.values() for name in pair]
    cmd = (
        "for f in kea-dhcp4 kea-dhcp6 kea-dhcp-ddns; do "
        'if command -v "$f" >/dev/null 2>&1 || [ -e "/usr/sbin/$f" ] || [ -e "/usr/bin/$f" ] || [ -e "/usr/local/sbin/$f" ]; then '
        'echo "${f}:FOUND"; else echo "${f}:MISSING"; fi; done; '
        f"echo dpkg:begin; LC_ALL=C dpkg-query -W -f '{DPKG_QUERY_FORMAT}' {' '.join(names)} 2>/dev/null; echo dpkg:end"
    )
    _, stdout, _ = ssh.exec_command(cmd)
    out = stdout.read().decode("utf-8", "replace")
    looked, _sep, rest = out.partition("dpkg:begin\n")
    answers = set(looked.splitlines())
    dpkg_text = rest.partition("dpkg:end")[0]
    installed = dpkg_installed(dpkg_text, names) or {}
    half_done = _dpkg_half_done(dpkg_text, names)
    result = {}
    for service, binary in _KEA_DAEMON_BINARY.items():
        entry = {"state": "unknown", "package": "", "version": "", "note": "", "why": ""}
        if f"{binary}:FOUND" in answers:
            entry["state"] = "there"
        elif f"{binary}:MISSING" in answers:
            entry["state"] = "missing"
        else:
            entry["why"] = "the host did not answer the question"
        for name in KEA_DAEMON_PACKAGES[service]:
            if name in installed:
                entry["package"], entry["version"] = name, installed[name]
            elif name in half_done:
                entry["note"] = f"dpkg holds {name} in the state '{half_done[name]}': it is not fully installed"
        result[service] = entry
    return result


def render_author_config_script(
    service: str,
    kea_conf_path: str,
    config_dict: dict,
    allow_overwrite: bool,
    dry_run: bool = False,
    tls_paths: list = (),
) -> str:
    """
    Build the remote Python script that writes a brand-new Kea config,
    tests it with `kea-dhcp4/6 -t`, and only keeps it if the test
    passes. Mirrors the exact safety contract of
    jen/routes/subnets.py's _build_subnet_patch_script() and
    jen/services/kea6.py's build_subnet6_patch_script():

    dry_run=True: test only, tmp file always removed, live path never
      touched under any outcome (pass or fail) — same guarantee the
      subnet-edit preview endpoints already have and are tested against.
    dry_run=False: on a passing test, only THEN does it check whether
      the target path already exists — if it does and allow_overwrite
      is False, it refuses and reports 'exists' rather than silently
      clobbering a real file. If it does exist and allow_overwrite is
      True, a backup is taken first, matching every other write path
      in this app.

    tls_paths (v5.10.2) — [(path, "file"|"dir"), ...] for an https
      control socket. `kea-dhcpX -t` validates syntax, NOT that the
      cert/key/trust-anchor files exist, so the script checks them
      itself — inside this one command, so the "one SSH command per
      server" property holds — and prints 'tlsmissing:<path>' if one
      is absent.
    """
    kea_binary = "kea-dhcp4" if service == "dhcp4" else "kea-dhcp6"
    config_json = json.dumps(config_dict, indent=2)
    tls_check = (
        f"""
for _p, _kind in {list(tls_paths)!r}:
    if not (os.path.exists(_p) if _kind == 'dir' else os.path.isfile(_p)):
        os.unlink(tmp)
        print('tlsmissing:' + _p)
        sys.exit(1)
"""
        if tls_paths
        else ""
    )

    if dry_run:
        on_pass = "os.unlink(tmp)\nprint('preview-ok')"
        exists_check = ""
    else:
        # v5.68.0-beta.16 (Q151): the legacy engine's write is private from its first byte too. `tmp` is a mkstemp file (unique, O_EXCL, 0600), the
        # backup of an existing config is a mkstemp copy given the original's owner and mode before it is renamed (shutil.copy2 created it with the
        # umask first), and the replacement takes the destination's owner and mode - or, for a file that did not exist, root and the directory's
        # group at 0640 (never 0644: it carries database credentials). Author Kea Config no longer reaches this engine at all (helper-only).
        on_pass = (
            "if os.path.exists(path):\n"
            "    st = os.stat(path)\n"
            "    bfd, btmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix='.jen_legacy_bak_')\n"
            "    with os.fdopen(bfd, 'wb') as bf, open(path, 'rb') as src:\n"
            "        bf.write(src.read())\n"
            "    os.chown(btmp, st.st_uid, st.st_gid)\n"
            "    os.chmod(btmp, st.st_mode & 0o777)\n"
            "    os.replace(btmp, path + '.jen_backup')\n"
            "    os.chown(tmp, st.st_uid, st.st_gid)\n"
            "    os.chmod(tmp, st.st_mode & 0o777)\n"
            "else:\n"
            "    os.chown(tmp, 0, os.stat(os.path.dirname(path)).st_gid)\n"
            "    os.chmod(tmp, 0o640)\n"
            "os.replace(tmp, path)\nprint('ok')"
        )
        exists_check = (
            f"if os.path.exists(path) and not {allow_overwrite!r}:\n"
            "    os.unlink(tmp)\n"
            "    print('exists')\n"
            "    sys.exit(1)\n"
        )

    return f"""
import json, re, sys, shutil, subprocess, os, tempfile

{__kea_says.source()}

path = {repr(kea_conf_path)}
cfg = json.loads({config_json!r})

fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix='.jen_legacy_', suffix='.tmp')
with os.fdopen(fd, 'w') as f:
    json.dump(cfg, f, indent=2)

{exists_check}{tls_check}
try:
    result = subprocess.run(['{kea_binary}', '-t', tmp], capture_output=True, encoding='utf-8', errors='replace')
except FileNotFoundError:
    os.unlink(tmp)
    print('missingbinary:{kea_binary}')
    sys.exit(1)
combined = result.stdout + result.stderr

if result.returncode != 0 or 'ERROR' in combined:
    os.unlink(tmp)
    lines = [l.strip() for l in without_values(combined, cfg).splitlines() if l.strip()]
    error_lines = [l for l in lines if 'ERROR' in l or 'Error' in l][:3] or [' | '.join(lines[-5:])[-600:] or 'it ended with exit code ' + str(result.returncode) + ' and said nothing']
    print('testerror:' + ' | '.join(error_lines))
    sys.exit(1)

{on_pass}
"""


def render_install_helper_script(helper_source: str, ssh_user: str, helper_version: int) -> str:
    """v5.11.0 — the remote script that installs jen-kea-helper. Run ONCE
    over the legacy `… | sudo python3` path (the one place it's still
    needed): writes /usr/local/sbin/jen-kea-helper (root:root 0755) and a
    one-line /etc/sudoers.d/jen-kea-helper for `ssh_user`, validating the
    sudoers file with `visudo -c` before it goes live and removing it on
    failure. Prints `ok:<version>` / `sudoerror:<detail>` /
    `writeerror:<detail>`.

    `ssh_user` is `valid_unix_username`-checked on save; `repr()`'d into
    the script here regardless."""
    sudoers_line = f"{ssh_user} ALL=(root) NOPASSWD: /usr/local/sbin/jen-kea-helper\n"
    return f"""
import os, sys, subprocess, tempfile

HELPER = {helper_source!r}
SUDOERS = {sudoers_line!r}
DEST = "/usr/local/sbin/jen-kea-helper"
SUDOERS_PATH = "/etc/sudoers.d/jen-kea-helper"

try:
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(DEST))
    with os.fdopen(fd, "w") as f:
        f.write(HELPER)
    os.chmod(tmp, 0o755)
    os.chown(tmp, 0, 0)
    os.replace(tmp, DEST)
except Exception as e:
    print("writeerror:" + str(e))
    sys.exit(1)

try:
    fd, stmp = tempfile.mkstemp(dir="/etc/sudoers.d")
    with os.fdopen(fd, "w") as f:
        f.write(SUDOERS)
    os.chmod(stmp, 0o440)
    check = subprocess.run(["visudo", "-c", "-f", stmp], capture_output=True, text=True)
    if check.returncode != 0:
        os.unlink(stmp)
        print("sudoerror:" + (check.stderr or check.stdout or "visudo rejected the file").strip()[:200])
        sys.exit(1)
    os.replace(stmp, SUDOERS_PATH)
except Exception as e:
    print("sudoerror:" + str(e))
    sys.exit(1)

print("ok:{helper_version}")
"""


def render_remove_legacy_grant_script(ssh_user: str) -> str:
    """v5.49.0 (Q51) — the remote script that removes the legacy
    `NOPASSWD: /usr/bin/python3` grant. Run over that very grant (it
    removes itself; Jen never creates it). Fixed paths only — nothing
    from the payload but `ssh_user`, `repr()`'d in.

    Refuses (prints `refused:<reason>`, exits 1) unless the helper's own
    sudoers file exists, holds the helper line for `ssh_user`, and passes
    `visudo -c`: removing the legacy grant must never leave the host with
    no root path at all. Otherwise prints `ok:removed`, or `ok:absent`
    when the file was already gone."""
    return f"""
import os, sys, subprocess

USER = {ssh_user!r}
HELPER_SUDOERS = "/etc/sudoers.d/jen-kea-helper"
LEGACY = "/etc/sudoers.d/jen-kea"
WANT = USER + " ALL=(root) NOPASSWD: /usr/local/sbin/jen-kea-helper"

def refuse(why):
    print("refused:" + why)
    sys.exit(1)

if not os.path.isfile(HELPER_SUDOERS):
    refuse("the helper's own sudoers file " + HELPER_SUDOERS + " is missing")
with open(HELPER_SUDOERS) as f:
    lines = [ln.strip() for ln in f]
if WANT not in lines:
    refuse(HELPER_SUDOERS + " has no helper line for " + USER)
check = subprocess.run(["visudo", "-c", "-f", HELPER_SUDOERS], capture_output=True, text=True)
if check.returncode != 0:
    refuse("visudo rejected " + HELPER_SUDOERS)

if os.path.exists(LEGACY):
    os.remove(LEGACY)
    print("ok:removed")
else:
    print("ok:absent")
"""

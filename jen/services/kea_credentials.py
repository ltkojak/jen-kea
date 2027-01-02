"""
jen/services/kea_credentials.py
───────────────────────────────
Q291 (7.4.4) - does a Kea server's configuration hold a credential Kea 3.2
refuses (`kea_readiness.scan_refused_credentials`)? The reading half: which
daemons to ask, how, and what Jen remembers of the answers.

Two witnesses. The running daemon's own `config-get`, which reports the key,
is asked on a render, at most once in `DAEMON_FRESH_S` for each daemon. Kea's
FILE, which is what the daemon starts on, is read over SSH, and only when an
admin presses Refresh on the Health page: Health opens no SSH connection on a
render. What the file said is kept for `FILE_FRESH_S`, or until Jen writes
that file or restarts that daemon. A daemon is clean only when no witness
says otherwise and at least one was heard.

No value of a credential is kept, logged or returned: the phrases of
`scan_refused_credentials` only.
"""

from __future__ import annotations

import logging
import time

from jen import extensions
from jen.services import kea_readiness as _readiness

logger = logging.getLogger(__name__)

DAEMON_NAMES = {"dhcp4": "kea-dhcp4", "dhcp6": "kea-dhcp6", "d2": "kea-dhcp-ddns"}
DAEMON_FRESH_S = 120
FILE_FRESH_S = 900
#: a Kea that hangs costs a render this much once in DAEMON_FRESH_S, not the client's ten seconds
ASK_TIMEOUT_S = 4

_daemon_cache: dict = {}  # (who, service) -> (when, phrases | None)
_file_cache: dict = {}  # (who, service) -> (when, phrases | None, why)
_clock = time.monotonic


def _who(server: dict) -> tuple:
    """The server as these answers know it: a record pointed at another Kea is another server."""
    return tuple(str(server.get(k) or "") for k in ("id", "api_url", "api6_url", "api_d2_url", "ssh_host", "kea_conf"))


def forget(server: dict | None = None, service: str | None = None) -> None:
    """Drop what is remembered: of everything, or of one server (and one daemon of it). Called wherever Jen changed that file or restarted that daemon."""
    for cache in (_daemon_cache, _file_cache):
        for key in list(cache):
            if (server is None or key[0][0] == str(server.get("id") or "")) and service in (None, key[1]):
                cache.pop(key, None)


def _fresh(cache: dict, key, limit: float):
    entry = cache.get(key)
    return entry if entry and 0 <= _clock() - entry[0] <= limit else None


def _section(document, service: str) -> dict | None:
    section = document.get(_readiness.CREDENTIAL_SECTIONS[service]) if isinstance(document, dict) else None
    return section if isinstance(section, dict) else None


def _ask_daemon(server: dict, service: str) -> list[str] | None:
    """The phrases the running daemon's `config-get` gives, None when it gave no configuration of its own."""
    from jen.services import kea as _kea

    reply = _kea.kea_command("config-get", service=service, server=server, timeout=ASK_TIMEOUT_S)
    section = _section(reply.get("arguments"), service) if reply.get("result") == 0 else None
    return None if section is None else _readiness.scan_refused_credentials(service, section)


def _read_file(server: dict, service: str) -> tuple[list[str] | None, str]:
    """`(phrases, "")` of Kea's file on the host, else `(None, why)`: `missing` where there is no such file."""
    from jen.services import kea_authoring as _authoring
    from jen.services import kea_host as _host

    document, why = _host.read_conf_file(server, _authoring.conf_path_for(server, service))
    section = _section(document, service)
    if section is None:
        return None, why if document is None else "unreadable"
    return _readiness.scan_refused_credentials(service, section), ""


def read_files(servers: list[dict], services) -> None:
    """Read the files of the servers that have an SSH host, for an admin's Refresh. A host that gave one file no answer is not asked for the next: the rest is no answer too."""
    for server in servers:
        if not server.get("ssh_host"):
            continue
        why = ""
        for service in services:
            phrases, why = (None, why) if why == "no-helper" else _read_file(server, service)
            _file_cache[(_who(server), service)] = (_clock(), phrases, why)


def look(server: dict, service: str, *, ask: bool = True, section: dict | None = None) -> dict:
    """What is known of one daemon: `{"read": bool, "found": [phrase], "absent": bool, "tried": bool, "unreadable": bool}`. `section` is a `config-get` answer the caller already has; `ask` False asks nobody.
    `absent`: the host has no such configuration file, and the daemon did not answer. `tried`: one of the two was asked; with neither `read` nor `absent`, without an answer. `unreadable`: the file is there and Jen could not take it."""
    key = (_who(server), service)
    if section is not None:
        _daemon_cache[key] = (_clock(), _readiness.scan_refused_credentials(service, section))
    elif ask and not _fresh(_daemon_cache, key, DAEMON_FRESH_S):
        _daemon_cache[key] = (_clock(), _ask_daemon(server, service))
    daemon = _fresh(_daemon_cache, key, DAEMON_FRESH_S)
    file = _fresh(_file_cache, key, FILE_FRESH_S)
    heard = [w[1] for w in (daemon, file) if w and w[1] is not None]
    return {
        "read": bool(heard),
        "found": list(dict.fromkeys(phrase for phrases in heard for phrase in phrases)),
        "absent": not heard and bool(file) and file[2] == "missing",
        "tried": bool(daemon or file),
        "unreadable": bool(file) and file[2] == "unreadable",
    }


def server_refuses(server: dict | None) -> bool | None:
    """Whether the Kea of `server` refuses a credential written in its configuration, from the version Jen last heard (nothing is asked); None when it is not known."""
    from jen.services import kea as _kea

    if not server:
        return None
    version = _kea.parse_kea_version(_kea.cached_kea_health(server)["version"] or "")
    return _readiness.refuses_clear_credentials(version)


def socket_again(server, daemon: str = "", tail: str = "") -> str:
    """(Q291, C2-G6) The action that gives a daemon's socket a certificate Jen holds. "remove the direct socket and set it up again" where the form can add it again; the by-hand steps where
    this server's Kea is known to refuse what the form writes. `tail` ("to issue a matching one") follows the first only. A list of servers that differ gets the first with a word on the others."""
    refuse = [bool(server_refuses(s)) for s in (server if isinstance(server, list) else [server])]
    if refuse and all(refuse):
        return _readiness.SOCKET_BY_HAND
    again = f"remove the {daemon + ' ' if daemon else ''}direct socket and set it up again{tail}"
    return f"{again} {_readiness.SOCKET_ON_32}" if any(refuse) else again


def refusing_servers() -> list[str]:
    """The names of the servers with an SSH host whose Kea is known to refuse one: whom a change of a file reaches."""
    return [
        s.get("name") or f"Kea Server {s.get('id')}"
        for s in extensions.KEA_SERVERS or []
        if s.get("ssh_host") and server_refuses(s)
    ]

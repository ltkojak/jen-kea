"""
jen/services/kea_readiness.py
─────────────────────────────
v5.38.0 (Q37) — the pure half of the Health Center's "Kea 3.2 readiness"
group: the table of config keys Kea has removed or renamed on the way
to 3.2, a walker that finds them in a `Dhcp4` config map, and the
version arithmetic the checks share. The checks themselves (which read
Jen's config and the live server status) live in jen/services/health.py
as `kea32_*`.

Only *reports*. Nothing here changes a config — the existing
"Kea version supported" check keeps the *status* (is this Kea still
talking to Jen?); readiness adds the *plan* (what to do before you
upgrade).
"""

from __future__ import annotations

import re

import jen.services.kea_says as __kea_says
from jen.services import kea_names as _keys

# Each entry: the key as it appears in a config, where Kea accepted it,
# the version that deprecated it, what replaced it, and the one-line hint
# the Health row shows. `container` narrows the match to keys found
# inside that parent key (the dhcp-ddns block), None means anywhere.
REMOVED_KEYS: list[dict] = [
    {
        "key": "require-client-classes",
        "container": None,
        "since": "2.7.4",
        "replacement": "evaluate-additional-classes",
        "hint": "Kea 3.0 reads the old name with a deprecation warning; Jen writes the new one on save (Client Classes → Edit)",
    },
    {
        "key": "only-if-required",
        "container": None,
        "since": "2.7.4",
        "replacement": "only-in-additional-list",
        "hint": "on a client class; Jen writes the new spelling on save",
    },
    {
        "key": "client-class",
        "container": None,
        "since": "2.7.4",
        "replacement": "client-classes (a list)",
        "hint": "the singular guard spelling; Jen writes the list form on save",
    },
    {
        "key": "reservation-mode",
        "container": None,
        "since": "1.9.1",
        "replacement": "reservations-global / reservations-in-subnet / reservations-out-of-pool",
        "hint": "removed in Kea 2.x; edit kea-dhcp4.conf by hand (Servers → Config history shows what Jen has pushed)",
    },
    {
        "key": "qualifying-suffix",
        "container": "dhcp-ddns",
        "since": "1.7.7",
        "replacement": "ddns-qualifying-suffix (global / subnet)",
        "hint": "moved out of the dhcp-ddns block; set it on the DDNS page",
    },
    {
        "key": "override-no-update",
        "container": "dhcp-ddns",
        "since": "1.7.7",
        "replacement": "ddns-override-no-update",
        "hint": "moved out of the dhcp-ddns block; set it on the DDNS page",
    },
    {
        "key": "override-client-update",
        "container": "dhcp-ddns",
        "since": "1.7.7",
        "replacement": "ddns-override-client-update",
        "hint": "moved out of the dhcp-ddns block; set it on the DDNS page",
    },
    {
        "key": "replace-client-name",
        "container": "dhcp-ddns",
        "since": "1.7.7",
        "replacement": "ddns-replace-client-name",
        "hint": "moved out of the dhcp-ddns block; set it on the DDNS page",
    },
    {
        "key": "generated-prefix",
        "container": "dhcp-ddns",
        "since": "1.7.7",
        "replacement": "ddns-generated-prefix",
        "hint": "moved out of the dhcp-ddns block; set it on the DDNS page",
    },
    {
        "key": "hostname-char-set",
        "container": "dhcp-ddns",
        "since": "1.7.7",
        "replacement": "hostname-char-set (global / subnet)",
        "hint": "moved out of the dhcp-ddns block",
    },
    {
        "key": "hostname-char-replacement",
        "container": "dhcp-ddns",
        "since": "1.7.7",
        "replacement": "hostname-char-replacement (global / subnet)",
        "hint": "moved out of the dhcp-ddns block",
    },
]

_BY_KEY = {e["key"]: e for e in REMOVED_KEYS}


def _label(node: dict, key: str, index: int) -> str:
    """A readable path segment for a list element: subnet4[id 3],
    client-classes['pxe'], pools[0]."""
    if key == "subnet4" and node.get("id") is not None:
        return f"subnet4[id {node['id']}]"
    if key in ("client-classes", "shared-networks", "peers") and node.get("name"):
        return f"{key}[{node['name']!r}]"
    return f"{key}[{index}]"


def scan_removed_keys(dhcp4_cfg: dict | None) -> list[dict]:
    """Every occurrence of a REMOVED_KEYS entry in the config, as
    `{"key", "path", "since", "replacement", "hint"}`, in document
    order. `path` is dotted from `Dhcp4`. Pure; a None/empty config
    yields []."""
    out: list[dict] = []

    def walk(node, path: str, container: str | None):
        if isinstance(node, dict):
            for k, v in node.items():
                entry = _BY_KEY.get(k)
                if entry is not None and entry["container"] == (container if entry["container"] else None):
                    out.append(
                        {
                            "key": k,
                            "path": f"{path}.{k}" if path else k,
                            "since": entry["since"],
                            "replacement": entry["replacement"],
                            "hint": entry["hint"],
                        }
                    )
                walk(v, f"{path}.{k}" if path else k, k)
        elif isinstance(node, list):
            for i, item in enumerate(node):
                seg = _label(item, path.rsplit(".", 1)[-1], i) if isinstance(item, dict) else f"[{i}]"
                parent = path.rsplit(".", 1)[0] if "." in path else ""
                walk(item, f"{parent}.{seg}" if parent else seg, container)

    walk(dhcp4_cfg or {}, "Dhcp4", None)
    return out


# ── credentials in clear text (Q291) ───────────────────────────────────────
#
# From 3.1.0 (3.2.0 is the first stable) Kea refuses, unless it is started with `-X`, a control socket whose `authentication` has a `password` or a `user` written in it, a D2 key
# with a `secret` written in it, and an `http` socket with neither TLS nor `authentication`: at `-t`, at start, at `config-test` and at `config-set`. 3.0 takes all of it without a word
# (measured on 3.0.5, 3.2.1 and 3.3.4; the source: basic_auth_config.cc, d2_config.cc, http_command_config.cc). The key's presence is what counts, not its value.

CLEAR_CREDENTIALS_REFUSED_FROM = (3, 1, 0)
CREDENTIAL_CHECK_ID = "kea32_clear_credentials"

#: the section each daemon's file and `config-get` carry
CREDENTIAL_SECTIONS = {"dhcp4": "Dhcp4", "dhcp6": "Dhcp6", "d2": "DhcpDdns"}

#: the by-hand steps, in the one place every sentence and page takes the address from
CREDENTIAL_GUIDE_TITLE = "Credentials in files on the Kea host"
CREDENTIAL_GUIDE_URL = (
    "https://github.com/ltkojak/jen-kea/blob/main/docs/admin-guide.md#credentials-in-files-on-the-kea-host"
)

#: (Q291, C2-G6) what a socket needs on a host where "Set up direct socket" cannot add one: the steps for its port, its address and its certificate
SOCKET_GUIDE_TITLE = "Changing a socket by hand"
SOCKET_GUIDE_URL = "https://github.com/ltkojak/jen-kea/blob/main/docs/admin-guide.md#changing-a-socket-by-hand"
#: in place of "remove the direct socket and set it up again": Kea 3.2 refuses the socket the form writes, so a socket that was removed is not put back by it
SOCKET_BY_HAND = (
    f'give the socket a new certificate with the steps of "{SOCKET_GUIDE_TITLE}" in the admin guide '
    '(do not remove it: its Kea is 3.2 or later, where "Set up direct socket" cannot add it again)'
)
#: after "remove the direct socket and set it up again", in a sentence about more than one server or about none in particular
SOCKET_ON_32 = f'(on Kea 3.2 and later do not remove it: "{SOCKET_GUIDE_TITLE}" in the admin guide has the steps)'

#: what Jen adds to Kea's own refusal, and what recognizes it (Kea's words, compared case-blind)
CREDENTIAL_WAY_OUT = (
    "Kea 3.2 and later takes no password, user name or TSIG secret written in its configuration, and no http control socket without authentication. "
    "Jen cannot write them as files on the Kea host yet, so that is done there by hand: "
    f'"{CREDENTIAL_GUIDE_TITLE}" in the admin guide has the steps.'
)
_CLEAR_CREDENTIAL_REFUSAL = re.compile(
    r"use of clear text (?:'user'|'password'|TSIG 'secret') is NOT SECURE|Unsecured HTTP control channel", re.I
)


#: (Q291) Kea's own refusal of a character its strings cannot hold, and what it means
_NOT_A_BYTE = "Unsupported unicode escape"
NOT_A_BYTE_WAY_OUT = "Kea takes no character above U+00FF in its configuration, such as the euro sign or an emoji. Remove it{where} and save again"


def place_of_a_character(document: object, above: int, path: str = "") -> str:
    """Where the first string (or key) of `document` is that holds a character above `above`, as `Dhcp4.option-data[0].data`; "" when none does. The place, never the value."""
    if isinstance(document, str):
        return path if any(ord(c) > above for c in document) else ""
    if isinstance(document, dict):
        if any(ord(c) > above for key in document for c in str(key)):
            return f"{path} (the name of a key)".strip()
        held = [(f"{path}.{key}" if path else str(key), v) for key, v in document.items()]
    else:
        held = [(f"{path}[{i}]", v) for i, v in enumerate(document)] if isinstance(document, list) else []
    return next((found for at, v in held if (found := place_of_a_character(v, above, at))), "")


def refuses_clear_credentials(version: tuple | None) -> bool | None:
    """Whether a Kea of this version refuses a credential written in its configuration; None when the version is not known."""
    return None if version is None else tuple(version) >= CLEAR_CREDENTIALS_REFUSED_FROM


def with_way_out(text: str, document: object = None) -> str:
    """Kea's refusal of `document` with no value of it in it (`kea_says.without_values`), and the way out after it when it is a refusal of a credential in clear text.
    Every test of a configuration, over SSH and over the API, gives Kea's words to Jen through here. With no document the text is as it came."""
    text = str(text or "")
    said = text if document is None else __kea_says.without_values(text, document)
    if _NOT_A_BYTE in text and document is not None:
        place = place_of_a_character(document, 0xFF)
        return f"{said.rstrip().rstrip('.')}. {NOT_A_BYTE_WAY_OUT.format(where=f' at {place}' if place else '')}"
    if not _CLEAR_CREDENTIAL_REFUSAL.search(text) or CREDENTIAL_WAY_OUT in text:
        return said
    return f"{said.rstrip().rstrip('.')}. {CREDENTIAL_WAY_OUT}"


def _sockets_of(section: dict) -> list[dict]:
    """Every control socket of a section, under either of Kea's names for them."""
    out = []
    for key in (_keys.SOCKETS, _keys.OLDER[_keys.SOCKETS]):  # both where both are held: each is judged
        held = section.get(key)
        out += held if isinstance(held, list) else [held]
    return [s for s in out if isinstance(s, dict)]


def scan_refused_credentials(service: str, section: dict | None) -> list[str]:
    """What Kea 3.2 refuses in `section` (`Dhcp4`, `Dhcp6` or `DhcpDdns`), as phrases that name the place and never a value, in the order of the document and each once. `[]`: nothing."""
    found: list[str] = []
    section = section if isinstance(section, dict) else {}
    for socket in _sockets_of(section):
        scheme = str(socket.get("socket-type") or "").lower()
        if scheme not in ("http", "https"):
            continue
        auth = socket.get("authentication")
        if auth is None and not socket.get("trust-anchor"):
            found.append("an http control socket without authentication")
        clients = auth.get("clients") if isinstance(auth, dict) else None
        clients = [c for c in clients if isinstance(c, dict)] if isinstance(clients, list) else []
        written = [
            word
            for key, word in (("user", "a user name"), ("password", "a password"))
            if any(key in c for c in clients)
        ]
        if written:
            found.append(f"{' and '.join(written)} in clear text in its {scheme} control socket")
    if service == "d2":
        keys = section.get("tsig-keys")
        if any(isinstance(k, dict) and "secret" in k and "secret-file" not in k for k in keys or []):
            found.append("a TSIG secret in clear text")
    return list(dict.fromkeys(found))


def minor_of(version: tuple | None) -> str | None:
    """(3, 0, 1) -> "3.0"; None -> None."""
    if not version or len(version) < 2:
        return None
    return f"{version[0]}.{version[1]}"


def summarize(checks: list) -> dict:
    """The Settings → Kea one-liner from the readiness group's Check rows:
    `{"ready": bool, "actions": n, "checked": n, "unread": bool}` — `actions`
    counts warn + fail; `checked` counts everything that wasn't skipped.
    (Q291) `unread`: no row says that Kea's configuration was read for the
    credentials Kea 3.2 refuses (`ok` or `fail` of CREDENTIAL_CHECK_ID), and
    nothing is `ready` without it."""
    actions = sum(1 for c in checks if c.status in ("warn", "fail"))
    checked = sum(1 for c in checks if c.status != "skip")
    unread = not any(c.id == CREDENTIAL_CHECK_ID and c.status in ("ok", "fail") for c in checks)
    return {
        "ready": actions == 0 and checked > 0 and not unread,
        "actions": actions,
        "checked": checked,
        "unread": unread,
    }

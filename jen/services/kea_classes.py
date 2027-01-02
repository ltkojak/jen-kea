"""
jen/services/kea_classes.py
────────────────────────────
v5.19.0 (Q13) — pure functions for Kea's `Dhcp4.client-classes`: turning
a guided rule builder into a Kea classification expression, resolving
the 2.7.4→3.0 attachment-key rename, finding what references a class,
and recognizing Kea's built-in classes (never authored by Jen).

Pure — no I/O, no Flask. `dhcp4_cfg` throughout is the inner `Dhcp4` map
(`config["Dhcp4"]`), matching kea_config_view.py's convention.
"""

from __future__ import annotations

import copy
import ipaddress
import re

from jen.services import kea_names as _keys

# ── Built-in classes (never authored) ───────────────────────────────────────

_BUILTIN_EXACT = frozenset({"ALL", "KNOWN", "UNKNOWN", "DROP", "BOOTP"})
_BUILTIN_PREFIXES = ("VENDOR_CLASS_", "HA_", "AFTER_", "SPAWN_")


# (Q281) kea-dhcp6 defines four classes itself and refuses a `test` on them (FACTS B3: ALL, KNOWN, UNKNOWN, BOOTP). DROP, SKIP_DDNS and the
# VENDOR_CLASS_, HA_, AFTER_ and SPAWN_ names are accepted WITH a test by all three versions, so they are ordinary names for IPv6.
_BUILTIN6_EXACT = frozenset({"ALL", "KNOWN", "UNKNOWN", "BOOTP"})


def is_builtin(name: str, family: str = "v4") -> bool:
    if family == "v6":
        return name in _BUILTIN6_EXACT
    if name in _BUILTIN_EXACT:
        return True
    return any(name.startswith(p) for p in _BUILTIN_PREFIXES)


# ── Attachment key rename (Kea 2.7.4 → 3.0) ─────────────────────────────────
#
# Guard: "client-classes" (list, 2.7.4+) / "client-class" (singular
# string, older). Additional: "evaluate-additional-classes" (2.7.4+) /
# "require-client-classes" (older — already a list under the old name;
# only the guard's *shape* changed on rename, singular -> list). Only:
# "only-in-additional-list" (2.7.4+) / "only-if-required" (older) — a
# class-level flag, independent of the two above but renamed at the same
# Kea version, so it's tracked as the same spelling-family here.
#
# Both spellings are READ everywhere, through `kea_names` (Q291, B2-F9), which
# holds every such pair. (Q281 for IPv6; Q291, B2-F1 for IPv4) Only the newer
# ones are WRITTEN: every Kea Jen supports takes them at a subnet, a pool, a shared
# network and a class, in a file that has the older ones elsewhere too, and
# Kea 3.3 refuses the older ones.

NEW_ONLY = _keys.ONLY


def _scope_containers(dhcp4_cfg: dict, family: str = "v4") -> list[dict]:
    """Every dict that can itself carry a guard/additional attachment:
    every subnet (top-level and nested in a shared network), every pool
    of every subnet, and every shared network. (Q281) For `family="v6"`
    the IPv6 twins, and a prefix-delegation pool too: its attachment is
    read (so a class it names is never deleted or mistaken for unused) and never written."""
    from jen.services import kea_config_view as _view

    out = []
    if family == "v6":
        for s, _sn in _view.iter_subnet6(dhcp4_cfg):
            out.append(s)
            out.extend(p for p in (s.get("pools") or []) if isinstance(p, dict))
            out.extend(p for p in (s.get("pd-pools") or []) if isinstance(p, dict))
        out.extend(_view.shared_networks6_raw(dhcp4_cfg))
        return out
    for s, _sn in _view.iter_subnet4(dhcp4_cfg):
        out.append(s)
        out.extend(p for p in (s.get("pools") or []) if isinstance(p, dict))
    out.extend(_view.shared_networks4_raw(dhcp4_cfg))
    return out


def guard_classes(container: dict) -> list[str]:
    """Class names this container guards on, reading BOTH spellings
    regardless of which one is actually present."""
    if not isinstance(container, dict):
        return []
    v = _keys.get(container, _keys.GUARD)
    return [c for c in v if isinstance(c, str)] if isinstance(v, list) else []


#: what an address pool and a prefix-delegation pool have a field for on the Edit Subnet pages
POOL_FIELDS = ("pool",)
PD_POOL_FIELDS = ("prefix", "prefix-len", "delegated-len", "excluded-prefix", "excluded-prefix-len")


def also_holds(pool, fields=POOL_FIELDS) -> str:
    """(Q291, E16) What a pool of Kea's holds beside the keys the page has a field for, in words: `2 options, client class phones, pool id 7 and 1 more
    setting`; "" for a pool that holds nothing else. An empty list and pool id 0 are what Kea answers for a key nobody set."""
    from jen.services.reltime import plural

    if not isinstance(pool, dict):
        return ""
    parts = []
    options = pool.get("option-data")
    if isinstance(options, list) and options:
        parts.append(plural(len(options), "option"))
    classes = guard_classes(pool)
    if classes:
        parts.append(f"client {'class' if len(classes) == 1 else 'classes'} {', '.join(classes)}")
    if pool.get("pool-id"):
        parts.append(f"pool id {pool['pool-id']}")
    named = (*fields, "option-data", _keys.GUARD, _keys.OLDER[_keys.GUARD], "pool-id")
    more = sum(1 for key, value in pool.items() if key not in named and value not in (None, "", [], {}))
    said = ", ".join(parts)
    if more:
        said += f"{' and ' if said else ''}{plural(more, 'more setting')}"
    return said


def additional_classes(container: dict) -> list[str]:
    """Class names evaluated as 'additional' for this container, reading
    both spellings — always a list under either name."""
    if not isinstance(container, dict):
        return []
    v = _keys.get(container, _keys.ADDITIONAL)
    return [c for c in v if isinstance(c, str)] if isinstance(v, list) else []


def attached_as_additional(dhcp4_cfg: dict, class_name: str, family: str = "v4") -> bool:
    """True if `class_name` is attached as an ADDITIONAL class (never a
    guard) on at least one subnet, pool, or shared network. v5.19.1 —
    backs the "only-in-additional-list is ticked but this class is
    never evaluated" warning: that flag only matters once the class is
    attached somewhere as additional, and Kea silently never runs it
    otherwise."""
    return any(class_name in additional_classes(c) for c in _scope_containers(dhcp4_cfg, family))


_BLANKS = " \t\n"
_SQ_STRING = re.compile(r"'[^'\n]*'")


def names_class_in_expression(expression, class_name: str) -> bool:
    """(Q282, R4 = C5, R7) Does the classification expression `expression` name `class_name` in a `member(...)`? The rule is Kea's lexer's
    (`pass/q282/s1/FACTS.md` part D4; `D6-member-spelling-*`, `D4-member-spelling-*`): a string is a single quote, anything but a single quote or a newline,
    and a single quote, with no escape; the word `member` is lower case; a space, a tab or a newline may sit between the four tokens `member`, `(`, a string
    and `)`. The word inside a string is not a reference (`'member(x)' == 'y'`), so single-quoted strings are read first and skipped. A double-quoted name is
    read as a reference too: Kea refuses it in a test (a file that holds one does not load), and a delete that would leave such a name is better refused.
    The name is matched whole and case-sensitively."""
    if not isinstance(expression, str) or not class_name:
        return False
    text, n, i = expression, len(expression), 0
    while i < n:
        if text[i] == "'":
            m = _SQ_STRING.match(text, i)
            i = m.end() if m else i + 1
        elif text.startswith("member", i) and not (i and (text[i - 1].isalnum() or text[i - 1] in "_.")):
            j = i + 6
            while j < n and text[j] in _BLANKS:
                j += 1
            if j < n and text[j] == "(":
                j += 1
                while j < n and text[j] in _BLANKS:
                    j += 1
                for quote in ("'", '"'):
                    token = quote + class_name + quote
                    if text.startswith(token, j):
                        k = j + len(token)
                        while k < n and text[k] in _BLANKS:
                            k += 1
                        if k < n and text[k] == ")":
                            return True
            i += 6
        else:
            i += 1
    return False


def _opt_label(o: dict, family: str) -> str:
    """(Q282) `code 23` for an option-data entry: its code, or the code its name has in the catalog, else `option <name>`."""
    from jen.services import dhcp_options as _opts

    space, key = _opts.entry_key(o, family)
    if isinstance(key, int):
        return f"code {key}"
    return f"option {key}"


def _option_hit(container: dict, class_name: str) -> list[dict]:
    """(Q282) The `option-data` entries of `container` whose `client-classes` list names `class_name`."""
    opts = container.get("option-data") if isinstance(container, dict) else None
    out = []
    for o in opts if isinstance(opts, list) else []:
        names = o.get("client-classes") if isinstance(o, dict) else None
        if isinstance(names, list) and class_name in names:
            out.append(o)
    return out


def references(dhcp4_cfg: dict, class_name: str, family: str = "v4") -> list[str]:
    """Every place `class_name` is referenced, as human-readable labels, e.g. 'subnet 10',
    'pool 10.0.0.10 - 10.0.0.99 of subnet 10', 'shared network guest', 'class printer-vlan (member)'.
    (Q282, R4 = C5, R7) Every place Kea's own grammar takes a class name in (`pass/q282/s1/FACTS.md` part D, `D4-*` and `D6-*`, the same on 3.0.5, 3.2.1 and 3.3.4):
    a guard or additional-classes list (`client-classes`, `evaluate-additional-classes`, and the older `client-class` and `require-client-classes` it still
    reads) of a subnet, an address pool, a prefix-delegation pool (IPv6) and a shared network; the `client-classes` of a reservation (global, in a subnet,
    in a subnet of a network) for both families; the `client-classes` of an `option-data` entry at the global level, a shared network, a subnet, a pool,
    a prefix-delegation pool, a reservation and a class; a class's `test` and `template-test` naming it in a `member()`. Kea itself accepts the deletion of a
    class that any of these names, without a word, and sends what is left to the clients."""
    from jen.services import kea_config_view as _view

    v6 = family == "v6"
    out: list[str] = []

    def hit(c):
        return class_name in guard_classes(c) or class_name in additional_classes(c)

    def options(c, place):
        for o in _option_hit(c, class_name):
            out.append(f"an option of {place} ({_opt_label(o, family)})")

    subnets = _view.iter_subnet6(dhcp4_cfg) if v6 else _view.iter_subnet4(dhcp4_cfg)
    for s, _sn in subnets:
        label = f"subnet {s.get('id')}"
        if hit(s):
            out.append(label)
        options(s, label)
        for p in s.get("pools") or []:
            if isinstance(p, dict):
                plabel = f"pool {p.get('pool')} of {label}"
                if hit(p):
                    out.append(plabel)
                options(p, plabel)
        if v6:
            for p in s.get("pd-pools") or []:
                if isinstance(p, dict):
                    plabel = f"prefix-delegation pool {pd_pool_label(p)} of {label}"
                    if hit(p):
                        out.append(plabel)
                    options(p, plabel)
        for r in s.get("reservations") or []:
            if not isinstance(r, dict):
                continue
            rlabel = f"reservation {reservation_label(r, family)} of {label}"
            if class_name in guard_classes(r):
                out.append(rlabel)
            options(r, rlabel)
    for sn in _view.shared_networks6_raw(dhcp4_cfg) if v6 else _view.shared_networks4_raw(dhcp4_cfg):
        slabel = f"shared network {sn.get('name')}"
        if hit(sn):
            out.append(slabel)
        options(sn, slabel)
    options(dhcp4_cfg, "the global level")
    for r in dhcp4_cfg.get("reservations") or []:  # a global reservation
        if not isinstance(r, dict):
            continue
        glabel = f"global reservation {reservation_label(r, family)}"
        if class_name in guard_classes(r):
            out.append(glabel)
        options(r, glabel)
    for c in dhcp4_cfg.get("client-classes") or []:
        if not isinstance(c, dict) or c.get("name") == class_name:
            continue
        if names_class_in_expression(c.get("test"), class_name):
            out.append(f"class {c.get('name')} (member)")
        if names_class_in_expression(c.get("template-test"), class_name):
            out.append(f"the template test of class {c.get('name')}")
        options(c, f"class {c.get('name')}")
    return out


def pd_pool_label(p: dict) -> str:
    """(Q281) How a prefix-delegation pool is named in a sentence: `2001:db8:1::/48 (delegating /64)`."""
    base = f"{p.get('prefix')}/{p.get('prefix-len')}"
    return f"{base} (delegating /{p.get('delegated-len')})" if p.get("delegated-len") is not None else base


def reservation_label(r: dict, family: str = "v6") -> str:
    """(Q281) How a reservation of kea-dhcp6.conf is named in a sentence: its DUID, hardware address, flex-id or circuit-id.
    (Q282) For `family="v4"` a reservation of kea-dhcp4.conf too: its hardware address, client id, circuit id or flex-id, else its address."""
    keys = (
        ("duid", "hw-address", "flex-id", "circuit-id")
        if family == "v6"
        else ("hw-address", "client-id", "circuit-id", "flex-id", "duid")
    )
    for key in keys:
        if r.get(key):
            return str(r[key])
    if family != "v6" and r.get("ip-address"):
        return str(r["ip-address"])
    return "(no identifier)"


# ── Guided rule builder ──────────────────────────────────────────────────────
#
# field -> (Kea accessor or None for member, kind, allowed ops). "contains"
# is deliberately not offered anywhere — Kea's substring() needs a known
# start position, so only equals/starts_with are expressible for the
# string-ish fields, and only equals for anything hex/mac/member.

FIELDS = {
    "vendor_class": {
        "kea": "option[60].hex",
        "kind": "string",
        "ops": ("equals", "starts_with"),
        "ui_label": "Vendor class (option 60)",
    },
    # v5.68.0-beta.10 (Q145): a client sends option 77 in one of two forms and Kea compares the BYTES, so a test written for one does not
    # match the other. "plain" is the bare string (dhclient's `send user-class`, most Linux clients); "length-prefixed" is RFC 3004's
    # form - one length byte, then the string - which Windows sends. Explain shows which form a client really sent.
    "user_class": {
        "kea": "option[77].hex",
        "kind": "string",
        "ops": ("equals", "starts_with"),
        "ui_label": "User class (option 77) - plain text (dhclient, most Linux clients)",
    },
    "user_class_lp": {
        "kea": "option[77].hex",
        "kind": "user-class-lp",
        "ops": ("equals", "starts_with"),
        "ui_label": "User class (option 77) - length-prefixed (Windows, RFC 3004)",
    },
    "hostname": {
        "kea": "option[12].text",
        "kind": "string",
        "ops": ("equals", "starts_with"),
        "ui_label": "Hostname (option 12)",
    },
    "mac": {"kea": "pkt4.mac", "kind": "mac", "ops": ("equals",), "ui_label": "MAC address"},
    "mac_oui": {
        "kea": "substring(pkt4.mac,0,3)",
        "kind": "oui",
        "ops": ("equals",),
        "ui_label": "MAC OUI (first 3 bytes)",
    },
    "client_id": {"kea": "option[61].hex", "kind": "hex", "ops": ("equals",), "ui_label": "Client ID (option 61)"},
    "circuit_id": {"kea": "relay4[1].hex", "kind": "string", "ops": ("equals",), "ui_label": "Circuit ID (relay)"},
    "remote_id": {"kea": "relay4[2].hex", "kind": "hex", "ops": ("equals",), "ui_label": "Remote ID (relay)"},
    "member": {"kea": None, "kind": "member", "ops": ("equals",), "ui_label": "Member of another class"},
}

# (Q281) The IPv6 rule fields (D5). Each expression is one the real kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 accepted
# (pass/q281/s/FACTS.md part B, vectors in tests/vectors/). `kind` "present" and "known" take no value.
FIELDS6 = {
    "vendor_class_ent": {
        "kea": "vendor-class[{n}].exists",
        "kind": "enterprise",
        "ops": ("equals",),
        "ui_label": "Vendor class (option 16): enterprise number is present",
    },
    "vendor_class_data": {
        "kea": "vendor-class[{n}].data",
        "kind": "vendor-data",
        "ops": ("equals", "starts_with"),
        "ui_label": "Vendor class data (option 16): value is enterprise number, a colon, then the text, e.g. 4491:docsis3.0",
    },
    "user_class6": {
        "kea": "option[15].hex",
        "kind": "user-class6",
        "ops": ("equals", "starts_with"),
        "ui_label": "User class (option 15) - first entry, as text",
    },
    "duid": {
        "kea": "option[1].hex",
        "kind": "hexprefix",
        "ops": ("equals", "starts_with"),
        "ui_label": "Client DUID (option 1) - hex",
    },
    "relay_interface_id": {
        "kea": "relay6[0].option[18].hex",
        "kind": "string",
        "ops": ("equals",),
        "ui_label": "Relay interface-id (option 18, first relay)",
    },
    "relay_link": {
        "kea": "relay6[0].linkaddr",
        "kind": "address6",
        "ops": ("equals",),
        "ui_label": "Relay link address (first relay)",
    },
    "iface": {
        "kea": "pkt.iface",
        "kind": "string",
        "ops": ("equals",),
        "ui_label": "Received on interface",
    },
    "known": {
        "kea": "member('KNOWN')",
        "kind": "fixed",
        "ops": ("equals",),
        "ui_label": "Known client (has a reservation); the value is ignored",
        "no_value": True,
    },
    "unknown": {
        "kea": "not member('KNOWN')",
        "kind": "fixed",
        "ops": ("equals",),
        "ui_label": "Client with no reservation; the value is ignored",
        "no_value": True,
    },
    "member": {"kea": None, "kind": "member", "ops": ("equals",), "ui_label": "Member of another class"},
}

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def _hexify(value: str, label: str, exact_bytes: int | None = None) -> str:
    body = re.sub(r"[:\-\s]", "", value or "")
    if not body or not _HEX_RE.match(body) or len(body) % 2:
        raise ValueError(f"{label}: must be an even-length hex string (e.g. 00:11:22:33:44:55)")
    if exact_bytes is not None and len(body) != exact_bytes * 2:
        raise ValueError(f"{label}: must be exactly {exact_bytes} bytes ({exact_bytes * 2} hex digits)")
    return "0x" + body.lower()


def _stringify(value: str, label: str) -> tuple[str, str]:
    """(stripped value, its Kea single-quoted literal) — raises if empty
    or if it contains a quote (Kea string literals have no escape)."""
    value = (value or "").strip()
    if not value:
        raise ValueError(f"{label}: a value is required")
    if "'" in value:
        raise ValueError(f"{label}: cannot contain a single quote — Kea string literals have no escape sequence")
    return value, f"'{value}'"


def _enterprise(value: str, label: str) -> int:
    """(Q281) An IANA enterprise number: a whole number from 0 to 4294967295."""
    text = (value or "").strip()
    if not re.fullmatch(r"[0-9]{1,10}", text) or int(text) > 4294967295:
        raise ValueError(f"{label}: an enterprise number is a whole number from 0 to 4294967295")
    return int(text)


def _rule_expression(rule: dict, family: str = "v4") -> str:
    field = rule.get("field")
    op = rule.get("op", "equals")
    value = rule.get("value", "")
    meta = (FIELDS6 if family == "v6" else FIELDS).get(field)
    if meta is None:
        raise ValueError(f"unknown field {field!r}")
    if op not in meta["ops"]:
        raise ValueError(f"op {op!r} is not valid for field {field!r}")

    if meta["kind"] == "member":
        stripped, _lit = _stringify(value, "member")
        return f"member('{stripped}')"

    kea = meta["kea"]
    if meta["kind"] == "string" and rule.get("hex"):
        # (Q286 JS) an importer's rule whose value is BYTES (dhcpd's escapes), not text a Kea string literal can hold: compared as bytes
        digits = _hexify(value, field)
        accessor = kea.removesuffix(".text") + ".hex" if kea.endswith(".text") else kea
        if op == "starts_with":
            return f"substring({accessor},0,{(len(digits) - 2) // 2}) == {digits}"
        return f"{accessor} == {digits}"
    if meta["kind"] == "string":
        stripped, lit = _stringify(value, field)
        if op == "starts_with":
            return f"substring({kea},0,{len(stripped)}) == {lit}"
        return f"{kea} == {lit}"
    if meta["kind"] == "user-class-lp":
        stripped, lit = _stringify(value, field)
        raw = stripped.encode()
        if len(raw) > 255:
            raise ValueError(f"{field}: a user class is at most 255 bytes")
        if op == "starts_with":
            # the length byte of a first entry is the whole entry's length, which a prefix cannot know: skip it
            return f"substring({kea},1,{len(raw)}) == {lit}"
        return f"{kea} == 0x{(bytes([len(raw)]) + raw).hex()}"
    if meta["kind"] == "fixed":
        return kea
    if meta["kind"] == "enterprise":
        return kea.format(n=_enterprise(value, field))
    if meta["kind"] == "vendor-data":
        ent, _sep, text = (value or "").partition(":")
        base = kea.format(n=_enterprise(ent, field))
        stripped, lit = _stringify(text, field)
        if op == "starts_with":
            return f"substring({base},0,{len(stripped.encode())}) == {lit}"
        return f"{base} == {lit}"
    if meta["kind"] == "user-class6":
        stripped, lit = _stringify(value, field)
        raw = stripped.encode()
        if len(raw) > 65535:
            raise ValueError(f"{field}: a user class is at most 65535 bytes")
        if op == "starts_with":
            # RFC 8415: each entry is a two-byte length, then the text; a prefix cannot know the length, so skip it
            return f"substring({kea},2,{len(raw)}) == {lit}"
        return f"{kea} == 0x{(len(raw).to_bytes(2, 'big') + raw).hex()}"
    if meta["kind"] == "hexprefix":
        digits = _hexify(value, field)
        if op == "starts_with":
            return f"substring({kea},0,{(len(digits) - 2) // 2}) == {digits}"
        return f"{kea} == {digits}"
    if meta["kind"] == "address6":
        try:
            addr = ipaddress.IPv6Address((value or "").strip())
        except ValueError:
            raise ValueError(f"{field}: must be an IPv6 address (e.g. 2001:db8::1)") from None
        return f"{kea} == {addr.compressed}"
    if meta["kind"] == "mac":
        return f"{kea} == {_hexify(value, field, exact_bytes=6)}"
    if meta["kind"] == "oui":
        return f"{kea} == {_hexify(value, field, exact_bytes=3)}"
    if meta["kind"] == "hex":
        return f"{kea} == {_hexify(value, field)}"
    raise ValueError(f"unhandled field kind for {field!r}")  # pragma: no cover — every kind above is handled


def build_expression(rules: list[dict], combinator: str = "all", negate: bool = False, family: str = "v4") -> str:
    """A Kea classification expression from guided rule rows. Raises
    ValueError (a user-facing, already-safe message) on an empty rule
    list, an unknown field/op, or a value that can't be expressed
    (a quote in a string field, invalid/wrong-length hex)."""
    if combinator not in ("all", "any"):
        raise ValueError(f"unknown combinator {combinator!r}")
    if not rules:
        raise ValueError("at least one rule is required")
    clauses = [_rule_expression(r, family) for r in rules]
    if len(clauses) == 1:
        body = clauses[0]
    else:
        joiner = " and " if combinator == "all" else " or "
        body = joiner.join(f"({c})" for c in clauses)
    return f"not ({body})" if negate else body


# ── Assembling a class dict for kea_config_edit.upsert_class4 ───────────────


def form_fields(held: dict | None, family: str = "v4") -> dict:
    """(Q291, B2-F8) The fields of the class form (its rules aside) as a class of Kea's configuration has them: what the page shows, and what a save compares."""
    c = held if isinstance(held, dict) else {}
    out = {"test": str(c.get("test") or "").strip(), "only_additional": bool(_keys.get(c, _keys.ONLY))}
    if family != "v6":
        out.update(
            {
                k.replace("-", "_"): str(c.get(k) or "").strip()
                for k in ("next-server", "server-hostname", "boot-file-name")
            }
        )
    return out


def merge_class_fields(
    existing: dict | None,
    name: str,
    test: str,
    user_context: dict | None = None,
    next_server: str | None = None,
    server_hostname: str | None = None,
    boot_file_name: str | None = None,
    only_key: str | None = None,
    only_additional: bool = False,
    family: str = "v4",
    keep=frozenset(),
) -> dict:
    """Build the complete class dict to hand to upsert_class4 — carrying
    forward `existing`'s fields the class-edit form doesn't own (its
    option-data, principally) while replacing everything the form does
    own. `existing` is None for a brand-new class.
    (Q291, B2-F8) `keep`: the names of `form_fields` the save leaves as THIS server holds them. The guided rules go with the expression: with "test" kept they
    are written only where the class's expression is the one they make, and with "builder" kept too, nowhere."""
    held = existing if isinstance(existing, dict) else {}
    merged = copy.deepcopy(held)
    merged["name"] = name
    if "test" not in keep:
        merged["test"] = test
    rules_stay = "test" in keep and ("builder" in keep or held.get("test", "") != test)
    # (Q281, FACTS B2; Q291, E16: IPv4 too) Kea holds a class's `comment` under `user-context`, so the form owns only the "jen" key of it
    kept = (
        {k: v for k, v in (merged.get("user-context") or {}).items() if k != "jen" or rules_stay}
        if isinstance(merged.get("user-context"), dict)
        else {}
    )
    if user_context is not None and not rules_stay:
        kept.update(user_context)
    if kept:
        merged["user-context"] = kept
    else:
        merged.pop("user-context", None)
    # (Q281) kea-dhcp6 has no next-server, server-hostname or boot-file-name: a value is ignored and a key the class already has is kept as it is
    for field, value in (
        ("next-server", next_server),
        ("server-hostname", server_hostname),
        ("boot-file-name", boot_file_name),
    ):
        if family == "v6":
            break
        if field.replace("-", "_") in keep:
            continue
        if value:
            merged[field] = value
        else:
            merged.pop(field, None)
    if only_key and "only_additional" not in keep:
        if only_additional:
            _keys.put(merged, only_key, True)
        else:
            _keys.drop(merged, only_key)
    return merged

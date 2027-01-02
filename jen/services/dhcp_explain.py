"""
jen/services/dhcp_explain.py
────────────────────────────
v5.35.0 (Q34) — "Why did this client get this?": the decision path Kea
takes for one DHCPv4 client, reconstructed from the config Jen already
holds. Pure — no I/O, no Flask; the route loads the config, the
reservations and the lease and hands them in.

What it can and can't evaluate
──────────────────────────────
Kea has no dry-run command, so Jen evaluates class expressions itself —
but ONLY the grammar Jen's own rule builder emits
(jen/services/kea_classes.py::build_expression):

    <accessor> == '<string>'          <accessor> == 0x<hex>
    substring(<accessor>,0,<n>) == '<string>'
    member('<class>')
    (<clause>) and (<clause>) …       (<clause>) or (<clause>) …
    not (<body>)

with accessors option[60].hex, option[77].hex, option[12].text,
pkt4.mac, substring(pkt4.mac,0,3), option[61].hex, relay4[1].hex,
relay4[2].hex. Anything else (ifelse, concat, pkt4.transid, vendor
options, …) is reported verbatim as NOT EVALUABLE — the page says so
rather than guessing. A clause whose input the caller didn't supply is
UNKNOWN (three-valued logic), and the page says which input would
settle it.

v5.68.0-beta.2 (Q135) — it also says WHY NOT. The caller may hand in three lookups (all optional, all read-only):
`assigned_classes` (the classes Kea itself logged for this client — decided by what Kea said, labeled with when),
`pool_used(subnet_id, pool_text)` (active leases inside a pool, so a full pool is a verdict, not a hope) and
`holder_of(ip, mac)` (who holds an address a reservation names). With them a reserved address held by another client, a
full pool, a reservation whose identifier type is not in `host-reservation-identifiers`, and a relay that does not match
the subnet are each a named verdict — and carry the config element they are about (`why_not`), which the Investigation
page's Changes tab can be filtered to. `answer_line()` is the one sentence of all this.

Order of the decision (Kea ARM, "DHCPv4 server"):
  1. subnet selection (here: the operator's / the lease's subnet;
     giaddr, when given, is checked against relay addresses)
  2. reservation match → KNOWN / UNKNOWN
  3. class evaluation, config order; member() sees earlier classes;
     only-in-additional-list classes only where listed as additional
  4. subnet guards → eligible subnets in the shared network
  5. pool guards → eligible pools; the answer address
  6. option precedence: host > pool > subnet > shared network > class > global
"""

from __future__ import annotations

import ipaddress
import re

from jen.services import dhcp_options as _opts
from jen.services import kea_classes as _classes
from jen.services import kea_config_view as _view
from jen.services import kea_names as _keys
from jen.services import pools as _pools_mod
from jen.services.reltime import plural as _plural

#: (Q284, FG 3) what Kea does with a packet of a client in its own class DROP, in the words both families' pages use
DROP_SENTENCE = "Kea drops the packet and answers nothing"
#: (Q285, E1; Q286, KQ, KX) what a subnet of a shared network outside the caller's is called, on both families' pages: nothing else about it is read
HIDDEN_SIBLING = "a subnet you cannot see"
#: (Q288, MX) kea-dhcp4's global reservations where the subnet honors them and the caller does not read them: the same words for every client
GLOBALS_HIDDEN = "This subnet also honors global reservations, which your account does not read, so Jen cannot tell whether the client is KNOWN."
GLOBALS_MAY_CHANGE = "A global reservation, which your account does not read, can change this."

# ── Expression grammar ────────────────────────────────────────────────────────

# accessor -> (input the person types / the missing-input name, kind[, input that carries the BYTES Kea received]).
# v5.68.0-beta.10 (Q145): option 77 and the relay circuit id are compared by Kea as BYTES. The third element names the input that holds
# them (`user_class_bytes`, `circuit_id_hex` - Kea's own packet dump supplies them); a person who typed only the text gets that text encoded
# (see `_candidates`).
ACCESSORS = {
    "option[60].hex": ("vendor_class", "text"),
    "option[77].hex": ("user_class", "text", "user_class_bytes"),
    "option[12].text": ("hostname", "text"),
    "pkt4.mac": ("mac", "mac"),
    "option[61].hex": ("client_id", "hex"),
    "relay4[1].hex": ("circuit_id", "text", "circuit_id_hex"),
    "relay4[2].hex": ("remote_id", "hex"),
}
INPUT_LABELS = {
    "vendor_class": "vendor class (option 60)",
    "user_class": "user class (option 77)",
    "user_class_bytes": "user class as sent (option 77 bytes, hex)",
    "hostname": "hostname (option 12)",
    "mac": "MAC address",
    "client_id": "client id (option 61)",
    "circuit_id": "relay circuit id",
    "circuit_id_hex": "relay circuit id (bytes, hex)",
    "remote_id": "relay remote id",
}

_TOKEN_RE = re.compile(
    r"\s*(?:"
    r"(?P<lpar>\()|(?P<rpar>\))|(?P<comma>,)|(?P<eq>==)"
    r"|(?P<str>'[^']*')|(?P<hex>0x[0-9A-Fa-f]+)|(?P<num>\d+)"
    r"|(?P<acc>option\[\d+\]\.(?:hex|text)|pkt4\.mac|relay4\[\d\]\.hex)"
    r"|(?P<kw>and|or|not|member|substring)"
    r")"
)


class ExprError(ValueError):
    """The expression is outside the grammar Jen can evaluate."""


def tokenize(text: str) -> list[tuple[str, str]]:
    pos, out = 0, []
    text = text.strip()
    while pos < len(text):
        m = _TOKEN_RE.match(text, pos)
        if not m or m.end() == pos:
            raise ExprError(f"unrecognized syntax at: {text[pos : pos + 20]!r}")
        pos = m.end()
        for kind, val in m.groupdict().items():
            if val is not None:
                out.append((kind, val))
                break
    return out


class _Parser:
    def __init__(self, tokens):
        self.t = tokens
        self.i = 0

    def peek(self, kind=None, val=None):
        if self.i >= len(self.t):
            return None
        k, v = self.t[self.i]
        if kind and k != kind:
            return None
        if val and v != val:
            return None
        return v

    def take(self, kind, val=None):
        if self.peek(kind, val) is None:
            raise ExprError(f"expected {val or kind} at token {self.i}")
        v = self.t[self.i][1]
        self.i += 1
        return v

    def parse(self):
        node = self.expr()
        if self.i != len(self.t):
            raise ExprError("trailing tokens")
        return node

    def expr(self):
        left = self.term()
        while self.peek("kw", "or") is not None:
            self.take("kw", "or")
            left = ("or", left, self.term())
        return left

    def term(self):
        left = self.factor()
        while self.peek("kw", "and") is not None:
            self.take("kw", "and")
            left = ("and", left, self.factor())
        return left

    def factor(self):
        if self.peek("kw", "not") is not None:
            self.take("kw", "not")
            return ("not", self.factor())
        if self.peek("lpar") is not None:
            self.take("lpar")
            node = self.expr()
            self.take("rpar")
            return node
        if self.peek("kw", "member") is not None:
            self.take("kw", "member")
            self.take("lpar")
            name = self.take("str")[1:-1]
            self.take("rpar")
            return ("member", name)
        return self.comparison()

    def operand(self):
        if self.peek("kw", "substring") is not None:
            self.take("kw", "substring")
            self.take("lpar")
            acc = self._accessor()
            self.take("comma")
            start = int(self.take("num"))
            self.take("comma")
            length = int(self.take("num"))
            self.take("rpar")
            return ("substr", acc, start, length)
        return ("acc", self._accessor())

    def _accessor(self):
        acc = self.take("acc")
        if acc not in ACCESSORS:
            raise ExprError(f"accessor {acc} is outside the rule-builder vocabulary")
        return acc

    def comparison(self):
        left = self.operand()
        self.take("eq")
        if self.peek("str") is not None:
            lit = ("bytes", self.take("str")[1:-1].encode())
        elif self.peek("hex") is not None:
            lit = ("bytes", bytes.fromhex(self.take("hex")[2:]))
        else:
            raise ExprError("expected a quoted string or 0x… literal")
        return ("eq", left, lit)


def parse_expression(text: str):
    """AST for a build_expression()-shaped test string; ExprError otherwise."""
    return _Parser(tokenize(text)).parse()


# ── Evaluation (three-valued: True / False / None = unknown) ─────────────────


def _candidates(client: dict, accessor: str):
    """([bytes, ...] | None, input_name) - every byte string the accessor could be reading for this client; None when nothing is known.

    Usually one. For option 77 with only the TEXT known, two: a client sends its user class either as the bare string (dhclient's
    `send user-class`) or length-prefixed (RFC 3004, what Windows sends: one length byte, then the string), and the text does not say
    which. The caller judges a test under every candidate and calls it decided only when they agree."""
    if accessor not in ACCESSORS:
        raise ExprError(f"accessor {accessor} is not one Jen knows")
    spec = ACCESSORS[accessor]
    field = spec[0]
    if len(spec) == 3:
        exact = re.sub(r"[:\-\s]", "", str(client.get(spec[2]) or ""))
        if exact:
            if not (re.fullmatch(r"[0-9A-Fa-f]+", exact) and len(exact) % 2 == 0):
                return None, spec[2]
            return [bytes.fromhex(exact)], spec[2]
        text = str(client.get(field) or "").strip()
        if not text:
            return None, field
        plain = text.encode()
        if accessor == "option[77].hex" and len(plain) <= 255:
            return [plain, bytes([len(plain)]) + plain], spec[2]
        return [plain], field
    val, name = _client_bytes(client, accessor)
    return (None if val is None else [val]), name


def _client_bytes(client: dict, accessor: str):
    """(bytes | None, input_name) — None when the caller didn't supply it."""
    if accessor not in ACCESSORS:
        raise ExprError(f"accessor {accessor} is not one Jen knows")
    field, kind = ACCESSORS[accessor][:2]
    raw = client.get(field)
    if raw in (None, ""):
        return None, field
    raw = str(raw).strip()
    if kind == "text":
        return raw.encode(), field
    body = re.sub(r"[:\-\s]", "", raw)
    if kind == "mac":
        if not re.fullmatch(r"[0-9A-Fa-f]{12}", body):
            return None, field
        return bytes.fromhex(body), field
    # hex kind: accept hex (with or without separators); else treat as text
    if re.fullmatch(r"[0-9A-Fa-f]+", body) and len(body) % 2 == 0:
        return bytes.fromhex(body), field
    return raw.encode(), field


def _and(a, b):
    if a is False or b is False:
        return False
    if a is None or b is None:
        return None
    return True


def _or(a, b):
    if a is True or b is True:
        return True
    if a is None or b is None:
        return None
    return False


def evaluate(node, client: dict, members: dict, missing: set) -> bool | None:
    """`members` maps class name → True/False/None for classes evaluated
    so far (member() sees only earlier classes, as Kea does); `missing`
    collects the input names that would have settled an unknown."""
    kind = node[0]
    if kind == "and":
        return _and(evaluate(node[1], client, members, missing), evaluate(node[2], client, members, missing))
    if kind == "or":
        return _or(evaluate(node[1], client, members, missing), evaluate(node[2], client, members, missing))
    if kind == "not":
        v = evaluate(node[1], client, members, missing)
        return None if v is None else (not v)
    if kind == "member":
        return members.get(node[1])  # unknown class or later class → None
    if kind == "eq":
        left, lit = node[1], node[2]
        options, field = _candidates(client, left[1])
        if options is None:
            missing.add(field)
            return None
        if left[0] == "substr":  # substring(<accessor>, start, length): Kea counts from the start of the payload
            start, length = left[2], left[3]
            options = [v[start : start + length] for v in options]
        verdicts = {v == lit[1] for v in options}
        if len(verdicts) > 1:
            # the text alone fits two ways a client could have sent it and they disagree: say what would settle it
            missing.add(field)
            return None
        return verdicts.pop()
    raise ExprError(f"unknown node {kind}")


# ── Reservations ─────────────────────────────────────────────────────────────


def reservation_flags(dhcp4_cfg: dict, subnet: dict) -> dict:
    """Effective {global, in_subnet} for a subnet — the 2.x keys with
    their defaults, the legacy `reservation-mode` mapped onto them, the
    subnet overriding the global setting."""
    flags = {"global": False, "in_subnet": True}
    for scope in (dhcp4_cfg, subnet):
        if not isinstance(scope, dict):
            continue
        mode = scope.get("reservation-mode")
        if mode == "global":
            flags = {"global": True, "in_subnet": False}
        elif mode == "disabled":
            flags = {"global": False, "in_subnet": False}
        elif mode in ("all", "out-of-pool"):
            flags = {"global": False, "in_subnet": True}
        if "reservations-global" in scope:
            flags["global"] = bool(scope["reservations-global"])
        if "reservations-in-subnet" in scope:
            flags["in_subnet"] = bool(scope["reservations-in-subnet"])
    return flags


def _norm_mac(mac) -> str:
    return re.sub(r"[:\-\s]", "", str(mac or "")).lower()


def _config_reservations(subnet: dict) -> list[dict]:
    out = []
    for r in subnet.get("reservations") or []:
        if not isinstance(r, dict):
            continue
        if r.get("hw-address"):
            out.append(
                {
                    "subnet_id": subnet.get("id"),
                    "identifier_type": "hw-address",
                    "identifier": _norm_mac(r["hw-address"]),
                    "ip": r.get("ip-address"),
                    "hostname": r.get("hostname", ""),
                    "classes": r.get("client-classes") or [],
                    "options": r.get("option-data") or [],
                    "source": "config file",
                }
            )
        elif r.get("client-id"):
            out.append(
                {
                    "subnet_id": subnet.get("id"),
                    "identifier_type": "client-id",
                    "identifier": _norm_mac(r["client-id"]),
                    "ip": r.get("ip-address"),
                    "hostname": r.get("hostname", ""),
                    "classes": r.get("client-classes") or [],
                    "options": r.get("option-data") or [],
                    "source": "config file",
                }
            )
    return out


_IDENTIFIER_NAMES = {0: "hw-address", "0": "hw-address", 3: "client-id", "3": "client-id"}


def identifier_type_name(value) -> str:
    """A reservation row's identifier type as Kea's config names it (`hw-address`, `client-id`)."""
    return _IDENTIFIER_NAMES.get(value, str(value))


def enabled_identifiers(dhcp4_cfg: dict) -> list[str] | None:
    """`host-reservation-identifiers` from the config, or None when it is not set (Kea then uses every type)."""
    raw = dhcp4_cfg.get("host-reservation-identifiers") if isinstance(dhcp4_cfg, dict) else None
    return [str(x) for x in raw] if isinstance(raw, list) else None


def match_reservation(
    client: dict, candidates: list[dict], subnet_id: int, flags: dict, db_rows: list[dict]
) -> dict | None:
    """First reservation Kea would honor for this client in `subnet_id`:
    a subnet reservation (host DB or config file) by hw-address then
    client-id, else a global one when the subnet allows globals."""
    mac = _norm_mac(client.get("mac"))
    cid = _norm_mac(client.get("client_id"))
    rows = list(db_rows or [])
    for s in candidates:
        rows.extend(_config_reservations(s))

    def hit(r):
        if r.get("identifier_type") in ("hw-address", 0, "0") and mac and _norm_mac(r.get("identifier")) == mac:
            return True
        return bool(cid) and r.get("identifier_type") in ("client-id", 3, "3") and _norm_mac(r.get("identifier")) == cid

    if flags["in_subnet"]:
        for r in rows:
            if int(r.get("subnet_id") or 0) == int(subnet_id) and hit(r):
                return {**r, "scope": "subnet"}
    if flags["global"]:
        for r in rows:
            if int(r.get("subnet_id") or 0) == 0 and hit(r):
                return {**r, "scope": "global"}
    return None


# ── The decision ─────────────────────────────────────────────────────────────


def _relay_reaches(container: dict | None, giaddr: str) -> str:
    """Does this subnet (or shared network) take a packet relayed by `giaddr`: "relay" (listed under its `relay`), "inside" (the address
    lies in its prefix) or "" (neither)."""
    container = container or {}
    relay = container.get("relay") or {}
    listed = []
    if isinstance(relay, dict):
        listed = relay.get("ip-addresses") or ([relay["ip-address"]] if relay.get("ip-address") else [])
    if giaddr in listed:
        return "relay"
    try:
        inside = ipaddress.IPv4Address(giaddr) in ipaddress.IPv4Network(container.get("subnet"), strict=False)
    except (ValueError, TypeError):
        inside = False
    return "inside" if inside else ""


def _pools(subnet: dict) -> list[dict]:
    return [p for p in subnet.get("pools") or [] if isinstance(p, dict)]


def _lifetime(dhcp4_cfg, sn, subnet, matched_class_dicts):
    for scope, label in (
        (subnet, "subnet"),
        (sn, "shared network"),
        *[(c, f"class {c.get('name')}") for c in matched_class_dicts],
        (dhcp4_cfg, "global"),
    ):
        if isinstance(scope, dict) and scope.get("valid-lifetime") is not None:
            return scope["valid-lifetime"], label
    return 7200, "Kea default"


def _merge_options(levels: list[tuple[str, list[dict]]]) -> list[dict]:
    """levels in ascending precedence; later wins. Rows carry provenance."""
    winners: dict = {}
    for source, rows in levels:
        for o in rows:
            if not isinstance(o, dict):
                continue
            key = _opts.entry_key(o)
            code, name = _opts._display(o)
            prev = winners.get(key)
            # (Q282, C3) a text option is shown as the text Kea sends, as the Options page shows it. (Q283, E6) a text held as bytes
            # (`csv-format` false hex, how a hosts database holds one with a comma or a backslash) as that text. (Q286, JV) a text held in a
            # hosts DATABASE is not unescaped by Kea and is cut at its first comma
            held = o.get("data", "")
            if not _opts.is_text_entry(o):
                data = held if _opts.hex_text(o) is None else _opts.hex_text(o)
            elif o.get("database"):
                data = _opts.database_text(held)
            else:
                data = _opts.text_from_kea(held)
            winners[key] = {
                "code": code,
                "name": name,
                "data": data,
                "source": source,
                "overridden": (prev["overridden"] + [prev["source"]]) if prev else [],
                "note": "as Kea sends a hosts database's text: not unescaped, and only up to the first comma"
                if o.get("database") and _opts.database_differs(o)
                else "",
            }

    def _sort(kv):
        (_space, key), _ = kv
        return (0, key) if isinstance(key, int) else (1, str(key))

    return [row for _k, row in sorted(winners.items(), key=_sort)]


def _whole(value) -> int | None:
    """A subnet id as a whole number, or None for anything that is not one."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def explain(
    dhcp4_cfg: dict,
    client: dict,
    *,
    subnet_id: int,
    reservations: list[dict] | None = None,
    lease: dict | None = None,
    assigned_classes: dict | None = None,
    pool_used=None,
    holder_of=None,
    lease_subnet_name: str | None = None,
    visible=None,
) -> dict:
    """The decision path for `client` if it asked in `subnet_id`.
    `client`: {mac, client_id?, vendor_class?, user_class?, hostname?,
    circuit_id?, remote_id?, giaddr?}. `reservations`: host-DB rows
    {subnet_id, identifier_type ('hw-address'|'client-id' or 0|3),
    identifier, ip, hostname, classes, options} for this client (the
    caller looks them up by identifier). `lease`: the current lease row
    {ip, subnet_id, expires?} or None.

    v5.68.0-beta.2 (Q135), all optional: `assigned_classes` = {"classes": [names], "at": when} - the classes Kea itself
    logged for this client, taken as members (and labeled with when); `pool_used(subnet_id, pool_text)` -> active leases
    inside that pool, or None; `holder_of(ip, mac)` -> {"mac", "expire", "linkable"} for an active lease on `ip` held by a
    DIFFERENT client, or None. Both callables are read-only lookups; one that raises is treated as "unknown".

    Q248 (V20): `lease_subnet_name` is the name of the subnet the current lease is in, given by the caller ONLY for a subnet the
    signed-in account may see. Step 1 names it when the subnet evaluated is not the lease's; without it that half is not said.

    Q286 (KQ): `visible` is None for a caller who may see every subnet, else the ids of the subnets it may see. A sibling of the shared
    network outside it is not read at all (not its guard, id, prefix, relay addresses or reservations) and the answer says only that there is
    one; the subnet asked about is the caller's own to have checked."""
    steps: list[dict] = []
    found = _view.subnet4_by_id(dhcp4_cfg, subnet_id)
    if found is None:
        return {"ok": False, "error": f"subnet {subnet_id} is not in the Kea config", "steps": steps}
    subnet, sn_name = found
    sn = next(
        (n for n in (dhcp4_cfg.get("shared-networks") or []) if isinstance(n, dict) and n.get("name") == sn_name), None
    )
    candidates = [s for s, name in _view.iter_subnet4(dhcp4_cfg) if name == sn_name] if sn_name else [subnet]
    # The operator's / lease's subnet first, then its siblings in config order.
    candidates = [subnet] + [s for s in candidates if s is not subnet]
    in_network = len(candidates)
    if visible is not None:
        allowed = {_whole(v) for v in visible}
        candidates = [subnet] + [s for s in candidates[1:] if _whole(s.get("id")) in allowed]
    hidden = in_network - len(candidates)
    subnet_element = f"subnet {subnet.get('id')} ({subnet.get('subnet')})"

    # 1. subnet selection
    # Q248 (V20): "the subnet of the current lease" only when the subnet evaluated IS the lease's. The test was whether a lease existed, so a subnet picked by hand
    # for a client whose lease sits in a different subnet was explained with a reason that was not true.
    lease_subnet = _whole((lease or {}).get("subnet_id"))
    if lease and lease_subnet is not None and lease_subnet == _whole(subnet_id):
        how = "the subnet of the current lease"
    else:
        how = "the subnet you chose"
        if lease and lease_subnet is not None and lease_subnet_name:
            how += f" (the client's current lease is in {lease_subnet_name})"
    giaddr = str(client.get("giaddr") or "").strip()
    relay_note = ""
    relay_mismatch = False
    relay_unsure = False
    if giaddr:
        try:
            ipaddress.IPv4Address(giaddr)
            if _relay_reaches(subnet, giaddr) == "relay":
                relay_note = f"giaddr {giaddr} is listed in this subnet's relay addresses"
            elif _relay_reaches(subnet, giaddr):
                relay_note = f"giaddr {giaddr} lies inside {subnet.get('subnet')}"
            elif sn_name and (_relay_reaches(sn, giaddr) or any(_relay_reaches(s, giaddr) for s in candidates[1:])):
                # (Q286, KO) Kea picks the SHARED NETWORK by the relay and can still give an address from this subnet of it: not "not selected"
                relay_note = (
                    f"giaddr {giaddr} reaches the shared network {sn_name!r} of this subnet, and Kea can give an address from any "
                    "subnet of it"
                )
            elif hidden:
                # (Q286, KQ) a sibling the caller cannot see is not read, so what it lists or holds is not known: neither "selected" nor "not"
                relay_unsure = True
                relay_note = (
                    f"giaddr {giaddr} is neither a relay address of nor inside {subnet.get('subnet')}; Jen cannot tell whether it "
                    f"reaches {HIDDEN_SIBLING} in the same shared network"
                )
            else:
                relay_mismatch = True
                relay_note = f"giaddr {giaddr} is neither a relay address of nor inside {subnet.get('subnet')} — Kea would NOT select this subnet for a relayed request"
        except ValueError:
            relay_note = f"giaddr {giaddr!r} is not an IPv4 address"
    with_what = []
    if sn_name:
        if len(candidates) > 1 or not hidden:
            with_what.append(_plural(len(candidates) - 1, "sibling subnet"))
        if hidden:
            with_what.append(HIDDEN_SIBLING)
    subnet_step = {
        "stage": "subnet",
        "verdict": "NOT selected" if relay_mismatch else ("assumed" if relay_unsure else "selected"),
        "detail": (
            f"Subnet {subnet.get('id')} ({subnet.get('subnet')}) would NOT be selected: {relay_note}. "
            "Everything below assumes it was."
            if relay_mismatch
            else f"Subnet {subnet.get('id')} ({subnet.get('subnet')}) — {how}"
            + (f", in shared network {sn_name!r} with {' and '.join(with_what)}" if sn_name else "")
            + ". Kea picks the subnet from the receiving interface or the relay's giaddr; Jen can't see the interface."
        ),
        "evidence": [relay_note] if relay_note else [],
    }
    if relay_mismatch:
        subnet_step["why_not"] = [{"text": relay_note, "element": subnet_element}]
    steps.append(subnet_step)

    # 2. reservation
    flags = reservation_flags(dhcp4_cfg, subnet)
    if visible is not None:
        # (Q288, MX) a GLOBAL reservation (subnet 0) is read for a caller with every subnet only
        reservations = [r for r in reservations or [] if int(r.get("subnet_id") or 0) != 0]
    res = match_reservation(client, candidates, subnet.get("id"), flags, reservations or [])
    enabled = enabled_identifiers(dhcp4_cfg)
    res_ignored = None
    if res and enabled is not None and identifier_type_name(res.get("identifier_type")) not in enabled:
        res_ignored, res = res, None
    # (Q288, MX) where the subnet honors global reservations and the caller does not read them, "no reservation here" is not "no reservation":
    # the same words for every client, holder of one or not (the IPv6 engine's GLOBALS_HIDDEN, for kea-dhcp4)
    globals_hidden = visible is not None and flags["global"] and not res
    if res:
        steps.append(
            {
                "stage": "reservation",
                "verdict": "matched",
                "detail": f"{res['scope']} reservation by {identifier_type_name(res.get('identifier_type'))} → {res.get('ip') or 'no fixed address'}"
                + (f", hostname {res.get('hostname')!r}" if res.get("hostname") else "")
                + f" ({res.get('source', 'host database')}). The client is KNOWN.",
                "evidence": [f"reservations-in-subnet={flags['in_subnet']}, reservations-global={flags['global']}"],
            }
        )
    elif res_ignored:
        kind = identifier_type_name(res_ignored.get("identifier_type"))
        text = (
            f"A {res_ignored['scope']} reservation exists for this client by {kind} ({res_ignored.get('ip') or 'no fixed address'}), "
            f"but {kind} is not in host-reservation-identifiers ({', '.join(enabled) or 'empty'}) — Kea never matches it. "
            + (f"{GLOBALS_HIDDEN}" if globals_hidden else "The client is UNKNOWN.")
        )
        steps.append(
            {
                "stage": "reservation",
                "verdict": "never matched",
                "detail": text,
                "evidence": [
                    f"reservations-in-subnet={flags['in_subnet']}, reservations-global={flags['global']}",
                    f"host-reservation-identifiers = {', '.join(enabled) or '(empty)'}",
                ],
                "why_not": [{"text": text, "element": "reservation"}],
            }
        )
    else:
        steps.append(
            {
                "stage": "reservation",
                "verdict": "undecided" if globals_hidden else "none",
                "detail": "No reservation for this client's MAC or client id in this subnet"
                + (
                    f". {GLOBALS_HIDDEN}"
                    if globals_hidden
                    else (" or globally" if flags["global"] else " (global reservations are not enabled here)")
                    + ". The client is UNKNOWN."
                )
                + (
                    f" {HIDDEN_SIBLING[0].upper()}{HIDDEN_SIBLING[1:]} in this shared network was not read, and a reservation there "
                    "would make the client KNOWN."
                    if hidden
                    else ""
                ),
                "evidence": [f"reservations-in-subnet={flags['in_subnet']}, reservations-global={flags['global']}"],
            }
        )

    # 3. classes
    members: dict[str, bool | None] = {
        "ALL": True,
        "KNOWN": None if globals_hidden else bool(res),
        "UNKNOWN": None if globals_hidden else not res,
    }
    class_rows = []
    additional_lists = (
        set(_classes.additional_classes(subnet))
        | set(_classes.additional_classes(sn) if sn else [])
        | {c for p in _pools(subnet) for c in _classes.additional_classes(p)}
    )
    if res:
        additional_lists |= set(res.get("classes") or [])
    kea_said = {str(c) for c in (assigned_classes or {}).get("classes", [])}
    kea_when = (assigned_classes or {}).get("at")
    # v5.68.0-beta.10 (Q145): a list Kea logged under an OLDER config is what it decided then, not now - said in the row
    kea_old = " (observed before the config changed)" if (assigned_classes or {}).get("before_config_change") else ""
    disagreements: list[dict] = []
    for c in dhcp4_cfg.get("client-classes") or []:
        if not isinstance(c, dict) or not c.get("name"):
            continue
        name = c["name"]
        additional_only = bool(_keys.get(c, _keys.ONLY))
        test = c.get("test")
        row = {
            "name": name,
            "expression": test or "",
            "evaluable": True,
            "matched": None,
            "reason": "",
            "only_additional": additional_only,
            "builtin": _classes.is_builtin(name),
            "missing": [],
        }
        if additional_only and name not in additional_lists:
            row["matched"] = False
            row["reason"] = (
                "only-in-additional-list, and nothing in this subnet/pool/shared network lists it — Kea never evaluates it here"
            )
        elif not test:
            row["matched"] = None
            row["reason"] = "no test expression (assigned by a reservation's client-classes, a hook, or never)"
            if res and name in (res.get("classes") or []):
                row["matched"], row["reason"] = True, "assigned by the matched reservation's client-classes"
        else:
            try:
                ast = parse_expression(test)
            except ExprError as e:
                row["evaluable"] = False
                row["reason"] = f"not evaluable by Jen ({e}); shown verbatim"
            else:
                missing: set[str] = set()
                v = evaluate(ast, client, members, missing)
                row["matched"] = v
                row["missing"] = sorted(missing)
                if v is None:
                    row["reason"] = (
                        "undecided — supply " + ", ".join(INPUT_LABELS.get(m, m) for m in sorted(missing))
                        if missing
                        else "undecided — depends on a class Jen can't evaluate"
                    )
                else:
                    row["reason"] = "expression matched" if v else "expression did not match"
        decided_by_jen = row["matched"] if row["evaluable"] and test and not additional_only else None
        if kea_said and decided_by_jen is not None and (name in kea_said) != decided_by_jen:
            # v5.68.0-beta.3 (Q138): Jen worked this class out from the inputs it has and Kea's own list says otherwise. Both are
            # shown, and the difference is a verdict - not a silent override - because it means Jen is missing an input the test
            # reads, or the config changed since that packet.
            said = "assigned it" if name in kea_said else "did not assign it"
            row["disagrees"] = True
            disagreements.append(
                {
                    "text": f"Jen evaluated class {name} as {'matched' if decided_by_jen else 'not matched'}; Kea {said}"
                    + (f" (its log, {kea_when})" if kea_when else "")
                    + " - the test may read an input Jen does not have, or the config has changed since.",
                    "element": f"class {name}",
                    "kind": "disagreement",
                }
            )
        if name in kea_said and row["matched"] is not True:
            # what Kea itself logged for this client outranks what Jen could work out: it is what happened
            row["matched"] = True
            row["reason"] = "assigned by Kea" + (f" at {kea_when}" if kea_when else "") + kea_old + " (its own log)"
            row["from_kea"] = True
        elif name not in kea_said and kea_said and decided_by_jen is True:
            row["reason"] += " (Jen's reading - Kea did not list it)"
        members[name] = row["matched"]
        class_rows.append(row)
    matched_names = [r["name"] for r in class_rows if r["matched"] is True]
    classes_step = {
        "stage": "classes",
        "verdict": f"{len(matched_names)} matched"
        + (f", {len(disagreements)} disagree with Kea" if disagreements else ""),
        "detail": ("Matched: " + ", ".join(matched_names)) if matched_names else "No client class matched.",
        "evidence": (
            [
                "Kea assigned"
                + (f" (from its log at {kea_when})" if kea_when else "")
                + ": "
                + ", ".join(sorted(kea_said))
            ]
            if kea_said
            else []
        )
        + [
            f"{r['name']}: {'matched' if r['matched'] else ('did not match' if r['matched'] is False else 'undecided')} — {r['reason']}"
            for r in class_rows
        ],
    }
    if disagreements:
        classes_step["why_not"] = disagreements
    steps.append(classes_step)

    # 4. subnet guards
    def _guard_state(container):
        guards = _classes.guard_classes(container)
        if not guards:
            return True, guards
        states = [members.get(g) for g in guards]
        if any(s is False for s in states):
            return False, guards
        if any(s is None for s in states):
            return None, guards
        return True, guards

    sn_state, sn_guards = _guard_state(sn) if sn else (True, [])
    subnet_states = []
    for s in candidates:
        st, guards = _guard_state(s)
        subnet_states.append(
            {"id": s.get("id"), "subnet": s.get("subnet"), "eligible": _and(sn_state, st), "guards": guards}
        )
    selected = next((s for s in subnet_states if s["eligible"] is True), None)
    # (Q286, KQ) the subnet asked about keeps the client out (or may), and a sibling the caller cannot see was not read: Kea may go on to it
    beyond_hidden = bool(hidden) and subnet_states[0]["eligible"] is not True
    steps.append(
        {
            "stage": "subnet-guards",
            "verdict": "eligible"
            if selected and selected["id"] == subnet.get("id")
            else (
                "another subnet"
                if selected
                else ("undecided" if any(s["eligible"] is None for s in subnet_states) else "blocked")
            ),
            "detail": (
                f"Subnet {selected['id']} is the first eligible subnet."
                if selected
                else (
                    f"No subnet you can see lets this client in; Kea may go on to {HIDDEN_SIBLING} in this shared network, so Jen "
                    "cannot tell."
                    if beyond_hidden
                    else "No candidate subnet's guard classes are satisfied — Kea would give this client NO address here."
                )
            )
            + (f" Shared-network guard: {', '.join(sn_guards)}." if sn_guards else ""),
            "evidence": [
                f"subnet {s['id']} ({s['subnet']}): "
                + (
                    "no guard"
                    if not s["guards"]
                    else f"guard {', '.join(s['guards'])} → "
                    + ("eligible" if s["eligible"] else ("undecided" if s["eligible"] is None else "blocked"))
                )
                for s in subnet_states
            ]
            + ([f"{HIDDEN_SIBLING}: not read"] if hidden else []),
        }
    )
    if not selected and not beyond_hidden and not any(s["eligible"] is None for s in subnet_states):
        steps[-1]["why_not"] = [
            {
                "text": f"subnet {s['id']} ({s['subnet']}): guard class {', '.join(s['guards'] or sn_guards)} not satisfied",
                "element": f"subnet {s['id']} ({s['subnet']})",
            }
            for s in subnet_states
            if s["eligible"] is False
        ]
    chosen = next((s for s in candidates if selected and s.get("id") == selected["id"]), subnet)
    chosen_element = f"subnet {chosen.get('id')} ({chosen.get('subnet')})"

    # 5. pools + answer
    pool_rows = []
    try:
        net = ipaddress.IPv4Network(chosen.get("subnet"), strict=False)
    except (ValueError, TypeError):
        net = None
    for p in _pools(chosen):
        st, guards = _guard_state(p)
        bounds = _pools_mod.parse_pool(p.get("pool"))
        size = (bounds[1] - bounds[0] + 1) if bounds else None
        used = None
        if size is not None and pool_used is not None:
            try:
                used = pool_used(chosen.get("id"), p.get("pool"))
            except Exception:
                used = None
        pool_rows.append(
            {
                "pool": p.get("pool"),
                "eligible": st,
                "guards": guards,
                "size": size,
                "used": used,
                "free": max(0, size - used) if size is not None and used is not None else None,
            }
        )
    eligible_pools = [p for p in pool_rows if p["eligible"] is True]
    first_pool = next((p for p in eligible_pools if p["free"] is None or p["free"] > 0), None)
    full_pools = [p for p in eligible_pools if p["free"] == 0]
    option_pool = first_pool or (eligible_pools[0] if eligible_pools else None)

    holder = None
    if res and res.get("ip") and holder_of is not None:
        try:
            holder = holder_of(res["ip"], client.get("mac"))
        except Exception:
            holder = None

    answer_ip, answer_how = None, ""
    pools_verdict = "none"
    why_not: list[dict] = []
    if holder:
        pools_verdict = "held"
        answer_how = (
            f"the reserved address {res['ip']} is held by {holder['mac']}"
            + (f" until {holder['expire']}" if holder.get("expire") else "")
            + " — Kea offers the reservation only once that lease expires or is released"
        )
        why_not.append(
            {
                "text": answer_how,
                "element": "reservation",
                "investigate": holder["mac"] if holder.get("linkable") else "",
            }
        )
    elif res and res.get("ip"):
        answer_ip, answer_how = res["ip"], f"the {res['scope']} reservation's fixed address"
        pools_verdict = "reserved"
    elif lease and int(lease.get("subnet_id") or 0) == chosen.get("id") and lease.get("ip"):
        answer_ip, answer_how = lease["ip"], "the current lease is renewed (same address while it holds)"
        pools_verdict = "lease"
    elif first_pool:
        free_note = f" ({first_pool['free']} free)" if first_pool["free"] is not None else ""
        answer_ip = f"from pool {first_pool['pool']}{free_note}"
        answer_how = (
            "the first eligible pool with room" if full_pools else "the first pool whose guard classes are satisfied"
        )
        pools_verdict = "pool"
    elif eligible_pools and len(full_pools) == len(eligible_pools):
        answer_how = "every eligible pool is full — Kea has no address to offer (it would NAK or stay silent)"
        pools_verdict = "full"
    elif any(p["eligible"] is None for p in pool_rows):
        answer_how = "undecided — a pool guard depends on an input Jen doesn't have"
        pools_verdict = "undecided"
    else:
        answer_how = "no eligible pool — Kea would NAK / not offer an address"
    if beyond_hidden:
        # (Q286, KQ) what the guard of the subnet asked about leaves open is not answered from it: the same words for every hidden sibling
        answer_ip, pools_verdict, why_not = None, "undecided", []
        answer_how = (
            f"undecided: the class guard of this subnet may keep the client out, and Kea may go on to {HIDDEN_SIBLING} in this "
            "shared network"
        )
    if members.get("DROP") is True:
        # (Q284, FG 3) Kea's own class DROP: the packet is dropped, whatever the reservation, the lease and the pools say
        answer_ip, pools_verdict = None, "dropped"
        answer_how = f"the client is in class DROP: {DROP_SENTENCE}"
        why_not = [{"text": answer_how, "element": "class DROP"}]
    elif globals_hidden:
        answer_how += ", unless a global reservation, which your account does not read, applies to this client"
    if pools_verdict in ("pool", "full"):
        for p in full_pools:
            why_not.append(
                {
                    "text": f"pool {p['pool']}: eligible but FULL ({p['used']} of {p['size']} addresses leased)"
                    + (" — Kea tries the next eligible pool" if first_pool else " — and no eligible pool has room"),
                    "element": f"pool {p['pool']}",
                }
            )
    if pools_verdict in ("none", "full"):
        for p in pool_rows:
            if p["eligible"] is False:
                why_not.append(
                    {
                        "text": f"pool {p['pool']}: guard class {', '.join(p['guards'])} not satisfied — the pool is skipped",
                        "element": f"pool {p['pool']}",
                    }
                )
    detail = f"Address: {answer_ip} — {answer_how}." if answer_ip else f"No address: {answer_how}."
    evidence = []
    for p in pool_rows:
        line = f"pool {p['pool']}: " + (
            "no guard"
            if not p["guards"]
            else f"guard {', '.join(p['guards'])} → "
            + ("eligible" if p["eligible"] else ("undecided" if p["eligible"] is None else "blocked"))
        )
        if p["free"] is not None:
            line += f" — {p['free']} of {p['size']} free" + (" (FULL)" if p["free"] == 0 else "")
        evidence.append(line)
    if res and res.get("ip") and net:
        evidence.append(
            f"reserved address {res['ip']} is {'inside' if ipaddress.IPv4Address(res['ip']) in net else 'OUTSIDE'} {chosen.get('subnet')}"
        )
    pools_step = {"stage": "pools", "verdict": pools_verdict, "detail": detail, "evidence": evidence}
    if why_not:
        pools_step["why_not"] = why_not
    steps.append(pools_step)

    # 6. options
    matched_class_dicts = [
        c for c in dhcp4_cfg.get("client-classes") or [] if isinstance(c, dict) and c.get("name") in matched_names
    ]
    levels: list[tuple[str, list[dict]]] = [("global", _opts._opts(dhcp4_cfg))]
    for c in matched_class_dicts:
        levels.append((f"class:{c.get('name')}", _opts._opts(c)))
    if sn:
        levels.append((f"shared-network:{sn_name}", _opts._opts(sn)))
    levels.append(("subnet", _opts._opts(chosen)))
    if option_pool:
        pool_dict = next((p for p in _pools(chosen) if p.get("pool") == option_pool["pool"]), None)
        levels.append(("pool", _opts._opts(pool_dict) if pool_dict else []))
    if res and res.get("options"):
        # (Q286, JV) a text the hosts DATABASE holds is read by the database's rule; one of Kea's configuration file (the row says
        # "config file", or the options of a `load_reservations4` row are `FileOptions`) by the file's
        stored = res.get("source") == "host database" and not getattr(res["options"], "from_file", False)
        levels.append(
            ("reservation", [{**o, "database": True} if stored else o for o in res["options"] if isinstance(o, dict)])
        )
    options = _merge_options(levels)
    lifetime, lifetime_from = _lifetime(dhcp4_cfg, sn, chosen, matched_class_dicts)
    steps.append(
        {
            "stage": "options",
            "verdict": f"{_plural(len(options), 'option')}",
            "detail": f"valid-lifetime {lifetime}s from {lifetime_from}. Precedence: reservation > pool > subnet > shared network > class > global.",
            "evidence": [
                f"{o['name']} ({o['code']}) = {o['data']} — from {o['source']}"
                + (f" (overrides {', '.join(o['overridden'])})" if o["overridden"] else "")
                + (f" ({o['note']})" if o["note"] else "")
                for o in options
            ],
        }
    )

    evaluable = [
        r
        for r in class_rows
        if r["evaluable"]
        and r["reason"] != "no test expression (assigned by a reservation's client-classes, a hook, or never)"
    ]
    undecided = [r["name"] for r in class_rows if r["matched"] is None and r["evaluable"]]
    result = {
        "ok": True,
        "subnet": {
            "id": chosen.get("id"),
            "cidr": chosen.get("subnet"),
            "shared_network": sn_name,
            "candidates": subnet_states,
            "hidden_siblings": bool(hidden),
        },
        "reservation": res,
        "classes": class_rows,
        "pools": pool_rows,
        "options": options,
        "answer": {
            "ip": answer_ip,
            "how": answer_how,
            "lifetime": lifetime,
            "lifetime_from": lifetime_from,
            "hostname": (res or {}).get("hostname") or client.get("hostname") or "",
            "holder": holder,
        },
        "steps": steps,
        "why_not": [{**w, "stage": s["stage"]} for s in steps for w in s.get("why_not", [])],
        "missing_inputs": sorted({m for r in class_rows if r["matched"] is None for m in r.get("missing", [])}),
        "confidence": {
            "classes_total": len(class_rows),
            "classes_evaluable": len(evaluable),
            "classes_undecided": undecided,
            "not_evaluable": [r["name"] for r in class_rows if not r["evaluable"]],
        },
        "subnet_element": chosen_element,
        "kea_assigned": {"classes": sorted(kea_said), "at": kea_when} if kea_said else None,
    }
    if globals_hidden:
        result["globals_hidden"] = True
    result["summary"] = answer_line(result)
    return result


def answer_line(result: dict) -> str:
    """The one sentence of an Explain result - what Kea would do with this client - for the Investigation Overview.
    Pure over `explain()`'s own return value; "" when there is no result."""
    if not result or not result.get("ok"):
        return ""
    line = _verdict_line(result)
    if (
        result.get("globals_hidden")
        and {s["stage"]: s for s in result["steps"]}.get("pools", {}).get("verdict") != "dropped"
    ):
        # (Q288, MX) the same words for every client: a global reservation this caller does not read may say otherwise
        line = f"{line} {GLOBALS_MAY_CHANGE}"
    return line


def _verdict_line(result: dict) -> str:
    """`answer_line` of a result that is `ok`, before what a caller was not allowed to read is said beside it."""
    steps = {s["stage"]: s for s in result.get("steps", [])}
    pools = steps.get("pools", {})
    verdict = pools.get("verdict")
    answer = result.get("answer", {})
    prefix = ""
    if steps.get("subnet", {}).get("verdict") == "NOT selected":
        prefix = "Kea would not select this subnet for the relay in use; if it did: "
    if verdict == "dropped":
        return f"{prefix}{DROP_SENTENCE} (the client is in class DROP)."
    if verdict == "reserved":
        return f"{prefix}Would get {answer['ip']} from the reservation."
    if verdict == "held":
        return f"{prefix}Would NOT get its reserved address yet: {answer['how']}."
    if verdict == "lease":
        return f"{prefix}Would keep its current lease, {answer['ip']}."
    if verdict == "pool":
        return f"{prefix}Would be offered an address {answer['ip']}."
    if verdict == "full":
        return f"{prefix}Would be NAKed: every eligible pool is full."
    if verdict == "undecided":
        classes = result.get("confidence", {}).get("classes_undecided", [])
        needs = ", ".join(INPUT_LABELS.get(m, m) for m in result.get("missing_inputs", []))
        return (
            prefix
            + "Undecided"
            + (f": {', '.join(classes)}" if classes else "")
            + (f" need {needs}" if needs else "")
            + "."
        )
    # none: say what blocks it
    blockers = [p for p in result.get("pools", []) if p["eligible"] is False]
    guards = sorted({g for p in blockers for g in p["guards"]})
    if blockers and len(blockers) == len(result.get("pools", [])):
        where = "the only pool" if len(blockers) == 1 else "every pool"
        return f"{prefix}Would be NAKed: no eligible pool — class guard {', '.join(guards)} blocks {where}."
    if steps.get("subnet-guards", {}).get("verdict") == "blocked":
        return f"{prefix}Would be NAKed: no subnet's guard classes are satisfied."
    return f"{prefix}Would be NAKed: no eligible pool."

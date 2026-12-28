"""
jen/services/dhcp_explain6.py
─────────────────────────────
(Q283) "Why did this client get this?" for a DHCPv6 client: the decision path kea-dhcp6 takes for one client, worked out from the
configuration the daemon itself gave (`config-get`'s `Dhcp6` map). Pure: no I/O, no Flask. The caller reads the configuration, the
client's leases and reservations and Kea's log, and hands them in. The IPv4 engine (`dhcp_explain.py`) is not branched: this is its
own module, and it returns the same structure where the meaning is the same (`steps`, `classes`, `options`, `why_not`,
`missing_inputs`, `confidence`, `summary`).

(Q284) What the caller may see is the engine's own business: `explain6` takes `visible` (None for every subnet, else the ids of the
IPv6 subnets the caller may see), and nothing of a subnet outside it is read into a result: no reservation, no pool, no count, no id,
no prefix. A sibling outside it is "a subnet you cannot see". And an answer is definite only where the rule
behind it was measured: a held lease is kept only while the address is still the client's to keep, a free count leaves out what Kea
will not hand out, and where Kea's choice was not checked (two reservations in different places, two classes setting one option, the
pool among several) the result says what Jen did not check.

Every rule below was MEASURED on real kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 (lane M of Q283: `pass/q283/m6/FACTS.md`, F-numbers; lane X's
own run: `pass/q283/x/RUN.md`, X-numbers). A rule that was not measured is not applied: the result says "Jen cannot tell" in the step
it belongs to and lists it under `cannot_tell`.

What a DHCPv6 client is
───────────────────────
`client` is a dict (every key optional but `duid`):

    duid            the DUID as hex (any separators)
    mac             a hardware address, with `mac_source`: "option-79" (the relay's client link-layer address option) or "hwaddr"
                    (the one Kea captured on a lease). A MAC inside a DUID-LLT or DUID-LL is read from the DUID here. Any other
                    source (a device Jen linked to the DUID) is NOT something Kea can know and is never used for a match (D26, F38).
    interface       the interface a directly connected client's packet arrives on (`pkt.iface`)
    link_address    the link-address of the relay nearest the client (a relayed client)
    interface_id    that relay's interface-id option (18) as hex bytes
    relays          the whole relay chain when it is known (Kea's packet dump), outermost first as Kea numbers it (F21):
                    [{"link_address", "peer_address", "options": {code: hex}}]
    options         the client's own options, {code: hex of the option's data}; `options_complete` True when this is the whole
                    packet (a dump): an option that is not in it is then ABSENT, not unknown
    msgtype         the DHCPv6 message type (1 SOLICIT, 3 REQUEST ...) when known
    wants           ("na", "pd"): which of IA_NA and IA_PD the client asks for (both when not given)

Order of the decision (measured: F17 to F20 for the order of the log lines, X-rows for the rules):
  1. classes that do not depend on KNOWN or UNKNOWN
  2. subnet selection: a relayed client by the relay's interface-id, then by its link-address (a subnet's `relay` addresses, then
     the subnet the address lies in); a directly connected client by the subnet's `interface`
  3. reservation, by `host-reservation-identifiers` in order; then KNOWN / UNKNOWN and the classes that depend on them
  4. IA_NA from `pools` and IA_PD from `pd-pools`, each its own answer
  5. options: reservation > pool > subnet > shared network > class > global; lifetimes
"""

from __future__ import annotations

import ipaddress
import re

from jen.services import dhcp_options as _opts
from jen.services import kea_classes as _classes
from jen.services import kea_config_view as _view
from jen.services import pools6 as _pools6
from jen.services.dhcp_explain import DROP_SENTENCE, HIDDEN_SIBLING, _and, _or, reservation_flags
from jen.services.reltime import plural as _plural

CANNOT_EVALUATE = "Jen cannot evaluate this test"
CANNOT_TELL = "Jen cannot tell"

#: what the person can type, and the label each has on the form and in "undecided: supply ..."
INPUT_LABELS = {
    "duid": "DUID",
    "interface": "interface the packet arrives on",
    "link_address": "relay link-address",
    "interface_id": "relay interface-id (option 18)",
    "client_mac": "client link-layer address (option 79)",
    "vendor_enterprise": "vendor class enterprise number (option 16)",
    "vendor_class": "vendor class data (option 16)",
    "user_class": "user class (option 15)",
    "msgtype": "message type",
}

#: an option code a class test reads -> the typed input that supplies it
_OPTION_INPUT = {16: "vendor_class", 15: "user_class", 1: "duid"}
_RELAY_OPTION_INPUT = {18: "interface_id", 79: "client_mac"}

STATUS_NO_ADDRS = "NoAddrsAvail"
STATUS_NO_PREFIX = "NoPrefixAvail"
#: (Q284, E1) the only words a result has for a subnet the caller may not see
#: (Q285, IE) said whenever the selected subnet honors global reservations and the caller is limited to some subnets, whether or not
#: one exists for the client: RBAC-008 keeps kea-dhcp6's global reservations for an account with every subnet
GLOBALS_HIDDEN = "this subnet honors kea-dhcp6's global reservations, which your account does not read"


# ── small readers ────────────────────────────────────────────────────────────────────────────────────────────────────────────────


def hex_body(value) -> str:
    """`00:03:00:01` / `00030001` / `0x00030001` -> `00030001`; "" when it is not whole bytes of hex."""
    text = str(value or "").strip()
    if text[:2].lower() == "0x":
        text = text[2:]
    body = re.sub(r"[:\-\s]", "", text).lower()
    return body if body and re.fullmatch(r"[0-9a-f]+", body) and len(body) % 2 == 0 else ""


def colon_hex(value) -> str:
    body = hex_body(value)
    return ":".join(body[i : i + 2] for i in range(0, len(body), 2))


def duid_type(duid_hex: str) -> str:
    """The DUID's type as Kea's documents name it: "DUID-LLT", "DUID-EN", "DUID-LL", "DUID-UUID", or "" for anything else."""
    body = hex_body(duid_hex)
    return {"0001": "DUID-LLT", "0002": "DUID-EN", "0003": "DUID-LL", "0004": "DUID-UUID"}.get(body[:4], "")


def mac_in_duid(duid_hex: str) -> str:
    """The Ethernet address inside a DUID-LLT or DUID-LL (hardware type 1), colon hex, or "" (F38)."""
    body = hex_body(duid_hex)
    if body[:8] == "00010001" and len(body) == 28:
        raw = body[16:]
    elif body[:8] == "00030001" and len(body) == 20:
        raw = body[8:]
    else:
        return ""
    return ":".join(raw[i : i + 2] for i in range(0, 12, 2))


def duid_other_hardware(duid_hex: str) -> int | None:
    """(Q285, IF h) The hardware type of a DUID-LLT or DUID-LL that is NOT Ethernet (1), else None. Measured on real kea-dhcp6 3.0.5, 3.2.1 and
    3.3.4 with types 6 and 27: Kea learns a hardware address from such a DUID and this module does not read one (`mac_in_duid`)."""
    body = hex_body(duid_hex)
    if body[:4] not in ("0001", "0003") or len(body) < 8:
        return None
    kind = int(body[4:8], 16)
    return None if kind == 1 else kind


def kea_mac(client: dict) -> tuple[str, str]:
    """(mac, how Kea learns it) for this client, ("", "") when Kea cannot learn one. D26 / F38: the relay's client link-layer address
    option (79), else the MAC inside a DUID-LLT or DUID-LL, else the hardware address Kea itself captured on a lease.

    (Q285, IF g) Option 79 comes FIRST. Measured on real kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 (`pass/q284pass/E.md`, g01 c23, c24, c26, f25
    c03): a client whose DUID was made from another network card, behind a relay that adds option 79, gets the hw-address reservation of
    option 79's MAC. This module read the DUID's first and named the other reservation, or a pool."""
    chain = client.get("relays") if isinstance(client.get("relays"), list) else []
    if chain and isinstance(chain[-1], dict):
        options = chain[-1].get("options") or {}
        body = hex_body(options.get(79, options.get("79")))
        if len(body) == 16 and body[:4] == "0001":
            return colon_hex(body[4:]), "the relay's client link-layer address option (79)"
    mac = colon_hex(client.get("mac"))
    if len(mac) == 17 and client.get("mac_source") == "option-79":
        return mac, "the relay's client link-layer address option (79)"
    inside = mac_in_duid(client.get("duid") or "")
    if inside:
        return inside, f"the MAC inside its {duid_type(client.get('duid'))}"
    if len(mac) == 17 and client.get("mac_source") == "hwaddr":
        return mac, "the hardware address Kea captured on its lease"
    return "", ""


def _addr(value):
    try:
        text = str(value).strip()
        return ipaddress.IPv6Address(text) if "%" not in text else None
    except (ValueError, TypeError):
        return None


def _net(value):
    try:
        return ipaddress.IPv6Network(str(value).strip(), strict=False)
    except (ValueError, TypeError):
        return None


def _whole(value) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _listed(value) -> list:
    return [x for x in value if isinstance(x, dict)] if isinstance(value, list) else []


# ── the class-test grammar (D25: exactly what F40 measured kea-dhcp6 accepting) ──────────────────────────────────────────────────


class ExprError(ValueError):
    """The test is outside what Jen evaluates. The page says "Jen cannot evaluate this test" and shows it verbatim."""


_TOKEN_RE = re.compile(
    r"\s*(?:"
    r"(?P<str>'[^']*')"
    r"|(?P<hex>0[xX][0-9A-Fa-f]*)"
    r"|(?P<ip6>(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f.]*)"
    r"|(?P<ip4>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"
    r"|(?P<num>-?\d+)"
    r"|(?P<word>[A-Za-z_][A-Za-z0-9_-]*)"
    r"|(?P<eq>==)"
    r"|(?P<punct>[()\[\],.*])"
    r")"
)

_FUNCTIONS = {"substring", "concat", "ifelse", "hexstring", "lcase", "ucase", "addrtotext"}
_INT_TO_TEXT = {
    "int8totext": (1, True),
    "int16totext": (2, True),
    "int32totext": (4, True),
    "uint8totext": (1, False),
    "uint16totext": (2, False),
    "uint32totext": (4, False),
}
#: accepted by kea-dhcp6 (F40) and not evaluated by Jen: their results were not measured
_NOT_EVALUATED = {"split", "match", "sifelse"}


def tokenize(text: str) -> list[tuple[str, str]]:
    pos, out = 0, []
    text = str(text or "").strip()
    while pos < len(text):
        m = _TOKEN_RE.match(text, pos)
        if not m or m.end() == pos:
            raise ExprError(f"unrecognized syntax at: {text[pos : pos + 20]!r}")
        pos = m.end()
        kind = m.lastgroup
        out.append((kind, m.group(kind)))
    return out


class _Parser:
    def __init__(self, tokens):
        self.t = tokens
        self.i = 0

    def peek(self, kind=None, val=None):
        if self.i >= len(self.t):
            return None
        k, v = self.t[self.i]
        if (kind and k != kind) or (val is not None and v != val):
            return None
        return v

    def take(self, kind, val=None):
        v = self.peek(kind, val)
        if v is None:
            raise ExprError(f"expected {val or kind} at token {self.i}")
        self.i += 1
        return v

    def parse(self):
        if not self.t:
            raise ExprError("an empty test")
        node = self.expr()
        if self.i != len(self.t):
            raise ExprError("trailing tokens")
        return node

    def expr(self):
        left = self.term()
        while self.peek("word", "or") is not None:
            self.take("word", "or")
            left = ("or", left, self.term())
        return left

    def term(self):
        left = self.factor()
        while self.peek("word", "and") is not None:
            self.take("word", "and")
            left = ("and", left, self.factor())
        return left

    def factor(self):
        if self.peek("word", "not") is not None:
            self.take("word", "not")
            return ("not", self.factor())
        left = self.primary()
        if self.peek("eq") is not None:
            self.take("eq")
            return ("eq", left, self.primary())
        return left

    def _index(self, names: bool = False):
        """The inside of `[...]`: a number, `*`, or (for an option) a name."""
        self.take("punct", "[")
        if self.peek("punct", "*") is not None:
            self.take("punct", "*")
            value = "*"
        elif self.peek("num") is not None:
            value = int(self.take("num"))
        elif names and self.peek("word") is not None:
            name = self.take("word")
            code = _opts.NAME_TO_CODE6.get(name)
            if code is None:
                raise ExprError(f"option name {name!r} is not one Jen knows")
            value = code
        else:
            raise ExprError("expected a number inside [ ]")
        self.take("punct", "]")
        return value

    def _field(self) -> str:
        self.take("punct", ".")
        return self.take("word")

    def _option_tail(self, where):
        """`.hex` / `.exists` after `option[code]`; `.text` and sub-options are not evaluated."""
        code = self._index(names=True)
        if code == "*":
            raise ExprError("option[*]")
        field = self._field()
        if field in ("hex", "exists"):
            return ("option", where, code, field)
        if field == "text":
            raise ExprError("the text form of an option (.text) is not something Jen can reproduce")
        if field == "option":
            raise ExprError("a sub-option")
        raise ExprError(f"option[{code}].{field}")

    def primary(self):
        if self.peek("punct", "(") is not None:
            self.take("punct", "(")
            node = self.expr()
            self.take("punct", ")")
            return node
        if self.peek("str") is not None:
            return ("lit", self.take("str")[1:-1].encode())
        if self.peek("hex") is not None:
            digits = self.take("hex")[2:]
            if not digits:
                raise ExprError("an empty hex literal")
            return ("lit", bytes.fromhex(digits if len(digits) % 2 == 0 else "0" + digits))
        if self.peek("ip6") is not None:
            found = _addr(self.take("ip6"))
            if found is None:
                raise ExprError("not an IPv6 address")
            return ("lit", found.packed)
        if self.peek("ip4") is not None:
            return ("lit", ipaddress.IPv4Address(self.take("ip4")).packed)
        if self.peek("num") is not None:
            number = int(self.take("num"))
            if not 0 <= number <= 0xFFFFFFFF:
                raise ExprError("an integer outside 32 bits")
            return ("lit", number.to_bytes(4, "big"))
        word = self.take("word")
        if word == "member":
            self.take("punct", "(")
            name = self.take("str")[1:-1]
            self.take("punct", ")")
            return ("member", name)
        if word == "option":
            return self._option_tail(None)
        if word == "relay6":
            level = self._index()
            if level == "*":
                raise ExprError("relay6[*]")
            self.take("punct", ".")
            field = self.take("word")
            if field in ("peeraddr", "linkaddr"):
                return ("relay", level, field)
            if field == "option":
                return self._option_tail(level)
            raise ExprError(f"relay6[{level}].{field}")
        if word in ("pkt6", "pkt"):
            field = self._field()
            allowed = ("msgtype", "transid") if word == "pkt6" else ("iface", "src", "dst", "len")
            if field not in allowed:
                raise ExprError(f"{word}.{field}")
            return ("pkt", f"{word}.{field}")
        if word in ("vendor-class", "vendor"):
            code = 16 if word == "vendor-class" else 17
            if self.peek("punct", ".") is not None:
                field = self._field()
                if field != "enterprise":
                    raise ExprError(f"{word}.{field}")
                return ("vendor", code, "*", "enterprise", None)
            enterprise = self._index()
            field = self._field()
            if field == "exists":
                return ("vendor", code, enterprise, "exists", None)
            if field == "data" and code == 16:
                index = 0
                if self.peek("punct", "[") is not None:
                    index = self._index()
                    if index == "*":
                        raise ExprError("data[*]")
                return ("vendor", code, enterprise, "data", index)
            if field == "option" and code == 17:
                sub = self._index()
                if sub == "*":
                    raise ExprError("option[*]")
                what = self._field()
                if what not in ("hex", "exists"):
                    raise ExprError(f"vendor option .{what}")
                return ("vendor", code, enterprise, "sub-" + what, sub)
            raise ExprError(f"{word}[...].{field}")
        if word in _NOT_EVALUATED:
            raise ExprError(f"{word}() is accepted by Kea and not evaluated by Jen")
        if word in _FUNCTIONS or word in _INT_TO_TEXT:
            self.take("punct", "(")
            args = []
            if word == "substring":
                args.append(self.expr())
                self.take("punct", ",")
                args.append(int(self.take("num")))
                self.take("punct", ",")
                if self.peek("word", "all") is not None:
                    self.take("word", "all")
                    args.append("all")
                else:
                    args.append(int(self.take("num")))
            else:
                args.append(self.expr())
                while self.peek("punct", ",") is not None:
                    self.take("punct", ",")
                    args.append(self.expr())
            self.take("punct", ")")
            wanted = {"concat": 2, "ifelse": 3, "hexstring": 2, "substring": 3}.get(word, 1)
            if len(args) != wanted:
                raise ExprError(f"{word}() takes {wanted} arguments")
            return ("fn", word, args)
        raise ExprError(f"{word!r} is not something a DHCPv6 class test Jen evaluates may hold")


def parse_expression(text: str):
    """The AST of a kea-dhcp6 class test, or ExprError for anything outside the grammar above."""
    return _Parser(tokenize(text)).parse()


def depends_on_known(node, dependent: set) -> bool:
    """Does the test read KNOWN or UNKNOWN, directly or through a class that does? Kea evaluates such a class after the
    reservation lookup, the others before subnet selection."""
    if not isinstance(node, tuple):
        return False
    if node[0] == "member":
        return node[1] in ("KNOWN", "UNKNOWN") or node[1] in dependent
    if node[0] == "fn":
        return any(depends_on_known(a, dependent) for a in node[2])
    return any(depends_on_known(part, dependent) for part in node[1:])


class _Unknown:
    """A value Jen does not have: the comparison that reads it is undecided."""


_UNKNOWN = _Unknown()
_PRESENT = _Unknown()


def _option_bytes(client: dict, code: int):
    """The option's data as bytes; _PRESENT when the packet has it and Jen could not read its value (a row of Kea's packet dump
    that is not hex); None when the packet is known not to have it; _UNKNOWN when Jen does not know."""
    options = client.get("options") or {}
    for key in (code, str(code)):
        if key in options:
            if options[key] is None:
                return _PRESENT
            body = hex_body(options[key])
            return bytes.fromhex(body) if body or not options[key] else _UNKNOWN
    if code == 1 and hex_body(client.get("duid")):
        return bytes.fromhex(hex_body(client["duid"]))
    return None if client.get("options_complete") else _UNKNOWN


def relay_chain(client: dict):
    """The relays of the client's packet, outermost first (Kea's `relay6[0]`), or None when Jen does not know them. A client known
    to be directly connected (`relays` given and empty) has none. Typed inputs (`link_address`, `interface_id`) make one relay."""
    if isinstance(client.get("relays"), list):
        return [r for r in client["relays"] if isinstance(r, dict)]
    if client.get("link_address") or client.get("interface_id"):
        options = {}
        if hex_body(client.get("interface_id")):
            options[18] = hex_body(client["interface_id"])
        mac = colon_hex(client.get("mac"))
        if len(mac) == 17 and client.get("mac_source") == "option-79":
            options[79] = "0001" + mac.replace(":", "")
        return [
            {"link_address": client.get("link_address") or "", "options": options, "partial": True},
        ]
    return None


def _relay_at(client: dict, level: int):
    """(relay dict | None when there is no such relay | _UNKNOWN). Kea counts from the server side; a negative level counts from the
    client side (-1 is the relay nearest the client)."""
    chain = relay_chain(client)
    if chain is None:
        return _UNKNOWN
    if any(r.get("partial") for r in chain):
        # one relay known from what was typed: it is the one nearest the client; whether more relays stand between it and the server
        # is not known, so only -1 names it for sure
        return chain[0] if level in (-1,) or (level == 0 and client.get("relays_single", True)) else _UNKNOWN
    index = level if level >= 0 else len(chain) + level
    return chain[index] if 0 <= index < len(chain) else None


def _vendor_parts(raw: bytes, code: int):
    """(enterprise, [tuples]) of a vendor class (16) option, (enterprise, {sub code: bytes}) of a vendor-specific (17) option."""
    if len(raw) < 4:
        return None, None
    enterprise = int.from_bytes(raw[:4], "big")
    pos, rest = 0, raw[4:]
    if code == 16:
        tuples = []
        while pos + 2 <= len(rest):
            size = int.from_bytes(rest[pos : pos + 2], "big")
            tuples.append(rest[pos + 2 : pos + 2 + size])
            pos += 2 + size
        return enterprise, tuples
    subs = {}
    while pos + 4 <= len(rest):
        sub, size = int.from_bytes(rest[pos : pos + 2], "big"), int.from_bytes(rest[pos + 2 : pos + 4], "big")
        subs.setdefault(sub, rest[pos + 4 : pos + 4 + size])
        pos += 4 + size
    return enterprise, subs


def _missing_option(missing: set, code: int, relay: bool = False) -> None:
    table = _RELAY_OPTION_INPUT if relay else _OPTION_INPUT
    missing.add(table.get(code) or (f"relay option {code}" if relay else f"option {code}"))


def _value(node, client: dict, members: dict, missing: set):
    """A node's value: bytes, True/False, or _UNKNOWN (a bool that is undecided is None)."""
    kind = node[0]
    if kind == "lit":
        return node[1]
    if kind in ("and", "or", "not", "eq", "member"):
        return evaluate(node, client, members, missing)
    if kind == "option":
        _k, where, code, field = node
        if where is None:
            raw = _option_bytes(client, code)
            if raw is _PRESENT:
                if field == "exists":
                    return True
                missing.add(f"the value of option {code}")
                return _UNKNOWN
            if raw is _UNKNOWN:
                _missing_option(missing, code)
                return None if field == "exists" else _UNKNOWN
        else:
            relay = _relay_at(client, where)
            if relay is _UNKNOWN:
                _missing_option(missing, code, relay=True)
                return None if field == "exists" else _UNKNOWN
            if relay is None:
                raw = None
            else:
                options = relay.get("options") or {}
                body = options.get(code, options.get(str(code)))
                if body is None and relay.get("partial"):
                    _missing_option(missing, code, relay=True)
                    return None if field == "exists" else _UNKNOWN
                if body is None and (code in options or str(code) in options):
                    if field == "exists":
                        return True
                    missing.add(f"the value of relay option {code}")
                    return _UNKNOWN
                raw = bytes.fromhex(hex_body(body)) if body is not None else None
        if field == "exists":
            return raw is not None
        return raw or b""
    if kind == "relay":
        _k, level, field = node
        relay = _relay_at(client, level)
        key = "peer_address" if field == "peeraddr" else "link_address"
        if relay is _UNKNOWN or (relay is not None and not relay.get(key) and relay.get("partial")):
            missing.add("link_address" if field == "linkaddr" else "the relay's peer-address")
            return _UNKNOWN
        if relay is None:
            return b""
        found = _addr(relay.get(key))
        return found.packed if found is not None else _UNKNOWN
    if kind == "pkt":
        what = node[1]
        if what == "pkt.iface":
            if client.get("interface"):
                return str(client["interface"]).encode()
            missing.add("interface")
            return _UNKNOWN
        if what == "pkt6.msgtype":
            number = _whole(client.get("msgtype"))
            if number is not None:
                return number.to_bytes(4, "big")
            missing.add("msgtype")
            return _UNKNOWN
        missing.add({"pkt6.transid": "the transaction id", "pkt.src": "the packet's source address"}.get(what, what))
        return _UNKNOWN
    if kind == "vendor":
        _k, code, enterprise, field, index = node
        raw = _option_bytes(client, code)
        if raw is _UNKNOWN or raw is _PRESENT:
            _missing_option(missing, code)
            return None if field in ("exists", "sub-exists") else _UNKNOWN
        found, parts = _vendor_parts(raw or b"", code)
        same = found is not None and (enterprise == "*" or enterprise == found)
        if field == "exists":
            return bool(same)
        if field == "enterprise":
            return found.to_bytes(4, "big") if found is not None else b""
        if field == "data":
            return parts[index] if same and 0 <= index < len(parts) else b""
        if field == "sub-exists":
            return bool(same and index in parts)
        return parts.get(index, b"") if same else b""
    if kind == "fn":
        return _call(node[1], node[2], client, members, missing)
    raise ExprError(f"unknown node {kind}")


def _call(name, args, client, members, missing):
    if name == "ifelse":
        cond = evaluate(args[0], client, members, missing)
        if cond is None:
            return _UNKNOWN
        return _value(args[1] if cond else args[2], client, members, missing)
    values = [a if isinstance(a, (int, str)) else _value(a, client, members, missing) for a in args]
    if any(v is _UNKNOWN or v is None for v in values):
        return _UNKNOWN
    if any(isinstance(v, bool) for v in values):
        raise ExprError(f"{name}() of a true/false value")
    first = values[0]
    if name == "substring":
        start, length = values[1], values[2]
        size = len(first)
        if size == 0 or start < -size or start >= size:
            return b""
        if length == "all":
            length = size
        if start < 0:
            start += size
        if length < 0:
            raise ExprError("substring() with a negative length was not measured")
        return first[start : start + length]
    if name == "concat":
        return first + values[1]
    if name == "hexstring":
        return values[1].join(b"%02x" % b for b in first)
    if name == "lcase":
        return first.lower()
    if name == "ucase":
        return first.upper()
    if name == "addrtotext":
        if len(first) == 4:
            return str(ipaddress.IPv4Address(first)).encode()
        return str(ipaddress.IPv6Address(first)).encode() if len(first) == 16 else b""
    size, signed = _INT_TO_TEXT[name]
    return str(int.from_bytes(first, "big", signed=signed)).encode() if len(first) == size else b""


def evaluate(node, client: dict, members: dict, missing: set) -> bool | None:
    """True, False, or None (undecided). `members` maps a class name to True/False/None for the classes decided so far; `missing`
    collects what would have settled an undecided test."""
    kind = node[0]
    if kind == "and":
        return _and(evaluate(node[1], client, members, missing), evaluate(node[2], client, members, missing))
    if kind == "or":
        return _or(evaluate(node[1], client, members, missing), evaluate(node[2], client, members, missing))
    if kind == "not":
        v = evaluate(node[1], client, members, missing)
        return None if v is None else (not v)
    if kind == "member":
        return members.get(node[1])
    if kind == "eq":
        left, right = _value(node[1], client, members, missing), _value(node[2], client, members, missing)
        if left is _UNKNOWN or right is _UNKNOWN or left is None or right is None:
            return None
        if isinstance(left, bool) or isinstance(right, bool):
            raise ExprError("== of a true/false value")
        return left == right
    value = _value(node, client, members, missing)
    if value is _UNKNOWN or value is None:
        return None
    if not isinstance(value, bool):
        raise ExprError("the test is a value, not something true or false")
    return value


def builtin_vendor_class(client: dict) -> str | None:
    """`VENDOR_CLASS_<data>`: the class kea-dhcp6 itself puts a client with a vendor class option (16) in (F40), or None when the
    option is absent or unknown."""
    raw = _option_bytes(client, 16)
    if raw is _UNKNOWN or raw is _PRESENT or not raw:
        return None
    _enterprise, tuples = _vendor_parts(raw, 16)
    if not tuples or not tuples[0]:
        return None
    return "VENDOR_CLASS_" + tuples[0].decode("latin-1")


# ── subnet selection ─────────────────────────────────────────────────────────────────────────────────────────────────────────────


def member_state(name: str, members: dict, kea_said=None, configured=()) -> bool | None:
    """Is the client in class `name`: True, False, or None (undecided).

    A class that was judged is what it was judged. A CONFIGURED class that is not judged yet (it reads KNOWN, or a reservation assigns
    it) is not assigned yet: Kea selects a subnet before it looks for a reservation, and KNOWN and UNKNOWN are decided then too.
    (Q284, E2) A class that is NOT one of the configured classes (`HA_<server>`, `SPAWN_<template>_<value>`, `VENDOR_CLASS_<data>`
    for a vendor class Jen does not have, a class a hook assigns) is one Kea makes itself: Kea's own class list for the client, when Jen
    has it, answers (named: the client is in it; absent from the list: it is not), and with no list Jen cannot tell."""
    if name in members:
        return members[name]
    if name in configured or name in ("KNOWN", "UNKNOWN"):
        return False
    if kea_said:
        return name in kea_said
    return None


def guard_state(container, members: dict, kea_said=None, configured=()) -> tuple[bool | None, list[str]]:
    """(eligible, guard class names). A `client-classes` LIST lets a client in that belongs to ANY ONE of the listed classes
    (X7); the older single `client-class` is one class. No guard is eligible. Each class is `member_state`'s answer."""
    guards = _classes.guard_classes(container)
    if not guards:
        return True, guards
    states = [member_state(g, members, kea_said, configured) for g in guards]
    if any(s is True for s in states):
        return True, guards
    if any(s is None for s in states):
        return None, guards
    return False, guards


def _shown(subnet_id, visible) -> bool:
    """May the caller see this IPv6 subnet (`visible` None: every subnet)?"""
    return visible is None or _whole(subnet_id) in visible


def _unconfigured(guards, members, configured) -> list[str]:
    return [g for g in guards if g not in members and g not in configured and g not in ("KNOWN", "UNKNOWN")]


def _networks(cfg) -> dict:
    return {n.get("name"): n for n in _listed((cfg or {}).get("shared-networks"))}


def _inherited(subnet: dict, network: dict | None, key: str):
    if subnet.get(key) not in (None, ""):
        return subnet.get(key)
    return (network or {}).get(key) if network else None


def _relay_addresses(container) -> set:
    relay = (container or {}).get("relay")
    if not isinstance(relay, dict):
        return set()
    listed = relay.get("ip-addresses")
    found = {_addr(a) for a in listed} if isinstance(listed, list) else set()
    if relay.get("ip-address"):
        found.add(_addr(relay["ip-address"]))
    return {a for a in found if a is not None}


def select_subnet6(cfg: dict, client: dict, members: dict, kea_said=None, visible=None) -> dict:
    """`_select_subnet6`, and `missed` (Q286, KQ): True when a subnet was looked for (a relay's link-address or interface-id, or an interface)
    and none the caller may see is reached by it."""
    seen = {"looked": False, "reached": False}
    picked = _select_subnet6(cfg, client, members, kea_said, visible, seen)
    picked["missed"] = seen["looked"] and not seen["reached"]
    return picked


def _select_subnet6(cfg: dict, client: dict, members: dict, kea_said, visible, seen: dict) -> dict:
    """Which subnet kea-dhcp6 selects for the client's packet. `kea_said`: Kea's own class list for the client, when Jen has it.
    `visible`: the subnets the caller may see; a subnet outside it that Kea passes over leaves no line here.

    {"subnet": the subnet dict or None, "network": its shared network's name or None, "rule": how it was chosen, "state": "selected" |
    "none" | "undecided" | "unknown", "detail": a sentence, "considered": [evidence lines]}.

    "unknown" is the answer when Jen does not know how the packet arrives (no interface, no relay); "undecided" when the only thing
    between a candidate and the answer is a class Jen could not decide."""
    networks = _networks(cfg)
    rows = sorted(
        ((s, name) for s, name in _view.iter_subnet6(cfg) if _whole(s.get("id")) is not None),
        key=lambda pair: _whole(pair[0].get("id")),
    )  # Kea walks its subnets by id (X9), whatever their order in the file
    considered: list[str] = []
    undecided = False
    configured = {c.get("name") for c in _listed((cfg or {}).get("client-classes"))}
    # (Q284, D10) with this setting Kea looks for a GLOBAL reservation before it selects, so a class that reservation assigns counts
    # for a guard here. Jen did not check that path: a guard it would call closed is undecided.
    early = bool((cfg or {}).get("early-global-reservations-lookup"))

    def passes(subnet, name, how) -> bool | None:
        nonlocal undecided
        state, guards = guard_state(subnet, members, kea_said, configured)
        network_state, network_guards = (
            guard_state(networks.get(name), members, kea_said, configured) if name else (True, [])
        )
        both = _and(state, network_state)
        if both is False and early:
            both = None
        if not _shown(subnet.get("id"), visible):
            undecided = undecided or both is None
            return both
        seen["reached"] = True
        label = f"subnet {subnet.get('id')} ({subnet.get('subnet')})"
        if both is True:
            considered.append(f"{label}: {how}")
        elif both is None:
            undecided = True
            considered.append(
                f"{label}: {how}, guard {', '.join(guards + network_guards)} undecided"
                + (
                    " (early-global-reservations-lookup is on: a global reservation's classes count here)"
                    if early
                    else ""
                )
            )
        else:
            considered.append(
                f"{label}: {how}, but the client is in none of its classes ({', '.join(guards + network_guards)})"
            )
        return both

    def answer(subnet, name, rule, detail):
        return {
            "subnet": subnet,
            "network": name,
            "rule": rule,
            "state": "selected",
            "detail": detail,
            "considered": considered,
        }

    def first(candidates, rule, describe):
        for subnet, name, how in candidates:
            state = passes(subnet, name, how)
            if state is True:
                return answer(subnet, name, rule, describe(subnet))
            if state is None:
                return {
                    "subnet": None,
                    "network": None,
                    "rule": rule,
                    "state": "undecided",
                    "detail": (
                        f"Subnet {subnet.get('id')} ({subnet.get('subnet')}) matches {how}, and whether its class guard lets "
                        "this client in is undecided."
                        if _shown(subnet.get("id"), visible)
                        else "Whether a subnet is selected depends on a class Jen could not decide."
                    ),
                    "considered": considered,
                }
        return None

    chain = relay_chain(client)
    link = None
    if chain:
        # the relay nearest the client whose link-address is set (X5: through two relays the inner one's decides). (Q284, E5) A
        # link-local link-address is skipped as an unset one is: kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 each went on to the next relay.
        for relay in reversed(chain):
            found = _addr(relay.get("link_address"))
            if found is not None and int(found) != 0 and not found.is_link_local:
                link = found
                break
    interface_id = None
    if chain:
        nearest = chain[-1]
        body = (nearest.get("options") or {}).get(18, (nearest.get("options") or {}).get("18"))
        interface_id = bytes.fromhex(hex_body(body)) if hex_body(body) else None

    seen["looked"] = (
        bool(str(client.get("interface") or "").strip()) if not chain else link is not None or interface_id is not None
    )
    if chain and link is None and interface_id is not None:
        # (Q284, D10) a lightweight relay (RFC 6221): measured, 3.0.5 selected by the interface the packet arrived on and 3.2.1 and
        # 3.3.4 by the interface-id. The engine is not told the version, so it does not say.
        return {
            "subnet": None,
            "network": None,
            "rule": "",
            "state": "unknown",
            "cannot": True,
            "detail": f"{CANNOT_TELL} which subnet Kea selects: the relay sent an interface-id and no link-address Kea uses (it is "
            "unset or link-local). Kea 3.0 then selects by the interface the relayed packet arrives on, Kea 3.2 and later by the "
            "interface-id; Jen did not check which this server does.",
            "considered": considered,
        }
    if chain and (link is not None or interface_id is not None):
        if interface_id is not None:
            # X3: the relay's interface-id option against a subnet's (or its shared network's) `interface-id`, before the link-address
            matching = [
                (s, name, f"interface-id {str(_inherited(s, networks.get(name), 'interface-id'))!r}")
                for s, name in rows
                if str(_inherited(s, networks.get(name), "interface-id") or "").encode() == interface_id
                and _inherited(s, networks.get(name), "interface-id")
            ]
            if visible is not None and not any(_shown(s.get("id"), visible) for s, _, _ in matching):
                # (Q288, MT) an interface-id that no subnet the caller sees has: whether a hidden one has it is what a guess would read (the answer from the
                # link-address when nobody has it, "no subnet you can see" when a hidden one does), so it is "cannot tell" either way, and nothing past it
                # is read. `reached` keeps `select_subnet6` from replacing this answer with the one for a packet that leads nowhere.
                seen["reached"] = True
                return {
                    "subnet": None,
                    "network": None,
                    "rule": "",
                    "state": "unknown",
                    "cannot": True,
                    "detail": f"{CANNOT_TELL} which subnet Kea selects: no subnet you can see has the interface-id the relay sent, and "
                    "Jen does not say whether one you cannot see has it.",
                    "considered": considered,
                }
            found = first(
                matching,
                "interface-id",
                lambda s: (
                    f"Subnet {s.get('id')} ({s.get('subnet')}): its interface-id is the one the relay sent (option 18)."
                ),
            )
            if found:
                return found
            if not matching:
                considered.append("no subnet has the relay's interface-id")
        if link is not None:
            # X4: a subnet (or its shared network) that lists the link-address under `relay`, before the subnet the address lies in
            by_relay = [
                (s, name, f"relay address {link}")
                for s, name in rows
                if link in (_relay_addresses(s) or _relay_addresses(networks.get(name)))
            ]
            found = first(
                by_relay,
                "relay-address",
                lambda s: (
                    f"Subnet {s.get('id')} ({s.get('subnet')}): the relay's link-address {link} is one of its relay addresses."
                ),
            )
            if found:
                return found
            in_range = [
                (s, name, f"{link} lies inside it")
                for s, name in rows
                if (_net(s.get("subnet")) and link in _net(s.get("subnet")))
            ]
            found = first(
                in_range,
                "link-address",
                lambda s: f"Subnet {s.get('id')} ({s.get('subnet')}): the relay's link-address {link} lies inside it.",
            )
            if found:
                return found
            if not in_range and not by_relay:
                considered.append(f"no subnet holds the relay's link-address {link}")
        if undecided:
            return {
                "subnet": None,
                "network": None,
                "rule": "",
                "state": "undecided",
                "detail": "Whether a subnet is selected depends on a class Jen could not decide.",
                "considered": considered,
            }
        return {
            "subnet": None,
            "network": None,
            "rule": "",
            "state": "none",
            "detail": "Kea would select NO subnet for this relayed client: "
            + (
                f"no subnet holds the relay's link-address {link}"
                if link is not None
                else "no subnet has the relay's interface-id"
            )
            + (" or lets the client's classes in" if any("none of its classes" in c for c in considered) else "")
            + ".",
            "considered": considered,
        }
    if chain:
        return {
            "subnet": None,
            "network": None,
            "rule": "",
            "state": "unknown",
            "cannot": True,
            "detail": f"{CANNOT_TELL} which subnet Kea selects: the relay's link-address is not set and it sent no interface-id; "
            "what Kea does then was not measured.",
            "considered": considered,
        }
    interface = str(client.get("interface") or "").strip()
    if interface:
        # X1 (F17): a directly connected client, by the `interface` of a subnet or of its shared network
        on_it = [
            (s, name, f"interface {interface}")
            for s, name in rows
            if _inherited(s, networks.get(name), "interface") == interface
        ]
        found = first(
            on_it,
            "interface",
            lambda s: f"Subnet {s.get('id')} ({s.get('subnet')}): the packet arrives on its interface, {interface}.",
        )
        if found:
            return found
        if undecided:
            return {
                "subnet": None,
                "network": None,
                "rule": "interface",
                "state": "undecided",
                "detail": "Whether a subnet is selected depends on a class Jen could not decide.",
                "considered": considered,
            }
        if not on_it:
            return {
                "subnet": None,
                "network": None,
                "rule": "",
                "state": "unknown",
                "cannot": True,
                "detail": f"No subnet names interface {interface}. Kea then tries the packet's source address against its subnets; "
                f"{CANNOT_TELL} what it selects (that rule was not measured).",
                "considered": considered,
            }
        return {
            "subnet": None,
            "network": None,
            "rule": "interface",
            "state": "none",
            "detail": f"Kea would select NO subnet: every subnet on interface {interface} keeps this client's classes out.",
            "considered": considered,
        }
    return {
        "subnet": None,
        "network": None,
        "rule": "",
        "state": "unknown",
        "detail": f"{CANNOT_TELL} which subnet Kea selects: Jen does not know the interface the client's packet arrives on, nor a "
        "relay's link-address or interface-id.",
        "considered": considered,
    }


# ── reservations ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────

DEFAULT_IDENTIFIERS = ("hw-address", "duid")


def enabled_identifiers(cfg: dict) -> list[str]:
    """`host-reservation-identifiers` in Kea's order; kea-dhcp6's own default when the configuration does not say."""
    raw = cfg.get("host-reservation-identifiers") if isinstance(cfg, dict) else None
    return [str(x) for x in raw] if isinstance(raw, list) else list(DEFAULT_IDENTIFIERS)


def _config_rows(cfg: dict, visible=None) -> list[dict]:
    """The reservations of the configuration itself: the global ones (subnet 0) and every subnet's. (Q284, E1) With `visible`, a
    reservation of a subnet outside it is not read at all."""
    out = []
    lists = [(0, cfg.get("reservations"))] + [(s.get("id"), s.get("reservations")) for s, _n in _view.iter_subnet6(cfg)]
    for subnet_id, rows in lists:
        for raw in _listed(rows):
            kind = next((k for k in ("hw-address", "duid", "flex-id") if raw.get(k)), None)
            if kind is None:
                continue
            owner = _whole(raw.get("subnet-id", subnet_id)) or 0
            if owner and not _shown(owner, visible):
                continue
            if not owner and visible is not None:
                # (Q285, IE) a global reservation is in no subnet's list: RBAC-008 keeps it for a caller with every subnet
                continue
            flex = str(raw.get(kind))
            if kind == "flex-id" and flex[:1] == "'" and flex[-1:] == "'":
                identifier = flex[1:-1].encode().hex()
            else:
                identifier = hex_body(raw.get(kind))
            out.append(
                {
                    "subnet_id": owner,
                    "id_name": kind,
                    "identifier_hex": identifier,
                    "addresses": tuple(str(a) for a in raw.get("ip-addresses") or []),
                    "prefixes": tuple(str(p) for p in raw.get("prefixes") or []),
                    "hostname": str(raw.get("hostname") or ""),
                    "classes": [str(c) for c in raw.get("client-classes") or []],
                    "options": _listed(raw.get("option-data")),
                    "source": "config file",
                }
            )
    return out


def _given_rows(rows) -> list[dict]:
    """Reservation rows as the store gives them (`kea_store.host6`), in this module's shape."""
    out = []
    for row in rows or []:
        if not isinstance(row, dict) or row.get("shadowed"):
            continue
        classes = row.get("classes")
        raw = row.get("raw") if isinstance(row.get("raw"), dict) else {}
        out.append(
            {
                "subnet_id": _whole(row.get("subnet_id")) or 0,
                "id_name": row.get("id_name") or "",
                "identifier_hex": hex_body(row.get("identifier_hex") or row.get("duid_hex")),
                "addresses": tuple(row.get("addresses") or ()),
                "prefixes": tuple(row.get("prefixes") or ()),
                "hostname": row.get("hostname") or "",
                "classes": [c for c in classes.split(",") if c] if isinstance(classes, str) else list(classes or []),
                "options": _listed(raw.get("option-data")) or _listed(row.get("options")),
                "source": "config file" if row.get("source") == "config" else "host database",
            }
        )
    return out


def flex_identifier(cfg: dict, client: dict) -> tuple[bytes | None, str]:
    """(the client's flex-id, "") as Kea's flex-id hook computes it from its `identifier-expression` (X10), or (None, why Jen cannot
    say). (None, "") when the hook is not loaded: Kea then has no flex-id for any client."""
    hooks = [h for h in _listed(cfg.get("hooks-libraries")) if "libdhcp_flex_id" in str(h.get("library"))]
    if not hooks:
        return None, ""
    expression = (hooks[0].get("parameters") or {}).get("identifier-expression")
    if not expression:
        return None, ""
    missing: set[str] = set()
    try:
        value = _value(parse_expression(expression), client, {}, missing)
    except ExprError as e:
        return None, f"the flex-id hook's identifier-expression is one Jen cannot evaluate ({e})"
    if value is _UNKNOWN or value is None or isinstance(value, bool):
        wanted = ", ".join(INPUT_LABELS.get(m, m) for m in sorted(missing)) or "the packet"
        return None, f"the flex-id hook computes the identifier from the packet, and Jen does not have {wanted}"
    return (value, "") if value else (None, "")


#: `mac-sources` names (and their older aliases) for the two ways this module learns a MAC Kea can learn
_MAC_SOURCE_OF = {"duid": ("duid",), "option-79": ("client-link-addr-option", "rfc6939")}


def _mac_sources_doubt(cfg: dict, client: dict) -> str:
    """(Q284, D10) "" when Kea learns the client's MAC the way this module does; else why Jen did not check. `mac-sources` left out or
    holding "any" is every source. A list that leaves out the one source Jen reads the MAC from is not followed here."""
    sources = cfg.get("mac-sources") if isinstance(cfg, dict) else None
    if not isinstance(sources, list) or not sources or "any" in sources:
        return ""
    if kea_mac(client)[0] and "option (79)" in kea_mac(client)[1]:
        mine = _MAC_SOURCE_OF["option-79"]
    elif mac_in_duid(client.get("duid") or ""):
        mine = _MAC_SOURCE_OF["duid"]
    else:
        mine = ()
    if mine and any(name in sources for name in mine) and sources[0] in mine:
        return ""
    return (
        f"mac-sources is {', '.join(str(s) for s in sources)}: Jen did not check which hardware address Kea learns for this "
        "client from those sources"
    )


def match_reservation(cfg: dict, client: dict, subnet_ids: list, flags: dict, rows, visible=None) -> dict:
    """{"hit": the reservation Kea honors or None, "ignored": one that exists and Kea never matches (its identifier type is not
    enabled, or Kea cannot learn the MAC), "notes": [...], "cannot_tell": [...], "doubt": "" or why the hit is NOT certain, "known":
    is the client KNOWN (True, False, or None when Jen cannot tell), "matches": every reservation that matches}. Identifier types are
    tried in `host-reservation-identifiers` order (X6); inside a type, a reservation of the selected subnet (or of a subnet that shares
    its network), then a global one where the subnet allows them.

    (Q284, E9) That order was measured for reservations in ONE place. Where the client matches reservations in different places (the
    selected subnet and a sibling, a subnet and the global list) Kea asks the place first and Jen did not rebuild that: `doubt` says so
    and no reservation is named as the one Kea honors. The same where a flex-id cannot be computed while flex-id reservations exist,
    and where `mac-sources` is a list this module does not follow. (E1) `visible`: no reservation of a subnet outside it is read."""
    seen, candidates = set(), []
    for row in _given_rows(rows) + _config_rows(cfg, visible):
        if row["subnet_id"] and not _shown(row["subnet_id"], visible):
            continue
        if not row["subnet_id"] and visible is not None:
            # (Q285, IE) the choke point: a global reservation, handed in or the configuration's, is for a caller with every subnet
            continue
        key = (row["subnet_id"], row["id_name"], row["identifier_hex"])
        if key not in seen:
            seen.add(key)
            candidates.append(row)
    duid = hex_body(client.get("duid"))
    mac, mac_how = kea_mac(client)
    mac_hex = mac.replace(":", "")
    claimed = hex_body(client.get("mac"))  # a MAC Jen holds for the client, whether or not Kea can learn it
    enabled = enabled_identifiers(cfg)
    notes, cannot = [], []
    out = {
        "hit": None,
        "ignored": None,
        "notes": notes,
        "cannot_tell": cannot,
        "doubt": "",
        "known": False,
        "matches": [],
        "maybe": [],  # (Q285) reservations that may match and that Jen could not test: an address of one makes the answer undecided
    }
    scopes = [(list(subnet_ids), "subnet", flags["in_subnet"]), ([0], "global", flags["global"])]
    in_scope = [
        row for row in candidates if any(allowed and row["subnet_id"] in ids for ids, _scope, allowed in scopes)
    ]

    def scoped(kind, identifier) -> list[dict]:
        found = []
        for scope_ids, scope, allowed in scopes:
            if not allowed:
                continue
            for sid in scope_ids:
                for row in candidates:
                    if row["subnet_id"] == sid and row["id_name"] == kind and row["identifier_hex"] == identifier:
                        found.append({**row, "scope": scope, "identifier_type": kind})
        return found

    matches: list[dict] = []
    doubts: list[str] = []
    unknown_match = False  # a reservation may match that Jen could not test
    if in_scope and any(
        (h.get("parameters") or {}).get("replace-client-id") is True
        for h in _listed(cfg.get("hooks-libraries"))
        if "libdhcp_flex_id" in str(h.get("library"))
    ):
        # (Q285, IF h; f12) Kea then uses the flex-id in place of the client's DUID, for reservations and for leases alike
        doubts.append(
            "the flex-id hook's replace-client-id is on: Kea uses the flex-id in place of the client's DUID, and Jen did not "
            "check what it matches then"
        )
        out["maybe"].extend(in_scope)
        unknown_match = True
    for kind in enabled:
        if kind == "duid" and duid:
            matches.extend(scoped("duid", duid))
        elif kind == "hw-address":
            sources = _mac_sources_doubt(cfg, client)
            if sources and any(row["id_name"] == "hw-address" for row in in_scope):
                doubts.append(sources)
                unknown_match = True
                continue
            other = duid_other_hardware(client.get("duid") or "")
            if other is not None and not mac_hex and any(row["id_name"] == "hw-address" for row in in_scope):
                # (Q285, IF h) Kea learns a hardware address from this DUID and Jen does not: a hw-address reservation may match
                doubts.append(
                    f"this client's DUID carries a hardware address of type {other}, which Kea reads and Jen does not, and "
                    "hw-address reservations exist here"
                )
                out["maybe"].extend(row for row in in_scope if row["id_name"] == "hw-address")
                unknown_match = True
                continue
            for hit in scoped("hw-address", mac_hex) if mac_hex else []:
                matches.append({**hit, "mac_how": mac_how})
        elif kind == "flex-id":
            flex, why = flex_identifier(cfg, client)
            if flex is None:
                if why and any(row["id_name"] == "flex-id" for row in in_scope):
                    cannot.append(f"{CANNOT_TELL} whether a flex-id reservation matches this client: {why}.")
                    doubts.append("a flex-id reservation may match this client, and Jen cannot compute its flex-id")
                    unknown_match = True
                continue
            matches.extend(scoped("flex-id", flex.hex()))
    out["matches"] = matches
    if matches:
        places = {(m["scope"], m["subnet_id"]) for m in matches}
        if len(places) > 1:
            where = ", ".join(
                f"{'the global one' if m['scope'] == 'global' else 'one in subnet ' + str(m['subnet_id'])} by {m['identifier_type']}"
                for m in matches
            )
            doubts.append(
                f"{len(matches)} reservations match this client in different places ({where}). Kea asks the place before the "
                "identifier type, and Jen did not check which one it honors"
            )
        out["known"] = True
        if doubts:
            out["doubt"] = "; ".join(doubts)
        else:
            out["hit"] = matches[0]
        return out
    if unknown_match:
        out["known"] = None
        out["doubt"] = "; ".join(doubts)
        return out
    # nothing Kea honors: is there one it never matches?
    for kind, identifier in (("duid", duid), ("hw-address", mac_hex or claimed)):
        if not identifier:
            continue
        hit = next(iter(scoped(kind, identifier)), None)
        if not hit:
            continue
        if kind not in enabled:
            out["ignored"] = {**hit, "why": "identifier"}
            return out
        if kind == "hw-address" and not mac_hex:
            out["ignored"] = {**hit, "why": "mac"}
            return out
    return out


def _same_value(left, right) -> bool:
    """Two addresses, or two prefixes, written any way."""
    a, b = _net(left), _net(right)
    return a is not None and a == b


def reserved_for_another(book: dict, value, kind: str, subnet_id, flags: dict) -> dict | None:
    """The reservation of ANOTHER client that names this address (`kind` "na") or prefix ("pd") where Kea looks for one while it
    allocates in `subnet_id`: the subnet's own reservations when it honors them, the global ones when it honors those. `book` is
    `_others_book`'s. None when there is none Jen knows of."""
    key = "addresses" if kind == "na" else "prefixes"
    for row in book["rows"]:
        if row["subnet_id"] == _whole(subnet_id) and not flags["in_subnet"]:
            continue
        if row["subnet_id"] == 0 and not flags["global"]:
            continue
        if row["subnet_id"] not in (0, _whole(subnet_id)):
            continue
        if any(_same_value(value, v) for v in row[key]):
            return row
    return None


def _others_book(cfg: dict, client: dict, subnet_ids, reserved_in, visible, mine=()) -> dict:
    """{"rows": every reservation Jen can read that is NOT this client's, of the subnets in `subnet_ids` and the global list,
    "complete": False when a part could not be read, "why": the sentence for it}. The configuration's own are read here;
    `reserved_in(subnet_id)` gives the host store's (None: not read)."""
    duid = hex_body(client.get("duid"))
    # (Q285, IF h; f18) the client's own are the ones Kea MATCHES it by: a reservation under an identifier type that is not enabled is
    # another client's to Kea, and its address is not handed out (measured: a pool of one address, that address the client's own
    # reservation by hw-address with hw-address not enabled: NoAddrsAvail, where this said "1 free").
    enabled = enabled_identifiers(cfg)
    own = {pair for pair in (("duid", duid), ("hw-address", kea_mac(client)[0].replace(":", ""))) if pair[0] in enabled}
    own |= {
        (m["id_name"], m["identifier_hex"]) for m in mine
    }  # every reservation that matched the client, a flex-id one too
    wanted = {_whole(i) for i in subnet_ids} | {0}
    rows, complete, why = [], True, ""
    seen = set()
    stored = []
    for sid in sorted(wanted) if reserved_in is not None else []:
        try:
            got = reserved_in(sid)
        except Exception as e:  # a read-only lookup that raises is "not read"
            got, why = None, f"{type(e).__name__}"
        if got is None:
            complete = False
            continue
        stored.extend(_given_rows(got))
    if reserved_in is None and any(cfg.get(k) for k in ("hosts-database", "hosts-databases")):
        complete = False
    for row in stored + _config_rows(cfg, visible):
        key = (row["subnet_id"], row["id_name"], row["identifier_hex"])
        if row["subnet_id"] not in wanted or key in seen or (row["id_name"], row["identifier_hex"]) in own:
            continue
        seen.add(key)
        rows.append(row)
    return {"rows": rows, "complete": complete, "why": why}


# ── options and lifetimes ────────────────────────────────────────────────────────────────────────────────────────────────────────


def merge_options(levels: list[tuple[str, list[dict]]]) -> list[dict]:
    """`levels` in ascending precedence; a later one wins. Each row says where it came from and what it overrides.
    (Q284) An option marked `never-send` at any level is not sent, whatever a level sets it to (measured: a subnet's never-send
    over a global value sent nothing on 3.0.5, 3.2.1 and 3.3.4): it leaves no row."""
    winners: dict = {}
    never = set()
    for source, rows in levels:
        for o in rows:
            if not isinstance(o, dict):
                continue
            key = _opts.entry_key(o, "v6")
            if o.get("never-send") is True:
                never.add(key)
            code, name = _opts._display(o, "v6")
            prev = winners.get(key)
            winners[key] = {
                "code": code,
                "name": name,
                "data": _opts.text_from_kea(o.get("data", "")) if _opts.is_text_entry(o, "v6") else o.get("data", ""),
                "source": source,
                "overridden": (prev["overridden"] + [prev["source"]]) if prev else [],
            }

    def _sort(kv):
        (_space, key), _ = kv
        return (0, key) if isinstance(key, int) else (1, str(key))

    return [row for k, row in sorted(winners.items(), key=_sort) if k not in never]


def lifetime(cfg, network, subnet, class_dicts, key: str) -> dict:
    """{"value", "from", "min", "max"} for `valid-lifetime` or `preferred-lifetime`: the first matched class that sets it (X8), else
    the subnet, its shared network, the global value. `min-` and `max-` are read from the same place the value came from; the
    client's own hint is honored inside them."""
    scopes = [(c, f"class {c.get('name')}") for c in class_dicts]
    scopes += [(subnet, "subnet"), (network, "shared network"), (cfg, "global")]
    for scope, label in scopes:
        if isinstance(scope, dict) and scope.get(key) is not None:
            return {"value": scope[key], "from": label, "min": scope.get("min-" + key), "max": scope.get("max-" + key)}
    return {"value": None, "from": "", "min": None, "max": None}


# ── the decision ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────


def count_pool(leases, subnet_id, kind: str, pool) -> dict:
    """(Q284, E8) What stands in one pool, from lease rows of the door (`subnet_id`, `address`, `prefix_len`, `lease_type` 0 IA_NA /
    2 IA_PD, `state` 0 current / 1 declined, `expired`): {"leased": current leases, "declined": declined addresses, "addresses": the
    text of each}. `kind` "na" is an entry of `pools`, "pd" an entry of `pd-pools`. A declined address is not handed out and is not a
    lease: it is counted apart."""
    ranges = _pools6.address_ranges([pool]) if kind == "na" else _pools6.pd_ranges([pool])
    out = {"leased": 0, "declined": 0, "addresses": set(), "declined_addresses": set()}
    for lease in leases or ():
        if _whole(lease.get("subnet_id")) != _whole(subnet_id):
            continue
        address = _addr(lease.get("address"))
        if address is None or (lease.get("lease_type") == 2) != (kind == "pd"):
            continue
        value = int(address)
        if kind == "pd":
            inside = any(a <= value <= b and lease.get("prefix_len") == length for a, b, length in ranges)
        else:
            inside = any(a <= value <= b for a, b in ranges)
        if not inside:
            continue
        state = _whole(lease.get("state")) or 0
        if state == 1:
            out["declined"] += 1
            out["declined_addresses"].add(str(address))
        elif state == 0 and not lease.get("expired"):
            out["leased"] += 1
        else:
            continue
        out["addresses"].add(str(address))
    return out


def _in_pool(value, kind: str, pool) -> bool:
    """Is this address inside this `pools` entry, or this prefix one of this `pd-pools` entry's (its delegated length)?"""
    if kind == "na":
        found = _addr(str(value).split("/")[0])
        return found is not None and any(a <= int(found) <= b for a, b in _pools6.address_ranges([pool]))
    net = _net(value)
    return net is not None and any(
        a <= int(net.network_address) <= b and net.prefixlen == length for a, b, length in _pools6.pd_ranges([pool])
    )


def _pool_rows(subnet: dict, kind: str, members: dict, pool_used, judge=None, book=None, flags=None) -> list[dict]:
    """One row per pool of the subnet. `free` is what Kea can still hand out: the size less the current leases, the declined
    addresses and the addresses reserved for other clients that nobody holds (E8); None when a part of that is not known, and
    `unsure` then says which. `judge(container)` is the guard's answer (default: the configured classes alone)."""
    rows = []
    judge = judge or (lambda container: guard_state(container, members))
    out_of_pool = bool(flags and flags.get("out_of_pool"))
    for index, pool in enumerate(_listed(subnet.get("pools" if kind == "na" else "pd-pools"))):
        state, guards = judge(pool)
        if kind == "na":
            text = str(pool.get("pool") or "")
            bounds = _pools6.parse_pool6(text)
            size = (bounds[1] - bounds[0] + 1) if bounds else None
        else:
            text = _classes.pd_pool_label(pool)
            size = _pools6.pd_pool_size(pool)
        counted, unsure = None, ""
        if size is not None and pool_used is not None:
            try:
                counted = pool_used(subnet.get("id"), kind, pool)
            except Exception:
                counted = None
            if counted is None:
                unsure = "its leases could not be counted"
        if isinstance(counted, dict):
            used, declined, taken = counted.get("leased"), counted.get("declined") or 0, counted.get("addresses")
            declined_which = sorted(counted.get("declined_addresses") or ())
        else:
            used, declined, taken, declined_which = counted, 0, None, []
        reserved = 0
        if book is not None and flags is not None and not out_of_pool and used is not None:
            # an address reserved for another client is not handed out while the subnet honors reservations inside its pools
            theirs = {
                str(_net(value))
                for row in book["rows"]
                if (row["subnet_id"] == _whole(subnet.get("id")) and flags["in_subnet"])
                or (row["subnet_id"] == 0 and flags["global"])
                for value in row["addresses" if kind == "na" else "prefixes"]
                if _net(value) is not None and _in_pool(value, kind, pool)
            }
            if theirs and taken is None:
                used, unsure = (
                    None,
                    "addresses in it are reserved for other clients, and Jen cannot tell which of them are leased",
                )
            elif theirs:
                length = f"/{_whole(pool.get('delegated-len'))}" if kind == "pd" else ""
                held = {str(_net(f"{a}{length}")) for a in taken if _net(f"{a}{length}") is not None}
                reserved = len(theirs - held)
            if not book["complete"] and used is not None:
                # (Q285, IU) and no count is made from the part that was read: with a pool of one address, that address another
                # client's reservation and the hosts database unread, the answer said "(1 free)" three lines above the doubt
                used, unsure = (
                    None,
                    "the reservations of this subnet could not all be read, and a reserved address is not handed out",
                )
        free = max(0, size - used - declined - reserved) if size is not None and used is not None else None
        doubtful = False
        if free is not None and book is not None and flags is not None and not out_of_pool:
            why = _reservation_doubt(book, flags, subnet, pool, kind, taken, used, declined, size, free)
            if why:
                free, unsure, doubtful = None, why, True
        rows.append(
            {
                "subnet_id": subnet.get("id"),
                "pool": text,
                "kind": kind,
                "index": index,
                "eligible": state,
                "guards": guards,
                "size": size,
                "used": used,
                "declined": declined,
                "declined_addresses": declined_which,
                "reserved": reserved,
                "free": free,
                "unsure": unsure,
                "doubtful": doubtful,
                "dict": pool,
            }
        )
    return rows


def _reservation_doubt(book, flags, subnet, pool, kind, taken, used, declined, size, free) -> str:
    """(Q286, KP) "" or why this pool's count of free addresses or prefixes cannot be relied on. Two cases real kea-dhcp6 answered otherwise
    than the count (measured, h17 and h25): the pool is full only because of another client's GLOBAL reservation, which Kea handed out all
    the same; and a prefix reserved at a length other than the pool's delegated length, which takes delegated prefixes the count did not see."""
    theirs_global = theirs_subnet = 0
    covered: set = set()
    length = _whole(pool.get("delegated-len")) if kind == "pd" else None
    for row in book["rows"]:
        in_subnet = row["subnet_id"] == _whole(subnet.get("id")) and flags["in_subnet"]
        if not (in_subnet or (row["subnet_id"] == 0 and flags["global"])):
            continue
        for value in row["addresses" if kind == "na" else "prefixes"]:
            net = _net(value)
            if net is None:
                continue
            if _in_pool(value, kind, pool):
                if in_subnet:
                    theirs_subnet += 1
                else:
                    theirs_global += 1
            elif kind == "pd" and length and net.prefixlen != length:
                first, last = int(net.network_address), int(net.broadcast_address)
                for a, b, dl in _pools6.pd_ranges([pool]):
                    low, high = max(first, a), min(last, b)
                    if dl == length and low <= high:
                        step = 1 << (128 - length)
                        covered.update(range(low // step, min(high // step + 1, low // step + 65536)))
    if covered and free <= len(covered):
        return (
            "a prefix reserved for another client at a different length lies inside this pool, and Jen cannot tell which delegated "
            "prefixes it takes"
        )
    if free == 0 and theirs_global and size - used - declined - theirs_subnet > 0:
        return (
            "what is left of this pool is reserved for other clients by global reservations, and kea-dhcp6 has been seen to hand such "
            "an address out"
        )
    return ""


def _taken_text(p: dict) -> str:
    """`1 of 2 leased`, with what else stands in the pool."""
    parts = [f"{p['used']:,} of {p['size']:,} leased"]
    if p.get("declined"):
        parts.append(f"{p['declined']:,} declined")
    if p.get("reserved"):
        parts.append(f"{p['reserved']:,} reserved for {'another client' if p['reserved'] == 1 else 'other clients'}")
    return ", ".join(parts)


def _client_iaid(client: dict, kind: str) -> int | None:
    """The IAID of the client's IA_NA (option 3) or IA_PD (option 25) when its packet is known, else None."""
    options = client.get("options") or {}
    code = 3 if kind == "na" else 25
    body = hex_body(options.get(code, options.get(str(code))))
    return int(body[:8], 16) if len(body) >= 8 else None


def _lease_kept(lease, kind, subnets_by_id, judge, book, flags_of) -> tuple[bool | None, str]:
    """(Q284, E7) Is this held lease still the client's to keep? (True, "") / (False, why Kea takes it away) / (None, why Jen cannot
    tell). Measured on 3.0.5, 3.2.1 and 3.3.4: an address now reserved for another client, an address whose pool now keeps the
    client out and an address in no pool any more were each replaced by another address at the next SOLICIT."""
    noun = "address" if kind == "na" else "prefix"
    value = f"{lease['address']}/{lease['prefix_len']}" if kind == "pd" else lease["address"]
    subnet = subnets_by_id.get(_whole(lease.get("subnet_id")))
    if subnet is None:
        return None, f"the subnet of the current lease on {value} is not one Jen evaluates here"
    flags = flags_of(subnet)
    theirs = reserved_for_another(book, value, kind, subnet.get("id"), flags)
    if theirs:
        return False, f"{value} is now reserved for another client, so Kea takes it away"
    pools = _listed(subnet.get("pools" if kind == "na" else "pd-pools"))
    home = next((pool for pool in pools if _in_pool(value, kind, pool)), None)
    if home is None:
        return (
            False,
            f"{value} is in no {'pool' if kind == 'na' else 'prefix pool'} of subnet {subnet.get('id')} any more",
        )
    state, guards = judge(home)
    if state is False:
        return False, f"the pool of {value} is now kept for {', '.join(guards)}, and the client is in none of them"
    if state is None:
        return (
            None,
            f"whether the pool of the current {noun} {value} still lets the client in is undecided ({', '.join(guards)})",
        )
    if not book["complete"]:
        return (
            None,
            f"Jen could not read every reservation, so it cannot tell whether {value} is now reserved for another client",
        )
    return True, ""


def _ia_answer(kind, wanted, res, leases, candidates, members, pool_used, holder_of, client, cannot, ctx=None) -> dict:
    """The answer for IA_NA (`kind` "na") or IA_PD ("pd"): {"verdict", "value", "how", "status", "pools", "why_not", "pool",
    "among"}. `ctx` carries what the answer is judged with: {"judge": the guard's answer, "book": the reservations of other
    clients, "flags_of": a subnet's reservation flags, "doubt": why the reservation is not certain, "leases_unread": why the
    client's leases are not known, "beyond": the words for a subnet of the shared network Kea may go on to that is not read here}."""
    noun, unit = ("address", "addresses") if kind == "na" else ("prefix", "prefixes")
    pool_noun = "pool" if kind == "na" else "prefix pool"
    status = STATUS_NO_ADDRS if kind == "na" else STATUS_NO_PREFIX
    ctx = ctx or {}
    judge = ctx.get("judge") or (lambda container: guard_state(container, members))
    book = ctx.get("book") or {"rows": [], "complete": True, "why": ""}
    flags_of = ctx.get("flags_of") or (lambda subnet: {"in_subnet": True, "global": False, "out_of_pool": False})
    beyond = ctx.get("beyond") or ""  # where Kea may go on to that this answer does not read
    out = {
        "kind": kind,
        "verdict": "none",
        "value": None,
        "how": "",
        "status": None,
        "pools": [],
        "why_not": [],
        "pool": None,
        "among": [],
    }
    rows = []
    for subnet in candidates:
        rows.extend(_pool_rows(subnet, kind, members, pool_used, judge, book, flags_of(subnet)))
    out["pools"] = rows
    if not wanted:
        out.update(
            verdict="not-asked",
            how=f"the client does not ask for {'an address (IA_NA)' if kind == 'na' else 'a prefix (IA_PD)'}",
        )
        return out
    if ctx.get("doubt") and any(m["addresses" if kind == "na" else "prefixes"] for m in ctx.get("matches") or []):
        out.update(verdict="undecided", how=f"undecided: {ctx['doubt']}")
        return out
    reserved = list((res or {}).get("addresses" if kind == "na" else "prefixes") or ())
    first_ids = {s.get("id") for s in candidates}
    subnets_by_id = {_whole(s.get("id")): s for s in candidates}
    if reserved:
        value = reserved[0]
        first = candidates[0]
        if kind == "na" and res.get("scope") == "global" and _net(first.get("subnet")) is not None:
            inside = _addr(value)
            if inside is None or inside not in _net(first.get("subnet")):
                how = (
                    f"undecided: the global reservation's address {value} is not inside subnet {first.get('id')} "
                    f"({first.get('subnet')}); Jen did not check what Kea hands the client then"
                )
                out.update(verdict="undecided", how=how)
                cannot.append(
                    f"{CANNOT_TELL} what Kea hands a client whose global reservation names an address outside the selected subnet."
                )
                return out
        if flags_of(first).get("out_of_pool") and any(
            _in_pool(value, kind, pool)
            for s in candidates
            for pool in _listed(s.get("pools" if kind == "na" else "pd-pools"))
        ):
            how = (
                f"undecided: the reserved {noun} {value} lies inside a pool while reservations-out-of-pool is on; Kea then does "
                "not look reservations up for addresses of a pool, and Jen did not check what it hands the client"
            )
            out.update(verdict="undecided", how=how)
            cannot.append(
                f"{CANNOT_TELL} what Kea hands a client whose reserved {noun} lies inside a pool while reservations-out-of-pool is on."
            )
            return out
        holder, holder_failed = None, False
        if holder_of is not None:
            try:
                holder = holder_of(value, kind)
            except Exception:
                holder, holder_failed = None, True
        declined = bool(holder and holder.get("declined")) or any(
            str(_addr(str(value).split("/")[0])) in (row.get("declined_addresses") or ()) for row in rows
        )
        if declined:
            # (Q285, IF e) measured on real kea-dhcp6 (f10) and on Jen's page over a `lease6` row in state 1: a client whose reserved
            # address was DECLINED is given an address from a pool. The holder lookup read current leases only, and a declined row
            # carries no DUID, so this read "Would get <address> from the reservation".
            out["why_not"].append(
                {
                    "text": f"the reserved {noun} {value} is declined (a client reported it in use), so Kea does not hand it out; "
                    "the client is given one from a pool until the declined entry expires",
                    "element": "reservation",
                }
            )
            reserved, holder = [], None
    if reserved:
        value = reserved[0]
        if holder:
            how = (
                f"the reserved {noun} {value} is held by another client ({holder.get('duid') or 'unknown'})"
                + (f" until {holder['expire']}" if holder.get("expire") else "")
                + f"; {CANNOT_TELL} what Kea hands this client meanwhile (not measured)"
            )
            out.update(verdict="held", how=how, holder=holder)
            out["why_not"].append(
                {
                    "text": how,
                    "element": "reservation",
                    "investigate": holder.get("who") if holder.get("linkable") else "",
                }
            )
            cannot.append(f"{CANNOT_TELL} what Kea hands a client whose reserved {noun} another client holds.")
            return out
        out.update(verdict="reserved", value=value, how=f"the {res['scope']} reservation's {noun}")
        if len(reserved) > 1:
            out["how"] += f" (the first of {len(reserved)} reserved {unit})"
        if holder_failed or ctx.get("leases_unread"):
            # (E6) not read is not "nobody holds it"
            cannot.append(
                f"{CANNOT_TELL} whether another client holds the reserved {noun} {value} now: the leases could not be read."
            )
        return out
    if ctx.get("leases_unread"):
        how = f"{CANNOT_TELL}: the client's leases could not be read ({ctx['leases_unread']}), and a client that holds a lease keeps it"
        out.update(verdict="unknown", how=how)
        return out
    mine = [
        lease
        for lease in leases or []
        if (lease.get("type_name") or lease.get("lease_type_name")) == ("IA_NA" if kind == "na" else "IA_PD")
        and _whole(lease.get("subnet_id")) in first_ids
    ]
    gone = ""  # why a lease the client holds is not the answer
    asked = _client_iaid(client, kind)
    if mine and asked is not None and all(_whole(m.get("iaid")) is not None for m in mine):
        same = [m for m in mine if _whole(m.get("iaid")) == asked]
        if not same:
            held = ", ".join(f"{m['address']} (IAID {m['iaid']})" for m in mine)
            gone = f"the client holds {held} and asks with IAID {asked}: for Kea that is another request, and the lease it holds stays"
        mine = same
    if mine:
        kept, undecided = [], []
        for lease in mine:
            state, why = _lease_kept(lease, kind, subnets_by_id, judge, book, flags_of)
            if state is True:
                kept.append(lease)
            elif state is None:
                undecided.append(why)
            else:
                gone = why
        if kept:
            shown = [(f"{m['address']}/{m['prefix_len']}" if kind == "pd" else m["address"]) for m in kept]
            out.update(
                verdict="lease",
                value=shown[0],
                how=f"the current lease is kept (the same {noun} while it holds, for the same IAID)"
                + (f"; the client holds {len(shown)} {unit} here" if len(shown) > 1 else ""),
            )
            if asked is None:
                # the lease is kept for the IAID it was given on; a request with another IAID is another request to Kea
                out["same_iaid_assumed"] = True
                out["how"] += (
                    f". Jen does not have the IAID of the client's request: with another IAID Kea gives it another {noun}"
                )
            return out
        if undecided:
            out.update(verdict="undecided", how=f"undecided: {undecided[0]}")
            return out
    sure = [p for p in rows if p["eligible"] is True and p["free"] != 0]
    maybe = [p for p in rows if p["eligible"] is None and p["free"] != 0]
    full = [p for p in rows if p["eligible"] is True and p["free"] == 0]
    lead = f"the current lease is not kept: {gone}; " if gone and "IAID" not in gone else (f"{gone}; " if gone else "")
    doubted = [p for p in sure + maybe if p.get("doubtful")]
    for p in sure + maybe:
        if p["unsure"]:
            cannot.append(f"{CANNOT_TELL} whether {pool_noun} {p['pool']} has room: {p['unsure']}.")
    if doubted and len(doubted) == len(sure) + len(maybe):
        # (Q286, KP) no pool has room that Jen can stand behind: no answer is named
        out.update(verdict="undecided", how=lead + f"undecided: {doubted[0]['unsure']}")
    elif sure and len(sure) + len(maybe) == 1:
        pool = sure[0]
        own = pool["subnet_id"] == candidates[0].get("id")
        free = f" ({pool['free']:,} free)" if pool["free"] is not None else ""
        out.update(
            verdict="pool",
            value=f"from {pool_noun} {pool['pool']}{free}" + ("" if own else f" of subnet {pool['subnet_id']}"),
            how=lead
            + (
                "the one eligible pool with room"
                if full and own
                else (
                    "the one pool whose class guard lets the client in"
                    if own
                    else f"the pools of subnet {candidates[0].get('id')} have no room, so Kea goes on to the next subnet of the shared network"
                )
            ),
            pool=pool,
            pool_text=pool["pool"],
            among=[pool],
        )
    elif sure:
        # (E9, D9) Kea goes on from where it last allocated, or picks at random: which of the open pools is not something Jen checks
        names = ", ".join(
            p["pool"] + ("" if p["subnet_id"] == candidates[0].get("id") else f" of subnet {p['subnet_id']}")
            for p in sure
        )
        perhaps = ", ".join(p["pool"] for p in maybe)
        out.update(
            verdict="pool",
            value=f"from one of the {pool_noun}s {names}"
            + (f" (or {perhaps}, if its class guard lets the client in)" if maybe else ""),
            how=lead
            + f"{len(sure) + len(maybe)} {pool_noun}s may give it: Kea goes on from the one it last allocated from (or picks at random, "
            "by its allocator), and Jen did not check which",
            among=sure + maybe,
        )
    elif maybe:
        out.update(
            verdict="undecided", how=lead + "undecided: a pool's class guard depends on something Jen does not have"
        )
    elif full:
        out.update(
            verdict="full",
            status=status,
            how=lead + f"every eligible {pool_noun} is full: Kea answers {status}",
        )
    elif any(p["eligible"] is None for p in rows):
        out.update(
            verdict="undecided", how=lead + "undecided: a pool's class guard depends on something Jen does not have"
        )
    elif rows:
        out.update(verdict="none", status=status, how=lead + f"no pool lets this client in: Kea answers {status}")
    else:
        out.update(
            verdict="none",
            status=status,
            how=lead
            + f"the subnet has no {'address pool' if kind == 'na' else 'prefix-delegation pool'}: Kea answers {status}",
        )
    if beyond and out["verdict"] in ("pool", "full", "none"):
        # (E1) Kea may go on to a subnet the caller cannot see (or one whose guard is undecided): nothing of it is read, and the
        # answer says only that
        if out["verdict"] == "pool":
            out["how"] += f"; or from {beyond}"
        else:
            out.update(
                verdict="undecided",
                status=None,
                how=out["how"].replace(f": Kea answers {status}", "") + f" here; Kea goes on to {beyond}",
            )
    if out["verdict"] in ("pool", "full", "undecided"):
        for p in full:
            out["why_not"].append(
                {
                    "text": f"pool {p['pool']}: eligible but FULL ({_taken_text(p)})",
                    "element": f"pool {p['pool']}",
                }
            )
    if out["verdict"] in ("none", "full"):
        for p in rows:
            if p["eligible"] is False:
                out["why_not"].append(
                    {
                        "text": f"pool {p['pool']}: the client is in none of its classes ({', '.join(p['guards'])}), so the pool is skipped",
                        "element": f"pool {p['pool']}",
                    }
                )
    return out


def _selection(picked: dict) -> dict:
    """How the subnet was selected, for the result: the state, the rule, the sentence, and the id of the subnet Kea would select."""
    chosen = picked.get("subnet")
    return {
        "state": picked["state"],
        "rule": picked["rule"],
        "detail": picked["detail"],
        "subnet_id": chosen.get("id") if isinstance(chosen, dict) else None,
    }


def _no_subnet_answer(wanted: bool, none: bool, status: str) -> dict:
    if not wanted:
        return {"verdict": "not-asked", "value": None, "status": None, "how": ""}
    return {"verdict": "no-subnet" if none else "unknown", "value": None, "status": status if none else None, "how": ""}


def _pool_evidence(rows) -> list[str]:
    lines = []
    for p in rows:
        line = f"{'pool' if p['kind'] == 'na' else 'prefix pool'} {p['pool']} (subnet {p['subnet_id']}): " + (
            "no guard"
            if not p["guards"]
            else f"guard {', '.join(p['guards'])}: "
            + ("eligible" if p["eligible"] else ("undecided" if p["eligible"] is None else "blocked"))
        )
        if p["free"] is not None:
            line += f", {p['free']:,} of {p['size']:,} free" + (" (FULL)" if p["free"] == 0 else "")
            extra = [
                f"{p[key]:,} {words}"
                for key, words in (("declined", "declined"), ("reserved", "reserved for other clients"))
                if p.get(key)
            ]
            if extra:
                line += f" ({', '.join(extra)})"
        elif p["size"] is None:
            line += ", a pool Jen cannot read"
        elif p.get("unsure"):
            line += f", free addresses not counted: {p['unsure']}"
        lines.append(line)
    return lines


#: (Q284, E1) the one sentence for an evaluation that would end in, or name, a subnet the caller may not see. The route says the
#: same words for a client nobody has seen.
NO_VISIBLE_SUBNET = (
    "Jen has no IPv6 subnet you can see for this client, so it evaluates nothing. Choose a subnet to evaluate against."
)


def explain6(
    dhcp6_cfg: dict,
    client: dict,
    *,
    visible,
    subnet_id: int | None = None,
    reservations: list[dict] | None = None,
    leases: list[dict] | None = None,
    assigned_classes: dict | None = None,
    selected_by_kea: dict | None = None,
    pool_used=None,
    holder_of=None,
    lease_subnet_name: str | None = None,
    reserved_in=None,
    leases_unread: str = "",
    reservations_unread: str = "",
) -> dict:
    """The decision path for a DHCPv6 `client` (see the module text for its keys).

    `visible` (Q284, E1; it has no default, so no caller can leave it out): None when the caller may see every subnet, else the ids
    of the IPv6 subnets it may see. Nothing of a subnet outside it enters the result.
    `subnet_id`: the subnet to evaluate when Jen does not know how the packet arrives (the lease's, a reservation's, or the one the
    person chose). With an interface or a relay known the engine selects the subnet as Kea does, and a `subnet_id` that is another
    subnet is said to be NOT selected (everything below then assumes it was, as the IPv4 engine does).
    `reservations`: rows of `kea_store.reservations6` for this client (the configuration's own are read here as well).
    `leases`: the client's current IPv6 leases (`client_subject.load_leases6_for` rows). `leases_unread`: why they could not be read
    ("" when they were): not read is never "no lease". `reservations_unread`: the same for the client's reservations.
    `assigned_classes`: {"classes": [...], "at": when} as Kea's log listed them. `selected_by_kea`: {"subnet_id", "at"} from
    kea-dhcp6's subnet-selected line, or {"failed": True, "at"} from its selection-failed line (the ids are `kea_log_trace6.MESSAGES6`'s).
    `pool_used(subnet_id, kind, pool)`: what stands in one pool ("na" an address pool, "pd" a `pd-pools` entry): `count_pool`'s dict,
    or a plain number of current leases, or None. `reserved_in(subnet_id)`: the host store's reservations of one subnet (0: the global
    ones), or None when they cannot be read.
    `holder_of(value, kind)`: {"duid", "expire", "linkable", "who"} for a current lease on an address or prefix held by ANOTHER
    client, or None. All three are read-only lookups; one that raises is "unknown"."""
    steps: list[dict] = []
    cannot: list[str] = []
    cfg = dhcp6_cfg if isinstance(dhcp6_cfg, dict) else {}
    client = dict(client or {})
    client["duid"] = hex_body(client.get("duid"))
    if not client["duid"]:
        return {"ok": False, "error": "a DHCPv6 client is known by its DUID, and none was given", "steps": steps}
    if visible is not None:
        visible = {i for i in (_whole(v) for v in visible) if i is not None}
    wants = tuple(client.get("wants") or ("na", "pd"))
    class_cfg = [c for c in _listed(cfg.get("client-classes")) if c.get("name")]
    configured = {c["name"] for c in class_cfg}

    # ── 1. classes that do not depend on KNOWN / UNKNOWN ──
    members: dict[str, bool | None] = {"ALL": True}
    vendor = builtin_vendor_class(client)
    if vendor:
        members[vendor] = True
    kea_said = {str(c) for c in (assigned_classes or {}).get("classes", [])}
    kea_when = (assigned_classes or {}).get("at")
    kea_old = " (observed before the config changed)" if (assigned_classes or {}).get("before_config_change") else ""

    def guard(container):
        return guard_state(container, members, kea_said, configured)

    parsed: dict[str, tuple] = {}
    dependent: set[str] = set()
    for c in class_cfg:
        name, test = c["name"], c.get("test")
        if c.get("template-test"):
            parsed[name] = ("error", "a template-test makes classes from the packet (SPAWN_...)")
            continue
        if not test:
            parsed[name] = ("none", None)
            continue
        try:
            ast = parse_expression(test)
        except ExprError as e:
            parsed[name] = ("error", str(e))
            continue
        parsed[name] = ("ast", ast)
        if depends_on_known(ast, dependent):
            dependent.add(name)
    rows_by_name: dict[str, dict] = {}
    disagreements: list[dict] = []

    def judge(c, phase_members, additional_ok=False):
        name, test = c["name"], c.get("test") or c.get("template-test") or ""
        only_additional = bool(c.get(_classes.NEW_ONLY) or c.get(_classes.OLD_ONLY))
        kind, body = parsed[name]
        row = {
            "name": name,
            "expression": test,
            "evaluable": True,
            "matched": None,
            "reason": "",
            "only_additional": only_additional,
            "builtin": _classes.is_builtin(name, "v6"),
            "missing": [],
            # when Kea assigns it: only classes of the first step are known to be assigned in the order of the file (X12)
            "step": "additional" if additional_ok else ("early" if kind == "ast" and name not in dependent else "late"),
        }
        if only_additional and not additional_ok:
            row["matched"] = False
            row["reason"] = (
                "only-in-additional-list, and nothing in this subnet, pool or shared network lists it: Kea never evaluates it here"
            )
        elif kind == "none" and phase_members.get(name) is True and name == vendor:
            # (Q284, D10) a configured class with the name Kea itself gives the client's vendor class option
            row["matched"] = True
            row["reason"] = "Kea's own class for the vendor class option (16) this client sends"
        elif kind == "none":
            row["reason"] = "no test expression (assigned by a reservation's client-classes, a hook, or never)"
        elif kind == "error":
            row["evaluable"] = False
            row["reason"] = f"{CANNOT_EVALUATE} ({body}); shown verbatim"
        else:
            missing: set[str] = set()
            try:
                v = evaluate(body, client, phase_members, missing)
            except ExprError as e:
                row["evaluable"] = False
                row["reason"] = f"{CANNOT_EVALUATE} ({e}); shown verbatim"
            else:
                row["matched"] = v
                row["missing"] = sorted(missing)
                if v is None:
                    row["reason"] = (
                        "undecided: supply " + ", ".join(INPUT_LABELS.get(m, m) for m in sorted(missing))
                        if missing
                        else "undecided: depends on a class Jen cannot evaluate"
                    )
                else:
                    row["reason"] = "expression matched" if v else "expression did not match"
        decided = (
            row["matched"]
            if row["evaluable"] and kind == "ast" and not (only_additional and not additional_ok)
            else None
        )
        if kea_said and decided is not None and (name in kea_said) != decided:
            said = "assigned it" if name in kea_said else "did not assign it"
            row["disagrees"] = True
            disagreements.append(
                {
                    "text": f"Jen evaluated class {name} as {'matched' if decided else 'not matched'}; Kea {said}"
                    + (f" (its log, {kea_when})" if kea_when else "")
                    + " - the test may read an input Jen does not have, or the config has changed since.",
                    "element": f"class {name}",
                    "kind": "disagreement",
                }
            )
        if name in kea_said and row["matched"] is not True:
            row["matched"] = True
            row["reason"] = "assigned by Kea" + (f" at {kea_when}" if kea_when else "") + kea_old + " (its own log)"
            row["from_kea"] = True
            row["step"] = "kea"
        elif name not in kea_said and kea_said and decided is True:
            row["reason"] += " (Jen's reading - Kea did not list it)"
        phase_members[name] = row["matched"]
        rows_by_name[name] = row

    for c in class_cfg:
        if c["name"] not in dependent and parsed[c["name"]][0] != "none":
            judge(c, members)
    # (Q284, E4) Kea's own class DROP: a client in it is answered nothing. A DROP that reads KNOWN is judged again in step 3.
    early_drop = members.get("DROP") is True or ("DROP" not in configured and "DROP" in kea_said)

    # ── 2. subnet selection ──
    picked = select_subnet6(cfg, client, members, kea_said, visible)
    chosen_how = ""
    subnet = network_name = None
    mismatch = ""
    given = _view.subnet6_by_id(cfg, subnet_id) if subnet_id is not None else None
    if subnet_id is not None and (given is None or not _shown(subnet_id, visible)):
        # a subnet the caller may not see is refused in the words of a subnet that does not exist
        return {"ok": False, "error": f"subnet {subnet_id} is not in kea-dhcp6's configuration", "steps": steps}
    if picked["state"] == "selected" and not _shown(picked["subnet"].get("id"), visible):
        return {"ok": False, "error": NO_VISIBLE_SUBNET, "steps": steps}
    if visible is not None and picked["missed"]:
        # (Q286, KQ) what was typed reaches no subnet the caller may see: one sentence, whether it leads into a hidden subnet or nowhere
        return {"ok": False, "error": NO_VISIBLE_SUBNET, "steps": steps}
    by_log = False
    if (
        given is None
        and picked["state"] in ("unknown", "undecided")
        and (selected_by_kea or {}).get("subnet_id") is not None
    ):
        # (Q284, D11) Jen cannot work the selection out and Kea's own log names the subnet it selected for this client: that subnet
        # is evaluated, as one that is assumed
        logged = _view.subnet6_by_id(cfg, selected_by_kea["subnet_id"])
        if logged is not None and _shown(selected_by_kea["subnet_id"], visible):
            given, by_log = logged, True
    starts_at = ""
    if picked["state"] == "selected":
        subnet, network_name = picked["subnet"], picked["network"]
        if (
            given is not None
            and given[0].get("id") != subnet.get("id")
            and picked["network"]
            and given[1] == picked["network"]
        ):
            # (Q286, KO) Kea starts at another subnet of the SAME shared network and still gives an address from this one
            starts_at = (
                f" Kea starts at subnet {subnet.get('id')} ({subnet.get('subnet')}) of the same shared network and can give an address "
                "from any subnet of it."
            )
            subnet, network_name = given
        elif given is not None and given[0].get("id") != subnet.get("id"):
            mismatch = (
                f"Kea would select subnet {subnet.get('id')} ({subnet.get('subnet')}) for this client, not subnet "
                f"{given[0].get('id')} ({given[0].get('subnet')})"
            )
            subnet, network_name = given
    elif given is not None:
        subnet, network_name = given
        if picked["state"] == "none":
            mismatch = picked["detail"].rstrip(".")
    lease_subnets = {_whole(lease.get("subnet_id")) for lease in leases or []}
    if subnet is not None and given is not None and subnet is given[0]:
        if by_log:
            chosen_how = f"the subnet Kea's own log says it selected for this client at {selected_by_kea.get('at')}"
        elif _whole(subnet_id) in lease_subnets:
            chosen_how = "the subnet of the current lease"
        else:
            chosen_how = "the subnet you chose"
            if lease_subnets and lease_subnet_name:
                chosen_how += f" (the client's current lease is in {lease_subnet_name})"
    if picked["state"] == "unknown" and picked.get("cannot"):
        cannot.append(picked["detail"])
    kea_selected = None
    if selected_by_kea:
        if selected_by_kea.get("failed"):
            kea_selected = f"Kea's log at {selected_by_kea.get('at')}: it failed to select a subnet for this client"
        elif selected_by_kea.get("subnet_id") is not None:
            kea_selected = (
                f"Kea's log at {selected_by_kea.get('at')}: it selected subnet {selected_by_kea['subnet_id']}"
            )
    subnet_evidence = list(picked["considered"]) + ([kea_selected] if kea_selected else [])
    dropped_answer = {
        "verdict": "dropped",
        "value": None,
        "status": None,
        "how": f"the client is in class DROP: {DROP_SENTENCE}",
    }
    if subnet is None:
        # nothing to evaluate against: Kea selects none (a measured answer), or Jen cannot tell
        none = picked["state"] == "none"
        step = {
            "stage": "subnet",
            "verdict": "none selected" if none else ("undecided" if picked["state"] == "undecided" else "not known"),
            "detail": picked["detail"]
            + (
                f" Kea answers each IA_NA with {STATUS_NO_ADDRS} (and each IA_PD with {STATUS_NO_PREFIX}); at INFO its log does not say why."
                if none
                else ""
            ),
            "evidence": subnet_evidence,
        }
        if none:
            step["why_not"] = [{"text": picked["detail"], "element": "subnets"}]
        steps.append(step)
        class_rows = [rows_by_name[c["name"]] for c in class_cfg if c["name"] in rows_by_name]
        result = {
            "ok": True,
            "family": 6,
            "subnet": None,
            "selection": _selection(picked),
            "reservation": None,
            "classes": class_rows,
            "pools": [],
            "pd_pools": [],
            "options": [],
            "answer": {
                "ip": None,
                "how": picked["detail"],
                "na": dict(dropped_answer)
                if early_drop and "na" in wants
                else _no_subnet_answer("na" in wants, none, STATUS_NO_ADDRS),
                "pd": dict(dropped_answer)
                if early_drop and "pd" in wants
                else _no_subnet_answer("pd" in wants, none, STATUS_NO_PREFIX),
                "lifetime": None,
                "lifetime_from": "",
                "preferred": None,
                "preferred_from": "",
                "hostname": "",
                "holder": None,
            },
            "steps": steps,
            "why_not": [{**w, "stage": s["stage"]} for s in steps for w in s.get("why_not", [])],
            "missing_inputs": sorted({m for r in class_rows if r["matched"] is None for m in r.get("missing", [])}),
            "confidence": {
                "classes_total": len(class_rows),
                "classes_evaluable": len([r for r in class_rows if r["evaluable"]]),
                "classes_undecided": [r["name"] for r in class_rows if r["matched"] is None and r["evaluable"]],
                "not_evaluable": [r["name"] for r in class_rows if not r["evaluable"]],
            },
            "subnet_element": "",
            "kea_assigned": {"classes": sorted(kea_said), "at": kea_when} if kea_said else None,
            "cannot_tell": cannot,
            "dropped": True if early_drop else (None if members.get("DROP", False) is None else False),
            "options_uncertain": False,
        }
        if result["dropped"] is None:
            cannot.append(f"{CANNOT_TELL} whether Kea drops this client's packets: class DROP is undecided.")
        result["summary"] = answer_line6(result)
        return result

    network = _networks(cfg).get(network_name) if network_name else None
    in_network = (
        [s for s, name in _view.iter_subnet6(cfg) if name == network_name and s is not subnet] if network_name else []
    )
    # (Q284, E1) a sibling the caller may not see is not read: not its reservations, not its pools, not its guard
    siblings = [s for s in in_network if _shown(s.get("id"), visible)]
    hidden = len(in_network) - len(siblings)
    subnet_element = f"subnet {subnet.get('id')} ({subnet.get('subnet')})"
    if mismatch:
        detail = f"Subnet {subnet.get('id')} ({subnet.get('subnet')}) would NOT be selected: {mismatch}. Everything below assumes it was."
    elif picked["state"] == "selected":
        detail = (
            f"Subnet {subnet.get('id')} ({subnet.get('subnet')}), {chosen_how}.{starts_at}"
            if starts_at
            else picked["detail"]
        )
    else:
        detail = f"Subnet {subnet.get('id')} ({subnet.get('subnet')}), {chosen_how}. {picked['detail']}"
    if network_name and not mismatch:
        with_what = [_plural(len(siblings), "sibling subnet")] if siblings or not hidden else []
        detail += f" It is in shared network {network_name!r} with {' and '.join(with_what + ([HIDDEN_SIBLING] if hidden else []))}."
    if hidden:
        cannot.append(
            f"This shared network holds {HIDDEN_SIBLING}. Nothing of it is read here, not its reservations and not its pools: the "
            "answer is for the subnets you can see."
        )
    subnet_step = {
        "stage": "subnet",
        "verdict": "NOT selected" if mismatch else ("selected" if picked["state"] == "selected" else "assumed"),
        "detail": detail,
        "evidence": subnet_evidence,
    }
    if mismatch:
        subnet_step["why_not"] = [{"text": mismatch, "element": subnet_element}]
    steps.append(subnet_step)

    # ── 3. reservation, then KNOWN / UNKNOWN and the classes that read them ──
    def flags_of(s) -> dict:
        found_flags = reservation_flags(cfg, s)
        if network:
            found_flags = reservation_flags(
                {**cfg, **{k: network[k] for k in ("reservations-global", "reservations-in-subnet") if k in network}},
                s,
            )
        out_of_pool = next(
            (
                scope["reservations-out-of-pool"]
                for scope in (s, network or {}, cfg)
                if "reservations-out-of-pool" in scope
            ),
            False,
        )
        return {**found_flags, "out_of_pool": bool(out_of_pool)}

    flags = flags_of(subnet)
    scope_ids = [subnet.get("id")] + [s.get("id") for s in siblings]
    found = match_reservation(cfg, client, scope_ids, flags, reservations, visible)
    res, ignored, doubt, known = found["hit"], found["ignored"], found["doubt"], found["known"]
    # (Q285, IF d) A reservation in a SIBLING subnet: Kea judges it by that subnet's own reservation flags and class guard (measured, f01
    # to f03: "Would get ...::aa from the reservation" where Kea gave a pool address, KNOWN where Kea says UNKNOWN, and the other way
    # round). This module has one `flags`, the selected subnet's. Where a sibling that holds a reservation of this client has other flags
    # or a guard of its own, nothing is named.
    by_id = {s.get("id"): s for s in siblings}
    wide = match_reservation(cfg, client, scope_ids, {**flags, "in_subnet": True}, reservations, visible)
    own_rules = sorted(
        {
            m["subnet_id"]
            for m in wide["matches"]
            if m["scope"] == "subnet"
            and m["subnet_id"] in by_id
            and (
                {k: flags_of(by_id[m["subnet_id"]])[k] for k in ("in_subnet", "global", "out_of_pool")}
                != {k: flags[k] for k in ("in_subnet", "global", "out_of_pool")}
                or _classes.guard_classes(by_id[m["subnet_id"]])
            )
        }
    )
    if own_rules:
        doubt = "; ".join(
            x
            for x in (
                doubt,
                f"the client has a reservation in subnet {', '.join(str(i) for i in own_rules)} of this shared network, which has "
                "reservation flags or a class guard of its own; Kea judges the reservation by those, and Jen did not check how",
            )
            if x
        )
        res, known, ignored = None, None, None
    if reservations_unread and not found["matches"]:
        # (E3) what could not be asked is not "no reservation"
        doubt = "; ".join(
            x for x in (doubt, f"the client's reservations could not all be read ({reservations_unread})") if x
        )
        known, ignored = None, None
    if visible is not None and flags["global"] and not found["hit"]:
        # (Q285, IE) the same words for a client with a global reservation and for one without: nothing of the list is read
        doubt = "; ".join(x for x in (doubt, GLOBALS_HIDDEN) if x)
        known, ignored = None, None
    if hidden and not found["hit"] and known is False:
        # (Q285, IM) a subnet of the shared network the caller cannot see was not read, and a reservation there makes the client
        # KNOWN: "The client is UNKNOWN" was stated as a fact where Kea gave the reserved address. The same words for every client.
        doubt = "; ".join(
            x for x in (doubt, f"{HIDDEN_SIBLING} may hold a reservation for this client, and it was not read") if x
        )
        known, ignored = None, None
    early_classes: set = set()
    if cfg.get("early-global-reservations-lookup") and not flags["global"]:
        # (Q286, KP) measured: Kea then looks the GLOBAL reservations up before it selects, so one makes the client KNOWN and assigns its
        # classes (DROP among them) though this subnet does not use global reservations. Jen did not rebuild that path: it says it cannot
        # tell. A caller with some subnets only is not shown the global reservations (RBAC-008), so it gets these words for every client.
        early = None
        if visible is None:
            early = match_reservation(cfg, client, [], {**flags, "in_subnet": False, "global": True}, reservations)
        if early is None or early["matches"] or early["maybe"]:
            doubt = "; ".join(
                x
                for x in (
                    doubt,
                    "early-global-reservations-lookup is on while this subnet does not use global reservations, so "
                    + (
                        "a global reservation, which is not shown to you"
                        if early is None
                        else "a global reservation of this client"
                    )
                    + " may still make it KNOWN and assign it classes, and Jen did not rebuild that",
                )
                if x
            )
            if not found["matches"]:
                known, ignored = None, None
            early_classes = {
                c for m in (early["matches"] + early["maybe"] if early else []) for c in m.get("classes") or []
            }
    cannot.extend(found["cannot_tell"])
    enabled = enabled_identifiers(cfg)
    flag_line = f"reservations-in-subnet={flags['in_subnet']}, reservations-global={flags['global']}"
    order_line = f"host-reservation-identifiers = {', '.join(enabled) or '(empty)'}"
    mac, mac_how = kea_mac(client)
    if doubt:
        text = (
            doubt[0].upper()
            + doubt[1:]
            + ". "
            + (
                "The client is KNOWN, and Jen does not name the reservation Kea honors."
                if known
                else f"{CANNOT_TELL} whether the client is KNOWN."
            )
        )
        cannot.append(f"{CANNOT_TELL} which reservation Kea honors for this client: {doubt}.")
        # (Q285) the reservations that match are still shown, each with its place: only the choice between them is not made.
        # `match_reservation` read none of a subnet the caller cannot see.
        seen_matches = list({id(m): m for m in found["matches"] + (wide["matches"] if own_rules else [])}.values())
        matching = [
            f"matches this client: {'the global reservation' if m['scope'] == 'global' else 'a reservation in subnet ' + str(m['subnet_id'])}"
            f" by {m['identifier_type']}: "
            + (", ".join(list(m["addresses"]) + list(m["prefixes"])) or "no fixed address or prefix")
            + (f", hostname {m['hostname']!r}" if m.get("hostname") else "")
            for m in seen_matches
        ]
        steps.append(
            {
                "stage": "reservation",
                "verdict": "undecided",
                "detail": text,
                "evidence": [flag_line, order_line] + list(dict.fromkeys(matching)),
            }
        )
    elif res:
        what = ", ".join(list(res["addresses"]) + list(res["prefixes"])) or "no fixed address or prefix"
        steps.append(
            {
                "stage": "reservation",
                "verdict": "matched",
                "detail": f"{res['scope']} reservation by {res['identifier_type']}: {what}"
                + (f", hostname {res['hostname']!r}" if res.get("hostname") else "")
                + f" ({res['source']})."
                + (f" Kea learns the MAC from {res['mac_how']}." if res.get("mac_how") else "")
                + " The client is KNOWN.",
                "evidence": [flag_line, order_line],
            }
        )
    elif ignored:
        kind = ignored["identifier_type"]
        what = ", ".join(list(ignored["addresses"]) + list(ignored["prefixes"])) or "no fixed address or prefix"
        if ignored["why"] == "identifier":
            text = (
                f"A {ignored['scope']} reservation exists for this client by {kind} ({what}), but {kind} is not in "
                f"host-reservation-identifiers ({', '.join(enabled) or 'empty'}): Kea never matches it. The client is UNKNOWN."
            )
        else:
            text = (
                f"A {ignored['scope']} reservation by hw-address exists for the MAC Jen holds for this client ({what}), but a "
                "hw-address reservation matches only when Kea can learn the MAC (DUID-LLT, DUID-LL, or option 79), and this "
                f"client's DUID is {duid_type(client['duid']) or 'of another type'} with no option 79 seen. The client is UNKNOWN."
            )
        steps.append(
            {
                "stage": "reservation",
                "verdict": "never matched",
                "detail": text,
                "evidence": [flag_line, order_line],
                "why_not": [{"text": text, "element": "reservation"}],
            }
        )
    else:
        by = "DUID" + (f" or MAC ({mac}, {mac_how})" if mac else "")
        steps.append(
            {
                "stage": "reservation",
                "verdict": "none",
                "detail": f"No reservation for this client's {by} in this subnet"
                + (" or globally" if flags["global"] else " (global reservations are not enabled here)")
                + "."
                + (
                    ""
                    if mac
                    else " A hw-address reservation matches only when Kea can learn the MAC (DUID-LLT, DUID-LL, or option 79)."
                )
                + " The client is UNKNOWN.",
                "evidence": [flag_line, order_line],
            }
        )
    members["KNOWN"], members["UNKNOWN"] = (None, None) if known is None else (bool(known), not known)
    # a class a reservation assigns: the hit's; where the hit is in doubt, a class every matching reservation assigns is sure
    possible = (
        [set(m.get("classes") or []) for m in found["matches"]] if doubt else [set((res or {}).get("classes") or [])]
    )
    sure_classes = set.intersection(*possible) if possible else set()
    maybe_classes = (set.union(*possible) - sure_classes if possible else set()) | (early_classes - sure_classes)
    for name in sure_classes:
        members[name] = True
    for name in maybe_classes:
        members[name] = None
    for c in class_cfg:
        name = c["name"]
        if name in dependent:
            judge(c, members)
        elif parsed[name][0] == "none":
            before = members.get(name)
            judge(c, members)
            if name in sure_classes:
                rows_by_name[name]["matched"] = True
                rows_by_name[name]["reason"] = "assigned by the matched reservation's client-classes"
                rows_by_name[name]["step"] = "reservation"
                members[name] = True
            elif name in maybe_classes or (known is None and before is None and rows_by_name[name]["matched"] is None):
                rows_by_name[name]["step"] = "reservation"
                if name in maybe_classes:
                    rows_by_name[name]["reason"] = "undecided: a reservation that may be the one Kea honors assigns it"
    drop = True if early_drop else member_state("DROP", members, kea_said, configured | {"DROP"})
    if "DROP" not in configured and not early_drop:
        # (Q285, IF f) DROP is Kea's own class and needs no entry in `client-classes`: a reservation that assigns it is answered
        # nothing (measured, f09, three shapes). This read `False` wherever no class DROP was configured.
        drop = True if "DROP" in sure_classes else (None if "DROP" in maybe_classes else False)

    # ── 4. guards, IA_NA and IA_PD ──
    state, guards = guard(subnet)
    network_state, network_guards = guard(network) if network else (True, [])
    eligible = _and(state, network_state)
    candidates = [subnet] if eligible is not False else []
    beyond = []  # subnets of the shared network Kea may go on to that the answer does not read
    for s in siblings:
        sibling_state = guard(s)[0]
        if sibling_state is True and network_state is True:
            candidates.append(s)
        elif sibling_state is not False and network_state is not False:
            beyond.append(
                f"subnet {s.get('id')} of the shared network (whether its class guard lets the client in is undecided)"
            )
    if hidden:
        beyond.append(HIDDEN_SIBLING)
    unconfigured = sorted(
        {
            g
            for container in [subnet, network]
            + siblings
            + _listed(subnet.get("pools"))
            + _listed(subnet.get("pd-pools"))
            if isinstance(container, dict)
            for g in _unconfigured(_classes.guard_classes(container), members, configured)
        }
    )
    if unconfigured and not kea_said:
        cannot.append(
            f"{CANNOT_TELL} whether the client is in {', '.join(unconfigured)}: no configured class has that name, so Kea itself (or a "
            "hook) assigns it, and Jen has no class list of Kea's for this client."
        )
    guard_step = {
        "stage": "subnet-guards",
        "verdict": "eligible" if eligible else ("undecided" if eligible is None else "blocked"),
        "detail": (
            "No class guard on this subnet."
            if not guards and not network_guards
            else f"Class guard {', '.join(guards + network_guards)}: the client must be in at least one of a guard's classes."
        ),
        "evidence": [
            f"subnet {s.get('id')} ({s.get('subnet')}): "
            + (
                "no guard"
                if not guard(s)[1]
                else f"guard {', '.join(guard(s)[1])}: "
                + {True: "eligible", None: "undecided", False: "blocked"}[guard(s)[0]]
            )
            for s in [subnet] + siblings
        ]
        + ([f"{HIDDEN_SIBLING}: not read"] if hidden else []),
    }
    if eligible is False:
        text = f"the client is in none of the classes {', '.join(guards + network_guards)} that subnet {subnet.get('id')} is kept for"
        guard_step["why_not"] = [{"text": text, "element": subnet_element}]
    steps.append(guard_step)
    book = _others_book(
        cfg, client, [s.get("id") for s in (candidates or [subnet])], reserved_in, visible, found["matches"]
    )
    if not book["complete"]:
        cannot.append(
            "Jen could not read every reservation of this subnet, so an address reserved for another client may be counted as free."
        )
    ctx = {
        "judge": guard,
        "book": book,
        "flags_of": flags_of,
        "doubt": doubt,
        "matches": found["matches"] + (wide["matches"] if own_rules else []) + found.get("maybe", []),
        "leases_unread": leases_unread,
        "beyond": ", or ".join(beyond),
    }
    na = _ia_answer(
        "na", "na" in wants, res, leases, candidates or [subnet], members, pool_used, holder_of, client, cannot, ctx
    )
    pd = _ia_answer(
        "pd", "pd" in wants, res, leases, candidates or [subnet], members, pool_used, holder_of, client, cannot, ctx
    )
    for answer, status in ((na, STATUS_NO_ADDRS), (pd, STATUS_NO_PREFIX)):
        if answer["verdict"] == "not-asked":
            continue
        if eligible is False and not candidates:
            answer.update(
                verdict="none",
                value=None,
                status=status,
                how=f"the subnet's class guard keeps the client out: Kea answers {status}",
                pool=None,
                among=[],
            )
            if beyond:
                answer.update(
                    verdict="undecided",
                    status=None,
                    how=f"undecided: the subnet's class guard keeps the client out, and Kea goes on to {ctx['beyond']}",
                )
        elif eligible is None:
            answer.update(
                verdict="undecided",
                value=None,
                status=None,
                how=f"undecided: whether the subnet's class guard ({', '.join(guards + network_guards)}) lets the client in",
                pool=None,
                among=[],
            )
        if drop is True:
            answer.update(dropped_answer, pool=None, among=[])
            answer["why_not"] = [{"text": dropped_answer["how"], "element": "class DROP"}]
    if drop is None:
        cannot.append(
            f"{CANNOT_TELL} whether Kea drops this client's packets: class DROP is undecided. The answer is what the client gets "
            "if Kea does not drop them."
        )
    for answer, stage in ((na, "pools"), (pd, "pd-pools")):
        noun = "Address" if stage == "pools" else "Prefix"
        step = {
            "stage": stage,
            "verdict": answer["verdict"],
            "detail": f"{noun}: {answer['value']}, {answer['how']}."
            if answer["value"]
            else f"No {noun.lower()}: {answer['how']}.",
            "evidence": _pool_evidence(answer["pools"]),
        }
        if answer["why_not"]:
            step["why_not"] = answer["why_not"]
        steps.append(step)

    # (Q285, IF a, b) Where the address the client KEEPS or has RESERVED lies. Kea sends the options of the pool it is in, and the
    # lifetimes and options of the subnet it is in (measured on real kea-dhcp6 3.0.5, 3.2.1 and 3.3.4: f06, f07, f27 for a pool's own
    # options, f04 and f05 for a sibling subnet's). Only an address newly taken from a pool set `answer["pool"]`, so a renewing client
    # under a pool with its own DNS was shown the subnet's.
    def _home(answer):
        if answer.get("pool"):
            return answer["pool"]
        if answer["verdict"] not in ("lease", "reserved") or not answer.get("value"):
            return None
        return next((row for row in answer["pools"] if _in_pool(answer["value"], answer["kind"], row["dict"])), None)

    homes = {answer["kind"]: _home(answer) for answer in (na, pd)}
    # additional classes: evaluated after the lease, for options only
    additional = set(_classes.additional_classes(subnet)) | set(_classes.additional_classes(network) if network else [])
    for answer in (na, pd):
        if homes[answer["kind"]]:
            additional |= set(_classes.additional_classes(homes[answer["kind"]]["dict"]))
    for c in class_cfg:
        if (c.get(_classes.NEW_ONLY) or c.get(_classes.OLD_ONLY)) and c["name"] in additional:
            judge(c, members, additional_ok=True)
    class_rows = [rows_by_name[c["name"]] for c in class_cfg if c["name"] in rows_by_name]
    matched_names = [r["name"] for r in class_rows if r["matched"] is True]
    builtins = ["ALL"] + (["KNOWN" if known else "UNKNOWN"] if known is not None else []) + ([vendor] if vendor else [])
    classes_step = {
        "stage": "classes",
        "verdict": f"{len(matched_names)} matched"
        + (f", {len(disagreements)} disagree with Kea" if disagreements else ""),
        "detail": (
            ("Matched: " + ", ".join(matched_names) + ".") if matched_names else "No configured client class matched."
        )
        + f" Kea's own classes for this client: {', '.join(builtins)}."
        + (f" The client is in class DROP: {DROP_SENTENCE}." if drop is True else ""),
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
            f"{r['name']}: {'matched' if r['matched'] else ('did not match' if r['matched'] is False else 'undecided')}: {r['reason']}"
            for r in class_rows
        ],
    }
    if disagreements:
        classes_step["why_not"] = disagreements
    steps.insert(2, classes_step)

    # ── 5. options and lifetimes ──
    matched_dicts = [c for c in class_cfg if c["name"] in matched_names]
    possible_dicts = [c for c in class_cfg if c["name"] in rows_by_name and rows_by_name[c["name"]]["matched"] is None]
    levels: list[tuple[str, list[dict]]] = [("global", _opts._opts(cfg))]
    for c in reversed(matched_dicts):
        levels.append((f"class:{c.get('name')}", _opts._opts(c)))
    if network:
        levels.append((f"shared-network:{network_name}", _opts._opts(network)))

    def _lies_in(answer):
        """The subnet (of this shared network) the answer's address or prefix is in: the selected one where nothing says otherwise."""
        home = homes[answer["kind"]]
        found_id = home["subnet_id"] if home else None
        if (
            found_id is None
            and answer["kind"] == "na"
            and answer["verdict"] in ("lease", "reserved")
            and answer.get("value")
        ):
            # an address outside every pool: the subnet whose prefix holds it
            address = _addr(str(answer["value"]))
            found_id = next(
                (
                    s.get("id")
                    for s in [subnet] + siblings
                    if address is not None and _net(s.get("subnet")) is not None and address in _net(s.get("subnet"))
                ),
                None,
            )
        return next((s for s in siblings if s.get("id") == found_id), subnet)

    where = {answer["kind"]: _lies_in(answer) for answer in (na, pd)}
    valued = [answer for answer in (na, pd) if answer["verdict"] in ("lease", "reserved", "pool")]
    first_answer = valued[0] if valued else (na if na["verdict"] != "not-asked" else pd)
    # measured (f04, f05): the LIFETIMES are those of the subnet the address lies in, each of the address and the prefix its own (Q286, KP).
    # The subnet's own OPTIONS are that subnet's for a reserved address or one newly taken from its pool, and the SELECTED subnet's for a
    # lease the client keeps.
    lease_subnet = where[first_answer["kind"]]
    options_subnet = subnet if first_answer["verdict"] == "lease" else lease_subnet
    split_subnets = (
        len(valued) == 2
        and where["na"] is not where["pd"]
        and not all(a["verdict"] == "lease" for a in valued)
        and _opts._opts(where["na"]) != _opts._opts(where["pd"])
    )
    levels.append(("subnet", _opts._opts(options_subnet)))
    for answer, level in ((pd, "prefix pool"), (na, "pool")):
        home = homes[answer["kind"]]
        # (Q286, KP) measured: a lease KEPT in a sibling gets the selected subnet's options, not that sibling's pool's
        if home and not (answer["verdict"] == "lease" and home["subnet_id"] != subnet.get("id")):
            levels.append((level, _opts._opts(home["dict"])))
    if res and res.get("options"):
        levels.append(("reservation", [o for o in res["options"] if isinstance(o, dict)]))
    options = merge_options(levels)
    # (Q284, E9, D6) of two classes that set one option Kea uses the one it ASSIGNED first. The order of the file is that order only
    # among classes of the first step (X12); a class that reads KNOWN, one a reservation assigns, an additional one and one Jen knows
    # from Kea's list alone are assigned later, in an order Jen did not check.
    setters: dict = {}
    for c in matched_dicts + possible_dicts:
        for o in _opts._opts(c):
            if isinstance(o, dict):
                setters.setdefault(_opts._display(o, "v6"), []).append(c["name"])
    for row in options:
        names = setters.get((row["code"], row["name"]), [])
        if (
            not row["source"].startswith(("class:", "global"))
            or len(names) < 2
            and not (names and rows_by_name[names[0]]["matched"] is None)
        ):
            continue
        if any(rows_by_name[n]["matched"] is None for n in names):
            row["uncertain"] = (
                f"class {', '.join(n for n in names if rows_by_name[n]['matched'] is None)} is undecided and sets it too"
            )
        elif row["source"].startswith("class:") and not all(rows_by_name[n].get("step") == "early" for n in names):
            row["uncertain"] = (
                f"classes {', '.join(names)} each set it: Kea uses the one it assigned first, and Jen did not check that order"
            )
    spread = {p["subnet_id"] for answer in (na, pd) for p in answer.get("among") or []}
    pool_options = any(
        _opts._opts(p["dict"]) or _classes.additional_classes(p["dict"])
        for answer in (na, pd)
        if len(answer.get("among") or []) > 1
        for p in answer["among"]
    )
    options_uncertain = ""
    if split_subnets and len(spread) <= 1:
        options_uncertain = (
            "the address and the prefix come from different subnets of the shared network with different options, and Jen did not "
            "check whose options Kea sends"
        )
    if len(spread) > 1:
        options_uncertain = (
            f"the options and lifetimes shown are those of subnet {lease_subnet.get('id')}; where Kea gives the lease from "
            "another subnet of the shared network, that subnet's own apply"
        )
    elif pool_options:
        options_uncertain = (
            "a pool's own options apply only when the lease comes from that pool, and which pool gives it is not known"
        )
    if doubt and any(m.get("options") for m in found["matches"]):
        options_uncertain = "; ".join(
            x
            for x in (
                options_uncertain,
                "a reservation's own options are not shown, since which one Kea honors is not known",
            )
            if x
        )
    # (Q285, IF c) kinds no real kea-dhcp6 answered this module's way: a client that KEEPS its lease under a class that sets a lifetime
    # (g05: Jen 1500/700, Kea 4000/3000), and an additional class's lifetimes and options (f08). Hedged, not answered.
    kept_lease = any(answer["verdict"] == "lease" for answer in (na, pd))
    late = [c["name"] for c in matched_dicts + possible_dicts if c["name"] in additional]
    if kept_lease and any(_opts._opts(c) for c in matched_dicts + possible_dicts if c["name"] in late):
        options_uncertain = "; ".join(
            x
            for x in (
                options_uncertain,
                f"additional class {', '.join(late)} sets options and the client keeps its lease; Jen did not check which "
                "of them Kea sends on a renewal",
            )
            if x
        )
    if options_uncertain:
        cannot.append(f"{CANNOT_TELL} every option for sure: {options_uncertain}.")
    for row in options:
        if row.get("uncertain"):
            cannot.append(f"{CANNOT_TELL} the value of {row['name']} ({row['code']}) for sure: {row['uncertain']}.")
    valid = lifetime(cfg, network, lease_subnet, matched_dicts, "valid-lifetime")
    preferred = lifetime(cfg, network, lease_subnet, matched_dicts, "preferred-lifetime")
    for found_life, key in ((valid, "valid-lifetime"), (preferred, "preferred-lifetime")):
        names = [c["name"] for c in matched_dicts + possible_dicts if c.get(key) is not None]
        if any(rows_by_name[n]["matched"] is None for n in names):
            found_life["uncertain"] = "an undecided class sets it too"
        elif len(names) > 1 and not all(rows_by_name[n].get("step") == "early" for n in names):
            found_life["uncertain"] = (
                f"classes {', '.join(names)} each set it, and Jen did not check the order in which Kea assigned them"
            )
    for found_life, key in ((valid, "valid-lifetime"), (preferred, "preferred-lifetime")):
        setting = [c["name"] for c in matched_dicts + possible_dicts if c.get(key) is not None]
        if found_life.get("uncertain") or not setting:
            continue
        if any(name in late for name in setting):
            found_life["uncertain"] = (
                f"additional class {', '.join(n for n in setting if n in late)} sets it; Kea evaluates an additional class after "
                "the lease is made, and Jen did not check that its lifetime applies"
            )
        elif kept_lease:
            found_life["uncertain"] = (
                f"class {', '.join(setting)} sets it and the client keeps its lease; Jen did not check which lifetime Kea "
                "sends on a renewal"
            )
    if (
        _whole(valid["value"]) is not None
        and _whole(preferred["value"]) is not None
        and _whole(preferred["value"]) > _whole(valid["value"])
        and not preferred.get("uncertain")
    ):
        # (D10) measured: a class's valid-lifetime of 100 under a global preferred-lifetime of 3000 was sent as 100 / 62
        preferred["uncertain"] = (
            f"the configured preferred-lifetime ({preferred['value']} s) is longer than the valid-lifetime ({valid['value']} s); "
            "Kea sends a shorter one, and Jen did not check which"
        )
    for found_life, key in ((valid, "valid-lifetime"), (preferred, "preferred-lifetime")):
        if found_life.get("uncertain"):
            cannot.append(f"{CANNOT_TELL} the {key} for sure: {found_life['uncertain']}.")
    if len(valued) == 2 and where["pd"] is not where["na"]:
        other_valid = lifetime(cfg, network, where["pd"], matched_dicts, "valid-lifetime")
        other_preferred = lifetime(cfg, network, where["pd"], matched_dicts, "preferred-lifetime")
        if (other_valid["value"], other_preferred["value"]) != (valid["value"], preferred["value"]):
            pd["lifetime"], pd["preferred"] = other_valid["value"], other_preferred["value"]

    def _bounds(found):
        parts = [f"{k} {found[k]}" for k in ("min", "max") if found[k] is not None]
        return f" ({', '.join(parts)}; a client's own hint is honored inside them)" if parts else ""

    steps.append(
        {
            "stage": "options",
            "verdict": _plural(len(options), "option"),
            "detail": f"valid-lifetime {valid['value']} s from {valid['from']}{_bounds(valid)}; preferred-lifetime "
            f"{preferred['value']} s from {preferred['from']}{_bounds(preferred)}. "
            "Precedence of options: reservation > pool > subnet > shared network > class > global. Kea sends an option only when "
            "the client asks for it (or it is marked always-send).",
            "evidence": [
                f"{o['name']} ({o['code']}) = {o['data']}, from {o['source']}"
                + (f" (overrides {', '.join(o['overridden'])})" if o["overridden"] else "")
                + (f" (not certain: {o['uncertain']})" if o.get("uncertain") else "")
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
    main = na if na["verdict"] != "not-asked" else pd
    hide = ("pools", "pool", "why_not", "among")
    result = {
        "ok": True,
        "family": 6,
        "subnet": {
            "id": subnet.get("id"),
            "cidr": subnet.get("subnet"),
            "shared_network": network_name,
            "candidates": [{"id": s.get("id"), "subnet": s.get("subnet")} for s in [subnet] + siblings],
            "hidden_siblings": bool(hidden),
        },
        "selection": _selection(picked),
        "reservation": res,
        "classes": class_rows,
        "pools": [{k: v for k, v in p.items() if k != "dict"} for p in na["pools"]],
        "pd_pools": [{k: v for k, v in p.items() if k != "dict"} for p in pd["pools"]],
        "options": options,
        "answer": {
            "ip": main["value"],
            "how": main["how"],
            "na": {
                **{k: v for k, v in na.items() if k not in hide},
                "among": [{"subnet_id": p["subnet_id"], "pool": p["pool"]} for p in na.get("among") or []],
            },
            "pd": {
                **{k: v for k, v in pd.items() if k not in hide},
                "among": [{"subnet_id": p["subnet_id"], "pool": p["pool"]} for p in pd.get("among") or []],
            },
            "lifetime": valid["value"],
            "lifetime_from": valid["from"],
            "lifetime_bounds": [valid["min"], valid["max"]],
            "lifetime_uncertain": valid.get("uncertain", ""),
            "preferred": preferred["value"],
            "preferred_from": preferred["from"],
            "preferred_bounds": [preferred["min"], preferred["max"]],
            "preferred_uncertain": preferred.get("uncertain", ""),
            "hostname": (res or {}).get("hostname") or "",
            "holder": na.get("holder") or pd.get("holder"),
        },
        "steps": steps,
        "why_not": [{**w, "stage": s["stage"]} for s in steps for w in s.get("why_not", [])],
        "missing_inputs": sorted({m for r in class_rows if r["matched"] is None for m in r.get("missing", [])}),
        "confidence": {
            "classes_total": len(class_rows),
            "classes_evaluable": len(evaluable),
            "classes_undecided": [r["name"] for r in class_rows if r["matched"] is None and r["evaluable"]],
            "not_evaluable": [r["name"] for r in class_rows if not r["evaluable"]],
        },
        "subnet_element": subnet_element,
        "kea_assigned": {"classes": sorted(kea_said), "at": kea_when} if kea_said else None,
        "cannot_tell": list(dict.fromkeys(cannot)),
        "dropped": drop,
        "options_uncertain": bool(options_uncertain),
        "reservation_doubt": doubt,
    }
    result["summary"] = answer_line6(result)
    return result


def _ia_line(answer: dict, noun: str) -> str:
    verdict = answer.get("verdict")
    if verdict == "reserved":
        return f"would get {answer['value']} from the reservation"
    if verdict == "lease":
        return f"would keep its current {noun}, {answer['value']}" + (
            " (asking with the same IAID)" if answer.get("same_iaid_assumed") else ""
        )
    if verdict == "pool":
        return f"would be given {'an address' if noun == 'address' else 'a prefix'} {answer['value']}"
    if verdict == "held":
        return f"would NOT get its reserved {noun} yet"
    if verdict in ("full", "none", "no-subnet"):
        return f"would get no {noun} ({answer.get('status') or 'none'})"
    if verdict == "undecided":
        return f"{noun}: undecided"
    if verdict == "unknown" and answer.get("how"):
        return f"{noun}: {CANNOT_TELL}"
    return ""


def answer_line6(result: dict) -> str:
    """The one sentence of an `explain6` result, for the Investigation Overview. "" when there is no result."""
    if not result or not result.get("ok"):
        return ""
    answer = result.get("answer", {})
    if result.get("dropped") is True:
        return f"DHCPv6: {DROP_SENTENCE} (the client is in class DROP)."
    if result.get("subnet") is None:
        if (result.get("selection") or {}).get("state") == "none":
            return f"DHCPv6: Kea would select no subnet for this client, so it gets no address ({STATUS_NO_ADDRS})."
        return f"DHCPv6: {CANNOT_TELL} which subnet Kea selects for this client."
    steps = {s["stage"]: s for s in result.get("steps", [])}
    prefix = "DHCPv6: "
    if steps.get("subnet", {}).get("verdict") == "NOT selected":
        prefix += "Kea would not select this subnet for the client; if it did: "
    parts = [p for p in (_ia_line(answer.get("na") or {}, "address"), _ia_line(answer.get("pd") or {}, "prefix")) if p]
    text = "; ".join(parts) if parts else "nothing is asked for"
    return prefix + text[0].upper() + text[1:] + "."

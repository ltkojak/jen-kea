"""
jen/services/dhcp_explain6.py
─────────────────────────────
(Q283) "Why did this client get this?" for a DHCPv6 client: the decision path kea-dhcp6 takes for one client, worked out from the
configuration the daemon itself gave (`config-get`'s `Dhcp6` map). Pure: no I/O, no Flask. The caller reads the configuration, the
client's leases and reservations and Kea's log, and hands them in. The IPv4 engine (`dhcp_explain.py`) is not branched: this is its
own module, and it returns the same structure where the meaning is the same (`steps`, `classes`, `options`, `why_not`,
`missing_inputs`, `confidence`, `summary`).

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
from jen.services.dhcp_explain import _and, _or, reservation_flags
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


def kea_mac(client: dict) -> tuple[str, str]:
    """(mac, how Kea learns it) for this client, ("", "") when Kea cannot learn one. D26 / F38: the MAC inside a DUID-LLT or
    DUID-LL, else the relay's client link-layer address option (79), else the hardware address Kea itself captured on a lease."""
    inside = mac_in_duid(client.get("duid") or "")
    if inside:
        return inside, f"the MAC inside its {duid_type(client.get('duid'))}"
    chain = client.get("relays") if isinstance(client.get("relays"), list) else []
    if chain and isinstance(chain[-1], dict):
        options = chain[-1].get("options") or {}
        body = hex_body(options.get(79, options.get("79")))
        if len(body) == 16 and body[:4] == "0001":
            return colon_hex(body[4:]), "the relay's client link-layer address option (79)"
    mac = colon_hex(client.get("mac"))
    if len(mac) == 17 and client.get("mac_source") == "option-79":
        return mac, "the relay's client link-layer address option (79)"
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


def guard_state(container, members: dict) -> tuple[bool | None, list[str]]:
    """(eligible, guard class names). A `client-classes` LIST lets a client in that belongs to ANY ONE of the listed classes
    (X7); the older single `client-class` is one class. No guard is eligible."""
    guards = _classes.guard_classes(container)
    if not guards:
        return True, guards
    states = [members.get(g, False if g not in members else None) for g in guards]
    if any(s is True for s in states):
        return True, guards
    if any(s is None for s in states):
        return None, guards
    return False, guards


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


def select_subnet6(cfg: dict, client: dict, members: dict) -> dict:
    """Which subnet kea-dhcp6 selects for the client's packet.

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

    def passes(subnet, name, how) -> bool | None:
        nonlocal undecided
        state, guards = guard_state(subnet, members)
        network_state, network_guards = guard_state(networks.get(name), members) if name else (True, [])
        both = _and(state, network_state)
        label = f"subnet {subnet.get('id')} ({subnet.get('subnet')})"
        if both is True:
            considered.append(f"{label}: {how}")
        elif both is None:
            undecided = True
            considered.append(f"{label}: {how}, guard {', '.join(guards + network_guards)} undecided")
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
                    "detail": f"Subnet {subnet.get('id')} ({subnet.get('subnet')}) matches {how}, and whether its class guard lets "
                    "this client in is undecided.",
                    "considered": considered,
                }
        return None

    chain = relay_chain(client)
    link = None
    if chain:
        # the relay nearest the client whose link-address is set (X5: through two relays the inner one's decides)
        for relay in reversed(chain):
            found = _addr(relay.get("link_address"))
            if found is not None and int(found) != 0:
                link = found
                break
    interface_id = None
    if chain:
        nearest = chain[-1]
        body = (nearest.get("options") or {}).get(18, (nearest.get("options") or {}).get("18"))
        interface_id = bytes.fromhex(hex_body(body)) if hex_body(body) else None

    if chain and (link is not None or interface_id is not None):
        if interface_id is not None:
            # X3: the relay's interface-id option against a subnet's (or its shared network's) `interface-id`, before the link-address
            matching = [
                (s, name, f"interface-id {str(_inherited(s, networks.get(name), 'interface-id'))!r}")
                for s, name in rows
                if str(_inherited(s, networks.get(name), "interface-id") or "").encode() == interface_id
                and _inherited(s, networks.get(name), "interface-id")
            ]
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


def _config_rows(cfg: dict) -> list[dict]:
    """The reservations of the configuration itself: the global ones (subnet 0) and every subnet's."""
    out = []
    lists = [(0, cfg.get("reservations"))] + [(s.get("id"), s.get("reservations")) for s, _n in _view.iter_subnet6(cfg)]
    for subnet_id, rows in lists:
        for raw in _listed(rows):
            kind = next((k for k in ("hw-address", "duid", "flex-id") if raw.get(k)), None)
            if kind is None:
                continue
            flex = str(raw.get(kind))
            if kind == "flex-id" and flex[:1] == "'" and flex[-1:] == "'":
                identifier = flex[1:-1].encode().hex()
            else:
                identifier = hex_body(raw.get(kind))
            out.append(
                {
                    "subnet_id": _whole(raw.get("subnet-id", subnet_id)) or 0,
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


def match_reservation(cfg: dict, client: dict, subnet_ids: list, flags: dict, rows) -> dict:
    """{"hit": the reservation Kea honors or None, "ignored": one that exists and Kea never matches (its identifier type is not
    enabled, or Kea cannot learn the MAC), "notes": [...], "cannot_tell": [...]}. Identifier types are tried in
    `host-reservation-identifiers` order (X6); inside a type, a reservation of the selected subnet (or of a subnet that shares its
    network), then a global one where the subnet allows them."""
    seen, candidates = set(), []
    for row in _given_rows(rows) + _config_rows(cfg):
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
    out = {"hit": None, "ignored": None, "notes": notes, "cannot_tell": cannot}

    def scoped(kind, identifier):
        for scope_ids, scope, allowed in ((subnet_ids, "subnet", flags["in_subnet"]), ([0], "global", flags["global"])):
            if not allowed:
                continue
            for sid in scope_ids:
                for row in candidates:
                    if row["subnet_id"] == sid and row["id_name"] == kind and row["identifier_hex"] == identifier:
                        return {**row, "scope": scope, "identifier_type": kind}
        return None

    for kind in enabled:
        if kind == "duid" and duid:
            hit = scoped("duid", duid)
        elif kind == "hw-address" and mac_hex:
            hit = scoped("hw-address", mac_hex)
            if hit:
                hit["mac_how"] = mac_how
        elif kind == "flex-id":
            flex, why = flex_identifier(cfg, client)
            if flex is None:
                if why and any(row["id_name"] == "flex-id" for row in candidates):
                    cannot.append(f"{CANNOT_TELL} whether a flex-id reservation matches this client: {why}.")
                continue
            hit = scoped("flex-id", flex.hex())
        else:
            continue
        if hit:
            out["hit"] = hit
            return out
    # nothing Kea honors: is there one it never matches?
    for kind, identifier in (("duid", duid), ("hw-address", mac_hex or claimed)):
        if not identifier:
            continue
        enabled_now = kind in enabled
        saved = dict(flags)
        hit = scoped(kind, identifier)
        flags.update(saved)
        if not hit:
            continue
        if not enabled_now:
            out["ignored"] = {**hit, "why": "identifier"}
            return out
        if kind == "hw-address" and not mac_hex:
            out["ignored"] = {**hit, "why": "mac"}
            return out
    return out


# ── options and lifetimes ────────────────────────────────────────────────────────────────────────────────────────────────────────


def merge_options(levels: list[tuple[str, list[dict]]]) -> list[dict]:
    """`levels` in ascending precedence; a later one wins. Each row says where it came from and what it overrides."""
    winners: dict = {}
    for source, rows in levels:
        for o in rows:
            if not isinstance(o, dict):
                continue
            key = _opts.entry_key(o, "v6")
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

    return [row for _k, row in sorted(winners.items(), key=_sort)]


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


def _pool_rows(subnet: dict, kind: str, members: dict, pool_used) -> list[dict]:
    rows = []
    for index, pool in enumerate(_listed(subnet.get("pools" if kind == "na" else "pd-pools"))):
        state, guards = guard_state(pool, members)
        if kind == "na":
            text = str(pool.get("pool") or "")
            bounds = _pools6.parse_pool6(text)
            size = (bounds[1] - bounds[0] + 1) if bounds else None
        else:
            text = _classes.pd_pool_label(pool)
            size = _pools6.pd_pool_size(pool)
        used = None
        if size is not None and pool_used is not None:
            try:
                used = pool_used(subnet.get("id"), kind, pool)
            except Exception:
                used = None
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
                "free": max(0, size - used) if size is not None and used is not None else None,
                "dict": pool,
            }
        )
    return rows


def _ia_answer(kind, wanted, res, leases, candidates, members, pool_used, holder_of, client, cannot) -> dict:
    """The answer for IA_NA (`kind` "na") or IA_PD ("pd"): {"verdict", "value", "how", "status", "pools", "why_not", "pool"}."""
    noun, unit = ("address", "addresses") if kind == "na" else ("prefix", "prefixes")
    status = STATUS_NO_ADDRS if kind == "na" else STATUS_NO_PREFIX
    out = {
        "kind": kind,
        "verdict": "none",
        "value": None,
        "how": "",
        "status": None,
        "pools": [],
        "why_not": [],
        "pool": None,
    }
    rows = []
    for subnet in candidates:
        rows.extend(_pool_rows(subnet, kind, members, pool_used))
    out["pools"] = rows
    if not wanted:
        out.update(
            verdict="not-asked",
            how=f"the client does not ask for {'an address (IA_NA)' if kind == 'na' else 'a prefix (IA_PD)'}",
        )
        return out
    reserved = list((res or {}).get("addresses" if kind == "na" else "prefixes") or ())
    first_ids = {s.get("id") for s in candidates}
    mine = [
        lease
        for lease in leases or []
        if (lease.get("type_name") or lease.get("lease_type_name")) == ("IA_NA" if kind == "na" else "IA_PD")
        and _whole(lease.get("subnet_id")) in first_ids
    ]
    if reserved:
        value = reserved[0]
        holder = None
        if holder_of is not None:
            try:
                holder = holder_of(value, kind)
            except Exception:
                holder = None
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
        return out
    if mine:
        shown = [(f"{m['address']}/{m['prefix_len']}" if kind == "pd" else m["address"]) for m in mine]
        out.update(
            verdict="lease",
            value=shown[0],
            how=f"the current lease is kept (the same {noun} while it holds, for the same IAID)"
            + (f"; the client holds {len(shown)} {unit} here" if len(shown) > 1 else ""),
        )
        return out
    eligible = [p for p in rows if p["eligible"] is True]
    with_room = [p for p in eligible if p["free"] is None or p["free"] > 0]
    full = [p for p in eligible if p["free"] == 0]
    if with_room:
        pool = with_room[0]
        own = pool["subnet_id"] == candidates[0].get("id")
        others = {p["subnet_id"] for p in with_room if p["subnet_id"] != candidates[0].get("id")}
        if not own and len(others) > 1:
            cannot.append(
                f"{CANNOT_TELL} which of subnets {', '.join(str(i) for i in sorted(others))} of the shared network Kea tries first "
                "(the order was measured for two subnets only)."
            )
        free = f" ({pool['free']:,} free)" if pool["free"] is not None else ""
        out.update(
            verdict="pool",
            value=f"from {'pool' if kind == 'na' else 'prefix pool'} {pool['pool']}{free}"
            + ("" if own else f" of subnet {pool['subnet_id']}"),
            how=(
                "the first eligible pool with room"
                if full and own
                else (
                    "the first pool whose class guard lets the client in"
                    if own
                    else f"the pools of subnet {candidates[0].get('id')} have no room, so Kea goes on to the next subnet of the shared network"
                )
            ),
            pool=pool,
            pool_text=pool["pool"],
        )
    elif eligible:
        out.update(
            verdict="full",
            status=status,
            how=f"every eligible {'pool' if kind == 'na' else 'prefix pool'} is full: Kea answers {status}",
        )
    elif any(p["eligible"] is None for p in rows):
        out.update(verdict="undecided", how="undecided: a pool's class guard depends on an input Jen does not have")
    elif rows:
        out.update(verdict="none", status=status, how=f"no pool lets this client in: Kea answers {status}")
    else:
        out.update(
            verdict="none",
            status=status,
            how=f"the subnet has no {'address pool' if kind == 'na' else 'prefix-delegation pool'}: Kea answers {status}",
        )
    if out["verdict"] in ("pool", "full"):
        for p in full:
            out["why_not"].append(
                {
                    "text": f"pool {p['pool']}: eligible but FULL ({p['used']:,} of {p['size']:,} leased)",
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
        elif p["size"] is None:
            line += ", a pool Jen cannot read"
        lines.append(line)
    return lines


def explain6(
    dhcp6_cfg: dict,
    client: dict,
    *,
    subnet_id: int | None = None,
    reservations: list[dict] | None = None,
    leases: list[dict] | None = None,
    assigned_classes: dict | None = None,
    selected_by_kea: dict | None = None,
    pool_used=None,
    holder_of=None,
    lease_subnet_name: str | None = None,
) -> dict:
    """The decision path for a DHCPv6 `client` (see the module text for its keys).

    `subnet_id`: the subnet to evaluate when Jen does not know how the packet arrives (the lease's, a reservation's, or the one the
    person chose). With an interface or a relay known the engine selects the subnet as Kea does, and a `subnet_id` that is another
    subnet is said to be NOT selected (everything below then assumes it was, as the IPv4 engine does).
    `reservations`: rows of `kea_store.reservations6` for this client (the configuration's own are read here as well).
    `leases`: the client's current IPv6 leases (`client_subject.load_leases6_for` rows).
    `assigned_classes`: {"classes": [...], "at": when} as Kea's log listed them. `selected_by_kea`: {"subnet_id", "at"} from
    kea-dhcp6's subnet-selected line, or {"failed": True, "at"} from its selection-failed line (the ids are `kea_log_trace6.MESSAGES6`'s).
    `pool_used(subnet_id, kind, pool)`: current leases inside one pool ("na" an address pool, "pd" a `pd-pools` entry), or None.
    `holder_of(value, kind)`: {"duid", "expire", "linkable", "who"} for a current lease on an address or prefix held by ANOTHER
    client, or None. Both are read-only lookups; one that raises is "unknown"."""
    steps: list[dict] = []
    cannot: list[str] = []
    cfg = dhcp6_cfg if isinstance(dhcp6_cfg, dict) else {}
    client = dict(client or {})
    client["duid"] = hex_body(client.get("duid"))
    if not client["duid"]:
        return {"ok": False, "error": "a DHCPv6 client is known by its DUID, and none was given", "steps": steps}
    wants = tuple(client.get("wants") or ("na", "pd"))
    class_cfg = [c for c in _listed(cfg.get("client-classes")) if c.get("name")]

    # ── 1. classes that do not depend on KNOWN / UNKNOWN ──
    members: dict[str, bool | None] = {"ALL": True}
    vendor = builtin_vendor_class(client)
    if vendor:
        members[vendor] = True
    kea_said = {str(c) for c in (assigned_classes or {}).get("classes", [])}
    kea_when = (assigned_classes or {}).get("at")
    kea_old = " (observed before the config changed)" if (assigned_classes or {}).get("before_config_change") else ""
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
        row = {
            "name": name,
            "expression": test,
            "evaluable": True,
            "matched": None,
            "reason": "",
            "only_additional": only_additional,
            "builtin": _classes.is_builtin(name, "v6"),
            "missing": [],
        }
        kind, body = parsed[name]
        if only_additional and not additional_ok:
            row["matched"] = False
            row["reason"] = (
                "only-in-additional-list, and nothing in this subnet, pool or shared network lists it: Kea never evaluates it here"
            )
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
        elif name not in kea_said and kea_said and decided is True:
            row["reason"] += " (Jen's reading - Kea did not list it)"
        phase_members[name] = row["matched"]
        rows_by_name[name] = row

    for c in class_cfg:
        if c["name"] not in dependent and parsed[c["name"]][0] != "none":
            judge(c, members)

    # ── 2. subnet selection ──
    picked = select_subnet6(cfg, client, members)
    chosen_how = ""
    subnet = network_name = None
    mismatch = ""
    given = _view.subnet6_by_id(cfg, subnet_id) if subnet_id is not None else None
    if subnet_id is not None and given is None:
        return {"ok": False, "error": f"subnet {subnet_id} is not in kea-dhcp6's configuration", "steps": steps}
    if picked["state"] == "selected":
        subnet, network_name = picked["subnet"], picked["network"]
        if given is not None and given[0].get("id") != subnet.get("id"):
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
        if _whole(subnet_id) in lease_subnets:
            chosen_how = "the subnet of the current lease"
        else:
            chosen_how = "the subnet you chose"
            if lease_subnets and lease_subnet_name:
                chosen_how += f" (the client's current lease is in {lease_subnet_name})"
    if picked["state"] == "unknown" and "not measured" in picked["detail"]:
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
                "na": _no_subnet_answer("na" in wants, none, STATUS_NO_ADDRS),
                "pd": _no_subnet_answer("pd" in wants, none, STATUS_NO_PREFIX),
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
        }
        result["summary"] = answer_line6(result)
        return result

    network = _networks(cfg).get(network_name) if network_name else None
    siblings = (
        [s for s, name in _view.iter_subnet6(cfg) if name == network_name and s is not subnet] if network_name else []
    )
    subnet_element = f"subnet {subnet.get('id')} ({subnet.get('subnet')})"
    if mismatch:
        detail = f"Subnet {subnet.get('id')} ({subnet.get('subnet')}) would NOT be selected: {mismatch}. Everything below assumes it was."
    elif picked["state"] == "selected":
        detail = picked["detail"]
    else:
        detail = f"Subnet {subnet.get('id')} ({subnet.get('subnet')}), {chosen_how}. {picked['detail']}"
    if network_name and not mismatch:
        detail += f" It is in shared network {network_name!r} with {_plural(len(siblings), 'sibling subnet')}."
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
    flags = reservation_flags(cfg, subnet)
    if network:
        flags = reservation_flags(
            {**cfg, **{k: network[k] for k in ("reservations-global", "reservations-in-subnet") if k in network}},
            subnet,
        )
    found = match_reservation(cfg, client, [subnet.get("id")] + [s.get("id") for s in siblings], flags, reservations)
    res, ignored = found["hit"], found["ignored"]
    cannot.extend(found["cannot_tell"])
    enabled = enabled_identifiers(cfg)
    flag_line = f"reservations-in-subnet={flags['in_subnet']}, reservations-global={flags['global']}"
    order_line = f"host-reservation-identifiers = {', '.join(enabled) or '(empty)'}"
    mac, mac_how = kea_mac(client)
    if res:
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
    members["KNOWN"], members["UNKNOWN"] = bool(res), not res
    for name in (res or {}).get("classes") or []:
        members[name] = True
    for c in class_cfg:
        name = c["name"]
        if name in dependent:
            judge(c, members)
        elif parsed[name][0] == "none":
            judge(c, members)
            if res and name in (res.get("classes") or []):
                rows_by_name[name]["matched"] = True
                rows_by_name[name]["reason"] = "assigned by the matched reservation's client-classes"
                members[name] = True

    # ── 4. guards, IA_NA and IA_PD ──
    state, guards = guard_state(subnet, members)
    network_state, network_guards = guard_state(network, members) if network else (True, [])
    eligible = _and(state, network_state)
    candidates = [subnet] if eligible is not False else []
    for s in siblings:
        if guard_state(s, members)[0] is True and network_state is True:
            candidates.append(s)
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
                if not guard_state(s, members)[1]
                else f"guard {', '.join(guard_state(s, members)[1])}: "
                + {True: "eligible", None: "undecided", False: "blocked"}[guard_state(s, members)[0]]
            )
            for s in [subnet] + siblings
        ],
    }
    if eligible is False:
        text = f"the client is in none of the classes {', '.join(guards + network_guards)} that subnet {subnet.get('id')} is kept for"
        guard_step["why_not"] = [{"text": text, "element": subnet_element}]
    steps.append(guard_step)
    if not candidates:
        candidates = []
    na = _ia_answer(
        "na", "na" in wants, res, leases, candidates or [subnet], members, pool_used, holder_of, client, cannot
    )
    pd = _ia_answer(
        "pd", "pd" in wants, res, leases, candidates or [subnet], members, pool_used, holder_of, client, cannot
    )
    if eligible is False:
        for answer, status in ((na, STATUS_NO_ADDRS), (pd, STATUS_NO_PREFIX)):
            if answer["verdict"] not in ("not-asked",):
                answer.update(
                    verdict="none",
                    value=None,
                    status=status,
                    how=f"the subnet's class guard keeps the client out: Kea answers {status}",
                    pool=None,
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

    # additional classes: evaluated after the lease, for options only
    additional = set(_classes.additional_classes(subnet)) | set(_classes.additional_classes(network) if network else [])
    for answer in (na, pd):
        if answer.get("pool"):
            additional |= set(_classes.additional_classes(answer["pool"]["dict"]))
    for c in class_cfg:
        if (c.get(_classes.NEW_ONLY) or c.get(_classes.OLD_ONLY)) and c["name"] in additional:
            judge(c, members, additional_ok=True)
    class_rows = [rows_by_name[c["name"]] for c in class_cfg if c["name"] in rows_by_name]
    matched_names = [r["name"] for r in class_rows if r["matched"] is True]
    builtins = ["ALL", "KNOWN" if res else "UNKNOWN"] + ([vendor] if vendor else [])
    classes_step = {
        "stage": "classes",
        "verdict": f"{len(matched_names)} matched"
        + (f", {len(disagreements)} disagree with Kea" if disagreements else ""),
        "detail": (("Matched: " + ", ".join(matched_names)) if matched_names else "No configured client class matched.")
        + f" Kea's own classes for this client: {', '.join(builtins)}.",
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
    levels: list[tuple[str, list[dict]]] = [("global", _opts._opts(cfg))]
    for c in reversed(matched_dicts):
        levels.append((f"class:{c.get('name')}", _opts._opts(c)))
    if network:
        levels.append((f"shared-network:{network_name}", _opts._opts(network)))
    lease_subnet = subnet
    for answer in (na, pd):
        if answer.get("pool") and answer["pool"]["subnet_id"] != subnet.get("id"):
            lease_subnet = next((s for s in siblings if s.get("id") == answer["pool"]["subnet_id"]), subnet)
            break
    levels.append(("subnet", _opts._opts(lease_subnet)))
    if pd.get("pool"):
        levels.append(("prefix pool", _opts._opts(pd["pool"]["dict"])))
    if na.get("pool"):
        levels.append(("pool", _opts._opts(na["pool"]["dict"])))
    if res and res.get("options"):
        levels.append(("reservation", [o for o in res["options"] if isinstance(o, dict)]))
    options = merge_options(levels)
    valid = lifetime(cfg, network, lease_subnet, matched_dicts, "valid-lifetime")
    preferred = lifetime(cfg, network, lease_subnet, matched_dicts, "preferred-lifetime")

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
    result = {
        "ok": True,
        "family": 6,
        "subnet": {
            "id": subnet.get("id"),
            "cidr": subnet.get("subnet"),
            "shared_network": network_name,
            "candidates": [{"id": s.get("id"), "subnet": s.get("subnet")} for s in [subnet] + siblings],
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
            "na": {k: v for k, v in na.items() if k not in ("pools", "pool", "why_not")},
            "pd": {k: v for k, v in pd.items() if k not in ("pools", "pool", "why_not")},
            "lifetime": valid["value"],
            "lifetime_from": valid["from"],
            "preferred": preferred["value"],
            "preferred_from": preferred["from"],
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
        "cannot_tell": cannot,
    }
    result["summary"] = answer_line6(result)
    return result


def _ia_line(answer: dict, noun: str) -> str:
    verdict = answer.get("verdict")
    if verdict == "reserved":
        return f"would get {answer['value']} from the reservation"
    if verdict == "lease":
        return f"would keep its current {noun}, {answer['value']}"
    if verdict == "pool":
        return f"would be given {'an address' if noun == 'address' else 'a prefix'} {answer['value']}"
    if verdict == "held":
        return f"would NOT get its reserved {noun} yet"
    if verdict in ("full", "none", "no-subnet"):
        return f"would get no {noun} ({answer.get('status') or 'none'})"
    if verdict == "undecided":
        return f"{noun}: undecided"
    return ""


def answer_line6(result: dict) -> str:
    """The one sentence of an `explain6` result, for the Investigation Overview. "" when there is no result."""
    if not result or not result.get("ok"):
        return ""
    answer = result.get("answer", {})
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

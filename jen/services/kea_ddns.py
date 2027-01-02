"""
jen/services/kea_ddns.py
─────────────────────────
v5.23.0 (Q19) — pure, in-memory mutation of D2's OWN config
(kea-dhcp-ddns.conf, top-level key "DhcpDdns") — forward/reverse
ddns-domains and tsig-keys. Deliberately a separate module from
jen/services/kea_config_edit.py: every function there operates on the
Dhcp4/Dhcp6 config shape (subnets, options, classes); D2's config is a
different top-level object entirely, and mixing the two under one
module would blur which shape a given function expects.

Same discipline as kea_config_edit.py: every function deep-copies its
input, no I/O — reading the file, running `kea-dhcp-ddns -t`, and
writing it back go through jen/services/kea_host.py.
"""

from __future__ import annotations

import contextlib
import copy
import ipaddress

TSIG_ALGORITHMS = ("hmac-md5", "hmac-sha1", "hmac-sha224", "hmac-sha256", "hmac-sha384", "hmac-sha512")


def _domains_of(cfg: dict, direction: str) -> list:
    """direction ∈ "forward" | "reverse"."""
    return cfg.setdefault("DhcpDdns", {}).setdefault(f"{direction}-ddns", {}).setdefault("ddns-domains", [])


def _find_domain(domains: list, name: str):
    return next((i for i, d in enumerate(domains) if isinstance(d, dict) and d.get("name") == name), None)


def _server_of(server: dict):
    """(address, port) of a `dns-servers` entry; Kea's port is 53 where none is written."""
    text = str(server.get("ip-address") or "")
    with contextlib.suppress(ValueError):
        text = str(ipaddress.ip_address(text))
    return text, server.get("port", 53)


def add_ddns_domain(cfg: dict, direction: str, name: str, key_name: str | None, servers: list[tuple[str, int]]):
    """Insert a new domain, or replace an existing one matched by name —
    same upsert shape as kea_config_edit.upsert_class4. `servers` is a
    list of (ip, port) pairs. Returns (new_cfg, "ok"). (Q291, E16) A domain
    that is there keeps what the form has no field for (`user-context`), and
    so does each of its servers that is posted again (a server may carry a
    `key-name` of its own)."""
    cfg = copy.deepcopy(cfg)
    domains = _domains_of(cfg, direction)
    entry: dict = {
        "name": name,
        "dns-servers": [{"ip-address": ip, "port": port} for ip, port in servers],
    }
    if key_name:
        entry["key-name"] = key_name
    idx = _find_domain(domains, name)
    if idx is not None:
        held = domains[idx]
        before = {_server_of(s): s for s in held.get("dns-servers") or [] if isinstance(s, dict)}
        entry["dns-servers"] = [before.get(_server_of(s), s) for s in entry["dns-servers"]]
        domains[idx] = {**entry, **{k: v for k, v in held.items() if k not in ("name", "dns-servers", "key-name")}}
    else:
        domains.append(entry)
    return cfg, "ok"


def remove_ddns_domain(cfg: dict, direction: str, name: str):
    """Returns (new_cfg, "ok"|"notfound")."""
    cfg = copy.deepcopy(cfg)
    domains = _domains_of(cfg, direction)
    idx = _find_domain(domains, name)
    if idx is None:
        return cfg, "notfound"
    domains.pop(idx)
    return cfg, "ok"


def _tsig_keys_of(cfg: dict) -> list:
    return cfg.setdefault("DhcpDdns", {}).setdefault("tsig-keys", [])


def _find_tsig_key(keys: list, name: str):
    return next((i for i, k in enumerate(keys) if isinstance(k, dict) and k.get("name") == name), None)


def set_tsig_key(cfg: dict, name: str, algorithm: str, secret: str):
    """Create (or fully replace) a TSIG key. There is no partial update —
    the secret is write-only and never re-displayed, so an "edit" that
    didn't also re-supply the secret would have nothing sensible to keep
    it as; the UI only ever offers Add + Remove, matching this. Returns
    (new_cfg, "ok"). (Q291, E16) A key of that name that is there keeps what
    the form has no field for (`user-context`). `secret-file` goes, since the
    secret given takes its place, and so does `digest-bits` when the
    algorithm changes, whose length it was."""
    cfg = copy.deepcopy(cfg)
    keys = _tsig_keys_of(cfg)
    entry = {"name": name, "algorithm": algorithm, "secret": secret}
    idx = _find_tsig_key(keys, name)
    if idx is not None:
        held = keys[idx]
        replaced = ["name", "algorithm", "secret", "secret-file"]
        if str(held.get("algorithm", "")).lower() != algorithm.lower():
            replaced.append("digest-bits")
        keys[idx] = {**entry, **{k: v for k, v in held.items() if k not in replaced}}
    else:
        keys.append(entry)
    return cfg, "ok"


def _key_is_referenced(cfg: dict, key_name: str) -> bool:
    for direction in ("forward", "reverse"):
        for d in _domains_of(cfg, direction):
            if isinstance(d, dict) and d.get("key-name") == key_name:
                return True
    return False


def remove_tsig_key(cfg: dict, name: str):
    """Returns (new_cfg, "ok"|"notfound"|"referenced") — refused while
    any forward or reverse domain still names this key, mirroring how
    kea_config_edit refuses to delete a client class still attached
    somewhere."""
    cfg = copy.deepcopy(cfg)
    if _key_is_referenced(cfg, name):
        return cfg, "referenced"
    keys = _tsig_keys_of(cfg)
    idx = _find_tsig_key(keys, name)
    if idx is None:
        return cfg, "notfound"
    keys.pop(idx)
    return cfg, "ok"


def suggest_reverse_zone(cidr: str) -> str | None:
    """The reverse zone name for a CIDR that maps onto a single reverse zone.
    IPv4: the in-addr.arpa. zone of a classful /8, /16, or /24 - the only prefix
    lengths that map onto a single zone without RFC 2317 classless delegation;
    None for any other IPv4 length, so the caller can hint the operator to name
    a classless /25-/30 zone by hand (out of scope here). (Q281) IPv6: the
    ip6.arpa. zone of a prefix whose length is a multiple of 4 (a nibble boundary,
    the only lengths a reverse zone can be cut at: /32, /48, /56, /64 and so on),
    None for any other length. Unparsable input is None; (Q282, C10) so is a prefix
    with a zone id (`fe80::%eth0/64`): a reverse zone has no interface in it."""
    text = (cidr or "").strip()
    if "%" in text:
        return None
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None
    if net.version == 6:
        if net.prefixlen % 4:
            return None
        nibbles = net.network_address.exploded.replace(":", "")[: net.prefixlen // 4]
        return ".".join(reversed(nibbles)) + (".ip6.arpa." if nibbles else "ip6.arpa.")
    octets = str(net.network_address).split(".")
    if net.prefixlen == 24:
        return f"{octets[2]}.{octets[1]}.{octets[0]}.in-addr.arpa."
    if net.prefixlen == 16:
        return f"{octets[1]}.{octets[0]}.in-addr.arpa."
    if net.prefixlen == 8:
        return f"{octets[0]}.in-addr.arpa."
    return None


# ── hostname-char-set in Kea's dialect (Q282, C8) ────────────────────────────

#: the constructs Kea refuses in a `hostname-char-set` at the subnet level, named so that "<name> is not supported" reads as a sentence. The rule is `pass/q282/s1/FACTS.md` part B
#: (B4, B7) and its records: `pass/q282/s1/out/<version>/B6.jsonl`, `B4.jsonl`, `B2x6.jsonl`, `B2x4.jsonl`, `B4x6.jsonl`, `B4x4.jsonl`, 3.0.5, 3.2.1 and 3.3.4 alike, both families
#: (`tests/vectors/q282_hostname_char_set.json` holds every one).
HCS_GROUP_EXTENSION = (
    "a group that starts with (?"  # (?i) (?P<x>a) (?:a) (?=a) (?!a) (?>a) (?#x) (?<n>a): the ? has nothing to repeat
)
HCS_LEADING_REPEAT = "a repetition operator with nothing before it"  # *a ?a +a a|*b ^* $* {1}a
HCS_BAD_BRACE = "a brace that is not a repeat count such as {2} or {2,3}"  # a{ a{2 a{x} a{,3} a{ 1} \p{L}
HCS_REVERSED_BOUND = "a repeat count whose minimum is above its maximum"  # a{3,2}
HCS_COUNT_TOO_BIG = "a repeat count that is too large"  # a{100000} a{2,65535} (a){24999} ((a{255}){255}){255}
HCS_WIDE_CHARACTER = "a character above U+00FF, which Kea cannot hold"  # € Ā
HCS_OPEN_PAREN = "an opening parenthesis with no closing one"
HCS_CLOSE_PAREN = "a closing parenthesis with no opening one"
HCS_UNCLOSED_BRACKET = "a bracket expression that is never closed"  # [a- [^] [[:alpha:]
HCS_REVERSED_RANGE = "a range whose start is after its end"  # [z-a]
HCS_RANGE_AFTER_RANGE = "a range that starts right after a range or a class"  # [a-z-9] [a-b-c] [[:alpha:]-z]
HCS_RANGE_END_ELEMENT = "a range that ends at a class or a collating element"  # [a-[:alpha:]] [a-[.z.]]
HCS_UNKNOWN_CLASS = "a character class name Kea does not know"  # [[:nosuch:]] [[:word:]] [[:l:]]
HCS_COLLATING_ELEMENT = "a collating element Kea does not know"  # [.-.] [.].] [.^.] [.zz.]
HCS_TRAILING_BACKSLASH = "a backslash at the end"

_POSIX_CLASSES = frozenset(
    {"alnum", "alpha", "blank", "cntrl", "digit", "graph", "lower", "print", "punct", "space", "upper", "xdigit"}
)
#: the names a `[.name.]` or `[=name=]` element may carry beside one ASCII letter: ONLY names a real Kea was MEASURED taking (kea-dhcp4 and kea-dhcp6, 3.0.5, 3.2.1 and 3.3.4, one answer for all six).
#: No name is guessed (Q283, E3): `hyphen-minus`, `full-stop`, `solidus`, `reverse-solidus`, `circumflex-accent`, `low-line`, `left-brace` and `right-brace` were in the guess of Q282 and Kea REFUSES them;
#: the records are in `tests/vectors/q282_hostname_char_set.json`.
_COLLATING_NAMES = frozenset(
    [
        "ACK",
        "CAN",
        "DC1",
        "DC2",
        "DC3",
        "DC4",
        "DEL",
        "DLE",
        "EM",
        "ENQ",
        "EOT",
        "ESC",
        "ETB",
        "ETX",
        "IS1",
        "IS2",
        "IS3",
        "IS4",
        "NAK",
        "NUL",
        "SI",
        "SO",
        "SOH",
        "STX",
        "SUB",
        "SYN",
        "alert",
        "ampersand",
        "apostrophe",
        "asterisk",
        "backslash",
        "backspace",
        "carriage-return",
        "circumflex",
        "colon",
        "comma",
        "commercial-at",
        "dollar-sign",
        "eight",
        "equals-sign",
        "exclamation-mark",
        "five",
        "form-feed",
        "four",
        "grave-accent",
        "greater-than-sign",
        "hyphen",
        "left-curly-bracket",
        "left-parenthesis",
        "left-square-bracket",
        "less-than-sign",
        "newline",
        "nine",
        "number-sign",
        "one",
        "percent-sign",
        "period",
        "plus-sign",
        "question-mark",
        "quotation-mark",
        "right-curly-bracket",
        "right-parenthesis",
        "right-square-bracket",
        "semicolon",
        "seven",
        "six",
        "slash",
        "space",
        "tab",
        "three",
        "tilde",
        "two",
        "underscore",
        "vertical-line",
        "vertical-tab",
        "zero",
    ]
)
#: the three one-letter names Kea takes beside the twelve (records `[[:d:]]`, `[[:s:]]`, `[[:w:]]`), and Kea takes the names in any case (`[[:ALPHA:]]`, `[[:AlPhA:]]`)
_EXTRA_CLASSES = frozenset({"d", "s", "w"})
_DIGITS = "0123456789"
#: (Q283, E3) libstdc++ builds one state for each thing a pattern can match and refuses a pattern whose automaton passes about 100,000 states. A repeat of `n` copies is `n` times its atom; `{n,m}` is `n`
#: copies and `2` states for each copy beyond them; a group is its inside and three states; a `|` is one. The records fit it: `a{99989}`, `[ab]{99990}`, `(a){16384}`, `(ab){16384}`, `(a{255}){255}`,
#: `(a{300}){300}`, `a{1,45000}` and `a{70000,}` are taken; `a{99998}`, `a{1,49999}`, `(a){24999}`, `(ab){20000}`, `((a{255}){255}){255}`, `a{99999,}` and `a{100000}` are refused. A pattern whose estimate is
#: above `_STATES_REFUSED_ABOVE` is refused (the numbers between the last taken and the first refused are never measured: refused, as a gap should be).
_STATES_REFUSED_ABOVE = 99990
#: a count that is not a plausible number of anything is refused before it can overflow a reader's patience
_COUNT_DIGITS_MAX = 12


def _count_of(p: str, i: int):
    """`p[i]` is `{` after an atom: `(problem, (lo, hi), index after the closing brace)`; `hi` is None for `{n,}`, and the problem is "" for `{n}`, `{n,}` and `{n,m}` (ASCII digits, no blank, `m` not below `n`)."""
    n = len(p)
    j = k = i + 1
    while k < n and p[k] in _DIGITS:
        k += 1
    if k == j:
        return HCS_BAD_BRACE, None, n
    lo = int(p[j:k][:_COUNT_DIGITS_MAX]) if k - j <= _COUNT_DIGITS_MAX else 10**_COUNT_DIGITS_MAX
    hi = lo
    if k < n and p[k] == ",":
        k += 1
        m = k
        while k < n and p[k] in _DIGITS:
            k += 1
        hi = (int(p[m:k]) if k - m <= _COUNT_DIGITS_MAX else 10**_COUNT_DIGITS_MAX) if k > m else None
    if k >= n or p[k] != "}":
        return HCS_BAD_BRACE, None, n
    if hi is not None and hi < lo:
        return HCS_REVERSED_BOUND, None, n
    return "", (lo, hi), k + 1


def _repeated(cost: int, bounds) -> int:
    """The states of an atom that costs `cost`, repeated as `bounds` (`(lo, hi)`, `hi` None for `{n,}`) says."""
    lo, hi = bounds
    return cost * (lo + 2) if hi is None else cost * (lo + 2 * (hi - lo))


def _byte_of(ch: str) -> int:
    """The value Kea compares a character by in a range: its byte as a SIGNED char (`[é-z]` is a range, `[z-é]` is not: Kea holds `é` as the one byte 0xE9, which is below `z`)."""
    code = ord(ch)
    return code - 256 if 128 <= code <= 255 else code


def _bracket_problem(p: str, i: int):
    """`(problem, index after the closing bracket)` of the bracket expression that starts at `p[i]`: problem is "" when it is well formed. A `]` first (after `^`) is a letter, a `-`
    first or last is a letter, a range needs its end not below its start and may not start right after a range or a `[:name:]` class, `[:name:]` takes the twelve names (any case) and `d`,
    `s`, `w`, and a `[.x.]` or `[=x=]` element is taken (Kea refuses `[.-.]`). Every clause is a record of the vector file."""
    n = len(p)
    j = i + 1
    if j < n and p[j] == "^":
        j += 1
    first = True
    prev = None  # the last single character, where a range may start
    blocked = False  # the last thing was a range or a class: a `-` after it that is not last is refused
    while j < n:
        c = p[j]
        if c == "]" and not first:
            return "", j + 1
        first = False
        if c == "[" and j + 1 < n and p[j + 1] in ":.=":
            kind = p[j + 1]
            end = p.find(kind + "]", j + 2)
            if end == -1:
                return HCS_UNCLOSED_BRACKET, n
            name = p[j + 2 : end]
            if kind == ":":
                if name.lower() not in _POSIX_CLASSES and name.lower() not in _EXTRA_CLASSES:
                    return HCS_UNKNOWN_CLASS, n
                prev, blocked = None, True
            else:
                # (Q283, E3) `[.x.]` and `[=x=]` take the same: ONE ASCII letter (the records: all fifty-two are taken and no digit, no sign, no other byte is) or a name of `_COLLATING_NAMES`; an empty
                # name and a name of two characters that is no name (`[[..]]`, `[[==]]`, `[[=ab=]]`) are refused
                if len(name) == 1:
                    taken = name.isascii() and name.isalpha()
                else:
                    taken = name in _COLLATING_NAMES
                if not taken:
                    return HCS_COLLATING_ELEMENT, n
                if kind == ".":
                    prev, blocked = (name if len(name) == 1 else None), False
                else:  # `[=a=]`: taken, but a range may not start at it (`[[=a=]-z]` is refused)
                    prev, blocked = None, True
            j = end + 2
            continue
        if c == "-" and j + 1 < n and p[j + 1] != "]":
            if blocked:
                return HCS_RANGE_AFTER_RANGE, n
            if prev is None:
                prev = c  # a `-` first in the set is a plain letter
                j += 1
                continue
            hi = p[j + 1]
            if hi == "[" and p[j + 2 : j + 3] in (":", ".", "="):
                return HCS_RANGE_END_ELEMENT, n
            if _byte_of(hi) < _byte_of(prev):
                return HCS_REVERSED_RANGE, n
            j += 2
            prev, blocked = None, True
            continue
        prev, blocked = c, False
        j += 1
    return HCS_UNCLOSED_BRACKET, n


def hostname_char_set_problem(pattern: str) -> str:
    """(Q282, C8) "" when Kea takes `pattern` as a `hostname-char-set`, else the NAME of the construct it refuses (the `HCS_*` constants). Kea's regular expressions are POSIX
    extended ones, not Python's (`pass/q282/s1/FACTS.md` part B): a backslash makes the next character a plain letter (`\\d` is the letter d), a repeat sign (`*`, `+`, `?` or a
    count) needs an atom right before it (so every `(?` group, `*a`, `a|*b` and `^*` are refused), stacked repeat signs are taken (`a*?`, `a*+`), parentheses balance, a count is
    `{n}`, `{n,}` or `{n,m}`, a bracket expression closes. Written as a scan of the characters, with no regular expression engine deciding: Python's `re` accepts `(?i)` and refuses
    `a*+` (3.10), which is the other way round. The rule refuses what a record shows Kea refusing and, for a collating name nobody measured, what no record shows it taking (Q283: a name is taken only if Kea was seen taking it), and Kea's own `-t` judges a
    subnet-level pattern (at the global level Kea loads one it cannot use, which is why this check exists)."""
    p = pattern or ""
    n = len(p)
    i = 0
    depth = 0
    atom = False  # an atom stands right before this position
    after_open = False  # the last token was a `(`
    states = [0]  # (Q283, E3) the estimate of the automaton's states, one entry for each open group
    last = 0  # the states of the atom right before this position, where a repeat multiplies them
    while i < n:
        c = p[i]
        opened, after_open = after_open, False
        if c == "\\":
            if i + 1 >= n:
                return HCS_TRAILING_BACKSLASH
            atom = True
            states[-1] += 1
            last = 1
            i += 2
        elif c == "[":
            problem, i = _bracket_problem(p, i)
            if problem:
                return problem
            atom = True
            states[-1] += 1
            last = 1
        elif c == "(":
            depth += 1
            atom = False
            after_open = True
            states.append(0)
            i += 1
        elif c == ")":
            if depth == 0:
                return HCS_CLOSE_PAREN
            depth -= 1
            atom = True
            last = states.pop() + 3
            states[-1] += last
            i += 1
        elif c in "*+?":
            if not atom:
                return HCS_GROUP_EXTENSION if (c == "?" and opened) else HCS_LEADING_REPEAT
            states[-1] += 2
            i += 1  # stacked repeat signs are taken
        elif c == "{":
            if not atom:
                return HCS_LEADING_REPEAT
            problem, bounds, i = _count_of(p, i)
            if problem:
                return problem
            more = _repeated(last, bounds)
            states[-1] += more - last
            last = (
                more + 3
            )  # a count after a count repeats a sub-automaton of its own, as a group does (`a{1,2}{30000}` is refused, records)
            if states[-1] > _STATES_REFUSED_ABOVE:
                return HCS_COUNT_TOO_BIG
        elif c in "|^$":
            atom = False
            states[-1] += 1
            i += 1
        else:
            atom = True
            states[-1] += 1
            last = 1
            i += 1
    if depth:
        return HCS_OPEN_PAREN
    if sum(states) > _STATES_REFUSED_ABOVE:
        return HCS_COUNT_TOO_BIG
    # (Q283, E3) Kea holds one byte for a character: `€`, `Ā` and every character above U+00FF are refused wherever they stand (a pattern refused for another reason says that reason)
    return HCS_WIDE_CHARACTER if any(ord(ch) > 0xFF for ch in p) else ""


# ── what Kea reads as a letter (Q282, C8) ────────────────────────────────────

#: Kea reads `\d`, `\w` and `\s` as the letters d, w and s, not as classes (`B6-subnet-digit`, `-word`, `-space` and the wire, FACTS B1)
PERL_CLASS_HINT = "Kea reads \\d, \\w and \\s as the letters d, w and s. Use [0-9], [A-Za-z0-9_] or a space."


def holds_perl_class(pattern: str) -> bool:
    """(Q282, C8) True when `pattern` holds `\\d`, `\\w` or `\\s`: a backslash (that is not the second of a pair) followed by d, w or s. `\\\\d` is a backslash and a d and is not one."""
    p = pattern or ""
    i = 0
    while i < len(p):
        if p[i] == "\\":
            if p[i + 1 : i + 2] in ("d", "w", "s"):
                return True
            i += 2
        else:
            i += 1
    return False

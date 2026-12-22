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

import copy
import ipaddress

TSIG_ALGORITHMS = ("hmac-md5", "hmac-sha1", "hmac-sha224", "hmac-sha256", "hmac-sha384", "hmac-sha512")


def _domains_of(cfg: dict, direction: str) -> list:
    """direction ∈ "forward" | "reverse"."""
    return cfg.setdefault("DhcpDdns", {}).setdefault(f"{direction}-ddns", {}).setdefault("ddns-domains", [])


def _find_domain(domains: list, name: str):
    return next((i for i, d in enumerate(domains) if isinstance(d, dict) and d.get("name") == name), None)


def add_ddns_domain(cfg: dict, direction: str, name: str, key_name: str | None, servers: list[tuple[str, int]]):
    """Insert a new domain, or replace an existing one matched by name —
    same upsert shape as kea_config_edit.upsert_class4. `servers` is a
    list of (ip, port) pairs. Returns (new_cfg, "ok")."""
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
        domains[idx] = entry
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
    (new_cfg, "ok")."""
    cfg = copy.deepcopy(cfg)
    keys = _tsig_keys_of(cfg)
    entry = {"name": name, "algorithm": algorithm, "secret": secret}
    idx = _find_tsig_key(keys, name)
    if idx is not None:
        keys[idx] = entry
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
HCS_COUNT_TOO_BIG = "a repeat count that is too large"  # a{100000} a{2,65535}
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
#: the names a `[.name.]` element may carry beside one letter or digit (POSIX's portable collating names; the records: `[[.space.]]` and `[[.hyphen.]]` are taken, `[[.zz.]]` is refused)
_COLLATING_NAMES = frozenset(
    [
        "NUL",
        "tab",
        "newline",
        "vertical-tab",
        "form-feed",
        "carriage-return",
        "space",
        "exclamation-mark",
        "quotation-mark",
        "number-sign",
        "dollar-sign",
        "percent-sign",
        "ampersand",
        "apostrophe",
        "left-parenthesis",
        "right-parenthesis",
        "asterisk",
        "plus-sign",
        "comma",
        "hyphen",
        "hyphen-minus",
        "period",
        "full-stop",
        "slash",
        "solidus",
        "zero",
        "one",
        "two",
        "three",
        "four",
        "five",
        "six",
        "seven",
        "eight",
        "nine",
        "colon",
        "semicolon",
        "less-than-sign",
        "equals-sign",
        "greater-than-sign",
        "question-mark",
        "commercial-at",
        "left-square-bracket",
        "backslash",
        "reverse-solidus",
        "right-square-bracket",
        "circumflex",
        "circumflex-accent",
        "underscore",
        "low-line",
        "grave-accent",
        "left-brace",
        "left-curly-bracket",
        "vertical-line",
        "right-brace",
        "right-curly-bracket",
        "tilde",
        "DEL",
    ]
)
#: the three one-letter names Kea takes beside the twelve (records `[[:d:]]`, `[[:s:]]`, `[[:w:]]`), and Kea takes the names in any case (`[[:ALPHA:]]`, `[[:AlPhA:]]`)
_EXTRA_CLASSES = frozenset({"d", "s", "w"})
_DIGITS = "0123456789"
#: a count this large, or a range of counts with a top this large (and above its bottom), is refused by Kea; the records: `a{100000}`, `a{1,100000}`, `a{2147483647}` and
#: `a{2,65535}`, `a{2,65536}`, `a{0,65536}` are refused, `a{65535}`, `a{65536}`, `a{65537}`, `a{65536,}`, `a{65536,65536}` and `a{2,32768}` are taken
_COUNT_REFUSED_FROM = 100000
_RANGE_TOP_REFUSED_FROM = 65535


def _count_problem(p: str, i: int):
    """`p[i]` is `{` after an atom: `(problem, index after the closing brace)`; problem is "" for `{n}`, `{n,}` and `{n,m}` (ASCII digits, no blank, `m` not below `n`) whose numbers Kea takes."""
    n = len(p)
    j = k = i + 1
    while k < n and p[k] in _DIGITS:
        k += 1
    if k == j:
        return HCS_BAD_BRACE, n
    lo = int(p[j:k])
    hi = lo
    if k < n and p[k] == ",":
        k += 1
        m = k
        while k < n and p[k] in _DIGITS:
            k += 1
        hi = int(p[m:k]) if k > m else None
    if k >= n or p[k] != "}":
        return HCS_BAD_BRACE, n
    if hi is not None and hi < lo:
        return HCS_REVERSED_BOUND, n
    if lo >= _COUNT_REFUSED_FROM or (hi is not None and hi >= _COUNT_REFUSED_FROM):
        return HCS_COUNT_TOO_BIG, n
    if hi is not None and hi != lo and hi >= _RANGE_TOP_REFUSED_FROM:
        return HCS_COUNT_TOO_BIG, n
    return "", k + 1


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
            elif kind == ".":
                if (len(name) == 1 and name in "-]^") or (len(name) > 1 and name not in _COLLATING_NAMES):
                    return HCS_COLLATING_ELEMENT, n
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
            if hi < prev:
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
    `a*+` (3.10), which is the other way round. The rule refuses only what a record shows Kea refusing: a construct nobody measured is taken, and Kea's own `-t` judges a
    subnet-level pattern (at the global level Kea loads one it cannot use, which is why this check exists)."""
    p = pattern or ""
    n = len(p)
    i = 0
    depth = 0
    atom = False  # an atom stands right before this position
    after_open = False  # the last token was a `(`
    while i < n:
        c = p[i]
        opened, after_open = after_open, False
        if c == "\\":
            if i + 1 >= n:
                return HCS_TRAILING_BACKSLASH
            atom = True
            i += 2
        elif c == "[":
            problem, i = _bracket_problem(p, i)
            if problem:
                return problem
            atom = True
        elif c == "(":
            depth += 1
            atom = False
            after_open = True
            i += 1
        elif c == ")":
            if depth == 0:
                return HCS_CLOSE_PAREN
            depth -= 1
            atom = True
            i += 1
        elif c in "*+?":
            if not atom:
                return HCS_GROUP_EXTENSION if (c == "?" and opened) else HCS_LEADING_REPEAT
            i += 1  # stacked repeat signs are taken
        elif c == "{":
            if not atom:
                return HCS_LEADING_REPEAT
            problem, i = _count_problem(p, i)
            if problem:
                return problem
        elif c in "|^$":
            atom = False
            i += 1
        else:
            atom = True
            i += 1
    return HCS_OPEN_PAREN if depth else ""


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

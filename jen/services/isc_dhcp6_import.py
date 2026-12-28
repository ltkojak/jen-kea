"""
jen/services/isc_dhcp6_import.py
────────────────────────────────
(Q285, 7.4.0) Read an ISC `dhcpd6.conf` (the file `dhcpd -6` runs on) into a `dhcp6_import.Plan6`, so the import wizard takes it the
way it takes a `dhcpd.conf`.

The tokenizer and the statement tree are the IPv4 importer's (`isc_dhcp_import.tokenize`, `parse_statements`): the two files are one
grammar. `_Interp6` reads the DHCPv6 subset Jen can say in kea-dhcp6; everything outside it is a line of `Plan6.warnings` with its
source line. Nothing is dropped without a line and nothing is guessed.

What maps where:
  `subnet6 P/len { ... }`            -> Scope6
  `range6 A B;` / `range6 P/len;`    -> an address pool each (`range6 ... temporary` is NOT carried: Kea has no temporary pools)
  `prefix6 A B /len;`                -> prefix-delegation pools (the fewest blocks that hold the range)
  `pool6 { ... }`                    -> its ranges and prefixes, guarded by its `allow` / `deny members of "C"`
  `default-lease-time`               -> the valid lifetime
  `preferred-lifetime`               -> the preferred lifetime (dhcpd's own default, 5/8 of the valid one, when the file has none)
  `max-lease-time`                   -> `max-valid-lifetime`
  `option dhcp-renewal-time` / `option dhcp-rebinding-time` (T1 and T2 to `dhcpd -6`) -> `renew-timer` / `rebind-timer`
  `option dhcp6.<name> ...`          -> option-data, for the options the IPv6 Options page knows (`dhcp_options.V6_OPTIONS`)
  `shared-network N { ... }`         -> a shared network
  `host H { host-identifier option dhcp6.client-id D; | hardware ethernet M; fixed-address6 A; fixed-prefix6 P/len; }`
                                     -> Reservation6, placed in the subnet that holds its address (or delegates its prefix)
  `class "C" { match if ...; }`      -> Class6, for a match on `option dhcp6.client-id` (whole, or a leading part)
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from jen.services import auth as _auth
from jen.services import dhcp6_import as _d6
from jen.services import dhcp_options as _opts
from jen.services import isc_dhcp_import as _isc
from jen.services import win_dhcp_import as _win
from jen.services.dhcp6_import import Class6, PdPool6, Plan6, Pool6, Reservation6, Scope6
from jen.services.text import is_whole as _is_whole

#: dhcpd's own defaults for DHCPv6 (`DEFAULT_DEFAULT_LEASE_TIME`; the preferred lifetime is 5/8 of the valid one, server/dhcpv6.c)
DHCPD6_DEFAULT_VALID_SECONDS = 43200

# `option dhcp6.<name>` as dhcpd spells it -> the code of the same option in Jen's IPv6 option table. A name that is not here, or
# whose code the table does not hold, is a note: never a guess at the layout of its value.
_DHCPD6_OPTION_CODES = {
    "preference": 7,
    "unicast": 12,
    "sip-servers-names": 21,
    "sip-servers-addresses": 22,
    "name-servers": 23,
    "domain-search": 24,
    "nis-servers": 27,
    "nisp-servers": 28,
    "nis-domain-name": 29,
    "nisp-domain-name": 30,
    "sntp-servers": 31,
    "info-refresh-time": 32,
    "new-posix-timezone": 41,
    "new-tzdb-timezone": 42,
    "bootfile-url": 59,
    "aftr-name": 64,
    "v6-captive-portal": 103,
}


#: server tuning statements of `dhcpd -6` with no Kea equivalent: named once, in one line, as the IPv4 importer names its own
_QUIET6 = frozenset({"dhcpv6-lease-file-name", "dhcpv6-pid-file-name", "dhcpv6-set-tee-times", "dhcp-cache-threshold"})

#: the two DHCPv4 option names `dhcpd -6` reads as T1 and T2 (the sample ISC ships sets both: "T1, the delay before Renew")
_TIMER_OPTIONS = {"dhcp-renewal-time": "renew", "dhcp-rebinding-time": "rebind"}

#: (Q288, MB) the lifetimes a group may set, which a Kea reservation cannot hold
_LIFETIMES = ("default-lease-time", "preferred-lifetime", "max-lease-time")


def _timer_statement(st) -> str:
    """`option dhcp-renewal-time` (or rebinding) as written, else ""."""
    words = st.words()
    if st.kw == "option" and len(words) > 1 and words[1].lower() in _TIMER_OPTIONS:
        return f"option {words[1]}"
    return ""


def option_statement6(toks: list[_isc.Tok], context: str) -> tuple[tuple[int, str] | None, str | None]:
    """The tokens after `option` -> ((code, raw text), None) or (None, the note)."""
    if not toks:
        return None, f"{context}: empty option statement - ignored"
    line = toks[0].line
    name = toks[0].text.lower()
    texts = [t.text.lower() for t in toks]
    where = f"{context} (line {line})"
    if name == "space":
        return None, f"{where}: option space definitions are not supported - skipped"
    if "code" in texts and "=" in texts:
        return None, f"{where}: option definition `{name}` is not supported - its uses are skipped"
    if not name.startswith("dhcp6."):
        return (
            None,
            f"{where}: option `{name}` is not a DHCPv6 option (kea-dhcp6 sends the dhcp6 options only) - not imported",
        )
    short = name[len("dhcp6.") :]
    if short == "rapid-commit":
        return None, (
            f"{where}: option dhcp6.rapid-commit is not imported - in Kea it is the subnet's own `rapid-commit` setting, "
            "set by hand in kea-dhcp6's configuration"
        )
    code = _DHCPD6_OPTION_CODES.get(short)
    if code is None or code not in _opts.V6_OPTIONS:
        return None, f"{where}: option `{name}` is not in Jen's IPv6 option table - not imported"
    value, problem = _isc.option_value(toks[1:])
    if problem:
        return None, f"{where}: option `{name}`: {problem}"
    return (code, value), None


def _comparison_to_rule6(toks: list[_isc.Tok]) -> tuple[dict | None, str | None]:
    """One `lhs = rhs` of a DHCPv6 class -> (a `kea_classes.FIELDS6` rule, None) or (None, reason). Read: a match on the client's
    DUID, whole (`option dhcp6.client-id = 00:01:...`) or its leading bytes (`substring(option dhcp6.client-id, 0, n) = ...`)."""
    sides = _isc._split_top(toks, {"="})
    if len(sides) != 2 or not sides[0] or not sides[1]:
        return None, "only `lhs = rhs` comparisons are supported"
    lhs, rhs = sides
    if len(rhs) != 1:
        return None, "the right-hand side must be a single string or hex value"
    value_tok = rhs[0]
    length: int | None = None
    subject = lhs
    if lhs[0].text.lower() == "substring" and len(lhs) >= 4 and lhs[1].text == "(" and lhs[-1].text == ")":
        inner = _isc._split_top(lhs[2:-1], {","})
        if len(inner) != 3 or len(inner[1]) != 1 or len(inner[2]) != 1:
            return None, "substring() needs exactly (what, offset, length)"
        try:
            offset, length = int(inner[1][0].text), int(inner[2][0].text)
        except ValueError:
            return None, "substring() offset and length must be numbers"
        if offset != 0:
            return None, "substring() must start at offset 0"
        subject = inner[0]
    words = [t.text.lower() for t in subject]
    if words != ["option", "dhcp6.client-id"]:
        return None, (
            f"a match on `{' '.join(t.text for t in subject)}` is not one Jen reads for DHCPv6 "
            "(it reads a match on option dhcp6.client-id)"
        )
    if value_tok.quoted:
        value = ":".join(f"{b:02x}" for b in value_tok.data())  # (Q286 JS) the bytes, escapes decoded
    elif _isc._HEX_WORD_RE.match(value_tok.text):
        value = _isc._hex_colon(value_tok.text)
    else:
        return None, "option dhcp6.client-id must be compared to a string or colon-hex value"
    if not value:
        return None, "option dhcp6.client-id is compared to nothing"
    if length is None:
        return {"field": "duid", "op": "equals", "value": value}, None
    if value.count(":") + 1 != length:
        return None, f"substring(..., 0, {length}) compared to a {value.count(':') + 1}-byte value never matches"
    return {"field": "duid", "op": "starts_with", "value": value}, None


@dataclass
class _Ctx6:
    """What a nested block inherits from the blocks around it."""

    options: dict[int, str] = field(default_factory=dict)
    valid: int | None = None
    preferred: int | None = None
    max_valid: int | None = None
    renew: int | None = None
    rebind: int | None = None
    group_options: dict[int, str] = field(default_factory=dict)
    in_group: bool = False

    def child(self) -> _Ctx6:
        return _Ctx6(
            dict(self.options),
            self.valid,
            self.preferred,
            self.max_valid,
            self.renew,
            self.rebind,
            dict(self.group_options),
            self.in_group,
        )


@dataclass
class _ClassDef6:
    cls: Class6
    source_name: str
    reason: str | None = None


@dataclass
class _Host6:
    reservation: Reservation6
    line: int
    label: str
    inside: Scope6 | None  # the subnet6 block it was declared in, when it was


class _Interp6:
    def __init__(self, comments: dict[int, str]):
        self.plan = Plan6(source="isc6")
        self.comments = comments
        self.classes: dict[str, _ClassDef6] = {}  # by the name the file gives
        self.hosts: list[_Host6] = []
        self.quiet: list[str] = []
        self.noted: set[str] = set()
        self.nets: dict[str, ipaddress.IPv6Network] = {}  # Scope6.key -> its network
        self.seen_nets: set[ipaddress.IPv6Network] = set()
        self.class_names: dict[str, str] = {}  # (Q286 JY) name in the file -> name in Kea
        self.network_names: dict[str, str] = {}
        self.guard_names: dict[tuple, str] = {}  # (negated, class names) -> the generated class's name
        self.generated: set[str] = set()

    # -- names ------------------------------------------------------------------
    def name_things(self, stmts: list[_isc.Stmt]) -> None:
        """(Q286 JY) A Kea name for every class and shared network the file declares, no two of them one, before anything is read."""
        classes: list[str] = []
        networks: list[str] = []
        todo = list(stmts)
        while todo:
            st = todo.pop(0)
            if st.kw == "class" and len(st.head) > 1:
                classes.append(st.head[1].text)
            elif st.kw == "shared-network" and st.body is not None:
                networks.append(st.head[1].text if len(st.head) > 1 else f"shared-{st.line}")
            todo[:0] = st.body or []
        self.class_names = _win.safe_names(classes, _auth.valid_class_name, _win._sanitize_class_name)
        self.network_names = _win.safe_names(networks, _auth.valid_shared_network_name, _win._sanitize_class_name)

    def _guard_name(self, chosen: list[Class6], negated: bool, context: str, line: int) -> str:
        """(Q286 JY) The name of the generated class of a guard: one for one guard, never another class's (a cut at 64 characters made two
        one, and a file may have a `not_a` of its own)."""
        names = tuple(c.name for c in chosen)
        if (negated, names) not in self.guard_names:
            base = "_or_".join(names)
            wanted = _win._sanitize_class_name(("not_" + base) if negated else base)
            taken = set(self.class_names.values()) | set(self.guard_names.values())
            self.guard_names[negated, names] = name = _win.unique_name(wanted, taken)
            if name != wanted:
                self.warn(
                    f"{context} (line {line}): the class made for {'not ' if negated else ''}{' or '.join(names)} is named "
                    f"{name!r} - {wanted!r} is another class's name"
                )
        return self.guard_names[negated, names]

    # -- notes ----------------------------------------------------------------
    def warn(self, msg: str) -> None:
        self.plan.warnings.append(msg)

    def note_once(self, key: str, msg: str) -> None:
        if key not in self.noted:
            self.noted.add(key)
            self.warn(msg)

    def _int(self, toks: list[_isc.Tok], what: str, line: int) -> int | None:
        """The number after the first token, or None with a note."""
        try:
            return int(toks[1].text)
        except (IndexError, ValueError):
            self.warn(f"line {line}: {what} needs a number - ignored")
            return None

    def group_leftovers(self, st: _isc.Stmt) -> None:
        """(Q288, MB; IMPORT6-003) A line for a lifetime or a timer a group {} set that nothing it holds takes: a Kea reservation has none."""
        hosts, subnets = _isc._holds(st.body, "host"), _isc._holds(st.body, "subnet6")
        for own in st.body:
            what = own.kw if own.kw in _LIFETIMES else _timer_statement(own)
            if not what:
                continue
            if hosts:
                self.warn(
                    f"line {own.line}: the group's {what} is not imported for its hosts - a Kea reservation has no lifetime"
                )
            elif not subnets:
                self.warn(f"line {own.line}: the group's {what} goes to nothing - it holds no subnet6")

    # -- what every level shares ----------------------------------------------
    def common(self, st: _isc.Stmt, ctx: _Ctx6, level: str) -> bool:
        """A statement that means the same at every level. True when it was one."""
        kw, line = st.kw, st.line
        words = st.words()
        if kw == "option" and len(words) > 1 and words[1].lower() in _TIMER_OPTIONS:
            setattr(ctx, _TIMER_OPTIONS[words[1].lower()], self._int(st.head[1:], f"option {words[1]}", line))
        elif kw == "option":
            parsed, note = option_statement6(st.head[1:], level)
            if note:
                self.warn(note)
            elif level == "global":
                self.plan.server_options[parsed[0]] = parsed[1]
            else:
                ctx.options[parsed[0]] = parsed[1]
                if ctx.in_group:
                    ctx.group_options[parsed[0]] = parsed[1]
        elif kw == "default-lease-time":
            ctx.valid = self._int(st.head, "default-lease-time", line)
        elif kw == "preferred-lifetime":
            ctx.preferred = self._int(st.head, "preferred-lifetime", line)
        elif kw == "max-lease-time":
            ctx.max_valid = self._int(st.head, "max-lease-time", line)
        elif kw == "authoritative":
            pass  # Kea always answers for the subnets it has
        elif kw == "not" and len(words) > 1 and words[1].lower() == "authoritative":
            self.note_once(
                "not-authoritative", f"line {line}: `not authoritative` has no Kea equivalent - not imported"
            )
        elif kw in _isc._DDNS_DIRECTIVES:
            self.note_once(
                "ddns",
                f"line {line}: DDNS settings (`{kw}` and the ones beside it) are not imported - set dynamic DNS for "
                "kea-dhcp6 on Jen's DDNS page",
            )
        elif kw in ("if", "elsif", "else"):
            self.note_once(
                "if",
                f"line {line}: conditional (`if` / `elsif` / `else`) blocks are not imported - say them as Kea client "
                "classes after the import",
            )
        elif kw == "include":
            self.warn(
                f"line {line}: include {words[1] if len(words) > 1 else ''!r} is not followed - upload one merged file"
            )
        elif kw in ("omapi-port", "omapi-key"):
            self.note_once("omapi", f"line {line}: OMAPI is not imported - Jen talks to Kea through its own API")
        elif kw == "failover":
            self.warn(f"line {line}: failover is not imported - Kea's equivalent is the HA hook")
        elif kw in ("next-server", "filename", "use-host-decl-names", "server-identifier"):
            self.note_once(kw, f"line {line}: `{kw}` is a DHCPv4 setting - not imported")
        elif kw in _QUIET6 or kw in _isc._QUIET_DIRECTIVES:
            self.quiet.append(f"{kw} (line {line})")
        elif kw in ("allow", "deny", "ignore"):
            target = " ".join(w.lower() for w in words[1:])
            if target.startswith("members of"):
                self.warn(
                    f"line {line}: `{kw} members of` outside a pool6 - Kea guards a pool by a class; ignored here"
                )
            elif target in ("unknown-clients", "unknown clients") and kw == "deny":
                self.note_once(
                    "deny-unknown",
                    f"line {line}: `deny unknown-clients` is not imported - in Kea, guard the pool with the built-in "
                    "KNOWN class after the import",
                )
            else:
                self.note_once(f"{kw} {target}", f"line {line}: `{kw} {target}` is not imported")
        else:
            return False
        return True

    # -- the levels above a subnet ----------------------------------------------
    def walk(self, stmts: list[_isc.Stmt], ctx: _Ctx6, network: str | None, level: str) -> None:
        for st in _isc.settings_first(stmts):
            kw, line = st.kw, st.line
            words = st.words()
            if kw == "subnet6":
                self.handle_subnet6(st, ctx, network)
            elif kw == "subnet":
                self.warn(
                    f"line {line}: `subnet ... netmask` is an IPv4 subnet - not imported here (Import from ISC DHCP "
                    "takes a dhcpd.conf)"
                )
            elif kw == "shared-network":
                if st.body is None:
                    self.warn(f"line {line}: shared-network without a block - ignored")
                    continue
                name = words[1] if len(words) > 1 else f"shared-{line}"
                safe = self.network_names[name]
                if safe != name:
                    self.warn(f"line {line}: shared network {name!r} renamed to {safe!r} for Kea")
                    name = safe
                self.plan.networks.setdefault(name, [])
                self.walk(st.body, ctx.child(), name, "shared-network")
            elif kw == "host":
                self.handle_host(st, ctx, None)
            elif kw == "class":
                self.handle_class(st)
            elif kw == "subclass":
                self.warn(f"line {line}: subclass is not imported - Kea has no subclass; write a class for each value")
            elif kw == "group":
                if st.body is None:
                    continue
                self.note_once(
                    "group",
                    f"line {line}: group blocks are flattened - their options go to what they contain, their lifetimes to "
                    "their subnets",
                )
                inner = ctx.child()
                inner.in_group = True
                self.walk(st.body, inner, network, "group")
                self.group_leftovers(st)
            elif kw in ("range6", "prefix6", "pool6"):
                self.warn(f"line {line}: `{kw}` outside a subnet6 - ignored")
            elif kw in ("range", "pool"):
                self.warn(f"line {line}: `{kw}` is a DHCPv4 statement - not imported")
            elif self.common(st, ctx, level):
                pass
            elif kw == "":
                self.warn(f"line {line}: a bare `{{ ... }}` block - ignored")
            else:
                self.warn(f"line {line}: `{kw}` is not recognized - not imported")

    # -- subnet6 ----------------------------------------------------------------
    def _name_for(self, line: int, prefix: str, network: str | None) -> str:
        comment = self.comments.get(line - 1, "").strip(" -:")
        if comment and len(comment) <= 64 and not comment.lower().startswith(("subnet", "range", "option", "prefix")):
            return comment
        return f"{network} {prefix}" if network else prefix

    def _range6(self, st: _isc.Stmt, net: ipaddress.IPv6Network, context: str) -> str | None:
        """The pool string of one `range6`, or None (a note is written)."""
        words = st.words()[1:]
        where = f"{context} (line {st.line})"
        if words and words[-1].lower() == "temporary":
            self.warn(
                f"{where}: `range6 {' '.join(words)}` is not imported - Kea has no pool of temporary addresses (IA_TA)"
            )
            return None
        if len(words) == 1 and "/" in words[0]:
            pool = _d6.network6(words[0])
            if pool is None:
                self.warn(f"{where}: range6 {words[0]} is not a network address - skipped")
                return None
            if not pool.subnet_of(net):
                self.warn(f"{where}: range6 {pool} is outside the subnet - skipped")
                return None
            return str(pool)
        if len(words) == 2:
            low, high = _d6.address6(words[0]), _d6.address6(words[1])
            if low is None or high is None:
                self.warn(f"{where}: range6 needs two IPv6 addresses, or a prefix - skipped")
                return None
            if ipaddress.IPv6Address(low) > ipaddress.IPv6Address(high):
                low, high = high, low
            if ipaddress.IPv6Address(low) not in net or ipaddress.IPv6Address(high) not in net:
                self.warn(f"{where}: range6 {low} {high} is outside the subnet - skipped")
                return None
            return f"{low}-{high}"
        self.warn(f"{where}: range6 needs two IPv6 addresses, or a prefix - skipped")
        return None

    def _prefix6(self, st: _isc.Stmt, context: str) -> list[tuple[str, int, int]]:
        """`prefix6 low high /length;` as `(prefix, prefix length, delegated length)` blocks; [] with a note when it is not read."""
        words = st.words()[1:]
        where = f"{context} (line {st.line})"
        length_text = "".join(words[2:]).lstrip("/") if len(words) >= 3 else ""
        if len(words) < 3 or not _is_whole(length_text):
            self.warn(f"{where}: prefix6 needs `low high /length` - skipped")
            return []
        delegated = int(length_text)
        blocks = _d6.pd_pools_of_range(words[0], words[1], delegated)
        if blocks is None:
            self.warn(
                f"{where}: prefix6 {words[0]} {words[1]} /{delegated} does not name a range of /{delegated} prefixes - skipped"
            )
            return []
        if len(blocks) > 1:
            self.warn(
                f"{where}: prefix6 {words[0]} {words[1]} /{delegated} is not one block - imported as "
                f"{len(blocks)} prefix delegation pools"
            )
        return [(prefix, length, delegated) for prefix, length in blocks]

    def handle_subnet6(self, st: _isc.Stmt, ctx: _Ctx6, network: str | None) -> None:
        words = st.words()
        line = st.line
        if st.body is None or len(words) < 2:
            self.warn(f"line {line}: subnet6 needs `subnet6 prefix/length {{ ... }}` - skipped")
            return
        if "%" in words[1] or "/" not in words[1]:
            self.warn(f"line {line}: subnet6 {words[1]} is not a prefix - skipped")
            return
        try:
            net = ipaddress.IPv6Network(words[1], strict=False)
        except ValueError:
            self.warn(f"line {line}: subnet6 {words[1]} is not a prefix - skipped")
            return
        prefix = str(net)
        if _d6.network6(words[1]) is None:
            self.warn(f"line {line}: subnet6 {words[1]} is not the network address - using {prefix}")
        if net in self.seen_nets:
            self.warn(f"line {line}: subnet6 {prefix} declared twice - the second is skipped")
            return
        sctx = ctx.child()
        sctx.in_group = False
        context = f"subnet6 {prefix}"
        scope = Scope6(
            key=f"s{len(self.plan.scopes) + 1}",
            prefix=prefix,
            name=self._name_for(line, prefix, network),
            network=network,
        )

        def pool_body(body: list[_isc.Stmt], pool_line: int) -> None:
            pools: list[str] = []
            pds: list[tuple[str, int, int]] = []
            guard = {"allow": [], "deny": [], "line": pool_line}
            for p in body:
                pw = [w.lower() for w in p.words()]
                if p.kw == "range6":
                    text = self._range6(p, net, context)
                    if text:
                        pools.append(text)
                elif p.kw == "prefix6":
                    pds.extend(self._prefix6(p, context))
                elif p.kw in ("allow", "deny") and len(pw) >= 4 and pw[1] == "members" and pw[2] == "of":
                    guard[p.kw].append((p.head[3].text, p.line))
                elif p.kw in ("allow", "deny", "ignore"):
                    self.common(p, sctx, context)
                elif p.kw == "option":
                    self.warn(
                        f"{context} (line {p.line}): an option inside a pool6 is not imported - set it on the subnet or on a class"
                    )
                elif p.kw in ("default-lease-time", "preferred-lifetime", "max-lease-time"):
                    self.warn(
                        f"{context} (line {p.line}): a lifetime inside a pool6 is not imported - set on the subnet"
                    )
                else:
                    self.warn(f"{context} (line {p.line}): `{p.kw}` inside a pool6 is not imported")
            if not pools and not pds:
                self.warn(f"{context} (line {pool_line}): pool6 has no range6 and no prefix6 - ignored")
                return
            name = self._pool_guard(guard, context)
            scope.pools.extend(Pool6(text, name) for text in pools)
            scope.pd_pools.extend(PdPool6(prefix, length, delegated, name) for prefix, length, delegated in pds)

        def body_of(stmts: list[_isc.Stmt], bctx: _Ctx6) -> None:
            for sub in _isc.settings_first(stmts):
                kw = sub.kw
                if kw == "range6":
                    text = self._range6(sub, net, context)
                    if text:
                        scope.pools.append(Pool6(text))
                elif kw == "prefix6":
                    scope.pd_pools.extend(PdPool6(p, length, d) for p, length, d in self._prefix6(sub, context))
                elif kw == "pool6":
                    if sub.body is not None:
                        pool_body(sub.body, sub.line)
                elif kw == "host":
                    self.handle_host(sub, bctx, scope)
                elif kw == "group":
                    if sub.body:
                        self.note_once(
                            "group",
                            f"line {sub.line}: group blocks are flattened - their options go to the hosts they contain",
                        )
                        inner = bctx.child()
                        inner.in_group = True
                        for g in _isc.settings_first(sub.body):
                            if g.kw == "host":
                                self.handle_host(g, inner, scope)
                            elif g.kw == "option" and not _timer_statement(g):
                                self.common(g, inner, context)
                            else:
                                self.warn(
                                    f"{context} (line {g.line}): `{_timer_statement(g) or g.kw}` inside a group inside a "
                                    "subnet6 - ignored"
                                )
                elif kw == "class":
                    self.warn(f"{context} (line {sub.line}): a class declared inside a subnet6 is global in Kea")
                    self.handle_class(sub)
                elif kw in ("range", "pool"):
                    self.warn(f"{context} (line {sub.line}): `{kw}` is a DHCPv4 statement - not imported")
                elif self.common(sub, bctx, context):
                    pass
                else:
                    self.warn(f"{context} (line {sub.line}): `{kw}` is not imported inside a subnet6")

        body_of(st.body, sctx)

        scope.options = sctx.options
        valid = sctx.valid if sctx.valid is not None else DHCPD6_DEFAULT_VALID_SECONDS
        if sctx.valid is None:
            self.note_once(
                "default-valid",
                f"no default-lease-time applies to {prefix}: imported with dhcpd's own default, {DHCPD6_DEFAULT_VALID_SECONDS}s"
                " (the same is done for every subnet6 the file gives none)",
            )
        scope.valid = valid
        if sctx.preferred is not None:
            scope.preferred = sctx.preferred
        else:
            scope.preferred = valid // 2 + valid // 8
            self.note_once(
                "default-preferred",
                f"no preferred-lifetime applies to {prefix}: imported as 5/8 of the valid lifetime, which is what dhcpd "
                "hands out (the same is done for every subnet6 the file gives none)",
            )
        scope.max_valid = sctx.max_valid
        scope.renew, scope.rebind = sctx.renew, sctx.rebind
        if not scope.pools and not scope.pd_pools:
            self.warn(f"{context} (line {line}): no range6 and no prefix6 - imported without pools (reservations only)")
        self.plan.scopes.append(scope)
        self.nets[scope.key] = net
        self.seen_nets.add(net)
        if network is not None:
            self.plan.networks.setdefault(network, []).append(scope.key)

    # -- pool guards ------------------------------------------------------------
    def _pool_guard(self, guard: dict, context: str) -> str | None:
        """The class that guards a pool6 with these `allow` / `deny members of` lines, or None (open, with a note when it had some)."""
        allows, denies, line = guard["allow"], guard["deny"], guard["line"]
        if not allows and not denies:
            return None
        if allows and denies:
            self.warn(
                f"{context} (line {line}): a pool6 with both `allow members of` and `deny members of` - only the allow "
                "list is imported as the guard"
            )
            denies = []
        chosen: list[Class6] = []
        for source_name, name_line in allows or denies:
            cdef = self.classes.get(source_name)
            if cdef is None:
                self.warn(
                    f"{context} (line {name_line}): class {source_name!r} is not declared before this pool6 - pool "
                    "imported unguarded"
                )
                return None
            if cdef.reason:
                self.warn(
                    f"{context} (line {name_line}): the pool6 names class {source_name!r}, which could not be imported "
                    f"({cdef.reason}) - pool imported unguarded"
                )
                return None
            chosen.append(cdef.cls)
        if not denies and len(chosen) == 1:
            chosen[0].referenced = True
            return chosen[0].name
        name = self._guard_name(chosen, bool(denies), context, line)
        if name not in self.generated:
            self.plan.classes.append(
                Class6(
                    name=name,
                    rules=[{"field": "member", "op": "equals", "value": c.name} for c in chosen],
                    combinator="any",
                    negate=bool(denies),
                    requires=[c.name for c in chosen],
                    referenced=True,
                )
            )
            self.generated.add(name)
        return name

    # -- class ------------------------------------------------------------------
    def handle_class(self, st: _isc.Stmt) -> None:
        words = st.words()
        line = st.line
        if len(words) < 2 or st.body is None:
            self.warn(f"line {line}: class needs a name and a block - skipped")
            return
        source_name = words[1]
        if source_name in self.classes:
            self.warn(f"line {line}: class {source_name!r} declared twice - the second is skipped")
            return
        name = self.class_names.get(source_name) or _d6.safe_class_name(source_name)
        if name != source_name:
            self.warn(f"line {line}: class {source_name!r} renamed to {name!r} for Kea")
        cdef = _ClassDef6(cls=Class6(name=name), source_name=source_name)
        matched = False
        for c in st.body:
            kw = c.kw
            cw = c.words()
            where = f"class {source_name} (line {c.line})"
            if kw == "match":
                matched = True
                if len(cw) > 1 and cw[1].lower() == "if":
                    rules, combinator, negate, reason = _isc.match_to_rules(c.head[2:], _comparison_to_rule6)
                    if reason:
                        cdef.reason = reason
                    else:
                        cdef.cls.rules, cdef.cls.combinator, cdef.cls.negate = rules, combinator, negate
                else:
                    cdef.reason = "`match <data>` without `if` is the subclass model, which Kea does not have"
            elif kw == "spawn":
                cdef.reason = "`spawn with` classes have no Kea equivalent"
            elif kw == "option":
                parsed, note = option_statement6(c.head[1:], f"class {source_name}")
                if note:
                    self.warn(note)
                else:
                    cdef.cls.options[parsed[0]] = parsed[1]
            elif kw == "lease":
                self.warn(f"{where}: `lease limit` is not imported - Kea has no equivalent")
            elif kw in ("default-lease-time", "preferred-lifetime", "max-lease-time"):
                self.warn(f"{where}: a lifetime inside a class is not imported")
            else:
                self.warn(f"{where}: `{kw}` inside a class is not imported")
        if not matched and cdef.reason is None:
            cdef.reason = "no `match if` expression"
        if cdef.reason:
            self.warn(f"line {line}: class {source_name!r} not imported - {cdef.reason}")
        else:
            self.plan.classes.append(cdef.cls)
        self.classes[source_name] = cdef

    # -- host -------------------------------------------------------------------
    def handle_host(self, st: _isc.Stmt, ctx: _Ctx6, inside: Scope6 | None) -> None:
        words = st.words()
        line = st.line
        decl_name = words[1] if len(words) > 1 else ""
        short = f"host {decl_name or '?'}"
        label = f"{short} (line {line})"
        if st.body is None:
            self.warn(f"{label}: host without a block - skipped")
            return
        duid: str | None = None
        mac: str | None = None
        addresses: list[str] = []
        prefixes: list[str] = []
        options: dict[int, str] = dict(ctx.group_options)
        for h in st.body:
            kw = h.kw
            hw = h.words()
            if kw == "host-identifier":
                if len(hw) >= 4 and hw[1].lower() == "option" and hw[2].lower() == "dhcp6.client-id":
                    tok = h.head[3]
                    duid = _d6.duid(":".join(f"{b:02x}" for b in tok.data())) if tok.quoted else _d6.duid(tok.text)
                    if duid is None or len(hw) != 4:
                        self.warn(f"{label}: host-identifier option dhcp6.client-id is not a DUID Kea takes - skipped")
                        return
                else:
                    self.warn(
                        f"{label}: `{' '.join(hw)}` - Jen imports a host identified by option dhcp6.client-id or by "
                        "hardware ethernet; not imported"
                    )
                    return
            elif kw == "hardware":
                if len(hw) >= 3 and hw[1].lower() == "ethernet":
                    mac = _isc._norm_mac(hw[2])
                    if mac is None:
                        self.warn(f"{label}: hardware ethernet {hw[2]!r} is not a MAC - skipped")
                        return
                else:
                    self.warn(f"{label}: hardware type {hw[1] if len(hw) > 1 else '?'!r} is not ethernet - skipped")
                    return
            elif kw == "fixed-address6":
                for word in (w for w in hw[1:] if w != ","):
                    address = _d6.address6(word)
                    if address is None:
                        self.warn(
                            f"{label}: fixed-address6 {word!r} is not an IPv6 address (names are not resolved) - that address is skipped"
                        )
                    elif address not in addresses:
                        addresses.append(address)
            elif kw == "fixed-prefix6":
                for word in (w for w in hw[1:] if w != ","):
                    prefix = _d6.network6(word)
                    if prefix is None:
                        self.warn(f"{label}: fixed-prefix6 {word!r} is not a prefix - that prefix is skipped")
                    elif str(prefix) not in prefixes:
                        prefixes.append(str(prefix))
            elif kw == "fixed-address":
                self.warn(f"{label}: fixed-address is a DHCPv4 address - not imported here")
            elif kw == "option":
                parsed, note = option_statement6(h.head[1:], short)
                if note:
                    self.warn(note)
                else:
                    options[parsed[0]] = parsed[1]
            elif kw in _isc._DDNS_DIRECTIVES:
                self.common(h, ctx, short)
            elif kw in ("default-lease-time", "preferred-lifetime", "max-lease-time"):
                self.warn(f"{label}: a lifetime inside a host is not imported")
            else:
                self.warn(f"{label}: `{kw}` inside a host is not imported")
        if duid is None and mac is None:
            self.warn(f"{label}: no `host-identifier option dhcp6.client-id` and no `hardware ethernet` - skipped")
            return
        if not addresses and not prefixes:
            self.warn(f"{label}: no fixed-address6 and no fixed-prefix6 - a Kea reservation needs one; not imported")
            return
        if duid is not None and mac is not None:
            self.warn(f"{label}: has a DUID and a hardware address - imported by its DUID")
        if duid is None:
            self.note_once(
                "hw-address",
                f"{label}: identified by `hardware ethernet` - imported as a hardware-address reservation; kea-dhcp6 learns a "
                "client's hardware address from the sources its `mac-sources` setting lists (the same holds for every such host)",
            )
        hostname = ""
        if decl_name:
            safe = _win._sanitize_hostname(decl_name)
            if safe and _auth.valid_hostname(safe):
                hostname = safe
            else:
                self.warn(f"{label}: name {decl_name!r} is not a hostname - imported without one")
        reservation = Reservation6(
            id_name=_d6.DUID if duid is not None else _d6.HW_ADDRESS,
            identifier=duid if duid is not None else mac,
            addresses=addresses,
            prefixes=prefixes,
            hostname=hostname,
            options=options,
        )
        self.hosts.append(_Host6(reservation, line, label, inside))

    def refusals(self) -> None:
        """(Q286 JR) Say which subnets kea-dhcp6 refuses as the file has them: the preview's test is red for the whole file, and unticking
        the named subnet is the way out."""
        for scope in self.plan.scopes:
            clash = _d6.pool_clash(_d6.scope_to_subnet6(scope, 1).subnet)
            if clash:
                scope.refusal = (
                    f"subnet {scope.prefix}{'' if scope.name == scope.prefix else f' (named {scope.name!r})'}: its address pool {clash[0]} and its delegated-prefix pool {clash[1]} "
                    "share addresses, which kea-dhcp6 refuses (the whole import fails its test). Untick this subnet on the review "
                    "page to import the rest, or change the file."
                )

    def place_hosts(self) -> None:
        """Each host goes to ONE subnet: the one that holds its first placeable address, else the one whose prefix-delegation pool
        holds its prefix, else the subnet6 block it was written in. An address of it outside that subnet is said and left out."""
        subnets, delegated = _win.NetIndex(), _win.NetIndex()  # (Q286 JZ) not every subnet for every host
        for scope in self.plan.scopes:
            subnets.add(self.nets[scope.key], scope)
            for pd in scope.pd_pools:
                delegated.add(ipaddress.IPv6Network(f"{pd.prefix}/{pd.prefix_len}", strict=False), scope)
        for host in self.hosts:
            res = host.reservation
            target: Scope6 | None = None
            for address in res.addresses:
                target = subnets.holding(int(ipaddress.IPv6Address(address)))
                if target is not None:
                    break
            if target is None and res.prefixes:
                wanted = ipaddress.IPv6Network(res.prefixes[0])
                target = delegated.holding(int(wanted.network_address), wanted.prefixlen)
            if target is None and not res.addresses:
                target = host.inside
            if target is None:
                self.warn(
                    f"{host.label}: its fixed-address6 / fixed-prefix6 is in no subnet6 of the file - not imported "
                    "(add it by hand on the IPv6 Reservations page)"
                )
                continue
            net = self.nets[target.key]
            outside = [a for a in res.addresses if ipaddress.IPv6Address(a) not in net]
            if outside:
                self.warn(
                    f"{host.label}: {', '.join(outside)} is outside {target.prefix}, the subnet the host is imported "
                    "into - left out (a Kea reservation belongs to one subnet)"
                )
                res.addresses = [a for a in res.addresses if a not in outside]
            target.reservations.append(res)

    def finish(self) -> Plan6:
        self.place_hosts()
        self.refusals()
        if self.quiet:
            self.warn("server tuning directives with no Kea equivalent, ignored: " + ", ".join(self.quiet))
        if not self.plan.scopes:
            self.warn("No subnet6 declarations found - nothing to import.")
        return self.plan


def parse_config6(data: bytes) -> Plan6:
    """dhcpd6.conf bytes -> a Plan6. Never raises on odd input: what Jen cannot map is a warning line with its source line."""
    text = data.decode("utf-8-sig", errors="replace")  # (Q286 JZ) a byte order mark is not part of the first statement
    toks, comments = _isc.tokenize(text)
    stmts, syntax_warnings = _isc.parse_statements(toks)
    interp = _Interp6(comments)
    interp.plan.warnings.extend(syntax_warnings)
    interp.name_things(stmts)
    interp.walk(stmts, _Ctx6(), None, "global")
    return interp.finish()

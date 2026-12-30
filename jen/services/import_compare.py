"""(Q288, LJ; Q290) What an import changes on each server, compared object by object, and what a subnet the file brings inherits. Pure: no I/O.

An import is written to every server that takes changes, so the servers have to END with the same import, not only be given the same reservations and
new subnets. This module splits a configuration into the objects an import can touch (client classes, global options, option definitions, shared
networks, subnets wherever they stand, any other setting it changed), and compares each one across every pair of servers: what any server's candidate
changed, and everything the file would write onto an empty configuration (a class or an option a server "already has, kept as it is" is in the file
and is not in that server's change).

(Q290) Three more things a client of an imported subnet meets are compared, whether or not the object that holds them is written: each setting Kea
hands down to a subnet, by its value in force there (`INHERITED4`, `INHERITED6`); the options it is given from the global level, the shared network
and the subnet, with the definitions of those options; and the order of the client classes the file brings. A setting the file does not bring, and
that no imported subnet inherits, is not compared.
"""

import copy
import itertools
import json
import re

from jen.services import dhcp_options as _opts
from jen.services import kea_api_config as _api
from jen.services import kea_classes as _classes
from jen.services import kea_config_view as _view
from jen.services import text as _text
from jen.services.secret_keys import without_credentials

_SECTION = {"dhcp4": ("Dhcp4", "subnet4"), "dhcp6": ("Dhcp6", "subnet6")}
_EMPTY = ([], {}, "", None)
# (Q289, NK) a key one side does not have; (Q290) a value nobody can say, and a setting that has no value anywhere
_ABSENT = object()
_UNKNOWN = object()
_UNSET = object()
# (Q289, NK) a boot field written as "" is not set, and is inherited: `config-get` drops it at a network and a subnet, while it keeps an empty DDNS or
# host-name setting, which turns the one above off (asked of real kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4)
# a pool's "" that turns off what its subnet gives it (`_pool_blanks`)
_OFF = "\x00off"
_UNSET_WHEN_EMPTY = ("next-server", "server-hostname", "boot-file-name")
# (Q289, NK) Kea's older names of the class attachments, which a file of 3.0 or 3.2 may hold while `config-get` answers the new ones
_OLD_NAMES = {
    _classes.OLD_GUARD: _classes.NEW_GUARD,
    _classes.OLD_ADDITIONAL: _classes.NEW_ADDITIONAL,
    _classes.OLD_ONLY: _classes.NEW_ONLY,
}

# (Q290, PG, PH, PJ) The settings Kea hands down from the global level through a shared network to a subnet. Every key was measured on real kea-dhcp4
# and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4; a key is added here only with such a measurement.
# `config-get` writes the global value into every shared network and subnet:
_WRITTEN_BELOW = (
    "valid-lifetime",
    "min-valid-lifetime",
    "max-valid-lifetime",
    "renew-timer",
    "rebind-timer",
    "t1-percent",
    "t2-percent",
    "calculate-tee-times",
    "cache-threshold",
    "cache-max-age",
    "store-extended-info",
    "allocator",
)
# not written below, and seen in the DDNS request Kea sends for a client of the subnet, from the global level and from the network, a subnet's own
# value overriding both:
_DDNS = (
    "ddns-send-updates",
    "ddns-override-no-update",
    "ddns-override-client-update",
    "ddns-replace-client-name",
    "ddns-generated-prefix",
    "ddns-qualifying-suffix",
    "ddns-update-on-renew",
    "ddns-conflict-resolution-mode",
    "ddns-ttl",
    "ddns-ttl-percent",
    "ddns-ttl-min",
    "ddns-ttl-max",
)
# the same, seen in the name the lease gets:
_HOST_NAMES = ("hostname-char-set", "hostname-char-replacement")
# the same, seen in the address a client with a reservation gets:
_RESERVATION_MODES = ("reservations-global", "reservations-in-subnet", "reservations-out-of-pool")
# DHCPv4, the same, seen in `siaddr`, `sname`, `file`, the lease a client identifier gets and the answer to an address of another network:
_BOOT = ("next-server", "server-hostname", "boot-file-name", "match-client-id", "authoritative")
# `offer-lifetime` is written below like the lifetimes. DHCPv6's preferred lifetimes and `pd-allocator` too; `rapid-commit` is set at a shared network
# or a subnet only (Kea refuses it at the global level) and reaches a subnet of the network.
INHERITED4 = _WRITTEN_BELOW + ("offer-lifetime",) + _DDNS + _HOST_NAMES + _RESERVATION_MODES + _BOOT
INHERITED6 = (
    _WRITTEN_BELOW
    + ("preferred-lifetime", "min-preferred-lifetime", "max-preferred-lifetime", "pd-allocator", "rapid-commit")
    + _DDNS
    + _HOST_NAMES
    + _RESERVATION_MODES
)
_INHERITED = {"dhcp4": INHERITED4, "dhcp6": INHERITED6}
_LEVELS = {"global": "the global level", "network": "the shared network", "subnet": "the subnet"}


class _Held(dict):
    """A normalized object that remembers the one it was made from."""

    as_sent: dict = {}


class _Found(tuple):
    """`(key, values)` of one thing the servers would not end with the same, `values` one per server. `steps` leads to the first setting of an object
    that differs; `forces` is, per server, `(value, level)` of an inherited setting; `unreported` is, per server, the entries whose bytes its daemon
    does not report."""

    steps: tuple = ()
    forces: list | None = None
    unreported: list | None = None


class _Given:
    """What one server gives a client of a subnet for one option: the entries, the level they come from and the two flags, which Kea takes from any
    level."""

    def __init__(self, entries: list, level: str, always: bool, never: bool):
        self.entries, self.level, self.always, self.never = entries, level, always, never


def _family(service: str) -> str:
    return "v6" if service == "dhcp6" else "v4"


def _section(cfg, service) -> dict:
    found = (cfg or {}).get(_SECTION[service][0])
    return found if isinstance(found, dict) else {}


def _dicts(value) -> list:
    return [item for item in value or [] if isinstance(item, dict)]


def parts(cfg, service: str) -> dict:
    """`{key: value}` of one configuration. A key is `(kind, identity)`: ("class", name), ("option", (space, code or name)), ("option-def", (space, code)),
    ("network", name), ("subnet", id), ("setting", top-level key). A network's value is its own settings without its subnets and without its interface
    (the hosts of a pair name their cards differently, and the import does not write it); a subnet's value is without its interface too (Q289, NK) and
    carries the name of the network it is in."""
    family = _family(service)
    subnet_key = _SECTION[service][1]
    section = _section(cfg, service)
    out: dict = {}
    handled = {"client-classes", "option-data", "option-def", "shared-networks", subnet_key}
    for entry in _dicts(section.get("client-classes")):
        out[("class", str(entry.get("name")))] = entry
    for entry in _dicts(section.get("option-data")):
        key = ("option", _opts.entry_key(entry, family))
        # one option written twice is two entries to Kea: keep both, so that neither copy hides the other
        out[key] = dict(out[key], again=[*out[key].get("again", []), _option(entry, family)]) if key in out else entry
    for entry in _dicts(section.get("option-def")):
        out[("option-def", (entry.get("space") or _opts.SPACE[family], entry.get("code")))] = entry
    for network in _dicts(section.get("shared-networks")):
        out[("network", str(network.get("name")))] = {
            k: v for k, v in network.items() if k not in (subnet_key, "interface")
        }
    walk = _view.iter_subnet6 if service == "dhcp6" else _view.iter_subnet4
    for subnet, network in walk(section):
        out[("subnet", subnet.get("id"))] = dict(
            {k: v for k, v in subnet.items() if k != "interface"}, **{"(network)": network or ""}
        )
    for key, value in section.items():
        if key not in handled:
            out[("setting", key)] = value
    return out


def _context(value):
    """(Q290, PO) What a person keeps under `user-context`, without `comment`: Kea folds an object's `comment` into it. A hook library may act on
    what is there, so the rest is compared as it is written."""
    return {k: v for k, v in value.items() if k != "comment"} if isinstance(value, dict) else value


# (Q290, QN) what Kea takes off a text option's `data`, measured on the wire: these three, at its two ends and after a comma
_KEA_TRIMS = " \t\n"


def _option(entry: dict, family: str) -> dict:
    """An option entry without what Kea takes for granted, identified by (space, code) whether it was written by code or by name."""
    out = _Held()
    out.as_sent = entry
    for key, item in entry.items():
        if key == "user-context":
            item = _context(item)
        if key not in ("code", "name", "space", "comment") and item not in _EMPTY:
            out[key] = item
    for key, default in (("csv-format", True), ("always-send", False), ("never-send", False)):
        if out.get(key) == default:
            del out[key]
    if isinstance(out.get("data"), str) and entry.get("csv-format", True):
        # only what Kea itself takes off: it sends a carriage return, a no-break space and every other character Python calls white space
        out["data"] = re.sub(r"(?<!\\),[ \t\n]+", ",", out["data"].strip(_KEA_TRIMS))
    out["(key)"] = "{}:{}".format(*_opts.entry_key(entry, family))
    return out


def _definition(entry: dict, family: str) -> dict:
    """(Q290, PH) An option definition with what Kea writes into each one: its space, and `array` false (`encapsulate` and `record-types` written as ""
    are left out like every empty value)."""
    out = dict(entry)
    if not out.get("space"):
        out["space"] = _opts.SPACE[family]
    if out.get("array") is False:
        del out["array"]
    return out


def _normal(value, family: str, name: str = ""):
    """`value` as two servers' copies are compared: no comments, no empty values, options and pools in one order. What stands under `user-context` is
    kept as it is written (`_context`)."""
    if isinstance(value, dict):
        out = _Held()
        out.as_sent = value
        for key, item in value.items():
            if key == "comment" or item in _EMPTY:
                continue
            if key == "user-context":
                item = _context(item)
            else:
                item = _normal(item, family, key)
            if item not in _EMPTY:
                out[key] = item
        return out
    if isinstance(value, list):
        if name == "option-data":
            # by code alone: two entries of one code stay in the order they stand, and Kea's answer depends on it
            return sorted((_option(o, family) for o in _dicts(value)), key=lambda o: o["(key)"])
        if name == "option-def":
            return sorted((_normal(_definition(d, family), family) for d in _dicts(value)), key=_sort_text)
        items = [_normal(item, family) for item in value]
        if name in ("pools", "pd-pools"):
            items.sort(key=_sort_text)
        return items
    return value


def _sort_text(item) -> str:
    key = item.get("(key)", "") if isinstance(item, dict) else ""
    return str(key) + json.dumps(item, sort_keys=True, default=str)


def _reads_old_names(version: str) -> bool:
    """(Q289, NK) Whether a daemon of `version` reads Kea's older class keys as the new ones: kea 3.0 and 3.2 do, and answer `config-get` with the new
    names. 3.3 refuses a file that holds one of them (asked of the real daemons, both services). False when the version is not known."""
    m = _api._VERSION.search(version or "")
    return bool(m) and (int(m.group(1)), int(m.group(2))) < (3, 3)


def _new_names(value):
    """(Q289, NK) `value` with Kea's older class keys under their new names, as `config-get` answers them; what a person keeps under `user-context` is not
    touched."""
    if isinstance(value, list):
        return [_new_names(item) for item in value]
    if not isinstance(value, dict):
        return value
    out = {}
    for key, item in value.items():
        new = _OLD_NAMES.get(key)
        if new is None or new in value:
            out[key] = item if key == "user-context" else _new_names(item)
        else:
            # the old guard is one name, the new one a list
            out[new] = [item] if key == _classes.OLD_GUARD and isinstance(item, str) else item
    return out


def _normal_part(key, value, family: str, old_names: bool = False):
    if value is None:
        return None
    if key[0] == "option":
        return _option(value, family)
    if key[0] in ("class", "network", "subnet"):
        if old_names:
            value = _new_names(value)
        if key[0] == "class" and value.get(_classes.NEW_ONLY) is False:
            value = {k: v for k, v in value.items() if k != _classes.NEW_ONLY}  # not set, which is what Kea holds
    elif key[0] == "option-def":
        value = _definition(value, family)
    return _normal(value, family)


def _same(path: str, key: str, value, defaults: tuple) -> bool:
    """Whether a key only one of two objects has leaves them the same: Kea writes it out by itself, on both servers. `defaults` are the recorded
    defaults of the two servers' Kea versions, and `kea_api_config.is_default`, the one test the file proof uses, must say of each that the key's VALUE
    is that version's default at that path. (Q290) Nothing is taken from a scope above (what a subnet inherits is judged in force), and a server whose
    version is not known passes nothing. A lifetime bound outside a subnet or shared network is one a person wrote."""
    if key in _api._BOUND_OF:
        return False
    return all(held is not None and _api.is_default(path, value, held) for held in defaults)


def _identity(item):
    """What an entry of a list IS, whatever place it stands at (Q290, PR): an option by space and code, an option definition, a pool by its range, a
    reservation by its identifier. None for a plain value."""
    if not isinstance(item, dict):
        return None
    if "(key)" in item:
        return ("option", item["(key)"])
    if "type" in item and "code" in item:
        return ("definition", item.get("space"), item["code"])
    if isinstance(item.get("pool"), str):
        return ("pool", item["pool"])
    if isinstance(item.get("prefix"), str):
        return ("prefix", item["prefix"], item.get("prefix-len"))
    for identifier in _api.RESERVATION_IDENTIFIER_KEYS:
        if identifier in item:
            return ("reservation", identifier, str(item[identifier]))
    return None


def _alike(x: tuple, y: tuple) -> bool:
    if x[0] != y[0]:
        return False
    if x[0] == "pool":
        return _api._same_pool(x[1], y[1])
    if x[0] == "reservation":
        return x[1] == y[1] and x[2].lower() == y[2].lower()
    return x == y


def _matched(a: list, b: list):
    """The entries of two lists paired by what they are (`_identity`), as `[(step, x, y)]`; plain values are paired by place. None when the two lists
    do not hold the same entries."""
    if len(a) != len(b):
        return None
    names = [[_identity(item) for item in side] for side in (a, b)]
    if None in names[0] or None in names[1]:
        return [(at, x, y) for at, (x, y) in enumerate(zip(a, b, strict=True))]
    left = list(range(len(b)))
    out = []
    for item, name in zip(a, names[0], strict=True):
        at = next((i for i in left if _alike(name, names[1][i])), None)
        if at is None:
            return None
        left.remove(at)
        out.append((name, item, b[at]))
    return out


def _order(key: str) -> tuple:
    # a lifetime's bounds follow the lifetime, so the lifetime a person set is named first
    return (key in _api._BOUND_OF, key)


def _first(a, b, path: str, defaults: tuple, steps: tuple = ()):
    """None when two normalized values are the same, else the steps (keys and list entries) to the first setting that differs.

    `defaults` are the recorded defaults of the two servers' versions (`_same`). A list or a value a person set is a difference, whatever its path.

    One address pool has more than one spelling (`a - b` in a file Jen wrote, `a-b` or the prefix from `config-get`), so a `pools[].pool` is compared
    by the addresses it names, by the same rule as the file proof."""
    if isinstance(a, dict) and isinstance(b, dict):
        for key in sorted(set(a) | set(b), key=_order):
            here = f"{path}.{key}" if path else key
            if key in a and key in b:
                found = _first(a[key], b[key], here, defaults, (*steps, key))
                if found is not None:
                    return found
            elif not _same(here, key, a[key] if key in a else b[key], defaults):
                return (*steps, key)
        return None
    if isinstance(a, list) and isinstance(b, list):
        matched = _matched(a, b)
        if matched is None:
            return steps
        for step, x, y in matched:
            found = _first(x, y, f"{path}[0]", defaults, (*steps, step))
            if found is not None:
                return found
        return None
    if type(a) is type(b) and (a == b or (isinstance(a, str) and _api._is_pool_path(path) and _api._same_pool(a, b))):
        return None
    return steps


_PATHS = {
    "class": ("client-classes[]",),
    "option": ("option-data[]",),
    "option-def": ("option-def[]",),
    "network": ("shared-networks[]",),
    "subnet": ("{subnet}[]", "shared-networks[].{subnet}[]"),
}


def _own_keys(value, service: str):
    """`value` of a shared network or subnet without the settings that are judged by their value in force (`_inherited_difference`)."""
    out = _Held((k, v) for k, v in value.items() if k not in _INHERITED[service])
    out.as_sent = value.as_sent
    return out


def _part_difference(key, a, b, service: str, defaults: tuple):
    """None when two servers' copies of one object are the same, else the steps to the first setting that differs (`()` when one server lacks it)."""
    if a is None or b is None:
        return None if a is b else ()
    if key[0] in ("network", "subnet"):
        a, b = _own_keys(a, service), _own_keys(b, service)
    templates = _PATHS.get(key[0]) or (key[1],)
    subnet_key = _SECTION[service][1]
    found = [_first(a, b, template.format(subnet=subnet_key), defaults) for template in templates]
    if None in found:
        return None
    return found[-1] if isinstance(a, dict) and a.get("(network)") else found[0]


# ── what is inherited ─────────────────────────────────────────────────────────────────────────────────────────────────────


def _scopes(section: dict, key: tuple, service: str):
    """`[(level, object), ...]` of a shared network or a subnet of one server, the object itself first and the section last; None when the server
    does not have it."""
    networks = _dicts(section.get("shared-networks"))
    if key[0] == "network":
        found = next((n for n in networks if str(n.get("name")) == key[1]), None)
        return None if found is None else [("network", found), ("global", section)]
    walk = _view.iter_subnet6 if service == "dhcp6" else _view.iter_subnet4
    for subnet, name in walk(section):
        if subnet.get("id") == key[1]:
            above = [("network", n) for n in networks if name and n.get("name") == name][:1]
            return [("subnet", subnet), *above, ("global", section)]
    return None


def _nearest(scopes: list, key: str):
    for level, holder in scopes:
        value = holder.get(key)
        if value is not None and not (value == "" and key in _UNSET_WHEN_EMPTY):
            return value, level
    return None


def _default(key: str, service: str, defaults):
    """The recorded scalar default of that server's Kea version, `_UNSET` where Kea has none and `_UNKNOWN` where the version is not known."""
    scalars = getattr(defaults, "scalars", None)
    if scalars is None:
        return _UNKNOWN
    for path in (key, f"{_SECTION[service][1]}[].{key}"):
        if path in scalars:
            return scalars[path]
    return _UNSET


def _in_force(key: str, scopes: list, service: str, defaults) -> tuple:
    """(Q290) `(value, level)` of `key` at the object whose scopes these are: its own, else its shared network's, else the global one, else the
    default ("default"). A lifetime's bound is inherited by itself, and a bound nobody sets is the lifetime in force. A preferred lifetime nobody sets
    is taken from the minimum, else from the maximum."""
    found = _nearest(scopes, key)
    if found:
        return found
    if key in _api._BOUND_OF:
        return _in_force(_api._BOUND_OF[key], scopes, service, defaults)
    if key == "preferred-lifetime":
        found = _nearest(scopes, "min-preferred-lifetime") or _nearest(scopes, "max-preferred-lifetime")
        if found:
            return found
    return _default(key, service, defaults), "default"


def _force_differs(one: tuple, two: tuple) -> bool:
    """Two values in force differ. Where neither configuration says the setting there is nothing of either to compare; a value nobody can say equals
    no value; a setting with no value equals only the same."""
    (a, a_from), (b, b_from) = one, two
    if a is _UNKNOWN or b is _UNKNOWN:
        return not (a_from == "default" and b_from == "default")
    if a is _UNSET or b is _UNSET:
        return a is not b
    return not _api._same_scalar(a, b)


def _inherited_difference(key: tuple, service: str, servers: list, i: int, j: int):
    """`(setting, [(value, level) or None per server])` for the first inherited setting that servers `i` and `j` do not have the same in force at
    `key`, a shared network or a subnet; None when there is none."""
    scopes = [_scopes(section, key, service) for _defaults, section in servers]
    if scopes[i] is None or scopes[j] is None:
        return None
    for name in sorted(_INHERITED[service], key=lambda k: k in _api._BOUND_OF):
        forces = [
            None if at is None else _in_force(name, at, service, defaults)
            for at, (defaults, _section_) in zip(scopes, servers, strict=True)
        ]
        if _force_differs(forces[i], forces[j]):
            return name, forces
    return None


# ── the options a client of a subnet is given ─────────────────────────────────────────────────────────────────────────────


def _by_code(entry: dict, section: dict, family: str) -> dict:
    """`entry` with the code of the custom option its name says, taken from the section's definitions; as it is when it has a code or names none."""
    if entry.get("code") is not None:
        return entry
    space = entry.get("space") or _opts.SPACE[family]
    for held in _dicts(section.get("option-def")):
        if held.get("name") == entry.get("name") and (held.get("space") or _opts.SPACE[family]) == space:
            return dict(entry, code=held.get("code"))
    return entry


def _given(section: dict, sid, service: str, old_names: bool) -> dict:
    """(Q290, PJ, PH) `{(space, code or name): _Given}` of one subnet: what the global level, the shared network and the subnet give a client of it, the
    nearest level that names an option winning (`dhcp_options._levels_for`). Where every entry of the winning level is for some classes only, the
    entries above it are given to the rest and are kept beside them."""
    family = _family(service)
    out: dict = {}
    for source, entries in _opts._levels_for(section, sid, None, family):
        level = "network" if source.startswith("shared-network:") else source
        by_code: dict = {}
        for entry in entries:
            entry = _by_code(entry, section, family)
            by_code.setdefault(_opts.entry_key(entry, family), []).append(entry)
        for code, group in by_code.items():
            held = out.get(code)
            normal = []
            for entry in group:
                item = _option(_new_names(entry) if old_names else entry, family)
                item.as_sent = entry
                for key in ("always-send", "never-send", "user-context"):
                    item.pop(key, None)
                normal.append(item)
            if held and all(e.get(_classes.NEW_GUARD) or e.get(_classes.OLD_GUARD) for e in group):
                normal += held.entries
            out[code] = _Given(
                normal,
                level,
                bool(held and held.always) or any(e.get("always-send") for e in group),
                bool(held and held.never) or any(e.get("never-send") for e in group),
            )
    return out


def _given_differs(a, b, defaults: tuple) -> bool:
    if a is None or b is None:
        return a is not b
    return (a.always, a.never) != (b.always, b.never) or _first(
        a.entries, b.entries, "option-data", defaults
    ) is not None


def _given_differences(sids: list, servers: list, reads: list, service: str, reported: set) -> list:
    """The options of the subnets the file brings that a client would not be given the same on every server, where no object already named says so."""
    out = []
    pairs = list(itertools.combinations(range(len(servers)), 2))
    for sid in sids:
        scopes = [_scopes(section, ("subnet", sid), service) for _defaults, section in servers]
        if None in scopes:
            continue  # a server without the subnet is named for the subnet itself
        given = [_given(section, sid, service, read) for (_defaults, section), read in zip(servers, reads, strict=True)]
        for code in dict.fromkeys(c for one in given for c in one):
            values = [one.get(code) for one in given]
            if not any(_given_differs(values[i], values[j], (servers[i][0], servers[j][0])) for i, j in pairs):
                continue
            at, first = next((at, value) for at, value in enumerate(values) if value is not None)
            holder = {
                "global": ("option", code),
                "network": ("network", str(dict(scopes[at]).get("network", {}).get("name"))),
                "subnet": ("subnet", sid),
            }[first.level]
            if holder in reported and all(value is None or value.level == first.level for value in values):
                continue
            out.append(_Found((("given", (sid, code)), values)))
    return out


def _option_entries(value):
    """Every option-data entry under `value`, at any depth."""
    if isinstance(value, dict):
        yield from _dicts(value.get("option-data"))
        for key, item in value.items():
            if key not in ("option-data", "user-context"):
                yield from _option_entries(item)
    elif isinstance(value, list):
        for item in value:
            yield from _option_entries(item)


def _definition_differences(written: dict, after: list, servers: list, service: str, reported: set) -> list:
    """(Q290, PH) The definitions of every option that stands in an imported class or subnet, or is given to a client of an imported subnet, that are
    not the same on every server."""
    family = _family(service)
    used: dict = {}
    for key in written:
        if key[0] == "class":
            for parts_ in after:
                for entry in _option_entries(parts_.get(key)):
                    used[_opts.entry_key(entry, family)] = None
    for sid in [identity for kind, identity in written if kind == "subnet"]:
        for _defaults, section in servers:
            for code in _given(section, sid, service, False):
                used[code] = None
            for parts_ in after:
                for entry in _option_entries(parts_.get(("subnet", sid))):
                    used[_opts.entry_key(entry, family)] = None
    out = []
    for space, code in used:
        if ("option-def", (space, code)) in reported:
            continue
        values = []
        for _defaults, section in servers:
            held = [
                _normal(_definition(d, family), family)
                for d in _dicts(section.get("option-def"))
                if (d.get("space") or _opts.SPACE[family]) == space and code in (d.get("code"), d.get("name"))
            ]
            values.append(sorted(held, key=_sort_text))
        if any(
            _first(values[i], values[j], "option-def", (servers[i][0], servers[j][0])) is not None
            for i, j in itertools.combinations(range(len(values)), 2)
        ):
            out.append(_Found((("definition", (space, code)), values)))
    return out


# ── the order of the classes ──────────────────────────────────────────────────────────────────────────────────────────────


def _class_order(brought: list, servers: list) -> list:
    """(Q290, PP) `[_Found]` when two servers would not try the classes the file brings in the same order; Kea tries classes in the order they stand."""
    orders = [
        [str(c.get("name")) for c in _dicts(section.get("client-classes")) if str(c.get("name")) in brought]
        for _defaults, section in servers
    ]
    for i, j in itertools.combinations(range(len(orders)), 2):
        both = set(orders[i]) & set(orders[j])
        if [n for n in orders[i] if n in both] != [n for n in orders[j] if n in both]:
            return [_Found((("class-order", None), orders))]
    return []


def _pool_blanks(cfg, service: str, defaults):
    """(Q289, NK; Q290) `cfg` with a pool's `""` marked where it turns something off: a DDNS or host name setting a pool writes as `""` where its subnet
    has something in force. `_normal` leaves empty values out, and this one says something."""
    out = copy.deepcopy(cfg)
    section = _section(out, service)
    walk = _view.iter_subnet6 if service == "dhcp6" else _view.iter_subnet4
    for subnet, _network in walk(section):
        scopes = _scopes(section, ("subnet", subnet.get("id")), service)
        for pool in _dicts(subnet.get("pools")) + _dicts(subnet.get("pd-pools")):
            for key in _DDNS + _HOST_NAMES:
                if pool.get(key) == "" and _in_force(key, scopes, service, defaults)[0] not in (_UNSET, _UNKNOWN, ""):
                    pool[key] = _OFF
    return out


def differences(
    origs: list, candidates: list, reference, service: str, writes_out: list, versions: list | None = None
) -> list:
    """What the servers would not end with the same, as `[(key, [value on each server, None where it has none])]`, in the order of the file's objects,
    then the options its subnets are given, their definitions and the order of its classes.

    `origs` and `candidates` are each server's configuration before and after the import, in one order; `reference` is what the mapper makes of an
    empty configuration; `writes_out` is, per server, the recorded defaults of its daemon's version (`kea_api_config.defaults_for`: what Kea writes
    into a reply by itself, and into a file it writes), None where they cannot be known; `versions` is each daemon's version text
    (`_reads_old_names`). (Q290, PQ) Every server is compared with every other; the first pair that differs is the one a sentence is made of."""
    family = _family(service)
    before = [parts(_pool_blanks(cfg, service, d), service) for cfg, d in zip(origs, writes_out, strict=True)]
    after = [parts(_pool_blanks(cfg, service, d), service) for cfg, d in zip(candidates, writes_out, strict=True)]
    of_the_file = parts(reference, service)
    written: dict = dict.fromkeys(of_the_file)
    for old, new in zip(before, after, strict=True):
        for key in [*new, *old]:
            if _normal_part(key, old.get(key), family) != _normal_part(key, new.get(key), family):
                written[key] = None
    servers = [(defaults, _section(cfg, service)) for defaults, cfg in zip(writes_out, candidates, strict=True)]
    reads = [_reads_old_names(v) for v in versions or [""] * len(candidates)]
    pairs = list(itertools.combinations(range(len(candidates)), 2))
    out = []
    for key in written:
        values = [_normal_part(key, new.get(key), family, read) for new, read in zip(after, reads, strict=True)]
        for i, j in pairs:
            steps = _part_difference(key, values[i], values[j], service, (servers[i][0], servers[j][0]))
            forced = None
            if steps is None and key[0] in ("network", "subnet") and values[i] is not None:
                forced = _inherited_difference(key, service, servers, i, j)
            if steps is None and forced is None:
                continue
            found = _Found((key, values))
            found.steps = steps if forced is None else (forced[0],)
            found.forces = None if forced is None else forced[1]
            out.append(found)
            break
    reported = {item[0] for item in out}
    sids = [identity for kind, identity in of_the_file if kind == "subnet"]
    out += _given_differences(sids, servers, reads, service, reported)
    out += _definition_differences(dict.fromkeys(of_the_file), after, servers, service, reported)
    out += _class_order([identity for kind, identity in of_the_file if kind == "class"], servers)
    unreported = [_opts._shown_empty(section, family) for _defaults, section in servers]
    for item in out:
        item.unreported = unreported
    return out


def replaced(before, after, service: str) -> list:
    """The keys of objects the server had and the candidate changes or drops."""
    family = _family(service)
    new = parts(after, service)
    return [
        key
        for key, value in parts(before, service).items()
        if _normal_part(key, value, family) != _normal_part(key, new.get(key), family)
    ]


# ── the words ─────────────────────────────────────────────────────────────────────────────────────────────────────────────


def _named_option(code_key: tuple, service: str) -> str:
    table = _opts.V6_OPTIONS if service == "dhcp6" else _opts.V4_OPTIONS
    space, code = code_key
    own = space == _opts.SPACE[_family(service)]
    name = (table.get(code) or {}).get("name") if own else None
    return name or (f"{code}" if own else f"{code} of space {space}")


def label(key, service: str) -> str:
    """The object in words."""
    kind, identity = key
    if kind == "class":
        return f"the class {identity!r}"
    if kind == "option":
        return f"the global option {_named_option(identity, service)}"
    if kind == "option-def":
        return f"the option definition for code {identity[1]}"
    if kind == "network":
        return f"the shared network {identity!r}"
    if kind == "subnet":
        return f"subnet {identity}"
    if kind == "given":
        return f"the option {_named_option(identity[1], service)} given to subnet {identity[0]}"
    if kind == "definition":
        return f"the definition of option {_named_option(identity, service)}"
    if kind == "class-order":
        return "the order of the client classes"
    return f"the setting {identity}"


def _clip(text: str, limit: int = 60) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _shown(name: str, value) -> str:
    """The ONE place a value of a configuration is turned into words (Q290, PR): never a secret, no password that stands inside an address, and never
    blank."""
    if value is _ABSENT or value is _UNSET:
        return "not set"
    if value is _UNKNOWN:
        return "not known"
    if value == _OFF:
        return '""'
    if _api._secret_path(name):
        return "not shown"
    if isinstance(value, str):
        said = without_credentials(value)
        if said != said.strip() or not said.isprintable():
            # (Q290, QN) a character that cannot be seen is written out, so two values never read alike
            return json.dumps(said)
        return said if value else '""'
    if isinstance(value, list):
        return ", ".join(_shown(name, item) for item in value) if value else "none"
    if isinstance(value, dict):
        if "(key)" in value:
            return _option_name(value["(key)"])
        for held in ("pool", "prefix", *_api.RESERVATION_IDENTIFIER_KEYS):
            if held in value:
                return _shown(held, value[held])
        return ", ".join(f"{key} {_shown(f'{name}.{key}', item)}" for key, item in value.items())
    return json.dumps(value, default=str)


def _short(key, value, unreported: frozenset | set = frozenset()) -> str:
    """One object in a few words, to tell the servers' copies apart. `unreported` are the entries of that server whose bytes its daemon does not
    report."""
    kind = key[0]
    if value is None:
        return "not there"
    if kind == "class":
        return _clip(_shown("test", value.get("test") or value.get("template-test") or "no test"))
    if kind == "option":
        # (Q282, C3) a text option is named by the text Kea sends, and one held as bytes by what the bytes spell, as the Options page shows them
        space, code = key[1]
        family = "v6" if space == _opts.SPACE["v6"] else "v4"
        entry = {
            "code": code,
            "space": space,
            "csv-format": value.get("csv-format", True),
            "data": value.get("data", ""),
        }
        if not entry["data"]:
            return "bytes Kea does not report" if id(getattr(value, "as_sent", None)) in unreported else "no value"
        if _opts.is_text_entry(entry, family):
            return _clip(_shown("data", _opts.text_from_kea(entry["data"])))
        return _clip(_shown("data", str(_opts.hex_text(entry, family) or entry["data"])))
    if kind == "subnet":
        where = f" in {value['(network)']}" if value.get("(network)") else ""
        return _clip(f"{value.get('subnet')}{where}")
    if kind == "setting" and not isinstance(value, (dict, list)):
        return _clip(_shown(key[1], value))
    return "there"


def _option_name(key: str) -> str:
    space, _sep, code = key.rpartition(":")
    return f"option {code}" if space in _opts.SPACE.values() else f"option {code} of space {space}"


def _item_name(step: tuple) -> str:
    """One entry of a list, by what it is rather than by where it stands."""
    if step[0] == "option":
        return _option_name(step[1])
    if step[0] == "definition":
        return f"definition of option {step[2]}"
    if step[0] == "pool":
        return f"pool {step[1]}"
    if step[0] == "prefix":
        return f"prefix pool {step[1]}"
    return f"reservation {step[2]}"


def _setting(steps: tuple) -> str:
    """The steps to a setting in words: `pool 10.0.0.10-10.0.0.20, client-classes`."""
    words: list = []
    for step in steps:
        if isinstance(step, (tuple, int)):
            # an entry of a list takes the place of the list's own name
            name = (
                _item_name(step) if isinstance(step, tuple) else f"{words[-1] if words else 'value'} entry {step + 1}"
            )
            words[-1:] = [name]
        else:
            words.append("shared network" if step == "(network)" else step)
    return ", ".join(words)


def _at(value, steps: tuple):
    for step in steps:
        if isinstance(step, tuple):
            names = [(item, _identity(item)) for item in value] if isinstance(value, list) else []
            value = next((item for item, name in names if name and _alike(step, name)), _ABSENT)
            continue
        try:
            value = value[step]
        except (KeyError, IndexError, TypeError):
            # a value written as "" is left out of the object, and is still what that server holds
            return "" if getattr(value, "as_sent", {}).get(step) == "" else _ABSENT
    return value


def _at_setting(value, steps: tuple, unreported) -> str:
    """The words for one server's value of the setting at `steps`. An option's `data` is printed as the option is, so that bytes the daemon does not
    report are not read as nothing."""
    if steps and steps[-1] == "data":
        holder = _at(value, steps[:-1])
        if isinstance(holder, dict) and "(key)" in holder:
            space, _sep, code = holder["(key)"].rpartition(":")
            return _short(("option", (space, _text.whole(code, code))), holder, unreported)
    return _clip(_shown(".".join(str(s) for s in steps), _at(value, steps)))


def _forced(name: str, force) -> str:
    """One server's value in force and where it comes from."""
    if force is None:
        return "not there"
    value, level = force
    if value is _UNSET or value is _UNKNOWN:
        return _shown(name, value)
    return f"{_clip(_shown(name, value))}, " + ("Kea's default" if level == "default" else f"from {_LEVELS[level]}")


def _given_words(code_key: tuple, given, unreported) -> str:
    if given is None:
        return "not set"
    words = []
    for entry in given.entries:
        text = _short(("option", code_key), entry, unreported)
        classes = entry.get(_classes.NEW_GUARD) or entry.get(_classes.OLD_GUARD)
        if classes:
            text += f" for class {_shown('client-classes', classes)} only"
        words.append(text)
    flags = (", always sent" if given.always else "") + (", never sent" if given.never else "")
    return f"{' and '.join(words)}{flags}, from {_LEVELS[given.level]}"


def _said(item, names: list, hidden: list) -> str:
    """What the servers would end with, for one item: its own short form where that tells them apart, else the first setting that differs. `hidden`
    is, per server, the entries whose bytes its daemon does not report."""
    key, values = item

    def each(texts: list) -> str:
        return "; ".join(f"{name}: {text}" for name, text in zip(names, texts, strict=True))

    if key[0] == "class-order":
        return each([", then ".join(order) or "none" for order in values])
    if key[0] == "given":
        texts = [_given_words(key[1][1], value, held) for value, held in zip(values, hidden, strict=True)]
        return each(texts) if len(set(texts)) > 1 else "with different settings: " + each(texts)
    if key[0] == "definition":
        texts = [_clip(_shown("option-def", value)) if value else "no definition" for value in values]
        return each(texts) if len(set(texts)) > 1 else "with different settings"
    if item.forces is not None:
        name = item.steps[0]
        return f"{name}: " + each([_forced(name, force) for force in item.forces])
    shown = [_short(key, value, held) for value, held in zip(values, hidden, strict=True)]
    if len(set(shown)) > 1:
        said = each(shown)
        return f"test: {said}" if key[0] == "class" and all(value is not None for value in values) else said
    steps = item.steps
    setting = _setting(steps) or "value"
    texts = [_at_setting(value, steps, held) for value, held in zip(values, hidden, strict=True)]
    if len(set(texts)) == 1:  # the two differ past what is shown
        return f"with a different {setting}"
    return f"{setting}: " + each(texts)


def _together(items: list, service: str) -> str:
    """The label of items that say the same: a setting or an option many subnets take from one place is said once."""
    if len(items) == 1:
        return label(items[0][0], service)
    if items[0][0][0] == "given":
        sids = [str(item[0][1][0]) for item in items]
        more = f" and {len(sids) - 3} more" if len(sids) > 3 else ""
        return f"the option {_named_option(items[0][0][1][1], service)} given to subnets {', '.join(sids[:3])}{more}"
    names = [label(item[0], service) for item in items]
    more = f" and {len(names) - 3} more" if len(names) > 3 else ""
    return ", ".join(names[:3]) + more


def describe(found: list, names: list, service: str, limit: int = 6, over_api: list | None = None) -> str:
    """One clause per thing that differs: what it is and what each server would end with, down to the first setting that differs (Q289, NK). `names`
    are the servers', in the order of the values; `over_api` marks the servers read over Kea's API, whose daemon may not report an option's bytes."""
    groups: dict = {}
    for at, item in enumerate(found):
        hidden = [
            held if over_api and over_api[n] else frozenset()
            for n, held in enumerate(item.unreported or [frozenset()] * len(names))
        ]
        said = _said(item, names, hidden)
        if item.forces is not None:
            group = ("inherited", said)
        elif item[0][0] == "given":
            group = ("given", item[0][1][1], said)
        else:
            group = ("one", at)
        groups.setdefault(group, (said, []))[1].append(item)
    out = [f"{_together(items, service)} ({said})" for said, items in list(groups.values())[:limit]]
    if len(groups) > limit:
        out.append(f"and {len(groups) - limit} more")
    return ", ".join(out)

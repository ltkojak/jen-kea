"""(Q288, LJ) What an import changes on each server, compared object by object. Pure: no I/O.

An import is written to every server that takes changes, so the servers have to END with the same import, not only be given the same reservations and
new subnets. This module splits a configuration into the objects an import can touch (client classes, global options, option definitions, shared
networks, subnets wherever they stand, any other setting it changed), and compares each one across the servers: what any server's candidate changed,
and everything the file would write onto an empty configuration (a class or an option a server "already has, kept as it is" is in the file and is
not in that server's change).
"""

import json
import re

from jen.services import dhcp_options as _opts
from jen.services import kea_api_config as _api
from jen.services import kea_classes as _classes
from jen.services import kea_config_view as _view
from jen.services.secret_keys import without_credentials

_SECTION = {"dhcp4": ("Dhcp4", "subnet4"), "dhcp6": ("Dhcp6", "subnet6")}
# a person's words about an object are no part of what the daemon does with it
_WORDS = ("comment", "user-context")
_EMPTY = ([], {}, "", None)
# (Q289, NK) a key one side does not have, and a value nobody can say
_ABSENT = object()
_UNKNOWN = object()
# (Q289, NK) a boot field written as "" is not set, and is inherited: `config-get` drops it at a network and a subnet, while it keeps an empty DDNS or
# host-name setting, which turns the one above off (asked of real kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4)
_UNSET_WHEN_EMPTY = ("next-server", "server-hostname", "boot-file-name")
# (Q289, NK) Kea's older names of the class attachments, which a file of 3.0 or 3.2 may hold while `config-get` answers the new ones
_OLD_NAMES = {
    _classes.OLD_GUARD: _classes.NEW_GUARD,
    _classes.OLD_ADDITIONAL: _classes.NEW_ADDITIONAL,
    _classes.OLD_ONLY: _classes.NEW_ONLY,
}


class _Held(dict):
    """A normalized object that remembers the one it was made from: a value written as empty is left out of the comparison and is still what that server holds."""

    as_sent: dict = {}


class _Found(tuple):
    """`(key, values)` of one object the servers would not end with the same; `steps` leads to the first setting of it that differs."""

    steps: tuple = ()


def _family(service: str) -> str:
    return "v6" if service == "dhcp6" else "v4"


def _section(cfg, service) -> dict:
    found = (cfg or {}).get(_SECTION[service][0])
    return found if isinstance(found, dict) else {}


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
    for entry in section.get("client-classes") or []:
        if isinstance(entry, dict):
            out[("class", str(entry.get("name")))] = entry
    for entry in section.get("option-data") or []:
        if isinstance(entry, dict):
            key = ("option", _opts.entry_key(entry, family))
            # one option written twice is two entries to Kea: keep both, so that neither copy hides the other
            out[key] = (
                dict(out[key], again=[*out[key].get("again", []), _option(entry, family)]) if key in out else entry
            )
    for entry in section.get("option-def") or []:
        if isinstance(entry, dict):
            out[("option-def", (entry.get("space") or _opts.SPACE[family], entry.get("code")))] = entry
    for network in section.get("shared-networks") or []:
        if isinstance(network, dict):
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


def _option(entry: dict, family: str) -> dict:
    """An option entry without what Kea takes for granted, identified by (space, code) whether it was written by code or by name."""
    out = {k: v for k, v in entry.items() if k not in ("code", "name", "space", *_WORDS) and v not in _EMPTY}
    for key, default in (("csv-format", True), ("always-send", False), ("never-send", False)):
        if out.get(key) == default:
            del out[key]
    if isinstance(out.get("data"), str) and entry.get("csv-format", True):
        out["data"] = re.sub(r"(?<!\\),\s+", ",", out["data"].strip())
    out["(key)"] = "{}:{}".format(*_opts.entry_key(entry, family))
    return out


def _normal(value, family: str, name: str = ""):
    """`value` as two servers' copies are compared: no comments, no empty values, options and pools in one order."""
    if isinstance(value, dict):
        out = _Held()
        out.as_sent = value
        for key, item in value.items():
            if key in _WORDS or item in _EMPTY:
                continue
            item = _normal(item, family, key)
            if item not in _EMPTY:
                out[key] = item
        return out
    if isinstance(value, list):
        if name == "option-data":
            return sorted((_option(o, family) for o in value if isinstance(o, dict)), key=lambda o: o["(key)"])
        items = [_normal(item, family) for item in value]
        if name in ("pools", "pd-pools"):
            items.sort(key=lambda p: json.dumps(p, sort_keys=True, default=str))
        return items
    return value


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
    elif key[0] == "option-def" and not value.get("space"):
        value = dict(value, space=_opts.SPACE[family])  # Kea writes the space into every definition
    return _normal(value, family)


def _in_force(key: str, above: tuple, defaults):
    """(Q289, NK) What the server whose scopes are `above` (the section first) has for `key`: its nearest scope that says it, else what its daemon writes
    out at the top. A lifetime's bound follows the lifetime at the scope that sets one. `_UNKNOWN` when neither says."""
    names = [key] + ([_api._BOUND_OF[key]] if key in _api._BOUND_OF else [])
    for scope in reversed(above):
        said = getattr(scope, "as_sent", scope)
        for name in names:
            if name in said and not (name in _UNSET_WHEN_EMPTY and said[name] == ""):
                return said[name]
    scalars = getattr(defaults, "scalars", None) or {}
    for name in names:
        if name in scalars:
            return scalars[name]
    return _UNKNOWN


def _same(path: str, key: str, holder: tuple, other: tuple) -> bool:
    """Whether a key only one side has leaves the two the same: Kea wrote it out by itself.

    `holder` / `other` are `(defaults, above, as_reply)` of the server that has the key and of the one that does not. The holder needs recorded
    `defaults`, and `kea_api_config.is_default`, the one test the file proof uses, says the key's VALUE is a default at that place. (Q289, NK) `is_default`
    looks only at the holder's own configuration, so the value must also be what the other server has in force: a network that says the global value its
    file holds is not the same as a network with nothing beside another global. A boot field of a class or reservation is inherited from nowhere.
    `as_reply` (the API server of a pair whose other server is read from its file) is judged by `is_default` alone."""
    defaults, above, as_reply = holder
    value = above[-1][key]
    if not defaults or not _api.is_default(path, value, defaults, above):
        return False
    if as_reply or isinstance(value, (dict, list)):
        return True
    if key in _api._OWN_EMPTY and _api._holds_its_own_boot_fields(_api._INDEX.sub("[]", path)):
        return True
    theirs = _in_force(key, other[1], other[0])
    return theirs is _UNKNOWN or _api._same_scalar(value, theirs)


def _written_empty(a: dict, b: dict, path: str, a_server: tuple, b_server: tuple):
    """(Q289, NK) The key one server writes as `""` and the other leaves out, where the other then has something from above: `""` turns a global suffix
    or character set off, and does nothing for a boot field. Neither normalized object holds it. None when there is no such key."""
    if _api._holds_its_own_boot_fields(_api._INDEX.sub("[]", f"{path}._")):
        return None  # a class or reservation inherits none of its own
    for holder, other, theirs_in in ((a, b_server, b), (b, a_server, a)):
        for key, value in getattr(holder, "as_sent", {}).items():
            if (
                value != ""
                or key in (*_WORDS, *_UNSET_WHEN_EMPTY)
                or key in a
                or key in b
                or key in getattr(theirs_in, "as_sent", {})
            ):
                continue
            theirs = _in_force(key, other[1], other[0])
            if theirs is not _UNKNOWN and theirs not in _EMPTY:
                return key
    return None


def _order(key: str) -> tuple:
    # a lifetime's bounds follow the lifetime, so the lifetime a person set is named first
    return (key in _api._BOUND_OF, key)


def _first(a, b, path: str, a_server: tuple, b_server: tuple, steps: tuple = ()):
    """None when two normalized values are the same, else the steps (keys and list positions) to the first setting that differs.

    `a_server` / `b_server` are `(defaults, above, as_reply)` of the server each value is from (`_same`): `above` the objects of its configuration
    that hold the value, the section first. A list or a value a person set is a difference, whatever its path.

    One address pool has more than one spelling (`a - b` in a file Jen wrote, `a-b` or the prefix from `config-get`), so a `pools[].pool` is compared
    by the addresses it names, by the same rule as the file proof."""
    if isinstance(a, dict) and isinstance(b, dict):
        a_in = (a_server[0], (*a_server[1], a), a_server[2])
        b_in = (b_server[0], (*b_server[1], b), b_server[2])
        for key in sorted(set(a) | set(b), key=_order):
            here = f"{path}.{key}" if path else key
            if key in a and key in b:
                found = _first(a[key], b[key], here, a_in, b_in, (*steps, key))
                if found is not None:
                    return found
            elif not (_same(here, key, a_in, b_in) if key in a else _same(here, key, b_in, a_in)):
                return (*steps, key)
        blank = _written_empty(a, b, path, a_in, b_in)
        return None if blank is None else (*steps, blank)
    if isinstance(a, list) and isinstance(b, list):
        # two lists of options that hold different options are named as lists, not by the first position
        codes = [[item.get("(key)") for item in side if isinstance(item, dict)] for side in (a, b)]
        if len(a) != len(b) or codes[0] != codes[1]:
            return steps
        for at, (x, y) in enumerate(zip(a, b, strict=True)):
            found = _first(x, y, f"{path}[{at}]", a_server, b_server, (*steps, at))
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


def _above(value, section: dict) -> tuple:
    """The objects of one server's configuration above a compared object, the section first: a subnet's shared network is between the two, and Kea
    writes into a subnet what it inherits from either."""
    name = value.get("(network)") if isinstance(value, dict) else None
    if not name:
        return (section,)
    networks = section.get("shared-networks") or []
    return (section, *[n for n in networks if isinstance(n, dict) and n.get("name") == name][:1])


def _part_difference(key, a, b, service: str, a_server: tuple, b_server: tuple):
    """None when two servers' copies of one object are the same, else the steps to the first setting that differs (`()` when one server lacks it).
    `a_server` / `b_server` are `(defaults, section, as_reply)` of the two."""
    if a is None or b is None:
        return None if a is b else ()
    templates = _PATHS.get(key[0]) or (key[1],)
    subnet_key = _SECTION[service][1]
    a_side = (a_server[0], _above(a, a_server[1]), a_server[2])
    b_side = (b_server[0], _above(b, b_server[1]), b_server[2])
    found = [_first(a, b, template.format(subnet=subnet_key), a_side, b_side) for template in templates]
    if None in found:
        return None
    return found[-1] if isinstance(a, dict) and a.get("(network)") else found[0]


def differences(
    origs: list,
    candidates: list,
    reference,
    service: str,
    writes_out: list,
    as_reply: list | None = None,
    versions: list | None = None,
) -> list:
    """The objects the servers would not end with the same, as `[(key, [value on each server, None where it has none])]`.

    `origs` and `candidates` are each server's configuration before and after the import, in one order; `reference` is what the mapper makes of an
    empty configuration; `writes_out` is, per server, the recorded defaults of its daemon's version (`kea_api_config.defaults_for`: what Kea writes
    into a reply by itself, and into a file it writes), None where they cannot be known; `as_reply` marks, per server, the one read over the API
    beside one read from its file (`_same`); `versions` is each daemon's version text (`_reads_old_names`)."""
    family = _family(service)
    before = [parts(cfg, service) for cfg in origs]
    after = [parts(cfg, service) for cfg in candidates]
    written: dict = dict.fromkeys(parts(reference, service))
    for old, new in zip(before, after, strict=True):
        for key in [*new, *old]:
            if _normal_part(key, old.get(key), family) != _normal_part(key, new.get(key), family):
                written[key] = None
    servers = [
        (defaults, _section(cfg, service), reply)
        for defaults, cfg, reply in zip(writes_out, candidates, as_reply or [False] * len(candidates), strict=True)
    ]
    reads = [_reads_old_names(v) for v in versions or [""] * len(candidates)]
    out = []
    for key in written:
        values = [_normal_part(key, new.get(key), family, read) for new, read in zip(after, reads, strict=True)]
        for at in range(1, len(values)):
            steps = _part_difference(key, values[0], values[at], service, servers[0], servers[at])
            if steps is not None:
                found = _Found((key, values))
                found.steps = steps
                out.append(found)
                break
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


def label(key, service: str) -> str:
    """The object in words."""
    kind, identity = key
    if kind == "class":
        return f"the class {identity!r}"
    if kind == "option":
        table = _opts.V6_OPTIONS if service == "dhcp6" else _opts.V4_OPTIONS
        space, code = identity
        name = (table.get(code) or {}).get("name") if space == _opts.SPACE[_family(service)] else None
        return f"the global option {name}" if name else f"the global option {code} of space {space}"
    if kind == "option-def":
        return f"the option definition for code {identity[1]}"
    if kind == "network":
        return f"the shared network {identity!r}"
    if kind == "subnet":
        return f"subnet {identity}"
    return f"the setting {identity}"


def _clip(text: str, limit: int = 60) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _short(key, value) -> str:
    kind = key[0]
    if value is None:
        return "not there"
    if kind == "class":
        return _clip(str(value.get("test") or value.get("template-test") or "no test"))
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
        if _opts.is_text_entry(entry, family):
            return _clip(_opts.text_from_kea(entry["data"]))
        return _clip(str(_opts.hex_text(entry, family) or entry["data"]))
    if kind == "subnet":
        where = f" in {value['(network)']}" if value.get("(network)") else ""
        return _clip(f"{value.get('subnet')}{where}")
    if kind == "setting" and not isinstance(value, (dict, list)):
        return _clip(str(value))
    return "there"


def _item_name(item, key: str, at: int) -> str:
    """One entry of the list `key`, by what it is rather than by where it stands."""
    if isinstance(item, dict):
        if "(key)" in item:
            return _option_name(item["(key)"])
        if "pool" in item:
            return f"pool {item['pool']}"
        if "prefix" in item:
            return f"prefix pool {item['prefix']}"
        for identifier in _api.RESERVATION_IDENTIFIER_KEYS:
            if identifier in item:
                return f"reservation {item[identifier]}"
    return f"{key} entry {at + 1}"


def _option_name(key: str) -> str:
    space, _sep, code = key.rpartition(":")
    return f"option {code}" if space in _opts.SPACE.values() else f"option {code} of space {space}"


def _setting(value, steps: tuple) -> str:
    """The steps to a setting in words: `pool 10.0.0.10-10.0.0.20, client-classes`."""
    words: list = []
    for at, step in enumerate(steps):
        if isinstance(step, int):
            words[-1] = _item_name(value[step], str(steps[at - 1]), step)
        else:
            words.append("shared network" if step == "(network)" else step)
        value = value.get(step) if isinstance(value, dict) else value[step]
    return ", ".join(words)


def _at(value, steps: tuple):
    for step in steps:
        try:
            value = value[step]
        except (KeyError, IndexError, TypeError):
            # a value written as "" is left out of the object, and is still what that server holds
            return "" if getattr(value, "as_sent", {}).get(step) == "" else _ABSENT
    return value


def _value(name: str, value) -> str:
    """A setting's value as the refusal prints it: never a secret, and no password that stands inside an address."""
    if value is _ABSENT:
        return "not set"
    if _api._secret_path(name):
        return "not shown"
    if isinstance(value, str):
        return without_credentials(value) if value else '""'
    if isinstance(value, list):
        return ", ".join(_value(name, item) for item in value) if value else "none"
    if isinstance(value, dict):
        if "(key)" in value:
            return _option_name(value["(key)"])
        for held in ("pool", "prefix", *_api.RESERVATION_IDENTIFIER_KEYS):
            if held in value:
                return str(value[held])
        return ", ".join(f"{key} {_value(f'{name}.{key}', item)}" for key, item in value.items())
    return json.dumps(value, default=str)


def _said(item, names: list) -> str:
    """What the servers would end with, for one object: its own short form where that tells them apart, else the first setting that differs."""
    key, values = item
    shown = [_short(key, value) for value in values]
    if len(set(shown)) > 1:
        said = "; ".join(f"{name}: {text}" for name, text in zip(names, shown, strict=True))
        return f"test: {said}" if key[0] == "class" and all(value is not None for value in values) else said
    steps = getattr(item, "steps", None)
    if steps is None:
        return "with different settings"
    first = next(value for value in values if _at(value, steps) is not _ABSENT)
    setting = _setting(first, steps) or "value"
    texts = [_clip(_value(".".join(str(s) for s in steps), _at(value, steps))) for value in values]
    if len(set(texts)) == 1:  # the two differ past what is shown
        return f"with a different {setting}"
    return f"{setting}: " + "; ".join(f"{name}: {text}" for name, text in zip(names, texts, strict=True))


def describe(found: list, names: list, service: str, limit: int = 6) -> str:
    """One clause per object: what it is and what each server would end with, down to the first setting that differs (Q289, NK). `names` are the
    servers', in the order of the values."""
    out = [f"{label(item[0], service)} ({_said(item, names)})" for item in found[:limit]]
    if len(found) > limit:
        out.append(f"and {len(found) - limit} more")
    return ", ".join(out)

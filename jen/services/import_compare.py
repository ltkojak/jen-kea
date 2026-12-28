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
from jen.services import kea_config_view as _view

_SECTION = {"dhcp4": ("Dhcp4", "subnet4"), "dhcp6": ("Dhcp6", "subnet6")}
# a person's words about an object are no part of what the daemon does with it
_WORDS = ("comment", "user-context")
_EMPTY = ([], {}, "", None)


def _family(service: str) -> str:
    return "v6" if service == "dhcp6" else "v4"


def _section(cfg, service) -> dict:
    found = (cfg or {}).get(_SECTION[service][0])
    return found if isinstance(found, dict) else {}


def parts(cfg, service: str) -> dict:
    """`{key: value}` of one configuration. A key is `(kind, identity)`: ("class", name), ("option", (space, code or name)), ("option-def", (space, code)),
    ("network", name), ("subnet", id), ("setting", top-level key). A network's value is its own settings without its subnets and without its interface
    (the hosts of a pair name their cards differently, and the import does not write it); a subnet's value carries the name of the network it is in."""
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
        out[("subnet", subnet.get("id"))] = dict(subnet, **{"(network)": network or ""})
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
    out["(key)"] = str(_opts.entry_key(entry, family))
    return out


def _normal(value, family: str, name: str = ""):
    """`value` as two servers' copies are compared: no comments, no empty values, options and pools in one order."""
    if isinstance(value, dict):
        out = {}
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


def _normal_part(key, value, family: str):
    if value is None:
        return None
    if key[0] == "option":
        return _option(value, family)
    return _normal(value, family)


def _same(a, b, path: str, a_server: tuple, b_server: tuple) -> bool:
    """Whether two normalized values are the same.

    `a_server` / `b_server` are `(defaults, above)` of the server each value is from: `defaults` the recorded defaults of its daemon's version when
    it was read over the API beside a server read from its file (else None), `above` the objects of its configuration that hold the value, the section
    first. A key only one side has is no difference when Kea wrote it out by itself: that side has `defaults`, and `kea_api_config.is_default`, the
    one test the file proof uses, says the key's VALUE is a default too (inherited from `above`, or what Kea writes at that path). A list or a value
    a person set is a difference, whatever its path.

    One address pool has more than one spelling (`a - b` in a file Jen wrote, `a-b` or the prefix from `config-get`), so a `pools[].pool` is compared
    by the addresses it names, by the same rule as the file proof."""
    if isinstance(a, dict) and isinstance(b, dict):
        a_server = (a_server[0], (*a_server[1], a))
        b_server = (b_server[0], (*b_server[1], b))
        for key in set(a) | set(b):
            here = f"{path}.{key}" if path else key
            if key in a and key in b:
                if not _same(a[key], b[key], here, a_server, b_server):
                    return False
                continue
            holder, (defaults, above) = (a, a_server) if key in a else (b, b_server)
            if not defaults or not _api.is_default(here, holder[key], defaults, above):
                return False
        return True
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_same(x, y, f"{path}[]", a_server, b_server) for x, y in zip(a, b, strict=True))
    if type(a) is not type(b):
        return False
    return a == b or (isinstance(a, str) and _api._is_pool_path(path) and _api._same_pool(a, b))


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


def _same_part(key, a, b, service: str, a_server: tuple, b_server: tuple) -> bool:
    """Whether two servers' copies of one object are the same. `a_server` / `b_server` are `(defaults, section)` of the two."""
    if a is None or b is None:
        return a is b
    templates = _PATHS.get(key[0]) or (key[1],)
    subnet_key = _SECTION[service][1]
    a_side = (a_server[0], _above(a, a_server[1]))
    b_side = (b_server[0], _above(b, b_server[1]))
    return any(_same(a, b, template.format(subnet=subnet_key), a_side, b_side) for template in templates)


def differences(origs: list, candidates: list, reference, service: str, writes_out: list) -> list:
    """The objects the servers would not end with the same, as `[(key, [value on each server, None where it has none])]`.

    `origs` and `candidates` are each server's configuration before and after the import, in one order; `reference` is what the mapper makes of an
    empty configuration; `writes_out` is, per server, the recorded defaults of its daemon's version (`kea_api_config.defaults_for`: what Kea writes
    into a reply by itself) when that server's configuration was read over the API and another's was not, else None."""
    family = _family(service)
    before = [parts(cfg, service) for cfg in origs]
    after = [parts(cfg, service) for cfg in candidates]
    written: dict = dict.fromkeys(parts(reference, service))
    for old, new in zip(before, after, strict=True):
        for key in [*new, *old]:
            if _normal_part(key, old.get(key), family) != _normal_part(key, new.get(key), family):
                written[key] = None
    servers = [(defaults, _section(cfg, service)) for defaults, cfg in zip(writes_out, candidates, strict=True)]
    out = []
    for key in written:
        values = [_normal_part(key, new.get(key), family) for new in after]
        if any(
            not _same_part(key, values[0], value, service, servers[0], servers[at])
            for at, value in enumerate(values)
            if at
        ):
            out.append((key, values))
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


def describe(found: list, names: list, service: str, limit: int = 6) -> str:
    """One clause per object: what it is and what each server would end with. `names` are the servers', in the order of the values."""
    out = []
    for key, values in found[:limit]:
        shown = [_short(key, value) for value in values]
        if len(set(shown)) == 1:
            said = "with different settings"
        else:
            said = "; ".join(f"{name}: {text}" for name, text in zip(names, shown, strict=True))
        out.append(f"{label(key, service)} ({said})")
    if len(found) > limit:
        out.append(f"and {len(found) - limit} more")
    return ", ".join(out)

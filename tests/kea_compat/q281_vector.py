"""
tests/kea_compat/q281_vector.py
────────────────────────────────
(Q281) The pure half of the proof of Jen's IPv6 options, client classes and DDNS: reads `tests/vectors/q281_config6.json` and replays it with Jen's own engine
(`jen/services/kea_config_edit.py`). No network, no database. The compat test (`test_q281_config6.py`), the pure test (`tests/test_q281_config6_vectors.py`) and the
real-Kea runner of the pass use this one reader, so the three never disagree about what a case means.

A case is `{"name", "calls", "codes", "expect"}` (and, for a call a route makes, `"route"` and `"form"`). `calls` is the sequence made on the base document: an engine
call `{"function", "args", "kwargs"}` or a raw operation `{"raw": "set"|"append"|"delete", "path": [...], "value": ...}` (a document the engine would not make, or a
file the operator had before: the path is relative to the `Dhcp6` section, an integer is a list index and may be negative). `codes` is the engine's code of each
engine call, in order. `expect` is a list of `{"at": path, "equals": value}` or `{"at": path, "absent": true}` that must hold of the document the calls leave.
A key that is a pool is `{"tuple": [subnet id, "pool string"]}` (JSON has no tuple; the engine takes one).
"""

import copy
import json
import pathlib

from jen.services import kea_config_edit as edit

PATH = pathlib.Path(__file__).resolve().parent.parent / "vectors" / "q281_config6.json"
ENGINE = (
    "set_option6",
    "remove_option6",
    "upsert_class6",
    "delete_class6",
    "reorder_class6",
    "attach_class6",
    "set_ddns6",
)
#: the keys of a `Dhcp6` section that say something about DDNS: the compat daemon's own `config-get` holds a default for each, a FILE does not, so a document that
#: models the file Jen writes starts without them
DDNS_KEYS = (
    "dhcp-ddns",
    "ddns-send-updates",
    "ddns-override-no-update",
    "ddns-override-client-update",
    "ddns-replace-client-name",
    "ddns-generated-prefix",
    "ddns-qualifying-suffix",
    "ddns-update-on-renew",
    "ddns-conflict-resolution-mode",
    "ddns-use-conflict-resolution",
    "hostname-char-set",
    "hostname-char-replacement",
    "ddns-ttl",
    "ddns-ttl-percent",
    "ddns-ttl-min",
    "ddns-ttl-max",
)
GROUPS = ("options", "classes", "ddns")


def load() -> dict:
    return json.loads(PATH.read_text(encoding="utf-8"))


def decode(value):
    """JSON -> what the engine takes: `{"tuple": [...]}` is a tuple, at any depth."""
    if isinstance(value, dict):
        if set(value) == {"tuple"}:
            return tuple(decode(v) for v in value["tuple"])
        return {k: decode(v) for k, v in value.items()}
    if isinstance(value, list):
        return [decode(v) for v in value]
    return value


def apply_call(dhcp6: dict, call: dict) -> tuple:
    """`(new Dhcp6 section, the engine's code)`. `call` is `{"function", "args", "kwargs"}`: an engine function of `ENGINE`."""
    if call["function"] not in ENGINE:
        raise ValueError(f"not an engine function: {call['function']}")
    cfg, code = getattr(edit, call["function"])(
        {"Dhcp6": copy.deepcopy(dhcp6)}, *decode(call["args"]), **decode(call.get("kwargs") or {})
    )
    return cfg["Dhcp6"], code


def _walk(node, path):
    for step in path:
        node = node[step]
    return node


def apply_raw(dhcp6: dict, op: dict) -> dict:
    """A change made past the engine: one value set, appended or deleted at a path of the `Dhcp6` section."""
    dhcp6 = copy.deepcopy(dhcp6)
    path, kind = op["path"], op["raw"]
    parent = _walk(dhcp6, path[:-1])
    last = path[-1]
    if kind == "set":
        parent[last] = copy.deepcopy(op["value"])
    elif kind == "append":
        if last not in parent:
            parent[last] = []
        parent[last].append(copy.deepcopy(op["value"]))
    elif kind == "delete":
        del parent[last]
    else:
        raise ValueError(f"unknown raw operation {kind}")
    return dhcp6


def apply_calls(start: dict, calls: list) -> tuple:
    """`(document, [engine code of each engine call])` after every call of `calls` in order, made on `start`."""
    doc, codes = start, []
    for call in calls:
        if "raw" in call:
            doc = apply_raw(doc, call)
        else:
            doc, code = apply_call(doc, call)
            codes.append(code)
    return doc, codes


def with_base(daemon_dhcp6: dict, base: dict) -> dict:
    """The daemon's own `Dhcp6` section with the vector's base in place of what Jen's routes edit: subnets, shared networks, client classes, global options and every DDNS
    key (the daemon holds a default for each, a file says nothing). Every other key (hook libraries, databases, control sockets, the server id) stays the daemon's, so
    the document is one this daemon can run."""
    doc = copy.deepcopy(daemon_dhcp6)
    for key in DDNS_KEYS:
        doc.pop(key, None)
    for key in ("subnet6", "shared-networks", "client-classes", "option-data"):
        if key in base:
            doc[key] = copy.deepcopy(base[key])
        else:
            doc.pop(key, None)
    return doc


def holds(doc: dict, expect: list) -> list:
    """The assertions of `expect` that `doc` does not satisfy, as sentences (empty when every one holds)."""
    wrong = []
    for item in expect:
        try:
            got = _walk(doc, item["at"])
            present = True
        except (KeyError, IndexError, TypeError):
            got, present = None, False
        if item.get("absent"):
            if present:
                wrong.append(f"{item['at']} should be absent, it is {got!r}")
        elif not present:
            wrong.append(f"{item['at']} is missing")
        elif got != item["equals"]:
            wrong.append(f"{item['at']} is {got!r}, not {item['equals']!r}")
    return wrong


def cases(vector: dict, group: str) -> list:
    return vector[group]


def case_document(start: dict, case: dict) -> tuple:
    """`(document, codes)` of one case, made on `start`."""
    return apply_calls(start, case["calls"])


def version_key(text: str) -> str:
    """`"3.0"` for a Kea version text such as `3.0.5` or `3.3.4-git`: the line of releases a page_only row answers for."""
    head = (text or "").strip().split()[0] if (text or "").strip() else ""
    parts = head.replace("-", ".").split(".")
    return ".".join(parts[:2])

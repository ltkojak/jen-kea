"""
tests/kea_compat/config6_vector.py
───────────────────────────────────
(Q280) The pure half of the IPv6 configuration proof: reads `tests/vectors/q280_config6.json` and replays it with Jen's own engine
(`jen/services/kea_config_edit.py`). No network, no database.

The vector holds, for each step an operator takes on the Subnets page, the FORM that was posted and the CALL the route made to the engine (recorded by a spy
while the route ran: `tests/test_q280_config6_vectors.py` re-records it on every run and fails on a difference, so the calls are never retyped here). The compat
test replays the calls on the configuration of a real kea-dhcp6 and asks the daemon (`config-test`); the refused cases are what the page would not let through,
made with the engine past the page's checks, to learn that Kea refuses them too.
"""

import copy
import json
import pathlib

from jen.services import kea_config_edit as edit

PATH = pathlib.Path(__file__).resolve().parent.parent / "vectors" / "q280_config6.json"
ENGINE = (
    "add_subnet6",
    "delete_subnet6",
    "create_shared_network6",
    "delete_shared_network6",
    "move_subnet6",
    "set_pd_pools6",
)


def load() -> dict:
    return json.loads(PATH.read_text(encoding="utf-8"))


def apply_call(dhcp6: dict, call: dict) -> tuple:
    """`(new Dhcp6 section, the engine's code)`. `call` is `{"function", "args", "kwargs"}`: an engine function of `ENGINE`."""
    if call["function"] not in ENGINE:
        raise ValueError(f"not an engine function: {call['function']}")
    cfg, code = getattr(edit, call["function"])(
        {"Dhcp6": copy.deepcopy(dhcp6)}, *copy.deepcopy(call["args"]), **copy.deepcopy(call["kwargs"])
    )
    return cfg["Dhcp6"], code


def apply_raw(dhcp6: dict, op: dict) -> dict:
    """A document the engine would refuse to make: one subnet block or one network block appended as it is, no check."""
    dhcp6 = copy.deepcopy(dhcp6)
    block = copy.deepcopy(op["block"])
    if op["raw"] == "subnet6":
        dhcp6.setdefault("subnet6", []).append(block)
    elif op["raw"] == "network":
        dhcp6.setdefault("shared-networks", []).append(block)
    elif op["raw"] == "subnet6-in":
        for network in dhcp6["shared-networks"]:
            if network["name"] == op["network"]:
                network.setdefault("subnet6", []).append(block)
                break
        else:
            raise ValueError(f"no network {op['network']}")
    else:
        raise ValueError(f"unknown raw operation {op['raw']}")
    return dhcp6


def with_base(daemon_dhcp6: dict, base: dict) -> dict:
    """The daemon's own `Dhcp6` section with the subnets and shared networks of the vector's base in place of its own: every other key (hook libraries,
    databases, control sockets, the server id) stays the daemon's, so the document is one this daemon can run."""
    doc = copy.deepcopy(daemon_dhcp6)
    doc["subnet6"] = copy.deepcopy(base["subnet6"])
    doc["shared-networks"] = copy.deepcopy(base["shared-networks"])
    return doc


def step_documents(start: dict, steps: list) -> list:
    """`[(name, document, code)]`: each step's call applied to the document the step before it left."""
    out = []
    doc = start
    for step in steps:
        doc, code = apply_call(doc, step["call"])
        out.append((step["name"], doc, code))
    return out


def refused_document(start: dict, case: dict) -> dict:
    """The document of one refused case, made on `start`."""
    doc = start
    for op in case["ops"]:
        doc = apply_raw(doc, op) if "raw" in op else apply_call(doc, op)[0]
    return doc

"""
tests/test_q290_i_bounds.py
───────────────────────────
(Q290, lane I, D-I9) A lifetime bound Kea writes into a scope because a scope ABOVE set it is Kea's own writing, not a difference between the file
and the daemon. Pure. The shapes are what kea-dhcp4 and kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 answered to `config-get` (`pass/q290/I/cells/lt9.py`):
7.4.2 said "the daemon holds `max-valid-lifetime`, the file says nothing" for every configuration with a bound at the top.
"""

import copy

import pytest

from jen.services import kea_api_config as A

DEFAULTS = A.load_vector("3.0.5")[0]


def _pair(top, network=None, subnet=None):
    """(the file, what the daemon answers): each scope of the answer says the lifetime in force and both bounds as Kea writes them."""
    sub = {"id": 1, "subnet": "10.1.0.0/24", **(subnet or {})}
    file = {"Dhcp4": dict(top)}
    if network is None:
        file["Dhcp4"]["subnet4"] = [sub]
    else:
        file["Dhcp4"]["shared-networks"] = [{"name": "campus", **network, "subnet4": [sub]}]
    live = copy.deepcopy(file)
    scopes = [live["Dhcp4"]]
    if network is not None:
        scopes.append(live["Dhcp4"]["shared-networks"][0])
        scopes.append(live["Dhcp4"]["shared-networks"][0]["subnet4"][0])
    else:
        scopes.append(live["Dhcp4"]["subnet4"][0])
    in_force, bounds = 7200, {}
    for depth, scope in enumerate(scopes):
        in_force = scope.get("valid-lifetime", in_force)
        for key in ("min-valid-lifetime", "max-valid-lifetime"):
            bounds[key] = scope.get(key, bounds.get(key))
            if depth:  # (the section says a bound only when the file does)
                scope[key] = bounds[key] if bounds[key] is not None else in_force
        scope["valid-lifetime"] = in_force
    return file, live


def _said(file, live):
    return A.difference_text(file, live, "dhcp4", DEFAULTS)


BOTH = {"min-valid-lifetime": 300, "max-valid-lifetime": 8000}


@pytest.mark.parametrize(
    "case",
    [
        ({"valid-lifetime": 4000, **BOTH}, None, None),
        ({"valid-lifetime": 4000, **BOTH}, {"valid-lifetime": 600}, None),
        ({"valid-lifetime": 4000, **BOTH}, None, {"valid-lifetime": 600}),
        ({"valid-lifetime": 4000}, {"valid-lifetime": 900, **BOTH}, {"valid-lifetime": 600}),
        ({"valid-lifetime": 4000, **BOTH}, {}, {"valid-lifetime": 600}),
    ],
    ids=["global", "network-value", "subnet-value", "network-bounds", "global-through-a-network"],
)
def test_PS_DI9_a_bound_set_above_is_the_daemons_own_writing(case):
    file, live = _pair(*case)
    assert _said(file, live) == ""
    assert A.file_in_daemon(file, live, "dhcp4", DEFAULTS)


@pytest.mark.parametrize(
    "case",
    [
        ({"valid-lifetime": 4000}, None, {"valid-lifetime": 600}),
        ({"valid-lifetime": 4000}, {"valid-lifetime": 900}, {"valid-lifetime": 600}),
        ({"valid-lifetime": 4000}, None, {"valid-lifetime": 600, "min-valid-lifetime": 500}),
    ],
    ids=["nothing-explicit", "a-network-lifetime", "the-subnets-own"],
)
def test_PS_DI9_control_what_was_the_daemons_writing_still_is(case):
    file, live = _pair(*case)
    assert _said(file, live) == ""


@pytest.mark.parametrize("extra", [None, BOTH], ids=["nothing-above", "bounds-above"])
def test_PS_DI9_control_a_bound_taken_out_of_the_file_is_still_named(extra):
    """The daemon still runs a bound of the subnet's own that the file no longer says."""
    file, live = _pair({"valid-lifetime": 4000, **(extra or {})}, None, {"valid-lifetime": 600})
    live["Dhcp4"]["subnet4"][0]["min-valid-lifetime"] = 500
    assert "min-valid-lifetime" in _said(file, live)


def test_PS_DI9_control_the_lifetime_a_scope_above_runs_at_does_not_vouch_for_a_bound():
    """A network's derived `min-valid-lifetime` (its own lifetime, 900) is no bound a person set: a subnet at 600 that runs 900 is named."""
    file, live = _pair({"valid-lifetime": 4000}, {"valid-lifetime": 900}, {"valid-lifetime": 600})
    live["Dhcp4"]["shared-networks"][0]["subnet4"][0]["min-valid-lifetime"] = 900
    assert "min-valid-lifetime" in _said(file, live)

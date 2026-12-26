"""
tests/kea_compat/import6_cases.py
──────────────────────────────────
(Q285) The pure half of the IPv6 importers' proof: each fixture of the two importers read by Jen's own parser and mapped by Jen's own
`dhcp6_import.to_kea6`, as the wizard's preview does it. No network, no database.

`candidate(name, daemon_dhcp6)` is the document the preview would test on a daemon whose configuration is `daemon_dhcp6`: the daemon's
own section with no subnet and no shared network of its own (so a fixture's prefix never meets one the daemon has), every other key the
daemon's (hook libraries, databases, control sockets, server id), then every subnet of the fixture included, the global options and
the classes ticked. The reservations, which the wizard writes through `host6_writes` AFTER the configuration, are added to the
document with `kea_config_edit.add_reservations6` (the file path of that write), so the daemon judges them too.

Used by `tests/test_dhcp6_import.py` (pure), by `tests/kea_compat/test_q285_import6.py` (a real kea-dhcp6's `config-test`) and by the
check on the test machine recorded in `tests/fixtures/isc6/README.md` (a real `kea-dhcp6 -t`).
"""

import copy
import pathlib

from jen.services import dhcp6_import, isc_dhcp6_import, kea_config_edit, win_dhcp6_import

FIXTURES = pathlib.Path(__file__).resolve().parent.parent / "fixtures"

#: name -> (path under tests/fixtures, the parser)
CASES = {
    "dhcpd6-basic": ("isc6/dhcpd6-basic.conf", isc_dhcp6_import.parse_config6),
    "dhcpd6-classes": ("isc6/dhcpd6-classes.conf", isc_dhcp6_import.parse_config6),
    "dhcpd6-stateless": ("isc6/dhcpd6-stateless.conf", isc_dhcp6_import.parse_config6),
    "windows-ipv6-synthetic": ("windows-dhcp-export-ipv6-synthetic.xml", win_dhcp6_import.parse_export6),
}

#: the first subnet id a case is given: far from any id a compat daemon's own configuration holds
FIRST_ID = 6100


def plan(name: str):
    path, parser = CASES[name]
    return parser((FIXTURES / path).read_bytes())


def mapped(name: str, daemon_dhcp6: dict):
    """`(cfg, reservation rows, subnets to declare, report)` of `to_kea6` for the whole fixture on `daemon_dhcp6` without its subnets."""
    base = copy.deepcopy(daemon_dhcp6)
    base["subnet6"] = []
    base["shared-networks"] = []
    the_plan = plan(name)
    names = {scope.key: {"id": FIRST_ID + n, "name": scope.name} for n, scope in enumerate(the_plan.scopes)}
    selections = {"scopes": {scope.key: True for scope in the_plan.scopes}, "server_options": True, "classes": True}
    return dhcp6_import.to_kea6(the_plan, {"Dhcp6": base}, names, selections)


def candidate(name: str, daemon_dhcp6: dict) -> dict:
    """The `Dhcp6` section a daemon is asked to test: the mapped configuration with its reservations in the subnets."""
    cfg, rows, _declare, _report = mapped(name, daemon_dhcp6)
    items = [(row["subnet-id"], {k: v for k, v in row.items() if k != "subnet-id"}) for row in rows]
    cfg, code = kea_config_edit.add_reservations6(cfg, items)
    if code != "ok":
        raise AssertionError(f"{name}: the reservations were not added ({code})")
    return cfg["Dhcp6"]

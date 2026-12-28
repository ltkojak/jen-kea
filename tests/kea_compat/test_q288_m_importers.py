"""
tests/kea_compat/test_q288_m_importers.py
─────────────────────────────────────────
(Q288, LM MB LI) Does a REAL Kea accept the option forms Jen writes and what its importers make of a dhcpd.conf and a dhcpd6.conf?

- every option of Jen's DHCPv4 catalog, as `tests/vectors/q288_catalog_forms.json` pins the writer's output (43 and 150 are bytes), at the
  global and subnet level, and the forms written under an operator's own `option-def`;
- a reservation with `next-server` and `boot-file-name`, as the dhcpd importer makes one from a `group`;
- a pool guard written under `client-classes` by the IPv4 import (Q286 changed it, and no row here asked a daemon);
- an IPv6 subnet's `interface` as the IPv6 import writes it (the same).

Each check is a `config-test` on the daemon's own `config-get` with its subnets left out: read-only, never `config-set`. Each has a control
that the daemon must refuse, so that an accept above is a judgment. The IPv4 half skips unless KEA_COMPAT_URL is set, the IPv6 half unless
KEA_COMPAT_URL6 is. A document and a reply are never printed whole: a `config-get` reply can carry a database password.
"""

import base64
import copy
import json
import os
import pathlib
import urllib.request

import pytest

from jen.services import dhcp6_import as d6
from jen.services import isc_dhcp6_import as isc6
from jen.services import isc_dhcp_import as isc
from jen.services import kea_config_edit as edit

URL4 = os.environ.get("KEA_COMPAT_URL", "")
URL6 = os.environ.get("KEA_COMPAT_URL6", "")
USER = os.environ.get("KEA_COMPAT_USER", "")
PASS = os.environ.get("KEA_COMPAT_PASS", "")

VECTORS = json.loads((pathlib.Path(__file__).parent.parent / "vectors" / "q288_catalog_forms.json").read_text())

pytestmark = [pytest.mark.kea_compat]
needs4 = pytest.mark.skipif(not URL4, reason="KEA_COMPAT_URL not set - the kea-dhcp4 half of the real-Kea suite")
needs6 = pytest.mark.skipif(not URL6, reason="KEA_COMPAT_URL6 not set - the kea-dhcp6 half of the real-Kea suite")


def ask(url, command, service, arguments=None):
    """One command to the daemon by plain HTTP, Kea's own reply (the test's own client, none of Jen's in between)."""
    body = {"command": command}
    if arguments is not None:
        body["arguments"] = arguments
    request = urllib.request.Request(  # nosec B310 - the compat job's own loopback daemon
        url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}
    )
    if USER:
        request.add_header("Authorization", "Basic " + base64.b64encode(f"{USER}:{PASS}".encode()).decode())
    with urllib.request.urlopen(request, timeout=60) as response:  # nosec B310
        reply = json.loads(response.read())
    return reply[0] if isinstance(reply, list) else reply


def config_test(section):
    """`(result, text)` of Kea's `config-test` of this `Dhcp4` or `Dhcp6` section (the document is not echoed)."""
    six = "Dhcp6" in section
    reply = ask(URL6 if six else URL4, "config-test", "dhcp6" if six else "dhcp4", section)
    return reply.get("result"), str(reply.get("text", ""))


@pytest.fixture(scope="module")
def base4():
    """The daemon's own `Dhcp4` without its subnets, classes and options."""
    reply = ask(URL4, "config-get", "dhcp4")
    assert reply["result"] == 0, "the daemon did not answer config-get"
    section = reply["arguments"]["Dhcp4"]
    for key in ("hash", "option-data", "option-def", "client-classes"):
        section.pop(key, None)
    section["subnet4"], section["shared-networks"] = [], []
    return {"Dhcp4": section}


@pytest.fixture(scope="module")
def base6():
    reply = ask(URL6, "config-get", "dhcp6")
    assert reply["result"] == 0, "the daemon did not answer config-get"
    section = reply["arguments"]["Dhcp6"]
    section.pop("hash", None)
    section["subnet6"], section["shared-networks"] = [], []
    return {"Dhcp6": section}


def subnet4(number=6288, cidr="10.88.0.0/24"):
    return {"id": number, "subnet": cidr, "pools": [{"pool": "10.88.0.10 - 10.88.0.20"}]}


def with_option(base, entry, level, definition=None):
    cfg = copy.deepcopy(base)
    if definition:
        cfg["Dhcp4"]["option-def"] = [definition]
    if level == "global":
        cfg["Dhcp4"]["option-data"] = [entry]
        return cfg
    cfg["Dhcp4"]["subnet4"] = [dict(subnet4(), **{"option-data": [entry]})]
    return cfg


@needs4
class TestARealKeaDhcp4TakesEveryCatalogOption:
    @pytest.mark.parametrize("row", VECTORS["options"], ids=lambda r: str(r["code"]))
    def test_the_written_form_is_accepted(self, base4, row):
        """LM."""
        levels = ["global"] if row["code"] in (3, 6) else ["global", "subnet"]
        for level in levels:
            result, text = config_test(with_option(base4, row["written"], level))
            assert result == 0, f"option {row['code']} at {level}: {text}"

    @pytest.mark.parametrize("row", VECTORS["defined"], ids=lambda r: f"{r['code']}-{r['option-def']['type']}")
    def test_the_form_under_an_operators_definition_is_accepted(self, base4, row):
        """LM: a definition that reads Jen's text keeps the text, any other is written as bytes."""
        result, text = config_test(with_option(base4, row["written"], "global", row["option-def"]))
        assert result == 0, f"option {row['code']}: {text}"

    @pytest.mark.parametrize("code", [43, 150])
    def test_the_control_the_text_form_of_7_4_0_is_refused(self, base4, code):
        """LM."""
        written = {
            43: {"name": "vendor-encapsulated-options", "data": "01040a000001"},
            150: {"name": "tftp-servers", "data": "10.0.0.1, 10.0.0.2"},
        }[code]
        entry = dict(written, code=code, space="dhcp4", **{"csv-format": True})
        result, text = config_test(with_option(base4, entry, "global"))
        assert result != 0 and text.strip()


@needs4
class TestARealKeaDhcp4TakesOption43WithItsDefinition:
    """(Q288, LM) What the writer makes of option 43: bytes and a binary definition. What the daemon then SENDS is not read by `config-test`; it was read on
    the wire on 3.0.5, 3.2.1 and 3.3.4 (with no definition `010203` goes out empty, with it as written)."""

    def test_the_writer_and_its_definition_are_accepted(self, base4):
        """LM."""
        cfg, status = edit.set_option4(base4, "global", None, 43, "vendor-encapsulated-options", "010203")
        assert status == "ok" and [d["code"] for d in cfg["Dhcp4"]["option-def"]] == [43]
        result, text = config_test(cfg)
        assert result == 0, text

    def test_the_control_a_binary_definition_refuses_an_entry_with_no_value(self, base4):
        """LM: why the writer adds no definition beside the sub-option form."""
        cfg, _status = edit.set_option4(base4, "global", None, 43, "vendor-encapsulated-options", "010203")
        cfg["Dhcp4"]["option-data"] = [{"name": "vendor-encapsulated-options", "code": 43, "space": "dhcp4"}]
        result, text = config_test(cfg)
        assert result != 0 and "43" in text, text


class TestARealKeaDhcp4TakesWhatTheImporterMakes:
    DHCPD = (
        b'class "phones" { match if option vendor-class-identifier = "phone"; }\n'
        b'subnet 10.88.0.0 netmask 255.255.255.0 { pool { allow members of "phones"; range 10.88.0.10 10.88.0.20; }\n'
        b"  pool { range 10.88.0.30 10.88.0.40; } }\n"
        b'group { next-server 9.9.9.9; filename "pxelinux.0"; host a { hardware ethernet 02:00:00:00:00:0a; fixed-address 10.88.0.5; } }\n'
        b'host b { hardware ethernet 02:00:00:00:00:0b; fixed-address 10.88.0.6; filename "own";\n'
        b"  option vendor-encapsulated-options 01:02:03; }\n"
    )

    def imported(self, base4):
        plan = isc.parse_config(self.DHCPD)
        scope = plan.scopes[0]
        cfg, rows, _declare, _report = isc.to_kea(
            plan,
            base4,
            {scope.scope_id: {"id": 6288, "name": "q288"}},
            {"scopes": {scope.scope_id: True}, "server_options": True, "classes": True},
        )
        cfg, code = edit.add_reservations4(
            cfg, [(r["subnet-id"], {k: v for k, v in r.items() if k != "subnet-id"}) for r in rows]
        )
        assert code == "ok"
        return cfg, rows

    def test_the_guarded_pool_is_written_under_client_classes_and_accepted(self, base4):
        """LI."""
        cfg, _rows = self.imported(base4)
        pools = cfg["Dhcp4"]["subnet4"][0]["pools"]
        assert any(p.get("client-classes") == ["phones"] for p in pools), pools
        result, text = config_test(cfg)
        assert result == 0, text

    def test_the_control_the_daemon_reads_the_guard_key(self, base4):
        """LI: the key is read (a value that is not a list is refused), so the accept above judged it."""
        cfg, _rows = self.imported(base4)
        cfg["Dhcp4"]["subnet4"][0]["pools"][0]["client-classes"] = "phones"
        result, text = config_test(cfg)
        assert result != 0 and "client-classes" in text, text

    def test_the_control_a_test_naming_a_class_that_is_not_there_is_refused(self, base4):
        """LR: the document 7.4.0 made for a `deny members of` a dropped class. (Kea does NOT refuse a guard of an undefined class: that pool
        admits nobody, so the importer never writes one.)"""
        cfg, _rows = self.imported(base4)
        cfg["Dhcp4"]["client-classes"].append({"name": "not_gone", "test": "not member('gone')"})
        result, text = config_test(cfg)
        assert result != 0 and "gone" in text, text

    def test_reservations_with_next_server_and_boot_file_name_are_accepted(self, base4):
        """MB."""
        cfg, rows = self.imported(base4)
        assert [(r.get("next-server"), r.get("boot-file-name")) for r in rows] == [
            ("9.9.9.9", "pxelinux.0"),
            (None, "own"),
        ]
        result, text = config_test(cfg)
        assert result == 0, text

    def test_the_control_a_boot_file_name_of_128_bytes_is_refused(self, base4):
        """MB: the daemon reads the reservation's field, so an accept above judged it."""
        cfg, _rows = self.imported(base4)
        cfg["Dhcp4"]["subnet4"][0]["reservations"][0]["boot-file-name"] = "a" * 128
        result, text = config_test(cfg)
        assert result != 0 and "127" in text, text


@needs6
class TestARealKeaDhcp6TakesAnImportedInterface:
    """LI: an IPv6 subnet's `interface` (Q286 JQ), written by the import and given to the daemon."""

    def imported(self, base6, interface):
        plan = isc6.parse_config6(b"subnet6 fd00:288::/64 { range6 fd00:288::10 fd00:288::20; }\n")
        key = plan.scopes[0].key
        cfg, _rows, _declare, _report = d6.to_kea6(
            plan,
            base6,
            {key: {"id": 6288, "name": "q288", "interface": interface}},
            {"scopes": {key: True}, "server_options": False, "classes": False},
        )
        return cfg

    def test_an_interface_the_host_has_is_accepted(self, base6):
        cfg = self.imported(base6, "lo")
        assert cfg["Dhcp6"]["subnet6"][0]["interface"] == "lo"
        result, text = config_test(cfg)
        assert result == 0, text

    def test_the_control_an_interface_the_host_does_not_have_is_refused(self, base6):
        result, text = config_test(self.imported(base6, "nosuch0"))
        assert result != 0 and "nosuch0" in text, text

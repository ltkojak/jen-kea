"""
tests/test_q291_i_pages.py
───────────────────────────
(Q291, lane I) The import check through the import pages: what the review page says was compared and was not (D-I8), the refusal for a client
class the file does not bring (RM), for a standard option typed by name (RL) and for one value typed two ways (RN), and both ways out of a
refusal, each done as the page writes it, with two servers and with three (R12).

Two or three Kea hosts whose config files really change (`tests/_author_world.World`); SSH, the helper, the restart and the daemons' API are
stand-ins. The same ways out were done on real kea-dhcp4 and kea-dhcp6 daemons (`pass/q291/I/cells/ways.py`).
"""

# the `world` fixture is imported from the Q286 file and named by the tests, which is what F811 flags
# ruff: noqa: F811

import copy
import html

import pytest

from jen.routes import subnets as routes
from jen.services import import_compare as ic
from tests._author_world import A, B
from tests.test_q286_import_plans import (  # noqa: F401  (the world fixture and its steps)
    _base4,
    _base6,
    _servers,
    _text,
    world,
)
from tests.test_q288_i_imports import DHCP6, V4, V6, _apply, _cfg, _preview
from tests.test_q289_i_import_compare import _version

C = {"id": 3, "name": "kea-c", "ssh_host": "10.0.0.3", "kea_conf": "/etc/kea/kea-dhcp6.conf"}
REFUSED = "would not take the same import"
LAB = {"name": "lab", "test": "option[60].text == 'lab'"}
LAB6 = {"name": "lab", "test": "option[16].hex == 0x6C6162"}


def _third(world):
    """A third Kea host in the world, as the fixture makes the first two."""
    world.put(3, _base6(), "sha6-3")
    world.fake.configs[(3, "dhcp4")] = _base4()
    world.fake.shas[(3, "dhcp4")] = "sha4-3"


def _page(client, family=V4, data=None):
    plan = family.upload(client, data or family.conf)
    return plan, html.unescape(_text(_preview(client, family, plan)))


def _changed(world, before):
    return sorted(key for key, made in world.fake.configs.items() if made != before.get(key))


class TestTheReviewPageSaysWhatWasCompared:
    """RM, D-I8: one sentence, and in it the one list."""

    def test_RM_the_preview_of_an_import_into_two_servers_says_it(self, logged_in_client, world, monkeypatch):
        _servers(monkeypatch, A, B)
        _version(monkeypatch)
        _plan, body = _page(logged_in_client)
        assert REFUSED not in body, body
        assert " ".join(ic.WHAT_WAS_COMPARED.split()) in " ".join(body.split()), body

    def test_RM_control_one_server_is_compared_with_nothing(self, logged_in_client, world, monkeypatch):
        _servers(monkeypatch, A)
        _version(monkeypatch)
        _plan, body = _page(logged_in_client)
        assert "Jen compared, on every server" not in body, body

    def test_RM_the_same_for_kea_dhcp6(self, logged_in_client, world, monkeypatch):
        """D-I10: the IPv6 import page, with the IPv6 switch on (the fixture turns it on)."""
        _servers(monkeypatch, A, B)
        _version(monkeypatch)
        _plan, body = _page(logged_in_client, V6, DHCP6)
        assert REFUSED not in body, body
        assert " ".join(ic.NOT_COMPARED_LIST.split()) in " ".join(body.split()), body


class TestARefusalThroughThePage:
    """What the operator reads, and that nothing is written."""

    def test_RM_a_class_the_file_does_not_bring(self, logged_in_client, world, monkeypatch):
        """The file brings `voip`. Both servers have `lab`, with another boot file on kea-b."""
        _servers(monkeypatch, A, B)
        _version(monkeypatch)
        _cfg(world, 1, V4)["client-classes"] = [dict(LAB)]
        _cfg(world, 2, V4)["client-classes"] = [dict(LAB, **{"boot-file-name": "other.efi"})]
        before = copy.deepcopy(world.fake.configs)
        plan, body = _page(logged_in_client)
        assert REFUSED in body and "the class 'lab' (boot-file-name: kea-a: not set; kea-b: other.efi)" in body, body
        assert routes.IMPORT_WAYS_OUT in body, body
        _apply(logged_in_client, V4, plan)
        assert world.fake.configs == before

    def test_RM_a_server_wide_setting(self, logged_in_client, world, monkeypatch):
        _servers(monkeypatch, A, B)
        _version(monkeypatch)
        _cfg(world, 2, V4)["echo-client-id"] = False
        _plan, body = _page(logged_in_client)
        assert REFUSED in body and "the setting echo-client-id (kea-a: not set; kea-b: false)" in body, body

    def test_RL_a_standard_option_typed_by_name_beside_keas_answer_is_taken(self, logged_in_client, world, monkeypatch):
        """Reader I's cell `own/i1.py` through the page: 7.4.3 refused this pair, which runs one configuration."""
        _servers(monkeypatch, A, B)
        _version(monkeypatch)
        _cfg(world, 1, V4)["option-data"] = [{"name": "ntp-servers", "data": "10.0.0.1"}]
        _cfg(world, 2, V4)["option-data"] = [
            {"name": "ntp-servers", "code": 42, "space": "dhcp4", "csv-format": True, "data": "10.0.0.1"}
        ]
        plan, body = _page(logged_in_client)
        assert REFUSED not in body, body
        assert "Import Complete" in _text(_apply(logged_in_client, V4, plan))

    def test_RL_control_another_value_names_the_option_once(self, logged_in_client, world, monkeypatch):
        _servers(monkeypatch, A, B)
        _version(monkeypatch)
        _cfg(world, 1, V4)["option-data"] = [{"name": "ntp-servers", "data": "10.0.0.1"}]
        _cfg(world, 2, V4)["option-data"] = [{"code": 42, "data": "10.0.0.2"}]
        _plan, body = _page(logged_in_client)
        assert REFUSED in body, body
        assert (
            "the option ntp-servers (42) given to subnet" in body
            and "kea-a: 10.0.0.1" in body
            and "kea-b: 10.0.0.2" in body
        ), body
        assert body.count("ntp-servers (42)") == 1 and "the option 42" not in body, body

    def test_RN_one_value_as_text_and_as_hex_is_taken(self, logged_in_client, world, monkeypatch):
        _servers(monkeypatch, A, B)
        _version(monkeypatch)
        _cfg(world, 1, V4)["option-data"] = [{"name": "tftp-server-name", "data": "boot.example"}]
        _cfg(world, 2, V4)["option-data"] = [{"code": 66, "csv-format": False, "data": "626F6F742E6578616D706C65"}]
        _plan, body = _page(logged_in_client)
        assert REFUSED not in body, body

    def test_RM_a_class_the_file_does_not_bring_on_kea_dhcp6(self, logged_in_client, world, monkeypatch):
        _servers(monkeypatch, A, B)
        _version(monkeypatch)
        _cfg(world, 1, V6)["client-classes"] = [dict(LAB6)]
        _cfg(world, 2, V6)["client-classes"] = [dict(LAB6, **{"preferred-lifetime": 900})]
        _plan, body = _page(logged_in_client, V6, DHCP6)
        assert REFUSED in body and "the class 'lab' (preferred-lifetime: kea-a: not set; kea-b: 900)" in body, body


class TestBothWaysOutAreDoneAsWritten:
    """R12: the refusal's last sentence is `IMPORT_WAYS_OUT`. Each of its two ways is done here to the letter, and then the import is taken."""

    def test_the_sentence(self):
        assert routes.IMPORT_WAYS_OUT == (
            "Either make what is named here the same on these servers and preview again, or take a server out of this import: set its Write "
            "mode to Read-only under Settings → Kea → Write mode, preview again, and bring that server in line afterward."
        )

    def _differ(self, world, sid=2):
        _cfg(world, 1, V4)["client-classes"] = [dict(LAB)]
        for other in (2, 3):
            if (other, "dhcp4") in world.fake.configs:
                _cfg(world, other, V4)["client-classes"] = [dict(LAB)]
        _cfg(world, sid, V4)["client-classes"] = [dict(LAB, **{"boot-file-name": "other.efi"})]

    def test_RM_way_one_make_them_the_same_and_preview_again(self, logged_in_client, world, monkeypatch):
        _servers(monkeypatch, A, B)
        _version(monkeypatch)
        self._differ(world)
        _plan, body = _page(logged_in_client)
        assert REFUSED in body and "the class 'lab'" in body, body
        _cfg(world, 2, V4)["client-classes"] = [dict(LAB)]  # "make what is named here the same on these servers"
        plan, body = _page(logged_in_client)  # "and preview again"
        assert REFUSED not in body, body
        assert "Import Complete" in _text(_apply(logged_in_client, V4, plan))
        assert _cfg(world, 1, V4)["subnet4"] and _cfg(world, 1, V4)["subnet4"] == _cfg(world, 2, V4)["subnet4"]

    def test_RM_way_two_take_a_server_out_with_read_only(self, logged_in_client, world, monkeypatch):
        _servers(monkeypatch, A, B)
        _version(monkeypatch)
        self._differ(world)
        assert REFUSED in _page(logged_in_client)[1]
        _servers(monkeypatch, A, dict(B, config_transport="off"))  # what Settings → Kea → Write mode → Read-only stores
        before = copy.deepcopy(world.fake.configs)
        plan, body = _page(logged_in_client)
        assert REFUSED not in body, body
        assert "Import Complete" in _text(_apply(logged_in_client, V4, plan))
        assert _changed(world, before) == [(1, "dhcp4")]

    @pytest.mark.parametrize("odd", [1, 2, 3])
    def test_RM_three_servers_the_one_that_differs_is_named_wherever_it_stands(
        self, logged_in_client, world, monkeypatch, odd
    ):
        _third(world)
        _servers(monkeypatch, A, B, C)
        _version(monkeypatch)
        self._differ(world, odd)
        before = copy.deepcopy(world.fake.configs)
        plan, body = _page(logged_in_client)
        assert REFUSED in body and "the class 'lab' (boot-file-name:" in body and "other.efi" in body, body
        assert "kea-a, kea-b and kea-c would not take the same import" in body, body
        _apply(logged_in_client, V4, plan)
        assert world.fake.configs == before

    def test_RM_three_servers_way_one(self, logged_in_client, world, monkeypatch):
        _third(world)
        _servers(monkeypatch, A, B, C)
        _version(monkeypatch)
        self._differ(world, 3)
        assert REFUSED in _page(logged_in_client)[1]
        _cfg(world, 3, V4)["client-classes"] = [dict(LAB)]
        plan, body = _page(logged_in_client)
        assert REFUSED not in body, body
        assert "Import Complete" in _text(_apply(logged_in_client, V4, plan))
        assert _cfg(world, 1, V4)["subnet4"] == _cfg(world, 2, V4)["subnet4"] == _cfg(world, 3, V4)["subnet4"] != []

    def test_RM_three_servers_way_two(self, logged_in_client, world, monkeypatch):
        """The server that differs is taken out; the two that are left are still compared with each other, and take the import."""
        _third(world)
        _servers(monkeypatch, A, B, C)
        _version(monkeypatch)
        self._differ(world, 3)
        assert REFUSED in _page(logged_in_client)[1]
        _servers(monkeypatch, A, B, dict(C, config_transport="off"))
        before = copy.deepcopy(world.fake.configs)
        plan, body = _page(logged_in_client)
        assert REFUSED not in body, body
        assert "Import Complete" in _text(_apply(logged_in_client, V4, plan))
        assert _changed(world, before) == [(1, "dhcp4"), (2, "dhcp4")]

    def test_RM_three_servers_taking_out_the_wrong_one_is_still_refused(self, logged_in_client, world, monkeypatch):
        """Control of way two: with kea-a out, kea-b and kea-c still differ."""
        _third(world)
        _servers(monkeypatch, dict(A, config_transport="off"), B, C)
        _version(monkeypatch)
        self._differ(world, 3)
        _plan, body = _page(logged_in_client)
        assert REFUSED in body and "kea-b and kea-c would not take the same import" in body, body

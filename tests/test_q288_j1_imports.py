"""
tests/test_q288_j1_imports.py
─────────────────────────────
(Q288, the joins between the lanes) Two importer rows that fell between two lanes' files.

MG, the id half: an IPv4 import refuses a subnet id Jen's own `[subnets]` gives to another prefix while the daemon lacks it. LJ, the global options: an
option the configuration holds by NAME is the same option as the file's by code, and a vendor space's code is another one.
"""

# the `world` fixture is imported from the Q286 file and named by the tests, which is what F811 flags
# ruff: noqa: F811

import copy

from jen import extensions
from tests._author_world import A
from tests.test_q286_import_plans import (  # noqa: F401  (the world fixture and the wizard's steps)
    _form4,
    _servers,
    _text,
    _upload4,
    world,
)
from tests.test_q288_m_importers import NET, run


def _preview(client, plan, **kw):
    return client.post("/subnets/import-isc/preview", data=_form4(plan, **kw), follow_redirects=True)


class TestAnIdJensListGivesToAnotherPrefix:
    """MG: 7.4.0 wrote the subnet and replaced Jen's entry of that id, without a word (IPv6 refused it)."""

    def test_MG_it_is_refused_on_the_review_page_and_nothing_is_written(self, logged_in_client, world, monkeypatch):
        _servers(monkeypatch, A)
        monkeypatch.setattr(extensions, "SUBNET_MAP", {30: {"name": "Lab", "cidr": "10.99.0.0/24"}})
        before = copy.deepcopy(world.fake.configs[(1, "dhcp4")])
        plan = _upload4(logged_in_client)
        body = _text(_preview(logged_in_client, plan))
        assert "Subnet ID 30 is already 10.99.0.0/24 in Jen&#39;s subnet list" in body, body
        assert "does not have. Choose another ID. Nothing was written." in body
        assert "Review Import" in body and "Confirm &amp; Apply" not in body and 'value="30"' in body
        assert world.fake.configs[(1, "dhcp4")] == before and not world.subnet4_writes

    def test_MG_a_server_that_lacks_the_prefix_is_asked_even_when_the_first_has_it(
        self, logged_in_client, world, monkeypatch
    ):
        monkeypatch.setattr(extensions, "SUBNET_MAP", {30: {"name": "Lab", "cidr": "10.99.0.0/24"}})
        world.fake.configs[(1, "dhcp4")]["Dhcp4"]["subnet4"].append({"id": 7, "subnet": "10.20.0.0/24"})
        plan = _upload4(logged_in_client)
        body = _text(_preview(logged_in_client, plan))
        assert "which kea-b&#39;s kea-dhcp4 does not have" in body, body

    def test_MG_jens_entry_for_the_same_prefix_is_not_refused(self, logged_in_client, world, monkeypatch):
        """R2: the operator listed the subnet in Jen first. Nothing of the entry is lost, so the import goes on as on 7.4.0."""
        _servers(monkeypatch, A)
        monkeypatch.setattr(extensions, "SUBNET_MAP", {30: {"name": "Lab", "cidr": "10.20.0.0/24"}})
        plan = _upload4(logged_in_client)
        body = _text(_preview(logged_in_client, plan))
        assert "in Jen&#39;s subnet list" not in body and "Confirm &amp; Apply" in body, body

    def test_MG_an_id_of_jens_that_is_not_asked_for_refuses_nothing(self, logged_in_client, world, monkeypatch):
        _servers(monkeypatch, A)
        monkeypatch.setattr(extensions, "SUBNET_MAP", {99: {"name": "Lab", "cidr": "10.99.0.0/24"}})
        plan = _upload4(logged_in_client)
        body = _text(_preview(logged_in_client, plan))
        assert "in Jen&#39;s subnet list" not in body and "Confirm &amp; Apply" in body, body


class TestAGlobalOptionTheConfigurationHoldsByName:
    """LJ: the IPv4 mapper compared codes only, so an option the configuration writes by name got a second entry."""

    TEXT = "option domain-name-servers 9.9.9.9;\n" + NET.format(hosts="")

    def mapped(self, held):
        _plan, cfg, _rows, report = run(self.TEXT, existing={"Dhcp4": {"option-data": [held]}})
        return cfg["Dhcp4"]["option-data"], report

    def test_LJ_a_name_only_entry_is_kept_and_no_second_one_is_added(self):
        held = {"name": "domain-name-servers", "data": "1.1.1.1"}
        options, report = self.mapped(dict(held))
        assert options == [held], options
        assert any("server option 6 already present at global level" in line for line in report), report

    def test_LJ_a_code_only_entry_is_kept_as_before(self):
        held = {"code": 6, "data": "1.1.1.1"}
        assert self.mapped(dict(held))[0] == [held]

    def test_LJ_a_vendor_spaces_code_6_is_another_option(self):
        held = {"space": "vendor-4491", "code": 6, "data": "1.1.1.1"}
        options, report = self.mapped(dict(held))
        assert options[0] == held and len(options) == 2, options
        assert options[1]["name"] == "domain-name-servers" and options[1]["data"] == "9.9.9.9"
        assert not any("already present" in line for line in report), report

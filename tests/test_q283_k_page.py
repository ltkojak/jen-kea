# ruff: noqa: F811
"""
tests/test_q283_k_page.py
─────────────────────────
Q283 lane K - `[kea6] dhcp6_log_path`: the field beside the IPv4 one on Settings -> Kea -> SSH, the save, and the global the config lifecycle derives from it.
The world is tests/test_q252_c.py's: Jen's own configuration in a file of the test's, the route writing it for real, one stateful fake daemon over HTTP.
"""

import pytest

from jen import extensions
from jen.models.user import set_global_setting
from tests._q249_a_world import FILE_LOGGER
from tests.test_q252_c import (
    SAVE_SSH,
    field_errors,
    flashes,
    last_audit,
    logger_on,
    on_disk,
    ssh_form,
    world,  # noqa: F401  (the fixture)
)


@pytest.fixture
def ipv6(db):
    set_global_setting("ipv6_enabled", "true")
    yield
    set_global_setting("ipv6_enabled", "false")


def _page(client):
    r = client.get("/settings/kea")
    assert r.status_code == 200
    flashes(client)
    return r.get_data(as_text=True)


class TestTheKeaDhcp6LogPathField:
    def test_an_install_with_ipv6_off_sees_nothing_new(self, logged_in_client, world):
        page = _page(logged_in_client)
        assert 'id="f-dhcp4_log_path"' in page
        assert "dhcp6_log_path" not in page and "kea-dhcp6 log path" not in page

    def test_the_field_is_drawn_beside_the_ipv4_one_while_ipv6_is_on(self, logged_in_client, world, ipv6):
        page = _page(logged_in_client)
        assert 'id="f-dhcp4_log_path"' in page and 'id="f-dhcp6_log_path"' in page
        assert ssh_form(page)["dhcp6_log_path"] == ""

    def test_it_is_not_drawn_where_the_ipv4_field_is_not(self, logged_in_client, world, ipv6):
        daemon, _path = world
        logger_on(daemon, [dict(FILE_LOGGER)])
        page = _page(logged_in_client)
        assert "data-log-path-from-kea" in page and 'name="dhcp6_log_path"' not in page

    def test_a_good_path_is_written_to_the_kea6_section_and_derives_the_global(self, logged_in_client, db, world, ipv6):
        _daemon, path = world
        form = ssh_form(_page(logged_in_client))
        form["dhcp6_log_path"] = "/var/log/kea/dhcp6.log"
        logged_in_client.post(SAVE_SSH, data=form)
        assert ("success", "SSH settings saved. Restart Jen to apply.") in flashes(logged_in_client)
        assert on_disk(path).get("kea6", "dhcp6_log_path") == "/var/log/kea/dhcp6.log"
        assert not on_disk(path).has_option("kea", "dhcp4_log_path")
        assert extensions.DHCP6_LOG == "/var/log/kea/dhcp6.log" and extensions.DHCP4_LOG == "/var/log/kea/kea-dhcp4.log"
        assert (
            last_audit(db, "SAVE_INFRA", "ssh")
            == "host=10.9.9.9 user=jen log_path=default log6_path=/var/log/kea/dhcp6.log"
        )

    def test_blank_removes_the_option_and_the_default_returns(self, logged_in_client, world, ipv6):
        _daemon, path = world
        form = ssh_form(_page(logged_in_client))
        form["dhcp6_log_path"] = "/var/log/kea/dhcp6.log"
        logged_in_client.post(SAVE_SSH, data=form)
        flashes(logged_in_client)
        form = ssh_form(_page(logged_in_client))
        assert form["dhcp6_log_path"] == "/var/log/kea/dhcp6.log"
        form["dhcp6_log_path"] = ""
        logged_in_client.post(SAVE_SSH, data=form)
        assert not on_disk(path).has_option("kea6", "dhcp6_log_path")
        assert extensions.DHCP6_LOG == "/var/log/kea/kea-dhcp6.log"

    def test_a_path_outside_var_log_is_refused_on_its_own_field_and_writes_nothing(self, logged_in_client, world, ipv6):
        _daemon, path = world
        form = ssh_form(_page(logged_in_client))
        form["dhcp6_log_path"] = "/etc/shadow"
        form["user"] = "keaops"
        logged_in_client.post(SAVE_SSH, data=form)
        refused = field_errors(logged_in_client)
        assert [f for f, m in refused if f == "dhcp6_log_path" and m.startswith("Invalid kea-dhcp6 log path")], refused
        assert on_disk(path).get("kea_ssh", "user") == "jen" and not on_disk(path).has_section("kea6")

    def test_a_post_without_the_field_neither_judges_nor_changes_the_stored_path(
        self, logged_in_client, db, world, ipv6
    ):
        _daemon, path = world
        form = ssh_form(_page(logged_in_client))
        form["dhcp6_log_path"] = "/var/log/kea/dhcp6.log"
        logged_in_client.post(SAVE_SSH, data=form)
        flashes(logged_in_client)
        del form["dhcp6_log_path"]
        form["user"] = "keaops"
        logged_in_client.post(SAVE_SSH, data=form)
        assert on_disk(path).get("kea6", "dhcp6_log_path") == "/var/log/kea/dhcp6.log"
        assert last_audit(db, "SAVE_INFRA", "ssh") == "host=10.9.9.9 user=keaops log_path=default"

# ruff: noqa: F811 - the fixtures of earlier test files are imported and asked for by name
"""Q288 lane R, the two mutations row MH of the 7.4.0 pass found alive:

PLUGIN6-004 - "a list of plugins that cannot be asked refuses too": with that refusal returning "", no test failed.
EXPLAIN-002 - `database_differs` without its backslash half: no test failed, and the superadmin's list would miss such a text."""

import pytest

from jen import plugin_api
from jen.services import dhcp_options as opts
from tests.test_authz_matrix import _caller, seeded  # noqa: F401
from tests.test_authz_matrix_plugins import pclient, plugin_app  # noqa: F401
from tests.test_q285_ipam6 import P_MINE, S6_MINE, _entries, _save, ipam, v6, world  # noqa: F401
from tests.test_q286_e import visible_text


@pytest.mark.usefixtures("seeded")
class TestAListOfPluginsThatCannotBeAskedRefuses:
    """PLUGIN6-004."""

    def test_no_ipv6_entry_is_saved(self, pclient, db, v6, monkeypatch):
        def cannot():
            raise RuntimeError("no plugin list")

        monkeypatch.setattr(plugin_api, "loaded_plugins", cannot)
        _caller(pclient, db, "superadmin")
        page = _save(pclient, ip=f"{P_MINE}::73").get_data(as_text=True)
        assert "could not say which plugins are running" in page and _entries(db) == {}


class TestADatabaseTextWithABackslashAndNoComma:
    """EXPLAIN-002."""

    TEXT = "boot\\x64"  # one backslash, no comma

    def test_it_differs(self):
        assert opts.database_differs({"code": 67, "data": self.TEXT})
        assert not opts.database_differs({"code": 67, "data": "plain"})

    def test_the_superadmin_s_list_holds_it(self, pclient, db, monkeypatch):
        _caller(pclient, db, "superadmin")
        row = {
            "subnet_id": 1,
            "ipv4_address": 167772210,
            "ip": "10.0.0.50",
            "hostname": "backslash-host",
            "mac_hex": "AABBCC000001",
            "id_type": 0,
            "options": [{"code": 67, "formatted_value": self.TEXT, "value_hex": None}],
        }
        monkeypatch.setattr("jen.services.kea_store.database_reservation_rows", lambda: [row])
        text = visible_text(pclient.get("/tools/explain/reservation-text").data.decode())
        assert "backslash-host" in text

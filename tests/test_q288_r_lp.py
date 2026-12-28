"""Q288 lane R, rows LP and MU 2 (the page half): the superadmin's list of reservation text options names each identifier with its type, links only a
hardware address, and reads an option's `space` (a vendor's code 67 is not the boot file name). The control is this file on 72b2d98f."""

import re

import pytest

from jen.services.kea_store import host_set

ROOT_ROWS = [
    {
        "subnet_id": 1,
        "ipv4_address": 167772210,
        "ip": "10.0.0.50",
        "hostname": "duid-host",
        "mac_hex": "000300010203040506",
        "id_type": 1,
        "options": [{"code": 67, "formatted_value": "a,b", "value_hex": None}],
    },
    {
        "subnet_id": 1,
        "ipv4_address": 167772211,
        "ip": "10.0.0.51",
        "hostname": "cid-host",
        "mac_hex": "01AABBCC000001",
        "id_type": 3,
        "options": [{"code": 67, "formatted_value": "c,d", "value_hex": None}],
    },
    {
        "subnet_id": 1,
        "ipv4_address": 167772212,
        "ip": "10.0.0.52",
        "hostname": "mac-host",
        "mac_hex": "AABBCC000003",
        "id_type": 0,
        "options": [{"code": 67, "formatted_value": "e,f", "value_hex": None}],
    },
    {
        "subnet_id": 1,
        "ipv4_address": 167772213,
        "ip": "10.0.0.53",
        "hostname": "vendor-host",
        "mac_hex": "AABBCC000004",
        "id_type": 0,
        "options": [{"code": 67, "formatted_value": "g,h", "value_hex": None, "space": "vendor-4491"}],
    },
]


@pytest.fixture
def page(logged_in_client, monkeypatch):
    monkeypatch.setattr("jen.services.kea_store.database_reservation_rows", lambda: list(ROOT_ROWS))
    return logged_in_client.get("/tools/explain/reservation-text").get_data(as_text=True)


def _row(page, host):
    return next(r for r in re.findall(r"<tr>.*?</tr>", page, re.S) if host in r)


class TestTheIdentifierHasItsType:
    def test_the_column_is_identifier(self, page):
        assert "<th>Identifier</th>" in page and "<th>MAC</th>" not in page

    @pytest.mark.parametrize(
        "host,kind", [("duid-host", "duid"), ("cid-host", "client-id"), ("mac-host", "hw-address")]
    )
    def test_each_row_says_its_type(self, page, host, kind):
        assert kind in _row(page, host)

    def test_only_a_hardware_address_is_linked(self, page):
        assert "/client?q=aa%3Abb%3Acc%3A00%3A00%3A03" in _row(page, "mac-host")
        for host in ("duid-host", "cid-host"):
            assert "/client?q=" not in _row(page, host), host


class TestTheOptionsSpaceIsRead:
    def test_a_vendor_s_code_67_is_not_the_boot_file_name(self, page):
        assert "vendor-host" not in page and "mac-host" in page

    def test_the_tables_rows_carry_a_space_that_is_not_dhcp4(self):
        class Table:
            def __init__(self):
                self.given = []

            def hosts_whole(self):
                self.given = [
                    {
                        "host_id": 1,
                        "ip": "10.0.0.1",
                        "ipv4_address": 1,
                        "hostname": "h",
                        "mac_hex": "AA",
                        "id_type": 0,
                        "subnet_id": 1,
                        "classes": "",
                    }
                ]

            def host_options_whole(self):
                self.given = [
                    {"host_id": 1, "code": 67, "formatted_value": "a,b", "value_hex": None, "space": "vendor-4491"},
                    {"host_id": 1, "code": 67, "formatted_value": "c", "value_hex": None, "space": "dhcp4"},
                ]

            def fetchall(self):
                return self.given

        options = host_set.rows_of_table(Table())[0]["options"]
        assert [o.get("space") for o in options] == ["vendor-4491", None]

    def test_a_reply_of_kea_s_carries_it_too(self):
        rows = host_set.rows_of_kea(
            [
                {
                    "subnet-id": 1,
                    "hw-address": "aa:bb:cc:00:00:01",
                    "ip-address": "10.0.0.9",
                    "option-data": [
                        {"code": 67, "data": "a,b", "space": "vendor-4491"},
                        {"code": 67, "data": "c", "space": "dhcp4"},
                    ],
                }
            ]
        )
        assert [o.get("space") for o in rows[0]["options"]] == ["vendor-4491", None]

    def test_the_statement_reads_the_space(self, db):
        from jen.services.kea_store import sql_engine

        with db.cursor() as cur:
            cur.execute("DELETE FROM hosts WHERE HEX(dhcp_identifier)='AABBCC288002'")
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
                "VALUES (UNHEX('AABBCC288002'), 0, 1, INET_ATON('10.99.0.202'), 'q288-space')"
            )
            host_id = cur.lastrowid
            cur.execute("SELECT COUNT(*) AS c FROM dhcp_option_scope WHERE scope_id=3")
            if not cur.fetchone()["c"]:
                cur.execute("INSERT INTO dhcp_option_scope (scope_id, scope_name) VALUES (3, 'host')")
            cur.execute(
                "INSERT INTO dhcp4_options (code, formatted_value, space, host_id, scope_id, client_classes) "
                "VALUES (67, 'a,b', 'vendor-4491', %s, 3, '')",
                (host_id,),
            )
        db.commit()
        try:
            with sql_engine.statements(fresh=True) as engine:
                row = next(r for r in host_set.rows_of_table(engine) if r["host_id"] == host_id)
            assert row["options"] == [{"code": 67, "formatted_value": "a,b", "value_hex": None, "space": "vendor-4491"}]
        finally:
            with db.cursor() as cur:
                cur.execute("DELETE FROM dhcp4_options WHERE host_id=%s", (host_id,))
                cur.execute("DELETE FROM hosts WHERE host_id=%s", (host_id,))
            db.commit()

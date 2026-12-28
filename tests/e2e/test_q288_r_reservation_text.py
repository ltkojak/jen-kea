"""Q288 lane R, row MU item 2: `/tools/explain/reservation-text` at 390 px shows every column of every row.

The table did not reflow: on a phone none of Option, Stored and Kea sends could be seen. Each row is a card now, as on the other lists."""

import pytest
from playwright.sync_api import expect

pytestmark = pytest.mark.e2e

HEX = "AABBCC288001"


def _seed():
    from jen.models.db import kea_db

    with kea_db() as db, db.cursor() as cur:
        cur.execute(
            "DELETE FROM dhcp4_options WHERE host_id IN (SELECT host_id FROM hosts WHERE HEX(dhcp_identifier)=%s)",
            (HEX,),
        )
        cur.execute("DELETE FROM hosts WHERE HEX(dhcp_identifier)=%s", (HEX,))
        cur.execute("SELECT COUNT(*) AS c FROM dhcp_option_scope WHERE scope_id=3")
        if not cur.fetchone()["c"]:
            cur.execute("INSERT INTO dhcp_option_scope (scope_id, scope_name) VALUES (3, 'host')")
        cur.execute(
            "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
            "VALUES (UNHEX(%s), 0, 1, INET_ATON('10.99.0.201'), 'q288-phone')",
            (HEX,),
        )
        cur.execute(
            "INSERT INTO dhcp4_options (code, formatted_value, space, host_id, scope_id, client_classes) "
            "VALUES (67, 'firstpartofthebootfilename,secondpartofaveryveryveryverylongbootfilename_x86_64.efi', 'dhcp4', LAST_INSERT_ID(), 3, '')"
        )


@pytest.mark.parametrize("width", [390, 1440])
def test_every_cell_of_the_row_is_on_the_screen(logged_in_page, base_url, width):
    _seed()
    page = logged_in_page
    page.set_viewport_size({"width": width, "height": 844})
    page.goto(f"{base_url}/tools/explain/reservation-text")
    row = page.locator("table tbody tr", has_text="q288-phone")
    expect(row).to_have_count(1)
    cells = row.locator("td")
    expect(cells).to_have_count(7)
    for index in range(7):
        box = cells.nth(index).bounding_box()
        assert box and box["width"] > 0 and box["x"] >= 0 and box["x"] + box["width"] <= width + 1, (width, index, box)
    assert page.evaluate("document.documentElement.scrollWidth") <= width
    text = row.inner_text()
    assert "hw-address" in text and "secondpartofaveryveryveryverylongbootfilename_x86_64.efi" in text.replace("\n", "")
    expect(
        row.locator(f'a[href="/client?q={"%3A".join(HEX.lower()[i : i + 2] for i in range(0, 12, 2))}"]')
    ).to_have_count(1)

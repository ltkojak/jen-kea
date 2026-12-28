# ruff: noqa: F811 - the fixtures of earlier test files are imported and asked for by name
"""
tests/test_q288_p_ipam.py
─────────────────────────
Q288 lane P, IPAM Lite 1.10.2 (rows ML, MM 2, MM 3 of the pass on 7.4.0-beta.5, and MU 11), the BUNDLED copy: the pure rules
and, through Jen's own application object with every bundled plugin enabled, the real database and the door's SQL engine
(the world of `tests/test_q285_ipam6.py`).

  TestOneClientTwoInterfaces         ML: the MAC Kea takes from inside the DUID does not make the client's other MAC another client
  TestOneClientThroughTheApp         ML: the pass's cell p1 on the app (reserved by DUID, planned by the Wi-Fi MAC, then leased)
  TestARefusalAnEntryCanFollow       MM 2: the advice names only what the holder has
  TestTheLinesOfTheFile              MM 3: the IPv6 CSV preview counts lines and names the earlier of two spellings
"""

import html
import io

import pytest

from jen import plugin_api
from tests.test_authz_matrix import _caller, seeded  # noqa: F401
from tests.test_authz_matrix_plugins import pclient, plugin_app  # noqa: F401
from tests.test_ipam_import_through_the_app import _hidden_fields
from tests.test_q272_plugins import _exec
from tests.test_q279_plugins_dns_sync import _insert_lease6
from tests.test_q285_ipam6 import (  # noqa: F401
    DUID_TV,
    LABEL,
    P_MINE,
    P_THEIRS,
    S6_MINE,
    _entries,
    _flashes,
    _save,
    announced,
    ipam,
    v6,
    world,
)
from tests.test_q285_ipam6_pure import _entry, _holder
from tests.test_q285_ipam6_pure import ipam as pure_ipam  # noqa: F401

pytestmark = pytest.mark.usefixtures("seeded")

#: a DUID-LLT and a DUID-LL made from an Ethernet port, and the Wi-Fi address the same machine sends from
ETH = "02:0e:7e:00:00:41"
LLT = "000100012b2b2b2b020e7e000041"
LL = "00030001020e7e000041"
WIFI = "02:83:5a:00:00:41"
IP = "2001:db8:285:a::50"


class TestOneClientTwoInterfaces:
    """Q288 ML."""

    @pytest.mark.parametrize("duid", [LLT, LL])
    def test_ml_a_holder_mac_that_is_only_the_duids_is_not_known_to_be_another_client(self, pure_ipam, duid):
        """ML. Control (the old code): False, "another client"."""
        leased = _holder(duid=duid, mac=ETH)
        assert pure_ipam._same_client6(_entry(mac=WIFI), leased) is None
        reserved = _holder(duid=duid)
        assert pure_ipam._conflict6(_entry(status="planned", mac=WIFI), leased, reserved) == ""
        assert (
            pure_ipam._designation_blocker6(IP, "planned", _entry(mac=WIFI), {IP: leased}, {IP: reserved}, None) == ""
        )

    def test_ml_the_duids_own_mac_is_still_the_same_client(self, pure_ipam):
        assert pure_ipam._same_client6(_entry(mac=ETH), _holder(duid=LLT, mac=ETH)) is True
        assert pure_ipam._same_client6(_entry(duid=LLT), _holder(duid=LLT, mac=ETH)) is True

    def test_ml_control_a_mac_from_another_source_is_another_client(self, pure_ipam):
        """ML control: the holder's MAC is one Kea saw somewhere else than inside the DUID."""
        frame = _holder(duid=LLT, mac="02:00:00:00:00:99")
        assert pure_ipam._same_client6(_entry(mac=WIFI), frame) is False
        assert pure_ipam._conflict6(_entry(mac=WIFI), frame, _holder(duid=LLT)) == "reservation"
        assert pure_ipam._conflict6(_entry(mac=WIFI), frame, None) == "lease"
        # a DUID with no MAC inside (DUID-EN) and a MAC on the lease: the MAC is a second fact
        assert pure_ipam._same_client6(_entry(mac=WIFI), _holder(duid="00020000abcd01", mac=ETH)) is False

    def test_ml_control_another_duid_is_another_client(self, pure_ipam):
        """ML control."""
        leased = _holder(duid=LLT, mac=ETH)
        other = _entry(duid="00030001aabbccddeeff")
        assert pure_ipam._same_client6(other, leased) is False
        assert pure_ipam._conflict6(other, leased, _holder(duid=LLT)) == "reservation"
        # another client's lease on the reserved address is still against an entry that names the reserved one
        intruder = _holder(duid="000300010200000000ff", mac="02:00:00:00:00:ff")
        assert pure_ipam._conflict6(_entry(duid=LLT), intruder, _holder(duid=LLT)) == "lease"
        assert pure_ipam._conflict6(_entry(mac=WIFI), intruder, _holder(duid=LLT)) == "lease"

    def test_ml_a_lease_that_nobody_reserves_keeps_the_rule_it_had(self, pure_ipam):
        """ML, decided: it cannot be told, and a lease nobody reserves still needs the lease's own DUID or MAC, as for a
        DUID that holds no MAC."""
        leased = _holder(duid=LLT, mac=ETH)
        assert pure_ipam._conflict6(_entry(mac=WIFI), leased, None) == "lease"
        assert pure_ipam._conflict6(_entry(mac=ETH), leased, None) == ""


class TestOneClientThroughTheApp:
    """Q288 ML, the pass's cell p1: the reservation is by DUID (`DUID_TV`, a DUID-LL), the entry is "planned" by the client's
    Wi-Fi MAC, and the client takes its lease with the MAC Kea reads from the DUID."""

    TV = f"{P_MINE}::50"
    OWN = "5254002850b2"  # the MAC inside DUID_TV

    def _status(self, pclient):
        text = pclient.get(f"/network/ipam/prefix/{S6_MINE}").get_data(as_text=True)
        return text[text.index(f'data-ip="{self.TV}"') - 30 : text.index(f'data-ip="{self.TV}"')]

    def _job(self, plugin_app, ipam, announced):
        with plugin_app.app_context():
            ipam["_check_conflicts"]()
        return [1 for _kind, kw in announced["alerts"] if kw.get("ip") == self.TV]

    def test_ml_saved_while_reserved_and_no_conflict_after_the_lease(
        self, pclient, db, v6, ipam, announced, plugin_app
    ):
        """ML. Control (the old code): the row is Conflict, the alert fires and a new save is refused."""
        _caller(pclient, db, "superadmin")
        assert _save(pclient, ip=self.TV, mac=WIFI, ipam_status="planned").status_code == 302
        _insert_lease6(db, self.TV, DUID_TV, S6_MINE, "tv", mac=self.OWN)
        assert "conflict" not in self._status(pclient)
        assert self._job(plugin_app, ipam, announced) == []
        _exec(db, "DELETE FROM ipam_static_entries WHERE ip=%s", (self.TV,))
        assert _save(pclient, ip=self.TV, mac=WIFI, ipam_status="planned").status_code == 302
        assert self.TV in _entries(db)

    def test_ml_control_a_lease_mac_from_another_source_is_still_a_conflict(
        self, pclient, db, v6, ipam, announced, plugin_app
    ):
        """ML control: Kea saw a hardware address that is not the DUID's."""
        _caller(pclient, db, "superadmin")
        assert _save(pclient, ip=self.TV, mac=WIFI, ipam_status="planned").status_code == 302
        _insert_lease6(db, self.TV, DUID_TV, S6_MINE, "tv", mac="525400285042")
        assert "conflict" in self._status(pclient)
        assert self._job(plugin_app, ipam, announced) == [1]


class TestARefusalAnEntryCanFollow:
    """Q288 MM 2."""

    ADDRESS = f"{P_MINE}::a5"
    ADVICE = "An entry that carries"

    def _refused(self, pclient, address, **typed):
        return html.unescape(_save(pclient, ip=address, **typed).get_data(as_text=True))

    def _flex_id(self, db):
        import ipaddress

        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp6_subnet_id, hostname, dhcp6_client_classes) "
                "VALUES (UNHEX('666c657831'), 4, %s, 'q288-flex', '')",
                (S6_MINE,),
            )
            cur.execute(
                "INSERT INTO ipv6_reservations (address, prefix_len, type, host_id) VALUES (%s, 128, 0, %s)",
                (ipaddress.IPv6Address(self.ADDRESS).packed, cur.lastrowid),
            )
        db.commit()

    def test_mm_a_reservation_by_flex_id_gives_no_advice(self, pclient, db, v6):
        """MM 2. Control (the old code): "An entry that carries the reservation's own DUID or MAC can be." of a holder that
        has neither."""
        self._flex_id(db)
        _caller(pclient, db, "superadmin")
        page = self._refused(pclient, self.ADDRESS, mac=WIFI)
        assert f"{self.ADDRESS} is a Kea reservation, so it cannot also be marked static." in page
        assert self.ADVICE not in page and _entries(db) == {}

    def test_mm_a_lease_with_no_mac_asks_for_the_duid_only(self, pclient, db, v6):
        """MM 2: a DUID-UUID holds no MAC."""
        address = f"{P_MINE}::aa"
        _insert_lease6(db, address, "0004" + "a" * 32, S6_MINE, "uuid-host")
        _caller(pclient, db, "superadmin")
        page = self._refused(pclient, address, mac=WIFI)
        assert "An entry that carries the lease's own DUID can be." in page
        assert "DUID or MAC" not in page.split(self.ADVICE, 1)[1].split(".", 1)[0]

    def test_mm_control_a_holder_with_both_keeps_the_sentence(self, pclient, db, v6):
        """MM 2 control: the ordinary DUID reservation still says both."""
        _caller(pclient, db, "superadmin")
        page = self._refused(pclient, f"{P_MINE}::50", duid="000300015254000000ee")
        # DUID_TV is a DUID-LL: it holds a MAC
        assert "An entry that carries the reservation's own DUID or MAC can be." in page


class TestTheLinesOfTheFile:
    """Q288 MM 3."""

    def _preview(self, pclient, text):
        response = pclient.post(
            f"/network/ipam/prefix/{S6_MINE}/import/preview",
            data={"import_format": "generic", "import_file": (io.BytesIO(text.encode()), "a.csv")},
            content_type="multipart/form-data",
        )
        assert response.status_code == 200, _flashes(pclient)
        return html.unescape(response.get_data(as_text=True))

    def test_mm_a_row_is_numbered_by_its_line_and_the_earlier_spelling_is_named(self, pclient, db, v6):
        """MM 3. Control (the old code): "Line 3" for `banana` on line 5, and the first of two spellings dropped unsaid."""
        _caller(pclient, db, "superadmin")
        text = (
            "ip,status,notes\n"  # 1
            f'{P_MINE}::70,static,"two\n'  # 2
            'lines"\n'  # 3
            "\n"  # 4
            f"banana,static,{LABEL}\n"  # 5
            f"{P_MINE}::71,static,a\n"  # 6
            "2001:DB8:285:A:0::72,static,first\n"  # 7
            f"{P_MINE}::72,static,second\n"  # 8
            f"{P_THEIRS}::70,static,outside\n"  # 9
        )
        page = self._preview(pclient, text)
        assert "Confirm Import (3)" in page
        assert "Line 5 (" in page and "Line 9 (" in page
        note = page[page.index('data-ipam-note="skipped-rows"') :]
        assert "Line 7 (" in note and "the same address as line 8, which is the one imported" in note
        assert "Line 3 (" not in note and "Line 4 (" not in note
        payload = _hidden_fields(page)["payload"]
        assert "second" in payload and '"first"' not in payload

    def test_mm_control_a_plain_file_is_numbered_as_before(self, pclient, db, v6):
        _caller(pclient, db, "superadmin")
        page = self._preview(pclient, f"ip,status\n{P_MINE}::70,static\nnope,static\n")
        assert "Line 3 (" in page and "the same address" not in page


def test_mm_a_row_built_without_a_line_is_numbered_by_its_place(pure_ipam):
    """MM 3: `_parse_import_rows` given plain rows keeps its old numbering (the header is line 1)."""
    skips = []
    pure_ipam._parse_import_rows([{"ip": "nope"}], ["ip"], "generic", family=6, skips=skips)
    assert [line for line, _raw, _why in skips] == [2]


def test_mm_the_plugin_api_still_has_what_the_preview_reads():
    """The door's names this file's routes use exist (a rename would make the tests above skip silently)."""
    assert callable(plugin_api.subnet6_context)

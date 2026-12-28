# ruff: noqa: F811 - the fixtures of earlier test files are imported and asked for by name
"""
tests/test_q286_ipam.py
───────────────────────
Q286 lane A, IPAM Lite 1.10.1 and the plugin API, through Jen's own application object with every bundled plugin enabled, the real
database and the door's SQL engine (the world of `tests/test_q285_ipam6.py`).

  TestTheHolderOfAGlobalReservation   JA: the two reservation reads of `jen.plugin_api` and every IPAM page, export, API route,
                                      search, designation and alert, for a viewer, a limited admin, a limited key, an admin with every
                                      subnet and a superadmin, in both families. The control switches the filter off and the holder shows.
  TestAnOlderReaderBlocksIpv6Writes   JX (second half): one test per reader plugin, an unknown plugin, a current one
  TestOneClientByMacAndByDuid         KZ
  TestSearch                          LA: the caller's subnets before the cut; a search text is matched literally
  TestWhatTheFormKeeps                KV
  TestAMappedAddress                  KM
"""

import io
import json

import pytest

from jen import plugin_api
from jen.services import plugin_store
from jen.services.kea_store import host6
from tests.test_authz_matrix import _caller, _subnets, seeded  # noqa: F401
from tests.test_authz_matrix_plugins import pclient, plugin_app  # noqa: F401
from tests.test_ipam_import_through_the_app import _hidden_fields
from tests.test_q272_plugins import _all, _exec
from tests.test_q279_plugins_dns_sync import _insert_lease6
from tests.test_q285_ipam6 import (  # noqa: F401
    DUID_FAR,
    DUID_NAS,
    DUID_TV,
    LABEL,
    P_ALONE,
    P_MINE,
    P_THEIRS,
    S6_ALONE,
    S6_MINE,
    S6_THEIRS,
    _entries,
    _flashes,
    _save,
    _seed_entry,
    announced,
    ipam,
    v6,
    world,
)

pytestmark = pytest.mark.usefixtures("seeded")

#: the global kea-dhcp6 reservation: an address inside IPv6 subnet 2 (mine) and one inside the unpaired subnet
G6 = f"{P_MINE}::77"
G6_ALONE = f"{P_ALONE}::77"
DUID_G = "000300015254002850f7"
G6_NAME = "q286-hidden6"
G4_NAME = "q286-hidden4"
G4_MAC = "525400abcd44"
NOT_SHOWN = "Reserved (not shown)"
#: what of the holder must never be seen by an account that does not have every subnet
SECRETS6 = (G6_NAME, DUID_G, "00:03:00:01:52:54:00:28:50:f7", "52:54:00:28:50:f7")
SECRETS4 = (G4_NAME, G4_MAC, "52:54:00:ab:cd:44")


def _ip4():
    import ipaddress

    from jen import extensions

    info = extensions.SUBNET_MAP[1]
    return str(ipaddress.ip_network(info["cidr"], strict=False).network_address + 77)


@pytest.fixture
def globals_(v6, db):
    """Global reservations (dhcp6_subnet_id 0, dhcp4_subnet_id 0) with an address: one of each family."""
    ids = []
    with db.cursor() as cur:
        for name, address in ((G6_NAME, G6), (G6_NAME + "-alone", G6_ALONE)):
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, dhcp6_subnet_id, hostname, "
                "dhcp6_client_classes) VALUES (UNHEX(%s), 1, NULL, 0, %s, '')",
                (DUID_G if name == G6_NAME else DUID_G + "01", name),
            )
            ids.append(cur.lastrowid)
            cur.execute(
                "INSERT INTO ipv6_reservations (address, prefix_len, type, host_id) VALUES (INET6_ATON(%s), 128, 0, %s)",
                (address, ids[-1]),
            )
        cur.execute(
            "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, dhcp6_subnet_id, ipv4_address, "
            "hostname) VALUES (UNHEX(%s), 0, 0, NULL, INET_ATON(%s), %s)",
            (G4_MAC, _ip4(), G4_NAME),
        )
        ids.append(cur.lastrowid)
    db.commit()
    host6.drop6()
    yield v6
    with db.cursor() as cur:
        for host_id in ids:
            cur.execute("DELETE FROM ipv6_reservations WHERE host_id=%s", (host_id,))
            cur.execute("DELETE FROM hosts WHERE host_id=%s", (host_id,))
        cur.execute("DELETE FROM ipam_static_entries WHERE ip=%s", (_ip4(),))
    db.commit()


def _no_holder(text, secrets):
    low = text.lower()
    return [s for s in secrets if s.lower() in low]


LIMITED = ["viewer_A", "admin_A"]
EVERY = ["admin_all", "superadmin"]
PAGES6 = [f"/network/ipam/prefix/{S6_MINE}", f"/network/ipam/prefix/{S6_MINE}/export"]


class TestTheHolderOfAGlobalReservation:
    """Q286 JA (RBAC-008): the holder of a global reservation is for an account with every subnet."""

    @pytest.mark.parametrize("role", LIMITED)
    def test_ja_the_prefix_page_and_its_export_count_the_address_and_name_nobody(self, pclient, db, globals_, role):
        _caller(pclient, db, role)
        for url in PAGES6:
            text = pclient.get(url).get_data(as_text=True)
            assert G6 in text and NOT_SHOWN in text, url
            assert _no_holder(text, SECRETS6) == [], url
        page = pclient.get(PAGES6[0]).get_data(as_text=True)
        row = page[page.index(f'data-ip="{G6}"') :]
        row = row[: row.index("</tr>")]
        assert "/client?q=" not in row, "a link to the hidden holder"

    @pytest.mark.parametrize("role", LIMITED)
    def test_ja_the_search_on_the_page_does_not_find_the_holder(self, pclient, db, globals_, role):
        _caller(pclient, db, role)
        for q in (G6_NAME, "28:50:f7"):
            text = pclient.get(PAGES6[0], query_string={"q": q}).get_data(as_text=True)
            assert "Nothing in this prefix matches." in text, q

    @pytest.mark.parametrize("role", EVERY)
    def test_ja_control_an_account_with_every_subnet_is_shown_the_holder(self, pclient, db, globals_, role):
        _caller(pclient, db, role)
        for url in PAGES6:
            text = pclient.get(url).get_data(as_text=True)
            assert G6_NAME in text and NOT_SHOWN not in text, url

    def test_ja_the_api_with_a_key_limited_to_some_subnets(self, pclient, db, globals_):
        headers = _caller(pclient, db, "key_read")
        reply = pclient.get(f"/api/v1/plugins/ipam/prefix/{S6_MINE}", headers=headers)
        assert reply.status_code == 200
        rows = {r["ip"]: r for r in reply.get_json()["rows"]}
        assert rows[G6]["status"] == "reserved" and rows[G6]["hostname"] == NOT_SHOWN
        assert (rows[G6]["duid"], rows[G6]["mac"]) == ("", "")
        assert _no_holder(reply.get_data(as_text=True), SECRETS6) == []

    def test_ja_control_with_the_filter_off_the_holder_is_shown(self, pclient, db, globals_, monkeypatch):
        monkeypatch.setattr(plugin_store, "_holder_is_withheld", lambda scope: False)
        _caller(pclient, db, "viewer_A")
        assert G6_NAME in pclient.get(PAGES6[0]).get_data(as_text=True)

    @pytest.mark.parametrize("duid", ["", DUID_NAS, DUID_G])
    def test_ja_the_refusal_is_one_sentence_whatever_is_typed(self, pclient, db, globals_, duid):
        """The right DUID of the hidden holder must read as a wrong one does, or the form tells them apart."""
        _caller(pclient, db, "admin_A")
        page = _save(pclient, ip=G6, duid=duid).get_data(as_text=True)
        assert f"{G6} is a Kea reservation, so it cannot also be marked static." in page
        assert "own DUID or MAC can be" not in page and _entries(db) == {}

    @pytest.mark.parametrize("role", LIMITED)
    def test_ja_the_ipv4_subnet_page_and_export(self, pclient, db, globals_, role):
        _caller(pclient, db, role)
        for url in (
            f"/network/ipam/subnet/kea/1?at={_ip4()}",
            "/network/ipam/subnet/kea/1/export",
            "/network/ipam/subnet/kea/1/export?format=netbox",
        ):
            text = pclient.get(url).get_data(as_text=True)
            assert _ip4() in text and NOT_SHOWN in text, url
            assert _no_holder(text, SECRETS4) == [], url
        page = pclient.get(f"/network/ipam/subnet/kea/1?at={_ip4()}").get_data(as_text=True)
        row = page[page.index(f'data-ip="{_ip4()}"') :]
        row = row[: row.index("</tr>")]
        assert "/client?q=" not in row and "/reservations?search=" not in row

    def test_ja_control_ipv4_superadmin_is_shown_the_holder(self, pclient, db, globals_):
        _caller(pclient, db, "superadmin")
        text = pclient.get("/network/ipam/subnet/kea/1/export").get_data(as_text=True)
        assert G4_NAME in text and NOT_SHOWN not in text

    def test_ja_the_reads_of_the_plugin_api_by_caller(self, plugin_app, db, globals_):
        def named(rows):
            return [r for r in rows if r["subnet_id"] is None and r.get("hostname", "").startswith("q286-")]

        def withheld(rows):
            return [r for r in rows if r.get("withheld")]

        with plugin_app.app_context():
            # outside a request: Jen's own job answers nobody
            assert named(plugin_api.reservations6()) and not withheld(plugin_api.reservations6())
            assert named(plugin_api.reservations4()) and not withheld(plugin_api.reservations4())
            assert named(plugin_api.reservations6(scope=plugin_api.EVERY_SUBNET))
            for read in (plugin_api.reservations4, plugin_api.reservations6):
                rows = read(scope=plugin_api.SOME_SUBNETS)
                assert not named(rows) and withheld(rows)
                assert all(r["ident_hex"] == "" and r["hostname"] == "" for r in withheld(rows))
                assert all(r["subnet_id"] is None for r in withheld(rows)), "a subnet's own reservation was withheld"
            with pytest.raises(ValueError):
                plugin_api.reservations6(scope="everything")
        # a request that no one is signed in to
        with plugin_app.test_request_context("/"):
            assert not named(plugin_api.reservations6()) and not named(plugin_api.reservations4())
        # an API key: limited, unrestricted, and one whose stored scope cannot be read
        for stored, sees in (("[1]", False), (None, True), ("garbled", False)):
            with plugin_app.test_request_context("/"):
                from flask import g

                g.api_key = {"name": "k", "subnet_access": stored}
                assert bool(named(plugin_api.reservations6())) is sees, stored

    def _a_conflict_with_a_global(self, db, subnet_id, address):
        _seed_entry(db, address, subnet_id=subnet_id, duid=DUID_NAS)

    def test_ja_an_alert_that_reaches_a_limited_channel_names_no_global_holder(
        self, db, globals_, ipam, announced, plugin_app
    ):
        _seed_entry(db, G6, duid=DUID_NAS)
        with plugin_app.app_context():
            ipam["_check_conflicts"]()
        alerts = [kw for _k, kw in announced["alerts"] if kw.get("ip") == G6]
        assert len(alerts) == 1 and alerts[0]["subnet_id"] == 1
        assert (alerts[0]["hostname"], alerts[0]["mac"]) == (NOT_SHOWN, "")
        assert _no_holder(str(announced), SECRETS6) == []

    def test_ja_control_an_unpaired_subnets_alert_reaches_no_limited_channel_and_names_the_holder(
        self, db, globals_, ipam, announced, plugin_app
    ):
        _seed_entry(db, G6_ALONE, subnet_id=S6_ALONE, duid=DUID_NAS)
        with plugin_app.app_context():
            ipam["_check_conflicts"]()
        alerts = [kw for _k, kw in announced["alerts"] if kw.get("ip") == G6_ALONE]
        assert len(alerts) == 1 and alerts[0]["subnet_id"] is None and alerts[0]["scoped"] is True
        assert alerts[0]["hostname"] == G6_NAME + "-alone"

    def test_ja_control_the_job_reads_the_holder_so_its_own_client_is_no_conflict(
        self, db, globals_, ipam, announced, plugin_app
    ):
        _seed_entry(db, G6, duid=DUID_G)
        with plugin_app.app_context():
            ipam["_check_conflicts"]()
        assert not [1 for _k, kw in announced["alerts"] if kw.get("ip") == G6]


READERS = [("dns-sync", "1.3.2", "1.3.3"), ("watchdog", "1.3.1", "1.3.2"), ("network-discovery", "1.4.0", "1.5.0")]


class TestAnOlderReaderBlocksIpv6Writes:
    """Q286 JX (second half): no IPv6 entry is written while a running plugin reads IPAM's table without the family."""

    def _running(self, monkeypatch, running):
        monkeypatch.setattr(plugin_api, "loaded_plugins", lambda: dict(running))

    @pytest.mark.parametrize(("plugin_id", "old", "new"), READERS)
    def test_jx_every_ipv6_write_is_refused_and_says_which_plugin(
        self, pclient, db, v6, monkeypatch, plugin_id, old, new
    ):
        self._running(monkeypatch, {plugin_id: old})
        headers = _caller(pclient, db, "superadmin")
        page = _save(pclient, ip=f"{P_MINE}::70").get_data(as_text=True)
        assert f"{old} (needs {new} or newer)" in page and _entries(db) == {}
        shown = pclient.post(
            f"/network/ipam/prefix/{S6_MINE}/import/preview",
            data={"import_format": "generic", "import_file": (io.BytesIO(f"ip\n{P_MINE}::71\n".encode()), "a.csv")},
            content_type="multipart/form-data",
        )
        assert shown.status_code == 302 and "No IPv6 entry can be saved" in _flashes(pclient)
        pclient.post(
            f"/network/ipam/prefix/{S6_MINE}/import/commit",
            data={"payload": json.dumps([{"ip": f"{P_MINE}::71", "status": "static", "label": LABEL}])},
        )
        assert _entries(db) == {} and headers == {}
        key = _caller(pclient, db, "key_write")
        reply = pclient.post(
            "/api/v1/plugins/ipam/entries",
            headers=key,
            json={"subnet_id": S6_MINE, "family": 6, "ip": f"{P_MINE}::72", "label": LABEL},
        )
        assert reply.status_code == 409 and old in reply.get_json()["error"] and _entries(db) == {}

    @pytest.mark.parametrize(("plugin_id", "old", "new"), READERS)
    def test_jx_control_the_first_version_that_knows_family_blocks_nothing(
        self, pclient, db, v6, monkeypatch, plugin_id, old, new
    ):
        self._running(monkeypatch, {plugin_id: new, "a-plugin-of-next-year": "0.1.0"})
        _caller(pclient, db, "superadmin")
        assert _save(pclient, ip=f"{P_MINE}::70").status_code == 302
        assert list(_entries(db)) == [f"{P_MINE}::70"]

    def test_jx_an_ipv4_save_and_an_ipv6_delete_are_not_blocked(self, pclient, db, v6, monkeypatch):
        _seed_entry(db, f"{P_MINE}::70")
        self._running(monkeypatch, {"dns-sync": "1.3.2"})
        _caller(pclient, db, "superadmin")
        pclient.post(f"/network/ipam/prefix/{S6_MINE}/entry/delete", data={"ip": f"{P_MINE}::70"})
        assert _entries(db) == {}
        pclient.post("/network/ipam/entry/kea/1", data={"ip": _ip4(), "label": LABEL, "ipam_status": "static"})
        rows = _all(db, "SELECT ip FROM ipam_static_entries WHERE family=4 AND label=%s", (LABEL,))
        assert [r["ip"] for r in rows] == [_ip4()]
        _exec(db, "DELETE FROM ipam_static_entries WHERE label=%s", (LABEL,))

    def test_jx_loaded_plugins_is_what_this_process_runs(self, plugin_app):
        from jen.services import plugins as plugins_svc

        running = plugin_api.loaded_plugins()
        assert set(running) == set(plugins_svc.get_loaded_plugins()) and "ipam" in running
        assert running["ipam"] == plugins_svc.get_loaded_plugins()["ipam"]["version"]


class TestOneClientByMacAndByDuid:
    """Q286 KZ: an entry by MAC and a reservation by DUID are one client where the lease ties them, and no conflict where
    nothing does."""

    TV = f"{P_MINE}::50"
    MAC = "52:54:00:28:50:b2"

    def _status(self, pclient):
        text = pclient.get(f"/network/ipam/prefix/{S6_MINE}").get_data(as_text=True)
        return text[text.index(f'data-ip="{self.TV}"') - 30 : text.index(f'data-ip="{self.TV}"')]

    @pytest.mark.parametrize("leased", [False, True])
    def test_kz_an_entry_by_mac_on_the_clients_reserved_address_is_saved_and_no_conflict(
        self, pclient, db, v6, ipam, announced, plugin_app, leased
    ):
        if leased:
            _insert_lease6(db, self.TV, DUID_TV, S6_MINE, "tv", mac=self.MAC.replace(":", ""))
        _caller(pclient, db, "superadmin")
        assert _save(pclient, ip=self.TV, mac=self.MAC).status_code == 302
        assert self.TV in _entries(db)
        assert "conflict" not in self._status(pclient)
        with plugin_app.app_context():
            ipam["_check_conflicts"]()
        assert not [1 for _k, kw in announced["alerts"] if kw.get("ip") == self.TV]

    def test_kz_control_another_clients_mac_with_a_lease_that_ties_it_is_refused(self, pclient, db, v6):
        # the lease's MAC is one Kea learned from somewhere else than the DUID (DUID_TV holds ...:b2), so it is a second fact
        # about the client (1.10.2, ML: a MAC that is only the DUID's says nothing of the client's other interfaces)
        _insert_lease6(db, self.TV, DUID_TV, S6_MINE, "tv", mac="525400285042")
        _caller(pclient, db, "superadmin")
        page = _save(pclient, ip=self.TV, mac="52:54:00:99:99:99").get_data(as_text=True)
        assert "is a Kea reservation" in page and _entries(db) == {}

    def test_kz_control_another_clients_lease_on_the_reserved_address_is_still_a_conflict(self, pclient, db, v6):
        _seed_entry(db, self.TV, mac=self.MAC)
        _insert_lease6(db, self.TV, DUID_FAR, S6_MINE, "squatter", mac="525400999999")
        _caller(pclient, db, "superadmin")
        assert "conflict" in self._status(pclient)


class TestSearch:
    def test_la_the_callers_subnets_are_applied_before_the_cut(self, db, v6, ipam, plugin_app):
        _seed_entry(db, f"{P_MINE}::70", label=LABEL + "-needle")
        _exec(db, "UPDATE ipam_static_entries SET updated_at='2001-01-01' WHERE ip=%s", (f"{P_MINE}::70",))
        for n in range(210):
            _seed_entry(db, f"{P_THEIRS}::{n + 100:x}", subnet_id=S6_THEIRS, label=LABEL + "-needle")
        with plugin_app.app_context():
            found = ipam["_ipam_search6"]("needle", [1], False)
        assert [r["subtitle"].split(" ")[0] for r in found] == [f"{P_MINE}::70"]

    @pytest.mark.parametrize("q", ["-1", "1:1", ":0"])
    def test_la_a_colon_or_a_hyphen_is_matched_as_written(self, db, v6, ipam, plugin_app, q):
        _seed_entry(db, f"{P_MINE}::70", duid="00030001525400111111")
        with plugin_app.app_context():
            assert ipam["_ipam_search6"](q, [1], True) == []

    @pytest.mark.parametrize("q", ["00:03:00:01", "000300", "54-00"])
    def test_la_control_whole_bytes_of_a_duid_are_found(self, db, v6, ipam, plugin_app, q):
        _seed_entry(db, f"{P_MINE}::70", duid="00030001525400111111")
        with plugin_app.app_context():
            assert len(ipam["_ipam_search6"](q, [1], True)) == 1

    def test_la_a_jen_without_the_ipv6_names_has_no_ipv6_section_and_no_500(self, pclient, db, v6, monkeypatch):
        monkeypatch.delattr(plugin_api, "get_accessible_subnet6_map")
        _caller(pclient, db, "superadmin")
        assert pclient.get(f"/network/ipam/prefix/{S6_MINE}").status_code == 404
        overview = pclient.get("/network/ipam/")
        assert overview.status_code == 200 and "IPv6 prefixes" not in overview.get_data(as_text=True)


class TestWhatTheFormKeeps:
    TYPED = {
        "label": LABEL + "-kept",
        "owner": "the owner",
        "notes": "rack 9, top",
        "hostname": "kept-host",
        "mac": "52:54:00:12:34:56",
    }

    @pytest.mark.parametrize(
        ("ip", "extra", "said"),
        [
            (f"{P_MINE}::110", {}, "held by a DHCP lease right now"),
            (f"{P_MINE}::71", {"mac": "not-a-mac"}, "Invalid MAC"),
            (f"{P_MINE}::71", {"duid": "zz:zz"}, "Invalid DUID"),
            (f"{P_THEIRS}::71", {}, "is not inside"),
            ("not-an-ip", {}, "Invalid IPv6 address"),
        ],
    )
    def test_kv_every_refusal_keeps_what_was_typed(self, pclient, db, v6, ip, extra, said):
        _caller(pclient, db, "superadmin")
        form = dict(self.TYPED, ip=ip, ipam_status="planned", **extra)
        reply = _save(pclient, **form)
        page = reply.get_data(as_text=True)
        assert reply.status_code == 200 and said in page and _entries(db) == {}
        assert f'value="{ip}"' in page
        for name in ("label", "owner", "hostname", "mac"):
            assert f'value="{form[name]}"' in page, name
        assert ">rack 9, top</textarea>" in page
        if extra.get("duid"):
            assert 'value="zz:zz"' in page
        assert '<option value="planned" selected>' in page

    def test_kv_an_empty_note_on_an_address_with_no_entry_says_nothing_changed(self, pclient, db, v6):
        _caller(pclient, db, "superadmin")
        _save(pclient, ip=f"{P_MINE}::70", ipam_status="available", label="")
        said = _flashes(pclient)
        assert "nothing changed" in said and "cleared" not in said
        assert not _all(db, "SELECT id FROM ipam_assignment_history WHERE ip=%s", (f"{P_MINE}::70",))

    def test_kv_control_clearing_an_entry_that_exists_says_cleared(self, pclient, db, v6):
        _seed_entry(db, f"{P_MINE}::70")
        _caller(pclient, db, "superadmin")
        _save(pclient, ip=f"{P_MINE}::70", ipam_status="available", label="")
        assert "cleared" in _flashes(pclient) and _entries(db) == {}

    def test_kv_the_csv_preview_names_every_row_it_skips(self, pclient, db, v6):
        _caller(pclient, db, "superadmin")
        text = (
            "ip,status,label\n"
            f"{P_MINE}::70,static,{LABEL}\n"
            "10.98.1.70,static,four\n"
            "not-an-ip,static,junk\n"
            f"{P_THEIRS}::70,static,outside\n"
            f"{P_MINE}::72,static,{LABEL}\n"
        )
        shown = pclient.post(
            f"/network/ipam/prefix/{S6_MINE}/import/preview",
            data={"import_format": "generic", "import_file": (io.BytesIO(text.encode()), "a.csv")},
            content_type="multipart/form-data",
        )
        page = shown.get_data(as_text=True)
        assert shown.status_code == 200 and "Confirm Import (2)" in page
        for line in ("Line 3", "Line 4", "Line 5"):
            assert line in page, line
        assert "10.98.1.70" in page and "not-an-ip" in page and f"{P_THEIRS}::70" in page
        assert _hidden_fields(page)["payload"].count('"ip"') == 2


class TestAMappedAddress:
    """Q286 KM: an IPv4-mapped address is written by nothing (its spelling differs between Python releases)."""

    S = 4242
    MAPPED = "::ffff:10.0.0.7"

    @pytest.fixture
    def mapped(self, v6, monkeypatch):
        from jen import extensions

        monkeypatch.setitem(
            extensions.SUBNET6_MAP, self.S, {"name": "mapped6", "cidr": "::ffff:0:0/96", "paired_subnet4_id": None}
        )

    def test_km_the_page_the_api_and_the_import_refuse_it(self, pclient, db, mapped):
        _caller(pclient, db, "superadmin")
        page = _save(pclient, subnet_id=self.S, ip=self.MAPPED).get_data(as_text=True)
        assert "IPv4-mapped" in page
        pclient.post(
            f"/network/ipam/prefix/{self.S}/import/commit",
            data={"payload": json.dumps([{"ip": self.MAPPED, "status": "static", "label": LABEL}])},
        )
        shown = pclient.post(
            f"/network/ipam/prefix/{self.S}/import/preview",
            data={"import_format": "generic", "import_file": (io.BytesIO(f"ip\n{self.MAPPED}\n".encode()), "m.csv")},
            content_type="multipart/form-data",
        )
        assert shown.status_code == 302
        key = _caller(pclient, db, "key_write")
        from jen import extensions

        _exec(db, "UPDATE api_keys SET subnet_access=NULL WHERE name=%s", ("_authz_key_write",))
        assert extensions.SUBNET6_MAP[self.S]
        reply = pclient.post(
            "/api/v1/plugins/ipam/entries",
            headers=key,
            json={"subnet_id": self.S, "family": 6, "ip": self.MAPPED, "label": LABEL},
        )
        assert reply.status_code == 400 and "IPv4-mapped" in reply.get_json()["error"]
        assert _entries(db, self.S) == {}

    def test_km_control_without_the_check_it_is_written(self, pclient, db, mapped, ipam, monkeypatch):
        monkeypatch.setitem(ipam, "_is_mapped", lambda ip: False)
        _caller(pclient, db, "superadmin")
        _save(pclient, subnet_id=self.S, ip=self.MAPPED)
        assert len(_entries(db, self.S)) == 1
        _exec(db, "DELETE FROM ipam_static_entries WHERE subnet_id=%s", (self.S,))
        _exec(db, "DELETE FROM ipam_assignment_history WHERE subnet_id=%s", (self.S,))

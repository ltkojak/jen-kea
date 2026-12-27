"""
tests/test_dhcp6_import_wizard.py
──────────────────────────────────
(Q285) The import wizard for kea-dhcp6: `/subnets/import-isc6` and `/subnets/import-windows6` (upload), then review, preview, apply and the
retry of the reservations, the same five steps and the same gates as the IPv4 wizard. The parsers and the mapper are
`tests/test_dhcp6_import.py`; this drives the fixtures through the routes.

The Kea host is `tests/_author_world.World` with one server: its kea-dhcp6.conf really changes (`jen-kea-helper` is the stand-in; the
transport, SSH and the restart, is not real). The parser, the mapper, the access rules, the change set of the reservations, Jen's
`[subnets6]` as the route handed it to the writer and the audit rows are real. Where kea-dhcp6 keeps reservations is given to each test
(`new_goes_to6` has its own tests in `tests/test_q277_host6.py`).
"""

import copy
import io
import pathlib
import re

import pytest

from jen import extensions
from jen.services import win_dhcp6_import
from tests._author_world import A, World
from tests._import_plan import carrying_plan
from tests.conftest import restricted_client as _restricted_client

ROOT = pathlib.Path(__file__).resolve().parent.parent
ISC = ROOT / "tests/fixtures/isc6"
WINDOWS = ROOT / "tests/fixtures/windows-dhcp-export-ipv6-synthetic.xml"

GETS = (
    "/subnets/import-isc6",
    "/subnets/import-windows6",
    "/subnets/import-isc6/review",
    "/subnets/import-windows6/review",
)
POSTS = (
    "/subnets/import-isc6",
    "/subnets/import-windows6",
    "/subnets/import-isc6/preview",
    "/subnets/import-windows6/preview",
    "/subnets/import-isc6/apply",
    "/subnets/import-windows6/apply",
    "/subnets/import-isc6/apply-reservations",
    "/subnets/import-windows6/apply-reservations",
)


@pytest.fixture(autouse=True)
def _forms_carry_their_plan(request, monkeypatch):
    """(Q286) a step's post carries the plan id, as the page's hidden field does."""
    if "logged_in_client" in request.fixturenames:
        carrying_plan(request.getfixturevalue("logged_in_client"), monkeypatch)


def _base():
    return {
        "Dhcp6": {
            "interfaces-config": {"interfaces": []},
            "subnet6": [{"id": 5, "subnet": "2001:db8:5::/64"}],
        }
    }


@pytest.fixture
def world(monkeypatch, db, mock_kea, ipv6_flag_on):
    from jen.services.kea_store import host6_writes

    w = World(monkeypatch)
    monkeypatch.setattr(extensions, "KEA_SERVERS", [dict(A)])
    monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal", lambda server, cfg: "")
    monkeypatch.setattr(
        "jen.services.investigation_logging.file_write_refusal_for", lambda server, cfg, service="dhcp4": ""
    )
    w.fake.responses["service"] = {"ok": True, "unit": "kea-dhcp6-server", "state": "active"}
    w.put(1, _base(), "sha-1")
    monkeypatch.setattr(extensions, "SUBNET6_MAP", {5: {"name": "V6-FIVE", "cidr": "2001:db8:5::/64"}})
    monkeypatch.setattr(
        "jen.services.kea6.kea6_command",
        lambda command, arguments=None, server=None: {
            "result": 0,
            "arguments": {"Dhcp6": w.fake.configs[(1, "dhcp6")]["Dhcp6"]},
        },
    )
    # reservations in kea-dhcp6's configuration file unless a test says the database
    monkeypatch.setattr(host6_writes, "new_goes_to6", lambda: host6_writes.CONFIG)
    w.sent_to_database = []

    def kea_add6(reservation):
        w.sent_to_database.append(reservation)
        return {"result": 0, "text": "added"}

    monkeypatch.setattr(host6_writes, "kea_add6", kea_add6)
    return w


def _dhcp6(w):
    return w.fake.configs[(1, "dhcp6")]["Dhcp6"]


def _upload_isc(client, name="dhcpd6-basic.conf", follow=False):
    return client.post(
        "/subnets/import-isc6",
        data={"conf_file": (io.BytesIO((ISC / name).read_bytes()), "dhcpd6.conf")},
        content_type="multipart/form-data",
        follow_redirects=follow,
    )


def _upload_windows(client, data=None, follow=False):
    return client.post(
        "/subnets/import-windows6",
        data={"xml_file": (io.BytesIO(data if data is not None else WINDOWS.read_bytes()), "export.xml")},
        content_type="multipart/form-data",
        follow_redirects=follow,
    )


def _form(keys, first=60, include=None, classes=True):
    form = {"server_options": "1"}
    for n, key in enumerate(keys):
        form[f"id_{key}"] = str(first + n)
        form[f"name_{key}"] = f"six{n}"
    for key in keys if include is None else include:
        form[f"include_{key}"] = "1"
    if classes:
        form["classes"] = "1"
    return form


def _audits(db, action):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT entity, details FROM audit_log WHERE action=%s ORDER BY id", (action,))
        return [(r["entity"], r["details"]) for r in cur.fetchall()]


class TestWhoMayImport:
    def test_no_session_is_sent_to_sign_in(self, client, ipv6_flag_on):
        for url in GETS:
            assert client.get(url, follow_redirects=False).status_code in (301, 302, 308), url

    @pytest.mark.parametrize("role", ["admin", "viewer"])
    def test_an_admin_and_a_viewer_are_refused_every_step(self, client, db, world, role):
        c, _ = _restricted_client(client, db, allowed_subnets=None, role=role, username=f"import6_{role}")
        before = copy.deepcopy(_dhcp6(world))
        for url in GETS:
            r = c.get(url, follow_redirects=True)
            assert r.status_code == 200 and b"Superadmin access required" in r.data, url
            assert b'name="conf_file"' not in r.data and b'name="xml_file"' not in r.data
        for url in POSTS:
            r = c.post(url, data={}, follow_redirects=True)
            assert r.status_code == 200 and b"Superadmin access required" in r.data, url
        assert _dhcp6(world) == before and world.calls("apply-config") == [] and world.subnet_writes == []

    @pytest.mark.parametrize("role", ["admin", "viewer"])
    def test_the_subnets_page_offers_them_no_ipv6_import(self, client, db, world, role):
        c, _ = _restricted_client(client, db, allowed_subnets=None, role=role, username=f"import6_page_{role}")
        body = c.get("/subnets").data.decode()
        assert "/subnets/import-isc6" not in body and "/subnets/import-windows6" not in body

    def test_apply_carries_the_recent_confirmation_the_ipv4_apply_carries(self):
        import ast

        tree = ast.parse((ROOT / "jen/routes/subnets.py").read_text(encoding="utf-8"))
        fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "import_windows_apply")
        decorators = [ast.unparse(d) for d in fn.decorator_list]
        assert "_recent_auth_required(minutes=10)" in decorators and "_superadmin_required" in decorators
        routes = [d for d in decorators if d.startswith("bp.route")]
        assert len(routes) == 4 and sum("import-isc6/apply" in d or "import-windows6/apply" in d for d in routes) == 2

    def test_every_ipv6_step_is_a_superadmins(self):
        import ast

        tree = ast.parse((ROOT / "jen/routes/subnets.py").read_text(encoding="utf-8"))
        seen = 0
        for fn in (n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)):
            decorators = [ast.unparse(d) for d in fn.decorator_list]
            if any("import-isc6" in d or "import-windows6" in d for d in decorators):
                seen += 1
                assert "login_required" in decorators and "_superadmin_required" in decorators, fn.name
                source = ast.unparse(fn)
                assert "_require_ipv6()" in source or "_import_family(source)" in source, fn.name
        assert seen == 6


class TestWithIPv6Off:
    def test_the_subnets_page_has_no_ipv6_import_and_keeps_the_ipv4_ones(self, logged_in_client, mock_kea):
        body = logged_in_client.get("/subnets").data.decode()
        assert "/subnets/import-isc6" not in body and "/subnets/import-windows6" not in body
        assert "DHCPv6" not in body
        assert "/subnets/import-isc" in body and "/subnets/import-windows" in body

    def test_every_route_answers_404_and_nothing_is_stored(self, logged_in_client, mock_kea, monkeypatch):
        from jen.routes import subnets as routes

        monkeypatch.setattr(routes, "_WIN_IMPORT_PLANS", {})
        for url in GETS:
            assert logged_in_client.get(url).status_code == 404, url
        for url in POSTS:
            assert logged_in_client.post(url, data={}).status_code == 404, url
        r = _upload_isc(logged_in_client)
        assert r.status_code == 404 and routes._WIN_IMPORT_PLANS == {}

    def test_the_ipv4_upload_pages_do_not_name_the_ipv6_import(self, logged_in_client, mock_kea):
        for url in ("/subnets/import-isc", "/subnets/import-windows"):
            body = logged_in_client.get(url).data.decode()
            assert "import-isc6" not in body and "import-windows6" not in body, url

    def test_control_with_ipv6_on_the_page_has_both(self, logged_in_client, world):
        body = logged_in_client.get("/subnets").data.decode()
        assert "/subnets/import-isc6" in body and "/subnets/import-windows6" in body
        assert "Import from ISC DHCPv6" in body and "Import from Windows DHCPv6" in body
        assert logged_in_client.get("/subnets/import-isc6").status_code == 200


class TestDhcpd6Conf:
    def test_the_upload_page(self, logged_in_client, world):
        body = logged_in_client.get("/subnets/import-isc6").data.decode()
        assert "Import from ISC DHCPv6" in body and 'name="conf_file"' in body and "kea-a" in body

    def test_upload_then_review(self, logged_in_client, world, db):
        r = _upload_isc(logged_in_client)
        assert r.status_code == 302 and r.headers["Location"].split("?plan=")[0].endswith("/subnets/import-isc6/review")
        body = logged_in_client.get("/subnets/import-isc6/review").data.decode()
        assert "2001:db8:0:1::/64" in body and "2001:db8:0:2::/64" in body
        # the next free ids of the IPv6 numbering: kea-dhcp6 and [subnets6] hold 5
        assert 'name="id_s1" value="6"' in body and 'name="id_s2" value="7"' in body
        assert "temporary" in body and "/subnets/import-isc6/preview" in body
        assert any("2 subnets parsed" in d for _e, d in _audits(db, "IMPORT_ISC_DHCP6"))

    def test_a_file_with_no_subnet6_is_refused(self, logged_in_client, world):
        r = logged_in_client.post(
            "/subnets/import-isc6",
            data={"conf_file": (io.BytesIO((ROOT / "tests/fixtures/dhcpd.conf").read_bytes()), "dhcpd.conf")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        assert r.status_code == 200 and b"Is it a dhcpd6.conf?" in r.data

    def test_no_file_and_a_file_too_large(self, logged_in_client, world):
        r = logged_in_client.post("/subnets/import-isc6", data={}, follow_redirects=True)
        assert b"No file selected." in r.data
        r = logged_in_client.post(
            "/subnets/import-isc6",
            data={"conf_file": (io.BytesIO(b"#" + b"a" * (5 * 1024 * 1024 + 1)), "dhcpd6.conf")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        assert b"5 MB" in r.data

    def test_review_with_no_import_says_so(self, logged_in_client, world):
        r = logged_in_client.get("/subnets/import-isc6/review", follow_redirects=True)
        assert r.status_code == 200 and b"Upload the dhcpd6.conf again." in r.data

    def test_preview_tests_the_candidate_on_kea_dhcp6_and_writes_nothing(self, logged_in_client, world):
        _upload_isc(logged_in_client)
        r = logged_in_client.post("/subnets/import-isc6/preview", data=_form(["s1", "s2"]))
        body = r.data.decode()
        assert r.status_code == 200 and "Kea accepted this config" in body and "kea-dhcp6 -t result" in body
        assert "mapped to subnet 60 (2001:db8:0:1::/64)" in body and "/subnets/import-isc6/apply" in body
        tests = world.calls("test-config")
        assert len(tests) == 1 and tests[0][1]["service"] == "dhcp6"
        assert [s["id"] for s in tests[0][1]["config"]["Dhcp6"]["subnet6"]] == [5, 60, 61]
        assert _dhcp6(world) == _base()["Dhcp6"] and world.calls("apply-config") == []

    def test_apply_writes_kea_dhcp6_the_reservations_and_subnets6(self, logged_in_client, world, db):
        _upload_isc(logged_in_client)
        logged_in_client.post("/subnets/import-isc6/preview", data=_form(["s1", "s2"]))
        r = logged_in_client.post("/subnets/import-isc6/apply", follow_redirects=True)
        body = r.data.decode()
        assert r.status_code == 200 and "Kea restarted" in body
        section = _dhcp6(world)
        by_id = {s["id"]: s for s in section["subnet6"]}
        assert sorted(by_id) == [5, 60, 61] and by_id[5] == {"id": 5, "subnet": "2001:db8:5::/64"}
        assert by_id[60]["subnet"] == "2001:db8:0:1::/64" and len(by_id[60]["pd-pools"]) == 4
        assert {o["code"] for o in section["option-data"]} >= {23, 24}
        # the reservations are in the file: kea-dhcp6 keeps them there on this host
        reserved = by_id[60]["reservations"]
        assert [r["hostname"] for r in reserved] == ["printer", "cpe-router"]
        assert reserved[1]["prefixes"] == ["2001:db8:0:a00::/56"] and world.sent_to_database == []
        # every write was kea-dhcp6's, none kea-dhcp4's
        assert {p["service"] for _sid, p in world.calls("apply-config")} == {"dhcp6"}
        # [subnets6] as the IPv6 subnet pages write it: the old entry kept, the new ones added
        (written,) = world.subnet_writes
        assert (
            sorted(written) == [5, 60, 61]
            and written[60]["cidr"] == "2001:db8:0:1::/64"
            and written[60]["name"] == "six0"
        )
        assert "2 IPv6 subnets registered with Jen." in body and "Reservations: 2 added, 0 failed." in body
        assert any("2 subnets, 2 reservations" in d for _e, d in _audits(db, "IMPORT_ISC_DHCP6"))
        # the import is over: the plan is gone
        again = logged_in_client.get("/subnets/import-isc6/review", follow_redirects=True)
        assert b"Upload the dhcpd6.conf again." in again.data

    def test_reservations_go_to_the_hosts_database_where_kea_dhcp6_keeps_them_there(
        self, logged_in_client, world, monkeypatch
    ):
        from jen.services.kea_store import host6_writes

        monkeypatch.setattr(host6_writes, "new_goes_to6", lambda: host6_writes.DATABASE)
        _upload_isc(logged_in_client, "dhcpd6-classes.conf")
        logged_in_client.post("/subnets/import-isc6/preview", data=_form(["s1", "s2"]))
        r = logged_in_client.post("/subnets/import-isc6/apply", follow_redirects=True)
        body = r.data.decode()
        assert [(s["subnet-id"], s.get("duid"), s.get("hw-address")) for s in world.sent_to_database] == [
            (61, None, "00:16:3e:11:22:33"),
            (61, "00:02:00:00:0d:e9:65:78:61:6d:70:6c:65", None),
        ]
        # no option of an IPv6 reservation is written to a database, and the report says so
        assert all("option-data" not in s for s in world.sent_to_database)
        assert "1 reservation had options of their own in the file" in body
        network = _dhcp6(world)["shared-networks"][0]
        assert all("reservations" not in s for s in network["subnet6"])
        assert [p.get("client-classes") for p in network["subnet6"][0]["pools"]] == [["phones"], ["not_phones"]]
        assert network["subnet6"][0]["pd-pools"][0]["client-classes"] == ["not_phones"]

    def test_an_id_jen_already_has_for_an_ipv6_subnet_is_refused_at_preview(self, logged_in_client, world):
        _upload_isc(logged_in_client)
        r = logged_in_client.post(
            "/subnets/import-isc6/preview", data=_form(["s1", "s2"], first=5), follow_redirects=True
        )
        assert b"Subnet ID 5 is already an IPv6 subnet" in r.data and world.calls("test-config") == []

    def test_an_ipv4_subnet_id_is_no_obstacle(self, logged_in_client, world, monkeypatch):
        # the two numberings are apart: 60 as an IPv4 subnet of Jen's does not refuse 60 for an IPv6 subnet
        monkeypatch.setattr(extensions, "SUBNET_MAP", {60: {"name": "v4", "cidr": "10.6.0.0/24"}})
        _upload_isc(logged_in_client)
        r = logged_in_client.post("/subnets/import-isc6/preview", data=_form(["s1", "s2"]))
        assert r.status_code == 200 and b"Kea accepted this config" in r.data

    def test_a_candidate_kea_refuses_is_not_applied(self, logged_in_client, world):
        world.fail_test.add(1)
        _upload_isc(logged_in_client)
        r = logged_in_client.post("/subnets/import-isc6/preview", data=_form(["s1", "s2"]))
        assert b"bad interface on kea-a" in r.data
        logged_in_client.post("/subnets/import-isc6/apply", follow_redirects=True)
        assert _dhcp6(world) == _base()["Dhcp6"] and world.calls("apply-config") == [] and world.subnet_writes == []

    def test_apply_with_no_preview_writes_nothing(self, logged_in_client, world):
        _upload_isc(logged_in_client)
        logged_in_client.post("/subnets/import-isc6/apply", follow_redirects=True)
        assert _dhcp6(world) == _base()["Dhcp6"] and world.calls("apply-config") == []


class TestOneFamilyNeverReadsTheOthersPlan:
    def test_the_ipv4_steps_do_not_see_an_ipv6_import(self, logged_in_client, world):
        _upload_isc(logged_in_client)
        r = logged_in_client.get("/subnets/import-isc/review", follow_redirects=True)
        assert b"2001:db8:0:1::/64" not in r.data
        r = logged_in_client.post("/subnets/import-isc/preview", data=_form(["s1", "s2"]), follow_redirects=True)
        assert b"expired or was never started" in r.data and world.calls("test-config") == []
        logged_in_client.post("/subnets/import-isc/apply", follow_redirects=True)
        assert world.calls("apply-config") == []

    def test_the_ipv6_steps_do_not_see_an_ipv4_import(self, logged_in_client, world):
        r = logged_in_client.post(
            "/subnets/import-isc",
            data={"conf_file": (io.BytesIO((ROOT / "tests/fixtures/dhcpd.conf").read_bytes()), "dhcpd.conf")},
            content_type="multipart/form-data",
        )
        assert r.status_code == 302 and r.headers["Location"].split("?plan=")[0].endswith("/subnets/import-isc/review")
        r = logged_in_client.get("/subnets/import-isc6/review", follow_redirects=True)
        assert b"Upload the dhcpd6.conf again." in r.data
        r = logged_in_client.post("/subnets/import-isc6/preview", data={}, follow_redirects=True)
        assert b"expired or was never started" in r.data and world.calls("test-config") == []


class TestWindowsExport:
    def test_the_upload_page_says_it_was_not_checked_against_a_real_server(self, logged_in_client, world):
        body = logged_in_client.get("/subnets/import-windows6").data.decode()
        assert "Import from Windows DHCPv6" in body and 'name="xml_file"' in body
        assert (
            "built from Microsoft&#39;s published format" in body or "built from Microsoft's published format" in body
        )
        assert "has not yet been checked against an export of a real server with IPv6 scopes" in body

    def test_the_review_says_it_too_and_unticks_the_inactive_scope(self, logged_in_client, world):
        r = _upload_windows(logged_in_client)
        assert r.status_code == 302 and r.headers["Location"].split("?plan=")[0].endswith(
            "/subnets/import-windows6/review"
        )
        body = logged_in_client.get("/subnets/import-windows6/review").data.decode()
        assert "has not yet been checked against an export of a real server with IPv6 scopes" in body
        assert "Head office" in body and "Decommissioned lab" in body
        boxes = dict(re.findall(r'<input type="checkbox" name="include_(s\d)" value="1"[^>]*?(checked)?\s*>', body))
        assert boxes == {"s1": "checked", "s2": "checked", "s3": ""}

    def test_preview_and_apply(self, logged_in_client, world):
        _upload_windows(logged_in_client)
        r = logged_in_client.post(
            "/subnets/import-windows6/preview", data=_form(["s1", "s2", "s3"], include=["s1", "s2"])
        )
        body = r.data.decode()
        assert "Kea accepted this config" in body
        assert "has not yet been checked against an export of a real server with IPv6 scopes" in body
        assert win_dhcp6_import.UNCHECKED.split(".")[0] in body.replace("&#39;", "'")
        r = logged_in_client.post("/subnets/import-windows6/apply", follow_redirects=True)
        assert b"Kea restarted" in r.data
        by_id = {s["id"]: s for s in _dhcp6(world)["subnet6"]}
        assert sorted(by_id) == [5, 60, 61]
        assert [r["hostname"] for r in by_id[60]["reservations"]] == [
            "fileserver.corp.example.com",
            "Front-Desk-Printer",
        ]
        (written,) = world.subnet_writes
        assert sorted(written) == [5, 60, 61]

    def test_an_export_with_no_ipv6_scope_is_refused(self, logged_in_client, world):
        r = _upload_windows(
            logged_in_client, (ROOT / "tests/fixtures/windows-dhcp-export-real.xml").read_bytes(), follow=True
        )
        assert b"holds no IPv6 scope" in r.data

    def test_a_file_that_is_no_export_and_a_hostile_one(self, logged_in_client, world):
        for data in (b"not xml at all", (ROOT / "tests/fixtures/billion-laughs.xml").read_bytes()):
            r = _upload_windows(logged_in_client, data, follow=True)
            assert r.status_code == 200 and b"Could not parse that file as a Windows DHCP export." in r.data

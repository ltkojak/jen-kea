# ruff: noqa: F811 - the fixture `kea_says` is imported from the feature's own tests and asked for by name
"""
tests/test_q266_routes.py
─────────────────────────
Q266 (7.3.0-beta.2): the pages, on real rows of the test database.

  TestAReleaseDeletesTheLease        on Kea's database a released lease is a row that is gone (it was marked declined)
  TestAClientReservedByItsIdentifier BO26: a release is refused for a client reserved by its client identifier, single and bulk
  TestAnInstallWithNoKeaDatabase     `[kea_db] host` blank: the lease pages answer from Kea, the reservation pages say why they do not
  TestTheStoresOwnSentenceOnAPage    BO5: Kea's lease commands missing is said on the page, not "check the logs"
  TestHealth                         the hook check follows the engine; the store check
  TestTheCard                        Settings -> Kea: the card, and the checked change's route (superadmin, step-up, audit)
  TestTheConnectStep                 the wizard connects with no Kea database, and asks once when Kea says MySQL
  TestConnectionsWritesTheSwitches   a database named where there was none is read for what Kea says it holds
  TestTheSupportBundle               `kea-store.json`

STAND-INS, named where used: Kea is `tests/_kea_leases_standin.KeaWithLeases` serving the test database's own lease table (what a Kea with a
MySQL lease store and the lease commands does); `config-get` answers a fixed section. The real-Kea run of this Q is on the test machine.
"""

import json
from datetime import datetime, timedelta, timezone

import pytest

from tests.conftest import restricted_client
from tests.test_q258 import (  # noqa: F401 - the fixture and the helpers of that feature's tests
    NET,
    _host,
    _lease,
    kea_says,
)

DHCP4 = {
    "subnet4": [{"id": 58, "subnet": f"{NET}.0/24", "pools": [{"pool": f"{NET}.10 - {NET}.60"}]}],
    "hooks-libraries": [{"library": "/usr/lib/x86_64-linux-gnu/kea/hooks/libdhcp_lease_cmds.so"}],
    "lease-database": {"type": "memfile", "persist": True},
}


@pytest.fixture(autouse=True)
def _no_rows_left(db):
    yield
    with db.cursor() as cur:
        cur.execute("DELETE FROM lease4")
        cur.execute("DELETE FROM hosts")
        cur.execute("DELETE FROM audit_log WHERE action IN ('SAVE_KEA_STORE', 'ADD_KEA_HOOK')")
    db.commit()


def _count(db, sql, args=()):
    db.commit()
    with db.cursor() as cur:
        cur.execute(sql, args)
        row = cur.fetchone()
    db.commit()
    return next(iter(row.values()))


def _lease_rows(db, last):
    return _count(db, "SELECT COUNT(*) AS n FROM lease4 WHERE address = INET_ATON(%s)", (f"{NET}.{last}",))


def _lease_with_client_id(db, last, client_id_hex):
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO lease4 (address, hwaddr, client_id, valid_lifetime, expire, subnet_id, hostname, state) VALUES "
            "(INET_ATON(%s), UNHEX(%s), UNHEX(%s), 3600, NOW() + INTERVAL 2 HOUR, 58, 'q266-lease', 0)",
            (f"{NET}.{last}", f"AABBCC2660{last:02X}", client_id_hex),
        )
    db.commit()


def _flashes(client):
    with client.session_transaction() as sess:
        return [text for _style, text in sess.get("_flashes", [])]


class TestAReleaseDeletesTheLease:
    def test_the_row_is_gone_and_no_lease_is_left_declined(self, logged_in_client, db, kea_says):
        kea_says([f"{NET}.10 - {NET}.60"])
        _lease(db, 20)
        r = logged_in_client.post("/leases/release", data={"ip": f"{NET}.20"})
        assert r.status_code == 302
        assert _flashes(logged_in_client) == [f"Lease for {NET}.20 released."]
        assert _lease_rows(db, 20) == 0
        assert _count(db, "SELECT COUNT(*) AS n FROM lease4 WHERE state = 1") == 0

    def test_a_bulk_release_deletes_each(self, logged_in_client, db, kea_says):
        kea_says([f"{NET}.10 - {NET}.60"])
        _lease(db, 21)
        _lease(db, 22)
        logged_in_client.post("/leases/bulk-release", data={"ips[]": [f"{NET}.21", f"{NET}.22"]})
        assert _flashes(logged_in_client) == ["Released 2 leases."]
        assert _lease_rows(db, 21) == 0 and _lease_rows(db, 22) == 0

    def test_a_second_release_finds_no_lease(self, logged_in_client, db, kea_says):
        kea_says([f"{NET}.10 - {NET}.60"])
        _lease(db, 23)
        logged_in_client.post("/leases/release", data={"ip": f"{NET}.23"})
        _flashes(logged_in_client)
        logged_in_client.post("/leases/release", data={"ip": f"{NET}.23"})
        assert _flashes(logged_in_client)[-1] == f"No active lease found for {NET}.23."


class TestAClientReservedByItsIdentifier:
    CLIENT_ID = "01AABBCC266030"

    def _reserve(self, db, subnet=58):
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
                "VALUES (UNHEX(%s), 3, %s, INET_ATON(%s), 'q266-host')",
                (self.CLIENT_ID, subnet, f"{NET}.30"),
            )
        db.commit()

    def test_a_single_release_is_refused_and_the_lease_stands(self, logged_in_client, db, kea_says):
        from jen.routes import leases

        kea_says([f"{NET}.10 - {NET}.60"])
        _lease_with_client_id(db, 30, self.CLIENT_ID)
        self._reserve(db)
        logged_in_client.post("/leases/release", data={"ip": f"{NET}.30"})
        assert _flashes(logged_in_client) == [leases.RELEASE_RESERVED.format(ip=f"{NET}.30")]
        assert _lease_rows(db, 30) == 1

    def test_a_bulk_release_skips_it(self, logged_in_client, db, kea_says):
        kea_says([f"{NET}.10 - {NET}.60"])
        _lease_with_client_id(db, 30, self.CLIENT_ID)
        _lease(db, 31)
        self._reserve(db)
        logged_in_client.post("/leases/bulk-release", data={"ips[]": [f"{NET}.30", f"{NET}.31"]})
        assert _flashes(logged_in_client) == ["Released 1 lease. 1 failed or skipped."]
        assert _lease_rows(db, 30) == 1 and _lease_rows(db, 31) == 0

    def test_a_client_with_an_identifier_and_no_reservation_is_released(self, logged_in_client, db, kea_says):
        kea_says([f"{NET}.10 - {NET}.60"])
        _lease_with_client_id(db, 30, self.CLIENT_ID)
        logged_in_client.post("/leases/release", data={"ip": f"{NET}.30"})
        assert _lease_rows(db, 30) == 0

    def test_a_reservation_of_another_identifier_type_with_the_same_bytes_is_not_this_client(
        self, logged_in_client, db, kea_says
    ):
        kea_says([f"{NET}.10 - {NET}.60"])
        _lease_with_client_id(db, 30, self.CLIENT_ID)
        with db.cursor() as cur:  # a DUID (type 1) that happens to be the same bytes
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
                "VALUES (UNHEX(%s), 1, 58, INET_ATON(%s), 'q266-duid')",
                (self.CLIENT_ID, f"{NET}.32"),
            )
        db.commit()
        logged_in_client.post("/leases/release", data={"ip": f"{NET}.30"})
        assert _lease_rows(db, 30) == 0


@pytest.fixture
def no_kea_database(db, monkeypatch):
    """`[kea_db] host` blank, and a Kea that answers the lease commands from the test database's lease table and `config-get` with DHCP4."""
    from jen import extensions
    from jen.services import kea as kea_svc
    from jen.services.kea_store import api_engine
    from tests._kea_leases_standin import KeaWithLeases

    def config(command, *args, **kwargs):
        if command == "config-get":
            return {"result": 0, "arguments": {"Dhcp4": json.loads(json.dumps(DHCP4))}}
        return {"result": 0, "text": "mocked", "arguments": {}}

    kea = KeaWithLeases(db, fallback=config)
    monkeypatch.setattr(kea_svc, "kea_command", kea)
    monkeypatch.setattr(kea_svc, "kea_is_up", lambda *a, **kw: True)
    monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: {"id": 1, "name": "Test Kea"})
    # (Q269) one server: a lease delete goes to every configured server
    monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "Test Kea"}])
    monkeypatch.setattr(
        kea_svc,
        "get_all_server_status",
        lambda: [
            {
                "server": {"id": 1, "name": "Test Kea"},
                "up": True,
                "ha_state": None,
                "version": "3.0.5",
                "role": "primary",
            }
        ],
    )
    monkeypatch.setattr(
        extensions,
        "SUBNET_MAP",
        {1: {"name": "Test Network", "cidr": "10.99.0.0/24"}, 58: {"name": "Q258", "cidr": f"{NET}.0/24"}},
    )
    monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
    api_engine.SNAPSHOT.drop()
    yield kea
    api_engine.SNAPSHOT.drop()


@pytest.fixture
def no_reservation_source(no_kea_database, monkeypatch):
    """(Q268) An install with no Kea database AND no Kea server to ask: the one install where nothing can answer for a reservation. With a Kea server
    the reservations are read from Kea itself (its configuration file, and a hosts database it reaches), so the gate no longer stands in its way."""
    from jen import extensions

    monkeypatch.setattr(extensions, "KEA_SERVERS", [])
    return no_kea_database


class TestAnInstallWithNoKeaDatabase:
    def test_the_leases_page_lists_keas_leases(self, logged_in_client, db, no_kea_database):
        _lease(db, 40)
        r = logged_in_client.get("/leases")
        body = r.get_data(as_text=True)
        assert r.status_code == 200 and f"{NET}.40" in body
        assert "Could not load leases" not in body and "Jen reads Kea's reservations" not in body

    def test_a_release_is_a_command_to_kea(self, logged_in_client, db, no_kea_database):
        _lease(db, 41)
        logged_in_client.post("/leases/release", data={"ip": f"{NET}.41"})
        assert _flashes(logged_in_client) == [f"Lease for {NET}.41 released."]
        assert ("lease4-del", {"ip-address": f"{NET}.41"}) in no_kea_database.calls
        assert _lease_rows(db, 41) == 0

    def test_delete_stale_is_a_command_a_lease(self, logged_in_client, db, no_kea_database):
        _lease(db, 42, state=2)
        _lease(db, 43, state=1)
        _lease(db, 44)
        logged_in_client.post("/leases/delete-stale")
        assert _flashes(logged_in_client) == ["Deleted 2 expired/stale leases."]
        assert sorted(a["ip-address"] for c, a in no_kea_database.calls if c == "lease4-del") == [
            f"{NET}.42",
            f"{NET}.43",
        ]
        assert _lease_rows(db, 44) == 1

    @pytest.mark.parametrize("path", ["/subnets", "/devices", "/search?q=q258", "/ipmap?subnet=58"])
    def test_the_pages_beside_leases_answer(self, logged_in_client, db, no_kea_database, path):
        _lease(db, 45)
        r = logged_in_client.get(path)
        body = r.get_data(as_text=True)
        assert r.status_code == 200
        for sentence in ("Could not load", "Search failed", "Check server logs"):
            assert sentence not in body, path

    def test_the_dashboards_numbers_count_the_lease_and_no_reservation(self, logged_in_client, db, no_kea_database):
        _lease(db, 46)
        data = logged_in_client.get("/api/stats").get_json()
        assert "error" not in data and data["kea_up"] is True
        subnet = data["subnets"]["58"] if "58" in data["subnets"] else data["subnets"][58]
        assert subnet["active"] == 1 and subnet["reservations"] == 0 and subnet["dynamic"] == 1

    def test_the_reservations_page_says_why(self, logged_in_client, no_reservation_source):
        from jen.services import kea_store

        r = logged_in_client.get("/reservations")
        body = r.get_data(as_text=True)
        assert r.status_code == 200 and 'id="store-unavailable"' in body
        assert kea_store.reservations_readable()[1] in body.replace("&#39;", "'")
        assert "Check server logs" not in body and 'href="/settings/kea#kea-store"' in body

    @pytest.mark.parametrize(
        "path", ["/reservations/add", "/reservations/import", "/reservations/bulk-delete", "/reservations/delete/1"]
    )
    def test_a_reservation_write_is_refused_before_it_does_anything(
        self, logged_in_client, no_reservation_source, path
    ):
        from jen.services import kea_store

        r = logged_in_client.post(path, data={"ip": f"{NET}.50", "mac": "aa:bb:cc:dd:ee:50", "subnet_id": "58"})
        assert r.status_code == 302 and r.headers["Location"].endswith("/reservations")
        assert _flashes(logged_in_client) == [kea_store.reservations_readable()[1]]
        assert [c for c, _ in no_reservation_source.calls if c.startswith("reservation-")] == []

    def test_use_next_free_answers_the_sentence_as_json(self, logged_in_client, no_reservation_source):
        from jen.services import kea_store

        r = logged_in_client.get("/reservations/next-free?subnet_id=58")
        assert r.status_code == 503 and r.get_json() == {"ip": None, "message": kea_store.reservations_readable()[1]}

    def test_a_person_who_is_not_signed_in_is_sent_to_sign_in_and_told_nothing(self, client, no_kea_database):
        r = client.get("/reservations")
        assert r.status_code == 302 and "/login" in r.headers["Location"]

    def test_with_a_database_the_reservations_page_is_the_page_it_was(self, logged_in_client, db, kea_says):
        kea_says([f"{NET}.10 - {NET}.60"])
        _host(db, 51)
        body = logged_in_client.get("/reservations").get_data(as_text=True)
        assert 'id="store-unavailable"' not in body and f"{NET}.51" in body


class TestTheStoresOwnSentenceOnAPage:
    def test_the_lease_commands_missing_is_said_on_the_leases_page(self, logged_in_client, db, no_kea_database):
        from jen.services.kea_store import api_engine

        no_kea_database.fail["lease4-get-page"] = {"result": 2, "text": "'lease4-get-page' command not supported."}
        body = logged_in_client.get("/leases").get_data(as_text=True)
        assert api_engine.NO_HOOK.format(server="Test Kea") in body.replace("&#39;", "'")
        assert "Could not load leases. Check server logs" not in body

    def test_and_in_the_dashboards_answer(self, logged_in_client, db, no_kea_database):
        from jen.services.kea_store import api_engine

        no_kea_database.fail["lease4-get-page"] = {"result": 2, "text": "not supported"}
        data = logged_in_client.get("/api/stats").get_json()
        assert data["error"] == api_engine.NO_HOOK.format(server="Test Kea") and data["subnets"] == {}

    def test_a_failure_that_is_not_the_stores_says_what_it_always_said(
        self, logged_in_client, db, kea_says, monkeypatch
    ):
        from jen.services import kea_store

        kea_says([f"{NET}.10 - {NET}.60"])

        def boom(*_args, **_kwargs):
            raise RuntimeError("Access denied for user 'kea'@'10.0.0.9' (using password: YES)")

        monkeypatch.setattr(kea_store, "lease_page", boom)
        body = logged_in_client.get("/leases").get_data(as_text=True)
        assert "Could not load leases. Check server logs for details." in body and "Access denied" not in body


class TestHealth:
    def _ctx(self, dhcp4):
        return {"dhcp4_config": dhcp4, "active_server": {"id": 1, "name": "Test Kea"}}

    def test_the_hook_check_asks_for_the_lease_commands_only_where_leases_are_read_from_kea(self, monkeypatch):
        from jen import extensions
        from jen.services import health

        loaded_host = {"hooks-libraries": [{"library": "/x/libdhcp_host_cmds.so"}]}
        assert health._kea_hooks(self._ctx(loaded_host)).status == "ok"
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
        missing = health._kea_hooks(self._ctx(loaded_host))
        assert missing.status == "fail" and "libdhcp_lease_cmds.so" in missing.detail
        assert "libdhcp_host_cmds.so" not in missing.detail
        assert health._kea_hooks(self._ctx(DHCP4)).status == "ok"

    def test_the_store_check(self, monkeypatch):
        from jen import extensions
        from jen.services import health
        from jen.services.kea_store import facts

        mysql = {"lease-database": {"type": "mysql"}, "hosts-database": {"type": "mysql"}}
        ok = health._kea_store(self._ctx(mysql))
        assert (ok.status, ok.fix_url) == ("ok", "/settings/kea#kea-store")
        assert ok.detail == "Leases are read from Kea's database; Kea keeps them in a MySQL database."
        wrong = health._kea_store(self._ctx(DHCP4))
        assert wrong.status == "fail" and wrong.detail.startswith(
            facts.LEASES_NOT_IN_MYSQL.format(store="a lease file (memfile)")
        )
        assert health._kea_store(self._ctx(None)).status == "skip"
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
        from_kea = health._kea_store(self._ctx(DHCP4))
        # (Q268) reservations are read on such an install now: the sentence that said they were not is gone
        assert from_kea.status == "ok" and from_kea.detail.endswith("a lease file (memfile).")
        no_hook = health._kea_store(self._ctx({"lease-database": {"type": "memfile"}}))
        assert no_hook.status == "fail" and no_hook.detail == facts.LEASE_HOOK_MISSING

    def test_the_check_is_one_of_healths_checks(self):
        from jen.services import health

        assert "kea_store" in health.CHECK_IDS and health._CHECK_META["kea_store"] == (
            "Where Kea keeps its data",
            "kea",
        )
        assert health._CHECKS[health.CHECK_IDS.index("kea_store")] is health._kea_store


def _stale(client):
    with client.session_transaction() as sess:
        sess["auth_at"] = (datetime.now(timezone.utc) - timedelta(minutes=30)).isoformat()


class TestTheCard:
    @pytest.fixture
    def written(self, monkeypatch):
        import jen.config as config

        out = []
        monkeypatch.setattr(config.app_config, "write_values", lambda items, **_kwargs: out.append(list(items)))
        return out

    def test_a_superadmin_sees_it_with_what_kea_says(self, logged_in_client, db, kea_says):
        kea_says([f"{NET}.10 - {NET}.60"], global_extra={"lease-database": {"type": "memfile"}})
        body = logged_in_client.get("/settings/kea").get_data(as_text=True)
        assert 'id="kea-store"' in body and 'data-store-leases="database"' in body
        assert "Kea says it keeps them in a lease file (memfile)." in body
        assert "data-store-mismatch" in body  # the database is read and Kea keeps its leases in a file
        assert 'action="/settings/infrastructure/kea-store"' in body

    def test_an_admin_does_not(self, client, db, kea_says):
        kea_says([f"{NET}.10 - {NET}.60"])
        c, _ = restricted_client(client, db, None, role="admin", username="q258_card_admin")
        body = c.get("/settings/kea", follow_redirects=True).get_data(as_text=True)
        assert 'id="kea-store"' not in body

    def test_on_an_install_with_no_database_it_shows_the_reading(self, logged_in_client, db, no_kea_database):
        _lease(db, 47)
        logged_in_client.get("/leases")
        body = logged_in_client.get("/settings/kea").get_data(as_text=True)
        assert 'data-store-leases="kea"' in body and 'data-store-hosts="kea"' in body
        assert 'data-store-hook="loaded"' in body and "1 lease, read in" in body
        assert "data-store-mismatch" not in body

    def test_the_change_to_kea_is_checked_saved_and_audited(
        self, logged_in_client, db, no_kea_database, written, monkeypatch
    ):
        from jen import extensions
        from jen.services.kea_store import facts

        monkeypatch.setattr(extensions, "KEA_DB_HOST", "db.example")
        _lease(db, 48)
        r = logged_in_client.post("/settings/infrastructure/kea-store", data={"leases": "kea"})
        assert r.status_code == 302 and r.headers["Location"].endswith("/settings/kea#kea-store")
        assert _flashes(logged_in_client) == [facts.NOW_FROM_KEA.format(count=1)]
        assert written == [[("kea_db", "leases", "no")]]
        assert (
            _count(db, "SELECT COUNT(*) AS n FROM audit_log WHERE action='SAVE_KEA_STORE' AND details='leases=kea'")
            == 1
        )

    def test_a_change_that_fails_its_check_writes_nothing_and_no_audit_row(
        self, logged_in_client, db, no_kea_database, written, monkeypatch
    ):
        from jen import extensions

        monkeypatch.setattr(extensions, "KEA_DB_HOST", "db.example")
        no_kea_database.fail["lease4-get-page"] = {"result": 2, "text": "not supported"}
        logged_in_client.post("/settings/infrastructure/kea-store", data={"leases": "kea"})
        assert _flashes(logged_in_client)[0].startswith("Nothing was changed: ")
        assert written == []
        assert _count(db, "SELECT COUNT(*) AS n FROM audit_log WHERE action='SAVE_KEA_STORE'") == 0

    @pytest.mark.parametrize("value", ["", "memfile", "sql"])
    def test_a_value_that_is_neither_place_is_refused(self, logged_in_client, written, value):
        logged_in_client.post("/settings/infrastructure/kea-store", data={"leases": value})
        assert _flashes(logged_in_client) == ["Choose where Jen reads Kea's leases."]
        assert written == []

    @pytest.mark.parametrize(
        "path", ["/settings/infrastructure/kea-store", "/settings/infrastructure/kea-store/add-lease-hook"]
    )
    def test_both_routes_are_superadmin_with_step_up(self, client, db, logged_in_client, written, monkeypatch, path):
        from jen.services import kea_changeset

        applied = []
        monkeypatch.setattr(kea_changeset, "apply_change", lambda *a, **k: applied.append(a) or None)
        _stale(logged_in_client)
        r = logged_in_client.post(path, data={"leases": "kea"})
        assert r.status_code == 302 and "/auth/reauth" in r.headers["Location"]
        c, _ = restricted_client(client, db, None, role="admin", username="q258_store_admin")
        c.post(path, data={"leases": "kea"})
        assert written == [] and applied == []

    def test_adding_the_hook_is_one_change_set_over_the_file_path(self, logged_in_client, db, monkeypatch):
        from jen.services import kea_changeset
        from jen.services.kea_store import facts

        seen = {}

        class Result:
            lines = [("success", "the change set's own line")]
            status = "applied"

        def apply_change(service, mutate, summary, **kwargs):
            seen.update(service=service, summary=summary, kwargs=kwargs, out=mutate({"Dhcp4": {}}))
            return Result()

        monkeypatch.setattr(kea_changeset, "apply_change", apply_change)
        logged_in_client.post("/settings/infrastructure/kea-store/add-lease-hook")
        assert seen["service"] == "dhcp4" and seen["kwargs"]["transport"] == "file"
        assert seen["out"] == ({"Dhcp4": {"hooks-libraries": [{"library": facts.LEASE_HOOK}]}}, "ok")
        assert _flashes(logged_in_client) == ["the change set's own line"]
        assert _count(db, "SELECT COUNT(*) AS n FROM audit_log WHERE action='ADD_KEA_HOOK'") == 1

    def test_a_change_set_that_was_not_applied_is_not_audited(self, logged_in_client, db, monkeypatch):
        from jen.services import kea_changeset

        class Result:
            lines = [("error", "refused")]
            status = "aborted"

        monkeypatch.setattr(kea_changeset, "apply_change", lambda *a, **k: Result())
        logged_in_client.post("/settings/infrastructure/kea-store/add-lease-hook")
        assert _count(db, "SELECT COUNT(*) AS n FROM audit_log WHERE action='ADD_KEA_HOOK'") == 0


class TestTheConnectStep:
    FORM = {"api_url": "http://kea.example:8000", "api_user": "jen", "api_pass": "p"}

    @pytest.fixture
    def wizard(self, monkeypatch):
        # (Q268, BP38) these are fresh installs: a saved database is not dropped by a blank host without a second post (TestTheConnectStepKeepsWhatWorks)
        from jen import extensions
        from jen.services import setup_wizard
        from jen.services.kea_store import facts

        monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
        seen = {"saved": [], "switches": [], "db_tests": [], "stores": facts.Found("memfile", (), frozenset())}
        monkeypatch.setattr(
            setup_wizard,
            "test_kea_connection",
            lambda url, *a, **k: {
                "ok": True,
                "url": url,
                "mode": "direct",
                "version": "3.0.5",
                "identified": True,
                "attempts": [],
            },
        )
        monkeypatch.setattr(setup_wizard, "test_kea_db", lambda *a, **k: seen["db_tests"].append(a) or (True, ""))
        monkeypatch.setattr(setup_wizard, "save_connection", lambda **kwargs: seen["saved"].append(kwargs))
        monkeypatch.setattr(setup_wizard, "save_store_switches", lambda stores: seen["switches"].append(stores))
        monkeypatch.setattr(setup_wizard, "kea_stores", lambda: seen["stores"])
        monkeypatch.setattr(setup_wizard, "set_step", lambda *a, **k: None)
        return seen

    def test_no_database_is_an_answer(self, logged_in_client, wizard):
        from jen.services import setup_wizard

        r = logged_in_client.post("/setup/connect", data=self.FORM)
        assert r.status_code == 302 and r.headers["Location"].endswith("/setup/found")
        assert wizard["saved"][0]["kea_db_host"] == "" and wizard["db_tests"] == [] and wizard["switches"] == []
        assert setup_wizard.NO_KEA_DATABASE in _flashes(logged_in_client)

    def test_kea_says_mysql_and_no_database_was_named_the_form_comes_back_once(self, logged_in_client, wizard):
        from jen.services import setup_wizard
        from jen.services.kea_store import facts

        wizard["stores"] = facts.Found("mysql", ("mysql",), frozenset())
        r = logged_in_client.post("/setup/connect", data=self.FORM)
        body = r.get_data(as_text=True)
        assert r.status_code == 200 and 'name="without_kea_db" value="1"' in body
        assert setup_wizard.mysql_without_database_sentence(wizard["stores"]) in body.replace("&#39;", "'")
        assert "its leases and reservations in a MySQL database" in body
        r = logged_in_client.post("/setup/connect", data={**self.FORM, "without_kea_db": "1"})
        assert r.status_code == 302 and r.headers["Location"].endswith("/setup/found")

    def test_a_host_with_no_username_is_a_form_half_filled_in(self, logged_in_client, wizard):
        r = logged_in_client.post("/setup/connect", data={**self.FORM, "kea_db_host": "db.example"})
        assert r.status_code == 200 and wizard["saved"] == []
        assert "Enter the username for Kea" in r.get_data(as_text=True).replace("&#39;", "'")

    def test_a_database_that_was_named_is_tested_and_read_for_what_kea_says_it_holds(self, logged_in_client, wizard):
        from jen.services.kea_store import facts

        wizard["stores"] = facts.Found("memfile", ("mysql",), frozenset())
        r = logged_in_client.post(
            "/setup/connect", data={**self.FORM, "kea_db_host": "db.example", "kea_db_user": "kea"}
        )
        assert r.status_code == 302
        assert len(wizard["db_tests"]) == 1 and wizard["saved"][0]["kea_db_host"] == "db.example"
        assert wizard["switches"] == [facts.Found("memfile", ("mysql",), frozenset())]

    def test_the_form_says_the_database_is_optional_and_requires_neither_field(self, logged_in_client):
        body = logged_in_client.get("/setup/connect").get_data(as_text=True)
        assert "Kea's database (optional)" in body.replace("&#39;", "'")
        for field in ('id="f-kea_db_host"', 'id="f-kea_db_user"'):
            tag = body[body.index(field) : body.index(">", body.index(field))]
            assert " required" not in tag, field
        assert 'name="without_kea_db"' not in body

    def test_the_switches_are_written_through_the_one_config_writer(self, monkeypatch):
        import jen.config as config
        from jen.services import setup_wizard
        from jen.services.kea_store import facts

        written = []
        monkeypatch.setattr(config.app_config, "write_values", lambda items, **_kwargs: written.append(list(items)))
        setup_wizard.save_store_switches(None)
        assert written == []
        setup_wizard.save_store_switches(facts.Found("memfile", ("mysql",), frozenset()))
        assert written == [[("kea_db", "leases", "no"), ("kea_db", "reservations", "yes")]]


class TestConnectionsWritesTheSwitches:
    DB = {"host": "db.example", "user": "kea", "password": "p", "database": "kea"}

    @pytest.fixture
    def written(self, monkeypatch):
        import jen.config as config
        from jen.services.kea_store import facts

        out = []
        monkeypatch.setattr(config.app_config, "write_values", lambda items, typed=None: out.append(list(items)))
        monkeypatch.setattr(facts, "ask", lambda server=None: facts.Found("memfile", ("mysql",), frozenset()))
        return out

    def test_a_database_named_where_there_was_none(self, logged_in_client, written):
        from jen import extensions

        was = extensions.cfg.get("kea_db", "host", fallback="")
        extensions.cfg.set("kea_db", "host", "")
        try:
            logged_in_client.post("/settings/infrastructure/save-kea-db", data=self.DB)
        finally:
            extensions.cfg.set("kea_db", "host", was)
        assert written[0][-2:] == [("kea_db", "leases", "no"), ("kea_db", "reservations", "yes")]

    def test_a_database_that_was_already_named_keeps_its_switches(self, logged_in_client, written):
        from jen import extensions

        assert extensions.cfg.get("kea_db", "host", fallback="").strip()
        logged_in_client.post("/settings/infrastructure/save-kea-db", data=self.DB)
        assert all(key not in ("leases", "reservations") for _section, key, _value in written[0])


class TestTheSupportBundle:
    def test_the_store_facts_are_a_member(self):
        import io
        import zipfile

        from jen.services import support_bundle

        card = {"leases": "api", "hosts": "api", "kea_leases": "a lease file (memfile)", "mismatches": []}
        data, names = support_bundle.build_bundle({"kea_store": card})
        assert "kea-store.json" in names
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            assert json.loads(archive.read("kea-store.json")) == card

    def test_what_is_collected_is_the_cards_facts(self):
        import inspect

        from jen.services import support_bundle

        assert "facts.card()" in inspect.getsource(support_bundle._collect_kea_store)
        assert '"kea_store": _guard(notes, "kea store", _collect_kea_store, {})' in inspect.getsource(
            support_bundle.collect_all
        )

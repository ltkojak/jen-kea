# ruff: noqa: F811 - the fixture `kea_says` is imported from the feature's own tests and asked for by name
"""
tests/test_q265_rows.py
───────────────────────
Q265 (a step toward 7.3.0-beta.2): the rows of the pass on v7.3.0-beta.1 that are fixed in this step and have no test file of their own.

  TestUseNextFreeAndKeasOwnConfiguration   BO9: an address reserved in Kea's own configuration is not offered
  TestUseNextFreeAndALeaseThatNeverExpires BO10: the address of a lease that never expires is not offered
  TestABulkReleaseThatStops                BO14: releases that were saved before a failure are told and audited
  TestASubnetThatLeftTheMap                BO25: a subnet missing from the counts is left out of the page, not an error
  TestTheLauncher                          BO28: gunicorn is started without its control socket

BO1 is `tests/test_q265_pool.py`; BO2, BO3 and BO4 are in `tests/test_kea_store.py`; BO6 is `tests/test_q265_engine.py` and the two record files.
The leases and the reservations of these tests are real rows of the test database, read by the real routes; Kea's configuration is the stand-in of
`tests/test_q258.py`.
"""

import contextlib

import pymysql
import pytest

from tests.test_q258 import (  # noqa: F401 - the fixture and the helpers of the feature's own tests
    NET,
    _ask,
    _host,
    _lease,
    kea_says,
)


@pytest.fixture(autouse=True)
def _no_rows_left(db):
    yield
    with db.cursor() as cur:
        cur.execute("DELETE FROM lease4")
        cur.execute("DELETE FROM hosts")
    db.commit()


class TestUseNextFreeAndKeasOwnConfiguration:
    def test_an_address_the_subnet_reserves_in_keas_configuration_is_not_offered(self, logged_in_client, db, kea_says):
        kea_says(
            [f"{NET}.10 - {NET}.14"],
            subnet_extra={"reservations": [{"hw-address": "aa:bb:cc:dd:07:01", "ip-address": f"{NET}.10"}]},
        )
        assert _ask(logged_in_client)[1]["ip"] == f"{NET}.11"

    def test_nor_one_of_the_global_reservations_nor_one_of_a_subnet_in_a_shared_network(
        self, logged_in_client, db, kea_says
    ):
        kea_says(
            [f"{NET}.10 - {NET}.14"],
            subnet_extra={"reservations": [{"hw-address": "aa:bb:cc:dd:07:01", "ip-address": f"{NET}.11"}]},
            global_extra={"reservations": [{"client-id": "01:02:03", "ip-address": f"{NET}.10"}]},
            shared={},
        )
        assert _ask(logged_in_client)[1]["ip"] == f"{NET}.12"

    def test_with_the_database_and_the_leases_it_is_one_set(self, logged_in_client, db, kea_says):
        from jen.routes import reservations

        kea_says(
            [f"{NET}.10 - {NET}.12"],
            subnet_extra={"reservations": [{"hw-address": "aa:bb:cc:dd:07:01", "ip-address": f"{NET}.11"}]},
        )
        _lease(db, 10)
        assert _ask(logged_in_client)[1]["ip"] == f"{NET}.12"
        _host(db, 12)
        assert _ask(logged_in_client) == (200, {"ip": None, "message": reservations.NEXT_FREE_NONE})

    def test_a_reservation_without_an_address_takes_none(self, logged_in_client, db, kea_says):
        kea_says(
            [f"{NET}.10 - {NET}.14"],
            subnet_extra={
                "reservations": [
                    {"hw-address": "aa:bb:cc:dd:07:01", "hostname": "named-only"},
                    {"hw-address": "aa:bb:cc:dd:07:02", "ip-address": ""},
                    {"hw-address": "aa:bb:cc:dd:07:03", "ip-address": "not an address"},
                    "not a reservation",
                ]
            },
            global_extra={"reservations": "not a list"},
        )
        assert _ask(logged_in_client)[1]["ip"] == f"{NET}.10"

    def test_the_helper_reads_every_list_of_the_configuration(self):
        from jen.routes import reservations

        cfg = {
            "reservations": [{"ip-address": "10.0.0.1"}],
            "subnet4": [{"id": 1, "reservations": [{"ip-address": "10.0.0.2"}]}],
            "shared-networks": [{"name": "n", "subnet4": [{"id": 2, "reservations": [{"ip-address": "10.0.0.3"}]}]}],
        }
        assert reservations._config_reserved_addresses(cfg) == {167772161, 167772162, 167772163}
        assert reservations._config_reserved_addresses({}) == set()


class TestUseNextFreeAndALeaseThatNeverExpires:
    def test_its_address_is_not_offered(self, logged_in_client, db, kea_says):
        """Kea's database row for a lease that never expires: the lifetime 4294967295, and `expire` the moment it was renewed (measured on a real
        kea-dhcp4 3.0.5 with its MySQL backend). `expire > NOW()` is false for it from its first second."""
        kea_says([f"{NET}.10 - {NET}.14"])
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO lease4 (address, hwaddr, valid_lifetime, expire, subnet_id, hostname, state) VALUES "
                "(INET_ATON(%s), UNHEX('AABBCC258F10'), 4294967295, NOW() - INTERVAL 5 DAY, 58, 'bootp', 0)",
                (f"{NET}.10",),
            )
        db.commit()
        assert _ask(logged_in_client)[1]["ip"] == f"{NET}.11"

    def test_the_control_a_lease_past_its_end_still_holds_nothing(self, logged_in_client, db, kea_says):
        kea_says([f"{NET}.10 - {NET}.14"])
        _lease(db, 10, expires="NOW() - INTERVAL 5 DAY")
        assert _ask(logged_in_client)[1]["ip"] == f"{NET}.10"


def _flashes(client):
    with client.session_transaction() as sess:
        return [list(found) for found in sess.pop("_flashes", [])]


class TestABulkReleaseThatStops:
    @pytest.fixture
    def two_leases(self, db, monkeypatch):
        from jen import extensions

        monkeypatch.setattr(extensions, "SUBNET_MAP", {58: {"name": "Q265", "cidr": f"{NET}.0/24"}})
        _lease(db, 20)
        _lease(db, 21)

    def _states(self, db):
        db.commit()
        with db.cursor() as cur:
            cur.execute("SELECT state FROM lease4 ORDER BY address")
            return [row["state"] for row in cur.fetchall()]

    def _audits(self, db):
        db.commit()
        with db.cursor() as cur:
            cur.execute("SELECT details FROM audit_log WHERE action='BULK_RELEASE_LEASES'")
            return [row["details"] for row in cur.fetchall()]

    def test_releases_saved_before_the_failure_are_told_and_audited(
        self, logged_in_client, db, two_leases, monkeypatch
    ):
        from jen.services import kea_store

        real = kea_store.statements

        @contextlib.contextmanager
        def lost_at_the_end(**how):
            with real(**how) as held:
                yield held
            raise pymysql.err.OperationalError(2013, "Lost connection to MySQL server during query")

        monkeypatch.setattr(kea_store, "statements", lost_at_the_end)
        r = logged_in_client.post("/leases/bulk-release", data={"ips[]": [f"{NET}.20", f"{NET}.21"]})
        assert r.status_code == 302
        assert _flashes(logged_in_client) == [
            ["warning", "Released 2 leases, then the bulk release failed. Check server logs for details."]
        ]
        assert self._states(db) == []  # (Q266) released is deleted
        assert self._audits(db) == ["Released=2 Errors=0 Stopped=1 by admin"]

    def test_a_failure_before_any_release_says_failed_and_audits_nothing(
        self, logged_in_client, db, two_leases, monkeypatch
    ):
        from jen.services import kea_store

        def down():
            raise pymysql.err.OperationalError(2003, "down")

        monkeypatch.setattr(kea_store, "statements", down)
        r = logged_in_client.post("/leases/bulk-release", data={"ips[]": [f"{NET}.20", f"{NET}.21"]})
        assert r.status_code == 302
        assert _flashes(logged_in_client) == [["error", "Bulk release failed. Check server logs for details."]]
        assert self._states(db) == [0, 0] and self._audits(db) == []

    def test_the_whole_release_is_told_as_it_was(self, logged_in_client, db, two_leases):
        logged_in_client.post("/leases/bulk-release", data={"ips[]": [f"{NET}.20", f"{NET}.21"]})
        assert _flashes(logged_in_client) == [["success", "Released 2 leases."]]
        assert self._audits(db) == ["Released=2 Errors=0 by admin"]


class TestASubnetThatLeftTheMap:
    """BO25: five routes list the subnets, ask the door for their counts (which reads the map again for the scope), and index the counts by the
    first list. A subnet that left the map in between raised `KeyError`. The stand-in is a door that answers for one subnet fewer."""

    @pytest.fixture
    def one_fewer(self, monkeypatch):
        from jen import extensions
        from jen.services import kea_store

        monkeypatch.setattr(
            extensions,
            "SUBNET_MAP",
            {58: {"name": "Q265 stays", "cidr": f"{NET}.0/24"}, 59: {"name": "Q265 leaves", "cidr": "10.59.0.0/24"}},
        )
        real = kea_store.active_counts

        def without_59(subnet_ids, *, scope):
            return real([subnet_id for subnet_id in subnet_ids if subnet_id != 59], scope=scope)

        monkeypatch.setattr(kea_store, "active_counts", without_59)

    def test_the_dashboards_numbers(self, logged_in_client, one_fewer):
        r = logged_in_client.get("/api/stats")
        assert r.status_code == 200
        assert sorted(r.get_json()["subnets"]) == ["58"]

    def test_the_subnets_page(self, logged_in_client, one_fewer, mock_kea):
        page = logged_in_client.get("/subnets").get_data(as_text=True)
        assert "Q265 stays" in page and "Could not load" not in page

    def test_reports(self, logged_in_client, one_fewer):
        r = logged_in_client.get("/reports")
        assert r.status_code == 200 and "Q265 stays" in r.get_data(as_text=True)

    def test_the_metrics(self, client, one_fewer, monkeypatch):
        from jen import extensions

        cfg = extensions.cfg
        if not cfg.has_section("server"):
            cfg.add_section("server")
        before = (cfg.get("server", "metrics_token", fallback=None), cfg.get("server", "metrics_open", fallback=None))
        cfg.set("server", "metrics_token", "")
        cfg.set("server", "metrics_open", "true")
        try:
            r = client.get("/metrics")
        finally:
            for option, value in zip(("metrics_token", "metrics_open"), before, strict=True):
                if value is None:
                    cfg.remove_option("server", option)
                else:
                    cfg.set("server", option, value)
        assert r.status_code == 200
        text = r.get_data(as_text=True)
        assert 'jen_subnet_active_leases{subnet="Q265 stays"' in text
        assert 'jen_subnet_active_leases{subnet="Q265 leaves"' not in text

    def test_the_rest_list_of_subnets(self, client, db, one_fewer):
        import hashlib

        raw = "q265-key-every-subnet"
        with db.cursor() as cur:
            cur.execute("DELETE FROM api_keys WHERE name = %s", (raw,))
            cur.execute(
                "INSERT INTO api_keys (name, key_hash, key_prefix, created_by, subnet_access, active) VALUES (%s, %s, %s, 1, NULL, 1)",
                (raw, hashlib.sha256(raw.encode()).hexdigest(), raw[:8]),
            )
        db.commit()
        try:
            r = client.get("/api/v1/subnets", headers={"Authorization": f"Bearer {raw}"})
        finally:
            with db.cursor() as cur:
                cur.execute("DELETE FROM api_keys WHERE name = %s", (raw,))
            db.commit()
        assert r.status_code == 200
        body = r.get_json()
        rows = body["subnets"] if isinstance(body, dict) else body
        assert [row["id"] for row in rows] == [58]


class TestAReadAfterKeaWroteIsFresh:
    """The edit of a reservation is Kea's delete and add, written over Kea's own connection, and four reads of the edit must see them. Each used to
    open a second connection inside the edit's own; a thread holds one connection now, so each asks for a fresh read by name. What they are for
    is held by `tests/test_reservations.py::TestARefusedEditLeavesTheReservationAlone`; this holds that the four still ask."""

    def test_the_four_reads_ask_for_it(self):
        import ast
        import pathlib

        tree = ast.parse(pathlib.Path("jen/routes/reservations.py").read_text(encoding="utf-8"))
        asked = {}
        for node in tree.body:
            if isinstance(node, ast.FunctionDef):
                asked[node.name] = ast.unparse(node).count("statements(fresh=True)")
        fresh = {name: count for name, count in asked.items() if count}
        assert fresh == {
            "_host_present": 1,
            "_reservation_present": 1,
            "_move_note_to_the_new_host_id": 1,
            "edit_reservation_post": 1,
        }


class TestTheLauncher:
    def test_gunicorn_is_started_without_its_control_socket(self):
        import run

        for argv in (
            run.gunicorn_argv("0.0.0.0:5050", 8),
            run.gunicorn_argv("0.0.0.0:8443", 8, certfile="c", keyfile="k"),
        ):
            assert argv.count("--no-control-socket") == 1
            assert argv.index("--no-control-socket") < argv.index("--bind")

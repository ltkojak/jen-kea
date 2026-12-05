# ruff: noqa: F811 - the fixtures `world`, `kea` and `api_keys` are imported from Q267's tests and asked for by name
"""
tests/test_q268_b.py
────────────────────
Q268 lane B (7.3.0-beta.4): the Reservations routes, the REST reservation routes, the CSV import and export, and the Settings card, on a Kea whose
reservations are in its configuration file, in a hosts database it reaches itself, or in the `hosts` table of `[kea_db]`.

  TestTheGate                      the blueprint's `before_request` is a decorator below the role decorators; IPv6 is not behind it; exports flash
  TestRowsFromEitherEngine         `_source_of`, `_dns_of`, the list's badges and no actions on a shadowed row, the sentence when Kea did not answer
  TestAdd                          where a new reservation goes (database or configuration file), the notice, the note by key, the row id by key (BQ12)
  TestEdit                         a configuration-file row is replaced in place; `seen` (BQ8); the presence checks are by key
  TestDelete                       single and bulk, ONE change set for the configuration file's rows; `seen` (BQ9); a hidden key is a missing key (BQ2)
  TestExportAndImport              two more columns (BQ13), the import by identifier, per-row Kea refusals, one change set for a file
  TestRest                         `source`, create and delete on both sources, 409 by row id where there is none, the key echo (BQ18)
  TestEvents                       a hardware address is six bytes (BQ7)
  TestTheCard                      "Where Kea keeps its data": the reservations line is a checked change; where a new reservation is written
  TestNothingOutsideTheDoorSendsAReservationCommand   the whole tree

STAND-INS, named where used: Kea is `tests/_kea_leases_standin.KeaWithLeases` (the lease table of the test database) with a `fallback` that answers `config-get`
from a configuration the test holds, the reservation commands from a list of reservations the test holds (a hosts database Kea reaches itself), and
every command is recorded. The Kea host is `tests/_kea_host_fakes.FakeHelper`, over which the REAL `kea_changeset.apply_change` runs (nothing of `host_writes` is
stubbed); its `apply-config` keeps the configuration it was given, so the next read sees the change. The real-Kea run of the change set is `tests/kea_compat`.
"""

import copy
import csv
import hashlib
import io
import re
from pathlib import Path

import pytest

from jen import extensions
from jen.models.db import jen_db
from jen.services import kea as kea_svc
from jen.services import kea_host
from tests._kea_host_fakes import FakeHelper
from tests._kea_leases_standin import KeaWithLeases
from tests.conftest import restricted_client
from tests.test_q267 import (  # noqa: F401 - Q267's database world, its host-command stand-in and its API keys
    API_KEY,
    api_keys,
    kea,
    world,
)

ROOT = Path(__file__).resolve().parent.parent

EAST, WEST = 77, 78
EAST_NET, WEST_NET = "10.98.7", "10.98.8"
CFG_MAC = "aa:bb:cc:68:00:01"
CFG_KEY = f"{EAST}~hw-address~aabbcc680001"
CID_KEY = f"{EAST}~client-id~01aabbcc680002"
WEST_KEY = f"{WEST}~hw-address~aabbcc680003"
HOOKS = [{"library": "/usr/lib/x86_64-linux-gnu/kea/hooks/libdhcp_lease_cmds.so"}]


def _dhcp4():
    return {
        "subnet4": [
            {
                "id": EAST,
                "subnet": f"{EAST_NET}.0/24",
                "pools": [{"pool": f"{EAST_NET}.100 - {EAST_NET}.200"}],
                "reservations": [
                    {
                        "hw-address": CFG_MAC,
                        "ip-address": f"{EAST_NET}.50",
                        "hostname": "cfg-one",
                        "client-classes": ["printers"],
                        "boot-file-name": "pxe.0",
                        "option-data": [{"name": "domain-name-servers", "data": f"{EAST_NET}.2"}],
                    },
                    {"client-id": "01:aa:bb:cc:68:00:02", "ip-address": f"{EAST_NET}.51", "hostname": "cfg-cid"},
                ],
            },
            {
                "id": WEST,
                "subnet": f"{WEST_NET}.0/24",
                "pools": [{"pool": f"{WEST_NET}.100 - {WEST_NET}.200"}],
                "reservations": [
                    {"hw-address": "aa:bb:cc:68:00:03", "ip-address": f"{WEST_NET}.50", "hostname": "cfg-west"}
                ],
            },
        ],
        "hooks-libraries": HOOKS,
        "lease-database": {"type": "memfile", "persist": True},
    }


class World:
    """A Kea with reservations in its configuration file (and, with `hosts_database`, in a hosts database it reaches itself) and the host the
    change set writes to."""

    def __init__(self, monkeypatch, db, hosts_database=False):
        from jen.services.kea_store import host_set

        self.commands = []
        self.db_rows = []  # a hosts database's reservations, as `reservation-get-page` gives them (each with `subnet-id`)
        self.refuse_add = None  # the text a refused `reservation-add` answers with
        self.hosts_database = hosts_database
        self.fake = FakeHelper()
        cfg = _dhcp4()
        if hosts_database:
            cfg["hosts-database"] = {"type": "mysql", "name": "kea", "host": "db.example"}
        self.fake.configs[(1, "dhcp4")] = {"Dhcp4": cfg}
        self.fake.responses["test-config"] = {"ok": True}
        self.fake.responses["apply-config"] = self._apply
        self.fake.responses["service"] = {"ok": True, "unit": "kea-dhcp4-server", "state": "active"}
        self.refuse_apply = None
        server = {"id": 1, "name": "Test Kea", "ssh_host": "10.0.0.5", "ssh_user": "kea"}
        self.kea = KeaWithLeases(db, fallback=self.command)
        monkeypatch.setattr(kea_host, "helper_call", self.fake.helper_call)
        monkeypatch.setattr(kea_svc, "kea_command", self.kea)
        monkeypatch.setattr(kea_svc, "kea_is_up", lambda *a, **kw: True)
        monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: server)
        monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
        monkeypatch.setattr(
            extensions,
            "SUBNET_MAP",
            {
                EAST: {"name": "Q268B East", "cidr": f"{EAST_NET}.0/24"},
                WEST: {"name": "Q268B West", "cidr": f"{WEST_NET}.0/24"},
            },
        )
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
        host_set.drop()

    # the host
    def _apply(self, server, op, payload):
        if self.refuse_apply:
            return {"ok": False, "error": "testerror", "detail": self.refuse_apply}
        self.fake.configs[(1, "dhcp4")] = copy.deepcopy(payload["config"])
        return {"ok": True, "backup": None}

    @property
    def dhcp4(self):
        return self.fake.configs[(1, "dhcp4")]["Dhcp4"]

    def in_file(self, subnet_id):
        subnet = next(s for s in self.dhcp4["subnet4"] if s["id"] == subnet_id)
        return subnet.get("reservations", [])

    def applied(self):
        return [p for (_sid, op, p) in self.fake.calls if op == "apply-config"]

    # Kea's commands
    def command(self, command, *args, **kwargs):
        arguments = kwargs["arguments"] if "arguments" in kwargs else (args[1] if len(args) > 1 else None)
        arguments = copy.deepcopy(arguments or {})
        self.commands.append((command, arguments))
        if command == "config-get":
            return {"result": 0, "arguments": {"Dhcp4": copy.deepcopy(self.dhcp4)}}
        if command == "reservation-get-page":
            # as a real kea-dhcp4 3.0.5 pages (lane K of Q268): a page that holds reservations says its source (1: the hosts database)
            # and where the next one starts; the read ends on result 3
            start = int(arguments.get("from", 0) or 0)
            hosts = copy.deepcopy(self.db_rows[start:])
            if not hosts:
                return {"result": 3, "text": "0 IPv4 host(s) found.", "arguments": {"hosts": [], "count": 0}}
            following = {"from": start + len(hosts), "source-index": 1}
            return {"result": 0, "arguments": {"hosts": hosts, "count": len(hosts), "next": following}}
        if command == "reservation-add":
            res = arguments["reservation"]
            if self.refuse_add:
                return {"result": 1, "text": self.refuse_add}
            self.db_rows.append(copy.deepcopy(res))
            return {"result": 0, "text": "Host added."}
        if command == "reservation-update":
            # (Q270, FACTS.md K3) the whole reservation replaces the row; one that is not there is "not found"
            res = arguments["reservation"]
            id_type = next(name for name in ("hw-address", "duid", "circuit-id", "client-id", "flex-id") if name in res)
            wanted = re.sub(r"[^0-9a-f]", "", str(res[id_type]).lower())
            for i, r in enumerate(self.db_rows):
                if (
                    r["subnet-id"] == res["subnet-id"]
                    and re.sub(r"[^0-9a-f]", "", str(r.get(id_type, "")).lower()) == wanted
                ):
                    self.db_rows[i] = copy.deepcopy(res)
                    return {"result": 0, "text": "Host updated."}
            return {"result": 1, "text": "Host not updated (not found)."}
        if command == "reservation-del":
            before = len(self.db_rows)
            wanted = re.sub(r"[^0-9a-f]", "", arguments["identifier"].lower())
            self.db_rows = [
                r
                for r in self.db_rows
                if not (
                    r["subnet-id"] == arguments["subnet-id"]
                    and re.sub(r"[^0-9a-f]", "", str(r.get(arguments["identifier-type"], "")).lower()) == wanted
                )
            ]
            return {"result": 0 if len(self.db_rows) < before else 3, "text": "deleted"}
        if command == "reservation-get":
            wanted = re.sub(r"[^0-9a-f]", "", arguments["identifier"].lower())
            for r in self.db_rows:
                if r["subnet-id"] == arguments["subnet-id"] and (
                    re.sub(r"[^0-9a-f]", "", str(r.get(arguments["identifier-type"], "")).lower()) == wanted
                ):
                    return {"result": 0, "arguments": copy.deepcopy(r)}
            return {"result": 3, "text": "Host not found."}
        return {"result": 0, "arguments": {}}

    def sent(self, name):
        return [a for c, a in self.commands if c == name]


@pytest.fixture
def config_world(db, monkeypatch, real_config_reservations, world):
    """No Kea database; Kea keeps its reservations in its configuration file."""
    return World(monkeypatch, db)


@pytest.fixture
def database_world(db, monkeypatch, real_config_reservations, world):
    """No `[kea_db]`, and Kea names a hosts database it reaches itself: a new reservation goes there."""
    return World(monkeypatch, db, hosts_database=True)


def _flashes(client):
    with client.session_transaction() as sess:
        return [text for _style, text in sess.get("_flashes", [])]


def _audit(db, action):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT details FROM audit_log WHERE action=%s ORDER BY id", (action,))
        rows = [r["details"] for r in cur.fetchall()]
    db.commit()
    return rows


def _notes(db):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT res_key, host_id, notes FROM reservation_notes ORDER BY id")
        rows = [(r["res_key"], r["host_id"], r["notes"]) for r in cur.fetchall()]
    db.commit()
    return rows


def _note(key, text):
    with jen_db() as jdb:
        from jen.services import reservation_notes

        reservation_notes.save(jdb, key, text)
        jdb.commit()


@pytest.fixture(autouse=True)
def _clean(db):
    def wipe():
        with db.cursor() as cur:
            cur.execute("DELETE FROM reservation_notes")
            cur.execute("DELETE FROM audit_log WHERE action LIKE '%%RESERVATION%%' OR action IN ('SAVE_KEA_STORE')")
            cur.execute("DELETE FROM events WHERE ip LIKE '10.98.%%'")
        db.commit()

    wipe()
    yield
    wipe()


def _routes():
    from jen.routes import reservations

    return reservations


def _seen_for(ip, hostname, dns, source):
    return hashlib.sha256(f"{ip}|{hostname}|{dns}|{source}".encode()).hexdigest()[:16]


def _export_rows(client):
    text = client.get("/reservations/export").get_data(as_text=True)
    return list(csv.DictReader(io.StringIO(text)))


# ── 1. the gate ──────────────────────────────────────────────────────────────


@pytest.fixture
def no_source(db, monkeypatch, mock_kea):
    """No Kea database and no Kea server: nothing can answer for a reservation."""
    monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
    monkeypatch.setattr(extensions, "KEA_SERVERS", [])


class TestTheGate:
    def test_a_decorator_is_the_gate_and_no_before_request_is_left(self):
        res = _routes()
        assert res.bp.before_request_funcs == {}, "the blueprint's before_request stays"
        assert callable(res._needs_reservations)

    @pytest.mark.parametrize("path", ["/reservations", "/reservations/add"])
    def test_a_page_says_why(self, logged_in_client, no_source, path):
        body = logged_in_client.get(path).get_data(as_text=True)
        assert 'id="store-unavailable"' in body

    def test_next_free_answers_json_503(self, logged_in_client, no_source):
        r = logged_in_client.get("/reservations/next-free?subnet_id=1")
        assert r.status_code == 503 and r.get_json()["ip"] is None

    def test_a_post_flashes_and_redirects(self, logged_in_client, no_source):
        r = logged_in_client.post("/reservations/bulk-delete", data={"res_keys[]": ["1~hw-address~aabbccddeeff"]})
        assert r.status_code == 302 and r.headers["Location"].endswith("/reservations")
        assert len(_flashes(logged_in_client)) == 1

    def test_an_export_is_a_flash_and_a_redirect_never_a_page_with_200(self, logged_in_client, no_source):
        """BP32: the export answered the sentence as an HTML page with status 200."""
        r = logged_in_client.get("/reservations/export")
        assert r.status_code == 302 and r.headers["Location"].endswith("/reservations")
        assert _flashes(logged_in_client)
        r = logged_in_client.post("/reservations/bulk-export", data={"res_keys[]": ["1~hw-address~aabbccddeeff"]})
        assert r.status_code == 302

    def test_a_person_not_signed_in_is_sent_to_sign_in(self, client, no_source):
        for path in ("/reservations/add", "/reservations/export"):
            r = client.get(path)
            assert r.status_code == 302 and "/login" in r.headers["Location"]

    def test_a_viewer_gets_the_answer_a_viewer_always_got_not_the_stores_sentence(
        self, client, db, no_source, monkeypatch
    ):
        """BP23: the gate ran before the role decorators, so a viewer was told why a reservation page does not work."""
        c, _ = restricted_client(client, db, None, role="viewer", username="q268b_viewer")
        refused = c.get("/reservations/add")
        assert b'id="store-unavailable"' not in refused.data
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "Test Kea"}])
        monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: {"id": 1, "name": "Test Kea"})
        with_a_source = c.get("/reservations/add")
        assert refused.status_code == with_a_source.status_code

    def test_the_ipv6_routes_are_not_behind_it(self, logged_in_client, no_source, monkeypatch):
        """BP9: with IPv6 on and no IPv4 source, the IPv6 pages answer as themselves."""
        from jen.services import kea6

        monkeypatch.setattr(kea6, "is_ipv6_enabled", lambda: True)
        for path in ("/reservations/add6", "/reservations?view=v6"):
            r = logged_in_client.get(path)
            assert r.status_code == 302 and r.headers["Location"].endswith("/reservations"), path
            assert set(_flashes(logged_in_client)) == {"No IPv6 subnets are configured."}, path


# ── 3. rows from either engine, and the list ─────────────────────────────────


class TestRowsFromEitherEngine:
    def test_the_helpers(self):
        res = _routes()
        assert res._source_of({"ip": "x"}) == "database"
        assert res._source_of({"source": "config"}) == "config"
        assert res._source_of({"source": None}) == "database"

        class Cursor:
            def __init__(self):
                self.asked = []

            def reservations_edit_reservation_1(self, host_id):
                self.asked.append(host_id)

            def fetchone(self):
                return {"formatted_value": "1.1.1.1"}

        cur = Cursor()
        assert res._dns_of(cur, {"host_id": 5, "dns_override": "9.9.9.9"}) == "9.9.9.9" and cur.asked == []
        assert res._dns_of(cur, {"host_id": 5}) == "1.1.1.1" and cur.asked == [5]
        assert res._dns_of(cur, {"host_id": None, "dns_override": ""}) == "" and cur.asked == [5]

    def test_the_list_shows_a_configuration_file_reservation_with_its_badge(self, logged_in_client, config_world):
        body = logged_in_client.get("/reservations").get_data(as_text=True)
        assert "cfg-one" in body and "cfg-cid" in body and "cfg-west" in body
        assert body.count('data-source="config"') == 3 and ">config file<" in body
        assert 'id="store-unavailable"' not in body and "Check server logs" not in body
        assert f'name="res_keys[]" value="{CFG_KEY}"' in body and f'href="/reservations/edit/{CFG_KEY}"' in body
        assert "Kea did not answer" not in body

    def test_the_dns_override_is_the_rows_own(self, logged_in_client, config_world):
        body = logged_in_client.get("/reservations?search=cfg-one").get_data(as_text=True)
        assert "Override" in body and f"{EAST_NET}.2" in body

    def test_a_database_row_the_file_also_holds_is_listed_marked_and_has_no_actions(
        self, logged_in_client, database_world
    ):
        database_world.db_rows = [
            {"subnet-id": EAST, "hw-address": CFG_MAC, "ip-address": f"{EAST_NET}.60", "hostname": "shadowed-db"},
            {
                "subnet-id": EAST,
                "hw-address": "aa:bb:cc:68:00:09",
                "ip-address": f"{EAST_NET}.61",
                "hostname": "plain-db",
            },
        ]
        body = logged_in_client.get("/reservations").get_data(as_text=True)
        row = re.search(r"<tr id=\"[^\"]*database\">.*?</tr>", body, re.S).group(0)
        assert "shadowed-db" in row and "data-shadowed" in row and "not used by Kea" in row
        assert "Kea's configuration file reserves the same client in this subnet, and Kea uses that one." in row
        assert "res_keys[]" not in row and "/reservations/edit/" not in row and "/reservations/delete/" not in row
        plain = re.search(r"<tr id=\"[^\"]*\">(?:(?!</tr>).)*plain-db.*?</tr>", body, re.S).group(0)
        assert "res_keys[]" in plain and "/reservations/edit/" in plain
        ids = re.findall(r"<tr id=\"(reservation-[^\"]*)\"", body)
        assert len(ids) == len(set(ids)), "two rows of one key do not share an element id"

    def test_kea_not_answering_for_its_file_is_said_above_the_table(
        self, logged_in_client, db, real_config_reservations
    ):
        """On an install that reads Kea's database, Kea not answering means the file's reservations are not shown: the page says so."""
        from jen.services.kea_store import host_set

        host_set.drop()
        body = logged_in_client.get("/reservations").get_data(as_text=True)
        assert "Kea did not answer, so reservations in its configuration file are not shown." in body

    def test_and_it_is_not_said_when_kea_answered(self, logged_in_client, db, monkeypatch, real_config_reservations):
        from jen.services.kea_store import host_set

        server = {"id": 1, "name": "Test Kea"}
        monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
        monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: server)
        monkeypatch.setattr(
            kea_svc,
            "kea_command",
            lambda command, *a, **kw: {"result": 0, "arguments": {"Dhcp4": {"subnet4": []}}},
        )
        host_set.drop()
        body = logged_in_client.get("/reservations").get_data(as_text=True)
        assert "Kea did not answer" not in body

    def test_a_read_that_says_why_it_failed_shows_that_sentence(self, logged_in_client, config_world, monkeypatch):
        """BQ5, the list's half: the store's own sentence, not "check the logs"."""
        from jen.services.kea_store import host_set

        monkeypatch.setattr(
            config_world.kea,
            "fallback",
            lambda command, *a, **kw: {"transport": True, "result": 1, "text": "connection refused"},
        )
        host_set.drop()
        body = logged_in_client.get("/reservations").get_data(as_text=True).replace("&#39;", "'")
        assert "did not answer when Jen asked it for its reservations: connection refused" in body
        assert "Could not load reservations" not in body


# ── 5. add ───────────────────────────────────────────────────────────────────


def _add(client, **over):
    data = {
        "subnet_id": str(EAST),
        "ip": f"{EAST_NET}.120",
        "mac": "aa:bb:cc:68:00:20",
        "hostname": "added-one",
        "dns_override": "",
        "notes": "",
    }
    data.update(over)
    return client.post("/reservations/add", data=data)


class TestAdd:
    def test_with_no_database_it_goes_into_the_configuration_file_in_one_change_set(
        self, logged_in_client, config_world, db
    ):
        r = _add(logged_in_client, notes="typed note", dns_override="1.1.1.1")
        assert r.status_code == 302 and r.headers["Location"].endswith("/reservations")
        assert [len(p["config"]["Dhcp4"]["subnet4"]) for p in config_world.applied()] == [2]
        added = config_world.in_file(EAST)[-1]
        assert added == {
            "hw-address": "aa:bb:cc:68:00:20",
            "ip-address": f"{EAST_NET}.120",
            "hostname": "added-one",
            "option-data": [{"name": "domain-name-servers", "data": "1.1.1.1"}],
        }
        assert config_world.sent("reservation-add") == [], "Kea's host command is never used for the file"
        assert _notes(db) == [(f"{EAST}~hw-address~aabbcc680020", None, "typed note")]
        assert _audit(db, "ADD_RESERVATION") == ["MAC=aa:bb:cc:68:00:20 hostname=added-one"]
        assert any("Reservation added" in text for text in _flashes(logged_in_client))

    def test_a_hyphenated_mac_is_written_to_the_file_with_colons(self, logged_in_client, config_world):
        _add(logged_in_client, mac="AA-BB-CC-68-00-21", ip=f"{EAST_NET}.121")
        assert config_world.in_file(EAST)[-1]["hw-address"] == "aa:bb:cc:68:00:21"

    def test_with_a_hosts_database_it_goes_there_through_kea(self, logged_in_client, database_world, db):
        _add(logged_in_client, notes="db note")
        assert database_world.applied() == []
        assert database_world.sent("reservation-add") == [
            {
                "reservation": {
                    "subnet-id": EAST,
                    "hw-address": "aa:bb:cc:68:00:20",
                    "ip-address": f"{EAST_NET}.120",
                    "hostname": "added-one",
                },
                "operation-target": "database",  # (Q270) every host command names its store
            }
        ]
        assert _notes(db) == [(f"{EAST}~hw-address~aabbcc680020", None, "db note")]

    def test_a_change_set_that_did_not_apply_shows_the_form_again_with_what_was_typed(
        self, logged_in_client, config_world, db
    ):
        config_world.refuse_apply = "bad configuration"
        r = _add(logged_in_client, notes="kept", hostname="typed-name")
        body = r.get_data(as_text=True)
        assert r.status_code == 400 and 'value="typed-name"' in body and ">kept</textarea>" in body
        assert "bad configuration" in body.replace("&#39;", "'") or "nothing was written" in body.lower()
        assert _notes(db) == [] and len(config_world.in_file(EAST)) == 2
        assert _audit(db, "ADD_RESERVATION") == []

    def test_a_duplicate_in_the_file_is_refused_before_the_change_set_is_asked(self, logged_in_client, config_world):
        """(Q269, BR10) the import's own check runs first, for every source: the sentence is Jen's, and no change set was applied."""
        r = _add(logged_in_client, ip=f"{EAST_NET}.50", mac="aa:bb:cc:68:00:30")
        assert r.status_code == 400
        assert f"{EAST_NET}.50 is already reserved in subnet {EAST}" in r.get_data(as_text=True)
        assert config_world.applied() == []

    def test_the_form_tells_what_saving_does_when_the_target_is_the_file(self, logged_in_client, config_world):
        from jen.services.kea_store import host_writes

        body = logged_in_client.get("/reservations/add").get_data(as_text=True).replace("&#39;", "'")
        assert "data-config-notice" in body and host_writes.RESTARTS_KEA in body

    def test_and_says_nothing_of_it_when_the_target_is_a_database(self, logged_in_client, database_world):
        body = logged_in_client.get("/reservations/add").get_data(as_text=True)
        assert "data-config-notice" not in body

    def test_where_it_cannot_be_told_nothing_is_sent_and_the_sentence_is_shown(
        self, logged_in_client, config_world, monkeypatch
    ):
        from jen.services.kea_store import host_set

        monkeypatch.setattr(
            config_world.kea,
            "fallback",
            lambda command, *a, **kw: {"transport": True, "result": 1, "text": "no route"},
        )
        host_set.drop()
        r = _add(logged_in_client)
        body = r.get_data(as_text=True).replace("&#39;", "'")
        assert r.status_code == 400 and "did not answer when Jen asked it for its reservations: no route" in body
        assert config_world.applied() == []

    def test_the_new_row_id_is_read_by_key_not_by_address(self, world, logged_in_client, kea):
        """BQ12: a row of ANOTHER client at the same address (a global reservation, subnet 0, which Kea's index orders first) was found first by address."""
        with world.cursor() as cur:
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
                "VALUES (UNHEX('aabbcc268b01'), 0, 0, INET_ATON('10.99.0.221'), 'q267-old')"
            )
            old = cur.lastrowid
        world.commit()
        _add_data = {
            "subnet_id": "1",
            "ip": "10.99.0.221",
            "mac": "aa:bb:cc:26:8b:02",
            "hostname": "q267-new",
            "notes": "mine",
        }
        logged_in_client.post("/reservations/add", data=_add_data)
        with world.cursor() as cur:
            cur.execute("SELECT host_id FROM hosts WHERE hostname='q267-new'")
            new = cur.fetchone()["host_id"]
        world.commit()
        assert new != old
        with world.cursor() as cur:
            cur.execute("SELECT host_id, res_key FROM reservation_notes")
            row = cur.fetchone()
        world.commit()
        assert row["res_key"] == "1~hw-address~aabbcc268b02" and row["host_id"] == new


# ── 6. edit ──────────────────────────────────────────────────────────────────


class TestEdit:
    def test_the_form_has_the_notice_and_carries_what_it_drew(self, logged_in_client, config_world):
        from jen.services.kea_store import host_writes

        body = logged_in_client.get(f"/reservations/edit/{CFG_KEY}").get_data(as_text=True).replace("&#39;", "'")
        assert host_writes.RESTARTS_KEA in body
        seen = _seen_for(f"{EAST_NET}.50", "cfg-one", f"{EAST_NET}.2", "config")
        assert f'name="seen" value="{seen}"' in body
        delete_seen = hashlib.sha256(f"{EAST_NET}.50".encode()).hexdigest()[:16]
        assert f'name="seen" value="{delete_seen}"' in body

    def test_a_row_of_the_file_is_replaced_in_place_and_keeps_what_the_form_does_not_show(
        self, logged_in_client, config_world, db
    ):
        r = logged_in_client.post(
            f"/reservations/edit/{CFG_KEY}",
            data={"hostname": "renamed", "dns_override": "8.8.8.8", "notes": "a note"},
        )
        assert r.status_code == 302 and r.headers["Location"].endswith("/reservations")
        assert len(config_world.applied()) == 1
        first = config_world.in_file(EAST)[0]
        assert first == {
            "hw-address": CFG_MAC,
            "ip-address": f"{EAST_NET}.50",
            "hostname": "renamed",
            "client-classes": ["printers"],
            "boot-file-name": "pxe.0",
            "option-data": [{"name": "domain-name-servers", "data": "8.8.8.8"}],
        }
        assert len(config_world.in_file(EAST)) == 2, "replaced, not deleted and added"
        assert config_world.sent("reservation-del") == [] and config_world.sent("reservation-add") == []
        assert _notes(db) == [(CFG_KEY, None, "a note")]
        assert _audit(db, "EDIT_RESERVATION") == ["hostname=renamed"]
        assert "Reservation updated." in _flashes(logged_in_client)

    def test_nothing_to_change_is_a_success_and_the_note_is_still_saved(self, logged_in_client, config_world, db):
        logged_in_client.post(
            f"/reservations/edit/{CFG_KEY}",
            data={"hostname": "cfg-one", "dns_override": f"{EAST_NET}.2", "notes": "only a note"},
        )
        assert _notes(db) == [(CFG_KEY, None, "only a note")]
        assert "Reservation updated." in _flashes(logged_in_client)

    def test_a_change_set_that_did_not_apply_goes_back_to_the_form_and_saves_no_note(
        self, logged_in_client, config_world, db
    ):
        config_world.refuse_apply = "refused by the test"
        r = logged_in_client.post(
            f"/reservations/edit/{CFG_KEY}", data={"hostname": "renamed", "dns_override": "", "notes": "x"}
        )
        assert r.status_code == 302 and r.headers["Location"].endswith(f"/reservations/edit/{CFG_KEY}")
        assert _notes(db) == [] and config_world.in_file(EAST)[0]["hostname"] == "cfg-one"
        assert "Reservation updated." not in _flashes(logged_in_client)

    def test_a_reservation_that_changed_since_the_page_was_drawn_is_not_overwritten(
        self, logged_in_client, config_world, db
    ):
        """BQ8: the hidden `seen` is what the form drew; the reservation is another thing now."""
        from jen.services.kea_store import host_set

        stale = _seen_for(f"{EAST_NET}.50", "cfg-one", f"{EAST_NET}.2", "config")
        config_world.in_file(EAST)[0]["hostname"] = "changed-by-someone"
        host_set.drop()
        r = logged_in_client.post(
            f"/reservations/edit/{CFG_KEY}",
            data={"hostname": "mine", "dns_override": "", "notes": "n", "seen": stale},
        )
        assert r.status_code == 302 and r.headers["Location"].endswith(f"/reservations/edit/{CFG_KEY}")
        assert _flashes(logged_in_client) == [_routes().CHANGED_SINCE_EDIT]
        assert _routes().CHANGED_SINCE_EDIT == (
            "This reservation was changed since this page was loaded. Nothing was saved; the form shows it as it is now."
        )
        assert config_world.applied() == [] and _notes(db) == []

    def test_a_post_with_no_seen_is_accepted(self, logged_in_client, config_world):
        r = logged_in_client.post(f"/reservations/edit/{CFG_KEY}", data={"hostname": "scripted", "dns_override": ""})
        assert r.status_code == 302
        assert config_world.in_file(EAST)[0]["hostname"] == "scripted"

    def test_a_database_row_is_one_update_with_its_extras_carried(self, logged_in_client, database_world):
        database_world.db_rows = [
            {
                "subnet-id": EAST,
                "hw-address": "aa:bb:cc:68:00:40",
                "ip-address": f"{EAST_NET}.70",
                "hostname": "db-one",
                "client-classes": ["x"],
            }
        ]
        key = f"{EAST}~hw-address~aabbcc680040"
        logged_in_client.post(f"/reservations/edit/{key}", data={"hostname": "db-renamed", "dns_override": ""})
        assert [
            c
            for c, _ in database_world.commands
            if c in ("reservation-get", "reservation-update", "reservation-del", "reservation-add")
        ] == ["reservation-get", "reservation-update"], "(Q270, BS2) ONE command: no delete, no add"
        assert database_world.applied() == []
        assert database_world.db_rows[0]["hostname"] == "db-renamed" and database_world.db_rows[0][
            "client-classes"
        ] == ["x"]

    def test_a_lost_reply_to_the_update_is_told_so_and_nothing_more_is_sent(self, logged_in_client, database_world):
        """(Q270, BS2) An update that was applied and whose reply was lost: Jen says so, and sends no delete and no add."""
        database_world.db_rows = [
            {"subnet-id": EAST, "hw-address": "aa:bb:cc:68:00:41", "ip-address": f"{EAST_NET}.71", "hostname": "lost"}
        ]
        key = f"{EAST}~hw-address~aabbcc680041"
        inner = database_world.command

        def lost(command, *a, **kw):
            answer = inner(command, *a, **kw)
            return (
                {"result": 1, "text": "timeout", "transport": "timeout"} if command == "reservation-update" else answer
            )

        database_world.kea.fallback = lost
        logged_in_client.post(f"/reservations/edit/{key}", data={"hostname": "after-lost", "dns_override": ""})
        assert any("Kea did not answer in time" in text for text in _flashes(logged_in_client))
        assert database_world.db_rows[0]["hostname"] == "after-lost"
        assert database_world.sent("reservation-del") == [] and database_world.sent("reservation-add") == []

    def test_an_update_that_took_the_row_out_puts_the_original_back(self, logged_in_client, database_world):
        database_world.db_rows = [
            {"subnet-id": EAST, "hw-address": "aa:bb:cc:68:00:42", "ip-address": f"{EAST_NET}.72", "hostname": "keep"}
        ]
        key = f"{EAST}~hw-address~aabbcc680042"
        inner = database_world.command

        def refuse_the_update(command, *a, **kw):
            if command == "reservation-update":
                database_world.db_rows.clear()  # Kea's update is a delete and an add: a refused add leaves the row gone (FACTS.md K3 f)
                return {"result": 1, "text": "Kea says no"}
            return inner(command, *a, **kw)

        database_world.kea.fallback = refuse_the_update
        logged_in_client.post(f"/reservations/edit/{key}", data={"hostname": "new-name", "dns_override": ""})
        assert any("was put back" in text for text in _flashes(logged_in_client))
        assert [r["hostname"] for r in database_world.db_rows] == ["keep"]

    def test_the_presence_checks_are_by_key_and_not_by_row_id_or_address(self):
        text = (ROOT / "jen" / "routes" / "reservations.py").read_text(encoding="utf-8")
        assert "def _present_by_key(" in text
        assert "_host_present" not in text and "_reservation_present" not in text


# ── 7. delete ────────────────────────────────────────────────────────────────


HX = {"HX-Request": "true"}


class TestDelete:
    def test_a_row_of_the_file_is_removed_by_the_change_set(self, logged_in_client, config_world, db):
        _note(CFG_KEY, "goes")
        r = logged_in_client.post(f"/reservations/delete/{CFG_KEY}", headers=HX)
        assert r.status_code == 200 and r.get_data(as_text=True) == ""
        assert len(config_world.applied()) == 1
        assert [x["hostname"] for x in config_world.in_file(EAST)] == ["cfg-cid"]
        assert config_world.sent("reservation-del") == []
        assert _notes(db) == [] and _audit(db, "DELETE_RESERVATION") == ["MAC=AA:BB:CC:68:00:01"]

    def test_a_change_set_that_did_not_apply_answers_the_row_and_forgets_nothing(
        self, logged_in_client, config_world, db
    ):
        _note(CFG_KEY, "stays")
        config_world.refuse_apply = "refused"
        r = logged_in_client.post(f"/reservations/delete/{CFG_KEY}", headers=HX)
        assert r.status_code == 422
        assert len(config_world.in_file(EAST)) == 2 and _notes(db) == [(CFG_KEY, None, "stays")]

    def test_the_lists_delete_button_sends_what_it_drew(self, logged_in_client, config_world):
        body = logged_in_client.get("/reservations?search=cfg-one").get_data(as_text=True)
        seen = hashlib.sha256(f"{EAST_NET}.50".encode()).hexdigest()[:16]
        assert f'hx-vals=\'{{"seen": "{seen}"}}\'' in body

    def test_a_reservation_that_is_another_since_the_page_was_loaded_is_not_deleted(
        self, logged_in_client, config_world
    ):
        """BQ9."""
        r = logged_in_client.post(f"/reservations/delete/{CFG_KEY}", data={"seen": "0123456789abcdef"}, headers=HX)
        assert r.status_code == 409
        assert "This reservation was changed since this page was loaded. Reload the page." in r.get_data(as_text=True)
        assert config_world.applied() == [] and len(config_world.in_file(EAST)) == 2

    def test_a_matching_seen_and_no_seen_both_delete(self, logged_in_client, config_world):
        good = hashlib.sha256(f"{EAST_NET}.50".encode()).hexdigest()[:16]
        assert (
            logged_in_client.post(f"/reservations/delete/{CFG_KEY}", data={"seen": good}, headers=HX).status_code == 200
        )
        assert logged_in_client.post(f"/reservations/delete/{CID_KEY}", headers=HX).status_code == 200
        assert config_world.in_file(EAST) == []

    def test_a_hidden_key_is_answered_as_a_missing_one(self, client, db, config_world):
        restricted_client(client, db, allowed_subnets=[WEST])
        hidden = client.post(f"/reservations/delete/{CFG_KEY}", headers=HX)
        missing = client.post(f"/reservations/delete/{EAST}~hw-address~aabbcc6800ff", headers=HX)
        assert (hidden.status_code, hidden.get_data()) == (missing.status_code, missing.get_data())
        assert config_world.applied() == []

    def test_a_bulk_delete_is_one_change_set_for_the_file_and_one_command_per_database_row(
        self, logged_in_client, database_world, db
    ):
        database_world.db_rows = [
            {"subnet-id": EAST, "hw-address": "aa:bb:cc:68:00:50", "ip-address": f"{EAST_NET}.80", "hostname": "db-a"}
        ]
        keys = [CFG_KEY, CID_KEY, WEST_KEY, f"{EAST}~hw-address~aabbcc680050"]
        r = logged_in_client.post("/reservations/bulk-delete", data={"res_keys[]": keys})
        assert r.status_code == 302
        assert len(database_world.applied()) == 1, "the file's three rows go in ONE change set"
        assert database_world.in_file(EAST) == [] and database_world.in_file(WEST) == []
        assert [a["identifier"] for a in database_world.sent("reservation-del")] == ["aa:bb:cc:68:00:50"]
        assert "Deleted 4 reservations." in _flashes(logged_in_client)
        assert _audit(db, "BULK_DELETE_RESERVATIONS") == ["Deleted=4 Errors=0"]

    def test_on_keas_table_a_hidden_key_is_not_a_failure_either(self, world, client, db, kea):
        """BQ2 on the `hosts` table, the install every unit test of the old behavior ran on: the same control without a stand-in Kea of the file."""
        from tests.test_q267 import KEY, _host

        _host(world)
        restricted_client(client, db, allowed_subnets=[999])
        client.post("/reservations/bulk-delete", data={"res_keys[]": [KEY]})
        hidden = _flashes(client)[-1]
        client.post("/reservations/bulk-delete", data={"res_keys[]": ["1~hw-address~000000000000"]})
        missing = _flashes(client)[-1]
        assert hidden == missing and "failed" not in hidden
        assert kea == [], "nothing was sent to Kea"

    def test_a_bulk_delete_whose_change_set_did_not_apply_counts_them_as_failed(self, logged_in_client, config_world):
        config_world.refuse_apply = "refused"
        logged_in_client.post("/reservations/bulk-delete", data={"res_keys[]": [CFG_KEY, CID_KEY]})
        assert "Deleted 0 reservations. 2 failed." in _flashes(logged_in_client)
        assert len(config_world.in_file(EAST)) == 2

    def test_a_hidden_key_is_a_missing_key_in_a_bulk_delete_neither_deleted_nor_an_error(
        self, client, db, config_world
    ):
        """BQ2: the hidden key counted as an error, which told a restricted admin that the reservation exists."""
        restricted_client(client, db, allowed_subnets=[WEST])
        client.post("/reservations/bulk-delete", data={"res_keys[]": [CFG_KEY]})
        hidden = _flashes(client)[-1]
        client.post("/reservations/bulk-delete", data={"res_keys[]": [f"{EAST}~hw-address~aabbcc6800ff"]})
        missing = _flashes(client)[-1]
        assert hidden == missing and "failed" not in hidden
        assert config_world.applied() == []


# ── 8. export, bulk export, import ───────────────────────────────────────────


def _post_csv(client, text, dry_run=False):
    return client.post(
        "/reservations/import" + ("?dry_run=1" if dry_run else ""),
        data={"csv_file": (io.BytesIO(text.encode()), "r.csv")},
        content_type="multipart/form-data",
    )


class TestExportAndImport:
    def test_both_exports_end_with_the_type_and_the_whole_identifier(self, logged_in_client, config_world):
        rows = {r["hostname"]: r for r in _export_rows(logged_in_client)}
        assert list(rows["cfg-one"].keys())[-2:] == ["identifier_type", "identifier"]
        assert (rows["cfg-one"]["identifier_type"], rows["cfg-one"]["identifier"]) == ("hw-address", "aabbcc680001")
        assert (rows["cfg-cid"]["identifier_type"], rows["cfg-cid"]["identifier"]) == ("client-id", "01aabbcc680002")
        assert rows["cfg-one"]["dns_override"] == f"{EAST_NET}.2" and rows["cfg-one"]["mac"] == "AA:BB:CC:68:00:01"
        text = logged_in_client.post("/reservations/bulk-export", data={"res_keys[]": [CID_KEY]}).get_data(as_text=True)
        selected = list(csv.DictReader(io.StringIO(text)))
        assert selected[0]["identifier_type"] == "client-id" and selected[0]["identifier"] == "01aabbcc680002"

    def test_bulk_export_audits_the_rows_written_not_the_keys_posted(self, client, db, config_world):
        restricted_client(client, db, allowed_subnets=[EAST])
        client.post(
            "/reservations/bulk-export",
            data={"res_keys[]": [CFG_KEY, WEST_KEY, f"{EAST}~hw-address~aabbcc6800ff"]},
        )
        assert _audit(db, "BULK_EXPORT_RESERVATIONS") == ["Exported 1 selected"]

    def test_the_import_of_a_file_into_the_configuration_file_is_one_change_set(
        self, logged_in_client, config_world, db
    ):
        body = (
            "ip,mac,hostname,subnet_id\n"
            f"{EAST_NET}.130,aa:bb:cc:68:00:60,imp-one,{EAST}\n"
            f"{WEST_NET}.130,aa-bb-cc-68-00-61,imp-two,{WEST}\n"
        )
        r = _post_csv(logged_in_client, body)
        assert r.status_code == 302
        assert len(config_world.applied()) == 1
        assert [x["hostname"] for x in config_world.in_file(EAST)][-1] == "imp-one"
        assert config_world.in_file(WEST)[-1]["hw-address"] == "aa:bb:cc:68:00:61"
        assert "Import complete: 2 added, 0 skipped. 0 errors." in _flashes(logged_in_client)
        assert _audit(db, "IMPORT_RESERVATIONS") == ["Added=2 Failed=0"]

    def test_a_change_set_that_did_not_apply_adds_nothing_and_is_audited_as_failed(
        self, logged_in_client, config_world, db
    ):
        config_world.refuse_apply = "refused"
        _post_csv(logged_in_client, f"ip,mac,hostname,subnet_id\n{EAST_NET}.131,aa:bb:cc:68:00:62,x,{EAST}\n")
        assert len(config_world.in_file(EAST)) == 2
        assert (
            _audit(db, "IMPORT_RESERVATIONS_FAILED") == ["Added=0 Failed=1"] and _audit(db, "IMPORT_RESERVATIONS") == []
        )
        assert not any(text.startswith("Import complete") for text in _flashes(logged_in_client))

    def test_a_database_import_is_one_kea_command_a_row_and_kea_refusals_are_named(
        self, logged_in_client, database_world, db
    ):
        long_text = "no good " * 60
        inner = database_world.command

        def refuse_second(command, *a, **kw):
            args = kw.get("arguments") or (a[1] if len(a) > 1 else {})
            if command == "reservation-add" and args["reservation"]["hostname"] == "imp-bad":
                return {"result": 1, "text": long_text}
            return inner(command, *a, **kw)

        database_world.kea.fallback = refuse_second
        body = (
            "ip,mac,hostname,subnet_id\n"
            f"{EAST_NET}.140,aa:bb:cc:68:00:70,imp-good,{EAST}\n"
            f"{EAST_NET}.141,aa:bb:cc:68:00:71,imp-bad,{EAST}\n"
        )
        _post_csv(logged_in_client, body)
        flashes = _flashes(logged_in_client)
        assert [r["hostname"] for r in database_world.db_rows] == ["imp-good"]
        assert database_world.applied() == []
        refused = [text for text in flashes if text.startswith("line 3: Kea refused it: ")]
        assert len(refused) == 1 and len(refused[0]) == len("line 3: Kea refused it: ") + 200
        assert _audit(db, "IMPORT_RESERVATIONS_FAILED") == ["Added=1 Failed=1"]

    def test_the_import_no_longer_inserts_into_keas_table(self):
        text = (ROOT / "jen" / "routes" / "reservations.py").read_text(encoding="utf-8")
        assert "reservations_import_reservations_1" not in text

    def test_a_file_written_by_the_export_brings_back_a_client_id_reservation(self, logged_in_client, config_world):
        exported = logged_in_client.get("/reservations/export").get_data(as_text=True)
        logged_in_client.post(f"/reservations/delete/{CID_KEY}", headers=HX)
        assert [x["hostname"] for x in config_world.in_file(EAST)] == ["cfg-one"]
        r = _post_csv(logged_in_client, exported)
        assert r.status_code == 302
        names = {x["hostname"]: x for x in config_world.in_file(EAST)}
        assert names["cfg-cid"]["client-id"] == "01aabbcc680002" and "hw-address" not in names["cfg-cid"]

    def test_a_named_row_already_reserved_by_its_key_is_skipped(self, logged_in_client, config_world):
        body = (
            "ip,mac,hostname,subnet_id,identifier_type,identifier\n"
            f"{EAST_NET}.150,,dup,{EAST},client-id,01aabbcc680002\n"
        )
        _post_csv(logged_in_client, body)
        assert "Import complete: 0 added, 1 skipped. 0 errors." in _flashes(logged_in_client)
        assert config_world.applied() == []

    def test_a_row_with_an_identifier_type_kea_has_not_is_an_error_line(self, logged_in_client, config_world):
        body = f"ip,mac,hostname,subnet_id,identifier_type,identifier\n{EAST_NET}.151,,x,{EAST},mac,aabbcc\n"
        _post_csv(logged_in_client, body)
        assert "line 2: not an identifier type Kea has" in _flashes(logged_in_client)

    def test_the_dry_run_sends_nothing(self, logged_in_client, config_world):
        _post_csv(
            logged_in_client, f"ip,mac,hostname,subnet_id\n{EAST_NET}.132,aa:bb:cc:68:00:63,x,{EAST}\n", dry_run=True
        )
        assert config_world.applied() == [] and config_world.sent("reservation-add") == []
        assert _flashes(logged_in_client)[0] == "Dry run: 1 would be added, 0 skipped. 0 errors."


# ── 9. REST ──────────────────────────────────────────────────────────────────


def _wire_api_keys(db):
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO api_keys (name, key_hash, key_prefix, created_by, subnet_access, active, can_write) "
            "VALUES (%s, %s, %s, 1, NULL, 1, 1) ON DUPLICATE KEY UPDATE active=1",
            (API_KEY, hashlib.sha256(API_KEY.encode()).hexdigest(), API_KEY[:8]),
        )
    db.commit()
    return {"Authorization": f"Bearer {API_KEY}"}


class TestRest:
    def test_every_reservation_names_its_source(self, client, db, database_world, api_keys):
        database_world.db_rows = [
            {"subnet-id": EAST, "hw-address": "aa:bb:cc:68:00:80", "ip-address": f"{EAST_NET}.90", "hostname": "db-r"}
        ]
        rows = client.get("/api/v1/reservations", headers=api_keys[0]).get_json()["reservations"]
        by_name = {r["hostname"]: r["source"] for r in rows}
        assert by_name == {"cfg-one": "config", "cfg-cid": "config", "cfg-west": "config", "db-r": "database"}

    def test_create_with_no_database_writes_the_file_and_says_so(self, client, db, config_world, api_keys):
        body = {
            "subnet_id": EAST,
            "ip": f"{EAST_NET}.160",
            "mac": "aa:bb:cc:68:00:90",
            "hostname": "rest-one",
            "notes": "via rest",
        }
        r = client.post("/api/v1/reservations", headers=api_keys[0], json=body)
        assert r.status_code == 201
        assert r.get_json() == {
            "host_id": None,
            "key": f"{EAST}~hw-address~aabbcc680090",
            "ip": f"{EAST_NET}.160",
            "mac": "aa:bb:cc:68:00:90",
            "hostname": "rest-one",
            "subnet_id": EAST,
            "source": "config",
        }
        assert len(config_world.applied()) == 1 and config_world.sent("reservation-add") == []
        assert _notes(db) == [(f"{EAST}~hw-address~aabbcc680090", None, "via rest")]

    def test_create_with_a_hosts_database_goes_through_kea(self, client, database_world, api_keys):
        body = {"subnet_id": EAST, "ip": f"{EAST_NET}.161", "mac": "aa:bb:cc:68:00:91"}
        r = client.post("/api/v1/reservations", headers=api_keys[0], json=body)
        assert r.status_code == 201 and r.get_json()["source"] == "database"
        assert database_world.applied() == [] and len(database_world.sent("reservation-add")) == 1

    def test_a_change_set_that_did_not_apply_is_409_with_its_lines(self, client, config_world, api_keys):
        config_world.refuse_apply = "refused by the test"
        body = {"subnet_id": EAST, "ip": f"{EAST_NET}.162", "mac": "aa:bb:cc:68:00:92"}
        r = client.post("/api/v1/reservations", headers=api_keys[0], json=body)
        assert r.status_code == 409 and r.get_json()["error"]
        assert len(config_world.in_file(EAST)) == 2

    def test_the_new_row_id_is_read_by_key(self, world, client, api_keys, kea):
        """BQ12, REST create."""
        with world.cursor() as cur:
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
                "VALUES (UNHEX('aabbcc268b11'), 0, 0, INET_ATON('10.99.0.231'), 'q267-old')"
            )
        world.commit()
        body = {"subnet_id": 1, "ip": "10.99.0.231", "mac": "aa:bb:cc:26:8b:12", "hostname": "q267-rest-new"}
        answer = client.post("/api/v1/reservations", headers=api_keys[0], json=body).get_json()
        with world.cursor() as cur:
            cur.execute("SELECT host_id FROM hosts WHERE hostname='q267-rest-new'")
            new = cur.fetchone()["host_id"]
        world.commit()
        assert answer["host_id"] == new

    def test_delete_by_key_works_on_a_row_of_the_file(self, client, config_world, api_keys):
        _note(CFG_KEY, "goes")
        r = client.delete(f"/api/v1/reservations/{CFG_KEY}", headers=api_keys[0])
        assert r.status_code == 200 and r.get_json()["key"] == CFG_KEY
        assert len(config_world.applied()) == 1 and config_world.sent("reservation-del") == []
        assert [x["hostname"] for x in config_world.in_file(EAST)] == ["cfg-cid"]

    def test_delete_by_row_id_where_reservations_are_not_rows_is_409_with_the_way_that_works(
        self, client, config_world, api_keys
    ):
        r = client.delete("/api/v1/reservations/5", headers=api_keys[0])
        assert r.status_code == 409
        assert r.get_json()["error"] == (
            "This install does not read reservations from Kea's database, so a reservation has no row id. Delete it by "
            "its key: DELETE /api/v1/reservations/<key> (the key is in the list)."
        )
        assert config_world.commands == [] or config_world.sent("reservation-del") == []

    def test_a_key_that_names_nothing_is_404_and_echoes_at_most_eighty_characters(self, client, config_world, api_keys):
        """BQ18."""
        ref = "k" * 300
        r = client.delete(f"/api/v1/reservations/{ref}", headers=api_keys[0])
        message = r.get_json()["error"]
        assert r.status_code == 404 and message == f"No reservation with key {'k' * 80}."


# ── 10. events ───────────────────────────────────────────────────────────────


class TestEvents:
    @pytest.mark.parametrize(
        "key, expected",
        [
            ("1~hw-address~aabbccddeeff", "AA:BB:CC:DD:EE:FF"),
            ("1~hw-address~aabbccddeeff00", ""),
            ("1~hw-address~aabbccddee", ""),
            ("1~client-id~01aabbccddeeff", ""),
            ("1~duid~00010001aabbccddeeff", ""),
        ],
    )
    def test_a_hardware_address_is_six_bytes_and_nothing_else_is_one(self, key, expected):
        assert _routes()._event_mac(key) == expected


# ── 11. the card ─────────────────────────────────────────────────────────────


class TestTheCard:
    def test_it_shows_the_file_count_and_where_a_new_reservation_goes(self, logged_in_client, config_world):
        body = logged_in_client.get("/settings/kea").get_data(as_text=True).replace("&#39;", "'")
        assert 'data-store-hosts="kea"' in body
        assert "Reservations in Kea's configuration file: 3." in body
        assert 'data-store-writes-to="config"' in body and "Kea's configuration file</td>" in body

    def test_with_a_hosts_database_the_new_ones_go_there(self, logged_in_client, database_world):
        body = logged_in_client.get("/settings/kea").get_data(as_text=True).replace("&#39;", "'")
        assert 'data-store-writes-to="database"' in body and "Kea's hosts database</td>" in body

    def test_kea_not_saying_is_said(self, logged_in_client, config_world, monkeypatch):
        from jen.services.kea_store import host_set

        monkeypatch.setattr(
            config_world.kea,
            "fallback",
            lambda command, *a, **kw: {"transport": True, "result": 1, "text": "down"},
        )
        host_set.drop()
        body = logged_in_client.get("/settings/kea").get_data(as_text=True).replace("&#39;", "'")
        assert "Reservations in Kea's configuration file: Kea did not say." in body
        assert 'data-store-writes-to="unknown"' in body

    def test_the_reservations_line_is_a_checked_change_saved_and_audited(
        self, logged_in_client, db, config_world, monkeypatch
    ):
        import jen.config as config
        from jen.services.kea_store import facts

        written = []
        monkeypatch.setattr(config.app_config, "write_values", lambda items, **_kw: written.append(list(items)))
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "db.example")  # the install reads Kea's database now
        r = logged_in_client.post("/settings/infrastructure/kea-store/hosts", data={"hosts": "kea"})
        assert r.status_code == 302 and r.headers["Location"].endswith("/settings/kea#kea-store")
        assert _flashes(logged_in_client) == [facts.HOSTS_NOW_FROM_KEA.format(count="3 reservations")]
        assert written == [[("kea_db", "reservations", "no")]]
        assert _audit(db, "SAVE_KEA_STORE") == ["reservations=kea"]

    def test_a_change_that_fails_its_check_writes_nothing_and_no_audit_row(
        self, logged_in_client, db, config_world, monkeypatch
    ):
        import jen.config as config
        from jen.services.kea_store import host_set

        written = []
        monkeypatch.setattr(config.app_config, "write_values", lambda items, **_kw: written.append(list(items)))
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "db.example")
        monkeypatch.setattr(
            config_world.kea, "fallback", lambda command, *a, **kw: {"transport": True, "result": 1, "text": "down"}
        )
        host_set.drop()
        logged_in_client.post("/settings/infrastructure/kea-store/hosts", data={"hosts": "kea"})
        assert _flashes(logged_in_client)[0].startswith("Nothing was changed: ")
        assert written == [] and _audit(db, "SAVE_KEA_STORE") == []

    def test_nothing_changed_writes_no_audit_row(self, logged_in_client, db, config_world, monkeypatch):
        import jen.config as config

        written = []
        monkeypatch.setattr(config.app_config, "write_values", lambda items, **_kw: written.append(list(items)))
        logged_in_client.post("/settings/infrastructure/kea-store/hosts", data={"hosts": "kea"})
        assert written == [] and _audit(db, "SAVE_KEA_STORE") == []
        assert _flashes(logged_in_client)

    @pytest.mark.parametrize("value", ["", "sql", "memfile"])
    def test_a_value_that_is_neither_place_is_refused(self, logged_in_client, value):
        logged_in_client.post("/settings/infrastructure/kea-store/hosts", data={"hosts": value})
        assert _flashes(logged_in_client) == ["Choose where Jen reads Kea's reservations."]

    def test_it_is_a_superadmins(self, client, db, config_world):
        c, _ = restricted_client(client, db, None, role="admin", username="q268b_card_admin")
        c.post("/settings/infrastructure/kea-store/hosts", data={"hosts": "database"})
        assert _audit(db, "SAVE_KEA_STORE") == []


# ── the whole tree ───────────────────────────────────────────────────────────


#: What is found outside the door, and why it stays. Empty: the Windows DHCP import of `jen/routes/subnets.py`, which sent `reservation-add` itself,
#: goes through `host_writes` since this Q. An entry here needs its reason.
KNOWN_OUTSIDE = set()


class TestNothingOutsideTheDoorSendsAReservationCommand:
    def test_no_file_outside_the_door_and_kea6_names_one(self):
        """The reservation commands of Kea's host commands hook are sent from `jen/services/kea_store/` (and the IPv6 ones from `kea6.py`): no route,
        service or plugin names one. The WHOLE tree under `jen/` and `plugins/` is read, not a list of files."""
        needles = ('"reservation-add"', '"reservation-del"', '"reservation-update"', '"reservation-get')
        found = {}
        for base in ("jen", "plugins"):
            for path in sorted((ROOT / base).rglob("*.py")):
                rel = path.relative_to(ROOT).as_posix()
                if rel.startswith("jen/services/kea_store/") or rel == "jen/services/kea6.py":
                    continue
                text = path.read_text(encoding="utf-8")
                hits = [needle for needle in needles if needle in text]
                if hits:
                    found[rel] = hits
        assert set(found) == KNOWN_OUTSIDE, (
            "a reservation command is sent from outside the door (or a reviewed entry no longer is): " + repr(found)
        )

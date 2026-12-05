"""
tests/test_q269_x.py
────────────────────
Q269 lane X: export, backup and restore with no Kea database (R37, R38, R39), and the starter config with no database (R40).

  TestExportKind                 the door's answer (`kea_store.export_kind`): tables, api or none; the ping's feature name
  TestKeaApiExport               `write_kea_api_export`: Kea's own objects, the envelope, what is not in it, nothing written when Kea cannot answer
  TestTablesExportIsUnchanged    on an install that reads Kea's MySQL tables the export is today's: the record's keys and `database: "kea"`
  TestBackupPart                 `write_kea_backup` and the scheduled and manual backups: the kind follows the door, a file-only Kea is skipped with one line
  TestRestoreOfKeaApi            `import_kea_api`: added, skipped, failed, the outcome, overwrite, and both wrong kinds refused with their sentences
  TestSqlOnlyFeatures            every SQL-only feature refused with ONE sentence, never a traceback: export, restore, migrate, repair, Health
  TestStarterConfig              `build_new_kea_config`: memfile with no `[kea_db]` host, byte for byte as before with one

The Kea of these tests is `FakeKea`: a stand-in that answers `config-get`, `reservation-get-page`, `reservation-get`, `reservation-add`, `reservation-del`
and `version-get` from lists the test gives it. Needs the unit suite's database (conftest) except `TestStarterConfig`.
"""

import copy
import gzip
import html
import json
import os

import pytest

from jen import extensions
from jen.services import dbexport, kea_store
from jen.services import kea as kea_svc
from jen.services.kea_store import host_set

SERVER = {"id": 7, "name": "kea-one"}
H1 = {"subnet-id": 1, "hw-address": "aa:bb:cc:dd:ee:01", "ip-address": "10.0.0.5", "hostname": "alpha"}
H2 = {
    "subnet-id": 1,
    "hw-address": "aa:bb:cc:dd:ee:02",
    "ip-address": "10.0.0.6",
    "hostname": "beta",
    "boot-file-name": "pxe.0",
    "user-context": {"note": "kept"},
}
WITH_DATABASE = {"hosts-database": {"type": "mysql"}, "hooks-libraries": [{"library": "libdhcp_host_cmds.so"}]}


class FakeKea:
    def __init__(self, dhcp4=None, hosts=()):
        self.dhcp4 = dict(WITH_DATABASE if dhcp4 is None else dhcp4)
        self.hosts = [copy.deepcopy(h) for h in hosts]
        self.calls = []
        self.refuse = {}  # (command, hw-address) -> reply

    def names(self, command):
        return [c for c, _a in self.calls if c == command]

    def _find(self, subnet, ident):
        return next((h for h in self.hosts if h["subnet-id"] == subnet and h.get("hw-address") == ident), None)

    def __call__(self, command, service="dhcp4", arguments=None, server=None, timeout=10):
        args = arguments or {}
        self.calls.append((command, copy.deepcopy(args)))
        if command == "config-get":
            return {"result": 0, "arguments": {"Dhcp4": self.dhcp4}}
        if command == "version-get":
            return {"result": 0, "text": "3.0.5", "arguments": {"extended": "3.0.5\nlinked with log4cplus"}}
        if command == "reservation-get-page":
            if args.get("source-index", 1) >= 1 and self.hosts and "from" not in args:
                return {
                    "result": 0,
                    "arguments": {
                        "hosts": copy.deepcopy(self.hosts),
                        "count": len(self.hosts),
                        "next": {"from": len(self.hosts), "source-index": 1},
                    },
                }
            return {"result": 3, "text": "0 IPv4 host(s) found.", "arguments": {"hosts": [], "count": 0}}
        if command == "reservation-get":
            found = self._find(args["subnet-id"], args["identifier"])
            if found:
                return {"result": 0, "arguments": copy.deepcopy(found)}
            return {"result": 3, "text": "Host not found."}
        if command == "reservation-add":
            res = args["reservation"]
            if (command, res.get("hw-address")) in self.refuse:
                return self.refuse[(command, res.get("hw-address"))]
            if self._find(res["subnet-id"], res["hw-address"]):
                return {"result": 1, "text": "duplicate host"}
            self.hosts.append(copy.deepcopy(res))
            return {"result": 0, "text": "Host added."}
        if command == "reservation-del":
            found = self._find(args["subnet-id"], args["identifier"])
            if not found:
                return {"result": 3, "text": "Host not found."}
            self.hosts.remove(found)
            return {"result": 0, "text": "Host deleted."}
        return {"result": 2, "text": f"'{command}' command not supported."}


@pytest.fixture
def api_install(monkeypatch):
    """An install that reads Kea's reservations through Kea (no `[kea_db]` host) and a Kea with a hosts database holding H1 and H2."""
    monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
    kea = FakeKea(hosts=[H1, H2])
    monkeypatch.setattr(kea_svc, "kea_command", kea)
    monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: SERVER)
    host_set.drop()
    yield kea
    host_set.drop()


def _read(path):
    with gzip.open(path, "rt", encoding="utf-8") as f:
        return json.load(f)


def _bytes(path):
    with open(path, "rb") as f:
        return f.read()


class TestExportKind:
    def test_an_install_on_mysql_tables_writes_the_tables_export(self):
        assert kea_store.export_kind() == kea_store.EXPORT_TABLES

    def test_no_database_and_a_hosts_database_in_kea_is_the_api_export(self, api_install):
        assert kea_store.export_kind() == kea_store.EXPORT_API

    def test_no_database_and_none_in_kea_is_none(self, api_install):
        api_install.dhcp4 = {}
        host_set.drop()
        assert kea_store.export_kind() == kea_store.EXPORT_NONE

    def test_a_database_that_holds_no_reservations_asks_kea_too(self, api_install, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "db.example")
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", False)
        assert kea_store.export_kind() == kea_store.EXPORT_API

    def test_a_kea_that_does_not_answer_is_not_none(self, api_install, monkeypatch):
        monkeypatch.setattr(
            kea_svc, "kea_command", lambda *a, **k: {"result": 1, "transport": "timeout", "text": "timed out"}
        )
        host_set.drop()
        with pytest.raises(kea_store.StoreUnavailable):
            kea_store.export_kind()

    def test_the_ping_follows_either_half(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "db.example")
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", False)
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", True)
        assert kea_store.supports("database_ping") == (True, "")
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", False)
        ok, sentence = kea_store.supports("database_ping")
        assert ok is False and sentence.endswith("from Kea itself.")


class TestKeaApiExport:
    def test_the_file_holds_kea_own_objects_and_says_what_it_leaves_out(self, api_install, tmp_path):
        path = str(tmp_path / "x.json.gz")
        meta = dbexport.write_kea_api_export(path)
        body = _read(path)
        assert body["data"] == {"reservations": [H1, H2]}  # exactly what reservation-get-page returned, unread
        got = body["_meta"]
        assert got["database"] == "kea-api" and got["kea_api_version"] == 1 and got["tables"] == ["reservations"]
        assert got["row_counts"] == {"reservations": 2}
        assert got["kea"] == {"version": "3.0.5", "server": "kea-one"}
        assert any("configuration file" in line for line in got["not_included"])
        assert meta["row_counts"] == {"reservations": 2} and meta["uncompressed_bytes"] > 0

    def test_the_envelope_is_the_one_every_importer_reads(self, api_install, tmp_path):
        path = str(tmp_path / "x.json.gz")
        dbexport.write_kea_api_export(path)
        meta, data, err = dbexport.parse_import_file(_bytes(path))
        assert err is None and meta["database"] == "kea-api" and len(data["reservations"]) == 2

    @pytest.mark.skipif(os.name == "nt", reason="file modes")
    def test_it_is_private_from_the_start(self, api_install, tmp_path):
        path = str(tmp_path / "x.json.gz")
        dbexport.write_kea_api_export(path)
        assert os.stat(path).st_mode & 0o777 == 0o600

    def test_a_kea_that_stops_answering_leaves_no_file(self, api_install, tmp_path, monkeypatch):
        def dies(command, *a, **k):
            if command == "reservation-get-page":
                return {"result": 1, "transport": "timeout", "text": "timed out"}
            return api_install(command, *a, **k)

        monkeypatch.setattr(kea_svc, "kea_command", dies)
        final = str(tmp_path / "kea-scheduled.json.gz")
        with pytest.raises(kea_store.StoreUnavailable):
            dbexport.publish_backup(final, dbexport.write_kea_api_export)
        assert os.listdir(tmp_path) == []

    def test_a_kea_that_stops_answering_after_the_first_page_leaves_no_file_and_never_a_shorter_one(
        self, api_install, tmp_path, monkeypatch
    ):
        """(Q270, BS31 c; KEASTORE-020, reader E's mutation K020: `if out: return out` on a transport failure.) Kea serves the first page, then goes silent: the export that was being written
        is not published as the reservations of the pages read so far."""
        pages = []

        def dies_on_the_second_page(command, service="dhcp4", arguments=None, *a, **k):
            if command == "reservation-get-page":
                pages.append(dict(arguments or {}))
                if "from" not in (arguments or {}):
                    return {
                        "result": 0,
                        "arguments": {"hosts": [H1], "count": 1, "next": {"from": 1, "source-index": 1}},
                    }
                return {"result": 1, "transport": "timeout", "text": "timed out"}
            return api_install(command, service, arguments, *a, **k)

        monkeypatch.setattr(kea_svc, "kea_command", dies_on_the_second_page)
        final = str(tmp_path / "kea-scheduled.json.gz")
        with pytest.raises(kea_store.StoreUnavailable):
            dbexport.publish_backup(final, dbexport.write_kea_api_export)
        assert len(pages) == 2, "the first page was read and the second was asked for"
        assert os.listdir(tmp_path) == []
        with pytest.raises(kea_store.StoreUnavailable):
            host_set.database_hosts_from_kea()

    def test_a_malformed_kea_object_in_the_file_is_refused_by_the_envelope(self):
        bad = json.dumps(
            {"data": {"reservations": [1]}, "_meta": {"database": "kea-api", "kea": {"version": 3}}}
        ).encode()
        assert dbexport.parse_import_file(bad)[2] is not None


class TestTablesExportIsUnchanged:
    def test_the_record_of_an_install_on_mysql_tables(self, tmp_path):
        path = str(tmp_path / "x.json.gz")
        dbexport.write_kea_export(path)
        meta = _read(path)["_meta"]
        assert meta["database"] == "kea" and meta["group"] == dbexport.KEA_BACKUP_GROUP
        assert set(meta) == {
            "jen_export_version",
            "jen_app_version",
            "database",
            "exported_at",
            "tables",
            "group",
            "row_counts",
            "format",
            "binary_columns",
        }
        assert "kea_api_version" not in meta and "not_included" not in meta

    def test_the_backup_part_there_is_the_tables_export(self, tmp_path):
        path = str(tmp_path / "x.json.gz")
        assert dbexport.write_kea_backup(path)["database"] == "kea"


class TestBackupPart:
    def test_an_api_install_writes_the_api_export(self, api_install, tmp_path):
        path = str(tmp_path / "x.json.gz")
        assert dbexport.write_kea_backup(path)["database"] == "kea-api"

    def test_a_file_only_kea_is_not_applicable_and_writes_nothing(self, api_install, tmp_path):
        api_install.dhcp4 = {}
        host_set.drop()
        final = str(tmp_path / "x.json.gz")
        with pytest.raises(dbexport.KeaExportNotApplicable) as caught:
            dbexport.publish_backup(final, dbexport.write_kea_backup)
        assert caught.value.public == kea_store.EXPORT_NONE_SENTENCE
        assert os.listdir(tmp_path) == []

    def test_the_schedule_skips_the_kea_part_with_one_line_and_no_error(
        self, api_install, tmp_path, monkeypatch, caplog
    ):
        api_install.dhcp4 = {}
        host_set.drop()
        monkeypatch.setattr(dbexport, "BACKUP_DIR", str(tmp_path))
        monkeypatch.setattr(dbexport, "get_schedule", lambda: {"include_jen": 0, "include_kea": 1, "keep_count": 3})
        said = {}
        import jen.models.db as models_db

        real = models_db.jen_db

        class Spy:
            def __init__(self):
                self.cm = real()

            def __enter__(self):
                db = self.cm.__enter__()
                inner = db.cursor

                def cursor(*a, **k):
                    cur = inner(*a, **k)
                    run = cur.execute

                    def execute(sql, params=None):
                        if "last_status" in sql:
                            said["status"] = params[0]
                        return run(sql, params)

                    cur.execute = execute
                    return cur

                db.cursor = cursor
                return db

            def __exit__(self, *a):
                return self.cm.__exit__(*a)

        monkeypatch.setattr(models_db, "jen_db", Spy)
        with caplog.at_level("INFO"):
            dbexport.run_scheduled_backup()
        assert os.listdir(tmp_path) == []
        assert "skipped" in said["status"] and "FAILED" not in said["status"]
        assert said["status"].count(kea_store.EXPORT_NONE_SENTENCE) == 1
        assert sum("the Kea part was skipped" in r.getMessage() for r in caplog.records) == 1

    def test_the_manual_backup_says_it_as_information(self, api_install, logged_in_client, tmp_path, monkeypatch):
        api_install.dhcp4 = {}
        host_set.drop()
        monkeypatch.setattr(dbexport, "BACKUP_DIR", str(tmp_path))
        page = logged_in_client.post("/database/backup/now", data={"include": ["kea"]}, follow_redirects=True)
        assert page.status_code == 200 and kea_store.EXPORT_NONE_SENTENCE in html.unescape(page.get_data(as_text=True))
        assert [n for n in os.listdir(tmp_path) if n.endswith(".json.gz")] == []


def _file(reservations, **meta):
    base = {
        "database": "kea-api",
        "kea_api_version": 1,
        "tables": ["reservations"],
        "row_counts": {"reservations": len(reservations)},
    }
    base.update(meta)
    return gzip.compress(json.dumps({"data": {"reservations": reservations}, "_meta": base}).encode())


class TestRestoreOfKeaApi:
    def test_each_host_is_a_reservation_add_and_the_summary_counts_them(self, api_install):
        api_install.hosts = []
        lines = dbexport.import_kea_api(_file([H1, H2]))
        assert api_install.names("reservation-add") == ["reservation-add"] * 2
        assert api_install.hosts == [H1, H2]
        assert dbexport.import_status(lines) == "ok" and "2 added, 0 skipped, 0 failed" in lines[0]

    def test_a_host_kea_has_is_skipped_not_failed(self, api_install):
        api_install.hosts = [H1]
        lines = dbexport.import_kea_api(_file([H1, H2]))
        assert "1 added, 1 skipped, 0 failed" in lines[0] and dbexport.import_status(lines) == "ok"
        assert api_install.names("reservation-add") == ["reservation-add"]  # only the one Kea lacked

    def test_the_outcome_is_failed_when_any_row_failed_and_the_others_are_still_added(self, api_install):
        api_install.hosts = []
        api_install.refuse[("reservation-add", H1["hw-address"])] = {"result": 1, "text": "address 10.0.0.5 is outside"}
        lines = dbexport.import_kea_api(_file([H1, H2]))
        assert dbexport.import_status(lines) == "partial"
        assert lines[0].startswith(dbexport.ERR_MARK) and "1 added, 0 skipped, 1 failed" in lines[0]
        assert any("reservation 1: address 10.0.0.5 is outside" in line for line in lines[1:])
        assert api_install.hosts == [H2]

    def test_only_the_first_failures_are_named(self, api_install):
        api_install.hosts = []
        rows = [{"subnet-id": 1, "hw-address": f"aa:bb:cc:dd:ee:{i:02x}"} for i in range(1, 15)]
        for r in rows:
            api_install.refuse[("reservation-add", r["hw-address"])] = {"result": 1, "text": "no"}
        lines = dbexport.import_kea_api(_file(rows))
        assert len(lines) == 1 + dbexport.KEA_API_FAILURES_SHOWN + 1 and "4 more reservations failed" in lines[-1]

    def test_a_row_that_is_not_a_reservation_fails_without_asking_kea(self, api_install):
        before = len(api_install.calls)
        lines = dbexport.import_kea_api(_file([{"hostname": "x"}]))
        assert "1 failed" in lines[0] and api_install.names("reservation-add") == []
        assert all(name in ("config-get", "version-get") for name, _a in api_install.calls[before:])

    def test_the_host_id_of_kea_is_not_sent_back(self, api_install):
        api_install.hosts = []
        dbexport.import_kea_api(_file([dict(H1, **{"host-id": 9})]))
        sent = [a for c, a in api_install.calls if c == "reservation-add"][0]["reservation"]
        assert "host-id" not in sent

    def test_overwrite_replaces_and_puts_the_original_back_when_the_add_is_refused(self, api_install):
        api_install.hosts = [dict(H1, hostname="old")]
        lines = dbexport.import_kea_api(_file([H1]), duplicate_mode="overwrite")
        assert api_install.hosts == [H1] and "1 added" in lines[0]
        api_install.hosts = [dict(H1, hostname="old")]
        api_install.refuse[("reservation-add", H1["hw-address"])] = {"result": 1, "text": "refused"}
        # the refusal is for the file's host; the put-back is the same call, so the fake refuses it too
        lines = dbexport.import_kea_api(_file([H1]), duplicate_mode="overwrite")
        assert dbexport.import_status(lines) == "partial"
        assert "could not be put back" in "".join(lines)

    def test_an_install_that_reads_mysql_tables_refuses_it_with_a_sentence(self):
        with pytest.raises(dbexport.StoreMismatch) as caught:
            dbexport.import_kea_api(_file([H1]))
        assert caught.value.public == dbexport.API_FILE_ON_SQL

    def test_a_kea_with_no_hosts_database_refuses_it_with_a_sentence(self, api_install):
        api_install.dhcp4 = {}
        host_set.drop()
        with pytest.raises(dbexport.StoreMismatch) as caught:
            dbexport.import_kea_api(_file([H1]))
        assert caught.value.public == dbexport.API_FILE_NO_DATABASE and api_install.names("reservation-add") == []

    def test_a_raw_table_file_on_an_api_install_is_refused_with_its_sentence(self, api_install):
        raw = gzip.compress(
            json.dumps({"data": {"hosts": []}, "_meta": {"database": "kea", "tables": ["hosts"]}}).encode()
        )
        with pytest.raises(dbexport.StoreMismatch) as caught:
            dbexport.import_kea(raw)
        assert caught.value.public == (
            "This file holds Kea's MySQL tables. This install has no account on Kea's database: restore it with "
            "Kea's own tools, or give Jen the database under Settings."
        )

    def test_a_newer_version_of_the_file_is_refused(self, api_install):
        with pytest.raises(dbexport.StoreMismatch):
            dbexport.import_kea_api(_file([H1], kea_api_version=2))

    def test_the_confirm_route_restores_through_kea(self, api_install, logged_in_client):
        api_install.hosts = []
        import base64

        os.makedirs(extensions.CONTENT_TMP_DIR, exist_ok=True)
        path = os.path.join(extensions.CONTENT_TMP_DIR, "jen_import_q269x.json.gz")
        with open(path, "wb") as f:
            f.write(_file([H1, H2]))
        page = logged_in_client.post(
            "/database/import/confirm",
            data={"tmp_path": base64.b64encode(path.encode()).decode(), "duplicate_mode": "skip"},
            follow_redirects=True,
        )
        text = html.unescape(page.get_data(as_text=True))
        assert page.status_code == 200 and "2 added" in text

    def test_inspect_refuses_a_kea_api_file_on_mysql_tables_before_the_confirmation_page(self, logged_in_client):
        import io

        page = logged_in_client.post(
            "/database/import/inspect",
            data={"file": (io.BytesIO(_file([H1])), "x.json.gz")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        assert page.status_code == 200 and "restore a file made by this install" in html.unescape(
            page.get_data(as_text=True)
        )


class TestSqlOnlyFeatures:
    def test_the_tables_export_refuses_where_jen_has_no_account(self, api_install, tmp_path):
        with pytest.raises(kea_store.StoreUnavailable) as caught:
            dbexport.write_kea_export(str(tmp_path / "x.json.gz"))
        assert "MySQL database that Jen reads" in caught.value.sentence

    def test_the_lease_table_is_not_exported_where_leases_are_read_from_kea(self, monkeypatch, tmp_path):
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", False)
        with pytest.raises(kea_store.StoreUnavailable) as caught:
            dbexport.write_kea_export(str(tmp_path / "x.json.gz"), tables=["hosts", "lease4"])
        assert "lease table" in caught.value.sentence

    def test_migration_is_refused_before_anything_is_opened(self, api_install, monkeypatch):
        monkeypatch.setattr(dbexport, "_direct_kea_conn", lambda: pytest.fail("the database was opened"))
        with pytest.raises(dbexport.MigrationRefused) as caught:
            dbexport.migrate_kea("h", "3306", "u", "p", "d")
        assert "Migrating Kea's database" in str(caught.value) and "Nothing was changed." in str(caught.value)

    def test_the_migration_route_answers_with_the_sentence(self, api_install, logged_in_client):
        reply = logged_in_client.post(
            "/database/migrate/run", data={"which": "kea", "host": "h", "user": "u", "database": "d"}
        )
        body = html.unescape(reply.get_data(as_text=True))
        assert reply.status_code == 200 and "event: error" in body and "Migrating Kea's database" in body

    def test_the_migration_page_disables_the_kea_card_with_the_sentence(self, api_install, logged_in_client):
        body = html.unescape(logged_in_client.get("/settings/databases/migrate").get_data(as_text=True))
        assert 'id="radio-kea"' in body and "disabled" in body.split('id="radio-kea"')[1].split(">")[0]
        assert "Migrating Kea's database needs Kea's MySQL database" in body

    def test_the_identifier_page_says_why_and_runs_nothing(self, api_install, logged_in_client):
        reply = logged_in_client.get("/database/kea-identifiers")
        assert reply.status_code == 200
        assert "The repair of reservation identifiers needs Kea's MySQL database" in html.unescape(
            reply.get_data(as_text=True)
        )

    def test_the_repair_post_is_refused_with_the_sentence(self, api_install, logged_in_client):
        reply = logged_in_client.post("/database/kea-identifiers/repair", data={"host_id": "1"}, follow_redirects=True)
        assert reply.status_code == 200
        assert "The repair of reservation identifiers needs Kea's MySQL database" in html.unescape(
            reply.get_data(as_text=True)
        )

    def test_the_export_page_says_it_in_one_sentence_where_kea_keeps_them_in_its_file(
        self, api_install, logged_in_client
    ):
        api_install.dhcp4 = {}
        host_set.drop()
        body = logged_in_client.get("/settings/databases?tab=export").get_data(as_text=True)
        assert kea_store.EXPORT_NONE_SENTENCE.replace("'", "&#39;") in body
        assert 'name="tables" value="hosts"' not in body
        again = logged_in_client.post("/database/export/kea", data={"tables": ["hosts"]}, follow_redirects=True)
        assert again.status_code == 200 and "application/gzip" not in again.content_type

    def test_the_export_page_offers_the_api_export_where_kea_has_a_database(self, api_install, logged_in_client):
        body = logged_in_client.get("/settings/databases?tab=export").get_data(as_text=True)
        assert "hosts database, asked of Kea itself" in body and 'name="tables" value="hosts"' not in body
        reply = logged_in_client.post("/database/export/kea", data={})
        assert reply.status_code == 200 and reply.content_type == "application/gzip"
        assert "kea-api-export-" in reply.headers["Content-Disposition"]
        meta = json.loads(gzip.decompress(reply.data))["_meta"]
        assert meta["database"] == "kea-api"

    @staticmethod
    def _only_these_checks(monkeypatch):
        from jen.services import health

        monkeypatch.setattr(health, "_CHECKS", [health._db_kea, health._kea_identifiers, health._db_jen])
        monkeypatch.setattr(health, "CHECK_IDS", ["db_kea", "kea_identifiers", "db_jen"])
        monkeypatch.setattr(health, "_build_ctx", lambda c: {"unrestricted": True})
        return health

    def test_health_has_no_row_for_a_check_that_cannot_apply(self, api_install, monkeypatch):
        health = self._only_these_checks(monkeypatch)
        assert health._db_kea({}) is None and health._kea_identifiers({"unrestricted": True}) is None
        assert [c.id for c in health.run_checks({})] == ["db_jen"]

    def test_health_keeps_both_rows_on_an_install_with_the_tables(self, monkeypatch):
        health = self._only_these_checks(monkeypatch)
        assert [c.id for c in health.run_checks({})] == ["db_kea", "kea_identifiers", "db_jen"]


class TestStarterConfig:
    SUBNETS = {1: {"name": "lan", "cidr": "10.0.0.0/24"}}

    def _db(self, host):
        return {"host": host, "user": "kea" if host else "", "password": "pw", "name": "kea" if host else ""}

    def test_no_host_is_a_lease_file_and_the_three_hooks_by_bare_name(self):
        from jen.services.kea_authoring import build_new_kea_config

        cfg = build_new_kea_config("dhcp4", ["eth0"], self._db(""), "/run/kea/s", self.SUBNETS)["Dhcp4"]
        assert cfg["lease-database"] == {"type": "memfile", "persist": True, "lfc-interval": 3600}
        assert "hosts-database" not in cfg
        assert [h["library"] for h in cfg["hooks-libraries"]] == [
            "libdhcp_lease_cmds.so",
            "libdhcp_host_cmds.so",
            "libdhcp_stat_cmds.so",
        ]

    def test_a_blank_with_spaces_is_no_host_and_v6_too(self):
        from jen.services.kea_authoring import build_new_kea_config

        cfg = build_new_kea_config("dhcp6", ["eth0"], self._db("  "), "/run/kea/s", {})["Dhcp6"]
        assert cfg["lease-database"]["type"] == "memfile" and "password" not in cfg["lease-database"]

    def test_with_a_host_it_is_what_it_always_was(self):
        from jen.services.kea_authoring import build_new_kea_config

        cfg = build_new_kea_config(
            "dhcp4", ["eth0"], self._db("db.example"), "/run/kea/s", self.SUBNETS, hooks_dir="/usr/lib/kea/hooks"
        )
        assert cfg["Dhcp4"]["lease-database"] == {
            "type": "mysql",
            "host": "db.example",
            "user": "kea",
            "password": "pw",
            "name": "kea",
        }
        assert cfg["Dhcp4"]["hooks-libraries"] == [
            {"library": os.path.join("/usr/lib/kea/hooks", "libdhcp_host_cmds.so")},
            {"library": os.path.join("/usr/lib/kea/hooks", "libdhcp_lease_cmds.so")},
            {
                "library": "libdhcp_mysql.so"
            },  # (Q270, BS5) Kea 3.0 and later load the MySQL backend as a hook: without it the daemon never started
        ]
        assert "hosts-database" not in cfg["Dhcp4"]

    def test_the_form_accepts_no_database_and_refuses_half_of_one(self, logged_in_client):
        from jen.routes.settings import authoring

        base = {"interfaces": "eth0", "control_socket": "/run/kea/s", "subnets": "1 = lan, 10.0.0.0/24"}
        common, _subnets, error = authoring._author_kea_common("dhcp4", base)
        assert error is None and common["lease_db"]["host"] == ""
        _c, _s, error = authoring._author_kea_common("dhcp4", dict(base, db_host="db.example"))
        assert error == "Database host, username, and name are required."

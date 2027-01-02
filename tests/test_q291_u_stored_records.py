# ruff: noqa: F811 - the fixtures are imported from the API tests and asked for by name
"""tests/test_q291_u_stored_records.py - (Q291, reader A6, row A6-9) the restored and the exported layer of the three records Q291 stores.

`kea_unreported_vouch:<id>:<service>` (its fields `pid`, `commit`, `started`, `stat`), `kea_reload_loaded:<id>:<service>`, and `commit` in the Kea host's record of an investigation
session. The live, persisted and derived layers have their tests in `tests/test_q291_o_witness.py` and `tests/test_kea_helper_investigation.py`; the registry (CFG-004, CFG-017, INV-016)
names one for each layer.

Restored: Jen's settings table comes back from a backup and says what was true when the backup was made. Here the table is a dict and the readers and writers are the REAL ones, so "the
backup" is a copy of that dict, put back later; the daemon is the one that HOLDS bytes it does not show, so "a value was erased" is observed.
"""

import copy
import json

import pytest

from jen.services import dbexport, support_bundle
from jen.services import kea_api_config as api
from tests import test_q291_o_witness as witness
from tests.test_kea_api_config import (  # noqa: F401  (fixtures)
    SID,
    fake,
    file_proof_follows_the_read,
    probes,
    refusal,
    server,
    store,
)
from tests.test_q290_o_witness import BYTES, NOBODY, jen_changes, kea  # noqa: F401  (the fixture `kea`)
from tests.test_q291_o_witness import another_program_sets_at_once, signed_now

VOUCH, LOADED = f"kea_unreported_vouch:{SID}:dhcp4", f"kea_reload_loaded:{SID}:dhcp4"
#: the module's own readers and writers, taken before any fixture puts a stand-in in their place
REAL = {n: getattr(api, n) for n in ("stored_vouch", "_store_vouch", "_forget_vouch", "stored_loaded", "_store_loaded")}


@pytest.fixture
def table(kea, monkeypatch):
    from jen.models import user

    rows = {}
    monkeypatch.setattr(user, "get_global_setting", lambda key, default=None: rows.get(key, default))
    monkeypatch.setattr(user, "set_global_setting", lambda key, value: rows.__setitem__(key, value) or True)
    for name, function in REAL.items():
        monkeypatch.setattr(api, name, function)
    return rows


def another_program_later(kea):
    """Forty seconds on, another program gives the daemon bytes for the option: another commit by every number, and nothing Kea shows is another."""
    kea.host["clock"].tick(45)
    another_program_sets_at_once(kea, seconds=40)


def test_the_keys_are_the_ones_the_registry_names():
    assert (api.vouch_key(SID, "dhcp4"), api.LOADED_KEY.format(SID, "dhcp4")) == (VOUCH, LOADED)


class TestASettingsTableFromABackup:
    @pytest.mark.parametrize("since", ["another-program", "nothing"])
    @pytest.mark.parametrize("way", ["set", "reload"])
    def test_the_vouch_of_a_commit_the_daemon_no_longer_has_is_not_believed(self, kea, server, table, way, since):
        """`nothing` is the control: a backup put back while the daemon is still on that commit is right, and is believed."""
        assert jen_changes(server, kea) == ""
        if way == "reload":
            kea.truth.reload()
            assert api.note_the_reload(server, "dhcp4", signed_now(kea)) is True
        backup = copy.deepcopy(table)
        assert json.loads(backup[VOUCH])["way"] == way
        if since == "another-program":
            another_program_later(kea)
            assert jen_changes(server, kea).startswith(NOBODY)
            table.clear()
            table.update(backup)
            assert jen_changes(server, kea).startswith(NOBODY)
            assert kea.truth.hidden == BYTES and kea.truth.erased == 0
            assert not table[VOUCH], "and the restored record is taken away"
        else:
            table.clear()
            table.update(backup)
            assert jen_changes(server, kea) == ""

    @pytest.mark.parametrize("since", ["another-commit", "an-edit-by-hand", "nothing"])
    def test_the_file_record_of_an_earlier_reload_is_not_believed(self, kea, server, table, since):
        assert jen_changes(server, kea) == ""
        kea.truth.reload()
        assert api.note_the_reload(server, "dhcp4", signed_now(kea)) is True
        backup = copy.deepcopy(table)
        assert set(json.loads(backup[LOADED])) == {"sha256", "pid", "commit", "started", "at"}
        if since == "another-commit":
            another_program_later(kea)
        elif since == "an-edit-by-hand":
            kea.truth.hand_edit(BYTES)
        table.clear()
        table.update(backup)
        _cfg, sha, times = api._host.read_config_proof(server, "dhcp4", capture=False)
        assert api._reloaded(SID, "dhcp4", sha, times) is (since == "nothing")

    @pytest.mark.parametrize("since", ["another-commit", "an-edit-by-hand", "nothing"])
    def test_the_file_record_of_a_file_put_back_is_not_believed(self, kea, server, table, monkeypatch, since):
        """The second occasion of the same record (E20): a turn-on of logging did not take, and Jen put Kea's file back."""
        assert witness.asked(server) == ""
        turn_on = witness.TestATurnOnThatDidNotTakeLeavesNoLock()
        before = turn_on.proved(server, monkeypatch)
        turn_on.written_and_put_back(kea)
        assert LOADED not in table and api.note_the_put_back(server, "dhcp4", before) is True
        backup = copy.deepcopy(table)
        assert set(json.loads(backup[LOADED])) == {"sha256", "pid", "commit", "started", "at"}
        if since == "another-commit":
            another_program_later(kea)
        elif since == "an-edit-by-hand":
            kea.truth.hand_edit(BYTES)
        table.clear()
        table.update(backup)
        _cfg, sha, times = api._host.read_config_proof(server, "dhcp4", capture=False)
        assert api._reloaded(SID, "dhcp4", sha, times) is (since == "nothing")

    def test_a_backup_made_before_the_records_existed_leaves_nobody_knowing(self, kea, server, table):
        assert jen_changes(server, kea) == ""
        another_program_later(kea)
        table.clear()
        assert api.stored_vouch(SID) is None and api.stored_loaded(SID) is None
        assert jen_changes(server, kea).startswith(NOBODY) and kea.truth.erased == 0

    @pytest.mark.parametrize("by", ["both", "the commit alone", "the statistic alone"])
    def test_the_kea_hosts_own_record_put_back_from_that_hosts_backup(self, kea, server, table, monkeypatch, by):
        """`commit` lives in the Kea host's state file and is in no backup of Jen. Where the HOST's backup brings an old one back, Jen's sweep hands it over, and it names nothing now.
        Two things say so, and each is enough: Kea's numbers of the commit, and the time of the statistic the record names."""
        assert jen_changes(server, kea) == ""
        kea.truth.reload()
        old = signed_now(kea)
        another_program_later(kea)
        if by == "the commit alone":
            old = {**old, "stat": signed_now(kea)["stat"]}
        elif by == "the statistic alone":
            real = api._same_commit
            monkeypatch.setattr(api, "_same_commit", lambda *_a: True)
        assert api.note_the_reload(server, "dhcp4", old) is False
        if by == "the statistic alone":
            monkeypatch.setattr(api, "_same_commit", real)
        assert LOADED not in table and json.loads(table[VOUCH])["way"] == "set"
        assert jen_changes(server, kea).startswith(NOBODY) and kea.truth.erased == 0


class TestWhereTheSettingsTableGoes:
    def test_the_backup_carries_the_whole_table(self):
        """The export and the backup name the table and no key of it, so the records go with it as they are: digests, Kea's own numbers and times."""
        assert "settings" in dbexport.JEN_TABLES

    def test_the_records_hold_no_value_of_a_configuration(self, kea, server, table):
        assert jen_changes(server, kea) == ""
        kea.truth.reload()
        assert api.note_the_reload(server, "dhcp4", signed_now(kea)) is True
        record = json.loads(table[VOUCH])
        assert set(record) <= {"digest", "committed", "way", "at", "sent", "pid", "commit", "started", "stat"}
        assert {"pid", "commit", "stat"} <= set(record) and set(record["stat"]) == {"name", "time"}
        assert BYTES not in json.dumps(table)

    def test_the_support_bundle_carries_the_verdict_and_not_the_records(self, monkeypatch, table):
        """`servers.json` says whether the write path is open and why not; which commit of Kea's Jen vouches for is not in the bundle."""
        from jen import extensions
        from jen.services import kea_host, kea_tls

        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": SID, "name": "kea-a", "config_transport": "api"}])
        monkeypatch.setattr(kea_host, "helper_status", dict)
        monkeypatch.setattr(kea_tls, "issued_server_copies", list)
        table[VOUCH] = json.dumps({"digest": "SENTINEL_DIGEST", "way": "set", "pid": 1, "commit": 777123})
        table[LOADED] = json.dumps({"sha256": "SENTINEL_SHA", "pid": 1, "commit": 777123, "started": 5})
        rows = support_bundle._collect_servers()
        assert rows[0]["write_mode"] == "Live API" and "transport_blocked" in rows[0]
        text = json.dumps(rows, default=str)
        assert not [s for s in ("SENTINEL_DIGEST", "SENTINEL_SHA", "777123") if s in text]

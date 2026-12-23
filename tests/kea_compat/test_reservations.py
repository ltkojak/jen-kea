"""tests/kea_compat/test_reservations.py - Q268: Jen's reading and writing of reservations kept in Kea's CONFIGURATION FILE, against a real kea-dhcp4.

Three kinds of row, in two steps of kea-compat.yml:

  READ-ONLY (step "Run the compatibility suite", marker kea_compat): `host_set.rows_of_config` over the real `config-get` equals the reservations the
  job's own configuration file holds (`kea_config.FILE_RESERVATIONS`, written by `python -m tests.kea_compat.kea_config`: one by hardware address
  with a DNS option, one by client identifier), and `host_set.config_part` says the daemon names a hosts database.

  WRITES (step "Reservations in the configuration file", marker kea_write): `host_writes.config_add`, `config_replace` and `config_delete` through
  Jen's own change set (`kea_changeset.apply_change`) against the daemon, each followed by a `config-get` that shows it and a read of the FILE that
  holds it (the change set's `config-write`). ORDERED: the module recreates the daemon ONCE with /etc/kea read-write (test_config_write.py's recipe)
  and its last row puts the original file back, byte for byte.

  WHAT REAL KEA ANSWERS (same step): `reservation-get-page` with `operation-target: database` on a daemon whose configuration names NO hosts database
  (the running configuration is changed with `config-set`, never written, and put back). The answer is RECORDED per version; the only assertion is that
  Jen's `host_set.database_rows_from_kea` is not called when `config_part().has_database` is false. A daemon without the `host_cmds` hook is a skip.

Facts go to $KEA_COMPAT_RESERVATIONS_OUT. Every test skips unless KEA_COMPAT_URL is set. A row that fails on a version is NOT fixed here: the assertion
stays and the facts keep the daemon's answer. NOTHING HERE HAS MET A REAL KEA YET: it was written against the stand-ins and the existing rows of
test_config_write.py, and its first run is the workflow's.
"""

import copy
import hashlib
import json
import os

import pytest

from jen import extensions
from jen.services import kea as __kea
from jen.services import kea_changeset as __cs
from jen.services.kea_store import facts as __store_facts
from jen.services.kea_store import host_set, host_writes
from tests.kea_compat import kea_config
from tests.kea_compat import test_binary_facts as __binary
from tests.kea_compat import test_config_write as __cw
from tests.kea_compat import test_log_levels as __levels
from tests.kea_compat import test_real_kea as __real

OUT = os.environ.get("KEA_COMPAT_RESERVATIONS_OUT", "")
CONF_DIR = os.environ.get("KEA_COMPAT_CONF_DIR", "")
CONF_PATH = os.path.join(CONF_DIR, "kea-dhcp4.conf") if CONF_DIR else ""

#: What the three writes add: a hardware address with a DNS option, a client identifier, and (its own row) a global reservation.
ADDED = {
    "hw-address": "aa:bb:cc:99:00:11",
    "ip-address": "10.99.0.60",
    "hostname": "compat-added",
    "option-data": [{"name": "domain-name-servers", "data": "10.99.0.3"}],
}
ADDED_CID = {"client-id": "01:aa:bb:cc:99:00:12", "ip-address": "10.99.0.61", "hostname": "compat-added-cid"}
ADDED_GLOBAL = {"hw-address": "aa:bb:cc:99:00:13", "ip-address": "10.99.0.62", "hostname": "compat-global"}

_STATE = {}


class _Facts(dict):
    """A dict that writes itself to $KEA_COMPAT_RESERVATIONS_OUT on every assignment."""

    def __setitem__(self, key, value):
        super().__setitem__(key, value)
        if OUT:
            with open(OUT, "w") as fh:
                json.dump(dict(self), fh, indent=2, default=str)


@pytest.fixture(scope="module")
def facts():
    return _Facts()


def _server():
    return {**__cw._compat_server(), "config_transport": "api"}


def _config_rows():
    """The reservations of the daemon's RUNNING configuration, read through the product's own reader: `(subnet, hex, hostname)` sorted."""
    dhcp4 = __cw._get()["Dhcp4"]
    return sorted((row["subnet_id"], row["mac_hex"], row["hostname"]) for row in host_set.rows_of_config(dhcp4))


def _file_rows():
    """The same from the FILE the daemon holds (read as the daemon sees it)."""
    return sorted(
        (row["subnet_id"], row["mac_hex"], row["hostname"]) for row in host_set.rows_of_config(__cw._file()["Dhcp4"])
    )


def _the_file_rows_of_the_job():
    return sorted(
        (row["subnet_id"], row["mac_hex"], row["hostname"])
        for row in host_set.rows_of_config(kea_config.build(reservations=True)["Dhcp4"])
    )


# ── read-only rows ───────────────────────────────────────────────────────────────────────────────────────────────────


@pytest.mark.kea_compat
def test_01_rows_of_config_over_the_real_config_get_are_the_reservations_of_the_file():
    expected = _the_file_rows_of_the_job()
    assert expected == [(1, "01AABBCC990002", "compat-file-cid"), (1, "AABBCC990001", "compat-file-hw")]
    reply = __real._ok(__kea.kea_command("config-get"))
    rows = host_set.rows_of_config(reply["arguments"]["Dhcp4"])
    got = sorted((row["subnet_id"], row["mac_hex"], row["hostname"]) for row in rows)
    assert got == expected, f"the daemon's configuration is not the job's file: {got}"
    by_hw = next(row for row in rows if row["id_type"] == 0)
    assert by_hw["ip"] == "10.99.0.50" and by_hw["dns_override"] == "10.99.0.2"
    assert by_hw["key"] == "1~hw-address~aabbcc990001"
    by_cid = next(row for row in rows if row["id_type"] == 3)
    assert by_cid["key"] == "1~client-id~01aabbcc990002" and by_cid["ip"] == "10.99.0.51"
    assert {row["source"] for row in rows} == {"config"}


@pytest.mark.kea_compat
def test_02_config_part_over_the_real_daemon(monkeypatch):
    monkeypatch.setattr(__kea, "get_active_kea_server", lambda: __cw._compat_server())
    host_set.drop()
    try:
        part = host_set.config_part(fresh=True)
        assert len(part.rows) == 2
        assert part.has_database is True, "the job's daemon names a hosts database"
        found = __store_facts.ask(__cw._compat_server())
        # (Q269, R35) the leg's own database: the MySQL legs name `mysql`, the PostgreSQL legs `postgresql` (`kea_config.build` reads KEA_COMPAT_DB_KIND)
        assert found is not None and kea_config.db_type() in found.hosts and __store_facts.HOST_HOOK in found.hooks
    finally:
        host_set.drop()


@pytest.mark.kea_compat
def test_03_a_reservation_in_the_hosts_database_is_added_read_and_deleted_through_kea(monkeypatch, facts):
    """(Q269, R35) The same row on every leg: whatever database Kea keeps its reservations in (MySQL, PostgreSQL), Jen writes with `reservation-add` and
    `reservation-del` and reads with `reservation-get-page`, with no driver of its own: the row appears with source `database` and is gone after the delete."""
    monkeypatch.setattr(__kea, "get_active_kea_server", lambda: __cw._compat_server())
    host_set.drop()
    reservation = {
        "subnet-id": 1,
        "hw-address": "aa:bb:cc:99:00:31",
        "ip-address": "10.99.0.80",
        "hostname": "compat-db-row",
    }
    try:
        added = host_writes.kea_add(dict(reservation))
        if added.get("result") == 2:
            pytest.skip("the host_cmds hook is not loaded in this image: " + (added.get("text") or "")[:120])
        facts["database_add"] = {"result": added.get("result"), "text": (added.get("text") or "")[:200]}
        assert added.get("result") == 0, added
        found = [row for row in host_set.read(fresh=True).rows if row["hostname"] == "compat-db-row"]
        assert [(row["source"], row["ip"], row["mac_hex"]) for row in found] == [
            ("database", "10.99.0.80", "AABBCC990031")
        ]
        assert host_writes.kea_get(1, "hw-address", "aa:bb:cc:99:00:31").get("result") == 0
    finally:
        gone = host_writes.kea_delete(1, "hw-address", "aa:bb:cc:99:00:31")
        facts["database_delete"] = {"result": gone.get("result")}
        host_set.drop()
    assert gone.get("result") == 0
    assert not [row for row in host_set.read(fresh=True).rows if row["hostname"] == "compat-db-row"]
    host_set.drop()


# ── the writing rows ─────────────────────────────────────────────────────────────────────────────────────────────────


@pytest.fixture(scope="module")
def writable(facts):
    """The directory read-write for this module, the daemon recreated once on the file as it stands, and (after the last row) the original file back."""
    with open(CONF_PATH, "rb") as fh:
        _STATE["bytes"] = fh.read()
    _STATE["dir_mode"] = os.stat(CONF_DIR).st_mode & 0o777
    __cw._STATE["bytes"] = _STATE["bytes"]
    __cw._STATE["dir_mode"] = _STATE["dir_mode"]
    facts["original_file_sha256"] = hashlib.sha256(_STATE["bytes"]).hexdigest()
    __levels._restart("INFO", None, writable=True, write_config=False)
    facts["daemon_runs_as"] = __binary._daemon_run_as()
    _STATE["original"] = copy.deepcopy(__cw._get())
    yield
    __cw._put_the_original_file_back()


@pytest.fixture
def jen(monkeypatch, writable):
    """The product's change set against the real daemon. The compat job has no Jen database: the revision store and the stored probe are the unit
    tests' in-memory stand-ins, and the investigation questions answer "nothing owed" (`test_config_write._jens_modules`)."""
    from tests import _kea_api_world as world

    world.install_store(monkeypatch)
    world.install_probes(monkeypatch)
    world.install_wait(monkeypatch)
    monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal", lambda server, cfg: "")
    monkeypatch.setattr(
        "jen.services.investigation_logging.file_write_refusal_for", lambda server, cfg, service="dhcp4": ""
    )
    monkeypatch.setattr("jen.services.investigation_logging.restore_window", lambda server, now=None: "")
    monkeypatch.setattr(__cs, "record_outcome", lambda *a, **k: None)
    server = _server()
    monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
    monkeypatch.setattr(__kea, "get_active_kea_server", lambda: server)
    host_set.drop()
    yield server
    host_set.drop()


def _row_of(hostname):
    return next(row for row in host_set.config_part(fresh=True).rows if row["hostname"] == hostname)


@pytest.mark.kea_write
def test_10_config_add_is_one_change_set_and_the_daemon_and_the_file_have_both(jen, facts):
    before = _config_rows()
    applied, lines, code = host_writes.config_add(
        [(1, copy.deepcopy(ADDED)), (1, copy.deepcopy(ADDED_CID))], "compat: add two"
    )
    facts["config_add"] = {"applied": applied, "code": code, "lines": [text for _kind, text in lines][:6]}
    assert applied and code == "ok", lines
    live, filed = _config_rows(), _file_rows()
    facts["config_add_live_rows"] = live
    assert live == sorted(before + [(1, "AABBCC990011", "compat-added"), (1, "01AABBCC990012", "compat-added-cid")])
    assert filed == live, "after config-write the file holds what the daemon runs"
    row = _row_of("compat-added")
    assert row["ip"] == "10.99.0.60" and row["dns_override"] == "10.99.0.3"


@pytest.mark.kea_write
def test_11_a_second_add_of_the_same_client_changes_nothing(jen, facts):
    before_live, before_file = _config_rows(), _file_rows()
    applied, lines, code = host_writes.config_add([(1, copy.deepcopy(ADDED))], "compat: add again")
    facts["config_add_again"] = {"applied": applied, "code": code}
    assert not applied and code == "exists"
    assert _config_rows() == before_live and _file_rows() == before_file


@pytest.mark.kea_write
def test_12_config_replace_changes_one_reservation_in_place(jen, facts):
    row = _row_of("compat-added")
    new = host_writes.edited(row["raw"], "compat-renamed", "10.99.0.4")
    applied, lines, code = host_writes.config_replace(row, new, "compat: rename")
    facts["config_replace"] = {"applied": applied, "code": code, "lines": [text for _kind, text in lines][:6]}
    assert applied and code == "ok", lines
    renamed = _row_of("compat-renamed")
    assert renamed["ip"] == "10.99.0.60" and renamed["dns_override"] == "10.99.0.4"
    assert renamed["classes"] == "" and renamed["key"] == row["key"]
    assert (1, "AABBCC990011", "compat-renamed") in _file_rows() and (
        1,
        "AABBCC990011",
        "compat-added",
    ) not in _file_rows()
    assert _config_rows() == _file_rows()


@pytest.mark.kea_write
def test_13_config_delete_of_two_is_one_change_set(jen, facts):
    rows = [_row_of("compat-renamed"), _row_of("compat-added-cid")]
    applied, lines, code = host_writes.config_delete(rows, "compat: delete two")
    facts["config_delete"] = {"applied": applied, "code": code, "lines": [text for _kind, text in lines][:6]}
    assert applied and code == "ok", lines
    assert _config_rows() == _file_rows() == _the_file_rows_of_the_job()


@pytest.mark.kea_write
def test_14_a_global_reservation_is_written_to_the_top_level_list(jen, facts):
    """Subnet 0 is Kea's global reservations: `Dhcp4.reservations`. Recorded whether this version applies it; the assertions are that Jen reads back what it wrote."""
    applied, lines, code = host_writes.config_add([(0, copy.deepcopy(ADDED_GLOBAL))], "compat: add a global one")
    facts["config_add_global"] = {"applied": applied, "code": code, "lines": [text for _kind, text in lines][:6]}
    assert applied and code == "ok", lines
    assert (0, "AABBCC990013", "compat-global") in _config_rows() and _config_rows() == _file_rows()
    assert __cw._file()["Dhcp4"]["reservations"][0]["ip-address"] == "10.99.0.62"
    gone, lines, code = host_writes.config_delete([_row_of("compat-global")], "compat: delete the global one")
    assert gone and code == "ok", lines
    assert _config_rows() == _the_file_rows_of_the_job()


@pytest.mark.kea_write
def test_15_a_delete_of_a_reservation_the_file_does_not_have_changes_nothing(jen, facts):
    before = _file_rows()
    row = host_set.row_of(copy.deepcopy(ADDED), 1, "config")
    applied, _lines, code = host_writes.config_delete([row], "compat: delete a stranger")
    facts["config_delete_a_stranger"] = {"applied": applied, "code": code}
    assert not applied and code == "notfound"
    assert _file_rows() == before


# ── Q269: a hand-written file, and a lost reply ──────────────────────────────────────────────────────────────────────

#: (BR4) a file as a person writes it: every identifier type of Kea's documentation, spelled as the documentation spells it (colons; a quoted string for
#: a flex id), in an order that is not the order Kea's `config-get` answers in (D's records on 3.0.5, 3.2.1 and 3.3.4: duid, client-id, flex-id,
#: circuit-id, hw-address for the same set). It is NOT `kea_config.FILE_RESERVATIONS` and that fixture stays as it is.
HAND_WRITTEN = [
    {"hw-address": "aa:bb:cc:99:00:01", "ip-address": "10.99.0.50", "hostname": "compat-hand-hw"},
    {"client-id": "01:aa:bb:cc:99:00:02", "ip-address": "10.99.0.51", "hostname": "compat-hand-cid"},
    {"duid": "00:03:00:01:aa:bb:cc:99:00:03", "ip-address": "10.99.0.52", "hostname": "compat-hand-duid"},
    {"circuit-id": "65:74:68:30", "ip-address": "10.99.0.53", "hostname": "compat-hand-circuit"},
    {"flex-id": "'d-flex'", "ip-address": "10.99.0.54", "hostname": "compat-hand-flex"},
]
IDENTIFIER_KEYS = ("hw-address", "client-id", "duid", "circuit-id", "flex-id")


def _identifiers(reservations):
    return [next(row[key] for key in IDENTIFIER_KEYS if key in row) for row in reservations]


def _the_job_file_back():
    """The bytes the module started on go back into the file, the daemon is restarted on them and Jen's reading is dropped."""
    __cw._write_conf_as_root(_STATE["bytes"])
    __cw._restart_daemon()
    host_set.drop()


@pytest.fixture
def hand_file(jen, facts):
    """The daemon restarted on a hand-written file (`HAND_WRITTEN` in subnet 1 of the job's own configuration), the job's file back afterward."""
    section = kea_config.build()["Dhcp4"]
    section["subnet4"][0]["reservations"] = copy.deepcopy(HAND_WRITTEN)
    __cw._write_conf_as_root(json.dumps({"Dhcp4": section}, indent=2).encode())
    __cw._restart_daemon()
    host_set.drop()
    try:
        yield section
    finally:
        _the_job_file_back()


@pytest.mark.kea_write
def test_16_a_hand_written_file_is_proved_loaded_and_an_add_on_it_is_one_config_set(hand_file, jen, facts):
    """BR4 against the real `config-get`: `kea_api_config.file_in_daemon` says the file the daemon was started on is the daemon's configuration although
    the daemon spells and orders the reservations differently, and an Add through Jen's change set on it is ONE `config-set`."""
    from jen.services import kea_api_config

    daemon, filed = __cw._get()["Dhcp4"], __cw._file()["Dhcp4"]
    file_order = _identifiers(filed["subnet4"][0]["reservations"])
    daemon_order = [
        next(row[key] for key in IDENTIFIER_KEYS if key in row) for row in daemon["subnet4"][0]["reservations"]
    ]
    facts["hand_written"] = {
        "file_order": file_order,
        "daemon_order": daemon_order,
        "first_difference": kea_api_config.first_difference(daemon, filed),
    }
    assert len(daemon_order) == len(HAND_WRITTEN), "the daemon loaded every reservation of the file"
    assert [str(i).replace(":", "").lower() for i in daemon_order] != [
        str(i).replace(":", "").lower() for i in file_order
    ], "the premise: the daemon's order is not the file's (the row proves nothing where it is)"
    facts["hand_written"]["file_in_daemon"] = kea_api_config.file_in_daemon(
        {"Dhcp4": filed}, {"Dhcp4": daemon}, "dhcp4"
    )
    assert facts["hand_written"]["file_in_daemon"] is True, facts["hand_written"]

    sent = []
    real = __kea.kea_command

    def counting(command, *args, **kwargs):
        sent.append(command)
        return real(command, *args, **kwargs)

    jen_add = {"hw-address": "aa:bb:cc:99:00:21", "ip-address": "10.99.0.70", "hostname": "compat-hand-added"}
    original_command = __kea.kea_command
    __kea.kea_command = counting
    try:
        applied, lines, code = host_writes.config_add([(1, jen_add)], "compat: add to a hand-written file")
    finally:
        __kea.kea_command = original_command
    facts["hand_written"]["add"] = {
        "applied": applied,
        "code": code,
        "commands": [c for c in sent if c in ("config-set", "config-write", "config-test")],
        "lines": [text for _kind, text in lines][:6],
    }
    assert applied and code == "ok", lines
    assert sent.count("config-set") == 1, f"one change is one config-set: {sent}"
    assert (1, "AABBCC990021", "compat-hand-added") in _config_rows()
    assert len(_config_rows()) == len(HAND_WRITTEN) + 1


@pytest.mark.kea_write
def test_17_a_config_set_whose_reply_is_lost_settles_even_when_the_new_reservation_sorts_first(jen, facts):
    """BR5: the real Kea gets the `config-set` and applies it; Jen gets a timeout (the channel is dropped in this test's own wrapper, nothing else is faked).
    The new reservation's identifier sorts FIRST in Kea's order (`00:00:00:00:00:01`), where the comparison by position never agreed. Jen finds the change
    in the daemon, and the next write goes through. Reader K's cell: `test_order`, variant sorts-first."""
    from jen.services import kea_api_config

    real = __kea.kea_command
    lost = []

    def lossy(command, service="dhcp4", arguments=None, server=None, timeout=10, **kwargs):
        reply = real(command, service, arguments, server=server, timeout=timeout, **kwargs)
        if command == "config-set" and not lost:
            lost.append(reply.get("result"))
            return {"result": 1, "text": "Kea API request timed out.", "transport": "timeout"}
        return reply

    first = {"hw-address": "00:00:00:00:00:01", "ip-address": "10.99.0.91", "hostname": "compat-sorts-first"}
    second = {"hw-address": "aa:bb:cc:99:00:93", "ip-address": "10.99.0.93", "hostname": "compat-next"}
    __kea.kea_command = lossy
    try:
        applied, lines, code = host_writes.config_add([(1, first)], "compat: a reply that is lost")
    finally:
        __kea.kea_command = real
    facts["lost_reply"] = {
        "real_kea_reply_result": lost,
        "first": {"applied": applied, "code": code, "lines": [text for _kind, text in lines][:6]},
    }
    assert lost == [0], "the real Kea applied the config-set whose reply Jen never saw"
    assert (1, "000000000001", "compat-sorts-first") in _config_rows(), "the change is in the daemon"
    settled, done = kea_api_config.settle_pending(jen)
    facts["lost_reply"]["settle"] = {"settled": done, "lines": [str(line)[:200] for line in settled][:4]}
    host_set.drop()
    applied2, lines2, code2 = host_writes.config_add([(1, second)], "compat: the next write")
    facts["lost_reply"]["next"] = {"applied": applied2, "code": code2, "lines": [text for _kind, text in lines2][:6]}
    assert applied2 and code2 == "ok", lines2
    text = " ".join(text for _kind, text in lines2)
    assert "ROLLBACK FAILED" not in text and "neither the change" not in text, text
    rows = _config_rows()
    assert (1, "000000000001", "compat-sorts-first") in rows and (1, "AABBCC990093", "compat-next") in rows
    assert kea_api_config.pending_note(jen) == "", "nothing is left pending"
    gone, lines3, code3 = host_writes.config_delete(
        [_row_of("compat-sorts-first"), _row_of("compat-next")], "compat: clean up"
    )
    assert gone and code3 == "ok", lines3
    assert _config_rows() == _the_file_rows_of_the_job()


# ── what real Kea answers where it has no hosts database ─────────────────────────────────────────────────────────────


@pytest.mark.kea_write
def test_20_reservation_get_page_on_a_kea_with_no_hosts_database(jen, facts, monkeypatch):
    original = copy.deepcopy(_STATE["original"])
    running = copy.deepcopy(original)
    section = running["Dhcp4"]
    for key in ("hosts-database", "hosts-databases"):
        section.pop(key, None)
    answer = __kea.kea_command("config-set", arguments={"Dhcp4": section})
    facts["no_hosts_database_config_set"] = {"result": answer.get("result"), "text": (answer.get("text") or "")[:200]}
    try:
        assert answer.get("result") == 0, answer
        assert host_set.config_part(fresh=True).has_database is False
        reply = __kea.kea_command("reservation-get-page", arguments={"limit": 1000, "operation-target": "database"})
        if reply.get("result") == 2:
            pytest.skip("the host_cmds hook is not loaded in this image: " + (reply.get("text") or "")[:120])
        hosts = (reply.get("arguments") or {}).get("hosts")
        facts["reservation_get_page_database_target_without_a_hosts_database"] = {
            "result": reply.get("result"),
            "count": len(hosts) if isinstance(hosts, list) else None,
            "text": (reply.get("text") or "")[:200],
            "hosts_are_the_files": (
                sorted(h.get("hw-address") or h.get("client-id") or "" for h in hosts)
                == sorted(r.get("hw-address") or r.get("client-id") or "" for r in kea_config.FILE_RESERVATIONS)
                if isinstance(hosts, list)
                else None
            ),
        }

        def never(*args, **kwargs):
            raise AssertionError("Jen asked Kea for a hosts database that Kea does not name")

        monkeypatch.setattr(host_set, "database_rows_from_kea", never)
        found = host_set.read(fresh=True)
        assert {row["source"] for row in found.rows} == {"config"} and len(found.rows) == 2
    finally:
        back = __kea.kea_command("config-set", arguments={"Dhcp4": original["Dhcp4"]})
        facts["no_hosts_database_put_back"] = {"result": back.get("result")}
        host_set.drop()


# ── the last row ─────────────────────────────────────────────────────────────────────────────────────────────────────


@pytest.mark.kea_write
def test_90_the_original_file_is_back(jen, facts):
    """The configuration the module started with goes back into the daemon and the file, and then the original file's own bytes replace it."""
    original = _STATE["original"]
    __real._ok(__kea.kea_command("config-set", arguments=__cw._body(original)))
    __real._ok(__kea.kea_command("config-write"))
    assert _config_rows() == _the_file_rows_of_the_job()
    __cw._put_the_original_file_back()
    with open(CONF_PATH, "rb") as fh:
        same = hashlib.sha256(fh.read()).hexdigest() == facts["original_file_sha256"]
    facts["original_file_restored_byte_for_byte"] = same
    assert same

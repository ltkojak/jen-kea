# ruff: noqa: F811 - the fixtures of the record are imported and asked for by name
"""
tests/test_q268_record.py
─────────────────────────
Q268 (7.3.0-beta.4): every reader and writer of Kea's RESERVATIONS answers the same when the reservations are read from Kea itself.

The captures, the data set and the recorded answers are `tests/test_q263.py`'s, unchanged (the reservations of the record are rows of Kea's `hosts` table, which Kea's
own tooling and `reservation-add` write). Here they are asked with `[kea_db] reservations = no` and the leases still in the database, in two worlds
(`tests/_q268_on_kea.py`, `tests/_kea_hosts_standin.py`):

  database   Kea names a hosts database and loads `host_cmds`; Jen asks it with `reservation-get-page` and writes with `reservation-add` / `reservation-del`
  config     Kea keeps the reservations in its configuration file; Jen reads them from `config-get` and writes them with its own change set

Each answer equals the record, except the captures `DIFFERENT_DATABASE` / `DIFFERENT_CONFIG` name, whose answers are in
`tests/vectors/q268_reservations_on_kea_database.json` / `..._config.json`. A difference nobody named fails. In both worlds the reservations were really read from the
stand-in (its calls are counted) and Jen never read the `hosts` table for them (a statement that does is refused by the guard of `_q268_on_kea.install`).
"""

import math
from pathlib import Path

import pytest

from tests import _q268_on_kea as on_kea
from tests import test_q263 as record
from tests.test_q259 import (
    _the_data_set,  # noqa: F401 - the lease record's data set, which the reservation record's fixture asks for
)
from tests.test_q263 import (
    _the_reservations,  # noqa: F401 - the record's own data set, laid first
)

VECTORS = Path(__file__).parent / "vectors"
OURS_DATABASE = VECTORS / "q268_reservations_on_kea_database.json"
OURS_CONFIG = VECTORS / "q268_reservations_on_kea_config.json"

#: capture -> why its answer in that world is not the table's. Every key of a world's file of differences is one of these captures, and the reverse.

_ROW_IDS = (
    "the stand-in Kea performs the write for real (the record's Kea answered 0 and kept no row), so the reservation rows afterward hold the change, "
    "and a client Kea re-adds has a new row id"
)
_NOTE = (
    "the record's note is held by a row id and no key (a note written before keys, waiting for one); where reservations are not rows of the table "
    "no key can be read for it, so it is not shown where the record shows it (`reservation_notes.follow_hosts` answers waiting)"
)
_ORDER = "rows the order of the list leaves equal (the same subnet) come by address, as the door promises, not in the table's own row order"
_REST_409 = (
    "a reservation is not a row of a table here, so DELETE /api/v1/reservations/<row id> answers 409 with the sentence that names the key; "
    "the record answered 200 or 404 by row id"
)
_REFUSED = (
    "the record's Kea accepted every reservation-add; the stand-in refuses an address the subnet already reserves (result 4), so the form is shown "
    "again with 400 and nothing is saved"
)
_IPV6 = "Kea's IPv4 reservations do not include the IPv6-only row of the hosts table (six-res), which the record's doctor read from the table"
_CHANGE_SET = (
    "the write is ONE change set of Kea's configuration (its flash lines are the change set's) and Jen sends no host command, so the commands Kea was "
    "sent are none, and the reservation rows afterward are the stand-in's configuration"
)
_SOURCE = "a reservation of the configuration file is `source: config` (the record's are rows of the database)"

DIFFERENT_DATABASE = {
    "add a reservation (rows 27, 30)": _ROW_IDS,
    "add a reservation at an address that is reserved": _REFUSED,
    "add a reservation in the other subnet": _ROW_IDS,
    "api v1 reservation create (row 7)": _ROW_IDS,
    "api v1 reservation delete (row 8)": _REST_409,
    "api v1 reservation delete, no such reservation": _REST_409,
    "api v1 reservation delete, of the other subnet": _REST_409,
    "bulk delete, one of each subnet (row 37)": _ROW_IDS + "; and " + _NOTE,
    "bulk export, one of each subnet (row 38)": _NOTE,
    "delete a reservation (row 34)": _ROW_IDS,
    "delete a reservation of the other subnet": _ROW_IDS,
    "edit a reservation (rows 29-33)": _ROW_IDS + "; and " + _NOTE,
    "edit a reservation of the other subnet": _ROW_IDS + "; and " + _NOTE,
    "edit form, a reservation with a note and a DNS option (row 28)": _NOTE,
    "export every reservation (row 35)": _NOTE,
    "import a CSV": _ROW_IDS,
    "reservations list (rows 26, 62)": _NOTE,
    "reservations list, by hostname descending": _NOTE,
    "reservations list, by mac ascending": _NOTE,
    "reservations list, by subnet descending": _NOTE + "; and " + _ORDER,
    "reservations list, one subnet": _NOTE,
    "reservations list, search part of a name": _NOTE,
    "reservations list, the other subnet": _NOTE,
    "reservations list, with a current lease": _NOTE,
    "the doctor's reservation rows (row 54)": _IPV6,
}

DIFFERENT_CONFIG = {
    "add a reservation (rows 27, 30)": _CHANGE_SET,
    "add a reservation at an address that is reserved": _REFUSED,
    "add a reservation in the other subnet": _CHANGE_SET,
    "api v1 reservation create (row 7)": _SOURCE + "; and " + _CHANGE_SET,
    "api v1 reservation create, in the other subnet": _SOURCE + "; and " + _CHANGE_SET,
    "api v1 reservation delete (row 8)": _REST_409,
    "api v1 reservation delete, no such reservation": _REST_409,
    "api v1 reservation delete, of the other subnet": _REST_409,
    "api v1 reservations (row 6)": _SOURCE,
    "api v1 reservations, one subnet and a limit": _SOURCE,
    "bulk delete, one of each subnet (row 37)": _CHANGE_SET + "; and " + _NOTE,
    "bulk export, one of each subnet (row 38)": _NOTE,
    "delete a reservation (row 34)": _CHANGE_SET,
    "delete a reservation of the other subnet": _CHANGE_SET,
    "edit a reservation (rows 29-33)": _CHANGE_SET + "; and " + _NOTE,
    "edit a reservation of the other subnet": _CHANGE_SET + "; and " + _NOTE,
    "edit form, a reservation with a note and a DNS option (row 28)": _NOTE,
    "export every reservation (row 35)": _NOTE,
    "import a CSV": _CHANGE_SET,
    "reservations list (rows 26, 62)": _NOTE,
    "reservations list, by hostname descending": _NOTE,
    "reservations list, by mac ascending": _NOTE,
    "reservations list, by subnet descending": _NOTE + "; and " + _ORDER,
    "reservations list, one subnet": _NOTE,
    "reservations list, search part of a name": _NOTE,
    "reservations list, the other subnet": _NOTE,
    "reservations list, with a current lease": _NOTE,
    "the doctor's reservation rows (row 54)": _IPV6,
}

_WRITTEN = {"database": {}, "config": {}}


@pytest.fixture(scope="module")
def recorded():
    import json

    return json.loads(record.VECTORS.read_text(encoding="utf-8"))


def _world_fixture(mode, path):
    @pytest.fixture(scope="module")
    def ours():
        yield on_kea.load(path)
        if on_kea.WRITE:
            on_kea.save(path, _WRITTEN[mode])

    return ours


ours_database = _world_fixture("database", OURS_DATABASE)
ours_config = _world_fixture("config", OURS_CONFIG)


def _install(mode, db, monkeypatch):
    found = on_kea.install(db, monkeypatch, record._kea_reply, mode, record)
    yield found


@pytest.fixture
def database_world(db, _the_reservations, monkeypatch):
    yield from _install("database", db, monkeypatch)


@pytest.fixture
def config_world(db, _the_reservations, monkeypatch):
    yield from _install("config", db, monkeypatch)


class TestEveryReservationReaderAnswersTheSameWithKeasDatabaseAskedThroughKea:
    @pytest.mark.parametrize("name, who", list(record._cases()))
    def test_the_answer_is_the_recorded_one_or_a_named_difference(
        self, name, who, client, db, ours_database, recorded, database_world
    ):
        on_kea.check(record, recorded, ours_database, _WRITTEN["database"], name, who, client, db)
        assert database_world.refused == [], f"{name} [{who}]: Jen read the reservation tables itself"

    def test_the_reservations_were_read_from_kea_and_not_from_the_table(self, client, db, database_world, recorded):
        kea = database_world.kea
        answer = on_kea.answer_of(record, "reservations list (rows 26, 62)", "all", client, db)
        assert kea.page_calls, "no reservation-get-page was sent: the list was not read from Kea"
        assert kea.config_gets
        assert {call["operation-target"] for call in kea.page_calls} == {"database"}
        assert len(answer["rows"]) == len(recorded["reservations list (rows 26, 62)"]["all"]["rows"])
        assert database_world.refused == []

    def test_a_reading_of_several_pages_is_the_same_reading(
        self, client, db, database_world, monkeypatch, ours_database
    ):
        from jen.services.kea_store import host_set

        monkeypatch.setattr(host_set, "HOST_PAGE_LIMIT", 3)
        host_set.drop()
        paged = on_kea.answer_of(record, "reservations list (rows 26, 62)", "all", client, db)
        pages = database_world.kea.page_calls
        assert paged == ours_database["reservations list (rows 26, 62) [all]"], "the page limit changes no answer"
        assert len(pages) > 1 and "from" not in pages[0] and all("from" in call for call in pages[1:])
        assert {call["limit"] for call in pages} == {3}
        assert len(pages) >= math.ceil(len(database_world.kea.table_reservations()) / 3)

    def test_the_guard_refuses_what_it_is_there_to_refuse(self, database_world):
        from jen.models.db import kea_db

        with kea_db() as conn, conn.cursor() as cur:
            cur.execute("SELECT host_id FROM hosts LIMIT 1")
            cur.execute("SELECT option_id FROM dhcp4_options LIMIT 1")
            cur.execute("SELECT 1 FROM hosts h JOIN ipv6_reservations r ON r.host_id = h.host_id LIMIT 1")
        assert len(database_world.refused) == 2
        database_world.refused.clear()


class TestEveryReservationReaderAnswersTheSameWithKeasConfigurationFile:
    @pytest.mark.parametrize("name, who", list(record._cases()))
    def test_the_answer_is_the_recorded_one_or_a_named_difference(
        self, name, who, client, db, ours_config, recorded, config_world
    ):
        on_kea.check(record, recorded, ours_config, _WRITTEN["config"], name, who, client, db)
        assert config_world.refused == [], f"{name} [{who}]: Jen read the reservation tables itself"
        assert config_world.kea.refused == [], (
            f"{name} [{who}]: Jen sent a host command to a Kea with no hosts database"
        )

    def test_the_reservations_were_read_from_the_configuration_and_not_from_the_table(
        self, client, db, config_world, recorded
    ):
        kea = config_world.kea
        assert kea.seeded == 7, "the stand-in's configuration holds every IPv4 reservation of the record's data set"
        assert len(kea.reservations_in_config()) == 7
        assert kea.dhcp4.get("hosts-database") is None
        answer = on_kea.answer_of(record, "reservations list (rows 26, 62)", "all", client, db)
        assert kea.config_gets and kea.page_calls == []
        assert len(answer["rows"]) == len(recorded["reservations list (rows 26, 62)"]["all"]["rows"])
        assert config_world.refused == []

    @pytest.mark.parametrize(
        "name, added, removed",
        [
            ("add a reservation (rows 27, 30)", {(71, "new-east")}, set()),
            ("add a reservation in the other subnet", {(72, "new-west")}, set()),
            ("delete a reservation (row 34)", set(), {(71, "foxtrot-res")}),
            ("api v1 reservation create (row 7)", {(71, "new-east")}, set()),
        ],
    )
    def test_a_write_changed_the_configuration_the_stand_in_holds_in_one_change_set(
        self, name, added, removed, client, db, config_world
    ):
        kea = config_world.kea
        before = {(s, r.get("hostname")) for s, r in kea.reservations_in_config()}
        on_kea.answer_of(record, name, "all", client, db)
        after = {(s, r.get("hostname")) for s, r in kea.reservations_in_config()}
        assert after - before == added and before - after == removed
        assert kea.helper.ops().count("apply-config") == 1, "one change set for the one thing a person did"
        assert kea.refused == [], "no host command was sent to a Kea that has no hosts database (KEASTORE-016)"


class TestANoteHeldByItsKeyFollowsItsReservation:
    """The record's note is a legacy one (a row id, no key), which no world can follow. A note a person saved since keys is held by its key, and
    is shown as the record shows it, wherever Kea keeps the reservation."""

    @pytest.mark.parametrize("mode", ["database", "config"])
    @pytest.mark.parametrize(
        "name", ["reservations list (rows 26, 62)", "edit form, a reservation with a note and a DNS option (row 28)"]
    )
    def test_the_note_is_where_the_record_shows_it(self, mode, name, client, db, recorded, request):
        request.getfixturevalue(f"{mode}_world")
        with db.cursor() as cur:
            cur.execute(
                "UPDATE reservation_notes SET res_key=%s WHERE notes='the note of bravo'",
                (record._res_key(db, "bravo-res"),),
            )
        db.commit()
        assert on_kea.answer_of(record, name, "all", client, db) == recorded[name]["all"]


class TestTheDifferencesAreNamed:
    @pytest.mark.parametrize(
        "path, named",
        [(OURS_DATABASE, DIFFERENT_DATABASE), (OURS_CONFIG, DIFFERENT_CONFIG)],
        ids=["database", "config"],
    )
    def test_every_difference_on_file_has_a_reason_and_every_reason_a_difference(self, path, named):
        if on_kea.WRITE:
            pytest.skip("the file of differences is being written")
        on_file = {key.rsplit(" [", 1)[0] for key in on_kea.load(path)}
        assert on_file == set(named)
        assert all(isinstance(reason, str) and len(reason) > 20 for reason in named.values())

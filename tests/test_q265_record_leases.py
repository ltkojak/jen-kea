"""
tests/test_q265_record_leases.py
────────────────────────────────
Q265 (a step toward 7.3.0-beta.2): every reader of Kea's LEASES answers from Kea itself what it answers from Kea's database.

The captures, the data set and the recorded answers are `tests/test_q259.py`'s, unchanged. Here they are asked with `[kea_db] leases = no`: Jen reads
every lease through its API engine from a stand-in Kea that serves the same `lease4` rows (`tests/_q265_on_kea.py`). Each answer equals the record,
except the captures `DIFFERENT` names, whose answers from Kea are in `tests/vectors/q265_leases_on_kea.json`.
"""

import json
from pathlib import Path

import pytest

from tests import _q265_on_kea as on_kea
from tests import test_q259 as record
from tests.test_q259 import (
    _the_data_set,  # noqa: F401 - the record's own data set, asked for by name below so that it is laid first
)

OURS = Path(__file__).parent / "vectors" / "q265_leases_on_kea.json"

#: capture -> why its answer from Kea is not the database's. Every key of the file of differences is one of these captures, and the reverse.
WRITE_REFUSED = (
    "a lease write: refused where leases are read from Kea itself, until the step that releases and deletes through Kea"
)
DIFFERENT = {
    "release a lease (row 22)": WRITE_REFUSED,
    "release, a lease of the other subnet": WRITE_REFUSED,
    "bulk release (row 23)": WRITE_REFUSED,
    "delete stale leases (row 21)": WRITE_REFUSED,
}

_WRITTEN = {}


@pytest.fixture(autouse=True)
def _leases_are_read_from_kea(db, _the_data_set, monkeypatch):  # noqa: F811 - the fixture imported above
    return on_kea.install(db, monkeypatch, record._kea_reply)


@pytest.fixture(scope="module")
def ours():
    yield on_kea.load(OURS)
    if on_kea.WRITE:
        on_kea.save(OURS, _WRITTEN)


@pytest.fixture(scope="module")
def recorded():
    return json.loads(record.VECTORS.read_text(encoding="utf-8"))


class TestEveryLeaseReaderAnswersTheSameFromKea:
    @pytest.mark.parametrize("name, who", list(record._cases()))
    def test_the_answer_is_the_recorded_one_or_a_named_difference(self, name, who, client, db, ours, recorded):
        on_kea.check(record, recorded, ours, _WRITTEN, name, who, client, db)

    def test_the_leases_were_read_from_kea(self, _leases_are_read_from_kea):
        """Every test above would pass with the switch ignored. The reading is made here, and it is the stand-in that was walked, at the one limit."""
        from jen.services import kea_store
        from jen.services.kea_store import api_engine

        assert kea_store.engine().leases == kea_store.API
        reading = api_engine.SNAPSHOT.leases(fresh=True)
        assert len(reading.rows) == len(record.LEASES)
        assert _leases_are_read_from_kea.limits() == {api_engine.LEASE_PAGE_LIMIT}


class TestTheDifferencesAreNamed:
    def test_every_difference_on_file_has_a_reason_and_every_reason_a_difference(self):
        if on_kea.WRITE:
            pytest.skip("the file of differences is being written")
        on_file = {key.rsplit(" [", 1)[0] for key in on_kea.load(OURS)}
        assert on_file == set(DIFFERENT)
        assert all(isinstance(reason, str) and len(reason) > 20 for reason in DIFFERENT.values())

"""
tests/_q265_on_kea.py
─────────────────────
Q265 - what the two record files share when they are run a second time with Kea's leases read from Kea itself.

`tests/test_q259.py` and `tests/test_q263.py` are the record of what every reader of Kea's leases and reservations answers from Kea's database.
`tests/test_q265_record_leases.py` and `tests/test_q265_record_reservations.py` run the SAME captures on the SAME seeded tables with one thing
changed: `[kea_db] leases = no`, so every lease is read through Jen's API engine from a stand-in Kea that serves the `lease4` table
(`tests/_kea_leases_standin.py`). An answer must equal the recorded one. Where it does not, the answer from Kea is written down in a file of its own
(`tests/vectors/q265_*_on_kea.json`, by `JEN_Q265_WRITE=1`), and the test file names the reason for each such capture: a difference nobody named is
a failure.
"""

import json
import os

WRITE = os.environ.get("JEN_Q265_WRITE") == "1"


def install(db, monkeypatch, fallback):
    """Kea's leases are read from Kea: the switch, the stand-in in place of `kea_command`, a server to ask, and no reading left from another test."""
    import jen.routes.api as api_routes
    from jen import extensions
    from jen.services import kea as kea_svc
    from jen.services.kea_store import api_engine
    from tests._kea_leases_standin import KeaWithLeases

    kea = KeaWithLeases(db, fallback=fallback)
    monkeypatch.setattr(kea_svc, "kea_command", kea)
    monkeypatch.setattr(api_routes, "kea_command", kea)
    monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: {"id": 1, "name": "Test Kea"})
    monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", False)
    api_engine.SNAPSHOT.drop()
    return kea


def answer_of(record, name, who, client, db):
    return json.loads(json.dumps(record.CAPTURES[name][1](record._Ctx(client, db, who)), sort_keys=True))


def check(record, recorded, ours, written, name, who, client, db):
    """One capture, asked with leases read from Kea, against the record and against the named differences."""
    answer = answer_of(record, name, who, client, db)
    key = f"{name} [{who}]"
    if WRITE:
        if answer != recorded[name][who]:
            written[key] = answer
        return
    if key in ours:
        assert answer != recorded[name][who], (
            f"{key} answers what the database answers: take it out of the file of differences"
        )
        assert answer == ours[key], f"{key} no longer answers what was written down for leases read from Kea"
    else:
        assert answer == recorded[name][who], (
            f"{key} answers differently when leases are read from Kea, and no difference is named for it"
        )


def load(path):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def save(path, written):
    path.write_text(
        json.dumps(written, indent=1, sort_keys=True, ensure_ascii=True) + "\n", encoding="utf-8", newline="\n"
    )

"""
tests/_q268_on_kea.py
─────────────────────
Q268 - what the record replay of the reservations shares between its two worlds.

`tests/test_q263.py` is the record of what every reader and writer of Kea's reservations answers from Kea's MySQL `hosts` table. `tests/test_q268_record.py`
replays the SAME captures on the SAME seeded rows with `[kea_db] reservations = no` (`extensions.KEA_DB_HOLDS_HOSTS = False`; the leases stay in the database)
in two worlds, each served by `tests/_kea_hosts_standin.py`:

  "database"   Kea has a hosts database, and Jen asks Kea for it (`reservation-get-page`) and writes it with `reservation-add` / `reservation-del`
  "config"     Kea keeps the reservations in its configuration file (`config-get`) and Jen writes them with its own change set

An answer must equal the recorded one. Where it does not, the answer from that world is written down in a file of its own
(`tests/vectors/q268_reservations_on_kea_<world>.json`, by `JEN_Q268_WRITE=1`), and the test file names the reason for each such capture.

THE GUARD. Every test above would pass if Jen read the `hosts` table anyway. So in both worlds `pymysql`'s cursor records a statement of any
connection but the test's own that names `hosts` or `dhcp4_options` and is not one of the IPv6 statements (`ipv6_reservations`, `dhcp6_subnet_id`):
a reservation Jen reads, it reads from the stand-in.
"""

import json
import os
import re

import pymysql

from jen.services.kea_store.model import IDENTIFIER_TYPES

WRITE = os.environ.get("JEN_Q268_WRITE") == "1"

_READS_RESERVATIONS = re.compile(r"\b(?:hosts|dhcp4_options)\b", re.I)
_IPV6 = re.compile(r"ipv6_reservations|dhcp6_subnet_id|dhcp6_options", re.I)


class Install:
    """What `install` set up for one test: the stand-in Kea and the statements the guard refused."""

    def __init__(self, kea, refused):
        self.kea, self.refused = kea, refused


def install(db, monkeypatch, fallback, mode, record):
    import jen.routes.api as api_routes
    from jen import extensions
    from jen.services import kea as kea_svc
    from jen.services import kea_host
    from jen.services.kea_store import host_set
    from tests._kea_hosts_standin import KeaWithHosts

    kea = KeaWithHosts(db, mode, fallback=fallback)
    server = {"id": 1, "name": "Test Kea"}
    if mode == "config":
        server = {"id": 1, "name": "Test Kea", "ssh_host": "10.0.0.5", "ssh_user": "kea"}
        monkeypatch.setattr(kea_host, "helper_call", kea.helper.helper_call)
        monkeypatch.setattr(kea_svc, "kea_is_up", lambda *a, **kw: True)
        monkeypatch.setattr(record, "_hosts", lambda conn: _hosts_after(conn, kea, record))
    monkeypatch.setattr(kea_svc, "kea_command", kea)
    monkeypatch.setattr(api_routes, "kea_command", kea)
    monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: server)
    monkeypatch.setattr(api_routes, "get_active_kea_server", lambda: server)
    monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
    monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", False)
    host_set.drop()

    refused = []
    original = pymysql.cursors.Cursor.execute

    def guarded(self, query, args=None):
        text = query if isinstance(query, str) else query.decode("utf-8", "replace")
        if self.connection is not db and _READS_RESERVATIONS.search(text) and not _IPV6.search(text):
            refused.append(" ".join(text.split())[:200])
        return original(self, query, args)

    monkeypatch.setattr(pymysql.cursors.Cursor, "execute", guarded)
    return Install(kea, refused)


def _hosts_after(db, kea, record):
    """World B's `record._hosts`: the reservation rows afterward are the stand-in's configuration (the table does not change in this world); the notes
    are the table's, as the record reads them. The IPv6-only row of the table is the table's."""
    rows = []
    for subnet_id, res in kea.reservations_in_config():
        name = next(n for n in IDENTIFIER_TYPES if n in res)
        kind = IDENTIFIER_TYPES.index(name)
        rows.append(
            [
                re.sub(r"[^0-9a-f]", "", res[name].lower()).upper(),
                kind,
                subnet_id,
                None,
                res.get("ip-address"),
                res.get("hostname"),
            ]
        )
    db.commit()
    with db.cursor() as cur:
        cur.execute(
            "SELECT HEX(dhcp_identifier) AS ident, dhcp_identifier_type AS kind, dhcp4_subnet_id AS s4, dhcp6_subnet_id AS s6, "
            "INET_NTOA(ipv4_address) AS ip, hostname FROM hosts WHERE dhcp4_subnet_id IS NULL"
        )
        rows += [[r["ident"], r["kind"], r["s4"], r["s6"], r["ip"], r["hostname"]] for r in cur.fetchall()]
        cur.execute(
            "SELECT h.hostname, n.notes FROM reservation_notes n LEFT JOIN hosts h ON h.host_id = n.host_id ORDER BY h.hostname, n.notes"
        )
        notes = [[r["hostname"], r["notes"]] for r in cur.fetchall()]
    db.commit()
    rows.sort(key=lambda r: ((r[5] or "").lower(), r[0]))
    return {"hosts": rows, "notes": notes}


def answer_of(record, name, who, client, db):
    return json.loads(json.dumps(record.CAPTURES[name][1](record._Ctx(client, db, who)), sort_keys=True))


def check(record, recorded, ours, written, name, who, client, db):
    """One capture, asked in a world, against the record and against the named differences. Returns the answer."""
    answer = answer_of(record, name, who, client, db)
    key = f"{name} [{who}]"
    if WRITE:
        if answer != recorded[name][who]:
            written[key] = answer
        return answer
    if key in ours:
        assert answer != recorded[name][who], (
            f"{key} answers what the database answers: take it out of the file of differences"
        )
        assert answer == ours[key], f"{key} no longer answers what was written down for this world"
    else:
        assert answer == recorded[name][who], (
            f"{key} answers differently in this world, and no difference is named for it"
        )
    return answer


def load(path):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def save(path, written):
    path.write_text(
        json.dumps(written, indent=1, sort_keys=True, ensure_ascii=True) + "\n", encoding="utf-8", newline="\n"
    )

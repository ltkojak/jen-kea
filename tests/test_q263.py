"""
tests/test_q263.py
──────────────────
Q263: what every reader and writer of Kea's RESERVATIONS answers today, written down before any of them moves.

`tests/test_q259.py` is the record of the lease half; this is its twin for the reservation half, on the SAME data set (that file's fixture and helpers
are used here, not copied) with a few rows added that only reservations have: a global reservation, one by DUID, a DNS option, a note, and an IPv6
reservation. Each capture calls one route or one function - as an account that sees every subnet, as one that sees subnet 71 only, or with no account
where the function takes none - and compares the normalized answer with `tests/vectors/q263_reservations.json`, written from the code BEFORE the move.

The rule for whoever moves a caller: these tests pass UNCHANGED. The vector file is rewritten only by a Q that changes an answer on purpose and says so
(`JEN_Q263_WRITE=1` writes it; no test run in CI sets it).

Normalized, and only this: what `tests/test_q259.py` normalizes, and a row id (`host_id`, an id inside a URL or a message) is `<id>`: ids are the
database's own count, not an answer. A write is recorded as the answer the caller got, the commands Kea was sent, and the reservation rows afterward.

Rows of the inventory (`pass/q73-plan/inventory.md`) this file holds: 6-8, 12, 15, 19, 26-38, 44, 48, 54, 58, 59, 62, 63, 66, 67, and the reservation
statements of rows the lease record held by their lease statements (24, 39, 46, 50). Row 60 (the two reads inside the alert loop's own thread) cannot
be called from outside the loop: its statements are tested directly where they land.
"""

import datetime
import hashlib
import io
import json
import os
import re
from pathlib import Path

import pytest

from jen import extensions
from jen.services import kea as kea_svc
from tests import test_q259 as base
from tests.test_q259 import (
    _the_data_set,  # noqa: F401 - the lease record's data set, as this module's own autouse fixture
)

VECTORS = Path(__file__).parent / "vectors" / "q263_reservations.json"
WRITE = os.environ.get("JEN_Q263_WRITE") == "1"

EAST, WEST = base.EAST, base.WEST
KEY_ALL, KEY_EAST = "q263-key-write-every-subnet", "q263-key-write-east-only"
# (identifier, identifier type, IPv4 subnet, address, hostname): added to the four reservations of the lease record's data set
MORE_HOSTS = [
    (
        "AA7100000012",
        0,
        0,
        "10.71.0.90",
        "printer-global",
    ),  # a GLOBAL reservation (subnet 0) of the client that holds 10.71.0.12
    ("000100012A00000061AA00000099", 1, WEST, "10.72.0.71", "duid-res"),  # by DUID
    (
        "AA7100000016",
        0,
        EAST,
        "10.71.0.17",
        "sixteen-wants-seventeen",
    ),  # reserves the address the roamer holds: "held by another client"
]
NAMES = sorted(
    set(base.HOSTNAMES) | {row[4] for row in MORE_HOSTS} | {"six-res", "new-east", "new-west", "csv-one", "csv-two"}
)
KEA_CALLS = []


def _res6(subnet_id=None):
    """(Q278) The door's rows (`kea_store.reservations6`: `kea6.get_ipv6_reservations`, which only tests called, is gone), which carry more than the rows
    of this record did (the key, the identifier's type by name, the source). The record is of the names every caller read until Q277: those are
    compared, with every subnet in scope."""
    from jen.services import kea_store as _store
    from jen.services.kea_store.model import Scope as _Scope

    names = ("host_id", "duid_hex", "dhcp_identifier_type", "subnet_id", "hostname", "client_classes", "reservations")
    rows = _store.reservations6(scope=_Scope.ALL, complete=True).rows
    return [
        {name: host[name] for name in names} for host in rows if subnet_id is None or host["subnet_id"] == subnet_id
    ]


def _kea_reply(command, *args, **kwargs):
    arguments = kwargs.get("arguments")
    if arguments is None and args and isinstance(args[0], dict):
        arguments = args[0]
    KEA_CALLS.append([command, json.loads(json.dumps(arguments, sort_keys=True, default=str)) if arguments else None])
    if command == "reservation-get":
        # (Q270, BS2) an Edit reads the reservation from Kea before its one update, and refuses when it cannot: answer from the table Kea would read
        return _the_reservation_kea_holds(arguments or {})
    return base._kea_reply()


def _the_reservation_kea_holds(arguments):
    """The data set's own row for this client: no table is read here, since one world of these captures refuses any read of the reservation tables."""
    wanted = str(arguments.get("identifier", "")).replace(":", "").upper()
    for ident, _kind, subnet, ip, name in list(base.HOSTS) + MORE_HOSTS:
        if ident.upper() == wanted and subnet == arguments.get("subnet-id"):
            return {
                "result": 0,
                "text": "Host found.",
                "arguments": {
                    "subnet-id": subnet,
                    arguments.get("identifier-type", "hw-address"): arguments.get("identifier"),
                    "ip-address": ip,
                    "hostname": name or "",
                },
            }
    return {"result": 3, "text": "Host not found."}


def _host_id(db, hostname):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT host_id FROM hosts WHERE hostname=%s ORDER BY host_id LIMIT 1", (hostname,))
        row = cur.fetchone()
    db.commit()
    return row["host_id"] if row else 0


def _res_key(db, hostname):
    """(Q267) The key of the reservation with this hostname: what its URLs and its bulk forms carry since 7.3.0-beta.3 (a row id before)."""
    from jen.services import kea_store

    with db.cursor() as cur:
        cur.execute(
            "SELECT dhcp4_subnet_id, dhcp_identifier_type, HEX(dhcp_identifier) AS hex FROM hosts WHERE hostname=%s ORDER BY host_id LIMIT 1",
            (hostname,),
        )
        row = cur.fetchone()
    db.commit()
    if not row:
        return "0~hw-address~00"
    return kea_store.reservation_key(
        row["dhcp4_subnet_id"], kea_store.IDENTIFIER_TYPES[row["dhcp_identifier_type"]], row["hex"]
    )


@pytest.fixture(autouse=True)
def _the_reservations(db, _the_data_set, monkeypatch):  # noqa: F811 - the fixture above, asked for by name so it runs first
    import jen.routes.api as api_routes

    monkeypatch.setattr(kea_svc, "kea_command", _kea_reply)
    monkeypatch.setattr(api_routes, "kea_command", _kea_reply)
    KEA_CALLS.clear()
    with db.cursor() as cur:
        cur.execute("DELETE FROM reservation_notes")
        cur.execute("DELETE FROM api_keys WHERE name LIKE 'q263-%%'")
        for ident, kind, subnet, ip, name in MORE_HOSTS:
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) VALUES (UNHEX(%s), %s, %s, INET_ATON(%s), %s)",
                (ident, kind, subnet, ip, name),
            )
        cur.execute(
            "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp6_subnet_id, hostname) VALUES (UNHEX('000100012A00000061AA00000010'), 1, 61, 'six-res')"
        )
        six = cur.lastrowid
        cur.execute(
            "INSERT INTO ipv6_reservations (address, prefix_len, type, dhcp6_iaid, host_id) VALUES "
            "(INET6_ATON('2001:db8:259::50'), 128, 0, NULL, %s), (INET6_ATON('2001:db8:259:200::'), 56, 2, NULL, %s)",
            (six, six),
        )
        cur.execute("SELECT host_id FROM hosts WHERE hostname='bravo-res'")
        bravo = cur.fetchone()["host_id"]
        cur.execute(
            "INSERT INTO dhcp4_options (code, value, formatted_value, space, persistent, host_id, scope_id, client_classes) "
            "VALUES (6, NULL, '10.71.0.2, 10.71.0.3', 'dhcp4', 0, %s, 3, '[]')",
            (bravo,),
        )
        cur.execute("INSERT INTO reservation_notes (host_id, notes) VALUES (%s, 'the note of bravo')", (bravo,))
        for raw, scope in ((KEY_ALL, None), (KEY_EAST, [EAST])):
            cur.execute(
                "INSERT INTO api_keys (name, key_hash, key_prefix, created_by, subnet_access, active, can_write) VALUES (%s, %s, %s, 1, %s, 1, 1)",
                (
                    raw,
                    hashlib.sha256(raw.encode()).hexdigest(),
                    raw[:8],
                    json.dumps(scope) if scope is not None else None,
                ),
            )
        cur.execute("UPDATE devices SET last_seen = NOW() - INTERVAL 400 DAY WHERE mac = 'aa:72:00:00:00:13'")
        cur.execute(
            "INSERT INTO devices (mac, device_name, last_ip, last_hostname, last_subnet_id, last_seen) VALUES "
            "('aa:71:00:00:00:11', 'Bravo box', '10.71.0.11', 'bravo', 71, NOW() - INTERVAL 400 DAY) "
            "ON DUPLICATE KEY UPDATE last_seen = VALUES(last_seen)"
        )
    db.commit()
    yield
    with db.cursor() as cur:
        for table in ("reservation_notes", "ipv6_reservations", "dhcp4_options"):
            cur.execute(f"DELETE FROM {table}")  # nosec B608 - a fixed list; the test database is this suite's own
        cur.execute("DELETE FROM api_keys WHERE name LIKE 'q263-%%'")
        cur.execute("DELETE FROM devices WHERE mac LIKE 'aa:7_:00:00:00:%%'")
    db.commit()


# ── reading an answer ─────────────────────────────────────────────────────────

_ID_IN_TEXT = re.compile(r"(host_id |host id |/edit/|/delete/|reservation #|\bid )(\d+)", re.I)


def _norm(value):
    value = base._norm(value)

    def walk(v, key=None):
        if isinstance(v, dict):
            return {k: walk(x, k) for k, x in v.items()}
        if isinstance(v, list):
            return [walk(x, key) for x in v]
        if key in ("host_id", "id", "option_id", "reservation_id", "deleted") and isinstance(v, int):
            return "<id>"
        if isinstance(v, str):
            return _ID_IN_TEXT.sub(lambda m: m.group(1) + "<id>", v)
        return v

    return walk(value)


def _key(who):
    return {"Authorization": f"Bearer {KEY_ALL if who == 'all' else KEY_EAST}"}


def _session(ctx):
    return base._sign_in(ctx.client, ctx.db, ctx.who)


def _flashes(client):
    return _norm(base._flashes(client))


def _rows(page):
    """Each table row that names a seeded address or client: its copies, the seeded hostnames it prints, and the words of its marks."""
    out = []
    for tr in re.findall(r"<tr\b.*?</tr>", page, flags=re.S):
        if not re.search(r"10\.7[12]\.0\.\d+|AA:7[12]:|2001:db8:259", tr, flags=re.I):
            continue
        copies = re.findall(r'data-copy="([^"]*)"', tr)
        if not copies:
            continue
        words = base._text(tr)
        out.append(
            {
                "copies": copies,
                "names": [n for n in NAMES if re.search(rf"(?<![\w-]){re.escape(n)}(?![\w-])", words)],
                "marks": [
                    m
                    for m in ("Active", "Inactive", "Reserved", "Global", "the note of bravo", "10.71.0.2, 10.71.0.3")
                    if m in words
                ],
            }
        )
    return out


def _hosts(db):
    db.commit()
    with db.cursor() as cur:
        cur.execute(
            "SELECT HEX(dhcp_identifier) AS ident, dhcp_identifier_type AS kind, dhcp4_subnet_id AS s4, dhcp6_subnet_id AS s6, "
            "INET_NTOA(ipv4_address) AS ip, hostname FROM hosts ORDER BY hostname, ident"
        )
        rows = [[r["ident"], r["kind"], r["s4"], r["s6"], r["ip"], r["hostname"]] for r in cur.fetchall()]
        cur.execute(
            "SELECT h.hostname, n.notes FROM reservation_notes n LEFT JOIN hosts h ON h.host_id = n.host_id ORDER BY h.hostname, n.notes"
        )
        notes = [[r["hostname"], r["notes"]] for r in cur.fetchall()]
    db.commit()
    return {"hosts": rows, "notes": notes}


def _calls():
    return _norm([c for c in KEA_CALLS if c[0] != "config-get"])


def _page(ctx, path):
    resp = _session(ctx).get(path)
    page = resp.get_data(as_text=True)
    summary = re.search(r'<p class="results-summary"[^>]*>(.*?)</p>', page, flags=re.S)
    return {
        "status": resp.status_code,
        "summary": base._text(summary.group(1)) if summary else None,
        "rows": _rows(page),
        "flashes": _flashes(ctx.client),
    }


def _post(ctx, path, data, **kwargs):
    client = _session(ctx)
    KEA_CALLS.clear()
    resp = client.post(path, data=data, **kwargs)
    return {
        "status": resp.status_code,
        "to": _norm(re.sub(r"^https?://[^/]+", "", resp.headers.get("Location", ""))),
        "flashes": _flashes(client),
        "kea": _calls(),
        "after": _hosts(ctx.db),
    }


# ── the captures ──────────────────────────────────────────────────────────────

CAPTURES = {}


def capture(name, who="both"):
    def wrap(fn):
        assert name not in CAPTURES, name
        CAPTURES[name] = (who, fn)
        return fn

    return wrap


for _name, _query in [
    ("reservations list (rows 26, 62)", ""),
    ("reservations list, by hostname descending", "?sort=hostname&dir=desc"),
    ("reservations list, by mac ascending", "?sort=mac&dir=asc"),
    ("reservations list, by subnet descending", "?sort=subnet&dir=desc"),
    ("reservations list, search part of a name", "?search=res"),
    ("reservations list, search part of an address", "?search=10.72.0.7"),
    ("reservations list, search part of a mac", "?search=AA72"),
    ("reservations list, one subnet", "?subnet=71"),
    ("reservations list, the other subnet", "?subnet=72"),
    ("reservations list, with a current lease", "?status=active"),
    ("reservations list, with no current lease", "?status=inactive"),
    ("reservations list, second page of two", "?per_page=2&page=2"),
]:

    def _list(ctx, _query=_query):
        return _page(ctx, "/reservations" + _query)

    capture(_name)(_list)


def _edit_form(ctx, hostname):
    resp = _session(ctx).get(f"/reservations/edit/{_res_key(ctx.db, hostname)}")
    page = resp.get_data(as_text=True)
    fields = {}
    for name in ("hostname", "dns_override", "ip", "mac"):
        found = re.search(rf'<input[^>]*name="{name}"[^>]*value="([^"]*)"', page)
        fields[name] = found.group(1) if found else None
    note = re.search(r'<textarea[^>]*name="notes"[^>]*>(.*?)</textarea>', page, flags=re.S)
    fields["notes"] = base._text(note.group(1)) if note else None
    return {
        "status": resp.status_code,
        "to": _norm(re.sub(r"^https?://[^/]+", "", resp.headers.get("Location", ""))),
        "fields": fields,
        "flashes": _flashes(ctx.client),
    }


@capture("edit form, a reservation with a note and a DNS option (row 28)")
def _(ctx):
    return _edit_form(ctx, "bravo-res")


@capture("edit form, a reservation of the other subnet")
def _(ctx):
    return _edit_form(ctx, "hotel")


@capture("edit form, no such reservation")
def _(ctx):
    resp = _session(ctx).get("/reservations/edit/999999")
    return {"status": resp.status_code, "flashes": _flashes(ctx.client)}


@capture("edit a reservation (rows 29-33)")
def _(ctx):
    return _post(
        ctx,
        f"/reservations/edit/{_res_key(ctx.db, 'bravo-res')}",
        {"hostname": "bravo-renamed", "notes": "a new note", "dns_override": "10.71.0.9"},
    )


@capture("edit a reservation of the other subnet")
def _(ctx):
    return _post(
        ctx,
        f"/reservations/edit/{_res_key(ctx.db, 'hotel')}",
        {"hostname": "hotel-renamed", "notes": "", "dns_override": ""},
    )


@capture("delete a reservation (row 34)")
def _(ctx):
    return _post(ctx, f"/reservations/delete/{_res_key(ctx.db, 'foxtrot-res')}", {})


@capture("delete a reservation of the other subnet")
def _(ctx):
    return _post(ctx, f"/reservations/delete/{_res_key(ctx.db, 'hotel')}", {})


@capture("bulk delete, one of each subnet (row 37)")
def _(ctx):
    keys = [_res_key(ctx.db, name) for name in ("bravo-res", "hotel")]
    return _post(ctx, "/reservations/bulk-delete", {"res_keys[]": keys})


@capture("add a reservation (rows 27, 30)")
def _(ctx):
    return _post(
        ctx,
        "/reservations/add",
        {
            "ip": "10.71.0.40",
            "mac": "aa:71:00:00:00:40",
            "hostname": "new-east",
            "notes": "added",
            "dns_override": "",
            "subnet_id": "71",
        },
    )


@capture("add a reservation in the other subnet")
def _(ctx):
    return _post(
        ctx,
        "/reservations/add",
        {
            "ip": "10.72.0.40",
            "mac": "aa:72:00:00:00:40",
            "hostname": "new-west",
            "notes": "",
            "dns_override": "",
            "subnet_id": "72",
        },
    )


@capture("add a reservation at an address that is reserved")
def _(ctx):
    return _post(
        ctx,
        "/reservations/add",
        {
            "ip": "10.71.0.11",
            "mac": "aa:71:00:00:00:41",
            "hostname": "new-east",
            "notes": "",
            "dns_override": "",
            "subnet_id": "71",
        },
    )


def _csv(resp):
    return [line for line in _norm(resp.get_data(as_text=True)).splitlines() if line]


@capture("export every reservation (row 35)")
def _(ctx):
    resp = _session(ctx).get("/reservations/export")
    return {"status": resp.status_code, "lines": _csv(resp)}


@capture("bulk export, one of each subnet (row 38)")
def _(ctx):
    keys = [_res_key(ctx.db, name) for name in ("bravo-res", "hotel", "printer-global")]
    resp = _session(ctx).post("/reservations/bulk-export", data={"res_keys[]": keys})
    return {"status": resp.status_code, "lines": _csv(resp), "flashes": _flashes(ctx.client)}


CSV = (
    "ip,mac,hostname,subnet_id\n"
    "10.71.0.41,aa:71:00:00:00:41,csv-one,71\n"
    "10.72.0.41,aa:72:00:00:00:41,csv-two,72\n"
    "10.71.0.11,aa:71:00:00:00:42,csv-one,71\n"  # an address that is reserved
    "10.71.0.43,aa:71:00:00:00:11,csv-one,71\n"  # a client that has a reservation in that subnet
    "not-an-address,aa:71:00:00:00:44,csv-one,71\n"
)


def _import(ctx, dry):
    return _post(
        ctx,
        "/reservations/import" + ("?dry_run=1" if dry else ""),
        {"csv_file": (io.BytesIO(CSV.encode()), "q263.csv")},
        content_type="multipart/form-data",
    )


@capture("import a CSV, as a dry run (row 36)")
def _(ctx):
    return _import(ctx, True)


@capture("import a CSV")
def _(ctx):
    return _import(ctx, False)


def _api(ctx, method, path, **kwargs):
    KEA_CALLS.clear()
    resp = getattr(ctx.client, method)(path, headers=_key(ctx.who), **kwargs)
    return {"status": resp.status_code, "body": _norm(resp.get_json(silent=True)), "kea": _calls()}


@capture("api v1 reservations (row 6)")
def _(ctx):
    return _api(ctx, "get", "/api/v1/reservations")


@capture("api v1 reservations, one subnet and a limit")
def _(ctx):
    return _api(ctx, "get", "/api/v1/reservations?subnet=72&limit=1")


@capture("api v1 reservation create (row 7)")
def _(ctx):
    body = {"subnet_id": 71, "ip": "10.71.0.45", "mac": "aa:71:00:00:00:45", "hostname": "new-east"}
    return {**_api(ctx, "post", "/api/v1/reservations", json=body), "after": _hosts(ctx.db)}


@capture("api v1 reservation create, in the other subnet")
def _(ctx):
    body = {"subnet_id": 72, "ip": "10.72.0.45", "mac": "aa:72:00:00:00:45", "hostname": "new-west"}
    return _api(ctx, "post", "/api/v1/reservations", json=body)


@capture("api v1 reservation delete (row 8)")
def _(ctx):
    return _api(ctx, "delete", f"/api/v1/reservations/{_host_id(ctx.db, 'foxtrot-res')}")


@capture("api v1 reservation delete, of the other subnet")
def _(ctx):
    return _api(ctx, "delete", f"/api/v1/reservations/{_host_id(ctx.db, 'hotel')}")


@capture("api v1 reservation delete, no such reservation")
def _(ctx):
    return _api(ctx, "delete", "/api/v1/reservations/999999")


@capture("top devices (row 12)")
def _(ctx):
    resp = _session(ctx).get("/api/top-devices")
    return {"status": resp.status_code, "body": _norm(resp.get_json(silent=True))}


@capture("metrics, the reservation lines (row 15)", who="none")
def _(ctx):
    cfg = extensions.cfg
    if not cfg.has_section("server"):
        cfg.add_section("server")
    before = (cfg.get("server", "metrics_token", fallback=None), cfg.get("server", "metrics_open", fallback=None))
    cfg.set("server", "metrics_token", "")
    cfg.set("server", "metrics_open", "true")
    try:
        resp = ctx.client.get("/metrics")
    finally:
        for option, value in zip(("metrics_token", "metrics_open"), before, strict=True):
            if value is None:
                cfg.remove_option("server", option)
            else:
                cfg.set("server", option, value)
    lines = [ln for ln in resp.get_data(as_text=True).splitlines() if ln.startswith("jen_subnet_reserved_hosts")]
    return {"status": resp.status_code, "lines": sorted(lines)}


@capture("devices page (row 19)")
def _(ctx):
    return _page(ctx, "/devices")


@capture("search, the reservations it finds (row 39)")
def _(ctx):
    resp = _session(ctx).get("/search?q=res&list=1")
    page = resp.get_data(as_text=True)
    return {
        "status": resp.status_code,
        "titles": sorted(
            t
            for t in (base._text(x) for x in re.findall(r'class="card-title"[^>]*>(.*?)</span>', page, flags=re.S))
            if re.search(r"\(\d+\)", t)
        ),
        "copies": sorted(re.findall(r'data-copy="([^"]*)"', page)),
    }


capture("ip map of subnet 71, with the added reservations (row 24)")(base._ipmap(EAST))
capture("ip map of subnet 72, with the added reservations")(base._ipmap(WEST))


@capture("a client's reservations, by hardware address and by client id (row 48)", who="none")
def _(ctx):
    from jen.services import client_subject

    return _norm(
        {
            "by mac": client_subject.load_reservations4(hw_hex="AA7100000011"),
            "by client id": client_subject.load_reservations4(cid_hex="AA7100000010"),
            # the statement has no ORDER BY, and MySQL 8 and MariaDB answer its two rows in different orders: the record holds the rows, by address
            "both": sorted(
                client_subject.load_reservations4(hw_hex="AA7100000012", cid_hex="AA7100000010"),
                key=lambda row: row["ip"],
            ),
            "nobody": client_subject.load_reservations4(hw_hex="AA7100000099"),
            "nothing asked": client_subject.load_reservations4(),
        }
    )


@capture("which subnet a client with only a reservation is in (row 46)", who="none")
def _(ctx):
    from jen.services import client_subject

    return {
        "reserved in 72, no lease": client_subject.client_subnet_for_mac("aa:72:00:00:00:99"),
        "global reservation only counts its lease": client_subject.client_subnet_for_mac("aa:71:00:00:00:12"),
        "by duid, not a hardware address": client_subject.client_subnet_for_mac("00:01:00:01:2a:00"),
    }


@capture("the clients of a reserved hostname (row 50)", who="none")
def _(ctx):
    # (Q288, MX) "east only" changed on purpose: the name is a GLOBAL reservation's, which a limited account no longer finds
    from jen.services import client_subject

    return {
        "everyone": sorted(client_subject.macs_for_hostname("printer-global")),
        "east only": sorted(client_subject.macs_for_hostname("printer-global", accessible_ids={EAST})),
        "a west name, east only": sorted(client_subject.macs_for_hostname("hotel", accessible_ids={EAST})),
        "by duid": sorted(client_subject.macs_for_hostname("duid-res")),
    }


@capture("the doctor's reservation rows (row 54)", who="none")
def _(ctx):
    from jen.services import health

    return sorted(_norm(list(health._doctor_hosts())), key=lambda r: (r["hostname"] or "", r["identifier"]))


@capture("problems sweep, an address held by another client (row 44)", who="none")
def _(ctx):
    from jen.services import client_problems

    rows = sorted(_norm(list(client_problems._held_rows())), key=lambda r: r["ip"])
    return {"rows": rows, "problems": _norm(client_problems.from_held(list(client_problems._held_rows())))}


@capture("the history snapshot (row 58)", who="none")
def _(ctx):
    from jen.services import alerts

    with ctx.db.cursor() as cur:
        cur.execute("DELETE FROM lease_history")
    ctx.db.commit()
    alerts.take_lease_snapshot()
    ctx.db.commit()
    with ctx.db.cursor() as cur:
        cur.execute(
            "SELECT subnet_id, active_leases, dynamic_leases, reserved_leases, pool_size, pool_used FROM lease_history ORDER BY subnet_id"
        )
        rows = cur.fetchall()
    ctx.db.commit()
    return _norm(rows)


@capture("the daily summary (row 59)", who="none")
def _(ctx):
    from jen.services import alerts

    text = alerts._build_daily_summary()
    return [line for line in _norm(text).splitlines() if "Q259" in line]


@capture("the stale-reservation alert's lookups (row 63)", who="none")
def _(ctx, monkeypatch=None):
    from jen.models.db import kea_db
    from jen.services import alerts

    told = []
    original = alerts.notify_condition
    alerts.notify_condition = lambda kind, subject, active, kwargs=None, **kw: told.append(
        [kind, subject, active, kwargs]
    )
    cleared = alerts._clear_orphan_states
    alerts._clear_orphan_states = lambda kind, live: told.append(["cleared but", kind, sorted(live)])
    try:
        with kea_db() as conn, conn.cursor() as cur:
            alerts.check_stale_reservation_alerts(cur)
    finally:
        alerts.notify_condition = original
        alerts._clear_orphan_states = cleared
    for entry in told:
        if isinstance(entry[-1], dict) and "days" in entry[-1]:
            entry[-1]["days"] = "<days>"
    return _norm(told)


@capture("ipv6 reservation counts (row 66)", who="none")
def _(ctx):
    from jen.services import kea6

    return _norm(
        {"default": kea6.count_reservations6_by_subnet(), "none asked": kea6.count_reservations6_by_subnet([])}
    )


@capture("ipv6 reservations (row 67)", who="none")
def _(ctx):

    return _norm(
        {
            "every subnet": _res6(),
            "subnet 61": _res6(61),
            "no such subnet": _res6(62),
        }
    )


# ── the test ──────────────────────────────────────────────────────────────────


class _Ctx:
    def __init__(self, client, db, who):
        self.client, self.db, self.who = client, db, who


def _cases():
    for name, (who, _fn) in CAPTURES.items():
        for asked in ("all", "east") if who == "both" else ("none",):
            yield pytest.param(name, asked, id=f"{name} [{asked}]")


_WRITTEN = {}


@pytest.fixture(scope="module")
def vectors():
    if WRITE:
        yield None
        VECTORS.write_text(
            json.dumps(_WRITTEN, indent=1, sort_keys=True, ensure_ascii=True) + "\n", encoding="utf-8", newline="\n"
        )
        return
    yield json.loads(VECTORS.read_text(encoding="utf-8"))


class TestEveryReservationReaderAnswersWhatItAnswered:
    @pytest.mark.parametrize("name, who", list(_cases()))
    def test_the_answer_is_the_recorded_one(self, name, who, client, db, vectors):
        answer = json.loads(json.dumps(CAPTURES[name][1](_Ctx(client, db, who)), sort_keys=True, default=str))
        if WRITE:
            _WRITTEN.setdefault(name, {})[who] = answer
            return
        assert name in vectors and who in vectors[name], f"no recorded answer for {name!r} as {who!r}"
        assert answer == vectors[name][who], f"{name!r} as {who!r} no longer answers what it answered before the move"


class TestTheRecord:
    """The vector file itself: whole, and saying what the data set says."""

    def _vectors(self):
        return json.loads(VECTORS.read_text(encoding="utf-8"))

    def test_it_holds_every_capture_for_every_asker_and_nothing_else(self):
        vectors = self._vectors()
        assert sorted(vectors) == sorted(CAPTURES)
        for name, (who, _fn) in CAPTURES.items():
            assert sorted(vectors[name]) == (["all", "east"] if who == "both" else ["none"]), name

    def test_no_moment_and_no_row_id_is_recorded(self):
        text = VECTORS.read_text(encoding="utf-8")
        assert not re.search(r"20\d\d-\d\d-\d\d", text)
        assert not re.search(r'"(?:host_id|option_id|reservation_id|deleted)": \d', text)
        assert datetime.date.today().isoformat() not in text

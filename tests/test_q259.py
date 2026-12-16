"""
tests/test_q259.py
──────────────────
Q259: what every reader of Kea's LEASES answers today, written down before any of them moves.

7.3.0 puts one door (`jen/services/kea_store/`) in front of Kea's database. Its first engine is today's SQL, moved and not rewritten, so the move is
right when every caller answers what it answered. This file is that "what it answered": each capture below calls one route or one function on ONE seeded
data set - as an account that sees every subnet, as one that sees subnet 71 only, or with no account where the function takes none - and compares the
normalized answer with `tests/vectors/q259_leases.json`, which was written from the code BEFORE the move (commit `f141e75`).

The rule for whoever moves a caller: these tests pass UNCHANGED. A capture that differs after a move is the move's defect. The vector file is rewritten
only by a Q that changes an answer on purpose and says so (`JEN_Q259_WRITE=1` writes it; no test run in CI sets it).

What is normalized, and only this: a moment (ISO, or `YYYY-MM-DD HH:MM`) is `<t>`, a clock time is `<clock>`; a read whose SQL has no ORDER BY is
sorted. Every other value is the caller's own. The data set keeps each lease at least 100 seconds from every boundary a caller draws (the hour of
"expires soon", the dashboard's window), so a slow run reads what a fast one does.

Rows of the inventory (`pass/q73-plan/inventory.md`) this file holds: 1-5, 9-11, 13, 14, 18, 20-25, 39-43, 45-47, 49-53, 57, 61, 64, 65. The alert
loop's reads (58-60) are held when they move (R13), with the reservation half.
"""

import datetime
import hashlib
import html as html_lib
import json
import os
import re
from pathlib import Path

import pytest

from jen import extensions
from jen.services import kea as kea_svc

VECTORS = Path(__file__).parent / "vectors" / "q259_leases.json"
WRITE = os.environ.get("JEN_Q259_WRITE") == "1"

EAST, WEST = 71, 72
SUBNETS = {EAST: {"name": "Q259 East", "cidr": "10.71.0.0/24"}, WEST: {"name": "Q259 West", "cidr": "10.72.0.0/24"}}
SUBNETS6 = {61: {"name": "Q259 Six", "cidr": "2001:db8:259::/64"}}
POOLS = {EAST: ["10.71.0.8 - 10.71.0.20"], WEST: ["10.72.0.10 - 10.72.0.12", "10.72.0.13/32"]}
ROAMER = "AA7100000017"

# (address, hardware address, hostname, state, seconds until expire, valid lifetime, subnet)
LEASES = [
    ("10.71.0.10", "AA7100000010", "alpha", 0, 3500, 3600, EAST),  # issued 100 s ago; inside the hour by 100 s
    ("10.71.0.11", "AA7100000011", "bravo", 0, 80000, 86400, EAST),  # its client has a reservation in its own subnet
    ("10.71.0.12", "AA7100000012", "Printer-Hall", 0, 1800, 7200, EAST),
    ("10.71.0.13", "AA7100000013", "charlie", 0, -600, 3600, EAST),  # past its expiry, Kea has not reclaimed it
    ("10.71.0.14", "AA7100000014", "delta", 1, 5000, 86400, EAST),  # declined
    ("10.71.0.15", "AA7100000015", "echo", 2, -9000, 3600, EAST),  # reclaimed
    ("10.71.0.16", "AA7100000016", None, 0, 3000, 3600, EAST),  # no hostname
    ("10.71.0.17", ROAMER, "roamer", 0, 2500, 3600, EAST),
    ("10.72.0.10", ROAMER, "roamer", 0, -100, 3600, WEST),  # the roamer's earlier lease, in the subnet it left
    ("10.72.0.11", "AA7200000011", "foxtrot", 0, 4000, 43200, WEST),  # its client has a reservation in ANOTHER subnet
    ("10.72.0.12", "AA7200000012", "golf", 1, 6000, 86400, WEST),
    ("10.72.0.13", "AA7200000013", "hotel", 0, 1000, 1200, WEST),
]
# (identifier, identifier type, subnet, address, hostname)
HOSTS = [
    ("AA7100000011", 0, EAST, "10.71.0.11", "bravo-res"),
    ("AA7200000011", 0, EAST, "10.71.0.50", "foxtrot-res"),
    (
        "AA7100000010",
        3,
        EAST,
        "10.71.0.60",
        "alpha-by-client-id",
    ),  # a client-id reservation that spells alpha's hardware address
    ("AA7200000099", 0, WEST, "10.72.0.70", "hotel"),
]
# (address, duid, hardware address, hostname, state, seconds until expire, lease type, prefix length)
LEASES6 = [
    ("2001:db8:259::10", "000100012A00000061AA00000010", "AA6100000010", "six-a", 0, 3000, 0, 128),
    ("2001:db8:259::11", "000100012A00000061AA00000011", None, "six-b", 0, -500, 0, 128),
    ("2001:db8:259:100::", "000100012A00000061AA00000012", None, None, 0, 4000, 2, 56),
    ("2001:db8:259::13", "000100012A00000061AA00000013", None, "six-d", 1, 4000, 0, 128),
]
HOSTNAMES = sorted({row[2] for row in LEASES if row[2]} | {row[4] for row in HOSTS})
KEY_ALL, KEY_EAST = "q259-key-every-subnet", "q259-key-east-only"


# ── the data set ──────────────────────────────────────────────────────────────


def _seed(db):
    with db.cursor() as cur:
        for table in (
            "ipv6_reservations",
            "dhcp4_options",
            "dhcp6_options",
            "hosts",
            "lease4",
            "lease6",
            "lease_history",
        ):
            try:
                cur.execute(f"DELETE FROM {table}")  # nosec B608 - a fixed list; the test database is this suite's own
            except Exception:
                db.rollback()
        cur.execute("DELETE FROM api_keys WHERE name LIKE 'q259-%%'")
        for ip, mac, name, state, left, lifetime, subnet in LEASES:
            cur.execute(
                "INSERT INTO lease4 (address, hwaddr, client_id, valid_lifetime, expire, subnet_id, hostname, state, user_context) VALUES "
                "(INET_ATON(%s), UNHEX(%s), %s, %s, NOW() + INTERVAL %s SECOND, %s, %s, %s, %s)",
                (
                    ip,
                    mac,
                    b"\x01\xaa\x71\x00\x00\x00\x17" if ip == "10.71.0.17" else None,
                    lifetime,
                    left,
                    subnet,
                    name,
                    state,
                    '{"ISC": {"relay-info": {"remote-id": "q259"}}}' if ip == "10.71.0.17" else None,
                ),
            )
        for ident, kind, subnet, ip, name in HOSTS:
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) VALUES (UNHEX(%s), %s, %s, INET_ATON(%s), %s)",
                (ident, kind, subnet, ip, name),
            )
        for ip, duid, mac, name, state, left, kind, plen in LEASES6:
            cur.execute(
                "INSERT INTO lease6 (address, duid, valid_lifetime, expire, subnet_id, pref_lifetime, lease_type, iaid, prefix_len, hostname, hwaddr, state) "
                "VALUES (INET6_ATON(%s), UNHEX(%s), 7200, NOW() + INTERVAL %s SECOND, 61, 3600, %s, 259, %s, %s, UNHEX(%s), %s)",
                (ip, duid, left, kind, plen, name, mac, state),
            )
        for raw, scope in ((KEY_ALL, None), (KEY_EAST, [EAST])):
            cur.execute(
                "INSERT INTO api_keys (name, key_hash, key_prefix, created_by, subnet_access, active) VALUES (%s, %s, %s, 1, %s, 1)",
                (
                    raw,
                    hashlib.sha256(raw.encode()).hexdigest(),
                    raw[:8],
                    json.dumps(scope) if scope is not None else None,
                ),
            )
        cur.execute(
            "INSERT INTO devices (mac, device_name, last_ip, last_hostname, last_subnet_id) VALUES "
            "('aa:71:00:00:00:17', 'Roaming laptop', '10.71.0.17', 'roamer', 71), ('aa:72:00:00:00:13', NULL, '10.72.0.13', 'hotel', 72)"
        )
    db.commit()


def _unseed(db):
    with db.cursor() as cur:
        for table in ("hosts", "lease4", "lease6", "lease_history"):
            cur.execute(f"DELETE FROM {table}")  # nosec B608
        cur.execute("DELETE FROM api_keys WHERE name LIKE 'q259-%%'")
    db.commit()


def _kea_reply(*_a, **_kw):
    return {
        "result": 0,
        "text": "q259",
        "arguments": {
            "Dhcp4": {
                "subnet4": [
                    {"id": sid, "subnet": SUBNETS[sid]["cidr"], "pools": [{"pool": p} for p in POOLS[sid]]}
                    for sid in (EAST, WEST)
                ],
            }
        },
    }


@pytest.fixture(autouse=True)
def _the_data_set(db, mock_kea, monkeypatch):
    import jen.routes.api as api_routes

    monkeypatch.setattr(extensions, "SUBNET_MAP", dict(SUBNETS))
    monkeypatch.setattr(extensions, "SUBNET6_MAP", dict(SUBNETS6))
    monkeypatch.setattr(kea_svc, "kea_command", _kea_reply)
    monkeypatch.setattr(api_routes, "kea_command", _kea_reply)
    monkeypatch.setattr(api_routes, "get_active_kea_server", lambda: {"id": 1, "name": "Test Kea"})
    _seed(db)
    yield
    _unseed(db)


# ── who asks ──────────────────────────────────────────────────────────────────


def _sign_in(client, db, who):
    """`all`: an admin with every subnet (`users.subnet_access` NULL). `east`: an admin with subnet 71 only. The same role, made the same way: only the subnets differ."""
    from jen.models.user import hash_password

    scope = None if who == "all" else [EAST]
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO users (username, password, role, subnet_access) VALUES (%s, %s, 'admin', %s)",
            (f"q259-{who}", hash_password("testpass123"), json.dumps(scope) if scope is not None else None),
        )
        user_id = cur.lastrowid
    db.commit()
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with client.session_transaction() as sess:
        sess["_user_cache"] = {
            "id": user_id,
            "username": f"q259-{who}",
            "role": "admin",
            "session_timeout": None,
            "subnet_access": scope,
        }
        sess["_user_id"] = str(user_id)
        sess["_fresh"] = True
        sess["last_active"] = now
        sess["auth_at"] = now
    return client


def _key(who):
    return {"Authorization": f"Bearer {KEY_ALL if who == 'all' else KEY_EAST}"}


# ── reading an answer ─────────────────────────────────────────────────────────

_MOMENT = re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:\d\d| UTC)?")
_CLOCK = re.compile(r"(?<![0-9A-Fa-f:])\d\d:\d\d:\d\d(?![:0-9A-Fa-f])(?: UTC)?")


def _norm(value):
    if isinstance(value, dict):
        return {str(k): _norm(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_norm(v) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted(_norm(v) for v in value)
    if isinstance(value, (datetime.datetime, datetime.date)):
        return "<t>"
    if isinstance(value, (bytes, bytearray)):
        return "hex:" + bytes(value).hex()
    if isinstance(value, str):
        return _CLOCK.sub("<clock>", _MOMENT.sub("<t>", value))
    if isinstance(value, float):
        return round(value, 3)
    if value is None or isinstance(value, (int, bool)):
        return value
    return str(value)


def _text(fragment):
    return " ".join(html_lib.unescape(re.sub(r"<[^>]+>", " ", fragment)).split())


def _rows(page):
    """Each table row that names a seeded address or client: what its copy buttons carry, the seeded hostnames it prints, and its marks."""
    out = []
    for tr in re.findall(r"<tr\b.*?</tr>", page, flags=re.S):
        if not re.search(r"10\.7[12]\.0\.\d+|AA:7[12]:", tr, flags=re.I):
            continue
        words, copies = _text(tr), re.findall(r'data-copy="([^"]*)"', tr)
        if not copies:
            continue  # a header or a filter row that only echoes what was typed
        out.append(
            {
                "copies": copies,
                "names": [n for n in HOSTNAMES if re.search(rf"(?<![\w-]){re.escape(n)}(?![\w-])", words)],
                "reserved": "Reserved" in words,
                "soon": "Expires soon" in words,
                "box": "none"
                if "row-checkbox" not in tr
                else (
                    "disabled"
                    if re.search(r"row-checkbox[^>]*\bdisabled\b|\bdisabled\b[^>]*row-checkbox", tr)
                    else "open"
                ),
            }
        )
    return out


def _json(resp):
    return {"status": resp.status_code, "body": _norm(resp.get_json(silent=True))}


def _flashes(client):
    with client.session_transaction() as sess:
        return [[category, _norm(message)] for category, message in sess.pop("_flashes", [])]


def _lease_states(db):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT INET_NTOA(address) AS ip, state FROM lease4 ORDER BY address")
        return [[r["ip"], r["state"]] for r in cur.fetchall()]


def _leases_page(client, query):
    resp = client.get("/leases" + query)
    page = resp.get_data(as_text=True)
    summary = re.search(r'<p class="results-summary" id="leases-summary">(.*?)</p>', page, flags=re.S)
    return {
        "status": resp.status_code,
        "summary": _text(summary.group(1)) if summary else None,
        "rows": _rows(page),
        "flashes": _flashes(client),
    }


# ── the captures: (name, who may be asked, the call) ──────────────────────────
# `who` is "both" (asked as `all` and as `east`) or "none" (a function that takes no account).

CAPTURES = {}


def capture(name, who="both"):
    def wrap(fn):
        assert name not in CAPTURES, name
        CAPTURES[name] = (who, fn)
        return fn

    return wrap


def _api(path):
    def call(ctx):
        return _json(ctx.client.get(path, headers=_key(ctx.who)))

    return call


for _name, _path in [
    ("api v1 subnets (rows 1, 2)", "/api/v1/subnets"),
    ("api v1 leases (row 3)", "/api/v1/leases"),
    ("api v1 leases, mac contains", "/api/v1/leases?mac=aa:72"),
    ("api v1 leases, hostname contains", "/api/v1/leases?hostname=o"),
    ("api v1 leases, one subnet and a limit", "/api/v1/leases?subnet=71&limit=2"),
    ("api v1 leases, the other subnet by name", "/api/v1/leases?subnet=Q259%20West"),
    ("api v1 lease by mac, the roamer (row 4)", "/api/v1/leases/aa:71:00:00:00:17"),
    ("api v1 lease by mac, past its expiry", "/api/v1/leases/aa7100000013"),
    ("api v1 lease by mac, declined in the other subnet", "/api/v1/leases/aa-72-00-00-00-12"),
    ("api v1 lease by mac, nobody", "/api/v1/leases/aa7100000099"),
    ("api v1 device by mac, the roamer (row 5)", "/api/v1/devices/aa:71:00:00:00:17"),
    ("api v1 device by mac, in the other subnet", "/api/v1/devices/aa:72:00:00:00:13"),
]:
    capture(_name)(_api(_path))


def _session(ctx):
    return _sign_in(ctx.client, ctx.db, ctx.who)


@capture("dashboard, recent leases of half an hour (row 9)")
def _(ctx):
    resp = _session(ctx).get("/?hours=0.5", headers={"HX-Request": "true"})
    return {"status": resp.status_code, "rows": _rows(resp.get_data(as_text=True))}


@capture("dashboard, recent leases of a day")
def _(ctx):
    resp = _session(ctx).get("/?hours=24", headers={"HX-Request": "true"})
    return {"status": resp.status_code, "rows": _rows(resp.get_data(as_text=True))}


@capture("api stats (rows 10, 11)")
def _(ctx):
    answer = _json(_session(ctx).get("/api/stats"))
    body = answer["body"] or {}
    return {
        "status": answer["status"],
        "subnets": body.get("subnets"),
        "pool_sizes": body.get("pool_sizes"),
        "error": body.get("error"),
    }


@capture("recent leases fragment of an hour (row 13)")
def _(ctx):
    resp = _session(ctx).get("/api/recent-leases?hours=1")
    return {"status": resp.status_code, "rows": _rows(resp.get_data(as_text=True))}


@capture("metrics, the per-subnet lines (row 14)", who="none")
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
    lines = [
        ln
        for ln in resp.get_data(as_text=True).splitlines()
        if "Q259" in ln and ("active_leases" in ln or "reserved_hosts" in ln)
    ]
    return {"status": resp.status_code, "lines": sorted(lines)}


@capture("ddns reconcile, the rows it starts from (row 18)")
def _(ctx):
    from jen.routes import ddns

    client = _session(ctx)
    with client:
        client.get("/about")
        rows, expired = ddns._reconcile_rows()
    return {"rows": _norm(rows), "expired_names": _norm(expired)}


for _name, _query in [
    ("leases page (row 20)", ""),
    ("leases page, by address ascending", "?sort=ip&dir=asc"),
    ("leases page, by hostname ascending", "?sort=hostname&dir=asc"),
    ("leases page, by mac descending", "?sort=mac&dir=desc"),
    ("leases page, by subnet ascending", "?sort=subnet&dir=asc"),
    ("leases page, by obtained ascending", "?sort=obtained&dir=asc"),
    ("leases page, by expiry ascending", "?sort=expires&dir=asc"),
    ("leases page, search a hostname", "?search=roam&sort=ip&dir=asc"),
    ("leases page, search part of a mac", "?search=AA72&sort=ip&dir=asc"),
    ("leases page, search part of an address", "?search=10.71.0.1&sort=ip&dir=asc"),
    ("leases page, with the expired", "?expired=1&sort=ip&dir=asc"),
    ("leases page, the reserved", "?reserved=1&sort=ip&dir=asc"),
    ("leases page, expiring within the hour", "?expiring=1&sort=ip&dir=asc"),
    ("leases page, one subnet", "?subnet=72&sort=ip&dir=asc"),
    ("leases page, the last sixty minutes", "?minutes=60&sort=ip&dir=asc"),
    ("leases page, second page of two", "?per_page=2&page=2&sort=ip&dir=asc"),
]:

    def _page(ctx, _query=_query):
        return _leases_page(_session(ctx), _query)

    capture(_name)(_page)


@capture("delete stale leases (row 21)")
def _(ctx):
    resp = _session(ctx).post("/leases/delete-stale")
    return {"status": resp.status_code, "flashes": _flashes(ctx.client), "leases": _lease_states(ctx.db)}


def _release(ip):
    def call(ctx):
        resp = _session(ctx).post("/leases/release", data={"ip": ip})
        return {"status": resp.status_code, "flashes": _flashes(ctx.client), "leases": _lease_states(ctx.db)}

    return call


for _name, _ip in [
    ("release a lease (row 22)", "10.71.0.10"),
    ("release, the client has a reservation", "10.71.0.11"),
    ("release, the lease is past its expiry", "10.71.0.13"),
    ("release, a lease of the other subnet", "10.72.0.13"),
    ("release, a client reserved in another subnet", "10.72.0.11"),
    ("release, no address", ""),
]:
    capture(_name)(_release(_ip))


@capture("bulk release (row 23)")
def _(ctx):
    resp = _session(ctx).post(
        "/leases/bulk-release", data={"ips[]": ["10.71.0.10", "10.71.0.11", "10.71.0.13", "10.72.0.13", "10.71.0.16"]}
    )
    return {"status": resp.status_code, "flashes": _flashes(ctx.client), "leases": _lease_states(ctx.db)}


def _ipmap(subnet):
    def call(ctx):
        resp = _session(ctx).get(f"/ipmap?subnet={subnet}")
        page = resp.get_data(as_text=True)
        cells = re.findall(r'class="ip-cell (ip-[a-z]+)[^"]*"[^>]*aria-label="([^"]*)"', page)
        if not cells:
            cells = [(m[1], m[0]) for m in re.findall(r'aria-label="([^"]*)"[^>]*class="ip-cell (ip-[a-z]+)', page)]
        return {"status": resp.status_code, "cells": sorted([kind, html_lib.unescape(label)] for kind, label in cells)}

    return call


capture("ip map of subnet 71 (row 24)")(_ipmap(EAST))
capture("ip map of subnet 72")(_ipmap(WEST))


@capture("reports, the current figure of each subnet (row 25)")
def _(ctx):
    resp = _session(ctx).get("/reports")
    page = resp.get_data(as_text=True)
    return {
        "status": resp.status_code,
        "east": "Q259 East" in page,
        "west": "Q259 West" in page,
        "stat_values": [_text(v) for v in re.findall(r'class="stat-value"[^>]*>(.*?)</div>', page, flags=re.S)],
    }


@capture("search, part of a hostname (row 39)")
def _(ctx):
    return _search(ctx, "roam")


@capture("search, part of an address")
def _(ctx):
    return _search(ctx, "10.72.0")


@capture("search, part of a mac")
def _(ctx):
    return _search(ctx, "AA71")


def _search(ctx, q):
    resp = _session(ctx).get(f"/search?q={q}&list=1")
    page = resp.get_data(as_text=True)
    return {
        "status": resp.status_code,
        "titles": sorted(
            t
            for t in (_text(x) for x in re.findall(r'class="card-title"[^>]*>(.*?)</span>', page, flags=re.S))
            if re.search(r"\(\d+\)", t)
        ),
        "copies": sorted(re.findall(r'data-copy="([^"]*)"', page)),
    }


@capture("subnets page, active and pool use (row 40)")
def _(ctx):
    resp = _session(ctx).get("/subnets")
    page = resp.get_data(as_text=True)
    out = {"status": resp.status_code}
    for sid in (EAST, WEST):
        block = re.search(rf'id="subnet-{sid}".*?(?=id="subnet-\d+"|</main>|\Z)', page, flags=re.S)
        words = _text(block.group(0)) if block else ""
        out[str(sid)] = {
            "shown": bool(block),
            "active": re.findall(r"Active: ?([\d,]+)", words),
            "pool": re.findall(r"([\d,]+ of [\d,]+ \(\d+%\)|unavailable)", words),
            "level": re.findall(r"usage-(ok|warn|full|unknown)", block.group(0)) if block else [],
        }
    return out


@capture("delete a subnet that still has leases (row 41)")
def _(ctx):
    resp = _session(ctx).post(f"/subnets/delete/{EAST}")
    return {"status": resp.status_code, "flashes": _flashes(ctx.client)}


@capture("delete the other subnet")
def _(ctx):
    resp = _session(ctx).post(f"/subnets/delete/{WEST}")
    return {"status": resp.status_code, "flashes": _flashes(ctx.client)}


@capture("about, active leases per subnet (row 42)")
def _(ctx):
    resp = _session(ctx).get("/about")
    page = resp.get_data(as_text=True)
    return {
        "status": resp.status_code,
        "rows": [_text(tr) for tr in re.findall(r"<tr\b.*?</tr>", page, flags=re.S) if "Q259" in tr],
    }


@capture("setup wizard, the recent clients (row 57)")
def _(ctx):
    from jen.services import setup_wizard

    client = _session(ctx)
    with client:
        client.get("/about")
        return _norm(setup_wizard.recent_leases(limit=5))


@capture("problems sweep, the declined leases (row 43)", who="none")
def _(ctx):
    from jen.services import client_problems

    return _norm(client_problems._declined_rows())


@capture("problems sweep, lease expiries by address (row 45)", who="none")
def _(ctx):
    from jen.services import client_problems

    answer = client_problems._lease_expiries([row[0] for row in LEASES] + ["10.71.0.99", "not an address"])
    return {"addresses": sorted(answer), "kinds": sorted({type(v).__name__ for v in answer.values()})}


@capture("which subnet a client is in (row 46)", who="none")
def _(ctx):
    from jen.services import client_subject

    macs = [
        "aa:71:00:00:00:10",
        "aa:71:00:00:00:13",
        "aa:71:00:00:00:14",
        "aa:71:00:00:00:17",
        "aa:72:00:00:00:11",
        "aa:72:00:00:00:99",
        "aa:71:00:00:00:99",
    ]
    return {mac: client_subject.client_subnet_for_mac(mac) for mac in macs}


@capture("a client's leases, by mac and by address (row 47)", who="none")
def _(ctx):
    from jen.services import client_subject

    return _norm(
        {
            "roamer by mac": client_subject.load_leases4("aa:71:00:00:00:17"),
            "past expiry by mac": client_subject.load_leases4("aa:71:00:00:00:13"),
            "declined by mac": client_subject.load_leases4("aa:71:00:00:00:14"),
            "by address": client_subject.load_leases4("", "10.71.0.16"),
            "by address, past expiry": client_subject.load_leases4("", "10.72.0.10"),
        }
    )


@capture("who holds an address (row 49)", who="none")
def _(ctx):
    from jen.services import client_subject

    return {
        ip: client_subject.mac_from_ip(ip)
        for ip in ("10.71.0.10", "10.71.0.13", "10.71.0.14", "10.72.0.13", "10.71.0.99")
    }


@capture("the clients of a hostname (row 50)", who="none")
def _(ctx):
    from jen.services import client_subject

    return _norm(
        {
            "roamer": client_subject.macs_for_hostname("roamer"),
            "ROAMER": client_subject.macs_for_hostname("ROAMER"),
            "hotel": client_subject.macs_for_hostname("hotel"),
            "hotel, subnet 71 only": client_subject.macs_for_hostname("hotel", {EAST}),
            "charlie": client_subject.macs_for_hostname("charlie"),
            "nobody": client_subject.macs_for_hostname("q259-nobody"),
        }
    )


@capture("explain, leases inside a pool (row 51)", who="none")
def _(ctx):
    from jen.services import explain_context

    return {
        "71 whole pool": explain_context.pool_used(EAST, "10.71.0.8 - 10.71.0.20"),
        "71 part": explain_context.pool_used(EAST, "10.71.0.12-10.71.0.16"),
        "72 as a prefix": explain_context.pool_used(WEST, "10.72.0.8/29"),
        "71 asked of 72's range": explain_context.pool_used(EAST, "10.72.0.10 - 10.72.0.13"),
        "unreadable": explain_context.pool_used(EAST, "not a pool"),
    }


@capture("explain, who holds a reserved address (row 52)", who="none")
def _(ctx):
    from jen.services import explain_context

    return _norm(
        {
            "another client": explain_context.holder_of("10.71.0.10", "aa:71:00:00:00:99"),
            "the same client": explain_context.holder_of("10.71.0.10", "aa:71:00:00:00:10"),
            "past expiry": explain_context.holder_of("10.71.0.13", "aa:71:00:00:00:99"),
            "outside the caller's subnets": explain_context.holder_of("10.72.0.13", "aa:71:00:00:00:99", {EAST}),
            "inside them": explain_context.holder_of("10.72.0.13", "aa:71:00:00:00:99", {WEST}),
        }
    )


@capture("the hostname of a connecting client (row 53)", who="none")
def _(ctx):
    from jen.services import fingerprint

    return {
        ip: fingerprint.client_hostname(ip)
        for ip in ("10.71.0.12", "10.71.0.13", "10.71.0.16", "10.72.0.13", "10.71.0.99")
    }


@capture("pool consumption (row 61)", who="none")
def _(ctx):
    from jen.models.db import kea_db
    from jen.services import pools

    with kea_db() as conn, conn.cursor() as cur:
        return {
            "71 strings": pools.consumption(cur, EAST, ["10.71.0.8 - 10.71.0.20"]),
            "71 dicts": pools.consumption(
                cur, EAST, [{"pool": "10.71.0.8-10.71.0.12"}, {"pool": "10.71.0.11-10.71.0.17"}]
            ),
            "72 two ranges": pools.consumption(cur, WEST, [{"pool": p} for p in POOLS[WEST]]),
            "72 a prefix": pools.consumption(cur, WEST, ["10.72.0.0/24"]),
            "71 nothing readable": pools.consumption(cur, EAST, ["not a pool"]),
        }


_KEEP6 = (
    "address",
    "duid_hex",
    "mac",
    "mac_source",
    "valid_lifetime",
    "subnet_id",
    "pref_lifetime",
    "lease_type",
    "lease_type_name",
    "iaid",
    "prefix_len",
    "hostname",
    "state",
    "expired",
)


@capture("ipv6 leases (row 64)", who="none")
def _(ctx):
    from jen.services import kea6
    from jen.services.kea_store import Scope

    def keep(rows):
        return _norm([{k: row.get(k) for k in _KEEP6} for row in rows])

    return {
        "active": keep(kea6.list_lease6(scope=Scope.ALL)),
        "with the expired": keep(kea6.list_lease6(show_expired=True, scope=Scope.ALL)),
        "one subnet": keep(kea6.list_lease6(subnet_id=61, scope=Scope.ALL)),
        "another subnet": keep(kea6.list_lease6(subnet_id=62, scope=Scope.ALL)),
        "prefixes": keep(kea6.list_lease6(lease_type=2, scope=Scope.ALL)),
        "by duid": keep(kea6.list_lease6(duid_hex="000100012A00000061AA00000010", scope=Scope.ALL)),
        "by address": keep(kea6.list_lease6(address="2001:db8:259::10", scope=Scope.ALL)),
        "search a hostname": keep(kea6.list_lease6(search="six", scope=Scope.ALL)),
        "search an address": keep(kea6.list_lease6(search="2001:db8:259::10", scope=Scope.ALL)),
    }


@capture("ipv6 lease counts (row 65)", who="none")
def _(ctx):
    from jen.services import kea6

    return _norm({"the map": kea6.count_lease6_by_subnet(), "asked": kea6.count_lease6_by_subnet([61, 62])})


# ── the tests ─────────────────────────────────────────────────────────────────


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


class TestEveryLeaseReaderAnswersWhatItAnswered:
    @pytest.mark.parametrize("name, who", list(_cases()))
    def test_the_answer_is_the_recorded_one(self, name, who, client, db, vectors):
        answer = json.loads(json.dumps(CAPTURES[name][1](_Ctx(client, db, who)), sort_keys=True))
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
        recorded = self._vectors()
        want = {name: {"all", "east"} if who == "both" else {"none"} for name, (who, _fn) in CAPTURES.items()}
        assert {name: set(by) for name, by in recorded.items()} == want
        assert len(CAPTURES) == 65

    def test_an_account_with_subnet_71_only_is_never_told_an_address_of_subnet_72(self):
        """The subnet restriction, read off the record: no answer given to the restricted asker carries an address of the subnet it may not see."""
        told = {name: by["east"] for name, by in self._vectors().items() if "east" in by}
        assert len(told) == 52
        for answer in told.values():
            if isinstance(answer, dict):
                answer.pop(
                    "leases", None
                )  # the table as this test read it afterward, not something the account was told
        leaks = sorted(name for name, answer in told.items() if "10.72.0." in json.dumps(answer))
        assert leaks == EAST_IS_TOLD_OF_WEST, leaks

    def test_the_two_askers_differ_where_the_data_differs(self):
        recorded = self._vectors()
        same = sorted(name for name, by in recorded.items() if "east" in by and by["east"] == by["all"])
        assert same == SAME_FOR_BOTH, same

    def test_no_moment_is_recorded(self):
        text = VECTORS.read_text(encoding="utf-8")
        assert not re.search(r"20\d\d-\d\d-\d\d", text) and "<t>" in text

    def test_the_figures_the_data_set_was_built_for(self):
        """Six facts worked out by hand from LEASES and HOSTS, so the record is not only "whatever the code said"."""
        recorded = self._vectors()
        stats = recorded["api stats (rows 10, 11)"]["all"]["subnets"]
        assert (stats["71"]["active"], stats["72"]["active"]) == (5, 2), "state 0 and not past expiry"
        assert (stats["71"]["dynamic"], stats["72"]["dynamic"]) == (4, 2), (
            "bravo is reserved in its own subnet; foxtrot's reservation is in another"
        )
        assert (stats["71"]["pool_used"], stats["72"]["pool_used"]) == (5, 2)
        assert recorded["problems sweep, the declined leases (row 43)"]["none"] == [
            {"ip": "10.72.0.12", "mac_hex": "AA7200000012", "subnet_id": 72},
            {"ip": "10.71.0.14", "mac_hex": "AA7100000014", "subnet_id": 71},
        ], "declined and not past expiry, latest expiry first"
        assert recorded["leases page (row 20)"]["all"]["summary"].startswith("7 active leases")
        assert recorded["leases page (row 20)"]["east"]["summary"].startswith("5 active leases")
        after = dict(map(tuple, recorded["delete stale leases (row 21)"]["all"]["leases"]))
        assert "10.71.0.13" in after and "10.71.0.14" not in after and "10.71.0.15" not in after, (
            "state decides, not the expiry"
        )


# Reviewed lists (each name is a capture above; a change to either is a change to what an account is told).
# The restricted asker is told an address of subnet 72 in these answers, and why each is so today:
EAST_IS_TOLD_OF_WEST = [
    "release, a client reserved in another subnet",  # the sentence repeats the address the account typed: "No active lease found for <it>."
    "release, a lease of the other subnet",  # the same sentence; the lease is not released
]
# The two askers get the same answer here: what is asked about is in subnet 71, or is nobody's.
SAME_FOR_BOTH = [
    "api v1 device by mac, the roamer (row 5)",
    "api v1 lease by mac, nobody",
    "api v1 lease by mac, past its expiry",
    "api v1 lease by mac, the roamer (row 4)",
    "api v1 leases, one subnet and a limit",
    "delete a subnet that still has leases (row 41)",
    "ip map of subnet 71 (row 24)",
    "leases page, search a hostname",  # the roamer's lease in subnet 72 is past its expiry, so neither asker is shown it
    "leases page, search part of an address",
    "leases page, the last sixty minutes",  # nobody is shown a lease: see TestWhatTheRecordShowsThatIsNotRight
    "release a lease (row 22)",
    "release, no address",
    "release, the client has a reservation",
    "release, the lease is past its expiry",
]


class TestWhatTheRecordShowsThatIsNotRight:
    """Written down, not fixed: this file records, and a fix is a Q of its own that rewrites the vector on purpose."""

    def test_the_minutes_window_of_the_leases_page_shows_no_lease(self):
        """`/leases?minutes=60` compares `FROM_UNIXTIME(l.expire)` with a moment, and `expire` is a TIMESTAMP, not a number: the comparison is never true, so
        the window shows nothing, for every account. Seven leases are active in the data set and every one expires later than an hour ago."""
        recorded = json.loads(VECTORS.read_text(encoding="utf-8"))["leases page, the last sixty minutes"]
        assert recorded["all"]["summary"] == "0 active leases" and recorded["all"]["rows"] == []
        assert recorded["east"] == recorded["all"]

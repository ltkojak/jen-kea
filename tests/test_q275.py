"""
tests/test_q275.py
──────────────────
Q275: what every IPv6 read of the product answers today on the SQL engine, written down before any of them moves.

`tests/test_q259.py` is the record of the IPv4 lease reads and `tests/test_q263.py` of the reservation reads. This file is their twin for IPv6. The next Q moves every IPv6 read
behind the store's door (`jen/services/kea_store/`) and adds a second engine, so the move is right when each caller answers what it answered here. Each capture below calls one
function or one route on ONE seeded data set (two v6 subnets: 275 paired with the v4 subnet 7501 a restricted account has, 276 paired with none) and compares the normalized
answer with `tests/vectors/q275_ipv6_on_sql.json`.

Three askers, written under their own key in the vector: `all` (an account that sees every subnet), `east` (an account that sees the v4 subnet 7501 only), `off` (the `all` account
with the `ipv6_enabled` setting off). A function that takes no account is asked as `none` and, with the setting off, as `off`.

The record is behavior, right or wrong. An answer that is wrong is written as it is and carries a comment `# (Q275) recorded, not endorsed: ...` where this file names it
(`TestWhatTheRecordShowsThatIsNotRight`). A diff of the vector is the review: the file is rewritten only by a Q that changes an answer on purpose and says so
(`JEN_Q275_WRITE=1 python3 -m pytest tests/test_q275.py` writes it; no test run in CI sets it).

The rule for whoever moves a caller: these tests pass UNCHANGED.

Normalized, and only this: a moment is `<t>`, a database row id (`host_id`, `reservation_id`) is its rank among the ids of that answer, an address is its text (the BINARY(16)
column is read back as sixteen bytes, shown as hex where a function returns them raw). A page is recorded by what it SHOWS: its status, where it sent the caller, the identifiers
(addresses, DUIDs, hostnames, MACs, subnet names) found in its body, and the sentences of a short fixed list; never the whole HTML.

The data set keeps every lease at least 100 seconds from every boundary a reader draws (the expiry of a lease is plus or minus several minutes, never seconds).
"""

import ast
import datetime
import html as html_lib
import ipaddress
import json
import os
import re
from pathlib import Path

import pytest

from jen import extensions
from jen.services import access, kea6, kea_store
from jen.services import kea as kea_svc

ROOT = Path(__file__).resolve().parent.parent
VECTORS = Path(__file__).parent / "vectors" / "q275_ipv6_on_sql.json"
WRITE = os.environ.get("JEN_Q275_WRITE") == "1"

SIX_A, SIX_B = 275, 276
FOUR_A, FOUR_B = 7501, 7502
SUBNETS4 = {
    FOUR_A: {"name": "Q275 Four A", "cidr": "10.75.1.0/24"},
    FOUR_B: {"name": "Q275 Four B", "cidr": "10.75.2.0/24"},
}
SUBNETS6 = {
    SIX_A: {"name": "Q275 Six A", "cidr": "2001:db8:275:a::/64", "paired_subnet4_id": FOUR_A},
    SIX_B: {"name": "Q275 Six B", "cidr": "2001:db8:275:b::/64", "paired_subnet4_id": None},
}
BLOCK = {SIX_A: "2001:db8:275:a:", SIX_B: "2001:db8:275:b:"}
LETTER = {SIX_A: "a", SIX_B: "b"}
BYTE = {SIX_A: 0x0A, SIX_B: 0x0B}


# ── the data set ──────────────────────────────────────────────────────────────


#: the names of an IPv6 reservation every caller read until Q277: what this record compares (the door's rows carry more)
_LEGACY6 = ("host_id", "duid_hex", "dhcp_identifier_type", "subnet_id", "hostname", "client_classes", "reservations")


def _legacy6(hosts):
    return [{name: host[name] for name in _LEGACY6} for host in hosts]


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


def _mac(subnet, n):
    return f"0275{BYTE[subnet]:02X}00{n:04X}"


def _duid(kind, subnet, n):
    """`en`: DUID-EN (no MAC inside). `llt`: DUID-LLT (a MAC inside). `ll`: DUID-LL (a MAC inside)."""
    if kind == "en":
        return "0002" + "00000275" + f"{BYTE[subnet]:02X}{n:02X}"
    if kind == "llt":
        return "0001" + "0001" + "00000275" + _mac(subnet, n)
    return "0003" + "0001" + _mac(subnet, n)


def _colons(text):
    return ":".join(text[i : i + 2] for i in range(0, len(text), 2))


def _leases_of(subnet):
    """(address, duid, hardware address, hostname, state, seconds until expire, lease type, prefix length, iaid, valid lifetime), in each v6 subnet."""
    p, x = BLOCK[subnet], LETTER[subnet]
    return [
        (f"{p}:1", _duid("en", subnet, 1), None, f"{x}-one", 0, 3000, 0, 128, 1, 3600),  # a current IA_NA, DUID-EN
        (f"{p}:2", _duid("ll", subnet, 2), _mac(subnet, 2), f"{x}-two", 0, 3000, 0, 128, 1, 3600),  # hwaddr set
        (f"{p}:3", _duid("llt", subnet, 3), None, f"{x}-three", 0, 3000, 0, 128, 1, 3600),  # DUID-LLT: a MAC, no hwaddr
        (
            f"{p}:4",
            _duid("en", subnet, 1),
            None,
            f"{x}-one",
            0,
            2500,
            0,
            128,
            1,
            3600,
        ),  # a second address of the SAME duid and iaid as :1
        (f"{p}:5", _duid("en", subnet, 5), None, f"{x}-five", 0, -600, 0, 128, 1, 3600),  # past its expiry, state 0
        (f"{p}:6", _duid("en", subnet, 6), None, None, 1, 4000, 0, 128, 1, 3600),  # declined
        (f"{p}:7", _duid("en", subnet, 7), None, f"{x}-seven", 3, 4000, 0, 128, 1, 3600),  # released
        (f"{p}:8", _duid("en", subnet, 8), None, f"{x}-eight", 0, None, 0, 128, 1, 4294967295),  # infinite
        (f"{p}:9", _duid("en", subnet, 9), None, f"{x}-nine", 0, 3000, 1, 128, 4, 3600),  # IA_TA
        (f"{p}100::", _duid("llt", subnet, 3), None, f"{x}-three", 0, 3000, 2, 56, 2, 3600),  # IA_PD of the DUID of :3
    ]


# (key, subnet, identifier, identifier type, hostname, [(address, prefix length, type, iaid)])
def _hosts_of(subnet):
    p, x = BLOCK[subnet], LETTER[subnet]
    if subnet == SIX_B:
        return [("duid", subnet, _duid("en", subnet, 0x42), 1, f"{x}-res-duid", [(f"{p}:50", 128, 0, 1)])]
    return [
        ("duid", subnet, _duid("llt", subnet, 3), 1, f"{x}-res-duid", [(f"{p}:50", 128, 0, 1)]),
        ("hw", subnet, _mac(subnet, 0xF0), 0, f"{x}-res-hw", [(f"{p}:51", 128, 0, None), (f"{p}200::", 56, 2, None)]),
        ("name", subnet, _duid("en", subnet, 0x40), 1, f"{x}-res-name", []),  # a hostname and nothing else
        ("two", subnet, _duid("en", subnet, 0x41), 1, f"{x}-res-two", [(f"{p}:52", 128, 0, 1), (f"{p}:53", 128, 0, 1)]),
    ]


LEASES6 = {s: _leases_of(s) for s in (SIX_A, SIX_B)}
HOSTS6 = {s: _hosts_of(s) for s in (SIX_A, SIX_B)}
NAMES = sorted(
    {row[3] for s in LEASES6 for row in LEASES6[s] if row[3]} | {row[4] for s in HOSTS6 for row in HOSTS6[s]}
)
A_EN1 = _duid("en", SIX_A, 1)
A_LL2 = _duid("ll", SIX_A, 2)
A_LLT3 = _duid("llt", SIX_A, 3)
B_EN1 = _duid("en", SIX_B, 1)
MAC_A2 = _colons(_mac(SIX_A, 2)).lower()
MAC_B2 = _colons(_mac(SIX_B, 2)).lower()
MAC_A_HW_RES = _colons(_mac(SIX_A, 0xF0)).lower()


def _wipe(db):
    with db.cursor() as cur:
        cur.execute("DELETE FROM lease6")
        cur.execute("DELETE FROM ipv6_reservations")
        cur.execute("DELETE FROM hosts WHERE dhcp6_subnet_id IS NOT NULL")
        cur.execute("DELETE FROM lease6_history")
        cur.execute("DELETE FROM devices WHERE mac LIKE '02:75:%%'")
    db.commit()


def _seed(db):
    _wipe(db)
    with db.cursor() as cur:
        for subnet in (SIX_A, SIX_B):
            for ip, duid, mac, name, state, left, kind, plen, iaid, valid in LEASES6[subnet]:
                if left is None:
                    cur.execute(
                        "INSERT INTO lease6 (address, duid, valid_lifetime, expire, subnet_id, pref_lifetime, lease_type, iaid, prefix_len, hostname, hwaddr, state) "
                        "VALUES (INET6_ATON(%s), UNHEX(%s), %s, '2038-01-19 03:14:07', %s, 3600, %s, %s, %s, %s, UNHEX(%s), %s)",
                        (ip, duid, valid, subnet, kind, iaid, plen, name, mac, state),
                    )
                else:
                    cur.execute(
                        "INSERT INTO lease6 (address, duid, valid_lifetime, expire, subnet_id, pref_lifetime, lease_type, iaid, prefix_len, hostname, hwaddr, state) "
                        "VALUES (INET6_ATON(%s), UNHEX(%s), %s, NOW() + INTERVAL %s SECOND, %s, 3600, %s, %s, %s, %s, UNHEX(%s), %s)",
                        (ip, duid, valid, left, subnet, kind, iaid, plen, name, mac, state),
                    )
            for _key, sid, ident, kind, name, entries in HOSTS6[subnet]:
                cur.execute(
                    "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp6_subnet_id, hostname) VALUES (UNHEX(%s), %s, %s, %s)",
                    (ident, kind, sid, name),
                )
                host_id = cur.lastrowid
                for address, plen, rtype, iaid in entries:
                    cur.execute(
                        "INSERT INTO ipv6_reservations (address, prefix_len, type, dhcp6_iaid, host_id) VALUES (INET6_ATON(%s), %s, %s, %s, %s)",
                        (address, plen, rtype, iaid, host_id),
                    )
        cur.execute(
            "INSERT INTO devices (mac, device_name, last_ip, last_hostname, last_subnet_id) VALUES "
            "(%s, 'Q275 laptop A', '10.75.1.10', 'q275-laptop-a', %s), (%s, 'Q275 laptop B', '10.75.2.10', 'q275-laptop-b', %s)",
            (MAC_A2, FOUR_A, MAC_B2, FOUR_B),
        )
    db.commit()


KEA6_CALLS = []


def _kea6_reply(command, service=None, arguments=None, server=None, **_kw):
    KEA6_CALLS.append(
        [command, service, json.loads(json.dumps(arguments, sort_keys=True, default=str)) if arguments else None]
    )
    return {"result": 0, "text": "q275", "arguments": {}}


def _kea_reply(command=None, service=None, arguments=None, *_a, **_kw):
    if service == "dhcp6" and str(command).startswith("reservation-"):
        # (Q277) an IPv6 reservation is written by kea-dhcp6's own host commands, sent through `kea.kea_command` (until Q277 through `kea6.kea_command`)
        return _kea6_reply(command, service, arguments)
    return {
        "result": 0,
        "text": "q275",
        "arguments": {
            "Dhcp4": {
                "subnet4": [
                    {"id": sid, "subnet": SUBNETS4[sid]["cidr"], "pools": [{"pool": p}]}
                    for sid, p in ((FOUR_A, "10.75.1.10 - 10.75.1.50"), (FOUR_B, "10.75.2.10 - 10.75.2.50"))
                ],
            }
        },
    }


def _set_ipv6(on):
    from jen.models.user import _invalidate_settings_cache, set_global_setting

    set_global_setting("ipv6_enabled", "true" if on else "false")
    _invalidate_settings_cache()


@pytest.fixture(autouse=True)
def _the_data_set(db, mock_kea, monkeypatch):
    import jen.routes.api as api_routes

    monkeypatch.setattr(extensions, "SUBNET_MAP", dict(SUBNETS4))
    monkeypatch.setattr(extensions, "SUBNET6_MAP", {k: dict(v) for k, v in SUBNETS6.items()})
    monkeypatch.setattr(kea_svc, "kea_command", _kea_reply)
    monkeypatch.setattr(api_routes, "kea_command", _kea_reply)
    monkeypatch.setattr(api_routes, "get_active_kea_server", lambda: {"id": 1, "name": "Test Kea"})
    monkeypatch.setattr(kea6, "kea_command", _kea6_reply)
    KEA6_CALLS.clear()
    _seed(db)
    _set_ipv6(True)
    yield
    _wipe(db)
    _set_ipv6(False)


# ── who asks ──────────────────────────────────────────────────────────────────

_SIGNINS = [0]


def _sign_in(client, db, who):
    """`all` and `off`: an admin with every subnet (`users.subnet_access` NULL). `east`: an admin with the v4 subnet 7501 only. The same role, made the same way."""
    from jen.models.user import hash_password

    scope = [FOUR_A] if who == "east" else None
    _SIGNINS[0] += 1
    name = f"q275-{who}-{_SIGNINS[0]}"
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO users (username, password, role, subnet_access) VALUES (%s, %s, 'admin', %s)",
            (name, hash_password("testpass123"), json.dumps(scope) if scope is not None else None),
        )
        user_id = cur.lastrowid
    db.commit()
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with client.session_transaction() as sess:
        sess["_user_cache"] = {
            "id": user_id,
            "username": name,
            "role": "admin",
            "session_timeout": None,
            "subnet_access": scope,
        }
        sess["_user_id"] = str(user_id)
        sess["_fresh"] = True
        sess["last_active"] = now
        sess["auth_at"] = now
    return client


# ── reading an answer ─────────────────────────────────────────────────────────

_MOMENT = re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:\d\d| UTC)?")
_CLOCK = re.compile(r"(?<![0-9A-Fa-f:])\d\d:\d\d:\d\d(?![:0-9A-Fa-f])(?: UTC)?")
_ID_KEYS = ("host_id", "reservation_id")


def _norm(value):
    """The value as JSON: moments `<t>`, bytes as hex, a database row id as its rank among the ids of the answer."""
    ranks = {}

    def collect(v, key=None):
        if isinstance(v, dict):
            for k, x in v.items():
                collect(x, k)
        elif isinstance(v, (list, tuple)):
            for x in v:
                collect(x, key)
        elif key in _ID_KEYS and isinstance(v, int) and not isinstance(v, bool):
            ranks.setdefault(key, set()).add(v)

    collect(value)

    def walk(v, key=None):
        if isinstance(v, dict):
            return {str(k): walk(x, k) for k, x in v.items()}
        if isinstance(v, (list, tuple)):
            return [walk(x, key) for x in v]
        if isinstance(v, (set, frozenset)):
            return sorted(walk(x) for x in v)
        if isinstance(v, (datetime.datetime, datetime.date)):
            return "<t>"
        if isinstance(v, (bytes, bytearray)):
            return "hex:" + bytes(v).hex()
        if isinstance(v, str):
            return _CLOCK.sub("<clock>", _MOMENT.sub("<t>", v))
        if isinstance(v, float):
            return round(v, 3)
        if key in _ID_KEYS and isinstance(v, int) and not isinstance(v, bool):
            return f"<id {sorted(ranks[key]).index(v) + 1}>"
        if v is None or isinstance(v, (int, bool)):
            return v
        return str(v)

    return walk(value)


def _text(fragment):
    return " ".join(html_lib.unescape(re.sub(r"<[^>]+>", " ", fragment)).split())


_ADDRESS = re.compile(r"(?<![0-9a-f:])2001:db8:275:[0-9a-f:]*", re.I)
_DUID_COLON = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{2}:){7,}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:])")
_DUID_HEX = re.compile(r"(?<![0-9A-Fa-f])000[123][0-9A-Fa-f]{12,}(?![0-9A-Fa-f])")
_HWID = re.compile(r"(?<![0-9A-Fa-f:])0275[0-9A-Fa-f]{2}00[0-9A-Fa-f]{4}(?![0-9A-Fa-f:])")
_MAC = re.compile(r"(?<![0-9a-f:])02:75:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}(?![0-9a-f:])", re.I)
_SUBNET_NAME = re.compile(r"Q275 (?:Six|Four) [AB]")
NOTES = [
    "Could not load IPv6",
    "this install has none configured for IPv6",
    "No IPv6 subnets are configured",
    "Search failed",
    "Subnet not found",
    "Specify an address, a prefix, or both",
    "IPv6 reservation added",
    "IPv6 reservation deleted",
    "Kea error",
    "Invalid subnet",
    "You do not have access",
]


def _seen(page):
    """What a page shows of the data set: the identifiers of it found in the body, and the sentences of NOTES it carries."""
    page = page.replace("<mark>", "").replace("</mark>", "")  # the matched text of a search is marked (Q208)
    text = html_lib.unescape(page)
    addresses = set()
    for token in _ADDRESS.findall(text):
        if token.endswith(":") and not token.endswith("::"):
            token = token[:-1]
        addresses.add(token.lower())
    identifiers = (
        {t.replace(":", "").upper() for t in _DUID_COLON.findall(text)}
        | {t.upper() for t in _DUID_HEX.findall(text)}
        | {t.upper() for t in _HWID.findall(text)}
    )
    words = _text(page)
    return {
        "addresses": sorted(addresses),
        "identifiers": sorted(identifiers),
        "names": [n for n in NAMES if re.search(rf"(?<![\w-]){re.escape(n)}(?![\w-])", words)],
        "macs": sorted({m.lower() for m in _MAC.findall(text)}),
        "subnets": sorted(set(_SUBNET_NAME.findall(words))),
        "notes": [n for n in NOTES if n in words],
    }


def _where(resp):
    location = resp.headers.get("Location")
    return re.sub(r"^https?://[^/]+", "", location) if location else None


def _json(resp):
    return {"status": resp.status_code, "body": _norm(resp.get_json(silent=True))}


# ── the captures: (name, who may be asked, the call) ──────────────────────────
# `who`: "both" is asked as `all`, `east` and `off`; "none" is a function that takes no account, asked as `none` and `off`.

CAPTURES = {}


def capture(name, who="both"):
    def wrap(fn):
        assert name not in CAPTURES, name
        CAPTURES[name] = (who, fn)
        return fn

    return wrap


def _session(ctx):
    return _sign_in(ctx.client, ctx.db, "all" if ctx.who == "off" else ctx.who)


def _view(ctx, path, headers=None):
    resp = _session(ctx).get(path, headers=headers or {})
    return {"status": resp.status_code, "where": _where(resp), **_seen(resp.get_data(as_text=True))}


# pages: leases, reservations, devices
for _name, _path in [
    ("leases v6, every subnet", "/leases?view=v6"),
    ("leases v6, subnet 275", "/leases?view=v6&subnet=275"),
    ("leases v6, subnet 276", "/leases?view=v6&subnet=276"),
    ("leases v6, a subnet that does not exist", "/leases?view=v6&subnet=999"),
    ("leases v6, a subnet that is not a number", "/leases?view=v6&subnet=abc"),
    ("leases v6, search a hostname", "/leases?view=v6&search=one"),
    ("leases v6, search a whole address", "/leases?view=v6&search=2001:db8:275:a::1"),
    ("leases v6, search a fragment of an address", "/leases?view=v6&search=275:b"),
    ("leases v6, with the expired", "/leases?view=v6&expired=1"),
    ("leases v6, one subnet with the expired", "/leases?view=v6&subnet=276&expired=1"),
    ("leases v4 page names no hidden v6 subnet", "/leases"),
    ("reservations v6, every subnet", "/reservations?view=v6"),
    ("reservations v6, subnet 275", "/reservations?view=v6&subnet=275"),
    ("reservations v6, subnet 276", "/reservations?view=v6&subnet=276"),
    ("reservations v6, a subnet that does not exist", "/reservations?view=v6&subnet=999"),
    ("reservations v6, search a hostname", "/reservations?view=v6&search=res-two"),
    ("reservations v6, search a stored address", "/reservations?view=v6&search=275:a::52"),
    ("reservations v6, search an address in its long spelling", "/reservations?view=v6&search=2001:0db8:0275:000a"),
    ("reservations v6, search an identifier by hardware address", "/reservations?view=v6&search=0275" + "0A0000F0"),
    ("reservations v6, search a DUID typed with colons", f"/reservations?view=v6&search={_colons(A_LLT3[:8])}"),
    ("devices v6, every subnet", "/devices?view=v6"),
    ("devices v6, subnet 275", "/devices?view=v6&subnet=275"),
    ("devices v6, subnet 276", "/devices?view=v6&subnet=276"),
    ("devices v6, search a hostname", "/devices?view=v6&search=three"),
    ("devices v4, the v6 join", "/devices"),
]:

    def _page(ctx, _path=_path):
        return _view(ctx, _path)

    capture(_name)(_page)


@capture("leases v6, the htmx partial")
def _(ctx):
    return _view(ctx, "/leases?view=v6", {"HX-Request": "true"})


@capture("reservations v6, the htmx partial")
def _(ctx):
    return _view(ctx, "/reservations?view=v6", {"HX-Request": "true"})


@capture("devices v6, the htmx partial")
def _(ctx):
    return _view(ctx, "/devices?view=v6", {"HX-Request": "true"})


# dashboard, stats, subnets
@capture("dashboard page")
def _(ctx):
    resp = _session(ctx).get("/")
    page = resp.get_data(as_text=True)
    words = _text(page)
    summary = re.search(r"Active\s*<span[^>]*>v6</span></div>\s*<div[^>]*>([\d,]+)</div>", page)
    reserved = re.search(r"Reservations\s*<span[^>]*>v6</span></div>\s*<div[^>]*>([\d,]+)</div>", page)
    return {
        "status": resp.status_code,
        "active_v6": summary.group(1) if summary else None,
        "reserved_v6": reserved.group(1) if reserved else None,
        "across": re.findall(r"Across \d+ subnets? (?:\+ \d+ IPv6|\(IPv4 only\))", words),
        "cards": sorted(re.findall(r'data-subnet-id="(\d+)"', page)),
        **{k: v for k, v in _seen(page).items() if k in ("addresses", "identifiers", "subnets")},
    }


@capture("dashboard, the v6 summary and the v6 cards")
def _(ctx):
    from jen.routes import dashboard

    client = _session(ctx)
    with client:
        client.get("/about")
        visible = access.accessible_subnet6_map()
        return _norm(
            {
                "summary": dashboard._get_ipv6_dashboard_summary(visible),
                "cards": dashboard._get_subnets6_data(set(extensions.SUBNET_MAP) if ctx.who != "east" else {FOUR_A}),
            }
        )


@capture("api stats, the v6 subnets")
def _(ctx):
    answer = _json(_session(ctx).get("/api/stats"))
    body = answer["body"] or {}
    return {"status": answer["status"], "subnets6": body.get("subnets6"), "error": body.get("error")}


@capture("subnets page")
def _(ctx):
    resp = _session(ctx).get("/subnets")
    page = resp.get_data(as_text=True)
    return {"status": resp.status_code, **{k: v for k, v in _seen(page).items() if k in ("addresses", "subnets")}}


@capture("subnets page, the v6 counts")
def _(ctx):
    from jen.routes import subnets

    client = _session(ctx)
    with client:
        client.get("/about")
        return _norm(subnets._get_subnets6_data(access.accessible_subnet6_map()))


# search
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
        **{k: v for k, v in _seen(page).items() if k != "macs"},
    }


for _name, _q in [
    ("search, a whole address", "2001:db8:275:a::1"),
    ("search, a fragment of an address", "275:b"),
    ("search, an address in its long spelling", "2001:0db8:0275:000a"),
    ("search, a hostname", "a-one"),
    ("search, a hostname held by both subnets", "-res-duid"),
    ("search, a DUID", A_EN1),
    ("search, a DUID typed with colons", _colons(A_EN1)),
    ("search, a reserved address", "2001:db8:275:a::52"),
]:

    def _s(ctx, _q=_q):
        return _search(ctx, _q)

    capture(_name)(_s)


@capture("search, the address of a lease with no list flag goes to the client page")
def _(ctx):
    resp = _session(ctx).get("/search?q=2001:db8:275:a::1")
    return {"status": resp.status_code, "where": _where(resp)}


@capture("metrics, the four v6 series", who="none")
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
        if ln.startswith(("jen_ipv6_enabled", "jen_subnet6_", "jen_kea6_up"))
    ]
    return {"status": resp.status_code, "lines": sorted(lines)}


# the Investigation page
@capture("client page, an address")
def _(ctx):
    return _view(ctx, "/client?q=2001:db8:275:a::1")


@capture("client page, an address of the other subnet")
def _(ctx):
    return _view(ctx, "/client?q=2001:db8:275:b::1")


@capture("client page, a DUID")
def _(ctx):
    return _view(ctx, f"/client?q={A_LLT3}")


@capture("client page, a DUID of the other subnet")
def _(ctx):
    return _view(ctx, f"/client?q={B_EN1}")


@capture("client page, a reserved address nobody holds")
def _(ctx):
    return _view(ctx, "/client?q=2001:db8:275:a::52")


# the writes: what Jen sends
def _audits(db):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT action, entity, details FROM audit_log WHERE action LIKE '%%RESERVATION6' ORDER BY id")
        return [[r["action"], r["entity"], r["details"]] for r in cur.fetchall()]


def _host_names(db):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT hostname FROM hosts WHERE dhcp6_subnet_id IS NOT NULL ORDER BY hostname")
        return [r["hostname"] for r in cur.fetchall()]


def _post(ctx, path, data):
    KEA6_CALLS.clear()
    with ctx.db.cursor() as cur:
        cur.execute(
            "DELETE FROM audit_log WHERE action LIKE '%%RESERVATION6'"
        )  # one capture's rows, whatever ran before it in this test
    ctx.db.commit()
    resp = _session(ctx).post(path, data=data)
    page = resp.get_data(as_text=True)
    return {
        "status": resp.status_code,
        "where": _where(resp),
        "notes": [n for n in NOTES if n in _text(page)],
        "sent": _norm(list(KEA6_CALLS)),
        "audit": _audits(ctx.db),
        "hosts": _host_names(ctx.db),
    }


_NEW = {"duid": "00:03:00:01:aa:bb:cc:dd:ee:ff", "hostname": "q275-new"}
for _name, _data in [
    ("add a reservation with an address", {"subnet_id": "275", "address": "2001:db8:275:a::99", **_NEW}),
    (
        "add a reservation with a prefix",
        {"subnet_id": "275", "prefix": "2001:db8:275:a:300::", "prefix_len": "56", **_NEW},
    ),
    (
        "add a reservation with both",
        {
            "subnet_id": "275",
            "address": "2001:db8:275:a::99",
            "prefix": "2001:db8:275:a:300::",
            "prefix_len": "56",
            **_NEW,
        },
    ),
    ("add a reservation, the subnet with no pairing", {"subnet_id": "276", "address": "2001:db8:275:b::99", **_NEW}),
    ("add a reservation, no address", {"subnet_id": "275", **_NEW}),
    ("add a reservation, a subnet that does not exist", {"subnet_id": "999", "address": "2001:db8:275:a::99", **_NEW}),
]:

    def _add(ctx, _data=_data):
        return _post(ctx, "/reservations/add6", _data)

    capture(_name)(_add)

for _name, _data in [
    ("delete a reservation by DUID", {"subnet_id": "275", "duid": _duid("llt", SIX_A, 3)}),
    ("delete a reservation by DUID, typed with colons", {"subnet_id": "275", "duid": _colons(_duid("llt", SIX_A, 3))}),
    ("delete the reservation by hardware address", {"subnet_id": "275", "duid": _mac(SIX_A, 0xF0)}),
    ("delete a reservation of the subnet with no pairing", {"subnet_id": "276", "duid": _duid("en", SIX_B, 0x42)}),
    ("delete a reservation, a subnet that does not exist", {"subnet_id": "999", "duid": _duid("llt", SIX_A, 3)}),
]:

    def _delete(ctx, _data=_data):
        return _post(ctx, "/reservations/delete6", _data)

    capture(_name)(_delete)


# services, called directly
_KEEP6 = (
    "address",
    "duid_hex",
    "mac",
    "mac_source",
    "valid_lifetime",
    "expire",
    "obtained",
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


def _keep(rows):
    return _norm([{k: row.get(k) for k in _KEEP6} for row in rows])


@capture("list_lease6, each filter alone", who="none")
def _(ctx):
    return {
        "none": _keep(kea6.list_lease6(scope=kea_store.Scope.ALL)),
        "subnet": _keep(kea6.list_lease6(subnet_id=SIX_A, scope=kea_store.Scope.ALL)),
        "another subnet": _keep(kea6.list_lease6(subnet_id=SIX_B, scope=kea_store.Scope.ALL)),
        "a subnet that does not exist": _keep(kea6.list_lease6(subnet_id=999, scope=kea_store.Scope.ALL)),
        "subnet 0": _keep(kea6.list_lease6(subnet_id=0, scope=kea_store.Scope.ALL)),
        "type 0": _keep(kea6.list_lease6(lease_type=0, scope=kea_store.Scope.ALL)),
        "type 1": _keep(kea6.list_lease6(lease_type=1, scope=kea_store.Scope.ALL)),
        "type 2": _keep(kea6.list_lease6(lease_type=2, scope=kea_store.Scope.ALL)),
        "expired too": _keep(kea6.list_lease6(show_expired=True, scope=kea_store.Scope.ALL)),
        "duid": _keep(kea6.list_lease6(duid_hex=A_EN1, scope=kea_store.Scope.ALL)),
        "duid, lowercase and colons": _keep(
            kea6.list_lease6(duid_hex=_colons(A_EN1).lower(), scope=kea_store.Scope.ALL)
        ),
        "address": _keep(kea6.list_lease6(address=f"{BLOCK[SIX_A]}:1", scope=kea_store.Scope.ALL)),
        "address, long spelling": _keep(
            kea6.list_lease6(address="2001:0db8:0275:000a:0000:0000:0000:0001", scope=kea_store.Scope.ALL)
        ),
        "address that is not whole": _keep(kea6.list_lease6(address="2001:db8:275", scope=kea_store.Scope.ALL)),
    }


@capture("list_lease6, each kind of search", who="none")
def _(ctx):
    return {
        "a whole address": _keep(kea6.list_lease6(search=f"{BLOCK[SIX_A]}:1", scope=kea_store.Scope.ALL)),
        "a whole address, long spelling": _keep(
            kea6.list_lease6(search="2001:0db8:0275:000a:0000:0000:0000:0001", scope=kea_store.Scope.ALL)
        ),
        "a whole address nobody holds": _keep(kea6.list_lease6(search=f"{BLOCK[SIX_A]}:ff", scope=kea_store.Scope.ALL)),
        "a fragment": _keep(kea6.list_lease6(search="275:a:", scope=kea_store.Scope.ALL)),
        "a fragment, long spelling": _keep(kea6.list_lease6(search="0275:000a", scope=kea_store.Scope.ALL)),
        "a hostname": _keep(kea6.list_lease6(search="a-one", scope=kea_store.Scope.ALL)),
        "a hostname, upper case": _keep(kea6.list_lease6(search="A-ONE", scope=kea_store.Scope.ALL)),
        "a fragment of a hostname": _keep(kea6.list_lease6(search="thr", scope=kea_store.Scope.ALL)),
        "a DUID": _keep(kea6.list_lease6(search=A_EN1, scope=kea_store.Scope.ALL)),
        "a DUID, lowercase": _keep(kea6.list_lease6(search=A_EN1.lower(), scope=kea_store.Scope.ALL)),
        "a DUID with colons": _keep(kea6.list_lease6(search=_colons(A_EN1), scope=kea_store.Scope.ALL)),
        "a fragment of a DUID": _keep(kea6.list_lease6(search="00000275", scope=kea_store.Scope.ALL)),
        "a fragment of a DUID with colons": _keep(kea6.list_lease6(search="02:75:0a", scope=kea_store.Scope.ALL)),
        "nothing": _keep(kea6.list_lease6(search="zzzz", scope=kea_store.Scope.ALL)),
    }


@capture("list_lease6, the combinations the callers use", who="none")
def _(ctx):
    return {
        "subnet and search": _keep(kea6.list_lease6(subnet_id=SIX_A, search="one", scope=kea_store.Scope.ALL)),
        "subnet and a whole address of the other": _keep(
            kea6.list_lease6(subnet_id=SIX_A, search=f"{BLOCK[SIX_B]}:1", scope=kea_store.Scope.ALL)
        ),
        "subnet, expired too and search": _keep(
            kea6.list_lease6(subnet_id=SIX_B, show_expired=True, search="five", scope=kea_store.Scope.ALL)
        ),
        "subnet and type": _keep(kea6.list_lease6(subnet_id=SIX_A, lease_type=2, scope=kea_store.Scope.ALL)),
        "type and expired too": _keep(kea6.list_lease6(lease_type=0, show_expired=True, scope=kea_store.Scope.ALL)),
        "duid and expired too": _keep(
            kea6.list_lease6(duid_hex=_duid("en", SIX_A, 5), show_expired=True, scope=kea_store.Scope.ALL)
        ),
        "duid, not expired": _keep(kea6.list_lease6(duid_hex=_duid("en", SIX_A, 5), scope=kea_store.Scope.ALL)),
        "duid and address": _keep(
            kea6.list_lease6(duid_hex=A_EN1, address=f"{BLOCK[SIX_A]}:4", scope=kea_store.Scope.ALL)
        ),
    }


@capture("count_lease6_by_subnet", who="none")
def _(ctx):
    return _norm(
        {
            "the map": kea6.count_lease6_by_subnet(),
            "asked, with one that is not in the map": kea6.count_lease6_by_subnet([SIX_A, 999]),
            "asked, one": kea6.count_lease6_by_subnet([SIX_B]),
            "asked, none": kea6.count_lease6_by_subnet([]),
        }
    )


@capture("count_reservations6_by_subnet", who="none")
def _(ctx):
    return _norm(
        {
            "the map": kea6.count_reservations6_by_subnet(),
            "asked, with one that is not in the map": kea6.count_reservations6_by_subnet([SIX_A, 999]),
            "asked, one": kea6.count_reservations6_by_subnet([SIX_B]),
            "asked, none": kea6.count_reservations6_by_subnet([]),
        }
    )


@capture("get_ipv6_reservations", who="none")
def _(ctx):
    return _norm(
        {
            "all": _res6(),
            "one subnet": _res6(subnet_id=SIX_A),
            "another subnet": _res6(subnet_id=SIX_B),
            "a subnet that does not exist": _res6(subnet_id=999),
        }
    )


@capture("list_lease6_devices", who="none")
def _(ctx):
    return _norm(
        {
            "all": kea6.list_lease6_devices(scope=kea_store.Scope.ALL),
            "one subnet": kea6.list_lease6_devices(subnet_id=SIX_A, scope=kea_store.Scope.ALL),
            "a search": kea6.list_lease6_devices(search="three", scope=kea_store.Scope.ALL),
            "a search that is a DUID": kea6.list_lease6_devices(search=A_EN1, scope=kea_store.Scope.ALL),
            "scoped to subnet 275": kea6.list_lease6_devices(scope=kea_store.Scope.of({SIX_A})),
            "scoped to subnet 276": kea6.list_lease6_devices(scope=kea_store.Scope.of([SIX_B])),
            "scoped to nothing": kea6.list_lease6_devices(scope=kea_store.Scope.of(set())),
        }
    )


@capture("lease6_by_hwaddr_mac and lease6_devices_without_hwaddr", who="none")
def _(ctx):
    return _norm(
        {
            "by hardware address": kea6.lease6_by_hwaddr_mac(scope=kea_store.Scope.ALL),
            "without, all": kea6.lease6_devices_without_hwaddr(scope=kea_store.Scope.ALL),
            "without, one subnet": kea6.lease6_devices_without_hwaddr(subnet_id=SIX_B, scope=kea_store.Scope.ALL),
        }
    )


@capture("client_subject, the v6 loaders", who="none")
def _(ctx):
    from jen.services import client_subject as cs

    return _norm(
        {
            "leases by mac, every subnet": cs.load_leases6(MAC_A2),
            "leases by mac, the caller's v4 subnets": cs.load_leases6(MAC_A2, [FOUR_A]),
            "leases by mac, a v4 subnet that is not the pairing": cs.load_leases6(MAC_A2, [FOUR_B]),
            "leases by mac, no v4 subnet": cs.load_leases6(MAC_A2, []),
            "leases by mac of the unpaired subnet": cs.load_leases6(MAC_B2),
            "leases by mac of the unpaired subnet, scoped": cs.load_leases6(MAC_B2, [FOUR_A]),
            "leases by a mac nobody has": cs.load_leases6("02:75:0f:00:00:99"),
            "leases by no mac": cs.load_leases6(""),
            "leases by duid": cs.load_leases6_for(duid_hex=A_EN1),
            "leases by duid, uppercase with colons": cs.load_leases6_for(duid_hex=_colons(A_LLT3)),
            "leases by address": cs.load_leases6_for(address=f"{BLOCK[SIX_A]}:3"),
            "leases by address, long spelling": cs.load_leases6_for(address="2001:0db8:0275:000a:0000:0000:0000:0003"),
            "leases by an expired address": cs.load_leases6_for(address=f"{BLOCK[SIX_A]}:5"),
            "leases by nothing": cs.load_leases6_for(),
            "reservations by duid": _legacy6(cs.load_reservations6(duid_hex=A_LLT3)),
            "reservations by hardware address": _legacy6(cs.load_reservations6(mac=MAC_A_HW_RES)),
            "reservations by an address": _legacy6(cs.load_reservations6(addresses=(f"{BLOCK[SIX_A]}:53",))),
            "reservations by an address in its long spelling": _legacy6(
                cs.load_reservations6(addresses=("2001:0db8:0275:000a:0000:0000:0000:0052",))
            ),
            "reservations by the duid of a name-only host": _legacy6(
                cs.load_reservations6(duid_hex=_duid("en", SIX_A, 0x40))
            ),
            "reservations by nothing": _legacy6(cs.load_reservations6()),
        }
    )


def _raw_of(row):
    """(Q276) The shape a row of `lease6` had when the door gave it as the database wrote it (`lease6_rows`, removed in Q276), made from the row
    `lease6_page` gives: the same facts, so the record of Q275 is compared as it was written and is not re-recorded."""
    return {
        "address": ipaddress.IPv6Address(row["address"]).packed,
        "duid_hex": row["duid_hex"],
        "expire": row["expire"],
        "hostname": row["hostname"] or None,
        "hwaddr_hex": row["mac"].replace(":", "").upper() if row["mac_source"] == "hwaddr" else None,
        "iaid": row["iaid"],
        "lease_type": row["lease_type"],
        "obtained": row["obtained"],
        "past_expiry": 1 if row["expire"] < datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) else 0,
        "pref_lifetime": row["pref_lifetime"],
        "prefix_len": row["prefix_len"],
        "state": row["state"],
        "subnet_id": row["subnet_id"],
        "valid_lifetime": row["valid_lifetime"],
    }


def _lease6_rows(**query):
    """(Q276) What the removed `kea_store.lease6_rows(where, params, scope=...)` read, asked through `lease6_page`: every row of the scope in address order."""
    page = kea_store.lease6_page(kea_store.Lease6Query(**query), scope=kea_store.Scope.ALL)
    return [_raw_of(row) for row in page.rows]


@capture("the door, lease6_rows and active_lease6_counts", who="none")
def _(ctx):
    every = kea_store.Scope.ALL
    return _norm(
        {
            # (Q276) the vector's key keeps the name of the Q275 function; these are the same three reads through `lease6_page`
            "every row": _lease6_rows(show_expired=True),
            "the current ones": _lease6_rows(),
            "one subnet and a type": _lease6_rows(show_expired=True, subnet_id=SIX_B, lease_type=2),
            # (Q275) the statement has a GROUP BY and no ORDER BY, so the order of its rows is the database's own: sorted here, as Q259 sorts a read of that kind
            "counts": sorted(
                kea_store.active_lease6_counts(scope=every), key=lambda r: (r["subnet_id"], r["lease_type"])
            ),
        }
    )


@capture("the door, statements6", who="none")
def _(ctx):
    out = {}
    with kea_store.statements6() as db, db.cursor() as cur:
        cur.kea6_count_reservations6_by_subnet_1()
        # (Q275) a GROUP BY with no ORDER BY, and a `host_id IN (...)` with none: the database's order is not an answer, so both are sorted here
        out["count"] = sorted(cur.fetchall(), key=lambda r: (r["subnet_id"], r["rtype"]))
        cur.kea6_get_ipv6_reservations_2(where_str="dhcp6_subnet_id IS NOT NULL", params=[])
        hosts = cur.fetchall()
        out["hosts"] = hosts
        by_id = {h["host_id"]: h for h in hosts}
        cur.kea6_get_ipv6_reservations_1(placeholders=",".join(["%s"] * len(by_id)), hosts_by_id=by_id)
        out["entries"] = sorted(cur.fetchall(), key=lambda r: (r["host_id"], r["reservation_id"]))
        cur.kea6_get_ipv6_reservations_2(where_str="dhcp6_subnet_id=%s", params=[SIX_B])
        out["hosts of one subnet"] = cur.fetchall()
    return _norm(out)


@capture("the snapshot of the v6 history", who="none")
def _(ctx):
    from jen.models.db import jen_db
    from jen.services import alerts

    alerts.take_lease6_snapshot()
    with jen_db() as jdb, jdb.cursor() as cur:
        cur.execute(
            "SELECT subnet_id, active_na, active_ta, active_pd, reserved_na, reserved_pd FROM lease6_history ORDER BY subnet_id, id"
        )
        return _norm(cur.fetchall())


@capture("the readers of the whole hosts table, which hold the v6-only rows", who="none")
def _(ctx):
    from jen.services import health, plugin_store
    from jen.services.kea_store import host_set

    with kea_store.statements() as db:
        table = host_set.rows_of_table(db)
    return _norm(
        {
            "doctor": [r for r in (health._doctor_hosts() or []) if r["hostname"] and "-res-" in r["hostname"]],
            "table": [
                {k: r.get(k) for k in ("host_id", "ip", "hostname", "subnet_id", "key")}
                for r in table
                if r["hostname"] and "-res-" in r["hostname"]
            ],
            "plugins": [r for r in plugin_store.reservations4() if "-res-" in r["hostname"]],
        }
    )


# ── the tests ─────────────────────────────────────────────────────────────────


class _Ctx:
    def __init__(self, client, db, who):
        self.client, self.db, self.who = client, db, who


def _cases():
    for name, (who, _fn) in CAPTURES.items():
        for asked in ("all", "east", "off") if who == "both" else ("none", "off"):
            yield pytest.param(name, asked, id=f"{name} [{asked}]")


def _ask(name, who, client, db):
    """One capture, asked as `who`, as the JSON it is recorded as."""
    _set_ipv6(who != "off")
    return json.loads(json.dumps(CAPTURES[name][1](_Ctx(client, db, who)), sort_keys=True))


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


class TestEveryIpv6ReaderAnswersWhatItAnswered:
    @pytest.mark.parametrize("name, who", list(_cases()))
    def test_the_answer_is_the_recorded_one(self, name, who, client, db, vectors):
        answer = _ask(name, who, client, db)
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
        want = {
            name: {"all", "east", "off"} if who == "both" else {"none", "off"} for name, (who, _fn) in CAPTURES.items()
        }
        assert {name: set(by) for name, by in recorded.items()} == want

    def test_no_moment_is_recorded(self):
        text = VECTORS.read_text(encoding="utf-8")
        assert not re.search(r"20\d\d-\d\d-\d\d", text) and "<t>" in text

    def test_the_figures_the_data_set_was_built_for(self):
        """Facts worked out by hand from LEASES6 and HOSTS6, so the record is not only "whatever the code said"."""
        recorded = self._vectors()
        counts = recorded["count_lease6_by_subnet"]["none"]["the map"]
        # per subnet: current IA_NA are :1 :2 :3 :4 :8 (five; :5 is past its expiry, :6 declined, :7 released), IA_TA :9, IA_PD one
        assert counts == {str(s): {"IA_NA": 5, "IA_TA": 1, "IA_PD": 1} for s in (SIX_A, SIX_B)}
        reserved = recorded["count_reservations6_by_subnet"]["none"]["the map"]
        assert reserved == {str(SIX_A): {"IA_NA": 4, "IA_PD": 1}, str(SIX_B): {"IA_NA": 1, "IA_PD": 0}}, (
            "an address entry and a prefix entry each; the host with a name only has none"
        )
        every = recorded["list_lease6, each filter alone"]["none"]
        assert len(every["none"]) == 14 and len(every["expired too"]) == 20
        assert [r["address"] for r in every["type 2"]] == ["2001:db8:275:a:100::", "2001:db8:275:b:100::"]
        assert every["none"][0]["hostname"] == "a-one"
        assert recorded["list_lease6, each filter alone"]["off"] == every, "the service takes no account of the setting"
        stats = recorded["api stats, the v6 subnets"]
        assert stats["all"]["subnets6"] == {
            str(SIX_A): {"active": 7, "reserved": 4},
            str(SIX_B): {"active": 7, "reserved": 1},
        }
        assert stats["east"]["subnets6"] == {str(SIX_A): {"active": 7, "reserved": 4}}
        assert stats["off"]["subnets6"] == {}

    def test_a_scoped_account_is_told_of_subnet_276_only_where_it_typed_it_itself(self):
        """The subnet restriction, read off the record: nothing the `east` asker was told carries an identifier of subnet 276, except what it typed itself."""
        told = {name: by["east"] for name, by in self._vectors().items() if "east" in by}
        assert told
        for answer in told.values():
            if isinstance(answer, dict):
                answer.pop(
                    "hosts", None
                )  # the table as this test read it afterward, not something the account was told
        leaks = sorted(name for name, answer in told.items() if _MENTIONS_B.search(json.dumps(answer)))
        assert leaks == EAST_IS_TOLD_OF_B, leaks

    def test_nothing_is_shown_with_ipv6_off_except_what_was_typed(self):
        """The `off` asker of a page sees no v6 identifier: the v6 views fall back to the v4 page and the v6 writes answer 404."""
        shown = sorted(
            name
            for name, by in self._vectors().items()
            if isinstance(by["off"], dict) and (by["off"].get("addresses") or by["off"].get("identifiers"))
        )
        assert shown == SHOWN_WITH_IPV6_OFF, shown

    def test_the_two_askers_differ_where_the_data_differs(self):
        recorded = self._vectors()
        same = sorted(name for name, by in recorded.items() if "east" in by and by["east"] == by["all"])
        assert same == SAME_FOR_BOTH, same


_MENTIONS_B = re.compile(r"2001:db8:275:b|\bb-\w|Q275 Six B|02:75:0b|02750B|\b276\b")
# Reviewed lists (each name is a capture above; a change to any is a change to what an account is told).
# The restricted asker's answer names subnet 276 here, and why each is so today:
EAST_IS_TOLD_OF_B = [
    "client page, a DUID of the other subnet",  # the search box and the heading repeat the DUID the account typed; no lease or reservation of subnet 276 is shown
    "client page, an address of the other subnet",  # the same, for the address typed
]
# A page asked with IPv6 off still carries a v6 identifier here, and why:
SHOWN_WITH_IPV6_OFF = [
    "client page, a DUID",  # every one of these repeats what the account typed in a box; no lease or reservation is shown
    "client page, a DUID of the other subnet",
    "client page, a reserved address nobody holds",
    "client page, an address",
    "client page, an address of the other subnet",
    "leases v6, search a whole address",
    "reservations v6, search an identifier by hardware address",
    "search, a DUID",
    "search, a DUID typed with colons",
    "search, a reserved address",
    "search, a whole address",
]
# The two askers get the same answer here: what is asked about is in subnet 275, or is nobody's:
SAME_FOR_BOTH = [
    "add a reservation with a prefix",
    "add a reservation with an address",
    "add a reservation with both",
    "add a reservation, a subnet that does not exist",
    "add a reservation, no address",
    "client page, a DUID",
    "client page, a reserved address nobody holds",
    "client page, an address",
    "delete a reservation by DUID",
    "delete a reservation by DUID, typed with colons",
    "delete a reservation, a subnet that does not exist",
    "delete the reservation by hardware address",
    "leases v6, a subnet that does not exist",
    "reservations v6, a subnet that does not exist",
    "search, a DUID",
    "search, a DUID typed with colons",
    "search, a hostname",
    "search, a reserved address",
    "search, a whole address",
    "search, an address in its long spelling",
    "search, the address of a lease with no list flag goes to the client page",
]


# ── the controls: the record goes red when the product is made wrong ───────────────────────


def _differences(app, db, vectors, askers):
    """Every (capture, asker) whose answer is no longer the recorded one."""
    out = []
    for name, (who, _fn) in CAPTURES.items():
        for asked in ("all", "east", "off") if who == "both" else ("none", "off"):
            if asked not in askers:
                continue
            try:
                answer = _ask(name, asked, app.test_client(), db)
            except Exception as e:
                answer = {"raised": type(e).__name__}
            if answer != vectors[name][asked]:
                out.append((name, asked))
    return out


@pytest.mark.skipif(WRITE, reason="the vector is being written")
class TestTheControls:
    """(Q275) Each test makes the product wrong in memory, the way a careless move of a reader would, and shows the record notices."""

    def test_the_record_fails_when_active_lease6_forgets_the_expiry(self, app, db, vectors, monkeypatch):
        from jen.services.kea_store import sql_engine

        assert _differences(app, db, vectors, ("all", "none")) == [], (
            "the record is green before the product is made wrong"
        )
        forgetful = "state = 0"
        monkeypatch.setattr(kea6, "ACTIVE_LEASE6", forgetful)
        monkeypatch.setattr(sql_engine, "ACTIVE_LEASE6", forgetful)
        red = _differences(app, db, vectors, ("all", "none"))
        names = {name for name, _asked in red}
        assert "list_lease6, each filter alone" in names
        assert "count_lease6_by_subnet" in names
        assert "leases v6, every subnet" in names
        assert "get_ipv6_reservations" not in names, "reservations have no expiry"

    def test_the_record_fails_when_subnet6_visible_admits_every_subnet(self, app, db, vectors, monkeypatch):
        import sys

        assert _differences(app, db, vectors, ("east",)) == [], "the record is green before the product is made wrong"
        original = access.subnet6_visible

        def admits_every_subnet(subnet6_id, accessible_v4_ids, *, all_subnets=False):
            return original(subnet6_id, accessible_v4_ids, all_subnets=True)

        for module in list(sys.modules.values()):
            if getattr(module, "subnet6_visible", None) is original:
                monkeypatch.setattr(module, "subnet6_visible", admits_every_subnet)
        red = _differences(app, db, vectors, ("east",))
        names = {name for name, _asked in red}
        assert "leases v6, every subnet" in names
        assert "reservations v6, every subnet" in names
        assert "devices v6, every subnet" in names
        assert "dashboard, the v6 summary and the v6 cards" in names
        assert "api stats, the v6 subnets" in names


# ── the shapes the survey named, asked of the live code ────────────────────────────────────


def _live(name, who, client, db):
    return _ask(name, who, client, db)


class TestTheKnownShapes:
    def test_a_reservation_with_a_name_and_no_address_is_listed_and_is_not_counted_as_an_entry(self, db):
        hosts = {h["hostname"]: h for h in _res6(subnet_id=SIX_A)}
        assert hosts["a-res-name"]["reservations"] == [] and hosts["a-res-name"]["duid_hex"] == _duid("en", SIX_A, 0x40)
        counts = kea6.count_reservations6_by_subnet()[SIX_A]
        assert counts == {"IA_NA": 4, "IA_PD": 1}, "the name-only host has no address or prefix entry to count"
        assert len(hosts) == 4, "and it is one of the four hosts the lists and the dashboard count"

    def test_a_second_address_of_one_client_is_two_leases_and_one_device_row(self, db):
        held = [lease["address"] for lease in kea6.list_lease6(duid_hex=A_EN1, scope=kea_store.Scope.ALL)]
        assert held == ["2001:db8:275:a::1", "2001:db8:275:a::4"]
        devices = [
            d for d in kea6.list_lease6_devices(subnet_id=SIX_A, scope=kea_store.Scope.ALL) if d["duid_hex"] == A_EN1
        ]
        assert len(devices) == 1 and [a["address"] for a in devices[0]["addresses"]] == held
        assert kea6.count_lease6_by_subnet()[SIX_A]["IA_NA"] == 5, "the two addresses are counted as two"

    def test_with_leases_set_to_no_the_v6_leases_are_still_read_from_the_lease6_table(
        self, app, db, vectors, monkeypatch
    ):
        assert kea_store.engine().leases == "sql"
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", False)
        assert kea_store.engine().leases == "api", "this install reads its v4 leases from Kea itself"
        monkeypatch.setattr(
            extensions, "KEA6_DB_HOLDS_LEASES", True
        )  # (Q276) as the install that writes `[kea6_db] leases = yes` has it
        assert kea_store.engine6() == kea_store.SQL
        assert kea_store.engine6_hosts() == kea_store.SQL, (
            "where IPv6 is read follows the IPv6 database, not where the IPv4 leases are read"
        )
        for name, asked in (
            ("list_lease6, each filter alone", "none"),
            ("count_lease6_by_subnet", "none"),
            ("leases v6, every subnet", "all"),
            ("devices v6, every subnet", "all"),
        ):
            assert _live(name, asked, app.test_client(), db) == vectors[name][asked], name

    def test_with_reservations_set_to_no_the_v6_reservations_are_still_read_from_the_hosts_table(
        self, app, db, vectors, monkeypatch
    ):
        monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", False)
        assert kea_store.engine().hosts == "api", "this install reads its reservations from Kea itself"
        for name, asked in (
            ("get_ipv6_reservations", "none"),
            ("count_reservations6_by_subnet", "none"),
            ("reservations v6, every subnet", "all"),
        ):
            assert _live(name, asked, app.test_client(), db) == vectors[name][asked], name

    def test_with_no_kea_database_host_the_v6_reads_are_refused_and_the_pages_say_why(self, app, db, monkeypatch):
        """(Q275) the one answer this Q changed. Until it, a blank host refused the connection and each of the three v6 views said "Could not load IPv6 ... Check server
        logs" over an empty table. Now the store refuses the read before any connection, with its own sentence, and the views show that sentence (`tests/test_q275_why.py`)."""
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
        monkeypatch.setattr(extensions, "KEA6_DB_HOST", "")
        answer = _live("reservations v6, every subnet", "all", app.test_client(), db)
        assert answer["status"] == 200 and answer["addresses"] == []
        # (Q277) the answer that moved: an install with no database for IPv6 reads its IPv6 reservations from kea-dhcp6 (its configuration file, and a hosts
        # database it reaches itself), so the page no longer says "none configured for IPv6": it says what kea-dhcp6 said (this file's stand-in answers
        # `config-get` with a reply that holds no Dhcp6 section)
        page = _sign_in(app.test_client(), db, "all").get("/reservations?view=v6").get_data(as_text=True)
        assert "kea-dhcp6 (" in page and "none configured for IPv6" not in page and "Not read." in page
        # (Q276) the one answer of this test that moved, on purpose: an install with no database for IPv6 now reads its IPv6 LEASES from kea-dhcp6 (`engine6()`
        # is `API`), so the Leases and Devices lists no longer say "none configured for IPv6" (that sentence is about reservations only now): with no
        # real Kea to answer them they say what kea-dhcp6 said (this file's stand-in Kea answers a `lease6-` command with a reply that holds no leases), and
        # the read raises `StoreUnavailable` where it raised `NotOnThisStore`.
        for name, path in (
            ("leases v6, every subnet", "/leases?view=v6"),
            ("devices v6, every subnet", "/devices?view=v6"),
        ):
            answer = _live(name, "all", app.test_client(), db)
            assert answer["status"] == 200 and answer["addresses"] == [], name
            assert answer["notes"] == [], name
            page = _sign_in(app.test_client(), db, "all").get(path).get_data(as_text=True)
            assert "kea-dhcp6 (" in page and "none configured for IPv6" not in page, name
        assert kea_store.engine6() == kea_store.API
        with pytest.raises(kea_store.StoreUnavailable) as unanswered:
            kea6.list_lease6(scope=kea_store.Scope.ALL)
        assert "kea-dhcp6" in unanswered.value.sentence
        # (Q277) reservations are asked of kea-dhcp6 too, and its silence is the store's sentence (it was `NotOnThisStore` before any connection)
        with pytest.raises(kea_store.StoreUnavailable) as unread:
            _res6()
        assert "kea-dhcp6" in unread.value.sentence


class TestWhatTheRecordShowsThatIsNotRight:
    """Written down, not fixed: this file records, and a fix is a Q of its own that rewrites the vector on purpose."""

    def test_the_reservation_by_hardware_address_is_listed_and_the_delete_sends_a_duid(self, app, db, vectors):
        # (Q275) recorded, not endorsed: `get_ipv6_reservations` labels every identifier `duid_hex` whatever its type (here type 0, a hardware
        # address), and `delete_v6_reservation` sends `"identifier-type": "duid"` always, so the delete of this one asks Kea to delete a DUID that does not exist.
        listed = {h["hostname"]: h for h in _res6(subnet_id=SIX_A)}["a-res-hw"]
        assert listed["dhcp_identifier_type"] == 0 and listed["duid_hex"] == _mac(SIX_A, 0xF0)
        # (Q277) the old route now builds the key of a DUID reservation, as it always said, and finds none: a reservation by hardware address is deleted by
        # the key's own route (`/reservations/delete6/<key>`, `tests/test_q277_page.py`). The old route answers 404 and Kea is sent nothing.
        answer = vectors["delete the reservation by hardware address"]["all"]
        assert (answer["status"], answer["sent"]) == (404, [])

    def test_a_v6_reservation_write_names_the_database(self, vectors):
        # (Q277) the answer that moved: until Q277 these two sent no `operation-target` (Q275 recorded that, not endorsed); every IPv6 reservation write names the
        # hosts database, as the IPv4 ones do
        for name in ("add a reservation with an address", "delete a reservation by DUID"):
            assert vectors[name]["all"]["sent"], name
            for command in vectors[name]["all"]["sent"]:
                assert command[2]["operation-target"] == "database"

    def test_the_reservations_view_and_global_search_use_different_search_predicates(self, app, db, vectors):
        # (Q275) recorded, not endorsed: the view matched the stored text of the hostname, the DUID and the address only; the search of the whole site also
        # matched an address in its long spelling and a DUID typed with colons. (Q277) the view's search is `host6.matches`, the predicate both use now: the two
        # captures below are the answers that moved, on purpose
        long_spelling = "reservations v6, search an address in its long spelling"
        assert "2001:db8:275:a::50" in vectors[long_spelling]["all"]["addresses"]
        answer = _live("search, an address in its long spelling", "all", app.test_client(), db)
        assert "2001:db8:275:a::50" in answer["addresses"]
        assert any("Reservations" in t for t in answer["titles"])
        colons = "reservations v6, search a DUID typed with colons"
        assert vectors[colons]["all"]["addresses"] == ["2001:db8:275:a::50"]

    def test_metrics_counts_hosts_where_the_history_counts_entries(self, vectors):
        # (Q275) recorded, not endorsed: `/metrics` is `len(get_ipv6_reservations())`, the snapshot of the history and the counts are the entries of `ipv6_reservations`
        metrics = vectors["metrics, the four v6 series"]["none"]["lines"]
        line = next(ln for ln in metrics if ln.startswith("jen_subnet6_reserved_hosts") and "Q275 Six A" in ln)
        assert line.endswith(" 4"), "four hosts, one of them with a name only"
        history = {r["subnet_id"]: r for r in vectors["the snapshot of the v6 history"]["none"]}
        assert history[SIX_A]["reserved_na"] + history[SIX_A]["reserved_pd"] == 5, "five entries"

    def test_the_v6_half_of_search_is_not_run_when_the_v4_store_raises_first(self, app, db, monkeypatch):
        # (Q275) recorded, not endorsed: the v6 block sits inside the v4 `with`; a failure of the v4 read means no v6 result is searched
        client = app.test_client()
        found = _search(_Ctx(client, db, "all"), "a-one")
        assert found["titles"] == ["IPv6 Leases (2)"]

        def raises(*_a, **_kw):
            raise RuntimeError("the v4 store is down")

        monkeypatch.setattr(kea_store, "search_leases", raises)
        failed = _search(_Ctx(app.test_client(), db, "all"), "a-one")
        assert failed["titles"] == [] and failed["addresses"] == [] and failed["notes"] == ["Search failed"]

    def test_api_stats_answers_no_v6_subnets_when_the_v4_read_fails(self, app, db, monkeypatch):
        # (Q275) recorded, not endorsed: `subnets6` is built inside the v4 `try`, so a v4 failure answers `{}` for it too
        def raises(*_a, **_kw):
            raise RuntimeError("the v4 store is down")

        monkeypatch.setattr(kea_store, "active_counts", raises)
        client = _sign_in(app.test_client(), db, "all")
        body = client.get("/api/stats").get_json()
        assert body["subnets6"] == {} and body["error"] == "Could not load dashboard stats."

    def test_the_snapshot_writes_the_v6_history_even_when_ipv6_is_off(self, vectors):
        # (Q275) recorded, not endorsed: the gate is in the caller (`take_lease_snapshot`), not in `take_lease6_snapshot`
        assert vectors["the snapshot of the v6 history"]["off"] == vectors["the snapshot of the v6 history"]["none"]

    def test_the_dashboard_reservation_figure_is_the_number_of_hosts(self, vectors):
        # (Q275) recorded, not endorsed: the dashboard, `/api/stats` and the Subnets page say 4 reservations for subnet 275 (hosts, the name-only one included)
        # and the history says 5 (entries)
        cards = vectors["subnets page, the v6 counts"]["all"]
        assert [c["reserved"] for c in cards] == [4, 1]


# ── the places the program reaches Kea's IPv6 tables, over the WHOLE tree ──────────────────

#: Calls of what opens the v6 database or reads the v6 tables, by name (any attribute or plain name).
#: (Q276) `lease6_rows` is gone from the door: its successors are the three reads and the release that name an IPv6 lease, so they are the names looked for now.
_V6_CALLS = {
    "kea6_db",
    "get_kea6_db",
    "statements6",
    "lease6_page",
    "lease6_to_release",
    "release_lease6",
    "active_lease6_counts",
}
_V6_STATEMENT = re.compile(r"^kea6_\w+_\d+$")
#: Strings that name a v6 table of Kea's, or a column only the v6 side has.
_V6_TEXT = re.compile(r"(?<![\w-])(?:lease6|ipv6_reservations|dhcp6_subnet_id|dhcp6_client_classes)(?![\w-])", re.I)
_V6_HISTORY = re.compile(r"(?<![\w-])lease6_history(?![\w-])", re.I)
_DEFS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)

#: `file::function` -> why it is there. A new one fails until it is added HERE and the record above holds what it answers. The first block is the calls
#: (`kea6_db(`, `get_kea6_db(`, `statements6(`, `lease6_page(`, `lease6_to_release(`, `release_lease6(`, `active_lease6_counts(`, a `kea6_*_N` statement), the second the SQL text
#: (a string naming `lease6`, `ipv6_reservations`, `dhcp6_subnet_id` or `dhcp6_client_classes`), the third the text naming Jen's own `lease6_history`.
V6_CALLS = {
    "jen/routes/leases.py::_lease6_to_release_of_mine": "(Q276) the lease a release is about, through the door, then held to the caller's subnets",
    "jen/routes/leases.py::_leases_v6": "(Q276) the IPv6 Leases list: one page of leases through the door, in the caller's scope",
    "jen/routes/api.py::api_v1_leases6": "(Q279) the REST API's IPv6 lease list: one page of leases through the door, in the key's own IPv6 scope",
    "jen/routes/api.py::api_v1_leases6_by_duid": "(Q279) the REST API's leases of one DUID: the door's lease6_page, in the key's own IPv6 scope",
    "jen/routes/leases.py::bulk_release_leases6": "(Q276) a bulk release of IPv6 leases, each through the door",
    "jen/routes/leases.py::release_lease6": "(Q276) the release of one IPv6 lease, through the door",
    "jen/services/explain_context.py::holder_of6": "(Q283) who holds the address or prefix a reservation names for a DHCPv6 client: the door's lease6_to_release, then held to the caller's subnets",
    "jen/services/explain_context.py::pool_used6": "(Q283) the leases inside one pool of the subnet Explain evaluates for a DHCPv6 client: the door's lease6_page with Scope.ALL, a count only (the route has judged the subnet)",
    "jen/services/client_problems.py::_all_leases6": "(Q283; Q284 moved it out of _state6, which the clock measurement of kea-dhcp6's log now shares) the Problems sweep's one read of every IPv6 lease, in any state, through the door's lease6_page with Scope.ALL: declined leases and the holders of reserved addresses (a reader of the rows is restricted where it reads)",
    "jen/services/kea6.py::count_lease6_by_subnet": "the one aggregate of current leases per subnet and type, through the door",
    "jen/services/kea_store/__init__.py::_current_lease6_by_address": "(Q277) the current leases beside a page of reservations: the door's own lease6_page, in the caller's scope",
    "jen/services/kea_store/__init__.py::_table_rows6": "(Q277) the door opens the v6 statements for the reservation rows of Kea's tables; the two `kea6.py` readers that did are gone",
    "jen/services/kea_store/host6.py::rows_of_table6": "(Q277) the hosts with a v6 subnet and their address and prefix entries, on the v6 statements the door handed it",
    "jen/services/kea6.py::list_lease6": "every v6 lease read of the services, through the door's lease6_page",
    "jen/services/plugin_store.py::_leases6": "(Q279) the three IPv6 lease reads of a plugin: the door's lease6_page with Scope.ALL, never the engine",
    "jen/services/alerts.py::check_ipv6_conditions": "(Q278) the alert loop's one read of the current IPv6 leases, through the door's lease6_page: the new-lease alert and the use of every finite pool are judged from it",
    "jen/services/kea_store/__init__.py::active_lease6_counts": "the door's function of that name, a call of the engine's",
    "jen/services/kea_store/__init__.py::lease6_page": "(Q276) the door's function of that name, a call of the engine's (it replaced `lease6_rows`)",
    "jen/services/kea_store/__init__.py::pool6_use": "(Q278) the leases inside the pools of the finite subnets: the door's own lease6_page, in the caller's scope",
    "jen/services/kea_store/__init__.py::lease6_to_release": "(Q276) the door's read of the lease a release is about, a call of the engine's",
    "jen/services/kea_store/__init__.py::release_lease6": "(Q276) the door's release of an IPv6 lease, a call of the engine's",
    "jen/services/kea_store/__init__.py::statements6": "the door's function of that name, a call of the engine's",
    "jen/services/kea_store/sql_engine.py::active_lease6_counts": "the SQL engine opens the v6 database for the aggregate",
    "jen/services/kea_store/sql_engine.py::lease6_page": "(Q276) the SQL engine opens the v6 database for the rows (it replaced `lease6_rows`)",
    "jen/services/kea_store/sql_engine.py::lease6_to_release": "(Q276) the SQL engine opens the v6 database for the lease a release is about",
    "jen/services/kea_store/sql_engine.py::release_lease6": "(Q276) the SQL engine opens the v6 database to delete one lease",
    "jen/services/kea_store/sql_engine.py::statements6": "the SQL engine opens the v6 database for the statements session",
}
V6_TEXT = {
    "jen/services/dbexport.py::<module>": "the groups of tables the export of Kea's database writes: SQL-only by decision",
    "jen/services/kea_store/__init__.py::<module>": "(Q276) the door's `__all__` names the row type `Lease6`, which is not a table",
    "jen/routes/api_spec.py::build_spec": "(Q279) the OpenAPI document names the IPv6 lease routes and their schemas: text, not a read",
    "jen/services/dbexport.py::import_kea": "the restore of an export puts the v6 tables back: SQL-only by decision",
    "jen/services/kea_store/host6.py::rows_of_table6": "(Q277) the WHERE of the reservation read: `dhcp6_subnet_id IS NOT NULL`",
    "jen/services/kea_store/no_database.py::<module>": "the sentence of an install with no Kea database names the tables",
    "jen/services/kea_store/sql_engine.py::Statements.kea6_count_reservations6_by_subnet_1": "the v6 reservation aggregate",
    "jen/services/kea_store/sql_engine.py::Statements.kea6_get_ipv6_reservations_1": "the addresses and prefixes of the v6 hosts",
    "jen/services/kea_store/sql_engine.py::Statements.kea6_get_ipv6_reservations_2": "the hosts that have a v6 subnet",
    "jen/services/kea_store/sql_engine.py::Statements.reservations_import_reservations_1": "the one raw INSERT INTO hosts, which names the v6 subnet column",
    "jen/services/kea_store/sql_engine.py::active_lease6_counts": "the aggregate over lease6",
    "jen/services/kea_store/sql_engine.py::lease6_page": "(Q276) the rows of lease6 (it replaced `lease6_rows`)",
    "jen/services/kea_store/sql_engine.py::lease6_to_release": "(Q276) the one current lease6 row a release is about",
    "jen/services/kea_store/sql_engine.py::release_lease6": "(Q276) the DELETE of one lease6 row",
}
V6_HISTORY_TEXT = {
    "jen/models/migrations.py::<module>": "the list of tables the migrations name",
    "jen/models/migrations.py::_m011_lease6_history": "the migration that creates Jen's own v6 history table",
    "jen/models/migrations.py::_m045_ipv6_pools_and_device_duids": "(Q278) the migration that adds the four pool columns to the v6 history table",
    "jen/routes/reports.py::reports": "Reports reads the history of one v6 subnet from Jen's own database",
    "jen/services/alerts.py::purge_history": "the retention deletes old history rows",
    "jen/services/alerts.py::take_lease6_snapshot": "the snapshot writes one history row per v6 subnet",
    "jen/services/dbexport.py::<module>": "the export of Jen's own database lists the table",
}


def _scoped(node, stack=()):
    """Every node that is not a definition, with the dotted name of the function or class it is inside (`<module>` at the top)."""
    for child in ast.iter_child_nodes(node):
        if isinstance(child, _DEFS):
            yield from _scoped(child, stack + (child.name,))
        else:
            yield (".".join(stack) or "<module>"), child
            yield from _scoped(child, stack)


def _places(source):
    """(calls, text, history) of one module: the sets of `function` names that hold each."""
    tree = ast.parse(source)
    docstrings = {
        id(n.value)
        for n in ast.walk(tree)
        if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str)
    }
    calls, text, history = set(), set(), set()
    for scope, node in _scoped(tree):
        if isinstance(node, ast.Call):
            f = node.func
            name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""
            if name in _V6_CALLS or _V6_STATEMENT.match(name):
                calls.add(scope)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings:
            if _V6_TEXT.search(node.value):
                text.add(scope)
            if _V6_HISTORY.search(node.value):
                history.add(scope)
    return calls, text, history


def _v6_places():
    found = ({}, {}, {})
    for tree in ("jen", "plugins"):
        for path in sorted((ROOT / tree).rglob("*.py")):
            rel = path.relative_to(ROOT).as_posix()
            for kind, scopes in zip(found, _places(path.read_text(encoding="utf-8")), strict=True):
                for scope in scopes:
                    kind[f"{rel}::{scope}"] = True
    return found


class TestEveryPlaceThatReadsTheIpv6TablesIsListed:
    """(Q275) The inventory of the move, pinned. `tests/test_kea_store.py` (`SQL_OUTSIDE_THE_DOOR`, `TABLE_TEXT_OUTSIDE_THE_DOOR`, `OPENERS_OUTSIDE_THE_DOOR`) counts
    the files that name Kea's tables and the files that open its database; this asks WHERE: every call of an opener or a v6 door function or statement, and every string
    that names a v6 table or a v6-only column, at the function that holds it, over `jen/` and `plugins/` whole."""

    def test_every_call_of_the_v6_openers_and_statements_is_at_a_listed_function(self):
        calls, _text_places, _history = _v6_places()
        assert sorted(calls) == sorted(V6_CALLS), (
            "a new call is a new reader: add it to V6_CALLS with its reason and to the record above; a listed one that "
            "is gone is removed from the list"
        )

    def test_every_string_naming_a_v6_table_is_at_a_listed_function(self):
        _calls, text_places, _history = _v6_places()
        assert sorted(text_places) == sorted(V6_TEXT)

    def test_every_string_naming_the_v6_history_is_at_a_listed_function(self):
        _calls, _text_places, history = _v6_places()
        assert sorted(history) == sorted(V6_HISTORY_TEXT)

    def test_the_lists_say_why(self):
        for table in (V6_CALLS, V6_TEXT, V6_HISTORY_TEXT):
            assert all(isinstance(why, str) and len(why) > 10 for why in table.values())

    def test_no_plugin_reads_the_v6_tables(self):
        assert not [k for k in {**V6_CALLS, **V6_TEXT} if k.startswith("plugins/")]

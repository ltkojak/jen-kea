"""
tests/test_authz_matrix.py
────────────────────────────
v5.49.0-beta.5 (Q55-J) — ONE authorization matrix over every diagnostic
surface. Two subnets: A (id 1, allowed) and B (id 2, denied) whose markers
are unique strings; a client in B with a device, an active lease, a
reservation, an alert_log row, an audit_log row and an events row that all
name it. Callers: a subnet-restricted viewer, an unrestricted admin, an admin
scoped to A, a superadmin, and an A-scoped read key and write key.

Each cell asserts the status AND — for every caller that must not see B —
that no B marker appears ANYWHERE in the body (flashes, error text, counts,
JSON) via one shared `assert_no_marker`. Adding a surface later is one row in
SURFACES. This is the test that would have caught Q54 C-F and Q55 B, C, I
before they shipped.

Marker note: the B client's CIDR is 10.77.0.0/24, not 10.99.0.0/24 — the
shared test config already names 10.99.0.0/24 for subnet 1, which would make
the marker ambiguous. Values a caller itself typed into the URL (the MAC in
?mac=) are removed from the body before scanning: a page may echo its input.
"""

import ast
import glob
import hashlib
import json
import pathlib
import re

import pytest

from jen import extensions
from jen.services import access

B_NAME = "ZZ-SECRET-B"
B_HOST = "secret-host-b"
B_MAC = "de:ad:be:ef:00:bb"
B_MAC_HEX = "DEADBEEF00BB"
B_LEASE_IP = "10.77.0.77"
B_RES_IP = "10.77.0.88"
A_MAC = "de:ad:be:ef:00:aa"
A_MAC_HEX = "DEADBEEF00AA"
# v5.65.2 (Q91): one hostname on a client in A and a client in B - the ambiguous-hostname fixture
SHARED_HOST = "shared-host"
A2_MAC = "de:ad:be:ef:00:a2"
B2_MAC = "de:ad:be:ef:00:b2"
# "4242 name": the fleet-wide reconcile summary seeded below — a distinctive AGGREGATE count
# that must never reach a subnet-scoped caller (Q56-2)
MARKERS = (B_NAME, B_HOST, B_MAC, B_MAC_HEX, "10.77.0.", "deadbeef00bb", "4242 name", B2_MAC, "deadbeef00b2")

RAW_READ = "jen_authz_read_key"
RAW_WRITE = "jen_authz_write_key"


def assert_no_marker(body, ignore=()):
    """No B marker anywhere in `body`, after removing values the caller itself
    supplied (`ignore`) — a page may legitimately echo its own input."""
    text = body if isinstance(body, str) else body.decode("utf-8", "replace")
    low = text.lower()
    for value in ignore:
        low = low.replace(str(value).lower(), "")
    for marker in MARKERS:
        assert marker.lower() not in low, f"subnet-B marker {marker!r} leaked into the response"


@pytest.fixture(autouse=True)
def _subnets(monkeypatch):
    monkeypatch.setattr(
        extensions,
        "SUBNET_MAP",
        {1: {"name": "Alpha-A", "cidr": "10.98.1.0/24"}, 2: {"name": B_NAME, "cidr": "10.77.0.0/24"}},
    )


@pytest.fixture
def seeded(db, mock_kea, monkeypatch):
    """A client in B (device + lease + reservation + alert + audit + event) and
    a control client in A. Trace and reconcile are stubbed so they can never
    reach SSH or a resolver."""
    from jen.routes import ddns
    from jen.services import kea_host

    with db.cursor() as cur:
        cur.execute("DELETE FROM lease4 WHERE HEX(hwaddr) IN (%s, %s)", (B_MAC_HEX, A_MAC_HEX))
        cur.execute("DELETE FROM hosts WHERE HEX(dhcp_identifier) IN (%s, %s)", (B_MAC_HEX, A_MAC_HEX))
        cur.execute("DELETE FROM events")
        cur.execute(
            "INSERT INTO lease4 (address, hwaddr, valid_lifetime, expire, subnet_id, state, hostname) VALUES "
            "(INET_ATON(%s), UNHEX(%s), 3600, DATE_ADD(NOW(), INTERVAL 1 HOUR), 2, 0, %s), "
            "(INET_ATON('10.98.1.10'), UNHEX(%s), 3600, DATE_ADD(NOW(), INTERVAL 1 HOUR), 1, 0, 'alpha-host')",
            (B_LEASE_IP, B_MAC_HEX, B_HOST, A_MAC_HEX),
        )
        cur.execute(
            "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
            "VALUES (UNHEX(%s), 0, 2, INET_ATON(%s), %s)",
            (B_MAC_HEX, B_RES_IP, B_HOST),
        )
        cur.execute(
            "INSERT INTO devices (mac, last_ip, last_hostname, last_subnet_id, device_name, first_seen, last_seen) VALUES "
            "(%s, %s, %s, 2, %s, NOW(), NOW()), (%s, '10.98.1.10', 'alpha-host', 1, 'Alpha device', NOW(), NOW())",
            (B_MAC, B_LEASE_IP, B_HOST, B_HOST, A_MAC),
        )
        cur.execute(
            "INSERT INTO devices (mac, last_ip, last_hostname, last_subnet_id, device_name, first_seen, last_seen) VALUES "
            "(%s, '10.98.1.20', %s, 1, 'Shared in A', NOW(), NOW()), (%s, '10.77.0.20', %s, 2, 'Shared in B', NOW(), NOW())",
            (A2_MAC, SHARED_HOST, B2_MAC, SHARED_HOST),
        )
        cur.execute(
            "INSERT INTO alert_log (channel_type, alert_type, message, status) VALUES "
            "('telegram', 'new_lease', %s, 'sent')",
            (f"{B_HOST} {B_MAC} {B_LEASE_IP} {B_NAME}",),
        )
        # v5.68.0-beta.1 (Q134): an alert about the client in A whose MESSAGE also names B - the Overview of the A
        # client shows the alert's type and time to a caller scoped to A, and must never show the message
        cur.execute(
            "INSERT INTO alert_log (channel_type, alert_type, message, status) VALUES "
            "('telegram', 'stale_reservation', %s, 'sent')",
            (f"alpha-host {A_MAC} moved here from {B_NAME} {B_MAC} {B_LEASE_IP}",),
        )
        cur.execute(
            "INSERT INTO audit_log (action, entity, details, username) VALUES ('NOTE', %s, %s, 'admin')",
            (B_HOST, f"{B_MAC} {B_LEASE_IP} {B_NAME}"),
        )
        cur.execute(
            "INSERT INTO events (kind, mac, ip, subnet_id, hostname, detail) VALUES ('lease.new', %s, %s, 2, %s, %s)",
            (B_MAC, B_LEASE_IP, B_HOST, f"{B_HOST} in {B_NAME}"),
        )
        # v5.68.0-beta.5 (Q140): the Problems inbox - a NAK for the client in B, one for the control client in A, and a row with NO
        # subnet (the client could not be placed) that names B2: unattributed rows are for callers who may see every subnet
        cur.execute("DELETE FROM client_problems")
        cur.execute(
            "INSERT INTO client_problems (server_id, kind, mac, ip, subnet_id, first_seen, last_seen, `count`, detail) VALUES "
            "(1, 'nak', %s, %s, 2, NOW(), NOW(), 3, %s), "
            "(1, 'nak', %s, '10.98.1.10', 1, NOW(), NOW(), 2, 'Kea sent a DHCPNAK'), "
            "(1, 'drop', %s, '', NULL, NOW(), NOW(), 1, 'packet dropped')",
            (B_MAC, B_LEASE_IP, f"Kea sent a DHCPNAK to {B_HOST}", A_MAC, B2_MAC),
        )
    db.commit()

    from jen.models.user import set_global_setting

    set_global_setting(
        "dns_reconcile_last",
        json.dumps({"ts": "2026-09-20T00:00:00+00:00", "total": 4242, "verdicts": {"ok": 4200, "wrong-ptr": 42}}),
    )
    # Q204 (AT1 i): the branches the matrix could not reach are seeded. `/servers` renders the Compare Leases card only when there is more than one server, one of them reports HA status and
    # `statistic-get-all` answers; `/health-center/data` names a subnet only when the live config does. A row that passes with its branch never executed proves nothing (Opus's M1: the
    # `/servers` row was green while the card leaked every subnet's name). Subnet B disagrees between the two servers (5 vs 9), subnet A does not (3 and 3).
    from jen.services import kea as kea_svc

    two_servers = [
        {"id": 1, "name": "kea-a", "ssh_host": "10.0.0.5", "role": "primary"},
        {"id": 2, "name": "kea-b", "ssh_host": "10.0.0.6", "role": "standby"},
    ]
    monkeypatch.setattr(extensions, "KEA_SERVERS", two_servers)
    stamp = "2026-10-31 00:00:00.000000"

    def _kea_answer(command, *args, **kw):
        server = kw.get("server") or {}
        if command == "statistic-get-all":
            b_count = 5 if server.get("id") == 1 else 9
            return {
                "result": 0,
                "arguments": {
                    "subnet[1].assigned-addresses": [[3, stamp]],
                    "subnet[2].assigned-addresses": [[b_count, stamp]],
                },
            }
        if command == "status-get":
            return {
                "result": 0,
                "arguments": {
                    "high-availability": [
                        {
                            "ha-servers": {
                                "local": {"role": server.get("role"), "state": "hot-standby", "scopes": []},
                                "remote": {
                                    "role": "standby",
                                    "last-state": "hot-standby",
                                    "last-scopes": [],
                                    "in-touch": True,
                                },
                            }
                        }
                    ]
                },
            }
        if command == "config-get":
            # Kea's live config: subnet 1 is A's; subnet 7 is NOT in Jen's map and sits in B's address space with a pool outside it - so the drift check names B (Jen's subnet 2 is missing from Kea) and the
            # doctor names B's CIDR; the declared check prints the ids
            return {
                "result": 0,
                "arguments": {
                    "Dhcp4": {
                        "subnet4": [
                            {"id": 1, "subnet": "10.98.1.0/24", "pools": [{"pool": "10.98.1.10 - 10.98.1.200"}]},
                            {"id": 7, "subnet": "10.77.0.0/25", "pools": [{"pool": "10.77.0.5 - 10.77.1.9"}]},
                        ]
                    }
                },
            }
        return {"result": 0, "text": "mocked", "arguments": {"subnet4": [], "Dhcp4": {}, "hosts": []}}

    monkeypatch.setattr(kea_svc, "kea_command", _kea_answer)
    monkeypatch.setattr(
        kea_svc,
        "get_all_server_status",
        lambda: [
            {"server": s, "up": True, "ha_state": "hot-standby", "version": "3.0.5", "role": s["role"]}
            for s in two_servers
        ],
    )
    log = [
        f"2026-09-20 10:00:00.100 INFO  [kea-dhcp4.leases/1] DHCP4_LEASE_ALLOC [hwtype=1 {B_MAC}]: "
        f"lease {B_LEASE_IP} has been allocated for 3600 seconds ({B_HOST})"
    ]
    monkeypatch.setattr(
        kea_host,
        "tail_log",
        lambda server, path, lines=200, **kw: {"ok": True, "code": "ok", "lines": log, "via": "helper"},
    )
    monkeypatch.setattr(ddns, "_run_verify", lambda hostname, ip: {"forward_ips": [ip], "reverse_name": hostname})

    # v5.57.0 (Q73) — register_search_provider() is a new authz surface:
    # /search now renders whatever a plugin's provider returns, so a
    # provider that (correctly, or not) hands back a B-subnet row must
    # be caught by the SAME subnet_id filter every other surface here
    # gets, not trusted on the plugin's word alone (the Q55 rule).
    from jen.services import search_providers as _search_providers

    _search_providers.register_search_provider(
        "authz-fake",
        title="Authz Fake",
        fn=lambda query, accessible_subnet_ids, all_subnets: [
            {"title": B_HOST, "subtitle": B_MAC, "href": "/x", "subnet_id": 2}
        ],
    )

    yield
    with db.cursor() as cur:
        cur.execute("DELETE FROM lease4 WHERE HEX(hwaddr) IN (%s, %s)", (B_MAC_HEX, A_MAC_HEX))
        cur.execute("DELETE FROM hosts WHERE HEX(dhcp_identifier) IN (%s, %s)", (B_MAC_HEX, A_MAC_HEX))
        cur.execute("DELETE FROM events")
        cur.execute("DELETE FROM client_problems")
        cur.execute("DELETE FROM api_keys WHERE name LIKE '_authz_%%'")
    db.commit()
    _search_providers._PROVIDERS.pop("authz-fake", None)


# role -> how the caller authenticates
SESSION_ROLES = {
    "viewer_A": {"role": "viewer", "allowed": [1]},
    "admin_A": {"role": "admin", "allowed": [1]},
    "admin_all": {"role": "admin", "allowed": None},
    "superadmin": {"role": "superadmin", "allowed": None},
    # v5.68.0-beta.22 (Q157): an account whose access list names ONLY a subnet that is not in `[subnets]` (it was removed): it may see no subnet at all
    "viewer_none": {"role": "viewer", "allowed": [999]},
}
KEY_ROLES = {"key_read": (RAW_READ, 0), "key_write": (RAW_WRITE, 1)}
MUST_NOT_SEE_B = {"viewer_A", "admin_A", "viewer_none", "key_read", "key_write"}


def _caller(client, db, role):
    if role in SESSION_ROLES:
        from tests.conftest import restricted_client

        cfg = SESSION_ROLES[role]
        restricted_client(client, db, allowed_subnets=cfg["allowed"], role=cfg["role"], username=f"authz_{role}")
        return {}
    raw, can_write = KEY_ROLES[role]
    from tests.test_api_key_authorization import _insert_api_key

    key_id = _insert_api_key(db, f"_authz_{role}", created_by=1, subnet_access=[1])
    with db.cursor() as cur:
        cur.execute(
            "UPDATE api_keys SET key_hash=%s, can_write=%s WHERE id=%s",
            (hashlib.sha256(raw.encode()).hexdigest(), can_write, key_id),
        )
    db.commit()
    return {"Authorization": f"Bearer {raw}", "Content-Type": "application/json"}


# (label, method, path, json body, {role: allowed status codes}, values the caller typed)
# A denial may be a redirect (role gate), a 403, a 404 (no oracle) or a 200 page
# carrying a refusal notice; the marker assertion is what proves nothing leaked.
_ANY = {200, 302, 403, 404}
SURFACES = [
    (
        "explain by B mac",
        "GET",
        f"/tools/explain?mac={B_MAC}",
        None,
        {"viewer_A": _ANY, "admin_A": _ANY, "admin_all": {200}, "superadmin": {200}},
        (B_MAC,),
    ),
    (
        "trace by A mac (own subnet: Trace still needs unrestricted access)",
        "GET",
        f"/tools/trace?mac={A_MAC}",
        None,
        {"viewer_A": {302, 403}, "admin_A": {403}, "admin_all": {200}, "superadmin": {200}},
        (A_MAC,),
    ),
    (
        "trace by B mac",
        "GET",
        f"/tools/trace?mac={B_MAC}",
        None,
        {"viewer_A": {302, 403}, "admin_A": {403}, "admin_all": {200}, "superadmin": {200}},
        (B_MAC,),
    ),
    (
        "timeline by B mac",
        "GET",
        f"/timeline?mac={B_MAC}",
        None,
        {"viewer_A": {200, 403}, "admin_A": {200, 403}, "admin_all": {200}, "superadmin": {200}},
        (B_MAC,),
    ),
    (
        "timeline by B ip",
        "GET",
        f"/timeline?ip={B_LEASE_IP}",
        None,
        {"viewer_A": {200, 403}, "admin_A": {200, 403}, "admin_all": {200}, "superadmin": {200}},
        (B_LEASE_IP,),
    ),
    (
        "doctor",
        "GET",
        "/tools/doctor",
        None,
        {"viewer_A": {302, 403}, "admin_A": {302, 403}, "admin_all": {200}, "superadmin": {200}},
        (),
    ),
    (
        "reconcile limit 50",
        "GET",
        "/ddns/reconcile?limit=50",
        None,
        {"viewer_A": {302, 403}, "admin_A": {200}, "admin_all": {200}, "superadmin": {200}},
        (),
    ),
    (
        "reports",
        "GET",
        "/reports",
        None,
        {"viewer_A": {200}, "admin_A": {200}, "admin_all": {200}, "superadmin": {200}},
        (),
    ),
    (
        "health center data",
        "GET",
        "/health-center/data",
        None,
        {"viewer_A": {200}, "admin_A": {200}, "admin_all": {200}, "superadmin": {200}},
        (),
    ),
    (
        # Q204 (AT1 c): the drift check names subnets by id, name and CIDR over the WHOLE config - a whole-config surface, the Doctor's rule
        "config drift check",
        "POST",
        "/settings/infrastructure/check-config-drift",
        None,
        {"viewer_A": {302, 403}, "admin_A": {403}, "admin_all": {200}, "superadmin": {200}},
        (),
    ),
    (
        "servers",
        "GET",
        "/servers",
        None,
        {"viewer_A": _ANY, "admin_A": _ANY, "admin_all": {200}, "superadmin": {200}},
        (),
    ),
    (
        "search by host fragment",
        "GET",
        "/search?q=secret-host",
        None,
        {"viewer_A": {200}, "admin_A": {200}, "admin_all": {200}, "superadmin": {200}},
        (),
    ),
    (
        "search by B ip fragment",
        "GET",
        "/search?q=0.77",
        None,
        {"viewer_A": {200}, "admin_A": {200}, "admin_all": {200}, "superadmin": {200}},
        (),
    ),
    (
        # v5.57.0 (Q73) — the "authz-fake" search provider always returns a
        # B-subnet row (registered in `seeded` above); run_search_providers()
        # must drop it for a restricted caller the same way the core search
        # already does, not just when a well-behaved plugin filters first.
        "search provider row (plugin-provided) by B host",
        "GET",
        "/search?q=secret-host",
        None,
        {"viewer_A": {200}, "admin_A": {200}, "admin_all": {200}, "superadmin": {200}},
        (),
    ),
    (
        "problems inbox",
        "GET",
        "/problems",
        None,
        {"viewer_A": {200}, "admin_A": {200}, "admin_all": {200}, "superadmin": {200}},
        (),
    ),
    (
        "problems inbox filtered to the B server's kind",
        "GET",
        "/problems?server=1&kind=nak",
        None,
        {"viewer_A": {200}, "admin_A": {200}, "admin_all": {200}, "superadmin": {200}},
        (),
    ),
    (
        "problem answer for the B mac",
        "GET",
        f"/problems/answer?q={B_MAC}",
        None,
        {"viewer_A": {200}, "admin_A": {200}, "admin_all": {200}, "superadmin": {200}},
        (B_MAC,),
    ),
    (
        "problem answer for the unattributed row's mac",
        "GET",
        f"/problems/answer?q={B2_MAC}",
        None,
        {"viewer_A": {200}, "admin_A": {200}, "admin_all": {200}, "superadmin": {200}},
        (B2_MAC,),
    ),
    (
        "devices page",
        "GET",
        "/devices",
        None,
        {"viewer_A": {200}, "admin_A": {200}, "admin_all": {200}, "superadmin": {200}},
        (),
    ),
    ("api devices list", "GET", "/api/v1/devices", None, {"key_read": {200}, "key_write": {200}}, ()),
    (
        "api device by B mac",
        "GET",
        f"/api/v1/devices/{B_MAC}",
        None,
        {"key_read": {403, 404}, "key_write": {403, 404}},
        (),
    ),
    (
        "api lease by B mac",
        "GET",
        f"/api/v1/leases/{B_MAC}",
        None,
        {"key_read": {403, 404}, "key_write": {403, 404}},
        (),
    ),
    (
        "api timeline by B mac",
        "GET",
        f"/api/v1/timeline/{B_MAC}",
        None,
        {"key_read": {403, 404}, "key_write": {403, 404}},
        (),
    ),
    ("api events", "GET", "/api/v1/events", None, {"key_read": {200}, "key_write": {200}}, ()),
    ("api health checks", "GET", "/api/v1/health/checks", None, {"key_read": {200}, "key_write": {200}}, ()),
    (
        "api patch B device",
        "PATCH",
        f"/api/v1/devices/{B_MAC}",
        {"name": "hijack"},
        {"key_read": {403}, "key_write": {403, 404}},
        # the 404 says "No device with MAC <the MAC in the URL>" - the answer for a MAC that is not there, naming only what the caller typed (Q171 fixup, G6)
        (B_MAC,),
    ),
    (
        # v5.56.1 (Q68l) — the events_feed catalog widget now filters in
        # SQL before LIMIT instead of over-fetching and dropping rows in
        # Python; this is the same B-marker guard every other surface gets.
        "dashboard catalog-data events feed",
        "GET",
        "/api/dashboard/catalog-data?widgets=events_feed",
        None,
        {"viewer_A": {200}, "admin_A": {200}, "admin_all": {200}, "superadmin": {200}},
        (),
    ),
    # v5.63.0 (Q82) — the Investigation page never 403s itself (a denial is
    # shown inline, in a 200 response); the marker check is what proves it,
    # same shape as Explain/Doctor/Reports above. Six rows, one per tab,
    # split across both identifier kinds the design calls for.
    (
        "client overview by B mac",
        "GET",
        f"/client?q={B_MAC}&tab=overview",
        None,
        {"viewer_A": {200}, "admin_A": {200}, "admin_all": {200}, "superadmin": {200}},
        (B_MAC,),
    ),
    (
        "client explain tab by B mac",
        "GET",
        f"/client?q={B_MAC}&tab=explain",
        None,
        {"viewer_A": {200}, "admin_A": {200}, "admin_all": {200}, "superadmin": {200}},
        (B_MAC,),
    ),
    (
        "client trace tab by B mac",
        "GET",
        f"/client?q={B_MAC}&tab=trace",
        None,
        {"viewer_A": {200}, "admin_A": {200}, "admin_all": {200}, "superadmin": {200}},
        (B_MAC,),
    ),
    (
        # v5.65.2 (Q91 b): typing the address of a lease in B used to show the holder's MAC
        "client overview by B ip (the holder's MAC must not show)",
        "GET",
        f"/client?q={B_LEASE_IP}&tab=overview",
        None,
        {"viewer_A": {200}, "admin_A": {200}, "admin_all": {200}, "superadmin": {200}},
        (B_LEASE_IP,),
    ),
    (
        # v5.65.2 (Q91 a): the same hostname on a client in A and one in B - the B MAC must not be listed
        "client by a hostname shared between A and B",
        "GET",
        f"/client?q={SHARED_HOST}",
        None,
        {"viewer_A": {200}, "admin_A": {200}, "admin_all": {200}, "superadmin": {200}},
        (SHARED_HOST,),
    ),
    (
        # v5.68.0-beta.1 (Q134 d): the alert strip is judged on the client - the A client's alert is shown to
        # a caller scoped to A (type and time), its message (which names B) never
        "client overview by A mac (an alert names it and B)",
        "GET",
        f"/client?q={A_MAC}&tab=overview",
        None,
        {"viewer_A": {200}, "admin_A": {200}, "admin_all": {200}, "superadmin": {200}},
        (A_MAC,),
    ),
    (
        # v5.68.0-beta.1 (Q134 c): the Changes tab reads config revisions - for an unrestricted admin only; a
        # scoped caller must not get the tab (nor a revision's text, which names B)
        "client changes tab by B mac",
        "GET",
        f"/client?q={B_MAC}&tab=changes",
        None,
        {"viewer_A": {200}, "admin_A": {200}, "admin_all": {200}, "superadmin": {200}},
        (B_MAC,),
    ),
    (
        "client changes tab by A mac (revisions name B)",
        "GET",
        f"/client?q={A_MAC}&tab=changes",
        None,
        {"viewer_A": {200}, "admin_A": {200}, "admin_all": {200}, "superadmin": {200}},
        (A_MAC,),
    ),
    (
        "client timeline tab by B ip",
        "GET",
        f"/client?q={B_LEASE_IP}&tab=timeline",
        None,
        {"viewer_A": {200}, "admin_A": {200}, "admin_all": {200}, "superadmin": {200}},
        (B_LEASE_IP,),
    ),
    (
        "client dns tab by B ip",
        "GET",
        f"/client?q={B_LEASE_IP}&tab=dns",
        None,
        {"viewer_A": {200}, "admin_A": {200}, "admin_all": {200}, "superadmin": {200}},
        (B_LEASE_IP,),
    ),
    (
        "client config tab by B ip",
        "GET",
        f"/client?q={B_LEASE_IP}&tab=config",
        None,
        {"viewer_A": {200}, "admin_A": {200}, "admin_all": {200}, "superadmin": {200}},
        (B_LEASE_IP,),
    ),
]

CELLS = [
    pytest.param(label, method, path, body, role, codes, typed, id=f"{label}|{role}")
    for (label, method, path, body, expected, typed) in SURFACES
    for role, codes in expected.items()
]


@pytest.mark.parametrize("label,method,path,body,role,codes,typed", CELLS)
def test_cell(client, db, seeded, label, method, path, body, role, codes, typed):
    headers = _caller(client, db, role)
    kwargs = {"headers": headers} if headers else {}
    if body is not None:
        kwargs["data"] = json.dumps(body)
        kwargs.setdefault("headers", {"Content-Type": "application/json"})
    r = client.open(path, method=method, follow_redirects=False, **kwargs)
    assert r.status_code in codes, f"{label} as {role}: HTTP {r.status_code}, expected one of {sorted(codes)}"
    if role in MUST_NOT_SEE_B:
        assert_no_marker(r.data, ignore=typed)
        # a followed redirect (a role gate's flash page) must not leak either
        if r.status_code in (301, 302, 303):
            assert_no_marker(client.open(path, method=method, follow_redirects=True, **kwargs).data, ignore=typed)


#: (Q224, AJ4) the Logs page is an allowlisted route (rows with no subnet, for unrestricted callers only), not a per-client diagnostic: its cells live here, as the IP map's do, because SURFACES
#: must name exactly the @diagnostic_surface routes (TestDiagnosticSurfaceCoverage). The rows and their expected statuses are the ones the patch put in SURFACES.
LOG_SURFACES = [
    (
        # (Q224, AJ4) rows with no subnet - audit and alert-delivery rows - are for unrestricted callers only (ARCHITECTURE §2): a scoped admin is refused, as Doctor refuses one
        "settings logs",
        "GET",
        "/settings/logs",
        None,
        {"viewer_A": {302, 403}, "admin_A": {302, 403}, "admin_all": {200}, "superadmin": {200}},
        (),
    ),
    (
        "settings logs, alerts tab",
        "GET",
        "/settings/logs?tab=alerts",
        None,
        {"viewer_A": {302, 403}, "admin_A": {302, 403}, "admin_all": {200}, "superadmin": {200}},
        (),
    ),
]

LOG_CELLS = [
    pytest.param(label, method, path, body, role, codes, typed, id=f"{label}|{role}")
    for (label, method, path, body, expected, typed) in LOG_SURFACES
    for role, codes in expected.items()
]


@pytest.mark.parametrize("label,method,path,body,role,codes,typed", LOG_CELLS)
def test_log_cell(client, db, seeded, label, method, path, body, role, codes, typed):
    """The same cell as `test_cell`, for the Logs page: a scoped caller is refused at the route and sees no B marker on the redirect either; an unrestricted admin and a superadmin read it."""
    headers = _caller(client, db, role)
    r = client.open(path, method=method, follow_redirects=False, **({"headers": headers} if headers else {}))
    assert r.status_code in codes, f"{label} as {role}: HTTP {r.status_code}, expected one of {sorted(codes)}"
    if role in MUST_NOT_SEE_B:
        assert_no_marker(r.data, ignore=typed)
        if r.status_code in (301, 302, 303):
            assert_no_marker(
                client.open(
                    path, method=method, follow_redirects=True, **({"headers": headers} if headers else {})
                ).data,
                ignore=typed,
            )


IPMAP_CELLS = [
    pytest.param(role, path, id=f"{path}|{role}")
    for path in ("/ipmap", "/ipmap?subnet=2")
    for role in ("viewer_A", "admin_A", "viewer_none", "admin_all", "superadmin")
]


@pytest.mark.parametrize("role,path", IPMAP_CELLS)
def test_ipmap_cell(client, db, seeded, role, path):
    """v5.68.0-beta.22 (Q157, item 8): the IP map is an allowlisted route (a subnet-scoped visualization, not a per-client diagnostic), so its cells
    live here rather than in SURFACES. It used to fall back to the FIRST CONFIGURED subnet for a user who may see none; a caller who must not see B
    sees no B marker on either spelling, and the account whose access list names only a removed subnet sees nothing of any subnet."""
    headers = _caller(client, db, role)
    r = client.open(path, method="GET", follow_redirects=False, **({"headers": headers} if headers else {}))
    assert r.status_code == 200, f"{path} as {role}: HTTP {r.status_code}"
    if role in MUST_NOT_SEE_B:
        assert_no_marker(r.data)
    if role == "viewer_none":
        body = r.get_data(as_text=True)
        assert "no subnet you can see" in body and "10.99.0." not in body, (
            "the first configured subnet reached an account that may see none"
        )


class TestFixtureIsReal:
    """Positive controls: the matrix proves nothing unless B is really there for
    a caller who may see it."""

    def test_an_unrestricted_caller_can_see_the_b_client(self, client, db, seeded):
        _caller(client, db, "superadmin")
        body = client.get("/search?q=secret-host").data.decode()
        assert B_HOST in body

    def test_an_unrestricted_caller_sees_the_b_problem_and_the_unattributed_one(self, client, db, seeded):
        _caller(client, db, "superadmin")
        body = client.get("/problems").data.decode().lower()
        assert B_MAC in body and B2_MAC in body

    def test_a_scoped_caller_sees_only_the_problem_in_their_own_subnet(self, client, db, seeded):
        _caller(client, db, "admin_A")
        body = client.get("/problems").data.decode().lower()
        assert A_MAC in body and B_MAC not in body and B2_MAC not in body

    def test_the_marker_helper_catches_a_leak(self):
        with pytest.raises(AssertionError):
            assert_no_marker(f"<p>{B_NAME}</p>")
        assert_no_marker(f"<input value='{B_MAC}'>", ignore=(B_MAC,))  # an echoed input is fine


class TestTheBranchesRun:
    """Q204 (AT1 i): the matrix rows above for `/servers`, `/health-center/data` and the drift check pass for a restricted caller only if the BRANCH that names a subnet ran. The unrestricted caller's
    body carries the marker - so the absence of it from a restricted body is a fact about the filter, not about a branch that never executed (Opus's M1/M2: the `/servers` row was green while the
    Compare Leases card was never rendered)."""

    @staticmethod
    def _checks(client):
        return {c["id"]: c for c in client.get("/health-center/data").get_json()["checks"]}

    def test_the_compare_leases_card_runs_and_names_b_for_an_unrestricted_caller(self, client, db, seeded):
        _caller(client, db, "admin_all")
        body = client.get("/servers").data.decode()
        assert "Compare Leases" in body, "the card did not render: the branch the row exists to test did not run"
        card = body[body.index("Compare Leases") :]
        assert B_NAME in card and "Alpha-A" in card
        assert "mismatch" in card  # B disagrees between the two servers (5 vs 9)

    @pytest.mark.parametrize("role", ["viewer_A", "admin_A"])
    def test_a_restricted_caller_sees_the_card_with_their_own_subnet_only(self, client, db, seeded, role):
        _caller(client, db, role)
        body = client.get("/servers").data.decode()
        assert "Compare Leases" in body, "the card is not there: the row would pass with the branch unexecuted"
        card = body[body.index("Compare Leases") :]
        assert "Alpha-A" in card
        assert_no_marker(body)
        assert "mismatch" not in card, (
            "B's disagreement flagged A's row (or a row of its own): a hidden object influenced a visible answer"
        )

    def test_health_names_b_for_an_unrestricted_caller_and_skips_for_a_restricted_one(self, client, db, seeded):
        _caller(client, db, "admin_all")
        checks = self._checks(client)
        blob = json.dumps(checks)
        assert B_NAME in checks["kea_config_drift"]["detail"], checks["kea_config_drift"]
        assert "10.77.0." in checks["config_doctor"]["detail"], checks["config_doctor"]
        assert "7" in checks["kea_subnets_declared"]["detail"]
        assert B_NAME in blob
        for role in ("viewer_A", "admin_A"):
            _caller(client, db, role)
            restricted = self._checks(client)
            for cid in ("kea_config_drift", "kea_subnets_declared", "config_doctor"):
                assert restricted[cid]["status"] == "skip", (role, cid, restricted[cid])
                assert restricted[cid]["detail"] == "fleet-wide summary is for unrestricted accounts", (role, cid)
            assert_no_marker(json.dumps(restricted))

    def test_the_drift_check_answers_the_issue_to_an_unrestricted_admin_and_refuses_a_scoped_one(
        self, client, db, seeded
    ):
        _caller(client, db, "admin_all")
        r = client.post("/settings/infrastructure/check-config-drift")
        assert r.status_code == 200
        issues = r.get_json()["issues"]
        assert any(B_NAME in i["message"] for i in issues), issues
        _caller(client, db, "admin_A")
        r = client.post("/settings/infrastructure/check-config-drift")
        assert r.status_code == 403
        assert r.get_json()["ok"] is False
        assert_no_marker(r.data)

    def test_the_metrics_token_is_not_on_a_scoped_admins_page_and_the_save_is_refused(self, client, db, seeded):
        from jen import config as jen_config

        _caller(client, db, "admin_all")
        token = "q204-metrics-token-sentinel"
        r = client.post(
            "/settings/save-metrics", data={"metrics_token": token, "metrics_open": ""}, follow_redirects=True
        )
        assert r.status_code == 200
        page = client.get("/settings/alerts").data.decode()
        assert 'id="metrics-token-input"' in page and token in page, "the unrestricted admin's card did not render"
        try:
            for role in ("admin_A",):
                _caller(client, db, role)
                scoped = client.get("/settings/alerts").data.decode()
                # (the id also appears in the page's script, which looks the input up by it: the INPUT is what must be absent)
                assert 'id="metrics-token-input"' not in scoped and token not in scoped
                before = pathlib.Path(jen_config.app_config.path).read_bytes()
                r = client.post(
                    "/settings/save-metrics", data={"metrics_token": "another-token-123", "metrics_open": "1"}
                )
                assert r.status_code == 403
                assert pathlib.Path(jen_config.app_config.path).read_bytes() == before, (
                    "a refused save changed jen.config"
                )
                assert extensions.cfg.get("server", "metrics_token", fallback="") == token
                assert extensions.cfg.getboolean("server", "metrics_open", fallback=False) is False
        finally:
            self._close_the_scrape()

    @staticmethod
    def _close_the_scrape():
        """jen.config is a real file that outlives the test: put the metrics settings back to closed."""
        from jen import config as jen_config

        jen_config.app_config.write_values([("server", "metrics_token", ""), ("server", "metrics_open", "false")])

    def test_the_scrape_itself_is_unchanged(self, client, db, seeded, monkeypatch):
        """`/metrics` has no user: the token (or the flag) decides. Nothing about it moved - who may HOLD the token did."""
        _caller(client, db, "admin_all")
        client.post("/settings/save-metrics", data={"metrics_token": "q204-scrape-token-1"})
        # (a config write re-derives every global from the file - `AppConfig.apply` - including the subnet map the autouse fixture patched; patch it again)
        monkeypatch.setattr(
            extensions,
            "SUBNET_MAP",
            {1: {"name": "Alpha-A", "cidr": "10.98.1.0/24"}, 2: {"name": B_NAME, "cidr": "10.77.0.0/24"}},
        )
        try:
            r = client.get("/metrics", headers={"Authorization": "Bearer q204-scrape-token-1"})
            assert r.status_code == 200 and B_NAME in r.get_data(as_text=True)
        finally:
            self._close_the_scrape()


# ── v5.62.1 (Q81) — SURFACES above and access.DIAGNOSTIC_SURFACES must name
# the same routes, in both directions, so a new diagnostic route can't ship
# without a matrix row, and a stale row can't outlive its route. ───────────


def _endpoint_for(app, method, path):
    """The Flask endpoint `method path` (query string stripped) resolves to."""
    adapter = app.url_map.bind("localhost")
    endpoint, _args = adapter.match(path.split("?", 1)[0], method=method)
    return endpoint


class TestDiagnosticSurfaceCoverage:
    def test_diagnostic_surfaces_and_matrix_rows_are_the_same_set(self, app):
        decorated = {endpoint for endpoint, _methods, _rule in access.DIAGNOSTIC_SURFACES}
        assert decorated, "access.DIAGNOSTIC_SURFACES is empty — collect_diagnostic_surfaces() didn't run"
        covered = {_endpoint_for(app, method, path) for (_label, method, path, _body, _expected, _typed) in SURFACES}
        only_decorated = decorated - covered
        only_surfaces = covered - decorated
        assert not only_decorated, (
            f"@diagnostic_surface route(s) with no SURFACES row — add one: {sorted(only_decorated)}"
        )
        assert not only_surfaces, (
            f"SURFACES row(s) whose route isn't @diagnostic_surface-decorated: {sorted(only_surfaces)}"
        )


# Routes that read or write a client table (lease4/hosts/devices/events/
# alert_log) but are a core CRUD/list page or an aggregate view, not a
# single-client lookup that could leak one client's data through another's
# caller — each already covered by its own page's subnet-restriction tests,
# not this matrix. A new entry here needs the same: a one-line reason AND a
# real test elsewhere, not a rubber stamp.
ROUTE_ALLOWLIST = {
    # Lease CRUD — add_subnet_restriction() in the query; tests/test_leases.py.
    "leases.leases": "list page, subnet-restricted at the query — tests/test_leases.py",
    "leases.delete_stale_leases": "bulk admin action, subnet-restricted — tests/test_leases.py",
    "leases.release_lease": "single-lease admin action, subnet-restricted — tests/test_leases.py",
    "leases.bulk_release_leases": "bulk admin action, subnet-restricted — tests/test_leases.py",
    "leases.ipmap": "subnet-scoped visualization of the leases page's own data — the cells in test_authz_matrix.py::TestTheIpMapCells and tests/test_leases.py::TestIpMapForAUserWhoMaySeeNoSubnet",
    # Reservation CRUD — add_subnet_restriction()/assert_subnet_access(); tests/test_reservations.py.
    "reservations.reservations": "list page, subnet-restricted at the query — tests/test_reservations.py",
    "reservations.add_reservation_post": "write route, subnet-restricted — tests/test_reservations.py",
    "reservations.edit_reservation": "single-object form, assert_subnet_access — tests/test_reservations.py",
    "reservations.edit_reservation_post": "write route, assert_subnet_access — tests/test_reservations.py",
    "reservations.delete_reservation": "write route, assert_subnet_access — tests/test_reservations.py",
    "reservations.export_reservations": "export of the already subnet-restricted list — tests/test_reservations.py",
    "reservations.import_reservations": "write route, subnet-restricted — tests/test_reservations.py",
    "reservations.bulk_delete_reservations": "bulk write route, subnet-restricted — tests/test_reservations.py",
    "reservations.bulk_export_reservations": "bulk export, subnet-restricted — tests/test_reservations.py",
    # Device CRUD — assert_subnet_access(); the list/detail view (devices.devices)
    # is the diagnostic surface and is decorated instead. tests/test_devices.py.
    "devices.edit_device": "write route, assert_subnet_access — tests/test_devices.py",
    "devices.delete_device": "write route, assert_subnet_access — tests/test_devices.py",
    "devices.bulk_delete_devices": "bulk write route, assert_subnet_access — tests/test_devices.py",
    # Dashboard — counts and top-N aggregate views, not a per-client lookup;
    # the one dashboard route that resolves a specific client (catalog-data's
    # events feed) is decorated instead. tests/test_dashboard.py.
    "dashboard.dashboard": "aggregate summary counts, subnet-filtered — tests/test_dashboard.py",
    "dashboard.api_stats": "aggregate counts, subnet-filtered — tests/test_dashboard.py",
    "dashboard.api_top_devices": "top-N aggregate, subnet-filtered — tests/test_dashboard.py",
    "dashboard.api_alert_summary": "aggregate counts, subnet-filtered — tests/test_dashboard.py",
    "dashboard.api_recent_leases": "recent-N aggregate, subnet-filtered — tests/test_dashboard.py",
    "dashboard.prometheus_metrics": (
        "a scrape endpoint has no user: it is authorized by the metrics token or the open flag, and it emits EVERY subnet's name, CIDR and counts. Who may hold the token or set the flag is the "
        "scope (Q204 AT1 d): the metrics card and `save_metrics_settings` are for an account that may see every subnet (tests/test_authz_matrix.py::TestTheBranchesRun)"
    ),
    # Subnet management — admin-scoped, not a per-client surface.
    "subnets.subnets": "subnet list with aggregate counts — tests/test_subnets.py",
    "subnets.delete_subnet": "write route, admin-only — tests/test_subnets.py",
    # Users — audit_log is for UNRESTRICTED callers only (admin or superadmin with every subnet; a scoped admin is refused at the route, Q224 AJ4 - the matrix row "settings logs"
    # asserts it); about lists the subnets themselves, so it is filtered like every other subnet surface (v5.68.0-beta.21, Q156).
    "users.audit_log": "unrestricted callers only, refused at the route like Doctor — the matrix rows 'settings logs' and tests/test_a_scoped_admin_reads_no_log.py",
    "users.about": "subnet-filtered (filter_subnet_map), aggregate lease counts only, no per-client fields — tests/test_users.py",
    # Other REST v1 routes — scoped via _api_key_subnet_ids()/filter_subnet_ids()
    # already; not in Q81's named six (devices/devices-by-mac/leases-by-mac/
    # timeline/events/health-checks). tests/test_api_key_authorization.py.
    "api.api_v1_subnets": "subnet list with aggregate counts, key-scoped — tests/test_api_key_authorization.py",
    "api.api_v1_leases": "lease list, key-scoped — tests/test_api_key_authorization.py",
    "api.api_v1_reservations": "reservation list, key-scoped — tests/test_api_key_authorization.py",
    "api.api_v1_reservation_create": "write route, key-scoped — tests/test_api_key_authorization.py",
    "api.api_v1_reservation_delete": "write route, key-scoped — tests/test_api_key_authorization.py",
}

_TABLE_PATTERN = re.compile(
    r"\b(?:FROM|JOIN|UPDATE|INTO)\s+`?(lease4|hosts|devices|events|alert_log)`?\b", re.IGNORECASE
)


def _routed_functions():
    """Every top-level `@bp.route(...)`-decorated function across
    jen/routes/*.py (not the settings/ subpackage — Q81 doesn't cover it),
    as (endpoint, path, source text)."""
    found = []
    for path in sorted(glob.glob("jen/routes/*.py")):
        with open(path, encoding="utf-8") as fh:
            src = fh.read()
        tree = ast.parse(src, filename=path)
        bp_name = None
        for node in tree.body:
            if (
                isinstance(node, ast.Assign)
                and any(getattr(t, "id", None) == "bp" for t in node.targets)
                and isinstance(node.value, ast.Call)
                and getattr(node.value.func, "id", "") == "Blueprint"
            ):
                bp_name = ast.literal_eval(node.value.args[0])
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef):
                continue
            is_route = any(
                isinstance(d, ast.Call)
                and isinstance(d.func, ast.Attribute)
                and d.func.attr == "route"
                and getattr(d.func.value, "id", "") == "bp"
                for d in node.decorator_list
            )
            if not is_route:
                continue
            seg = ast.get_source_segment(src, node) or ""
            found.append((f"{bp_name}.{node.name}", path, seg))
    return found


class TestDiagnosticSurfaceScanner:
    """Q81's second guardrail: SURFACES only proves the routes it already
    knows about stay covered. This one catches the NEXT route someone adds
    that touches a client table without either decorating it or explaining
    why it's not a per-client diagnostic surface."""

    def test_every_client_table_route_is_decorated_or_allowlisted(self, app):
        decorated = {endpoint for endpoint, _methods, _rule in access.DIAGNOSTIC_SURFACES}
        offenders = []
        for endpoint, path, seg in _routed_functions():
            if not _TABLE_PATTERN.search(seg):
                continue
            if endpoint in decorated or endpoint in ROUTE_ALLOWLIST:
                continue
            offenders.append(f"{endpoint} ({path})")
        assert not offenders, "decorate it or allow-list it — " + ", ".join(offenders)

    def test_allowlist_has_no_stale_entries(self, app):
        """Every ROUTE_ALLOWLIST entry names a route that still exists and
        still isn't decorated — an entry that no longer applies just hides a
        route the scanner should be checking."""
        decorated = {endpoint for endpoint, _methods, _rule in access.DIAGNOSTIC_SURFACES}
        routed = {endpoint for endpoint, _path, _seg in _routed_functions()}
        stale = (set(ROUTE_ALLOWLIST) & decorated) | (set(ROUTE_ALLOWLIST) - routed)
        assert not stale, f"ROUTE_ALLOWLIST entry no longer applies (route removed or now decorated): {sorted(stale)}"


# ── v5.65.2 (Q91 d) — no route in the diagnostic files, and no plugin route, can hide ──────
#
# `_TABLE_PATTERN` above only sees SQL written inline in a route body, so a route that
# delegates to a service (the Q82 pattern) or to a plugin's own helper was invisible. These
# guards are stricter and simpler: every route in the diagnostic route files, and every
# route a bundled plugin registers, is either decorated `@diagnostic_surface` or named below
# WITH A REASON. "It calls a service" is no longer an escape. Purely static (AST) - they need
# no app and no database.

DIAGNOSTIC_ROUTE_FILES = ("client", "explain", "trace", "timeline", "search", "devices", "doctor", "health", "problems")

# By endpoint ("blueprint.function"), for the files above. Routes already named in ROUTE_ALLOWLIST
# (the devices CRUD) are not repeated here.
NAMED_ALLOWLIST = {
    "search.saved_searches": "a user's own saved query strings; no client table",
    "search.save_search": "writes a user's own saved query string; no client table",
    "search.delete_saved_search": "deletes a user's own saved query string; no client table",
    "search.api_saved_searches": "a user's own saved query strings, as JSON; no client table",
    "devices.save_device_settings": "per-user display settings for the devices page; no client table",
    "devices.link_duid": "admin write of device_duids (Jen's own table, no client table): the DUID must have a current lease in the caller's IPv6 scope and the device must pass _may_touch_device - tests/test_q278_devices.py::TestRestrictedAccounts",
    "devices.unlink_duid": "admin delete of a device_duids row, judged as link_duid is - tests/test_q278_devices.py::TestRestrictedAccounts",
    "health.health_center": "the page shell over the same subnet-filtered run as the decorated health_center_data",
    "explain.reservation_text": "superadmin only (every subnet): the database reservations whose text option Kea cuts or does not unescape - tests/test_q286_e.py",
}

_PLUGIN_CLIENT_FACING = (
    "acts on, or reads, a client row chosen by an id or address in the request, and judges the row's own subnet "
    "(never a typed one); the matching row in tests/test_authz_matrix_plugins.py is the proof"
)
_PLUGIN_OWN = (
    "the plugin's own configuration or list, filtered by subnet in its own query; reads none of the client tables"
)
_PLUGIN_SUBNET_URL = "scoped by a subnet id in the URL and checked with the subnet helpers before any read"
_PLUGIN_GLOBAL_OBJECT = (
    "creates or deletes a GLOBAL object (an unmanaged subnet belongs to no Kea subnet): it takes no subnet id, "
    "so it needs an unrestricted admin, and its own rows in tests/test_authz_matrix_plugins.py prove a "
    "subnet-scoped admin is refused and learns no hidden name or CIDR"
)

# By "<plugin dir>:<function>". A plugin route is a `@bp.route` function or a function handed to
# `add_url_rule` through api_key_required(...).
PLUGIN_ROUTE_ALLOWLIST = {
    **{f"dns-sync:{fn}": _PLUGIN_CLIENT_FACING for fn in ("export_unbound", "target_records")},
    **{
        f"dns-sync:{fn}": _PLUGIN_OWN
        for fn in ("index", "add_target", "preview_target", "toggle_target", "toggle_ipv6", "delete_target")
    },
    **{
        f"watchdog:{fn}": _PLUGIN_CLIENT_FACING
        for fn in (
            "target_history",
            "toggle_target",
            "delete_target",
            "watch_from_row",
            "_api_list_targets",
            "_api_add_target",
        )
    },
    **{f"watchdog:{fn}": _PLUGIN_OWN for fn in ("index", "add_target")},
    **{f"wol:{fn}": _PLUGIN_CLIENT_FACING for fn in ("delete_favorite", "wake_favorite", "wake_from_row", "_api_wake")},
    **{f"wol:{fn}": _PLUGIN_OWN for fn in ("index", "add_favorite")},
    **{f"presence:{fn}": _PLUGIN_CLIENT_FACING for fn in ("track", "untrack", "track_from_row", "move_subnet")},
    **{f"presence:{fn}": _PLUGIN_OWN for fn in ("index", "add_sink", "toggle_sink", "delete_sink", "test_sink")},
    **{f"switchport:{fn}": _PLUGIN_CLIENT_FACING for fn in ("index", "_api_locate")},
    **{f"switchport:{fn}": _PLUGIN_OWN for fn in ("add_switch", "toggle_switch", "delete_switch", "set_uplink")},
    **{f"ipam:{fn}": _PLUGIN_GLOBAL_OBJECT for fn in ("add_subnet", "delete_subnet")},
    **{
        f"ipam:{fn}": _PLUGIN_SUBNET_URL
        for fn in (
            "index",
            "subnet_detail",
            "subnet_detail_legacy",
            "export_csv",
            "history",
            "import_preview",
            "import_commit",
            "save_entry",
            "delete_entry",
            "range_action",
            "_api_list_entries",
            "_api_save_entry",
            "_api_next_free",
            # (Q285 lane 11) the IPv6 prefix view: an IPv6 subnet id in the URL, judged with `can_access_subnet6`
            # (`_subnet6_or_404`) or, for a key, `api_key_can_access_subnet6` (`_api_subnet6`); 404 while IPv6 is off
            "prefix_detail",
            "export6_csv",
            "save_entry6",
            "delete_entry6",
            "import6_preview",
            "import6_commit",
            "_api_prefix",
        )
    },
    **{
        f"network-discovery:{fn}": _PLUGIN_SUBNET_URL
        for fn in (
            "index",
            "start_scan",
            "set_schedule",
            "results",
            "export_results",
            "mark_known",
            "api_scan_status",
            "passive6",
        )
    },
}


def _decorated_with(node, name):
    return any(isinstance(d, ast.Call) and getattr(d.func, "id", "") == name for d in node.decorator_list)


def _is_route_decorator(d):
    return isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr == "route"


def _core_route_keys():
    """{"blueprint.function": decorated?} for the routes in DIAGNOSTIC_ROUTE_FILES."""
    found = {}
    for name in DIAGNOSTIC_ROUTE_FILES:
        path = f"jen/routes/{name}.py"
        with open(path, encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=path)
        bp_name = None
        for node in tree.body:
            if (
                isinstance(node, ast.Assign)
                and isinstance(node.value, ast.Call)
                and getattr(node.value.func, "id", "") == "Blueprint"
            ):
                bp_name = ast.literal_eval(node.value.args[0])
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and any(_is_route_decorator(d) for d in node.decorator_list):
                found[f"{bp_name}.{node.name}"] = _decorated_with(node, "diagnostic_surface")
    return found


def _plugin_route_keys():
    """{"plugin-dir:function": decorated?} for every route every bundled plugin registers."""
    found = {}
    for path in sorted(glob.glob("plugins/*/plugin.py")):
        plugin_dir = path.replace("\\", "/").split("/")[1]
        with open(path, encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=path)
        funcs = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
        for name, node in funcs.items():
            if any(_is_route_decorator(d) for d in node.decorator_list):
                found[f"{plugin_dir}:{name}"] = _decorated_with(node, "diagnostic_surface")
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "add_url_rule"
                and len(node.args) >= 3
            ):
                view = node.args[2]
                target = view.args[0] if isinstance(view, ast.Call) and view.args else view
                if isinstance(target, ast.Name) and target.id in funcs:
                    found[f"{plugin_dir}:{target.id}"] = _decorated_with(funcs[target.id], "diagnostic_surface")
    return found


class TestEveryDiagnosticRouteIsAccountedFor:
    def test_the_diagnostic_route_files_have_no_unnamed_undecorated_route(self):
        offenders = [
            key
            for key, decorated in _core_route_keys().items()
            if not decorated and key not in NAMED_ALLOWLIST and key not in ROUTE_ALLOWLIST
        ]
        assert not offenders, "decorate with @diagnostic_surface, or name it (with a reason) - " + ", ".join(offenders)

    def test_every_plugin_route_is_decorated_or_named(self):
        keys = _plugin_route_keys()
        assert keys, "no plugin routes found - the scanner is broken"
        offenders = [k for k, decorated in keys.items() if not decorated and k not in PLUGIN_ROUTE_ALLOWLIST]
        assert not offenders, "decorate it with jen.plugin_api.diagnostic_surface, or name it - " + ", ".join(offenders)

    def test_the_named_lists_have_no_stale_entries(self):
        core, plugin = _core_route_keys(), _plugin_route_keys()
        stale_core = [k for k in NAMED_ALLOWLIST if k not in core or core[k]]
        stale_plugin = [k for k in PLUGIN_ROUTE_ALLOWLIST if k not in plugin or plugin[k]]
        assert not stale_core, f"NAMED_ALLOWLIST entry no longer applies (route gone or now decorated): {stale_core}"
        assert not stale_plugin, f"PLUGIN_ROUTE_ALLOWLIST entry no longer applies: {stale_plugin}"

    def test_the_scanners_really_see_the_routes(self):
        """A vacuous pass would hide a broken scanner: these routes exist and are found."""
        core, plugin = _core_route_keys(), _plugin_route_keys()
        assert core["client.client_page"] is True and core["search.save_search"] is False
        assert plugin["wol:_api_wake"] is False and plugin["watchdog:target_history"] is False
        assert "presence:track_from_row" in plugin and "dns-sync:export_unbound" in plugin


class TestPluginsCanJoinTheInvariant:
    def test_plugin_api_exports_the_same_decorator_core_uses(self):
        from jen import plugin_api

        assert plugin_api.diagnostic_surface is access.diagnostic_surface
        assert "diagnostic_surface" in plugin_api.__all__

    def test_surfaces_are_collected_after_the_plugins_load(self):
        """The collection used to run inside _register_blueprints(), before any plugin route existed."""
        import inspect

        import jen

        src = inspect.getsource(jen.create_app)
        assert "collect_diagnostic_surfaces(app)" in src
        assert src.index("load_plugins(app)") < src.index("collect_diagnostic_surfaces(app)")
        assert "collect_diagnostic_surfaces" not in inspect.getsource(jen._register_blueprints)

    def test_a_decorated_plugin_style_route_is_collected(self):
        from flask import Blueprint, Flask

        from jen.plugin_api import diagnostic_surface

        saved = list(access.DIAGNOSTIC_SURFACES)
        try:
            app = Flask("plugin-collect-check")
            bp = Blueprint("pluginish", __name__)

            @bp.route("/x/<mac>")
            @diagnostic_surface(subject="client")
            def lookup(mac):
                return ""

            @bp.route("/y")
            def unrelated():
                return ""

            app.register_blueprint(bp)
            access.collect_diagnostic_surfaces(app)
            assert [e for e, _m, _r in access.DIAGNOSTIC_SURFACES] == ["pluginish.lookup"]
        finally:
            access.DIAGNOSTIC_SURFACES[:] = saved


class TestTheListSummariesAndEmptyStatesNameNoHiddenSubnet:
    """Q206 (AV4, AV6): the summary line and the filtered empty state NAME a subnet - the filter's own. A caller scoped to A never sees B's name, count or link in either, a B id typed into the URL
    is answered exactly as an id that does not exist, and the unrestricted caller's body DOES carry B's name, so the absence from the restricted body is a fact about the filter and not about a
    branch that never ran (the lesson of Opus's M1)."""

    PAGES = ("/leases", "/devices", "/reservations")
    HX = {"HX-Request": "true"}
    NOTHING = "zzz-no-match"

    @staticmethod
    def _summary(body):
        m = re.search(r'<p class="results-summary"[^>]*>(.*?)</p>', body, re.S)
        assert m, "the response has no summary line: the branch under test did not run"
        return " ".join(re.sub(r"<[^>]+>", "", m.group(1)).split())

    @pytest.mark.parametrize("page", PAGES)
    def test_an_unrestricted_caller_gets_b_named_in_the_summary(self, client, db, seeded, page):
        _caller(client, db, "admin_all")
        assert B_NAME in self._summary(client.get(f"{page}?subnet=2", headers=self.HX).data.decode())

    @pytest.mark.parametrize("page", PAGES)
    def test_an_unrestricted_caller_gets_b_named_in_the_empty_state(self, client, db, seeded, page):
        _caller(client, db, "admin_all")
        body = client.get(f"{page}?subnet=2&search={self.NOTHING}").data.decode()
        assert f"in {B_NAME}" in body and "Clear filters" in body

    @pytest.mark.parametrize("role", ["viewer_A", "admin_A"])
    @pytest.mark.parametrize("page", PAGES)
    def test_a_hidden_subnet_in_the_url_names_nothing_and_is_answered_like_a_missing_one(
        self, client, db, seeded, role, page
    ):
        _caller(client, db, role)
        for url in (f"{page}?subnet=2", f"{page}?subnet=2&search={self.NOTHING}"):
            assert_no_marker(client.get(url).data.decode())
            assert_no_marker(client.get(url, headers=self.HX).data.decode())
        hidden = client.get(f"{page}?subnet=2", headers=self.HX).data.decode()
        missing = client.get(f"{page}?subnet=999", headers=self.HX).data.decode()
        assert self._summary(hidden) == self._summary(missing)
        hidden_empty = client.get(f"{page}?subnet=2&search={self.NOTHING}", headers=self.HX).data.decode()
        missing_empty = client.get(f"{page}?subnet=999&search={self.NOTHING}", headers=self.HX).data.decode()
        # the form's CSRF token embeds the second it was signed in: two requests across a second boundary differ there and nowhere else
        token = re.compile(r'name="csrf_token" value="[^"]*"')
        assert token.sub("<csrf>", hidden_empty) == token.sub("<csrf>", missing_empty)

    @pytest.mark.parametrize("role", ["viewer_A", "admin_A"])
    @pytest.mark.parametrize("page", PAGES)
    def test_a_scoped_caller_gets_their_own_subnet_named_and_only_that(self, client, db, seeded, role, page):
        _caller(client, db, role)
        summary = self._summary(client.get(f"{page}?subnet=1", headers=self.HX).data.decode())
        assert "Alpha-A" in summary
        empty = client.get(f"{page}?subnet=1&search={self.NOTHING}").data.decode()
        assert "in Alpha-A" in empty and "Clear filters" in empty
        assert_no_marker(empty, ignore=())

    @pytest.mark.parametrize("role", ["viewer_A", "admin_A"])
    @pytest.mark.parametrize("page", PAGES)
    def test_the_totals_in_the_summary_are_the_callers_own(self, client, db, seeded, role, page):
        _caller(client, db, role)
        scoped = self._summary(client.get(page, headers=self.HX).data.decode())
        _caller(client, db, "admin_all")
        everything = self._summary(client.get(page, headers=self.HX).data.decode())
        count = lambda s: int(re.match(r"(\d+)", s).group(1))  # noqa: E731
        assert count(scoped) < count(everything), (scoped, everything)

    @pytest.mark.parametrize("role", ["viewer_A", "admin_A"])
    def test_a_reservation_in_b_is_not_counted_for_a_lease_in_a(self, client, db, seeded, role):
        """SP-1 (the second pass's P1): a client whose lease is in A and whose only reservation is in B. The scoped caller's summary is EXACTLY what it was before that reservation existed (the
        shared test database may already hold reservations of its own, so the comparison is before/after, not an absolute); the unrestricted caller's summary changes (the branch ran)."""

        unrestricted = (
            client.application.test_client()
        )  # two clients: each principal is created once (the user rows are unique by name)
        _caller(unrestricted, db, "admin_all")
        _caller(client, db, role)

        def summaries():
            everything = self._summary(unrestricted.get("/leases", headers=self.HX).data.decode())
            return everything, self._summary(client.get("/leases", headers=self.HX).data.decode())

        before_all, before_scoped = summaries()
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
                "VALUES (UNHEX(%s), 0, 2, INET_ATON('10.77.0.99'), 'moved-client')",
                (A_MAC_HEX,),
            )
        db.commit()
        try:
            after_all, after_scoped = summaries()
            assert after_all != before_all, (before_all, after_all)  # the unrestricted caller reads the new reservation
            assert after_scoped == before_scoped, (before_scoped, after_scoped)  # the scoped caller reads nothing of it
        finally:
            with db.cursor() as cur:
                cur.execute("DELETE FROM hosts WHERE HEX(dhcp_identifier)=%s", (A_MAC_HEX,))
            db.commit()


class TestSearchMarksAndSwapLinksNameNoHiddenSubnet:
    """Q208 (AX1, AX6): the sort and page links and the search page's `<mark>` print what the same routes already return, so a caller scoped to A reads nothing of B through them. The
    unrestricted caller's body DOES carry B, so the absence from the scoped body is a fact about the scope and not about a branch that never ran."""

    HX = {"HX-Request": "true"}

    @pytest.mark.parametrize("role", ["viewer_A", "admin_A"])
    @pytest.mark.parametrize("query", ["secret", "zz", "10.77", "deadbeef", "shared"])
    def test_a_search_names_nothing_of_b_with_or_without_marks(self, client, db, seeded, role, query):
        _caller(client, db, role)
        body = client.get(f"/search?q={query}&list=1").data.decode()
        assert_no_marker(body, ignore=(query,))

    @pytest.mark.parametrize("query", ["secret-host-b", "10.77.0.77"])
    def test_the_unrestricted_caller_does_get_b_marked(self, client, db, seeded, query):
        _caller(client, db, "admin_all")
        body = client.get(f"/search?q={query}&list=1").data.decode()
        assert "<mark>" in body and query in body

    @pytest.mark.parametrize("role", ["viewer_A", "admin_A"])
    @pytest.mark.parametrize("page", ["/leases", "/devices", "/reservations"])
    def test_page_links_and_sort_links_carry_no_hidden_subnet(self, client, db, seeded, role, page):
        _caller(client, db, role)
        for query in ("subnet=2&per_page=1", "sort=subnet&dir=asc&per_page=1&page=1", "search=secret&per_page=1"):
            body = client.get(f"{page}?{query}", headers=self.HX).data.decode()
            links = re.findall(r'(?:href|hx-get)="([^"]*)"', body)
            for link in links:
                assert_no_marker(link, ignore=("secret",))
            assert_no_marker(body, ignore=("secret",))

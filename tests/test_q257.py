"""
tests/test_q257.py
──────────────────
Q257, whose reservation a client's is, and five smaller rows of the executing pass on v7.2.0-beta.9 that stayed open through 7.2.2.

* "This client's reservation" is a `hosts` row BY HARDWARE ADDRESS (identifier type 0) on every list that says so, as on Investigate and in the
  stale-reservation alert: a flex-id, circuit-id, client-id or DUID row with the same bytes is another client's.
* An account that does not see every subnet counts a reservation in a subnet of its own list that Jen's subnet map names (and Kea's global ones): the set
  the Reservations list and Investigate show it.
* A hostname's clients are found among IPv4 reservations, for every account.
* A single release refuses what the row's menu does not offer: the lease of a client with a reservation.
* The stale-reservation alert names the client's first reservation.
* The role-only route refuses a single sign-on account, and Edit User's audit row for one names what was saved.
* The Kea logging card's good read waits for a running sweep; a first sweep that fires late still runs.
"""

import pathlib
import re
import threading
from datetime import datetime

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent

MAC_A = "AABBCC257A01"
MAC_B = "AABBCC257A02"
SHARED = "q257-shared-name"
LEASE = "q257-lease"
RES_NAME = "q257-reserved-name"
IP = "10.99.0.181"
HEADING = "More than one client uses that hostname"
FLEX_ID = 4  # Kea's host identifier types: 0 hw-address, 1 duid, 2 circuit-id, 3 client-id, 4 flex-id


def _src(rel):
    # (Q263) a module is read together with its statements in the door's engine, where they moved with their text unchanged
    from tests import _door_origin

    return _door_origin.read(rel)


def _colon(hexed):
    return ":".join(hexed[i : i + 2] for i in range(0, 12, 2)).lower()


def _as(client, db, role, subnets, username):
    """Sign the test client in as a new account. `subnets` None is every subnet (the column is NULL), a list is the account's own."""
    from tests.conftest import restricted_client

    _c, uid = restricted_client(client, db, subnets, role=role, username=username)
    if subnets is None:
        with db.cursor() as cur:
            cur.execute("UPDATE users SET subnet_access=NULL WHERE id=%s", (uid,))
        db.commit()
    return uid


def _clean(db):
    with db.cursor() as cur:
        cur.execute("DELETE FROM lease4 WHERE hostname LIKE 'q257-%%'")
        cur.execute("DELETE FROM hosts WHERE hostname LIKE 'q257-%%'")
        cur.execute("DELETE FROM devices WHERE last_hostname LIKE 'q257-%%'")
        cur.execute("DELETE FROM users WHERE username LIKE 'q257%%'")
        cur.execute("DELETE FROM audit_log WHERE entity LIKE 'q257%%'")
    db.commit()


@pytest.fixture(autouse=True)
def _own_rows(request):
    """Every test that touches the database starts and ends without this file's rows. A test that asks for no database (the pure ones, which run with
    `--noconftest`) is left alone."""
    if not {"db", "client", "logged_in_client"} & set(request.fixturenames):
        yield
        return
    db = request.getfixturevalue("db")
    _clean(db)
    yield
    _clean(db)


def _lease(db, mac, ip, hostname, subnet=1):
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO lease4 (address, hwaddr, valid_lifetime, expire, subnet_id, hostname, state) VALUES "
            "(INET_ATON(%s), UNHEX(%s), 3600, NOW() + INTERVAL 2 HOUR, %s, %s, 0)",
            (ip, mac, subnet, hostname),
        )
    db.commit()


def _host(db, mac, subnet, hostname, ip="10.99.0.191", kind=0):
    """One `hosts` row. `subnet` None is an IPv6 reservation (no IPv4 subnet id), 0 is Kea's global IPv4 one. `kind` is Kea's identifier type."""
    with db.cursor() as cur:
        if subnet is None:
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, dhcp6_subnet_id, hostname) "
                "VALUES (UNHEX(%s), %s, NULL, 10, %s)",
                (mac, kind, hostname),
            )
        else:
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
                "VALUES (UNHEX(%s), %s, %s, INET_ATON(%s), %s)",
                (mac, kind, subnet, ip, hostname),
            )
    db.commit()


def _lease_row(page):
    for tr in re.findall(r"<tr\b.*?</tr>", page, re.S):
        if LEASE in tr:
            return tr
    return None


def _reserved_count(page):
    summary = re.search(r'id="leases-summary">(.*?)</p>', page, re.S).group(1)
    m = re.search(r">\s*(\d+) reserved", summary)
    return int(m.group(1)) if m else 0


def _state(db, ip):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT state FROM lease4 WHERE address=INET_ATON(%s)", (ip,))
        row = cur.fetchone()
        return None if row is None else row["state"]


def _who(who, client, logged_in_client, db):
    """The test client of `who`: the superadmin, or an admin of subnet 1 only."""
    if who == "superadmin":
        return logged_in_client
    _as(client, db, "admin", [1], "q257_one")
    return client


BOX_DISABLED = re.compile(r'<input[^>]*class="[^"]*row-checkbox[^"]*"[^>]*disabled')


# ── BL8: a reservation of this client is one by hardware address ─────────────


class TestAReservationIsByHardwareAddress:
    @pytest.mark.parametrize("who", ["superadmin", "admin_one"])
    @pytest.mark.parametrize("subnet", [1, 0])
    def test_another_identifier_type_with_the_same_bytes_marks_nothing(self, client, logged_in_client, db, who, subnet):
        _lease(db, MAC_A, IP, LEASE)
        _host(db, MAC_A, subnet, RES_NAME, ip="10.99.0.182", kind=FLEX_ID)
        c = _who(who, client, logged_in_client, db)
        page = c.get("/leases").get_data(as_text=True)
        tr = _lease_row(page)
        assert "badge-reserved" not in tr and not BOX_DISABLED.search(tr)
        assert "Create reservation" in tr and "View reservation" not in tr
        assert _reserved_count(page) == 0
        assert _lease_row(c.get("/leases?reserved=1").get_data(as_text=True)) is None

    @pytest.mark.parametrize("who", ["superadmin", "admin_one"])
    @pytest.mark.parametrize("subnet", [1, 0])
    def test_the_control_a_hardware_address_row_marks_it(self, client, logged_in_client, db, who, subnet):
        _lease(db, MAC_A, IP, LEASE)
        _host(db, MAC_A, subnet, RES_NAME, ip="10.99.0.182")
        c = _who(who, client, logged_in_client, db)
        page = c.get("/leases").get_data(as_text=True)
        tr = _lease_row(page)
        assert "badge-reserved" in tr and BOX_DISABLED.search(tr)
        assert _reserved_count(page) == 1
        assert _lease_row(c.get("/leases?reserved=1").get_data(as_text=True)) is not None

    @pytest.mark.parametrize("kind", [1, 2, 3, FLEX_ID])
    def test_bulk_release_is_not_blocked_by_one(self, logged_in_client, db, kind):
        _lease(db, MAC_A, IP, LEASE)
        _host(db, MAC_A, 1, RES_NAME, ip="10.99.0.182", kind=kind)
        r = logged_in_client.post("/leases/bulk-release", data={"ips[]": [IP]}, follow_redirects=True)
        assert "Released 1 lease." in r.get_data(as_text=True)
        assert _state(db, IP) is None  # (Q266) released is deleted

    def test_the_definition_is_one_string(self):
        from jen.routes import leases

        assert leases.V4_RESERVATION.format(h="h.") == "h.dhcp_identifier_type = 0 AND h.dhcp4_subnet_id IS NOT NULL"
        assert leases.V4_RESERVATION.format(h="h.") in leases.RESERVED_ANY
        assert "h.dhcp_identifier_type = 0 AND (h.dhcp4_subnet_id = 0 OR FIND_IN_SET(h.dhcp4_subnet_id, %s))" in (
            leases.RESERVED_VISIBLE
        )

    def test_every_match_of_a_hardware_address_names_the_type(self):
        """The definition over the WHOLE tree: a statement under jen/ or plugins/ that compares `hosts.dhcp_identifier` with a hardware address (the lease's, or
        one given as hex) names the identifier type within three lines, or is built from `V4_RESERVATION`. A new comparison without it fails here."""
        compares = re.compile(
            r"dhcp_identifier\s*=\s*l\.hwaddr|HEX\((?:h\.)?dhcp_identifier\)\s*=\s*%s|HEX\((?:h\.)?dhcp_identifier\)\s+IN\b"
            r"|dhcp_identifier\s*=\s*UNHEX\(%s\)"
        )
        found, bare = 0, []
        for base in ("jen", "plugins"):
            for path in sorted((ROOT / base).rglob("*.py")):
                lines = _src(path.relative_to(ROOT).as_posix()).splitlines()
                for i, line in enumerate(lines):
                    if not compares.search(line) or line.lstrip().startswith("#"):
                        continue
                    found += 1
                    near = "\n".join(lines[max(0, i - 3) : i + 4])
                    if "dhcp_identifier_type" not in near and "V4_RESERVATION" not in near:
                        bare.append(f"{path.relative_to(ROOT).as_posix()}:{i + 1}")
        assert bare == [], bare
        assert found == COMPARISONS, (
            f"{found} comparisons of hosts.dhcp_identifier with a hardware address: read the new one and move the number"
        )

    @pytest.mark.parametrize(
        "rel, text",
        [
            (
                "jen/routes/devices.py",
                "IN ({marks}) AND dhcp_identifier_type=0 AND dhcp4_subnet_id IS NOT NULL ORDER BY host_id",
            ),
            (
                "jen/routes/dashboard.py",
                "WHERE HEX(dhcp_identifier)=%s AND dhcp_identifier_type=0 AND dhcp4_subnet_id IS NOT NULL",
            ),
            (
                "jen/routes/reservations.py",
                "WHERE dhcp_identifier=UNHEX(%s) AND dhcp_identifier_type=0 AND dhcp4_subnet_id=%s",
            ),
        ],
    )
    def test_the_other_lists_and_the_import(self, rel, text):
        assert _src(rel).count(text) == 1


#: every comparison of `hosts.dhcp_identifier` with a hardware address under jen/ and plugins/ (`test_every_match_of_a_hardware_address_names_the_type`)
COMPARISONS = 16


# ── BL5: the subnets in which a restricted account counts a reservation ──────


class TestTheMarkCountsASubnetTheMapNames:
    def test_a_reservation_in_a_stored_subnet_the_map_does_not_name_is_not_counted(self, client, db):
        from jen import extensions

        assert 7 not in extensions.SUBNET_MAP and 1 in extensions.SUBNET_MAP
        _lease(db, MAC_A, IP, LEASE)
        _host(db, MAC_A, 7, RES_NAME, ip="10.99.7.182")
        _as(client, db, "admin", [1, 7], "q257_two")
        page = client.get("/leases").get_data(as_text=True)
        tr = _lease_row(page)
        assert "badge-reserved" not in tr and "View reservation" not in tr and not BOX_DISABLED.search(tr)
        assert _reserved_count(page) == 0
        assert _lease_row(client.get("/leases?reserved=1").get_data(as_text=True)) is None
        # the two pages the mark's menu opened show this account no such reservation: the three now agree
        assert "10.99.7.182" not in client.get(f"/reservations?search={_colon(MAC_A)}").get_data(as_text=True)
        client.post("/leases/bulk-release", data={"ips[]": [IP]})
        assert _state(db, IP) is None  # (Q266) released is deleted

    def test_the_control_a_reservation_in_a_subnet_the_map_names(self, client, db):
        _lease(db, MAC_A, IP, LEASE)
        _host(db, MAC_A, 1, RES_NAME, ip="10.99.0.182")
        _as(client, db, "admin", [1, 7], "q257_two")
        page = client.get("/leases").get_data(as_text=True)
        assert "badge-reserved" in _lease_row(page) and _reserved_count(page) == 1
        assert _lease_row(client.get("/leases?reserved=1").get_data(as_text=True)) is not None
        assert "10.99.0.182" in client.get(f"/reservations?search={_colon(MAC_A)}").get_data(as_text=True)

    def test_an_account_with_every_subnet_counts_it_as_before(self, logged_in_client, db):
        _lease(db, MAC_A, IP, LEASE)
        _host(db, MAC_A, 7, RES_NAME, ip="10.99.7.182")
        page = logged_in_client.get("/leases").get_data(as_text=True)
        assert "badge-reserved" in _lease_row(page) and _reserved_count(page) == 1

    def test_the_rule_and_the_filters_parameter(self, monkeypatch):
        from jen import extensions
        from jen.models.user import User
        from jen.routes import leases
        from jen.services import access

        monkeypatch.setattr(extensions, "SUBNET_MAP", {1: {"name": "one"}, 3: {"name": "three"}})
        two = User(5, "u", "admin", subnet_access=[1, 7])
        assert [access.sees_reservation_in(two, s) for s in (None, 0, 1, 7, 3, "1", "7", 1.0)] == [
            False,
            True,
            True,
            False,
            False,
            True,
            False,
            True,
        ]
        every = User(6, "v", "admin", subnet_access=None)
        assert [access.sees_reservation_in(every, s) for s in (None, 0, 1, 7)] == [False, True, True, True]
        assert leases._counted_subnet_ids(two) == "1"
        assert leases._counted_subnet_ids(User(7, "w", "admin", subnet_access=[3, 1, 7])) in ("1,3", "3,1")
        assert leases._counted_subnet_ids(User(8, "x", "admin", subnet_access=[])) == ""
        assert "params.append(_counted_subnet_ids(current_user))" in _src("jen/routes/leases.py")


# ── BL7: a hostname's clients are found among IPv4 reservations ──────────────


class TestAHostnameIsFoundAmongIpv4Reservations:
    @pytest.mark.parametrize("who", ["superadmin", "admin_every"])
    def test_an_ipv6_reservation_of_the_same_name_is_no_second_client(self, client, logged_in_client, db, who):
        _lease(db, MAC_A, "10.99.0.183", SHARED)
        _host(db, MAC_B, None, SHARED)
        c = logged_in_client
        if who != "superadmin":
            _as(client, db, "admin", None, "q257_every")
            c = client
        page = c.get(f"/client?q={SHARED}").get_data(as_text=True)
        assert HEADING not in page and _colon(MAC_B) not in page.lower()
        assert _colon(MAC_A) in page.lower(), "the page is client A's own"

    @pytest.mark.parametrize("subnet", [2, 0])
    def test_the_control_an_ipv4_reservation_of_the_same_name_is_one(self, logged_in_client, db, subnet):
        _lease(db, MAC_A, "10.99.0.183", SHARED)
        _host(db, MAC_B, subnet, SHARED, ip="10.99.1.184" if subnet == 2 else "10.99.0.184")
        page = logged_in_client.get(f"/client?q={SHARED}").get_data(as_text=True)
        assert HEADING in page and _colon(MAC_A) in page.lower() and _colon(MAC_B) in page.lower()

    def test_the_lookup_itself(self, db):
        from jen.services import client_subject as subject

        _lease(db, MAC_A, "10.99.0.183", SHARED)
        _host(db, MAC_B, None, SHARED)
        assert subject.macs_for_hostname(SHARED, None) == {_colon(MAC_A)}
        assert subject.macs_for_hostname(SHARED, {1}) == {_colon(MAC_A)}


# ── BL20 (D8): a single release asks the question of the row's menu ──────────


class TestASingleReleaseRefusesAReservedClient:
    SENTENCE = f"The client that holds {IP} has a reservation, so its lease was not released: Kea would give it the reserved address again."

    @pytest.mark.parametrize("who", ["superadmin", "admin_one"])
    @pytest.mark.parametrize("subnet", [1, 0])
    def test_a_hand_made_post_releases_nothing(self, client, logged_in_client, db, who, subnet):
        _lease(db, MAC_A, IP, LEASE)
        _host(db, MAC_A, subnet, RES_NAME, ip="10.99.0.182")
        c = _who(who, client, logged_in_client, db)
        assert "Release lease" not in _lease_row(c.get("/leases").get_data(as_text=True)), "the menu offers none"
        r = c.post("/leases/release", data={"ip": IP}, follow_redirects=True)
        assert self.SENTENCE in r.get_data(as_text=True)
        assert _state(db, IP) == 0

    @pytest.mark.parametrize("who", ["superadmin", "admin_one"])
    def test_the_control_a_client_with_no_reservation_is_released(self, client, logged_in_client, db, who):
        _lease(db, MAC_A, IP, LEASE)
        c = _who(who, client, logged_in_client, db)
        r = c.post("/leases/release", data={"ip": IP}, follow_redirects=True)
        assert f"Lease for {IP} released." in r.get_data(as_text=True)
        assert _state(db, IP) is None  # (Q266) released is deleted

    def test_a_reservation_the_account_does_not_count_does_not_block_it(self, client, db):
        _lease(db, MAC_A, IP, LEASE)
        _host(db, MAC_A, 2, RES_NAME, ip="10.99.1.182")
        _as(client, db, "admin", [1], "q257_one")
        assert "Release lease" in _lease_row(client.get("/leases").get_data(as_text=True))
        client.post("/leases/release", data={"ip": IP})
        assert _state(db, IP) is None  # (Q266) released is deleted

    @pytest.mark.parametrize("subnet, kind", [(None, 0), (1, FLEX_ID)])
    def test_a_row_that_is_no_reservation_of_this_client_does_not_block_it(self, logged_in_client, db, subnet, kind):
        _lease(db, MAC_A, IP, LEASE)
        _host(db, MAC_A, subnet, RES_NAME, ip="10.99.0.182", kind=kind)
        logged_in_client.post("/leases/release", data={"ip": IP})
        assert _state(db, IP) is None  # (Q266) released is deleted

    def test_a_lease_in_a_subnet_the_admin_may_not_see_is_answered_as_before(self, client, db):
        _lease(db, MAC_A, "10.99.1.185", LEASE, subnet=2)
        _host(db, MAC_A, 2, RES_NAME, ip="10.99.1.185")
        _as(client, db, "admin", [1], "q257_one")
        r = client.post("/leases/release", data={"ip": "10.99.1.185"}, follow_redirects=True)
        page = r.get_data(as_text=True)
        assert "No active lease found for 10.99.1.185." in page and "so its lease was not released" not in page
        assert _state(db, "10.99.1.185") == 0


# ── BL20 (D10): the stale-reservation alert names the first reservation ──────


class TestTheStaleAlertNamesTheFirstReservation:
    MAC = "aa:bb:cc:25:7a:71"
    HEX = "AABBCC257A71"

    @pytest.fixture(autouse=True)
    def _rows(self, db, monkeypatch):
        from jen.services import alerts

        self._wipe(db)
        self.told = []
        monkeypatch.setattr(alerts, "_utcnow", lambda: datetime(2026, 11, 28, 12, 0, 0))
        monkeypatch.setattr(
            alerts, "notify_condition", lambda kind, key, live, kwargs=None, **kw: self.told.append((kind, kwargs))
        )
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO devices (mac, last_ip, last_hostname, last_subnet_id, first_seen, last_seen) "
                "VALUES (%s, '10.99.0.71', 'q257-old-box', 1, DATE_SUB(NOW(), INTERVAL 90 DAY), DATE_SUB(NOW(), INTERVAL 60 DAY))",
                (self.MAC,),
            )
        db.commit()
        yield
        self._wipe(db)

    def _wipe(self, db):
        with db.cursor() as cur:
            cur.execute("DELETE FROM devices WHERE mac=%s", (self.MAC,))
            cur.execute("DELETE FROM hosts WHERE HEX(dhcp_identifier)=%s", (self.HEX,))
            cur.execute("DELETE FROM settings WHERE setting_key LIKE 'alert_state:stale_reservation:%%'")
        db.commit()

    def _run(self, db):
        from jen.services import alerts

        with db.cursor() as cur:
            alerts.check_stale_reservation_alerts(cur)
        return [kwargs for kind, kwargs in self.told if kind == "stale_reservation"]

    @pytest.mark.parametrize(
        "first, second", [((1, "10.99.0.72"), (0, "10.99.0.73")), ((0, "10.99.0.73"), (1, "10.99.0.72"))]
    )
    def test_two_reservations_the_first_made_is_named(self, db, first, second):
        _host(db, self.HEX, first[0], "q257-old-box", ip=first[1])
        _host(db, self.HEX, second[0], "q257-old-box", ip=second[1])
        told = self._run(db)
        assert len(told) == 1
        assert (told[0]["subnet_id"], told[0]["ip"]) == first

    def test_the_query(self):
        from tests import _door_origin

        body = _door_origin.statements_of("jen/services/alerts.py", "check_stale_reservation_alerts")
        assert '"AND dhcp4_subnet_id IS NOT NULL ORDER BY host_id LIMIT 1",' in body
        assert "dhcp_identifier=UNHEX(%s) AND dhcp_identifier_type=0 " in body


# ── BL19, BL20 (D5): a single sign-on account's role ─────────────────────────


def _make_user(db, username, role, subnet_access, provider="local"):
    from jen.models.user import hash_password

    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO users (username, password, role, subnet_access, must_change_password, auth_provider) VALUES (%s, %s, %s, %s, 0, %s)",
            (username, hash_password("Q257-x-Pass!1"), role, subnet_access, provider),
        )
        uid = cur.lastrowid
    db.commit()
    return uid


def _role(db, uid):
    db.commit()  # a fresh read of what the route committed
    with db.cursor() as cur:
        cur.execute("SELECT role FROM users WHERE id=%s", (uid,))
        return cur.fetchone()["role"]


def _audit(db, username):
    db.commit()
    with db.cursor() as cur:
        cur.execute(
            "SELECT details FROM audit_log WHERE action='EDIT_USER' AND entity=%s ORDER BY id DESC LIMIT 1", (username,)
        )
        row = cur.fetchone()
    return row["details"] if row else None


class TestTheRoleOnlyRouteRefusesASingleSignOnAccount:
    SENTENCE = "Set by the identity provider at every sign-in (Role Mapping under Settings → Access &amp; Security → Single Sign-On), so it is not edited here."

    @pytest.mark.parametrize("role", ["viewer", "superadmin"])
    def test_a_hand_made_post_changes_nothing_and_says_why(self, logged_in_client, db, role):
        uid = _make_user(db, "q257_oidc", "admin", "[1]", provider="oidc")
        r = logged_in_client.post(f"/users/set-role/{uid}", data={"role": role}, follow_redirects=True)
        assert self.SENTENCE in r.get_data(as_text=True)
        assert _role(db, uid) == "admin"

    def test_the_control_a_local_account_is_set(self, logged_in_client, db):
        uid = _make_user(db, "q257_local", "admin", "[1]")
        logged_in_client.post(f"/users/set-role/{uid}", data={"role": "viewer"})
        assert _role(db, uid) == "viewer"

    def test_the_words_are_the_settings_pages_own(self):
        from jen.routes import users

        assert '<label for="f-role_map">Role Mapping</label>' in _src("templates/settings_security.html")
        assert "Role Mapping under Settings → Access & Security → Single Sign-On" in users.SSO_ROLE_SENTENCE


class TestEditUsersAuditRowNamesWhatWasSaved:
    def test_a_single_sign_on_account(self, logged_in_client, db):
        uid = _make_user(db, "q257_oidc", "admin", "[1]", provider="oidc")
        logged_in_client.post(f"/users/edit/{uid}", data={"timeout": "45", "subnet_ids": "2", "role": "viewer"})
        assert _audit(db, "q257_oidc") == (
            "timeout=45 (single sign-on: role and subnets are the identity provider's, not changed)"
        )
        assert _role(db, uid) == "admin"

    def test_the_control_a_local_account(self, logged_in_client, db):
        uid = _make_user(db, "q257_local", "admin", "[1]")
        logged_in_client.post(f"/users/edit/{uid}", data={"timeout": "45", "subnet_ids": "1", "role": "viewer"})
        assert _audit(db, "q257_local") == "role=viewer subnets=[1] timeout=45"


# ── BL17: the card's read and a running sweep ────────────────────────────────


class TestTheCardsReadWaitsForARunningSweep:
    SERVER = {"id": 257, "name": "kea-q257", "ssh_host": "10.99.0.2"}

    @pytest.fixture
    def noted(self, monkeypatch):
        from jen.services import client_problems as problems

        calls = []
        monkeypatch.setattr(problems, "_note_server", lambda *a: calls.append(a))
        return calls

    def test_it_is_written_after_the_sweep_lets_go(self, noted):
        from jen.services import client_problems as problems

        problems._lock.acquire()  # a sweep is running
        try:
            t = threading.Thread(target=problems.note_read, args=(self.SERVER, "/var/log/kea/new.log"))
            t.start()
            t.join(0.4)
            assert t.is_alive() and noted == [], "the read waits: the sweep's answer for the old path comes first"
        finally:
            problems._lock.release()
        t.join(5)
        assert not t.is_alive()
        assert [(c[0], c[1], c[2], c[4]) for c in noted] == [(257, True, "", "/var/log/kea/new.log")]
        assert problems._lock.acquire(blocking=False), "and it let go of the lock"
        problems._lock.release()

    def test_a_sweep_that_does_not_end_never_holds_the_card(self, noted, monkeypatch):
        from jen.services import client_problems as problems

        monkeypatch.setattr(problems, "NOTE_READ_WAIT_S", 0.2)
        problems._lock.acquire()
        try:
            problems.note_read(self.SERVER, "/var/log/kea/new.log")
            assert len(noted) == 1, "written anyway"
            assert problems._lock.locked(), "and the sweep's lock is still the sweep's"
        finally:
            problems._lock.release()

    def test_the_control_no_sweep_running(self, noted):
        from jen.services import client_problems as problems

        problems.note_read(self.SERVER, "/var/log/kea/new.log")
        assert len(noted) == 1 and not problems._lock.locked()

    def test_a_server_with_no_ssh_has_no_row_as_before(self, noted):
        from jen.services import client_problems as problems

        problems.note_read({"id": 257, "name": "kea-q257"}, "/var/log/kea/new.log")
        assert noted == [] and not problems._lock.locked()

    def test_the_wait_is_bounded(self):
        from jen.services import client_problems as problems

        assert 5 <= problems.NOTE_READ_WAIT_S <= 30


# ── BL18: a first sweep that fires late ──────────────────────────────────────


class TestALateSweepStillRuns:
    def test_the_job_has_the_grace(self, app, monkeypatch):
        from jen.services import scheduler as sched

        for name in (
            "_run_backup_job",
            "_run_audit_cleanup",
            "_run_investigation_sweep",
            "_run_client_problems_sweep",
            "_run_probe_refresh",
        ):
            monkeypatch.setattr(sched, name, lambda app: None)
        monkeypatch.setattr(sched, "_scheduler", None)
        monkeypatch.setattr(sched, "_start_error", "")
        sched.start_scheduler(app)
        try:
            assert (
                sched._scheduler.get_job("jen_client_problems_sweep").misfire_grace_time == sched.PROBLEMS_SWEEP_GRACE_S
            )
            assert sched._scheduler.get_job("jen_backup").misfire_grace_time == 600, "the backup's own is untouched"
        finally:
            sched._scheduler.shutdown(wait=False)
            sched._scheduler = None

    def test_the_grace_is_under_the_interval(self):
        from jen.services import scheduler as sched

        assert 60 <= sched.PROBLEMS_SWEEP_GRACE_S < 300

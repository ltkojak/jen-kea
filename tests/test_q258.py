"""
tests/test_q258.py
──────────────────
Q258, four things an operator sees, the last of the rows and held features before the door.

* The Users list says when each account last signed in. `users.last_login_at` has one writer, `note_sign_in`, and every function that signs someone in calls it.
* The audit log's page has an export: the rows its search and filters match, as CSV, behind the page's own two gates.
* Add Reservation offers "Use next free": the lowest address of the chosen subnet's pools with no lease that has not expired and no reservation.
* About reads a numbered list as a list, and leaves out a lead-in that is tracking codes alone and what an entry says of its own tests.
"""

import ast
import csv
import io
import pathlib
import re

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PW = "q258-pass-word-1"
NET = "10.58.0"  # this file's own subnet, id 58: no row of another test is in it


def _src(rel):
    return (ROOT / rel).read_text(encoding="utf-8").replace("\r\n", "\n")


def _clean(db):
    with db.cursor() as cur:
        cur.execute("SELECT id FROM users WHERE username LIKE 'q258%%'")
        ids = [r["id"] for r in cur.fetchall()]
        for uid in ids:
            cur.execute("DELETE FROM mfa_backup_codes WHERE user_id=%s", (uid,))
            cur.execute("DELETE FROM mfa_methods WHERE user_id=%s", (uid,))
        cur.execute("DELETE FROM users WHERE username LIKE 'q258%%'")
        cur.execute("DELETE FROM login_attempts WHERE username LIKE 'q258%%'")
        cur.execute(
            "DELETE FROM audit_log WHERE entity LIKE 'q258%%' OR username LIKE 'q258%%' OR action='EXPORT_AUDIT_LOG' OR details LIKE '%%q258%%'"
        )
        cur.execute("DELETE FROM lease4 WHERE address BETWEEN INET_ATON('10.58.0.0') AND INET_ATON('10.58.0.255')")
        cur.execute("DELETE FROM hosts WHERE ipv4_address BETWEEN INET_ATON('10.58.0.0') AND INET_ATON('10.58.0.255')")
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


def _one(db, sql, args=()):
    db.commit()  # a new snapshot: the route wrote on its own connection
    with db.cursor() as cur:
        cur.execute(sql, args)
        return cur.fetchone()


def _user(db, name, role="viewer"):
    from jen.models.user import hash_password

    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO users (username, password, role, must_change_password) VALUES (%s, %s, %s, 0)",
            (name, hash_password(PW), role),
        )
        uid = cur.lastrowid
    db.commit()
    return uid


def _signed_in_at(db, uid):
    """`(recorded, age in seconds)` of the account's last sign-in, on the database's own clock."""
    row = _one(
        db,
        "SELECT last_login_at IS NOT NULL AS recorded, TIMESTAMPDIFF(SECOND, last_login_at, NOW()) AS age FROM users WHERE id=%s",
        (uid,),
    )
    return bool(row["recorded"]), row["age"]


def _as(client, db, role, subnets, username):
    """Sign the test client in as a new account. `subnets` None is every subnet (the column is NULL), a list is the account's own."""
    from tests.conftest import restricted_client

    _c, uid = restricted_client(client, db, subnets, role=role, username=username)
    if subnets is None:
        with db.cursor() as cur:
            cur.execute("UPDATE users SET subnet_access=NULL WHERE id=%s", (uid,))
        db.commit()
    return uid


# ── the last sign-in ───────────────────────────────────────────────────────
class TestTheLastSignIn:
    def test_a_password_sign_in_is_recorded(self, client, db):
        uid = _user(db, "q258-pw")
        assert _signed_in_at(db, uid) == (False, None), "the control: an account that never signed in has none"
        r = client.post("/login", data={"username": "q258-pw", "password": PW}, follow_redirects=False)
        assert r.status_code in (301, 302) and "/login" not in r.headers["Location"]
        recorded, age = _signed_in_at(db, uid)
        assert recorded and 0 <= age <= 120

    def test_a_refused_password_records_nothing(self, client, db):
        uid = _user(db, "q258-wrong")
        client.post("/login", data={"username": "q258-wrong", "password": "not the password"}, follow_redirects=False)
        assert _signed_in_at(db, uid) == (False, None)

    def test_with_a_second_factor_it_is_recorded_when_the_factor_is_given(self, client, db):
        """The password alone signs nobody in: the moment is the second factor's."""
        import pyotp

        from jen.services import crypto, mfa

        uid = _user(db, "q258-mfa")
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO mfa_methods (user_id, method_type, secret, name, enabled) VALUES (%s,'totp',%s,'x',1)",
                (uid, crypto.encrypt_secret(pyotp.random_base32())),
            )
        db.commit()
        codes = mfa.generate_backup_codes(uid)
        r = client.post("/login", data={"username": "q258-mfa", "password": PW}, follow_redirects=False)
        assert "/mfa/verify" in r.headers["Location"]
        assert _signed_in_at(db, uid) == (False, None), "the password is half a sign-in"
        r = client.post("/mfa/verify", data={"code": codes[0]}, follow_redirects=False)
        assert r.status_code in (301, 302) and "/mfa/verify" not in r.headers["Location"]
        recorded, age = _signed_in_at(db, uid)
        assert recorded and 0 <= age <= 120

    def test_a_forced_enrollment_that_completes_is_recorded(self, app, db):
        from jen.models.user import User
        from jen.routes import mfa_routes

        uid = _user(db, "q258-enroll")
        with app.test_request_context("/mfa/enroll"):
            mfa_routes._complete_pending_login(User(uid, "q258-enroll", "viewer", None))
        recorded, age = _signed_in_at(db, uid)
        assert recorded and 0 <= age <= 120

    def test_every_function_that_signs_someone_in_records_it(self):
        """The whole tree: a function that calls `login_user` calls `note_sign_in`. A fourth way in that forgets it fails here."""
        found = []
        silent = []
        for base in ("jen", "plugins"):
            for path in sorted((ROOT / base).rglob("*.py")):
                tree = ast.parse(path.read_text(encoding="utf-8"))
                for fn in ast.walk(tree):
                    if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        continue
                    called = {
                        (c.func.id if isinstance(c.func, ast.Name) else getattr(c.func, "attr", ""))
                        for c in ast.walk(fn)
                        if isinstance(c, ast.Call)
                    }
                    if "login_user" in called:
                        where = f"{path.relative_to(ROOT).as_posix()}::{fn.name}"
                        found.append(where)
                        if "note_sign_in" not in called:
                            silent.append(where)
        assert silent == []
        assert found == [
            "jen/routes/mfa_routes.py::_complete_pending_login",
            "jen/routes/mfa_routes.py::_establish_second_factor_session",
            "jen/services/oidc.py::establish_session",
        ]

    def test_one_statement_writes_the_column(self):
        writers = []
        for base in ("jen", "plugins"):
            for path in sorted((ROOT / base).rglob("*.py")):
                text = path.read_text(encoding="utf-8")
                if re.search(r"SET\s+last_login_at|last_login_at\s*=\s*(NOW|%s|UTC)", text):
                    writers.append(path.relative_to(ROOT).as_posix())
        assert writers == ["jen/models/user.py"]
        assert _src("jen/models/user.py").count("UPDATE users SET last_login_at = NOW() WHERE id=%s") == 1

    def test_a_write_the_database_refuses_does_not_stop_the_sign_in(self, monkeypatch):
        """STAND-IN: the database connection, which raises. The sign-in's own steps come after this call and still run."""
        import jen.models.db as jdb
        from jen.models import user

        def _down():
            raise RuntimeError("the database is away")

        monkeypatch.setattr(jdb, "jen_db", _down)
        assert user.note_sign_in(1) is None

    def test_the_users_list_shows_it(self, logged_in_client, db, mock_kea):
        seen = _user(db, "q258-seen")
        _user(db, "q258-never")
        with db.cursor() as cur:
            cur.execute("UPDATE users SET last_login_at='2026-11-01 08:09:10' WHERE id=%s", (seen,))
        db.commit()
        page = logged_in_client.get("/settings/users").get_data(as_text=True)
        assert "<th>Last sign-in</th>" in page
        rows = {
            name: tr
            for tr in re.findall(r"<tr\b.*?</tr>", page, re.S)
            for name in ("q258-seen", "q258-never")
            if name in tr
        }
        cell = re.search(r"<td[^>]*last-sign-in[^>]*>(.*?)</td>", rows["q258-seen"], re.S).group(1)
        assert "2026-11-01 08:09 UTC" in cell and 'datetime="2026-11-01T08:09:10' in cell
        never = re.search(r"<td[^>]*last-sign-in[^>]*>(.*?)</td>", rows["q258-never"], re.S).group(1)
        assert "No sign-in recorded since Jen began recording it." in never and "UTC" not in never


# ── the audit log's export ─────────────────────────────────────────────────
def _audit_rows(db):
    rows = [
        ("q258-alice", "ADD_THING", "q258-one", "the first", "10.0.0.1", "2026-10-01 10:00:00"),
        ("q258-alice", "DELETE_THING", "q258-two", '=HYPERLINK("http://x")', "10.0.0.2", "2026-10-02 10:00:00"),
        ("q258-bob", "ADD_THING", "q258-three", "the third, with a comma", "10.0.0.3", "2026-10-03 10:00:00"),
    ]
    with db.cursor() as cur:
        for row in rows:
            cur.execute(
                "INSERT INTO audit_log (username, action, entity, details, ip_address, created_at) VALUES (%s,%s,%s,%s,%s,%s)",
                row,
            )
    db.commit()


def _csv(response):
    return list(csv.reader(io.StringIO(response.get_data(as_text=True))))


class TestTheAuditLogExport:
    def test_it_is_the_rows_the_page_matches_newest_first(self, logged_in_client, db, mock_kea):
        _audit_rows(db)
        r = logged_in_client.get("/settings/logs/export?tab=audit&search=q258-")
        assert r.status_code == 200
        assert r.headers["Content-Type"].startswith("text/csv")
        assert r.headers["Content-Disposition"] == "attachment;filename=jen-audit-log.csv"
        assert r.headers["Cache-Control"] == "no-store"
        table = _csv(r)
        assert table[0] == ["timestamp_utc", "user", "action", "entity", "details", "ip"]
        assert [row[3] for row in table[1:]] == ["q258-three", "q258-two", "q258-one"]
        assert table[1] == [
            "2026-10-03 10:00:00",
            "q258-bob",
            "ADD_THING",
            "q258-three",
            "the third, with a comma",
            "10.0.0.3",
        ]
        page = logged_in_client.get("/settings/logs?tab=audit&search=q258-").get_data(as_text=True)
        assert all(name in page for name in ("q258-three", "q258-two", "q258-one")), "the page lists the same three"

    def test_a_cell_never_opens_as_a_formula(self, logged_in_client, db):
        _audit_rows(db)
        table = _csv(logged_in_client.get("/settings/logs/export?search=q258-two"))
        assert table[1][4] == '\'=HYPERLINK("http://x")'

    @pytest.mark.parametrize(
        "asked, entities",
        [
            ("action=DELETE_THING&search=q258-", ["q258-two"]),
            ("user=q258-alice", ["q258-two", "q258-one"]),
            ("search=q258-&from=2026-10-02", ["q258-three", "q258-two"]),
            ("search=q258-&to=2026-10-02", ["q258-two", "q258-one"]),
            ("search=q258-&from=2026-10-02&to=2026-10-02&user=q258-alice&action=DELETE_THING", ["q258-two"]),
            ("user=q258-nobody", []),
            ("search=q258-&from=not-a-day", ["q258-three", "q258-two", "q258-one"]),
        ],
    )
    def test_every_filter_of_the_page_is_a_filter_of_the_file(self, logged_in_client, db, asked, entities):
        _audit_rows(db)
        table = _csv(logged_in_client.get(f"/settings/logs/export?{asked}"))
        assert [row[3] for row in table[1:]] == entities

    def test_the_most_rows_one_file_holds(self, logged_in_client, db, monkeypatch):
        from jen.routes import users

        assert users.AUDIT_EXPORT_MAX == 100000
        _audit_rows(db)
        monkeypatch.setattr(users, "AUDIT_EXPORT_MAX", 2)
        table = _csv(logged_in_client.get("/settings/logs/export?search=q258-"))
        assert [row[3] for row in table[1:]] == ["q258-three", "q258-two"], "the newest"

    def test_the_export_is_itself_an_audit_row(self, logged_in_client, db):
        _audit_rows(db)
        logged_in_client.get("/settings/logs/export?search=q258-&action=ADD_THING&from=2026-10-01")
        row = _one(db, "SELECT entity, details FROM audit_log WHERE action='EXPORT_AUDIT_LOG' ORDER BY id DESC LIMIT 1")
        assert row == {
            "entity": "audit_log",
            "details": "rows=2 filters: search=q258-&action=ADD_THING&from=2026-10-01",
        }

    def test_an_export_of_everything_names_no_filter(self, logged_in_client, db):
        logged_in_client.get("/settings/logs/export")
        row = _one(db, "SELECT details FROM audit_log WHERE action='EXPORT_AUDIT_LOG' ORDER BY id DESC LIMIT 1")
        assert re.fullmatch(r"rows=\d+", row["details"])

    @pytest.mark.parametrize("role, subnets", [("admin", [1]), ("viewer", [1]), ("viewer", None)])
    def test_who_may_not_read_the_page_gets_no_file(self, client, db, role, subnets):
        _audit_rows(db)
        _as(client, db, role, subnets, "q258-scoped")
        r = client.get("/settings/logs/export?search=q258-")
        assert r.status_code in (302, 403) and "q258-one" not in r.get_data(as_text=True)
        assert not r.headers.get("Content-Type", "").startswith("text/csv")
        assert _one(db, "SELECT COUNT(*) AS n FROM audit_log WHERE action='EXPORT_AUDIT_LOG'")["n"] == 0

    def test_an_admin_with_every_subnet_gets_it(self, client, db):
        _audit_rows(db)
        _as(client, db, "admin", None, "q258-admin-all")
        assert len(_csv(client.get("/settings/logs/export?search=q258-three"))) == 2

    def test_nobody_signed_in_gets_no_file(self, client, db):
        r = client.get("/settings/logs/export")
        assert r.status_code in (301, 302) and "/login" in r.headers["Location"]

    def test_the_pages_link_carries_what_the_page_was_asked(self, logged_in_client, db, mock_kea):
        _audit_rows(db)
        page = logged_in_client.get("/settings/logs?tab=audit&search=q258-&action=ADD_THING&to=2026-10-03").get_data(
            as_text=True
        )
        link = re.search(r'<a href="([^"]+)"[^>]*id="audit-export"', page).group(1)
        assert link == "/settings/logs/export?tab=audit&amp;search=q258-&amp;action=ADD_THING&amp;to=2026-10-03"
        plain = logged_in_client.get("/settings/logs").get_data(as_text=True)
        assert 'href="/settings/logs/export?tab=audit&amp;search="' in plain

    def test_one_builder_of_the_conditions(self):
        text = _src("jen/routes/users.py")
        assert text.count("FROM audit_log{where_str}") == 3, "the page's count, the page's rows and the export's rows"
        assert text.count("where_str, params = _audit_where(asked)") == 2
        assert text.count('where.append("') == 5, "each condition is written once, in _audit_where"


# ── Use next free ──────────────────────────────────────────────────────────
def _lease(db, last, state=0, expires="NOW() + INTERVAL 2 HOUR", subnet=58):
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO lease4 (address, hwaddr, valid_lifetime, expire, subnet_id, hostname, state) VALUES "
            f"(INET_ATON(%s), UNHEX(%s), 3600, {expires}, %s, 'q258-lease', %s)",
            (f"{NET}.{last}", f"AABBCC2580{last:02X}", subnet, state),
        )
    db.commit()


def _host(db, last, subnet=58, kind=0):
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
            "VALUES (UNHEX(%s), %s, %s, INET_ATON(%s), 'q258-host')",
            (f"AABBCC2581{last:02X}", kind, subnet, f"{NET}.{last}"),
        )
    db.commit()


@pytest.fixture
def kea_says(monkeypatch):
    """STAND-IN: Kea's running configuration (`config-get`). The leases and the reservations are real rows of the test database, read by the real route."""
    from jen import extensions
    from jen.services import kea as kea_svc

    monkeypatch.setattr(
        extensions,
        "SUBNET_MAP",
        {1: {"name": "Test Network", "cidr": "10.99.0.0/24"}, 58: {"name": "Q258", "cidr": f"{NET}.0/24"}},
    )
    monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: {"id": 1, "name": "Test Kea"})

    def _set(pools, subnet_extra=None, global_extra=None, shared=None, result=0):
        subnet = {"id": 58, "subnet": f"{NET}.0/24", "pools": [{"pool": p} for p in pools], **(subnet_extra or {})}
        dhcp4 = {**(global_extra or {})}
        if shared is None:
            dhcp4["subnet4"] = [subnet]
        else:
            dhcp4["shared-networks"] = [{"name": "floor", "subnet4": [subnet], **shared}]
        monkeypatch.setattr(kea_svc, "kea_command", lambda *a, **kw: {"result": result, "arguments": {"Dhcp4": dhcp4}})

    return _set


def _ask(client, subnet=58):
    r = client.get(f"/reservations/next-free?subnet_id={subnet}")
    return r.status_code, r.get_json()


class TestUseNextFree:
    def test_the_first_address_of_the_pool(self, logged_in_client, db, kea_says):
        kea_says([f"{NET}.10 - {NET}.14"])
        assert _ask(logged_in_client) == (200, {"ip": f"{NET}.10", "message": ""})

    def test_what_is_taken_and_what_is_not(self, logged_in_client, db, kea_says):
        from jen.routes import reservations

        kea_says([f"{NET}.10 - {NET}.14"])
        _lease(db, 10)
        assert _ask(logged_in_client)[1]["ip"] == f"{NET}.11", "a lease"
        _lease(db, 11, state=1)
        assert _ask(logged_in_client)[1]["ip"] == f"{NET}.12", "a declined address is not offered"
        _lease(db, 12, expires="NOW() - INTERVAL 1 HOUR")
        assert _ask(logged_in_client)[1]["ip"] == f"{NET}.12", "the control: a lease that has expired holds nothing"
        _host(db, 12, subnet=7, kind=4)
        assert _ask(logged_in_client)[1]["ip"] == f"{NET}.13", "a reservation of any identifier type, in any subnet"
        _lease(db, 13, subnet=1)
        assert _ask(logged_in_client)[1]["ip"] == f"{NET}.14", "a lease Kea filed under another subnet id"
        _host(db, 14, subnet=0)
        assert _ask(logged_in_client) == (200, {"ip": None, "message": reservations.NEXT_FREE_NONE})

    def test_the_next_pool_when_the_first_is_full(self, logged_in_client, db, kea_says):
        kea_says([f"{NET}.40 - {NET}.41", f"{NET}.20 - {NET}.21"])
        _lease(db, 20)
        _host(db, 21)
        assert _ask(logged_in_client)[1]["ip"] == f"{NET}.40", (
            "the pools in address order, whatever order Kea names them in"
        )

    def test_the_subnets_own_two_addresses_are_never_offered(self, logged_in_client, db, kea_says):
        from jen.routes import reservations

        kea_says([f"{NET}.0/30"])
        assert _ask(logged_in_client)[1]["ip"] == f"{NET}.1", "not the network address"
        kea_says([f"{NET}.255 - {NET}.255"])
        assert _ask(logged_in_client)[1] == {"ip": None, "message": reservations.NEXT_FREE_NONE}, (
            "not the broadcast address"
        )

    @pytest.mark.parametrize(
        "subnet_extra, global_extra, shared, offered",
        [
            ({"reservations-out-of-pool": True}, None, None, False),
            (None, {"reservations-out-of-pool": True}, None, False),
            (None, None, {"reservations-out-of-pool": True}, False),
            ({"reservations-out-of-pool": False}, {"reservations-out-of-pool": True}, None, True),
            ({"reservations-out-of-pool": False}, None, {"reservations-out-of-pool": True}, True),
            (None, {"reservations-out-of-pool": True}, {"reservations-out-of-pool": False}, True),
            (None, {"reservations-out-of-pool": False}, None, True),
            (None, None, {}, True),
        ],
    )
    def test_a_subnet_that_keeps_reservations_outside_its_pools_gets_none(
        self, logged_in_client, db, kea_says, subnet_extra, global_extra, shared, offered
    ):
        from jen.routes import reservations

        kea_says([f"{NET}.10 - {NET}.14"], subnet_extra, global_extra, shared)
        expected = (
            {"ip": f"{NET}.10", "message": ""}
            if offered
            else {"ip": None, "message": reservations.NEXT_FREE_OUT_OF_POOL}
        )
        assert _ask(logged_in_client) == (200, expected)

    def test_no_pool_and_no_answer(self, logged_in_client, db, kea_says):
        from jen.routes import reservations

        kea_says([])
        assert _ask(logged_in_client)[1] == {"ip": None, "message": reservations.NEXT_FREE_NO_POOL}
        kea_says(["not a pool"])
        assert _ask(logged_in_client)[1] == {"ip": None, "message": reservations.NEXT_FREE_NO_POOL}
        kea_says([f"{NET}.10 - {NET}.14"], result=1)
        assert _ask(logged_in_client)[1] == {"ip": None, "message": reservations.NEXT_FREE_UNREAD}

    def test_a_subnet_keas_configuration_does_not_name(self, logged_in_client, db, kea_says):
        from jen.routes import reservations

        kea_says([f"{NET}.10 - {NET}.14"])
        assert _ask(logged_in_client, subnet=1)[1] == {"ip": None, "message": reservations.NEXT_FREE_NO_POOL}

    def test_a_database_that_is_away(self, logged_in_client, db, kea_says, monkeypatch):
        """STAND-IN: the Kea database connection, which raises."""
        import jen.models.db as jdb
        from jen.routes import reservations

        kea_says([f"{NET}.10 - {NET}.14"])

        def _down():
            raise RuntimeError("away")

        monkeypatch.setattr(jdb, "kea_db", _down)
        assert _ask(logged_in_client) == (200, {"ip": None, "message": reservations.NEXT_FREE_UNREAD})

    @pytest.mark.parametrize("asked", ["58", "999", "", "abc", "-1", "58 OR 1=1", "1.0"])
    def test_a_subnet_that_is_not_the_callers_is_one_404(self, client, db, kea_says, asked):
        kea_says([f"{NET}.10 - {NET}.14"])
        _as(client, db, "admin", [1], "q258-one-subnet")
        r = client.get("/reservations/next-free", query_string={"subnet_id": asked})
        assert r.status_code == 404 and r.get_json() == {"ip": None, "message": "Subnet not found."}

    def test_the_callers_own_subnet_is_answered(self, client, db, kea_says):
        kea_says([f"{NET}.10 - {NET}.14"])
        _as(client, db, "admin", [58], "q258-own-subnet")
        assert _ask(client) == (200, {"ip": f"{NET}.10", "message": ""})

    def test_a_viewer_is_not_answered(self, client, db, kea_says):
        kea_says([f"{NET}.10 - {NET}.14"])
        _as(client, db, "viewer", None, "q258-viewer")
        r = client.get("/reservations/next-free?subnet_id=58")
        assert r.status_code in (302, 403) and f"{NET}.10" not in r.get_data(as_text=True)

    def test_the_form_has_the_button(self, logged_in_client, db, kea_says):
        kea_says([f"{NET}.10 - {NET}.14"])
        page = logged_in_client.get("/reservations/add").get_data(as_text=True)
        assert (
            '<div class="u-fe7b49" id="f-ip-next-row" hidden><button type="button" class="btn btn-sm btn-secondary" id="f-ip-next">Use next free</button></div>'
            in page
        ), (
            "the row is what hides: a .btn is drawn whatever its own hidden attribute says (tests/e2e/test_q258.py found it)"
        )
        assert "jenFetch('/reservations/next-free?subnet_id=' + encodeURIComponent(sid)" in page
        assert (
            'aria-describedby="f-ip-range f-ip-next-msg"' in page
            and '<div class="form-hint" id="f-ip-next-msg" role="status" hidden></div>' in page
        )

    def test_the_sentences(self):
        from jen.routes import reservations

        assert (
            reservations.NEXT_FREE_UNREAD
            == "Kea's configuration or its leases could not be read, so no address is suggested."
        )
        assert (
            reservations.NEXT_FREE_NO_POOL
            == "Kea's configuration names no pool for this subnet, so no address is suggested."
        )
        assert reservations.NEXT_FREE_OUT_OF_POOL == (
            "This subnet keeps reservations outside its pools (reservations-out-of-pool), so no address is suggested."
        )
        assert reservations.NEXT_FREE_NONE == "Every address in this subnet's pools has a lease or a reservation."


# ── About reads the change log ─────────────────────────────────────────────
def _entry(tmp_path, body):
    path = tmp_path / "CHANGELOG.md"
    path.write_text("# Changelog\n\n## [9.9.9] - 2026-01-01\n\n" + body + "\n", encoding="utf-8")
    return path


def _both(tmp_path, body):
    """The entry as the file has it and as About reads it."""
    from jen.services import changelog

    path = _entry(tmp_path, body)
    return changelog.parse_changelog(path=path)[0]["html"], changelog.whats_new(path=path)[0]["html"]


class TestAboutReadsANumberedListAsAList:
    def test_three_items_are_three_items(self, tmp_path):
        as_is, reading = _both(tmp_path, "Lead.\n\n1. **One.** first\n2. second\n3. third\n\nAfter.")
        expected = "<p>Lead.</p><ol><li><strong>One.</strong> first</li><li>second</li><li>third</li></ol><p>After.</p>"
        assert as_is == expected and reading == expected

    def test_a_line_that_continues_an_item_joins_it(self, tmp_path):
        as_is, _r = _both(tmp_path, "1. first\n   and more\n2. second")
        assert as_is == "<ol><li>first and more</li><li>second</li></ol>"

    def test_a_list_opens_at_one(self, tmp_path):
        as_is, _r = _both(tmp_path, "3. is no list\n\n2026. was a year\n\nFixed in 5. and later")
        assert "<ol>" not in as_is and as_is.count("<p>") == 3

    def test_a_number_out_of_step_ends_nothing_and_starts_nothing(self, tmp_path):
        as_is, _r = _both(tmp_path, "1. first\n3. still the first item's text")
        assert as_is == "<ol><li>first 3. still the first item's text</li></ol>"

    def test_the_two_kinds_of_list_stay_two_lists(self, tmp_path):
        as_is, _r = _both(tmp_path, "- a\n- b\n1. one\n2. two\n- c")
        assert as_is == "<ul><li>a</li><li>b</li></ul><ol><li>one</li><li>two</li></ol><ul><li>c</li></ul>"

    def test_an_item_is_escaped_as_everything_is(self, tmp_path):
        as_is, _r = _both(tmp_path, "1. <script>alert(1)</script>")
        assert as_is == "<ol><li>&lt;script&gt;alert(1)&lt;/script&gt;</li></ol>"

    def test_the_page_draws_it_as_it_draws_a_bullet_list(self):
        assert ".changelog-body ul, .changelog-body ol { margin:0 0 8px; padding-left:20px; }" in _src(
            "templates/about.html"
        )


class TestAboutLeavesOutALeadInOfCodes:
    @pytest.mark.parametrize(
        "written, read",
        [
            ("**BM9:** at FATAL and NONE, a change", "At FATAL and NONE, a change"),
            ("**BL1, BL16, R4:** the helper reads", "The helper reads"),
            ("**AP4, AP12, AP13.** Words that were wrong", "Words that were wrong"),
            ("**AP24.** A sentence", "A sentence"),
            ("**BM10:** `_ask_for_a_line` now returns", "<code>_ask_for_a_line</code> now returns"),
            ("**WOL-1 to WOL-4:** the plugin", "The plugin"),
            ("**AP5 (P2, present since 5.9.1).** The form", "The form"),
        ],
    )
    def test_the_lead_in_goes_and_the_sentence_starts_with_a_capital(self, tmp_path, written, read):
        as_is, reading = _both(tmp_path, f"- {written}\n\n{written}\n\n1. {written}")
        assert reading == f"<ul><li>{read}</li></ul><p>{read}</p><ol><li>{read}</li></ol>"
        assert as_is.count("<strong>") == 3, "the file as it is keeps it"

    @pytest.mark.parametrize(
        "written",
        [
            "**AP8: `[oidc] redirect_uri`** is checked",
            "**D2.** Kea's DDNS daemon",
            "**SHA256:** the digest",
            "**A busy server.** Each try",
            "at FATAL **BM9:** in the middle",
        ],
    )
    def test_anything_else_is_kept(self, tmp_path, written):
        from jen.services import changelog

        assert changelog.drop_code_lead(written) == written
        _as_is, reading = _both(tmp_path, f"- {written}")
        assert "<strong>" in reading


class TestAboutLeavesOutWhatAnEntrySaysOfItsTests:
    BODY = (
        "Lead.\n\n**Tests.** `tests/test_x.py` (58 tests) drives it.\n\n**Tests and the small ones.** Kept.\n\n"
        "### Tests and CI\n\nA runner.\n\n- a job\n\n1. a step\n\n### After\n\nStill here."
    )

    def test_in_the_reading(self, tmp_path):
        _as_is, reading = _both(tmp_path, self.BODY)
        assert (
            reading
            == "<p>Lead.</p><p><strong>Tests and the small ones.</strong> Kept.</p><h4>After</h4><p>Still here.</p>"
        )

    def test_the_file_as_it_is_keeps_all_of_it(self, tmp_path):
        as_is, _reading = _both(tmp_path, self.BODY)
        assert (
            "58 tests" in as_is
            and "<h4>Tests and CI</h4>" in as_is
            and "<ul><li>a job</li></ul><ol><li>a step</li></ol>" in as_is
        )


class TestTheRealChangeLog:
    def _entry(self, version):
        from jen.services import changelog

        return next(e for e in changelog.whats_new(limit=100000) if e["version"] == version)

    def test_the_entry_the_pass_read(self):
        """7.2.2, the entry BN12 names: its four numbered items are four items, and its code lead-ins and its tests paragraph are not shown."""
        html = self._entry("7.2.2")["lead"] + self._entry("7.2.2")["rest"]
        assert html.count("<ol>") == 1 and len(re.findall(r"<ol>(.*?)</ol>", html, re.S)[0].split("<li>")) - 1 == 4
        assert (
            not re.search(r"\bBM\d", html)
            and "<strong>Tests.</strong>" not in html
            and "tests/test_q253.py" not in html
        )
        assert "<li>At FATAL and NONE, a change that stands unchecked" in html

    def test_every_numbered_list_of_the_file(self):
        from jen.services import changelog

        text = _src("CHANGELOG.md")
        starts = len(re.findall(r"(?m)^1\. ", text))
        drawn = sum(e["html"].count("<ol>") for e in changelog.parse_changelog())
        # every list that opens at 1 is drawn as a list; the file had four when this was written and each release may add one
        assert starts == drawn >= 4

    def test_no_item_of_any_entry_opens_with_a_code_alone(self):
        from jen.services import changelog

        left = []
        for e in changelog.whats_new(limit=100000):
            left += re.findall(
                r"<(?:li|p)><strong>\s*[A-Z]{1,6}-?\d{1,4}(?:\s*(?:,|to|and)\s*[A-Z]{1,6}-?\d{1,4})*\s*[:.]?\s*</strong>",
                e["html"],
            )
        assert [x for x in left if not re.search(r"D2|SHA|MD5|RFC|TLS|AES", x)] == []


# ── what the guide says ────────────────────────────────────────────────────
class TestTheGuide:
    @pytest.mark.parametrize(
        "sentence",
        [
            "The list's **Last sign-in** column is the moment the account last completed a sign-in",
            "**Export CSV** downloads the events the search and the filters match, newest first, 100,000 at most",
            "**Use next free** fills in the lowest address of the chosen subnet's pools that has no lease and no reservation",
        ],
    )
    def test_it_says_each(self, sentence):
        assert sentence in _src("docs/admin-guide.md")

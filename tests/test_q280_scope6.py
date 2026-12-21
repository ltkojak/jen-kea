# ruff: noqa: F811, F401 - the fixture `world` is imported and asked for by name
"""
tests/test_q280_scope6.py
──────────────────────────
(Q280) An IPv6 subnet's own access scope, against the real test database. The rule is `access.subnet6_visible` (the pure half is
`tests/test_q280_rule.py`): an IPv6 subnet is visible to a caller who has every subnet, or whose IPv4 list holds the IPv4 subnet it is paired with, or
whose own IPv6 list (`users.subnet6_access`, `api_keys.subnet6_access`) holds its id.

  TestASessionAccount     the matrix over the routes that exist: the IPv6 lists, an explicit subnet, the live poll, the dashboard, the Subnets page, search, the
                          Investigate page, and the writes (add reservation, edit subnet): an account with an own id sees and may change what the pair rule would have
                          shown it, one without is answered 404 / nothing; subnet 0 never; a stored value that cannot be read is none; a NULL column changes no answer
  (the API key matrix is tests/test_q280_scope6_api.py: it needs the Q279 world, whose `world` fixture is another one)
  TestTheUsersPage        the second list on the Add and Edit forms, its one writer, its refusals, its audit, and the page with IPv6 off
  TestTheApiKeysPage      the same on key creation, a creator who may give only what it sees
  TestTheAccountIsLoaded  the sign-in, the session cache and a refresh of it carry the list, and an edit ends the old scope
"""

import json

import pytest

from jen import extensions
from tests.test_ipv6_access import (
    V4,
    V6,
    VIEWS,
    _addr,
    _duid,
    _wipe,
    world,
)

SCOPE = [1, 2]
BASE = {10, 3}  # what the pair rule shows a caller with the IPv4 subnets 1 and 2

#: (the IPv4 list, the stored own IPv6 list as the python value that is JSON-encoded, or None for NULL, the IPv6 subnets the caller sees)
CASES = {
    "null": (SCOPE, None, BASE),
    "empty": (SCOPE, [], BASE),
    "an_unpaired_one": (SCOPE, [5], BASE | {5}),
    "one_paired_with_a_denied_v4_subnet": (SCOPE, [2], BASE | {2}),
    "both": (SCOPE, [5, 1], BASE | {5, 1}),
    "the_v6_id_that_equals_an_allowed_v4_id_only": ([1], [1], {10, 1}),
    "subnet_zero": (SCOPE, [0], BASE),
    "an_id_that_is_not_there": (SCOPE, [999], BASE),
    "unreadable_string": (SCOPE, "abc", BASE),
    "unreadable_number": (SCOPE, 5, BASE),
    "unreadable_mixed": (SCOPE, [1, "x"], BASE),
    "unreadable_bool": (SCOPE, [True], BASE),
}


def _name(sid):
    return V6[sid]["name"]


@pytest.fixture
def made(db):
    """Accounts this test file made, removed afterward."""
    names = []
    yield names
    with db.cursor() as cur:
        for n in names:
            cur.execute("DELETE FROM users WHERE username=%s", (n,))
    db.commit()


def _login(client, db, made, name, scope, own6, *, role="admin", from_db=False):
    """Sign in as a new account. `own6` is None for NULL, else a value JSON-encoded as the column holds it. `from_db`: the session's cache is stale, so the
    account is read again from its row (`load_user`'s slow path) instead of taken from the cache."""
    from datetime import datetime, timezone

    from jen.models.user import hash_password

    name = f"_q280a_{name}"
    made.append(name)
    stored6 = None if own6 is None else json.dumps(own6)
    stored4 = None if scope is None else json.dumps(scope)
    with db.cursor() as cur:
        cur.execute("DELETE FROM users WHERE username=%s", (name,))
        cur.execute(
            "INSERT INTO users (username, password, role, subnet_access, subnet6_access) VALUES (%s, %s, %s, %s, %s)",
            (name, hash_password("testpass123"), role, stored4, stored6),
        )
        uid = cur.lastrowid
    db.commit()
    with client.session_transaction() as sess:
        cache = {"id": uid, "username": name, "role": role, "session_timeout": None, "subnet_access": stored4}
        if from_db:
            cache["token_version"] = -1
        else:
            cache["subnet6_access"] = stored6
        sess["_user_cache"] = cache
        sess["_user_id"] = str(uid)
        sess["_fresh"] = True
        now = datetime.now(timezone.utc).isoformat()
        sess["last_active"] = now
        sess["auth_at"] = now
    return client


@pytest.fixture(params=sorted(CASES))
def case(request):
    return request.param


def _as(client, db, made, case, **kw):
    scope, own6, want = CASES[case]
    _login(client, db, made, case, scope, own6, **kw)
    return want


def _assert_only(html, want, *, rows=True):
    for sid in V6:
        if sid in want:
            continue
        tokens = [_name(sid), V6[sid]["cidr"]]
        if rows:
            tokens += [_addr(sid), f"lease6-host-s{sid}e", f"res6-host-s{sid}e"]
        for token in tokens:
            assert token not in html, f"hidden v6 subnet {sid}'s {token!r} is in the page"


# ── a session account ─────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestASessionAccount:
    @pytest.mark.parametrize("view", VIEWS)
    @pytest.mark.parametrize("from_db", [False, True])
    def test_the_lists_hold_exactly_the_rows_of_the_visible_subnets(self, client, db, made, world, case, view, from_db):
        want = _as(client, db, made, case, from_db=from_db)
        path, marker = VIEWS[view]
        html = client.get(f"{path}?view=v6").data.decode()
        for sid in V6:
            assert (marker.format(sid=sid) in html) is (sid in want), f"{case} {view}: v6 subnet {sid}"
        _assert_only(html, want)

    @pytest.mark.parametrize("view", VIEWS)
    def test_an_explicit_subnet_is_a_page_or_a_404(self, client, db, made, world, case, view):
        want = _as(client, db, made, case)
        path, _marker = VIEWS[view]
        for sid in V6:
            r = client.get(f"{path}?view=v6&subnet={sid}")
            assert r.status_code == (200 if sid in want else 404), f"{case} {view} subnet {sid}: {r.status_code}"
            if sid not in want:
                _assert_only(r.data.decode(), want)

    def test_the_live_poll_and_the_dashboard_carry_only_visible_subnets(self, client, db, made, world, case):
        want = _as(client, db, made, case)
        body = json.loads(client.get("/api/stats").data)
        assert {int(k) for k in (body.get("subnets6") or {})} == want
        html = client.get("/").data.decode()
        _assert_only(html, want, rows=False)
        assert f"+ {len(want)} IPv6" in html
        # (Q281, DK) and the wanted ones are PRESENT, each on one card: a subnet whose IPv4 pair the caller does not see has a card of its own
        for sid in want:
            assert html.count(f'id="stat6-meta-{sid}"') == 1, (
                f"{case}: the dashboard does not draw the IPv6 subnet {sid} exactly once"
            )

    def test_the_subnets_page_names_only_visible_subnets(self, client, db, made, world, mock_kea, case):
        want = _as(client, db, made, case)
        html = client.get("/subnets").data.decode()
        _assert_only(html, want, rows=False)
        for sid in want:
            if V6[sid]["paired_subnet4_id"] is None:
                assert _name(sid) in html, f"{case}: the unpaired v6 subnet {sid} is not a card of its own"
            # (Q281, DK) every wanted subnet, paired or not, is drawn once with its Edit, whatever the pair is
            assert html.count(f'href="/subnets/edit6/{sid}"') == 1, (
                f"{case}: the Subnets page does not draw the IPv6 subnet {sid} exactly once"
            )

    def test_search_finds_only_visible_rows(self, client, db, made, world, case):
        want = _as(client, db, made, case)
        for what in ("lease6-host", "res6-host"):
            html = client.get(f"/search?q={what}").data.decode().replace("<mark>", "").replace("</mark>", "")
            for sid in V6:
                assert (f"{what}-s{sid}e" in html) is (sid in want), f"{case} search {what}-{sid}"

    def test_the_investigate_page_finds_a_client_by_an_address_in_a_visible_subnet_only(
        self, client, db, made, world, case
    ):
        want = _as(client, db, made, case)
        for sid in V6:
            html = client.get(f"/client?q={_addr(sid)}").data.decode()
            assert (f"lease6-host-s{sid}e" in html) is (sid in want), f"{case}: the client of v6 subnet {sid}"
            if sid not in want:
                assert _name(sid) not in html

    @pytest.fixture
    def adds(self, monkeypatch):
        calls = []
        from jen.services import kea

        def command(name, service="dhcp4", arguments=None, **kw):
            if service == "dhcp6" and name == "reservation-add":
                calls.append(arguments["reservation"]["subnet-id"])
                return {"result": 0}
            return {"result": 2, "text": f"'{name}' command not supported."}

        monkeypatch.setattr(kea, "kea_command", command)
        return calls

    def test_a_reservation_may_be_added_where_the_subnet_is_visible_and_nowhere_else(
        self, client, db, made, world, adds, case
    ):
        want = _as(client, db, made, case)
        for sid in V6:
            before = len(adds)
            r = client.post(
                "/reservations/add6",
                data={
                    "subnet_id": str(sid),
                    "duid": "00:03:00:01:aa:bb:cc:dd:ee:ff",
                    "hostname": "newhost",
                    "address": f"2001:db8:a{sid}::99",
                },
            )
            if sid in want:
                assert r.status_code in (200, 302) and adds[before:] == [sid], f"{case} subnet {sid}"
            else:
                assert r.status_code in (400, 404) and adds[before:] == [], f"{case} subnet {sid}: {r.status_code}"

    def test_a_subnet_may_be_edited_where_it_is_visible_and_is_a_404_elsewhere(self, client, db, made, world, case):
        want = _as(client, db, made, case)
        for sid in V6:
            page = client.get(f"/subnets/edit6/{sid}")
            preview = client.post(f"/subnets/edit6/{sid}/preview", data={})
            if sid in want:
                assert page.status_code == 200 and preview.status_code == 200, f"{case} subnet {sid}"
            else:
                assert page.status_code == 404 and preview.status_code == 404, f"{case} subnet {sid}"

    def test_a_hidden_subnet_is_the_same_404_as_one_that_is_not_there(self, client, db, made, world):
        _as(client, db, made, "an_unpaired_one")
        assert client.get("/leases?view=v6&subnet=1").status_code == 404  # 1 is not in the list
        assert client.get("/leases?view=v6&subnet=999").status_code == 404
        assert client.get("/leases?view=v6&subnet=5").status_code == 200

    def test_a_viewer_with_an_own_id_reads_and_is_never_a_writer(self, client, db, made, world, adds):
        _login(client, db, made, "viewer5", SCOPE, [5], role="viewer")
        assert client.get("/leases?view=v6&subnet=5").status_code == 200
        r = client.post("/reservations/add6", data={"subnet_id": "5", "duid": "00:03:00:01:aa:bb:cc:dd:ee:ff"})
        assert adds == [] and r.status_code in (302, 400, 403, 404)

    def test_an_own_list_never_widens_an_account_with_every_subnet_or_narrows_it(self, client, db, made, world):
        _login(client, db, made, "all", None, [5])
        html = client.get("/leases?view=v6").data.decode()
        assert all(f"lease6-host-s{sid}e" in html for sid in V6)

    def test_the_global_reservations_of_kea_dhcp6_stay_for_an_account_with_every_subnet(self, db, made):
        from jen.models.user import User
        from jen.services import access

        assert access.subnet6_visible(0, [], own6_ids=[0]) is False
        assert User(1, "u", "admin", None, "[1]", False, "[0]").subnet6_access_list == [
            0
        ]  # stored, and still no way in


# ── the forms ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────


@pytest.fixture
def v6on(monkeypatch, ipv6_flag_on):
    """IPv6 on in Jen, the Q143 topology: the IPv4 subnets 1, 2, 3 and the IPv6 subnets 10, 3, 2, 1, 5."""
    monkeypatch.setattr(extensions, "SUBNET_MAP", dict(V4))
    monkeypatch.setattr(extensions, "SUBNET6_MAP", {k: dict(v) for k, v in V6.items()})


def _row(db, name, table="users", column="username"):
    db.commit()
    with db.cursor() as cur:
        cur.execute(f"SELECT * FROM {table} WHERE {column}=%s", (name,))
        return cur.fetchone()


def _six(row):
    stored = row["subnet6_access"]
    return None if stored is None else json.loads(stored)


def _audits(db, action, entity, like):
    db.commit()
    with db.cursor() as cur:
        cur.execute(
            "SELECT details FROM audit_log WHERE action=%s AND entity=%s AND details LIKE %s", (action, entity, like)
        )
        return [r["details"] for r in cur.fetchall()]


def _plain(html):
    """A page without what changes on every render (the nonce, the token)."""
    import re

    return re.sub(r'(nonce|value)="[A-Za-z0-9_\-=+/.]{12,}"', r'\1=""', html)


@pytest.fixture
def forgotten(db):
    """Accounts the form tests make, removed afterward, with their audit rows."""
    names = []
    yield names
    with db.cursor() as cur:
        for n in names:
            cur.execute("DELETE FROM users WHERE username=%s", (n,))
        cur.execute("DELETE FROM audit_log WHERE entity LIKE '\\_q280f\\_%%'")
    db.commit()


def _add(client, forgotten, name, **form):
    forgotten.append(name)
    data = {"username": name, "password": "longenough1", "role": "viewer", "subnet_ids": ["1"]}
    data.update(form)
    return client.post("/users/add", data=data)


class TestTheUsersPage:
    def test_the_lists_names_each_subnet_and_what_it_is_paired_with(self, logged_in_client, v6on):
        html = logged_in_client.get("/settings/users").data.decode()
        assert html.count("IPv6 subnets of their own</label>") == 2  # the Add form and the Edit form
        assert "An IPv6 subnet paired with an IPv4 subnet above is included already." in html
        for sid, info in V6.items():
            assert f'name="subnet6_ids" value="{sid}"> {info["name"]} ({info["cidr"]}) - ' in html
        assert "V6-ALLOWED-PAIRED-10 (2001:db8:a10::/64) - paired with LAN-A" in html
        assert "V6-HIDDEN-UNPAIRED-5 (2001:db8:a5::/64) - not paired" in html

    def test_with_ipv6_off_the_page_has_no_trace_of_the_list_and_a_stored_list_is_kept(
        self, logged_in_client, db, forgotten, monkeypatch
    ):
        monkeypatch.setattr(extensions, "SUBNET_MAP", dict(V4))
        monkeypatch.setattr(extensions, "SUBNET6_MAP", {k: dict(v) for k, v in V6.items()})
        forgotten.append("_q280f_off")
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO users (username, password, role, subnet_access, subnet6_access) VALUES ('_q280f_off', 'x', 'viewer', '[1]', '[5]')"
            )
        db.commit()
        html = logged_in_client.get("/settings/users").data.decode()
        for marker in ("subnet6", "IPv6 subnets of their own", "IPv6:", "tickSubnets6"):
            assert marker not in html, marker
        uid = _row(db, "_q280f_off")["id"]
        r = logged_in_client.post(
            f"/users/edit/{uid}", data={"role": "viewer", "subnet_ids": ["1", "2"], "subnet6_ids": ["1"]}
        )
        assert r.status_code == 302
        row = _row(db, "_q280f_off")
        assert json.loads(row["subnet_access"]) == [1, 2] and _six(row) == [5], (
            "the IPv4 list was saved, the stored IPv6 list was kept"
        )

    def test_ipv6_on_with_no_ipv6_subnet_is_the_page_it_was(self, logged_in_client, ipv6_flag_on, monkeypatch):
        monkeypatch.setattr(extensions, "SUBNET_MAP", dict(V4))
        monkeypatch.setattr(extensions, "SUBNET6_MAP", {})
        on = _plain(logged_in_client.get("/settings/users").data.decode())
        assert "subnet6" not in on and "IPv6 subnets of their own" not in on

    def test_an_account_is_added_with_its_own_list_through_the_one_writer(self, logged_in_client, db, forgotten, v6on):
        r = _add(logged_in_client, forgotten, "_q280f_add", subnet6_ids=["5", "1", "5"])
        assert r.status_code == 302
        row = _row(db, "_q280f_add")
        assert json.loads(row["subnet_access"]) == [1] and _six(row) == [1, 5]
        assert _audits(db, "ADD_USER", "_q280f_add", "%subnet6_access=[1, 5]")

    def test_an_account_with_no_ipv6_ticked_has_null_and_an_audit_row_as_it_had(
        self, logged_in_client, db, forgotten, v6on
    ):
        _add(logged_in_client, forgotten, "_q280f_none")
        assert _row(db, "_q280f_none")["subnet6_access"] is None
        assert _audits(db, "ADD_USER", "_q280f_none", "Role=viewer subnet_access=[1]")  # the row it always was

    @pytest.mark.parametrize("posted", [["0"], ["999"], ["x"], ["5", "999"], ["1.0"], ["all"], ["-5"]])
    def test_an_id_that_is_not_one_of_the_ipv6_subnets_refuses_the_form_whole(
        self, logged_in_client, db, forgotten, v6on, posted
    ):
        r = _add(logged_in_client, forgotten, "_q280f_bad", subnet6_ids=posted)
        assert r.status_code == 302
        assert _row(db, "_q280f_bad") is None, "no account was made"
        from jen.services import scope6_form

        assert scope6_form.NOT_KNOWN in logged_in_client.get("/settings/users").data.decode().replace("&#39;", "'")

    def test_all_subnets_and_a_superadmin_store_none_whatever_is_ticked(self, logged_in_client, db, forgotten, v6on):
        _add(logged_in_client, forgotten, "_q280f_all", subnet_ids=["all"], subnet6_ids=["5"])
        _add(logged_in_client, forgotten, "_q280f_sa", role="superadmin", subnet_ids=[], subnet6_ids=["5"])
        assert _row(db, "_q280f_all")["subnet6_access"] is None and _row(db, "_q280f_all")["subnet_access"] is None
        assert _row(db, "_q280f_sa")["subnet6_access"] is None

    def test_an_edit_sets_changes_and_clears_the_list_and_ends_the_old_scope(
        self, logged_in_client, db, forgotten, v6on
    ):
        _add(logged_in_client, forgotten, "_q280f_edit", subnet6_ids=["5"])
        before = _row(db, "_q280f_edit")
        uid = before["id"]
        r = logged_in_client.post(
            f"/users/edit/{uid}", data={"role": "viewer", "subnet_ids": ["1"], "subnet6_ids": ["2", "10"]}
        )
        assert r.status_code == 302
        row = _row(db, "_q280f_edit")
        assert _six(row) == [2, 10] and row["token_version"] == before["token_version"] + 1
        logged_in_client.post(f"/users/edit/{uid}", data={"role": "viewer", "subnet_ids": ["1"]})
        row = _row(db, "_q280f_edit")
        assert _six(row) is None and row["token_version"] == before["token_version"] + 2
        saved = _audits(db, "EDIT_USER", "_q280f_edit", "%subnets6=[2, 10]")
        assert saved, "the audit row names the IPv6 list the save set"

    def test_an_edit_that_refuses_the_list_changes_nothing(self, logged_in_client, db, forgotten, v6on):
        _add(logged_in_client, forgotten, "_q280f_keep", subnet6_ids=["5"])
        before = _row(db, "_q280f_keep")
        logged_in_client.post(
            f"/users/edit/{before['id']}", data={"role": "admin", "subnet_ids": ["2"], "subnet6_ids": ["77"]}
        )
        after = _row(db, "_q280f_keep")
        assert after["role"] == "viewer" and json.loads(after["subnet_access"]) == [1] and _six(after) == [5]
        assert after["token_version"] == before["token_version"]

    def test_a_single_sign_on_account_keeps_the_list_it_has(self, logged_in_client, db, forgotten, v6on):
        forgotten.append("_q280f_sso")
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO users (username, password, role, auth_provider, external_id, subnet_access, subnet6_access) "
                "VALUES ('_q280f_sso', 'x', 'viewer', 'oidc', 'sub-q280f', '[1]', '[5]')"
            )
        db.commit()
        uid = _row(db, "_q280f_sso")["id"]
        logged_in_client.post(f"/users/edit/{uid}", data={"timeout": "30", "subnet6_ids": ["1", "2"]})
        row = _row(db, "_q280f_sso")
        assert _six(row) == [5] and row["session_timeout"] == 30

    def test_the_row_names_the_ipv6_subnets_of_an_account_and_the_edit_button_carries_them(
        self, logged_in_client, db, forgotten, v6on
    ):
        _add(logged_in_client, forgotten, "_q280f_row", subnet6_ids=["5", "10"])
        html = logged_in_client.get("/settings/users").data.decode()
        assert "IPv6: V6-HIDDEN-UNPAIRED-5, V6-ALLOWED-PAIRED-10" in html  # in the order of the ids
        assert "data-subnet6='[5, 10]'" in html

    def test_a_refused_form_opens_the_dialog_again_with_the_ipv6_boxes_ticked(
        self, logged_in_client, db, forgotten, v6on
    ):
        _add(logged_in_client, forgotten, "_q280f_back", subnet6_ids=["5", "999"])
        html = logged_in_client.get("/settings/users").data.decode()
        assert '"subnet6_ids": ["5", "999"]' in html or '"subnet6_ids":["5","999"]' in html


class TestTheApiKeysPage:
    def _create(self, client, name, **form):
        data = {"name": name, "subnet_ids": ["1"]}
        data.update(form)
        return client.post("/settings/api-keys/create", data=data)

    @pytest.fixture(autouse=True)
    def wiped(self, db):
        def wipe():
            with db.cursor() as cur:
                cur.execute("DELETE FROM api_keys WHERE name LIKE 'q280k_%%'")
                cur.execute("DELETE FROM audit_log WHERE entity='api_keys' AND details LIKE 'Key ''q280k_%%'")
            db.commit()

        wipe()
        yield
        wipe()

    def test_the_list_is_on_the_form_and_the_key_list_shows_a_keys_own_subnets(self, logged_in_client, db, v6on):
        html = logged_in_client.get("/settings/api-keys").data.decode()
        assert "IPv6 subnets of their own" in html and "V6-HIDDEN-UNPAIRED-5 (2001:db8:a5::/64) - not paired" in html
        self._create(logged_in_client, "q280k_shown", subnet6_ids=["5", "2"])
        html = logged_in_client.get("/settings/api-keys").data.decode()
        assert "IPv6: V6-HIDDEN-IDMATCH-2, V6-HIDDEN-UNPAIRED-5" in html

    def test_with_ipv6_off_the_page_has_no_trace_and_a_stored_list_is_neither_shown_nor_changed(
        self, logged_in_client, db, monkeypatch
    ):
        monkeypatch.setattr(extensions, "SUBNET_MAP", dict(V4))
        monkeypatch.setattr(extensions, "SUBNET6_MAP", {k: dict(v) for k, v in V6.items()})
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO api_keys (name, key_hash, key_prefix, created_by, subnet_access, subnet6_access) "
                "VALUES ('q280k_off', 'h_q280k_off', 'q280k', 1, '[1]', '[5]')"
            )
        db.commit()
        html = logged_in_client.get("/settings/api-keys").data.decode()
        for marker in ("subnet6", "IPv6 subnets of their own", "IPv6:"):
            assert marker not in html, marker
        self._create(logged_in_client, "q280k_off2", subnet6_ids=["5"])
        assert _row(db, "q280k_off2", "api_keys", "name")["subnet6_access"] is None, (
            "nothing is stored while the page offers no list"
        )
        assert _six(_row(db, "q280k_off", "api_keys", "name")) == [5]

    def test_a_key_is_made_with_its_own_list_and_the_audit_row_says_so(self, logged_in_client, db, v6on):
        self._create(logged_in_client, "q280k_made", subnet6_ids=["5", "1", "5"])
        row = _row(db, "q280k_made", "api_keys", "name")
        assert json.loads(row["subnet_access"]) == [1] and _six(row) == [1, 5]
        assert _audits(db, "API_KEY_CREATE", "api_keys", "%q280k_made%IPv6 subnets [1, 5]%")

    def test_a_key_with_every_subnet_stores_no_ipv6_list(self, logged_in_client, db, v6on):
        self._create(logged_in_client, "q280k_every", subnet_ids=["all"], subnet6_ids=["5"])
        row = _row(db, "q280k_every", "api_keys", "name")
        assert row["subnet_access"] is None and row["subnet6_access"] is None

    @pytest.mark.parametrize("posted", [["0"], ["999"], ["x"], ["5", "999"], ["all"]])
    def test_an_unknown_id_refuses_the_form_and_no_key_is_made(self, logged_in_client, db, v6on, posted):
        r = self._create(logged_in_client, "q280k_bad", subnet6_ids=posted)
        assert r.status_code == 302 and _row(db, "q280k_bad", "api_keys", "name") is None

    def test_a_restricted_creator_may_give_only_the_ipv6_subnets_it_sees(self, client, db, made, v6on):
        _login(client, db, made, "creator", SCOPE, [5])  # sees 10, 3 (the pair) and 5 (its own)
        html = client.get("/settings/api-keys").data.decode()
        assert "V6-ALLOWED-PAIRED-10" in html and "V6-HIDDEN-UNPAIRED-5" in html
        for hidden in ("V6-HIDDEN-IDMATCH-2", "V6-HIDDEN-UNPAIRED-1"):
            assert hidden not in html
        self._create(client, "q280k_clamped", subnet_ids=["1"], subnet6_ids=["5", "2", "1", "10", "x"])
        row = _row(db, "q280k_clamped", "api_keys", "name")
        assert row and _six(row) == [5, 10], "the ids the creator cannot see were dropped, as the IPv4 list drops them"

    def test_the_key_a_restricted_creator_makes_reaches_what_it_was_given_and_no_more(self, client, db, made, v6on):
        _login(client, db, made, "creator2", SCOPE, [])
        self._create(client, "q280k_none", subnet_ids=["1"], subnet6_ids=["1", "2", "5"])
        assert _six(_row(db, "q280k_none", "api_keys", "name")) is None


# ── the account is loaded ─────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestTheAccountIsLoaded:
    def test_a_real_sign_in_carries_the_list_into_the_session_and_an_edit_ends_the_old_scope(
        self, client, db, made, world
    ):
        from jen.models.user import hash_password

        name = "_q280a_signin"
        made.append(name)
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO users (username, password, role, subnet_access, subnet6_access, must_change_password) "
                "VALUES (%s, %s, 'viewer', '[1, 2]', '[5]', 0)",
                (name, hash_password("testpass123")),
            )
        db.commit()
        r = client.post("/login", data={"username": name, "password": "testpass123"})
        assert r.status_code == 302
        with client.session_transaction() as sess:
            assert json.loads(sess["_user_cache"]["subnet6_access"]) == [5]
        assert client.get("/leases?view=v6&subnet=5").status_code == 200
        with db.cursor() as cur:
            cur.execute(
                "UPDATE users SET subnet6_access=NULL, token_version=token_version+1 WHERE username=%s", (name,)
            )
        db.commit()
        assert client.get("/leases?view=v6&subnet=5").status_code == 404, (
            "the cached session took the new scope at its next request"
        )
        with client.session_transaction() as sess:
            assert sess["_user_cache"]["subnet6_access"] is None

    def test_every_account_loader_reads_the_column_and_single_sign_on_never_writes_it(self):
        import pathlib

        root = pathlib.Path(__file__).resolve().parent.parent
        for rel, n in (("jen/routes/auth.py", 1), ("jen/services/oidc.py", 2), ("jen/__init__.py", 1)):
            text = (root / rel).read_text(encoding="utf-8")
            assert text.count("subnet6_access") >= n, rel
        oidc = (root / "jen/services/oidc.py").read_text(encoding="utf-8")
        assert "SET subnet6_access" not in oidc and "subnet6_access=%s" not in oidc and "subnet6_access)" not in oidc


class TestExportAndRestore:
    """The export is `SELECT *`, so the two columns travel; a restore keeps the columns the file carries and an archive made BEFORE migration 46 (no such column) leaves them NULL."""

    @pytest.fixture
    def rows(self, db):
        with db.cursor() as cur:
            cur.execute("DELETE FROM users WHERE username='_q280e_a'")
            cur.execute("DELETE FROM api_keys WHERE name='q280e_key'")
            cur.execute(
                "INSERT INTO users (username, password, role, subnet_access, subnet6_access) VALUES ('_q280e_a', 'x', 'viewer', '[1]', '[5]')"
            )
            cur.execute(
                "INSERT INTO api_keys (name, key_hash, key_prefix, created_by, subnet_access, subnet6_access) "
                "VALUES ('q280e_key', 'h_q280e_key', 'q280e', 1, '[1]', '[5, 7]')"
            )
        db.commit()
        yield
        with db.cursor() as cur:
            cur.execute("DELETE FROM users WHERE username='_q280e_a'")
            cur.execute("DELETE FROM api_keys WHERE name='q280e_key'")
        db.commit()

    @staticmethod
    def _file(tmp_path, strip=False):
        import gzip

        from jen.services import dbexport

        path = tmp_path / "export.json.gz"
        dbexport.write_jen_export(str(path), ["users", "api_keys"])
        if not strip:
            return path.read_bytes(), json.loads(gzip.decompress(path.read_bytes()))["data"]
        doc = json.loads(gzip.decompress(path.read_bytes()))
        for table in ("users", "api_keys"):
            for row in doc["data"][table]:
                row.pop("subnet6_access", None)
        return gzip.compress(json.dumps(doc).encode()), doc["data"]

    def _stored(self, db):
        db.commit()
        with db.cursor() as cur:
            cur.execute("SELECT subnet_access, subnet6_access FROM users WHERE username='_q280e_a'")
            user = cur.fetchone()
            cur.execute("SELECT subnet_access, subnet6_access FROM api_keys WHERE name='q280e_key'")
            key = cur.fetchone()
        return user, key

    def test_the_export_carries_the_two_columns(self, db, rows, tmp_path):
        _blob, data = self._file(tmp_path)
        user = next(u for u in data["users"] if u["username"] == "_q280e_a")
        key = next(k for k in data["api_keys"] if k["name"] == "q280e_key")
        assert json.loads(user["subnet6_access"]) == [5] and json.loads(key["subnet6_access"]) == [5, 7]

    def test_a_restore_puts_the_lists_back_and_an_archive_from_before_migration_46_leaves_them_null(
        self, db, rows, tmp_path
    ):
        from jen.services import dbexport

        whole, _ = self._file(tmp_path)
        old, _ = self._file(tmp_path, strip=True)
        results = dbexport.import_jen(old, ["users", "api_keys"])
        assert not any("❌" in line for line in results), results
        user, key = self._stored(db)
        assert user["subnet6_access"] is None and key["subnet6_access"] is None, (
            "NULL is none: the account sees what the pair rule shows it"
        )
        assert json.loads(user["subnet_access"]) == [1] and json.loads(key["subnet_access"]) == [1], (
            "the IPv4 lists are as they were"
        )
        results = dbexport.import_jen(whole, ["users", "api_keys"])
        assert not any("❌" in line for line in results), results
        user, key = self._stored(db)
        assert json.loads(user["subnet6_access"]) == [5] and json.loads(key["subnet6_access"]) == [5, 7]


class TestAnAccountWithNoIpv4Subnet:
    """An account (or a key) may be given IPv6 subnets by their own id and NO IPv4 subnet: its IPv4 list is `[]` (none, read by `read_subnet_scope`), never NULL."""

    def _post_add(self, client, forgotten, name, v4, v6, **extra):
        data = {"username": name, "password": "longenough1", "role": "viewer", "subnet_ids": v4, "subnet6_ids": v6}
        data.update(extra)
        forgotten.append(name)
        return client.post("/users/add", data=data)

    def test_the_form_stores_an_empty_ipv4_list_and_the_ipv6_list(self, logged_in_client, db, forgotten, v6on):
        r = self._post_add(logged_in_client, forgotten, "_q280f_v6only", [], ["5"])
        assert r.status_code == 302
        row = _row(db, "_q280f_v6only")
        assert row["subnet_access"] is not None and json.loads(row["subnet_access"]) == [] and _six(row) == [5]

    def test_an_edit_may_take_the_last_ipv4_subnet_away_when_an_ipv6_one_stays(
        self, logged_in_client, db, forgotten, v6on
    ):
        self._post_add(logged_in_client, forgotten, "_q280f_v6edit", ["1"], [])
        uid = _row(db, "_q280f_v6edit")["id"]
        logged_in_client.post(f"/users/edit/{uid}", data={"role": "viewer", "subnet6_ids": ["5", "1"]})
        row = _row(db, "_q280f_v6edit")
        assert json.loads(row["subnet_access"]) == [] and _six(row) == [1, 5]

    def test_nothing_ticked_in_either_list_is_still_refused(self, logged_in_client, db, forgotten, v6on):
        self._post_add(logged_in_client, forgotten, "_q280f_nothing", [], [])
        assert _row(db, "_q280f_nothing") is None

    def test_all_subnets_beside_anything_else_is_still_refused(self, logged_in_client, db, forgotten, v6on):
        self._post_add(logged_in_client, forgotten, "_q280f_allplus", ["all", "1"], ["5"])
        assert _row(db, "_q280f_allplus") is None

    def test_an_unknown_ipv6_id_with_no_ipv4_subnet_makes_no_account(self, logged_in_client, db, forgotten, v6on):
        self._post_add(logged_in_client, forgotten, "_q280f_v6bad", [], ["999"])
        assert _row(db, "_q280f_v6bad") is None

    def test_with_ipv6_off_the_form_is_what_it_was(self, logged_in_client, db, forgotten, monkeypatch):
        monkeypatch.setattr(extensions, "SUBNET_MAP", dict(V4))
        monkeypatch.setattr(extensions, "SUBNET6_MAP", {k: dict(v) for k, v in V6.items()})
        self._post_add(logged_in_client, forgotten, "_q280f_off6", [], ["5"])
        assert _row(db, "_q280f_off6") is None, "IPv6 is off: an IPv6 list alone is nothing ticked"

    def test_the_account_signs_in_sees_its_ipv6_subnet_and_no_ipv4_subnet(self, client, db, made, world, mock_kea):
        from jen.models.user import hash_password

        name = "_q280a_v6only"
        made.append(name)
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO users (username, password, role, subnet_access, subnet6_access, must_change_password) "
                "VALUES (%s, %s, 'viewer', '[]', '[5]', 0)",
                (name, hash_password("testpass123")),
            )
        db.commit()
        assert client.post("/login", data={"username": name, "password": "testpass123"}).status_code == 302
        for path, marker in (("/leases", "lease6-host-s5e"), ("/reservations", "res6-host-s5e")):
            html = client.get(f"{path}?view=v6").data.decode()
            assert marker in html, path
            assert all(f"-s{sid}e" not in html for sid in V6 if sid != 5)
        assert client.get("/leases?view=v6&subnet=5").status_code == 200
        assert client.get("/leases?view=v6&subnet=10").status_code == 404
        assert _name(5) in client.get("/subnets").data.decode()
        stats = json.loads(client.get("/api/stats").data)
        assert {int(k) for k in (stats.get("subnets6") or {})} == {5}
        assert not stats.get("subnets"), "no IPv4 subnet in the live poll"
        for path in (
            "/",
            "/subnets",
            "/leases",
            "/devices",
            "/reservations",
            "/reports",
            "/search?q=lan",
            "/api/stats",
        ):
            r = client.get(path)
            assert r.status_code < 500, f"{path}: {r.status_code}"
            if r.status_code == 200:
                html = r.data.decode()
                for v4 in V4.values():
                    assert v4["name"] not in html and v4["cidr"] not in html, f"{path} names {v4['name']}"
        assert client.get("/leases/edit/1").status_code in (302, 403, 404)


class TestAKeyWithNoIpv4Subnet:
    @pytest.fixture(autouse=True)
    def wiped(self, db):
        def wipe():
            with db.cursor() as cur:
                cur.execute("DELETE FROM api_keys WHERE name LIKE 'q280n_%%'")
            db.commit()

        wipe()
        yield
        wipe()

    def _create(self, client, name, v4, v6):
        return client.post("/settings/api-keys/create", data={"name": name, "subnet_ids": v4, "subnet6_ids": v6})

    def test_an_unrestricted_creator_makes_it_with_an_empty_ipv4_list(self, logged_in_client, db, v6on):
        self._create(logged_in_client, "q280n_a", [], ["5"])
        row = _row(db, "q280n_a", "api_keys", "name")
        assert row and json.loads(row["subnet_access"]) == [] and _six(row) == [5]

    def test_a_restricted_creator_makes_it_from_the_ipv6_subnets_it_sees(self, client, db, made, v6on):
        _login(client, db, made, "creator3", SCOPE, [5])
        self._create(client, "q280n_b", [], ["5", "2"])
        row = _row(db, "q280n_b", "api_keys", "name")
        assert row and json.loads(row["subnet_access"]) == [] and _six(row) == [5]
        self._create(client, "q280n_c", [], ["2"])  # not one it can see: nothing is left, nothing is made
        assert _row(db, "q280n_c", "api_keys", "name") is None

    def test_nothing_ticked_and_all_beside_a_subnet_are_still_refused(self, logged_in_client, db, v6on):
        self._create(logged_in_client, "q280n_d", [], [])
        self._create(logged_in_client, "q280n_e", ["all", "1"], ["5"])
        assert _row(db, "q280n_d", "api_keys", "name") is None and _row(db, "q280n_e", "api_keys", "name") is None

    def test_with_ipv6_off_it_is_what_it_was(self, logged_in_client, db, monkeypatch):
        monkeypatch.setattr(extensions, "SUBNET_MAP", dict(V4))
        monkeypatch.setattr(extensions, "SUBNET6_MAP", {k: dict(v) for k, v in V6.items()})
        self._create(logged_in_client, "q280n_f", [], ["5"])
        assert _row(db, "q280n_f", "api_keys", "name") is None

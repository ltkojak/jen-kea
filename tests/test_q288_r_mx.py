"""Q288 lane R, row MX: the holder of a GLOBAL reservation (subnet id 0) is for an account with every subnet only.

`/tools/explain?mac=`, `/client?q=` and `/search?q=` showed it to any account, a viewer of one subnet included. For a limited viewer, a limited admin and a
limited API key the pages now answer the MAC and the host name of such a client exactly as they answer one that nobody holds; a superadmin and an account
with all subnets see it as before. The control is this file on 72b2d98f, where the limited callers' cells fail."""

import hashlib

import pytest

from jen import extensions
from tests.conftest import restricted_client
from tests.test_api_key_authorization import _insert_api_key
from tests.test_q283_explain6_routes import _same

G_MAC, G_HEX, G_HOST, G_IP = "02:88:00:00:00:0a", "02880000000A", "q288holder", "10.99.7.150"
U_MAC, U_HOST = "02:88:00:00:00:0b", "q288nobody"
G_LEASE = "10.99.0.88"
RAW_KEY = "q288-limited-key"


def _config():
    return {
        "reservations-global": True,
        "subnet4": [
            {"id": sid, "subnet": info["cidr"], "pools": [{"pool": "10.99.0.10 - 10.99.0.20"}]}
            for sid, info in sorted(extensions.SUBNET_MAP.items())
        ],
    }


def _clean(db):
    with db.cursor() as cur:
        cur.execute("DELETE FROM hosts WHERE HEX(dhcp_identifier)=%s", (G_HEX,))
        cur.execute("DELETE FROM lease4 WHERE HEX(hwaddr)=%s", (G_HEX,))
        cur.execute("DELETE FROM devices WHERE mac IN (%s, %s)", (G_MAC, U_MAC))
        cur.execute("DELETE FROM api_keys WHERE name='_q288_key'")
        cur.execute("DELETE FROM users WHERE username LIKE 'q288r%%'")
    db.commit()


@pytest.fixture
def world(db, mock_kea, monkeypatch):
    _clean(db)
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
            "VALUES (UNHEX(%s), 0, 0, INET_ATON(%s), %s)",
            (G_HEX, G_IP, G_HOST),
        )
    db.commit()
    monkeypatch.setattr("jen.routes.explain.dhcp4_config", lambda force=False: _config())
    monkeypatch.setattr("jen.routes.client.dhcp4_config", lambda force=False: _config())
    yield db
    _clean(db)


def _account(client, db, role, subnets, name):
    with client.session_transaction() as sess:
        sess.clear()
    restricted_client(client, db, allowed_subnets=subnets, role=role, username=f"q288r_{name}")
    return client


#: page, what to put in it: "{mac}" or "{host}"
PAGES = [
    "/tools/explain?mac={mac}",
    "/tools/explain?mac={mac}&subnet=1",
    "/client?q={mac}",
    "/client?q={mac}&tab=explain",
    "/client?q={host}",
    "/search?q={mac}",
    "/search?q={host}",
    "/search?q={host}&list=1",
    "/timeline?mac={mac}",
]


def _page(client, template, mac, host, headers=None):
    url = template.format(mac=mac, host=host)
    r = client.get(url, headers=headers or {}, follow_redirects=True)
    body = _same(r.get_data(as_text=True))
    # the identifier the caller typed is the one thing that may differ between the two
    for typed, as_ in ((mac, "@MAC@"), (mac.upper(), "@MAC@"), (mac.replace(":", "%3A"), "@MAC@"), (host, "@HOST@")):
        body = body.replace(typed, as_)
    body = body.replace(mac.upper().replace(":", "%3A"), "@MAC@").replace(mac.replace(":", ""), "@MAC@")
    return r.status_code, body


class TestALimitedCallerReadsNoGlobalHolder:
    @pytest.mark.parametrize("role", ["viewer", "admin"])
    @pytest.mark.parametrize("page", PAGES)
    def test_the_holder_reads_as_a_client_nobody_holds(self, client, world, role, page):
        _account(client, world, role, [1], role)
        held = _page(client, page, G_MAC, G_HOST)
        nobody = _page(client, page, U_MAC, U_HOST)
        for secret in (G_IP, "q288holder"):
            assert secret not in held[1], (role, page, secret)
        assert held == nobody, (role, page, hashlib.sha1(held[1].encode()).hexdigest())

    @pytest.mark.parametrize("page", PAGES)
    def test_a_limited_api_key_reads_the_same(self, client, world, page):
        key_id = _insert_api_key(world, "_q288_key", created_by=1, subnet_access=[1])
        with world.cursor() as cur:
            cur.execute(
                "UPDATE api_keys SET key_hash=%s WHERE id=%s", (hashlib.sha256(RAW_KEY.encode()).hexdigest(), key_id)
            )
        world.commit()
        headers = {"Authorization": f"Bearer {RAW_KEY}"}
        held = _page(client, page, G_MAC, G_HOST, headers)
        nobody = _page(client, page, U_MAC, U_HOST, headers)
        assert G_IP not in held[1] and held == nobody

    def test_a_limited_key_s_timeline_names_no_global_reservation(self, client, world):
        """The REST twin of the Timeline page: it handed a limited key the global reservation of a client whose lease the key may see."""
        with world.cursor() as cur:
            cur.execute(
                "INSERT INTO lease4 (address, hwaddr, valid_lifetime, expire, subnet_id, state, hostname) VALUES "
                "(INET_ATON(%s), UNHEX(%s), 3600, DATE_ADD(NOW(), INTERVAL 1 HOUR), 1, 0, 'q288lease')",
                (G_LEASE, G_HEX),
            )
        world.commit()
        key_id = _insert_api_key(world, "_q288_key", created_by=1, subnet_access=[1])
        with world.cursor() as cur:
            cur.execute(
                "UPDATE api_keys SET key_hash=%s WHERE id=%s", (hashlib.sha256(RAW_KEY.encode()).hexdigest(), key_id)
            )
        world.commit()
        r = client.get(f"/api/v1/timeline/{G_MAC}", headers={"Authorization": f"Bearer {RAW_KEY}"})
        assert r.status_code == 200 and r.get_json()["reservation"] is None
        assert G_IP not in r.get_data(as_text=True) and G_HOST not in r.get_data(as_text=True)

    def test_a_subnet_reservation_behind_a_global_one_is_still_shown(self, client, world):
        """`build_timeline` judged the first reservation only: with the global one dropped, a limited caller would have lost the one of its own subnet."""
        with world.cursor() as cur:
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
                "VALUES (UNHEX(%s), 0, 1, INET_ATON('10.99.0.151'), 'q288mine')",
                (G_HEX,),
            )
        world.commit()
        from jen.services.timeline import build_timeline

        result = build_timeline(mac=G_MAC, accessible_v4_ids={1}, with_v6=False)
        assert result["reservation"] and result["reservation"]["hostname"] == "q288mine"


class TestAnAccountWithEverySubnetSeesItAsBefore:
    @pytest.mark.parametrize(
        "page",
        ["/tools/explain?mac={mac}", "/client?q={mac}", "/client?q={host}", "/search?q={mac}"],
    )
    def test_a_superadmin(self, logged_in_client, world, page):
        r = logged_in_client.get(page.format(mac=G_MAC, host=G_HOST), follow_redirects=True)
        assert r.status_code == 200 and G_IP in r.get_data(as_text=True)

    @pytest.mark.parametrize("page", ["/tools/explain?mac={mac}", "/client?q={host}"])
    def test_an_admin_with_every_subnet(self, client, world, page):
        _account(client, world, "admin", None, "every")
        r = client.get(page.format(mac=G_MAC, host=G_HOST), follow_redirects=True)
        assert r.status_code == 200 and G_IP in r.get_data(as_text=True)


class TestTheEngineSaysWhatItDidNotRead:
    CLIENT = {"mac": G_MAC}
    ROW = {"subnet_id": 0, "identifier_type": 0, "identifier": "02880000000a", "ip": G_IP, "hostname": G_HOST}

    def _run(self, visible, rows, glob=True):
        from jen.services import dhcp_explain as x4

        cfg = {
            "reservations-global": glob,
            "subnet4": [{"id": 1, "subnet": "10.99.0.0/24", "pools": [{"pool": "10.99.0.10 - 10.99.0.20"}]}],
            "client-classes": [{"name": "stranger", "test": "member('UNKNOWN')"}],
        }
        return x4.explain(cfg, dict(self.CLIENT), subnet_id=1, reservations=rows, visible=visible)

    def test_a_limited_caller_gets_one_result_whether_a_global_reservation_holds_the_client(self):
        held = self._run({1}, [dict(self.ROW)])
        nobody = self._run({1}, [])
        assert held == nobody and G_IP not in str(held)
        step = next(s for s in held["steps"] if s["stage"] == "reservation")
        assert step["verdict"] == "undecided" and "which your account does not read" in step["detail"]
        assert "UNKNOWN." not in step["detail"]
        assert held["classes"][0]["matched"] is None
        assert held["summary"].endswith("A global reservation, which your account does not read, can change this.")

    def test_an_account_with_every_subnet_is_answered(self):
        result = self._run(None, [dict(self.ROW)])
        assert result["answer"]["ip"] == G_IP and "globals_hidden" not in result
        assert "does not read" not in str(result)

    def test_where_global_reservations_are_off_nothing_is_hedged(self):
        result = self._run({1}, [], glob=False)
        assert "globals_hidden" not in result and "does not read" not in str(result)
        assert result["classes"][0]["matched"] is True

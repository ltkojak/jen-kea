"""Q288 lane R, row LL: deleting an IPv4 subnet takes its id out of every store that would hand it to somebody who is given the next subnet with that id.

Q286 (JB) emptied the account and API key grants. The id stayed in `[subnets6]` as a v6 subnet's pair (an account given only the NEW 30 saw the old IPv6
subnet), in every alert channel's scope, and in `[oidc] subnet_map`, which gives it back at the next sign-on. The delete now clears the pair, takes the id out
of the scopes (an emptied one stays "no subnet", never NULL: every subnet) and names the SSO groups; it does not rewrite the map. The control is this file on
72b2d98f, where every class but the first cell of the first fails."""

import json

import pytest

from jen import extensions
from jen.services import kea_changeset as cs

GONE = 30
STAFF = {"name": "staff", "cidr": "10.30.0.0/24"}
ONE = {"name": "one", "cidr": "10.1.0.0/24"}


@pytest.fixture
def world(monkeypatch, mock_kea, db):
    monkeypatch.setattr(extensions, "SUBNET_MAP", {1: dict(ONE), GONE: dict(STAFF)})
    monkeypatch.setattr(
        extensions,
        "SUBNET6_MAP",
        {
            5: {"name": "STAFFSIX", "cidr": "2001:db8:5::/64", "paired_subnet4_id": GONE},
            6: {"name": "ONESIX", "cidr": "2001:db8:6::/64", "paired_subnet4_id": 1},
        },
    )
    written = {"v4": [], "v6": []}

    def write4(d):
        written["v4"].append(dict(d))
        monkeypatch.setattr(extensions, "SUBNET_MAP", dict(d))

    def write6(d):
        written["v6"].append(dict(d))
        monkeypatch.setattr(extensions, "SUBNET6_MAP", dict(d))

    monkeypatch.setattr("jen.config.write_subnets_config", write4)
    monkeypatch.setattr("jen.config.write_subnets6_config", write6)
    monkeypatch.setattr(cs, "apply_change", lambda *a, **k: cs.ChangeSetResult("ok", "ok", []))
    monkeypatch.setattr("jen.routes.subnets.__store.require_config_rows", lambda *a, **k: None, raising=False)
    monkeypatch.setattr(extensions, "OIDC_SUBNET_MAP", "staff:30;night:1,30;all:*;other:1")
    _clean(db)
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO users (username, password, role, subnet_access, auth_provider, external_id) "
            "VALUES ('q288ll', 'x', 'viewer', '[30]', 'oidc', 'sub-q288')"
        )
        for name, scope in (
            ("q288only", "[30]"),
            ("q288both", "[1, 30]"),
            ("q288every", None),
            ("q288torn", '"nonsense"'),  # a JSON column: damaged here means "JSON, but no list of ids"
        ):
            cur.execute(
                "INSERT INTO alert_channels (channel_type, channel_name, enabled, config, subnet_scope) VALUES ('webhook', %s, 1, '{}', %s)",
                (name, scope),
            )
    db.commit()
    yield written
    _clean(db)


def _clean(db):
    with db.cursor() as cur:
        cur.execute("DELETE FROM lease4 WHERE subnet_id=30")
        cur.execute("DELETE FROM hosts WHERE dhcp4_subnet_id=30")
        cur.execute("DELETE FROM users WHERE username='q288ll'")
        cur.execute("DELETE FROM alert_channels WHERE channel_name LIKE 'q288%%'")
    db.commit()


def _channels(db):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT channel_name, subnet_scope FROM alert_channels WHERE channel_name LIKE 'q288%%'")
        return {r["channel_name"]: r["subnet_scope"] for r in cur.fetchall()}


def _scope(value):
    return None if value is None else json.loads(value)


def _grant(db):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT subnet_access FROM users WHERE username='q288ll'")
        return json.loads(cur.fetchone()["subnet_access"])


def _delete(client):
    return client.post(f"/subnets/delete/{GONE}", follow_redirects=True)


def _audit(db):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT details FROM audit_log WHERE action='DELETE_SUBNET' ORDER BY id DESC LIMIT 1")
        row = cur.fetchone()
    return row["details"] if row else ""


class TestTheNewSubnetWithTheOldIdIsGivenToNobody:
    def test_the_pass_s_cell_delete_30_and_add_a_new_30(self, logged_in_client, world, db, monkeypatch):
        from jen.services import access, alerts

        assert access.subnet6_visible(5, {GONE}), (
            "the control: before the delete the grant of 30 shows the paired IPv6 subnet"
        )
        _delete(logged_in_client)
        assert GONE not in extensions.SUBNET_MAP and _grant(db) == []
        monkeypatch.setattr(
            extensions, "SUBNET_MAP", {**extensions.SUBNET_MAP, GONE: {"name": "guest", "cidr": "10.99.0.0/24"}}
        )
        assert not access.subnet6_visible(5, {GONE}), "an account given only the NEW 30 sees the old IPv6 subnet"
        assert access.subnet6_visible(6, {1}), "a pair of another subnet is kept"
        channel = {"subnet_scope": _channels(db)["q288only"]}
        assert not alerts.channel_allows_subnet(channel, GONE), (
            "a channel of the deleted subnet gets the new one's alerts"
        )

    def test_the_pairing_is_written_once_and_only_for_the_deleted_id(self, logged_in_client, world, db):
        _delete(logged_in_client)
        assert len(world["v6"]) == 1
        assert world["v6"][0][5]["paired_subnet4_id"] is None and world["v6"][0][6]["paired_subnet4_id"] == 1

    def test_the_scopes_lose_the_id_and_an_emptied_one_is_never_every_subnet(self, logged_in_client, world, db):
        from jen.services import alerts

        _delete(logged_in_client)
        after = _channels(db)
        assert {k: _scope(v) for k, v in after.items()} == {
            "q288only": [],
            "q288both": [1],
            "q288every": None,
            "q288torn": "nonsense",
        }
        assert after["q288only"] is not None and alerts.channel_scope({"subnet_scope": after["q288only"]}) == ()

    def test_the_operator_is_told_and_the_sso_map_is_not_rewritten(self, logged_in_client, world, db):
        page = _delete(logged_in_client).get_data(as_text=True)
        assert extensions.OIDC_SUBNET_MAP == "staff:30;night:1,30;all:*;other:1"
        for words in (
            "IPv6 subnet 5 was paired with subnet 30 and is no longer paired.",
            "Subnet 30 was taken out of the scope of 2 alert channels.",
            "1 channel now covers no subnet and sends no subnet alert",
            "The single sign-on subnet map still lists subnet 30 for night, staff",
        ):
            assert words in page, words
        note = _audit(db)
        for words in (
            "removed from 1 account or key grant",
            "removed from 2 alert channel scopes",
            "unpaired IPv6 subnet 5",
            "still listed by SSO group night, staff",
        ):
            assert words in note, (words, note)

    def test_nothing_is_said_where_nothing_held_the_id(self, logged_in_client, world, db, monkeypatch):
        monkeypatch.setattr(extensions, "SUBNET6_MAP", {})
        monkeypatch.setattr(extensions, "OIDC_SUBNET_MAP", "")
        with db.cursor() as cur:
            cur.execute("DELETE FROM users WHERE username='q288ll'")
            cur.execute("DELETE FROM alert_channels WHERE channel_name LIKE 'q288%%'")
        db.commit()
        page = _delete(logged_in_client).get_data(as_text=True)
        assert "paired" not in page and "sign-on" not in page and "alert channel" not in page
        assert world["v6"] == [] and _audit(db) == "name=staff"

    def test_a_record_that_cannot_be_saved_leaves_the_grants_and_the_scopes(
        self, logged_in_client, world, db, monkeypatch
    ):
        def refuse(d):
            raise ValueError("no")

        monkeypatch.setattr("jen.config.write_subnets_config", refuse)
        _delete(logged_in_client)
        assert _grant(db) == [GONE] and _scope(_channels(db)["q288only"]) == [GONE]
        # the pair is cleared first: it only narrows what an account sees, and the subnet is still listed so it can be deleted again
        assert GONE in extensions.SUBNET_MAP and extensions.SUBNET6_MAP[5]["paired_subnet4_id"] is None


class TestJensOwnRowsOfTheDeletedSubnet:
    """A device's last subnet, the events, the open DHCPv4 problems and the note of the old subnet were read by whoever held the new one with the id."""

    def test_they_name_no_subnet_after_the_delete(self, logged_in_client, world, db):
        with db.cursor() as cur:
            cur.execute("DELETE FROM devices WHERE mac='02:88:00:00:30:01'")
            cur.execute("DELETE FROM events WHERE mac='02:88:00:00:30:01'")
            cur.execute("DELETE FROM client_problems WHERE mac='02:88:00:00:30:01'")
            cur.execute("DELETE FROM subnet_notes WHERE subnet_id=30")
            cur.execute("INSERT INTO devices (mac, last_subnet_id, last_seen) VALUES ('02:88:00:00:30:01', 30, NOW())")
            cur.execute(
                "INSERT INTO events (kind, mac, subnet_id, detail) VALUES ('lease.new', '02:88:00:00:30:01', 30, '')"
            )
            for duid, key in ((None, ""), ("00030001028800003001", "00030001028800003001")):
                cur.execute(
                    "INSERT INTO client_problems (server_id, generation, kind, mac, duid, duid_key, ip, subnet_id, scope_key, first_seen, last_seen) "
                    "VALUES (1, 0, 'q288', '02:88:00:00:30:01', %s, %s, '', 30, 30, NOW(), NOW())",
                    (duid, key),
                )
            cur.execute("INSERT INTO subnet_notes (subnet_id, notes) VALUES (30, 'the old subnet')")
        db.commit()
        _delete(logged_in_client)
        db.commit()
        with db.cursor() as cur:
            cur.execute("SELECT last_subnet_id FROM devices WHERE mac='02:88:00:00:30:01'")
            assert cur.fetchone()["last_subnet_id"] is None
            cur.execute("SELECT subnet_id FROM events WHERE mac='02:88:00:00:30:01'")
            assert [r["subnet_id"] for r in cur.fetchall()] == [None]
            cur.execute("SELECT duid, subnet_id FROM client_problems WHERE mac='02:88:00:00:30:01'")
            assert [(r["duid"] is None, r["subnet_id"]) for r in cur.fetchall()] == [(False, 30)], (
                "an IPv6 subnet 30 is another one"
            )
            cur.execute("SELECT COUNT(*) AS c FROM subnet_notes WHERE subnet_id=30")
            assert cur.fetchone()["c"] == 0
            cur.execute("DELETE FROM devices WHERE mac='02:88:00:00:30:01'")
            cur.execute("DELETE FROM events WHERE mac='02:88:00:00:30:01'")
            cur.execute("DELETE FROM client_problems WHERE mac='02:88:00:00:30:01'")
        db.commit()


class TestTheHelpers:
    def test_the_map_is_read_as_the_sign_on_reads_it(self, monkeypatch):
        from jen.services import access

        monkeypatch.setattr(extensions, "OIDC_SUBNET_MAP", "a: 30 ; b:*;c:;d:nothing;e:31,30")
        assert access.sso_groups_listing(30) == ["a", "e"] and access.sso_groups_listing(29) == []

    def test_the_unpairing_does_not_change_the_map_it_was_given(self):
        from jen.services import access

        given = {
            5: {"name": "x", "cidr": "2001:db8::/64", "paired_subnet4_id": "30"},
            7: {"name": "y", "cidr": "2001:db8:7::/64"},
        }
        new, unpaired = access.subnets6_unpaired_from(given, 30)
        assert unpaired == [5] and new[5]["paired_subnet4_id"] is None and given[5]["paired_subnet4_id"] == "30"
        assert new[7] == given[7]


class TestTheSetupWizardsRemovalIsTheSameDelete:
    """The other way an IPv4 subnet leaves Jen's list: the setup wizard's "remove" tick on a subnet Kea no longer reports (R10, every store)."""

    def test_the_id_leaves_the_same_stores(self, world, db, monkeypatch):
        from jen.config import app_config
        from jen.services import setup_wizard

        saved = []
        monkeypatch.setattr(app_config, "write_subnets", lambda d: saved.append(dict(d)))
        told = []
        merged, error = setup_wizard.save_subnets({}, {GONE, 99}, told)
        assert error is None and GONE not in merged and saved == [merged]
        assert _grant(db) == [] and _scope(_channels(db)["q288only"]) == []
        assert world["v6"][0][5]["paired_subnet4_id"] is None
        assert any("sign-on" in text for _, text in told)

    def test_a_name_that_is_refused_leaves_the_grants(self, world, db, monkeypatch):
        from jen.config import app_config
        from jen.services import setup_wizard

        def refuse(d):
            raise ValueError("bad name")

        monkeypatch.setattr(app_config, "write_subnets", refuse)
        _, error = setup_wizard.save_subnets({1: {"name": "a, b", "cidr": "10.1.0.0/24"}}, {GONE})
        assert error == "bad name" and _grant(db) == [GONE] and _scope(_channels(db)["q288only"]) == [GONE]

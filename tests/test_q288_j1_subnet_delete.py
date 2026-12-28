"""
tests/test_q288_j1_subnet_delete.py
───────────────────────────────────
(Q288, row LL, the join) Deleting an IPv4 subnet deletes its note with it (the maintainer's decision): the delete's confirmation says so when the
subnet has a note, and only then. A delete Kea refuses removes nothing of Jen's.
"""

# the `world` fixture is imported from lane R's file and named by the tests, which is what F811 flags
# ruff: noqa: F811

import pytest

from jen import extensions
from jen.services import kea_changeset as cs
from tests.test_q288_r_ll import _channels, _delete, _grant, _scope, world  # noqa: F401

SENTENCE = "Jen's note for this subnet is deleted with it."


def _note(db, notes, color=None):
    with db.cursor() as cur:
        cur.execute("DELETE FROM subnet_notes WHERE subnet_id=1")
        if notes is not None or color is not None:
            cur.execute("INSERT INTO subnet_notes (subnet_id, notes, badge_color) VALUES (1, %s, %s)", (notes, color))
    db.commit()


@pytest.fixture
def clean_note(db):
    yield
    _note(db, None)


class TestTheConfirmationSaysWhatGoesWithTheSubnet:
    def _confirmation(self, client):
        page = client.get("/subnets/edit/1").get_data(as_text=True)
        start = page.index('action="/subnets/delete/1"')
        return page[start : page.index("data-confirm-label", start)]

    def test_LL_a_subnet_with_a_note_says_the_note_goes_too(self, logged_in_client, mock_kea, db, clean_note):
        _note(db, "core switch is in the loft")
        assert f"This cannot be undone. {SENTENCE}" in self._confirmation(logged_in_client)

    @pytest.mark.parametrize("notes,color", [(None, None), ("", None), (None, "green")])
    def test_LL_a_subnet_with_no_note_does_not(self, logged_in_client, mock_kea, db, clean_note, notes, color):
        """A row that holds only a badge color is no note."""
        _note(db, notes, color)
        confirmation = self._confirmation(logged_in_client)
        assert "This cannot be undone." in confirmation and "note" not in confirmation.lower()


class TestADeleteKeaRefusesRemovesNothing:
    @pytest.mark.parametrize("status", cs.NOT_APPLIED)
    def test_LL_the_note_and_the_rows_stay(self, logged_in_client, world, db, monkeypatch, status):
        """Jen's rows go only after Kea took the delete. Control: with the route's `NOT_APPLIED` return taken out, all three cases fail."""
        monkeypatch.setattr(
            cs, "apply_change", lambda *a, **k: cs.ChangeSetResult(status, "refused", [("error", "Kea said no")])
        )
        with db.cursor() as cur:
            cur.execute("DELETE FROM subnet_notes WHERE subnet_id=30")
            cur.execute("DELETE FROM devices WHERE mac='02:88:00:00:30:02'")
            cur.execute("DELETE FROM events WHERE mac='02:88:00:00:30:02'")
            cur.execute("DELETE FROM client_problems WHERE mac='02:88:00:00:30:02'")
            cur.execute("INSERT INTO subnet_notes (subnet_id, notes) VALUES (30, 'still in use')")
            cur.execute("INSERT INTO devices (mac, last_subnet_id, last_seen) VALUES ('02:88:00:00:30:02', 30, NOW())")
            cur.execute(
                "INSERT INTO events (kind, mac, subnet_id, detail) VALUES ('lease.new', '02:88:00:00:30:02', 30, '')"
            )
            cur.execute(
                "INSERT INTO client_problems (server_id, generation, kind, mac, duid, duid_key, ip, subnet_id, scope_key, first_seen, last_seen) "
                "VALUES (1, 0, 'q288', '02:88:00:00:30:02', NULL, '', '', 30, 30, NOW(), NOW())"
            )
        db.commit()
        try:
            _delete(logged_in_client)
            db.commit()
            with db.cursor() as cur:
                cur.execute("SELECT notes FROM subnet_notes WHERE subnet_id=30")
                assert [r["notes"] for r in cur.fetchall()] == ["still in use"]
                cur.execute("SELECT last_subnet_id FROM devices WHERE mac='02:88:00:00:30:02'")
                assert cur.fetchone()["last_subnet_id"] == 30
                cur.execute("SELECT subnet_id FROM events WHERE mac='02:88:00:00:30:02'")
                assert [r["subnet_id"] for r in cur.fetchall()] == [30]
                cur.execute("SELECT COUNT(*) AS c FROM client_problems WHERE mac='02:88:00:00:30:02'")
                assert cur.fetchone()["c"] == 1
            assert _grant(db) == [30] and _scope(_channels(db)["q288only"]) == [30]
            assert 30 in extensions.SUBNET_MAP and not world["v4"] and not world["v6"]
        finally:
            with db.cursor() as cur:
                cur.execute("DELETE FROM subnet_notes WHERE subnet_id=30")
                cur.execute("DELETE FROM devices WHERE mac='02:88:00:00:30:02'")
                cur.execute("DELETE FROM events WHERE mac='02:88:00:00:30:02'")
                cur.execute("DELETE FROM client_problems WHERE mac='02:88:00:00:30:02'")
            db.commit()

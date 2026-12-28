# ruff: noqa: F811 - the fixtures are imported from lane R's tests and asked for by name
"""Q288, the join of lanes C and R (row LL): an IPv6 subnet add that was not proved leaves an entry on Jen's owed list (`jen_list_owed`) with the IPv4 subnet
it was to be paired with, and a later settlement writes that entry into `[subnets6]` (`kea_changeset._write_owed_list`). Deleting the IPv4 subnet in between
unpaired `[subnets6]` but not the owed entry, so the settlement put the pair back, and the next subnet with the id would have been given the IPv6 subnet.
The delete now clears the pair in the owed list too (`access.forget_subnet4`). The control is this file on the merged tip before the fix."""

import pytest

from jen import extensions
from jen.services import kea_changeset as cs
from tests.test_q288_r_ll import GONE, _delete, world  # noqa: F401

SERVER = {"id": 1, "name": "kea-a", "ssh_host": "kea-a.test"}
BLOCK = {"id": 9, "subnet": "2001:db8:9::/64"}


@pytest.fixture
def owed(app, world, db, monkeypatch):
    """The owed entry as `apply_change` writes it for an IPv6 add that ended `rollback_failed`, through the real settings row."""
    monkeypatch.setattr(extensions, "KEA_SERVERS", [dict(SERVER)])

    def clean():
        with db.cursor() as cur:
            cur.execute("DELETE FROM settings WHERE setting_key=%s", (cs.OWED_KEY,))
        db.commit()

    def note(paired, sid=9):
        result = cs.ChangeSetResult("rollback_failed", "rollback_failed", [])
        result.added = dict(BLOCK, id=sid, subnet=f"2001:db8:{sid}::/64")
        with app.test_request_context(
            "/subnets/add6", method="POST", data={"name": f"LAB{sid}", "paired_v4_id": str(paired)}
        ):
            cs._note_owed(result, "dhcp6")
        assert cs.owed_here(6, sid)

    clean()
    yield note
    clean()


def _settle(*ids):
    cfg = {"Dhcp6": {"subnet6": [{"id": i, "subnet": f"2001:db8:{i}::/64"} for i in ids]}}
    cs.settled(dict(SERVER), "dhcp6", cfg)


class TestASettlementAfterTheIPv4SubnetWasDeleted:
    def test_LL_the_settlement_writes_no_pair_to_the_deleted_id(self, logged_in_client, owed):
        from jen.services import access

        owed(GONE)
        _delete(logged_in_client)
        assert GONE not in extensions.SUBNET_MAP
        _settle(9)
        entry = extensions.SUBNET6_MAP[9]
        assert entry["name"] == "LAB9" and entry["paired_subnet4_id"] is None, entry
        assert not access.subnet6_visible(9, {GONE}), "an account given only the NEW 30 sees the IPv6 subnet"

    def test_LL_a_pair_with_another_subnet_is_kept(self, logged_in_client, owed):
        owed(GONE, sid=9)
        owed(1, sid=11)
        _delete(logged_in_client)
        _settle(9, 11)
        assert extensions.SUBNET6_MAP[9]["paired_subnet4_id"] is None
        assert extensions.SUBNET6_MAP[11]["paired_subnet4_id"] == 1

    def test_LL_with_no_delete_the_pair_is_written(self, logged_in_client, owed):
        """The other half: nothing about the settlement itself changed."""
        owed(GONE)
        _settle(9)
        assert extensions.SUBNET6_MAP[9]["paired_subnet4_id"] == GONE

"""
tests/test_q280_rule.py
────────────────────────
(Q280) An IPv6 subnet's own access scope, the pure half (`--noconftest`, no database): the rule `access.subnet6_visible` states, the value
`CallerSubnets` that carries an account's own IPv6 ids to the Flask-free services, the readers of a stored list, and the form parser.

The rule: an IPv6 subnet is visible to a caller who has every subnet; OR whose IPv4 list holds the IPv4 subnet it is paired with; OR whose own
IPv6 list holds its id. NULL or `[]` is none; subnet 0 is never given by id; a stored value that cannot be read is none.

The topology is `tests/test_ipv6_access.py`'s: v6 10 paired 1, v6 3 paired 2, v6 2 paired 3, v6 1 and v6 5 unpaired.
"""

import pytest

from jen import extensions
from jen.services import access, client_subject
from jen.services import scope6_form as form
from jen.services.api_auth import key_subnet6_ids

V4 = {
    1: {"name": "LAN-A", "cidr": "192.168.1.0/24"},
    2: {"name": "LAN-B", "cidr": "192.168.2.0/24"},
    3: {"name": "LAN-C", "cidr": "192.168.3.0/24"},
}
V6 = {
    10: {"name": "V6-10", "cidr": "2001:db8:a10::/64", "paired_subnet4_id": 1},
    3: {"name": "V6-3", "cidr": "2001:db8:a3::/64", "paired_subnet4_id": 2},
    2: {"name": "V6-2", "cidr": "2001:db8:a2::/64", "paired_subnet4_id": 3},
    1: {"name": "V6-1", "cidr": "2001:db8:a1::/64", "paired_subnet4_id": None},
    5: {"name": "V6-5", "cidr": "2001:db8:a5::/64", "paired_subnet4_id": None},
}


@pytest.fixture(autouse=True)
def topology(monkeypatch):
    monkeypatch.setattr(extensions, "SUBNET_MAP", dict(V4))
    monkeypatch.setattr(extensions, "SUBNET6_MAP", {k: dict(v) for k, v in V6.items()})


def seen(v4, own6=None, **kw):
    return {sid for sid in V6 if access.subnet6_visible(sid, v4, own6_ids=own6, **kw)}


class TestTheRule:
    def test_the_pair_alone_is_what_it_was(self):
        assert seen([1, 2]) == {10, 3}
        assert seen([1, 2], None) == {10, 3}
        assert seen([1, 2], []) == {10, 3}

    def test_an_own_id_adds_that_subnet_and_nothing_else(self):
        assert seen([1, 2], [5]) == {10, 3, 5}
        assert seen([1, 2], [2]) == {10, 3, 2}  # paired with the IPv4 subnet 3, which the caller has not
        assert seen([], [1]) == {1}  # the IPv6 subnet NAMED 1, not the one paired with the IPv4 subnet 1 (that is 10)

    def test_the_two_numberings_are_never_read_as_each_other(self):
        assert seen([1], []) == {10}
        assert seen([], [1]) == {1}
        assert seen([1], [1]) == {10, 1}

    def test_subnet_zero_and_a_subnet_that_is_not_in_the_map_are_never_given_by_id(self):
        assert seen([1, 2], [0]) == {10, 3}
        assert seen([1, 2], [999]) == {10, 3}
        assert access.subnet6_visible(0, [1, 2], own6_ids=[0]) is False
        assert access.subnet6_visible(0, [], all_subnets=True) is False

    def test_a_caller_with_every_subnet_sees_every_subnet_whatever_the_list_says(self):
        assert seen([], [], all_subnets=True) == set(V6)

    def test_ids_are_read_as_whole_numbers_and_junk_is_skipped(self):
        assert seen([], ["5", 2.0, "x", None]) == {5, 2}


class TestABoolIsNoSubnetId:
    """`True` is `1` to `int()`: it must never be subnet 1, in the IPv4 list, the own IPv6 list or the id asked about."""

    def test_a_bool_in_the_ipv4_list_opens_no_pair(self, monkeypatch):
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "V6-1", "cidr": "fd00::/64", "paired_subnet4_id": 1}}
        )
        assert access.subnet6_visible(1, [True]) is False
        assert access.subnet6_visible(1, [1]) is True  # the control: the number does

    def test_a_bool_in_the_own_list_is_no_id(self):
        assert access.subnet6_visible(1, [], own6_ids=[True]) is False
        assert access.subnet6_visible(1, [], own6_ids=[1]) is True

    def test_a_bool_is_no_subnet_to_ask_about(self):
        assert access.subnet6_visible(True, [1], own6_ids=[1]) is False

    def test_a_caller_subnets_value_made_of_bools_is_empty(self):
        value = access.CallerSubnets.of([True], [True])
        assert value == frozenset() and value.own6 == frozenset()


class TestACallerSubnetsValueCarriesTheOwnList:
    def test_the_value_is_a_set_of_v4_ids_with_own6(self):
        value = access.CallerSubnets.of([1, "2", "x"], ["5", 7, None])
        assert value == frozenset({1, 2}) and value.own6 == frozenset({5, 7})
        assert seen(value) == {10, 3, 5}

    def test_a_copy_drops_it_and_the_answer_falls_back_to_the_pair_rule(self):
        value = access.CallerSubnets.of([1, 2], [5])
        assert seen(set(value)) == {10, 3} and seen(frozenset(value)) == {10, 3}

    def test_an_explicit_list_wins_over_the_carried_one(self):
        value = access.CallerSubnets.of([1, 2], [5])
        assert seen(value, [2]) == {10, 3, 2}
        assert seen(value, []) == {10, 3}

    def test_the_empty_value_is_none_not_everything(self):
        assert seen(access.CallerSubnets.of([], [])) == set()


class TestTheReadersOfAStoredList:
    @pytest.mark.parametrize(
        "stored", [None, "[]", [], '"abc"', "abc", 5, "5", '[1, "x"]', [1, "x"], "[true]", [True], '{"1": 2}', "{}"]
    )
    def test_a_key_reads_none_for_null_empty_and_every_value_that_cannot_be_read(self, stored):
        assert key_subnet6_ids({"subnet6_access": stored}) == set()

    def test_a_key_reads_a_list_of_whole_numbers(self):
        assert key_subnet6_ids({"subnet6_access": "[5, 2]"}) == {5, 2}
        assert key_subnet6_ids({"subnet6_access": [5, 2]}) == {5, 2}
        assert key_subnet6_ids(None) == set() and key_subnet6_ids({}) == set()

    @pytest.mark.parametrize("stored", [None, "[]", '"abc"', 5, '[1, "x"]', "[true]"])
    def test_an_account_reads_the_same(self, stored):
        from jen.models.user import User

        user = User(1, "u", "viewer", None, "[1]", False, stored)
        assert user.subnet6_access_list == [] and user.all_subnets is False

    def test_an_account_with_a_list_reads_it_and_never_gains_every_subnet(self):
        from jen.models.user import User

        user = User(1, "u", "viewer", None, "[1]", False, "[5, 7]")
        assert user.subnet6_access_list == [5, 7] and user.all_subnets is False
        assert (
            User(1, "u", "viewer", None, None, False, "[5]").all_subnets is True
        )  # every subnet is the IPv4 column's NULL alone


class TestAuthorizeKeepsTheOwnList:
    """`client_subject.authorize` judged a v6 lease on its own subnet through `ids = {int(i) ...}`, a copy: the own list the route handed over was gone."""

    def _subject(self):
        return client_subject.ClientSubject(
            kind="mac",
            leases6=[{"subnet_id": s, "address": f"2001:db8:a{s}::5"} for s in V6],
            reservations6=[{"subnet_id": s, "hostname": f"h{s}"} for s in V6],
        )

    def _kept(self, ids):
        view = client_subject.authorize(self._subject(), rule="per_object", accessible_ids=ids)
        return {a["subnet_id"] for a in view.leases6}, {h["subnet_id"] for h in view.reservations6}

    def test_the_own_list_keeps_what_the_pair_would_not(self):
        leases, reservations = self._kept(access.CallerSubnets.of([1, 2], [5, 2]))
        assert leases == reservations == {10, 3, 5, 2}

    def test_a_plain_set_is_the_pair_rule_alone(self):
        leases, reservations = self._kept({1, 2})
        assert leases == reservations == {10, 3}

    def test_the_ids_helper_keeps_the_type(self):
        kept = client_subject._ids_as_given(access.CallerSubnets.of([1], [5]))
        assert kept.own6 == frozenset({5}) and kept == frozenset({1})
        assert client_subject._ids_as_given({1, 2}).own6 == frozenset()


class TestTheFormParser:
    ALLOWED = {5: {}, 10: {}}

    def test_nothing_ticked_is_none(self):
        assert form.read([], self.ALLOWED) == (True, None)
        assert form.read(None, self.ALLOWED) == (True, None)
        assert form.read([""], self.ALLOWED) == (True, None)

    def test_a_list_is_sorted_and_each_id_once(self):
        assert form.read(["10", "5", "5"], self.ALLOWED) == (True, "[5, 10]")

    @pytest.mark.parametrize("bad", [["0"], ["7"], ["x"], ["5", "7"], ["-5"], ["5.0"], ["all"], ["5", "all"]])
    def test_an_id_that_is_not_an_allowed_subnet_refuses_the_whole_list(self, bad):
        assert form.read(bad, self.ALLOWED) == (False, form.NOT_KNOWN)

    def test_the_key_sentence_is_its_own(self):
        assert form.read(["7"], self.ALLOWED, form.NOT_YOURS) == (False, form.NOT_YOURS)

    def test_the_choices_say_what_each_subnet_is_paired_with(self, monkeypatch):
        # (Q281) a pair is named for a caller who may see it; this caller sees every subnet
        import types

        monkeypatch.setattr(
            "flask_login.utils._get_user", lambda: types.SimpleNamespace(can_access_subnet=lambda _sid: True)
        )
        got = {c["id"]: c["paired"] for c in form.choices(extensions.SUBNET6_MAP)}
        assert got == {10: "LAN-A", 3: "LAN-B", 2: "LAN-C", 1: None, 5: None}
        assert [c["id"] for c in form.choices(extensions.SUBNET6_MAP)] == [1, 2, 3, 5, 10]

    def test_the_choices_name_no_pair_the_caller_may_not_see_and_none_with_no_caller(self, monkeypatch):
        import types

        hidden = "an IPv4 subnet you do not have"
        monkeypatch.setattr("flask_login.utils._get_user", lambda: None)
        assert {c["id"]: c["paired"] for c in form.choices(extensions.SUBNET6_MAP)} == {
            10: hidden,
            3: hidden,
            2: hidden,
            1: None,
            5: None,
        }
        only_one = types.SimpleNamespace(can_access_subnet=lambda sid: sid == 1)
        monkeypatch.setattr("flask_login.utils._get_user", lambda: only_one)
        got = {c["id"]: c["paired"] for c in form.choices(extensions.SUBNET6_MAP)}
        assert got[10] == "LAN-A" and got[3] == hidden and got[2] == hidden

    def test_a_pairing_to_a_subnet_jen_does_not_list_reads_as_not_paired(self, monkeypatch):
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {9: {"name": "ghost", "cidr": "fd00::/64", "paired_subnet4_id": 99}}
        )
        assert form.choices(extensions.SUBNET6_MAP)[0]["paired"] is None

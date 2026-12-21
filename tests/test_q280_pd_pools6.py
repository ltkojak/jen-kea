"""
tests/test_q280_pd_pools6.py
────────────────────────────
Q280 (lane P): the prefix delegation rows of an IPv6 subnet's page, checked before Kea is asked (`jen/services/pd_pools6.py`). Pure: no database,
no Kea, no Flask (`py -m pytest --noconftest tests/test_q280_pd_pools6.py`).
"""

import pytest
from werkzeug.datastructures import MultiDict

from jen.services import pd_pools6 as pd


def _row(prefix="2001:db8:8000::", prefix_len="48", delegated_len="56", excluded_prefix="", excluded_len=""):
    return {
        "prefix": prefix,
        "prefix_len": prefix_len,
        "delegated_len": delegated_len,
        "excluded_prefix": excluded_prefix,
        "excluded_len": excluded_len,
    }


class TestRowsFromForm:
    def test_columns_become_rows_and_an_empty_row_is_not_a_row(self):
        form = MultiDict(
            [
                ("pd_prefix", "2001:db8:8000::"),
                ("pd_prefix", ""),
                ("pd_prefix", "2001:db8:9000::"),
                ("pd_prefix_len", "48"),
                ("pd_prefix_len", ""),
                ("pd_prefix_len", "48"),
                ("pd_delegated_len", "56"),
                ("pd_delegated_len", ""),
                ("pd_delegated_len", "56"),
            ]
        )
        rows = pd.rows_from_form(form)
        assert [r["prefix"] for r in rows] == ["2001:db8:8000::", "2001:db8:9000::"]
        assert rows[0]["excluded_prefix"] == ""

    def test_no_field_is_no_rows(self):
        assert pd.rows_from_form(MultiDict()) == []


class TestValidate:
    def test_a_good_row_is_the_entry_set_pd_pools6_takes(self):
        assert pd.validate([_row()]) == (
            [{"prefix": "2001:db8:8000::", "prefix-len": 48, "delegated-len": 56}],
            None,
        )

    def test_the_prefix_is_written_as_the_compressed_address(self):
        pools, why = pd.validate([_row(prefix="2001:0DB8:8000:0000::")])
        assert why is None and pools[0]["prefix"] == "2001:db8:8000::"

    def test_an_excluded_prefix_is_kept(self):
        pools, why = pd.validate([_row(excluded_prefix="2001:db8:8000:0:0:0:0:0", excluded_len="64")])
        assert why is None
        assert pools[0]["excluded-prefix"] == "2001:db8:8000::" and pools[0]["excluded-prefix-len"] == 64

    @pytest.mark.parametrize(
        "row, fragment",
        [
            (_row(prefix=""), "the prefix is required"),
            (_row(prefix="not-an-address"), "not an IPv6 network address"),
            (_row(prefix="2001:db8:8000::1"), "not an IPv6 network address"),
            (_row(prefix_len=""), "prefix length must be a whole number"),
            (_row(prefix_len="0"), "prefix length must be a whole number"),
            (_row(prefix_len="129"), "prefix length must be a whole number"),
            (_row(prefix_len="4x"), "prefix length must be a whole number"),
            (_row(delegated_len=""), "delegated length must be a whole number"),
            (_row(delegated_len="129"), "delegated length must be a whole number"),
            (_row(delegated_len="40"), "cannot be shorter than the prefix length"),
            (_row(excluded_prefix="2001:db8:8000::"), "needs both"),
            (_row(excluded_len="64"), "needs both"),
            (_row(excluded_prefix="2001:db8:8000::", excluded_len="56"), "must be longer than the delegated length"),
            (
                _row(excluded_prefix="2001:db8:8000::", excluded_len="x"),
                "excluded prefix length must be a whole number",
            ),
            (_row(excluded_prefix="2001:db8:8000::1", excluded_len="64"), "not an IPv6 network address"),
            (_row(excluded_prefix="2001:db8:9000::", excluded_len="64"), "is not inside the first delegated prefix"),
        ],
    )
    def test_each_refusal_has_its_sentence(self, row, fragment):
        pools, why = pd.validate([row])
        assert pools is None
        assert fragment in why and why.startswith("Prefix delegation pool 1:")

    def test_equal_lengths_are_one_prefix(self):
        pools, why = pd.validate([_row(prefix_len="56", delegated_len="56", prefix="2001:db8:8000::")])
        assert why is None and pools[0]["delegated-len"] == 56

    def test_a_delegated_length_of_128_is_allowed(self):
        assert pd.validate([_row(delegated_len="128")])[1] is None

    def test_two_overlapping_pools_are_refused_and_named(self):
        pools, why = pd.validate([_row(), _row(prefix="2001:db8:8000:1::", prefix_len="64", delegated_len="64")])
        assert pools is None
        assert "pool 2" in why and "overlaps prefix delegation pool 1" in why

    def test_two_separate_pools_are_fine(self):
        pools, why = pd.validate([_row(), _row(prefix="2001:db8:9000::")])
        assert why is None and len(pools) == 2

    def test_at_most_a_hundred_rows(self):
        rows = [_row(prefix=f"2001:db8:{i:x}::", prefix_len="48", delegated_len="56") for i in range(1, 102)]
        assert pd.validate(rows[:100])[1] is None
        pools, why = pd.validate(rows)
        assert pools is None and "at most 100" in why

    def test_no_rows_is_an_empty_list_not_a_refusal(self):
        assert pd.validate([]) == ([], None)

    @pytest.mark.parametrize("prefix", ["2001:db8:8000:100::", "2001:db8:8000:ff00::"])
    def test_an_excluded_prefix_outside_the_first_delegated_prefix_is_refused(self, prefix):
        # (Q281, DL) real Kea 3.0.5, 3.2.1 and 3.3.4 refuse these ("must have the same common prefix part of 56 as the delegated prefix"): inside the
        # pool (a /48) but outside its first /56
        pools, why = pd.validate([_row(excluded_prefix=prefix, excluded_len="64")])
        assert pools is None
        assert "is not inside the first delegated prefix 2001:db8:8000::/56 of the pool 2001:db8:8000::/48" in why

    def test_an_excluded_prefix_inside_the_first_delegated_prefix_is_accepted(self):
        pools, why = pd.validate([_row(excluded_prefix="2001:db8:8000::", excluded_len="64")])
        assert why is None and pools[0]["excluded-prefix"] == "2001:db8:8000::"
        pools, why = pd.validate([_row(excluded_prefix="2001:db8:8000:ff::", excluded_len="64")])
        assert why is None, "the last /64 of the first /56 is inside it"

    @pytest.mark.parametrize(
        "row",
        [
            _row(prefix="fe80::%eth0", prefix_len="64", delegated_len="64"),
            _row(excluded_prefix="2001:db8:8000::%eth0", excluded_len="64"),
        ],
    )
    def test_a_zone_id_is_refused_in_a_prefix_and_an_excluded_prefix(self, row):
        # (Q281, DL) `ipaddress` keeps `%eth0`; Kea reads `fe80::`: the file, Jen's record and the daemon would spell it three ways
        pools, why = pd.validate([row])
        assert pools is None and "is not an IPv6 network address" in why

    @pytest.mark.parametrize("text", ["+48", "4_8", "\uff14\uff18", "\u0664\u0668", "-48", "48.0", "0x30"])
    def test_a_length_that_int_would_read_but_is_not_ascii_digits_is_refused(self, text):
        # (Q281, M56) `int("+48")`, `int("4_8")` and `int("\uff14\uff18")` are 48 in Python: a length is ASCII digits only
        for field in ("prefix_len", "delegated_len"):
            pools, why = pd.validate([_row(**{field: text})])
            assert pools is None and "must be a whole number" in why, (field, text)
        pools, why = pd.validate([_row(excluded_prefix="2001:db8:8000::", excluded_len=text)])
        assert pools is None and "excluded prefix length must be a whole number" in why


class TestRowsOfAndSame:
    ENTRY = {"prefix": "2001:db8:8000::", "prefix-len": 48, "delegated-len": 56, "pool-id": 3}

    def test_rows_of_shows_the_identity_and_the_excluded_prefix(self):
        rows = pd.rows_of([{**self.ENTRY, "excluded-prefix": "2001:db8:8000:0:1::", "excluded-prefix-len": 64}])
        assert rows == [_row(excluded_prefix="2001:db8:8000:0:1::", excluded_len="64")]

    def test_an_entry_without_the_identity_is_skipped_and_counted(self):
        entries = [self.ENTRY, {"prefix": "2001:db8:9000::"}, "junk"]
        assert len(pd.rows_of(entries)) == 1
        assert pd.skipped(entries) == 2

    def test_a_missing_list_has_nothing_skipped(self):
        assert pd.rows_of(None) == [] and pd.skipped(None) == 0

    def test_same_compares_the_prefix_as_an_address(self):
        a = [{"prefix": "2001:DB8:8000::", "prefix-len": 48, "delegated-len": 56}]
        b = [{"prefix": "2001:db8:8000:0::", "prefix-len": 48, "delegated-len": 56, "pool-id": 9}]
        assert pd.same(a, b)
        assert not pd.same(a, [{**b[0], "delegated-len": 60}])
        assert not pd.same(a, [])

    def test_describe(self):
        assert pd.describe([]) == "(none)"
        assert (
            pd.describe(
                [
                    {
                        "prefix": "2001:db8:8000::",
                        "prefix-len": 48,
                        "delegated-len": 56,
                        "excluded-prefix": "2001:db8:8000::",
                        "excluded-prefix-len": 64,
                    }
                ]
            )
            == "2001:db8:8000::/48 to /56 excluding 2001:db8:8000::/64"
        )

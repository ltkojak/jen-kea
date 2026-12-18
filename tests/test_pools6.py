"""
tests/test_pools6.py
────────────────────
Q278 - `jen/services/pools6.py`: the size of an IPv6 address pool and of a prefix-delegation pool, which of them is finite, and which
leases consume them. Pure: `py -m pytest --noconftest tests/test_pools6.py`.
"""

import ipaddress

import pytest

from jen.services import pools6
from jen.services.pools6 import FINITE_MAX, Capacity6


def _i(text):
    return int(ipaddress.IPv6Address(text))


class TestAnAddressPool:
    @pytest.mark.parametrize(
        "text, size",
        [
            ("2001:db8:1::100 - 2001:db8:1::1ff", 256),
            ("2001:db8:1::100-2001:db8:1::1ff", 256),
            ("  2001:db8:1::100 -2001:db8:1::1ff ", 256),
            ("2001:DB8:1::100 - 2001:db8:1::1FF", 256),
            ("2001:db8:1::5 - 2001:db8:1::5", 1),
            ("2001:db8:2::/112", 65536),
            ("2001:db8:2::/128", 1),
            ("2001:db8:3::/64", 2**64),
            ("2001:db8:3::7/64", 2**64),  # host bits in a prefix are dropped, as Kea drops them
        ],
    )
    def test_its_size(self, text, size):
        first, last = pools6.parse_pool6(text)
        assert last - first + 1 == size
        assert pools6.address_pool_size([{"pool": text}]) == size

    @pytest.mark.parametrize(
        "text",
        [
            "",
            None,
            "nonsense",
            "2001:db8:1::1ff - 2001:db8:1::100",  # reversed
            "2001:db8:1::100 - ",
            "192.0.2.1 - 192.0.2.9",
            "2001:db8:1::100",  # a bare address is no pool
            "2001:db8::/129",
            "fe80::1%eth0 - fe80::9%eth0",
        ],
    )
    def test_what_cannot_be_read_is_none(self, text):
        assert pools6.parse_pool6(text) is None

    def test_two_pools_add_and_overlapping_ones_are_counted_once(self):
        pools = [{"pool": "2001:db8:1::100 - 2001:db8:1::1ff"}, {"pool": "2001:db8:1::300 - 2001:db8:1::3ff"}]
        assert pools6.address_pool_size(pools) == 512
        overlapping = [{"pool": "2001:db8:1::100 - 2001:db8:1::1ff"}, {"pool": "2001:db8:1::180 - 2001:db8:1::27f"}]
        assert pools6.address_pool_size(overlapping) == 0x27F - 0x100 + 1
        touching = [{"pool": "2001:db8:1::100 - 2001:db8:1::1ff"}, "2001:db8:1::200 - 2001:db8:1::2ff"]
        assert pools6.address_ranges(touching) == [(_i("2001:db8:1::100"), _i("2001:db8:1::2ff"))]

    @pytest.mark.parametrize("pools", [None, [], "2001:db8::/112", {"pool": "2001:db8::/112"}, [None, 7, {}]])
    def test_a_list_that_is_no_list_of_pools_has_no_size(self, pools):
        assert pools6.address_pool_size(pools) == 0


class TestAPrefixDelegationPool:
    @pytest.mark.parametrize(
        "prefix_len, delegated_len, size",
        [(48, 56, 256), (48, 64, 65536), (56, 56, 1), (32, 64, 2**32), (48, 49, 2), (127, 128, 2)],
    )
    def test_its_size_is_two_to_the_difference_of_the_lengths(self, prefix_len, delegated_len, size):
        pool = {"prefix": "2001:db8:8::", "prefix-len": prefix_len, "delegated-len": delegated_len}
        assert pools6.pd_pool_size(pool) == size

    def test_an_excluded_prefix_does_not_make_it_smaller(self):
        pool = {
            "prefix": "2001:db8:9::",
            "prefix-len": 48,
            "delegated-len": 56,
            "excluded-prefix": "2001:db8:9:ff::",
            "excluded-prefix-len": 64,
        }
        assert pools6.pd_pool_size(pool) == 256

    @pytest.mark.parametrize(
        "pool",
        [
            None,
            "2001:db8:8::/48",
            {},
            {"prefix": "2001:db8:8::", "prefix-len": 56, "delegated-len": 48},  # delegated shorter than the pool
            {"prefix": "2001:db8:8::", "prefix-len": 48},
            {"prefix": "2001:db8:8::", "prefix-len": "48", "delegated-len": 56},
            {"prefix": "2001:db8:8::", "prefix-len": True, "delegated-len": 56},
            {"prefix": "2001:db8:8::", "prefix-len": 48, "delegated-len": 129},
            {"prefix": "2001:db8:8::", "prefix-len": 0, "delegated-len": 56},
            {"prefix": "nonsense", "prefix-len": 48, "delegated-len": 56},
            {"prefix": "192.0.2.0", "prefix-len": 24, "delegated-len": 28},
        ],
    )
    def test_what_cannot_be_read_is_none(self, pool):
        assert pools6.pd_pool_size(pool) is None


class TestWhatIsFinite:
    def test_the_bound_is_two_to_the_twentieth(self):
        assert FINITE_MAX == 2**20

    @pytest.mark.parametrize(
        "pool, na",
        [
            ("2001:db8::/108", 2**20),  # exactly the bound: finite
            ("2001:db8::/107", None),  # one bit more: counts, no percentage
            ("2001:db8::/64", None),
            ("2001:db8::10 - 2001:db8::1f", 16),
        ],
    )
    def test_an_address_capacity(self, pool, na):
        found = pools6.capacity6({"id": 1, "pools": [{"pool": pool}]})
        assert found.na == na and found.pd is None and found.pd_total == 0
        assert found.na_total == pools6.address_pool_size([pool])

    def test_a_small_pool_beside_a_huge_one_is_not_finite(self):
        subnet = {"id": 1, "pools": [{"pool": "2001:db8::10 - 2001:db8::1f"}, {"pool": "2001:db8:0:1::/64"}]}
        assert pools6.capacity6(subnet).na is None

    def test_a_pool_that_cannot_be_read_leaves_no_percentage_and_the_readable_total(self):
        subnet = {"id": 1, "pools": [{"pool": "2001:db8::10 - 2001:db8::1f"}, {"pool": "nonsense"}]}
        assert pools6.capacity6(subnet) == Capacity6(None, None, 16, 0)
        subnet = {
            "id": 1,
            "pd-pools": [{"prefix": "2001:db8:8::", "prefix-len": 48, "delegated-len": 56}, {"prefix": "x"}],
        }
        assert pools6.capacity6(subnet) == Capacity6(None, None, 0, 256)

    def test_no_pool_is_no_capacity_and_never_a_zero_to_divide_by(self):
        assert pools6.capacity6({"id": 1}) == Capacity6(None, None, 0, 0)
        assert pools6.capacity6({"id": 1, "pools": [], "pd-pools": []}) == Capacity6(None, None, 0, 0)
        assert pools6.capacity6(None) == Capacity6(None, None)

    def test_prefix_pools_add_and_have_their_own_bound(self):
        small = {"prefix": "2001:db8:8::", "prefix-len": 48, "delegated-len": 56}
        other = {"prefix": "2001:db8:9::", "prefix-len": 48, "delegated-len": 52}
        assert pools6.capacity6({"id": 1, "pd-pools": [small, other]}).pd == 256 + 16
        huge = {"prefix": "2001:db8::", "prefix-len": 32, "delegated-len": 64}
        found = pools6.capacity6({"id": 1, "pd-pools": [small, huge]})
        assert found.pd is None and found.pd_total == 256 + 2**32

    def test_both_kinds_in_one_subnet_are_judged_apart(self):
        subnet = {
            "id": 4,
            "pools": [{"pool": "2001:db8:4::/64"}],
            "pd-pools": [{"prefix": "2001:db8:8::", "prefix-len": 48, "delegated-len": 56}],
        }
        found = pools6.capacity6(subnet)
        assert (found.na, found.pd) == (None, 256)


class TestAWholeConfiguration:
    def test_every_subnet_is_found_those_of_a_shared_network_too(self):
        dhcp6 = {
            "subnet6": [{"id": 1, "pools": [{"pool": "2001:db8:1::/120"}]}, {"id": 2}, {"pools": []}, {"id": True}],
            "shared-networks": [
                {
                    "name": "floor",
                    "subnet6": [
                        {"id": 5, "pd-pools": [{"prefix": "2001:db8:8::", "prefix-len": 48, "delegated-len": 56}]}
                    ],
                }
            ],
        }
        found = pools6.capacities6(dhcp6)
        assert set(found) == {1, 2, 5}
        assert (found[1].na, found[2].na, found[5].pd) == (256, None, 256)

    @pytest.mark.parametrize("dhcp6", [None, {}, [], {"subnet6": "x"}, {"shared-networks": [None]}])
    def test_what_is_no_configuration_has_no_subnet(self, dhcp6):
        assert pools6.capacities6(dhcp6) == {}


class TestWhatConsumesAPool:
    SUBNET = {
        "id": 3,
        "pools": [{"pool": "2001:db8:3::100 - 2001:db8:3::1ff"}],
        "pd-pools": [{"prefix": "2001:db8:8::", "prefix-len": 48, "delegated-len": 56}],
    }

    def _lease(self, address, lease_type=0, prefix_len=128, subnet_id=3):
        return {"address": address, "lease_type": lease_type, "prefix_len": prefix_len, "subnet_id": subnet_id}

    def test_a_lease_inside_a_pool_counts_and_one_outside_does_not(self):
        leases = [
            self._lease("2001:db8:3::100"),
            self._lease("2001:db8:3::1ff", lease_type=1),  # a temporary address is an address
            self._lease("2001:db8:3::5"),  # a reservation outside the pool
            self._lease("2001:db8:3::200"),
            self._lease("2001:db8:3::150", subnet_id=4),  # the row of another subnet
            self._lease("nonsense"),
            self._lease(None),
        ]
        assert pools6.use6(leases, self.SUBNET) == (2, 0)

    def test_a_prefix_counts_in_a_pd_pool_of_its_own_length_only(self):
        leases = [
            self._lease("2001:db8:8:100::", 2, 56),
            self._lease("2001:db8:8:200::", 2, 56),
            self._lease("2001:db8:8:300::", 2, 60),  # another length: a reservation, not this pool's
            self._lease("2001:db8:7::", 2, 56),  # outside the pool
            self._lease("2001:db8:3::100", 2, 128),  # a prefix lease is never an address
        ]
        assert pools6.use6(leases, self.SUBNET) == (0, 2)

    @pytest.mark.parametrize("leases", [None, [], ()])
    def test_no_lease_is_no_use(self, leases):
        assert pools6.use6(leases, self.SUBNET) == (0, 0)
        assert pools6.use6([self._lease("2001:db8:3::100")], None) == (0, 0)


class TestAPercentage:
    @pytest.mark.parametrize(
        "used, capacity, expected",
        [(0, 256, 0.0), (128, 256, 50.0), (1, 3, 33.3), (256, 256, 100.0), (300, 256, 117.2)],
    )
    def test_of_a_finite_capacity(self, used, capacity, expected):
        assert pools6.percent(used, capacity) == expected

    @pytest.mark.parametrize("capacity", [None, 0])
    def test_there_is_none_without_one(self, capacity):
        assert pools6.percent(5, capacity) is None

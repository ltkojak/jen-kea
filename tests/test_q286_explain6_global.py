"""
tests/test_q286_explain6_global.py
──────────────────────────────────
Q286, row KH (RBAC-008 in Explain for DHCPv6): the line of `dhcp_explain6._config_rows` that keeps a GLOBAL reservation of the configuration from a
limited account could be taken out and every test still passed, because `match_reservation` filters again for the client's own. It does not filter for
`_others_book` (the reservations OTHER clients hold, from which the free counts are made), so there this line is the only one.

Pure: runs under `--noconftest`.
"""

from jen.services import dhcp_explain6 as x

GLOBAL_DUID = "000300010286000000aa"
SUBNET_DUID = "000300010286000000bb"
CFG = {
    "reservations": [{"duid": GLOBAL_DUID, "ip-addresses": ["2001:db8:286::1"], "hostname": "q286-global"}],
    "subnet6": [
        {
            "id": 1,
            "subnet": "2001:db8:286::/64",
            "reservations": [{"duid": SUBNET_DUID, "ip-addresses": ["2001:db8:286::2"], "hostname": "q286-own"}],
        }
    ],
}
CLIENT = {"duid": "000300010286000000cc"}


def _names(rows):
    return sorted(r["hostname"] for r in rows)


def test_kh_a_limited_caller_is_not_given_the_global_reservation_of_the_configuration():
    """KH (RBAC-008): `_config_rows` with a `visible` set reads no global reservation; with every subnet (None) it reads it (the control)."""
    assert _names(x._config_rows(CFG, visible=None)) == ["q286-global", "q286-own"]
    assert _names(x._config_rows(CFG, visible={1})) == ["q286-own"]


def test_kh_the_other_clients_book_of_a_limited_caller_holds_no_global_reservation():
    """KH (RBAC-008): `_others_book` asks for subnet 0 too and has no filter of its own, so the reading is the only one."""
    book = x._others_book(CFG, CLIENT, [1], None, {1})
    assert _names(book["rows"]) == ["q286-own"], book
    everything = x._others_book(CFG, CLIENT, [1], None, None)
    assert _names(everything["rows"]) == ["q286-global", "q286-own"], everything

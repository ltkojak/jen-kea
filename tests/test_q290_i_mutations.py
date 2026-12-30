"""
tests/test_q290_i_mutations.py
──────────────────────────────
(Q290, lane I; row PS) One test for each one-line mutation of the import comparison that the pass on 7.4.2 found no test to notice. Pure. (The two
of the route are in `test_q290_i_pages.py`: `versions=` and each server's own lines. The mutation of `as_reply` went with the argument, D-I4.)
"""

from tests.test_q290_i_compare import _import, _server

NET_CLASS = {"name": "c", "test": "option[60].text == 'p'"}


def test_PS_a_shared_networks_interface_is_not_compared():
    """PS 1: the hosts of a pair name their cards differently."""
    assert _import(_server(net={"interface": "eth0"}), _server(net={"interface": "ens18"})) == []


def test_PS_a_password_in_an_address_is_not_printed():
    """PS 2."""
    from jen.services import import_compare as ic

    found = _import(
        _server({"option-data": [{"code": 66, "data": "http://bob:synthetic4@10.0.0.1/a"}]}),
        _server({"option-data": [{"code": 66, "data": "http://10.0.0.2/a"}]}),
    )
    said = ic.describe(found, ["kea-a", "kea-b"], "dhcp4")
    assert found and "synthetic4" not in said, said


def test_PS_the_third_server_is_compared():
    """PS 3: only the second server was compared."""
    assert _import(_server(), _server(), _server({"t1-percent": 0.4})) != []


def test_PS_what_stands_under_user_context_is_never_renamed():
    """PS 4: `client-class` under `user-context` is a person's word, not Kea's older key name."""
    one = _server(sub={"user-context": {"client-class": "x"}})
    two = _server(sub={"user-context": {"client-classes": ["x"]}})
    assert _import(one, two) != []


def test_PS_the_old_name_beside_the_new_one_is_not_renamed_over_it():
    """PS 5: an object holding both `client-class` and `client-classes` keeps both."""
    both = _server(sub={"client-class": "b", "client-classes": ["a"]})
    new = _server(sub={"client-classes": ["a"]})
    assert _import(both, new) != []
    assert _import(both, both) == []


def test_PS_an_empty_boot_field_of_a_class_is_not_a_setting():
    """PS 6: a class says `server-hostname` "" where the other leaves it out, under a global `server-hostname`."""
    top = {"server-hostname": "boot.example"}
    one = _server(top, classes=[dict(NET_CLASS, **{"server-hostname": ""})])
    two = _server(top, classes=[NET_CLASS])
    assert _import(one, two, classes=[NET_CLASS]) == []


def test_PS_an_empty_boot_field_of_a_network_or_subnet_takes_the_global_one():
    """PS 6: `next-server` "" written at a shared network or a subnet is not a value of its own (real Kea 3.0.5, 3.2.1 and 3.3.4)."""
    top = {"next-server": "10.0.0.7", "boot-file-name": "g.0"}
    plain = _server(top)
    for said in ({"net": {"next-server": "", "boot-file-name": ""}}, {"sub": {"next-server": ""}}):
        assert _import(_server(top, **said), plain) == []
        assert _import(plain, _server(top, **said)) == []

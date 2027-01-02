"""(Q291, round 3) Five rules no test held: reader B2 changed one line of each (its B16, B17, B35, B44, B46) and every test stayed green. The code was right."""

import pytest

from jen.services import kea_config_edit as edit
from tests.test_q290_i_compare import _import, _said, _server
from tests.test_q291_p_kept_keys import SOCKET
from tests.test_q291_p_spellings import LEVELS, _at, _cfg, _classes


@pytest.mark.parametrize("level", sorted(LEVELS))
@pytest.mark.parametrize("older", [False, True])
class TestOneClassOfTheList:
    def _after(self, level, held, name, attach):
        cfg, code = edit.attach_class4(_cfg(level, **held), name, level, LEVELS[level], attach=attach)
        assert code == "ok"
        return _classes(_at(cfg, level))

    def test_B16_attaching_one_leaves_the_others_in_their_order(self, level, older):
        held = {"client-class": "phones"} if older else {"client-classes": ["phones", "tv"]}
        first = ["phones"] if older else ["phones", "tv"]
        assert self._after(level, held, "lab", True) == {"client-classes": [*first, "lab"]}
        assert self._after(level, held, "phones", True) == {"client-classes": first}

    def test_B17_detaching_one_leaves_a_key_that_names_another(self, level, older):
        held = {"client-class": "phones"} if older else {"client-classes": ["phones"]}
        assert self._after(level, held, "lab", False) == {"client-classes": ["phones"]}
        assert self._after(level, held, "phones", False) == {}


@pytest.mark.parametrize("service,section", [("dhcp4", "Dhcp4"), ("dhcp6", "Dhcp6")])
def test_B35_a_user_is_not_merged_into_an_authentication_of_another_type(service, section):
    """Kea knows `basic` only; its users and its `directory` say nothing about another type's."""
    held = {
        **SOCKET,
        "authentication": {"type": "digest", "directory": "/d", "clients": [{"user": "prom", "password": "x"}]},
    }
    after, code = edit.set_control_socket({section: {"control-sockets": [held]}}, service, SOCKET)
    assert (code, after[section]["control-sockets"]) == ("ok", [SOCKET])


@pytest.mark.parametrize("odd", [0, 1, 2])
def test_B44_a_class_order_that_only_one_of_three_servers_has_is_named(odd):
    a, b = {"name": "a", "test": "option[60].exists"}, {"name": "b", "test": "option[61].exists"}
    servers = [_server(classes=[b, a] if i == odd else [a, b]) for i in range(3)]
    assert "order" in _said(_import(*servers, classes=[a]), names=("kea-a", "kea-b", "kea-c"))
    assert _import(*[_server(classes=[a, b]) for _ in range(3)], classes=[a]) == []


def test_B46_a_preferred_lifetime_nobody_sets_is_the_maximum_where_only_that_is_set():
    top = {"max-preferred-lifetime": 800}
    written = {"preferred-lifetime": 800, "min-preferred-lifetime": 800, "max-preferred-lifetime": 800}
    assert _import(_server(top, service="dhcp6"), _server(top, net=written, service="dhcp6"), service="dhcp6") == []
    both = {"min-preferred-lifetime": 300, "max-preferred-lifetime": 800}  # with both set it is the minimum
    assert (
        _import(
            _server(both, service="dhcp6"),
            _server(both, net={**both, "preferred-lifetime": 300}, service="dhcp6"),
            service="dhcp6",
        )
        == []
    )
    other = _server(top, net={**written, "preferred-lifetime": 700}, service="dhcp6")
    assert "preferred-lifetime" in _said(_import(_server(top, service="dhcp6"), other, service="dhcp6"), "dhcp6")

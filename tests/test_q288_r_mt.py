"""Q288 lane R, row MT: a limited account cannot tell whether an interface-id is in use in a hidden IPv6 subnet.

With the link-address inside a subnet it may see, a guessed interface-id (`port8`) answered "from pool ..." when no subnet had it and "no IPv6 subnet you can
see" when a hidden sibling did. An interface-id that no VISIBLE subnet has now answers "cannot tell" either way. The control is this file on 72b2d98f, where
the two answers differ."""

import json

import pytest

from jen.services import dhcp_explain6 as x6

VISIBLE, HIDDEN = 7, 8
IN_VISIBLE, IN_HIDDEN, NOWHERE = "2001:db8:a::1", "2001:db8:b::1", "2001:db8:dead::1"
#: the relay's interface-id is typed as hex bytes (option 18); the configuration holds the text
PORT8, PORT7 = b"port8".hex(), b"port7".hex()


def _config(hidden: dict, shared: bool = True) -> dict:
    seven = {"id": VISIBLE, "subnet": "2001:db8:a::/64", "pools": [{"pool": "2001:db8:a::1000 - 2001:db8:a::10ff"}]}
    eight = {
        "id": HIDDEN,
        "subnet": "2001:db8:b::/64",
        "pools": [{"pool": "2001:db8:b::1000 - 2001:db8:b::10ff"}],
        **hidden,
    }
    if shared:
        return {"shared-networks": [{"name": "campus", "subnet6": [seven, eight]}]}
    return {"subnet6": [seven, eight]}


def _explain(
    hidden: dict, link: str, interface_id: str = PORT8, subnet_id=VISIBLE, visible=frozenset({VISIBLE}), shared=True
):
    return x6.explain6(
        _config(hidden, shared),
        {
            "duid": "000300010200000000ff",
            "ia_na": [{"iaid": 1}],
            "link_address": link,
            "interface_id": interface_id,
        },
        visible=visible,
        subnet_id=subnet_id,
    )


def _text(result) -> str:
    return json.dumps(result, sort_keys=True, default=str)


@pytest.mark.parametrize("shared", [True, False], ids=["shared-network", "two-subnets"])
@pytest.mark.parametrize("link", [IN_VISIBLE, IN_HIDDEN, NOWHERE], ids=["own", "hidden", "nowhere"])
@pytest.mark.parametrize("subnet_id", [VISIBLE, None], ids=["chosen", "not-chosen"])
class TestAGuessedInterfaceIdSaysNothing:
    def test_one_result_whether_a_hidden_subnet_has_it(self, shared, link, subnet_id):
        nobody = _explain({}, link, subnet_id=subnet_id, shared=shared)
        hidden = _explain({"interface-id": "port8"}, link, subnet_id=subnet_id, shared=shared)
        assert _text(hidden) == _text(nobody)


class TestTheAnswerIsCannotTell:
    def test_with_the_link_address_in_the_account_s_own_subnet(self):
        result = _explain({"interface-id": "port8"}, IN_VISIBLE)
        assert result["ok"] and result["selection"]["state"] == "unknown"
        assert "cannot tell" in result["selection"]["detail"].lower()
        assert "port8" not in _text(result) and PORT8 not in _text(result) and "2001:db8:b" not in _text(result)

    def test_an_account_with_every_subnet_is_answered_as_before(self):
        hidden = _explain({"interface-id": "port8"}, IN_VISIBLE, visible=None)
        assert hidden["selection"]["subnet_id"] == HIDDEN
        nobody = _explain({}, IN_VISIBLE, visible=None)
        assert nobody["selection"]["subnet_id"] == VISIBLE

    def test_an_interface_id_the_account_s_own_subnet_has_is_answered(self):
        cfg = _config({})
        cfg["shared-networks"][0]["subnet6"][0]["interface-id"] = "port7"
        result = x6.explain6(
            cfg,
            {
                "duid": "000300010200000000ff",
                "ia_na": [{"iaid": 1}],
                "link_address": NOWHERE,
                "interface_id": PORT7,
            },
            visible={VISIBLE},
            subnet_id=None,
        )
        assert result["selection"] == {**result["selection"], "state": "selected", "subnet_id": VISIBLE}

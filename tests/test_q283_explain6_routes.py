"""Q283: Explain for a DHCPv6 client on `/tools/explain` and on the Investigation page's Explain tab.

The world is `tests/test_client_v6.py`'s (real binary lease6 / hosts / ipv6_reservations rows): client A in IPv6 subnet 7 (paired with
IPv4 subnet 1), client B in subnet 8 (paired with 2), client C in subnet 9 (paired with nothing). kea-dhcp6's configuration is handed in
(`dhcp6_config` is the one read of Kea these tests stand in for; the engine's rules are measured in tests/test_q283_explain6.py)."""

import json
import os
import re

import pytest

from jen.services import explain_context as ctx
from jen.services import kea_log_inputs as kli
from tests._page import without_the_clock
from tests.test_client_v6 import (  # noqa: F401 - v6world and six_subnets are fixtures
    A_MAC,
    DUID_B,
    DUID_C,
    DUID_EN,
    DUID_LL,
    packed,
    six_subnets,
    v6world,
)

NEVER_SEEN = "000300010283070000ee"
CFG6 = {
    "valid-lifetime": 4000,
    "preferred-lifetime": 3000,
    "option-data": [{"name": "dns-servers", "code": 23, "space": "dhcp6", "data": "2001:db8:a::53"}],
    "client-classes": [{"name": "cpe", "test": "vendor-class[4491].exists"}],
    "subnet6": [
        {
            "id": 7,
            "subnet": "2001:db8:a::/64",
            "interface": "eth7",
            "pools": [{"pool": "2001:db8:a::1000 - 2001:db8:a::10ff"}],
        },
        {"id": 8, "subnet": "2001:db8:b::/64", "pools": [{"pool": "2001:db8:b::1000 - 2001:db8:b::10ff"}]},
        {"id": 9, "subnet": "2001:db8:c::/64", "pools": [{"pool": "2001:db8:c::1000 - 2001:db8:c::10ff"}]},
    ],
}
SECRETS = ("Bravo6", "SecretNet", "2001:db8:b:", "2001:db8:c:", "bravo6", "charlie6")


def _colon(duid):
    return ":".join(duid[i : i + 2] for i in range(0, len(duid), 2))


def _same(body):
    """A page without what differs between two requests of one session: the nonce, the CSRF token (the hidden field, the body's header and
    the script's copy: the signed token carries the second it was made), the body's session clock and the print-only stamp."""
    body = re.sub(r'nonce="[^"]*"', "", body)
    body = re.sub(r'(name="csrf_token" value=|X-CSRFToken": )"[^"]*"', "", body)
    body = re.sub(r'var CSRF = "[^"]*"', "", body)
    body = re.sub(r'(<p class="print-only">Printed from Jen[^<]*)<time [^>]*>[^<]*</time>', r"\1", body)
    return without_the_clock(body)


@pytest.fixture
def world6(v6world, monkeypatch):  # noqa: F811
    asked = {"config": 0, "log": []}

    def config(force=False):
        asked["config"] += 1
        return CFG6

    def log(duid, *, allowed, fetch=True):
        asked["log"].append((duid, allowed))
        return {"classes": None, "query": None, "cid": None, "transaction": None, "server": None, "subnet": None,
                "interface": "", "hwaddr": "", "state": "ok" if allowed else "not-allowed", "message": ""}  # fmt: skip

    monkeypatch.setattr("jen.routes.explain.dhcp6_config", config)
    monkeypatch.setattr("jen.services.explain_context.read_log6", log)
    monkeypatch.setattr("jen.routes.explain.dhcp4_config", lambda force=False: None)
    yield asked
    from jen.models.user import _invalidate_settings_cache, set_global_setting

    set_global_setting("ipv6_enabled", "false")
    _invalidate_settings_cache()


def _restricted(client, db, name, v4=(1,), own6=None):
    from tests.conftest import restricted_client

    restricted_client(client, db, allowed_subnets=list(v4), role="admin", username=name)
    if own6 is not None:
        with client.session_transaction() as sess:
            cache = dict(sess["_user_cache"])
            cache["subnet6_access"] = list(own6)
            sess["_user_cache"] = cache
    return client


class TestExplainForADuid:
    def test_a_duid_is_evaluated_against_kea_dhcp6s_configuration(self, logged_in_client, world6):
        body = logged_in_client.get("/tools/explain", query_string={"duid": DUID_LL}).data.decode()
        assert 'id="explain6-answer"' in body and f"DUID {_colon(DUID_LL)}" in body
        assert "subnet 7 · 2001:db8:a::/64 · from the current lease" in body
        # the reservation in Kea's hosts database, by DUID: its address and its delegated prefix, each its own answer
        assert "2001:db8:a::10" in body and "2001:db8:a:1000::/56" in body
        assert "reservation by duid" in body and "The client is KNOWN." in body
        assert "address (IA_NA)" in body and "delegated prefix (IA_PD)" in body
        assert world6["config"] == 1 and world6["log"] == [(DUID_LL, True)]

    def test_every_spelling_of_the_duid_and_the_address_of_its_lease_name_the_same_client(
        self, logged_in_client, world6
    ):
        for query in ({"duid": _colon(DUID_LL).upper()}, {"duid": "duid:" + DUID_LL}, {"address6": "2001:db8:a::10"}):
            body = logged_in_client.get("/tools/explain", query_string=query).data.decode()
            assert f"DUID {_colon(DUID_LL)}" in body and 'id="explain6-answer"' in body, query

    def test_something_that_is_not_a_duid_is_said_and_nothing_is_evaluated(self, logged_in_client, world6):
        body = logged_in_client.get("/tools/explain", query_string={"duid": "printer-1"}).data.decode()
        assert "That isn&#39;t a DUID" in body or "That isn't a DUID" in body
        assert 'id="explain6-answer"' not in body and world6["config"] == 0

    def test_a_client_jen_cannot_place_says_cannot_tell_and_takes_the_interface_that_is_typed(
        self, logged_in_client, world6
    ):
        body = logged_in_client.get("/tools/explain", query_string={"duid": NEVER_SEEN}).data.decode()
        assert (
            "Jen cannot tell which subnet Kea selects" in body
            and '<div class="u-b5d358 mono">Jen cannot tell</div>' in body
        )
        typed = logged_in_client.get(
            "/tools/explain", query_string={"duid": NEVER_SEEN, "d6_interface": "eth7"}
        ).data.decode()
        assert (
            "the packet arrives on its interface, eth7" in typed
            and "from pool 2001:db8:a::1000 - 2001:db8:a::10ff" in typed
        )
        assert 'name="d6_interface" class="mono" value="eth7"' in typed

    def test_a_typed_relay_link_address_selects_the_subnet_it_lies_in(self, logged_in_client, world6):
        body = logged_in_client.get(
            "/tools/explain", query_string={"duid": NEVER_SEEN, "d6_link_address": "2001:db8:b::1"}
        ).data.decode()
        assert (
            "the relay&#39;s link-address 2001:db8:b::1 lies inside it" in body and "subnet 8 · 2001:db8:b::/64" in body
        )

    def test_a_class_test_that_needs_an_option_nobody_supplied_is_undecided_and_typed_it_is_decided(
        self, logged_in_client, world6
    ):
        body = logged_in_client.get("/tools/explain", query_string={"duid": DUID_LL}).data.decode()
        assert "undecided: supply vendor class data (option 16)" in body
        typed = logged_in_client.get(
            "/tools/explain", query_string={"duid": DUID_LL, "d6_vendor_enterprise": "4491", "d6_vendor_class": "cpe"}
        ).data.decode()
        assert "expression matched" in typed and "undecided: supply" not in typed

    def test_the_tab_partial_carries_the_form_that_goes_back_to_the_investigation_page(self, logged_in_client, world6):
        body = logged_in_client.get(
            "/tools/explain",
            query_string={"duid": DUID_LL, "embed_q": "2001:db8:a::10"},
            headers={"HX-Request": "true"},
        ).data.decode()
        assert "<html" not in body and "<script" not in body
        assert '<form method="GET" action="/client"' in body
        assert '<input type="hidden" name="q" value="2001:db8:a::10">' in body and 'name="tab" value="explain"' in body
        assert 'id="explain6-answer"' in body

    def test_what_kea_logged_is_shown_with_the_exchange_it_came_from(self, logged_in_client, world6, monkeypatch):
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(here, "vectors", "q283_log6.json"), encoding="utf-8") as fh:
            entry = json.load(fh)["versions"]["3.0.5"]["D45"]["x19-guard-both"]
        with open(os.path.join(here, "vectors", "q283_explain6.json"), encoding="utf-8") as fh:
            cfg = json.load(fh)["versions"]["3.0.5"]["configs"]["main"]
        tx = kli.latest_transaction6(entry["lines"], entry["duid"])
        view = ctx._view_from({"id": 1, "name": "kea-a"}, tx, "v6")
        monkeypatch.setattr("jen.services.explain_context._before_config_change", lambda *a, **k: False)
        monkeypatch.setattr("jen.services.explain_context.read_log6", lambda duid, *, allowed, fetch=True: view)
        monkeypatch.setattr("jen.routes.explain.dhcp6_config", lambda force=False: cfg)
        body = logged_in_client.get(
            "/tools/explain", query_string={"duid": entry["duid"], "d6_link_address": "2001:db8:12::1"}
        ).data.decode()
        assert f"transaction {entry['tid']}, on kea-a" in body
        assert "It lists the classes and the subnet; the packet itself is logged only at debuglevel 55." in body
        assert "assigned by Kea at" in body and "it selected subnet 12" in body


class TestBothFamiliesOnTheInvestigationPage:
    def test_a_client_with_a_mac_and_a_duid_gets_both_evaluations_each_under_its_heading(
        self, logged_in_client, world6
    ):
        body = logged_in_client.get("/client", query_string={"q": "2001:db8:a::10", "tab": "explain"}).data.decode()
        assert f"This tab evaluates DHCPv6, for the DUID {_colon(DUID_LL)}, and DHCPv4, for the MAC {A_MAC}" in body
        four, six = body.index('id="explain-family-4">DHCPv4<'), body.index('id="explain-family-6">DHCPv6<')
        assert four < six
        assert f'hx-get="/tools/explain?duid={DUID_LL}&amp;embed_q=2001%3Adb8%3Aa%3A%3A10"' in body[six:]
        assert (
            "/tools/explain?mac=" in body[four:six]
            or "Which subnet should this be evaluated against?" in body[four:six]
        )

    def test_a_mac_whose_client_holds_ipv6_leases_gets_both_too(self, logged_in_client, world6):
        body = logged_in_client.get("/client", query_string={"q": A_MAC, "tab": "explain"}).data.decode()
        if 'id="explain-family-6"' in body:
            assert f"duid={DUID_LL}" in body and 'id="explain-family-4"' in body
        else:  # the MAC's view holds no IPv6 lease with a DUID: the tab is the IPv4 one, unchanged
            assert "explain-families" not in body

    def test_a_client_with_no_ipv4_identity_gets_the_dhcpv6_evaluation_alone(self, logged_in_client, world6, db):
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO lease6 (address, duid, valid_lifetime, expire, subnet_id, pref_lifetime, lease_type, iaid, "
                "prefix_len, hostname, hwaddr, state) VALUES (%s, %s, 3600, DATE_ADD(NOW(), INTERVAL 1 HOUR), 7, 1800, 0, "
                "1, 128, 'en-only', NULL, 0)",
                (packed("2001:db8:a::99"), bytes.fromhex(DUID_EN)),
            )
        db.commit()
        body = logged_in_client.get("/client", query_string={"q": "2001:db8:a::99", "tab": "explain"}).data.decode()
        assert (
            f"This tab evaluates DHCPv6, for the DUID {_colon(DUID_EN)}; this client has no IPv4 identity Jen can see."
            in body
        )
        assert 'id="explain-family-6"' in body and 'id="explain-family-4"' not in body
        result = logged_in_client.get(
            "/tools/explain", query_string={"duid": DUID_EN}, headers={"HX-Request": "true"}
        ).data.decode()
        # (Q284, E7) the address it holds is in no pool of the subnet, and Kea does not keep such a lease: measured on three versions
        assert "2001:db8:a::99 is in no pool of subnet 7 any more" in result
        assert "from pool 2001:db8:a::1000 - 2001:db8:a::10ff" in result and "the current lease is kept" not in result

    def test_what_is_typed_into_the_dhcpv6_form_rides_back_to_the_fetch(self, logged_in_client, world6):
        body = logged_in_client.get(
            "/client", query_string={"q": "2001:db8:a::10", "tab": "explain", "d6_interface": "eth7", "subnet6": "7"}
        ).data.decode()
        assert "d6_interface=eth7" in body and "subnet6=7" in body


class TestWithIpv6OffNothingChanges:
    @pytest.fixture
    def off(self, world6):
        from jen.models.user import _invalidate_settings_cache, set_global_setting

        set_global_setting("ipv6_enabled", "false")
        _invalidate_settings_cache()
        return world6

    def test_the_page_is_the_same_page_whatever_names_a_dhcpv6_client(self, logged_in_client, off):
        plain = _same(logged_in_client.get("/tools/explain").data.decode())
        for query in ({"duid": DUID_LL}, {"address6": "2001:db8:a::10"}, {"duid": DUID_LL, "d6_interface": "eth7"}):
            assert _same(logged_in_client.get("/tools/explain", query_string=query).data.decode()) == plain, query
        for word in ("DHCPv6", "explain6", "d6_", 'name="duid"'):
            assert word not in plain, word
        assert off["config"] == 0 and off["log"] == []

    def test_the_partial_of_the_tab_is_the_ipv4_one_and_kea_dhcp6_is_never_asked(self, logged_in_client, off):
        with_duid = logged_in_client.get(
            "/tools/explain", query_string={"duid": DUID_LL, "embed_q": "x"}, headers={"HX-Request": "true"}
        ).data.decode()
        without = logged_in_client.get(
            "/tools/explain", query_string={"embed_q": "x"}, headers={"HX-Request": "true"}
        ).data.decode()
        assert with_duid == without and "explain6" not in with_duid
        assert off["config"] == 0 and off["log"] == []

    def test_the_explain_tab_of_a_mac_has_no_family_headings(self, logged_in_client, off):
        body = logged_in_client.get("/client", query_string={"q": A_MAC, "tab": "explain"}).data.decode()
        assert "explain-family" not in body and "explain-families" not in body and "duid=" not in body

    def test_everything_the_templates_gained_is_behind_the_switch(self):
        root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "templates")
        with open(os.path.join(root, "explain.html"), encoding="utf-8") as fh:
            page = fh.read()
        assert page.index("{% if explain6 %}") < page.index("v6")
        assert (
            "{% if explain6 %}\n{% if v6 and result %}" in page
            and '{% include "_explain_result6.html" %}\n{% endif %}' in page
        )
        assert page.count("{% if explain6") == 3
        with open(os.path.join(root, "client.html"), encoding="utf-8") as fh:
            client = fh.read()
        assert '{% elif tab == "explain" and explain6_qs %}' in client and client.count("explain6_") == 3
        from jen.routes import explain

        with open(explain.__file__, encoding="utf-8") as fh:
            source = fh.read()
        body = source.split("def explain6_context", 1)[1]
        assert body.index("if not __kea6.is_ipv6_enabled():") < body.index("accessible_subnet6_map()")


class TestTheScopeOfADhcpv6Evaluation:
    """As the IPv6 pages apply it since Q280: a subnet paired with an IPv4 subnet of the account's, or given by its own id."""

    def test_an_account_gets_the_evaluation_of_a_client_in_a_subnet_paired_with_its_own(self, client, db, world6):
        c = _restricted(client, db, "_q283_a")
        body = c.get("/tools/explain", query_string={"duid": DUID_LL}).data.decode()
        assert 'id="explain6-answer"' in body and "subnet 7 · 2001:db8:a::/64" in body
        assert world6["log"] == [(DUID_LL, False)], "Kea's log is read only for an account with every subnet"

    @pytest.mark.parametrize("duid", [DUID_B, DUID_C], ids=["paired-with-a-hidden-subnet", "unpaired"])
    def test_a_client_in_a_subnet_the_account_may_not_see_gets_no_evaluation_and_reads_as_a_client_nobody_has_seen(
        self, client, db, world6, duid
    ):
        c = _restricted(client, db, "_q283_b")
        hidden = c.get("/tools/explain", query_string={"duid": duid}).data.decode()
        unseen = c.get("/tools/explain", query_string={"duid": NEVER_SEEN}).data.decode()
        assert 'id="explain6-answer"' not in hidden
        assert "Jen has no IPv6 subnet you can see for this client, so it evaluates nothing." in hidden
        assert _same(hidden).replace(_colon(duid), "D").replace(duid, "D") == _same(unseen).replace(
            _colon(NEVER_SEEN), "D"
        ).replace(NEVER_SEEN, "D")
        for secret in SECRETS:
            assert secret not in hidden, secret
        assert world6["config"] == 0, "kea-dhcp6 is not even asked"

    def test_a_subnet_chosen_that_is_not_the_accounts_is_refused_in_the_words_of_a_subnet_that_does_not_exist(
        self, client, db, world6
    ):
        c = _restricted(client, db, "_q283_c")
        hidden = c.get("/tools/explain", query_string={"duid": DUID_LL, "subnet6": "8"}).data.decode()
        absent = c.get("/tools/explain", query_string={"duid": DUID_LL, "subnet6": "4242"}).data.decode()
        assert "You do not have access to that subnet." in hidden and 'id="explain6-answer"' not in hidden
        assert _same(hidden) == _same(absent)

    def test_a_typed_relay_that_leads_into_a_hidden_subnet_names_nothing_of_it(self, client, db, world6):
        c = _restricted(client, db, "_q283_d")
        body = c.get(
            "/tools/explain", query_string={"duid": DUID_LL, "subnet6": "7", "d6_link_address": "2001:db8:b::1"}
        ).data.decode()
        assert 'id="explain6-answer"' not in body and "Jen has no IPv6 subnet you can see for this client" in body
        for secret in ("Bravo6", "SecretNet", "2001:db8:b::/64", "subnet 8"):
            assert secret not in body, secret

    def test_the_answer_itself_says_the_subnet_is_not_the_one_kea_selects(self, logged_in_client, world6):
        """(Q285, IL) Subnet 7 asked for, a relay link-address that leads to subnet 8: the Answer card says so itself."""
        body = logged_in_client.get(
            "/tools/explain", query_string={"duid": DUID_LL, "subnet6": "7", "d6_link_address": "2001:db8:b::1"}
        ).data.decode()
        said = body.index('id="explain6-not-selected"')
        assert "would NOT be selected" in body[said : said + 900]
        assert "what the client would get IF Kea selected this subnet" in body[said : said + 900]
        assert body.index('id="explain6-answer"') < said < body.index("options configured for the reply")

    def test_control__the_subnet_the_relay_leads_to_has_no_such_line(self, logged_in_client, world6):
        body = logged_in_client.get(
            "/tools/explain", query_string={"duid": DUID_LL, "subnet6": "8", "d6_link_address": "2001:db8:b::1"}
        ).data.decode()
        assert 'id="explain6-answer"' in body and 'id="explain6-not-selected"' not in body

    def test_an_ipv6_subnet_given_by_its_own_id_is_enough(self, client, db, world6):
        c = _restricted(client, db, "_q283_e", v4=(1,), own6=(9,))
        body = c.get("/tools/explain", query_string={"duid": DUID_C}).data.decode()
        assert 'id="explain6-answer"' in body and "subnet 9 · 2001:db8:c::/64" in body
        assert "2001:db8:c::30 is in no pool of subnet 9 any more" in body
        assert "from pool 2001:db8:c::1000 - 2001:db8:c::10ff" in body

    def test_a_lease_inside_a_pool_is_kept(self, client, db, world6, monkeypatch):
        cfg = json.loads(json.dumps(CFG6))
        cfg["subnet6"][2]["pools"] = [{"pool": "2001:db8:c::/64"}]
        monkeypatch.setattr("jen.routes.explain.dhcp6_config", lambda force=False: cfg)
        c = _restricted(client, db, "_q284_kept", v4=(1,), own6=(9,))
        body = c.get("/tools/explain", query_string={"duid": DUID_C}).data.decode()
        assert "2001:db8:c::30" in body and "the current lease is kept" in body

    def test_the_tab_of_the_investigation_page_offers_no_fetch_for_a_client_the_account_may_not_see(
        self, client, db, world6
    ):
        c = _restricted(client, db, "_q283_f")
        body = c.get("/client", query_string={"q": f"duid:{DUID_B}", "tab": "explain"}).data.decode()
        assert "No client matched" in body and "explain-family" not in body and "/tools/explain?duid=" not in body

    def test_a_holder_in_a_subnet_the_account_may_not_see_is_reported_as_nothing(self, world6):
        from jen.services.access import CallerSubnets

        assert ctx.holder_of6("2001:db8:b::20", "na", DUID_LL, None)["duid"] == _colon(DUID_B)
        assert ctx.holder_of6("2001:db8:b::20", "na", DUID_LL, CallerSubnets.of([1])) is None
        assert ctx.holder_of6("2001:db8:b::20", "na", DUID_LL, CallerSubnets.of([2]))["linkable"] is True
        assert ctx.holder_of6("2001:db8:b::20", "na", DUID_B, None) is None, "its own lease is not another holder"
        assert ctx.holder_of6("2001:db8:c::30", "na", DUID_LL, CallerSubnets.of([1], [9]))["duid"] == _colon(DUID_C)


class TestPoolOccupancyThroughTheStore:
    def test_the_leases_inside_a_pool_are_counted_by_the_stores_ipv6_reader(self, world6, db):
        pool = {"pool": "2001:db8:a::10 - 2001:db8:a::1f"}
        # (Q284) the count says what stands in the pool: the current leases, the declined addresses and which addresses they are
        assert ctx.pool_used6(7, "na", pool, None) == {
            "leased": 1,
            "declined": 0,
            "addresses": {"2001:db8:a::10"},
            "declined_addresses": set(),
        }
        assert ctx.pool_used6(7, "na", {"pool": "2001:db8:a::1000 - 2001:db8:a::10ff"}, None)["leased"] == 0
        assert (
            ctx.pool_used6(7, "pd", {"prefix": "2001:db8:a:1000::", "prefix-len": 52, "delegated-len": 56}, None)[
                "leased"
            ]
            == 0
        )
        assert ctx.pool_used6(8, "na", {"pool": "2001:db8:b::/64"}, None)["leased"] == 1

    def test_a_pool_whose_one_address_is_leased_is_full_and_the_answer_is_noaddrsavail(
        self, logged_in_client, world6, monkeypatch
    ):
        cfg = json.loads(json.dumps(CFG6))
        cfg["subnet6"][1]["pools"] = [{"pool": "2001:db8:b::20 - 2001:db8:b::20"}]
        monkeypatch.setattr("jen.routes.explain.dhcp6_config", lambda force=False: cfg)
        body = logged_in_client.get(
            "/tools/explain", query_string={"duid": NEVER_SEEN, "d6_link_address": "2001:db8:b::1"}
        ).data.decode()
        assert "NoAddrsAvail" in body and "eligible but FULL (1 of 1 leased)" in body
        assert "NoPrefixAvail" in body and "the subnet has no prefix-delegation pool" in body

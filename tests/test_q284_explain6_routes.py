"""Q284 lane E: the Explain route for a DHCPv6 client, with nothing stood in but kea-dhcp6's configuration and its log.

The world is `tests/test_q283_explain6_routes.py`'s (real binary lease6 / hosts / ipv6_reservations rows; client A in IPv6 subnet 7,
paired with IPv4 subnet 1; client B in subnet 8, paired with 2; client C in subnet 9, paired with nothing). The engine's own rules are
in `tests/test_q284_explain6.py`; these are the lines of the route and of `explain_context` that hand the engine what the caller may see."""

# ruff: noqa: F811 - a fixture imported from a test module is "redefined" by every test that takes it

import copy
import html
import re

import pytest

from jen.services import explain_context as ctx
from tests.test_client_v6 import (  # noqa: F401 - v6world and six_subnets are fixtures
    DUID_B,
    DUID_LL,
    packed,
    six_subnets,
    v6world,
)
from tests.test_q283_explain6_routes import (  # noqa: F401 - world6 is a fixture
    CFG6,
    NEVER_SEEN,
    _colon,
    _restricted,
    _same,
    world6,
)

RESERVED_HIDDEN = "00030001aabbccddee55"  # a client whose one trace is a reservation in subnet 8
NOBODY = "00030001aabbccddee56"
HIDDEN_SENTENCE = "a subnet of this shared network you cannot see"


def visible_text(body):
    return html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", re.sub(r"(?s)<script.*?</script>", " ", body))))


def campus():
    """Reader R's configuration: subnets 7 and 8 share a network and an interface, and subnet 8 holds a reservation in its file."""
    cfg = copy.deepcopy(CFG6)
    seven, eight, nine = cfg["subnet6"]
    eight["interface"] = "eth7"
    eight["reservations"] = [
        {"duid": _colon(RESERVED_HIDDEN), "ip-addresses": ["2001:db8:b::777"], "hostname": "hidden-host"}
    ]
    cfg["subnet6"] = [nine]
    cfg["shared-networks"] = [{"name": "campus", "subnet6": [seven, eight]}]
    return cfg


def _account(client, db, name, role, own6):
    from tests.conftest import restricted_client

    restricted_client(client, db, allowed_subnets=[1], role=role, username=name)
    if own6 is not None:
        with client.session_transaction() as sess:
            cache = dict(sess["_user_cache"])
            cache["subnet6_access"] = list(own6)
            sess["_user_cache"] = cache
    return client


def _host(db, identifier_hex, id_type, subnet, address, hostname):
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp6_subnet_id, hostname) VALUES (%s, %s, %s, %s)",
            (bytes.fromhex(identifier_hex), id_type, subnet, hostname),
        )
        cur.execute(
            "INSERT INTO ipv6_reservations (address, prefix_len, type, dhcp6_iaid, host_id, excluded_prefix, "
            "excluded_prefix_len) VALUES (%s, 128, 0, 1, %s, NULL, 0)",
            (packed(address), cur.lastrowid),
        )
    db.commit()


LIMITED = [("admin", None), ("viewer", None), ("admin", (7,))]
SECRETS = ("2001:db8:b:", "hidden-host", "subnet 8", "Bravo6", "SecretNet")


class TestASiblingSubnetTheAccountCannotSee:
    """E1 (FD, the P1): reader R's `test_r2`, for the three limited accounts, with the account that has every subnet as the control."""

    @pytest.mark.parametrize("role,own6", LIMITED, ids=["admin", "viewer", "admin-with-subnet-7-by-id"])
    @pytest.mark.parametrize("duid", [RESERVED_HIDDEN, NOBODY], ids=["reserved-in-the-hidden-subnet", "no-reservation"])
    def test_nothing_of_the_hidden_sibling_is_on_the_page(self, client, db, world6, monkeypatch, role, own6, duid):
        monkeypatch.setattr("jen.routes.explain.dhcp6_config", lambda force=False: campus())
        c = _account(client, db, f"_q284e_{role}_{1 if own6 else 0}", role, own6)
        body = c.get("/tools/explain", query_string={"duid": duid, "subnet6": "7"}).data.decode()
        text = visible_text(body)
        assert 'id="explain6-answer"' in body and "subnet 7 · 2001:db8:a::/64" in body, (
            "the evaluation of its own subnet is given"
        )
        for secret in SECRETS:
            assert secret not in text, secret
        assert HIDDEN_SENTENCE in text
        # (Q285, IM) the hidden sibling was not read and a reservation there makes the client KNOWN: UNKNOWN is no longer stated as a fact, for either client
        assert "Jen cannot tell whether the client is KNOWN." in text
        assert "The client is UNKNOWN." not in text and "The client is KNOWN." not in text

    def test_the_two_clients_read_the_same_to_a_limited_account(self, client, db, world6, monkeypatch):
        monkeypatch.setattr("jen.routes.explain.dhcp6_config", lambda force=False: campus())
        c = _account(client, db, "_q284e_same", "admin", None)
        pages = [
            _same(c.get("/tools/explain", query_string={"duid": duid, "subnet6": "7"}).data.decode())
            .replace(_colon(duid), "D")
            .replace(duid, "D")
            .replace(_colon(duid)[-17:], "M")  # the MAC inside the DUID-LL
            for duid in (RESERVED_HIDDEN, NOBODY)
        ]
        assert pages[0] == pages[1], "a reservation in a hidden subnet makes no difference a caller could read"

    def test_the_control_an_account_with_every_subnet_sees_the_sibling_and_its_reservation(
        self, logged_in_client, world6, monkeypatch
    ):
        monkeypatch.setattr("jen.routes.explain.dhcp6_config", lambda force=False: campus())
        body = logged_in_client.get("/tools/explain", query_string={"duid": RESERVED_HIDDEN, "subnet6": "7"}).data
        text = visible_text(body.decode())
        assert "2001:db8:b::777" in text and "hidden-host" in text and "The client is KNOWN." in text
        assert HIDDEN_SENTENCE not in text

    def test_no_pool_of_the_hidden_sibling_is_counted(self, client, db, world6, monkeypatch):
        monkeypatch.setattr("jen.routes.explain.dhcp6_config", lambda force=False: campus())
        asked = []
        real = ctx.pool_used6

        def spy(subnet_id, kind, pool, visible=None):
            asked.append((subnet_id, None if visible is None else sorted(visible)))
            return real(subnet_id, kind, pool, visible)

        monkeypatch.setattr(ctx, "pool_used6", spy)
        c = _account(client, db, "_q284e_pool", "admin", None)
        c.get("/tools/explain", query_string={"duid": NOBODY, "subnet6": "7"})
        assert asked and {sid for sid, _v in asked} == {7} and all(v == [7] for _s, v in asked)

    def test_pool_used6_reads_nothing_outside_visible(self, world6):
        pool = {"pool": "2001:db8:b::/64"}
        assert ctx.pool_used6(8, "na", pool, None)["leased"] == 1
        assert ctx.pool_used6(8, "na", pool, {8})["leased"] == 1
        assert ctx.pool_used6(8, "na", pool, {7}) is None

    def test_the_reservations_of_other_clients_are_read_for_visible_subnets_only(self, world6, db):
        _host(db, RESERVED_HIDDEN, 1, 8, "2001:db8:b::777", "hidden-host")
        rows, _unread = ctx.reservations6_of(None)
        assert 8 in {r["subnet_id"] for r in rows}
        limited, _unread = ctx.reservations6_of({7})
        assert limited and {r["subnet_id"] for r in limited} <= {0, 7}


class TestTheThreeScopeLinesOfTheRoute:
    """GE 3 (reader B, B6): the three lines beside FD that no test held. Each test fails when its line is taken out."""

    def test_a_client_whose_one_trace_is_a_reservation_in_a_hidden_subnet_reads_as_a_client_nobody_has_seen(
        self, client, db, world6
    ):
        """XR5: `reservations = [r for r in loaded if ... visible(...)]`."""
        _host(db, RESERVED_HIDDEN, 1, 8, "2001:db8:b::777", "hidden-host")
        c = _restricted(client, db, "_q284e_xr5")
        hidden = c.get("/tools/explain", query_string={"duid": RESERVED_HIDDEN}).data.decode()
        unseen = c.get("/tools/explain", query_string={"duid": NEVER_SEEN}).data.decode()
        assert "Jen has no IPv6 subnet you can see for this client, so it evaluates nothing." in hidden
        assert "You do not have access to that subnet." not in hidden
        assert _same(hidden).replace(_colon(RESERVED_HIDDEN), "D").replace(RESERVED_HIDDEN, "D") == _same(
            unseen
        ).replace(_colon(NEVER_SEEN), "D").replace(NEVER_SEEN, "D")

    @pytest.mark.parametrize("field", ["address6", "duid"])
    def test_the_address_of_a_lease_in_a_hidden_subnet_names_nobody(self, client, db, world6, field):
        """XR6: the visibility filter of `address6=` (and, since Q284, of an address typed into the DUID field)."""
        c = _restricted(client, db, "_q284e_xr6" + field)
        hidden = c.get("/tools/explain", query_string={field: "2001:db8:b::20"}).data.decode()
        absent = c.get("/tools/explain", query_string={field: "2001:db8:a::4242"}).data.decode()
        assert "No current IPv6 lease at that address names a client." in html.unescape(hidden)
        assert _colon(DUID_B) not in hidden and DUID_B not in hidden and 'id="explain6-answer"' not in hidden
        assert _same(hidden).replace("2001:db8:b::20", "A") == _same(absent).replace("2001:db8:a::4242", "A")

    def test_the_holder_of_a_reserved_address_in_a_hidden_subnet_is_not_named(
        self, client, db, logged_in_client, world6, monkeypatch
    ):
        """XR9: `accessible_ids=caller` handed to `run6`, and from there to the holder lookup."""
        cfg = copy.deepcopy(CFG6)
        cfg["subnet6"][0]["reservations"] = [{"duid": _colon(NEVER_SEEN), "ip-addresses": ["2001:db8:b::20"]}]
        monkeypatch.setattr("jen.routes.explain.dhcp6_config", lambda force=False: cfg)
        query = {"duid": NEVER_SEEN, "subnet6": "7"}
        everything = visible_text(logged_in_client.get("/tools/explain", query_string=query).data.decode())
        assert "held by another client" in everything and _colon(DUID_B) in everything, "the control"
        logged_in_client.get("/logout")
        c = _restricted(client, db, "_q284e_xr9")
        limited = c.get("/tools/explain", query_string=query).data.decode()
        assert 'id="explain6-answer"' in limited
        assert _colon(DUID_B) not in limited and DUID_B not in limited and "held by another client" not in limited


class TestTheFieldTakesADuidOrAnIpv6Address:
    """E10 (FT)."""

    def test_an_ipv6_address_in_the_duid_field_is_the_client_of_its_lease(self, logged_in_client, world6):
        for typed in ("2001:db8:a::10", "2001:0db8:000a:0000:0000:0000:0000:0010", "2001:DB8:A::10"):
            body = logged_in_client.get("/tools/explain", query_string={"duid": typed}).data.decode()
            assert f"DUID {_colon(DUID_LL)}" in body and 'id="explain6-answer"' in body, typed

    def test_eight_pairs_are_refused_with_both_spellings_and_each_spelling_is_taken(self, logged_in_client, world6):
        typed = "20:01:0d:b8:00:0a:00:10"
        body = html.unescape(logged_in_client.get("/tools/explain", query_string={"duid": typed}).data.decode())
        assert (
            f"{typed} can be read as a DUID of 8 bytes and as an IPv6 address. Write duid:{typed} for the DUID, or "
            "20:1:d:b8:0:a:0:10 for the address." in body
        )
        assert 'id="explain6-answer"' not in body and world6["config"] == 0
        as_duid = logged_in_client.get("/tools/explain", query_string={"duid": "duid:" + typed}).data.decode()
        assert f"DUID {typed}" in as_duid

    def test_the_one_reading_function(self):
        from jen.routes.explain import duid_or_address6

        assert duid_or_address6("00:03:00:01:aa:bb:cc:dd:ee:11") == ("duid", DUID_LL)
        assert duid_or_address6(DUID_LL) == ("duid", DUID_LL)
        assert duid_or_address6("duid:" + DUID_LL) == ("duid", DUID_LL)
        assert duid_or_address6("2001:db8:a::10") == ("address", "2001:db8:a::10")
        assert duid_or_address6("20:01:0d:b8:00:0a:00:10")[0] == "both"
        assert duid_or_address6("duid:20:01:0d:b8:00:0a:00:10") == ("duid", "20010db8000a0010")
        assert duid_or_address6("printer-1") == ("", "")
        # seven pairs and nine pairs are no IPv6 address: a DUID, as the field always read them
        assert duid_or_address6("00:03:00:01:aa:bb:cc")[0] == "duid"
        assert duid_or_address6("00:03:00:01:aa:bb:cc:dd:ee")[0] == "duid"

    def test_the_label_says_both(self, logged_in_client, world6):
        body = logged_in_client.get("/tools/explain", query_string={"duid": DUID_LL}).data.decode()
        assert '<label for="f6-duid">DUID or IPv6 address' in body


class TestWhatCouldNotBeReadIsNotNothing:
    """E6 (FG 5) and E3 (FG 2)."""

    def test_ipv6_leases_that_could_not_be_read_are_said_and_the_answer_is_cannot_tell(
        self, logged_in_client, world6, monkeypatch
    ):
        def broken(**kwargs):
            raise RuntimeError("the lease reader is down")

        monkeypatch.setattr("jen.services.client_subject.load_leases6_for", broken)
        body = logged_in_client.get(
            "/tools/explain", query_string={"duid": NEVER_SEEN, "d6_interface": "eth7"}
        ).data.decode()
        text = visible_text(body)
        assert "The client's IPv6 leases could not be read, so Jen cannot tell whether it holds one." in text
        assert "the client's leases could not be read" in text and "Would be given an address" not in text

    def test_the_control_with_the_leases_read_the_same_client_gets_a_pool(self, logged_in_client, world6):
        body = logged_in_client.get(
            "/tools/explain", query_string={"duid": NEVER_SEEN, "d6_interface": "eth7"}
        ).data.decode()
        assert "from pool 2001:db8:a::1000 - 2001:db8:a::10ff" in body and "could not be read" not in body

    def test_ipv4_leases_that_could_not_be_read_are_said(self, logged_in_client, world6, monkeypatch):
        def broken(*args, **kwargs):
            raise RuntimeError("the lease reader is down")

        monkeypatch.setattr("jen.services.kea_store.active_leases_of_mac", broken)
        body = logged_in_client.get("/tools/explain", query_string={"mac": "aa:bb:cc:dd:ee:99"}).data.decode()
        assert "The client's leases could not be read, so Jen cannot tell whether it holds one." in html.unescape(body)

    def test_a_reservation_by_mac_in_the_hosts_database_is_found_for_a_client_with_no_lease(
        self, logged_in_client, db, world6
    ):
        """Reader R's `test_r3`: the route asked the database by the MAC of a current lease only."""
        _host(db, "aabbccddee77", 0, 7, "2001:db8:a::abc", "mac-res")
        for query in ({"duid": "00030001aabbccddee77", "d6_interface": "eth7"}, {"duid": "00030001aabbccddee77"}):
            text = visible_text(logged_in_client.get("/tools/explain", query_string=query).data.decode())
            assert "2001:db8:a::abc" in text and "reservation by hw-address" in text, query
            assert "The client is KNOWN." in text

    def test_a_failed_holder_lookup_is_raised_and_not_turned_into_nobody(self, world6, monkeypatch):
        def broken(*args, **kwargs):
            raise RuntimeError("down")

        monkeypatch.setattr("jen.services.kea_store.lease6_to_release", broken)
        with pytest.raises(ctx.NotRead):
            ctx.holder_of6("2001:db8:b::20", "na", DUID_LL, None)


class TestLongValuesWrapOnTheExplainPage:
    """FW 2, for `templates/explain.html`."""

    def test_the_results_are_inside_the_wrapping_block(self, logged_in_client, world6):
        long_duid = "0002" + "ab" * 126
        body = logged_in_client.get("/tools/explain", query_string={"duid": long_duid}).data.decode()
        assert ".explain-results { min-width: 0; max-width: 100%; overflow-wrap: anywhere;" in body
        start = body.index('<div class="explain-results">')
        assert start < body.index(_colon(long_duid), start), "the 130-byte DUID is printed inside the block that wraps"

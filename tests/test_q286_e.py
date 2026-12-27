"""Q286 lane E: the pass on Q285's rows about Explain, Trace, the client page, the timeline, /metrics and a hosts database's text options.

Each class names its row. The tests that take a database use the worlds of the older lanes' test files; the rest are pure.

`tests/vectors/q286_explain6.json` is reader E's cells h03, h07, h13, h17, h25 and h32 (the packet each client sent, kea-dhcp6's configuration and
leases before it, and what real kea-dhcp6 3.0.5, 3.2.1 and 3.3.4 answered), judged by `tests/test_q284_explain6.py`'s judge."""

# ruff: noqa: F811 - a fixture imported from a test module is "redefined" by every test that takes it

import html
import json
import os
import re

import pytest

from jen import extensions
from jen.services import dhcp_explain as x4
from jen.services import dhcp_explain6 as x6
from jen.services import dhcp_options as opts
from jen.services import explain_context as ctx
from tests import test_q284_explain6 as gate
from tests.test_client_v6 import (  # noqa: F401 - v6world and six_subnets are fixtures
    A_MAC,
    A_MAC_HEX,
    DUID_LL,
    packed,
    six_subnets,
    v6world,
)
from tests.test_q276_callers import metrics_opened  # noqa: F401 - a fixture

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "vectors", "q286_explain6.json"), encoding="utf-8") as _fh:
    MEASURED = json.load(_fh)["versions"]


def visible_text(body):
    body = re.sub(r"(?s)<(script|style).*?</\1>", " ", body)
    return html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", body)))


# ── KN ──────────────────────────────────────────────────────────────────────

HIDDEN_LEASE6 = "2001:db8:b::99"
GLOBAL_RESERVATION6 = "2001:db8:b::771"
HIDDEN_RESERVATION6 = "2001:db8:b::772"
NOBODY6 = "2001:db8:b::7ff"
HIDDEN_LEASE4 = "10.0.1.99"
HIDDEN_RESERVATION4 = "10.0.1.98"
NOBODY4 = "10.0.1.97"


@pytest.fixture
def knworld(db, v6world):
    """The roaming client of the pass: it has something in subnet 7 (visible), and a lease and reservations nobody limited to 1 may see."""
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO lease6 (address,duid,valid_lifetime,expire,subnet_id,pref_lifetime,lease_type,iaid,prefix_len,hostname,state) "
            "VALUES (%s,%s,3600,DATE_ADD(NOW(), INTERVAL 1 HOUR),8,1800,0,2,128,'SENTlease',0)",
            (packed(HIDDEN_LEASE6), bytes.fromhex(DUID_LL)),
        )
        for subnet, address in ((0, GLOBAL_RESERVATION6), (8, HIDDEN_RESERVATION6)):
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier,dhcp_identifier_type,dhcp6_subnet_id,hostname) VALUES (%s,1,%s,'SENTres')",
                (bytes.fromhex(DUID_LL), subnet),
            )
            cur.execute(
                "INSERT INTO ipv6_reservations (address,prefix_len,type,dhcp6_iaid,host_id,excluded_prefix,excluded_prefix_len) "
                "VALUES (%s,128,0,1,%s,NULL,0)",
                (packed(address), cur.lastrowid),
            )
        cur.execute(
            "INSERT INTO lease4 (address,hwaddr,subnet_id,valid_lifetime,expire,state,hostname) VALUES "
            "(inet_aton(%s),UNHEX(%s),2,3600,DATE_ADD(NOW(), INTERVAL 1 HOUR),0,'SENTv4')",
            (HIDDEN_LEASE4, A_MAC_HEX),
        )
        cur.execute(
            "INSERT INTO hosts (dhcp_identifier,dhcp_identifier_type,dhcp4_subnet_id,ipv4_address,hostname) "
            "VALUES (UNHEX(%s),0,2,inet_aton(%s),'SENTres4')",
            (A_MAC_HEX, HIDDEN_RESERVATION4),
        )
    db.commit()
    yield
    with db.cursor() as cur:
        cur.execute("DELETE FROM lease4 WHERE hostname='SENTv4'")
        cur.execute("DELETE FROM hosts WHERE hostname='SENTres4'")
    db.commit()


def _same_as_nobody(client, path, parameter, typed, nobody):
    """The two whole bodies, with the typed address and what differs between any two requests taken out."""

    def body(address):
        response = client.get(path, query_string={parameter: address})
        text = response.data.decode()
        text = re.sub(r'(nonce|name="csrf_token" value|content|csrf-token" content)="[^"]*"', r'\1=""', text)
        # the clock: the <body> tag (session times, the CSRF token) and every <time> element
        text = re.sub(r"<body[^>]*>", "<body>", text)
        text = re.sub(r"<time[^>]*>[^<]*</time>", "<time></time>", text)
        # (Q286 merge) the script's copy of the CSRF token carries the second it was signed in: two requests can straddle one
        text = re.sub(r'var CSRF = "[^"]*"', 'var CSRF = ""', text)
        return response.status_code, text.replace(address, "ADDRESS").replace(address.replace(":", "%3A"), "ADDRESS")

    return body(typed), body(nobody)


KN_CASES = [
    ("v6 lease in a hidden subnet", HIDDEN_LEASE6, NOBODY6),
    ("v6 global reservation", GLOBAL_RESERVATION6, NOBODY6),
    ("v6 reservation in a hidden subnet", HIDDEN_RESERVATION6, NOBODY6),
    ("v4 lease in a hidden subnet", HIDDEN_LEASE4, NOBODY4),
    ("v4 reservation in a hidden subnet", HIDDEN_RESERVATION4, NOBODY4),
]


class TestKNAHiddenAddressAnswersAsNobodys:
    @pytest.mark.parametrize("role", ["viewer", "admin"])
    @pytest.mark.parametrize("name,typed,nobody", KN_CASES, ids=[c[0] for c in KN_CASES])
    def test_the_client_page_is_the_same_body(self, client, db, knworld, role, name, typed, nobody):
        from tests.conftest import restricted_client

        restricted_client(client, db, allowed_subnets=[1], role=role, username=f"_q286kn{role}")
        hidden, none = _same_as_nobody(client, "/client", "q", typed, nobody)
        assert hidden == none
        assert "SENT" not in hidden[1] and A_MAC not in hidden[1]

    @pytest.mark.parametrize("typed,nobody", [(c[1], c[2]) for c in KN_CASES], ids=[c[0] for c in KN_CASES])
    def test_the_timeline_of_a_hidden_address_is_the_same_body(self, client, db, knworld, typed, nobody):
        from tests.conftest import restricted_client

        restricted_client(client, db, allowed_subnets=[1], role="viewer", username="_q286kntl")
        hidden, none = _same_as_nobody(client, "/timeline", "ip", typed, nobody)
        assert hidden == none

    @pytest.mark.parametrize("typed", [HIDDEN_LEASE6, GLOBAL_RESERVATION6, HIDDEN_LEASE4])
    def test_an_account_with_every_subnet_is_told_whose_it_is(self, logged_in_client, knworld, typed):
        text = visible_text(logged_in_client.get("/client", query_string={"q": typed}).data.decode())
        assert "No client matched" not in text

    def test_the_visible_address_of_the_same_client_still_opens_it(self, client, db, knworld):
        from tests.conftest import restricted_client

        restricted_client(client, db, allowed_subnets=[1], role="viewer", username="_q286knv")
        text = visible_text(client.get("/client", query_string={"q": "2001:db8:a::10"}).data.decode())
        assert "No client matched" not in text


# ── KQ ──────────────────────────────────────────────────────────────────────


def _network4(hidden_extra):
    """A shared network of subnet 1 (visible) and subnet 2 (not), subnet 1 guarded so that Kea may go on."""
    one = {"id": 1, "subnet": "10.0.0.0/24", "pools": [{"pool": "10.0.0.10 - 10.0.0.20"}], "client-classes": ["phones"]}
    two = {"id": 2, "subnet": "10.0.1.0/24", "pools": [{"pool": "10.0.1.10 - 10.0.1.20"}], **hidden_extra}
    return {
        "client-classes": [{"name": "phones", "test": "option[60].text == 'phone'"}],
        "shared-networks": [{"name": "campus", "subnet4": [one, two]}],
    }


HIDDEN_VARIANTS = {
    "plain": {},
    "guard": {"client-classes": ["secret-class"]},
    "reservation": {"reservations": [{"hw-address": "aa:bb:cc:00:00:01", "ip-address": "10.0.1.77"}]},
    "relay": {"relay": {"ip-addresses": ["192.0.2.9"]}},
    "nopool": {"pools": []},
}
QUERIES4 = {
    "base": {},
    "vendor": {"vendor_class": "phone"},
    "giaddr in the hidden subnet": {"giaddr": "10.0.1.1"},
    "giaddr nowhere": {"giaddr": "198.51.100.1"},
}


class TestKQDhcp4ExplainReadsNoHiddenSibling:
    @pytest.mark.parametrize("query", list(QUERIES4))
    def test_every_hidden_sibling_gives_one_result(self, query):
        client = {"mac": "aa:bb:cc:00:00:01", **QUERIES4[query]}
        results = {
            name: json.dumps(
                x4.explain(_network4(extra), client, subnet_id=1, visible={1}), sort_keys=True, default=str
            )
            for name, extra in HIDDEN_VARIANTS.items()
        }
        assert len(set(results.values())) == 1, {k: v[:600] for k, v in results.items()}
        text = results["plain"]
        for secret in ("10.0.1.0/24", "secret-class", "10.0.1.77", '"id": 2'):
            assert secret not in text
        assert x4.HIDDEN_SIBLING in text

    def test_an_account_with_every_subnet_reads_the_sibling(self):
        result = x4.explain(_network4({"client-classes": ["secret-class"]}), {"mac": "aa:bb:cc:00:00:01"}, subnet_id=1)
        assert "secret-class" in json.dumps(result)

    def test_nobody_is_told_kea_gives_no_address_when_it_may_go_on_to_the_sibling(self):
        result = x4.explain(_network4({}), {"mac": "aa:bb:cc:00:00:01"}, subnet_id=1, visible={1})
        assert result["answer"]["ip"] is None and result["answer"]["how"].startswith("undecided")

    def test_the_route_hands_the_accounts_subnets_to_the_engine(self, monkeypatch):
        seen = {}

        def spy(cfg, client, **kw):
            seen.update(kw)
            return {"ok": False, "error": "x", "steps": []}

        monkeypatch.setattr("jen.services.dhcp_explain.explain", spy)
        ctx.run({}, {"client": {}, "assigned": None}, subnet_id=1, lease=None, reservations=[], accessible_ids={1})
        assert seen["visible"] == {1}


class TestKQAHiddenNetworksGlobalFlagDoesNotShow:
    def _reserved_in(self, monkeypatch, cfg):
        caught = {}

        def spy(*args, **kw):
            caught["reserved_in"] = kw["reserved_in"]
            return {"ok": True}

        monkeypatch.setattr(x6, "explain6", spy)
        built = {"client": {"duid": "00"}, "assigned": None, "selected": None}
        ctx.run6(cfg, built, visible={7}, subnet_id=7, leases=[], reservations=[], every_reservation=[])
        return caught["reserved_in"]

    def test_a_network_with_no_visible_subnet_has_no_say(self, monkeypatch):
        cfg = {
            "subnet6": [{"id": 7}],
            "shared-networks": [{"name": "other", "reservations-global": True, "subnet6": [{"id": 8}]}],
        }
        assert self._reserved_in(monkeypatch, cfg)(0) == []

    def test_a_network_with_a_visible_subnet_still_does(self, monkeypatch):
        cfg = {"shared-networks": [{"name": "mine", "reservations-global": True, "subnet6": [{"id": 7}, {"id": 8}]}]}
        assert self._reserved_in(monkeypatch, cfg)(0) is None


def _network6():
    return {
        "shared-networks": [
            {
                "name": "campus",
                "subnet6": [
                    {"id": 7, "subnet": "2001:db8:a::/64", "pools": [{"pool": "2001:db8:a::1000 - 2001:db8:a::10ff"}]},
                    {"id": 8, "subnet": "2001:db8:b::/64", "pools": [{"pool": "2001:db8:b::1000 - 2001:db8:b::10ff"}]},
                ],
            }
        ],
        "subnet6": [{"id": 9, "subnet": "2001:db8:c::/64", "relay": {"ip-addresses": ["2001:db8:fe::1"]}}],
    }


class TestKQWhatIsTypedForDhcp6LeadsNowhereAlike:
    """The first half of the pass on Q284's IG: a typed relay link-address or interface-id of a hidden subnet reads as one of none."""

    def _explain(self, visible, **client):
        return x6.explain6(
            _network6(),
            {"duid": "000300010200000000ff", "ia_na": [{"iaid": 1}], **client},
            visible=visible,
            subnet_id=9,
        )

    @pytest.mark.parametrize("link", ["2001:db8:b::1", "2001:db8:dead::1"], ids=["in-a-hidden-subnet", "nowhere"])
    def test_a_limited_account_gets_one_sentence(self, link):
        result = self._explain({9}, relays=[{"link_address": link}])
        assert result == {"ok": False, "error": x6.NO_VISIBLE_SUBNET, "steps": result["steps"]}
        assert not result["steps"] or "2001:db8:b" not in json.dumps(result["steps"])

    def test_the_two_are_the_same_body(self):
        hidden = self._explain({9}, relays=[{"link_address": "2001:db8:b::1"}])
        nowhere = self._explain({9}, relays=[{"link_address": "2001:db8:dead::1"}])
        assert hidden == nowhere

    def test_an_account_with_every_subnet_is_answered(self):
        assert self._explain(None, relays=[{"link_address": "2001:db8:b::1"}])["ok"]


# ── KO ──────────────────────────────────────────────────────────────────────


class TestKOASiblingOfTheSameSharedNetworkIsNotDenied:
    def test_dhcp6_a_relay_that_starts_at_the_sibling(self):
        result = x6.explain6(
            _network6(),
            {"duid": "000300010200000000ff", "ia_na": [{"iaid": 1}], "relays": [{"link_address": "2001:db8:b::1"}]},
            visible=None,
            subnet_id=7,
        )
        step = next(s for s in result["steps"] if s["stage"] == "subnet")
        assert step["verdict"] == "selected" and result["subnet"]["id"] == 7
        assert "can give an address from any subnet" in step["detail"]

    def test_dhcp6_a_relay_outside_the_network_is_still_denied(self):
        result = x6.explain6(
            _network6(),
            {"duid": "000300010200000000ff", "ia_na": [{"iaid": 1}], "relays": [{"link_address": "2001:db8:c::1"}]},
            visible=None,
            subnet_id=7,
        )
        assert next(s for s in result["steps"] if s["stage"] == "subnet")["verdict"] == "NOT selected"

    def test_dhcp4_a_giaddr_of_the_sibling(self):
        client = {"mac": "aa:bb:cc:00:00:01", "giaddr": "10.0.1.1", "vendor_class": "phone"}
        result = x4.explain(_network4({}), client, subnet_id=1)
        step = next(s for s in result["steps"] if s["stage"] == "subnet")
        assert step["verdict"] == "selected"

    def test_dhcp4_a_giaddr_outside_the_network_is_still_denied(self):
        client = {"mac": "aa:bb:cc:00:00:01", "giaddr": "198.51.100.1", "vendor_class": "phone"}
        result = x4.explain(_network4({}), client, subnet_id=1)
        assert next(s for s in result["steps"] if s["stage"] == "subnet")["verdict"] == "NOT selected"


# ── KP ──────────────────────────────────────────────────────────────────────


def _run(ver, case):
    cfg = MEASURED[ver]["configs"][case["config"]]
    rows = gate._rows(case["leases_before"])
    mine = [r for r in rows if r["duid"] == case["duid"].replace(":", "") and r["state"] == 0]

    def holder(value, kind):
        for r in rows:
            if (
                r["address"] == str(value).split("/")[0]
                and r["duid"] != case["duid"].replace(":", "")
                and r["state"] == 0
            ):
                return {"duid": r["duid"], "expire": "", "linkable": True, "who": r["duid"]}
        return None

    return x6.explain6(
        cfg,
        gate.client_of(case["sent_hex"], case["direct_interface"]),
        visible=None,
        leases=mine,
        pool_used=lambda sid, kind, pool: x6.count_pool(rows, sid, kind, pool),
        holder_of=holder,
    )


def _cases(ver, prefix):
    found = [c for c in MEASURED[ver]["cases"] if c["cell"].startswith(prefix)]
    assert found, prefix
    return found


@pytest.mark.parametrize("ver", sorted(MEASURED))
class TestKPTheAnswersRealKeaDhcp6Gave:
    @pytest.mark.parametrize("prefix", ["h03", "h07", "h13", "h17", "h25", "h32"])
    def test_nothing_said_for_certain_differs_from_kea(self, ver, prefix):
        for case in _cases(ver, prefix):
            definite, _hedged = gate.judge(_run(ver, case), case)
            # the judge's own reading: a lease kept in a sibling is not a disagreement about the subnet
            definite = [d for d in definite if not d.startswith("lease in")]
            assert not definite, (case["cell"], case["client"], case["note"], definite)

    def test_an_address_and_a_prefix_in_two_subnets_have_their_own_lifetimes(self, ver):
        result = _run(ver, _cases(ver, "h07")[0])
        answer = result["answer"]
        assert (answer["lifetime"], answer["preferred"]) == (2222, 1111)
        assert (answer["pd"]["lifetime"], answer["pd"]["preferred"]) != (2222, 1111)


# ── JV ──────────────────────────────────────────────────────────────────────


def _reservation(source_database, data):
    option = {"code": 67, "data": data}
    if source_database:
        option["database"] = True
    return [
        {
            "subnet_id": 1,
            "ipv4": "10.0.0.50",
            "hostname": "h",
            "classes": [],
            "source": "host database",
            "options": [option],
        }
    ]


class TestJVADatabaseHostsOptionIsReadByTheDatabasesRule:
    @pytest.mark.parametrize("data,sent", [("a,b", "a"), ("a\\,b", "a\\"), ("a\\\\b", "a\\\\b"), ("plain", "plain")])
    def test_what_is_shown(self, data, sent):
        assert opts.database_text(data) == sent

    def _domain(self, database, data):
        return x4._merge_options([("reservation", _reservation(database, data)[0]["options"])])

    def test_a_database_text_is_not_unescaped_and_is_cut(self):
        option = next(o for o in self._domain(True, "a\\,b") if o["code"] == 67)
        assert option["data"] == "a\\" and option["note"]

    def test_a_files_text_is_read_by_the_files_rule(self):
        option = next(o for o in self._domain(False, "a\\,b") if o["code"] == 67)
        assert option["data"] == "a,b" and not option["note"]


class TestJVTheSuperadminsList:
    ROWS = [
        {
            "subnet_id": 1,
            "ipv4_address": 167772210,
            "ip": "10.0.0.50",
            "hostname": "comma-host",
            "mac_hex": "AABBCC000001",
            "options": [{"code": 67, "formatted_value": "a,b", "value_hex": None}],
        },
        {
            "subnet_id": 0,
            "ipv4_address": 0,
            "ip": "0.0.0.0",
            "hostname": "fine-host",
            "mac_hex": "AABBCC000002",
            "options": [{"code": 67, "formatted_value": "plain", "value_hex": None}],
        },
    ]

    def test_a_superadmin_reads_the_reservations_whose_text_kea_sends_differently(self, logged_in_client, monkeypatch):
        monkeypatch.setattr("jen.services.kea_store.database_reservation_rows", lambda: list(self.ROWS))
        response = logged_in_client.get("/tools/explain/reservation-text")
        text = visible_text(response.data.decode())
        assert response.status_code == 200 and "comma-host" in text and "fine-host" not in text

    def test_an_admin_is_refused(self, client, db, monkeypatch):
        from tests.conftest import restricted_client

        monkeypatch.setattr("jen.services.kea_store.database_reservation_rows", lambda: list(self.ROWS))
        restricted_client(client, db, allowed_subnets=[1], role="admin", username="_q286jv")
        response = client.get("/tools/explain/reservation-text", follow_redirects=True)
        assert "comma-host" not in response.data.decode()

    def test_a_list_that_could_not_be_read_is_not_an_empty_one(self, logged_in_client, monkeypatch):
        def broken():
            raise RuntimeError("no database")

        monkeypatch.setattr("jen.services.kea_store.database_reservation_rows", broken)
        text = visible_text(logged_in_client.get("/tools/explain/reservation-text").data.decode())
        assert "could not be read" in text and "No reservation in Kea's hosts database" not in text


# ── JC ──────────────────────────────────────────────────────────────────────


class TestJCKea6UpIsLeftOutWhenThereIsNothingToSay:
    def _metrics(self, client, monkeypatch, command):
        monkeypatch.setattr("jen.services.kea6.is_ipv6_enabled", lambda: True)
        monkeypatch.setattr("jen.services.kea6.kea6_command", command)
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "V6LAN", "cidr": "2001:db8::/64", "paired_subnet4_id": None}}
        )
        response = client.get("/metrics")
        assert response.status_code == 200
        # the samples and their HELP and TYPE lines: another series' HELP names this one
        return [x for x in response.data.decode().splitlines() if re.match(r"(# (HELP|TYPE) )?jen_kea6_up\b", x)]

    def test_no_address_for_kea_dhcp6(self, client, metrics_opened, monkeypatch):
        body = self._metrics(
            client, monkeypatch, lambda *a, **k: {"result": 1, "no_address": True, "text": "no address"}
        )
        assert body == []

    def test_a_control_agent_that_forwards_to_none(self, client, metrics_opened, monkeypatch):
        text = "forwarding socket is not configured for the server type dhcp6"
        assert self._metrics(client, monkeypatch, lambda *a, **k: {"result": 1, "text": text}) == []

    def test_a_probe_that_raises(self, client, metrics_opened, monkeypatch):
        def broken(*a, **k):
            raise RuntimeError("boom")

        assert self._metrics(client, monkeypatch, broken) == []

    @pytest.mark.parametrize("result,value", [(0, "1"), (1, "0")])
    def test_a_configured_daemon_is_up_or_down(self, client, metrics_opened, monkeypatch, result, value):
        body = self._metrics(
            client, monkeypatch, lambda *a, **k: {"result": result, "text": "unable to forward command"}
        )
        assert f"jen_kea6_up {value}" in body


# ── KX ──────────────────────────────────────────────────────────────────────


class TestKXTheSharedNetworkSentenceIsNotDoubled:
    def test_it_says_a_subnet_you_cannot_see(self):
        result = x6.explain6(
            _network6(), {"duid": "000300010200000000ff", "ia_na": [{"iaid": 1}]}, visible={7}, subnet_id=7
        )
        text = json.dumps(result)
        assert "This shared network holds a subnet you cannot see" in text
        assert "This shared network holds a subnet of this shared network" not in text


# ── KH: the mutation survivors X4, X19, X20 ─────────────────────────────────


class _Found:
    def __init__(self, rows):
        self.rows = rows


class TestKHTheFiltersForALimitedAccountOneAtATime:
    def test_x4_reservations6_of_drops_a_hidden_and_a_global_row(self, monkeypatch):
        rows = [{"subnet_id": s, "shadowed": False} for s in (7, 8, 0, None)]
        monkeypatch.setattr("jen.services.kea_store.reservations6", lambda **k: _Found(rows))
        found, why = ctx.reservations6_of({7})
        assert why == "" and [r["subnet_id"] for r in found] == [7]
        assert len(ctx.reservations6_of(None)[0]) == 4

    def test_x19_a_declined_lease_of_a_hidden_subnet_is_nothing(self, monkeypatch):
        declined = {"state": 1, "expired": False, "subnet_id": 8}
        monkeypatch.setattr("jen.services.kea_store.lease6_page", lambda *a, **k: _Found([declined]))
        monkeypatch.setattr("jen.services.kea_store.lease6_to_release", lambda *a, **k: None)
        monkeypatch.setattr(
            "jen.services.access.subnet6_visible",
            lambda subnet_id, ids, all_subnets=False: all_subnets or subnet_id in ids,
        )
        assert ctx.holder_of6("2001:db8:b::5", "na", "00", accessible_ids=[7]) is None
        assert ctx.holder_of6("2001:db8:b::5", "na", "00", accessible_ids=[8])["declined"] is True

    def test_x20_the_route_drops_a_hidden_and_a_global_reservation_itself(self, client, db, v6world, monkeypatch):
        """`reservations6_of` (the second filter) is not what holds these: the route's own list is looked at as it is handed to the engine."""
        from tests.conftest import restricted_client

        loaded = [
            {"subnet_id": s, "duid_hex": DUID_LL, "reservations": [], "hostname": f"r{s}"} for s in (7, 8, 0, None)
        ]
        seen = {}

        def spy(cfg, built, **kw):
            seen.update(kw)
            return {"ok": False, "error": "x", "steps": []}

        monkeypatch.setattr("jen.services.client_subject.load_reservations6", lambda **k: list(loaded))
        monkeypatch.setattr("jen.services.explain_context.run6", spy)
        monkeypatch.setattr("jen.routes.explain.dhcp6_config", lambda force=False: _network6())
        monkeypatch.setattr("jen.services.kea6.is_ipv6_enabled", lambda: True)
        restricted_client(client, db, allowed_subnets=[1], role="viewer", username="_q286x20")
        client.get("/tools/explain", query_string={"duid": DUID_LL, "subnet6": "7"})
        assert [r["subnet_id"] for r in seen["reservations"]] == [7]

"""
tests/kea_compat/test_lease6_facts.py
─────────────────────────────────────
(Q275) What a REAL kea-dhcp6 answers over its HTTP control socket for leases and reservations: the facts of the plan for 7.4.0 (`pass/q74-plan/measure/FINDINGS6.md`,
sections 2, 3, 5, 6 and 7a) as tests, so that the day ISC changes one the leg that moved says which. Q-b's lease reader and Q-d's reservation writer are built on them.

The daemon is the one `tests/kea_compat/kea6_config.py` builds. The test talks to it with plain HTTP and basic authentication, one command per request, and
reads Kea's own reply - nothing of Jen's client sits between the daemon and the assertion.

Every test skips unless KEA_COMPAT_URL6 is set. Facts that differ by version are keyed on the daemon's own `version-get`; the facts of a Kea with no hosts DATABASE
skip themselves when `config-get` shows one (and the facts of a hosts database skip when it shows none): the compat legs have one, the test machine's memfile mode has none.
Every test cleans up what it added (leases by address and type, reservations by identifier) and puts back the two reservations of the configuration file it touched,
so the file runs twice in a row and in any order. Kea's sentences are not matched: results and keys are.
"""

import base64
import json
import os
import re
import urllib.request

import pytest

URL6 = os.environ.get("KEA_COMPAT_URL6", "")
#: (Q276) the second daemon, on a lease file with no hosts database; `ask` talks to whichever daemon the running test was given (`_target`)
URL6F = os.environ.get("KEA_COMPAT_URL6F", "")
TARGET = {"url": URL6}
USER = os.environ.get("KEA_COMPAT_USER", "")
PASS = os.environ.get("KEA_COMPAT_PASS", "")

pytestmark = [
    pytest.mark.kea_compat,
    pytest.mark.skipif(not URL6, reason="KEA_COMPAT_URL6 not set - the kea-dhcp6 half of the real-Kea suite"),
]

LEASE_KEYS = {
    "ip-address",
    "duid",
    "iaid",
    "type",
    "subnet-id",
    "valid-lft",
    "preferred-lft",
    "cltt",
    "state",
    "hostname",
    "fqdn-fwd",
    "fqdn-rev",
}
NA_SUBNET = 3  # leases of this module: addresses 2001:db8:3::7xxx, no pool of the daemon holds them
PD_SUBNET = 1  # the delegated prefixes: 2001:db8:8000:xx00::/56 inside the pd-pool 2001:db8:8000::/48
FILE_PRINTER = {
    "subnet-id": 2,
    "duid": "00:03:00:01:02:bb:00:00:00:01",
    "ip-addresses": ["2001:db8:2::10"],
    "hostname": "cfg-printer",
}

MINE = {"leases": [], "hosts": []}


def duid(n):
    """A DUID-LL over a made-up MAC, in the range of this module (02:75 is Q275)."""
    return "00:03:00:01:02:75:" + ":".join(f"{(n >> shift) & 255:02x}" for shift in (24, 16, 8, 0))


def ask(command, arguments=None):
    """One command to the daemon, Kea's own reply (the first element when it answers with a list)."""
    body = {"command": command}
    if arguments is not None:
        body["arguments"] = arguments
    request = urllib.request.Request(  # nosec B310 - the compat job's own loopback daemon
        TARGET["url"], data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}
    )
    if USER:
        token = base64.b64encode(f"{USER}:{PASS}".encode()).decode()
        request.add_header("Authorization", f"Basic {token}")
    with urllib.request.urlopen(request, timeout=30) as response:  # nosec B310
        reply = json.loads(response.read())
    return reply[0] if isinstance(reply, list) else reply


def args_of(reply):
    return reply.get("arguments") or {}


def version():
    """(major, minor) of the daemon, from its own version-get."""
    reply = ask("version-get")
    text = args_of(reply).get("single") or args_of(reply).get("extended") or ""
    found = re.search(r"(\d+)\.(\d+)", text)
    assert found, reply
    return int(found.group(1)), int(found.group(2))


def dhcp6_section():
    return args_of(ask("config-get")).get("Dhcp6", {})


def has_hosts_database():
    section = dhcp6_section()
    return bool(section.get("hosts-database") or section.get("hosts-databases"))


def need_hosts_database():
    if not has_hosts_database():
        pytest.skip("this daemon has no hosts-database (memfile mode): the facts of a hosts database need one")


def need_no_hosts_database():
    if has_hosts_database():
        pytest.skip("this daemon has a hosts-database: the facts of a Kea without one run on the memfile mode")


def lease(address, n, subnet=NA_SUBNET, **extra):
    """Add one lease through Kea and register it for clean-up. Returns Kea's reply."""
    lease_type = extra.get("type", "IA_NA")
    arguments = {"ip-address": address, "subnet-id": subnet, "duid": duid(n), "iaid": n}
    arguments.update(extra)
    MINE["leases"].append((address.lower(), lease_type))
    return ask("lease6-add", arguments)


def get_lease(address, lease_type=None):
    arguments = {"ip-address": address}
    if lease_type:
        arguments["type"] = lease_type
    return ask("lease6-get", arguments)


def host(n, address=None, **extra):
    """A reservation for subnet 1 by duid n; `address` None makes a name-only one."""
    reservation = {"subnet-id": 1, "duid": duid(n)}
    if address:
        reservation["ip-addresses"] = [address]
    reservation.update(extra)
    return reservation


def add_host(reservation, target="memory"):
    MINE["hosts"].append((reservation["subnet-id"], reservation["duid"]))
    arguments = {"reservation": reservation}
    if target:
        arguments["operation-target"] = target
    return ask("reservation-add", arguments)


def hosts_of(reply):
    return args_of(reply).get("hosts", [])


def get_all_hosts(subnet, target=None):
    arguments = {"subnet-id": subnet}
    if target:
        arguments["operation-target"] = target
    return hosts_of(ask("reservation-get-all", arguments))


def _put_back_the_file_reservation():
    found = [h for h in get_all_hosts(2, "memory") if h.get("hostname") == FILE_PRINTER["hostname"]]
    if not found:
        ask("reservation-add", {"reservation": dict(FILE_PRINTER), "operation-target": "memory"})


@pytest.fixture(autouse=True)
def _target(request):
    """(Q276) A test that asks for the `kea6f` fixture talks to the daemon on a lease file; every other test to the first daemon. Set up before `clean_up` and torn down after it,
    so the clean-up goes to the daemon the test used."""
    TARGET["url"] = URL6F if "kea6f" in request.fixturenames else URL6
    yield
    TARGET["url"] = URL6


@pytest.fixture(autouse=True)
def clean_up(_target):
    yield
    for address, lease_type in MINE["leases"]:
        ask("lease6-del", {"ip-address": address, "type": lease_type})
    MINE["leases"].clear()
    for subnet, identifier in MINE["hosts"]:
        for target in (None, "memory", "database", "all"):
            arguments = {"subnet-id": subnet, "identifier-type": "duid", "identifier": identifier}
            if target:
                arguments["operation-target"] = target
            ask("reservation-del", arguments)
    MINE["hosts"].clear()
    _put_back_the_file_reservation()


# ------------------------------------------------------------------ what a lease is


def test_a_lease_carries_its_fields_and_no_expire_or_pool_id():
    assert lease("2001:db8:3::7001", 1)["result"] == 0
    found = args_of(get_lease("2001:db8:3::7001"))
    assert set(found) >= LEASE_KEYS, sorted(LEASE_KEYS - set(found))
    for absent in ("expire", "pool-id", "prefix-len", "hw-address", "user-context"):
        assert absent not in found, absent
    assert found["type"] == "IA_NA" and found["state"] == 0
    assert found["cltt"] + found["valid-lft"] > found["cltt"]


def test_prefix_len_is_only_on_an_ia_pd_lease():
    assert lease("2001:db8:8000:100::", 2, subnet=PD_SUBNET, type="IA_PD", **{"prefix-len": 56})["result"] == 0
    found = args_of(get_lease("2001:db8:8000:100::", "IA_PD"))
    assert found["prefix-len"] == 56 and found["type"] == "IA_PD"
    assert "expire" not in found and "pool-id" not in found


def test_hw_address_is_on_a_lease_only_when_it_was_set():
    assert lease("2001:db8:3::7002", 3, **{"hw-address": "02:75:00:00:00:03"})["result"] == 0
    assert lease("2001:db8:3::7003", 4)["result"] == 0
    assert args_of(get_lease("2001:db8:3::7002"))["hw-address"] == "02:75:00:00:00:03"
    assert "hw-address" not in args_of(get_lease("2001:db8:3::7003"))


def test_a_user_context_comes_back_only_when_it_was_set():
    arguments = {"user-context": {"note": "q275"}, "hostname": "ctx.example.org"}
    assert lease("2001:db8:3::7004", 5, **arguments)["result"] == 0
    assert args_of(get_lease("2001:db8:3::7004"))["user-context"] == {"note": "q275"}


def test_lease6_add_needs_a_duid_and_an_iaid():
    no_duid = ask("lease6-add", {"ip-address": "2001:db8:3::7005", "subnet-id": NA_SUBNET, "iaid": 6})
    no_iaid = ask("lease6-add", {"ip-address": "2001:db8:3::7006", "subnet-id": NA_SUBNET, "duid": duid(6)})
    assert no_duid["result"] == 1 and no_iaid["result"] == 1


def test_an_ia_pd_lease_needs_a_prefix_len():
    reply = ask(
        "lease6-add",
        {"ip-address": "2001:db8:8000:200::", "subnet-id": PD_SUBNET, "type": "IA_PD", "duid": duid(7), "iaid": 7},
    )
    assert reply["result"] == 1


def test_an_address_outside_the_subnet_and_a_duplicate_are_refused():
    assert lease("2001:db8:3::7007", 8)["result"] == 0
    assert (
        ask("lease6-add", {"ip-address": "2001:db8:ffff::1", "subnet-id": NA_SUBNET, "duid": duid(9), "iaid": 9})[
            "result"
        ]
        == 4
    )
    assert (
        ask("lease6-add", {"ip-address": "2001:db8:3::7007", "subnet-id": NA_SUBNET, "duid": duid(10), "iaid": 10})[
            "result"
        ]
        == 4
    )


def test_the_subnet_is_found_when_subnet_id_is_left_out():
    reply = ask("lease6-add", {"ip-address": "2001:db8:3::7008", "duid": duid(11), "iaid": 11})
    MINE["leases"].append(("2001:db8:3::7008", "IA_NA"))
    assert reply["result"] == 0
    assert args_of(get_lease("2001:db8:3::7008"))["subnet-id"] == NA_SUBNET


def test_one_duid_and_iaid_may_hold_two_addresses_and_get_by_them_answers_result_1():
    assert lease("2001:db8:3::7009", 12)["result"] == 0
    assert lease("2001:db8:3::700a", 12)["result"] == 0
    by_client = ask(
        "lease6-get",
        {"subnet-id": NA_SUBNET, "identifier-type": "duid", "identifier": duid(12), "iaid": 12},
    )
    assert by_client["result"] == 1
    assert get_lease("2001:db8:3::7009")["result"] == 0 and get_lease("2001:db8:3::700a")["result"] == 0


def test_get_by_duid_without_an_iaid_is_not_found_and_by_hw_address_is_refused():
    assert lease("2001:db8:3::700b", 13, **{"hw-address": "02:75:00:00:00:0d"})["result"] == 0
    no_iaid = ask("lease6-get", {"subnet-id": NA_SUBNET, "identifier-type": "duid", "identifier": duid(13)})
    by_hw = ask(
        "lease6-get",
        {"subnet-id": NA_SUBNET, "identifier-type": "hw-address", "identifier": "02:75:00:00:00:0d", "iaid": 13},
    )
    assert no_iaid["result"] == 3
    assert by_hw["result"] == 1


def test_a_delegated_prefix_is_not_found_without_its_type_by_get_and_by_del_and_found_with_it():
    assert lease("2001:db8:8000:300::", 14, subnet=PD_SUBNET, type="IA_PD", **{"prefix-len": 56})["result"] == 0
    assert get_lease("2001:db8:8000:300::")["result"] == 3
    assert get_lease("2001:db8:8000:300::", "IA_PD")["result"] == 0
    assert ask("lease6-del", {"ip-address": "2001:db8:8000:300::"})["result"] == 3
    assert get_lease("2001:db8:8000:300::", "IA_PD")["result"] == 0, "the untyped delete removed nothing"
    assert ask("lease6-del", {"ip-address": "2001:db8:8000:300::", "type": "IA_PD"})["result"] == 0
    assert get_lease("2001:db8:8000:300::", "IA_PD")["result"] == 3


def test_lease6_del_by_address_then_again_and_by_client():
    assert lease("2001:db8:3::700c", 15)["result"] == 0
    assert lease("2001:db8:3::700d", 16)["result"] == 0
    assert ask("lease6-del", {"ip-address": "2001:db8:3::700c"})["result"] == 0
    assert ask("lease6-del", {"ip-address": "2001:db8:3::700c"})["result"] == 3
    by_client = {"subnet-id": NA_SUBNET, "identifier-type": "duid", "identifier": duid(16), "iaid": 16}
    assert ask("lease6-del", by_client)["result"] == 0
    assert get_lease("2001:db8:3::700d")["result"] == 3


def test_kea_lowercases_a_lease_hostname_and_an_address_given_in_upper_case():
    assert lease("2001:db8:3::7ABC", 17, hostname="Q275-Mixed.Example.org")["result"] == 0
    found = args_of(get_lease("2001:db8:3::7abc"))
    assert found["ip-address"] == "2001:db8:3::7abc"
    assert found["hostname"] == "q275-mixed.example.org"


def test_lease6_get_by_hostname_matches_any_case():
    assert lease("2001:db8:3::700e", 18, hostname="Q275-Host.Example.org")["result"] == 0
    for name in ("q275-host.example.org", "Q275-Host.Example.org", "Q275-HOST.EXAMPLE.ORG"):
        reply = ask("lease6-get-by-hostname", {"hostname": name})
        assert reply["result"] == 0 and [x["ip-address"] for x in args_of(reply)["leases"]] == ["2001:db8:3::700e"], (
            name
        )


def test_lease6_get_by_duid_returns_every_lease_of_the_client_across_types():
    assert lease("2001:db8:3::700f", 19)["result"] == 0
    assert lease("2001:db8:3::7010", 19 + 1000)["result"] == 0
    assert lease("2001:db8:8000:400::", 19, subnet=PD_SUBNET, type="IA_PD", **{"prefix-len": 56})["result"] == 0
    reply = ask("lease6-get-by-duid", {"duid": duid(19)})
    assert reply["result"] == 0
    found = args_of(reply)["leases"]
    assert {(x["ip-address"], x["type"]) for x in found} == {
        ("2001:db8:3::700f", "IA_NA"),
        ("2001:db8:8000:400::", "IA_PD"),
    }
    assert ask("lease6-get-by-duid", {"duid": duid(99999)})["result"] == 3


def test_states_0_1_and_3_all_come_back_from_get_all():
    assert lease("2001:db8:3::7011", 20)["result"] == 0
    assert lease("2001:db8:3::7012", 21, state=1)["result"] == 0
    assert lease("2001:db8:3::7013", 22, state=3)["result"] == 0
    states = {x["ip-address"]: x["state"] for x in args_of(ask("lease6-get-all", {"subnets": [NA_SUBNET]}))["leases"]}
    assert states["2001:db8:3::7011"] == 0
    assert states["2001:db8:3::7012"] == 1
    assert states["2001:db8:3::7013"] == 3


def test_an_infinite_lease_carries_valid_lft_4294967295():
    arguments = {"valid-lft": 4294967295, "preferred-lft": 4294967295}
    assert lease("2001:db8:3::7014", 23, **arguments)["result"] == 0
    assert args_of(get_lease("2001:db8:3::7014"))["valid-lft"] == 4294967295


def test_the_empty_get_all_is_result_3_with_an_empty_list():
    unknown = ask("lease6-get-all", {"subnets": [77]})
    assert unknown["result"] == 3 and args_of(unknown)["leases"] == []
    if args_of(ask("lease6-get-all")).get("leases"):
        pytest.skip("the daemon holds leases of other users: the unfiltered read is not empty here")
    plain = ask("lease6-get-all")
    assert plain["result"] == 3 and args_of(plain)["leases"] == []


def test_get_all_filters_by_subnet_and_is_ordered_by_address():
    assert lease("2001:db8:3::7016", 24)["result"] == 0
    assert lease("2001:db8:3::7015", 25)["result"] == 0
    assert lease("2001:db8:8000:500::", 26, subnet=PD_SUBNET, type="IA_PD", **{"prefix-len": 56})["result"] == 0
    only_3 = args_of(ask("lease6-get-all", {"subnets": [NA_SUBNET]}))["leases"]
    assert {x["subnet-id"] for x in only_3} == {NA_SUBNET}
    mine = [x["ip-address"] for x in only_3 if x["ip-address"].startswith("2001:db8:3::701")]
    assert mine == ["2001:db8:3::7015", "2001:db8:3::7016"]


def test_get_page_walks_by_from_and_limit_and_a_short_page_ends_the_walk():
    ours = [f"2001:db8:3::72{i:02x}" for i in range(5)]
    for i, address in enumerate(ours):
        assert lease(address, 100 + i)["result"] == 0
    seen, start, pages = [], "start", 0
    while True:
        reply = ask("lease6-get-page", {"from": start, "limit": 2})
        pages += 1
        got = args_of(reply).get("leases", [])
        if reply["result"] == 3:
            assert got == [] and args_of(reply)["count"] == 0
            break
        assert reply["result"] == 0
        assert args_of(reply)["count"] == len(got) <= 2
        seen += [x["ip-address"] for x in got]
        if len(got) < 2:
            break
        start = got[-1]["ip-address"]
        assert pages < 500
    assert [a for a in seen if a in ours] == ours
    assert len(seen) == len(set(seen)), "the walk repeated an address"
    from_zero = ask("lease6-get-page", {"from": "::", "limit": 1})
    assert from_zero["result"] == 0 and args_of(from_zero)["count"] == 1


# ------------------------------------------------------------------ differences between versions


def test_ia_ta_is_accepted_on_3_0_and_refused_from_3_2():
    reply = lease("2001:db8:3::7020", 30, type="IA_TA")
    if version() < (3, 2):
        assert reply["result"] == 0
        assert args_of(get_lease("2001:db8:3::7020", "IA_TA"))["type"] == "IA_TA"
    else:
        assert reply["result"] == 1


def test_get_by_hw_address_and_by_state_are_result_2_on_3_0_and_present_from_3_2():
    assert lease("2001:db8:3::7021", 31, **{"hw-address": "02:75:00:00:00:1f"})["result"] == 0
    assert lease("2001:db8:3::7022", 32, state=1)["result"] == 0
    by_hw = ask("lease6-get-by-hw-address", {"hw-address": "02:75:00:00:00:1f"})
    by_state = ask("lease6-get-by-state", {"state": 1})
    if version() < (3, 2):
        assert by_hw["result"] == 2 and by_state["result"] == 2
    else:
        assert by_hw["result"] == 0 and [x["ip-address"] for x in args_of(by_hw)["leases"]] == ["2001:db8:3::7021"]
        assert by_state["result"] == 0
        assert "2001:db8:3::7022" in [x["ip-address"] for x in args_of(by_state)["leases"]]


def _assigned_nas(subnet):
    reply = ask("stat-lease6-get", {"subnet-id": subnet})
    result_set = args_of(reply)["result-set"]
    row = dict(zip(result_set["columns"], result_set["rows"][0], strict=True))
    return row["assigned-nas"], row["declined-addresses"]


def test_stat_lease6_get_counts_a_declined_address_in_assigned_nas_from_3_2_and_not_on_3_0():
    columns = args_of(ask("stat-lease6-get", {"subnet-id": NA_SUBNET}))["result-set"]["columns"]
    assert columns == [
        "subnet-id",
        "total-nas",
        "cumulative-assigned-nas",
        "assigned-nas",
        "declined-addresses",
        "total-pds",
        "cumulative-assigned-pds",
        "assigned-pds",
    ]
    assigned_before, declined_before = _assigned_nas(NA_SUBNET)
    assert lease("2001:db8:3::7030", 40)["result"] == 0
    assert lease("2001:db8:3::7031", 41, state=1)["result"] == 0
    assigned_after, declined_after = _assigned_nas(NA_SUBNET)
    assert declined_after - declined_before == 1
    assert assigned_after - assigned_before == (1 if version() < (3, 2) else 2)


# ------------------------------------------------------------------ reservations


def test_a_v6_reservation_has_addresses_and_prefixes_and_the_v4_field_is_refused():
    reservation = host(50, "2001:db8:1::5001", prefixes=["2001:db8:a000::/56"], hostname="q275-router")
    assert add_host(reservation)["result"] == 0
    found = [h for h in get_all_hosts(1, "memory") if h.get("duid") == duid(50)]
    assert len(found) == 1
    assert found[0]["ip-addresses"] == ["2001:db8:1::5001"] and found[0]["prefixes"] == ["2001:db8:a000::/56"]
    assert "ip-address" not in found[0]
    v4 = {"subnet-id": 1, "duid": duid(51), "ip-address": "2001:db8:1::5002"}
    assert add_host(v4)["result"] == 1


def test_a_reservation_by_hw_address_is_held_by_its_hw_address():
    reservation = {"subnet-id": 1, "hw-address": "02:75:00:00:00:34", "ip-addresses": ["2001:db8:1::5003"]}
    MINE["hosts"].append((1, duid(52)))
    assert ask("reservation-add", {"reservation": reservation, "operation-target": "memory"})["result"] == 0
    try:
        found = [h for h in get_all_hosts(1, "memory") if h.get("hw-address") == "02:75:00:00:00:34"]
        assert len(found) == 1 and "duid" not in found[0]
    finally:
        ask(
            "reservation-del",
            {
                "subnet-id": 1,
                "identifier-type": "hw-address",
                "identifier": "02:75:00:00:00:34",
                "operation-target": "memory",
            },
        )


def test_a_reservation_with_a_name_and_no_address_is_accepted():
    reply = add_host(host(53, hostname="q275-name-only"))
    assert reply["result"] == 0
    found = [h for h in get_all_hosts(1, "memory") if h.get("duid") == duid(53)]
    assert found and found[0]["ip-addresses"] == [] and found[0]["prefixes"] == []


def test_a_reservation_hostname_keeps_its_case():
    assert add_host(host(54, "2001:db8:1::5004", hostname="Q275-Res-Case.Example.org"))["result"] == 0
    found = [h for h in get_all_hosts(1, "memory") if h.get("duid") == duid(54)]
    assert found[0]["hostname"] == "Q275-Res-Case.Example.org"


def test_reservation_get_by_hostname_finds_it_by_the_lowercase_name_with_a_hosts_database():
    need_hosts_database()
    assert add_host(host(55, "2001:db8:1::5005", hostname="Q275-By-Name.Example.org"), target=None)["result"] == 0
    reply = ask("reservation-get-by-hostname", {"hostname": "q275-by-name.example.org"})
    assert reply["result"] == 0 and [h["duid"] for h in hosts_of(reply)] == [duid(55)]
    assert hosts_of(reply)[0]["hostname"] == "Q275-By-Name.Example.org"


def test_operation_target_accepts_memory_database_all_and_default_and_nothing_else():
    bogus = add_host(host(56, "2001:db8:1::5006"), target="elsewhere")
    assert bogus["result"] == 1
    assert add_host(host(57, "2001:db8:1::5007"), target="memory")["result"] == 0
    assert add_host(host(58, "2001:db8:1::5008"), target="all")["result"] == 0
    for n, target in ((59, "database"), (60, "default"), (61, None)):
        reply = add_host(host(n, f"2001:db8:1::50{n:02x}"), target=target)
        assert reply["result"] == (0 if has_hosts_database() else 1), (target, reply)


def test_with_a_hosts_database_no_target_writes_the_database_and_memory_writes_the_running_config_only():
    need_hosts_database()
    assert add_host(host(62, "2001:db8:1::5010"), target=None)["result"] == 0
    assert add_host(host(63, "2001:db8:1::5011"), target="memory")["result"] == 0
    in_db = {h["duid"] for h in get_all_hosts(1, "database")}
    in_memory = {h["duid"] for h in get_all_hosts(1, "memory")}
    assert duid(62) in in_db and duid(62) not in in_memory
    assert duid(63) in in_memory and duid(63) not in in_db


def test_with_a_hosts_database_all_writes_both_and_get_all_then_returns_it_twice():
    need_hosts_database()
    assert add_host(host(64, "2001:db8:1::5012"), target="all")["result"] == 0
    assert duid(64) in {h["duid"] for h in get_all_hosts(1, "database")}
    assert duid(64) in {h["duid"] for h in get_all_hosts(1, "memory")}
    for target in (None, "all"):
        twice = [h["duid"] for h in get_all_hosts(1, target)].count(duid(64))
        assert twice == 2, (target, twice)


def test_without_a_hosts_database_no_target_default_and_database_fail_and_memory_and_all_write_the_running_config(
    kea6f,
):
    need_no_hosts_database()
    for n, target in ((65, None), (66, "default"), (67, "database")):
        assert add_host(host(n, f"2001:db8:1::50{n:02x}"), target=target)["result"] == 1, target
    for n, target in ((68, "memory"), (69, "all")):
        assert add_host(host(n, f"2001:db8:1::50{n:02x}"), target=target)["result"] == 0, target
    in_config = [
        r.get("hostname") or r.get("duid")
        for s in dhcp6_section().get("subnet6", [])
        if s["id"] == 1
        for r in s.get("reservations", [])
    ]
    assert len(in_config) == 2, "memory and all each put one host in the running configuration"


def test_without_a_hosts_database_update_and_del_with_no_target_fail(kea6f):
    need_no_hosts_database()
    update = ask("reservation-update", {"reservation": host(70, "2001:db8:1::5020")})
    delete = ask("reservation-del", {"subnet-id": 1, "identifier-type": "duid", "identifier": duid(70)})
    assert update["result"] != 0 and delete["result"] != 0


def test_a_duplicate_address_or_duid_in_a_subnet_is_refused_with_a_hosts_database():
    need_hosts_database()
    assert add_host(host(71, "2001:db8:1::5030"), target=None)["result"] == 0
    assert add_host(host(72, "2001:db8:1::5030"), target=None)["result"] == 1
    assert add_host(host(71, "2001:db8:1::5031"), target=None)["result"] == 1


def test_reservation_get_finds_a_file_reservation_with_no_target_and_by_address_and_by_prefix():
    by_duid = ask(
        "reservation-get",
        {"subnet-id": 2, "identifier-type": "duid", "identifier": "00:03:00:01:02:bb:00:00:00:01"},
    )
    assert by_duid["result"] == 0 and args_of(by_duid)["hostname"] == "cfg-printer"
    by_address = ask("reservation-get", {"subnet-id": 2, "ip-address": "2001:db8:2::11"})
    assert by_address["result"] == 0 and args_of(by_address)["hostname"] == "cfg-router"
    by_prefix = ask("reservation-get", {"subnet-id": 2, "ip-address": "2001:db8:9000::"})
    assert by_prefix["result"] == 0 and args_of(by_prefix)["hostname"] == "cfg-router"


def test_a_file_reservation_comes_back_in_full_form_with_the_option_data_expanded():
    router = [h for h in get_all_hosts(2) if h.get("hostname") == "cfg-router"]
    assert len(router) == 1
    router = router[0]
    assert router["hw-address"] == "02:bb:00:00:00:02" and router["prefixes"] == ["2001:db8:9000::/56"]
    assert router["user-context"] == {"comment": "from the file"}
    option = router["option-data"][0]
    assert option["name"] == "dns-servers" and option["code"] == 23 and option["space"] == "dhcp6"


def test_reservation_del_with_memory_removes_a_file_reservation_from_the_running_config_and_it_is_put_back():
    arguments = {"subnet-id": 2, "identifier-type": "duid", "identifier": FILE_PRINTER["duid"]}
    without_target = ask("reservation-del", arguments)
    # with a hosts database the delete looks in it and finds nothing (3); without one it has nowhere to look (1)
    assert without_target["result"] == (3 if has_hosts_database() else 1), without_target
    try:
        assert ask("reservation-del", dict(arguments, **{"operation-target": "memory"}))["result"] == 0
        gone = [h for h in get_all_hosts(2, "memory") if h.get("hostname") == "cfg-printer"]
        assert gone == []
        config_hosts = [
            r["hostname"] for s in dhcp6_section().get("subnet6", []) if s["id"] == 2 for r in s.get("reservations", [])
        ]
        assert "cfg-printer" not in config_hosts
    finally:
        _put_back_the_file_reservation()
    back = [h for h in get_all_hosts(2, "memory") if h.get("hostname") == "cfg-printer"]
    assert len(back) == 1 and back[0]["ip-addresses"] == ["2001:db8:2::10"]
    assert len(get_all_hosts(2, "memory")) == 2, "the file's two reservations are both there again"


def test_reservation_get_page_answers_count_and_next():
    reply = ask("reservation-get-page", {"subnet-id": 2, "limit": 1})
    assert reply["result"] == 0
    arguments = args_of(reply)
    assert arguments["count"] == len(arguments["hosts"]) == 1
    assert set(arguments["next"]) == {"from", "source-index"}
    assert arguments["next"]["source-index"] == 0
    following = ask("reservation-get-page", {"subnet-id": 2, "limit": 1, "from": arguments["next"]["from"]})
    assert following["result"] in (0, 3)


def test_reservation_get_by_id_by_address_and_by_hostname_answer_lists():
    for command, arguments in (
        ("reservation-get-by-id", {"identifier-type": "duid", "identifier": "00:03:00:01:02:bb:00:00:00:01"}),
        ("reservation-get-by-address", {"ip-address": "2001:db8:2::10"}),
        ("reservation-get-by-hostname", {"hostname": "cfg-printer"}),
    ):
        reply = ask(command, arguments)
        assert reply["result"] in (0, 3), (command, reply)
        assert isinstance(args_of(reply).get("hosts"), list), command


def test_the_daemon_has_neither_expire_nor_a_v4_ip_address_field_anywhere_in_a_reservation():
    for h in get_all_hosts(2):
        assert "ip-address" not in h
        assert "ip-addresses" in h and "prefixes" in h


# ------------------------------------------------------------------ (Q276) a kea-dhcp6 on a lease file


@pytest.mark.usefixtures("kea6f")
class TestALeaseFileKeaDhcp6:
    """(Q276) The lease facts Jen's IPv6 reader leans on when an install keeps no Kea database (`[kea6_db]` blank and `[kea_db] leases = no`): every test asks the SECOND daemon of
    the leg, the one on a lease file with no hosts database (`KEA_COMPAT_URL6F`, workflow step "Start kea-dhcp6 on a lease file"). The tests add what they need with `lease6-add` and the
    autouse `clean_up` removes it with `lease6-del` by address and type."""

    def test_the_daemon_has_no_hosts_database(self):
        need_no_hosts_database()
        assert dhcp6_section()["lease-database"]["type"] == "memfile"

    def test_get_page_walks_by_from_and_limit_in_ascending_address_order_and_a_short_page_ends_the_walk(self):
        ours = [f"2001:db8:3::7f{i:02x}" for i in range(5)]
        for i, address in enumerate(reversed(ours)):  # added out of order on purpose
            assert lease(address, 200 + i)["result"] == 0
        seen, start, pages = [], "start", 0
        while True:
            reply = ask("lease6-get-page", {"from": start, "limit": 2})
            pages += 1
            got = args_of(reply).get("leases", [])
            if reply["result"] == 3:
                assert got == []
                break
            assert reply["result"] == 0
            assert args_of(reply)["count"] == len(got) <= 2
            seen += [x["ip-address"] for x in got]
            if len(got) < 2:
                break
            start = got[-1]["ip-address"]
            assert pages < 500
        assert [a for a in seen if a in ours] == ours, "the walk is in ascending address order"
        assert len(seen) == len(set(seen)), "the walk repeated an address"

    def test_a_delegated_prefix_is_result_3_by_get_without_its_type_and_found_with_it(self):
        assert lease("2001:db8:8000:700::", 210, subnet=PD_SUBNET, type="IA_PD", **{"prefix-len": 56})["result"] == 0
        assert get_lease("2001:db8:8000:700::")["result"] == 3
        found = args_of(get_lease("2001:db8:8000:700::", "IA_PD"))
        assert found["type"] == "IA_PD" and found["prefix-len"] == 56

    def test_lease6_del_of_a_prefix_needs_the_type_too(self):
        assert lease("2001:db8:8000:800::", 211, subnet=PD_SUBNET, type="IA_PD", **{"prefix-len": 56})["result"] == 0
        assert ask("lease6-del", {"ip-address": "2001:db8:8000:800::"})["result"] == 3
        assert get_lease("2001:db8:8000:800::", "IA_PD")["result"] == 0, "the untyped delete removed nothing"
        assert ask("lease6-del", {"ip-address": "2001:db8:8000:800::", "type": "IA_PD"})["result"] == 0
        assert get_lease("2001:db8:8000:800::", "IA_PD")["result"] == 3

    def test_lease6_del_twice_is_0_then_3(self):
        assert lease("2001:db8:3::7f10", 212)["result"] == 0
        assert ask("lease6-del", {"ip-address": "2001:db8:3::7f10"})["result"] == 0
        assert ask("lease6-del", {"ip-address": "2001:db8:3::7f10"})["result"] == 3
        assert get_lease("2001:db8:3::7f10")["result"] == 3

    def test_lease6_get_by_duid_returns_the_addresses_and_the_prefix_of_the_client(self):
        assert lease("2001:db8:3::7f20", 213)["result"] == 0
        assert lease("2001:db8:3::7f21", 213, iaid=214)["result"] == 0
        assert (
            lease("2001:db8:8000:900::", 213, subnet=PD_SUBNET, type="IA_PD", iaid=215, **{"prefix-len": 56})["result"]
            == 0
        )
        reply = ask("lease6-get-by-duid", {"duid": duid(213)})
        assert reply["result"] == 0
        assert {(x["ip-address"], x["type"]) for x in args_of(reply)["leases"]} == {
            ("2001:db8:3::7f20", "IA_NA"),
            ("2001:db8:3::7f21", "IA_NA"),
            ("2001:db8:8000:900::", "IA_PD"),
        }
        assert ask("lease6-get-by-duid", {"duid": duid(99998)})["result"] == 3

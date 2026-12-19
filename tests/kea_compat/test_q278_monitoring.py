"""
tests/kea_compat/test_q278_monitoring.py
────────────────────────────────────────
(Q278) What Jen's IPv6 monitoring reads from ONE real kea-dhcp6, with nothing faked between Jen's code and the daemon: is it up (`kea6.probe_kea6_health`) and how big are its
pools (`kea_store.pool6_subnets`, `pool6_capacities`, `pool6_use`).

The workflow runs this file three times, each time with `KEA_COMPAT_URL6` pointed at another daemon of the leg: the one on the leg's database (the main run), the one on a lease
file (the run of the IPv6 engines on the lease file) and the one started with NO hook library at all (the run with `KEA_COMPAT_NO_LEASE_CMDS=1`, container `kea6n`). The same
tests run against all three; a test that needs the lease commands skips on the third and the test that needs their absence skips on the first two.

The pool sizes are compared with the daemon's OWN numbers: `statistic-get-all` answers `subnet[N].total-nas` and `subnet[N].total-pds` with no hook library loaded (measured on kea-dhcp6
3.0.5, 3.2.1 and 3.3.4, `pass/q278/k/FACTS.md` K2.4), so the comparison is made on the daemon that has no hooks as well. `stat-lease6-get` needs `stat_cmds` and is asked only where that
hook is loaded. A pool larger than `pools6.FINITE_MAX` has no capacity (`Capacity6.na` is None) but still has its exact size (`na_total`), which is compared too.

Every test skips unless KEA_COMPAT_URL6 is set. Every lease this module adds is deleted after the test that added it, on a pass and on a failure. Kea's sentences are not matched:
results, keys and Jen's own sentences are.
"""

import base64
import json
import os
import re
import socket
import urllib.request

import pytest

from jen import extensions
from jen.services import kea as kea_svc
from jen.services import kea6, kea_store, pools6
from jen.services.kea_store import api_engine6
from jen.services.kea_store.model import Scope, StoreUnavailable

URL6 = os.environ.get("KEA_COMPAT_URL6", "")
URL4 = os.environ.get("KEA_COMPAT_URL", "")
USER = os.environ.get("KEA_COMPAT_USER", "")
PASS = os.environ.get("KEA_COMPAT_PASS", "")
NO_HOOK = os.environ.get("KEA_COMPAT_NO_LEASE_CMDS", "") == "1"
RESULTS = os.environ.get("KEA_COMPAT_RESULTS", "")
VERSION = os.environ.get("KEA_COMPAT_VERSION", "unknown")
#: the Kea version the leg runs: the workflow suffixes the version of a run with its kind (`3.0.5-leasefile`, `3.0.5-nohook`)
KEA_NUMBER = VERSION.split("-")[0]

pytestmark = [
    pytest.mark.kea_compat,
    pytest.mark.skipif(not URL6, reason="KEA_COMPAT_URL6 not set - the kea-dhcp6 half of the real-Kea suite"),
]
needs_hook = pytest.mark.skipif(
    NO_HOOK, reason="this daemon was started without lease_cmds (KEA_COMPAT_NO_LEASE_CMDS=1)"
)
needs_no_hook = pytest.mark.skipif(not NO_HOOK, reason="KEA_COMPAT_NO_LEASE_CMDS is not 1: this daemon has the hooks")

EVERY = Scope.ALL
FACTS = {}
SERVER = {
    "id": 1,
    "name": "the compat kea-dhcp6",
    "api_url": URL4,
    "api_user": USER,
    "api_pass": PASS,
    "api6_url": URL6,
    "api6_user": USER,
    "api6_pass": PASS,
}
EXTRA = []  # (address, kind) of every lease a test added: deleted after the test


def ask(command, arguments=None):
    """One command to the daemon by plain HTTP, Kea's own reply: what the TEST asks, nothing of Jen's client in between."""
    body = {"command": command}
    if arguments is not None:
        body["arguments"] = arguments
    request = urllib.request.Request(  # nosec B310 - the compat job's own loopback daemon
        URL6, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}
    )
    if USER:
        request.add_header("Authorization", "Basic " + base64.b64encode(f"{USER}:{PASS}".encode()).decode())
    with urllib.request.urlopen(request, timeout=60) as response:  # nosec B310
        reply = json.loads(response.read())
    return reply[0] if isinstance(reply, list) else reply


def duid(n) -> str:
    """A DUID-LL over a made-up MAC (02:78:00:00:00:nn), in the range of this module."""
    return f"00:03:00:01:02:78:00:00:00:{n:02x}"


def add(n, address, subnet, kind="IA_NA", **extra):
    """Add one lease through Kea, registered for deletion after the test."""
    arguments = {
        "ip-address": address,
        "subnet-id": subnet,
        "duid": duid(n),
        "iaid": n,
        "type": kind,
        "valid-lft": 3600,
    }
    arguments.update(extra)
    EXTRA.append((address, kind))
    reply = ask("lease6-add", arguments)
    assert reply.get("result") == 0, (address, reply.get("text"))


def forget():
    """What Jen kept of kea-dhcp6: its configuration, its leases, its probes."""
    api_engine6.SNAPSHOT6.drop()
    kea_store.drop_reservations6()
    kea_svc._HEALTH_CACHE.clear()


@pytest.fixture(scope="module", autouse=True)
def jen_at_kea6():
    """Jen pointed at the compat kea-dhcp6 and nothing else: direct mode, the one server, `[kea6_db]` blank (so the lease engine is the API one)."""
    names = (
        "KEA_CONNECTION_MODE",
        "KEA_SERVERS",
        "KEA6_DB_HOST",
        "KEA6_DB_HOLDS_LEASES",
        "KEA6_DB_WITHHELD",
        "KEA6_DB_PORT",
        "KEA6_DB_USER",
        "KEA6_DB_PASS",
        "KEA6_DB_NAME",
        "KEA6_DB_SSL_CA",
        "KEA_DB_HOST",
        "KEA_DB_PORT",
        "KEA_DB_USER",
        "KEA_DB_PASS",
        "KEA_DB_NAME",
        "KEA_DB_SSL_CA",
    )
    saved = {name: getattr(extensions, name, None) for name in names}
    real_server = kea_svc.get_active_kea_server
    extensions.KEA_CONNECTION_MODE = "direct"
    extensions.KEA_SERVERS = [SERVER]
    extensions.KEA6_DB_HOST, extensions.KEA6_DB_HOLDS_LEASES, extensions.KEA6_DB_WITHHELD = "", True, ""
    kea_svc.get_active_kea_server = lambda: SERVER
    forget()
    yield
    kea_svc.get_active_kea_server = real_server
    for name, value in saved.items():
        setattr(extensions, name, value)
    forget()
    if RESULTS and FACTS:
        out = os.path.join(os.path.dirname(RESULTS), f"monitoring6-{VERSION}.json")
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(FACTS, fh, indent=1, sort_keys=True, default=str)


@pytest.fixture(autouse=True)
def _after_each():
    """A test's own leases go after the test, on a pass and on a failure, and Jen's reading of Kea is forgotten both before and after."""
    forget()
    yield
    while EXTRA:
        address, kind = EXTRA.pop()
        ask("lease6-del", {"ip-address": address, "type": kind})
    forget()


def daemon_subnets() -> dict:
    """`{subnet id: the subnet6 object}` of the daemon's own `config-get`, asked by the test (shared networks have none in the compat configuration)."""
    reply = ask("config-get")
    assert reply.get("result") == 0, reply.get("text")
    return {subnet["id"]: subnet for subnet in reply["arguments"]["Dhcp6"]["subnet6"]}


def daemon_statistics() -> dict:
    """`{statistic name: its newest value}` of the daemon's `statistic-get-all`: a core command, answered with no hook library loaded."""
    reply = ask("statistic-get-all")
    assert reply.get("result") == 0, reply.get("text")
    out = {}
    for name, samples in (reply.get("arguments") or {}).items():
        if isinstance(samples, list) and samples and isinstance(samples[0], list):
            out[name] = samples[0][0]
    return out


# ── is kea-dhcp6 up ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestKeaDhcp6IsUp:
    def test_the_probe_says_up_with_a_version_line_that_starts_with_the_legs_version(self):
        if not re.fullmatch(r"\d+\.\d+\.\d+", KEA_NUMBER):
            pytest.skip(f"KEA_COMPAT_VERSION is {VERSION!r}: the version of the leg is not known")
        found = kea6.probe_kea6_health(SERVER)
        assert found["configured"] is True and found["up"] is True, found
        assert found["version"].startswith(KEA_NUMBER), found["version"]
        assert found["text"] == ""
        FACTS["version_line"] = found["version"]

    def test_what_a_page_reads_is_what_the_probe_learned(self):
        before = kea6.cached_kea6_health(SERVER)
        assert (before["configured"], before["up"]) == (None, None), "nothing is known before a probe"
        kea6.probe_kea6_health(SERVER)
        after = kea6.cached_kea6_health(SERVER)
        assert (after["configured"], after["up"]) == (True, True)
        assert after["version"] and after["checked_at"]

    def test_a_port_nothing_listens_on_is_down_and_never_not_configured(self):
        with socket.socket() as hold:
            hold.bind(("127.0.0.1", 0))
            closed = f"http://127.0.0.1:{hold.getsockname()[1]}/"
        found = kea6.probe_kea6_health(dict(SERVER, api6_url=closed))
        assert (found["configured"], found["up"], found["version"]) == (True, False, None)
        assert found["text"]

    def test_a_server_with_no_kea_dhcp6_address_is_not_configured(self):
        found = kea6.probe_kea6_health(dict(SERVER, api6_url=""))
        assert (found["configured"], found["up"]) == (False, None)

    def test_the_probe_of_a_dhcp4_socket_is_recorded(self):
        """Recorded, not asserted: in direct mode Jen sends no `service` key and a daemon's `version-get` does not name the daemon (FACTS.md K3.1), so the dhcp4 socket may answer
        as up. What it says is a fact of this version (the monitoring's blind spot when `api6_url` names the wrong daemon), written to the results file."""
        if not URL4:
            pytest.skip("KEA_COMPAT_URL not set")
        found = kea6.probe_kea6_health(dict(SERVER, api6_url=URL4))
        assert found["configured"] is True
        # (Q279) the probe names kea-dhcp6: only a 3.0 daemon, which ignores the key, may still answer as up
        assert found["up"] is False or str(found["version"]).startswith("3.0."), found
        FACTS["probe_of_the_dhcp4_socket"] = {"up": found["up"], "version": found["version"]}


# ── how big its pools are ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestThePoolsOfARealKeaDhcp6:
    def test_the_pools_are_the_ones_the_daemon_has(self):
        theirs = daemon_subnets()
        ours = kea_store.pool6_subnets()
        assert set(ours) == set(theirs) and ours, "the same subnets"
        for subnet_id, subnet in theirs.items():
            assert ours[subnet_id]["id"] == subnet_id
            assert ours[subnet_id]["pools"] == [pool["pool"] for pool in subnet.get("pools") or []]
            assert ours[subnet_id]["pd-pools"] == [
                {key: pool.get(key) for key in ("prefix", "prefix-len", "delegated-len")}
                for pool in subnet.get("pd-pools") or []
            ]
        assert any(subnet["pools"] for subnet in ours.values()), "the compat daemon has an address pool"
        assert any(subnet["pd-pools"] for subnet in ours.values()), "the compat daemon has a delegated-prefix pool"

    def test_the_capacities_are_the_daemons_own_totals(self):
        statistics = daemon_statistics()
        capacities = kea_store.pool6_capacities()
        assert capacities
        finite_na = finite_pd = beyond = 0
        for subnet_id, capacity in capacities.items():
            total_nas = statistics[f"subnet[{subnet_id}].total-nas"]
            total_pds = statistics[f"subnet[{subnet_id}].total-pds"]
            assert (capacity.na_total, capacity.pd_total) == (total_nas, total_pds), subnet_id
            if 1 <= total_nas <= pools6.FINITE_MAX:
                assert capacity.na == total_nas, subnet_id
                finite_na += 1
            else:
                assert capacity.na is None, subnet_id
                beyond += total_nas > pools6.FINITE_MAX
            if 1 <= total_pds <= pools6.FINITE_MAX:
                assert capacity.pd == total_pds, subnet_id
                finite_pd += 1
            else:
                assert capacity.pd is None, subnet_id
        assert finite_na and finite_pd, "a finite address pool and a finite delegated-prefix pool were compared"
        assert beyond, "a pool over the bound was compared: no percentage, and its exact size still agrees"
        FACTS["capacities"] = {str(k): [v.na, v.pd, v.na_total, v.pd_total] for k, v in capacities.items()}

    @needs_hook
    def test_stat_lease6_get_agrees_where_its_hook_is_loaded(self):
        reply = ask("stat-lease6-get")
        assert reply.get("result") == 0, "the hooked daemons of the compat job load stat_cmds"
        result_set = reply["arguments"]["result-set"]
        columns = result_set["columns"]
        rows = {row[columns.index("subnet-id")]: dict(zip(columns, row, strict=True)) for row in result_set["rows"]}
        capacities = kea_store.pool6_capacities()
        assert set(rows) >= set(capacities)
        for subnet_id, capacity in capacities.items():
            assert (rows[subnet_id]["total-nas"], rows[subnet_id]["total-pds"]) == (
                capacity.na_total,
                capacity.pd_total,
            )

    @needs_hook
    def test_the_use_counts_the_leases_that_sit_inside_the_pools(self):
        before = kea_store.pool6_use(scope=EVERY)
        assert 1 in before, "subnet 1 has a finite address pool and a finite delegated-prefix pool"
        capacity = kea_store.pool6_capacities()[1]
        add(1, "2001:db8:1::1abc", 1)  # inside the address pool (::1000 to ::ffff)
        add(2, "2001:db8:1::2", 1)  # in the subnet and outside every pool
        add(3, "2001:db8:8000:2900::", 1, kind="IA_PD", **{"prefix-len": 56})  # inside the delegated-prefix pool
        add(
            4, "2001:db8:8000:2a00::", 1, kind="IA_PD", **{"prefix-len": 60}
        )  # a prefix of another length than the pool delegates
        forget()
        after = kea_store.pool6_use(scope=EVERY)[1]
        assert (after["na"], after["pd"]) == (capacity.na, capacity.pd)
        assert after["na_used"] == before[1]["na_used"] + 1
        assert after["pd_used"] == before[1]["pd_used"] + 1
        FACTS["use_after_four_leases"] = after

    @needs_no_hook
    def test_with_no_hook_library_the_sizes_are_still_read_and_the_use_says_why_it_was_not(self, kea6n):
        assert kea6n == URL6, "this run asks the daemon the workflow started with no hook library"
        assert kea_store.pool6_capacities(), "the pools are in the configuration: no hook is needed to read them"
        with pytest.raises(StoreUnavailable) as raised:
            kea_store.pool6_use(scope=EVERY)
        assert raised.value.sentence == api_engine6.NO_HOOK.format(server=SERVER["name"])
        assert api_engine6.SNAPSHOT6.facts() is None, "a failed walk is never kept"

# ruff: noqa: F811 - the fixtures `plugin_app`, `pclient`, `yes_world`, `both`, `world` and `world6` are imported by name from earlier tests
"""
tests/test_q279_plugins_watchdog.py
───────────────────────────────────
Q279 (7.4.0-beta.2), Jen's side of Host Watchdog 1.3.0, the BUNDLED copy, through the real app (every bundled plugin enabled, as
`tests/test_authz_matrix_plugins.py` does), the real database, the real `jen.plugin_api` and real local sockets.

  TestThePickerSaysWhyItIsEmpty    BV12: Kea's reservations unread -> a sentence under the address field; readable (none, or some) -> nothing
  TestAProbeThatBrokeIsNotADown    BU19: a ping that does not come back is "no reply"; any other exception of Jen's own is "could not probe",
                                   through a real `_tick` that stores no check and sends no alert
  TestTheAddressOfATarget          the validation table (good, zone, link-local, IPv4-mapped, garbage) through the real add route
  TestAttributionThroughThePair    an IPv6 address is stored under the IPv4 subnet its IPv6 subnet is paired with; paired, unpaired, unknown;
                                   a scoped account that may and one that may not see the target; the lookup agrees with `plugin_api.subnet6_for_ip`
  TestTheIpv6Picker                with IPv6 on, Kea's IPv6 reservations through the real door (each ADDRESS, never a prefix), scoped by the pair;
                                   a failed read says so; with IPv6 off none of it is asked
  TestIpv6Probes                   the probe commands run for real against ::1 on this machine
  TestMigrationFive                the next migration, twice, on a table that holds rows, through the real runner
  TestIpv6OffIsTheOldPage          the page of Watchdog 1.2.0 (tests/fixtures/q279/watchdog_1_2_0_index.html) against the page now, byte for byte

STAND-INS, named where used: Kea is the same one `tests/test_q272_plugins.py` and `tests/test_q277_page.py` use (the lease and reservation commands answered over
the test database; kea-dhcp6 in memory, `tests/_kea_hosts6_standin.py`); `ping` is a one-line script that sleeps, first on PATH, for the timeout.
"""

import html
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from jen import extensions, plugin_api
from jen.services.plugins import run_plugin_migrations
from tests.conftest import restricted_client
from tests.test_authz_matrix_plugins import pclient, plugin_app  # noqa: F401
from tests.test_q267 import kea, world  # noqa: F401
from tests.test_q269_n import yes_world  # noqa: F401
from tests.test_q272 import both  # noqa: F401
from tests.test_q272_plugins import _all, _connect, _exec, _load, _one
from tests.test_q277_page import V4 as V4_277
from tests.test_q277_page import _set_ipv6
from tests.test_q277_page import world as world6  # noqa: F401


def _plain(page):
    """The page with its signed tokens (CSRF) and its session clock made alike: they carry the second they were made in."""
    page = re.sub(r"[\w-]{8,}\.[\w-]{4,}\.[\w-]{20,}", "TOKEN", page)
    page = re.sub(r"\b1[0-9]{9}\b", "EPOCH", page)  # the session clock the page carries, in seconds
    return re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", "ISO", page)  # and the time it was made


ROOT = Path(__file__).resolve().parent.parent
PAGE = "/network/watchdog/"
GOLDEN = ROOT / "tests" / "fixtures" / "q279" / "watchdog_1_2_0_index.html"
LABEL = "q279w-"

# the topology of tests/test_q277_page.py: v4 subnets 1, 2, 3 and v6 subnets 10 (paired 1), 3 (paired 2), 2 (paired 3), 1 (unpaired)
IN_10 = "2001:db8:277:a::5"  # v6 subnet 10, paired with v4 subnet 1
IN_3 = "2001:db8:277:b::5"  # v6 subnet 3, paired with v4 subnet 2
IN_2 = "2001:db8:277:c::5"  # v6 subnet 2, paired with v4 subnet 3
IN_1 = "2001:db8:277:d::5"  # v6 subnet 1, unpaired
NOWHERE = "2001:db8:99::5"  # in no v6 subnet
V4_ONE = "192.168.1.77"

_counter = [0]


def _login(pclient, db, role="admin", subnets=None):
    """Sign `pclient` in as a new account: `subnets` None is every subnet, else the v4 subnet ids it may see."""
    _counter[0] += 1
    name = f"q279w{_counter[0]}"
    with db.cursor() as cur:
        cur.execute("DELETE FROM users WHERE username=%s", (name,))
    db.commit()
    restricted_client(pclient, db, allowed_subnets=subnets, role=role, username=name)


def _key(db, name, subnets):
    """An API key (write) over `subnets` (None: every subnet) and the headers that carry it."""
    import hashlib

    raw = f"q279w-key-{name}-0123456789abcdef"
    with db.cursor() as cur:
        cur.execute("DELETE FROM api_keys WHERE name=%s", (f"q279w_{name}",))
        cur.execute(
            "INSERT INTO api_keys (name, key_hash, key_prefix, created_by, subnet_access, active, can_write) "
            "VALUES (%s, %s, %s, 1, %s, 1, 1)",
            (
                f"q279w_{name}",
                hashlib.sha256(raw.encode()).hexdigest(),
                raw[:8],
                json.dumps(subnets) if subnets is not None else None,
            ),
        )
    db.commit()
    return {"Authorization": f"Bearer {raw}", "Content-Type": "application/json"}


@pytest.fixture
def clean(plugin_app, db):
    """No target of this module's left behind, before and after."""

    def _wipe():
        with db.cursor() as cur:
            cur.execute("SELECT id FROM wd_targets WHERE label LIKE %s", (LABEL + "%",))
            ids = [r["id"] for r in cur.fetchall()]
            for table, column in (("wd_checks", "target_id"), ("wd_state", "target_id"), ("wd_targets", "id")):
                for target_id in ids:
                    cur.execute(f"DELETE FROM {table} WHERE {column}=%s", (target_id,))  # nosec B608 - fixed names of this test
            cur.execute("DELETE FROM users WHERE username LIKE 'q279w%%'")
            cur.execute("DELETE FROM api_keys WHERE name LIKE 'q279w\\_%%'")
        db.commit()

    _wipe()
    yield
    _wipe()


def _add(pclient, ip, label=None, probe="ping"):
    """POST the add form; the page the redirect lands on, unescaped."""
    label = label or LABEL + ip.replace(":", "-").replace(".", "-")
    response = pclient.post(
        PAGE + "targets/add",
        data={"ip": ip, "label": label, "probe": probe, "interval_min": "5", "fails_to_down": "3"},
        follow_redirects=True,
    )
    return html.unescape(response.data.decode("utf-8", "replace"))


def _row(db, ip):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT ip, subnet_id, label FROM wd_targets WHERE ip=%s", (ip,))
        return cur.fetchone()


def _count(db):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT COUNT(*) AS n FROM wd_targets WHERE label LIKE %s", (LABEL + "%",))
        return cur.fetchone()["n"]


def _notes(page):
    return re.findall(r'<div class="form-hint" data-wd-note="candidates-unread">(.*?)</div>', page, re.S)


# ── BV12 ─────────────────────────────────────────────────────────────────────


class TestThePickerSaysWhyItIsEmpty:
    """STAND-IN: Kea's `config-get` of the world (`tests/test_q269_n.YesWorld`), which `go_down()` makes answer a transport failure."""

    def test_a_kea_that_did_not_answer_is_a_sentence_under_the_field(self, both, pclient, db, clean):
        _login(pclient, db, "admin")
        both.go_down()
        page = html.unescape(pclient.get(PAGE).data.decode())
        notes = _notes(page)
        assert len(notes) == 1, "one sentence for the IPv4 half, none for the IPv6 half (IPv6 is off)"
        assert "did not answer" in notes[0], "the store's own sentence leads"
        assert "The list below leaves out Kea's reservations. An address can still be typed." in notes[0]
        assert "details are in Jen's log" not in notes[0], "a StoreUnavailable carries a sentence of its own"

    def test_the_control_a_kea_that_answers_has_no_sentence_and_the_list_is_there(self, both, pclient, db, clean):
        _login(pclient, db, "admin")
        page = html.unescape(pclient.get(PAGE).data.decode())
        assert _notes(page) == []
        assert "q269n-dbonly" in page, "the reservation of Kea's database is offered"
        assert "cfg-one" in page or "aa:bb:cc" in page

    def test_an_install_with_no_reservation_at_all_says_nothing(self, yes_world, pclient, db, clean):
        _login(pclient, db, "admin")
        page = html.unescape(pclient.get(PAGE).data.decode())
        assert _notes(page) == [], "none reserved and a store that answered is not a failure"

    def test_the_sentence_is_gone_when_kea_is_back(self, both, pclient, db, clean):
        _login(pclient, db, "admin")
        both.go_down()
        assert len(_notes(pclient.get(PAGE).data.decode())) == 1
        both.come_back()
        assert _notes(pclient.get(PAGE).data.decode()) == []

    def test_a_viewer_never_reads_kea_for_the_picker(self, both, pclient, db, clean):
        _login(pclient, db, "viewer")
        both.go_down()
        page = pclient.get(PAGE).data.decode()
        assert "candidates-unread" not in page and "wd-candidates" not in page

    def test_an_error_with_no_sentence_never_puts_its_text_on_the_page(self, both, pclient, db, clean, monkeypatch):
        _login(pclient, db, "admin")
        module = sys.modules["jen_plugin_watchdog"]

        def broken():
            raise RuntimeError("Access denied for user 'jen'@'10.9.9.9' marker-q279-bv12")

        monkeypatch.setattr(module, "_reservations4", broken)
        page = html.unescape(pclient.get(PAGE).data.decode())
        assert "marker-q279-bv12" not in page and "Access denied" not in page
        notes = _notes(page)
        assert len(notes) == 1 and "Jen could not read Kea's reservations; the details are in Jen's log." in notes[0]


# ── BU19 ─────────────────────────────────────────────────────────────────────


def _stand_in_ping(tmp_path, monkeypatch, body):
    script = tmp_path / "ping"
    script.write_text("#!/bin/sh\n" + body + "\n")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])


linux_only = pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="the probes run `ping` and sockets of a Linux host"
)


def _connect_breaks_on_a_nul(monkeypatch):
    """A TCP connect that fails inside Jen: `socket.create_connection` raises a `ValueError` for a host that holds a NUL byte.
    Python 3.10.22 and 3.12.16 do not raise one by themselves (the connect ended in an `OSError`, which is a socket's answer), so
    the test makes it. Every other host, the database's among them, is connected as before."""
    real = socket.create_connection

    def connect(address, *args, **kwargs):
        if "\x00" in str(address[0]):
            raise ValueError(f"host name must not contain null character: {address[0]!r}")
        return real(address, *args, **kwargs)

    monkeypatch.setattr(socket, "create_connection", connect)


@linux_only
class TestAProbeThatBrokeIsNotADown:
    """The ping stand-in is a script first on PATH (the real `ping` of this machine answers or not by the network it is on)."""

    def test_a_ping_that_does_not_come_back_in_time_is_no_reply(self, tmp_path, monkeypatch):
        _stand_in_ping(tmp_path, monkeypatch, "sleep 30")
        module = _load("watchdog")
        assert module._probe_target({"ip": "10.1.0.5", "probe": "ping"}) == (False, None, "no reply")

    def test_a_ping_the_stand_in_answers_is_up_and_one_that_says_no_is_down(self, tmp_path, monkeypatch):
        module = _load("watchdog")
        _stand_in_ping(tmp_path, monkeypatch, 'echo "64 bytes from x: icmp_seq=1 ttl=64 time=0.25 ms"; exit 0')
        assert module._probe_target({"ip": "10.1.0.5", "probe": "ping"}) == (True, 0.25, "")
        _stand_in_ping(tmp_path, monkeypatch, "exit 1")
        assert module._probe_target({"ip": "10.1.0.5", "probe": "ping"}) == (False, None, "no reply")

    def test_an_exception_of_jens_own_in_a_ping_is_could_not_probe_and_never_shows_its_text(self):
        module = _load("watchdog")
        got = module._probe_target({"ip": "10.1.0.5\x00marker-q279-bu19", "probe": "ping"})
        assert got[0] is None and got[1] is None
        assert got[2].startswith("could not probe: the probe failed inside Jen (ValueError)")
        assert "marker-q279-bu19" not in got[2] and "null" not in got[2].lower()

    def test_an_exception_of_jens_own_in_a_tcp_probe_is_could_not_probe(self, monkeypatch):
        module = _load("watchdog")
        _connect_breaks_on_a_nul(monkeypatch)
        got = module._probe_target({"ip": "10.1.0.5\x00marker-q279-bu19", "probe": "tcp:22,80"})
        assert got[0] is None
        assert got[2].startswith("could not probe: the probe failed inside Jen (")
        assert "marker-q279-bu19" not in got[2]

    def test_a_stored_probe_that_cannot_be_read_is_could_not_probe(self):
        module = _load("watchdog")
        assert module._probe_target({"ip": "10.1.0.5", "probe": "bogus"}) == (
            None,
            None,
            "could not probe: invalid probe configuration",
        )

    def test_the_control_a_closed_port_is_a_down_host(self):
        module = _load("watchdog")
        with socket.socket() as bound:
            bound.bind(("127.0.0.1", 0))
            port = bound.getsockname()[1]
        got = module._probe_target({"ip": "127.0.0.1", "probe": f"tcp:{port}"})
        assert got[0] is False and "refused" in got[2].lower()

    def test_a_tick_stores_no_check_and_sends_no_alert_for_a_probe_that_broke(self, plugin_app, db, clean, monkeypatch):
        """The real `_tick` on the real tables: an `up` target whose probe breaks stays `up`, with no check and no alert."""
        module = sys.modules["jen_plugin_watchdog"]
        _connect_breaks_on_a_nul(monkeypatch)
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO wd_targets (ip, label, probe, interval_min, fails_to_down, source) VALUES (%s, %s, 'tcp:22', 5, 1, 'manual')",
                ("10.1.0.5\x00x", LABEL + "broken"),
            )
            target_id = cur.lastrowid
            cur.execute(
                "INSERT INTO wd_state (target_id, state, consecutive_fails, since) VALUES (%s, 'up', 0, UTC_TIMESTAMP())",
                (target_id,),
            )
        db.commit()
        sent = []
        real = module._alert_transition
        module._alert_transition = lambda target, state: sent.append((target["id"], state))
        try:
            module._tick()
        finally:
            module._alert_transition = real
        state = _one(db, "SELECT state, consecutive_fails, last_error FROM wd_state WHERE target_id=%s", (target_id,))
        assert state["state"] == "up" and state["consecutive_fails"] == 0, "a probe that broke is not a failure"
        assert state["last_error"].startswith("could not probe"), "the reason is kept on the row"
        assert not _all(db, "SELECT id FROM wd_checks WHERE target_id=%s", (target_id,)), "and no check is stored"
        assert sent == [], "and no down alert goes out"


# ── the address of a target ──────────────────────────────────────────────────


class TestTheAddressOfATarget:
    @pytest.mark.parametrize(
        "typed, stored",
        [
            ("2001:DB8:277:A:0::5", "2001:db8:277:a::5"),
            ("2001:0db8:0277:000a:0000:0000:0000:0005", "2001:db8:277:a::5"),
            (" 2001:db8:277:a::5 ", "2001:db8:277:a::5"),
            (V4_ONE, V4_ONE),
        ],
    )
    def test_good_addresses_are_stored_compressed_in_lower_case(self, world6, pclient, db, clean, typed, stored):
        _login(pclient, db, "admin")
        page = _add(pclient, typed)
        assert "Now watching" in page, page[:300]
        assert _row(db, stored) is not None and _count(db) == 1

    @pytest.mark.parametrize(
        "typed, why",
        [
            ("fe80::1%eth0", "zone index"),
            ("2001:db8:277:a::1%eth0", "zone index"),
            ("fe80::1", "link-local"),
            ("febf::1", "link-local"),
            ("::ffff:192.168.1.5", "Enter it as 192.168.1.5."),
            ("::ffff:c0a8:105", "Enter it as 192.168.1.5."),
            ("garbage", "Invalid IP address."),
            ("2001:db8::g", "Invalid IP address."),
            ("[2001:db8::1]", "Invalid IP address."),
            ("2001:db8::/64", "Invalid IP address."),
            ("", "Invalid IP address."),
        ],
    )
    def test_the_others_are_refused_and_the_page_says_why(self, world6, pclient, db, clean, typed, why):
        _login(pclient, db, "admin")
        page = _add(pclient, typed or " ")
        assert why in page, page[:400]
        assert _count(db) == 0

    def test_two_spellings_of_one_host_are_one_target(self, world6, pclient, db, clean):
        _login(pclient, db, "admin")
        assert "Now watching" in _add(pclient, "2001:db8:277:a::5")
        assert "already being watched" in _add(pclient, "2001:DB8:277:A:0:0:0:5")
        assert _count(db) == 1

    def test_an_ipv6_address_is_accepted_with_ipv6_off_as_it_needs_no_kea(self, world6, pclient, db, clean):
        _set_ipv6(False)
        _login(pclient, db, "admin")
        assert "Now watching" in _add(pclient, IN_10)
        assert _row(db, IN_10)["subnet_id"] == 1

    def test_the_json_api_says_why_too(self, world6, pclient, db, clean):
        headers = _key(db, "all", None)
        for ip, answer in (("fe80::1%eth0", "zone index"), ("fe80::1", "link-local"), ("nope", "invalid ip")):
            response = pclient.post("/api/v1/plugins/watchdog/targets", data=json.dumps({"ip": ip}), headers=headers)
            assert response.status_code == 400 and answer in response.get_json()["error"], response.data
        ok = pclient.post(
            "/api/v1/plugins/watchdog/targets",
            data=json.dumps({"ip": "2001:DB8:277:A::6", "label": LABEL + "api"}),
            headers=headers,
        )
        assert ok.status_code == 200 and ok.get_json()["ip"] == "2001:db8:277:a::6", ok.data
        assert _row(db, "2001:db8:277:a::6")["subnet_id"] == 1

    def test_a_key_scoped_to_subnet_1_adds_only_where_the_pair_is_subnet_1(self, world6, pclient, db, clean):
        headers = _key(db, "one", [1])
        for ip, status in ((IN_10, 200), (IN_3, 403), (IN_2, 403), (IN_1, 403), (NOWHERE, 403)):
            response = pclient.post(
                "/api/v1/plugins/watchdog/targets", data=json.dumps({"ip": ip, "label": LABEL + "k"}), headers=headers
            )
            assert response.status_code == status, (ip, response.status_code, response.data)
            assert (_row(db, ip) is not None) == (status == 200), ip


# ── the subnet an address belongs to ─────────────────────────────────────────


class TestAttributionThroughThePair:
    @pytest.mark.parametrize(
        "ip, subnet",
        [(IN_10, 1), (IN_3, 2), (IN_2, 3), (IN_1, None), (NOWHERE, None), (V4_ONE, 1)],
    )
    def test_the_stored_subnet_is_the_pair_of_the_ipv6_subnet(self, world6, pclient, db, clean, ip, subnet):
        _login(pclient, db, "admin")
        assert "Now watching" in _add(pclient, ip)
        assert _row(db, ip)["subnet_id"] == subnet

    def test_a_scoped_account_adds_only_where_the_pair_is_theirs(self, world6, pclient, db, clean):
        _login(pclient, db, "admin", subnets=[1, 2])
        assert "Now watching" in _add(pclient, IN_10)
        assert "Now watching" in _add(pclient, IN_3)
        for ip in (IN_2, IN_1, NOWHERE):
            page = _add(pclient, ip)
            assert "not in a subnet you can access" in page, ip
            assert _row(db, ip) is None, f"{ip} was stored for an account that may not see it"

    def test_it_is_listed_to_the_accounts_that_may_see_the_pair_and_to_no_other(self, world6, pclient, db, clean):
        _login(pclient, db, "admin")
        for ip in (IN_10, IN_3, IN_1, NOWHERE):
            assert "Now watching" in _add(pclient, ip, label=LABEL + "list-" + ip[-6:].replace(":", ""))
        seen = {}
        for who, subnets in (("both", [1, 2]), ("one", [1]), ("two", [2]), ("other", [3]), ("all", None)):
            _login(pclient, db, "admin", subnets=subnets)
            seen[who] = set(re.findall(LABEL + r"list-[0-9a-f]+", pclient.get(PAGE).data.decode()))
        names = {ip: LABEL + "list-" + ip[-6:].replace(":", "") for ip in (IN_10, IN_3, IN_1, NOWHERE)}
        assert seen["one"] == {names[IN_10]}
        assert seen["two"] == {names[IN_3]}
        assert seen["both"] == {names[IN_10], names[IN_3]}
        assert seen["other"] == set(), "an account of subnet 3 only sees none of them"
        assert seen["all"] == set(names.values()), (
            "an unpaired target and one in no subnet are for an account with every subnet"
        )

    def test_a_scoped_account_cannot_pause_or_remove_the_target_of_a_subnet_it_may_not_see(
        self, world6, pclient, db, clean
    ):
        _login(pclient, db, "admin")
        _add(pclient, IN_3)
        target_id = _row(db, IN_3) and _one(db, "SELECT id FROM wd_targets WHERE ip=%s", (IN_3,))["id"]
        _login(pclient, db, "admin", subnets=[1])
        pclient.post(f"{PAGE}targets/{target_id}/delete", follow_redirects=True)
        pclient.post(f"{PAGE}targets/{target_id}/toggle", follow_redirects=True)
        assert _row(db, IN_3) is not None
        assert _one(db, "SELECT enabled FROM wd_targets WHERE ip=%s", (IN_3,))["enabled"] == 1
        assert pclient.get(f"{PAGE}targets/{target_id}/history").status_code == 404

    def test_the_plugins_lookup_agrees_with_the_one_in_jen(self, world6):
        """`derive_subnet_id` is the plugin's pure copy of `plugin_api.subnet6_for_ip` + the pair: one answer for every address."""
        module = _load("watchdog")
        subnet6 = plugin_api.subnet6_map()
        extra = {900: {"name": "wide", "cidr": "2001:db8:277::/48", "paired_subnet4_id": 3}}
        subnet6_with_nested = {**subnet6, **extra}
        original = extensions.SUBNET6_MAP
        extensions.SUBNET6_MAP = subnet6_with_nested
        try:
            for ip in (IN_10, IN_3, IN_2, IN_1, NOWHERE, "2001:db8:277:ffff::1", "2001:db8:278::1", "::1", "fd00::1"):
                sid = plugin_api.subnet6_for_ip(ip)
                paired = subnet6_with_nested[sid]["paired_subnet4_id"] if sid in subnet6_with_nested else None
                assert module.derive_subnet_id(ip, V4_277, subnet6_with_nested) == paired, ip
        finally:
            extensions.SUBNET6_MAP = original


# ── the picker, with IPv6 on ─────────────────────────────────────────────────


def _options(page):
    return re.findall(r'<option value="([^"]+)">([^<]*)</option>', page)


class TestTheIpv6Picker:
    """STAND-IN: kea-dhcp6 in memory (`tests/_kea_hosts6_standin.Kea6WithHosts`: alpha and by-mac in its file, beta and hidden-db in its database)."""

    def test_each_address_of_an_ipv6_reservation_is_offered_under_the_pair(self, world6, pclient, db, clean):
        _login(pclient, db, "admin")
        page = html.unescape(pclient.get(PAGE).data.decode())
        offered = {value: label for value, label in _options(page) if ":" in value}
        assert offered.get("2001:db8:277:a::10") == "alpha"
        assert offered.get("2001:db8:277:a::11") == "beta"
        assert "2001:db8:277:c::10" in offered and "2001:db8:277:d::10" in offered, (
            "an unrestricted admin is offered every subnet's"
        )
        assert not any("/" in value for value in offered), "never a delegated prefix (by-mac holds only one)"

    def test_a_scoped_admin_is_offered_only_what_the_pair_makes_theirs(self, world6, pclient, db, clean):
        _login(pclient, db, "admin", subnets=[1, 2])
        offered = {value for value, _label in _options(html.unescape(pclient.get(PAGE).data.decode())) if ":" in value}
        assert offered == {"2001:db8:277:a::10", "2001:db8:277:a::11"}, offered

    def test_with_ipv6_off_nothing_of_kea_dhcp6_is_asked(self, world6, pclient, db, clean):
        _set_ipv6(False)
        _login(pclient, db, "admin")
        world6.kea.calls.clear()
        page = html.unescape(pclient.get(PAGE).data.decode())
        assert not any(":" in value for value, _label in _options(page))
        assert [name for name, _args in world6.kea.calls] == [], "no command went to kea-dhcp6"
        assert "IPv6" not in page

    def test_a_kea_dhcp6_that_did_not_answer_is_a_sentence_of_its_own(self, world6, pclient, db, clean):
        world6.kea.fail["config-get"] = {"result": -1, "text": "timed out", "transport": True}
        _login(pclient, db, "admin")
        notes = _notes(html.unescape(pclient.get(PAGE).data.decode()))
        six = [n for n in notes if "IPv6 reservations" in n]
        assert len(six) == 1 and "The list below leaves out Kea's IPv6 reservations." in six[0], notes

    def test_the_page_says_it_probes_both_when_ipv6_is_on(self, world6, pclient, db, clean):
        _login(pclient, db, "admin")
        page = html.unescape(pclient.get(PAGE).data.decode())
        assert "Host Watchdog probes IPv4 and IPv6 addresses." in page
        assert "IPv4 addresses only" not in page and 'placeholder="10.0.0.5 or 2001:db8::5"' in page


# ── the probes, for real, against ::1 ────────────────────────────────────────


def _has_ipv6_loopback():
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as probe:
            probe.bind(("::1", 0))
        return True
    except OSError:
        return False


ping_present = shutil.which("ping") is not None
needs_v6 = pytest.mark.skipif(
    not (_has_ipv6_loopback() and sys.platform.startswith("linux")), reason="this host has no IPv6 loopback"
)


@needs_v6
class TestIpv6Probes:
    def test_a_tcp_probe_connects_to_an_ipv6_address(self):
        module = _load("watchdog")
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as server:
            server.bind(("::1", 0))
            server.listen(5)
            port = server.getsockname()[1]
            ok, rtt, error = module._probe_target({"ip": "::1", "probe": f"tcp:1,{port}"})
        assert ok is True and error == "" and rtt is not None, "the second port answers, the first does not"

    def test_a_tcp_probe_of_a_port_nobody_listens_on_is_a_down_host(self):
        module = _load("watchdog")
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as server:
            server.bind(("::1", 0))
            port = server.getsockname()[1]
        ok, rtt, error = module._probe_target({"ip": "::1", "probe": f"tcp:{port}"})
        assert ok is False and "refused" in error.lower(), (ok, error)

    @pytest.mark.skipif(not ping_present, reason="no ping on this host")
    def test_a_ping_of_an_ipv6_address_runs_ping_6_and_is_answered(self):
        module = _load("watchdog")
        ok, rtt, error = module._probe_target({"ip": "::1", "probe": "ping"})
        assert ok is True and error == "", (ok, rtt, error)

    @pytest.mark.skipif(not ping_present, reason="no ping on this host")
    def test_the_command_is_the_one_the_plugin_says(self, monkeypatch):
        module = _load("watchdog")
        seen = []
        real = subprocess.run
        monkeypatch.setattr(module.subprocess, "run", lambda command, **kw: seen.append(command) or real(command, **kw))
        module._probe_target({"ip": "::1", "probe": "ping"})
        module._probe_target({"ip": "127.0.0.1", "probe": "ping"})
        assert seen == [
            ["ping", "-6", "-c", "1", "-W", "1", "::1"],
            ["ping", "-c", "1", "-W", "1", "127.0.0.1"],
        ]


# ── migration 5 ──────────────────────────────────────────────────────────────


class TestMigrationFive:
    """The REAL runner (`jen.services.plugins.run_plugin_migrations`) on a `wd_targets` made the way 1.2.0 made it, holding rows."""

    def _manifest(self):
        return json.loads((ROOT / "plugins" / "watchdog" / "manifest.json").read_text(encoding="utf-8"))

    def test_the_manifest_adds_one_plain_alter_as_migration_5(self):
        manifest = self._manifest()
        assert [m["version"] for m in manifest["db_migrations"]] == [1, 2, 3, 4, 5]
        assert manifest["db_migrations"][-1]["sql"] == "ALTER TABLE wd_targets MODIFY COLUMN ip VARCHAR(45) NOT NULL"
        assert manifest["requires_jen"] == "7.4.0"

    def test_it_widens_the_column_keeps_the_rows_and_runs_twice(self, plugin_app, db):
        manifest = self._manifest()
        conn = _connect()
        fake_id = "q279w-watchdog-migration"
        aside = "q279w_aside_wd_targets"
        _exec(conn, f"DROP TABLE IF EXISTS {aside}")
        _exec(conn, f"RENAME TABLE wd_targets TO {aside}")
        try:
            before = dict(manifest, id=fake_id, db_migrations=manifest["db_migrations"][:4])
            ok, message, applied = run_plugin_migrations(before)
            assert ok, message
            width = _one(
                conn,
                "SELECT CHARACTER_MAXIMUM_LENGTH AS n FROM information_schema.COLUMNS "
                "WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='wd_targets' AND COLUMN_NAME='ip'",
            )["n"]
            assert width == 15, "the table as 1.2.0 made it"
            _exec(
                conn, "INSERT INTO wd_targets (ip, label) VALUES ('10.1.0.5', 'q279w-old'), ('10.1.0.6', 'q279w-old2')"
            )

            after = dict(manifest, id=fake_id)
            ok, message, applied = run_plugin_migrations(after)
            assert ok and applied == 1, (message, applied)
            width = _one(
                conn,
                "SELECT CHARACTER_MAXIMUM_LENGTH AS n FROM information_schema.COLUMNS "
                "WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='wd_targets' AND COLUMN_NAME='ip'",
            )["n"]
            assert width == 45
            assert [r["ip"] for r in _all(conn, "SELECT ip FROM wd_targets ORDER BY ip")] == ["10.1.0.5", "10.1.0.6"]

            ok, message, applied = run_plugin_migrations(after)
            assert ok and applied == 0, "the runner does not apply it twice"
            _exec(conn, manifest["db_migrations"][-1]["sql"])  # and the statement itself is safe to run again
            _exec(conn, manifest["db_migrations"][-1]["sql"])
            assert _one(conn, "SELECT COUNT(*) AS n FROM wd_targets")["n"] == 2
            _exec(
                conn,
                "INSERT INTO wd_targets (ip, label) VALUES ('2001:0db8:0277:000a:0000:0000:0000:0005', 'q279w-six')",
            )
            assert (
                _one(conn, "SELECT ip FROM wd_targets WHERE label='q279w-six'")["ip"]
                == "2001:0db8:0277:000a:0000:0000:0000:0005"
            )
        finally:
            _exec(conn, "DROP TABLE IF EXISTS wd_targets")
            _exec(conn, f"RENAME TABLE {aside} TO wd_targets")
            _exec(conn, "DELETE FROM plugin_schema_migrations WHERE plugin_id=%s", (fake_id,))
            conn.close()

    def test_an_interrupted_run_is_finished_by_the_next(self, plugin_app, db):
        """The runner stops at the first failing migration; the first four applied, the fifth did not: the next run applies only the fifth."""
        manifest = self._manifest()
        conn = _connect()
        fake_id = "q279w-watchdog-interrupted"
        aside = "q279w_aside_wd_targets"
        _exec(conn, f"DROP TABLE IF EXISTS {aside}")
        _exec(conn, f"RENAME TABLE wd_targets TO {aside}")
        try:
            broken = json.loads(json.dumps(manifest))
            broken["id"] = fake_id
            broken["db_migrations"][-1]["sql"] = (
                "ALTER TABLE wd_targets_that_is_not_there MODIFY COLUMN ip VARCHAR(45) NOT NULL"
            )
            ok, _message, applied = run_plugin_migrations(broken)
            assert not ok and applied == 4
            fixed = dict(manifest, id=fake_id)
            ok, message, applied = run_plugin_migrations(fixed)
            assert ok and applied == 1, (message, applied)
        finally:
            _exec(conn, "DROP TABLE IF EXISTS wd_targets")
            _exec(conn, f"RENAME TABLE {aside} TO wd_targets")
            _exec(conn, "DELETE FROM plugin_schema_migrations WHERE plugin_id=%s", (fake_id,))
            conn.close()


# ── IPv6 off: the page of 1.2.0 ──────────────────────────────────────────────


class TestIpv6OffIsTheOldPage:
    """With IPv6 off the page is the page Watchdog 1.2.0 drew for the same data, byte for byte. The golden file is that release's own template,
    rendered inside the same request with the same arguments (less the two the new route adds)."""

    def _compare(self, pclient, db, monkeypatch, who, subnets):
        from flask import render_template_string

        module = sys.modules["jen_plugin_watchdog"]
        seen = []
        real = module.render_template

        def both(name, **kw):
            new = real(name, **kw)
            old_kw = {k: v for k, v in kw.items() if k not in ("ipv6_on", "candidates_unread")}
            seen.append((_plain(new), _plain(render_template_string(GOLDEN.read_text(encoding="utf-8"), **old_kw)), kw))
            return new

        monkeypatch.setattr(module, "render_template", both)
        _login(pclient, db, who, subnets=subnets)
        for _attempt in range(3):  # a clock the page carries can tick between the two renders; a real difference stays
            seen.clear()
            assert pclient.get(PAGE).status_code == 200 and len(seen) == 1
            if seen[0][0] == seen[0][1]:
                break
        return seen[0]

    @pytest.mark.parametrize("who", ["admin", "viewer"])
    def test_with_no_target_and_with_targets(self, both, pclient, db, clean, monkeypatch, who):
        _set_ipv6(False)
        new, old, kw = self._compare(pclient, db, monkeypatch, who, None)
        assert new == old and kw["ipv6_on"] is False and kw["candidates_unread"] == []
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO wd_targets (ip, label, subnet_id, probe, source) VALUES "
                "('192.168.2.5', %s, 2, 'ping', 'manual'), ('2001:db8::5', %s, NULL, 'tcp:22', 'manual')",
                (LABEL + "old-a", LABEL + "old-b"),
            )
        db.commit()
        new, old, kw = self._compare(pclient, db, monkeypatch, who, None)
        assert LABEL + "old-a" in new and new == old

    def test_the_control_with_ipv6_on_the_page_is_not_the_old_one(self, world6, pclient, db, clean, monkeypatch):
        new, old, kw = self._compare(pclient, db, monkeypatch, "admin", None)
        assert kw["ipv6_on"] is True and new != old

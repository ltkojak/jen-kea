# ruff: noqa: F811 - the fixtures are imported by name and asked for by name (the way tests/test_stored_objects_switchport.py does it)
"""
tests/test_q279_plugins_switchport.py
─────────────────────────────────────
Q279 (7.4.0-beta.2), Jen's side of Switch Port Locator 1.2.0, the BUNDLED copy (`plugins/switchport/`), on the real database, the real
`jen.plugin_api`, the plugin's real subprocess call and real routes.

  TestAWalkThatDidNotFinishChangesNothing  BU18: complete, then cut short (three ways), then complete; every row of sp_ports and
                                           sp_mac_ports is the last complete poll's, and the switch's row says so with that time
  TestAnAgentWithNothingToGiveIsNotAnEmptySwitch  exit 0 with no table row and net-snmp's "nothing there" lines (recorded): no row is deleted
  TestAnIpv6SwitchIsWalkedAsUdp6           the argument `snmpbulkwalk` receives for an IPv6 host is ONE list element, `udp6:[addr]`
  TestTheHostOfASwitch                     the host table on the real route: IPv6 on and off, what is stored, what is said
  TestAnIpv6SwitchBelongsToItsPair         the paired, the unpaired and the unknown address, for an account scoped to subnet A and for
                                           one that sees every subnet, and with IPv6 turned off again
  TestWithIpv6OffItIsRelease117            no IPv6 read is attempted and nothing about IPv6 is on the page
  TestAgainstARealSnmpd                    (skipped unless a real snmpd is named in the environment) the plugin's own poll against a
                                           real net-snmp agent on `::1`: a complete poll, a walk the agent stopped answering in the
                                           middle of, a complete poll again

STAND-INS, named where used: `snmpbulkwalk` in the first three classes is an EXECUTABLE (a small script first on PATH that prints
recorded output and exits with the recorded code, so the plugin's real `subprocess.run` runs); its recorded shapes are what net-snmp
5.9.4 printed against a real snmpd (pass/q279/f/FACTS.md: Timeout: No Response, exit 1; Error in packet, exit 2). In
TestAgainstARealSnmpd the agent and the client are net-snmp's own; only the BRIDGE-MIB rows are served by a `pass` handler
(net-snmp has no bridge MIB).
"""

import json
import os
import subprocess
import sys
import time

import pytest

from tests.stored_object_fixtures import login
from tests.test_authz_matrix import _subnets  # noqa: F401
from tests.test_authz_matrix_plugins import pclient, plugin_app  # noqa: F401
from tests.test_client_v6 import six_subnets  # noqa: F401
from tests.test_q272_plugins import _load

SW = 9791  # the switch id this module uses
SW6 = (9792, 9793, 9794)  # IPv6-addressed switches: paired with A, paired with B, unpaired
SP = "/network/switchport"
OFF_SENTENCE = "Host must be a hostname or an IPv4 address (it cannot start with a dash)."
ON_SENTENCE = "Host must be a hostname, an IPv4 address or an IPv6 address"
NOT_FINISHED = "The walk did not finish; the last complete result is shown."
TIMEOUT_ERR = "Timeout: No Response from 127.0.0.1:16161\n"  # recorded from net-snmp 5.9.4 (the agent killed or stopped mid-walk), exit 1
# recorded on net-snmp 5.9.4 (pass/q279/f/FACTS.md, Q6 (d)), each with exit 0 and nothing on stderr
EXCLUDED = (
    ".1.3.6.1.2.1.17.7.1.2.2.1.2 = No more variables left in this MIB View (It is past the end of the MIB tree)\n"
)
NO_INSTANCE = ".1.3.6.1.2.1.17.7.1.4.3.1.2 = No Such Instance currently exists at this OID\n"
NO_OBJECT = ".1.3.6.1.2.1.17.7.1.2.2.1.2 = No Such Object available on this agent at this OID\n"  # net-snmp's wording, not recorded
NOT_GIVEN = (
    "The switch did not give its address table (the community may not be allowed to read it); "
    "the last complete result is shown."
)
PACKET_ERR = "Error in packet.\nReason: (genError) A general failure occured\n"  # recorded: the agent told to stop mid-walk, exit 2
MIB_NOISE = "MIB search path: /usr/share/snmp/mibs\nCannot find module (IF-MIB): At line 1 in (none)\n"  # recorded: exit 0 after a whole walk

# the OIDs the plugin walks (its own constants, without the leading dot)
OID_PORTS = "1.3.6.1.2.1.17.1.4.1.2"
OID_NAME = "1.3.6.1.2.1.31.1.1.1.1"
OID_ALIAS = "1.3.6.1.2.1.31.1.1.1.18"
OID_FDB = "1.3.6.1.2.1.17.7.1.2.2.1.2"


def mac_of(n):
    return f"02:00:5e:10:00:{n:02x}"


def ports_text():
    return "".join(f".{OID_PORTS}.{n} = INTEGER: {n}\n" for n in (1, 2, 3))


def names_text():
    return "".join(f'.{OID_NAME}.{n} = STRING: "Gi1/0/{n}"\n' for n in (1, 2, 3))


def alias_text():
    # net-snmp 5.9.4 prints an empty ifAlias with no type: `.1.3.6.1.2.1.31.1.1.1.18.1 = ""` (recorded)
    return "".join(f'.{OID_ALIAS}.{n} = ""\n' for n in (1, 2, 3))


def fdb_text(numbers, vlan=10):
    return "".join(
        f".{OID_FDB}.{vlan}.2.0.94.16.0.{n} = INTEGER: {1 + (n - 1) % 3}\n" for n in numbers
    )  # 02:00:5e:10:00:nn on bridge port 1..3


STANDIN = """#!{python}
import json, os, sys
d = os.environ["Q279S_STANDIN"]
argv = sys.argv[1:]
with open(os.path.join(d, "argv.log"), "a") as fh:
    fh.write(json.dumps(argv) + "\\n")


def read(name, default=""):
    try:
        with open(os.path.join(d, name)) as fh:
            return fh.read()
    except OSError:
        return default


oid = argv[-1]
sys.stdout.write(read(oid + ".out"))
sys.stderr.write(read(oid + ".err"))
sys.exit(int(read(oid + ".code", "0")))
"""


class Agent:
    """The `snmpbulkwalk` stand-in: a directory of recorded outputs, one set per OID, and the executable that reads them."""

    def __init__(self, root):
        self.dir = root / "agent"
        self.bin = root / "bin"
        self.dir.mkdir()
        self.bin.mkdir()
        exe = self.bin / "snmpbulkwalk"
        exe.write_text(STANDIN.format(python=sys.executable), encoding="utf-8")
        exe.chmod(0o755)

    def set(self, oid, out="", err="", code=0):
        (self.dir / f"{oid}.out").write_text(out, encoding="utf-8")
        (self.dir / f"{oid}.err").write_text(err, encoding="utf-8")
        (self.dir / f"{oid}.code").write_text(str(code), encoding="utf-8")

    def complete(self, numbers, noise=""):
        """All four walks finish, the FDB has the MACs 02:00:5e:10:00:<n>."""
        self.set(OID_PORTS, ports_text(), noise)
        self.set(OID_NAME, names_text(), noise)
        self.set(OID_ALIAS, alias_text(), noise)
        self.set(OID_FDB, fdb_text(numbers), noise)

    def argvs(self):
        path = self.dir / "argv.log"
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []


def cleanup(db):
    ids = (SW, *SW6)
    with db.cursor() as cur:
        for table in ("sp_mac_ports", "sp_ports"):
            cur.execute(f"DELETE FROM {table} WHERE switch_id IN (%s, %s, %s, %s)", ids)  # nosec B608 - a fixed table name
        cur.execute("DELETE FROM sp_switches WHERE id IN (%s, %s, %s, %s)", ids)
        cur.execute("DELETE FROM sp_switches WHERE name LIKE 'q279s-%%'")
    db.commit()


def add_switch(db, switch_id, name, host, community):
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO sp_switches (id, name, host, community, vlan_indexing) VALUES (%s, %s, %s, %s, 'none')",
            (switch_id, name, host, community),
        )
    db.commit()


class Sp:
    def __init__(self, module, app, db, agent, community):
        self.mod, self.app, self.db, self.agent, self.community = module, app, db, agent, community

    def add(self, host, switch_id=SW):
        add_switch(self.db, switch_id, f"q279s-{switch_id}", host, self.community)

    def row(self, switch_id=SW):
        self.db.commit()
        with self.db.cursor() as cur:
            cur.execute("SELECT * FROM sp_switches WHERE id=%s", (switch_id,))
            return cur.fetchone()

    def poll(self, switch_id=SW):
        with self.app.app_context():
            self.mod._poll_switch(self.row(switch_id))

    def state(self, switch_id=SW):
        """Every row the poll owns for this switch, as tuples (the times included)."""
        self.db.commit()
        with self.db.cursor() as cur:
            cur.execute(
                "SELECT mac, ifindex, vlan, first_seen, last_seen FROM sp_mac_ports WHERE switch_id=%s ORDER BY mac",
                (switch_id,),
            )
            macs = [tuple(r.values()) for r in cur.fetchall()]
            cur.execute(
                "SELECT ifindex, ifname, ifalias, is_uplink, mac_count FROM sp_ports WHERE switch_id=%s ORDER BY ifindex",
                (switch_id,),
            )
            ports = [tuple(r.values()) for r in cur.fetchall()]
        return macs, ports

    def last_error(self, switch_id=SW):
        return self.row(switch_id)["last_error"]


@pytest.fixture
def sp(plugin_app, db, tmp_path, monkeypatch):
    """The bundled plugin, one IPv4 switch at 10.98.1.2 (subnet A), the `snmpbulkwalk` executable first on PATH."""
    from jen.plugin_api import encrypt_secret

    agent = Agent(tmp_path)
    monkeypatch.setenv("PATH", f"{agent.bin}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("Q279S_STANDIN", str(agent.dir))
    with plugin_app.app_context():
        community = encrypt_secret("standin-community")
    cleanup(db)
    found = Sp(_load("switchport"), plugin_app, db, agent, community)
    found.add("10.98.1.2")
    yield found
    cleanup(db)


@pytest.fixture
def ipv6_on(db, six_subnets):
    """IPv6 is on in Jen; IPv6 subnet 7 is paired with A (2001:db8:a::/64), 8 with B (2001:db8:b::/64), 9 with nothing (2001:db8:c::/64)."""
    from jen.models.user import set_global_setting

    set_global_setting("ipv6_enabled", "true")
    yield
    set_global_setting("ipv6_enabled", "false")


pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the stand-in snmpbulkwalk is a POSIX executable")


# ── BU18 ───────────────────────────────────────────────────────────────────────


class TestAWalkThatDidNotFinishChangesNothing:
    def test_complete_then_cut_short_then_complete(self, sp):
        sp.agent.complete(range(1, 7))
        sp.poll()
        before = sp.state()
        assert [m[0] for m in before[0]] == [mac_of(n) for n in range(1, 7)]
        assert [p[1] for p in before[1]] == ["Gi1/0/1", "Gi1/0/2", "Gi1/0/3"]
        assert sp.last_error() == ""

        # the agent went away after two rows of the FDB: net-snmp printed what it had and exited 1 (recorded shape)
        sp.agent.complete(range(1, 7))
        sp.agent.set(OID_FDB, fdb_text([1, 2]), TIMEOUT_ERR, 1)
        sp.poll()
        assert sp.state() == before, "a walk that did not finish changed a row"
        error = sp.last_error()
        assert error.startswith(NOT_FINISHED + " It is from ") and error.endswith(" UTC.")
        assert "Timeout" not in error and "127.0.0.1" not in error

        # the next poll finishes: now the rows ARE replaced (two MACs; the other four are gone)
        sp.agent.complete([1, 2])
        sp.poll()
        macs, _ports = sp.state()
        assert [m[0] for m in macs] == [mac_of(1), mac_of(2)]
        assert sp.last_error() == ""

    def test_exit_2_after_some_rows_is_cut_short_too(self, sp):
        sp.agent.complete(range(1, 7))
        sp.poll()
        before = sp.state()
        sp.agent.set(OID_FDB, fdb_text([1, 2, 3]), PACKET_ERR, 2)
        sp.poll()
        assert sp.state() == before
        assert sp.last_error().startswith(NOT_FINISHED)

    @pytest.mark.parametrize("cut", [OID_PORTS, OID_NAME, OID_ALIAS])
    def test_a_walk_cut_short_earlier_in_the_poll_changes_nothing_either(self, sp, cut):
        sp.agent.complete(range(1, 7))
        sp.poll()
        before = sp.state()
        sp.agent.complete([1])  # the table the poll would otherwise store has one MAC
        partial = {OID_PORTS: ports_text(), OID_NAME: names_text(), OID_ALIAS: alias_text()}[cut]
        sp.agent.set(cut, partial.splitlines(True)[0], TIMEOUT_ERR, 1)
        sp.poll()
        assert sp.state() == before
        assert sp.last_error().startswith(NOT_FINISHED)

    def test_a_walk_that_gave_no_rows_says_what_net_snmp_said_and_changes_nothing(self, sp):
        sp.agent.complete(range(1, 7))
        sp.poll()
        before = sp.state()
        sp.agent.set(OID_PORTS, "", TIMEOUT_ERR, 1)
        sp.poll()
        assert sp.state() == before
        assert sp.last_error() == "Timeout: No Response from 127.0.0.1:16161"

    def test_a_walk_that_finished_with_no_rows_is_an_empty_table(self, sp):
        """The control: a FINISHED walk is believed. A switch whose table is empty (exit 0, nothing printed) has lost its MACs."""
        sp.agent.complete(range(1, 7))
        sp.poll()
        sp.agent.set(OID_FDB, "", "", 0)
        sp.poll()
        macs, _ports = sp.state()
        assert macs == []
        assert sp.last_error() == ""

    def test_warnings_on_stderr_do_not_stop_a_finished_walk(self, sp):
        """A host whose net-snmp prints MIB-loading warnings on every call still exits 0 after a whole walk (recorded on net-snmp 5.9.4)."""
        sp.agent.complete(range(1, 4), noise=MIB_NOISE)
        sp.poll()
        macs, _ports = sp.state()
        assert [m[0] for m in macs] == [mac_of(n) for n in (1, 2, 3)]
        assert sp.last_error() == ""


class TestAnAgentWithNothingToGiveIsNotAnEmptySwitch:
    """Exit 0 and no table row, only net-snmp's words for "nothing there": the plugin cannot tell that from a switch with no MACs, so no row
    is deleted. Rows followed by such a line stay a table, and a walk that prints nothing at all stays an empty table (what 1.1.7 did)."""

    @pytest.mark.parametrize("oid", [OID_FDB, OID_PORTS])
    @pytest.mark.parametrize("answer", [EXCLUDED, NO_INSTANCE, NO_OBJECT])
    def test_no_row_is_deleted_and_the_switch_says_why(self, sp, oid, answer):
        sp.agent.complete(range(1, 7))
        sp.poll()
        before = sp.state()
        sp.agent.complete([1])
        sp.agent.set(oid, answer)
        sp.poll()
        assert sp.state() == before
        error = sp.last_error()
        assert error.startswith(NOT_GIVEN + " It is from ") and error.endswith(" UTC.")

    def test_rows_followed_by_the_end_of_view_line_are_a_table(self, sp):
        sp.agent.complete(range(1, 7))
        sp.poll()
        sp.agent.set(OID_FDB, fdb_text([1, 2]) + EXCLUDED)
        sp.poll()
        assert [m[0] for m in sp.state()[0]] == [mac_of(1), mac_of(2)]
        assert sp.last_error() == ""

    def test_a_walk_that_prints_nothing_is_an_empty_table_as_in_117(self, sp):
        sp.agent.complete(range(1, 7))
        sp.poll()
        sp.agent.set(OID_FDB, "")
        sp.poll()
        assert sp.state()[0] == [] and sp.last_error() == ""

    @pytest.mark.parametrize("oid", [OID_NAME, OID_ALIAS])
    def test_an_empty_name_walk_is_not_refused(self, sp, oid):
        sp.agent.complete(range(1, 4))
        sp.agent.set(oid, EXCLUDED)
        sp.poll()
        assert len(sp.state()[0]) == 3 and sp.last_error() == ""


# ── an IPv6 management address ──────────────────────────────────────────────────


class TestAnIpv6SwitchIsWalkedAsUdp6:
    def test_the_address_is_one_list_argument_in_the_form_net_snmp_takes(self, sp, ipv6_on):
        sp.add("2001:db8:a::2", SW6[0])
        sp.agent.complete(range(1, 4))
        sp.poll(SW6[0])
        walks = sp.agent.argvs()
        assert len(walks) == 4
        for argv in walks:
            assert argv[:3] == ["-v2c", "-c", "standin-community"]
            assert argv.count("udp6:[2001:db8:a::2]") == 1 and "2001:db8:a::2" not in argv
        assert [m[0] for m in sp.state(SW6[0])[0]] == [mac_of(n) for n in (1, 2, 3)]

    def test_a_host_name_and_an_ipv4_address_are_passed_as_stored(self, sp):
        sp.add("core-sw.lan", SW6[1])
        sp.agent.complete([1])
        sp.poll()
        sp.poll(SW6[1])
        hosts = {argv[-2] for argv in sp.agent.argvs()}
        assert hosts == {"10.98.1.2", "core-sw.lan"}


# ── the host field, on the real route ───────────────────────────────────────────


def _add(pclient, host):
    return pclient.post(
        f"{SP}/switches/add",
        data={"name": "q279s-new", "host": host, "vlan_indexing": "none"},
        follow_redirects=True,
    ).data.decode("utf-8", "replace")


def _stored(db):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT host FROM sp_switches WHERE name='q279s-new'")
        rows = [r["host"] for r in cur.fetchall()]
        cur.execute("DELETE FROM sp_switches WHERE name='q279s-new'")
    db.commit()
    return rows


class TestTheHostOfASwitch:
    @pytest.mark.parametrize(
        "typed, stored",
        [
            ("2001:DB8:A:0:0:0:0:2", "2001:db8:a::2"),
            ("  2001:db8:a::2 ", "2001:db8:a::2"),
            ("2001:db8:c::5", "2001:db8:c::5"),
            ("10.98.1.5", "10.98.1.5"),
            ("core-sw.lan", "core-sw.lan"),
        ],
    )
    def test_ipv6_on_what_is_stored(self, pclient, db, sp, ipv6_on, typed, stored):
        login(pclient, db, "admin_all")
        body = _add(pclient, typed)
        assert _stored(db) == [stored]
        assert ON_SENTENCE not in body and OFF_SENTENCE not in body

    @pytest.mark.parametrize(
        "typed",
        [
            "fe80::1",
            "FE80::abcd:1",
            "2001:db8:a::2%eth0",
            "[2001:db8:a::2]",
            "2001:db8:a::2/64",
            ":::1",
            "2001:db8:a::g",
            "-2001::1",
        ],
    )
    def test_ipv6_on_what_is_refused_and_the_sentence(self, pclient, db, sp, ipv6_on, typed):
        login(pclient, db, "admin_all")
        body = _add(pclient, typed)
        assert _stored(db) == []
        assert ON_SENTENCE in body

    @pytest.mark.parametrize("typed", ["2001:db8:a::2", "::1", "fe80::1", "[2001:db8:a::2]"])
    def test_ipv6_off_an_ipv6_literal_is_refused_with_the_sentence_of_117(self, pclient, db, sp, typed):
        login(pclient, db, "admin_all")
        body = _add(pclient, typed)
        assert _stored(db) == []
        assert OFF_SENTENCE in body and ON_SENTENCE not in body

    @pytest.mark.parametrize("typed", ["10.98.1.5", "core-sw.lan"])
    def test_ipv6_off_an_address_and_a_name_are_stored_as_ever(self, pclient, db, sp, typed):
        login(pclient, db, "admin_all")
        body = _add(pclient, typed)
        assert _stored(db) == [typed]
        assert OFF_SENTENCE not in body


# ── attribution through the pair ────────────────────────────────────────────────


class TestAnIpv6SwitchBelongsToItsPair:
    @pytest.mark.parametrize(
        "typed, added",
        [
            ("2001:db8:a::9", True),  # paired with A
            ("2001:db8:b::9", False),  # paired with B
            ("2001:db8:c::9", False),  # an IPv6 subnet with no pair
            ("2001:db8:ffff::9", False),  # in no IPv6 subnet Jen knows
        ],
    )
    def test_an_account_scoped_to_a_may_add_only_a_switch_in_its_pair(self, pclient, db, sp, ipv6_on, typed, added):
        login(pclient, db, "admin_A")
        body = _add(pclient, typed)
        assert _stored(db) == ([typed] if added else [])
        if not added:
            assert "A switch must be addressed by an IP in a subnet you can access." in body

    def test_an_account_that_sees_every_subnet_may_add_an_unpaired_address(self, pclient, db, sp, ipv6_on):
        login(pclient, db, "admin_all")
        _add(pclient, "2001:db8:c::9")
        assert _stored(db) == ["2001:db8:c::9"]

    def _seed(self, sp):
        """Three IPv6-addressed switches, each with one MAC on a port: paired with A, paired with B, unpaired."""
        with sp.db.cursor() as cur:
            for sid, host, name, mac in (
                (SW6[0], "2001:db8:a::2", "q279s-six-a", mac_of(1)),
                (SW6[1], "2001:db8:b::2", "q279s-six-b", mac_of(2)),
                (SW6[2], "2001:db8:c::2", "q279s-six-n", mac_of(3)),
            ):
                cur.execute(
                    "INSERT INTO sp_switches (id, name, host, community) VALUES (%s, %s, %s, 'x')", (sid, name, host)
                )
                cur.execute("INSERT INTO sp_ports (switch_id, ifindex, ifname) VALUES (%s, 1, 'Gi9/0/1')", (sid,))
                cur.execute(
                    "INSERT INTO sp_mac_ports (mac, switch_id, ifindex, vlan, last_seen) VALUES (%s, %s, 1, 10, NOW())",
                    (mac, sid),
                )
        sp.db.commit()

    def _names(self, body):
        return {n for n in ("q279s-six-a", "q279s-six-b", "q279s-six-n") if n in body}

    def test_the_page_and_the_locate_answer_by_the_pair(self, pclient, db, sp, ipv6_on):
        self._seed(sp)
        login(pclient, db, "admin_A")
        assert self._names(pclient.get(f"{SP}/").data.decode()) == {"q279s-six-a"}
        assert "q279s-six-a" in pclient.get(f"{SP}/?mac={mac_of(1)}").data.decode()
        for n in (2, 3):
            body = pclient.get(f"{SP}/?mac={mac_of(n)}").data.decode()
            assert "No switch has reported" in body and not self._names(body) - {"q279s-six-a"}
        login(pclient, db, "admin_all")
        assert self._names(pclient.get(f"{SP}/").data.decode()) == {"q279s-six-a", "q279s-six-b", "q279s-six-n"}

    def test_with_ipv6_turned_off_again_a_scoped_account_loses_them_and_nobody_else_does(self, pclient, db, sp):
        """No attributable subnet is for an account that sees every subnet. Turning IPv6 off never widens what a scoped account sees."""
        self._seed(sp)
        login(pclient, db, "admin_A")
        assert self._names(pclient.get(f"{SP}/").data.decode()) == set()
        login(pclient, db, "admin_all")
        assert self._names(pclient.get(f"{SP}/").data.decode()) == {"q279s-six-a", "q279s-six-b", "q279s-six-n"}


# ── IPv6 off ────────────────────────────────────────────────────────────────────


class TestWithIpv6OffItIsRelease117:
    def test_no_ipv6_read_is_attempted_and_nothing_about_ipv6_is_on_the_page(self, pclient, db, sp, monkeypatch):
        import jen.plugin_api as api

        def boom(*a, **k):
            raise AssertionError("an IPv6 subnet read while IPv6 is off")

        monkeypatch.setattr(api, "subnet6_map", boom)
        monkeypatch.setattr(api, "subnet6_for_ip", boom)
        login(pclient, db, "admin_all")
        body = pclient.get(f"{SP}/").data.decode()
        assert "q279s-9791" in body and "IPv6" not in body and "IPv4-identified" not in body
        added = _add(pclient, "10.98.1.5")
        assert _stored(db) == ["10.98.1.5"] and OFF_SENTENCE not in added

    def test_with_ipv6_on_the_page_and_the_dialog_say_what_a_host_may_be(self, pclient, db, sp, ipv6_on):
        login(pclient, db, "admin_all")
        body = pclient.get(f"{SP}/").data.decode()
        assert "whichever address family" in body
        assert "A hostname, an IPv4 address or an IPv6 address (not link-local, no zone, no brackets)." in body


# ── nothing faked ───────────────────────────────────────────────────────────────

REAL = os.environ.get("Q279S_SNMP_DIR")


@pytest.mark.skipif(not REAL, reason="needs a real snmpd: Q279S_SNMP_DIR names its directory (snmp_up_s.sh)")
class TestAgainstARealSnmpd:
    """The plugin's own `_poll_switch`, its real `snmpbulkwalk` call, a real net-snmp agent on `::1` and the real database. The agent serves
    24 MACs on 3 bridge ports (a `pass` handler: net-snmp has no BRIDGE-MIB) and the host's real IF-MIB. The directory holds the agent's
    community (a file, never printed), `snmp.conf` (`defaultPort`, read through SNMPCONFPATH: the switch is stored as `::1`, no port) and the
    control files of the handler. That configuration replaces the host's own snmp.conf, so this client prints MIB-loading warnings on stderr on
    every call and exits 0: the poll must believe a walk that finished with them."""

    def _control(self, name, value=None):
        path = os.path.join(REAL, name)
        if value is None:
            if os.path.exists(path):
                os.remove(path)
        else:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(str(value))

    @staticmethod
    def _wait_until_the_agent_answers(community):
        """The handler that stalled is still asleep (it holds the single-threaded agent for 20 s): wait for a plain answer."""
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            probe = subprocess.run(  # nosec B603 B607 - a fixed command against the test agent
                ["snmpbulkwalk", "-v2c", "-t", "1", "-r", "0", "-c", community, "-On", "udp6:[::1]", "1.3.6.1.2.1.1.1"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if probe.returncode == 0:
                return
            time.sleep(2)
        raise AssertionError("the agent never answered again")

    @pytest.fixture
    def real(self, plugin_app, db, ipv6_on, monkeypatch):
        from jen.plugin_api import encrypt_secret

        with open(os.path.join(REAL, "community"), encoding="utf-8") as fh:
            community = fh.read().strip()
        monkeypatch.setenv("SNMPCONFPATH", REAL)
        with plugin_app.app_context():
            stored = encrypt_secret(community)
        cleanup(db)
        found = Sp(_load("switchport"), plugin_app, db, None, stored)
        found.add("::1")
        self._control("count")
        self._control("stall_after")
        yield found
        self._control("count")
        self._control("stall_after")
        cleanup(db)

    def test_a_community_whose_view_excludes_the_bridge_tables(self, real, plugin_app):
        """The agent answers (exit 0) with one `No more variables left in this MIB View` line for the tables: nothing is deleted."""
        from jen.plugin_api import encrypt_secret

        with open(os.path.join(REAL, "community_limited"), encoding="utf-8") as fh:
            limited = fh.read().strip()
        real.poll()
        complete = real.state()
        assert len(complete[0]) == 24
        full = real.row()["community"]
        with plugin_app.app_context():
            narrow = encrypt_secret(limited)
        with real.db.cursor() as cur:
            cur.execute("UPDATE sp_switches SET community=%s WHERE id=%s", (narrow, SW))
        real.db.commit()
        real.poll()
        assert real.state() == complete, "a community that cannot read the table emptied the switch"
        assert real.last_error().startswith(NOT_GIVEN + " It is from ")
        with real.db.cursor() as cur:
            cur.execute("UPDATE sp_switches SET community=%s WHERE id=%s", (full, SW))
        real.db.commit()
        real.poll()
        assert len(real.state()[0]) == 24 and real.last_error() == ""

    def test_a_complete_poll_a_poll_the_agent_stopped_answering_in_and_a_complete_poll(self, real):
        # the client prints warnings on stderr here: the premise of the test
        with open(os.path.join(REAL, "community"), encoding="utf-8") as fh:
            community = fh.read().strip()
        walk = subprocess.run(  # nosec B603 B607 - a fixed command against the test agent
            ["snmpbulkwalk", "-v2c", "-c", community, "-On", "-Oe", "udp6:[::1]", OID_NAME],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert walk.returncode == 0 and walk.stdout.strip(), "the agent answers the walk"
        assert walk.stderr.strip() != "", "this client prints warnings on stderr (the premise of this test)"

        real.poll()
        complete = real.state()
        assert len(complete[0]) == 24 and real.last_error() == ""
        assert {m[0] for m in complete[0]} == {mac_of(n) for n in range(1, 25)}

        # the agent answers the first requests of the FDB table and then stops answering: the walk prints some rows and times out
        self._control("count")
        self._control("stall_after", 15)
        real.poll()
        assert real.state() == complete, "the agent stopped answering in the middle of a walk, and a row changed"
        assert real.last_error().startswith(NOT_FINISHED + " It is from ")

        self._control("count")
        self._control("stall_after")
        self._wait_until_the_agent_answers(community)
        real.poll()
        again = real.state()
        assert len(again[0]) == 24 and real.last_error() == ""
        assert [m[0] for m in again[0]] == [m[0] for m in complete[0]]
        assert all(a[4] >= c[4] for a, c in zip(again[0], complete[0], strict=True)), (
            "a finished poll stamps last_seen again"
        )

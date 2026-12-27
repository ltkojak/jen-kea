"""
tests/test_q284_log_lines.py
─────────────────────────────
Q284 (lane T) - what Jen takes as a line of Kea's log. Pure: no database, no Flask (`py -m pytest --noconftest tests/test_q284_log_lines.py`).

T1: a line whose timestamp is no date is no event, in both readers. T3: a line with the shape of a log line and NOT the daemon's own process id is
text a client chose (a vendor class or the text of an option, which Kea prints as the client sent it, line feed included) and is read as a
continuation line. The rule is `kea_log_trace.not_keas_own`, measured on real logs of kea-dhcp6 and kea-dhcp4 3.0.5, 3.2.1 and 3.3.4
(tests/vectors/q284_pid/, made by pass/q284/t/measure/make_vectors.py from daemons run in a private network namespace):

  restart-<v>-<daemon>   three processes of one daemon in ONE file: a config-reload inside each, the first ended by SIGTERM, the second by SIGKILL
  rotated-<v>-<daemon>   a file Kea itself rotated (`maxsize`), in which the daemon was restarted
  forged-<v>-D45|D55     kea-dhcp6's log with lines a client forged for a DUID (..:00:7f) that never sent a packet (the pass on Q283, reader D)
  forged-3.2.1-dhcp4     the same for kea-dhcp4

T6: one reading of the lines answers for several addresses of a client. And the drop of a member of the class DROP joins its packet (D13).
"""

import ast
import gzip
import pathlib
import re
from datetime import datetime, timedelta

import pytest

from jen.services import client_problems as cp
from jen.services import kea_log_inputs as kli
from jen.services import kea_log_trace as klt
from jen.services import kea_log_trace6 as klt6

ROOT = pathlib.Path(__file__).resolve().parent.parent
VEC = ROOT / "tests" / "vectors" / "q284_pid"
VERSIONS = ("3.0.5", "3.2.1", "3.3.4")
FORGED6 = (("3.0.5", "D45"), ("3.0.5", "D55"), ("3.2.1", "D45"), ("3.2.1", "D55"), ("3.3.4", "D55"))
VICTIM = "0003000102d28300007f"  # the DUID the forged lines name; no packet of it exists
VICTIM_MAC = "02:d2:83:00:00:7f"
FORGED_HEADER = re.compile(r"^\d{4}-\d{2}-\d{2} [\d:.]+ +[A-Z]+ +\[kea-dhcp[46]\.[a-z0-9-]+/1\.1\] ")

MAC = "aa:bb:cc:dd:ee:01"
DUID = "00030001aabbccddee01"
LABEL4 = f"[hwtype=1 {MAC}], cid=[01:{MAC}], tid=0x1"
LABEL6 = "duid=[00:03:00:01:aa:bb:cc:dd:ee:01], [no hwaddr info], tid=0x1"


def _vec(name):
    with gzip.open(VEC / f"{name}.log.gz", "rt", encoding="utf-8") as f:
        return f.read().split("\n")


def l4(stamp, pid="41.1", text="lease 10.0.0.9 has been allocated for 3600 seconds"):
    return f"{stamp} INFO  [kea-dhcp4.leases/{pid}] DHCP4_LEASE_ALLOC {LABEL4}: {text}"


def l6(stamp, pid="316.1", text="lease for address 2001:db8::9 and iaid=1 has been allocated for 3600 seconds"):
    return f"{stamp} INFO  [kea-dhcp6.leases/{pid}] DHCP6_LEASE_ALLOC {LABEL6}: {text}"


class TestAnUnreadableTimestampIsNoEvent:
    """T1. `2026-13-45 23:59:59.000` has the shape of a timestamp and is no date. kea-dhcp6's reader kept the event with `ts` None and the Trace page
    answered 500 on the sort; kea-dhcp4's kept it too, sorted first."""

    BAD = "2026-13-45 23:59:59.000"

    def test_kea_dhcp4s_reader_makes_no_event_of_it(self):
        events = klt.parse_lines([l4("2026-12-22 10:00:01.000"), l4(self.BAD), l4("2026-12-22 10:00:03.000")], MAC)
        assert [e["ts"] for e in events] == [datetime(2026, 12, 22, 10, 0, 1), datetime(2026, 12, 22, 10, 0, 3)]

    def test_kea_dhcp6s_reader_makes_no_event_of_it(self):
        lines = [l6("2026-12-22 10:00:01.000"), l6(self.BAD), "  a line under it", l6("2026-12-22 10:00:03.000")]
        events = klt6.parse_lines6(lines, duid=DUID)
        assert [e["ts"] for e in events] == [datetime(2026, 12, 22, 10, 0, 1), datetime(2026, 12, 22, 10, 0, 3)]
        assert all("a line under it" not in e["body"] for e in events), (
            "what follows a line that is none belongs to no event"
        )
        assert all(e["ts"] is not None for e in klt6._read(lines))

    def test_the_problem_readers_and_the_newest_time_leave_it_out(self):
        nak = f"{self.BAD} INFO  [kea-dhcp4.packets/41.1] DHCP4_PACKET_SEND {LABEL4}: trying to send packet DHCPNAK (type 6) from a:67 to b:67"
        assert klt.problem_events([nak]) == []
        assert klt.newest_ts([nak, l4("2026-12-22 10:00:01.000")]) == datetime(2026, 12, 22, 10, 0, 1)
        assert klt6.newest_ts6([l6(self.BAD), l6("2026-12-22 10:00:01.000")]) == datetime(2026, 12, 22, 10, 0, 1)
        assert klt6.allocations6([l6(self.BAD)]) == [] and klt.allocations([l4(self.BAD)]) == []


class TestTheProcessIdRuleOnHonestLogs:
    """T3, the half that must hold before the rule is relied on: on a real log NOTHING is refused - across a reload, a restart by SIGTERM, a restart by
    SIGKILL and a rotation - whatever stretch of the file a tail hands in."""

    @pytest.mark.parametrize("version", VERSIONS)
    @pytest.mark.parametrize("service", ("dhcp6", "dhcp4"))
    @pytest.mark.parametrize("kind", ("restart", "rotated"))
    def test_no_line_of_a_real_log_is_refused(self, version, service, kind):
        lines = _vec(f"{kind}-{version}-{service}")
        pids = []
        for line in lines:
            m = klt._BRACKET_RE.match(line)
            if m and (not pids or pids[-1] != klt._process_id(m["bracket"])):
                pids.append(klt._process_id(m["bracket"]))
        assert len(pids) == (3 if kind == "restart" else 2), ("the vector holds the restarts it is named for", pids)
        assert len(set(pids)) == len(pids), "a process id that is gone does not come back in the file"
        assert klt.not_keas_own(lines, service) == set()
        assert klt.own_lines(lines, service) == lines

    @pytest.mark.parametrize("version", VERSIONS)
    @pytest.mark.parametrize("service", ("dhcp6", "dhcp4"))
    def test_no_tail_of_it_refuses_a_line_either(self, version, service):
        lines = _vec(f"restart-{version}-{service}")
        for size in (40, 150):
            for start in range(0, len(lines), 7):
                assert klt.not_keas_own(lines[start : start + size], service) == set(), (start, size)

    @pytest.mark.parametrize("version", VERSIONS)
    def test_the_reload_inside_a_process_keeps_its_id(self, version):
        """What makes the rule possible: a config-reload (investigation logging on and off is one) is the same process, so the id does not change under
        Jen's own feature."""
        for service, done in (
            ("dhcp6", "DHCP6_DYNAMIC_RECONFIGURATION_SUCCESS"),
            ("dhcp4", "DHCP4_DYNAMIC_RECONFIGURATION_SUCCESS"),
        ):
            lines = _vec(f"restart-{version}-{service}")
            at = [i for i, line in enumerate(lines) if done in line]
            assert len(at) == 3, "the vector holds a reload in each of its three processes"
            for i in at:
                begun = max(k for k in range(i) if "_DYNAMIC_RECONFIGURATION " in lines[k])
                after = next(k for k in range(i + 1, len(lines)) if klt._BRACKET_RE.match(lines[k]))
                ids = {klt._process_id(klt._BRACKET_RE.match(lines[k])["bracket"]) for k in (begun, i, after)}
                assert len(ids) == 1, (service, i, ids)


class TestTheProcessIdRuleOnForgedLines:
    """T3. A client put `\\n<a whole log line naming another client>` in its vendor class (3.0.5 and 3.2.1 print it raw at DEBUG) or in the text of a
    status-code option (the packet dump of every version), and Trace, Problems and Explain took the line as Kea's."""

    @pytest.mark.parametrize("version,level", FORGED6)
    def test_the_recorded_log_holds_the_forged_lines_and_the_rule_refuses_exactly_them(self, version, level):
        lines = _vec(f"forged-{version}-{level}")
        forged = {i for i, line in enumerate(lines) if FORGED_HEADER.match(line)}
        assert forged and all(VICTIM_MAC[3:] in lines[i] for i in forged), (
            "the control: the vector holds them, and they name the victim"
        )
        assert klt.not_keas_own(lines, "dhcp6") == forged
        kept = klt.own_lines(lines, "dhcp6")
        assert len(kept) == len(lines) and all(kept[i] == klt.NOT_KEAS_PREFIX + lines[i] for i in forged)
        assert all(kept[i] == lines[i] for i in range(len(lines)) if i not in forged)

    @pytest.mark.parametrize("version,level", FORGED6)
    def test_trace_problems_and_explain_show_nothing_for_the_client_that_never_sent_a_packet(self, version, level):
        lines = _vec(f"forged-{version}-{level}")
        assert klt6.parse_lines6(lines, duid=VICTIM) == []
        assert klt6.parse_lines6(lines, address="2001:db8:1::666") == []
        assert all(e["duid"] != VICTIM for e in klt6.problem_events6(lines))
        assert all(a["ip"] != "2001:db8:1::666" for a in klt6.allocations6(lines))
        assert kli.transactions6(lines, VICTIM) == []

    @pytest.mark.parametrize("version,level", FORGED6)
    def test_the_forged_text_stays_in_the_packet_that_carried_it(self, version, level):
        """Not dropped: it is what the client sent, and the reader of the real client's trace sees it as part of that packet's line."""
        lines = _vec(f"forged-{version}-{level}")
        bodies = "\n".join("\n".join(e["body"]) for e in klt6._read(lines))
        assert klt.NOT_KEAS_PREFIX + "2026-12-23 22:" in bodies

    def test_kea_dhcp4s_log_the_same(self):
        lines = _vec("forged-3.2.1-dhcp4")
        forged = {i for i, line in enumerate(lines) if FORGED_HEADER.match(line)}
        assert len(forged) == 3 and klt.not_keas_own(lines, "dhcp4") == forged
        assert klt.parse_lines(lines, VICTIM_MAC) == []
        assert all(e["mac"] != VICTIM_MAC for e in klt.problem_events(lines))
        assert all(a["ip"] != "10.28.36.66" for a in klt.allocations(lines))
        assert kli.transactions(lines, VICTIM_MAC) == [] and kli.client_id_from_log(lines, VICTIM_MAC) is None
        assert kli.latest_classes(lines, VICTIM_MAC) is None and kli.latest_query_data(lines, VICTIM_MAC) is None

    def test_each_daemon_of_one_file_is_judged_by_its_own_id(self):
        """Two daemons may write one file. kea-dhcp4's id says nothing of a kea-dhcp6 line, and a forged kea-dhcp6 line among them is still refused."""
        real6 = [l6(f"2026-12-22 10:00:{s:02d}.000", pid="316.7") for s in range(4)]
        real4 = [l4(f"2026-12-22 10:00:{s:02d}.500", pid="41.9") for s in range(4)]
        forged = l6("2026-12-22 10:00:02.100", pid="41.9")  # kea-dhcp4's id on a kea-dhcp6 line
        lines = [real6[0], real4[0], real6[1], real4[1], forged, real6[2], real4[2], real6[3], real4[3]]
        assert klt.not_keas_own(lines, "dhcp6") == {4}
        assert klt.not_keas_own(lines, "dhcp4") == set()
        assert len(klt6.parse_lines6(lines, duid=DUID)) == 4 and len(klt.parse_lines(lines, MAC)) == 4

    def test_a_line_with_an_id_of_an_earlier_process_after_the_running_one_started_is_refused(self):
        lines = _vec("restart-3.2.1-dhcp6")
        first = klt._process_id(
            klt._BRACKET_RE.match(next(line for line in lines if klt._BRACKET_RE.match(line)))["bracket"]
        )
        late = l6("2026-12-23 23:59:59.000", pid=f"{first}.1")
        assert klt.not_keas_own(lines + [late] + lines[-3:], "dhcp6") == {len(lines)}

    def test_what_the_rule_does_not_do(self):
        """Written down, not hidden: the rule knows a process by its id alone. A line forged WITH the running daemon's id is taken (a client does not see
        the id; in a container it is often 1), and so the pages say that at DEBUG a line carries text a client chose."""
        lines = [
            l6("2026-12-22 10:00:01.000", pid="316.7"),
            l6("2026-12-22 10:00:02.000", pid="316.99"),
            l6("2026-12-22 10:00:03.000", pid="316.7"),
        ]
        assert klt.not_keas_own(lines, "dhcp6") == set()
        assert "text the client chose" in klt.CLIENT_TEXT_NOTE
        assert klt.CLIENT_TEXT_NOTE in klt6.visibility_note6([{"id": "DHCP6_QUERY_DATA"}], 10)
        assert klt.CLIENT_TEXT_NOTE in klt6.visibility_note6([{"id": "DHCP6_SUBNET_SELECTED"}], 10)
        assert klt.CLIENT_TEXT_NOTE not in klt6.visibility_note6([{"id": "DHCP6_LEASE_ALLOC"}], 10), (
            "at INFO Kea prints nothing a client chose"
        )
        page = (ROOT / "templates" / "problems.html").read_text(encoding="utf-8")
        assert "text the client chose" in page


class TestEveryReaderOfKeasLogGoesThroughTheRule:
    """The whole tree, never a file list: a function under jen/ or plugins/ (or the tools) that matches a Kea log HEADER against lines it was handed
    reads `own_lines` first. A header regex is one built from the timestamp shape; the functions that only parse ONE given string are named."""

    #: functions that use a header regex on a single string or on lines already judged by their caller, with why
    REVIEWED = {
        ("jen/services/kea_log_trace.py", "not_keas_own"): "the rule itself",
        ("jen/services/kea_log_inputs.py", "_header"): "judges one line its caller has passed through own_lines",
        (
            "jen/services/kea_log_trace.py",
            "count_after",
        ): "counts timestamps later than a bound; a forged future line is counted as left out, which is true",
        ("jen/services/kea_log_trace6.py", "count_after6"): "the same for kea-dhcp6",
    }

    @staticmethod
    def _header_names(tree, source):
        """Module-level names bound to a compiled regex (or a string) holding the timestamp shape of a Kea header."""
        names = set()
        for node in tree.body:
            if isinstance(node, ast.Assign) and r"\d{4}-\d{2}-\d{2}" in (
                ast.get_source_segment(source, node.value) or ""
            ):
                names |= {t.id for t in node.targets if isinstance(t, ast.Name)}
        # one hop: a regex built from a name that holds the shape (kea_log_inputs: _TS, then _HEADER_RE)
        for node in tree.body:
            if isinstance(node, ast.Assign) and any(
                isinstance(n, ast.Name) and n.id in names for n in ast.walk(node.value)
            ):
                names |= {t.id for t in node.targets if isinstance(t, ast.Name)}
        return names

    def test_whole_tree(self):
        found = {}
        files = [p for top in ("jen", "plugins", "tools") for p in (ROOT / top).rglob("*.py")] + [
            ROOT / "jen-kea-helper"
        ]
        for path in files:
            source = path.read_text(encoding="utf-8")
            if r"\d{4}-\d{2}-\d{2}" not in source:
                continue
            tree = ast.parse(source)
            names = self._header_names(tree, source)
            rel = path.relative_to(ROOT).as_posix()
            for fn in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
                used = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)} | {
                    n.attr for n in ast.walk(fn) if isinstance(n, ast.Attribute)
                }
                if names & used:
                    found[(rel, fn.name)] = bool(
                        {"own_lines", "_own_lines", "_read", "_read_all", "not_keas_own"} & used
                    )
        assert len(found) >= 12, sorted(found)
        assert {f for f, _ in found} >= {
            "jen/services/kea_log_trace.py",
            "jen/services/kea_log_trace6.py",
            "jen/services/kea_log_inputs.py",
        }
        bare = sorted(k for k, through in found.items() if not through and k not in self.REVIEWED)
        assert bare == [], f"a reader of Kea's log headers that does not go through kea_log_trace.own_lines: {bare}"
        stale = sorted(k for k in self.REVIEWED if k not in found)
        assert stale == [], f"reviewed entries that no longer exist: {stale}"

    def test_kea_dhcp6s_one_reader_judges_the_lines_it_is_handed(self):
        src6 = (ROOT / "jen/services/kea_log_trace6.py").read_text(encoding="utf-8")
        fn = next(n for n in ast.walk(ast.parse(src6)) if isinstance(n, ast.FunctionDef) and n.name == "_read")
        assert 'own_lines(lines, "dhcp6")' in ast.get_source_segment(src6, fn)


class TestTheFutureBound:
    """T2, the pure half: nothing dated later than now + five minutes in the log's own clock is an event or a watermark."""

    NOW = datetime(2026, 12, 22, 12, 0, 0)

    def test_the_bound_is_jens_clock_in_the_logs_clock_plus_five_minutes(self):
        assert cp.FUTURE_TOLERANCE_S == 300
        assert cp.future_limit(self.NOW, 0.0) == self.NOW + timedelta(seconds=300)
        assert cp.future_limit(self.NOW, -5 * 3600.0) == self.NOW - timedelta(hours=5) + timedelta(seconds=300)

    def test_an_offset_that_is_only_assumed_allows_the_largest_zone_east_of_utc(self):
        """A host at UTC+14 that has not been measured yet writes honest lines fourteen hours ahead of UTC; they are not the future."""
        assert cp.future_limit(self.NOW, 0.0, assumed=True) == self.NOW + timedelta(hours=14, seconds=300)

    def test_the_newest_time_of_a_log_is_never_later_than_the_bound(self):
        limit = cp.future_limit(self.NOW, 0.0)
        lines4 = [l4("2026-12-22 11:59:00.000"), l4("2999-01-01 00:00:00.000")]
        lines6 = [l6("2026-12-22 11:59:00.000"), l6("2999-01-01 00:00:00.000")]
        assert klt.newest_ts(lines4) == datetime(2999, 1, 1) and klt.newest_ts(lines4, limit) == datetime(
            2026, 12, 22, 11, 59
        )
        assert klt6.newest_ts6(lines6) == datetime(2999, 1, 1) and klt6.newest_ts6(lines6, limit) == datetime(
            2026, 12, 22, 11, 59
        )
        assert klt.count_after(lines4, limit) == 1 and klt6.count_after6(lines6, limit) == 1
        assert klt.count_after(lines4[:1], limit) == 0 and klt6.count_after6(lines6[:1], limit) == 0

    def test_collect_drops_a_later_event_and_reads_a_later_watermark_as_none(self):
        ev = {
            "ts": datetime(2026, 12, 22, 11, 59),
            "kind": "nak",
            "mac": MAC,
            "ip": "",
            "detail": "x",
            "id": "X",
            "tid": "0x1",
        }
        future = dict(ev, ts=datetime(2999, 1, 1), tid="0x2")
        limit = cp.future_limit(self.NOW, 0.0)
        groups, _, wm = cp.collect([ev, future], None, now=self.NOW, not_after=limit)
        assert wm == ev["ts"] and sum(g["new"] for g in groups.values()) == 1
        groups, _, wm = cp.collect([ev], datetime(2999, 1, 1), now=self.NOW, not_after=limit)
        assert wm == ev["ts"] and sum(g["new"] for g in groups.values()) == 1, (
            "a watermark in the future no longer hides every real line"
        )
        groups, _, wm = cp.collect([ev], datetime(2999, 1, 1), now=self.NOW)
        assert groups == {} and wm == datetime(2999, 1, 1), (
            "the control: without the bound that watermark hides the line and stays"
        )


class TestOneReadingForEveryAddressAsked:
    """T6. Two addresses of one client used to be two readings put together by `id(e)`; every line showed twice."""

    LINES = [
        f"2026-12-22 10:00:01.100 INFO  [kea-dhcp6.leases/316.1] DHCP6_LEASE_ALLOC {LABEL6}: lease for address 2001:db8:a::10 and iaid=1 has been allocated for 4000 seconds",
        f"2026-12-22 10:00:01.100 INFO  [kea-dhcp6.leases/316.1] DHCP6_LEASE_ALLOC {LABEL6}: lease for address 2001:db8:a::11 and iaid=2 has been allocated for 4000 seconds",
    ]

    def test_two_addresses_of_one_client_are_each_line_once(self):
        one = klt6.parse_lines6(self.LINES, address="2001:db8:a::10")
        both = klt6.parse_lines6(self.LINES, address=["2001:db8:a::10", "2001:db8:a::11"])
        assert len(one) == 2 and both == one
        assert klt6.parse_lines6(self.LINES, duid=[DUID], address=["2001:db8:a::11"]) == one

    def test_lines_of_one_millisecond_keep_the_files_order(self):
        assert [e["ip"] for e in klt6.parse_lines6(self.LINES, duid=DUID)] == ["2001:db8:a::10", "2001:db8:a::11"]


class TestTheDropOfTheClassDropJoinsItsPacket:
    """D13 (the Trace bullet of FU). The line carries no `tid=`; its transaction id is on its continuation line, and without it the drop was a card of
    its own beside the packet it ends."""

    LINES = [
        f"2026-12-23 22:24:46.669 DEBUG [kea-dhcp6.packets/1108.1] DHCP6_PACKET_RECEIVED {LABEL6.replace('0x1', '0xabc')}: SOLICIT (type 1) received from fe80::1 to ff02::1:2 on interface eth0",
        "2026-12-23 22:24:46.670 DEBUG [kea-dhcp6.packets/1108.1] DHCP6_PACKET_DROP_DROP_CLASS dropped as member of the special class 'DROP': "
        "duid=[00:03:00:01:aa:bb:cc:dd:ee:01], [no hwaddr info] local_address=[ff02::1:2]:0, remote_address=[fe80::1]:546,",
        "msg_type=SOLICIT (1), trans_id=0xabc,",
        "options:",
    ]

    def test_it_is_a_problem_line_of_the_packets_logger_with_the_packets_transaction_id(self):
        assert (
            "DHCP6_PACKET_DROP_DROP_CLASS" in klt6.MESSAGES6
            and "DHCP6_PACKET_DROP_DROP_CLASS" not in klt6.KNOWN_UNPARSED6
        )
        events = klt6.parse_lines6(self.LINES, duid=DUID)
        assert [(e["id"], e["tid"]) for e in events] == [
            ("DHCP6_PACKET_RECEIVED", "0xabc"),
            ("DHCP6_PACKET_DROP_DROP_CLASS", "0xabc"),
        ]
        assert "DROP" in events[1]["summary"]

    def test_one_card(self):
        groups = klt6.group_packets6(klt6.parse_lines6(self.LINES, duid=DUID))
        assert len(groups) == 1 and len(groups[0]["events"]) == 2

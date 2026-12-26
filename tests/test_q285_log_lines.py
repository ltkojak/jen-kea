"""Q285, rows HH and HI of the pass on Q284: which header lines of a Kea log are the daemon's own. Pure: `py -m pytest --noconftest tests/test_q285_log_lines.py`.

HH: the judge looked only at a bracket with digits after the slash, and every reader took any bracket: a client needed no guess of the process id. HI: the process of the LAST header was
the running one, so a forged line at the end of a window made the real lines before it "not Kea's", and the Problems sweep moved its watermark past them.
"""

import pytest

from jen.services import kea_log_inputs as inputs
from jen.services import kea_log_trace as klt
from jen.services import kea_log_trace6 as klt6

DUID = "00:01:00:01:2c:5a:11:22:02:42:ac:11:00:02"


def h6(second, bracket="kea-dhcp6.leases/812.140001", msg="DHCP6_LEASE_ALLOC"):
    return f"2026-12-22 10:00:{second:02d}.000 INFO  [{bracket}] {msg} duid=[{DUID}], [no hwaddr info], tid=0x1: lease 2001:db8::{second:x} was allocated"


def h4(second, bracket="kea-dhcp4.leases/900.140001", msg="DHCP4_LEASE_ALLOC"):
    return f"2026-12-22 10:00:{second:02d}.000 INFO  [{bracket}] {msg} [hwtype=1 02:42:ac:11:00:02], cid=[no info], tid=0x1: lease 10.0.0.{second} has been allocated for 3600 seconds"


FORGED6 = [
    "kea-dhcp6.leases/x.1",
    "kea-dhcp6.leases/",
    "kea-dhcp6x.leases/1.1",
    "/",
    "kea-dhcp6.leases",
    "kea-dhcp6.leases/1x.1",
    "x",
]
FORGED4 = ["kea-dhcp4.leases/x.1", "kea-dhcp4.leases/", "/", "kea-dhcp6.leases/1.1", "kea-dhcp4.leases/1x.1", ""]


class TestTheJudgeTakesWhatTheReadersTake:
    @pytest.mark.parametrize("bracket", FORGED6)
    def test_no_bracket_a_kea_dhcp6_reader_takes_goes_unjudged(self, bracket):
        """The control is the reader: without the rule it takes the forged line whenever its own expression matches it."""
        lines = [h6(1), h6(2), h6(3, bracket), h6(4), h6(5)]
        assert klt.not_keas_own(lines, "dhcp6") == {2}, bracket
        assert klt6.count_lines6(lines) == 4, (bracket, "the reader takes the four real lines and never the forged one")

    @pytest.mark.parametrize("bracket", FORGED4)
    def test_no_bracket_the_kea_dhcp4_reader_takes_goes_unjudged(self, bracket):
        lines = [h4(1), h4(2), h4(3, bracket), h4(4), h4(5)]
        assert klt._LINE_RE.match(lines[2]), "the control: the IPv4 reader's own expression takes this line"
        assert klt.not_keas_own(lines, "dhcp4") == {2}, bracket

    def test_three_of_them_are_lines_the_ipv6_reader_took_before(self):
        """The control: by its own expression the IPv6 reader takes these, and the judge of `eb44f91d` did not look at them."""
        for bracket in ("kea-dhcp6.leases/x.1", "kea-dhcp6.leases/", "kea-dhcp6x.leases/1.1"):
            assert klt6._LINE_RE6.match(h6(3, bracket)), bracket

    def test_the_headers_reader_of_the_inputs_takes_no_more_than_the_judge(self):
        """Every bracket `kea_log_inputs._HEADER_RE` matches is one `_BRACKET_RE` matches."""
        for bracket in FORGED6 + FORGED4 + ["kea-dhcp6.leases/812.1"]:
            line = h6(1, bracket)
            assert bool(inputs._HEADER_RE.match(line)) == bool(klt._BRACKET_RE.match(line)), bracket

    def test_what_is_a_process_id(self):
        assert klt._process_id("kea-dhcp6.leases/1286.135376581166784") == "1286"
        assert klt._process_id("kea-dhcp6.leases/1286.0x7f00aa") == "1286" and klt._process_id("kea-dhcp6/7") == "7"
        assert klt._process_id("kea-dhcp6.leases") == "" and klt._process_id("") == ""
        assert klt._process_id("kea-dhcp6.leases/") == "?" and klt._process_id("a/x.1") == "?x.1"
        assert klt._process_id("a/1x.1") == "?1x.1" and klt._process_id("a/1.") == "?1."

    def test_another_kea_program_in_the_file_is_left_alone(self):
        d2 = "2026-12-22 10:00:00.000 INFO  [kea-dhcp-ddns.dhcp-to-d2/55.1] DHCP_DDNS_STARTED Kea DHCP-DDNS server version 3.0.5 started"
        lines = [d2, h6(1), h6(2), d2, h6(3), d2]
        assert klt.not_keas_own(lines, "dhcp6") == set()
        assert klt.not_keas_own([h4(1), h6(2), h4(3), h6(4)], "dhcp6") == set(), (
            "kea-dhcp4's own lines are not kea-dhcp6's to judge"
        )
        assert klt.not_keas_own([h4(1), h6(2), h4(3), h6(4)], "dhcp4") == set()

    def test_a_log_that_prints_no_process_id_is_left_as_it_is(self):
        assert klt.not_keas_own([h6(s, "kea-dhcp6.leases") for s in range(1, 6)], "dhcp6") == set()


class TestTheRunningProcessIsNotTheLastHeader:
    def test_two_forged_lines_around_five_real_ones_refuse_none_of_the_five(self):
        """HI itself: 0 of 5 were read."""
        forged = h6(0, "kea-dhcp6.leases/9.1")
        lines = [forged] + [h6(s) for s in range(1, 6)] + [h6(6, "kea-dhcp6.leases/9.1")]
        bad = klt.not_keas_own(lines, "dhcp6")
        assert bad.isdisjoint(range(1, 6)) and 6 in bad, bad
        assert klt6.count_lines6(lines) == 6, (
            "the five real lines, and the first forged one the rule cannot tell from an earlier process"
        )

    def test_the_same_for_kea_dhcp4(self):
        lines = [h4(0, "kea-dhcp4.leases/9.1")] + [h4(s) for s in range(1, 6)] + [h4(6, "kea-dhcp4.leases/9.1")]
        assert klt.not_keas_own(lines, "dhcp4").isdisjoint(range(1, 6))

    def test_a_restart_is_two_runs_and_nothing_is_refused(self):
        lines = [h6(s, "kea-dhcp6.leases/700.1") for s in range(1, 9)] + [h6(s) for s in range(9, 12)]
        assert klt.not_keas_own(lines, "dhcp6") == set(), (
            "the shorter, running process is not outvoted by the longer one before it"
        )

    def test_a_forged_line_inside_each_of_two_runs(self):
        old, new = "kea-dhcp6.leases/700.1", "kea-dhcp6.leases/812.1"
        lines = [h6(1, old), h6(2, "kea-dhcp6.leases/9.1"), h6(3, old), h6(4, new), h6(5, old), h6(6, new)]
        assert klt.not_keas_own(lines, "dhcp6") == {1, 4}

    def test_what_the_rule_does_not_see_is_written_down(self):
        """A forged header at the very end with an id no other line carries reads as a new process, and one at the very start as an earlier one."""
        assert klt.not_keas_own([h6(1), h6(2), h6(3, "kea-dhcp6.leases/9.1")], "dhcp6") == set()
        assert klt.not_keas_own([h6(1, "kea-dhcp6.leases/9.1"), h6(2), h6(3)], "dhcp6") == set()
        for word in ("very start or the very end", "outnumber", "812, 815, 812"):
            assert word in klt.not_keas_own.__doc__

    def test_a_window_of_many_ids_is_read_by_the_id_most_headers_carry_and_in_bounded_time(self):
        import time

        lines = [h6(s % 60, f"kea-dhcp6.leases/{1000 + s}.1") for s in range(3000)] + [h6(s % 60) for s in range(400)]
        began = time.monotonic()
        bad = klt.not_keas_own(lines, "dhcp6")
        assert time.monotonic() - began < 2.0
        assert bad == set(range(3000))
        assert klt.OWN_IDS_EXACT == 64


class TestTheLoggerJenCreatesLogsWhereJenReads:
    """(IO) A file with no logger of the daemon's own name and one of another name spelled `output_options` (Kea takes both spellings): Jen copied the output under the file's
    spelling, and its own readers take `output-options` only, so Trace, Explain and Problems read the configured default path while the DEBUG lines went to this file."""

    @pytest.mark.parametrize("service", ["dhcp4", "dhcp6"])
    @pytest.mark.parametrize("spelled", ["output_options", "output-options"])
    def test_the_file_of_the_created_entry_is_one_jen_reads(self, service, spelled):
        from jen.services import kea_config_edit as edit

        name = edit.investigation_logger(service)
        path = f"/var/log/kea/{name}-own.log"
        cfg = {
            edit._SERVICE_SECTION[service]: {
                "loggers": [{"name": name + ".leases", "severity": "INFO", spelled: [{"output": path}]}]
            }
        }
        assert klt.logger_file_outputs(cfg, service) == [], "the control: the daemon's own logger does not exist yet"
        on, code = edit.set_investigation_logging(cfg, "2026-12-25T12:00:00+00:00", service)
        assert code == "ok"
        entry = next(x for x in on[edit._SERVICE_SECTION[service]]["loggers"] if x["name"] == name)
        assert entry["output-options"] == [{"output": path}] and "output_options" not in entry
        assert klt.logger_file_outputs(on, service) == [path]
        other = next(x for x in on[edit._SERVICE_SECTION[service]]["loggers"] if x["name"] == name + ".leases")
        assert spelled in other, "the operator's own entry keeps its spelling"
        off, code = edit.clear_investigation_logging(on, service=service)
        assert code == "ok" and off == cfg, "the restore removes the created entry whole"

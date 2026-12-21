"""Q280, lane B: the rows of the pass on 7.4.0-beta.2 that are small and core. Pure tests (no database, no Kea) unless the class says so."""

import pytest

from jen.services import reservations6_ops as ops

# -- R2 -----------------------------------------------------------------------------------------------------------------------------


class TestWords6IsLinearAndCapped:
    #: (Q281, M60) the long box runs in its own process under this bound: linear it takes well under a second, quadratic it takes hours, and the test must FAIL
    #: in seconds then (the process is killed), never hang the run
    LONG_BOX_SECONDS = 10

    def test_a_long_box_is_read_once_each_in_the_order_typed(self):
        import pathlib
        import subprocess
        import sys

        script = (
            "from jen.services import reservations6_ops as ops\n"
            'text = " ".join(f"x{n}" for n in range(400_000)) + " x0 x399999"\n'
            "out = ops.words6(text)\n"
            "assert len(out) == 400_000, len(out)\n"
            'assert out[0] == "x0" and out[-1] == "x399999" and out[12345] == "x12345"\n'
            'print("done")\n'
        )
        root = pathlib.Path(__file__).resolve().parent.parent
        try:
            done = subprocess.run(
                [sys.executable, "-c", script],
                cwd=root,
                capture_output=True,
                text=True,
                timeout=self.LONG_BOX_SECONDS,
            )
        except subprocess.TimeoutExpired:
            pytest.fail(f"words6 did not read a box of 400 000 items in {self.LONG_BOX_SECONDS} s: it is not linear")
        assert done.returncode == 0 and done.stdout.strip() == "done", done.stderr[-500:]

    def test_order_and_de_duplication_are_as_they_were(self):
        assert ops.words6("a b a, c\nb") == ["a", "b", "c"]
        assert ops.words6("") == [] and ops.words6(None) == []

    def test_a_box_of_more_than_the_cap_is_one_error_and_no_items(self):
        text = "\n".join(f"2001:db8::{n:x}" for n in range(1, ops.MAX_ITEMS6 + 2))
        assert ops.addresses6(text, 0) == ([], [ops.TOO_MANY6.format(n=ops.MAX_ITEMS6)])
        prefixes = "\n".join(f"2001:db8:{n:x}::/48" for n in range(1, ops.MAX_ITEMS6 + 2))
        assert ops.prefixes6(prefixes) == ([], [ops.TOO_MANY6.format(n=ops.MAX_ITEMS6)])
        assert ops.TOO_MANY6.format(n=ops.MAX_ITEMS6) == "At most 1000 items can be given in one box."

    def test_a_box_of_exactly_the_cap_is_accepted(self):
        text = "\n".join(f"2001:db8::{n:x}" for n in range(1, ops.MAX_ITEMS6 + 1))
        out, errors = ops.addresses6(text, 0)
        assert errors == [] and len(out) == ops.MAX_ITEMS6
        prefixes, errors = ops.prefixes6("\n".join(f"2001:db8:{n:x}::/48" for n in range(1, ops.MAX_ITEMS6 + 1)))
        assert errors == [] and len(prefixes) == ops.MAX_ITEMS6

    def test_the_same_address_written_two_ways_is_one_address(self):
        assert ops.addresses6("2001:db8::1 2001:0db8:0:0:0:0:0:1 2001:db8::2", 0) == (
            ["2001:db8::1", "2001:db8::2"],
            [],
        )
        assert ops.prefixes6("2001:db8::/48 2001:0db8::/48") == (["2001:db8::/48"], [])


# -- R1 -----------------------------------------------------------------------------------------------------------------------------


class TestTheSubnet6SchemaSaysWhatTheRouteGives:
    def test_not_read_is_promised_for_active_and_reserved_only(self):
        from jen.routes.api_spec import build_spec

        text = build_spec("x")["components"]["schemas"]["Subnet6"]["description"]
        assert "each figure that could not be read" not in text
        assert "each of `active` and `reserved`" in text and "not told apart" in text

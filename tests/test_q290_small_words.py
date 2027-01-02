"""
tests/test_q290_small_words.py
──────────────────────────────
(Q290, QV) Small sentences a browser look at 7.4.2 found wrong, each held here. Pure: no database, no Kea.
"""

from jen.routes import subnets


class TestAnOptionIsNamedOnce:
    """(QV) Removing an option Jen has no name for said "code 82 (code 82) is not set at ..." and recorded "remove option code 82 (82)": the fallback name was the number, printed beside the number."""

    def test_a_named_option_reads_as_it_always_did(self):
        assert subnets._option_said("routers", 3) == '"routers" (code 3)'
        assert subnets._option_said("routers", 3, quoted=False) == "routers (code 3)"

    def test_a_number_with_no_name_is_said_once(self):
        for quoted in (True, False):
            said = subnets._option_said(None, 82, quoted=quoted)
            assert said == "code 82" and said.count("82") == 1

    def test_the_set_route_asks_it_too(self):
        """An IPv6 custom code is written with no name: saving one said `option "code 56" (code 56) set at subnet` (seen on a real Kea, `pass/q290/O/GATE-2.md` item 2)."""
        import inspect

        source = inspect.getsource(subnets.dhcp_options_set)
        assert 'said = _option_said(None if name == f"code {code}" else name, code)' in source
        assert source.count("option {said} set at {level_raw}") == 2 and "(code {code})" not in source

    def test_the_remove_route_asks_the_one_helper(self):
        """A fix to a definition is a fix to every use: neither family's remove route prints the fallback name beside the number."""
        import inspect

        source = inspect.getsource(subnets.dhcp_options_remove)
        assert source.count("_option_said(") == 4  # (Q291, B2-F13) two fewer: no option is refused by a remove any more
        assert (
            "(code {code})" not in source and "({code})" in source
        )  # the one left is the named summary, as Config history always had it
        assert (
            'f"remove option code {code}{where} at {level_raw}"' in source
        )  # (Q291, RT) {where}: " of option space X", or nothing

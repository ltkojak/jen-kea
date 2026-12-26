"""Q285, row HD of the pass on Q284: the Problems page decides the Investigate button for a BOUNDED number of rows in a bounded time.

Before (Q284, T5) `_row_links` resolved every listed client, up to 500, before the page drew; with a Kea that did not answer each row waited out its own
timeouts. Pure but for a bare Flask app for the request context: `py -m pytest --noconftest tests/test_q285_problems.py`.
"""

import threading
import time
from types import SimpleNamespace

import pytest
from flask import Flask

from jen.routes import problems
from jen.services import client_subject


@pytest.fixture
def page(monkeypatch):
    """A request context, an account with every subnet, and `authorize` saying the client has something to show."""
    monkeypatch.setattr("jen.routes.problems.current_user", SimpleNamespace(all_subnets=True))
    monkeypatch.setattr(client_subject, "authorize", lambda subject, **kw: SimpleNamespace(candidates=[]))
    app = Flask(__name__)
    with app.test_request_context("/problems"):
        yield


def _subject(found=True, leases6_not_read=False):
    return SimpleNamespace(found=found, leases6_not_read=leases6_not_read)


def _wait_for_the_worker():
    for _ in range(200):
        if problems._investigate_worker.acquire(blocking=False):
            problems._investigate_worker.release()
            return
        time.sleep(0.05)
    raise AssertionError("the worker never ended")


class TestTheInvestigateButtonIsDecidedInABoundedRead:
    def test_no_more_rows_are_looked_up_than_the_bound(self, page, monkeypatch):
        asked = []
        monkeypatch.setattr(client_subject, "resolve", lambda who, **kw: asked.append(who) or _subject(found=False))
        whos = [f"aa:bb:cc:00:00:{i:02x}" for i in range(200)]
        got = problems._investigate_answers(whos, None)
        _wait_for_the_worker()
        assert len(asked) == problems.INVESTIGATE_ROWS == 25
        assert got == dict.fromkeys(whos[:25], False)
        links = problems._row_links({"who": whos[30], "server_ids": [], "family": "v4", "mac": whos[30]}, False, got)
        assert links["investigate"] is True, "a row nobody judged keeps the button"
        assert (
            problems._row_links({"who": whos[0], "server_ids": [], "family": "v4", "mac": whos[0]}, False, got)[
                "investigate"
            ]
            is False
        )

    def test_a_client_that_is_found_keeps_the_button_and_one_that_is_not_loses_it(self, page, monkeypatch):
        monkeypatch.setattr(client_subject, "resolve", lambda who, **kw: _subject(found=who == "a"))
        assert problems._investigate_answers(["a", "b"], None) == {"a": True, "b": False}
        _wait_for_the_worker()

    def test_the_first_lookup_that_fails_ends_the_judging(self, page, monkeypatch):
        asked = []

        def resolve(who, **kw):
            asked.append(who)
            raise OSError("Kea did not answer")

        monkeypatch.setattr(client_subject, "resolve", resolve)
        assert problems._investigate_answers(["a", "b", "c"], None) == {}
        _wait_for_the_worker()
        assert asked == ["a"], "the next row would ask the same store"

    def test_leases_that_could_not_be_read_end_it_too(self, page, monkeypatch):
        asked = []
        monkeypatch.setattr(
            client_subject, "resolve", lambda who, **kw: asked.append(who) or _subject(leases6_not_read=True)
        )
        assert problems._investigate_answers(["a", "b"], None) == {}
        _wait_for_the_worker()
        assert asked == ["a"]

    def test_a_kea_that_does_not_answer_costs_the_page_the_budget_and_no_more(self, page, monkeypatch):
        """The row of the pass: a lookup that hangs. The page waits INVESTIGATE_BUDGET_S, draws every button, and a second page opened while the
        first worker still hangs judges nothing and returns at once."""
        monkeypatch.setattr(problems, "INVESTIGATE_BUDGET_S", 0.3)
        let_go, asked = threading.Event(), []

        def resolve(who, **kw):
            asked.append(who)
            let_go.wait(20)
            return _subject()

        monkeypatch.setattr(client_subject, "resolve", resolve)
        try:
            started = time.monotonic()
            assert problems._investigate_answers(["a", "b", "c"], None) == {}
            first = time.monotonic() - started
            started = time.monotonic()
            assert problems._investigate_answers(["a", "b", "c"], None) == {}
            second = time.monotonic() - started
        finally:
            let_go.set()
        _wait_for_the_worker()
        assert 0.25 < first < 2.0 and second < 0.2, (first, second)
        assert asked == ["a"], "one lookup hung; the worker stopped after it, and the second page started none"

    def test_the_control_the_old_shape_asked_for_every_row(self):
        """What `9909a599`..`eb44f91d` did is gone from the module: no per-row lookup is left for `_row_links` to call."""
        assert not hasattr(problems, "_client_page_answers")
        import inspect

        assert "resolve" not in inspect.getsource(problems._row_links)


class TestTheExplainLinkCarriesTheSubnetTheRowKnows:
    """(Q285, IN) The row was placed in a subnet and the link did not say so: Explain answered "cannot tell which subnet"."""

    def test_a_dhcpv6_row_and_a_dhcpv4_row(self):
        v6 = {"who": "duid:0003", "server_ids": [], "family": "v6", "duid": "00:03:00:01", "ip": "", "subnet_id": 10}
        v4 = {"who": "aa:bb:cc:dd:ee:01", "server_ids": [], "family": "v4", "mac": "aa:bb:cc:dd:ee:01", "subnet_id": 3}
        assert problems._row_links(v6, False, {})["explain"] == "/tools/explain?duid=00%3A03%3A00%3A01&subnet6=10"
        assert (
            problems._row_links(v4, False, {})["explain"] == "/tools/explain?mac=aa%3Abb%3Acc%3Add%3Aee%3A01&subnet=3"
        )

    def test_control__a_row_that_was_not_placed_names_no_subnet(self):
        for subnet in (None, 0, "7"):
            row = {"who": "x", "server_ids": [], "family": "v4", "mac": "aa:bb:cc:dd:ee:01", "subnet_id": subnet}
            assert problems._row_links(row, False, {})["explain"] == "/tools/explain?mac=aa%3Abb%3Acc%3Add%3Aee%3A01"

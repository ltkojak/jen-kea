# ruff: noqa: F811 - the fixtures are imported from the change set's transport tests and asked for by name
"""Q285, rows HJ and HY (A1) of the pass on Q284, at the change set: one change on two Live API servers, the reply to the second server's `config-set` lost once.

Before Q284 the set was sent again and both servers had the change. Q284 held the second attempt back over a digest that moved (rightly: a digest cannot tell a lost answer from somebody's
change) and ended the target `unverified`; the change set counted that as a failed target, rolled the first server back and left the second running the change: a pair with two
configurations after one lost reply. The daemon is now asked what it runs, and one that shows the change and nothing else is sent the document it shows; Kea's answer finishes the change.

The stand-in is the stateful fake of `tests/e2e/_fake_kea_server.py`, reached by the real `kea_command` over HTTP. Runs under `--noconftest`.
"""

import copy

import pytest

from jen.services import kea_changeset as cs
from tests import _kea_api_world as world
from tests.e2e._fake_kea_server import TWO_SUBNET_DHCP4, StatefulKeaServer
from tests.test_kea_changeset_transports import (  # noqa: F401  (fixtures)
    _quiet,
    api_server,
    daemon,
    helper,
    lifetime,
    probes,
    store,
)


@pytest.fixture
def second(monkeypatch):
    f = StatefulKeaServer(copy.deepcopy(TWO_SUBNET_DHCP4))
    f.hang_seconds = 1.2
    f.start()
    world.install_wait(monkeypatch, f)  # only a command this fake hangs on gets the short wait
    yield f
    f.stop()


def _pair(daemon, second):
    return [api_server(daemon), dict(api_server(second), id=2, name="kea-b")]


def _lose_the_first_set(f, then=None):
    """The first `config-set` runs and its reply is lost; `then(f)` runs at the question that follows it; every later set is answered."""
    f.hang = {"config-set": "after"}

    def stop(fake):
        if fake.commands.count("config-set") >= 2:
            fake.hang.pop("config-set", None)

    f.hooks["config-set"] = stop
    if then is not None:
        f.hooks["config-hash-get"] = lambda fake: then(fake) if "config-set" in fake.commands else None


class TestOneLostReplyOnAPair:
    def test_both_servers_have_the_change_and_nothing_is_rolled_back(self, daemon, second, helper, store):
        _lose_the_first_set(second)
        result = cs.apply_change("dhcp4", lifetime(7200), "x", servers=_pair(daemon, second))
        assert result.status == "ok", (result.status, result.lines)
        assert daemon.running["valid-lifetime"] == second.running["valid-lifetime"] == 7200
        assert daemon.file == daemon.running and second.file == second.running
        assert daemon.commands.count("config-set") == 1, "the first server was never put back"
        assert second.commands.count("config-set") == 2, "the candidate once, then the document the daemon showed"
        assert not result.needs_hands and not any("ROLLBACK" in text for _kind, text in result.lines)
        assert store.pending(1, "dhcp4") is None and store.pending(2, "dhcp4") is None

    def test_the_control_with_no_reply_lost(self, daemon, second, helper, store):
        result = cs.apply_change("dhcp4", lifetime(7200), "x", servers=_pair(daemon, second))
        assert result.status == "ok" and second.commands.count("config-set") == 1

    def test_a_daemon_that_shows_something_else_is_named_not_proved_and_no_line_says_undo_it_by_hand(
        self, daemon, second, helper, store
    ):
        """(HY, A1) Another client changed the second daemon right behind the lost reply: nothing more is sent there. Its line is its own - it read "ROLLBACK FAILED ... config-set the
        previous revision ... or restart Kea", for a server no rollback was tried on."""
        _lose_the_first_set(second, then=lambda f: f.running.__setitem__("renew-timer", 777))
        before = copy.deepcopy(daemon.running)
        result = cs.apply_change("dhcp4", lifetime(7200), "x", servers=_pair(daemon, second))
        assert result.status == "rollback_failed" and result.needs_hands == ["kea-b"], (result.status, result.lines)
        assert second.commands.count("config-set") == 1 and second.running["renew-timer"] == 777
        assert daemon.running == before, "the server changed before it was put back"
        text = " ".join(t for _kind, t in result.lines)
        assert "NOT PROVED — kea-b: the change was sent and Kea's answer did not prove it" in text
        assert "does not run this change and nothing else" in text and "will not finish it" in text, (
            "the line says what Jen read on kea-b"
        )
        assert "Where it does not, restore the revision you want from Config history." in text
        assert "the servers this change set put back do not have it: make the change again afterward" in text
        assert "ROLLBACK FAILED" not in text and "config-set the previous revision" not in text
        assert store.pending(2, "dhcp4") is not None

# ruff: noqa: F811 - the fixtures of the stateful fake are imported from Q282's tests and asked for by name
"""
tests/test_q284_settlement.py
─────────────────────────────
Q284, lane S - the rows of the pass on Q283 about the second `config-set` and the settlement (FK 1 to 5, FS, FQ, the settlement bullet of FU), for kea-dhcp4 AND kea-dhcp6 by the same code (the
`service` fixture of `tests/test_q282_transport6.py`), against the stateful fake of that daemon reached by the REAL `kea_command` over HTTP. A fake is a stand-in: what a real kea-dhcp4 and
kea-dhcp6 3.0.5 do in the first of these (another client's `config-set` between two attempts) was run in a private namespace on the test machine, and the record is in the Q's notes.

    TestASecondAttemptAsksTheDigestFirst              S1 (FK 1): `_set_until_answered` asks `config-hash-get` before every attempt after the first
    TestASettlementAsksTheDigestAgainBeforeItsSet     S2 (FK 2): the settlement's own set, and the restore's question over a record
    TestFinishedMeansEqual                            S3 (FK 3): "finished" only when the daemon's document EQUALS the change; S6 (FQ): a read never says "is live"
    TestTheSwitchJudgesThisRequestFirst               S5 (FK 5, FS): consents first; the loop after an address change ends in "settled" by the card's controls alone
    TestTheServerIsReadAgainInsideTheLock             S4 (FK 4): the switch's own lookup, and the whole-tree source test for the routes
    TestARestoreThatDidNotTakeLeavesTheRecord         S7 (C9): a restore refused during a lease-database outage leaves a live change's record pending
    TestNoFunctionNameInAnOperatorsLine               S7 (C10, G4): the texts
    TestTwoSettlementsOnOnePair                       S8 (C6): the second settlement waits for the first server

    TestAChangeInProgressIsNotSettled                 GE item 8: the hold on a record younger than a change takes
    TestTheSettleRouteReadsTheServerInsideTheLock     S4 through the route (the one class here that needs the suite's database, for its session)

Every class but the last runs under `--noconftest`.
"""

import ast
import copy
import pathlib
import re

import pytest

from jen import config as jen_config
from jen import extensions
from jen.services import kea_api_config as api
from jen.services import kea_transport_switch as sw
from tests import _kea_api_world as world
from tests.e2e._fake_kea_server import TWO_SUBNET_DHCP4, StatefulKeaServer
from tests.test_q282_transport6 import (  # noqa: F401  (fixtures)
    KEY,
    SID,
    _apply,
    _plan,
    _TheNthHangs,
    fake,
    file_proof_follows_the_read,
    probes,
    refusal,
    server,
    service,
    store,
    stranger,
)

ROOT = pathlib.Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _no_pair_is_remembered():
    """(`getattr`: on the tree before this Q the record does not exist, and a control run there must fail on what a test asserts, not in this fixture.)"""
    getattr(api, "_LAST_SETTLEMENT_SET", {}).clear()
    yield
    getattr(api, "_LAST_SETTLEMENT_SET", {}).clear()


def _others_change(f):
    """Another client's `config-set`, or a restart on an edited file: the daemon runs something Jen did not send."""
    f.running["renew-timer"] = 777


def _lose_the_first(fake, command="config-set", *, when="before", then=None):
    """The FIRST `command` gets no answer (`when`: "before" never runs it, "after" runs it and loses the reply) and `then(fake)` runs in that silence; every later one is answered."""
    fake.hang = {command: when}  # set BEFORE the send: the test's sender picks the short wait from it

    def hook(f):
        if f.commands.count(command) >= 2:
            f.hang.pop(command, None)
        elif then is not None:
            then(f)

    fake.hooks[command] = hook


class TestASecondAttemptAsksTheDigestFirst:
    """(S1; FK 1) Kea has no compare-and-set and an attempt nobody answered can hold the whole wait. Until this Q the second attempt went out unasked: another client's `config-set` in between was
    written over, `config-write` replaced the file, and the page said the change was set."""

    def test_another_clients_change_between_the_attempts_is_not_written_over(self, fake, server, store, service):
        _lose_the_first(fake, then=_others_change)
        result, _cfg, digest = _apply(server, service)
        assert fake.commands.count("config-set") == 1, fake.commands
        assert result["code"] == "unverified" and result["needs_hands"] and not result["ok"], result
        assert fake.running.get("renew-timer") == 777, "the other client's value is still in the daemon"
        assert "config-write" not in fake.commands and fake.file.get("renew-timer") != 777
        assert "changed before a second attempt" in result["detail"] and "nothing more was sent" in result["detail"]
        assert result["before_hash"] == digest and result["after_hash"] == fake.digest() != digest
        assert store.pending(SID, service) is not None, "the record of the change stays"
        # the question is asked between the two attempts, after the set nobody answered
        assert fake.commands[fake.commands.index("config-set") + 1] == "config-hash-get"

    def test_an_unchanged_digest_is_sent_again_and_the_change_stands(self, fake, server, store, service):
        """The control: the same lost request with nobody in between is what D2 was built for."""
        _lose_the_first(fake)
        result, _cfg, _digest = _apply(server, service)
        assert result["ok"] and fake.commands.count("config-set") == 2, (result, fake.commands)
        assert fake.running["valid-lifetime"] == 7200 and fake.file == fake.running

    def test_a_digest_that_cannot_be_read_stops_the_second_attempt_too(self, fake, server, store, service):
        _lose_the_first(fake, then=lambda f: f.hang.__setitem__("config-hash-get", "before"))
        result, _cfg, _digest = _apply(server, service)
        assert fake.commands.count("config-set") == 1 and result["code"] == "unverified" and result["needs_hands"]
        assert "its digest could not be read before a second attempt" in result["detail"], result
        assert store.pending(SID, service) is not None and "config-write" not in fake.commands

    def test_a_set_that_arrived_and_lost_its_answer_is_asked_with_the_document_the_daemon_shows(
        self, fake, server, store, service
    ):
        """(Q285, HJ) The digest moved because the first attempt ARRIVED. A digest cannot tell that from somebody else's change, so the candidate is not sent again; the daemon is asked what it
        runs, it shows the change and nothing else, and it is sent the document it shows - Kea's answer to that set is the answer, and the change is finished in this request. Q284 ended it
        `unverified`, which in a change set rolled back the servers before this one."""
        _lose_the_first(fake, when="after")
        result, _cfg, _digest = _apply(server, service)
        assert result["ok"] and not result.get("needs_hands"), result
        assert fake.commands.count("config-set") == 2, fake.commands
        at = fake.commands.index("config-set")
        assert fake.commands[at + 1 : at + 4] == ["config-hash-get", "config-get", "config-hash-get"], (
            "asked before a second attempt, read once, and asked again immediately before the set of what it shows"
        )
        assert fake.running["valid-lifetime"] == 7200 and fake.file == fake.running
        assert store.pending(SID, service) is None and [r["source"] for r in store.rows] == ["jen"]

    def test_a_daemon_that_shows_something_else_is_sent_nothing_and_the_line_names_the_third_cause(
        self, fake, server, store, service
    ):
        """(Q285, HK) The first attempt arrived, its answer was lost AND another client changed the daemon: what it shows is not the change and nothing else, so nothing is sent."""

        _lose_the_first(fake, when="after")
        # after the set ran (a hook of `config-set` runs before it, and the set replaces the whole document): at the question that follows it
        fake.hooks["config-hash-get"] = lambda f: _others_change(f) if "config-set" in f.commands else None
        result, _cfg, _digest = _apply(server, service)
        assert fake.commands.count("config-set") == 1 and result["code"] == "unverified" and result["needs_hands"], (
            result
        )
        assert "Kea may have refused it and kept part of it, or something else changed the daemon" in result["detail"]
        assert "config-write" not in fake.commands and store.pending(SID, service) is not None

    def test_the_undo_is_held_to_the_digest_it_saw(self, fake, server, store, service):
        """Kea refuses the change; the undo's first attempt is lost and another client changes the daemon: the undo is not sent over it."""
        fake.set_fails = "refused by Kea"
        fake.hang = _TheNthHangs(fake, "config-set", 2, "before")  # the undo's first attempt never arrives

        def hook(f):
            if f.commands.count("config-set") == 2:
                f.set_fails = None
                _others_change(f)

        fake.hooks["config-set"] = hook
        result, _cfg, _digest = _apply(server, service)
        assert fake.commands.count("config-set") == 2, fake.commands
        assert fake.running.get("renew-timer") == 777 and result["needs_hands"], result

    def test_every_caller_of_the_sender_brings_a_digest(self):
        """A source test over the WHOLE tree: `_set_until_answered` is called with the digest its caller compared (a fourth positional argument, or `expect_hash=`), and nowhere outside the module."""
        calls = []
        for path in sorted((ROOT / "jen").rglob("*.py")) + sorted((ROOT / "plugins").rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and getattr(node.func, "id", getattr(node.func, "attr", "")) == (
                    "_set_until_answered"
                ):
                    calls.append((path.relative_to(ROOT).as_posix(), node))
        assert {p for p, _ in calls} == {"jen/services/kea_api_config.py"}
        assert len(calls) == 3, "apply's step (5), the undo, and the settlement's `_set_if_unchanged`"
        for _p, node in calls:
            assert len(node.args) >= 4 or any(k.arg == "expect_hash" for k in node.keywords), ast.dump(node)[:200]


def _left_pending(fake, server, service, *, when):
    """A change whose `config-set` nobody answered ("before": it never arrived; "after": it arrived and its answer was lost), with the record it leaves. Every attempt is lost, so the tree
    before this Q leaves the same record (after two attempts) and a test that fails there fails on what it asserts."""
    fake.hooks.clear()
    fake.hang = {"config-set": when}
    result, cfg, digest = _apply(server, service)
    assert result["needs_hands"], result
    fake.hooks.clear()
    fake.hang = {}
    fake.commands.clear()
    return cfg, digest


class TestASettlementAsksTheDigestAgainBeforeItsSet:
    """(S2; FK 2) The settlement reads `config-get` (its digest in the same reply), asks its guards, and sets. A change made in between was written over, and the line said Kea "accepted its own
    configuration again". Now the digest is asked again immediately before the set."""

    @pytest.mark.parametrize("when", ["before", "after"])
    def test_a_change_between_the_read_and_the_set_is_not_written_over(self, fake, server, store, service, when):
        _left_pending(fake, server, service, when=when)
        fake.hooks["config-hash-get"] = _others_change  # after the settlement's `config-get`, before its set
        lines, settled = api.settle_pending(server, service)
        assert settled is False and "config-set" not in fake.commands and "config-write" not in fake.commands, (
            lines,
            fake.commands,
        )
        assert f"the configuration of kea-{service} on kea-a changed before the set" in lines[0], lines
        assert "nothing was sent" in lines[0]
        assert fake.running.get("renew-timer") == 777 and store.pending(SID, service) is not None
        assert fake.commands[:2] == ["config-get", "config-hash-get"]

    @pytest.mark.parametrize("when", ["before", "after"])
    def test_with_nobody_in_between_it_settles_as_before(self, fake, server, store, service, when):
        _left_pending(fake, server, service, when=when)
        lines, settled = api.settle_pending(server, service)
        assert settled and fake.commands.count("config-set") == 1, (lines, fake.commands)
        assert fake.commands.index("config-hash-get") < fake.commands.index("config-set")

    def test_a_restore_over_a_record_asks_the_digest_before_its_question_too(self, fake, server, store, service):
        cfg, _digest = _left_pending(fake, server, service, when="after")
        fake.hooks["config-hash-get"] = lambda f: (_others_change(f), f.hooks.clear())
        live, now = _plan(server, service)
        fake.commands.clear()
        out = api.apply(server, service, copy.deepcopy(cfg), now, "restore", source="restore", before_cfg=live)
        assert not out["ok"] and "config-set" not in fake.commands, (out, fake.commands)
        assert fake.running.get("renew-timer") == 777 and store.pending(SID, service) is not None


def _subnets(service):
    return "subnet4" if service == "dhcp4" else "subnet6"


def _a_detach_that_never_arrived(fake, server, store, service):
    """Reader C's C3: the last class is detached from a subnet, the request never reaches Kea, and the daemon's digest is no longer the one the record holds."""
    fake.running[_subnets(service)][0]["client-classes"] = ["c283-cls"]
    cfg, _digest = _plan(server, service)
    candidate = copy.deepcopy(cfg)
    del candidate[KEY[service]][_subnets(service)][0]["client-classes"]
    store.record(SID, service, candidate, "0" * 64, "detached from class c283-cls", hash_kind="kea", source="pending")
    fake.commands.clear()


class TestFinishedMeansEqual:
    """(S3; FK 3) `_carries` is a subset walk: it does not look for what a change took AWAY. A settlement called a detach that never reached Kea "finished now" while the daemon still had the
    class on the subnet. "Finished" now needs the two documents to be equal, in both directions."""

    def test_a_detach_that_never_arrived_is_not_finished(self, fake, server, store, service):
        _a_detach_that_never_arrived(fake, server, store, service)
        lines, settled = api.settle_pending(server, service)
        assert settled is False and "is unresolved" in lines[0] and "finished" not in lines[0], lines
        assert f"it also holds {_subnets(service)}[0].client-classes, which the change does not say" in lines[0], lines
        assert "Jen cannot tell" in lines[0] and "by hand in Config history" in lines[0]
        assert "config-set" not in fake.commands and "config-write" not in fake.commands
        assert fake.running[_subnets(service)][0]["client-classes"] == ["c283-cls"]
        assert store.pending(SID, service) is not None

    def test_the_read_does_not_call_it_live_either(self, fake, server, store, service):
        _a_detach_that_never_arrived(fake, server, store, service)
        note = api.pending_note(server, service)
        assert "is unresolved" in note and "live" not in note, note

    def test_what_somebody_added_since_is_not_the_change(self, fake, server, store, service):
        _left_pending(fake, server, service, when="after")
        _others_change(fake)
        lines, settled = api.settle_pending(server, service)
        assert settled is False and "is unresolved" in lines[0], lines
        assert "config-set" not in fake.commands and fake.running["renew-timer"] == 777

    def test_the_defaults_kea_writes_out_are_not_a_difference(self, fake, server, store, service):
        """The other direction is asked with the defaults vector of the daemon's version: a daemon that wrote a default out beside the change still runs the change."""
        fake.expand = lambda section: dict(section, allocator="iterative")
        _left_pending(fake, server, service, when="after")
        assert fake.running["allocator"] == "iterative"
        lines, settled = api.settle_pending(server, service)
        assert settled and "was finished now" in lines[0], lines
        assert "version-get" in fake.commands

    def test_an_empty_list_kea_writes_into_what_the_change_added_is_not_a_difference(
        self, fake, server, store, service
    ):
        """A real kea-dhcp4 (3.0.5, 3.2.1, 3.3.4) writes `option-data: []` into a class it is given, and the vector of its version does not list that path: the run in a private namespace read a
        class attached over the API as "unresolved" until an EMPTY list or object stopped counting as something the daemon holds beyond the change. A list with something in it still counts."""

        def writes_out(section):
            out = copy.deepcopy(section)
            for cls in out.get("client-classes", []):
                cls.setdefault("option-data", [])
                cls.setdefault("user-context", {})
            return out

        cfg, digest = _plan(server, service)
        candidate = copy.deepcopy(cfg)
        candidate[KEY[service]]["client-classes"] = [{"name": "q284-cls", "test": "member('ALL')"}]
        store.record(SID, service, candidate, digest, "a class", hash_kind="kea", source="pending")
        fake.set_running(writes_out(candidate[KEY[service]]))
        fake.commands.clear()
        lines, settled = api.settle_pending(server, service)
        assert settled and "was finished now" in lines[0], lines
        fake.running["client-classes"][0]["option-data"] = [{"code": 6, "data": "192.0.2.1"}]
        store.record(SID, service, candidate, digest, "a class", hash_kind="kea", source="pending")
        fake.commands.clear()
        lines, settled = api.settle_pending(server, service)
        assert settled is False and "it also holds client-classes[0].option-data" in lines[0], lines
        assert "config-set" not in fake.commands

    def test_with_no_record_of_that_versions_defaults_jen_says_it_cannot_tell(self, fake, server, store, service):
        fake.expand = lambda section: dict(section, allocator="iterative")
        _left_pending(fake, server, service, when="after")
        fake.version = "9.1.0"  # no vector of any 9.x
        lines, settled = api.settle_pending(server, service)
        assert settled is False and "Jen cannot tell" in lines[0] and "by hand" in lines[0], lines
        assert "Jen has no record of the defaults this version of Kea writes out" in lines[0]
        assert "config-set" not in fake.commands and store.pending(SID, service) is not None
        assert api.pending_note(server, service) == lines[0]

    def test_a_read_never_says_a_change_is_live(self, fake, server, store, service):
        """(S6; FQ) After a refusal that left the NEW document (kind c) with its answer lost, the daemon shows a document it REFUSED: the card said "is live ... the next change finishes it"."""
        fake.set_fails, fake.set_fails_how = "refused by Kea (case c)", "c"
        _left_pending(fake, server, service, when="after")
        note = api.pending_note(server, service)
        assert "shows in the daemon's configuration" in note and "asks Kea" in note, note
        assert "is live" not in note and "finishes it" not in note
        lines, settled = api.settle_pending(server, service)
        assert settled is False and "refused the change its configuration shows" in lines[0], lines
        assert "is live" not in api.pending_note(server, service)

    def test_the_callers_of_the_subset_walk_are_counted(self):
        """Whole tree: `_carries` alone decides nothing about a pending record. Its callers are the file's two questions (`file_in_daemon`, `mirrors`), the equality itself, and step (7) of
        `apply`, where Kea has ANSWERED the set of that very document."""
        text = (ROOT / "jen/services/kea_api_config.py").read_text(encoding="utf-8")
        tree = ast.parse(text)
        callers = {}
        for fn in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
            n = sum(1 for c in ast.walk(fn) if isinstance(c, ast.Call) and getattr(c.func, "id", "") == "_carries")
            if n:
                callers[fn.name] = n
        assert callers == {"file_in_daemon": 1, "mirrors": 2, "_is_the_change": 2, "apply": 1}, callers
        for path in sorted((ROOT / "jen").rglob("*.py")) + sorted((ROOT / "plugins").rglob("*.py")):
            if path.name != "kea_api_config.py":
                assert "_carries(" not in path.read_text(encoding="utf-8"), path


ALL = {"consent_rendering", "consent_unauthenticated", "confirm_no_include"}


@pytest.fixture
def card(monkeypatch):
    """The Write mode card's world for kea-dhcp4 with the REAL `_bound`: a daemon, a store, a readiness record nobody has stored yet, and the setting's writer recorded."""
    monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal", lambda server, cfg: "")
    monkeypatch.setattr(
        "jen.services.investigation_logging.file_write_refusal_for", lambda server, cfg, service="dhcp4": ""
    )
    monkeypatch.setattr("jen.services.investigation_logging.restore_window", lambda server, now=None: "")
    monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
    world.install_wait(monkeypatch)
    world.proof_follows_the_read(monkeypatch)
    box = type("Card", (), {})()
    box.store = world.install_store(monkeypatch)
    box.probes = world.install_probes(monkeypatch, valid=False)
    monkeypatch.setattr(api, "_bound", world.REAL_BOUND)
    box.written = []
    monkeypatch.setattr(
        jen_config.app_config, "write_value", lambda section, key, value, **kw: box.written.append((key, value))
    )
    box.daemon = StatefulKeaServer(copy.deepcopy(TWO_SUBNET_DHCP4))
    box.daemon.start()
    box.srv = lambda transport, **extra: {
        "id": 5,
        "name": "kea-e",
        "api_url": box.daemon.url,
        "config_transport": transport,
        **extra,
    }
    yield box
    box.daemon.stop()


def _a_change_nobody_answered(card, server):
    cfg, digest = api.read(server, "dhcp4", capture=False)
    candidate = copy.deepcopy(cfg)
    candidate["Dhcp4"]["valid-lifetime"] = 4242
    card.store.record(5, "dhcp4", candidate, digest, "a change nobody answered", hash_kind="kea", source="pending")
    return cfg


class TestTheSwitchJudgesThisRequestFirst:
    def test_a_switch_refused_for_a_missing_consent_has_sent_the_daemon_nothing(self, card):
        """(FK 5) A Read-only server with a landed change on record, the switch to Live API with no box ticked: the refusal used to come after a `config-set` and a `config-write`."""
        assert sw.switch(card.srv("off"), "api", consents=ALL, actor="root")["ok"]
        live = card.srv("api")
        cfg = _a_change_nobody_answered(card, live)
        card.daemon.running["valid-lifetime"] = 4242  # the change landed
        assert cfg["Dhcp4"]["valid-lifetime"] != 4242
        card.daemon.commands.clear()
        result = sw.switch(card.srv("off"), "api", consents=set(), actor="root")
        assert not result["ok"] and result.get("needs") == "confirm_no_include", result
        assert "config-set" not in card.daemon.commands and "config-write" not in card.daemon.commands
        assert card.store.pending(5, "dhcp4") is not None and card.daemon.file["valid-lifetime"] != 4242

    @pytest.mark.parametrize("current", ["api", "off"])
    def test_check_consent_settle_ends_the_loop_after_the_address_changed(self, card, current):
        """(FS, reader G's G7, pinned by name) A change is pending; the server's Kea address is written another way (the same daemon). Settle it now names the readiness check; Run check drops
        the consent; Record consent (the switch) settled FIRST and was refused for the consent it was about to record. By the card's controls alone the record now ends settled."""
        assert sw.switch(card.srv("off"), "api", consents=ALL, actor="root")["ok"]
        _a_change_nobody_answered(card, card.srv("api"))
        moved = card.srv(current, api_url=card.daemon.url.replace("127.0.0.1", "localhost"))
        lines, settled = api.settle_pending(moved, "dhcp4")
        assert settled is False and card.store.pending(5, "dhcp4") is not None, lines
        if current == "api":
            assert "now points at a different Kea" in lines[0], lines
        facts = api.probe(moved)  # Run check
        assert facts["config_api"] and not facts.get("consented_at")
        card.daemon.commands.clear()
        result = sw.switch(moved, "api", consents=ALL, actor="root")  # Record consent / the switch to Live API
        assert result["ok"], result
        assert card.store.pending(5, "dhcp4") is None, "settled by the card's controls alone"
        assert "an unsettled change was settled first" in result["line"], result
        assert card.daemon.commands.count("config-set") == 1
        assert api.probe_gate(moved) == "", "and the consent is on record for the server as it is now"

    def test_the_consent_of_the_request_opens_no_other_guard(self, card):
        """`consented` stands in for the STORED consent and nothing else: the mode, the investigation session and the API-only guard are asked as before."""
        assert sw.switch(card.srv("off"), "api", consents=ALL, actor="root")["ok"]
        _a_change_nobody_answered(card, card.srv("api"))
        there = card.srv("file", ssh_host="h")
        card.daemon.commands.clear()
        assert "no longer in write mode Live API" in api.pending_block(there, "dhcp4", consented=True)
        assert "config-set" not in card.daemon.commands
        import inspect

        assert "consented" not in inspect.signature(api.settle_pending).parameters
        text = "".join(p.read_text(encoding="utf-8") for p in sorted((ROOT / "jen").rglob("*.py")))
        assert len(re.findall(r"consented=(?!consented\b)", text)) == 1, "one caller gives it: the switch to Live API"


class TestTheServerIsReadAgainInsideTheLock:
    def test_the_switch_judges_the_server_it_reads_inside_the_lock(self, card):
        """(S4; FK 4) Whoever held the change lock made the server Read-only: the switch of kea-dhcp6 waited with the settings it was handed, and now reads them again."""
        stale = card.srv("api", api6_url=card.daemon.url)
        now = dict(stale, config_transport="off")
        result = sw.switch(stale, "api", consents=ALL, actor="root", service="dhcp6", lookup=lambda: now)
        assert not result["ok"] and "the server is Read-only" in result["line"], result
        assert card.daemon.commands == [] and card.written == []
        gone = sw.switch(stale, "file", actor="root", lookup=lambda: None)
        assert not gone["ok"] and "not configured" in gone["line"]

    def test_no_route_reads_a_server_and_then_waits_for_the_change_lock_before_it_writes_with_it(self):
        """A source test over EVERY route module. What it can honestly see: a route function that itself takes `change_lock()` and, inside the `with`, uses a name it assigned from a server lookup
        (`_server(...)`, `get_server(...)`, a `next(...)` over `KEA_SERVERS`) BEFORE the `with` and did not assign again inside it. What it cannot see: a route that hands a server to a service
        which takes the lock itself. `kea_transport_switch.switch` is the one such service that judges the server it was handed, and the test above holds its `lookup`; the route must pass one."""
        lookups = ("_server", "get_server", "server_by_id", "_server_or_404")
        offenders = []
        for path in sorted((ROOT / "jen" / "routes").rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for fn in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
                for block in [n for n in ast.walk(fn) if isinstance(n, ast.With)]:
                    if not any("change_lock" in ast.dump(item.context_expr) for item in block.items):
                        continue
                    before = {}
                    for node in ast.walk(fn):
                        if (
                            isinstance(node, ast.Assign)
                            and node.lineno < block.lineno
                            and isinstance(node.value, ast.Call)
                            and (
                                getattr(node.value.func, "id", getattr(node.value.func, "attr", "")) in lookups
                                or "KEA_SERVERS" in ast.dump(node.value)
                            )
                        ):
                            for target in node.targets:
                                if isinstance(target, ast.Name):
                                    before[target.id] = node.lineno
                    inside = [n for stmt in block.body for n in ast.walk(stmt)]
                    again = {
                        t.id for n in inside if isinstance(n, ast.Assign) for t in n.targets if isinstance(t, ast.Name)
                    }
                    used = {n.id for n in inside if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
                    for name in sorted((set(before) & used) - again):
                        offenders.append(f"{path.relative_to(ROOT).as_posix()}::{fn.name}: {name}")
        assert offenders == [], offenders
        route = (ROOT / "jen/routes/settings/kea_transport.py").read_text(encoding="utf-8")
        assert "lookup=lambda: _server(server_id)" in route, "the switch route hands the switch its way to the settings"


class TestARestoreThatDidNotTakeLeavesTheRecord:
    def test_a_restore_refused_during_an_outage_leaves_the_live_changes_record_pending(
        self, fake, server, store, service
    ):
        """(S7; reader C's C9) The change is live and its file write is owed; the lease database goes away, and Kea refuses every set. A restore marked the record `damaged`; when the database
        was back nothing named the change although the file did not carry it."""
        cfg, _digest = _left_pending(fake, server, service, when="after")
        owed = store.pending(SID, service)["id"]
        fake.set_fails, fake.set_fails_how, fake.set_fails_always = "Unable to open database", "b", True
        live, now = _plan(server, service)
        out = api.apply(server, service, copy.deepcopy(cfg), now, "restore", source="restore", before_cfg=live)
        assert not out["ok"] and out["needs_hands"], out
        assert "the record of the earlier change stays" in out["detail"]
        assert [(r["id"], r["source"]) for r in store.rows] == [(owed, "pending")], store.rows
        # the database is back: the settlement gives the daemon its own configuration, writes the file and finishes the record
        fake.set_fails, fake.set_fails_always = None, False
        lines, settled = api.settle_pending(server, service)
        assert settled and "was finished now" in lines[0], lines
        assert fake.file == fake.running and fake.running["valid-lifetime"] == 7200

    def test_a_restore_kea_accepts_still_supersedes_a_record_kea_refused(self, fake, server, store, service):
        """The control (kind c): the restore IS the way out, and the record it was placed over stays `damaged`."""
        fake.set_fails, fake.set_fails_how = "refused by Kea (case c)", "c"
        cfg, _digest = _left_pending(fake, server, service, when="after")
        live, now = _plan(server, service)
        out = api.apply(server, service, copy.deepcopy(cfg), now, "restore", source="restore", before_cfg=live)
        assert out["ok"], out
        assert sorted(r["source"] for r in store.rows) == ["damaged", "restore"]

    def test_a_restore_the_file_proof_refuses_leaves_the_record_pending(
        self, fake, server, store, service, monkeypatch
    ):
        """(Q285; the pass on Q284, HX) The same record, and the restore ends before anything is sent: the file on the host is not one the proof accepts. The record was left `damaged`,
        nothing was pending, and the daemon ran a change its file did not hold."""
        cfg, _digest = _left_pending(fake, server, service, when="after")
        owed = store.pending(SID, service)["id"]
        fake.set_fails, fake.set_fails_how, fake.set_fails_always = "Unable to open database", "b", True
        monkeypatch.setattr(api, "_has_ssh", lambda _server: True)
        monkeypatch.setattr(api, "_ask_the_file", lambda _server, _service: ({"detail": "the file was edited"}, None))
        live, now = _plan(server, service)
        sets = fake.commands.count("config-set")
        out = api.apply(server, service, copy.deepcopy(cfg), now, "restore", source="restore", before_cfg=live)
        assert not out["ok"] and out["code"] == "guard" and out["detail"] == "the file was edited", out
        assert fake.commands.count("config-set") == sets + 1, (
            "the one set `_stale_pending` asks with; the restore itself was not sent"
        )
        assert [(r["id"], r["source"]) for r in store.rows] == [(owed, "pending")], store.rows

    def test_a_restore_whose_own_record_cannot_be_written_leaves_the_record_pending(
        self, fake, server, store, service, monkeypatch
    ):
        """(Q285, HX) And the second way: the database refuses the restore's own row."""
        cfg, _digest = _left_pending(fake, server, service, when="after")
        owed = store.pending(SID, service)["id"]
        fake.set_fails, fake.set_fails_how, fake.set_fails_always = "Unable to open database", "b", True
        real = api._rev.record

        def refuses(*args, **kwargs):
            return None if kwargs.get("source") == api.PENDING else real(*args, **kwargs)

        monkeypatch.setattr(api._rev, "record", refuses)
        live, now = _plan(server, service)
        out = api.apply(server, service, copy.deepcopy(cfg), now, "restore", source="restore", before_cfg=live)
        assert not out["ok"] and out["code"] == "unreadable", out
        assert [(r["id"], r["source"]) for r in store.rows] == [(owed, "pending")], store.rows


class TestNoFunctionNameInAnOperatorsLine:
    def test_no_text_a_person_reads_names_a_private_function(self):
        """(C10, G4) Whole tree: no string a route flashes or a result carries (every string constant under `jen/` that is not a docstring) holds a backticked private name."""
        found = []
        for path in sorted((ROOT / "jen").rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            docstrings = {
                id(n.body[0].value)
                for n in ast.walk(tree)
                if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
                and n.body
                and isinstance(n.body[0], ast.Expr)
                and isinstance(n.body[0].value, ast.Constant)
            }
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Constant)
                    and isinstance(node.value, str)
                    and id(node) not in docstrings
                    and re.search(r"\(`_[a-z_]+`\)|`_reconcile_pending`", node.value)
                ):
                    found.append(f"{path.relative_to(ROOT).as_posix()}:{node.lineno}")
        assert found == [], found

    def test_no_page_says_a_settlement_is_by_content(self):
        for path in sorted((ROOT / "templates").rglob("*.html")):
            assert "by content" not in path.read_text(encoding="utf-8"), path
        text = (ROOT / "docs/troubleshooting.md").read_text(encoding="utf-8")
        assert "finishes it by content" not in text and "What Settle it now does" in text
        confirm = (ROOT / "templates/settings_kea.html").read_text(encoding="utf-8")
        assert "Jen sends the daemon the configuration it shows once more (a config-set" in confirm


def _heartbeat(f, state):
    answer = f._answer

    def answered(command, arguments):
        if command == "ha-heartbeat":
            return (
                {"result": 2, "text": "'ha-heartbeat' command not supported."}
                if state is None
                else {"result": 0, "arguments": {"state": state() if callable(state) else state}}
            )
        return answer(command, arguments)

    f._answer = answered


class TestTwoSettlementsOnOnePair:
    """(S8; reader C's C6) Two servers of an HA pair each hold a record, and one Plan settled both 0.07 s apart: both were in WAITING at once. The fake's `ha-heartbeat` is a stand-in for the
    state a real member reports after a `config-set`."""

    @pytest.fixture
    def second(self, fake, server, service, monkeypatch):
        f = StatefulKeaServer(copy.deepcopy(fake.running), key=KEY[service])
        f.start()
        monkeypatch.setattr(
            api, "_pair_sleep", lambda seconds: None, raising=False
        )  # (`raising=False`: the tree before this Q has no such name, and fails on the assertion)
        address = "api_url" if service == "dhcp4" else "api6_url"
        yield f, dict(server, id=SID + 1, name="kea-b", **{address: f.url})
        f.stop()

    def _both_pending(self, fake, server, second, store, service):
        other, server_b = second
        for f, s in ((fake, server), (other, server_b)):
            cfg, digest = _plan(s, service)
            candidate = copy.deepcopy(cfg)
            candidate[KEY[service]]["valid-lifetime"] = 7200
            store.record(s["id"], service, candidate, digest, "never arrived", hash_kind="kea", source="pending")
            f.commands.clear()

    def test_the_second_waits_while_the_first_is_not_back(self, fake, server, second, store, service, monkeypatch):
        other, server_b = second
        self._both_pending(fake, server, second, store, service)
        _heartbeat(fake, "waiting")
        _heartbeat(other, "hot-standby")  # (Q285, HY R4) the server about to be settled is a member of a pair itself
        clock = iter(range(0, 1000, 4))
        monkeypatch.setattr(api, "_pair_clock", lambda: float(next(clock)), raising=False)
        assert api.pending_block(server, service) == ""
        blocked = api.pending_block(server_b, service)
        assert blocked.endswith(
            f"kea-{service} on kea-a was sent its configuration a moment ago and has not returned to its HA state; settle this one when it has"
        ), blocked
        assert "config-set" not in other.commands and store.pending(SID + 1, service) is not None
        assert fake.commands.count("ha-heartbeat") >= 2, "asked more than once inside the bound"

    def test_the_second_goes_on_when_the_first_rests_again(self, fake, server, second, store, service):
        other, server_b = second
        self._both_pending(fake, server, second, store, service)
        states = iter(["waiting", "syncing", "ready", "hot-standby"])
        _heartbeat(fake, lambda: next(states))
        _heartbeat(other, "hot-standby")
        assert api.pending_block(server, service) == ""
        assert api.pending_block(server_b, service) == ""
        assert other.commands.count("config-set") == 1 and fake.commands.count("ha-heartbeat") == 4
        assert store.pending(SID + 1, service) is None

    def test_a_server_that_is_no_member_of_a_pair_is_not_waited_for(self, fake, server, second, store, service):
        other, server_b = second
        self._both_pending(fake, server, second, store, service)
        _heartbeat(fake, None)
        _heartbeat(other, "hot-standby")
        assert api.pending_block(server, service) == "" and api.pending_block(server_b, service) == ""
        assert fake.commands.count("ha-heartbeat") == 1 and other.commands.count("config-set") == 1

    def test_a_server_in_no_pair_waits_for_nobody_though_the_first_died(
        self, fake, server, second, store, service, monkeypatch
    ):
        """(Q285; the pass on Q284, HY R4) No HA in the installation. A settlement's set went to kea-a, which then died: a settlement on kea-b waited fifteen seconds and was refused "for an
        HA state". kea-b answers that it has no HA command, and is settled; the server that died is not asked at all."""
        other, server_b = second
        self._both_pending(fake, server, second, store, service)
        assert api.pending_block(server, service) == ""
        fake.stopped = True
        fake.commands.clear()
        clock = iter(range(0, 1000, 4))
        monkeypatch.setattr(api, "_pair_clock", lambda: float(next(clock)), raising=False)
        assert api.pending_block(server_b, service) == ""
        assert other.commands.count("config-set") == 1 and store.pending(SID + 1, service) is None
        assert other.commands.count("ha-heartbeat") == 1 and "ha-heartbeat" not in fake.commands

    def test_a_member_that_does_not_answer_the_question_still_waits(
        self, fake, server, second, store, service, monkeypatch
    ):
        """The control of the row above: no answer from the server about to be settled is not "in no pair"."""
        other, server_b = second
        self._both_pending(fake, server, second, store, service)
        _heartbeat(fake, "waiting")
        assert api.pending_block(server, service) == ""
        other.hang = {"ha-heartbeat": "before"}
        clock = iter(range(0, 1000, 4))
        monkeypatch.setattr(api, "_pair_clock", lambda: float(next(clock)), raising=False)
        assert "has not returned to its HA state" in api.pending_block(server_b, service)

    def test_one_server_settled_twice_asks_nobody(self, fake, server, store, service):
        _left_pending(fake, server, service, when="before")
        assert api.pending_block(server, service) == ""
        _left_pending(fake, server, service, when="before")
        assert api.pending_block(server, service) == "" and "ha-heartbeat" not in fake.commands


class TestAChangeInProgressIsNotSettled:
    """(The pass on Q283, GE item 8; reader B's B10) A pending record younger than `PENDING_SETTLE_SECONDS` belongs to a change in flight: no settlement sends it a `config-set`, which a settlement
    now does, and a restore does not supersede it. The hold had no test. The age is the store's own measure (`age_seconds`)."""

    @pytest.mark.parametrize("age", [0, 1, api.PENDING_SETTLE_SECONDS - 1])
    def test_a_record_younger_than_a_change_takes_gets_no_set(self, fake, server, store, service, age):
        _left_pending(fake, server, service, when="after")
        store.rows[0]["age_seconds"] = age
        file_before = copy.deepcopy(fake.file)
        lines, settled = api.settle_pending(server, service)
        assert settled is False and "is in progress" in lines[0], lines
        assert f"until it has had {api.PENDING_SETTLE_SECONDS} s" in lines[0]
        assert "is in progress" in api.pending_block(server, service)
        assert api._stale_pending(server, service) == "live", "a restore does not supersede it either"
        assert "config-set" not in fake.commands and "config-write" not in fake.commands and fake.file == file_before
        assert [r["source"] for r in store.rows] == ["pending"]

    @pytest.mark.parametrize("age", [api.PENDING_SETTLE_SECONDS, api.PENDING_SETTLE_SECONDS + 1, -5])
    def test_at_the_bound_and_past_it_the_record_is_settled(self, fake, server, store, service, age):
        """`-5`: a stamp the database's clock could not have written yet is not a change in flight (Q224, AJ1)."""
        _left_pending(fake, server, service, when="after")
        store.rows[0]["age_seconds"] = age
        lines, settled = api.settle_pending(server, service)
        assert settled and "finished" in lines[0], lines
        assert fake.commands.count("config-set") == 1 and fake.file == fake.running


class TestTheSettleRouteReadsTheServerInsideTheLock:
    """(S4; FK 4) Through the route, with a session: the request waits for the change lock, and whoever held it changed the server. The settlement is given the settings as they are INSIDE the
    lock. The lock is the stand-in (it changes the settings as it is entered, which is what a writer that held it did); the settlement is a recorder. Needs the suite's database for the session."""

    BEFORE = {"id": 3, "name": "kea-c", "api_url": "http://127.0.0.1:9/", "config_transport": "api"}

    def _world(self, monkeypatch, after):
        import contextlib

        seen = []
        monkeypatch.setattr(extensions, "KEA_SERVERS", [dict(self.BEFORE)])

        @contextlib.contextmanager
        def lock():
            monkeypatch.setattr(extensions, "KEA_SERVERS", after)
            yield

        monkeypatch.setattr("jen.services.kea_changeset.change_lock", lock)
        monkeypatch.setattr(
            "jen.services.kea_api_config.settle_pending",
            lambda server, service="dhcp4", **k: seen.append(dict(server)) or (["nothing was sent"], False),
        )
        monkeypatch.setattr("jen.services.capabilities.invalidate", lambda *a, **k: None)
        return seen

    def test_a_server_made_read_only_while_the_request_waited_is_judged_as_read_only(
        self, logged_in_client, monkeypatch
    ):
        seen = self._world(monkeypatch, [dict(self.BEFORE, config_transport="off")])
        logged_in_client.post("/settings/infrastructure/settle-pending-change/3")
        assert [s["config_transport"] for s in seen] == ["off"], seen

    def test_a_server_removed_while_the_request_waited_gets_no_settlement(self, logged_in_client, monkeypatch):
        seen = self._world(monkeypatch, [])
        response = logged_in_client.post("/settings/infrastructure/settle-pending-change/3")
        assert seen == [] and response.status_code == 302

    def test_the_control_a_server_nobody_changed_is_settled_as_it_was(self, logged_in_client, monkeypatch):
        seen = self._world(monkeypatch, [dict(self.BEFORE)])
        logged_in_client.post("/settings/infrastructure/settle-pending-change/3")
        assert [s["config_transport"] for s in seen] == ["api"], seen

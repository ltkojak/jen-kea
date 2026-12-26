# ruff: noqa: F811 - the fixtures of the stateful fake are imported from Q282's tests and asked for by name
"""Q285, row IW of the pass on Q284: rules of Q284 that could be broken with every test green. Each class here is ONE of the mutations
that survived (`pass/q284pass/A.md`, A8), named, and its test fails when that choke point is changed that way.

Pure: `py -m pytest --noconftest tests/test_q285_holes.py`. Three holes of the same row are closed where their fixtures live:
`tests/test_kea_helper_investigation.py` (INV-027: the order of a finished and an open record inside the look-again window, and the
twenty seconds as a number) and `tests/test_q284_trace_problems.py` (FY: a Trace link for an admin with some subnets).

    TestASentenceIsNeverFinished                    CFG-010, D7: "cannot tell" after the file write is not "finished"
    TestTheSecondMemberWaitsAfterASettlementOfTheChange  CFG-010, D10: the settlement that sends the CHANGE is remembered for the pair
    TestAnUndoWhoseAnswerWasLostIsSentAgain         CFG-009, C6: the digest the undo goes back to is no change to write over
    TestTheTicksLockWaitIsTwentySeconds             INV-027, H5: the bound as the rule states it, not as the module spells it
    TestAKeptLeaseIsKeptOnlyWhenJenCanTell          EXPLAIN-001, Y4 and Y5: an undecided pool guard, reservations nobody read
    TestWhatCountPoolCounts                         EXPLAIN-001, Y8 and Y9: an expired lease, a delegated prefix of another length
    TestAHostnameOfHexLettersIsNoDuidOnExplain      FH, Y21: `decade-face`

The dhcp_explain6 classes carry their control in the suite: the module's source with the surviving mutation applied is loaded beside the
real one and must give the wrong answer (`_mutated`). The controls of the others were run by hand on a scratch tree (the lane's report).
"""

import copy
import importlib.util
import inspect
import pathlib
from importlib.machinery import SourceFileLoader

import pytest

from jen.services import dhcp_explain6 as x6
from jen.services import kea_api_config as api
from tests.e2e._fake_kea_server import StatefulKeaServer
from tests.test_q282_transport6 import (  # noqa: F401  (fixtures)
    ADDRESS,
    KEY,
    SID,
    _apply,
    _candidate,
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
from tests.test_q284_explain6 import DUID, OTHER, cfg_of, lease, sub

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _mutated(module, old, new, tmp_path):
    """`module` with its one `old` replaced by `new`, loaded under a name of its own: the mutation that survived, as a control."""
    source = inspect.getsource(module)
    assert source.count(old) == 1, (module.__name__, old)
    path = tmp_path / (module.__name__.rsplit(".", 1)[-1] + "_mutated.py")
    path.write_text(source.replace(old, new), encoding="utf-8")
    spec = importlib.util.spec_from_file_location(module.__name__ + "_mutated", path)
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


@pytest.fixture(autouse=True)
def _no_session_of_kea_dhcp6(monkeypatch):
    """The `refusal` fixture of Q282's tests answers investigation logging's two questions for kea-dhcp4 by name; kea-dhcp6's are
    asked under names of their own and read Jen's settings table. Nothing here is about a session, so they answer "none" the same
    way, and the file needs no database."""
    monkeypatch.setattr(
        "jen.services.investigation_logging.file_write_refusal_for", lambda server, cfg, service="dhcp4": ""
    )
    monkeypatch.setattr("jen.services.investigation_logging.restore_window_for", lambda server, service, now=None: "")


@pytest.fixture(autouse=True)
def _no_pair_is_remembered():
    api._LAST_SETTLEMENT_SET.clear()
    yield
    api._LAST_SETTLEMENT_SET.clear()


def _a_change_that_arrived(fake, server, store, service):
    """A pending record whose change IS what the daemon shows, document for document (the set arrived and nobody answered)."""
    cfg, digest = _plan(server, service)
    candidate = _candidate(cfg, service)
    store.record(server["id"], service, candidate, digest, "arrived, unanswered", hash_kind="kea", source="pending")
    fake.set_running(candidate[KEY[service]])
    fake.commands.clear()
    return candidate


# ── CFG-010 ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestASentenceIsNeverFinished:
    """CFG-010 "finished means equal" (Q285, IW; mutation D7). The settlement's last question, after `config-write`, is asked with
    `_is_the_change(...) is True`. Without the `is True` a SENTENCE (Jen cannot tell) is truthy and the record was finished.

    The sequence that reaches it: the daemon shows the change exactly, so the settlement sends it the document it shows; Kea answers
    that set with no digest (the proof is then by content), writes a default out beside it, and is a version Jen has no record of
    the defaults of."""

    def _settle(self, fake, server, store, service, version):
        _a_change_that_arrived(fake, server, store, service)
        answer = fake._answer

        def no_digest_for_a_set(command, arguments):
            reply = answer(command, arguments)
            if command == "config-set" and reply.get("result") == 0:
                reply = {"result": 0, "text": reply.get("text", "")}
            return reply

        fake._answer = no_digest_for_a_set
        fake.expand = lambda section: dict(section, allocator="iterative")
        fake.version = version
        return api.settle_pending(server, service)

    def test_a_cannot_tell_after_the_file_write_leaves_the_record(self, fake, server, store, service):
        lines, settled = self._settle(fake, server, store, service, "9.1.0")  # no vector of any 9.x
        assert fake.commands.count("config-set") == 1 and fake.running["allocator"] == "iterative", (
            fake.commands,
            lines,
        )
        assert settled is False and "finished" not in lines[0], lines
        assert "the daemon did not confirm it afterward" in lines[0] and "the record stays" in lines[0], lines
        assert store.pending(SID, service) is not None

    def test_control__with_the_defaults_of_its_version_on_record_the_same_sequence_is_finished(
        self, fake, server, store, service
    ):
        lines, settled = self._settle(fake, server, store, service, "3.0.5")
        assert settled and "was finished now" in lines[0], lines
        assert store.pending(SID, service) is None


def _heartbeat(f, state):
    answer = f._answer

    def answered(command, arguments):
        if command == "ha-heartbeat":
            return {"result": 0, "arguments": {"state": state}}
        return answer(command, arguments)

    f._answer = answered


class TestTheSecondMemberWaitsAfterASettlementOfTheChange:
    """CFG-010, the pair rule (Q285, IW; mutation D10). `_settlement_sent` is called in two places: after the set of the daemon's own
    configuration (a change that never arrived: held by `tests/test_q284_settlement.py::TestTwoSettlementsOnOnePair`) and after the
    set that sends the CHANGE the daemon shows. The second could be dropped with every test green. The fake's `ha-heartbeat` is a
    stand-in for the state a real member reports after a `config-set`."""

    @pytest.fixture
    def second(self, fake, server, service, monkeypatch):
        f = StatefulKeaServer(copy.deepcopy(fake.running), key=KEY[service])
        f.start()
        monkeypatch.setattr(api, "_pair_sleep", lambda seconds: None)
        yield f, dict(server, id=SID + 1, name="kea-b", **{ADDRESS[service]: f.url})
        f.stop()

    def _first_is_settled(self, fake, server, second, store, service, monkeypatch):
        other, server_b = second
        _a_change_that_arrived(fake, server, store, service)
        cfg, digest = _plan(server_b, service)
        store.record(
            server_b["id"],
            service,
            _candidate(cfg, service),
            digest,
            "never arrived",
            hash_kind="kea",
            source="pending",
        )
        other.commands.clear()
        _heartbeat(other, "hot-standby")
        clock = iter(range(0, 1000, 4))
        monkeypatch.setattr(api, "_pair_clock", lambda: float(next(clock)))
        assert api.pending_block(server, service) == ""
        assert fake.commands.count("config-set") == 1 and store.pending(SID, service) is None, (
            "the premise: the first member's settlement SENT the change the daemon shows, and finished it"
        )
        return other, server_b

    def test_the_second_waits_while_the_first_is_not_back(self, fake, server, second, store, service, monkeypatch):
        _heartbeat(fake, "waiting")
        other, server_b = self._first_is_settled(fake, server, second, store, service, monkeypatch)
        blocked = api.pending_block(server_b, service)
        assert blocked.endswith(
            f"kea-{service} on kea-a was sent its configuration a moment ago and has not returned to its HA state; settle this one when it has"
        ), blocked
        assert "config-set" not in other.commands and store.pending(SID + 1, service) is not None
        assert "ha-heartbeat" in fake.commands, "the first member was asked for its state"

    def test_control__the_first_back_in_its_state_and_the_second_is_settled(
        self, fake, server, second, store, service, monkeypatch
    ):
        _heartbeat(fake, "hot-standby")
        other, server_b = self._first_is_settled(fake, server, second, store, service, monkeypatch)
        assert api.pending_block(server_b, service) == ""
        assert other.commands.count("config-set") == 1 and store.pending(SID + 1, service) is None


# ── CFG-009 ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestAnUndoWhoseAnswerWasLostIsSentAgain:
    """CFG-009 (Q285, IW; mutation C6). `_undo` holds its second attempt to the digest the daemon showed before the first AND to the
    digest it is going back to (`also=(before_hash,)`). Without the second, an undo that ARRIVED and lost its answer is not sent
    again: the daemon then shows the previous configuration, which is neither digest the sender knew, and the change ended "needs a
    person" over a daemon that was already put back. The existing test of a lost undo refuses the change the way that leaves the old
    document (kind b), where the two digests are one; this one refuses it the way that leaves the NEW document (kind c)."""

    def _refused_and_the_undo_unanswered(self, fake, server, service, when):
        fake.set_fails, fake.set_fails_how = "refused by Kea (case c)", "c"
        fake.hang = _TheNthHangs(fake, "config-set", 2, when)  # the change is #1, the undo's first attempt is #2
        return _apply(server, service)

    def test_the_undo_that_arrived_is_sent_again_and_proved_by_keas_answer(self, fake, server, store, service):
        result, _cfg, digest = self._refused_and_the_undo_unanswered(fake, server, service, "after")
        assert fake.commands.count("config-set") == 3, fake.commands
        at = [i for i, c in enumerate(fake.commands) if c == "config-set"][1]
        assert fake.commands[at + 1] == "config-hash-get", "asked between the undo's two attempts"
        assert result["code"] == "set-failed" and not result.get("needs_hands"), result
        assert "Jen applied the previous configuration again" in result["detail"]
        assert fake.digest() == digest and fake.running["valid-lifetime"] != 7200

    def test_control__an_undo_that_never_arrived_is_sent_again_by_the_digest_it_saw(self, fake, server, store, service):
        """The other half of the same line: the daemon still shows the refused document, the digest the undo saw."""
        result, _cfg, digest = self._refused_and_the_undo_unanswered(fake, server, service, "before")
        assert fake.commands.count("config-set") == 3 and result["code"] == "set-failed", (result, fake.commands)
        assert fake.digest() == digest


# ── INV-027 ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestTheTicksLockWaitIsTwentySeconds:
    """INV-027 "at most 20 s" (Q285, IW; mutation H5). Every test of the bound compared the wait with the module's own constant, so
    60 passed them all. The number is the rule's: the tick waits twenty seconds for a config lock, a third of what a disarm waits."""

    def test_the_number_is_the_rules(self):
        loader = SourceFileLoader("jen_kea_helper_q285_holes", str(ROOT / "jen-kea-helper"))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        helper = importlib.util.module_from_spec(spec)
        loader.exec_module(helper)
        assert helper._TICK_LOCK_WAIT_S == 20.0
        assert helper._LOCK_WAIT_S == 60.0 and helper._TICK_LOCK_WAIT_S < helper._LOCK_WAIT_S
        registry = (ROOT / "docs" / "SAFETY_INVARIANTS.md").read_text(encoding="utf-8")
        assert "INV-027" in registry


# ── EXPLAIN-001 ─────────────────────────────────────────────────────────────────────────────────────────────────────────────

MINE = "2001:db8:1::15"
HELD = [dict(lease(MINE), lease_type=0, state=0, expired=False)]


def _ask(module, cfg, **kw):
    kw.setdefault("visible", None)
    return module.explain6(copy.deepcopy(cfg), {"duid": DUID, "wants": ["na"]}, subnet_id=1, leases=HELD, **kw)


class TestAKeptLeaseIsKeptOnlyWhenJenCanTell:
    """EXPLAIN-001 (Q285, IW; mutations Y4 and Y5). `_lease_kept` has two gates that answer "Jen cannot tell": the guard of the pool
    the lease lies in is undecided, and the reservations could not all be read (the address may now be another client's). Each could
    be replaced by `if False:` with every test green, and the page then said "the current lease is kept"."""

    GUARDED = cfg_of(sub(1, pools=[{"pool": "2001:db8:1::10 - 2001:db8:1::20", "client-classes": ["HA_server1"]}]))
    OPEN = cfg_of(sub(1, pools=[{"pool": "2001:db8:1::10 - 2001:db8:1::20"}]))
    Y4 = (
        '    if state is None:\n        return (\n            None,\n            f"whether the pool',
        '    if False:\n        return (\n            None,\n            f"whether the pool',
    )
    Y5 = (
        '    if not book["complete"]:\n        return (\n            None,',
        "    if False:\n        return (\n            None,",
    )

    def test_a_lease_in_a_pool_whose_guard_is_undecided_is_undecided(self):
        answer = _ask(x6, self.GUARDED)["answer"]["na"]
        assert answer["verdict"] == "undecided" and answer["value"] is None, answer
        assert f"whether the pool of the current address {MINE} still lets the client in is undecided" in answer["how"]
        assert "HA_server1" in answer["how"]

    def test_control__named_in_keas_own_class_list_the_lease_is_kept(self):
        answer = _ask(x6, self.GUARDED, assigned_classes={"classes": ["ALL", "HA_server1"], "at": "12:00"})["answer"][
            "na"
        ]
        assert (answer["verdict"], answer["value"]) == ("lease", MINE), answer

    def test_the_mutation_of_the_guards_gate_is_red_now(self, tmp_path):
        wrong = _ask(_mutated(x6, *self.Y4, tmp_path), self.GUARDED)["answer"]["na"]
        assert wrong["verdict"] == "lease", (
            "without the gate the lease reads as kept: the first test of this class kills it"
        )

    def test_a_lease_while_the_reservations_are_unread_is_undecided(self):
        answer = _ask(x6, self.OPEN, reserved_in=lambda subnet_id: None)["answer"]["na"]
        assert answer["verdict"] == "undecided" and answer["value"] is None, answer
        assert f"cannot tell whether {MINE} is now reserved for another client" in answer["how"]

    def test_control__with_the_reservations_read_the_lease_is_kept_or_taken_away(self):
        kept = _ask(x6, self.OPEN, reserved_in=lambda subnet_id: [])["answer"]["na"]
        assert (kept["verdict"], kept["value"]) == ("lease", MINE), kept
        theirs = {"subnet_id": 1, "id_name": "duid", "identifier_hex": OTHER, "addresses": (MINE,), "prefixes": ()}
        taken = _ask(x6, self.OPEN, reserved_in=lambda subnet_id: [theirs] if subnet_id == 1 else [])["answer"]["na"]
        assert taken["verdict"] not in ("lease", "undecided") and "now reserved for another client" in taken["how"], (
            taken
        )

    def test_the_mutation_of_the_unread_gate_is_red_now(self, tmp_path):
        wrong = _ask(_mutated(x6, *self.Y5, tmp_path), self.OPEN, reserved_in=lambda subnet_id: None)["answer"]["na"]
        assert wrong["verdict"] == "lease"


class TestWhatCountPoolCounts:
    """EXPLAIN-001, the free count (Q285, IW; mutations Y8 and Y9). An expired lease is not a lease Kea counts against the pool, and
    a delegated prefix of another length than the pool's is not one of that pool's prefixes. Both conditions could be taken out of
    `count_pool` with every test green: the rows of the existing tests are never expired, and never of another length."""

    POOL = {"pool": "2001:db8:1::1000 - 2001:db8:1::1001"}
    PD = {"prefix": "2001:db8:8::", "prefix-len": 48, "delegated-len": 56}
    Y8 = ('        elif state == 0 and not lease.get("expired"):', "        elif state == 0:")
    Y9 = ('a <= value <= b and lease.get("prefix_len") == length for', "a <= value <= b for")

    def _na(self, module):
        rows = [
            dict(lease("2001:db8:1::1000"), lease_type=0, state=0, expired=True),
            dict(lease("2001:db8:1::1001"), lease_type=0, state=0, expired=False),
        ]
        return rows, module.count_pool(rows, 1, "na", self.POOL)

    def _pd(self, module):
        rows = [
            {"subnet_id": 1, "address": "2001:db8:8:100::", "prefix_len": 56, "lease_type": 2, "state": 0},
            {"subnet_id": 1, "address": "2001:db8:8:200::", "prefix_len": 64, "lease_type": 2, "state": 0},
        ]
        return module.count_pool(rows, 1, "pd", self.PD)

    def test_an_expired_lease_is_not_leased(self):
        rows, counted = self._na(x6)
        assert counted["leased"] == 1 and counted["addresses"] == {"2001:db8:1::1001"}, counted
        result = x6.explain6(
            cfg_of(sub(1, pools=[self.POOL])),
            {"duid": DUID, "wants": ["na"]},
            visible=None,
            subnet_id=1,
            pool_used=lambda s, k, p: x6.count_pool(rows, s, k, p),
        )
        assert result["pools"][0]["free"] == 1 and result["answer"]["na"]["verdict"] == "pool", result["answer"]["na"]

    def test_the_mutation_that_counts_an_expired_lease_is_red_now(self, tmp_path):
        assert self._na(_mutated(x6, *self.Y8, tmp_path))[1]["leased"] == 2

    def test_a_delegated_prefix_of_another_length_is_not_the_pools(self):
        counted = self._pd(x6)
        assert counted["leased"] == 1 and counted["addresses"] == {"2001:db8:8:100::"}, counted

    def test_the_mutation_that_ignores_the_length_is_red_now(self, tmp_path):
        assert self._pd(_mutated(x6, *self.Y9, tmp_path))["leased"] == 2


# ── FH ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestAHostnameOfHexLettersIsNoDuidOnExplain:
    """FH, Explain's DHCPv6 field (Q285, IW; mutation Y21). Trace's field was held; Explain's `duid_or_address6` could lose its
    `DUID_WRITTEN` test with every test green, because the one hostname tried there (`printer-1`) has letters no DUID has."""

    @pytest.mark.parametrize("word", ["decade-face", "bad-cafe", "deadbeef-cafe", "f00d:cafe-12"])
    def test_a_word_of_hex_letters_in_other_groups_names_nobody(self, word):
        from jen.routes.explain import duid_or_address6

        assert duid_or_address6(word) == ("", ""), word

    def test_control__the_same_letters_written_as_a_duid_are_one(self):
        from jen.routes.explain import duid_or_address6

        assert duid_or_address6("de:ca:de:fa:ce") == ("duid", "decadeface")
        assert duid_or_address6("de-ca-de-fa-ce") == ("duid", "decadeface")
        assert duid_or_address6("decadeface") == ("duid", "decadeface")
        assert duid_or_address6("duid:decade-face")[0] in ("duid", ""), (
            "a `duid:` in front is the detector's own to judge"
        )

"""
tests/test_q265_snapshot_model.py
─────────────────────────────────
Q265 (a step toward 7.3.0-beta.2): the model test of the lease snapshot (`jen/services/kea_store/snapshot.py`).

A seeded random walk over every operation and fault of the snapshot, with its five rules checked after EVERY step against what the callers were
actually given. A path test names one sequence; reviews of this project kept finding the sequences nobody named, so this composes them.

  operations   a page reads (not fresh); the alert loop reads (fresh); Jen drops the reading; the clock moves; Kea's leases change
  faults       the walk fails (Kea does not answer, refuses, or a page of it cannot be read): `StoreUnavailable`

  S1  a reading is whole or it is not a reading: what a caller is given is exactly what one walk returned
  S2  a failed walk is an error to the caller that needed it, never an empty answer and never an older reading
  S3  a caller that asked `fresh` is given a reading whose walk started at or after the moment it asked
  S4  a caller is never given a reading older than `max_age`
  S5  one walk at a time, and a caller that waited for another's walk uses it when it is new enough for it

`JEN_MODEL_SEEDS=<n>` widens the walk (default 200 seeds of 60 steps), `JEN_MODEL_SEED=<n>` replays one; a failure prints the seed and the step log.
It needs no database: `py -m pytest --noconftest tests/test_q265_snapshot_model.py -q`.
"""

import os
import random
import threading
import time

import pytest

from jen.services.kea_store import snapshot as snapshot_module
from jen.services.kea_store.model import Lease, StoreUnavailable
from jen.services.kea_store.snapshot import LeaseSnapshot

SEEDS = (
    [int(os.environ["JEN_MODEL_SEED"])]
    if os.environ.get("JEN_MODEL_SEED")
    else list(range(int(os.environ.get("JEN_MODEL_SEEDS", "200"))))
)
STEPS = 60
MAX_AGE = 10.0


def _lease(n: int, generation: int) -> Lease:
    return Lease(
        ip=f"10.0.{n // 250}.{n % 250 + 1}",
        mac=f"aa:bb:cc:00:{n // 250:02x}:{n % 250:02x}",
        client_id="",
        hostname=f"h{n}-g{generation}",
        subnet_id=1 + n % 3,
        state=0,
        cltt=1_800_000_000 + generation,
        valid_lft=3600,
    )


class World:
    """Kea as the snapshot's walk sees it, a clock the test moves, and the record of every walk."""

    def __init__(self, rng):
        self.rng = rng
        self.now = 1000.0
        self.generation = 0
        self.count = rng.randint(0, 40)
        self.failing = False
        self.walks = []  # (started at, the tuple returned or None for a failed walk)
        self.walk_takes = 0.0

    def clock(self):
        return self.now

    def walk(self):
        started = self.now
        self.now += self.walk_takes  # a walk takes time on the clock
        if self.failing:
            self.walks.append((started, None))
            raise StoreUnavailable("Kea did not answer.")
        rows = tuple(_lease(n, self.generation) for n in range(self.count))
        self.walks.append((started, rows))
        return rows


def _check(world, snap, log, asked_at, fresh, outcome, walks_before):
    """The five rules, for one read that has just returned `outcome` (a Reading, or the StoreUnavailable it raised)."""
    walked = world.walks[walks_before:]
    assert len(walked) <= 1, "S5: one read made more than one walk"
    if isinstance(outcome, StoreUnavailable):
        assert walked and walked[0][1] is None, "S2: an error was raised although no walk failed"
        return
    whole = [rows for _started, rows in world.walks if rows is not None]
    assert any(outcome.rows is rows for rows in whole), "S1: the caller was given something no walk returned"
    assert not (walked and walked[0][1] is None), "S2: a walk failed and the caller was given a reading all the same"
    if fresh:
        assert walked and outcome.rows is walked[0][1], (
            "S3: a caller that asked fresh was given a reading it did not see made"
        )
    elif not walked:
        assert asked_at - outcome.made_at <= MAX_AGE, "S4: a reading older than the limit was served"
    assert world.now - outcome.made_at >= 0


def _one_walk(seed: int):
    rng = random.Random(seed)
    world = World(rng)
    snap = LeaseSnapshot(world.walk, max_age=MAX_AGE, clock=world.clock, wall=lambda: 1_800_000_000.0 + world.now)
    log = []
    try:
        for step in range(STEPS):
            op = rng.choice(["page", "page", "page", "loop", "drop", "tick", "tick", "change", "fault", "heal", "slow"])
            if op in ("page", "loop"):
                fresh = op == "loop"
                asked_at, before = world.now, len(world.walks)
                try:
                    outcome = snap.leases(fresh=fresh)
                except StoreUnavailable as error:
                    outcome = error
                log.append(
                    f"{step}: {op} at {asked_at:.1f} -> {'ERROR' if isinstance(outcome, Exception) else len(outcome.rows)}"
                )
                _check(world, snap, log, asked_at, fresh, outcome, before)
            elif op == "drop":
                snap.drop()
                assert snap.facts() is None
                log.append(f"{step}: drop")
            elif op == "tick":
                world.now += rng.choice([0.0, 0.5, 3.0, 9.9, 10.0, 10.1, 45.0])
                log.append(f"{step}: tick to {world.now:.1f}")
            elif op == "change":
                world.generation += 1
                world.count = rng.randint(0, 40)
                log.append(f"{step}: Kea's leases change ({world.count})")
            elif op == "fault":
                world.failing = True
                log.append(f"{step}: Kea stops answering")
            elif op == "heal":
                world.failing = False
                log.append(f"{step}: Kea answers again")
            elif op == "slow":
                world.walk_takes = rng.choice([0.0, 0.2, 2.0, 12.0])
                log.append(f"{step}: a walk now takes {world.walk_takes}")
            facts = snap.facts()
            if facts is not None:
                assert facts["leases"] == len(snap._reading.rows) and facts["seconds"] >= 0
    except AssertionError as error:
        raise AssertionError(f"seed {seed}: {error}\n" + "\n".join(log[-25:])) from None


class TestTheWalk:
    @pytest.mark.parametrize("seed", SEEDS)
    def test_the_five_rules_hold_after_every_step(self, seed):
        _one_walk(seed)

    def test_the_walk_exercises_every_rule(self):
        """A walk that never met a fault or an old reading would hold the rules by doing nothing. Over the seeds: a failed walk, a reading served from
        memory, a reading refused for its age, and a fresh read each happen."""
        seen = {"failed": 0, "served": 0, "aged": 0, "fresh": 0}
        for seed in range(40):
            rng = random.Random(seed)
            world = World(rng)
            snap = LeaseSnapshot(world.walk, max_age=MAX_AGE, clock=world.clock)
            for _ in range(STEPS):
                op = rng.choice(["page", "page", "loop", "tick", "fault", "heal"])
                before = len(world.walks)
                held = snap._reading
                if op in ("page", "loop"):
                    try:
                        snap.leases(fresh=op == "loop")
                    except StoreUnavailable:
                        seen["failed"] += 1
                        continue
                    if op == "loop":
                        seen["fresh"] += 1
                    elif len(world.walks) == before:
                        seen["served"] += 1
                    elif held is not None:
                        seen["aged"] += 1
                elif op == "tick":
                    world.now += rng.choice([0.5, 9.9, 10.1, 45.0])
                elif op == "fault":
                    world.failing = True
                else:
                    world.failing = False
        assert all(count > 20 for count in seen.values()), seen


class TestWhatTheRulesMeanOneAtATime:
    """Each rule as one named sequence, so a failure of the walk has a short twin to read."""

    def _world(self):
        world = World(random.Random(0))
        world.count = 3
        return world, LeaseSnapshot(world.walk, max_age=MAX_AGE, clock=world.clock)

    def test_a_second_page_inside_the_age_makes_no_walk(self):
        world, snap = self._world()
        first = snap.leases()
        world.now += 9.9
        assert snap.leases() is first and len(world.walks) == 1

    def test_a_page_past_the_age_walks_again(self):
        world, snap = self._world()
        first = snap.leases()
        world.now += 10.1
        assert snap.leases() is not first and len(world.walks) == 2

    def test_the_loop_always_walks(self):
        world, snap = self._world()
        first = snap.leases()
        assert snap.leases(fresh=True) is not first and len(world.walks) == 2

    def test_a_failed_walk_is_an_error_and_not_the_reading_that_was_there(self):
        world, snap = self._world()
        snap.leases()
        world.now += 11
        world.failing = True
        with pytest.raises(StoreUnavailable):
            snap.leases()
        with pytest.raises(StoreUnavailable):
            snap.leases(fresh=True)

    def test_a_failed_fresh_read_leaves_the_young_reading_for_a_page(self):
        world, snap = self._world()
        first = snap.leases()
        world.failing = True
        with pytest.raises(StoreUnavailable):
            snap.leases(fresh=True)
        assert snap.leases() is first

    def test_a_reading_is_dated_at_the_start_of_its_walk(self):
        world, snap = self._world()
        world.walk_takes = 4.0
        reading = snap.leases()
        assert reading.made_at == 1000.0 and reading.seconds == 4.0
        world.now = 1000.0 + 10.1
        assert snap.leases() is not reading

    def test_drop_makes_the_next_page_walk(self):
        world, snap = self._world()
        snap.leases()
        snap.drop()
        snap.leases()
        assert len(world.walks) == 2

    def test_a_walk_that_returns_something_that_is_not_a_tuple_is_not_kept(self):
        snap = LeaseSnapshot(list)
        with pytest.raises(StoreUnavailable):
            snap.leases()
        assert snap.facts() is None

    def test_the_indexes_are_of_the_whole_reading(self):
        world, snap = self._world()
        world.count = 7
        reading = snap.leases()
        assert sorted(reading.by_address) == sorted(lease.ip for lease in reading.rows)
        assert sum(len(rows) for rows in reading.by_subnet.values()) == 7

    def test_the_age_of_a_page_is_ten_seconds(self):
        assert snapshot_module.MAX_AGE_S == 10.0


class TestOneWalkAtATime:
    """S5 with real threads: eight callers arrive while one walk is in progress."""

    def test_callers_that_arrive_during_a_walk_share_it(self):
        started, release = threading.Event(), threading.Event()
        walks = []

        def walk():
            walks.append(time.monotonic())
            started.set()
            assert release.wait(10)
            return (_lease(1, 0),)

        snap = LeaseSnapshot(walk, max_age=MAX_AGE)
        got = []
        first = threading.Thread(target=lambda: got.append(snap.leases()))
        first.start()
        assert started.wait(10)
        waiters = [threading.Thread(target=lambda: got.append(snap.leases())) for _ in range(8)]
        for thread in waiters:
            thread.start()
        time.sleep(0.2)
        release.set()
        for thread in [first, *waiters]:
            thread.join(10)
        assert len(got) == 9 and len(walks) == 1
        assert all(reading is got[0] for reading in got)

    def test_a_fresh_caller_that_arrived_during_a_walk_walks_again(self):
        """The walk in progress started BEFORE this caller asked, so it may miss what the caller wants to see (S3)."""
        started, release = threading.Event(), threading.Event()
        walks = []

        def walk():
            walks.append(1)
            started.set()
            assert release.wait(10)
            return (_lease(len(walks), 0),)

        snap = LeaseSnapshot(walk, max_age=MAX_AGE)
        got = {}
        first = threading.Thread(target=lambda: got.setdefault("page", snap.leases()))
        first.start()
        assert started.wait(10)
        fresh = threading.Thread(target=lambda: got.setdefault("loop", snap.leases(fresh=True)))
        fresh.start()
        time.sleep(0.2)
        release.set()
        first.join(10)
        fresh.join(10)
        assert len(walks) == 2 and got["loop"] is not got["page"]

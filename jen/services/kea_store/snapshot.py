"""
jen/services/kea_store/snapshot.py
──────────────────────────────────
Q265 (a step toward 7.3.0-beta.2) - every lease Kea holds, read once and kept for a few seconds.

Kea's API has no sort, no search and no count by state, so a page that lists, searches or counts leases needs all of them. Reading them all for
every request would ask Kea for the same data many times a minute; this keeps ONE reading in the process (Jen runs one worker), and every caller
of the API engine reads from it.

  LeaseSnapshot(walk)     `walk()` returns every lease as a tuple of `model.Lease`, or raises `StoreUnavailable`
  .leases(fresh=False)    the reading: at most `max_age` seconds old, or made now when `fresh` (the alert loop asks fresh, once a cycle)
  .drop()                 forget it (after a lease write of Jen's own)
  .facts()                when it was read, how many leases, how long the read took

The rules, held by the walk of `tests/test_q265_snapshot_model.py` after every step:

  S1  a reading is whole or it is not a reading: a walk that fails is never kept and never served
  S2  a failed walk is an error to the caller that needed it (`StoreUnavailable`), never an empty answer
  S3  a caller that asked `fresh` is never given a reading that was made before it asked
  S4  a caller is never given a reading older than `max_age`
  S5  one walk at a time: a caller that arrives during a walk waits for it and uses its result when that is new enough for it

No Flask, no database and no Kea in here: the walk is handed in, and so is the clock.
"""

import threading
import time

from jen.services.kea_store.model import StoreUnavailable

#: How old a reading may be for a page, in seconds.
MAX_AGE_S = 10.0


class Reading:
    """One whole reading of Kea's leases: `rows` in ascending address order, with the two indexes every count and lookup uses."""

    __slots__ = ("by_address", "by_subnet", "made_at", "number", "rows", "seconds", "wall")

    def __init__(self, rows: tuple, made_at: float, seconds: float, wall: float, number: int = 0):
        self.rows = rows
        self.number = number  # which walk of this snapshot made it: 1, 2, 3, ...
        self.made_at = made_at  # on the snapshot's clock (monotonic): what ages are judged by
        self.seconds = seconds  # how long the walk took
        self.wall = wall  # epoch seconds, for a page to show
        self.by_address = {}
        by_subnet = {}
        for lease in rows:
            self.by_address[lease.ip] = lease
            by_subnet.setdefault(lease.subnet_id, []).append(lease)
        self.by_subnet = {subnet_id: tuple(found) for subnet_id, found in by_subnet.items()}


class LeaseSnapshot:
    def __init__(self, walk, max_age: float = MAX_AGE_S, clock=time.monotonic, wall=time.time):
        self._walk = walk
        self._max_age = max_age
        self._clock = clock
        self._wall = wall
        self._walking = threading.Lock()  # S5: held for the whole of a walk
        self._walks = 0  # how many walks have STARTED; written only with `_walking` held
        self._reading = None

    def leases(self, fresh: bool = False) -> Reading:
        """The reading of every lease. Raises `StoreUnavailable` when one had to be made and could not be (S2)."""
        walks_when_asked = self._walks
        reading = self._reading
        if not fresh and self._new_enough(reading, self._clock()):
            return reading
        with self._walking:
            # another caller may have walked while this one waited. Its reading serves this caller when that walk STARTED after this caller asked
            # (S3: counted in walks, never judged by a clock two callers can read in one tick), or, for a caller that did not ask fresh, when it
            # is young enough (S4)
            reading = self._reading
            if reading is not None and reading.number > walks_when_asked:
                return reading
            if not fresh and self._new_enough(reading, self._clock()):
                return reading
            self._walks += 1
            started = self._clock()
            rows = self._walk()  # raises StoreUnavailable: nothing is kept (S1), and the reading that was there stays for whoever it still serves
            if not isinstance(rows, tuple):
                raise StoreUnavailable("Jen's reading of Kea's leases did not finish.")
            finished = self._clock()
            # dated at its START: a lease that changed while the walk ran may not be in it
            reading = Reading(rows, started, finished - started, self._wall(), self._walks)
            self._reading = reading
            return reading

    def _new_enough(self, reading, now: float) -> bool:
        return reading is not None and now - reading.made_at <= self._max_age

    def drop(self) -> None:
        """Forget the reading: the next caller walks. Called after a lease write of Jen's own, so no page shows the lease it just removed."""
        self._reading = None

    def facts(self) -> dict | None:
        """`{"at": epoch seconds, "leases": n, "seconds": how long the read took}` of the reading held now, or None."""
        reading = self._reading
        if reading is None:
            return None
        return {"at": reading.wall, "leases": len(reading.rows), "seconds": reading.seconds}

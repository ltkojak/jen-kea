"""
tests/system/s43_alerts.py
──────────────────────────
Q284 (H5; reader A's A3 of the pass on Q283) - what scenario 43 may read in the `ha_failover` alerts of a failover of kea-dhcp6, as a pure function, so
that the unit suite can try it against the texts the product writes (`tests/test_q284_ha.py::TestScenario43ReadsTheAlertsAsTheProductWritesThem`); the
scenario itself runs only in the System boundaries workflow.

Scenario 43's list was read ONCE, at the first `partner-down`, and only "(kea-dhcp6)" was required of an alert that was not the survivor's: a repeat or a
false recovery that arrived after the first `partner-down` passed, and so did any made-up state about the stopped server. `failover` is read again after
the pages have been waited for, and `returned` reads the whole list at the end.
"""

from __future__ import annotations

import re

INTERIM = "hot-standby (partner unavailable)"
#: the two lists a failover of the survivor may be: Kea made it `partner-down` before the alert loop had read the state between on enough looks, or after
ONE = [("hot-standby", "partner-down")]
TWO = [("hot-standby", INTERIM), (INTERIM, "partner-down")]
#: every state Kea's own machine passes on the way back to `hot-standby`, for the server that was stopped and for the one that waited for it
RETURNING = ("waiting", "syncing", "ready", "hot-standby")


def plain(message: str) -> str:
    """An alert's message as a person reads it: the channel templates carry `<b>` tags."""
    return re.sub(r"<[^>]+>", "", message)


def move(message: str):
    """`(old state, new state)` of an `ha_failover` message, None when it names none."""
    found = re.search(r"state changed: (.*?) → (.*?)\s*$", plain(message), re.M)
    return (found[1], found[2]) if found else None


def about(messages, who: str) -> list:
    """The moves of the messages that name `who` (`kea-b (kea-dhcp6)`), in order."""
    return [move(m) for m in messages if f"{who} state changed" in plain(m)]


def failover(messages, survivor: str, stopped: str) -> tuple[bool, str]:
    """`(ok, what was seen)` for the `ha_failover` messages between the stop of `stopped` and any moment after the survivor's first `partner-down`: the
    survivor's moves are exactly `ONE` or `TWO` (so nothing follows the first `partner-down`: no repeat, no recovery that did not happen), and nothing
    at all is said about the stopped server, which answers nobody."""
    mine, theirs = about(messages, survivor), about(messages, stopped)
    if theirs:
        return False, f"an alert about {stopped}, which is stopped: {theirs}"
    if mine == ONE:
        return True, "one alert: hot-standby to partner-down, the state between never told"
    if mine == TWO:
        return True, "two alerts: the state between, then partner-down"
    return False, f"neither the one alert nor the two: {mine}"


def chain(moves, start: str) -> str:
    """ "" when `moves` is one walk from `start` (each move begins where the last one ended, none goes nowhere), else what is wrong."""
    at = start
    for old, new in moves:
        if old != at:
            return f"a move from {old!r} while the last state told was {at!r}"
        if new == old:
            return f"a move from {old!r} to itself"
        at = new
    return ""


def returned(messages, survivor: str, stopped: str) -> tuple[bool, str]:
    """`(ok, what was seen)` for ALL the `ha_failover` messages of the scenario once both are back: the survivor's moves are its failover (`ONE` or `TWO`)
    and then ONE walk back to `hot-standby` through Kea's own states, never the state between again; the stopped server's are one walk from `hot-standby`
    back to `hot-standby` through Kea's own states (how many it has is not asserted: the loop may or may not read `waiting`, `syncing` and `ready`)."""
    mine, theirs = about(messages, survivor), about(messages, stopped)
    down = next((at for at, m in enumerate(mine) if m and m[1] == "partner-down"), None)
    if down is None or mine[: down + 1] not in (ONE, TWO):
        return False, f"the survivor's failover is neither the one alert nor the two: {mine}"
    back = mine[down + 1 :]
    for name, moves, start in ((survivor, back, "partner-down"), (stopped, theirs, "hot-standby")):
        if None in moves:
            return False, f"an alert about {name} that names no states: {moves}"
        wrong = chain(moves, start)
        if wrong:
            return False, f"{name}: {wrong}: {moves}"
        odd = [new for _old, new in moves if new not in RETURNING]
        if odd:
            return False, f"{name} was said to be in {odd}, which Kea's way back does not pass: {moves}"
        if moves and moves[-1][1] != "hot-standby":
            return False, f"{name}'s last alert does not end in hot-standby: {moves}"
    if not back:
        return False, f"the survivor's return to hot-standby was not told: {mine}"
    return True, f"the survivor: {len(mine)} alerts; the server that was stopped: {len(theirs)}"

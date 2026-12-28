"""
jen/services/kea_ha.py
───────────────────────
v5.21.0 (Q16) — HA status normalization, HA config summary, and the
per-subnet lease-count comparison behind the /servers HA console.

`ha_status()` and `compare_assigned()` talk to Kea (via `jen.services.kea`);
`ha_config()` is pure, reading the `Dhcp4` config map already fetched by
the caller. `HA_ACTIONS` is the fixed allowlist of HA commands a route can
send — nothing outside it reaches `kea_command()`.
"""

from __future__ import annotations

import re

HA_ACTIONS = {
    "heartbeat": {
        "command": "ha-heartbeat",
        "role": "admin",
        "help": "Check this server's current HA state right now.",
        "confirm": "Send a heartbeat and refresh this server's HA state?",
    },
    "sync": {
        "command": "ha-sync",
        "role": "superadmin",
        "help": "Pull the partner's lease database onto this server.",
        "confirm": "Sync leases from the partner onto this server? This can take a while on a large lease database.",
    },
    "scopes": {
        "command": "ha-scopes",
        "role": "superadmin",
        "help": "Force which server serves which scope.",
        "confirm": "Change which scopes this server serves?",
    },
    "continue": {
        "command": "ha-continue",
        "role": "superadmin",
        "help": "Leave a waiting/terminated state and resume normal HA operation.",
        "confirm": "Tell this server to leave its current waiting/terminated state and continue?",
    },
    # v5.32.1 — direction fixed. Kea's ha-maintenance-start goes to the
    # server that KEEPS serving: it tells its partner to enter
    # in-maintenance and takes over every scope itself (partner-in-
    # maintenance). The 5.21.0 wording promised the opposite — that the
    # clicked server was the one being taken down — so an operator would
    # click the node they meant to patch and leave it serving all traffic.
    "maintenance-start": {
        "command": "ha-maintenance-start",
        "role": "superadmin",
        "help": (
            "Put this server's PARTNER into maintenance: this server takes over all DHCP traffic "
            "so the partner can be shut down for planned work."
        ),
        "confirm": (
            "Put this server's partner into maintenance? THIS server will answer all DHCP traffic "
            "while the partner is taken down; shut the partner down only after its state shows in-maintenance."
        ),
    },
    "maintenance-cancel": {
        "command": "ha-maintenance-cancel",
        "role": "superadmin",
        "help": (
            "Return this server and its partner to their previous states — only while this server "
            "is still partner-in-maintenance (once the partner is actually down, it recovers on its own when it returns)."
        ),
        "confirm": "Cancel the maintenance handover and return both servers to their previous states?",
    },
    "reset": {
        "command": "ha-reset",
        "role": "superadmin",
        "help": "Re-run the HA state machine from scratch.",
        "confirm": "Reset the HA state machine on this server? Only do this when Kea's own HA docs direct you to.",
    },
}

_SUBNET_ASSIGNED_RE = re.compile(r"^subnet\[(\d+)\]\.assigned-addresses$")


def ha_status(server: dict, service: str = "dhcp4") -> dict | None:
    """`status-get`'s `high-availability[0]` block, normalized to a
    local/remote dict. None when the server has no HA hook loaded (a
    non-HA server still answers `status-get` successfully — it just
    carries no `high-availability` key) or the command otherwise fails.

    (Q282) `service` names the daemon asked: `dhcp4` (the default; the call is exactly what it was) or `dhcp6`, whose `status-get` carries the same
    `high-availability` block. A reply of another shape is no status (None), never an exception: the answer is read with `isinstance`, as
    `kea.ha_arguments` reads a heartbeat."""
    from jen.services import kea as __kea

    if service == "dhcp4":
        resp = __kea.kea_command("status-get", server=server)
    else:
        resp = __kea.kea_command("status-get", service=service, server=server)
    if not isinstance(resp, dict) or resp.get("result") != 0:
        return None
    arguments = resp.get("arguments")
    ha_list = arguments.get("high-availability") if isinstance(arguments, dict) else None
    if not isinstance(ha_list, list) or not ha_list or not isinstance(ha_list[0], dict):
        return None
    servers = ha_list[0].get("ha-servers", {})
    if not isinstance(servers, dict):
        return None
    local = servers.get("local", {}) or {}
    remote = servers.get("remote", {}) or {}
    if not isinstance(local, dict) or not isinstance(remote, dict):
        return None
    return {
        "local": {
            "role": local.get("role"),
            "scopes": local.get("scopes", []),
            "state": local.get("state"),
        },
        "remote": {
            "role": remote.get("role"),
            "state": remote.get("last-state"),
            "scopes": remote.get("last-scopes", []),
            "age": remote.get("age"),
            "in_touch": remote.get("in-touch"),
            "connecting_clients": remote.get("connecting-clients"),
            "unacked_clients": remote.get("unacked-clients"),
            "unacked_clients_left": remote.get("unacked-clients-left"),
            "analyzed_packets": remote.get("analyzed-packets"),
        },
    }


#: (Q269, plan R36) The two states a pair rests in: both servers answer, or one answers for both. Anything else is a state on its way somewhere.
STEADY_STATES = ("hot-standby", "load-balancing")
#: (Q286, JW) The states in which a server takes part in answering clients, so that its own leases are the pair's: what the choice of the server Jen reads
#: (`kea.get_active_kea_server`) takes before `waiting`, `syncing`, `ready`, `in-maintenance`, `backup` or a word Jen does not know. `communication-recovery`
#: is load balancing's interim (it serves its own share), `partner-in-maintenance` answers everything, `terminated` keeps serving its own scopes.
SERVING_STATES = (
    "hot-standby",
    "load-balancing",
    "partner-down",
    "passive-backup",
    "communication-recovery",
    "partner-in-maintenance",
    "terminated",
)


#: (Q285; the pass on Q284, HN) Load balancing's own interim. With Kea's default `delayed-updates-limit` (100) a load-balancing server that loses its partner
#: goes to `communication-recovery` at the first failed heartbeat and back when the partner answers: it serves its own share and holds the lease updates.
#: Measured on real kea-dhcp4 and kea-dhcp6 3.3.4 (`pass/q284pass/D.md`): a partner away for 8 s made FOUR alerts, and no page said whose clients were
#: answered. It is read as what it is: the partner is not in touch, the server answers its own share, and it is told only once it has lasted.
RECOVERY_STATE = "communication-recovery"
#: The states for which a server is asked `status-get` (is the partner in touch, whom does it answer): the two steady states and load balancing's interim.
PARTNER_ASKED_STATES = STEADY_STATES + (RECOVERY_STATE,)


def partner_unreachable(ha: dict | None) -> bool:
    """(Q283, F2) THE definition of "the pair is NOT in touch": a server in a steady state whose partner's `status-get` `last-state` is `unavailable`, or whose
    `in-touch` is false, is WITHOUT its partner and its own state still reads `hot-standby`. The Servers page, Health (`kea_ha_state`, `kea6_ha_state`, `kea_pair`),
    the `ha_failover` alert, the REST list and the dashboard's widget all ask this one function, for kea-dhcp4 and kea-dhcp6; a state that is not steady is
    already said by its own name. `ha` is what `ha_status` returned (None: nothing known, so False here; a reader that must not turn green on "Kea did not
    say" asks `reading`, which then answers what the alert loop last learned).

    (Q284, GC) It does NOT say the server answers clients: a hot-standby standby without its partner answers NOBODY until Kea makes it `partner-down`
    (measured on kea-dhcp4 and kea-dhcp6 3.0.5: `scopes` `[]`, packets received and none sent). `answering` says which."""
    if not isinstance(ha, dict):
        return False
    local, remote = ha.get("local") or {}, ha.get("remote") or {}
    if local.get("state") == RECOVERY_STATE:
        return True  # (Q285, HN) Kea's own word for "the partner does not answer and I am waiting for it"
    if local.get("state") not in STEADY_STATES:
        return False
    return remote.get("state") == "unavailable" or remote.get("in_touch") is False


#: (Q283, F2) What follows a steady state's name when the partner is not answering: the state the alert announces and Health and the Servers page say.
PARTNER_UNAVAILABLE_SUFFIX = " (partner unavailable)"


def effective_state(state: str, ha: dict | None) -> str:
    """(Q283, F2) `state` as the operator should read it: the state itself, or `<state> (partner unavailable)` when `partner_unreachable(ha)`."""
    return state + PARTNER_UNAVAILABLE_SUFFIX if state in STEADY_STATES and partner_unreachable(ha) else state


#: (Q284, D16) The states a pair that works rests in, as a reader that says "healthy" means it: the two steady states and the two of a passive-backup pair
#: (`passive-backup` on the server that answers, `backup` on the one that receives its leases). `kea_changeset.HA_RESTING_STATES` is this and `partner-down`,
#: which a change may be written in and which is not healthy. A steady state is healthy only beside a partner that answers (`healthy`).
HEALTHY_STATES = STEADY_STATES + ("passive-backup", "backup")


def healthy(state, unreachable=False) -> bool:
    """(Q284, D15, D16) Is `state` one this SERVER rests in: a state of `HEALTHY_STATES`, and not a steady state beside a partner that does not answer
    (`unreachable`: `partner_unreachable` of the server's `status-get`, or what `reading` answers). It says nothing of the pair: `pair_works` does."""
    return state in HEALTHY_STATES and not (unreachable and state in STEADY_STATES)


def pair_works(members) -> bool:
    """(Q285; the pass on Q284, HM) Does the pair have a working backup? `members` is `(state, unreachable)` for EVERY configured member, `state` None or ""
    for one that named no state (it does not answer).

    - A server in a steady state whose partner answers: yes.
    - `backup` is nobody's working backup. It is the state of a server that only receives leases: beside a hot-standby pair with one member dead it changes
      nothing, and by itself (the `passive-backup` server gone) it answers no client. D16 of Q284 counted it as healthy by name, and a passive-backup pair
      with its only answering server DEAD drew no banner and was green in Health (real kea-dhcp4 and kea-dhcp6 3.2.1, 6 of 6 new clients unanswered).
    - A passive-backup pair works when the `passive-backup` server answers and AT LEAST ONE `backup` is alive (Q286, KK: with two backups and one dead
      the pair was said to have "no working backup" while the other held a copy), and no member names a state of any other mode. Kea says nothing of the
      partner in this mode, so a member that does not answer is the only sign there is.
    """
    members = [(state or "", bool(unreachable)) for state, unreachable in members]
    if any(state in STEADY_STATES and not unreachable for state, unreachable in members):
        return True
    states = [state for state, _unreachable in members]
    return (
        "passive-backup" in states
        and "backup" in states
        and all(state in ("", "passive-backup", "backup") for state in states)
    )


def member_answers(up, state, unreachable, kind="") -> bool:
    """(Q286, JJ) May this member be answering clients? False only where Jen KNOWS it is not: it does not answer Jen (`up` False), its state is one that
    answers nobody, or it is a steady state (or `communication-recovery`) without its partner and its own `scopes` say `NOBODY` (`kind`). A member that
    answered with no state, or with a word Jen does not know, may be answering (True): nothing is claimed about it."""
    if not up:
        return False
    if not state:
        return True
    if state in PARTNER_ASKED_STATES:
        return not (unreachable and kind == NOBODY)
    return state not in ("backup", "waiting", "syncing", "ready", "in-maintenance")


def relationships(dhcp4_cfg) -> list[tuple]:
    """(Q286, JK) The HA relationships one `Dhcp4` map names: for each, `(the peers' names, this-server-name, the set of (name, url))`. Empty for a map with
    no HA hook or another shape."""
    if not isinstance(dhcp4_cfg, dict) or not isinstance(dhcp4_cfg.get("hooks-libraries"), list):
        return []
    out = []
    for lib in dhcp4_cfg["hooks-libraries"]:
        if not isinstance(lib, dict) or str(lib.get("library", "")).rsplit("/", 1)[-1] != "libdhcp_ha.so":
            continue
        entries = (lib.get("parameters") or {}).get("high-availability") or []
        for entry in entries if isinstance(entries, list) else []:
            peers = entry.get("peers") if isinstance(entry, dict) else None
            peers = [p for p in (peers if isinstance(peers, list) else []) if isinstance(p, dict)]
            me = entry.get("this-server-name") if isinstance(entry, dict) else None
            out.append(
                (
                    frozenset(str(p.get("name")) for p in peers),
                    str(me) if me else "",
                    frozenset((str(p.get("name")), str(p.get("url"))) for p in peers),
                )
            )
    return out


def _subnet_prefixes(cfg) -> frozenset:
    """Every subnet prefix one `Dhcp4` or `Dhcp6` map names, its shared networks' too."""
    nets = [cfg]
    nets += [n for n in cfg.get("shared-networks") or [] if isinstance(n, dict)]
    return frozenset(
        str(s.get("subnet"))
        for n in nets
        for key in ("subnet4", "subnet6")
        for s in n.get(key) or []
        if isinstance(s, dict) and s.get("subnet")
    )


def _merged(found: list[tuple]) -> list[tuple]:
    """(Q288, LT) `relationships`, with two that share a `(name, url)` as one: a hook listed twice names one relationship, not two."""
    out: list[tuple] = []
    for names, me, urls in found:
        for at, (other_names, other_me, other_urls) in enumerate(out):
            if urls & other_urls:
                out[at] = (other_names | names, other_me or me, other_urls | urls)
                break
        else:
            out.append((names, me, urls))
    return out


#: (Q286, JK) the one sentence, on the Servers page (`templates/servers.html`, held equal by a test) and in Health's row
UNGROUPED_SENTENCE = (
    "Jen reads these servers as one group and writes every one of them: more than one HA relationship, or an HA pair beside a server with other "
    "subnets, is not supported."
)


def config_map(server: dict, service: str = "dhcp4") -> dict:
    """The `Dhcp4` (or `Dhcp6`) map of one server's `config-get`, `{}` where it could not be read. It holds passwords: never put it in a page or a log."""
    from jen.services import kea as __kea

    reply = __kea.kea_command("config-get", service=service, server=server, timeout=__kea._PROBE_TIMEOUT_S)
    if not isinstance(reply, dict) or reply.get("result") != 0 or not isinstance(reply.get("arguments"), dict):
        return {}
    section = reply["arguments"].get("Dhcp6" if service == "dhcp6" else "Dhcp4")
    return section if isinstance(section, dict) else {}


def unsupported_grouping(configs) -> bool:
    """(Q286, JK) Does Jen hold, as one group, servers that are not one: more than one HA relationship, or an HA pair beside a server with no HA hook whose
    subnets are other ones? `configs` is the `Dhcp4` map (or, for kea-dhcp6, the `Dhcp6` map) of each server whose config was read (a server that was not
    read is left out: nothing is claimed about it). Jen reads one server and writes every one, and does not support either (not built).

    (Q288, LT) Two relationship lists that share a `(name, url)` are one relationship, whether they are one server's (the HA hook listed twice) or two
    servers' (a `backup` that only one side lists). Two relationships are seen where: a server has two of its own that share no peer (a hub); two servers'
    lists share no peer and the peers' names differ, or both say they are the SAME peer (two pairs that use Kea's default names), or they hold no subnet in
    common. A pair whose two sides name each other by different URLs, and share a subnet, is one. Not seen: two pairs with the same names and different
    URLs that serve the same subnets."""
    paired: list[tuple] = []  # (names, me, urls, subnets)
    alone = []
    for cfg in configs:
        if not isinstance(cfg, dict) or not cfg:
            continue
        found = _merged(relationships(cfg))
        if len(found) > 1:
            return True
        if not found:
            alone.append(_subnet_prefixes(cfg))
            continue
        paired.append((*found[0], _subnet_prefixes(cfg)))
    for at, (names, me, urls, subnets) in enumerate(paired):
        for other_names, other_me, other_urls, other_subnets in paired[:at]:
            if urls & other_urls:
                continue
            if names != other_names or (me and me == other_me):
                return True
            if subnets and other_subnets and not subnets & other_subnets:
                return True
    held = [subnets for *_rest, subnets in paired]
    return bool(held) and any(subnets not in held for subnets in alone)


#: (Q284, GC) Which clients a server WITHOUT its partner answers, from its own `status-get` `scopes` (the scopes it serves now) beside the partner's
#: `last-scopes`. Measured on real hot-standby and load-balancing pairs of kea-dhcp4 and kea-dhcp6 3.0.5 (`pass/q284/h/MEASURED.md`):
#:   a hot-standby standby, primary gone, still `hot-standby`:  scopes []            -> "nobody" (packets received, none sent, for as long as it lasts)
#:   a hot-standby primary, standby gone, still `hot-standby`:  scopes [its own]     -> "alone"
#:   a load-balancing server, partner gone, `load-balancing`:   scopes [its own]     -> "share"  (the partner's `last-scopes` names the half nobody answers)
#:   any of them once `partner-down`:                           scopes [every scope] (not asked here: the state's own name says it)
NOBODY, SHARE, ALONE = "nobody", "share", "alone"


def answering(ha: dict | None) -> str:
    """(Q284, GC) `NOBODY`, `SHARE` or `ALONE` for a server whose partner is unreachable, "" for one that is not or whose `scopes` is not a list (not known:
    no sentence is made from it). `SHARE` is a `load-balancing` server that serves one scope, or any server that serves a scope while the partner's
    `last-scopes` names one it does not serve."""
    if not partner_unreachable(ha):
        return ""
    scopes = (ha.get("local") or {}).get("scopes")
    if not isinstance(scopes, list):
        return ""
    if not scopes:
        return NOBODY
    if (ha.get("local") or {}).get("state") in ("load-balancing", RECOVERY_STATE) and len(scopes) < 2:
        return SHARE  # each server of a load-balancing pair has a scope of its own, and takes the partner's only as `partner-down`
    theirs = (ha.get("remote") or {}).get("scopes")
    if isinstance(theirs, list) and any(scope not in scopes for scope in theirs):
        return SHARE
    return ALONE


def answering_sentence(kind: str, subject: str = "this server") -> str:
    """(Q284, GC) The ONE wording of `answering`, for the Servers page ("this server") and Health (the server's name). "" for a kind that is not known."""
    if kind == NOBODY:
        return f"{subject} is NOT answering clients yet; Kea takes over by its own failure detection"
    if kind == SHARE:
        return f"{subject} answers its own share only"
    if kind == ALONE:
        return f"{subject} answers alone"
    return ""


def partner_sentence(kind: str, subject: str = "this server") -> str:
    """(Q284, GC) What is printed beside a steady state whose partner does not answer: `partner unavailable: <who is answered>`, or `partner unavailable`
    alone when the server's scopes are not known."""
    said = answering_sentence(kind, subject)
    return f"partner unavailable: {said}" if said else "partner unavailable"


#: (Q285; the pass on Q284, IJ) The interim state is announced once it has been read for this long: counted in TIME from the first look that read it, never
#: in looks. A partner that restarts is `unavailable` from the heartbeat that failed until the next one, Kea's `heartbeat-delay` later (10 s by default;
#: measured: looks at +4.8 s and +9.9 s read it, the one at +15.0 s did not), so fifteen seconds is past a restart. Q284 counted four looks "about five
#: seconds apart", and a look is as long as its slowest answer: with the failed server's HOST off every pass waits for a timeout per daemon, and the alert
#: came 128 s and 138 s after the failure on real pairs, while `kea_down` came at +13 s. `partner-down` waits for nothing.
INTERIM_SECONDS = 15.0
#: What `INTERIM_SECONDS` comes to on a loop whose looks are five seconds apart (the looks at +0, +5, +10 and +15 s): the number the tests of Q284 walk.
INTERIM_LOOKS = 4
#: (Q284, FI) This many consecutive looks with no usable answer and what the loop remembered is given up. (Q285, HV) Given up is "not known", never "the
#: partner answers": a partner that was read unavailable stays read so, and nothing is announced from silence.
MISSED_LOOKS = 3

#: (Q284, FI, FZ) What the alert loop last learned of each daemon's partner: `{(server id, service): {"unreachable", "answering", "first", "misses", "at"}}`,
#: `first` the `_now()` of the first look of this run that read the partner unavailable (None while it answers), `misses` the consecutive looks nobody
#: answered, `at` a `time.monotonic()` stamp. Written ONLY by `look`, `miss_look` and `forget_look`, which only the alert loop calls
#: (`alerts.check_ha4_in_the_loop`, `alerts.check_ha6_in_the_loop`); read by `reading`, which sends nothing. The suite resets it with `_reset_kea_health_cache`.
_LAST_LOOK: dict = {}
#: Older than this is "nothing learned" to a READER (`reading`): a page never shows a stale state (`kea._HA6_MAX_AGE_S`). (Q286, KK) The loop itself has no
#: such bound: its next look at a daemon is the next pass, however long the pass ran, and a pass that waited for several hosts that are off took 100 s, so
#: that each look forgot the one before it and the interim was never told. A record holds `every`, the seconds between the last two looks (what a pass
#: measured), and a reader allows twice that when it is more.
_LOOK_MAX_AGE_S = 90


def _now() -> float:
    """The clock the interim is counted on (a test moves it)."""
    import time

    return time.monotonic()


def max_age(got: dict, bound: float) -> float:
    """(Q286, KK) How old a record of the alert loop may be for a reader: `bound`, or twice the seconds the loop was last measured to take between two looks."""
    return max(bound, 2 * got.get("every", 0.0))


def _remembered(server: dict, service: str) -> dict | None:
    import time

    got = _LAST_LOOK.get((server.get("id"), service))
    if not got or (time.monotonic() - got["at"]) > max_age(got, _LOOK_MAX_AGE_S):
        return None
    return got


def _store(key, record: dict) -> None:
    """Write the loop's record, with the measured pass: the seconds since this daemon's last record."""
    import time

    at = time.monotonic()
    was = _LAST_LOOK.get(key)
    _LAST_LOOK[key] = {**record, "at": at, "every": (at - was["at"]) if was else 0.0}


def forget_look(server: dict, service: str = "dhcp4") -> None:
    """(Q284) The alert loop does not ask this daemon (it is down, one server, the HA hook is not loaded): what it remembered is gone."""
    _LAST_LOOK.pop((server.get("id"), service), None)


def forget_looks(service: str | None = None, keep=None) -> None:
    """(Q286, KK) What the loop remembered of daemons it no longer asks: every one of `service` (IPv6 turned off), or of a server id that is not in `keep`
    (removed from Jen). With no age bound on the loop's own memory, what ends a record is one of these and `forget_look`."""
    for key in list(_LAST_LOOK):
        if key[1] == service or (keep is not None and key[0] not in keep):
            _LAST_LOOK.pop(key, None)


def miss_look(server: dict, service: str = "dhcp4") -> None:
    """(Q285, IJ) The daemon is up and its `ha-heartbeat` named no state this pass (it did not answer in time): a look that learned nothing. What was
    remembered is kept, with the time the partner was first read unavailable, for `MISSED_LOOKS` such looks in a row; Q284 forgot it at the first, so beside
    a daemon that missed every second heartbeat the count began again each time and the interim was never told (72 s on a real pair, nothing)."""
    key = (server.get("id"), service)
    was = _LAST_LOOK.get(key)
    if not was:
        return
    misses = was.get("misses", 0) + 1
    if misses >= MISSED_LOOKS and not was.get("unreachable"):
        _LAST_LOOK.pop(key, None)
        return
    _store(key, {**was, "misses": misses})


def look(server: dict, state: str, service: str = "dhcp4") -> str | None:
    """(Q284, FI, FZ; Q285, IJ, HV, HN) ONE look of the alert loop at a daemon whose heartbeat named `state`: the state to hand to the `ha_failover` check,
    or None when this look says nothing (the check is not called, so what was last told stays told).

    - A state that is neither steady nor `communication-recovery` is its own name, at once (`partner-down` waits for nothing), and `status-get` is not sent.
    - Otherwise one `status-get` is sent. No usable answer ("Kea did not say", `ha_status` None) is NOT "the partner answers": what was remembered is kept
      and nothing is said. After `MISSED_LOOKS` such looks in a row the heartbeat's state is told again ONLY where the partner was not read unavailable:
      silence never tells a recovery (Q284 told `hot-standby (partner unavailable) -> hot-standby` after three, with the primary dead).
    - The partner unavailable is announced, as `<state> (partner unavailable)` (`communication-recovery` as itself), once `INTERIM_SECONDS` have passed
      since the first look that read it; a look nobody answered neither restarts nor ends that time. Until then nothing is said. What `reading` shows is
      true from the first look.
    """
    key = (server.get("id"), service)
    if state not in PARTNER_ASKED_STATES:
        _LAST_LOOK.pop(key, None)
        return state
    was = _LAST_LOOK.get(key)  # (Q286, KK) the loop's own memory: no age bound (`_LOOK_MAX_AGE_S`)
    ha = ha_status(server, service)
    if ha is None:
        misses = (was.get("misses", 0) if was else 0) + 1
        kept = was or {"unreachable": state == RECOVERY_STATE, "answering": "", "first": None}
        _store(key, {**kept, "misses": misses})
        if misses >= MISSED_LOOKS and not kept["unreachable"]:
            return state
        return None
    said = ha["local"].get("state")
    if said and str(said) != state:
        return None  # (Q288, LU) the daemon changed state between the heartbeat and this answer: nothing is told of either, the next look tells it
    if state != RECOVERY_STATE and not partner_unreachable(ha):
        _store(key, {"unreachable": False, "answering": "", "first": None, "misses": 0})
        return state
    now = _now()
    first = was.get("first") if was and was.get("unreachable") else None
    if first is None:
        first = now
    _store(key, {"unreachable": True, "answering": answering(ha), "first": first, "misses": 0})
    if now - first < INTERIM_SECONDS:
        return None
    return state if state == RECOVERY_STATE else state + PARTNER_UNAVAILABLE_SUFFIX


_NOT_ASKED = object()


def reading(server: dict, service: str = "dhcp4", ha=_NOT_ASKED) -> dict:
    """(Q284, FI, D15) `{"unreachable": bool, "answering": str}` for one daemon, for a reader that shows it (the Servers page, Health, the REST list, the
    dashboard). With `ha` (a `status-get` the reader has just read, `ha_status`'s answer) that answer decides; with `ha` None ("Kea did not say") or not
    given, it is what the alert loop last learned (`look`), and "nothing known" when it learned nothing in the last 90 seconds (Q286: or in two passes
    of the loop, when a pass is longer). Sends nothing."""
    if isinstance(ha, dict):
        return {"unreachable": partner_unreachable(ha), "answering": answering(ha)}
    got = _remembered(server, service)
    if not got:
        return {"unreachable": False, "answering": ""}
    return {"unreachable": bool(got["unreachable"]), "answering": got["answering"]}


#: (Q269) How far two servers' assigned counts for one subnet may differ before Health says so: the larger of this many addresses and one percent of
#: the larger count. A difference is expected for the seconds between a client's ACK and its copy reaching the partner (and Jen asks the two servers one
#: after the other), and a pair that is NOT copying shows a difference that only grows.
COUNT_TOLERANCE = 10


def lease_counts(server: dict) -> dict | None:
    """`stat-lease4-get`'s `assigned-addresses` per subnet id on one server, or None when it did not answer with a result set (the hook not loaded,
    a refusal, no answer). Measured on kea-dhcp4 3.0.5 and 3.2.1: `columns` is `[subnet-id, total-addresses, cumulative-assigned-addresses,
    assigned-addresses, declined-addresses]` and `rows` one list per subnet."""
    from jen.services import kea as __kea

    resp = __kea.kea_command("stat-lease4-get", server=server)
    if resp.get("result") != 0:
        return None
    result_set = (resp.get("arguments") or {}).get("result-set")
    if not isinstance(result_set, dict):
        return None
    columns, rows = result_set.get("columns"), result_set.get("rows")
    if (
        not isinstance(columns, list)
        or not isinstance(rows, list)
        or "subnet-id" not in columns
        or "assigned-addresses" not in columns
    ):
        return None
    at_id, at_count = columns.index("subnet-id"), columns.index("assigned-addresses")
    out: dict[int, int] = {}
    for row in rows:
        try:
            out[int(row[at_id])] = int(row[at_count])
        except (TypeError, IndexError, ValueError):
            return None
    return out


def count_differences(per_server: dict[str, dict]) -> list[tuple[int, dict]]:
    """`[(subnet_id, {server name: assigned})]` for each subnet whose counts differ by more than `COUNT_TOLERANCE` (or one percent of the larger).
    Pure: `per_server` is `{name: {subnet_id: assigned}}`, a subnet a server does not list counts as 0 there."""
    out = []
    for sid in sorted({sid for counts in per_server.values() for sid in counts}):
        row = {name: counts.get(sid, 0) for name, counts in per_server.items()}
        spread = max(row.values()) - min(row.values())
        if spread > max(COUNT_TOLERANCE, max(row.values()) // 100):
            out.append((sid, row))
    return out


def ha_config(dhcp4_cfg: dict | None) -> dict | None:
    """The `high-availability[0]` parameters of the `libdhcp_ha.so` hook
    in a `Dhcp4` config map. None when the hook isn't configured. Pure —
    `dhcp4_cfg` is the inner `Dhcp4` map, as returned by `config-get`.

    (Q282) It reads the inner map of EITHER daemon: a `Dhcp6` map carries the same hook with the same parameters, and the callers that mean kea-dhcp6
    pass that one. A map or a hook list of another shape is no configuration (None)."""
    if not dhcp4_cfg or not isinstance(dhcp4_cfg, dict):
        return None
    libraries = dhcp4_cfg.get("hooks-libraries", []) or []
    if not isinstance(libraries, list):
        return None
    for lib in libraries:
        if not isinstance(lib, dict):
            continue
        if lib.get("library", "").rsplit("/", 1)[-1] != "libdhcp_ha.so":
            continue
        ha_list = (lib.get("parameters") or {}).get("high-availability") or []
        if not ha_list:
            return None
        ha = ha_list[0]
        return {
            "this_server_name": ha.get("this-server-name"),
            "mode": ha.get("mode"),
            "heartbeat_delay": ha.get("heartbeat-delay"),
            "max_response_delay": ha.get("max-response-delay"),
            "max_ack_delay": ha.get("max-ack-delay"),
            "max_unacked_clients": ha.get("max-unacked-clients"),
            "peers": ha.get("peers", []) or [],
            # v5.38.0 (Q37) — false on either means one shared lease
            # database; the maintenance flow then has no sync to wait for.
            "send_lease_updates": ha.get("send-lease-updates", True),
            "sync_leases": ha.get("sync-leases", True),
        }
    return None


def partner_name(cfg: dict) -> str | None:
    """The one peer in `cfg["peers"]` that isn't `this_server_name`.
    None if that isn't exactly one peer (not a 2-node pair, or the
    config doesn't say who this server is) — `ha-sync` then refuses
    rather than guessing."""
    this_name = cfg.get("this_server_name")
    if not this_name:
        return None
    others = [p.get("name") for p in cfg.get("peers", []) if p.get("name") and p.get("name") != this_name]
    return others[0] if len(others) == 1 else None


def compare_assigned(servers: list[dict], subnet_filter=lambda _sid: True) -> list[dict]:
    """Side-by-side `assigned-addresses` per subnet, one row per subnet
    id reported by ANY server, counts keyed by server name. `mismatch`
    flags real disagreement between servers — expected to be zero, or a
    small transient difference is normal for a moment under
    load-balancing, never a hard failure on its own.

    Q204 (RBAC-005): a subnet's name and counts are shown only to an
    account that may see that subnet. `subnet_filter(subnet_id)` is that
    question (the route passes `current_user.can_access_subnet`); a row it
    refuses is DROPPED - never renamed, and never a part of a visible
    row's answer (a hidden object does not influence a visible one)."""
    from jen import extensions
    from jen.services import kea as __kea

    per_server: dict[str, dict[int, int]] = {}
    subnet_ids: set[int] = set()
    for server in servers:
        name = server.get("name") or f"Server {server.get('id')}"
        resp = __kea.kea_command("statistic-get-all", server=server)
        args = (resp.get("arguments") or {}) if resp.get("result") == 0 else {}
        counts: dict[int, int] = {}
        for key, samples in args.items():
            m = _SUBNET_ASSIGNED_RE.match(key)
            if not m:
                continue
            sid = int(m.group(1))
            try:
                counts[sid] = int(samples[0][0])
            except (TypeError, IndexError, ValueError):
                counts[sid] = 0
            if subnet_filter(sid):
                subnet_ids.add(sid)
        per_server[name] = counts

    rows = []
    for sid in sorted(subnet_ids):
        row_counts = {name: counts.get(sid, 0) for name, counts in per_server.items()}
        rows.append(
            {
                "subnet_id": sid,
                "name": extensions.SUBNET_MAP.get(sid, {}).get("name") or f"Subnet {sid}",
                "counts": row_counts,
                "mismatch": len(set(row_counts.values())) > 1,
            }
        )
    return rows

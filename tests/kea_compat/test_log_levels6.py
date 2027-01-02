"""
tests/kea_compat/test_log_levels6.py
─────────────────────────────────────
(Q283) What a REAL kea-dhcp6 writes about one DHCPv6 client at INFO, at DEBUG 45 and at DEBUG 55, read through Jen's own parsers: the twin, for kea-dhcp6, of
`test_log_levels.py`. Trace for a DHCPv6 client (`jen/services/kea_log_trace6.py`) and Explain's log evidence (`kea_log_inputs.transactions6`) were written from the
measurements of `pass/q283/m6/FACTS.md` on 3.0.5, 3.2.1 and 3.3.4; this module is what goes red when a later Kea writes something else.

For each level the daemon of the step (`kea6l`, `tests/kea_compat/kea6_log_config.py`) is given a new logger by a `config-reload` of its own file (the way Jen changes a level:
same process), a client that never spoke before sends a SOLICIT and a REQUEST on the daemon's own private link (`tests/kea_compat/dhcp6_wire.py`), and the lines the daemon
appended to its log FILE are parsed. The DEBUG 55 file is the one Jen's own `kea_config_edit.set_investigation_logging(cfg, until, "dhcp6")` makes, marker included. A client
is found by its DUID and by nothing else (D21).

The wire: both ends of a veth pair inside the daemon's own network namespace, which has no link to anything (`--network none` in the job; `systemd-nspawn --private-network`
on the test machine). No DHCPv6 packet of this module can reach a network.

It runs in its own workflow step (`-m kea_log`, "What kea-dhcp6's log carries at each level"). Every test skips unless the step's four variables are set:
KEA_COMPAT_LOG6_SOCK (the daemon's unix control socket as this process reaches it), KEA_COMPAT_LOG6_CONF (its configuration file), KEA_COMPAT_LOG6_LOG (its log file) and
KEA_COMPAT_LOG6_NETNS (the command that runs a program inside the daemon's network namespace, `sudo -n nsenter -t <pid> -n` in the job; `-` when this process is already in
it). Findings go to $KEA_COMPAT_LOG6_OUT (JSON) and the raw lines of each level to $KEA_COMPAT_LOG6_DIR.
"""

import json
import os
import pathlib
import shlex
import subprocess
import sys
import time

import pytest

from tests.kea_compat import kea6_log_config as conf6
from tests.kea_compat import test_log_levels as levels

pytestmark = pytest.mark.kea_log

SOCK = os.environ.get("KEA_COMPAT_LOG6_SOCK", "")
CONF = os.environ.get("KEA_COMPAT_LOG6_CONF", "")
LOG = os.environ.get("KEA_COMPAT_LOG6_LOG", "")
NETNS = os.environ.get("KEA_COMPAT_LOG6_NETNS", "")
OUT = os.environ.get("KEA_COMPAT_LOG6_OUT", "")
LOG_DIR = os.environ.get("KEA_COMPAT_LOG6_DIR", "")
WIRE = str(pathlib.Path(__file__).resolve().parent / "dhcp6_wire.py")

LEVELS6 = [("INFO", None), ("DEBUG", 45), ("DEBUG", 55)]
UNTIL = "2099-01-01T00:00:00+00:00"
#: a client that never sends anything: the control of every "the lines of THIS client" reading
SILENT_DUID = "00030001028399999999"


def _duid_for(index: int) -> str:
    """A DUID-LL of its own for each level (lowercase hex, the form Jen compares)."""
    return f"00030001025a8306{index:02x}{index:02x}"


def _name(level) -> str:
    severity, debuglevel = level
    return severity if debuglevel is None else f"{severity}-{debuglevel}"


def _ask(command):
    reply, _took, _closed = levels._ask_raw_unix(SOCK, command)
    return reply if isinstance(reply, dict) else {"result": -1, "text": "no answer on the unix control socket"}


def _brief(reply):
    """A reply for a message: never its arguments."""
    return {"result": reply.get("result"), "text": str(reply.get("text", ""))[:300]}


def _logger_now():
    """The `kea-dhcp6` logger the RUNNING daemon shows in its own `config-get`: {"severity", "debuglevel", "marker"}, or None."""
    reply = _ask("config-get")
    if reply.get("result") != 0:
        return None
    loggers = (reply.get("arguments") or {}).get("Dhcp6", {}).get("loggers") or []
    entry = next((x for x in loggers if isinstance(x, dict) and x.get("name") == "kea-dhcp6"), None)
    if entry is None:
        return {"severity": None, "debuglevel": None, "marker": None}
    context = entry.get("user-context")
    marker = context.get("jen-investigation") if isinstance(context, dict) else None
    return {"severity": entry.get("severity"), "debuglevel": entry.get("debuglevel"), "marker": marker}


def _log_text() -> str:
    """The daemon's log file. Kea makes it 0640 for its own account, so a job that is not that account reads it with `sudo`."""
    try:
        with open(LOG, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except PermissionError:
        return subprocess.run(["sudo", "-n", "cat", LOG], capture_output=True, text=True, timeout=60, check=True).stdout
    except FileNotFoundError:
        return ""


def _reload_onto(document, want):
    """Write `document` as the daemon's file and have the daemon re-read it with `config-reload`; wait until its own `config-get` shows `want(logger)`."""
    with open(CONF, "w", encoding="utf-8") as fh:
        json.dump(document, fh, indent=2)
    reply = _ask("config-reload")
    assert reply.get("result") == 0, f"config-reload was refused: {_brief(reply)}"
    seen = None
    for _ in range(40):
        seen = _logger_now()
        if seen is not None and want(seen):
            return seen
        time.sleep(0.25)
    raise AssertionError(f"the running daemon never showed the logger of the file: {seen}")


def _exchange(duid: str, number: int) -> dict:
    prefix = [] if NETNS in ("", "-") else shlex.split(NETNS)
    interpreter = sys.executable if not prefix else "python3"
    done = subprocess.run(
        [*prefix, interpreter, WIRE, "exchange", duid, str(number)], capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 0, f"the DHCPv6 client could not run: {done.stderr[-600:]}"
    return json.loads(done.stdout.strip().splitlines()[-1])


def _document(level) -> dict:
    """The file of a level. DEBUG 55 is Jen's own edit of the INFO file: the investigation logger entry, marker included."""
    severity, debuglevel = level
    if (severity, debuglevel) == ("DEBUG", 55):
        from jen.services import kea_config_edit as ed

        document, code = ed.set_investigation_logging(conf6.build("INFO"), UNTIL, "dhcp6")
        assert code == "ok", code
        return document
    return conf6.build(severity, debuglevel)


@pytest.fixture(scope="module")
def findings6():
    if not (SOCK and CONF and LOG and NETNS):
        pytest.skip(
            "KEA_COMPAT_LOG6_SOCK / _CONF / _LOG / _NETNS not set - the kea-dhcp6 log-level probe runs only in kea-compat.yml (the step 'Start kea-dhcp6 for the log step')"
        )
    version = _ask("version-get")
    assert version.get("result") == 0, (
        f"the daemon of the log step does not answer on its unix socket: {_brief(version)}"
    )
    data = {"version": version.get("text"), "levels": {}}
    yield data
    # a sane file and a sane daemon behind, whatever a test left
    with open(CONF, "w", encoding="utf-8") as fh:
        json.dump(conf6.build("INFO"), fh, indent=2)
    _ask("config-reload")
    if OUT:
        with open(OUT, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, default=str)


def _probe(findings6, index, level):
    """One level: the logger, the exchange, and the lines the daemon wrote for it. Recorded once per level, whichever test asks first."""
    name = _name(level)
    if name in findings6["levels"] and "lines" in findings6["levels"][name]:
        return findings6["levels"][name]
    severity, debuglevel = level
    shown = _reload_onto(
        _document(level),
        lambda s: (
            str(s["severity"]).upper() == severity
            and (debuglevel is None or s["debuglevel"] == debuglevel)
            and (s["marker"] is not None) == (debuglevel == 55)
        ),
    )
    before = len(_log_text().splitlines())
    duid = _duid_for(index)
    wire = _exchange(duid, index)
    time.sleep(1.0)
    lines = _log_text().splitlines()[before:]
    if LOG_DIR:
        os.makedirs(LOG_DIR, exist_ok=True)
        with open(os.path.join(LOG_DIR, f"kea6-{name}.log"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    record = {"logger": shown, "duid": duid, "wire": wire, "lines": lines, "log_lines": len(lines)}
    findings6["levels"][name] = record
    return record


def _tids(index):
    return [hex(0x283000 + (index << 8) + n) for n in (1, 2)]


@pytest.mark.parametrize("index,level", list(enumerate(LEVELS6, start=1)), ids=[_name(x) for x in LEVELS6])
def test_what_kea_dhcp6_logs_about_one_client_at_this_level(findings6, index, level):
    from jen.services import kea_log_inputs as li
    from jen.services import kea_log_trace6 as t6

    name = _name(level)
    record = _probe(findings6, index, level)
    duid, wire, lines = record["duid"], record["wire"], record["lines"]
    rank = -1 if level[1] is None else level[1]

    # the exchange itself, as the CLIENT saw it: an ADVERTISE and a REPLY with one address of the pool and one delegated /56
    solicit, request = wire["solicit"], wire["request"]
    assert solicit and solicit["msgtype"] == 2 and request and request["msgtype"] == 7, (
        f"no ADVERTISE and REPLY at {name}: {wire}"
    )
    assert len(request["addresses"]) == 1 and request["addresses"][0].startswith("2001:db8:283::1"), wire
    assert len(request["prefixes"]) == 1 and request["prefixes"][0].endswith("/56"), wire
    given = [{t6.norm_addr(x) for x in reply["addresses"] + reply["prefixes"]} for reply in (solicit, request)]

    # ── Trace: `parse_lines6`, keyed by the DUID ──────────────────────────────────────────────────────────────────────────
    events = t6.parse_lines6(lines, duid=duid)
    ids = [e["id"] for e in events]
    unknown = sorted({e["id"] for e in events if e["kind"] == "unknown"})
    packets = t6.group_packets6(events)
    record["trace"] = {
        "ids": ids,
        "unknown_ids": unknown,
        "levels": sorted({e["level"] for e in events}),
        "packets": [
            {
                k: g[k]
                for k in ("tid", "request", "reply", "answered", "outcome", "ip", "addresses", "level_seen", "bare")
            }
            for g in packets
        ],
    }
    assert events, f"Jen's parser found no line of the client at {name}; the first lines:\n" + "\n".join(lines[:12])
    assert {e["duid"] for e in events} == {duid}, "every event of the trace is the client's own, by its DUID"
    assert t6.parse_lines6(lines, duid=SILENT_DUID) == [], "the control: a client that sent nothing has no line"
    assert [g["tid"] for g in packets] == _tids(index), f"two packets, by transaction id, at {name}: {record['trace']}"
    assert [(g["request"], g["reply"], g["answered"]) for g in packets] == [
        ("SOLICIT", "ADVERTISE", True),
        ("REQUEST", "REPLY", True),
    ], record["trace"]
    assert [g["outcome"] for g in packets] == ["offer", "ack"], record["trace"]
    # the lease lines are INFO (F17): at every level each packet of the trace names the address and the prefix the client was really sent in its answer
    for packet, sent in zip(packets, given, strict=True):
        assert len(sent) == 2 and {a["ip"] for a in packet["addresses"]} == sent, (name, packet["addresses"], wire)
    for wanted in ("DHCP6_PACKET_RECEIVED", "DHCP6_LEASE_ADVERT", "DHCP6_PD_LEASE_ADVERT", "DHCP6_PACKET_SEND"):
        assert wanted in ids, f"{wanted} is not among the client's lines at {name}: {ids}"
    assert "DHCP6_LEASE_ALLOC" in ids and "DHCP6_PD_LEASE_ALLOC" in ids, ids
    # an id of the server's own (`DHCP6_...`) about the client is one Trace's table knows; the ids of the libraries under it (the expression evaluator's `EVAL_DEBUG_...` at
    # debuglevel 55, here for the class test of the file) are shown as the lines they are and are recorded in the findings
    unknown6 = [x for x in unknown if x.startswith("DHCP6_")]
    assert not unknown6, (
        f"kea-dhcp6 wrote an id about the client that Trace's table does not know, at {name}: {unknown6}"
    )
    if rank < li.LEVEL_FOR_PACKET:
        assert not unknown, f"an id Trace does not know below debuglevel 55, at {name}: {unknown}"
    debug_ids = {"DHCP6_SUBNET_SELECTED", "DHCP6_CLASSES_ASSIGNED"}
    dump_ids = {"DHCP6_QUERY_DATA", "DHCP6_RESPONSE_DATA", "DHCP6_PROCESS_IA_NA_SOLICIT", "DHCP6_PROCESS_IA_PD_REQUEST"}
    if rank < li.LEVEL_FOR_CLASSES:
        assert {e["level"] for e in events} == {"INFO"}, f"a DEBUG line at {name}: {record['trace']['levels']}"
        assert not (debug_ids | dump_ids) & set(ids), ids
    else:
        assert debug_ids <= set(ids), f"debuglevel 45 names the subnet and lists the classes: {ids}"
    if rank >= li.LEVEL_FOR_PACKET:
        assert dump_ids <= set(ids), f"debuglevel 55 dumps the packet and says which IA it processes: {ids}"
    else:
        assert not dump_ids & set(ids), f"a packet dump below debuglevel 55, at {name}: {ids}"

    # ── Explain's log evidence: `transactions6`, keyed by the DUID ─────────────────────────────────────────────────────────
    seen = li.transactions6(lines, duid)
    record["transactions"] = seen
    assert li.transactions6(lines, SILENT_DUID) == [], "the control: no exchange of a client that sent nothing"
    assert [t["tid"] for t in seen] == _tids(index), seen
    assert [t["message"] for t in seen] == ["SOLICIT", "REQUEST"], seen
    assert {t["interface"] for t in seen} == {conf6.SERVER_IF}, seen
    for tx in seen:
        if rank >= li.LEVEL_FOR_CLASSES:
            assert tx["classes"] and conf6.CLASS in tx["classes"]["classes"] and "ALL" in tx["classes"]["classes"], tx
            assert tx["classes"]["id"] == "DHCP6_CLASSES_ASSIGNED" and tx["classes"]["message"] == tx["message"], tx
            assert tx["subnet"] and tx["subnet"].get("subnet_id") == 1, tx
        else:
            assert tx["classes"] is None and tx["subnet"] is None, f"a class list or a subnet line at {name}: {tx}"
        if rank >= li.LEVEL_FOR_PACKET:
            query = tx["query"]
            assert query and query["msgtype"] == {"SOLICIT": 1, "REQUEST": 3}[tx["message"]], tx
            assert query["options"].get(1) == duid, f"the client-id of the dump is the DUID: {query['options']}"
            assert query["wants"] == ["na", "pd"] and query["relays"] == [], query
            assert 16 in query["options"] and 6 in query["options"], query["options"]
        else:
            assert tx["query"] is None, f"a packet dump at {name}: {tx}"
        assert tx["complete"] is (rank >= li.LEVEL_FOR_CLASSES), tx
    latest = li.latest_transaction6(lines, duid)
    assert latest is not None and latest["tid"] == _tids(index)[1], latest


def test_the_debug_55_file_is_jens_own_investigation_entry_and_the_daemon_shows_its_marker(findings6):
    """The DEBUG 55 level of this module is the file `kea_config_edit.set_investigation_logging(cfg, until, "dhcp6")` makes: one `kea-dhcp6` entry (D20) with the
    `jen-investigation` marker. The running daemon's own `config-get` shows the entry and the marker whole (F9), and the helper's reading of the same daemon agrees."""
    from jen.services import kea_config_edit as ed

    record = _probe(findings6, 3, LEVELS6[2])
    document = _document(LEVELS6[2])
    marker = ed.investigation_marker(document, "dhcp6")
    assert marker and marker["until"] == UNTIL and marker["restore"] == {"severity": "INFO", "debuglevel": "absent"}, (
        marker
    )
    assert ed.investigation_marker(document, "dhcp4") is None, "a kea-dhcp6 file has no kea-dhcp4 session"
    shown = record["logger"]
    assert str(shown["severity"]).upper() == "DEBUG" and shown["debuglevel"] == 55 and shown["marker"] == marker, shown
    helper = levels._load_helper()
    seen = helper._daemon_logger_now(("unix", SOCK), "dhcp6")
    assert seen is not None and seen["present"] and seen["debuglevel"] == 55 and seen["marker"] == marker, seen
    assert helper._daemon_logger_now(("unix", SOCK), "dhcp4") is None, (
        "the control: asked as kea-dhcp4, the same daemon's answer has no `Dhcp4` section and is not an answer"
    )
    # the INFO file is what the restore writes: the daemon running the investigation entry is never a match for it, and is one for its own file
    assert helper._daemon_matches(seen, helper._logger_entry(conf6.build("INFO"), "dhcp6")) is False
    restored, code = ed.clear_investigation_logging(document, service="dhcp6")
    assert code == "ok" and restored == conf6.build("INFO"), code


def test_a_reload_writes_the_ids_the_kea_host_reads_for_kea_dhcp6(findings6):
    """`jen-kea-helper` build 24 reads kea-dhcp6's log for the ids of a reload (`_INV_IDS["dhcp6"]`: F26, F28, F30). A successful `config-reload` writes the started id and then
    the completion id; a reload of a file that is not a configuration writes the two failure ids, is answered with result 1, and leaves the same process running the OLD logger."""
    helper = levels._load_helper()
    ids = helper._INV_IDS["dhcp6"]
    record = findings6.setdefault("reload", {})
    _reload_onto(conf6.build("INFO"), lambda s: str(s["severity"]).upper() == "INFO" and s["marker"] is None)
    pid = (_ask("status-get").get("arguments") or {}).get("pid")
    assert isinstance(pid, int) and pid > 0, "the daemon reports its process id in status-get"

    before = len(_log_text().splitlines())
    _reload_onto(conf6.build("DEBUG", 45), lambda s: s["debuglevel"] == 45)
    time.sleep(1.0)
    good = _log_text().splitlines()[before:]
    record["good_ids"] = sorted({x for line in good for x in line.split() if x.startswith("DHCP6_") and x.isupper()})
    started, completed = helper._find_id(good, ids["started"]), helper._find_id(good, ids["ok"])
    assert started and completed, f"a successful reload wrote {record['good_ids']}"
    assert good.index(next(x for x in good if x.strip() == started)) < good.index(
        next(x for x in good if x.strip() == completed)
    ), "the started line is written before the completion line"
    assert helper._find_id(good, ids["fail"]) is None, record["good_ids"]
    # the control of the reading: kea-dhcp4's ids are in no line a kea-dhcp6 wrote
    assert all(helper._find_id(good, helper._INV_IDS["dhcp4"][kind]) is None for kind in ("ok", "started", "fail"))

    before = len(_log_text().splitlines())
    with open(CONF, "w", encoding="utf-8") as fh:
        fh.write("{ this is not a configuration")
    refused = _ask("config-reload")
    time.sleep(1.0)
    bad = _log_text().splitlines()[before:]
    record["bad_ids"] = sorted({x for line in bad for x in line.split() if x.startswith("DHCP6_") and x.isupper()})
    record["bad_reply"] = _brief(refused)
    try:
        assert refused.get("result") == 1, _brief(refused)
        for ident in ids["fail"]:
            assert helper._find_id(bad, (ident,)), f"{ident} is not in what a refused reload wrote: {record['bad_ids']}"
        assert helper._find_id(bad, ids["ok"]) is None, record["bad_ids"]
        still = _logger_now()
        assert still is not None and still["debuglevel"] == 45, f"the daemon kept the logger it had: {still}"
        assert (_ask("status-get").get("arguments") or {}).get("pid") == pid, "the same process"
    finally:
        _reload_onto(conf6.build("INFO"), lambda s: str(s["severity"]).upper() == "INFO" and s["debuglevel"] != 45)


@pytest.mark.parametrize("between", ["nobody", "another-reload"])
def test_the_kea_hosts_reload_is_named_only_when_the_log_has_it_alone(findings6, between, monkeypatch):
    """(Q291) `jen-kea-helper` build 28 names the commit its reload was: Kea's numbers, the time of the statistic Kea sets at every commit, and exactly one completion line since the
    signal. A second configuration in between has the same second and the same logger here, and names nothing: the control."""
    helper = levels._load_helper()
    at_info = lambda s: str(s["severity"]).upper() == "INFO" and s["debuglevel"] != 45  # noqa: E731
    _reload_onto(conf6.build("DEBUG", 45), lambda s: s["debuglevel"] == 45)
    time.sleep(1.0)
    document = conf6.build("INFO")
    inside = helper._file_log_path(document, "dhcp6")  # the log as the container names it; the runner reads it at LOG
    real = helper._completions_are_written
    monkeypatch.setattr(helper, "_completions_are_written", lambda svc, loggers, path: real(svc, loggers, inside))
    # Kea makes its log 0640 for its own account; the helper's cursor opens the file itself (on a Kea host it is root)
    if not os.access(LOG, os.R_OK):
        subprocess.run(["sudo", "-n", "chmod", "a+r", LOG], capture_output=True, timeout=60, check=True)
    assert os.access(LOG, os.R_OK), "the log cannot be read, so nothing below would be measured"
    cursor = helper._LogCursor(LOG)
    _reload_onto(document, at_info)
    if between == "another-reload":
        assert _ask("config-reload").get("result") == 0
    named = helper._commit_of_the_reload(
        "dhcp6", ("unix", SOCK), helper._logger_entry(document, "dhcp6"), document, cursor
    )
    findings6.setdefault("reload", {})[f"named-{between}"] = "stat" in named
    if between == "another-reload":
        assert named["author"] is False and "stat" not in named
        return
    now = _ask("status-get")["arguments"]
    assert (named["pid"], named["uptime"] - named["reload"]) == (now["pid"], now["uptime"] - now["reload"])
    name = named["stat"]["name"]
    shown = helper._ask_daemon(("unix", SOCK), "statistic-get", {"name": name})["arguments"][name]
    assert named["stat"]["time"] == shown[0][1], "and nothing has moved it since"

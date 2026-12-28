"""
tests/test_q288_d_clock.py
───────────────────────────
Q288 (lane D), rows LY and MC of the pass on v7.4.0-beta.5: the Problems sweep and a Kea host's clock. The table is reader D's (`pass/q286pass/d.md`,
"The clock table"): both log families, one refusal each, a sweep every five minutes, the real sweep on MariaDB, nothing primed but the offset Jen's own
measurement would have stored (`clock`, at the minute it would have measured it) - or, in the `leases` cells, measured by Jen itself from lease rows.

LY: after the host's clock steps BACK (autumn, or its zone set to UTC) no refusal was counted until the log passed the old watermark. MC 1: a line
forged hours ahead before the offset was ever measured became the watermark. MC 2: a kea-dhcp6 refusal whose first line had left the tail was counted
again. Expected values: every refusal written is counted once and one alert is sent; the cells past the registered fifteen hours are not here.
"""

from datetime import datetime, timedelta

import pytest

from jen import extensions
from jen.services import alerts, kea_host, log_tail
from jen.services import client_problems as cp

NOW = datetime(2026, 12, 22, 12, 0, 0)
L4, L6 = "/var/log/kea/kea-dhcp4.log", "/var/log/kea/kea-dhcp6.log"
MAC, DUID = "aa:bb:cc:dd:ee:41", "00:03:00:01:02:83:06:00:00:08"
OTHER_MAC, OTHER_DUID = "de:ad:be:ef:00:01", "00:03:00:01:de:ad:be:ef:00:01"
A = {"id": 1, "name": "kea-a", "ssh_host": "10.0.0.5"}
B = {"id": 2, "name": "kea-b", "ssh_host": "10.0.0.6"}
LEASES = tuple(f"10.45.0.{100 + k}" for k in range(30))


def nak(ts, n, mac=MAC):
    return (
        f"{ts:%Y-%m-%d %H:%M:%S}.100 INFO  [kea-dhcp4.packets/41.1] DHCP4_PACKET_SEND [hwtype=1 {mac}], cid=[01:{mac}], tid=0x{n:x}: "
        "trying to send packet DHCPNAK (type 6) from a:67 to b:67"
    )


def ref6(ts, n, duid=DUID):
    return (
        f"{ts:%Y-%m-%d %H:%M:%S}.100 WARN  [kea-dhcp6.alloc-engine/316.1] ALLOC_ENGINE_V6_ALLOC_FAIL_SUBNET duid=[{duid}], "
        f"[no hwaddr info], tid=0x{n:x}: failed to allocate an IPv6 lease in the subnet 2001:db8:a10::/64, subnet-id 10, shared network (none)"
    )


def noise(ts, i):
    return (
        f"{ts:%Y-%m-%d %H:%M:%S}.{i % 1000:03d} INFO  [kea-dhcp4.packets/41.1] DHCP4_PACKET_RECEIVED [hwtype=1 aa:bb:cc:00:00:01], "
        f"cid=[no info], tid=0x{i:x}: DHCPDISCOVER (type 1) received from 0.0.0.0 to 255.255.255.255 on interface eth0"
    )


def noise6(ts, i):
    return (
        f"{ts:%Y-%m-%d %H:%M:%S}.{i % 1000:03d} INFO  [kea-dhcp6.packets/316.1] DHCP6_PACKET_RECEIVED duid=[00:03:00:01:02:00:00:00:00:77], "
        f"[no hwaddr info], tid=0x{i:x}: SOLICIT (type 1) received from fe80::1 to ff02::1:2 on interface eth0"
    )


def six(ts, n):
    """One refusal of kea-dhcp6 as six WARN lines, one in six crossing a millisecond (MC 2)."""
    base = [
        (
            "ALLOC_ENGINE_V6_ALLOC_FAIL_SUBNET",
            "failed to allocate an IPv6 lease in the subnet 2001:db8:a10::/64, subnet-id 10, shared network (none)",
        ),
        ("ALLOC_ENGINE_V6_ALLOC_FAIL", "Failed to allocate an IPv6 address after 0 attempt(s)"),
        (
            "ALLOC_ENGINE_V6_ALLOC_FAIL_CLASSES",
            "Failed to allocate an IPv6 address for client with classes: ALL, UNKNOWN",
        ),
    ] * 2
    out = []
    for i, (mid, text) in enumerate(base):
        ms = 100 + (1 if n % 6 == 0 and i >= 2 else 0)
        out.append(
            f"{ts:%Y-%m-%d %H:%M:%S}.{ms} WARN  [kea-dhcp6.alloc-engine/316.1] {mid} duid=[{DUID}], [no hwaddr info], tid=0x{n:x}: {text}"
        )
    return out


def alloc(ts, ip, n):
    return (
        f"{ts:%Y-%m-%d %H:%M:%S}.000 INFO  [kea-dhcp4.leases/41.1] DHCP4_LEASE_ALLOC [hwtype=1 aa:bb:cc:00:01:{n:02x}], cid=[no info], "
        f"tid=0x{n:x}: lease {ip} has been allocated for 3600 seconds"
    )


def _wipe(db):
    with db.cursor() as cur:
        cur.execute("DELETE FROM settings WHERE setting_key LIKE 'client\\_problems\\_%'")
        cur.execute("DELETE FROM client_problems")
        marks = ",".join(["INET_ATON(%s)"] * len(LEASES))
        cur.execute(f"DELETE FROM lease4 WHERE address IN ({marks})", LEASES)  # nosec B608 - test helper
    db.commit()


@pytest.fixture
def table(db, monkeypatch):
    """Two SSH servers whose two logs a cell writes, a recorded alert sender, both subnet maps, IPv6 ON, clean tables."""
    from jen.models.user import set_global_setting

    logs: dict = {(s, path): [] for s in (1, 2) for path in (L4, L6)}
    state = {"fail": None, "minute": 0, "alerts": []}

    def tail(server, path, lines=200, timeout=None, helper_only=False):
        if state["fail"]:
            return {"ok": False, "code": state["fail"]}
        return {"ok": True, "code": "ok", "lines": list(logs[(server["id"], path)])[-lines:], "via": "helper"}

    monkeypatch.setattr(kea_host, "tail_log", tail)
    monkeypatch.setattr(
        log_tail, "path_for", lambda server, read=True, service="dhcp4": L6 if service == "dhcp6" else L4
    )
    monkeypatch.setattr(extensions, "KEA_SERVERS", [dict(A), dict(B)])
    monkeypatch.setattr(extensions, "SUBNET_MAP", {1: {"name": "A", "cidr": "10.45.0.0/24"}})
    monkeypatch.setattr(
        extensions, "SUBNET6_MAP", {10: {"name": "V6", "cidr": "2001:db8:a10::/64", "paired_subnet4_id": 1}}
    )
    monkeypatch.setattr(extensions, "CLIENT_PROBLEM_THRESHOLD", 3)
    monkeypatch.setattr(
        alerts,
        "send_alert",
        lambda alert_type, log_result=True, subnet_id=None, **kw: (
            state["alerts"].append((state["minute"], kw.get("mac"), kw.get("server"))) or [("telegram", True, "")]
        ),
    )
    _wipe(db)
    set_global_setting("ipv6_enabled", "true")
    yield logs, state
    set_global_setting("ipv6_enabled", "false")
    _wipe(db)


def _put_lease(db, ip, n, at):
    with db.cursor() as cur:
        cur.execute("DELETE FROM lease4 WHERE address=INET_ATON(%s)", (ip,))
        cur.execute(
            "INSERT INTO lease4 (address, hwaddr, client_id, valid_lifetime, expire, subnet_id, fqdn_fwd, fqdn_rev, hostname, state) "
            "VALUES (INET_ATON(%s), UNHEX(%s), NULL, 3600, %s, 1, 0, 0, '', 0)",
            (ip, f"AABBCC0001{n:02X}", at + timedelta(seconds=3600)),
        )
    db.commit()


def run(db, table, cell, first=-10, last=None):
    """Drive one cell from minute `first` to `last` (the whole cell). Returns how many refusals of each family were written."""
    logs, state = table
    c = {
        "ahead": lambda m: 0,
        "per_min": 0,
        "every": 1,
        "minutes": 120,
        "clock": {-10: 0},
        "forged": (),
        "rotate": (),
        "fail": {},
        "twice": False,
        "two": False,
        "begins": -10,
        "leases": False,
        "split": False,
    }
    c.update(cell)
    if not callable(c["ahead"]):
        fixed = c["ahead"]
        c["ahead"] = lambda m: fixed
    written, i, n = 0, 0, 1000
    for s in (1, 2):
        logs[(s, L4)][:] = [nak(NOW + timedelta(minutes=a, seconds=1), k, OTHER_MAC) for a, k in c["forged"]]
        logs[(s, L6)][:] = [ref6(NOW + timedelta(minutes=a, seconds=1), k, OTHER_DUID) for a, k in c["forged"]]
    for m in range(-10, (c["minutes"] if last is None else last) + 1):
        t = NOW + timedelta(minutes=m)
        host = t + timedelta(minutes=c["ahead"](m))
        live = m >= first
        if m in c["clock"] and live:
            cp._clock_set(1, float(c["clock"][m]))
            cp._clock_set(1, float(c["clock"][m]), "client_problems_clock6:1")
            cp._clock_set(2, 0.0)
            cp._clock_set(2, 0.0, "client_problems_clock6:2")
        if m in c["rotate"]:
            for lines in logs.values():
                lines.clear()
        for k in range(c["per_min"]):
            i += 1
            ts = host + timedelta(seconds=k * (60 // c["per_min"]))
            logs[(1, L4)].append(noise(ts, i))
            logs[(1, L6)].append(noise6(ts, i))
        if c["leases"]:
            k = m % 30
            logs[(1, L4)].append(alloc(host, LEASES[k], k))
            if live:
                _put_lease(db, LEASES[k], k, t)
        if c["split"]:
            for j in range(10):
                n += 1
                written += 1
                logs[(1, L6)] += six(host + timedelta(seconds=6 * j), n)
        elif m % c["every"] == 0 and m >= c["begins"]:
            for _ in range(2 if c["twice"] else 1):
                n += 1
                written += 1
                logs[(1, L4)].append(nak(host + timedelta(seconds=30), n))
                logs[(1, L6)].append(ref6(host + timedelta(seconds=30), n))
                if c["two"]:
                    logs[(2, L4)].append(nak(t + timedelta(seconds=30), n))
                    logs[(2, L6)].append(ref6(t + timedelta(seconds=30), n))
        if m >= 0 and m % 5 == 0 and live:
            state["fail"] = next((v for (a, b), v in c["fail"].items() if a <= m < b), None)
            state["minute"] = m
            servers = [dict(A), dict(B)] if c["two"] else [dict(A)]
            cp.sweep(t + timedelta(seconds=59), servers=servers)
    return written


def counted(db, server=1):
    """(DHCPv4 count, DHCPv6 count) of the refused client's rows of one server."""
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT mac, duid, `count` FROM client_problems WHERE server_id=%s", (server,))
        rows = cur.fetchall()
    db.commit()
    mine = DUID.replace(":", "")
    return (
        sum(r["count"] for r in rows if r["mac"] == MAC),
        sum(r["count"] for r in rows if (r["duid"] or "").replace(":", "") == mine),
    )


def alerted(table, server="kea-a"):
    """(alerts about the DHCPv4 client, alerts about the DHCPv6 client)."""
    _logs, state = table
    mine = [a for a in state["alerts"] if str(a[2]).startswith(server)]
    return (len([a for a in mine if a[1] == MAC]), len([a for a in mine if str(a[1]).startswith("duid")]))


# ── the table ────────────────────────────────────────────────────────────────


def _autumn(m):
    return -240 if m < 30 else -300


def _spring(m):
    return -300 if m < 30 else -240


def _zone(m):
    return 600 if m < 30 else 0


_STEP = {
    "autumn": {"ahead": _autumn, "minutes": 180, "clock": {-10: -14400, 45: -18000}},
    "spring": {"ahead": _spring, "minutes": 180, "clock": {-10: -18000, 45: -14400}},
    "zone UTC+10 set to UTC": {"ahead": _zone, "minutes": 240, "clock": {-10: 36000, 35: 0}},
    "60 ahead corrected": {"ahead": lambda m: 60 if m < 30 else 0, "minutes": 180},
    "600 ahead corrected": {"ahead": lambda m: 600 if m < 30 else 0, "minutes": 240},
}
_REAL = {
    "REAL autumn": {"ahead": _autumn, "minutes": 240, "clock": {}, "leases": True},
    "REAL spring": {"ahead": _spring, "minutes": 240, "clock": {}, "leases": True},
    "REAL zone UTC+10 to UTC": {"ahead": _zone, "minutes": 240, "clock": {}, "leases": True},
}

CELLS: dict = {}
for _a in (0, 5, 6, 30, 60, 300, 600, 900, 904):
    CELLS[f"{_a} ahead, quiet"] = {"ahead": _a}
    CELLS[f"{_a} ahead, busy"] = {"ahead": _a, "per_min": 60}
CELLS["0 ahead, one each 30 min, 10 h"] = {"every": 30, "minutes": 600}
CELLS["300 ahead, one each 30 min, 10 h"] = {"ahead": 300, "every": 30, "minutes": 600}
for _w, _p in (("quiet", 0), ("busy", 60)):
    for _name, _cell in _STEP.items():
        CELLS[f"{_name}, {_w}"] = dict(_cell, per_min=_p)
    CELLS[f"not measured, one line forged +13 h, measured at +20, {_w}"] = {
        "clock": {20: 0},
        "forged": [(780, 2)],
        "minutes": 180,
        "per_min": _p,
    }
    CELLS[f"not measured, right clock, {_w}"] = {"clock": {}, "per_min": _p}
    CELLS[f"not measured, 60 ahead, measured at +20, {_w}"] = {"ahead": 60, "clock": {20: 0}, "per_min": _p}
    CELLS[f"60 ahead, every refusal twice in one ms, {_w}"] = {"ahead": 60, "twice": True, "per_min": _p}
CELLS["right, forged +10 h before"] = {"forged": [(600, 2)], "minutes": 240}
CELLS["60 ahead, tail refused +40 to +60, quiet"] = {"ahead": 60, "fail": {(40, 60): "transport"}}
for _name, _cell in _REAL.items():
    CELLS[f"{_name}, refusals from the start"] = dict(_cell)
    CELLS[f"{_name}, a client first refused at +35"] = dict(_cell, begins=35)


class TestTheClockTable:
    """LY, MC 1: every refusal is counted once and alerts once, whatever the host's clock does."""

    @pytest.mark.parametrize("name", sorted(CELLS))
    def test_LY_MC1_every_refusal_counted_once(self, db, table, name):
        written = run(db, table, CELLS[name])
        if (
            "one each 30 min" in name
        ):  # two in an hour is below the threshold: only the count is judged (v7.4.0: 0 alerts, or 1 for a host ahead)
            assert counted(db) == (written, written) and max(alerted(table)) <= 1, name
        else:
            assert (counted(db), alerted(table)) == ((written, written), (1, 1)), name

    def test_LY_the_reader_d_figure(self, db, table):
        """Reader D's autumn cell: 251 written (not 191)."""
        written = run(db, table, dict(_REAL["REAL autumn"]))
        assert written == 251
        assert counted(db) == (251, 251)

    @pytest.mark.parametrize("two", [False, True])
    def test_two_hosts_and_a_rotated_log(self, db, table, two):
        """A host ahead beside a right one, and a log rotated under the sweep (the lines rotation takes are lost as before)."""
        cell = {"ahead": 60, "two": True} if two else {"ahead": 60, "rotate": (40, 80)}
        written = run(db, table, cell)
        if two:
            assert (counted(db), counted(db, 2)) == ((written, written), (written, written))
            assert (alerted(table), alerted(table, "kea-b")) == ((1, 1), (1, 1))
        else:
            assert (written, counted(db), alerted(table)) == (131, (123, 123), (1, 1))

    @pytest.mark.parametrize("ahead", [0, 60])
    def test_MC2_a_tail_that_begins_in_the_middle_of_a_refusal(self, db, table, ahead):
        written = run(db, table, {"ahead": ahead, "minutes": 240, "split": True})
        assert counted(db)[1] == written


class TestAnUpgradedMark:
    """The mark an older Jen wrote: what it counted is not counted again, and a poisoned one is read as none."""

    def _as_older(self, db, mark, clock):
        with db.cursor() as cur:
            cur.execute(
                "REPLACE INTO settings (setting_key, setting_value) VALUES ('client_problems_wm:1', %s)",
                (mark.isoformat(),),
            )
        db.commit()
        if clock is not None:
            cp._clock_set(1, clock)

    @pytest.mark.parametrize("ahead", [0, 60, 600])
    def test_LY_a_mark_of_a_host_ahead_is_not_counted_twice(self, db, table, ahead):
        """v7.3.2 and v7.4.0 wrote the mark at the newest counted line, ahead of Jen's clock on a host that is: it is honored."""
        logs, _ = table
        counted_line = nak(NOW + timedelta(minutes=ahead, seconds=-60), 1)
        new_line = nak(NOW + timedelta(minutes=ahead, seconds=30), 2)
        logs[(1, L4)][:] = [counted_line, new_line]
        self._as_older(db, NOW + timedelta(minutes=ahead, seconds=-60, milliseconds=100), 0.0)
        assert cp.sweep(NOW + timedelta(seconds=59), servers=[dict(A)])["events"] == 1
        assert cp.sweep(NOW + timedelta(minutes=5), servers=[dict(A)])["events"] == 0

    def test_LY_the_first_step_after_an_upgrade_moves_nothing_it_has_no_record_for(self, db, table):
        """No offset is known for the older mark, so nothing is moved back for it (as before); the next step is seen."""
        logs, _ = table
        old = nak(NOW - timedelta(minutes=240 + 10), 1)
        logs[(1, L4)][:] = [old]
        self._as_older(db, NOW - timedelta(minutes=240 + 10, milliseconds=-100), -14400.0)
        assert cp.sweep(NOW, servers=[dict(A)])["events"] == 0
        cp._clock_set(1, -18000.0)
        logs[(1, L4)].append(nak(NOW - timedelta(minutes=295), 2))
        assert cp.sweep(NOW + timedelta(minutes=5), servers=[dict(A)])["events"] == 1
        assert counted(db)[0] == 1

    def test_MC1_a_poisoned_mark_written_before_any_measurement_is_read_as_none(self, db, table):
        logs, _ = table
        logs[(1, L4)][:] = [nak(NOW + timedelta(seconds=-60 * i), i) for i in range(5, 0, -1)]
        self._as_older(db, NOW + timedelta(hours=13), None)
        assert cp.sweep(NOW + timedelta(seconds=59), servers=[dict(A)])["events"] == 5
        assert cp._wm_get(1) < NOW

    def test_MC1_an_ordinary_mark_with_no_measured_offset_is_kept(self, db, table):
        logs, _ = table
        logs[(1, L4)][:] = [nak(NOW - timedelta(minutes=3), 1)]
        self._as_older(db, NOW - timedelta(minutes=2), None)
        assert cp.sweep(NOW, servers=[dict(A)])["events"] == 0

    def test_LY_a_mark_another_release_wrote_since_is_not_moved(self, db, table):
        """Back to an older release and forward again: the record no longer matches the mark, so no offset of it is used."""
        logs, _ = table
        cp._clock_set(1, -14400.0)
        logs[(1, L4)][:] = [nak(NOW - timedelta(minutes=250), 1)]
        cp.sweep(NOW, servers=[dict(A)])
        later = NOW - timedelta(minutes=241)
        logs[(1, L4)].append(nak(later, 2))
        self._as_older(db, later + timedelta(milliseconds=100), -18000.0)
        assert cp.sweep(NOW + timedelta(minutes=5), servers=[dict(A)])["events"] == 0


class TestTheRecordKeptWithTheMark:
    def test_LY_it_goes_with_the_server(self):
        for prefix in ("client_problems_seen:", "client_problems_seen6:"):
            assert prefix in cp._SERVER_KEY_PREFIXES
            assert prefix not in cp._KEPT_ACROSS_A_RESET

    @pytest.mark.parametrize("offset", [None, -14400.0, 0.0, 36000.0])
    def test_LY_it_reads_back(self, offset):
        mark = datetime(2026, 12, 22, 12, 0, 0, 100000)
        assert cp._seen_parse(cp._seen_text(mark, offset, {"ab12": 2})) == (mark, offset, {"ab12": 2})
        assert cp._seen_parse(cp._seen_text(mark, offset, {})) == (mark, offset, {})

    @pytest.mark.parametrize("text", [None, "", "x", "2026-12-22T12:00:00|x|", "a|b|c|d"])
    def test_LY_anything_else_is_no_record(self, text):
        assert cp._seen_parse(text) is None

    def test_MC2_a_merged_event_has_the_identity_of_each_of_its_lines(self):
        first = datetime(2026, 12, 22, 12, 0, 0, 100000)
        second = first + timedelta(milliseconds=1)
        whole = {"ts": first, "also": [first, second], "kind": "refused", "duid": "00", "tid": "0x1", "ip": ""}
        rest = {"ts": second, "kind": "refused", "duid": "00", "tid": "0x1", "ip": ""}
        assert cp.event_identity(rest) in cp.event_identities(whole)
        assert cp.identity_counts([whole]) == {cp.event_identity(whole): 1, cp.event_identity(rest): 1}

    def test_INV029_a_stored_mark_is_honored_past_the_limit(self, db, table):
        """The mutation the pass found alive: a stored mark honored only to the limit (beta.4's line) counts a mark of an ahead host again."""
        logs, _ = table
        cp._clock_set(1, 0.0)
        ahead = NOW + timedelta(minutes=60)
        logs[(1, L4)][:] = [nak(ahead, 1)]
        with db.cursor() as cur:
            cur.execute(
                "REPLACE INTO settings (setting_key, setting_value) VALUES ('client_problems_wm:1', %s)",
                ((ahead + timedelta(milliseconds=100)).isoformat(),),
            )
        db.commit()
        assert cp.sweep(NOW, servers=[dict(A)])["events"] == 0

"""
tests/system/test_leasefile.py
───────────────────────────────
Q269 (R51) - Jen on the stack most small installs are: two Kea hosts that keep their leases in a LEASE FILE (memfile, persisted) and name NO database of
any kind, and Jen with `[kea_db]` host blank. Everything before scenario 27 runs on a stack where Kea has a MariaDB behind it; nothing there is Jen as an
operator with no database runs it. Real processes throughout: Jen under gunicorn, two real kea-dhcp4 daemons, sshd, the helper Jen installs through its own
`install_helper`, Jen's own MariaDB. Driven with `docker compose` (the default file with `compose/docker-compose.leasefile.yml` over it) and `docker exec`.

This module runs ONLY with SYS_VARIANT=leasefile (conftest.py skips it otherwise, and skips every other module then): the workflow's job "Lease-file
scenarios" sets it. Scenarios 27 to 30 and 34 (Q276) are the critical subset of a beta tag, and so are 35, 38 and 39 (Q277, Q280, Q281) and 42 (Q282); 31 and 32 run weekly, on rc tags and on dispatch.

Stand-ins, named where they matter: there is no systemd in a container (`compose/kea-node/systemctl` is a stand-in that restarts the daemon), so scenario 30
cannot show systemd's start limit; it asserts what the stack can show and says what it cannot.
NOTHING HERE HAS MET THE STACK YET: it was written against the default stack's scenarios (24, 25, 26), the routes' own code and the compat suite's records,
and its first run is the workflow's.
"""

import json
import re
import time

import pytest

from tests.system import stack as st

pytestmark = pytest.mark.system

SUBNET = 1
NET = "10.99.0"


def emitted(out):
    return out[0] if out else None


# ── helpers ───────────────────────────────────────────────────────────────────────────────────────────────────────────


def _lease(host, last, mac, hostname="", lifetime=3600):
    arguments = {"ip-address": f"{NET}.{last}", "hw-address": mac, "subnet-id": SUBNET, "valid-lft": lifetime}
    if hostname:
        arguments["hostname"] = hostname
    reply = st.kea_command(host, "lease4-add", arguments=arguments)
    assert reply and reply.get("result") == 0, f"lease4-add on {host}: {reply}"


def _lease_ips(host):
    reply = st.kea_command(host, "lease4-get-all")
    assert reply and reply.get("result") in (0, 3), f"lease4-get-all on {host}: {reply}"
    return sorted(lease["ip-address"] for lease in (reply.get("arguments") or {}).get("leases") or [])


def _wipe_leases(host):
    for ip in _lease_ips(host):
        st.kea_command(host, "lease4-del", arguments={"ip-address": ip})


def _reservations_in_daemon(node):
    host = node.replace("sys-", "")
    reply = st.kea_command(host, "config-get")
    assert reply and reply.get("result") == 0, f"config-get on {host}: {reply}"
    subnet = next(s for s in reply["arguments"]["Dhcp4"]["subnet4"] if s["id"] == SUBNET)
    return sorted(_identifier(row) for row in subnet.get("reservations") or [])


def _reservations_in_file(node):
    subnet = next(s for s in json.loads(st.kea_conf_bytes(node))["Dhcp4"]["subnet4"] if s["id"] == SUBNET)
    return sorted(_identifier(row) for row in subnet.get("reservations") or [])


def _identifier(row):
    return (
        str(next(row[key] for key in ("hw-address", "client-id", "duid", "circuit-id", "flex-id") if key in row))
        .replace(":", "")
        .lower()
    )


def _restart(node):
    st.dexec(node, "/usr/local/bin/keactl", "restart")
    host = node.replace("sys-", "")
    st.wait_for(lambda: st.kea_answers(host), timeout=60, what=f"{host} answering after its restart")


REVISIONS = """
from jen.models import db
with app.app_context():
    with db.jen_db() as c, c.cursor() as cur:
        cur.execute(
            "SELECT server_id, COUNT(*) AS n FROM kea_config_revisions WHERE service='dhcp4' "
            "AND source NOT IN ('pending', 'damaged', 'rendering', 'baseline') GROUP BY server_id"
        )
        emit({str(r["server_id"]): r["n"] for r in cur.fetchall()})
"""


def _revisions():
    out, proc = st.jen_py(REVISIONS, check=False)
    assert out, f"no answer counting Config history:\n{proc.stdout[-800:]}\n{proc.stderr[-800:]}"
    return out[0]


def _add_reservation(web, ip, mac, hostname):
    r = web.post("/reservations/add", data={"ip": ip, "mac": mac, "hostname": hostname, "subnet_id": str(SUBNET)})
    return r


# ── 27. first run to a Leases page ────────────────────────────────────────────────────────────────────────────────────

LEASE_PAGE_SCRIPT = """
from jen.services import kea_store
with app.app_context():
    page = kea_store.lease_page(kea_store.LeaseQuery(), scope=kea_store.Scope.ALL)
    emit({"ips": sorted(row["ip"] for row in page.rows), "total": page.total, "engine": kea_store.engine().leases})
"""


def test_27_first_run_a_leases_page_shows_the_rows_lease4_get_all_answers(stack):
    """INVARIANT: with Kea's leases in a lease file and no database in Jen's config, the Leases page (and the service under it, asked from a brand-new Jen process with
    nothing cached) shows exactly the leases Kea itself lists with `lease4-get-all`, and no lease Kea does not have."""
    _wipe_leases("kea-a")
    _lease("kea-a", 101, "02:69:00:00:00:01", "lf-one")
    _lease("kea-a", 102, "02:69:00:00:00:02", "lf-two")
    _lease("kea-a", 103, "02:69:00:00:00:03")
    try:
        from_kea = _lease_ips("kea-a")
        assert from_kea == [f"{NET}.101", f"{NET}.102", f"{NET}.103"], f"the stack's own premise: {from_kea}"
        out, proc = st.jen_py(LEASE_PAGE_SCRIPT, check=False)
        rows = emitted(out)
        assert rows is not None, f"no answer from the lease service:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
        assert rows["engine"] == "api", f"INVARIANT: with no [kea_db] the leases are read from Kea itself: {rows}"
        assert rows["ips"] == from_kea and rows["total"] == len(from_kea), (
            f"INVARIANT: the service's rows are lease4-get-all's: Kea {from_kea}, Jen {rows}"
        )
        web = st.Web().login()
        page = web.get("/leases")
        assert page.status_code == 200, page.status_code
        for ip in from_kea:
            assert ip in page.text, f"INVARIANT: {ip} is a lease of Kea's and is on the page"
        assert f"{NET}.150" not in page.text, "INVARIANT: nothing the page shows is a lease Kea does not have"
        assert "did not answer" not in page.text and "Traceback" not in page.text
    finally:
        _wipe_leases("kea-a")


# ── 28. a lease released ──────────────────────────────────────────────────────────────────────────────────────────────


def test_28_a_lease_released_in_jen_is_gone_from_kea(stack):
    """INVARIANT: Release lease on a lease-file install is Kea's own `lease4-del`: after it the lease is gone from `lease4-get`, from `lease4-get-all` and from the page,
    and the lease next to it is untouched."""
    _wipe_leases("kea-a")
    _lease("kea-a", 111, "02:69:00:00:00:11", "lf-release")
    _lease("kea-a", 112, "02:69:00:00:00:12", "lf-stays")
    try:
        web = st.Web().login()
        r = web.post("/leases/release", data={"ip": f"{NET}.111"}, page="/leases")
        assert r.status_code == 200 and f"Lease for {NET}.111 released." in r.text, (
            f"INVARIANT: Jen says the lease was released: {r.status_code} {r.text[-600:]}"
        )
        gone = st.kea_command("kea-a", "lease4-get", arguments={"ip-address": f"{NET}.111"})
        assert gone and gone.get("result") == 3, f"INVARIANT: the lease is gone from Kea itself: {gone}"
        assert _lease_ips("kea-a") == [f"{NET}.112"], "INVARIANT: only the released lease was removed"
        page = web.get("/leases").text
        assert f"{NET}.111" not in page and f"{NET}.112" in page
    finally:
        _wipe_leases("kea-a")


# ── 29. a reservation added in Jen ────────────────────────────────────────────────────────────────────────────────────


def test_29_a_reservation_added_in_jen_is_in_the_daemon_the_file_and_after_a_restart_with_one_revision(stack):
    """INVARIANT: with no database for Kea, a reservation added in Jen is written ONCE to Kea's configuration file: it is in each daemon's `config-get`, in each host's
    file, and still there after both daemons restart, and Config history gained ONE revision per server for it (the `rendering` rows the host's own write leaves, BR42, are not
    a person's revisions and are not counted; nor is the `baseline` row, the configuration as Jen first saw it, which the first save on a server with no history records beside its own)."""
    before = _revisions()
    web = st.Web().login()
    r = _add_reservation(web, f"{NET}.50", "aa:bb:cc:99:00:41", "sys-lf-add")
    assert r.status_code == 200 and f"Reservation added: {NET}.50" in r.text, (
        f"INVARIANT: Jen says the reservation was added: {r.status_code} {re.sub(r'<[^>]+>', ' ', r.text)[-800:]}"
    )
    wanted = "aabbcc990041"
    for node in (st.KEA_A, st.KEA_B):
        assert wanted in _reservations_in_daemon(node), f"INVARIANT: {node}'s daemon runs the reservation"
        assert wanted in _reservations_in_file(node), f"INVARIANT: {node}'s file holds the reservation"
    for node in (st.KEA_A, st.KEA_B):
        _restart(node)
    for node in (st.KEA_A, st.KEA_B):
        assert wanted in _reservations_in_daemon(node), f"INVARIANT: the reservation survives {node}'s restart"
    after = _revisions()
    gained = {server: after.get(server, 0) - before.get(server, 0) for server in after}
    assert gained and all(n == 1 for n in gained.values()), (
        f"INVARIANT: one Config history revision per server for one save: {gained} (before {before}, after {after})"
    )


# ── 30. BR1: eight saves one second apart ─────────────────────────────────────────────────────────────────────────────


def test_30_eight_reservation_saves_one_second_apart_all_succeed_and_kea_keeps_running(stack):
    """INVARIANT (BR1): on a host in File mode (Jen writes the file over SSH and restarts Kea) eight reservation saves one second apart all succeed, Kea runs on both
    hosts afterward and every reservation is in every file. WHAT THIS STACK CANNOT SHOW: there is no systemd in the container (`compose/kea-node/systemctl` is a stand-in
    that restarts the daemon with `keactl`, with no start limit and no `failed` state), so `systemctl is-failed` is not asked: its stand-in answers success to every verb it
    does not know. The unit's start limit (5 starts in 10 s) is proven on real systemd elsewhere: reader K's burst cell and the product's own pacing test, not here."""
    web = st.Web().login()
    macs = []
    results = []
    for n in range(1, 9):
        mac = f"aa:bb:cc:99:01:{n:02x}"
        macs.append(mac.replace(":", ""))
        started = time.monotonic()
        r = _add_reservation(web, f"{NET}.{60 + n}", mac, f"sys-lf-burst-{n}")
        results.append(
            (n, r.status_code, f"Reservation added: {NET}.{60 + n}" in r.text, round(time.monotonic() - started, 1))
        )
        # one second after the save began, or when it ended if that took longer
        time.sleep(max(0.0, 1.0 - (time.monotonic() - started)))
    failed = [row for row in results if row[1] != 200 or not row[2]]
    assert not failed, f"INVARIANT: every save of eight succeeds (n, status, said added, seconds): {results}"
    for node in (st.KEA_A, st.KEA_B):
        assert st.kea_running(node), f"INVARIANT: kea-dhcp4 runs on {node} after the burst"
        assert st.kea_answers(node.replace("sys-", "")), f"INVARIANT: {node}'s daemon answers"
        in_file = _reservations_in_file(node)
        missing = [mac for mac in macs if mac not in in_file]
        assert not missing, f"INVARIANT: every reservation of the burst is in {node}'s file; missing {missing}"
        in_daemon = _reservations_in_daemon(node)
        assert not [mac for mac in macs if mac not in in_daemon], f"INVARIANT: and in {node}'s daemon"


# ── 31. Kea stopped ───────────────────────────────────────────────────────────────────────────────────────────────────

ALERT_STATES = """
from jen.models import db
with app.app_context():
    with db.jen_db() as c, c.cursor() as cur:
        cur.execute("SELECT setting_key, setting_value FROM settings WHERE setting_key LIKE 'alert_state:%'")
        states = {r["setting_key"]: r["setting_value"] for r in cur.fetchall()}
        cur.execute("SELECT COUNT(*) AS n FROM alert_log")
        logged = cur.fetchone()["n"]
        cur.execute("SELECT COUNT(*) AS n FROM devices")
        devices = cur.fetchone()["n"]
    emit({"states": states, "logged": logged, "devices": devices})
"""

KEA_DOWN_SCRIPT = """
from jen.services import alerts
sent = []
def counting(alert_type, *args, **kwargs):
    sent.append(alert_type)
    return None
alerts.send_alert = counting
with app.app_context():
    srv = next(s for s in extensions.KEA_SERVERS if s["name"] == "kea-a")
    results = [alerts.check_kea_status_alert(srv, False) for _ in range(6)]
emit({"results": results, "sent": sent})
"""


def _alert_facts():
    out, proc = st.jen_py(ALERT_STATES, check=False)
    assert out, f"no answer reading the alert state:\n{proc.stdout[-800:]}\n{proc.stderr[-800:]}"
    return out[0]


def test_31_kea_stopped_the_pages_say_unavailable_there_is_no_alert_storm_and_nothing_is_cleared(stack):
    """INVARIANT: with kea-a (the server Jen reads) stopped, the Leases page and the Reservations page answer, say that Kea did not answer (never an empty list, never a
    traceback), the Kea-down alert is sent at most once however often the loop asks, and nothing Jen keeps is cleared: every alert state that was stored is still stored with its
    value and the device list has as many rows as before. When Kea is back the pages show its leases again."""
    web = st.Web().login()
    _wipe_leases("kea-a")
    _lease("kea-a", 121, "02:69:00:00:00:21", "lf-down")
    before = _alert_facts()
    try:
        st.dexec(st.KEA_A, "/usr/local/bin/keactl", "stop")
        st.wait_for(lambda: not st.kea_answers("kea-a"), timeout=30, what="kea-a stopped")
        # A reading of Kea's leases may be ten seconds old (`snapshot.MAX_AGE_S`), and so may what was read of its configuration
        # (`host_set.CONFIG_TTL`) and which server Jen chose: the pages are asked once no reading from before the stop can serve them.
        # (Q274) This wait was added by Q273 as the fix and was not one: the scenario was red since it first ran because Jen read
        # kea-b in kea-a's place and showed kea-b's empty list (BV24 of the pass on v7.3.1). kea-b runs no HA here, so from 7.3.2
        # it is not read in kea-a's place (`kea.get_active_kea_server`, KEASTORE-027)
        time.sleep(12)
        leases = web.get("/leases")
        reservations = web.get("/reservations")
        for name, r in (("Leases", leases), ("Reservations", reservations)):
            assert r.status_code == 200, f"INVARIANT: the {name} page answers while Kea is stopped: {r.status_code}"
            assert "Traceback" not in r.text and "Internal Server Error" not in r.text, f"the {name} page broke"
            assert "did not answer" in r.text, (
                f"INVARIANT: the {name} page says that Kea did not answer: {re.sub(r'<[^>]+>', ' ', r.text)[-600:]}"
            )
        assert f"{NET}.121" not in leases.text, (
            "INVARIANT: a list that could not be read is not shown as an empty one or a stale one"
        )
        time.sleep(40)  # a full cycle of the background loop with Kea down
        out, proc = st.jen_py(KEA_DOWN_SCRIPT, check=False)
        down = emitted(out)
        assert down is not None, f"no answer from the alert script:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
        assert set(down["sent"]) <= {"kea_down"} and len(down["sent"]) <= 1, (
            f"INVARIANT: no alert storm: six asks sent {down['sent']} ({down['results']})"
        )
        after = _alert_facts()
        cleared = [key for key in before["states"] if key not in after["states"]]
        assert not cleared, f"INVARIANT: no stored alert state was cleared by a read that failed: {cleared}"
        assert after["devices"] == before["devices"], (
            f"INVARIANT: no device was dropped: {before['devices']} -> {after['devices']}"
        )
        assert after["logged"] - before["logged"] <= 2, (
            f"INVARIANT: the alert log did not fill: {before['logged']} -> {after['logged']}"
        )
    finally:
        st.dexec(st.KEA_A, "/usr/local/bin/keactl", "start", check=False)
        st.wait_for(lambda: st.kea_answers("kea-a"), timeout=60, what="kea-a back")
    # the way back has the same ten seconds as the way in: a failed reading of Kea's reservations is kept that long (`host_set.CONFIG_TTL`), and the
    # alert loop may have taken one just before the daemon was started again
    time.sleep(12)
    page = web.get("/leases")
    assert page.status_code == 200 and f"{NET}.121" in page.text and "did not answer" not in page.text, (
        "INVARIANT: with Kea back the page shows its leases again"
    )
    _wipe_leases("kea-a")


# ── 32. the hooks missing ─────────────────────────────────────────────────────────────────────────────────────────────

LEASE_HOOK = "libdhcp_lease_cmds.so"


def test_32_a_kea_without_the_lease_commands_hook_is_named_by_the_page_health_and_the_doctor(stack, request):
    """INVARIANT: a Kea that does not load `libdhcp_lease_cmds.so`, on an install that reads its leases from Kea, is said to lack THAT hook: by the Leases page, by Health's
    "Kea hooks loaded" check (a failure that names the file) and by the Doctor page. The Doctor's own wording is RECORDED as the scenario's note: its findings are about the
    configuration and may not name a hook, in which case the note says so and the assertion is that the page answers."""
    conf = json.loads(st.kea_conf_bytes(st.KEA_A))
    hooks = conf["Dhcp4"]["hooks-libraries"]
    kept = [h for h in hooks if not h["library"].endswith(LEASE_HOOK)]
    assert len(kept) == len(hooks) - 1, f"the stack's premise: kea-a loads {LEASE_HOOK}: {hooks}"
    conf["Dhcp4"]["hooks-libraries"] = kept
    st.dexec(st.KEA_A, "sh", "-c", f"cat > {st.KEA_CONF}", input=json.dumps(conf, indent=2))
    _restart(st.KEA_A)
    web = st.Web().login()

    seen = {}

    def leases_page_names_the_hook():
        # the page may serve a reading up to 10 s old (snapshot.MAX_AGE_S), taken while the hook was still loaded (run 49742501479)
        r = web.get("/leases")
        seen["status"], seen["text"] = r.status_code, re.sub(r"<[^>]+>", " ", r.text)
        return r.status_code == 200 and LEASE_HOOK in seen["text"]

    try:
        st.wait_for(leases_page_names_the_hook, timeout=45, interval=3, what="the Leases page naming the missing hook")
    except AssertionError:
        raise AssertionError(
            f"INVARIANT: the Leases page names the missing hook: {seen.get('status')} {seen.get('text', '')[-700:]}"
        ) from None

    def health_row():
        r = web.get("/health-center/data")
        if r.status_code != 200:
            return None
        row = next((c for c in r.json()["checks"] if c["id"] == "kea_hooks"), None)
        return row if row and row["status"] == "fail" else None

    row = st.wait_for(health_row, timeout=90, interval=3, what="Health's kea_hooks check failing")
    assert LEASE_HOOK in row["detail"], f"INVARIANT: Health names the hook: {row}"

    doctor = web.get("/tools/doctor")
    assert doctor.status_code == 200, f"the Doctor page answers: {doctor.status_code}"
    named = LEASE_HOOK in doctor.text
    note = f"the Doctor page {'names' if named else 'does not name'} {LEASE_HOOK}"
    request.node.user_properties.append(("note", note))  # the summary prints it (conftest.pytest_runtest_logreport)
    assert "Traceback" not in doctor.text


# ── 34. IPv6 leases from a kea-dhcp6 that keeps them in a file (Q276) ─────────────────────────────────────────────────

S34_SUBNET = 1
S34_ADDRESS = "2001:db8:276::1010"
S34_PREFIX = "2001:db8:276:8100::"
S34_DUID = "00:03:00:01:02:76:00:00:00:10"
S34_HOSTNAME = "six-a"

S34_SWITCH_SCRIPT = """
from jen.models import user
with app.app_context():
    emit({"stored": user.set_global_setting("ipv6_enabled", VALUE)})
"""


def _s34_kea6(command, arguments=None):
    """One command to kea-a's kea-dhcp6, over its own http control socket (the twin of the :8004 one, which is what `[kea6] api_url` names)."""
    return st.kea_command("kea-a", command, st.KEA6_PORT, arguments)


def _s34_up():
    """kea-dhcp6 of kea-a answers: start it (a no-op when it runs) and wait. Its leases are in a file, so a restart loses none."""
    st.sh(st.KEA_A, "/usr/local/bin/keactl6 start", check=False)
    try:
        st.wait_for(
            lambda: st.kea_answers("kea-a", st.KEA6_PORT),
            timeout=120,
            interval=3,
            what="kea-dhcp6 on kea-a answering on its control socket",
        )
    except AssertionError as e:
        p = st.sh(
            st.KEA_A,
            "ls -l /usr/sbin/kea-dhcp6 /usr/local/bin/keactl6 /etc/kea 2>&1; "
            "for f in /var/log/kea/kea-dhcp6.stdout /var/log/kea/kea-dhcp6.log; do "
            'echo "--- $f"; tail -n 25 "$f" 2>&1; done; echo "--- ps"; ps',
            check=False,
        )
        raise AssertionError(e.args[0] + "\n" + p.stdout + p.stderr) from None


def _s34_clean():
    """What the scenario adds, taken away by the daemon's own commands (a result of 3 when it was never there is fine)."""
    _s34_kea6("lease6-del", {"ip-address": S34_ADDRESS, "type": "IA_NA"})
    _s34_kea6("lease6-del", {"ip-address": S34_PREFIX, "type": "IA_PD"})


def _s34_switch(on):
    """Jen's IPv6 switch is the `ipv6_enabled` row of its settings table, written from a second process (see scenario 33 of the default stack). It reaches the running Jen
    through that process's 30 s settings cache; the page poll below waits for it."""
    out, proc = st.jen_py("VALUE = " + repr("true" if on else "false") + "\n" + S34_SWITCH_SCRIPT, check=False)
    assert emitted(out) == {"stored": True}, (
        f"the IPv6 switch was not written:\n{proc.stdout[-800:]}\n{proc.stderr[-800:]}"
    )


def test_34_ipv6_leases_are_read_from_kea_dhcp6_and_released_there(stack):
    """INVARIANT (Q276): with no Kea database in Jen's config ([kea_db] host blank, no [kea6_db]) the IPv6 Leases page lists what kea-dhcp6 itself holds (an address with its
    hostname and a delegated prefix with its length); Release on a row is the daemon's own `lease6-del` of THAT lease only (the prefix goes, the address beside it stays); and
    with kea-dhcp6 stopped the page says Not read. with a sentence naming kea-dhcp6, never an empty list.
    STAND-INS: there is no DHCPv6 client and the daemon has no interface to hear one on (`interfaces: []`, a fixed `server-id`), so the leases are added with the daemon's own
    `lease6-add`; there is no systemd in a container (`compose/kea-node/keactl6` starts and stops the daemon). The daemon, its lease file and Jen's reads and writes are real.
    Checked against the other scenarios of this stack: IPv6 is OFF for 27 to 32 (the `ipv6_enabled` row is written off again here), and Health's and the alert loop's IPv6 branches
    run only when it is on, so a kea-dhcp6 on the hosts changes nothing they see."""
    web = st.Web().login()
    _s34_up()
    _s34_clean()
    seen = {}
    try:
        _s34_switch(True)
        for arguments in (
            {
                "subnet-id": S34_SUBNET,
                "ip-address": S34_ADDRESS,
                "duid": S34_DUID,
                "iaid": 1,
                "valid-lft": 3600,
                "hostname": S34_HOSTNAME,
            },
            {
                "subnet-id": S34_SUBNET,
                "ip-address": S34_PREFIX,
                "type": "IA_PD",
                "prefix-len": 56,
                "duid": S34_DUID,
                "iaid": 2,
                "valid-lft": 3600,
            },
        ):
            added = _s34_kea6("lease6-add", arguments)
            assert added and added.get("result") == 0, f"lease6-add on kea-dhcp6: {added}"

        # 2. the page lists both
        def page_lists_both():
            r = web.get("/leases", params={"view": "v6"})
            seen["status"], seen["text"] = r.status_code, re.sub(r"<[^>]+>", " ", r.text)
            text = seen["text"]
            return (
                r.status_code == 200
                and S34_ADDRESS in text
                and S34_HOSTNAME in text
                and f"{S34_PREFIX}/56" in text
                and "Not read." not in text
            )

        try:
            # a list may serve a reading up to 10 s old (snapshot.MAX_AGE_S) and Jen reads the switch through a 30 s cache
            st.wait_for(page_lists_both, timeout=90, interval=3, what="the IPv6 Leases page listing both leases")
        except AssertionError:
            raise AssertionError(
                f"INVARIANT: the IPv6 Leases page lists what kea-dhcp6 holds: {seen.get('status')} {seen.get('text', '')[-900:]}"
            ) from None

        # 3. a release is the daemon's own delete of that one lease
        r = web.post("/leases/release6", data={"address": S34_PREFIX}, page="/leases?view=v6")
        assert r.status_code == 200, f"the release answered: {r.status_code} {re.sub(r'<[^>]+>', ' ', r.text)[-600:]}"
        gone = _s34_kea6("lease6-get", {"ip-address": S34_PREFIX, "type": "IA_PD"})
        assert gone and gone.get("result") == 3, f"INVARIANT: the prefix is gone from kea-dhcp6 itself: {gone}"
        still = _s34_kea6("lease6-get", {"ip-address": S34_ADDRESS})
        assert still and still.get("result") == 0, f"INVARIANT: the release deleted no other lease: {still}"

        # 4. kea-dhcp6 stopped: the page says it was not read
        st.dexec(st.KEA_A, "/usr/local/bin/keactl6", "stop")
        st.wait_for(lambda: not st.kea_answers("kea-a", st.KEA6_PORT), timeout=30, what="kea-dhcp6 stopped")

        def page_says_not_read():
            r = web.get("/leases", params={"view": "v6"})
            seen["status"], seen["text"] = r.status_code, re.sub(r"<[^>]+>", " ", r.text)
            return r.status_code == 200 and "Not read." in seen["text"]

        try:
            st.wait_for(page_says_not_read, timeout=45, interval=3, what="the IPv6 Leases page saying Not read.")
        except AssertionError:
            raise AssertionError(
                f"INVARIANT: with kea-dhcp6 stopped the page says Not read.: {seen.get('status')} {seen.get('text', '')[-900:]}"
            ) from None
        text = seen["text"]
        assert "kea-dhcp6" in text, f"INVARIANT: the page names kea-dhcp6: {text[-900:]}"
        assert "No IPv6 leases found" not in text, "INVARIANT: a list that could not be read is not an empty one"
        assert "Traceback" not in text and "Internal Server Error" not in text
    finally:
        _s34_up()  # leave the stack as it was found: the daemon running, the leases it was given taken away, IPv6 off again
        _s34_clean()
        _s34_switch(False)


# ── 35. an IPv6 reservation in kea-dhcp6's configuration FILE, on both hosts (Q277) ───────────────────────────────────

S35_SUBNET = 1
S35_ADDRESS = "2001:db8:276::50"
S35_ADDRESS2 = "2001:db8:276::51"
S35_DUID = "00:03:00:01:02:aa:35:00:00:01"
S35_HEX = S35_DUID.replace(":", "")
S35_KEY = f"6~{S35_SUBNET}~duid~{S35_HEX}"
S35_HOSTNAME = "sys35-res"
S35_EDITED = "sys35-res-edited"
S35_NOTE = "sys35 note written on the edit form"


def _s35_up(node):
    """kea-dhcp6 of one node runs and answers (a no-op when it does)."""
    st.sh(node, "/usr/local/bin/keactl6 start", check=False)
    st.wait_for(
        lambda: st.kea_answers(node.replace("sys-", ""), st.KEA6_PORT),
        timeout=120,
        interval=3,
        what=f"kea-dhcp6 on {node} answering on its control socket",
    )


def _s35_row(rows):
    return next((row for row in rows if _identifier(row) == S35_HEX), None)


def _s35_in_daemon(node):
    """The client's reservation as the RUNNING kea-dhcp6 of that node holds it (its own `config-get`), None when it holds none, "unanswered" when it does not answer."""
    reply = st.kea_command(node.replace("sys-", ""), "config-get", st.KEA6_PORT)
    if not reply or reply.get("result") != 0:
        return "unanswered"
    subnet = next(s for s in reply["arguments"]["Dhcp6"]["subnet6"] if s["id"] == S35_SUBNET)
    return _s35_row(subnet.get("reservations") or [])


def _s35_in_file(node):
    """The same from the file the daemon reads on that host."""
    subnet = next(
        s for s in json.loads(st.dexec(node, "cat", st.KEA6_CONF).stdout)["Dhcp6"]["subnet6"] if s["id"] == S35_SUBNET
    )
    return _s35_row(subnet.get("reservations") or [])


def _s35_running(node):
    return st.dexec(node, "/usr/local/bin/keactl6", "running", check=False).returncode == 0


def _s35_states():
    return {
        node: {"daemon": _s35_in_daemon(node), "file": _s35_in_file(node), "running": _s35_running(node)}
        for node in (st.KEA_A, st.KEA_B)
    }


def _s35_both_hosts(want, what):
    """Wait until, on BOTH hosts, the daemon's `config-get` and the file agree with `want` (a test of the client's reservation: a dict or None) and kea-dhcp6 runs."""

    def agree():
        states = _s35_states()
        return all(
            s["running"] and s["daemon"] != "unanswered" and want(s["daemon"]) and want(s["file"])
            for s in states.values()
        )

    try:
        st.wait_for(agree, timeout=90, interval=3, what=what)
    except AssertionError as e:
        raise AssertionError(f"INVARIANT: {what}: {_s35_states()}") from e


def test_35_an_ipv6_reservation_added_edited_and_deleted_in_jen_is_written_to_kea_dhcp6s_file_on_both_hosts(stack):
    """INVARIANT (Q277): with no Kea database (kea-dhcp6 here keeps its leases in a file and has no hosts database), a reservation of IPv6 added, edited and deleted through Jen's
    pages is written by Jen's change set, over SSH, into /etc/kea/kea-dhcp6.conf on BOTH Kea hosts, and kea-dhcp6 is restarted on both. The witness after each step is the daemon's
    own `config-get` (asked of each node) beside the file, and that kea-dhcp6 runs: the reservation is in both after the add, shows its new hostname and second address after the
    edit (and the list page shows the note the edit saved), and is in neither after the delete.
    STAND-INS: there is no systemd in a container, so `compose/kea-node/systemctl` answers the helper's `systemctl restart`, `is-active` and `show` for a kea-dhcp6 unit with
    `keactl6` (Q277 taught it: until then it restarted kea-dhcp4 for any unit, so kea-dhcp6 never read a file Jen had written); there is no DHCPv6 client, and the daemons have no interface
    to hear one on. The helper, SSH, the change set, the file and the daemons are real. Both files are put back as found afterward (the per-scenario heal restores kea-dhcp4's only)."""
    web = st.Web().login()
    nodes = (st.KEA_A, st.KEA_B)
    originals = {node: st.dexec(node, "cat", st.KEA6_CONF).stdout for node in nodes}
    for node in nodes:
        _s35_up(node)
    try:
        _s34_switch(True)
        st.wait_for(
            lambda: web.get("/reservations/add6", allow_redirects=False).status_code == 200,
            timeout=90,
            interval=3,
            what="Jen's IPv6 gate open",
        )
        for node in nodes:
            assert _s35_in_daemon(node) is None and _s35_in_file(node) is None, (
                f"the scenario's premise: {node} reserves nothing for that client yet"
            )

        # added
        r = web.post(
            "/reservations/add6",
            data={
                "subnet_id": str(S35_SUBNET),
                "id_type": "duid",
                "identifier": S35_DUID,
                "hostname": S35_HOSTNAME,
                "addresses": S35_ADDRESS,
                "prefix": "",
                "prefix_len": "",
            },
            page="/reservations/add6",
            allow_redirects=False,
        )
        assert r.status_code == 302, (
            f"INVARIANT: Jen accepted the reservation (a refusal is a 400 that says why): {r.status_code} {re.sub(r'<[^>]+>', ' ', r.text)[-800:]}"
        )
        _s35_both_hosts(
            lambda row: bool(row) and row.get("hostname") == S35_HOSTNAME and row.get("ip-addresses") == [S35_ADDRESS],
            "after the add, both hosts' kea-dhcp6 and file hold the reservation and kea-dhcp6 runs",
        )

        # edited, on the page its key names
        edit_path = f"/reservations/edit6/{S35_KEY}"
        form = web.get(edit_path)
        assert form.status_code == 200 and S35_HOSTNAME in form.text and S35_ADDRESS in form.text, (
            f"INVARIANT: the edit page of the key draws the reservation from the file: {form.status_code} {re.sub(r'<[^>]+>', ' ', form.text)[-600:]}"
        )
        seen = re.search(r'name="seen"\s+value="([^"]*)"', form.text)
        assert seen, "the edit form carries `seen`"
        r = web.post(
            edit_path,
            data={
                "seen": seen.group(1),
                "hostname": S35_EDITED,
                "addresses": f"{S35_ADDRESS}\n{S35_ADDRESS2}",
                "prefixes": "",
                "notes": S35_NOTE,
            },
            page=edit_path,
        )
        assert r.status_code == 200 and "Reservation updated." in r.text, (
            f"INVARIANT: Jen says the reservation was updated: {r.status_code} {re.sub(r'<[^>]+>', ' ', r.text)[-800:]}"
        )
        _s35_both_hosts(
            lambda row: (
                bool(row)
                and row.get("hostname") == S35_EDITED
                and row.get("ip-addresses") == [S35_ADDRESS, S35_ADDRESS2]
            ),
            "after the edit, both hosts' kea-dhcp6 and file hold the new hostname and both addresses and kea-dhcp6 runs",
        )
        listed = re.sub(r"<[^>]+>", " ", web.get("/reservations", params={"view": "v6"}).text)
        assert S35_EDITED in listed and S35_NOTE in listed, (
            f"INVARIANT: the IPv6 Reservations list shows the reservation from the file with its note: {listed[-800:]}"
        )

        # deleted
        r = web.post(f"/reservations/delete6/{S35_KEY}", page=edit_path, allow_redirects=False)
        assert r.status_code == 302, f"Jen answered the delete with a redirect: {r.status_code}"
        _s35_both_hosts(
            lambda row: row is None, "after the delete, neither host's kea-dhcp6 nor file holds it and kea-dhcp6 runs"
        )
    finally:
        # the files as found, the daemons on them, IPv6 off again
        for node in nodes:
            st.dexec(node, "sh", "-c", f"cat > {st.KEA6_CONF}", input=originals[node], check=False)
            st.dexec(node, "/usr/local/bin/keactl6", "restart", check=False)
        for node in nodes:
            _s35_up(node)
        _s34_switch(False)


# ── 38. an IPv6 shared network and subnet added, moved and deleted in Jen, in kea-dhcp6's configuration FILE on both hosts (Q280) ──────

S38_ID = 38
S38_NAME = "Sys38Guest"
S38_CIDR = "2001:db8:280::/64"
S38_NETWORK = "sys38net"
S38_PD = ("2001:db8:2800::", 48, 56)
S38_POOL_FIRST = "2001:db8:280::100"


def _s38_summary(dhcp6):
    """What a kea-dhcp6 `Dhcp6` section says about the scenario's subnet and network, and nothing else: `{"top": [ids], "networks": {name: [ids]}, "pd": [(prefix, len, delegated)] or None,
    "pools": number of address pools or None}`. The scenario's own subnet is looked up wherever it is; the stack's subnet 1 is reported in `top`/`networks` like any other."""
    top = [s["id"] for s in dhcp6.get("subnet6") or []]
    networks = {n["name"]: [s["id"] for s in n.get("subnet6") or []] for n in dhcp6.get("shared-networks") or []}
    every = list(dhcp6.get("subnet6") or [])
    for n in dhcp6.get("shared-networks") or []:
        every += n.get("subnet6") or []
    mine = next((s for s in every if s["id"] == S38_ID), None)
    return {
        "top": top,
        "networks": networks,
        "subnet": mine["subnet"] if mine else None,
        "pd": [(p["prefix"], p["prefix-len"], p["delegated-len"]) for p in mine.get("pd-pools") or []]
        if mine
        else None,
        "pools": len(mine.get("pools") or []) if mine else None,
    }


def _s38_in_daemon(node):
    """The RUNNING kea-dhcp6 of that node, by its own `config-get`: the summary, or "unanswered". Only the summary is kept, never the reply."""
    reply = st.kea_command(node.replace("sys-", ""), "config-get", st.KEA6_PORT)
    if not reply or reply.get("result") != 0:
        return "unanswered"
    return _s38_summary(reply["arguments"]["Dhcp6"])


def _s38_in_file(node):
    return _s38_summary(json.loads(st.dexec(node, "cat", st.KEA6_CONF).stdout)["Dhcp6"])


def _s38_jens_record():
    """Jen's own `[subnets6]` as the live jen.config holds it (read as root: once Jen has written the file it is www-data's private file)."""
    import configparser

    parser = configparser.ConfigParser()
    parser.read_string(st.dexec(st.JEN, "cat", "/etc/jen/jen.config", user="root").stdout)
    return dict(parser.items("subnets6")) if parser.has_section("subnets6") else {}


def _s38_states():
    return {
        node: {"daemon": _s38_in_daemon(node), "file": _s38_in_file(node), "running": _s35_running(node)}
        for node in (st.KEA_A, st.KEA_B)
    }


def _s38_both_hosts(want, what):
    """Wait until, on BOTH hosts, kea-dhcp6 runs and its own `config-get` and the file both satisfy `want(summary)`."""

    def agree():
        states = _s38_states()
        return all(
            s["running"] and s["daemon"] != "unanswered" and want(s["daemon"]) and want(s["file"])
            for s in states.values()
        )

    try:
        st.wait_for(agree, timeout=90, interval=3, what=what)
    except AssertionError as e:
        raise AssertionError(f"INVARIANT: {what}: {_s38_states()}") from e


def _s38_jens_record_has(present):
    got = str(S38_ID) in _s38_jens_record()
    return got if present else not got


def test_38_an_ipv6_shared_network_and_subnet_added_moved_and_deleted_in_jen_are_in_kea_dhcp6s_file_on_both_hosts(
    stack,
):
    """INVARIANT (Q280): with no Kea database, an IPv6 shared network, then an IPv6 subnet with an address pool and a delegated-prefix pool added INTO it, the subnet moved to the top
    level, the subnet deleted and the network deleted, each through Jen's own pages as a signed-in superadmin, are written by Jen's change set, over SSH, into /etc/kea/kea-dhcp6.conf on BOTH
    Kea hosts, and kea-dhcp6 is restarted on both. The witness after each step is the running daemon's own `config-get` (asked of each node) beside the file, and that kea-dhcp6 runs; and Jen's
    own `[subnets6]` (the live jen.config) holds the subnet from the add until the delete, written inside the same change set. The stack's own subnet 1 is there throughout.
    STAND-INS: as scenario 35 (no systemd in a container: `compose/kea-node/systemctl` answers the helper's restart for a kea-dhcp6 unit with `keactl6`; no DHCPv6 client). The subnet has no
    lease and no reservation, so Delete is not refused for either (the counts are read from the daemon's lease commands, which the lease-file stack loads). Both files and Jen's config are put back
    as found afterward. NOT CHECKED BEFORE THE FIRST RUN: that the Subnets page lists the new subnet by name once the daemon has it (asserted below as the page's own evidence)."""
    web = st.Web().login()
    nodes = (st.KEA_A, st.KEA_B)
    originals = {node: st.dexec(node, "cat", st.KEA6_CONF).stdout for node in nodes}
    for node in nodes:
        _s35_up(node)
    try:
        _s34_switch(True)
        st.wait_for(
            lambda: web.get("/subnets/add6", allow_redirects=False).status_code == 200,
            timeout=90,
            interval=3,
            what="Jen's IPv6 gate open",
        )
        for node in nodes:
            before = _s38_in_daemon(node)
            assert before != "unanswered" and before["subnet"] is None and S38_NETWORK not in before["networks"], (
                f"the scenario's premise: {node} has neither the network nor subnet {S38_ID}: {before}"
            )
            assert _s38_in_file(node) == before and 1 in before["top"], f"the file and the daemon agree on {node}"
        assert _s38_jens_record_has(False), "the scenario's premise: Jen's [subnets6] has no subnet 38 yet"

        # a shared network
        r = web.post(
            "/subnets/shared-networks6/add", data={"name": S38_NETWORK}, page="/subnets/add6", allow_redirects=False
        )
        assert r.status_code == 302, f"INVARIANT: the network add answers with a redirect: {r.status_code}"
        _s38_both_hosts(
            lambda s: s["networks"].get(S38_NETWORK) == [] and 1 in s["top"],
            "after the network add, both hosts' kea-dhcp6 and file hold the empty shared network",
        )

        # a subnet in it, with an address pool and a delegated-prefix pool
        r = web.post(
            "/subnets/add6",
            data={
                "subnet_id": str(S38_ID),
                "name": S38_NAME,
                "cidr": S38_CIDR,
                "pool": f"{S38_POOL_FIRST} - 2001:db8:280::1ff",
                "pd_prefix": S38_PD[0],
                "pd_prefix_len": str(S38_PD[1]),
                "pd_delegated_len": str(S38_PD[2]),
                "shared_network": S38_NETWORK,
            },
            page="/subnets/add6",
            allow_redirects=False,
        )
        assert r.status_code == 302 and "add6" not in r.headers.get("Location", ""), (
            f"INVARIANT: Jen accepted the subnet (a refusal goes back to the form): {r.status_code} {r.headers.get('Location')}"
        )
        _s38_both_hosts(
            lambda s: (
                s["networks"].get(S38_NETWORK) == [S38_ID]
                and S38_ID not in s["top"]
                and s["subnet"] == S38_CIDR
                and s["pd"] == [S38_PD]
                and s["pools"] == 1
            ),
            "after the add, both hosts' kea-dhcp6 and file hold the subnet in the network with its address pool and its delegated-prefix pool",
        )
        assert _s38_jens_record_has(True), "INVARIANT: Jen's [subnets6] holds the new subnet"
        listed = re.sub(r"<[^>]+>", " ", web.get("/subnets").text)
        assert S38_NAME in listed, f"INVARIANT: the Subnets page lists the new subnet: {listed[-800:]}"

        # moved to the top level
        r = web.post(
            f"/subnets/move6/{S38_ID}", data={"shared_network": ""}, page="/subnets/add6", allow_redirects=False
        )
        assert r.status_code == 302, f"INVARIANT: the move answers with a redirect: {r.status_code}"
        _s38_both_hosts(
            lambda s: (
                S38_ID in s["top"]
                and s["networks"].get(S38_NETWORK) == []
                and s["subnet"] == S38_CIDR
                and s["pd"] == [S38_PD]
                and s["pools"] == 1
            ),
            "after the move, both hosts' kea-dhcp6 and file hold the subnet at the top level, the network empty, the pools kept",
        )
        assert _s38_jens_record_has(True), "INVARIANT: a move leaves Jen's [subnets6] as it was"

        # deleted
        r = web.post(f"/subnets/delete6/{S38_ID}", page="/subnets/add6", allow_redirects=False)
        assert r.status_code == 302, f"INVARIANT: the delete answers with a redirect: {r.status_code}"
        _s38_both_hosts(
            lambda s: s["subnet"] is None and 1 in s["top"] and s["networks"].get(S38_NETWORK) == [],
            "after the delete, neither host's kea-dhcp6 nor file holds the subnet, the empty network is still there",
        )
        assert _s38_jens_record_has(False), (
            "INVARIANT: the delete removed the subnet from Jen's [subnets6] in the same change set"
        )

        # the network deleted
        r = web.post(
            "/subnets/shared-networks6/delete", data={"name": S38_NETWORK}, page="/subnets/add6", allow_redirects=False
        )
        assert r.status_code == 302, f"INVARIANT: the network delete answers with a redirect: {r.status_code}"
        _s38_both_hosts(
            lambda s: S38_NETWORK not in s["networks"] and s["subnet"] is None and 1 in s["top"],
            "after the network delete, neither host's kea-dhcp6 nor file holds the network",
        )
    finally:
        # the files as found, the daemons on them, Jen's config as the stack wrote it, IPv6 off again
        for node in nodes:
            st.dexec(node, "sh", "-c", f"cat > {st.KEA6_CONF}", input=originals[node], check=False)
            st.dexec(node, "/usr/local/bin/keactl6", "restart", check=False)
        for node in nodes:
            _s35_up(node)
        st.write_jen_config(st.jen_config())
        _s34_switch(False)


# ── 39. IPv6 options, a client class and DDNS naming set in Jen, in kea-dhcp6's configuration FILE on both hosts (Q281) ──────────────────

S39_SUBNET = 1
S39_CLASS = "sys39cls"
S39_IFACE = "eth39"
S39_TEST = f"pkt.iface == '{S39_IFACE}'"
S39_SUBNET_CODE, S39_SUBNET_DATA = 24, "sys39.example.com"
S39_GLOBAL_CODE, S39_GLOBAL_DATA = 32, "3600"
S39_SUFFIX = "sys39.example.com"
S39_CODES = (S39_SUBNET_CODE, S39_GLOBAL_CODE)


def _s39_summary(dhcp6):
    """What a kea-dhcp6 `Dhcp6` section says about what the scenario sets, and nothing else: `{"subnet": [(code, data)], "global": [(code, data)], "class": its test or None,
    "attached": the subnet's client classes, "suffix": the qualifying suffix, "updates": whether dhcp-ddns sends}`. Only the scenario's own option codes are kept."""
    subnet = next(s for s in dhcp6["subnet6"] if s["id"] == S39_SUBNET)

    def mine(options):
        return sorted(
            (o.get("code"), o.get("data"))
            for o in options or []
            if o.get("code") in S39_CODES and o.get("space", "dhcp6") == "dhcp6"
        )

    cls = next((c for c in dhcp6.get("client-classes") or [] if c.get("name") == S39_CLASS), None)
    return {
        "subnet": mine(subnet.get("option-data")),
        "global": mine(dhcp6.get("option-data")),
        "class": cls.get("test") if cls else None,
        "attached": sorted(subnet.get("client-classes") or []),
        "suffix": dhcp6.get("ddns-qualifying-suffix") or "",
        "updates": bool((dhcp6.get("dhcp-ddns") or {}).get("enable-updates")),
    }


def _s39_in_daemon(node):
    """The RUNNING kea-dhcp6 of that node, by its own `config-get`: the summary, or "unanswered". Only the summary is kept, never the reply."""
    reply = st.kea_command(node.replace("sys-", ""), "config-get", st.KEA6_PORT)
    if not reply or reply.get("result") != 0:
        return "unanswered"
    return _s39_summary(reply["arguments"]["Dhcp6"])


def _s39_in_file(node):
    return _s39_summary(json.loads(st.dexec(node, "cat", st.KEA6_CONF).stdout)["Dhcp6"])


def _s39_states():
    return {
        node: {"daemon": _s39_in_daemon(node), "file": _s39_in_file(node), "running": _s35_running(node)}
        for node in (st.KEA_A, st.KEA_B)
    }


def _s39_both_hosts(want, what):
    """Wait until, on BOTH hosts, kea-dhcp6 runs and its own `config-get` and the file both satisfy `want(summary)`."""

    def agree():
        states = _s39_states()
        return all(
            s["running"] and s["daemon"] != "unanswered" and want(s["daemon"]) and want(s["file"])
            for s in states.values()
        )

    try:
        st.wait_for(agree, timeout=90, interval=3, what=what)
    except AssertionError as e:
        raise AssertionError(f"INVARIANT: {what}: {_s39_states()}") from e


def _s39_nothing(s):
    return (
        s["subnet"] == []
        and s["global"] == []
        and s["class"] is None
        and s["attached"] == []
        and s["suffix"] == ""
        and not s["updates"]
    )


def _s39_ddns_block(node):
    """(Q282, EP) The `dhcp-ddns` block of that node, from the file Jen wrote and from the RUNNING kea-dhcp6's own `config-get`: `{"file": the block (None when the file has none), "daemon": the block}`.
    The daemon always holds one, with Kea's own defaults filled in (`server-ip` 127.0.0.1: `pass/q281/s/out/<version>/C-baseline-config-get.json`). The block carries no secret."""
    file_block = (json.loads(st.dexec(node, "cat", st.KEA6_CONF).stdout)["Dhcp6"]).get("dhcp-ddns")
    reply = st.kea_command(node.replace("sys-", ""), "config-get", st.KEA6_PORT)
    daemon_block = ((reply or {}).get("arguments") or {}).get("Dhcp6", {}).get("dhcp-ddns") if reply else None
    return {"file": file_block, "daemon": daemon_block}


def test_39_ipv6_options_a_class_and_ddns_naming_set_in_jen_are_in_kea_dhcp6s_file_on_both_hosts(stack):
    """INVARIANT (Q281): with no Kea database, an IPv6 option set at subnet level and one at global level, an IPv6 client class made from the rule builder, attached to the subnet,
    detached and deleted, and the DDNS naming of kea-dhcp6 saved (a qualifying suffix, `enable-updates` left false), then the two options removed, each through Jen's own pages as a
    signed-in superadmin (the Subnets pages with `family=v6` and the DDNS Naming tab with `family=v6`), are written by Jen's change set, over SSH, into /etc/kea/kea-dhcp6.conf on BOTH
    Kea hosts, and kea-dhcp6 is restarted on both. The witness after each step is the running daemon's own `config-get` (asked of each node) beside the file, and that kea-dhcp6 runs.
    STAND-INS: as scenarios 35 and 38 (no systemd in a container: `compose/kea-node/systemctl` answers the helper's restart for a kea-dhcp6 unit with `keactl6`; no DHCPv6 client).
    No D2 runs and `enable-updates` stays false, so the daemon sends nothing. Both files are put back as found afterward. NOT CHECKED BEFORE THE FIRST RUN: that the class page's
    redirect for a save is a 302 on this stack (asserted below) and that the daemon holds the suffix under `ddns-qualifying-suffix` (asserted below as the daemon's own evidence).
    (Q282, EP) The naming save posts the address the form opened with (`opened-server-ip`), as the page does, and the scenario then reads `server-ip` back from the daemon's own `config-get` (Kea's default,
    127.0.0.1) and from each file (no `server-ip`: an address nobody changed is written to no file, so a block that left it out keeps leaving it out); until Q282 it asserted the write by the flash alone."""
    web = st.Web().login()
    nodes = (st.KEA_A, st.KEA_B)
    originals = {node: st.dexec(node, "cat", st.KEA6_CONF).stdout for node in nodes}
    for node in nodes:
        _s35_up(node)
    options_page = f"/subnets/options?family=v6&level=subnet&key={S39_SUBNET}"
    class_page = "/subnets/classes/new?family=v6"
    naming_page = "/ddns?tab=naming&family=v6"
    try:
        _s34_switch(True)
        st.wait_for(
            lambda: web.get(options_page, allow_redirects=False).status_code == 200,
            timeout=90,
            interval=3,
            what="Jen's IPv6 gate open",
        )
        for node in nodes:
            before = _s39_in_daemon(node)
            assert before != "unanswered" and _s39_nothing(before), (
                f"the scenario's premise: {node} holds none of what the scenario sets: {before}"
            )
            assert _s39_in_file(node) == before, f"the file and the daemon agree on {node}"

        # an option at subnet level
        r = web.post(
            "/subnets/options/set",
            data={
                "family": "v6",
                "level": "subnet",
                "key": str(S39_SUBNET),
                "code": str(S39_SUBNET_CODE),
                "data": S39_SUBNET_DATA,
            },
            page=options_page,
            allow_redirects=False,
        )
        assert r.status_code == 302, f"INVARIANT: the option set answers with a redirect: {r.status_code}"
        _s39_both_hosts(
            lambda s: s["subnet"] == [(S39_SUBNET_CODE, S39_SUBNET_DATA)] and s["global"] == [],
            "after the subnet option, both hosts' kea-dhcp6 and file hold domain-search at subnet 1 and no global option",
        )

        # an option at global level
        r = web.post(
            "/subnets/options/set",
            data={"family": "v6", "level": "global", "key": "", "code": str(S39_GLOBAL_CODE), "data": S39_GLOBAL_DATA},
            page="/subnets/options?family=v6&level=global",
            allow_redirects=False,
        )
        assert r.status_code == 302, f"INVARIANT: the option set answers with a redirect: {r.status_code}"
        _s39_both_hosts(
            lambda s: (
                s["subnet"] == [(S39_SUBNET_CODE, S39_SUBNET_DATA)]
                and s["global"] == [(S39_GLOBAL_CODE, S39_GLOBAL_DATA)]
            ),
            "after the global option, both hosts' kea-dhcp6 and file hold both options",
        )

        # a class from the rule builder
        r = web.post(
            "/subnets/classes/save",
            data={
                "family": "v6",
                "is_new": "1",
                "name": S39_CLASS,
                "mode": "guided",
                "combinator": "all",
                "rule_field": "iface",
                "rule_op": "equals",
                "rule_value": S39_IFACE,
            },
            page=class_page,
            allow_redirects=False,
        )
        assert r.status_code == 302, f"INVARIANT: the class save answers with a redirect: {r.status_code}"
        _s39_both_hosts(
            lambda s: s["class"] == S39_TEST and s["attached"] == [],
            "after the class save, both hosts' kea-dhcp6 and file hold the class with the rule builder's expression and attach it nowhere",
        )

        # attached to the subnet, then detached
        attach = {
            "family": "v6",
            "name": S39_CLASS,
            "scope_level": "subnet",
            "scope_key": str(S39_SUBNET),
            "mode": "guard",
        }
        r = web.post("/subnets/classes/attach", data={**attach, "attach": "1"}, page=class_page, allow_redirects=False)
        assert r.status_code == 302, f"INVARIANT: the attach answers with a redirect: {r.status_code}"
        _s39_both_hosts(
            lambda s: s["attached"] == [S39_CLASS] and s["class"] == S39_TEST,
            "after the attach, both hosts' kea-dhcp6 and file name the class on subnet 1",
        )
        r = web.post("/subnets/classes/attach", data=attach, page=class_page, allow_redirects=False)
        assert r.status_code == 302, f"INVARIANT: the detach answers with a redirect: {r.status_code}"
        _s39_both_hosts(
            lambda s: s["attached"] == [] and s["class"] == S39_TEST,
            "after the detach, neither host's kea-dhcp6 nor file names the class on subnet 1 and the class is still defined",
        )

        # deleted
        r = web.post(
            "/subnets/classes/delete",
            data={"family": "v6", "name": S39_CLASS},
            page=class_page,
            allow_redirects=False,
        )
        assert r.status_code == 302, f"INVARIANT: the class delete answers with a redirect: {r.status_code}"
        _s39_both_hosts(
            lambda s: s["class"] is None and s["attached"] == [],
            "after the delete, neither host's kea-dhcp6 nor file holds the class",
        )

        # DDNS naming: a qualifying suffix, enable-updates left false. (Q282, EP) The form is opened first and posts the address it showed back: the files have no `dhcp-ddns` block, so the page
        # shows Kea's own default (pass/q281/s/out/<version>/C.jsonl, document C-block-enable-only), and an address nobody changed is written to no file
        form = web.get(naming_page)
        opened = re.search(r'name="opened-server-ip"\s+value="([^"]*)"', form.text)
        assert opened and opened.group(1) == "127.0.0.1", (
            f"INVARIANT: the form opens with the address Kea holds for a block that leaves server-ip out: {opened and opened.group(1)}"
        )
        r = web.post(
            "/ddns/naming/save",
            data={
                "family": "v6",
                "server-ip": opened.group(1),
                "opened-server-ip": opened.group(1),
                "server-port": "",
                "ncr-protocol": "UDP",
                "ncr-format": "JSON",
                "ddns-replace-client-name": "never",
                "ddns-generated-prefix": "",
                "ddns-qualifying-suffix": S39_SUFFIX,
                "ddns-conflict-resolution-mode": "check-with-dhcid",
                "hostname-char-set": "",
                "hostname-char-replacement": "x",
            },
            page=naming_page,
            allow_redirects=False,
        )
        assert r.status_code == 302, f"INVARIANT: the naming save answers with a redirect: {r.status_code}"
        _s39_both_hosts(
            lambda s: s["suffix"] == S39_SUFFIX and not s["updates"],
            "after the naming save, both hosts' kea-dhcp6 and file hold the qualifying suffix and send no updates",
        )
        for node in nodes:
            blocks = _s39_ddns_block(node)
            assert isinstance(blocks["file"], dict) and blocks["file"].get("server-port") == 53001, (
                f"INVARIANT: the save wrote the dhcp-ddns block of {node}'s file (the port the form posts): {blocks['file']}"
            )
            assert "server-ip" not in blocks["file"], (
                f"INVARIANT: the address the form opened with, posted back unchanged, is written to no file: {blocks['file']}"
            )
            assert isinstance(blocks["daemon"], dict) and blocks["daemon"].get("server-ip") == "127.0.0.1", (
                f"INVARIANT: and the running kea-dhcp6 of {node} holds Kea's own default for it: {blocks['daemon']}"
            )

        # the two options removed
        r = web.post(
            "/subnets/options/remove",
            data={"family": "v6", "level": "subnet", "key": str(S39_SUBNET), "code": str(S39_SUBNET_CODE)},
            page=options_page,
            allow_redirects=False,
        )
        assert r.status_code == 302, f"INVARIANT: the option remove answers with a redirect: {r.status_code}"
        r = web.post(
            "/subnets/options/remove",
            data={"family": "v6", "level": "global", "key": "", "code": str(S39_GLOBAL_CODE)},
            page="/subnets/options?family=v6&level=global",
            allow_redirects=False,
        )
        assert r.status_code == 302, f"INVARIANT: the option remove answers with a redirect: {r.status_code}"
        _s39_both_hosts(
            lambda s: s["subnet"] == [] and s["global"] == [] and s["suffix"] == S39_SUFFIX,
            "after the two removals, neither host's kea-dhcp6 nor file holds either option, the suffix is still there",
        )
    finally:
        # the files as found, the daemons on them, IPv6 off again
        for node in nodes:
            st.dexec(node, "sh", "-c", f"cat > {st.KEA6_CONF}", input=originals[node], check=False)
            st.dexec(node, "/usr/local/bin/keactl6", "restart", check=False)
        for node in nodes:
            _s35_up(node)
        _s34_switch(False)


# ── 42. a kea-dhcp6 that will not start on what a save wrote is rolled back on every host (Q282, row C4, the file path) ──

# pass/q282/s1/FACTS.md C1: a daemon with this block starts with updates off, and does NOT start once updates are on (its D2 client cannot open the address)
S42_POISON = {"enable-updates": False, "sender-ip": "192.0.2.77"}
S42_REFUSAL_WORDS = "Cannot assign requested address"  # the daemon's own sentence for it (FACTS C1)

S42_NOTES = """
from jen.services import kea_changeset as cs

with app.app_context():
    found = cs.attention() or {}
    emit({"incidents": [{"status": i.get("status"), "service": i.get("service")} for i in found.get("incidents", [])]})
"""

S42_DISMISS = """
from jen.services import kea_changeset as cs

with app.app_context():
    emit({"dismissed": cs.dismiss_rollback_notes()})
"""

S42_AUDIT = """
from jen.models import db

with app.app_context():
    with db.jen_db() as c, c.cursor() as cur:
        cur.execute("SELECT COALESCE(MAX(id), 0) AS m FROM audit_log")
        top = cur.fetchone()["m"]
        cur.execute("SELECT action, entity FROM audit_log WHERE id > %s AND action = 'CONFIG_ROLLED_BACK' ORDER BY id", (AFTER,))
        rows = cur.fetchall()
    emit({"top": top, "rows": rows})
"""


def _s42_audit(after):
    """`{"top": the newest audit row's id, "rows": the CONFIG_ROLLED_BACK rows newer than `after`}`."""
    out, proc = st.jen_py(f"AFTER = {after!r}\n" + S42_AUDIT, check=False)
    assert out, f"the audit log was not read:\n{proc.stdout[-800:]}\n{proc.stderr[-800:]}"
    return out[0]


def _s42_block(document):
    """The two `dhcp-ddns` keys of a kea-dhcp6 document that the scenario cares about, or None when it has no such block."""
    block = (document.get("Dhcp6") or {}).get("dhcp-ddns")
    return {k: block.get(k) for k in ("enable-updates", "sender-ip")} if isinstance(block, dict) else None


def _s42_in_daemon(node):
    """The RUNNING kea-dhcp6 of that node, by its own `config-get`: its `dhcp-ddns` keys (the daemon always holds the block, with Kea's defaults), or "unanswered". Only those two keys are kept."""
    reply = st.kea_command(node.replace("sys-", ""), "config-get", st.KEA6_PORT)
    if not reply or reply.get("result") != 0:
        return "unanswered"
    return _s42_block(reply["arguments"])


def _s42_file(node):
    return json.loads(st.dexec(node, "cat", st.KEA6_CONF).stdout)


def _s42_log_words(node):
    """How many lines of the daemon's own stdout and log on that node carry its words for the refusal (a note for the job summary, never an assertion)."""
    p = st.sh(
        node,
        f"cat /var/log/kea/kea-dhcp6.stdout /var/log/kea/kea-dhcp6.log 2>/dev/null | grep -c '{S42_REFUSAL_WORDS}' || true",
        check=False,
    )
    try:
        return int((p.stdout or "0").strip() or 0)
    except ValueError:
        return 0


def test_42_turning_ddns_updates_on_over_a_host_whose_kea_dhcp6_will_not_start_on_it_is_rolled_back_on_every_host_and_the_page_names_the_server(
    stack, record_property
):
    """INVARIANT (Q282, row C4, the file path): kea-b's kea-dhcp6 file holds a `dhcp-ddns` block with `enable-updates` false and a `sender-ip` (192.0.2.77) that is no address of that host, and its daemon
    runs on it. A save of the IPv6 DDNS Naming form with `enable-updates` on passes `kea-dhcp6 -t` on both hosts (a foreign `sender-ip` is not a thing `-t` or a page can see: FACTS C1) and is written to both
    files; kea-a's kea-dhcp6 restarts on it and runs; kea-b's does not start (its D2 client cannot open the address), so the change set reports the failure and puts the PREVIOUS file back on EVERY host and
    restarts both: afterward (a) the page's flashes say `kea-b` did not restart on the new config, never that kea-a did not, and that the change was not applied; (b) both files are what they were before the
    save, parsed (kea-a's untouched, kea-b's still holding the foreign `sender-ip` with updates off); (c) both daemons run and answer, kea-b's own `config-get` showing the foreign address and updates off, kea-a's
    updates off; (d) the Servers page's incident note holds a rolled_back incident of service dhcp6 and the audit log holds one CONFIG_ROLLED_BACK row for dhcp6.
    STAND-INS: there is no systemd in a container: `compose/kea-node/systemctl` answers the helper's `restart` of a kea-dhcp6 unit with `keactl6 restart`, whose `start` fails when the daemon has died within
    about three seconds, which is the one way this stack's restart can say "did not start" (a real unit says it through its own start limit and the hold checks); the foreign address is put into kea-b's file by
    the scenario, by hand, with a restart so the daemon runs it. The daemons, `kea-dhcp6 -t`, the helper, SSH, the change set and the page are real. Both files are put back as found, the incident note
    cleared of what this scenario put there, and IPv6 turned off again afterward. NOT CHECKED BEFORE THE FIRST RUN: that kea-dhcp6 exits at once on this address in a container (the job summary's note
    says whether its own words are in the logs of kea-b)."""
    web = st.Web().login()
    nodes = (st.KEA_A, st.KEA_B)
    originals = {node: st.dexec(node, "cat", st.KEA6_CONF).stdout for node in nodes}
    for node in nodes:
        _s35_up(node)
    naming_page = "/ddns?tab=naming&family=v6"
    try:
        # the scenario's own setup: the foreign address in kea-b's file, with updates off, and kea-b's daemon restarted on it
        poisoned = json.loads(originals[st.KEA_B])
        poisoned["Dhcp6"]["dhcp-ddns"] = dict(S42_POISON)
        st.dexec(st.KEA_B, "sh", "-c", f"cat > {st.KEA6_CONF}", input=json.dumps(poisoned, indent=2))
        restarted = st.dexec(st.KEA_B, "/usr/local/bin/keactl6", "restart", check=False)
        assert restarted.returncode == 0, (
            f"the scenario's setup: kea-dhcp6 on kea-b starts with updates OFF and a foreign sender-ip (FACTS C1): {restarted.stderr[-600:]}"
        )
        _s35_up(st.KEA_B)
        assert _s42_in_daemon(st.KEA_B) == S42_POISON, (
            f"the premise: kea-b's daemon runs the foreign sender-ip with updates off: {_s42_in_daemon(st.KEA_B)}"
        )
        premise_a = _s42_in_daemon(st.KEA_A)
        assert isinstance(premise_a, dict) and premise_a["enable-updates"] is False, (
            f"the premise: kea-a's daemon sends no updates: {premise_a}"
        )
        _s34_switch(True)
        st.wait_for(
            lambda: web.get(naming_page, allow_redirects=False).status_code == 200,
            timeout=90,
            interval=3,
            what="Jen's IPv6 gate open",
        )
        before_files = {node: _s42_file(node) for node in nodes}
        marker = _s42_audit(10**12)["top"]

        # updates on, from the page, with the address the page opened with posted back
        form = web.get(naming_page)
        opened = re.search(r'name="opened-server-ip"\s+value="([^"]*)"', form.text)
        assert opened, "the Naming form carries `opened-server-ip`"
        r = web.post(
            "/ddns/naming/save",
            data={
                "family": "v6",
                "enable-updates": "1",
                "server-ip": opened.group(1),
                "opened-server-ip": opened.group(1),
                "server-port": "",
                "ncr-protocol": "UDP",
                "ncr-format": "JSON",
                "ddns-replace-client-name": "never",
                "ddns-generated-prefix": "",
                "ddns-qualifying-suffix": "",
                "ddns-conflict-resolution-mode": "check-with-dhcid",
                "hostname-char-set": "",
                "hostname-char-replacement": "x",
            },
            page=naming_page,
        )
        text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", r.text))
        assert "kea-b: Kea did NOT restart on the new config" in text, (
            f"INVARIANT: the page says which server refused: {text[:1200]}"
        )
        assert "kea-a: Kea did NOT restart" not in text, (
            f"INVARIANT: and never names kea-a, whose daemon runs: {text[:1200]}"
        )
        assert "the change was NOT applied" in text and "kea-a, kea-b are on the previous config" in text, (
            f"INVARIANT: both servers are said to be back on the previous config: {text[:1200]}"
        )

        # both daemons run again, on what they ran before
        def back():
            return (
                all(_s35_running(node) and isinstance(_s42_in_daemon(node), dict) for node in nodes)
                and _s42_in_daemon(st.KEA_B) == S42_POISON
            )

        st.wait_for(back, timeout=90, interval=3, what="both kea-dhcp6 daemons running again on the previous files")
        assert _s42_in_daemon(st.KEA_A)["enable-updates"] is False, "INVARIANT: kea-a's daemon sends no updates again"
        for node in nodes:
            assert _s42_file(node) == before_files[node], (
                f"INVARIANT: the previous file is back on {node} (parsed): "
                f"{_s42_block(_s42_file(node))} now, {_s42_block(before_files[node])} before"
            )
        assert _s42_block(_s42_file(st.KEA_B)) == S42_POISON, (
            "INVARIANT: kea-b's file still holds the foreign sender-ip with updates off"
        )
        out, proc = st.jen_py(S42_NOTES, check=False)
        incidents = (emitted(out) or {}).get("incidents") or []
        assert [i for i in incidents if i["status"] == "rolled_back" and i["service"] == "dhcp6"], (
            f"INVARIANT: the Servers page's note holds a rolled_back incident of dhcp6: {incidents} {proc.stderr[-300:]}"
        )
        rows = _s42_audit(marker)["rows"]
        assert [(x["action"], x["entity"]) for x in rows] == [("CONFIG_ROLLED_BACK", "dhcp6")], (
            f"INVARIANT: one audit row says the change was rolled back, for dhcp6: {rows}"
        )
        record_property(
            "note",
            f"the daemon's own refusal words are on {_s42_log_words(st.KEA_B)} line(s) of kea-b's kea-dhcp6 output and {_s42_log_words(st.KEA_A)} of kea-a's",
        )
    finally:
        # both files as found, the daemons on them, the note this scenario put in the Servers banner dismissed, IPv6 off again
        for node in nodes:
            st.dexec(node, "sh", "-c", f"cat > {st.KEA6_CONF}", input=originals[node], check=False)
            st.dexec(node, "/usr/local/bin/keactl6", "restart", check=False)
        for node in nodes:
            _s35_up(node)
        st.jen_py(S42_DISMISS, check=False)
        _s34_switch(False)

"""
tests/system/test_boundaries.py
────────────────────────────────
Q84 — ten places Jen touches something it does not own, each broken on
purpose against real processes (see conftest.py / compose/). Every test
names the invariant it defends in its first docstring line and again in
its assert messages, so a red row in the job summary reads as a sentence.

Scenarios stand things in only where the real thing cannot exist in a
container (systemd, GitHub); each such stand-in is named in the test.
"""

import contextlib
import json
import re
import time
from html import unescape as _unescape

import pytest

from tests.system import s43_alerts
from tests.system import stack as st

pytestmark = pytest.mark.system


def known_bug(reason):
    """xfail(strict): the scenario fails today because Jen really has the bug it
    names. It shows as `known bug` in the summary, and turns red the day the bug
    is fixed and this marker is stale."""
    return pytest.mark.xfail(strict=True, reason="KNOWN BUG: " + reason)


def emitted(out):
    return out[0] if out else None


def result_of(stdout):
    return next((json.loads(line[3:]) for line in stdout.splitlines() if line.startswith("@@ ")), None)


# ── 0. the harness itself ─────────────────────────────────────────────────────


def test_00_stack_is_up(stack):
    """The stack the scenarios stand on: Jen answers, both Kea hosts answer, and Jen
    reaches each one's helper over SSH."""
    assert st.jen_healthy()
    assert st.kea_answers("kea-a") and st.kea_answers("kea-b")
    out, _p = st.jen_py(
        """
from jen.services import kea_host
with app.app_context():
    emit([{"server": s["name"], **kea_host.check_helper(s)} for s in extensions.KEA_SERVERS])
"""
    )
    rows = emitted(out)
    assert [r["server"] for r in rows] == ["kea-a", "kea-b"], rows
    for r in rows:
        assert r.get("ok") and r.get("version"), f"the helper is not answering on {r['server']}: {r}"

    # v5.67.0-beta.6 (Q118) — the mirror of the install CI job's own new
    # assertion: this stack IS a container, so
    # jen.services.runtime.deployment() must say so, and every page whose
    # content depends on it must show the Docker wording, not the
    # systemd-only Update/Restart controls. Q114's rendered-unit JEN_ROOT
    # never applies here at all (no systemd unit exists in this container),
    # so this scenario could never have caught the bug the install job's
    # own new leg exists for — it proves the other half still works,
    # deliberately, the two together covering both answers.
    out, _p = st.jen_py(
        """
from jen.services import runtime
with app.app_context():
    emit({"deployment": runtime.deployment()})
"""
    )
    assert emitted(out)["deployment"] == "docker", "INVARIANT: this stack is a container, not systemd"

    web = st.Web().login()
    system_page = web.get("/settings/system").text
    assert "container image's job" in system_page, "INVARIANT: Docker wording shown for updates"
    assert "Update Now" not in system_page, "INVARIANT: no systemd Update control in a container"
    assert "Restart the container to restart Jen" in system_page, "INVARIANT: Docker wording shown for restart"
    assert 'data-confirm="Restart Jen now?"' not in system_page, "INVARIANT: no systemd Restart control in a container"

    plugins_page = web.get("/settings/plugins").text
    assert "Installed plugins live in" in plugins_page, "INVARIANT: Docker wording shown for plugin installs"
    assert "root-privileged service" not in plugins_page, "INVARIANT: no root-managed plugin wording in a container"


# ── 1. restore.py, MariaDB dies mid-import ────────────────────────────────────

RESTORE_SCRIPT = """
import gzip, hashlib, shutil
from pathlib import Path
from jen import JEN_VERSION
from jen.models import db as _db
from jen.models.migrations import MIGRATIONS
from jen.services import dbexport, recovery
from jen.tools import restore

def setting(v):
    with _db.jen_db() as c, c.cursor() as cur:
        cur.execute("INSERT INTO settings (setting_key, setting_value) VALUES ('sys_marker', %s) "
                    "ON DUPLICATE KEY UPDATE setting_value=VALUES(setting_value)", (v,))
        c.commit()

live_cfg = Path("/etc/jen/jen.config").read_bytes()
setting("bundle")
export, _n = dbexport.export_jen()
manifest = {"jen_version": JEN_VERSION, "schema_version": MIGRATIONS[-1][0], "kea_versions": {}, "plugins": []}
blob = recovery.build({
    "manifest.json": json.dumps(manifest).encode(),
    "jen.config": live_cfg + b"\\n# written-by-the-bundle\\n",
    "jen_db.json.gz": gzip.compress(export),
    "content/icons/sys-bundle.png": b"from-the-bundle",
}, "correct-horse-battery")
Path("/tmp/s1.bundle").write_bytes(blob)

# live state the restore will overwrite, and that a rollback must bring back
setting("live")
Path("/var/lib/jen/icons").mkdir(parents=True, exist_ok=True)
Path("/var/lib/jen/icons/sys-live.bin").write_bytes(b"live-content")

state = {"imports": 0, "calls": 0, "fired": False}
real_import, real_exists = dbexport.import_jen, dbexport._table_exists

def import_wrapper(*a, **k):
    state["imports"] += 1
    state["calls"] = 0
    return real_import(*a, **k)

def exists_wrapper(conn, tbl):
    if state["imports"] == 1 and not state["fired"]:
        state["calls"] += 1
        if state["calls"] == 2:  # the FIRST table has been replaced; the second is next
            state["fired"] = True
            Path("/tmp/s1-at-table-2").write_text(tbl)
            for _ in range(600):
                if Path("/tmp/s1-proceed").exists():
                    break
                time.sleep(0.5)
    return real_exists(conn, tbl)

dbexport.import_jen, dbexport._table_exists = import_wrapper, exists_wrapper
rc = restore.run("/tmp/s1.bundle", "correct-horse-battery", no_stop=True)
emit({"rc": rc, "fired": state["fired"], "live_cfg_sha": hashlib.sha256(live_cfg).hexdigest()})
"""


def test_01_restore_rolls_back_when_mariadb_dies_mid_import(stack):
    """restore.py: MariaDB dying after the first table is replaced leaves Jen exactly as
    it was — rows, files, config — and Jen healthy."""
    st.sh(st.JEN, "rm -f /tmp/s1-*", check=False)
    proc = st.jen_py_bg(RESTORE_SCRIPT)
    try:
        st.sentinel_wait(st.JEN, "/tmp/s1-at-table-2", timeout=120)
        # the database restarts under the import (a crash + supervisor restart, or a failover)
        st.run(["docker", "kill", st.MARIADB])
        st.run(["docker", "start", st.MARIADB])
        st.wait_for(
            lambda: (
                st.dexec(st.MARIADB, "healthcheck.sh", "--connect", "--innodb_initialized", check=False).returncode == 0
            ),
            timeout=90,
            what="MariaDB back up",
        )
        st.sh(st.JEN, "touch /tmp/s1-proceed")
        stdout, stderr = proc.communicate(timeout=180)
    finally:
        if proc.poll() is None:
            proc.kill()
    result = result_of(stdout)
    assert result is not None, f"the restore process printed no result:\n{stdout[-1500:]}\n{stderr[-1500:]}"

    assert result["fired"], "the fault was never injected — the scenario proved nothing"
    assert result["rc"] == 1, (
        "INVARIANT: a restore that fails mid-import rolls back cleanly (exit 1, not 2 'ROLLBACK FAILED')\n"
        f"{stdout[-1500:]}\n{stderr[-1500:]}"
    )

    out, _p = st.jen_py(
        """
import hashlib
from pathlib import Path
from jen.models import db as _db
with _db.jen_db() as c, c.cursor() as cur:
    cur.execute("SELECT setting_value AS v FROM settings WHERE setting_key='sys_marker'")
    row = cur.fetchone()
emit({
    "marker": row["v"] if row else None,
    "cfg_sha": hashlib.sha256(Path("/etc/jen/jen.config").read_bytes()).hexdigest(),
    "live_file": Path("/var/lib/jen/icons/sys-live.bin").exists(),
    "bundle_file": Path("/var/lib/jen/icons/sys-bundle.png").exists(),
})
"""
    )
    after = emitted(out)
    assert after["marker"] == "live", f"INVARIANT: the database is back to its pre-restore rows, got {after}"
    assert after["cfg_sha"] == result["live_cfg_sha"], f"INVARIANT: jen.config is byte-identical to before, got {after}"
    assert after["live_file"] and not after["bundle_file"], (
        f"INVARIANT: content files are back as they were, got {after}"
    )

    st.sh(st.JEN, "rm -f /var/lib/jen/icons/sys-live.bin /tmp/s1.bundle", check=False)
    st.wait_jen_healthy(timeout=90)
    web = st.Web().login()
    r = web.get("/health-center/data")
    assert r.status_code == 200, "INVARIANT: Jen is healthy after the failed restore"
    checks = {c["id"]: c for c in r.json()["checks"]}
    assert checks["db_jen"]["status"] == "ok", f"INVARIANT: Jen reaches its database again: {checks['db_jen']}"


# ── 2. kea_changeset: B unreachable after preflight ───────────────────────────

CHANGESET_PRELUDE = """
import copy
from jen.services import kea_changeset as cs, kea_host

def mutate(cfg):
    c = copy.deepcopy(cfg)
    c["Dhcp4"]["valid-lifetime"] = 7200
    return c, "ok"
"""

CHANGESET_B_DIES = (
    CHANGESET_PRELUDE
    + """
real, seen = kea_host.test_config, []

def hooked(server, service, cfg, **kw):
    r = real(server, service, cfg, **kw)
    seen.append(server["name"])
    if len(seen) == 2:  # every target has now passed preflight
        open("/tmp/s2-preflighted", "w").close()
        for _ in range(240):
            if os.path.exists("/tmp/s2-proceed"):
                break
            time.sleep(0.5)
    return r

kea_host.test_config = hooked
try:
    res = cs.apply_change("dhcp4", mutate, "system-test edit")
    emit({"status": res.status, "lines": [l[1] for l in res.lines]})
except Exception as e:
    emit({"raised": type(e).__name__ + ": " + str(e)[:300]})
"""
)


def test_02_changeset_reverts_the_first_server_when_the_second_dies(stack):
    """kea_changeset: server A committed, then B's sshd dies after preflight -> A is reverted
    and both configs are byte-identical to what they were."""
    st.sh(st.JEN, "rm -f /tmp/s2-*", check=False)
    proc = st.jen_py_bg(CHANGESET_B_DIES)
    try:
        st.sentinel_wait(st.JEN, "/tmp/s2-preflighted", timeout=120)
        st.sshd_stop(st.KEA_B)
        st.sh(st.JEN, "touch /tmp/s2-proceed")
        stdout, stderr = proc.communicate(timeout=180)
    finally:
        if proc.poll() is None:
            proc.kill()
    result = result_of(stdout)
    assert result is not None, f"no result from the change set:\n{stdout[-1500:]}\n{stderr[-1500:]}"

    a, b = st.kea_conf_bytes(st.KEA_A), st.kea_conf_bytes(st.KEA_B)
    assert a == st.BASELINE[st.KEA_A] and b == st.BASELINE[st.KEA_B], (
        "INVARIANT: after a change set that could not finish, both servers hold the config they had before "
        f"(kea-a changed: {a != st.BASELINE[st.KEA_A]}, kea-b changed: {b != st.BASELINE[st.KEA_B]}); "
        f"apply_change said: {result}"
    )
    assert "raised" not in result, f"INVARIANT: apply_change never raises (its docstring): {result}"
    assert result["status"] in ("aborted", "rollback_failed"), result


# ── 3. the restart fails after a validated config was written ────────────────

CHANGESET_RESTART_FAILS = (
    CHANGESET_PRELUDE
    + """
real_action = kea_host.service_action

def hooked(server, service, action, *a, **k):
    if action == "restart" and not os.path.exists("/tmp/s3-proceed"):
        open("/tmp/s3-before-restart", "w").close()
        for _ in range(240):
            if os.path.exists("/tmp/s3-proceed"):
                break
            time.sleep(0.5)
    return real_action(server, service, action, *a, **k)

kea_host.service_action = hooked
try:
    only_a = [s for s in extensions.KEA_SERVERS if s["name"] == "kea-a"]
    res = cs.apply_change("dhcp4", mutate, "system-test edit", servers=only_a)
    emit({"status": res.status, "lines": [l[1] for l in res.lines]})
except Exception as e:
    emit({"raised": type(e).__name__ + ": " + str(e)[:300]})
"""
)


def test_03_a_failed_restart_leaves_the_previous_config_live(stack):
    """kea_changeset: a validated config whose restart fails (the daemon exits at start) is rolled
    back — the previous config is what is on disk."""
    st.sh(st.JEN, "rm -f /tmp/s3-*", check=False)
    proc = st.jen_py_bg(CHANGESET_RESTART_FAILS)
    try:
        st.sentinel_wait(st.JEN, "/tmp/s3-before-restart", timeout=120)
        # config-test has passed and the file is written; now the daemon cannot start ONCE: the wrapper
        # puts the real binary back (renaming over itself) and exits 1, so the rollback's second
        # restart runs the real daemon on the previous config
        wrapper = """#!/bin/sh
mv -f "$0.real" "$0"
exit 1
"""
        st.dexec(
            st.KEA_A,
            "sh",
            "-c",
            'b="$(command -v kea-dhcp4)"; mv "$b" "$b.real" && cat > "$b" && chmod 755 "$b" && chown root:root "$b"',
            input=wrapper,
        )
        st.sh(st.JEN, "touch /tmp/s3-proceed")
        stdout, stderr = proc.communicate(timeout=180)
    finally:
        if proc.poll() is None:
            proc.kill()
    result = result_of(stdout)
    assert result is not None, f"no result from the change set:\n{stdout[-1500:]}\n{stderr[-1500:]}"

    on_disk = st.kea_conf_bytes(st.KEA_A)
    assert on_disk == st.BASELINE[st.KEA_A], (
        "INVARIANT: when the restart of a newly written config fails, the previous config is the one on disk "
        f"(apply_change said: {result})"
    )
    assert result.get("status") == "rolled_back", f"INVARIANT: the outcome is reported as rolled_back: {result}"
    st.wait_for(lambda: st.kea_answers("kea-a"), timeout=30, what="kea-a answering on the previous config")


# ── 4. DNS reconcile against a resolver that goes silent ────────────────────

RECONCILE_SCRIPT = """
import threading
from jen.routes import ddns
from jen.services import dns_reconcile as dr

rows = [{"name": f"host{n}.sys.test", "ip": f"10.77.0.{n}", "source": "reservation"} for n in range(1, 31)]

def run():
    t0 = time.monotonic()
    res = dr.reconcile(rows, ddns._run_verify, suffix="")
    return res, time.monotonic() - t0

def pool_threads():
    return sum(1 for t in threading.enumerate() if t.name.startswith("dns-reconcile"))

res1, el1 = run()
n1 = pool_threads()
res2, el2 = run()
n2 = pool_threads()
emit({
    "rows": len(res1), "seconds": [round(el1, 1), round(el2, 1)], "threads": [n1, n2],
    "verdicts": sorted({r["verdict"] for r in res1}),
    "lookup_failed": sum(1 for r in res1 if r["verdict"] == "lookup-failed"),
    "ok": sum(1 for r in res1 if r["verdict"] == "ok"),
    "budget": dr.TOTAL_BUDGET_SECONDS, "pool": dr.POOL_WORKERS,
})
"""


def test_04_reconcile_returns_inside_its_budget_when_the_resolver_stalls(stack):
    """dns_reconcile: a resolver that goes silent after 20 answers cannot hold the run past its
    budget; unanswered rows read `lookup-failed`; the pool does not grow."""
    dns_ip = st.container_ip(st.DNS)
    hosts = [
        f"{st.container_ip(cont)} {name} # sys-test"
        for name, cont in (("mariadb", st.MARIADB), ("kea-a", st.KEA_A), ("kea-b", st.KEA_B))
    ]
    # names Jen needs keep resolving from /etc/hosts while the resolver is the fault injector
    st.dexec(
        st.JEN,
        "sh",
        "-c",
        "".join(f"echo '{h}' >> /etc/hosts; " for h in hosts) + f"echo 'nameserver {dns_ip}' > /etc/resolv.conf",
        user="root",
    )
    st.sh(st.DNS, "echo 20 > /ctl/limit; touch /ctl/reset")
    out, _p = st.jen_py(RECONCILE_SCRIPT, timeout=120)
    r = emitted(out)
    budget = r["budget"]
    assert all(s <= budget + 3 for s in r["seconds"]), (
        f"INVARIANT: a stalled resolver cannot hold a reconciliation past its {budget}s budget: {r}"
    )
    assert r["rows"] == 30, r
    assert set(r["verdicts"]) <= {"ok", "lookup-failed"}, (
        f"INVARIANT: rows the resolver never answered read lookup-failed, not a false mismatch: {r}"
    )
    assert r["lookup_failed"] >= 15, f"the resolver did stall: {r}"
    assert r["threads"][0] == r["threads"][1] <= r["pool"], (
        f"INVARIANT: repeated runs against a wedged resolver do not add threads: {r}"
    )


# ── 5. Trace while the log rotates ───────────────────────────────────────────

MAC = "aa:bb:cc:dd:ee:ff"


def test_05_trace_survives_the_log_rotating_under_it(stack):
    """Trace: the Kea log rotating while it is being tailed yields a bounded answer — a result or
    a plain 'not found' — never an exception or a hang."""
    st.dexec(
        st.KEA_A,
        "python3",
        "-",
        input=(
            f"line = 'INFO  [kea-dhcp4.packets/1.1] DHCP4_PACKET_RECEIVED hwaddr=[hwtype=1 {MAC}] '\n"
            f"with open('{st.KEA_LOG}', 'w') as f:\n"
            "    for i in range(220000):\n"
            "        f.write('2026-09-24 10:00:%02d.000 ' % (i % 60) + line + 'x' * 40 + '\\n')\n"
        ),
    )
    rotator = st.dexec_bg(
        st.KEA_A,
        "sh",
        "-c",
        f"i=0; while [ $i -lt 150 ]; do mv {st.KEA_LOG} {st.KEA_LOG}.1; cp {st.KEA_LOG}.1 {st.KEA_LOG}; i=$((i+1)); done",
    )
    try:
        web = st.Web().login()
        seen = []
        for _ in range(12):
            t0 = time.monotonic()
            r = web.get(f"/tools/trace?mac={MAC}&server=1")
            seen.append((r.status_code, round(time.monotonic() - t0, 1), "Traceback" in r.text))
        out, _p = st.jen_py(
            """
from jen.services import kea_host
res = []
with app.app_context():
    s = extensions.KEA_SERVERS[0]
    for _ in range(40):
        try:
            r = kea_host.tail_log(s, extensions.DHCP4_LOG, 1000, timeout=15, helper_only=True)
            res.append([r.get("code"), len(r.get("lines", []))])
        except Exception as e:
            res.append(["RAISED", type(e).__name__ + ": " + str(e)[:200]])
emit(res)
"""
        )
        direct = emitted(out)
    finally:
        rotator.wait(timeout=120)
    assert all(code == 200 and not tb for code, _t, tb in seen), (
        f"INVARIANT: the Trace page answers (200, no traceback) while the log rotates: {seen}"
    )
    assert max(t for _c, t, _tb in seen) < 25, f"INVARIANT: a rotating log cannot hang a request: {seen}"
    assert all(code in ("ok", "missing", "error") for code, _n in direct), (
        f"INVARIANT: tail_log never raises when the file is rotated under it: {direct}"
    )
    assert all(n <= 1000 for _c, n in direct), f"INVARIANT: the result stays bounded (<=1000 lines): {direct}"


# ── 6. the updater killed between extract and switch ─────────────────────────

DRIVER = "/repo/tests/system/updater_driver.py"


def test_06_updater_killed_mid_update_leaves_the_previous_release_serving(stack, record_property):
    """jen-update-root.py SIGKILLed after extract and before the `current` switch: the previous
    release still serves, a retry completes, and the crashed staging dir does not outlive a prune."""
    st.dexec(st.UPDATER, "python3", DRIVER, "layout")
    st.dexec(st.UPDATER, "rm", "-f", "/tmp/sys-updater.sentinel")
    proc = st.dexec_bg(st.UPDATER, "python3", DRIVER, "update", "--hang-after-extract")
    try:
        try:
            st.sentinel_wait(st.UPDATER, "/tmp/sys-updater.sentinel", timeout=90)
        except AssertionError:
            proc.kill()
            out, err = proc.communicate()
            raise AssertionError(
                f"the updater never reached the extract-done point:\n{out[-2500:]}\n{err[-2500:]}"
            ) from None
        pid = st.dexec(st.UPDATER, "cat", "/tmp/sys-updater.sentinel").stdout.strip()
        st.dexec(st.UPDATER, "kill", "-9", pid)
        proc.communicate(timeout=60)
    finally:
        if proc.poll() is None:
            proc.kill()

    current = st.dexec(st.UPDATER, "readlink", "/opt/jen/current").stdout.strip()
    assert current == "releases/5.0.0", f"INVARIANT: `current` still points at the release that was serving: {current}"
    served = st.dexec(
        st.UPDATER,
        "python3",
        "-c",
        "import sys; sys.path.insert(0, '/opt/jen/current/app'); import jen; print(jen.JEN_VERSION)",
    ).stdout.strip()
    assert served == "5.0.0", f"INVARIANT: the previous release still loads and reports its own version: {served}"
    leftover = st.sh(st.UPDATER, "ls -d /opt/jen/releases/*.staging-*").stdout.split()
    assert leftover, "the kill did not land mid-update (no staging dir) — the scenario proved nothing"

    # a retry completes on top of the crashed attempt
    retry = st.dexec(st.UPDATER, "python3", DRIVER, "update")
    result = result_of(retry.stdout)
    assert result and result["rc"] == 0 and result["current"] == "releases/5.0.1", (
        f"INVARIANT: the next update run completes despite the crashed attempt: {retry.stdout[-1500:]}"
    )

    # the crashed attempt's half-built staging dir must not outlive the next runs. Whatever the retry
    # already pruned is fine; anything left is aged past the one-day rule and pruned (a FRESH staging dir
    # is kept on purpose: a concurrent updater's must never be deleted from under it)
    listing = st.sh(st.UPDATER, "ls -la --time-style=full-iso /opt/jen/releases").stdout
    left_after_retry = st.sh(st.UPDATER, "ls -d /opt/jen/releases/*.staging-* 2>/dev/null || true").stdout.split()
    record_property("note", f"staging dirs left after the retry run: {left_after_retry or 'none'}")
    st.sh(
        st.UPDATER, 'for d in /opt/jen/releases/*.staging-*; do [ -d "$d" ] && touch -d \'2 days ago\' "$d"; done; true'
    )
    pruned = st.dexec(st.UPDATER, "python3", DRIVER, "prune")
    after = result_of(pruned.stdout)
    assert after and not any(".staging-" in n for n in after["releases"]), (
        "INVARIANT: no half-extracted staging dir survives the next prune once stale: "
        + f"{after}"
        + "\n"
        + f"left after the retry: {left_after_retry}"
        + "\n"
        + listing
        + "\n"
        + "retry output:"
        + "\n"
        + retry.stdout[-1800:]
    )


# ── 7. the recovery bundle over its size cap ────────────────────────────────

PASSPHRASE = "correct-horse-battery"


def test_07_recovery_bundle_over_the_cap_is_refused_cleanly(stack):
    """Recovery bundle: with a 50 MB /tmp, a bundle that would exceed the size cap is refused with the
    cap message and leaves no partial file behind."""
    df = st.dexec(st.JEN, "df", "-k", "/tmp").stdout.splitlines()[-1].split()
    assert int(df[1]) <= 52000, f"the harness's /tmp is not the small tmpfs the scenario is about: {df}"

    web = st.Web().login()
    form = {"passphrase": PASSPHRASE, "passphrase_confirm": PASSPHRASE}
    ok = web.post("/settings/databases/recovery-bundle", form, page="/settings/databases")
    assert ok.status_code == 200 and "attachment" in ok.headers.get("Content-Disposition", ""), (
        f"control: a normal recovery bundle downloads on this stack ({ok.status_code})"
    )
    assert ok.content.startswith(b"JENREC2"), "control: the download is a recovery bundle"

    try:
        st.dexec(
            st.JEN,
            "sh",
            "-c",
            "mkdir -p /var/lib/jen/icons && truncate -s 2200M /var/lib/jen/icons/sys-big.bin",
            user="www-data",
        )
        r = web.post("/settings/databases/recovery-bundle", form, page="/settings/databases", timeout=300)
    finally:
        st.sh(st.JEN, "rm -f /var/lib/jen/icons/sys-big.bin", user="www-data", check=False)
    assert r.status_code == 200 and "attachment" not in r.headers.get("Content-Disposition", ""), (
        f"INVARIANT: an over-cap bundle is refused, not streamed ({r.status_code})"
    )
    assert re.search(r"size cap", r.text), "INVARIANT: the refusal names the size cap"
    left = st.sh(st.JEN, "ls /tmp /var/lib/jen/tmp 2>/dev/null | grep -c 'tar.enc' || true").stdout.strip()
    assert left == "0", f"INVARIANT: a refused bundle leaves no partial file behind ({left} found)"
    assert st.jen_healthy(), "INVARIANT: Jen is still serving after the refusal"


# ── 8. HA maintenance with the partner unreachable ───────────────────────────


def test_08_ha_handover_with_the_partner_unreachable_reports_and_does_not_advance(stack):
    """HA maintenance stepper: kea-b unreachable at the handover step is reported to the operator and
    the flow stays where it was — nothing is sent to the wrong server, no step is skipped."""
    ips = {"kea-a": st.container_ip(st.KEA_A), "kea-b": st.container_ip(st.KEA_B)}
    for node, name in ((st.KEA_A, "kea-a"), (st.KEA_B, "kea-b")):
        st.dexec(node, "sh", "-c", f"cat > {st.KEA_CONF}", input=json.dumps(st.ha_kea_config(name, ips), indent=2))
    hooks = st.sh(
        st.KEA_A, "ls /usr/lib/kea/hooks; kea-dhcp4 -t /etc/kea/kea-dhcp4.conf 2>&1 | tail -n 12", check=False
    )
    for node in (st.KEA_A, st.KEA_B):
        r = st.dexec(node, "/usr/local/bin/keactl", "restart", check=False)
        if r.returncode != 0:
            why = st.sh(node, "grep -E 'ERROR|HA_|HOOKS' /var/log/kea/kea-dhcp4.log | tail -n 20", check=False).stdout
            raise AssertionError(
                f"the HA-configured daemon did not start on {node}:\n{r.stderr}\n{why}\n{hooks.stdout}"
            )
    st.wait_for(
        lambda: st.kea_answers("kea-a") and st.kea_answers("kea-b"), timeout=60, what="HA-configured daemons answering"
    )
    with contextlib.suppress(AssertionError):  # the flow's own preflight reports whatever state they are in
        st.wait_for(
            lambda: st.ha_state("kea-a") == "hot-standby" and st.ha_state("kea-b") == "hot-standby",
            timeout=90,
            what="the HA pair to settle",
        )

    web = st.Web().login()
    web.post("/servers/ha/maintenance/begin", {"down": "1"}, page="/servers/ha/maintenance")
    before = web.get("/servers/ha/maintenance/status").json()
    assert before.get("active") and before["step"] == "preflight", f"the flow did not start: {before}"

    st.dexec(st.KEA_B, "/usr/local/bin/keactl", "stop")  # the partner goes unreachable at step 2
    st.wait_for(lambda: not st.kea_answers("kea-b"), timeout=20, what="kea-b's daemon stopped")
    r = web.post("/servers/ha/maintenance/handover", page="/servers/ha/maintenance")
    assert "refused ha-maintenance-start" in r.text, (
        "INVARIANT: the operator is told the handover was refused when the partner is unreachable "
        f"(page said: {re.sub(r'<[^>]+>', ' ', r.text)[:600]!r})"
    )
    after = web.get("/servers/ha/maintenance/status").json()
    assert after["step"] == "preflight", f"INVARIANT: the stepper does not advance past a failed handover: {after}"
    web.post("/servers/ha/maintenance/finish", page="/servers/ha/maintenance")


# ── 9. Health Center with one Control Agent answering 500 ───────────────────


def test_09_health_center_renders_with_one_control_agent_failing(stack):
    """Health Center: one server's Control Agent answering HTTP 500 yields one FAIL row about it, and the
    page still renders every other check."""
    cfg_path = st.WORK / "jen-etc" / "jen.config"

    def checks():
        r = st.Web().login().get("/health-center/data")
        assert r.status_code == 200, f"the Health Center answered {r.status_code}"
        return {c["id"]: c for c in r.json()["checks"]}

    baseline = checks()
    base_fail = {i for i, c in baseline.items() if c["status"] == "fail"}
    try:
        cfg_path.write_text(st.jen_config(server2_url="http://broken-ca:8500/"), encoding="utf-8")
        st.run(["docker", "restart", st.JEN])
        st.wait_jen_healthy(timeout=120)
        broken = checks()
        page = st.Web().login().get("/health-center")
    finally:
        cfg_path.write_text(st.jen_config(), encoding="utf-8")
        st.run(["docker", "restart", st.JEN])
        st.wait_jen_healthy(timeout=120)

    assert page.status_code == 200 and "Health" in page.text, "INVARIANT: the Health Center page renders"
    assert set(broken) == set(baseline), "INVARIANT: every check still reports (none crashed the page)"
    assert not [c for c in broken.values() if c["detail"].startswith("check errored")], (
        "INVARIANT: no check blew up on a 5xx from a Control Agent"
    )
    new_fail = sorted(i for i, c in broken.items() if c["status"] == "fail" and i not in base_fail)
    assert new_fail == ["kea_reachable"], f"INVARIANT: exactly one FAIL row, about the reachability: {new_fail}"
    assert "kea-b" in broken["kea_reachable"]["detail"], f"the row names the failing server: {broken['kea_reachable']}"


# ── 10. a plugin install whose root-side result never arrives ────────────────

PLUGIN_SCRIPT = """
import os
from jen.models import db as _db
from jen.models.user import get_global_setting, set_global_setting
from jen.services import plugins

PID = "sys-plugin"
# there is no systemd in the container: the marker path is the real one, the unit trigger is the stand-in
plugins.is_systemd_host = lambda: True
plugins._start_plugin_install_unit = lambda: True

def row():
    with _db.jen_db() as c, c.cursor() as cur:
        cur.execute("SELECT COUNT(*) AS n FROM plugins WHERE id=%s", (PID,))
        return cur.fetchone()["n"]

with app.app_context():
    ok, msg = plugins.install_plugin(PID, {})
    polls = []
    for _ in range(12):
        polls.append(len(plugins.consume_plugin_results()))
        time.sleep(1)
    state = {
        "requested": ok, "msg": msg, "pending": plugins.request_is_pending(PID, "install"),
        "applied_polls": sum(polls), "row": row(), "enabled": plugins._is_enabled(PID),
        "restart_pending": get_global_setting("restart_pending", "false"),
    }
    # control: when the root side DOES answer, the same code applies it — so the assertions above were not vacuous
    with open(os.path.join(extensions.CONTENT_PLUGIN_REQUESTS_DIR, PID + ".install.result"), "w") as f:
        f.write("ok")
    consumed = plugins.consume_plugin_results()
    state["control_consumed"] = [c["id"] for c in consumed]
    state["control_restart_pending"] = get_global_setting("restart_pending", "false")
    # tidy: leave no trace of the control
    set_global_setting("restart_pending", "false")
    plugins.disable_plugin(PID)
    marker = plugins._request_marker_path(PID, "install")
    if os.path.exists(marker):
        os.remove(marker)
    emit(state)
"""


def test_10_plugin_install_without_a_root_result_stays_pending(stack):
    """Plugin install: a request whose root-side result never arrives stays 'pending' — never applied,
    never enabled, no restart flagged."""
    out, _p = st.jen_py(PLUGIN_SCRIPT, timeout=120)
    s = emitted(out)
    assert s["requested"] and s["pending"], f"the install was requested and is waiting for the root side: {s}"
    assert s["applied_polls"] == 0 and s["row"] == 0 and not s["enabled"], (
        f"INVARIANT: with no result from the root side the plugin is never applied: {s}"
    )
    assert s["restart_pending"] != "true", f"INVARIANT: no restart is flagged for an install that has not happened: {s}"
    assert s["control_consumed"] == ["sys-plugin"] and s["control_restart_pending"] == "true", (
        f"control: the same path applies a result once it does arrive: {s}"
    )


# ── 11. /api/v1/health with Kea blackholed (v5.65.6, Q95) ─────────────────────

UPDATER_PROBE = """
import importlib.util, json
spec = importlib.util.spec_from_file_location("jur", "/repo/jen-update-root.py")
jur = importlib.util.module_from_spec(spec)
spec.loader.exec_module(jur)
jur._local_base_url = lambda: "http://jen:5050"   # the updater box reaches Jen over the compose network
running = jur._running_version()
confirmed = jur._confirm_running_version(running, attempts=1, delay=0) if running else None
print("@@ " + json.dumps({"running": running, "confirmed": confirmed}))
"""


def test_11_health_answers_fast_and_the_updater_confirms_with_kea_blackholed(stack):
    """/api/v1/health: with every Kea server frozen (connects succeed, nothing answers) it still answers
    200 inside 3 s, and the real updater's version confirmation reads it and succeeds."""
    slow = []
    try:
        st.run(["docker", "pause", st.KEA_A, st.KEA_B])
        deadline = time.monotonic() + 30  # long enough for the background poller to be stuck on a Kea call
        while time.monotonic() < deadline:
            t0 = time.monotonic()
            try:
                import urllib.request

                with urllib.request.urlopen(f"{st.JEN_URL}/api/v1/health", timeout=3) as r:
                    body = json.loads(r.read())
                    status = r.status
            except Exception as e:  # a timeout IS the failure this scenario exists for
                slow.append(f"no answer inside 3 s: {type(e).__name__}: {e}")
                break
            took = time.monotonic() - t0
            if status != 200 or took >= 3 or not body.get("jen_version"):
                slow.append(f"status {status}, {took:.1f}s, body {body}")
            time.sleep(1)
        proc = st.dexec(st.UPDATER, "python3", "-c", UPDATER_PROBE, check=False, timeout=60)
        probe = result_of(proc.stdout)
    finally:
        st.run(["docker", "unpause", st.KEA_A, st.KEA_B], check=False)
    assert not slow, (
        "INVARIANT: /api/v1/health never waits on Kea (a self-update or restore polls it with a 5 s timeout "
        f"and rolls back a healthy result when it does): {slow[:3]}"
    )
    assert probe and probe["running"], (
        f"the updater could not read Jen's running version with Kea frozen: {proc.stdout[-500:]}{proc.stderr[-500:]}"
    )
    assert probe["confirmed"] == probe["running"], (
        f"INVARIANT: the updater's version confirmation succeeds while Kea is down: {probe}"
    )
    st.wait_for(
        lambda: st.kea_answers("kea-a") and st.kea_answers("kea-b"), timeout=60, what="both Kea answering again"
    )


# ── 12. a rolled-back server whose restart fails is a persistent rollback_failed ──

CHANGESET_REVERT_RESTART_FAILS = CHANGESET_B_DIES.replace("/tmp/s2-", "/tmp/s12-").replace(
    'emit({"status": res.status, "lines": [l[1] for l in res.lines]})',
    'emit({"status": res.status, "needs_hands": res.needs_hands, "lines": [l[1] for l in res.lines]})',
)


def test_12_a_revert_whose_restart_fails_is_a_persistent_rollback_failed(stack):
    """kea_changeset: A commits, B dies, A is put back on its config and then will not restart -> the outcome
    is rollback_failed naming kea-a, and the Servers banner still says so in a fresh request."""
    st.sh(st.JEN, "rm -f /tmp/s12-*", check=False)
    proc = st.jen_py_bg(CHANGESET_REVERT_RESTART_FAILS)
    try:
        st.sentinel_wait(st.JEN, "/tmp/s12-preflighted", timeout=120)
        # kea-a's daemon can no longer START, for good (the harness heal puts the real binary back). Config
        # validation (`kea-dhcp4 -t`) must still work, or the commit itself fails instead of the revert's restart.
        wrapper = """#!/bin/sh
for a in "$@"; do
  if [ "$a" = "-t" ]; then exec "$0.real" "$@"; fi
done
exit 1
"""
        st.dexec(
            st.KEA_A,
            "sh",
            "-c",
            'b="$(command -v kea-dhcp4)"; mv "$b" "$b.real" && cat > "$b" && chmod 755 "$b" && chown root:root "$b"',
            input=wrapper,
        )
        st.sshd_stop(st.KEA_B)
        st.sh(st.JEN, "touch /tmp/s12-proceed")
        stdout, stderr = proc.communicate(timeout=180)
    finally:
        if proc.poll() is None:
            proc.kill()
    result = result_of(stdout)
    assert result is not None, f"no result from the change set:\n{stdout[-1500:]}\n{stderr[-1500:]}"
    assert "raised" not in result, f"INVARIANT: apply_change never raises: {result}"
    assert result["status"] == "rollback_failed", (
        f"INVARIANT: a revert whose restart fails is rollback_failed, not aborted: {result}"
    )
    assert result["needs_hands"] == ["kea-a"], f"INVARIANT: the server that would not restart is named: {result}"
    assert st.kea_conf_bytes(st.KEA_A) == st.BASELINE[st.KEA_A], "kea-a's config on disk is the one it had before"

    out, _p = st.jen_py("from jen.services import kea_changeset as cs\nemit(cs.attention())\ncs.clear_attention()\n")
    note = emitted(out)
    # v5.65.10 (Q99 a): the note is a LIST of unresolved incidents, and an earlier scenario's clean rollback is
    # still on it until a clean run clears it; this scenario's own outcome is the newest one
    note = note["incidents"][-1] if note and note.get("incidents") else None
    assert note and note["status"] == "rollback_failed" and note["needs_hands"] == ["kea-a"], (
        f"INVARIANT: the outcome is persisted for the Servers banner: {note}"
    )


# ── 13. Presence against a real MQTT broker (v5.65.12, Q101 c) ───────────────

S13_MAC = "de:ad:be:ef:13:01"
S13_STATE_TOPIC = f"jen/presence/{S13_MAC.replace(':', '-')}"
S13_ATTRS_TOPIC = f"{S13_STATE_TOPIC}/attributes"
S13_DISCOVERY_TOPIC = f"homeassistant/device_tracker/jen_{S13_MAC.replace(':', '')}/config"
S13_LEASE_IP = "10.99.0.150"


def _mosq_capture(port, seconds=100, auth=False):
    """A background `mosquitto_sub -v -t '#'` against one listener, self-terminating via the
    container's own `timeout` so the `docker exec` process exits on its own; `communicate()`
    then returns everything it saw. Started BEFORE the action that should publish - a non-retained
    message received before a subscriber connects is gone forever, so this cannot be a
    look-back-afterward check the way the retained-discovery one below is. `auth=True` is the
    password-file listener (1884): it refuses an anonymous connection outright, so a subscriber
    with no credentials never even connects - and produces exactly the empty-output failure this
    once did, credentials or not, so its own real connection error only shows up in stderr, never
    asserted on until this comment was added."""
    cred = f"-u {st.MOSQ_USER} -P {st.MOSQ_PASS} " if auth else ""
    return st.dexec_bg(
        st.MOSQUITTO, "sh", "-c", f"timeout {seconds} mosquitto_sub -h localhost -p {port} {cred}-v -t '#'"
    )


def _mosq_once(port, topic, timeout=15, tls=False):
    """One retained (or imminent) message on `topic`, read by a FRESH subscription - proves a
    retained flag actually stuck, since a fresh client gets a retained message immediately with
    no publish needed. Returncode 0 with output means a message arrived; mosquitto_sub itself
    exits 0 after -C 1 delivers. `tls=True` is the 8883 listener: mosquitto_sub does not infer
    TLS from the port number, it needs --cafile telling it to negotiate TLS at all - without it,
    a plain CONNECT sent straight to a TLS-only listener just hangs until this call's own timeout.
    The server cert's CN is 'mosquitto' (the container's own hostname, matching its docker-compose
    `hostname:`), so a TLS connection verifies against that name specifically, not 'localhost' -
    self-CN-mismatch would otherwise fail verification even though it is the same broker."""
    extra = ["--cafile", "/mosquitto/certs/ca.pem"] if tls else []
    return st.dexec(
        st.MOSQUITTO,
        "mosquitto_sub",
        "-h",
        "mosquitto" if tls else "localhost",
        "-p",
        str(port),
        *extra,
        "-v",
        "-t",
        topic,
        "-C",
        "1",
        "-W",
        str(timeout),
        check=False,
        timeout=timeout + 10,
    )


def _ensure_presence_enabled():
    """Bundled plugins ship disabled - Settings -> Plugins writes an empty marker file and the
    NEXT app start loads + migrates it (jen/services/plugins.py::enable_plugin, load_plugins()
    inside create_app()). The one long-lived gunicorn worker `sys-jen` already runs never re-runs
    create_app() on its own, so a marker written from a short-lived jen_py script needs a real
    container restart before pr_tracked/pr_state/pr_sinks exist at all - it lives under
    CONTENT_DIR (/var/lib/jen by default), the container's own writable layer, which `docker
    restart` (unlike recreating the container) always keeps."""
    out, _p = st.jen_py("""
from jen.services import plugins as plugins_svc
already = plugins_svc._is_enabled("presence")
if not already:
    plugins_svc.enable_plugin("presence")
emit({"already": already})
""")
    if emitted(out) and emitted(out).get("already"):
        return
    st.run(["docker", "restart", st.JEN])
    st.wait_jen_healthy(timeout=150)
    # check_alerts()'s own loop checks Kea up/down 6x (~30s) before it EVER reaches the lease-diff
    # section, even on its first iteration - /api/v1/health answering healthy says nothing about
    # that loop's own progress. Without this wait, a lease written right after the restart can
    # land INSIDE that first, `first_run=True` pass, which seeds it into the baseline with no
    # diff and no event at all (lease.new never fires for something that was "always there").
    time.sleep(40)


def _setup_scenario13(web):
    """Track S13_MAC and configure the two sinks through Presence's own real routes (never raw
    SQL for the sinks: add_sink() is what encrypts the TLS/password credential)."""
    web.post(
        "/management/presence/track",
        data={"mac": S13_MAC, "label": "Scenario13 Phone"},
        page="/management/presence/",
    )
    # the password-file listener (1884): exercises add_sink's username+password path
    web.post(
        "/management/presence/sinks/add",
        data={
            "name": "s13-plain",
            "kind": "mqtt",
            "url": f"mqtt://{st.MOSQ_USER}@mosquitto:{st.MOSQ_AUTH_PORT}",
            "credential": st.MOSQ_PASS,
            "topic_prefix": "jen/presence",
        },
        page="/management/presence/",
    )
    # the TLS listener (8883, the stack's own throwaway CA - SSL_CERT_FILE on the jen container
    # trusts it): retain on, HA discovery on
    web.post(
        "/management/presence/sinks/add",
        data={
            "name": "s13-tls",
            "kind": "mqtt",
            "url": f"mqtts://mosquitto:{st.MOSQ_TLS_PORT}",
            "topic_prefix": "jen/presence",
            "retain": "1",
            "discovery": "1",
        },
        page="/management/presence/",
    )


def _lease_up(kea_db_insert_sql=None):
    out, _p = st.jen_py(f"""
import jen.models.db as db_mod
with db_mod.kea_db() as kdb, kdb.cursor() as cur:
    cur.execute("DELETE FROM lease4 WHERE HEX(hwaddr)=%s", ("{S13_MAC.replace(":", "").upper()}",))
    cur.execute(
        "INSERT INTO lease4 (address, hwaddr, valid_lifetime, expire, subnet_id, state, hostname) "
        "VALUES (INET_ATON(%s), UNHEX(%s), 3600, DATE_ADD(NOW(), INTERVAL 1 HOUR), 1, 0, %s)",
        ("{S13_LEASE_IP}", "{S13_MAC.replace(":", "").upper()}", "scenario13-phone"),
    )
    kdb.commit()
emit({{"ok": True}})
""")
    assert emitted(out) and emitted(out)["ok"]


def _lease_down():
    out, _p = st.jen_py(f"""
import jen.models.db as db_mod
with db_mod.kea_db() as kdb, kdb.cursor() as cur:
    cur.execute("DELETE FROM lease4 WHERE HEX(hwaddr)=%s", ("{S13_MAC.replace(":", "").upper()}",))
    kdb.commit()
emit({{"ok": True}})
""")
    assert emitted(out) and emitted(out)["ok"]


def _wait_pr_state(online, timeout=90):
    """Poll pr_state directly - proves the transition was RECORDED (the alert loop's ~30 s cycle
    noticed the lease change and Presence's subscriber ran), independent of whether the MQTT send
    itself succeeded, which is what the sink checks are for."""

    def _check():
        out, _p = st.jen_py(f"""
import jen.models.db as db_mod
with db_mod.jen_db() as jdb, jdb.cursor() as cur:
    cur.execute("SELECT online FROM pr_state WHERE mac=%s", ("{S13_MAC}",))
    row = cur.fetchone()
emit({{"online": bool(row["online"]) if row else None}})
""")
        row = emitted(out)
        return row is not None and row["online"] == online

    st.wait_for(_check, timeout=timeout, interval=3, what=f"pr_state.online == {online} for {S13_MAC}")


def test_13_presence_against_a_real_mqtt_broker(stack):
    """Presence's hand-rolled MQTT 3.1.1 client has never met a real broker before this scenario.
    INVARIANT: a tracked device's online/offline transitions reach a real eclipse-mosquitto over
    plain (password-authenticated) and TLS listeners, with the state/attributes/discovery topics,
    retained flag and HA device_tracker discovery schema all as documented; a paused broker sets
    the sink's last_error without an unhandled exception, and a transition after it recovers both
    publishes again and clears last_error."""
    _ensure_presence_enabled()
    web = st.Web().login()
    _setup_scenario13(web)

    # ── online: both sinks publish; the plain one is non-retained (must be caught live).
    # A generous timeout here specifically: the container restart above means the alert loop's
    # own process just started, so this is its first_run SEED cycle (no diff at all, since
    # nothing was tracked before the restart) followed by the first REAL diff cycle that actually
    # notices the lease - up to two ~30s cycles, not one. ──
    capture = _mosq_capture(st.MOSQ_AUTH_PORT, seconds=160, auth=True)
    try:
        _lease_up()
        _wait_pr_state(True, timeout=150)
        stdout, stderr = capture.communicate(timeout=170)
    finally:
        if capture.poll() is None:
            capture.kill()
    assert f"{S13_STATE_TOPIC} online" in stdout, (
        f"INVARIANT: the plain (password-auth) sink publishes the state topic with payload 'online' "
        f"(mosquitto_sub -v saw stdout:\n{stdout[-2000:]}\nstderr:\n{stderr[-1000:]})"
    )
    assert S13_ATTRS_TOPIC in stdout, f"INVARIANT: the attributes topic is published too (saw:\n{stdout[-2000:]})"

    # ── the TLS sink: retained discovery message, schema verified against HA's own docs ──
    disc = _mosq_once(st.MOSQ_TLS_PORT, S13_DISCOVERY_TOPIC, tls=True)
    assert disc.returncode == 0 and S13_DISCOVERY_TOPIC in disc.stdout, (
        f"INVARIANT: a FRESH subscriber gets the retained HA discovery message with no new publish "
        f"needed - the retain flag stuck (got rc={disc.returncode}, stdout={disc.stdout[-500:]!r}, "
        f"stderr={disc.stderr[-500:]!r})"
    )
    payload = json.loads(disc.stdout.split(" ", 1)[1])
    # Home Assistant's documented MQTT device_tracker discovery schema (home-assistant.io/integrations/
    # device_tracker.mqtt/, read 2026-09-27): state_topic, payload_home/payload_not_home (default
    # "home"/"not_home" - Presence deliberately overrides both to match what it actually PUBLISHES on
    # state_topic, "online"/"offline", not HA's defaults), json_attributes_topic.
    assert payload["state_topic"] == S13_STATE_TOPIC
    assert payload["payload_home"] == "online" and payload["payload_not_home"] == "offline"
    assert payload["json_attributes_topic"] == S13_ATTRS_TOPIC

    state_once = _mosq_once(st.MOSQ_TLS_PORT, S13_STATE_TOPIC, tls=True)
    assert state_once.returncode == 0 and "online" in state_once.stdout, (
        f"INVARIANT: the TLS sink's own state topic is retained too (retain=1 on this sink): "
        f"stdout={state_once.stdout!r}, stderr={state_once.stderr!r}"
    )

    # ── offline: the lease goes away, no OTHER active lease remains ──
    capture = _mosq_capture(st.MOSQ_AUTH_PORT, auth=True)
    try:
        _lease_down()
        _wait_pr_state(False)
        stdout, stderr = capture.communicate(timeout=110)
    finally:
        if capture.poll() is None:
            capture.kill()
    assert f"{S13_STATE_TOPIC} offline" in stdout, (
        f"INVARIANT: losing its only lease publishes 'offline' (saw stdout:\n{stdout[-2000:]}\nstderr:\n{stderr[-1000:]})"
    )

    # ── a paused broker: last_error is set, no unhandled exception, the worker survives ──
    logs_before = st.compose("logs", "--no-color", "sys-jen", check=False).stdout
    st.run(["docker", "pause", st.MOSQUITTO])
    try:
        _lease_up()
        st.wait_for(
            lambda: (
                emitted(
                    st.jen_py(
                        "import jen.models.db as db_mod\n"
                        "with db_mod.jen_db() as jdb, jdb.cursor() as cur:\n"
                        '    cur.execute("SELECT last_error FROM pr_sinks WHERE name=%s", ("s13-plain",))\n'
                        "    row = cur.fetchone()\n"
                        'emit({"last_error": row["last_error"] if row else None})\n'
                    )[0]
                )
                or {}
            ).get("last_error"),
            timeout=90,
            interval=3,
            what="s13-plain.last_error set while the broker is paused",
        )
    finally:
        st.run(["docker", "unpause", st.MOSQUITTO])
    logs_after = st.compose("logs", "--no-color", "sys-jen", check=False).stdout
    new_log = logs_after[len(logs_before) :] if logs_after.startswith(logs_before) else logs_after
    assert "Traceback (most recent call last)" not in new_log, (
        f"INVARIANT: a paused broker is a caught, logged failure, never an unhandled exception in "
        f"Jen's own log:\n{new_log[-3000:]}"
    )

    # ── recovery: the next transition publishes again and clears last_error ──
    _lease_down()
    _wait_pr_state(False, timeout=90)  # the paused-broker attempt above still recorded 'online'
    capture = _mosq_capture(st.MOSQ_AUTH_PORT, auth=True)
    try:
        _lease_up()
        _wait_pr_state(True)
        stdout, stderr = capture.communicate(timeout=110)
    finally:
        if capture.poll() is None:
            capture.kill()
    assert f"{S13_STATE_TOPIC} online" in stdout, (
        f"INVARIANT: the worker thread is still alive and sending after the broker comes back "
        f"(saw stdout:\n{stdout[-2000:]}\nstderr:\n{stderr[-1000:]})"
    )
    out, _p = st.jen_py(
        "import jen.models.db as db_mod\n"
        "with db_mod.jen_db() as jdb, jdb.cursor() as cur:\n"
        '    cur.execute("SELECT last_error FROM pr_sinks WHERE name=%s", ("s13-plain",))\n'
        "    row = cur.fetchone()\n"
        'emit({"last_error": row["last_error"] if row else "MISSING"})\n'
    )
    assert emitted(out) == {"last_error": None}, (
        f"INVARIANT: a successful send clears the sink's last_error (v1.0.4, Q101 c - it used to stay "
        f"stuck once set): {emitted(out)}"
    )


# ── 14. the helper's signed update needs no sudoers grant at all ──────────────


def test_14_signed_helper_update(stack):
    """v5.66.0 (Q103) - the helper's own `update` op installs a candidate ONLY when it carries
    a valid signature under the jen-kea-helper namespace and a strictly higher HELPER_VERSION -
    never because Jen asked. INVARIANT: kea-a, given a throwaway signer via
    /etc/jen-kea-helper/allowed_signers, accepts a signed v99 candidate with NO sudoers grant
    present anywhere (the stack fixture already removed the legacy grant on both hosts - this
    is the proof that a signed update genuinely needs none); kea-b (no extra signer there)
    refuses the identical signature; a flipped byte is refused even on kea-a, whose own grant
    stays absent and whose version stays wherever the last accepted update left it."""
    for node in (st.KEA_A, st.KEA_B):
        assert not st.file_exists(node, "/etc/sudoers.d/jen-kea"), (
            f"{node} still has the legacy grant - a signed update proves nothing if it might "
            "have fallen back to that path instead"
        )

    # A throwaway ed25519 key, generated INSIDE the Jen container (never the real release key).
    st.dexec(st.JEN, "sh", "-c", "rm -f /tmp/s14_key* && ssh-keygen -t ed25519 -N '' -f /tmp/s14_key -q")
    pub = st.dexec(st.JEN, "cat", "/tmp/s14_key.pub").stdout.strip().split()
    signers_line = f"release@jen {pub[0]} {pub[1]}"

    # kea-a ONLY gets the extra-signers file (root-owned, not group/other-writable) - kea-b
    # never sees this throwaway key at all.
    st.dexec(
        st.KEA_A,
        "sh",
        "-c",
        f"mkdir -p /etc/jen-kea-helper && printf '%s\\n' {json.dumps(signers_line)} "
        "> /etc/jen-kea-helper/allowed_signers && chown root:root /etc/jen-kea-helper/allowed_signers "
        "&& chmod 644 /etc/jen-kea-helper/allowed_signers",
    )

    out, _p = st.jen_py(
        """
import re, subprocess
from jen.services import kea_host

# The REAL, unpatched source - captured once, before anything below ever reassigns
# kea_host._helper_source_bytes, so every candidate this scenario builds (including the
# build-only one) is derived from what actually shipped, never from a previous candidate.
base_src = kea_host._helper_source_bytes()
real_version = int(re.search(rb"^HELPER_VERSION = (\\d+)$", base_src, re.M).group(1))
real_build = int(re.search(rb"^HELPER_BUILD = (\\d+)$", base_src, re.M).group(1))


def make_candidate(version, build=None):
    # kea_host._helper_source_bytes() already knows the real path (extensions.JEN_ROOT-
    # relative) - a Docker image is /opt/jen/jen-kea-helper (flat), a bare-metal install is
    # /opt/jen/current/app/jen-kea-helper (versioned) - never hardcode either one here.
    src = re.sub(rb"^HELPER_VERSION = \\d+$", f"HELPER_VERSION = {version}".encode(), base_src, count=1, flags=re.M)
    if build is not None:
        src = re.sub(rb"^HELPER_BUILD = \\d+$", f"HELPER_BUILD = {build}".encode(), src, count=1, flags=re.M)
    return src


def sign(data, name):
    path = f"/tmp/{name}"
    with open(path, "wb") as f:
        f.write(data)
    subprocess.run(
        ["ssh-keygen", "-Y", "sign", "-f", "/tmp/s14_key", "-n", "jen-kea-helper", path],
        check=True, capture_output=True,
    )
    with open(path + ".sig", "rb") as f:
        return f.read()


# v5.66.0-beta.4 (Q106) - the FIRST build-only signed update: same HELPER_VERSION as what's
# already installed, HELPER_BUILD one higher. Built and sent BEFORE candidate99 below, while
# kea-a is still at its pristine as-shipped (real_version, real_build) - the ordering check
# this proves lives in HELPER_VERSION equal but HELPER_BUILD higher, not a version bump.
candidate_build_only = make_candidate(real_version, real_build + 1)
sig_build_only = sign(candidate_build_only, "s14_cand_build_only")

# v5.66.0-beta.7 (Q109) - HELPER_BUILD is checked independently of HELPER_VERSION now (the
# exact fix this Q makes): a candidate whose build isn't ALSO higher than what's currently
# installed is "already", full stop, regardless of how much higher its version is. kea-a is
# already at build real_build+1 from the step above, so candidate99's own build must clear
# that too, not just its version.
candidate99 = make_candidate(99, real_build + 2)
sig99 = sign(candidate99, "s14_cand99")

# A SEPARATE, higher version AND build for the flip case: kea-a already reports 99/real_build+2
# after the call above, so a candidate that doesn't clear BOTH would short-circuit at "already"
# before ever reaching the signed path (never exercising the bad-signature check at all).
# Flipping a byte far from the "HELPER_VERSION = 100" / "HELPER_BUILD = ..." lines keeps the
# declared version/build intact while invalidating the signature computed over the UNFLIPPED
# bytes.
candidate100 = make_candidate(100, real_build + 3)
sig100 = sign(candidate100, "s14_cand100")
flipped = bytearray(candidate100)
flipped[-20] ^= 0xFF
flipped = bytes(flipped)

servers = {s["name"]: s for s in extensions.KEA_SERVERS}
results = {}
with app.app_context():
    # install_helper() computes its OWN `target` from _helper_source() (text) via
    # _source_version() - not from _helper_source_bytes() - so both must report v99 or it
    # short-circuits at "already" (current == target == 7) before ever reaching the signed path.
    #
    # v5.66.0-beta.2 (Q104, item g) - Jen now pre-verifies a signature LOCALLY, against the
    # real embedded RELEASE_SIGNERS, before ever sending it; a throwaway key can never pass
    # that (by design - it's not the real key), so stubbing the composed helper_signature()
    # would no longer reach the signed path at all. Stub _local_helper_signature() instead,
    # the same way the OLD stub bypassed Jen's fetch/local-read machinery to exercise only the
    # REMOTE (Kea host) verification this scenario is actually about. _fetch_helper_signature()
    # is stubbed to None too, so a bad-signature retry (also new in this Q) doesn't reach out
    # to the real network from inside the test container.
    kea_host._helper_source = lambda: candidate_build_only.decode()
    kea_host._helper_source_bytes = lambda: candidate_build_only
    kea_host._local_helper_signature = lambda candidate: sig_build_only
    kea_host._fetch_helper_signature = lambda candidate: None
    results["kea_a_build_only"] = kea_host.install_helper(servers["kea-a"])
    results["kea_a_build_only_check"] = kea_host.check_helper(servers["kea-a"])

    kea_host._helper_source = lambda: candidate99.decode()
    kea_host._helper_source_bytes = lambda: candidate99
    kea_host._local_helper_signature = lambda candidate: sig99
    kea_host._fetch_helper_signature = lambda candidate: None
    results["kea_a_signed"] = kea_host.install_helper(servers["kea-a"])
    results["kea_b_signed"] = kea_host.install_helper(servers["kea-b"])

    kea_host._helper_source = lambda: flipped.decode("utf-8", "replace")
    kea_host._helper_source_bytes = lambda: flipped
    kea_host._local_helper_signature = lambda candidate: sig100  # signed over candidate100, not the flipped bytes
    results["kea_a_flipped"] = kea_host.install_helper(servers["kea-a"])
results["real_version"] = real_version
results["real_build"] = real_build
emit(results)
"""
    )
    results = emitted(out)

    real_version, real_build = results["real_version"], results["real_build"]
    # v5.66.0-beta.4 (Q106) - the build-only path: same HELPER_VERSION, HELPER_BUILD one
    # higher, accepted through the signed update exactly like a version bump is.
    assert results["kea_a_build_only"] == {
        "ok": True,
        "version": real_version,
        "code": "upgraded",
        "detail": "",
    }, results["kea_a_build_only"]
    assert results["kea_a_build_only_check"]["version"] == real_version
    assert results["kea_a_build_only_check"]["build"] == real_build + 1, results["kea_a_build_only_check"]

    assert results["kea_a_signed"] == {"ok": True, "version": 99, "code": "upgraded", "detail": ""}, results[
        "kea_a_signed"
    ]
    assert results["kea_b_signed"]["ok"] is False
    assert results["kea_b_signed"]["code"] == "bad-signature", results["kea_b_signed"]
    assert results["kea_b_signed"]["version"] == 7, "kea-b must still report its pre-update version"
    assert results["kea_a_flipped"]["ok"] is False
    assert results["kea_a_flipped"]["code"] == "bad-signature", results["kea_a_flipped"]
    assert results["kea_a_flipped"]["version"] == 99, "the earlier accepted update must stand"

    for node in (st.KEA_A, st.KEA_B):
        assert not st.file_exists(node, "/etc/sudoers.d/jen-kea"), (
            f"{node} must still have no legacy grant - nothing above should have needed or created one"
        )


# ── 15. Every bundled plugin's data survives a full recovery/restore (Q107) ───

S15_PLUGINS = ("dns-sync", "ipam", "network-discovery", "presence", "switchport", "watchdog", "wol")
S15_TABLES_BY_PLUGIN = {
    "dns-sync": ["ds_targets", "ds_records"],
    "ipam": ["ipam_subnets", "ipam_static_entries", "ipam_assignment_history", "ipam_conflict_state"],
    "network-discovery": ["nd_scan_jobs", "nd_scan_results", "nd_known_hosts", "nd_settings"],
    "presence": ["pr_tracked", "pr_state", "pr_sinks"],
    "switchport": ["sp_switches", "sp_ports", "sp_mac_ports"],
    "watchdog": ["wd_targets", "wd_state", "wd_checks"],
    "wol": ["wol_hosts"],
}
S15_ALL_TABLES = [t for tables in S15_TABLES_BY_PLUGIN.values() for t in tables]
S15_WOL_MAC = "de:ad:be:ef:15:01"
S15_PRESENCE_MAC = "de:ad:be:ef:15:02"
S15_CONFLICT_MAC = "de:ad:be:ef:15:03"
S15_SWITCH_HOST = "10.99.0.202"
S15_PASSPHRASE = "s15-recovery-passphrase-is-long-enough"


def _s15_enable_all_plugins():
    """Bundled plugins ship disabled — same reasoning as _ensure_presence_enabled, generalized
    to all seven in one pass (one restart, not seven)."""
    out, _p = st.jen_py(
        f"""
from jen.services import plugins as plugins_svc
restarted = False
for pid in {S15_PLUGINS!r}:
    if not plugins_svc._is_enabled(pid):
        plugins_svc.enable_plugin(pid)
        restarted = True
emit({{"restarted": restarted}})
"""
    )
    if emitted(out) and emitted(out)["restarted"]:
        st.run(["docker", "restart", st.JEN])
        st.wait_jen_healthy(timeout=150)
        time.sleep(40)  # see _ensure_presence_enabled: the alert loop's first_run seed pass


def _s15_query_one(sql):
    out, _p = st.jen_py(
        f"""
import jen.models.db as db_mod
with db_mod.jen_db() as jdb, jdb.cursor() as cur:
    cur.execute({sql!r})
    row = cur.fetchone()
emit({{"row": row}})
"""
    )
    r = emitted(out)
    return r["row"] if r else None


def _s15_resolve(hostname):
    out, _p = st.jen_py(
        f"""
import socket
emit({{"ip": socket.gethostbyname({hostname!r})}})
"""
    )
    return emitted(out)["ip"]


def _s15_lease_up(ip, mac, hostname):
    hex_mac = mac.replace(":", "").upper()
    out, _p = st.jen_py(
        f"""
import jen.models.db as db_mod
with db_mod.kea_db() as kdb, kdb.cursor() as cur:
    cur.execute("DELETE FROM lease4 WHERE HEX(hwaddr)=%s", ({hex_mac!r},))
    cur.execute(
        "INSERT INTO lease4 (address, hwaddr, valid_lifetime, expire, subnet_id, state, hostname) "
        "VALUES (INET_ATON(%s), UNHEX(%s), 3600, DATE_ADD(NOW(), INTERVAL 1 HOUR), 1, 0, %s)",
        ({ip!r}, {hex_mac!r}, {hostname!r}),
    )
    kdb.commit()
emit({{"ok": True}})
"""
    )
    assert emitted(out) and emitted(out)["ok"]


def _s15_seed_all_plugins(web):
    """Rows in every one of the 20 tables the 7 bundled plugins own, through each plugin's own
    real route wherever one exists. Five tables (ds_records, ipam_conflict_state,
    nd_scan_results, sp_ports, sp_mac_ports, wd_state, wd_checks — six, actually, across four
    plugins) are only ever written by a periodic job against real network I/O (a Pi-hole/
    AdGuard server, an SNMP switch, an nmap-scanned subnet, a pinged/probed host): for those the
    real top-level function runs for real (the actual plan/apply/record code, the actual DB
    writes) and only the ONE external I/O call is stood in — watchdog's probe is the one
    exception that needs no stand-in at all, since a plain TCP connect to the stack's own real
    MariaDB is exactly the real thing. Never raw SQL for anything a route or the plugin's own
    code would normally write."""
    # ── dns-sync: ds_targets (real route) ──
    web.post(
        "/network/dns-sync/targets/add",
        data={
            "name": "s15-adguard",
            "kind": "adguard",
            "url": "http://s15-fake-adguard.invalid",
            "domain": "lan",
            "sources": ["ipam"],
            "scope_all": "on",
        },
        page="/network/dns-sync/",
    )
    ds_target_id = _s15_query_one("SELECT id FROM ds_targets WHERE name='s15-adguard'")["id"]
    web.post(f"/network/dns-sync/targets/{ds_target_id}/preview", page="/network/dns-sync/")
    web.post(f"/network/dns-sync/targets/{ds_target_id}/toggle", page="/network/dns-sync/")

    # ── ipam: ipam_subnets, ipam_static_entries, ipam_assignment_history (real routes) ──
    web.post(
        "/network/ipam/subnets/add",
        data={"name": "s15-net", "cidr": "10.15.0.0/24"},
        page="/network/ipam/",
    )
    ipam_subnet_id = _s15_query_one("SELECT id FROM ipam_subnets WHERE name='s15-net'")["id"]
    web.post(
        f"/network/ipam/entry/u/{ipam_subnet_id}",
        data={"ip": "10.15.0.50", "ipam_status": "static", "label": "s15-static", "hostname": "s15host"},
        page="/network/ipam/",
    )
    # ipam_conflict_state: a real Kea lease and a designated-static IPAM entry at the same IP in
    # the same real, Kea-managed subnet — _check_conflicts() below finds it for real, no stand-in.
    # Order matters: _designation_blocker() (plugins/ipam/plugin.py) deliberately REFUSES to newly
    # mark an address static/planned while a live lease already holds it — exactly the conflict
    # this seeds on purpose — so the entry has to be designated FIRST, with the lease added after
    # (a raw DB insert, not a route, so it never goes through that same block).
    web.post(
        "/network/ipam/entry/kea/1",
        data={"ip": "10.99.0.200", "ipam_status": "static", "label": "s15-conflict"},
        page="/network/ipam/",
    )
    _s15_lease_up("10.99.0.200", S15_CONFLICT_MAC, "s15-conflict-lease")

    # ── network-discovery: nd_settings, nd_known_hosts (real routes) ──
    web.post("/network/discovery/schedule/1", data={"every_hours": "24"}, page="/network/discovery/")
    web.post(
        "/network/discovery/known/1",
        data={"ip": "10.99.0.201", "note": "s15 known host"},
        page="/network/discovery/",
    )

    # ── switchport: sp_switches (real route) ──
    web.post(
        "/network/switchport/switches/add",
        data={"name": "s15-sw", "host": S15_SWITCH_HOST},
        page="/network/switchport/",
    )

    # ── watchdog: wd_targets (real route) — a genuinely reachable target: the stack's own MariaDB ──
    mariadb_ip = _s15_resolve("mariadb")
    web.post(
        "/network/watchdog/targets/add",
        data={"ip": mariadb_ip, "probe": "tcp:3306", "label": "s15-mariadb"},
        page="/network/watchdog/",
    )

    # ── wol: wol_hosts (real route) ──
    web.post(
        "/management/wol/favorites/add",
        data={"mac": S15_WOL_MAC, "label": "s15 host"},
        page="/management/wol/",
    )

    # ── presence: pr_tracked, pr_sinks (real routes) ──
    web.post(
        "/management/presence/track",
        data={"mac": S15_PRESENCE_MAC, "label": "s15 phone"},
        page="/management/presence/",
    )
    web.post(
        "/management/presence/sinks/add",
        data={
            "name": "s15-sink",
            "kind": "mqtt",
            "url": f"mqtt://{st.MOSQ_USER}@mosquitto:{st.MOSQ_AUTH_PORT}",
            "credential": st.MOSQ_PASS,
            "topic_prefix": "jen/presence",
        },
        page="/management/presence/",
    )

    # ── the six tables no route writes: the real code, only the one external I/O call stood in ──
    script = """
import sys
diag = {}
with app.app_context():
    import jen.models.db as _dbm

    # presence: pr_state — the real per-transition writer, no I/O involved at all
    sys.modules["jen_plugin_presence"]._apply_transition("__PRESENCE_MAC__", True)

    # ipam: ipam_conflict_state — the real periodic check, no I/O to stand in (a real Kea lease
    # and a real designated-static entry at the same IP already exist)
    with _dbm.jen_db() as _db, _db.cursor() as _cur:
        _cur.execute("SELECT ip, subnet_id, entry_status FROM ipam_static_entries WHERE ip='10.99.0.200'")
        diag["ipam_entry_before"] = _cur.fetchone()
    with _dbm.kea_db() as _kdb, _kdb.cursor() as _kcur:
        _kcur.execute("SELECT INET_NTOA(address) AS ip FROM lease4 WHERE address=INET_ATON('10.99.0.200')")
        diag["lease_before"] = _kcur.fetchone()
    ipam_mod = sys.modules["jen_plugin_ipam"]
    diag["kea_conflicts_found"] = len(list(ipam_mod._kea_conflicts()))
    ipam_mod._check_conflicts()

    # watchdog: wd_state, wd_checks — the real tick, a real TCP probe against real MariaDB
    with _dbm.jen_db() as _db, _db.cursor() as _cur:
        _cur.execute("SELECT id, ip, probe, enabled, interval_min FROM wd_targets WHERE label='s15-mariadb'")
        diag["wd_target_before"] = _cur.fetchone()
    sys.modules["jen_plugin_watchdog"]._tick()

    # dns-sync: ds_records — the real sync (plan/apply/ledger), the remote Pi-hole/AdGuard
    # HTTP calls stood in (this stack runs neither)
    with _dbm.jen_db() as _db, _db.cursor() as _cur:
        _cur.execute(
            "SELECT id, enabled, previewed_at, sources, subnet_ids FROM ds_targets WHERE id=__DS_TARGET_ID__"
        )
        diag["ds_target_before"] = _cur.fetchone()
        _cur.execute("SELECT hostname, ip FROM ipam_static_entries WHERE hostname='s15host'")
        diag["ipam_source_row"] = _cur.fetchone()
    ds_mod = sys.modules["jen_plugin_dns-sync"]
    ds_mod._fetch_remote = lambda target, sid=None: {}
    ds_mod._apply_add = lambda target, sid, name, ip: None
    ds_mod._apply_remove = lambda target, sid, name, ip: None
    ds_mod._sync_one_target(__DS_TARGET_ID__)

    # network-discovery: nd_scan_jobs, nd_scan_results — the real reserve/run path, nmap's own
    # network scan stood in (nothing on this stack's own network is a subnet Jen owns)
    nd_mod = sys.modules["jen_plugin_network-discovery"]
    subnet_map = nd_mod._subnet_map()
    cidr = subnet_map[1]["cidr"]
    job_id = nd_mod._reserve_scan(1)
    diag["nd_job_id"] = job_id
    nd_mod._scan_subnet = lambda cidr: {
        "hosts": [{"ip": "10.99.0.210", "mac": "aa:bb:cc:dd:ee:15", "hostname": "s15-nmap-host", "vendor": ""}]
    }
    if job_id is not None:
        nd_mod._run_scan_job(1, cidr, job_id, trigger="manual")

    # switchport: sp_ports, sp_mac_ports — the real poll, the SNMP walk stood in
    sp_mod = sys.modules["jen_plugin_switchport"]
    with _dbm.jen_db() as _db, _db.cursor() as _cur:
        _cur.execute("SELECT id, host, community, vlan_indexing FROM sp_switches WHERE name='s15-sw'")
        switch = _cur.fetchone()
    diag["switch"] = switch

    def _fake_walk(host, community, oid):
        if oid == sp_mod.OID_DOT1D_BASE_PORT_IFINDEX:
            return "." + oid + ".1 = INTEGER: 1001"
        if oid == sp_mod.OID_IF_NAME:
            return "." + oid + '.1001 = STRING: "Gi1/0/1"'
        if oid == sp_mod.OID_IF_ALIAS:
            return "." + oid + '.1001 = STRING: "s15-uplink"'
        if oid == sp_mod.OID_DOT1Q_TP_FDB_PORT:
            return "." + oid + ".10.170.85.187.204.221.238 = INTEGER: 1"
        return ""

    sp_mod._run_snmpbulkwalk = _fake_walk
    if switch is not None:
        sp_mod._poll_switch(switch)
emit({"ok": True, "diag": diag})
"""
    script = script.replace("__PRESENCE_MAC__", S15_PRESENCE_MAC).replace("__DS_TARGET_ID__", str(ds_target_id))
    out, _p = st.jen_py(script, timeout=120)
    r = emitted(out)
    assert r and r.get("ok"), f"seeding the no-route plugin tables failed:\n{_p.stdout[-2000:]}\n{_p.stderr[-2000:]}"
    return r.get("diag", {})


S15_BUNDLE_IN_CONTAINER = "/var/lib/jen/s15.bundle"


def _s15_build_recovery_bundle(web):
    """Through the real route — never dbexport.export_jen()/recovery.build() called directly —
    the same /settings/databases/recovery-bundle a superadmin would actually click. Returns the
    HOST path it was saved to; copying it INTO the container has to wait until after the
    DB-recreate restart just ahead, so it is never done here."""
    import tempfile

    web.login()  # refresh recent-auth: the route is step-up gated and seeding above took a while
    r = web.post(
        "/settings/databases/recovery-bundle",
        data={"passphrase": S15_PASSPHRASE, "passphrase_confirm": S15_PASSPHRASE},
        page="/settings/databases?tab=recovery",
    )
    assert r.status_code == 200 and r.content, f"recovery bundle build failed: {r.status_code} {r.text[:500]}"
    with tempfile.NamedTemporaryFile(suffix=".tar.enc", delete=False) as f:
        f.write(r.content)
        return f.name


def _s15_copy_bundle_into_container(local_path):
    """/tmp is out — compose.yml mounts it as a size-capped tmpfs specifically so the real
    recovery-bundle code never depends on its room, and a `docker cp` placed there right after
    the DB-recreate restart still was not there by the time restore.run() looked for it (this
    scenario's own first two rounds). /var/lib/jen is CONTENT_DIR itself — the same real,
    persistent directory Jen's own recovery-bundle build uses for its temp file — not mounted
    specially at all, so there is nothing here to be wiped. `docker cp` still writes the file as
    root, though, and restore.run() reads it as www-data (the same user jen_py always execs as) —
    a plain `chown` after the copy is what actually closes this out."""
    st.run(["docker", "cp", local_path, f"{st.JEN}:{S15_BUNDLE_IN_CONTAINER}"])
    # the image's own default exec user is www-data (Dockerfile: USER www-data), which cannot
    # chown a file `docker cp` just wrote as root — ask for root explicitly.
    st.dexec(st.JEN, "chown", "www-data:www-data", S15_BUNDLE_IN_CONTAINER, user="root")


def _s15_drop_and_recreate_jen_db():
    """The disaster-recovery case this scenario exists for: not a truncate, a genuinely empty
    database — the state a freshly installed Jen (or one restored onto new hardware) starts
    from. jen.* grants are on the schema NAME, not tied to its existence, so they survive."""
    st.dexec(st.MARIADB, "mariadb", "-uroot", "-psys_root_pw", "-e", "DROP DATABASE jen; CREATE DATABASE jen;")


def _s15_restore():
    out, _p = st.jen_py(
        f"""
from jen.tools import restore
rc = restore.run({S15_BUNDLE_IN_CONTAINER!r}, {S15_PASSPHRASE!r}, no_stop=True)
emit({{"rc": rc}})
""",
        timeout=180,
    )
    r = emitted(out)
    assert r and r["rc"] == 0, f"restore failed: {r}\n{_p.stdout[-2000:]}\n{_p.stderr[-2000:]}"
    # restore.run()'s own per-table "restored"/warning lines - not asserted on here (rc==0 is
    # the pass/fail signal), but carried along so a later empty-tables failure can show them
    # instead of a bare count.
    return _p.stdout


def _s15_fingerprint():
    """What a failed restore must leave exactly as it found it: who the users are and which plugins the
    `plugins` table says are installed (the bundle restores seven rows into it; the empty database this
    scenario starts from has none). Compared before and after the failing restore below."""
    out, _p = st.jen_py(
        """
import jen.models.db as db_mod
with db_mod.jen_db() as jdb, jdb.cursor() as cur:
    cur.execute("SELECT username, role FROM users ORDER BY username")
    users = cur.fetchall()
    cur.execute("SELECT id FROM plugins ORDER BY id")
    plugins = [r["id"] for r in cur.fetchall()]
emit({"users": users, "plugins": plugins})
"""
    )
    r = emitted(out)
    assert r is not None, f"no fingerprint:\n{_p.stdout[-1500:]}\n{_p.stderr[-1500:]}"
    return r


def _s15_a_failing_plugin_restore_is_rolled_back():
    """v5.67.0-beta.11 (Q123, item d) — the case this scenario never had: a recovery whose plugin data
    does NOT come back. One bundled plugin's migration replay is made to fail ONCE (the plugin's own code is
    present, so this is an error, not a warning), through the real restore.run() against the real bundle.
    INVARIANT: it exits 1, names the plugin, says it rolled back, and Jen's database is as it was
    before — the restore is not allowed to print "restored", start Jen and exit 0 over missing data.
    Since v7.2.1 (Q252, R3) the put-back checks its own import's lines too, so the stand-in fails the FIRST
    replay of wol only (the apply) and lets the put-back's replay through to the real function; one that
    failed every replay is the next case, `_s15_a_failing_put_back_says_so`.
    Stood in: only the failure itself (plugins.run_plugin_migrations answering "failed" for wol, once)."""
    before = _s15_fingerprint()
    out, p = st.jen_py(
        f"""
from jen.services import plugins
from jen.tools import restore
_real = plugins.run_plugin_migrations
_failed = []
def _fail_wol_once(manifest):
    if manifest.get("id") == "wol" and not _failed:
        _failed.append(1)
        return False, "simulated migration failure", 0
    return _real(manifest)
plugins.run_plugin_migrations = _fail_wol_once
rc = restore.run({S15_BUNDLE_IN_CONTAINER!r}, {S15_PASSPHRASE!r}, no_stop=True)
emit({{"rc": rc}})
""",
        timeout=240,
    )
    r = emitted(out)
    assert r is not None, f"the failing restore never answered:\n{p.stdout[-2000:]}\n{p.stderr[-2000:]}"
    assert r["rc"] == 1, (
        f"a restore that lost a present plugin's data must exit 1 (rolled back), got {r}\n"
        f"{p.stdout[-2000:]}\n{p.stderr[-2000:]}"
    )
    assert "wol" in p.stderr and "wol_hosts" in p.stderr, (
        f"the error must name the plugin and the table:\n{p.stderr[-2000:]}"
    )
    assert "rolled back" in p.stderr, f"the restore must say it rolled back:\n{p.stderr[-2000:]}"
    assert "ROLLBACK FAILED" not in p.stderr, f"the put-back worked and must not say it failed:\n{p.stderr[-2000:]}"
    after = _s15_fingerprint()
    assert after == before, f"the failed restore left the database changed:\nbefore {before}\nafter  {after}"


def _s15_a_failing_put_back_says_so():
    """v7.2.1 (Q252, R3) — the case after the one above: the restore fails AND the put-back of the snapshot
    cannot replay a plugin either. INVARIANT: exit 2, "ROLLBACK FAILED", the plugin named, the snapshot
    kept (the path is printed and its database member is on disk), and no sentence that says Jen is as it was.
    `tests/test_q252_a.py::TestTheRestoreToolsPutBack` pins the same on a unit database; this is the real
    restore.run() on the real bundle. The database is NOT as it was afterward, by design: the real restore
    that follows (`_s15_restore`) imports the WHOLE bundle (every table replaced, the plugin migration rows
    deleted and replayed per plugin), so it does not need the earlier state.
    Stood in: only the failure itself (plugins.run_plugin_migrations answering "failed" for wol, every time)."""
    out, p = st.jen_py(
        f"""
from jen.services import plugins
from jen.tools import restore
_real = plugins.run_plugin_migrations
def _fail_wol_always(manifest):
    if manifest.get("id") == "wol":
        return False, "simulated migration failure", 0
    return _real(manifest)
plugins.run_plugin_migrations = _fail_wol_always
rc = restore.run({S15_BUNDLE_IN_CONTAINER!r}, {S15_PASSPHRASE!r}, no_stop=True)
emit({{"rc": rc}})
""",
        timeout=240,
    )
    r = emitted(out)
    assert r is not None, f"the failing put-back never answered:\n{p.stdout[-2000:]}\n{p.stderr[-2000:]}"
    assert r["rc"] == 2, (
        f"a restore whose put-back also lost a plugin's data must exit 2, got {r}\n{p.stdout[-2000:]}\n{p.stderr[-2000:]}"
    )
    assert "ROLLBACK FAILED" in p.stderr, f"the tool must say the rollback failed:\n{p.stderr[-2000:]}"
    assert "wol" in p.stderr, f"the failure must name the plugin:\n{p.stderr[-2000:]}"
    assert "rolled back —" not in p.stderr and "as it was before the restore" not in p.stderr, (
        f"it must not claim the database is as it was:\n{p.stderr[-2000:]}"
    )
    kept = re.search(r"The snapshot is kept at (\S+)", p.stderr)
    assert kept, f"the tool must say where the snapshot is kept:\n{p.stderr[-2000:]}"
    assert f"The snapshot is intact at {kept.group(1)}." in p.stderr, p.stderr[-2000:]
    assert st.file_exists(st.JEN, f"{kept.group(1)}/jen_db.json.gz"), (
        f"no database member in the kept snapshot {kept.group(1)}"
    )


def _s15_row_counts():
    """{table: row count} for every plugin table, plus the `plugins` table's own rows — used
    both right after seeding (proving the seed itself landed) and after restore (the actual
    INVARIANT this scenario exists for)."""
    out, _p = st.jen_py(
        f"""
import jen.models.db as db_mod
counts = {{}}
with db_mod.jen_db() as jdb, jdb.cursor() as cur:
    cur.execute("SELECT id, version FROM plugins")
    plugin_rows = cur.fetchall()
    for t in {S15_ALL_TABLES!r}:
        cur.execute("SELECT COUNT(*) AS n FROM `" + t + "`")
        counts[t] = cur.fetchone()["n"]
emit({{"counts": counts, "plugin_rows": plugin_rows}})
"""
    )
    r = emitted(out)
    assert r, "no result from the row-count check"
    return r


def _s15_verify_rows(restore_stdout=""):
    r = _s15_row_counts()
    empty = [t for t, n in r["counts"].items() if n < 1]
    assert not empty, (
        f"INVARIANT: every plugin table has at least one row after restore — empty: {empty}\n"
        f"plugins table after restore: {r['plugin_rows']}\n"
        f"restore.run()'s own output:\n{restore_stdout[-3000:]}"
    )


def _s15_verify_pages(web):
    pages = {
        "dns-sync": "/network/dns-sync/",
        "ipam": "/network/ipam/",
        "network-discovery": "/network/discovery/",
        "presence": "/management/presence/",
        "switchport": "/network/switchport/",
        "watchdog": "/network/watchdog/",
        "wol": "/management/wol/",
    }
    for pid, path in pages.items():
        r = web.get(path)
        assert r.status_code == 200, f"{pid}'s main page answered {r.status_code} after restore"


def test_15_bundled_plugin_data_survives_a_full_recovery_restore(stack):
    """None of the 20 tables the 7 bundled plugins own were ever part of a backup, export,
    recovery bundle, or restore before this Q — every one silently vanished on a restore, and
    worse, a restored plugin_schema_migrations row made the next start believe the missing
    table's migration had already run, so it was never recreated either. INVARIANT: every
    plugin's schema AND its rows come back — through the real recovery-bundle route, a REAL
    empty-then-recreated Jen database (not a truncate), and the real restore.run() — and every
    plugin's own page still answers once Jen is back up."""
    _s15_enable_all_plugins()
    web = st.Web().login()
    seed_diag = _s15_seed_all_plugins(web)

    seeded = _s15_row_counts()
    empty_before_export = [t for t, n in seeded["counts"].items() if n < 1]
    assert not empty_before_export, (
        f"seeding itself never landed a row for: {empty_before_export} — "
        f"plugins table: {seeded['plugin_rows']}\ndiagnostics: {seed_diag}"
    )

    bundle_path = _s15_build_recovery_bundle(web)

    _s15_drop_and_recreate_jen_db()
    st.run(["docker", "restart", st.JEN])
    st.wait_jen_healthy(timeout=150)

    _s15_copy_bundle_into_container(bundle_path)
    _s15_a_failing_plugin_restore_is_rolled_back()
    _s15_a_failing_put_back_says_so()
    restore_stdout = _s15_restore()

    # the restored `plugins` rows say every plugin is enabled again, but the one long-lived
    # gunicorn worker only picks that up (blueprints, routes) on its own next start — same
    # reasoning as _ensure_presence_enabled.
    st.run(["docker", "restart", st.JEN])
    st.wait_jen_healthy(timeout=150)

    _s15_verify_rows(restore_stdout)
    web2 = st.Web().login()
    _s15_verify_pages(web2)


# ── 16. investigation logging: on, reloaded, watched, put back ───────────────


def _s_enable_investigation_logging(web):
    """The superadmin's toggle (v5.68.0-beta.30, Q167): investigation logging is early access and off by default."""
    r = web.post(
        "/settings/infrastructure/investigation-logging-enabled", data={"enable": "true"}, page="/settings/kea"
    )
    assert r.status_code == 200 and "switched on" in r.text, (
        "INVARIANT: the superadmin can switch investigation logging on"
    )


S16_MAC = "02:50:00:00:16:01"
S16_SEND = r"""
import socket, struct
mac = bytes.fromhex("025000001601")
def opt(code, data):
    return bytes([code, len(data)]) + data
header = struct.pack("!BBBBIHH4s4s4s4s16s64s128s4s", 1, 1, 6, 1, 0x16000, 0, 0x8000, bytes(4), bytes(4), bytes(4),
                     socket.inet_aton("10.99.0.1"), mac.ljust(16, b"\0"), bytes(64), bytes(128), b"\x63\x82\x53\x63")
body = opt(53, b"\x01") + opt(61, b"\x01" + mac) + opt(12, b"s16-host") + opt(60, b"s16-vendor") + opt(55, bytes([1, 3, 6])) + b"\xff"
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.sendto(header + body, ("kea-a", 67))
"""


def _s16_discover():
    st.dexec(st.JEN, "python3", "-", input=S16_SEND)
    time.sleep(3)


def _s16_count(needle):
    out = st.dexec(st.KEA_A, "sh", "-c", f"grep -c {needle} {st.KEA_LOG} || true").stdout.strip()
    return int(out or 0)


def _s16_pids():
    return st.dexec(st.KEA_A, "pgrep", "-x", "kea-dhcp4").stdout.split()


def test_16_investigation_logging_turns_on_reloads_shows_the_classes_and_is_put_back(stack):
    """Investigation logging: turned on for one server through apply_change it reaches the running daemon by
    config-reload (same process, no restart), a real DISCOVER then shows its class assignments in Trace and its packet
    options in Explain, and the sweep puts the level back after the deadline (the clock is the one stand-in: the
    sweep is called with a time six minutes on instead of waiting them out). Since 5.68.0-beta.30 it is opt-in: off by default, switched on by a superadmin under Settings -> Kea."""
    web = st.Web().login()
    off = web.post("/servers/1/investigation-logging/on", data={"minutes": "5", "back": "servers"}, page="/servers")
    assert "not switched on" in off.text, (
        "INVARIANT: investigation logging is off by default and turning it on is refused"
    )
    assert "investigation-logging/on" not in web.get("/servers").text, (
        "INVARIANT: with it off, no Turn on button is rendered"
    )
    _s_enable_investigation_logging(web)
    assert "investigation-logging/on" in web.get("/servers").text, "INVARIANT: switched on, the buttons are there"
    pids = _s16_pids()
    assert pids, "kea-dhcp4 is running on kea-a"
    before_classes = _s16_count("DHCP4_CLASSES_ASSIGNED")

    r = web.post("/servers/1/investigation-logging/on", data={"minutes": "5", "back": "servers"}, page="/servers")
    assert r.status_code == 200
    conf = st.kea_conf_bytes(st.KEA_A)
    assert '"jen-investigation"' in conf and '"debuglevel": 55' in conf, (
        f"INVARIANT: turning it on writes the DEBUG level and its restore record into the config: {conf[-600:]}"
    )
    assert _s16_pids() == pids, "INVARIANT: the new level reached the running daemon by config-reload, not by a restart"
    assert "Investigation logging is on for kea-a" in web.get("/servers").text, (
        "INVARIANT: the banner shows while it is on"
    )

    _s16_discover()
    assert _s16_count("DHCP4_CLASSES_ASSIGNED") > before_classes, (
        "INVARIANT: at DEBUG 55 Kea logs the class assignments"
    )
    trace = web.get(f"/tools/trace?mac={S16_MAC}&server=1").text
    assert "DHCP4_CLASSES_ASSIGNED" in trace, "INVARIANT: Trace shows the class assignment Kea logged"
    watch = web.get(f"/tools/trace?mac={S16_MAC}&server=1&watch=1&t=0", headers={"HX-Request": "true"}).text
    assert 'hx-trigger="every 3s"' in watch, "INVARIANT: the live watch polls every 3 seconds"
    explain = web.get(f"/tools/explain?mac={S16_MAC}&subnet=1").text
    assert "s16-vendor" in explain and "packet dump" in explain, (
        "INVARIANT: Explain's inputs come from the packet dump Kea logged"
    )

    out, _p = st.jen_py(
        """
from datetime import datetime, timedelta, timezone
from jen.services import investigation_logging as inv
with app.app_context():
    emit(inv.sweep(now=datetime.now(timezone.utc) + timedelta(minutes=6)))
"""
    )
    swept = emitted(out)
    assert swept["restored"] == ["kea-a"], f"INVARIANT: the sweep restores an expired entry: {swept}"
    conf = st.kea_conf_bytes(st.KEA_A)
    assert '"jen-investigation"' not in conf and '"debuglevel": 55' not in conf and '"severity": "INFO"' in conf, (
        f"INVARIANT: the restore puts the previous level back and removes the marker: {conf[-600:]}"
    )
    assert _s16_pids() == pids, "INVARIANT: the restore is a reload too"
    after_restore = _s16_count("DHCP4_CLASSES_ASSIGNED")
    _s16_discover()
    assert _s16_count("DHCP4_CLASSES_ASSIGNED") == after_restore, (
        "INVARIANT: after the restore Kea no longer logs at DEBUG"
    )
    # The sweep above ran in a second process, so the web process's 30 s settings cache may still hold the old index for a moment
    # (in the real app the scheduler and the web threads are one process and the write invalidates it) - the second stand-in.
    for _ in range(45):
        if "Investigation logging is on" not in web.get("/servers").text:
            break
        time.sleep(1)
    else:
        raise AssertionError("INVARIANT: once the sweep has restored it the banner goes away")


# ── 18. the Problems inbox: a client Kea NAKs is in the inbox within one sweep, and its Investigate link resolves ──────────────
S18_MAC = "02:50:00:00:18:01"
S18_SEND = r"""
import socket, struct, time
server = socket.inet_aton(socket.gethostbyname("kea-a"))
def opt(code, data):
    return bytes([code, len(data)]) + data
def packet(mac_hex, kind, xid, requested):
    mac = bytes.fromhex(mac_hex)
    header = struct.pack("!BBBBIHH4s4s4s4s16s64s128s4s", 1, 1, 6, 1, xid, 0, 0x8000, bytes(4), bytes(4), bytes(4),
                         socket.inet_aton("10.99.0.1"), mac.ljust(16, b"\0"), bytes(64), bytes(128), b"\x63\x82\x53\x63")
    body = opt(53, bytes([kind])) + opt(61, b"\x01" + mac) + opt(12, b"s18-host") + opt(55, bytes([1, 3, 6]))
    body += opt(50, socket.inet_aton(requested)) + opt(54, server)
    return header + body + b"\xff"
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
# a different client is granted 10.99.0.150 (a REQUEST that names the server and asks for a free pool address is ACKed) ...
sock.sendto(packet("025000001802", 3, 0x18100, "10.99.0.150"), ("kea-a", 67))
time.sleep(2)
# ... so the same request from the client under test is NAKed, three times (three transaction ids)
for i in range(3):
    sock.sendto(packet("025000001801", 3, 0x18001 + i, "10.99.0.150"), ("kea-a", 67))
    time.sleep(1)
"""

S18_CLEAN = """
from jen.models import db as d
with app.app_context():
    with d.jen_db() as db, db.cursor() as cur:
        cur.execute("DELETE FROM client_problems")
        cur.execute("DELETE FROM settings WHERE setting_key LIKE 'client_problems_wm:%' OR setting_key LIKE 'client_problems_clock:%'")
        cur.execute("DELETE FROM devices WHERE mac=%s", ("S18MAC",))
        S18_DEVICE
"""

S18_SWEEP = """
from jen.models import db as d
from jen.services import client_problems as cp
def rows():
    with d.jen_db() as db, db.cursor() as cur:
        cur.execute("SELECT server_id, kind, `count`, subnet_id, resolved_at FROM client_problems WHERE mac=%s ORDER BY kind", ("S18MAC",))
        return cur.fetchall()
with app.app_context():
    first = cp.sweep()
    rows1 = rows()
    second = cp.sweep()
    emit({"first": first, "rows1": rows1, "second": second, "rows2": rows()})
"""


def test_17_a_client_kea_naks_is_in_the_problems_inbox_within_one_sweep(stack):
    """Problems inbox (scenario 18): three relayed requests for an address the server did not offer are NAKed by the real kea-dhcp4
    on kea-a; one sweep - the job the scheduler runs every five minutes, called directly (the one stand-in: nobody waits for the
    timer) - reads the log over SSH through the helper and puts the client in the inbox with its subnet; a second sweep over the same
    log adds nothing (the watermark); the page, the lazy answer, the dashboard widget and the Investigate link all resolve."""
    web = st.Web().login()
    device = (
        'cur.execute("INSERT INTO devices (mac, last_ip, last_hostname, last_subnet_id, device_name, first_seen, last_seen) '
        "VALUES (%s, '10.99.0.199', 's18-host', 1, 's18 device', NOW(), NOW())\", (\"S18MAC\",))"
    )
    st.jen_py(S18_CLEAN.replace("S18_DEVICE", device).replace("S18MAC", S18_MAC))
    try:
        st.dexec(st.JEN, "python3", "-", input=S18_SEND)
        time.sleep(2)
        out, _p = st.jen_py(S18_SWEEP.replace("S18MAC", S18_MAC))
        got = emitted(out)
        naks = [r for r in got["rows1"] if r["kind"] == "nak" and r["server_id"] == 1]
        seen = st.dexec(st.KEA_A, "sh", "-c", f"grep -i '{S18_MAC}' {st.KEA_LOG} | tail -12 || true").stdout
        assert naks and naks[0]["count"] >= 1 and naks[0]["resolved_at"] is None, (
            f"INVARIANT: the NAK Kea sent is in the inbox after one sweep: {got}\nwhat kea-a logged for the client:\n{seen}"
        )
        assert naks[0]["subnet_id"] is None, (
            "INVARIANT: a NAK that names no address is NOT placed by where the client is now (v5.68.0-beta.9): the row is "
            "unattributed, so it is for callers who may see every subnet"
        )
        assert got["rows2"] == got["rows1"] and got["second"]["events"] == 0, (
            f"INVARIANT: a second sweep over the same log adds nothing (the watermark): {got}"
        )

        page = web.get("/problems")
        assert page.status_code == 200 and S18_MAC in page.text, "INVARIANT: the client is on the Problems page"
        assert f"/client?q={S18_MAC.replace(':', '%3A')}" in page.text, "INVARIANT: its row links to its investigation"
        assert web.get(f"/client?q={S18_MAC}").status_code == 200 and S18_MAC in web.get(f"/client?q={S18_MAC}").text, (
            "INVARIANT: the Investigate link resolves to the client"
        )
        assert web.get(f"/problems/answer?q={S18_MAC}").status_code == 200, "INVARIANT: the lazy answer renders"
        widget = web.get("/api/dashboard/catalog-data?widgets=problems").json()["problems"]
        assert widget["total"] >= 1 and S18_MAC in [t["who"] for t in widget["top"]], (
            f"INVARIANT: the dashboard widget lists it: {widget}"
        )
        filtered = web.get("/problems?server=1&kind=nak").text
        assert S18_MAC in filtered and "kea-a" in filtered, (
            "INVARIANT: the Servers page's link (server filter) finds it"
        )
    finally:
        st.jen_py(
            "from jen.models import db as d\nwith app.app_context():\n    with d.jen_db() as db, db.cursor() as cur:\n"
            f"        cur.execute('DELETE FROM client_problems')\n        cur.execute(\"DELETE FROM devices WHERE mac='{S18_MAC}'\")\n"
            "        cur.execute(\"DELETE FROM settings WHERE setting_key LIKE 'client_problems_wm:%' OR setting_key LIKE 'client_problems_clock:%'\")\n",
            check=False,
        )


# ── 19. the Kea host puts investigation logging back by itself ─────────────────
# v5.68.0-beta.29 (Q165). Nine betas restored the logger FROM JEN; this scenario takes Jen away three different ways after logging is on and asserts the HOST does it. The
# stand-ins, named: there is no systemd in a container, so `enable --now jen-kea-investigation.timer` starts a background loop that runs the real
# `jen-kea-helper --self-restore` every 5 s (tests/system/compose/kea-node/systemctl), and the clock is faked forward by rewriting the deadline in the host's own state file
# (a 5-minute session cannot be waited out). Everything else is real: Jen turns logging on through the web page, the helper is the one Jen installed, the restore is the
# real routine and the daemon re-reads its file on a real SIGHUP.

S19_LOGGER = r"""
import base64, json, urllib.request
req = urllib.request.Request("http://127.0.0.1:8004/", data=json.dumps({"command": "config-get"}).encode(),
                             headers={"Content-Type": "application/json", "Authorization": "Basic " + base64.b64encode(b"jen:jen_api_pw").decode()})
out = json.load(urllib.request.urlopen(req, timeout=8))
out = out[0] if isinstance(out, list) else out
loggers = (out.get("arguments") or {}).get("Dhcp4", {}).get("loggers", [])
entry = next((x for x in loggers if x.get("name") == "kea-dhcp4"), {})
print(json.dumps({"severity": entry.get("severity"), "debuglevel": entry.get("debuglevel"), "marker": "jen-investigation" in (entry.get("user-context") or {})}))
"""
S19_STATE = "/var/lib/jen-kea-helper/investigation-dhcp4.json"
S19_PAST = r"""
import json, datetime
p = "/var/lib/jen-kea-helper/investigation-dhcp4.json"
state = json.load(open(p))
state["until"] = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=1)).isoformat(timespec="seconds")
json.dump(state, open(p, "w"))
print(state["until"])
"""


def _s19_logger():
    return json.loads(st.dexec(st.KEA_A, "python3", "-", input=S19_LOGGER).stdout.strip().splitlines()[-1])


def _s19_state():
    p = st.dexec(st.KEA_A, "cat", S19_STATE, check=False)
    return json.loads(p.stdout) if p.returncode == 0 and p.stdout.strip() else None


def _s19_flashes(html):
    """The sentences of the page that read like Jen's answer to a button (the flash and the card), scripts and markup removed."""
    text = re.sub(r"<script.*?</script>|<style.*?</style>", " ", html, flags=re.S)
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", text))
    found = re.findall(
        r"[^.]{0,200}(?:Nothing was changed|refused|not finished|must be build|cannot read|does not recognize)[^.]{0,200}\.",
        text,
    )
    return found[:4] or text[:300]


def _s19_diag():
    """Only run when an assertion has already failed: what Jen holds and what the host says, for the failure message."""
    try:
        out, _p = st.jen_py(
            """
from jen.services import investigation_logging as inv, kea_host
with app.app_context():
    server = next(s for s in inv._ssh_servers() if str(s.get("id")) == "1")
    emit({"enabled": inv.enabled(), "active": inv.active(), "status": kea_host.investigation_status(server), "gate": inv.helper_gate(server)})
""",
            check=False,
        )
        return json.dumps(out, default=str)[:1500]
    except Exception as e:  # a diagnostic must never hide the failure it describes
        return f"(no diagnosis: {e})"


def _s19_on(web):
    r = web.post("/servers/1/investigation-logging/on", data={"minutes": "5", "back": "servers"}, page="/servers")
    assert r.status_code == 200
    conf = st.kea_conf_bytes(st.KEA_A)
    assert '"jen-investigation"' in conf, (
        f"INVARIANT: turning it on writes the marker: what Jen said: {_s19_flashes(r.text)}; Jen's own view: {_s19_diag()}; the file's tail: {conf[-200:]}"
    )
    logger = _s19_logger()
    assert logger["severity"] == "DEBUG" and logger["debuglevel"] == 55 and logger["marker"], (
        f"INVARIANT: the running daemon is at DEBUG 55: {logger}"
    )
    state = _s19_state()
    assert state and not state["restored_at"] and state["restore"], (
        f"INVARIANT: the Kea host holds its own record of the original level: {state}"
    )
    assert (
        st.dexec(st.KEA_A, "systemctl", "is-active", "jen-kea-investigation.timer", check=False).stdout.strip()
        == "active"
    ), "INVARIANT: the host's timer is running"


def _s19_deadline_passes():
    st.dexec(st.KEA_A, "python3", "-", input=S19_PAST)


def _s19_host_restored(pid):
    def done():
        logger = _s19_logger()
        state = _s19_state()
        conf = st.kea_conf_bytes(st.KEA_A)
        return (
            logger["severity"] != "DEBUG"
            and not logger["marker"]
            and '"jen-investigation"' not in conf
            and state
            and state["restored_at"]
            and state["how"] == "reload"
            and state.get("evidence") == "config-get"
        )

    st.wait_for(done, timeout=60, interval=2, what="the Kea host to restore the logger by itself")
    assert st.dexec(st.KEA_A, "pgrep", "-x", "kea-dhcp4").stdout.split() == pid, (
        "INVARIANT: the host told the running daemon by SIGHUP - the process is the same one"
    )


def _s19_jen_back_and_clean(web):
    """Bring Jen back and let it settle: its sweep sees that the host already restored and drops the entry. The clock stand-in is the one of scenario 16 - the sweep is called
    with a time ten minutes on, because the deadline in Jen's own record is the real one and the host's was rewritten into the past."""
    st.wait_jen_healthy(timeout=180)
    out, _p = st.jen_py(
        """
from datetime import datetime, timedelta, timezone
from jen.services import investigation_logging as inv
with app.app_context():
    emit(inv.sweep(now=datetime.now(timezone.utc) + timedelta(minutes=10), full=True))
    emit([e["name"] for e in inv.active()])
"""
    )
    assert out[1] == [], f"INVARIANT: once Jen is back the host's restore is recognized and the entry goes: {out}"


def test_19_the_kea_host_puts_investigation_logging_back_with_jen_stopped_or_its_database_down_or_pointed_elsewhere(
    stack,
):
    """The Kea host restores investigation logging by itself: with Jen stopped, with Jen's database stopped, and with Jen's [kea_ssh] host pointed at another Kea."""
    web = st.Web().login()
    _s_enable_investigation_logging(web)
    pid = st.dexec(st.KEA_A, "pgrep", "-x", "kea-dhcp4").stdout.split()
    assert pid, "kea-dhcp4 is running on kea-a"
    try:
        # case 1 - Jen is not running at all
        _s19_on(web)
        _s19_deadline_passes()
        st.run(["docker", "stop", st.JEN])
        _s19_host_restored(pid)
        st.run(["docker", "start", st.JEN])
        _s19_jen_back_and_clean(web)

        # case 2 - Jen runs, its database does not (it cannot read its own record, let alone sweep)
        web = st.Web().login()
        _s19_on(web)
        _s19_deadline_passes()
        st.run(["docker", "stop", st.MARIADB])
        _s19_host_restored(pid)
        st.run(["docker", "start", st.MARIADB])
        st.wait_for(
            lambda: (
                st.dexec(st.MARIADB, "healthcheck.sh", "--connect", "--innodb_initialized", check=False).returncode == 0
            ),
            timeout=90,
            what="mariadb healthy again",
        )
        _s19_jen_back_and_clean(web)

        # case 3 - Jen's [kea_ssh] host is hand-edited to point at the OTHER Kea (kea-b): its settings no longer reach this one at all
        web = st.Web().login()
        _s19_on(web)
        _s19_deadline_passes()
        st.sh(st.JEN, "sed -i 's/^host = kea-a$/host = kea-b/' /etc/jen/jen.config")
        st.run(["docker", "restart", st.JEN])
        _s19_host_restored(pid)
        st.sh(st.JEN, "sed -i 's/^host = kea-b$/host = kea-a/' /etc/jen/jen.config")
        st.run(["docker", "restart", st.JEN])
        _s19_jen_back_and_clean(web)

        # case 4 - the level to put back is WARN (Q168): Kea does NOT write its completion line at that level, so a restore proven from the log alone (beta.30) could only ever have
        # guessed. The host asks the RUNNING daemon instead, and the evidence it records is the daemon's own answer.
        web = st.Web().login()
        _s21_set_original_level("WARN")
        _s19_on(web)
        before = _s21_success_lines()
        _s19_deadline_passes()
        _s19_host_restored(pid)
        logger, state = _s19_logger(), _s19_state()
        assert logger["severity"] == "WARN" and not logger["marker"], (
            f"INVARIANT: the running daemon is back at the WARN the file had: {logger}"
        )
        assert state["evidence"] == "config-get" and state["how"] == "reload", (
            f"INVARIANT: the host recorded the daemon's own answer, not a log line: {state}"
        )
        assert _s21_success_lines() == before, (
            "INVARIANT: at WARN Kea writes no completion line - the host's restore did not rest on one"
        )
        _s19_jen_back_and_clean(web)
    finally:
        _s21_set_original_level("INFO", check=False)
        st.dexec(st.JEN, "sed", "-i", "s/^host = kea-b$/host = kea-a/", "/etc/jen/jen.config", check=False)
        for container in (st.MARIADB, st.JEN):
            st.run(["docker", "start", container], check=False)
        with contextlib.suppress(Exception):
            st.wait_jen_healthy(timeout=180)


# ── 20. a failed tick does not stop the next one ────────────────────────────────────────────────────────────────────
def test_20_a_failed_restore_tick_exits_nonzero_and_the_next_tick_still_runs_and_finishes_the_job(stack):
    """v5.68.0-beta.30 (Q167): `--self-restore` exits 1 when a restore failed, and a systemd timer keeps scheduling a oneshot that exited nonzero (OnUnitActiveSec counts from the last activation,
    whatever its result). The stand-in loop does the same (the stand-in is named in scenario 19). The config the host must rewrite is moved away: every tick fails and says so in the host's state
    (`attempts` climbs, `last_error`), nothing is recorded as restored; moved back, the very next tick puts the logger back and the same daemon re-reads it."""
    web = st.Web().login()
    _s_enable_investigation_logging(web)
    pid = st.dexec(st.KEA_A, "pgrep", "-x", "kea-dhcp4").stdout.split()
    assert pid, "kea-dhcp4 is running on kea-a"
    held = st.KEA_CONF + ".held"
    try:
        _s19_on(web)
        st.dexec(st.KEA_A, "mv", st.KEA_CONF, held)
        _s19_deadline_passes()
        st.wait_for(
            lambda: (_s19_state() or {}).get("attempts", 0) >= 3,
            timeout=90,
            interval=2,
            what="three failed ticks (each one ran although the previous exited 1)",
        )
        state = _s19_state()
        assert not state["restored_at"] and state["last_error"], (
            f"INVARIANT: a failed restore is never recorded as done: {state}"
        )
        assert _s19_logger()["severity"] == "DEBUG", (
            "INVARIANT: the daemon is still at DEBUG while the restore cannot be done"
        )
    finally:
        st.dexec(st.KEA_A, "sh", "-c", f"[ -f {held} ] && mv {held} {st.KEA_CONF} || true", check=False)
    _s19_host_restored(pid)
    state = _s19_state()
    assert state["attempts"] >= 3 and state["needs_hand"] is False, (
        f"INVARIANT: a later success clears the hand flag: {state}"
    )
    _s19_jen_back_and_clean(web)


S21_ORIGINAL = r"""
import json, os, signal, subprocess, sys
p = "/etc/kea/kea-dhcp4.conf"
cfg = json.load(open(p))
for entry in cfg["Dhcp4"]["loggers"]:
    if entry["name"] == "kea-dhcp4":
        entry["severity"] = sys.argv[1]
json.dump(cfg, open(p, "w"), indent=2)
for pid in subprocess.run(["pgrep", "-x", "kea-dhcp4"], capture_output=True, text=True).stdout.split():
    os.kill(int(pid), signal.SIGHUP)
"""


def _s21_set_original_level(severity, check=True):
    """What a person (or the packages) left the `kea-dhcp4` logger at: edited into the file and re-read by the running daemon, as a person would."""
    st.dexec(st.KEA_A, "python3", "-", severity, input=S21_ORIGINAL, check=check)
    time.sleep(2)


def _s21_success_lines():
    out = st.dexec(
        st.KEA_A, "sh", "-c", f"grep -c DHCP4_DYNAMIC_RECONFIGURATION_SUCCESS {st.KEA_LOG} || true"
    ).stdout.strip()
    return int(out or 0)


# ── 21. a state file the host cannot read is never "no session" ─────────────────────────────────────────────────────────
def test_21_an_unreadable_host_record_is_reported_never_taken_for_no_session(stack):
    """v5.68.0-beta.31 (Q168, INV-009): the state file under /var/lib/jen-kea-helper is garbled while a session is on. The helper's status says `bad-state` (not `armed: false`), Health fails and
    says why, turning logging on is refused, the host's own tick exits 1 and restores nothing, and the daemon stays at DEBUG until Jen's own sweep restores it at the deadline - the host
    never overwrote the file and never claimed a restore it did not make. The stand-in is the one of scenario 19 (no systemd, a loop running the real `--self-restore`)."""
    web = st.Web().login()
    _s_enable_investigation_logging(web)
    pid = st.dexec(st.KEA_A, "pgrep", "-x", "kea-dhcp4").stdout.split()
    assert pid, "kea-dhcp4 is running on kea-a"
    # scenario 20 leaves the host a record of its own: Jen kept running there, and its sweep (real clock) re-armed the host after the host restored, because the scenarios fake the HOST's
    # deadline into the past and Jen's own entry still had real time left. That is an artifact of the clock stand-in, not of a real session, so this scenario starts from a clean host.
    st.dexec(st.KEA_A, "rm", "-f", S19_STATE)
    try:
        _s19_on(web)
        st.dexec(st.KEA_A, "sh", "-c", f"printf '%s' '{{not json' > {S19_STATE} && chmod 600 {S19_STATE}")
        out, _p = st.jen_py(
            """
from jen.services import investigation_logging as inv, kea_host, health
with app.app_context():
    server = next(s for s in inv._ssh_servers() if str(s.get("id")) == "1")
    emit(kea_host.investigation_status(server))
    inv.sweep(full=True)
    check = health._debug_logging_left_on({})
    emit({"status": check.status, "detail": check.detail})
    emit(inv.turn_on(server, 15))
    emit([dict(armed=e.get("armed"), conflict=e.get("host_conflict")) for e in inv.active()])
"""
        )
        status, check, turn_on, entries = out
        assert status["ok"] is False and status["code"] == "bad-state" and status["state_file"] == S19_STATE, (
            f"INVARIANT: an unreadable record is reported as such, not as nothing armed: {status}"
        )
        assert check["status"] == "fail" and "cannot read" in check["detail"], (
            f"INVARIANT: Health fails and says what is wrong: {check}"
        )
        assert turn_on["ok"] is False and "Nothing was changed" in " ".join(turn_on["lines"]), (
            f"INVARIANT: turning logging on is refused while the host's record cannot be trusted: {turn_on}"
        )
        assert entries and entries[0]["armed"] is False and entries[0]["conflict"]["unreadable"] is True, entries
        # the host's own tick: exit 1, nothing restored, the file left exactly as found
        tick = st.dexec(st.KEA_A, "/usr/local/sbin/jen-kea-helper", "--self-restore", "--now", check=False)
        assert tick.returncode == 1, (
            f"INVARIANT: a tick that could not restore exits non-zero: {tick.returncode} {tick.stdout} {tick.stderr}"
        )
        assert st.dexec(st.KEA_A, "cat", S19_STATE).stdout == "{not json", (
            "INVARIANT: the helper never overwrote the file"
        )
        assert _s19_logger()["severity"] == "DEBUG", "INVARIANT: nothing was restored behind the unreadable record"
        # the person removes the file; the deadline passes; Jen's own sweep finishes the job through its own path
        st.dexec(st.KEA_A, "rm", "-f", S19_STATE)
        out, _p = st.jen_py(
            """
from datetime import datetime, timedelta, timezone
from jen.services import investigation_logging as inv
with app.app_context():
    emit(inv.sweep(now=datetime.now(timezone.utc) + timedelta(minutes=10), full=True))
    emit([e["name"] for e in inv.active()])
"""
        )
        assert out[1] == [], f"INVARIANT: Jen restores at the deadline when the host could not: {out}"
        logger = _s19_logger()
        assert logger["severity"] != "DEBUG" and not logger["marker"], f"INVARIANT: the daemon is back: {logger}"
        assert '"jen-investigation"' not in st.kea_conf_bytes(st.KEA_A)
    finally:
        st.dexec(st.KEA_A, "rm", "-f", S19_STATE, check=False)
        with contextlib.suppress(Exception):
            st.wait_jen_healthy(timeout=180)


# ── 22. a failed write of Jen's own settings after a socket change puts the daemon's sockets back ──────────────────────────
@pytest.fixture(autouse=True)
def _s22_named_user(request, _reset):
    """(Q291, B2-F5) The stack's API user is in a file on the Kea host, and "Set up direct socket" refuses to write beside such a user (scenario 47). So for the scenarios 22 alone
    both Kea hosts start from the same file with the user NAMED in it; `_reset` puts the stack's own file back after each. Not for the whole stack: `jen-kea-helper` reads a user and a
    password in the file, or both in files, and not one of each, so on this file it could not ask the daemon what it runs (scenarios 19 to 21 and 45)."""
    if not request.node.name.startswith("test_22_") or "stack" not in request.fixturenames:
        yield
        return
    request.getfixturevalue("stack")
    plain = dict(st.BASELINE)
    try:
        for node in (st.KEA_A, st.KEA_B):
            cfg = json.loads(plain[node])
            (socket,) = cfg["Dhcp4"]["control-sockets"]
            socket["authentication"]["clients"] = [{"user": "jen", "password-file": "jen-api.pw"}]
            st.BASELINE[node] = json.dumps(cfg, indent=2)
            st.dexec(node, "sh", "-c", f"cat > {st.KEA_CONF}", input=st.BASELINE[node])
            st.dexec(node, "/usr/local/bin/keactl", "restart")
        st.wait_for(
            lambda: st.kea_answers("kea-a") and st.kea_answers("kea-b"), timeout=90, what="both with a named user"
        )
        yield
    finally:
        st.BASELINE.update(plain)


def _s22_run(mode, scheme="http", port="8014", probe="", orig=""):
    ip = st.container_ip(st.KEA_A)
    script = (
        S22_SCRIPT.replace("__ADDR__", ip)
        .replace("__MODE__", mode)
        .replace("__SCHEME__", scheme)
        .replace("__PORT__", port)
        .replace("__PROBE__", probe.replace("__ADDR__", ip))
        .replace("__ORIG__", orig.replace("__ADDR__", ip))
    )
    return st.jen_py(script, timeout=500)


S22_TLS_FILES = ("ca.crt", "server.crt", "server.key")


def _s22_host_state():
    """The whole daemon file and the three TLS files on kea-a, as bytes-in-text (None for a file that is not there)."""
    out = {"conf": st.kea_conf_bytes(st.KEA_A)}
    for name in S22_TLS_FILES:
        p = st.dexec(st.KEA_A, "sh", "-c", f"cat /etc/kea/tls/dhcp4/{name} 2>/dev/null || true", check=False)
        out[name] = p.stdout or None
    return out


S22_SCRIPT = r"""
import contextlib, hashlib, inspect
from unittest import mock
import flask
import jen.services.private_files as pf
from jen.routes.settings import infrastructure as infra
from jen.models.db import jen_db

server = extensions.KEA_SERVERS[0]
cfg_path = "/etc/jen/jen.config"
before = hashlib.sha256(open(cfg_path, "rb").read()).hexdigest()
flashes = []
real_write = pf.write_private_file

def read_only_config(path, *a, **k):
    # the stand-in for a jen.config that has become read-only AFTER the Kea host was changed: the config writer's one write fails like a full or read-only disk
    if str(path).endswith("jen.config"):
        raise OSError(30, "Read-only file system")
    return real_write(path, *a, **k)

view = infra._holding_identity_lock(inspect.unwrap(infra.setup_direct_socket))
form = {"scheme": "__SCHEME__", "address": "__ADDR__", "port": "__PORT__", "user": "sysuser", "password": "syspass-123"}
mode = "__MODE__"  # write-fails | write-ok | silent-probe
patches = [mock.patch.object(infra, "flash", lambda text, style="message": flashes.append(str(text)))]
if mode == "write-fails":
    patches.append(mock.patch.object(pf, "write_private_file", read_only_config))
elif mode == "write-ok":
    # the stand-in for a Jen-side write that stands, so a later injection starts from a daemon that really holds this socket (Jen's own file is left alone)
    patches.append(mock.patch.object(infra, "_write_direct_socket_config", lambda *a, **k: "stand-in: Jen's file is untouched"))
elif mode == "silent-probe":
    # the stand-in for a new socket nothing can reach from the Jen host (a firewall): the daemon really restarted with it; only the probe is made to fail
    real_probe = infra._probe_after_restart
    patches.append(mock.patch.object(infra, "_probe_after_restart", lambda url, *a, **k: ("", "stand-in: nothing answers") if ":__PORT__" in url else real_probe(url, *a, **k)))  # (only the NEW socket is silent: the original endpoint is probed for real)
elif mode == "promote-fails":
    # the stand-in for Jen's own SSL directory becoming unwritable AFTER the host accepted the new pair (Q188, AD2): only the promotion of Jen's staged copy to live fails
    from jen.services import kea_tls
    patches.append(mock.patch.object(kea_tls, "promote_staged", side_effect=OSError(13, "Permission denied")))
orig_url = "__ORIG__"
if orig_url:
    # the stand-in for Jen's own file already pointing at the https socket an earlier step set up (the earlier step's write is a stand-in, so Jen's recorded endpoint is told here)
    from jen.services import kea_tls
    orig_ctx = {"url": orig_url, "user": "sysuser", "password": "syspass-123", "verify": kea_tls.ca_paths()[0], "cert": kea_tls.client_paths(), "expect": "Dhcp4"}
    patches.append(mock.patch.object(infra, "_jen_endpoint", lambda *a, **k: orig_ctx))
with app.test_request_context(method="POST", data=form), contextlib.ExitStack() as stack:
    for p in patches:
        stack.enter_context(p)
    view(server["id"], "dhcp4")

after = hashlib.sha256(open(cfg_path, "rb").read()).hexdigest()
with app.app_context(), jen_db() as c, c.cursor() as cur:
    cur.execute("SELECT action, details FROM audit_log WHERE action LIKE 'DIRECT_SOCKET%%' ORDER BY id DESC LIMIT 5")
    rows = [(r["action"], r["details"]) if isinstance(r, dict) else (r[0], r[1]) for r in cur.fetchall()]
answers = None
probe_url = "__PROBE__"
if probe_url:
    # does the endpoint Jen dials ANSWER afterward - with the credentials and the TLS context of Jen's own files (Q188, AD4)?
    from jen.services import kea_tls
    version, _err = infra._probe_after_restart(probe_url, "sysuser", "syspass-123", "dhcp4", verify=kea_tls.ca_paths()[0], cert=kea_tls.client_paths())
    answers = bool(version)
emit({"flashes": flashes, "cfg_unchanged": before == after, "audit": rows, "answers": answers})
"""


def test_22_a_failed_write_of_jens_settings_after_a_socket_change_puts_the_daemons_sockets_back(stack):
    """REMOTE-001 (Q186): the Kea host was changed for real (kea-dhcp4 rewritten with a new http socket and restarted), then Jen's own settings could not be written (a read-only
    jen.config). The compensation restores the daemon's control-sockets to exactly what they were, restarts it, says so - and no flash or audit row carries the socket's password.
    The stand-in is the write failing: a container has no read-only remount to do it with."""
    out, proc = _s22_run("write-fails")
    result = emitted(out)
    assert result is not None, f"no result from the route:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    texts = " ".join(result["flashes"])

    assert "Read-only file system" in texts and "was undone" in texts and "PARTIAL" not in texts, (
        f"INVARIANT: a socket change whose Jen-side write failed is undone, and the page says so: {texts}"
    )
    assert result["cfg_unchanged"], "INVARIANT: the failed write left jen.config as it was"
    st.wait_for(lambda: st.kea_answers("kea-a"), timeout=90, what="kea-a answering on its original socket")
    assert not st.kea_answers("kea-a", 8014), "INVARIANT: the socket the failed route added is gone"
    assert json.loads(st.kea_conf_bytes(st.KEA_A)) == json.loads(st.BASELINE[st.KEA_A]), (
        "INVARIANT: the daemon's config is what it was before the route ran - the original socket (with its file-based authentication) is back, not deleted"
    )
    assert "syspass-123" not in texts and not any("syspass-123" in str(row) for row in result["audit"]), (
        "INVARIANT: no recovery text or audit row carries the socket's password"
    )
    assert [a for a, _d in result["audit"]][:1] == ["DIRECT_SOCKET_COMPENSATED"], result["audit"]


def test_22_b_a_replacement_that_never_answers_puts_the_working_socket_back(stack):
    """REMOTE-001 / Q187 (AC1): kea-a's http socket (0.0.0.0:8004) is REPLACED in place by one on another port; the new socket is made not to answer (a firewall stand-in); the daemon was really
    restarted with it. The whole daemon file is what it was and the daemon answers on its original socket again - the beta.17 route left the working socket gone."""
    out, proc = _s22_run("silent-probe")
    result = emitted(out)
    assert result is not None, f"no result from the route:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    texts = " ".join(result["flashes"])
    assert (
        "The socket you had (http 0.0.0.0:8004) is back" in texts
        and "did not answer" in texts
        and "PARTIAL" not in texts
    ), texts
    assert result["cfg_unchanged"], "INVARIANT: a failed probe changes none of Jen's settings"
    st.wait_for(lambda: st.kea_answers("kea-a"), timeout=90, what="kea-a answering on its original socket")
    assert not st.kea_answers("kea-a", 8014)
    assert json.loads(st.kea_conf_bytes(st.KEA_A)) == json.loads(st.BASELINE[st.KEA_A]), (
        "INVARIANT: the daemon's config is what it was before the route ran"
    )
    assert "syspass-123" not in texts and not any("syspass-123" in str(row) for row in result["audit"])


def test_22_c_an_https_replacement_whose_write_fails_puts_the_sockets_and_the_certificate_back(stack):
    """REMOTE-001 / Q187 (AC2): an https socket on Jen's CA is really set up on kea-a (certificate A installed), then a second https change (another port, certificate B installed over A) has its
    Jen-side write fail. The daemon file AND the three TLS files on the host are byte-for-byte what they were after the first change - the restored socket meets the certificate it was issued with."""
    out, proc = _s22_run("write-ok", scheme="https", port="8014")
    first = emitted(out)
    assert first is not None, f"no result from the first https change:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    after_a = _s22_host_state()
    assert after_a["server.crt"] and after_a["server.key"] and after_a["ca.crt"], (
        f"the first change installed no certificate: {first['flashes']}"
    )
    out, proc = _s22_run("write-fails", scheme="https", port="8015", orig="https://__ADDR__:8014")
    second = emitted(out)
    assert second is not None, f"no result from the second https change:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    texts = " ".join(second["flashes"])
    assert "was undone" in texts and "PARTIAL" not in texts, texts
    after_b = _s22_host_state()
    assert json.loads(after_b["conf"]) == json.loads(after_a["conf"]), (
        "INVARIANT: the daemon file is what it was before the failed change"
    )
    for name in S22_TLS_FILES:
        assert after_b[name] == after_a[name], (
            f"INVARIANT: {name} on the host is the certificate material the restored socket was issued with"
        )
    assert "PRIVATE KEY" not in texts and "syspass-123" not in texts


def test_22_d_an_https_replacement_whose_local_commit_fails_stops_with_the_previous_material_back(stack):
    """REMOTE-001 / Q188 (AD2): an https socket on Jen's CA is really set up on kea-a (certificate A on the host), then a second https change installs certificate B on the host and Jen's own
    promotion of its staged copy FAILS (the stand-in: its SSL directory became unwritable). The operation stops BEFORE the socket change: the daemon file AND the three TLS files on the host
    are byte-for-byte what they were, and the original endpoint - the https socket - still answers with Jen's own files."""
    out, proc = _s22_run("write-ok", scheme="https", port="8014")
    assert emitted(out) is not None, (
        f"no result from the first https change:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    )
    after_a = _s22_host_state()
    assert after_a["server.crt"] and after_a["server.key"] and after_a["ca.crt"]
    out, proc = _s22_run(
        "promote-fails", scheme="https", port="8015", probe="https://__ADDR__:8014", orig="https://__ADDR__:8014"
    )
    second = emitted(out)
    assert second is not None, f"no result from the second https change:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    texts = " ".join(second["flashes"])
    assert "Jen cannot keep its own copy of the new certificate" in texts and "answers directly" not in texts, texts
    assert "PARTIAL" not in texts, texts
    after_b = _s22_host_state()
    assert json.loads(after_b["conf"]) == json.loads(after_a["conf"]), "INVARIANT: the socket change never started"
    for name in S22_TLS_FILES:
        assert after_b[name] == after_a[name], (
            f"INVARIANT: {name} on the host is the material the existing socket was issued with"
        )
    assert second["answers"] is True, (
        "INVARIANT: the original endpoint answers afterward, as the daemon, with Jen's own files"
    )
    assert "PRIVATE KEY" not in texts and "syspass-123" not in texts


S22_ROTATE_SCRIPT = r"""
import contextlib, hashlib, inspect, os
from unittest import mock
import jen.config as jconfig
from jen.routes.settings import infrastructure as infra
from jen.services import kea_tls

flashes = []
url = "https://__ADDR__:8014"
ca = kea_tls.ca_paths()[0]
ca_before = hashlib.sha256(open(ca, "rb").read()).hexdigest()
view = inspect.unwrap(infra.rotate_kea_ca)
with app.test_request_context(method="POST"), contextlib.ExitStack() as stack:
    stack.enter_context(mock.patch.object(infra, "flash", lambda text, style="message": flashes.append(str(text))))
    stack.enter_context(mock.patch.object(extensions, "KEA_API_CA", ca))  # (the https setup's Jen-side write is a stand-in here: tell Jen it verifies against its own CA, as the real setup saves)
    # the stand-ins: Jen's own config is not touched by this scenario (it already points where it should), and the promotion of the staged CA fails after every target carries CA-B
    stack.enter_context(mock.patch.object(infra, "_service_url", lambda server, service: url if (server.get("id"), service) == (1, "dhcp4") else ""))
    stack.enter_context(mock.patch.object(infra, "_configured_url", lambda server, service: url if (server.get("id"), service) == (1, "dhcp4") else ""))
    stack.enter_context(mock.patch.object(infra, "_daemon_creds", lambda server, service, url="": ("sysuser", "syspass-123")))
    stack.enter_context(mock.patch.object(jconfig.app_config, "write_values", lambda *a, **k: None))
    stack.enter_context(mock.patch.object(kea_tls, "commit_rotation", side_effect=OSError(28, "No space left on device")))
    view()
version, _err = infra._probe_after_restart(url, "sysuser", "syspass-123", "dhcp4", verify=ca, cert=kea_tls.client_paths())
copy = kea_tls.server_copy_path(1, "dhcp4")
emit({
    "flashes": flashes,
    "answers": bool(version),
    "ca_unchanged": ca_before == hashlib.sha256(open(ca, "rb").read()).hexdigest(),
    "local_crt": open(copy).read(),
    "local_issued_by_live_ca": kea_tls.issued_by(copy, ca),
    "staging_left": os.path.exists(ca + ".next"),
})
"""


def test_22_e_a_ca_rotation_whose_promotion_fails_leaves_every_endpoint_answering_on_the_old_ca(stack):
    """REMOTE-001 / Q188 (AD1): a CA rotation really pushes a CA-B certificate to kea-a, restarts it and probes it with the staged identity, and then the promotion of the staged CA on the Jen
    host fails (the stand-in). Every attempted target is put back on CA-A - a freshly issued CA-A pair, installed, restarted and PROBED - Jen still trusts CA-A, the staging is discarded, and the
    certificate on the host is the one Jen holds."""
    out, proc = _s22_run("write-ok", scheme="https", port="8014")
    assert emitted(out) is not None, f"no result from the https setup:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    ip = st.container_ip(st.KEA_A)
    out, proc = st.jen_py(S22_ROTATE_SCRIPT.replace("__ADDR__", ip), timeout=500)
    result = emitted(out)
    assert result is not None, f"no result from the rotation:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    texts = " ".join(result["flashes"])
    assert "Jen could not promote the new CA locally" in texts and "restarted and answering" in texts, texts
    assert result["ca_unchanged"] and not result["staging_left"], (
        "INVARIANT: Jen still trusts the previous CA and the staging is gone"
    )
    assert result["answers"] is True, "INVARIANT: the endpoint answers, with CA-A, after the rollback"
    assert result["local_issued_by_live_ca"], "INVARIANT: Jen's copy of the pair was issued by the CA Jen trusts"
    host = _s22_host_state()
    assert host["server.crt"] == result["local_crt"], "INVARIANT: the certificate on the host IS the one Jen holds"


S22F_SCRIPT = r"""
import contextlib, hashlib, inspect, os
from unittest import mock
import jen.config as jconfig
from jen.routes.settings import infrastructure as infra
from jen.services import kea_tls

flashes = []
url = "https://__ADDR__:8014"
ca = kea_tls.ca_paths()[0]
client = kea_tls.client_paths()
before = {p: hashlib.sha256(open(p, "rb").read()).hexdigest() for p in (ca, kea_tls.ca_paths()[1], client[0], client[1])}
os.unlink(kea_tls.server_copy_path(1, "dhcp4"))  # Jen's record of kea-a's certificate is gone
view = inspect.unwrap(infra.rotate_kea_ca)
with app.test_request_context(method="POST"), contextlib.ExitStack() as stack:
    stack.enter_context(mock.patch.object(infra, "flash", lambda text, style="message": flashes.append(str(text))))
    stack.enter_context(mock.patch.object(extensions, "KEA_API_CA", ca))
    stack.enter_context(mock.patch.object(infra, "_service_url", lambda server, service: url if (server.get("id"), service) == (1, "dhcp4") else ""))
    stack.enter_context(mock.patch.object(infra, "_configured_url", lambda server, service: url if (server.get("id"), service) == (1, "dhcp4") else ""))
    stack.enter_context(mock.patch.object(infra, "_daemon_creds", lambda server, service, url="": ("sysuser", "syspass-123")))
    view()
after = {p: hashlib.sha256(open(p, "rb").read()).hexdigest() for p in before}
version, _err = infra._probe_after_restart(url, "sysuser", "syspass-123", "dhcp4", verify=ca, cert=client)
emit({
    "flashes": flashes,
    "jen_files_unchanged": before == after,
    "staging_left": [f for f in os.listdir(os.path.dirname(ca)) if f.endswith(".next")],
    "answers": bool(version),
})
"""


def test_22_f_a_rotation_with_a_missing_record_is_refused_and_nothing_on_either_host_changes(stack):
    """REMOTE-001 / Q189 (AE1): kea-a is really on an https socket Jen issued the certificate for; Jen's local copy of that certificate is deleted. The rotation takes its targets from the CONFIGURATION,
    finds an https endpoint with no complete record, and REFUSES - before the staging, before any host is touched. (Before: the targets came from a listing of the copy files, kea-a dropped
    out, the rotation 'succeeded' with no targets, and kea-a still presented CA-A material to a Jen that now trusted CA-B.) Both daemons' TLS files on the hosts are byte-for-byte the baseline and
    both endpoints still answer."""
    out, proc = _s22_run("write-ok", scheme="https", port="8014")
    assert emitted(out) is not None, f"no result from the https setup:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    baseline = _s22_host_state()
    ip = st.container_ip(st.KEA_A)
    out, proc = st.jen_py(S22F_SCRIPT.replace("__ADDR__", ip), timeout=500)
    result = emitted(out)
    assert result is not None, f"no result from the rotation:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    texts = " ".join(result["flashes"])
    assert (
        "Rotate refused" in texts and "no complete record of its certificate" in texts and "Kea CA rotated" not in texts
    ), texts
    assert result["jen_files_unchanged"] and result["staging_left"] == [], (
        "INVARIANT: a refusal changes nothing on the Jen host"
    )
    after = _s22_host_state()
    for name in S22_TLS_FILES:
        assert after[name] == baseline[name], f"INVARIANT: {name} on kea-a is the baseline"
    assert json.loads(after["conf"]) == json.loads(baseline["conf"]), "INVARIANT: kea-a's daemon config is the baseline"
    assert result["answers"] is True, "INVARIANT: kea-a still answers Jen over its https socket"
    st.wait_for(lambda: st.kea_answers("kea-b"), timeout=60, what="kea-b answering on its own socket")


S22G_SCRIPT = r"""
import contextlib, hashlib, inspect, os, tempfile
from unittest import mock
import jen.config as jconfig
from jen.routes.settings import infrastructure as infra
from jen.services import kea_tls

flashes = []
url = "https://__ADDR__:8014"
ca = kea_tls.ca_paths()[0]
ca_before = hashlib.sha256(open(ca, "rb").read()).hexdigest()
alias = os.path.join(tempfile.mkdtemp(prefix="alias-"), "the-operators-name-for-jens-ca.crt")
os.symlink(ca, alias)  # the operator pointed [kea] api_ca at ANOTHER NAME for Jen's CA file
view = inspect.unwrap(infra.rotate_kea_ca)
with app.test_request_context(method="POST"), contextlib.ExitStack() as stack:
    stack.enter_context(mock.patch.object(infra, "flash", lambda text, style="message": flashes.append(str(text))))
    stack.enter_context(mock.patch.object(extensions, "KEA_API_CA", alias))
    stack.enter_context(mock.patch.object(infra, "_service_url", lambda server, service: url if (server.get("id"), service) == (1, "dhcp4") else ""))
    stack.enter_context(mock.patch.object(infra, "_configured_url", lambda server, service: url if (server.get("id"), service) == (1, "dhcp4") else ""))
    stack.enter_context(mock.patch.object(infra, "_daemon_creds", lambda server, service, url="": ("sysuser", "syspass-123")))
    stack.enter_context(mock.patch.object(jconfig.app_config, "write_values", lambda *a, **k: flashes.append("WRITE_VALUES WAS CALLED")))
    view()
version, _err = infra._probe_after_restart(url, "sysuser", "syspass-123", "dhcp4", verify=ca, cert=kea_tls.client_paths())
copy = kea_tls.server_copy_path(1, "dhcp4")
emit({
    "flashes": flashes,
    "answers_the_new_identity": bool(version),
    "ca_changed": ca_before != hashlib.sha256(open(ca, "rb").read()).hexdigest(),
    "alias_is_still_a_symlink": os.path.islink(alias),
    "local_crt": open(copy).read(),
    "local_issued_by_live_ca": kea_tls.issued_by(copy, ca),
})
"""


def test_22_g_a_rotation_with_the_ca_bundle_an_alias_of_jens_ca_still_re_issues_and_answers(stack):
    """REMOTE-001 / Q190 (AF1, the P1): `[kea] api_ca` is a SYMLINK to Jen's CA file. Beta.20 compared the path with Jen's own, called every Jen-issued endpoint 'the administrator's', rotated with
    ZERO targets and promoted the new CA - kea-a kept presenting CA-A material to a Jen that now trusted CA-B. Now the endpoint is classified by certificates: it has a Jen-issued copy, so it is a
    target; it is re-issued, restarted and PROBED with the new identity, the new CA is Jen's, the alias is left as written and Jen's settings are not rewritten under it."""
    out, proc = _s22_run("write-ok", scheme="https", port="8014")
    assert emitted(out) is not None, f"no result from the https setup:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    ip = st.container_ip(st.KEA_A)
    out, proc = st.jen_py(S22G_SCRIPT.replace("__ADDR__", ip), timeout=500)
    result = emitted(out)
    assert result is not None, f"no result from the rotation:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    texts = " ".join(result["flashes"])
    assert "Kea CA rotated" in texts and "kea-a kea-dhcp4" in texts and "Jen's CA file changed under" in texts, texts
    assert "WRITE_VALUES WAS CALLED" not in texts and result["alias_is_still_a_symlink"], (
        "INVARIANT: the alias is left as the operator wrote it"
    )
    assert result["ca_changed"], "INVARIANT: the new CA is Jen's"
    assert result["answers_the_new_identity"] is True, (
        "INVARIANT: kea-a answers Jen's NEW CA and client certificate (the host's answer, not the classifier's word)"
    )
    assert result["local_issued_by_live_ca"], "INVARIANT: Jen's copy of the pair was issued by the CA Jen now trusts"
    host = _s22_host_state()
    assert host["server.crt"] == result["local_crt"], "INVARIANT: the certificate on the host IS the one Jen holds"


S22H_DAMAGE_SCRIPT = r"""
import hashlib, os
from jen.services import kea_tls

crt, key = kea_tls.ca_paths()
client = kea_tls.client_paths()
before = {p: hashlib.sha256(open(p, "rb").read()).hexdigest() for p in (crt, client[0], client[1])}
os.unlink(key)  # Jen's CA key is gone: the CA certificate, the client pair and kea-a's server pair are all that is left
emit({"state": kea_tls.ca_state(), "before": before})
"""


S22H_CHECK_SCRIPT = r"""
import hashlib
from jen.services import kea_tls

crt, key = kea_tls.ca_paths()
client = kea_tls.client_paths()
emit({
    "state": kea_tls.ca_state(),
    "after": {p: hashlib.sha256(open(p, "rb").read()).hexdigest() for p in (crt, client[0], client[1])},
    "key_exists": __import__("os").path.exists(key),
})
"""


S22H_ROTATE_SCRIPT = r"""
import contextlib, hashlib, inspect, os
from unittest import mock
import jen.config as jconfig
from jen.routes.settings import infrastructure as infra
from jen.services import kea_tls

flashes = []
url = "https://__ADDR__:8014"
ca = kea_tls.ca_paths()[0]
ca_before = hashlib.sha256(open(ca, "rb").read()).hexdigest()
view = inspect.unwrap(infra.rotate_kea_ca)
form = {"acknowledge_damaged_ca": "__ACK__"}
with app.test_request_context(method="POST", data=form), contextlib.ExitStack() as stack:
    stack.enter_context(mock.patch.object(infra, "flash", lambda text, style="message": flashes.append(str(text))))
    stack.enter_context(mock.patch.object(extensions, "KEA_API_CA", ca))
    stack.enter_context(mock.patch.object(infra, "_service_url", lambda server, service: url if (server.get("id"), service) == (1, "dhcp4") else ""))
    stack.enter_context(mock.patch.object(infra, "_configured_url", lambda server, service: url if (server.get("id"), service) == (1, "dhcp4") else ""))
    stack.enter_context(mock.patch.object(infra, "_daemon_creds", lambda server, service, url="": ("sysuser", "syspass-123")))
    stack.enter_context(mock.patch.object(jconfig.app_config, "write_values", lambda *a, **k: flashes.append("WRITE_VALUES WAS CALLED")))
    view()
version, _err = infra._probe_after_restart(url, "sysuser", "syspass-123", "dhcp4", verify=ca, cert=kea_tls.client_paths())
copy = kea_tls.server_copy_path(1, "dhcp4")
emit({
    "flashes": flashes,
    "answers_the_new_identity": bool(version),
    "ca_changed": ca_before != hashlib.sha256(open(ca, "rb").read()).hexdigest(),
    "state": kea_tls.ca_state(),
    "local_crt": open(copy).read(),
    "local_issued_by_live_ca": kea_tls.issued_by(copy, ca),
})
"""


def test_22_h_a_damaged_ca_refuses_an_https_setup_and_is_replaced_only_by_an_acknowledged_rotation(stack):
    """REMOTE-001 / Q192 (AH2, the P1): kea-a is really on an https socket Jen issued the certificate for; Jen's `kea-ca.key` is then removed. An https setup is REFUSED before anything is sent to
    a host - both of kea-a's TLS files and its daemon config are byte-for-byte the baseline, Jen's CA certificate and client pair are byte-equal, and NO new CA was created (before: `ensure_ca` read
    "a cert without a loadable key counts as absent" and made one under the existing socket). A Rotate WITHOUT the acknowledgment is refused too; WITH it the damaged CA is replaced, kea-a is re-issued
    from the new CA, restarted and PROBED with it, and the certificate on the host is the one Jen holds."""
    out, proc = _s22_run("write-ok", scheme="https", port="8014")
    assert emitted(out) is not None, f"no result from the https setup:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    baseline = _s22_host_state()
    out, proc = st.jen_py(S22H_DAMAGE_SCRIPT, timeout=200)
    damaged = emitted(out)
    assert damaged is not None and damaged["state"][0] == "damaged", (damaged, proc.stderr[-1500:])
    # an https setup now
    out, proc = _s22_run("write-ok", scheme="https", port="8014")
    result = emitted(out)
    assert result is not None, f"no result from the refused setup:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    texts = " ".join(result["flashes"])
    assert "Jen's CA is damaged" in texts and "kea-ca.key is missing" in texts, texts
    after = _s22_host_state()
    for name in S22_TLS_FILES:
        assert after[name] == baseline[name], f"INVARIANT: {name} on kea-a is the baseline"
    assert json.loads(after["conf"]) == json.loads(baseline["conf"]), "INVARIANT: kea-a's daemon config is the baseline"
    out, proc = st.jen_py(S22H_CHECK_SCRIPT, timeout=200)
    local = emitted(out)
    assert local["state"][0] == "damaged" and not local["key_exists"], "INVARIANT: no new CA key was created"
    assert local["after"] == damaged["before"], "INVARIANT: Jen's CA certificate and client pair are byte-equal"
    # Rotate without the acknowledgment: refused
    ip = st.container_ip(st.KEA_A)
    out, proc = st.jen_py(S22H_ROTATE_SCRIPT.replace("__ADDR__", ip).replace("__ACK__", ""), timeout=500)
    refused = emitted(out)
    assert refused is not None and "Tick the acknowledgment" in " ".join(refused["flashes"]), (
        refused,
        proc.stderr[-1500:],
    )
    assert not refused["ca_changed"] and refused["state"][0] == "damaged"
    # ... and with it: the recovery
    out, proc = st.jen_py(S22H_ROTATE_SCRIPT.replace("__ADDR__", ip).replace("__ACK__", "1"), timeout=500)
    recovered = emitted(out)
    assert recovered is not None, f"no result from the recovery:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    rtexts = " ".join(recovered["flashes"])
    assert "Kea CA rotated" in rtexts and "kea-a kea-dhcp4" in rtexts, rtexts
    assert recovered["state"][0] == "ok" and recovered["ca_changed"], "INVARIANT: the damaged CA was replaced by a pair"
    assert recovered["answers_the_new_identity"] is True, "INVARIANT: kea-a answers Jen's NEW CA and client certificate"
    assert recovered["local_issued_by_live_ca"], "INVARIANT: Jen's copy of the pair was issued by the CA Jen now trusts"
    host = _s22_host_state()
    assert host["server.crt"] == recovered["local_crt"], "INVARIANT: the certificate on the host IS the one Jen holds"
    st.wait_for(lambda: st.kea_answers("kea-b"), timeout=60, what="kea-b answering on its own socket")


# NOTE (Q198): 22l is defined between 22h and 22i on purpose. It needs a HEALTHY CA to issue from: 22h ends with one (its acknowledged rotation), 22i leaves the CA key gone and 22j/22k leave a
# damaged CA at Jen's path (that is what they assert), and the tests run in definition order.
S22L_SCRIPT = r"""
import contextlib, hashlib, inspect, os, shutil, types
from unittest import mock
from jen.routes.settings import infrastructure as infra
from jen.services import capabilities, kea_tls

flashes = []
url = "https://__ADDR__:8014"
ca = kea_tls.ca_paths()[0]
client = kea_tls.client_paths()
one = extensions.KEA_SERVERS[0]
two = {"id": 2, "name": "kea-two", "ssh_host": "10.9.9.9"}
# Jen holds a record for a second daemon whose saved address no certificate can carry. Q200: the destination check passes only when the certificate NAMES the address, so the record is made the way
# a CA that was constrained after the record was made leaves one - a certificate that names `kea_two` although today's verifier would refuse to issue it
_ca_cert, _ca_key = kea_tls._load_ca()
_key = kea_tls._new_key()
_leaf = kea_tls._leaf(_ca_cert, _ca_key, _key, "kea-dhcp4 held", [kea_tls._san_for("kea_two"), kea_tls._san_for("10.9.9.9")], client=False)
kea_tls.commit_issued(2, "dhcp4", {"ca.crt": kea_tls._cert_pem(_ca_cert).decode(), "server.crt": kea_tls._cert_pem(_leaf).decode(), "server.key": kea_tls._key_pem(_key).decode()})
urls = {1: url, 2: "https://kea_two:8004"}
for sid in (1, 2):  # a `.prev` pair beside both records, and the marker that says server 1's HOST holds that pair
    for base in (kea_tls.server_copy_path(sid, "dhcp4"), kea_tls.server_key_path(sid, "dhcp4")):
        shutil.copyfile(base, base + ".prev")
kea_tls.mark_stale(1, "dhcp4")


def records(sid):
    out = {}
    for base in (kea_tls.server_copy_path(sid, "dhcp4"), kea_tls.server_key_path(sid, "dhcp4")):
        for suffix in ("", ".prev", ".stale"):
            out[os.path.basename(base) + suffix] = (
                hashlib.sha256(open(base + suffix, "rb").read()).hexdigest() if os.path.lexists(base + suffix) else None
            )
    return out


before = {"records": {sid: records(sid) for sid in (1, 2)}, "files": {p: hashlib.sha256(open(p, "rb").read()).hexdigest() for p in (ca, kea_tls.ca_paths()[1], client[0], client[1])}}
view = inspect.unwrap(infra.rotate_kea_ca)
with app.test_request_context(method="POST"), contextlib.ExitStack() as stack:
    stack.enter_context(mock.patch.object(infra, "flash", lambda text, style="message": flashes.append(str(text))))
    stack.enter_context(mock.patch.object(extensions, "KEA_API_CA", ca))
    stack.enter_context(mock.patch.object(extensions, "KEA_SERVERS", [one, two]))
    stack.enter_context(mock.patch.object(infra, "_service_url", lambda server, service: urls[server["id"]] if service == "dhcp4" else ""))
    stack.enter_context(mock.patch.object(infra, "_configured_url", lambda server, service: urls[server["id"]] if service == "dhcp4" else ""))
    stack.enter_context(mock.patch.object(infra, "_daemon_creds", lambda server, service, url="": ("sysuser", "syspass-123")))
    real_for_server = capabilities.for_server
    stack.enter_context(mock.patch.object(capabilities, "for_server", lambda sid, *a, **k: types.SimpleNamespace(tls=True) if sid == 2 else real_for_server(sid, *a, **k)))
    view()
after = {"records": {sid: records(sid) for sid in (1, 2)}, "files": {p: hashlib.sha256(open(p, "rb").read()).hexdigest() for p in before["files"]}}
version, _err = infra._probe_after_restart(url, "sysuser", "syspass-123", "dhcp4", verify=ca, cert=client)
emit({
    "flashes": flashes,
    "records_unchanged": before["records"] == after["records"],
    "jen_files_unchanged": before["files"] == after["files"],
    "prev_left": [sid for sid in (1, 2) if os.path.exists(kea_tls.server_copy_path(sid, "dhcp4") + ".prev")],
    "stale_marker_left": kea_tls.is_stale(1, "dhcp4"),
    "staging_left": [f for f in os.listdir(os.path.dirname(ca)) if f.endswith(".next")],
    "answers": bool(version),
})
# the scenario's own records go away again: the scenarios after it start from the state they expect
kea_tls.retire_previous(1, "dhcp4")
kea_tls.discard_local_record(2, "dhcp4")
"""


def test_22_l_a_rotation_refused_by_a_name_on_the_second_daemon_leaves_the_first_daemons_records_as_they_were(stack):
    """REMOTE-001 section 1 / Q198 (AN1): kea-a is really on an https socket Jen issued the certificate for. Jen also holds a record for a second daemon whose saved address (`kea_two`) no certificate can
    carry, and a `.prev` pair (and, for kea-a, the stale marker that says its HOST holds that pair) sits beside both records. Rotate is REFUSED for the second daemon's name before anything is installed -
    and, in beta.28, the failure branch then retired the `.prev` and the marker of kea-a, a target it had never touched: Jen's record of what kea-a holds changed in a refusal. Now every record of both
    daemons is byte-equal after it, Jen's CA and client pair are unchanged, kea-a's TLS files and daemon config are the baseline, and kea-a still answers."""
    out, proc = _s22_run("write-ok", scheme="https", port="8014")
    assert emitted(out) is not None, f"no result from the https setup:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    baseline = _s22_host_state()
    ip = st.container_ip(st.KEA_A)
    out, proc = st.jen_py(S22L_SCRIPT.replace("__ADDR__", ip), timeout=500)
    result = emitted(out)
    assert result is not None, f"no result from the rotation:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    texts = " ".join(result["flashes"])
    # Q204 AT5 b: a certificate's DNS names are the verifier's parser's names, and the parser refuses the underscore, so the second daemon's record names only its bind address and Rotate is refused by
    # the record check ("Jen has no complete record ... before rotating") one step before the name would have been tried - the same outcome, with the record's own sentence
    assert "Rotate refused" in texts and "kea_two" in texts and "Kea CA rotated" not in texts, texts
    assert result["records_unchanged"], "INVARIANT: a refusal changes none of the Jen-side records of any daemon"
    assert result["prev_left"] == [1, 2] and result["stale_marker_left"] is True, result
    assert result["jen_files_unchanged"] and result["staging_left"] == [], (
        "INVARIANT: a refusal changes nothing on the Jen host"
    )
    after = _s22_host_state()
    for name in S22_TLS_FILES:
        assert after[name] == baseline[name], f"INVARIANT: {name} on kea-a is the baseline"
    assert json.loads(after["conf"]) == json.loads(baseline["conf"]), "INVARIANT: kea-a's daemon config is the baseline"
    assert result["answers"] is True, "INVARIANT: kea-a still answers Jen over its https socket"
    st.wait_for(lambda: st.kea_answers("kea-b"), timeout=60, what="kea-b answering on its own socket")


S22M1_SCRIPT = r"""
import contextlib, hashlib, inspect
from unittest import mock
from jen.routes.settings import infrastructure as infra
from jen.services import health, kea_changeset, kea_tls

flashes = []
ca = kea_tls.ca_paths()[0]
ca_before = hashlib.sha256(open(ca, "rb").read()).hexdigest()
view = inspect.unwrap(infra.rotate_kea_ca)
with app.test_request_context(method="POST"), contextlib.ExitStack() as stack:
    stack.enter_context(mock.patch.object(infra, "flash", lambda text, style="message": flashes.append(str(text))))
    view()  # kea-a's configured address is not https here (Jen is in Control Agent mode): its record is PARKED, the rotation has nothing to rotate
row = health._kea_tls_expiry({})
incidents = [(i.get("server_id"), i.get("service"), i.get("category")) for i in kea_changeset.recovery_incidents()]
emit({
    "flashes": flashes,
    "ca_changed": ca_before != hashlib.sha256(open(ca, "rb").read()).hexdigest(),
    "incidents": incidents,
    "health": [row.status, row.detail],
    "record_state": list(kea_tls.record_state(1, "dhcp4")),
})
"""

S22M2_SCRIPT = r"""
from jen.services import kea_changeset

emit({"incidents": [(i.get("server_id"), i.get("service"), i.get("category")) for i in kea_changeset.recovery_incidents()]})
"""

S22M3_SCRIPT = r"""
import contextlib, inspect
from unittest import mock
import jen.config as jconfig
from jen.routes.settings import infrastructure as infra
from jen.services import kea_changeset, kea_tls

flashes = []
server = extensions.KEA_SERVERS[0]
view = infra._holding_identity_lock(inspect.unwrap(infra.remove_direct_socket))
with app.test_request_context(method="POST", data={}), contextlib.ExitStack() as stack:
    stack.enter_context(mock.patch.object(infra, "flash", lambda text, style="message": flashes.append(str(text))))
    # the stand-in for Jen's own settings: the daemon's socket is really removed and the daemon really restarted; Jen's file is left alone
    stack.enter_context(mock.patch.object(type(jconfig.app_config), "mutate", lambda self_, fn, *a, **k: None))
    view(server["id"], "dhcp4")
emit({
    "flashes": flashes,
    "incidents": [(i.get("server_id"), i.get("service"), i.get("category")) for i in kea_changeset.recovery_incidents()],
    "record_files": [f for f in __import__("os").listdir(kea_tls._copies_dir()) if f.startswith("1-")] if __import__("os").path.isdir(kea_tls._copies_dir()) else [],
})
"""

S22M4_SCRIPT = r"""
from jen.services import kea_tls

emit({"record_state": list(kea_tls.record_state(1, "dhcp4"))})
"""


# NOTE (Q200): 22n is defined with 22l and 22m, before 22i, for the same reason: it needs a healthy CA and kea-a on its https socket.
S22N_SCRIPT = r"""
import contextlib, hashlib, inspect, os, types
from unittest import mock
from jen.routes.settings import infrastructure as infra
from jen.services import capabilities, kea_tls

flashes = []
ca = kea_tls.ca_paths()[0]
client = kea_tls.client_paths()
one = extensions.KEA_SERVERS[0]
# the second daemon's server record, re-pointed at the FIRST daemon's SSH host with its address unchanged: its certificate was issued for 10.9.9.9
two = {"id": 2, "name": "kea-two", "ssh_host": "10.9.9.9"}
kea_tls.issue_server_cert(two, "dhcp4", "10.9.9.9")
moved = {**two, "ssh_host": one.get("ssh_host") or "kea-a"}
urls = {1: "https://__ADDR__:8014", 2: "https://10.9.9.9:8004"}


def records(sid):
    out = {}
    for base in (kea_tls.server_copy_path(sid, "dhcp4"), kea_tls.server_key_path(sid, "dhcp4")):
        for suffix in ("", ".prev", ".stale"):
            out[os.path.basename(base) + suffix] = (
                hashlib.sha256(open(base + suffix, "rb").read()).hexdigest() if os.path.lexists(base + suffix) else None
            )
    return out


calls = []
from jen.services import kea_host
real_helper = kea_host.helper_call
before = {"records": {sid: records(sid) for sid in (1, 2)}, "files": {p: hashlib.sha256(open(p, "rb").read()).hexdigest() for p in (ca, kea_tls.ca_paths()[1], client[0], client[1])}}
view = inspect.unwrap(infra.rotate_kea_ca)
with app.test_request_context(method="POST"), contextlib.ExitStack() as stack:
    stack.enter_context(mock.patch.object(infra, "flash", lambda text, style="message": flashes.append(str(text))))
    stack.enter_context(mock.patch.object(extensions, "KEA_SERVERS", [one, moved]))
    stack.enter_context(mock.patch.object(infra, "_service_url", lambda server, service: urls[server["id"]] if service == "dhcp4" else ""))
    stack.enter_context(mock.patch.object(infra, "_configured_url", lambda server, service: urls[server["id"]] if service == "dhcp4" else ""))
    stack.enter_context(mock.patch.object(kea_host, "helper_call", lambda *a, **k: calls.append(a[1:3]) or real_helper(*a, **k)))
    stack.enter_context(mock.patch.object(capabilities, "for_server", lambda sid, *a, **k: types.SimpleNamespace(tls=True)))
    view()
after = {"records": {sid: records(sid) for sid in (1, 2)}, "files": {p: hashlib.sha256(open(p, "rb").read()).hexdigest() for p in before["files"]}}
emit({
    "flashes": flashes,
    "records_unchanged": before["records"] == after["records"],
    "jen_files_unchanged": before["files"] == after["files"],
    "helper_calls": len(calls),
    "staging_left": [f for f in os.listdir(os.path.dirname(ca)) if f.endswith(".next")],
})
kea_tls.discard_local_record(2, "dhcp4")
"""


def _s22_kea_b_tls():
    p = st.dexec(st.KEA_B, "sh", "-c", "ls -la /etc/kea/tls 2>/dev/null | sort | md5sum || true", check=False)
    return p.stdout


def test_22_n_a_record_whose_ssh_host_moved_to_another_machine_is_refused_before_anything_is_installed_on_either_daemon(
    stack,
):
    """REMOTE-001 section 1 / Q200 (AP1): kea-a is really on an https socket Jen issued the certificate for. A SECOND server record - whose certificate names 10.9.9.9 - is re-pointed at kea-a's SSH
    host with its address unchanged. The SSH host is the machine the helper logs into and modifies; a URL match proves nothing about it. In beta.30 the inventory accepted the record, the rotation
    installed material on the machine the record now names and restarted its daemon. Now the rotation is REFUSED before staging with the sentence, the helper is never called, every record is
    byte-equal, Jen's CA and client pair are unchanged, and kea-a's and kea-b's TLS files and kea-a's daemon config are the baseline."""
    out, proc = _s22_run("write-ok", scheme="https", port="8014")
    assert emitted(out) is not None, f"no result from the https setup:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    baseline = _s22_host_state()
    baseline_b = _s22_kea_b_tls()
    ip = st.container_ip(st.KEA_A)
    out, proc = st.jen_py(S22N_SCRIPT.replace("__ADDR__", ip), timeout=500)
    result = emitted(out)
    assert result is not None, f"no result from the rotation:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    texts = " ".join(result["flashes"])
    assert "Rotate refused" in texts and "a different machine" in texts and "Kea CA rotated" not in texts, texts
    assert result["helper_calls"] == 0, "INVARIANT: the helper is not called before the refusal"
    assert result["records_unchanged"], "INVARIANT: a refusal changes none of the Jen-side records of any daemon"
    assert result["jen_files_unchanged"] and result["staging_left"] == [], (
        "INVARIANT: a refusal changes nothing on the Jen host"
    )
    after = _s22_host_state()
    for name in S22_TLS_FILES:
        assert after[name] == baseline[name], f"INVARIANT: {name} on kea-a is the baseline"
    assert json.loads(after["conf"]) == json.loads(baseline["conf"]), "INVARIANT: kea-a's daemon config is the baseline"
    assert _s22_kea_b_tls() == baseline_b, "INVARIANT: kea-b's TLS folder is untouched"
    st.wait_for(lambda: st.kea_answers("kea-b"), timeout=60, what="kea-b answering on its own socket")


# NOTE (Q201): 22o and 22p are defined with 22l, 22m and 22n, before 22i, for the same reason: they need a healthy CA and kea-a on its https socket.
S22O_SCRIPT = r"""
import contextlib, hashlib, inspect, os, types
from unittest import mock
from jen.routes.settings import infrastructure as infra
from jen.services import capabilities, kea_host, kea_tls

ca = kea_tls.ca_paths()[0]
client = kea_tls.client_paths()
one = extensions.KEA_SERVERS[0]
# the second daemon's record: its certificate names the address 10.9.9.9 FIRST (the bind role) and kea-two.lan LAST (the SSH role)
two = {"id": 2, "name": "kea-two", "ssh_host": "kea-two.lan"}
kea_tls.issue_server_cert(two, "dhcp4", "10.9.9.9")
urls = {1: "https://__ADDR__:8014", 2: "https://10.9.9.9:8004"}


def records(sid):
    out = {}
    for base in (kea_tls.server_copy_path(sid, "dhcp4"), kea_tls.server_key_path(sid, "dhcp4")):
        for suffix in ("", ".prev", ".stale"):
            out[os.path.basename(base) + suffix] = (
                hashlib.sha256(open(base + suffix, "rb").read()).hexdigest() if os.path.lexists(base + suffix) else None
            )
    return out


def attempt(moved, recovery):
    flashes, calls = [], []
    real_helper = kea_host.helper_call
    before = {"records": {sid: records(sid) for sid in (1, 2)}, "files": {p: hashlib.sha256(open(p, "rb").read()).hexdigest() for p in (ca, kea_tls.ca_paths()[1], client[0], client[1])}}
    view = inspect.unwrap(infra.rotate_kea_ca)
    with app.test_request_context(method="POST", data={"acknowledge_damaged_ca": "1"} if recovery else {}), contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.object(infra, "flash", lambda text, style="message": flashes.append(str(text))))
        stack.enter_context(mock.patch.object(extensions, "KEA_SERVERS", [one, moved]))
        stack.enter_context(mock.patch.object(infra, "_service_url", lambda server, service: urls[server["id"]] if service == "dhcp4" else ""))
        stack.enter_context(mock.patch.object(infra, "_configured_url", lambda server, service: urls[server["id"]] if service == "dhcp4" else ""))
        stack.enter_context(mock.patch.object(kea_host, "helper_call", lambda *a, **k: calls.append(a[1:3]) or real_helper(*a, **k)))
        stack.enter_context(mock.patch.object(capabilities, "for_server", lambda sid, *a, **k: types.SimpleNamespace(tls=True)))
        if recovery:
            stack.enter_context(mock.patch.object(kea_tls, "ca_state", lambda: ("damaged", "the CA key is missing (test)")))
        view()
    after = {"records": {sid: records(sid) for sid in (1, 2)}, "files": {p: hashlib.sha256(open(p, "rb").read()).hexdigest() for p in before["files"]}}
    return {"flashes": flashes, "helper_calls": len(calls), "records_unchanged": before["records"] == after["records"], "jen_files_unchanged": before["files"] == after["files"]}


# step 1 (AQ1): the SSH host changed to the daemon's ADDRESS - a name the certificate carries, in the other role
step1 = attempt({**two, "ssh_host": "10.9.9.9"}, False)
# step 2 (AQ2): a damaged-CA recovery with only the .prev pair left of the moved record
for base in (kea_tls.server_copy_path(2, "dhcp4"), kea_tls.server_key_path(2, "dhcp4")):
    os.replace(base, base + ".prev")
step2 = attempt({**two, "ssh_host": "10.9.9.77"}, True)
for base in (kea_tls.server_copy_path(2, "dhcp4"), kea_tls.server_key_path(2, "dhcp4")):
    os.replace(base + ".prev", base)
emit({"step1": step1, "step2": step2})
kea_tls.discard_local_record(2, "dhcp4")
"""


def test_22_o_a_role_swapped_ssh_host_and_a_group_with_only_a_previous_pair_are_refused_before_anything_is_installed(
    stack,
):
    """REMOTE-001 section 6a / Q201 (AQ1, AQ2): kea-a is really on an https socket Jen issued the certificate for. A second record's certificate names 10.9.9.9 (the address it serves) and kea-two.lan (the
    machine it was installed on). (1) Its SSH host is changed to 10.9.9.9 - the OTHER role's name: refused, the helper never called. (2) In a damaged-CA recovery, with only the `.prev` pair left of that
    record and its SSH host moved to a third machine: refused as well - the live certificate being absent is not a reason to accept the host. Both daemons' TLS files and kea-a's daemon config are the baseline."""
    out, proc = _s22_run("write-ok", scheme="https", port="8014")
    assert emitted(out) is not None, f"no result from the https setup:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    baseline = _s22_host_state()
    baseline_b = _s22_kea_b_tls()
    ip = st.container_ip(st.KEA_A)
    out, proc = st.jen_py(S22O_SCRIPT.replace("__ADDR__", ip), timeout=500)
    result = emitted(out)
    assert result is not None, f"no result from the rotations:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    for step in ("step1", "step2"):
        texts = " ".join(result[step]["flashes"])
        assert "Rotate refused" in texts and "Kea CA rotated" not in texts, (step, texts)
        assert result[step]["helper_calls"] == 0, f"INVARIANT: {step}: the helper is not called before the refusal"
        assert result[step]["records_unchanged"] and result[step]["jen_files_unchanged"], (
            f"INVARIANT: {step}: a refusal changes nothing"
        )
    assert "names kea-two.lan as the machine it was installed on" in " ".join(result["step1"]["flashes"]), result[
        "step1"
    ]["flashes"]
    assert "a different machine" in " ".join(result["step2"]["flashes"]), result["step2"]["flashes"]
    after = _s22_host_state()
    for name in S22_TLS_FILES:
        assert after[name] == baseline[name], f"INVARIANT: {name} on kea-a is the baseline"
    assert json.loads(after["conf"]) == json.loads(baseline["conf"]), "INVARIANT: kea-a's daemon config is the baseline"
    assert _s22_kea_b_tls() == baseline_b, "INVARIANT: kea-b's TLS folder is untouched"
    st.wait_for(lambda: st.kea_answers("kea-b"), timeout=60, what="kea-b answering on its own socket")


S22P1_SCRIPT = r"""
import contextlib, inspect
from unittest import mock
from jen.routes.settings import infrastructure as infra
from jen.services import kea_changeset, kea_tls

flashes = []
real_commit = kea_tls.commit_rotation
real_with = kea_changeset._with_attention
state = {"committed": False}


def commit(staged):
    out = real_commit(staged)
    state["committed"] = True
    return out


def failing(fn, strict=True):
    return False if state["committed"] else real_with(fn, strict)


view = inspect.unwrap(infra.rotate_kea_ca)
with app.test_request_context(method="POST"), contextlib.ExitStack() as stack:
    stack.enter_context(mock.patch.object(infra, "flash", lambda text, style="message": flashes.append(str(text))))
    stack.enter_context(mock.patch.object(kea_tls, "commit_rotation", commit))
    stack.enter_context(mock.patch.object(kea_changeset, "_with_attention", failing))
    view()  # kea-a's configured address is not https here (Control Agent mode): its record is a parked DEPENDENCY the rotation owes a note for
emit({
    "flashes": flashes,
    "committed": state["committed"],
    "categories": sorted(i.get("category") for i in kea_changeset.recovery_incidents() if i.get("server_id") == 1),
})
"""

S22P2_SCRIPT = r"""
from jen.services import health, kea_changeset

row = health._kea_tls_expiry({})  # Health only READS: it names the unfinished note (Q201 second pass F1)
before = sorted(i.get("category") for i in kea_changeset.recovery_incidents() if i.get("server_id") == 1)
kea_changeset.reconcile_rotation_pending(extensions.KEA_SERVERS)  # what the next Rotate or Forget stale records does, under the identity lock
emit({"before": before, "categories": sorted(i.get("category") for i in kea_changeset.recovery_incidents() if i.get("server_id") == 1), "health": [row.status, row.detail]})
"""


def test_22_p_a_note_the_database_could_not_take_after_the_commit_stays_pending_and_health_finishes_it(stack):
    """REMOTE-001 section 6a / Q201 (AQ3): kea-a is really on an https socket Jen issued the certificate for, and Jen is in Control Agent mode, so its record is a parked dependency. The rotation writes its
    `rotation-pending` note BEFORE it stages anything; the database is then made to fail for every note written AFTER the CA is promoted. The CA is rotated, the pending note REMAINS (never lost),
    the page says so; once the store answers, the next Rotate or Forget finishes the note from the files (`tls-superseded`) and the pending one is gone. A removal then a setup leaves the world healthy for the scenarios after."""
    out, proc = _s22_run("write-ok", scheme="https", port="8014")
    assert emitted(out) is not None, f"no result from the https setup:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    out, proc = st.jen_py(S22P1_SCRIPT, timeout=500)
    first = emitted(out)
    assert first is not None, f"no result from the rotation:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    texts = " ".join(first["flashes"])
    assert first["committed"] and "Kea CA rotated" in texts, texts
    assert "could not be updated" in texts and "finishes it" in texts, texts
    assert first["categories"] == ["rotation-pending"], first["categories"]
    out, proc = st.jen_py(S22P2_SCRIPT, timeout=200)
    second = emitted(out)
    assert second is not None, f"no result from Health:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    assert second["before"] == ["rotation-pending"] and "is unfinished" in second["health"][1], (
        second
    )  # Health only READS and names it
    assert second["categories"] == ["tls-superseded"], second
    # remove, then set up again: the same recovery 22m ends with
    out, proc = st.jen_py(S22M3_SCRIPT, timeout=500)
    assert emitted(out) is not None, f"no result from the removal:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    ip = st.container_ip(st.KEA_A)
    out, proc = _s22_run("write-ok", scheme="https", port="8014", probe=f"https://{ip}:8014")
    recovered = emitted(out)
    assert recovered is not None and recovered["answers"] is True, (recovered, proc.stderr[-1500:])
    st.wait_for(lambda: st.kea_answers("kea-b"), timeout=60, what="kea-b answering on its own socket")


# NOTE (Q202): 22q is defined with 22l-22p, before 22i, for the same reason: it needs a healthy CA and kea-a on its https socket.
S22Q_SCRIPT = r"""
import contextlib, hashlib, inspect, os, types
from unittest import mock
from jen.routes.settings import infrastructure as infra
from jen.services import capabilities, kea_host, kea_tls

flashes = []
ca = kea_tls.ca_paths()[0]
client = kea_tls.client_paths()
one = extensions.KEA_SERVERS[0]
# a SECOND record for the SAME daemon, parked (its address is http: it is not a target): its certificate was issued for the machine kea-a's SSH host names
twin = {"id": 2, "name": "kea-twin", "ssh_host": one.get("ssh_host") or "kea-a"}
kea_tls.issue_server_cert(twin, "dhcp4", "__ADDR__")
urls = {1: "https://__ADDR__:8014", 2: "http://__ADDR__:8014"}


def records(sid):
    out = {}
    for base in (kea_tls.server_copy_path(sid, "dhcp4"), kea_tls.server_key_path(sid, "dhcp4")):
        for suffix in ("", ".prev", ".stale"):
            out[os.path.basename(base) + suffix] = (
                hashlib.sha256(open(base + suffix, "rb").read()).hexdigest() if os.path.lexists(base + suffix) else None
            )
    return out


calls = []
real_helper = kea_host.helper_call
before = {"records": {sid: records(sid) for sid in (1, 2)}, "files": {p: hashlib.sha256(open(p, "rb").read()).hexdigest() for p in (ca, kea_tls.ca_paths()[1], client[0], client[1])}}
view = inspect.unwrap(infra.rotate_kea_ca)
with app.test_request_context(method="POST"), contextlib.ExitStack() as stack:
    stack.enter_context(mock.patch.object(infra, "flash", lambda text, style="message": flashes.append(str(text))))
    stack.enter_context(mock.patch.object(extensions, "KEA_SERVERS", [one, twin]))
    stack.enter_context(mock.patch.object(infra, "_service_url", lambda server, service: urls[server["id"]] if service == "dhcp4" else ""))
    stack.enter_context(mock.patch.object(infra, "_configured_url", lambda server, service: urls[server["id"]] if service == "dhcp4" else ""))
    stack.enter_context(mock.patch.object(kea_host, "helper_call", lambda *a, **k: calls.append(a[1:3]) or real_helper(*a, **k)))
    stack.enter_context(mock.patch.object(capabilities, "for_server", lambda sid, *a, **k: types.SimpleNamespace(tls=True)))
    view()
after = {"records": {sid: records(sid) for sid in (1, 2)}, "files": {p: hashlib.sha256(open(p, "rb").read()).hexdigest() for p in before["files"]}}
emit({
    "flashes": flashes,
    "records_unchanged": before["records"] == after["records"],
    "jen_files_unchanged": before["files"] == after["files"],
    "helper_calls": len(calls),
    "staging_left": [f for f in os.listdir(os.path.dirname(ca)) if f.endswith(".next")],
})
kea_tls.discard_local_record(2, "dhcp4")
"""


def test_22_q_a_parked_twin_of_the_target_refuses_the_rotation_and_no_daemon_is_touched(stack):
    """REMOTE-001 section 6c / Q202 (AR4): kea-a is really on an https socket Jen issued the certificate for. A SECOND server record names kea-a's SSH host and is parked (an http address) - the
    certificate a rotation installs on kea-a's fixed remote paths would replace the one that record holds, and the rotation reported success. Now the rotation asks the setup's own question of every target
    over the parked records too: REFUSED before staging with the sentence naming both records, the helper is never called, every record is byte-equal, Jen's CA and client pair are unchanged, and both
    daemons' TLS files and kea-a's daemon config are the baseline. (The stack has one https endpoint, so the twin shares ITS machine; kea-b's folder is asserted untouched as in 22n.)"""
    out, proc = _s22_run("write-ok", scheme="https", port="8014")
    assert emitted(out) is not None, f"no result from the https setup:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    baseline = _s22_host_state()
    baseline_b = _s22_kea_b_tls()
    ip = st.container_ip(st.KEA_A)
    out, proc = st.jen_py(S22Q_SCRIPT.replace("__ADDR__", ip), timeout=500)
    result = emitted(out)
    assert result is not None, f"no result from the rotation:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    texts = " ".join(result["flashes"])
    assert "Rotate refused" in texts and "kea-twin already manages kea-dhcp4 on" in texts, texts
    assert "one daemon, two records" in texts and "Kea CA rotated" not in texts, texts
    assert result["helper_calls"] == 0, "INVARIANT: the helper is not called before the refusal"
    assert result["records_unchanged"], "INVARIANT: a refusal changes none of the Jen-side records of any daemon"
    assert result["jen_files_unchanged"] and result["staging_left"] == [], (
        "INVARIANT: a refusal changes nothing on the Jen host"
    )
    after = _s22_host_state()
    for name in S22_TLS_FILES:
        assert after[name] == baseline[name], f"INVARIANT: {name} on kea-a is the baseline"
    assert json.loads(after["conf"]) == json.loads(baseline["conf"]), "INVARIANT: kea-a's daemon config is the baseline"
    assert _s22_kea_b_tls() == baseline_b, "INVARIANT: kea-b's TLS folder is untouched"
    st.wait_for(lambda: st.kea_answers("kea-b"), timeout=60, what="kea-b answering on its own socket")


# NOTE (Q203): 22r and 22s are defined with 22l-22q, before 22i, for the same reason: they need a healthy CA and kea-a on its https socket.
S22R_COMMON = r"""
import base64, contextlib, hashlib, inspect, os, socket, ssl, tempfile
from unittest import mock
import jen.config as jconfig
from jen.models import user as user_mod
from jen.routes.settings import infrastructure as infra
from jen.services import kea_changeset, kea_host, kea_tls

url = "https://__ADDR__:8014"
ca = kea_tls.ca_paths()[0]
client = kea_tls.client_paths()


def handshake(cafile):
    # an INDEPENDENT handshake: Python's own ssl against the daemon's socket with Jen's client pair - not Jen's Kea client, not the classifier's word
    context = ssl.create_default_context(cafile=cafile)
    context.load_cert_chain(client[0], client[1])
    try:
        with socket.create_connection(("__ADDR__", 8014), timeout=15) as raw, context.wrap_socket(raw, server_hostname="__ADDR__"):
            return True
    except (ssl.SSLError, OSError):
        return False


def notes():
    return sorted((str(i.get("server_id")), i.get("service"), i.get("category"), i.get("ca_fingerprint", "")) for i in kea_changeset.recovery_incidents(strict=True))


def rotate(flashes, helper_calls, down=False):
    view = inspect.unwrap(infra.rotate_kea_ca)
    real_helper = kea_host.helper_call
    real_get = user_mod.get_global_setting

    def unreadable(key, default="", strict=False):
        if strict:
            raise RuntimeError("the settings table cannot be read (the fault)")
        return real_get(key, default)

    with app.test_request_context(method="POST"), contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.object(infra, "flash", lambda text, style="message": flashes.append(str(text))))
        stack.enter_context(mock.patch.object(extensions, "KEA_API_CA", ca))  # (the https setup's Jen-side write is a stand-in, as in 22e and 22g)
        stack.enter_context(mock.patch.object(infra, "_service_url", lambda server, service: url if (server.get("id"), service) == (1, "dhcp4") else ""))
        stack.enter_context(mock.patch.object(infra, "_configured_url", lambda server, service: url if (server.get("id"), service) == (1, "dhcp4") else ""))
        stack.enter_context(mock.patch.object(infra, "_daemon_creds", lambda server, service, url="": ("sysuser", "syspass-123")))
        stack.enter_context(mock.patch.object(jconfig.app_config, "write_values", lambda *a, **k: None))
        stack.enter_context(mock.patch.object(kea_host, "helper_call", lambda *a, **k: helper_calls.append(a[1:3]) or real_helper(*a, **k)))
        if down:
            stack.enter_context(mock.patch.object(user_mod, "get_global_setting", unreadable))
        view()
"""

S22R1_SCRIPT = (
    S22R_COMMON
    + r"""
flashes, helper_calls = [], []
ca_a = open(ca, "rb").read()
fingerprint = kea_tls.live_ca_fingerprint()
# a note of an earlier rotation's, written under the live CA (CA-A) and left unresolved: the rotation that wrote it did not finish
stored = kea_changeset.record_attention(1, "dhcp4", "an earlier rotation's bookkeeping", "rotation-pending", server_name="kea-a", ca_fingerprint=fingerprint)
before = {"notes": notes(), "files": {p: hashlib.sha256(open(p, "rb").read()).hexdigest() for p in (ca, kea_tls.ca_paths()[1], client[0], client[1])}}
rotate(flashes, helper_calls, down=True)  # the store is made unreadable for this request
after = {"notes": notes(), "files": {p: hashlib.sha256(open(p, "rb").read()).hexdigest() for p in before["files"]}}
emit({
    "stored": stored,
    "flashes": flashes,
    "helper_calls": len(helper_calls),
    "notes_before": before["notes"],
    "notes_after": after["notes"],
    "jen_files_unchanged": before["files"] == after["files"],
    "staging_left": [f for f in os.listdir(os.path.dirname(ca)) if f.endswith(".next")],
    "answers_on_ca_a": handshake(ca),
    "ca_a": base64.b64encode(ca_a).decode(),
    "fingerprint": fingerprint,
})
"""
)

S22R2_SCRIPT = (
    S22R_COMMON
    + r"""
flashes, helper_calls = [], []
ca_a = base64.b64decode("__CAA__")
caa_file = os.path.join(tempfile.mkdtemp(prefix="caa-"), "ca-a.crt")
open(caa_file, "wb").write(ca_a)
survived = notes()  # after the restart of Jen: the settings table is the store
rotate(flashes, helper_calls)  # the store is back
emit({
    "survived": survived,
    "flashes": flashes,
    "notes_after": notes(),
    "helper_calls": len(helper_calls),
    "ca_changed": open(ca, "rb").read() != ca_a,
    "answers_on_ca_b": handshake(ca),
    "answers_on_ca_a": handshake(caa_file),
    "local_issued_by_live_ca": kea_tls.issued_by(kea_tls.server_copy_path(1, "dhcp4"), ca),
})
"""
)


def test_22_r_a_second_rotation_over_an_unresolved_note_with_the_store_down_refuses_and_the_note_survives_a_restart_of_jen(
    stack,
):
    """REMOTE-001 section 6a / Q202 (AR1, AR8) / Q203 (AS8): kea-a is really on an https socket Jen issued the certificate for. A `rotation-pending` note written under CA-A is left unresolved. The store (the
    `settings` table) is then made unreadable for one rotation request: the rotation is REFUSED before it stages anything - the helper is never called, Jen's CA and client pair are byte-equal, kea-a's
    TLS files and daemon config and kea-b's TLS folder are the baseline, and kea-a still answers on CA-A to an independent handshake. `docker restart jen`: the note is still there. With the store back,
    the next Rotate reconciles the note from Jen's files (the live CA is the one it was written under, so it is simply dropped) and the rotation proceeds: kea-a answers on CA-B and no longer on CA-A,
    both by an independent handshake. Stand-ins: no systemd (the helper restarts the daemon by its own means); the store fault is a patch of the strict read in Jen's process for the one request, the
    kind 22p uses; the stack has ONE https endpoint, so the second daemon (kea-b) is asserted untouched as in 22n, not rotated."""
    out, proc = _s22_run("write-ok", scheme="https", port="8014")
    assert emitted(out) is not None, f"no result from the https setup:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    baseline = _s22_host_state()
    baseline_b = _s22_kea_b_tls()
    ip = st.container_ip(st.KEA_A)
    out, proc = st.jen_py(S22R1_SCRIPT.replace("__ADDR__", ip), timeout=500)
    first = emitted(out)
    assert first is not None, f"no result from the refused rotation:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    texts = " ".join(first["flashes"])
    assert first["stored"] is True and len(first["notes_before"]) == 1, first
    assert "Rotate refused" in texts and "could not be read" in texts and "Kea CA rotated" not in texts, texts
    assert first["helper_calls"] == 0, "INVARIANT: the helper is not called before the refusal"
    assert first["jen_files_unchanged"] and first["staging_left"] == [], (
        "INVARIANT: a refusal changes nothing on the Jen host"
    )
    assert first["notes_after"] == first["notes_before"], "INVARIANT: the note is byte for byte what it was"
    assert first["answers_on_ca_a"] is True, "INVARIANT: kea-a still answers on CA-A (an independent handshake)"
    after = _s22_host_state()
    for name in S22_TLS_FILES:
        assert after[name] == baseline[name], f"INVARIANT: {name} on kea-a is the baseline"
    assert json.loads(after["conf"]) == json.loads(baseline["conf"]), "INVARIANT: kea-a's daemon config is the baseline"
    assert _s22_kea_b_tls() == baseline_b, "INVARIANT: kea-b's TLS folder is untouched"
    st.wait_for(lambda: st.kea_answers("kea-b"), timeout=60, what="kea-b answering on its own socket")

    st.run(["docker", "restart", st.JEN])
    st.wait_jen_healthy(timeout=180)

    out, proc = st.jen_py(S22R2_SCRIPT.replace("__ADDR__", ip).replace("__CAA__", first["ca_a"]), timeout=500)
    second = emitted(out)
    assert second is not None, (
        f"no result from the rotation after the restart:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    )
    assert second["survived"] == first["notes_before"], "INVARIANT: the note survived the restart of Jen"
    texts = " ".join(second["flashes"])
    assert "Kea CA rotated" in texts and "Rotate refused" not in texts, texts
    assert second["notes_after"] == [], "the next Rotate's reconcile finished the note and the rotation left none"
    assert second["ca_changed"] and second["helper_calls"] > 0
    assert second["answers_on_ca_b"] is True, "INVARIANT: kea-a answers on CA-B (an independent handshake)"
    assert second["answers_on_ca_a"] is False, "INVARIANT: and no longer on CA-A"
    assert second["local_issued_by_live_ca"], "INVARIANT: Jen's copy of the pair was issued by the CA Jen now trusts"
    host = _s22_host_state()
    assert host["server.crt"] != baseline["server.crt"] and host["server.crt"], "kea-a's certificate was replaced"
    assert _s22_kea_b_tls() == baseline_b, "INVARIANT: kea-b's TLS folder is still untouched"
    st.wait_for(lambda: st.kea_answers("kea-b"), timeout=60, what="kea-b answering on its own socket")


S22S_SCRIPT = r"""
import base64, contextlib, hashlib, inspect, os
from unittest import mock
import jen.config as jconfig
from jen.routes.settings import infrastructure as infra
from jen.services import kea_host, kea_tls

url = "https://__ADDR__:8014"
ca = kea_tls.ca_paths()[0]
client = kea_tls.client_paths()
crt, key = kea_tls.server_copy_path(1, "dhcp4"), kea_tls.server_key_path(1, "dhcp4")
saved = {p: open(p, "rb").read() for p in (crt, key)}
# a hand-placed Jen-signed certificate that names NOTHING (no subject alternative name) in kea-a's local record - made by the library, signed by the live CA, a real pair
ca_cert, ca_key = kea_tls._load_ca()
new_key = kea_tls._new_key()
nameless = kea_tls._leaf(ca_cert, ca_key, new_key, "kea-dhcp4 nameless", [], client=False)
kea_tls.commit_issued(1, "dhcp4", {"ca.crt": kea_tls._cert_pem(ca_cert).decode(), "server.crt": kea_tls._cert_pem(nameless).decode(), "server.key": kea_tls._key_pem(new_key).decode()})
flashes, helper_calls = [], []
state = kea_tls.record_state(1, "dhcp4", server=extensions.KEA_SERVERS[0], url=url)
before = {p: hashlib.sha256(open(p, "rb").read()).hexdigest() for p in (ca, kea_tls.ca_paths()[1], client[0], client[1])}
real_helper = kea_host.helper_call
view = inspect.unwrap(infra.rotate_kea_ca)
try:
    with app.test_request_context(method="POST"), contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.object(infra, "flash", lambda text, style="message": flashes.append(str(text))))
        stack.enter_context(mock.patch.object(extensions, "KEA_API_CA", ca))
        stack.enter_context(mock.patch.object(infra, "_service_url", lambda server, service: url if (server.get("id"), service) == (1, "dhcp4") else ""))
        stack.enter_context(mock.patch.object(infra, "_configured_url", lambda server, service: url if (server.get("id"), service) == (1, "dhcp4") else ""))
        stack.enter_context(mock.patch.object(infra, "_daemon_creds", lambda server, service, url="": ("sysuser", "syspass-123")))
        stack.enter_context(mock.patch.object(jconfig.app_config, "write_values", lambda *a, **k: None))
        stack.enter_context(mock.patch.object(kea_host, "helper_call", lambda *a, **k: helper_calls.append(a[1:3]) or real_helper(*a, **k)))
        view()
    after = {p: hashlib.sha256(open(p, "rb").read()).hexdigest() for p in before}
    version, _err = infra._probe_after_restart(url, "sysuser", "syspass-123", "dhcp4", verify=ca, cert=client)
    result = {
        "state": list(state),
        "flashes": flashes,
        "helper_calls": len(helper_calls),
        "jen_files_unchanged": before == after,
        "staging_left": [f for f in os.listdir(os.path.dirname(ca)) if f.endswith(".next")],
        "answers": bool(version),
    }
finally:
    for path, data in saved.items():  # the scenario's own record goes away: the scenarios after it start from the record the setup wrote
        with open(path, "wb") as f:
            f.write(data)
emit(dict(result, restored_state=list(kea_tls.record_state(1, "dhcp4", server=extensions.KEA_SERVERS[0], url=url))))
"""


def test_22_s_a_hand_placed_certificate_that_names_nothing_refuses_the_rotation_before_the_daemon_is_touched(stack):
    """REMOTE-001 section 6b / Q202 (AR2) / Q203 (AS8): kea-a is really on an https socket Jen issued the certificate for. A Jen-signed certificate with NO subject alternative name is placed (the library
    builds it, the live CA signs it, a real pair) as kea-a's record. Rotate is REFUSED before it stages or installs anything, with AR2's sentence (it names no address and no machine), the helper is never
    called, Jen's CA and client pair are byte-equal, and kea-a's TLS files and daemon config are the baseline and it still answers. The record is put back afterward."""
    out, proc = _s22_run("write-ok", scheme="https", port="8014")
    assert emitted(out) is not None, f"no result from the https setup:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    baseline = _s22_host_state()
    baseline_b = _s22_kea_b_tls()
    ip = st.container_ip(st.KEA_A)
    out, proc = st.jen_py(S22S_SCRIPT.replace("__ADDR__", ip), timeout=500)
    result = emitted(out)
    assert result is not None, f"no result from the rotation:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    texts = " ".join(result["flashes"])
    assert result["state"][0] == "refuse" and "names no address and no machine" in result["state"][1], result["state"]
    assert "Rotate refused" in texts and "names no address and no machine" in texts and "Kea CA rotated" not in texts, (
        texts
    )
    assert result["helper_calls"] == 0, "INVARIANT: the helper is not called before the refusal"
    assert result["jen_files_unchanged"] and result["staging_left"] == [], (
        "INVARIANT: a refusal changes nothing on the Jen host"
    )
    assert result["answers"] is True, "INVARIANT: kea-a still answers Jen over its https socket"
    assert result["restored_state"][0] == "jen", result["restored_state"]
    after = _s22_host_state()
    for name in S22_TLS_FILES:
        assert after[name] == baseline[name], f"INVARIANT: {name} on kea-a is the baseline"
    assert json.loads(after["conf"]) == json.loads(baseline["conf"]), "INVARIANT: kea-a's daemon config is the baseline"
    assert _s22_kea_b_tls() == baseline_b, "INVARIANT: kea-b's TLS folder is untouched"
    st.wait_for(lambda: st.kea_answers("kea-b"), timeout=60, what="kea-b answering on its own socket")


def test_22_m_a_daemon_a_rotation_left_behind_is_a_fact_the_setup_names_the_action_and_removal_with_a_setup_recovers(
    stack,
):
    """REMOTE-001 section 6 / Q199 (AO1): kea-a is really on an https socket Jen issued the certificate for; its server is then not an https endpoint in Jen's configuration (Control Agent mode) - PARKED. A
    rotation succeeds with nothing to rotate and the daemon is left on the CA Jen replaced: that is `tls-superseded` on Servers and in Health, not a flash. Switched back to https, the setup finds its
    socket already in the config and says its certificate is from a CA Jen no longer trusts and to remove the socket and set it up again - not the firewall question, not `probe-pending`. The removal
    ends the fact and drops the record; the setup that follows issues a pair from the current CA and the endpoint answers."""
    out, proc = _s22_run("write-ok", scheme="https", port="8014")
    assert emitted(out) is not None, f"no result from the https setup:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    baseline = _s22_host_state()
    out, proc = st.jen_py(S22M1_SCRIPT, timeout=500)
    parked = emitted(out)
    assert parked is not None, f"no result from the rotation:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    texts = " ".join(parked["flashes"])
    assert "Kea CA rotated" in texts and "Parked, not rotated" in texts and "1-dhcp4" in texts, texts
    assert parked["ca_changed"], "the rotation replaced Jen's CA"
    assert [1, "dhcp4", "tls-superseded"] in [list(i) for i in parked["incidents"]], parked["incidents"]
    assert (
        parked["health"][0] in ("warn", "fail")
        and "is parked and its daemon still runs a certificate from the CA Jen replaced" in parked["health"][1]
    ), parked["health"]
    assert parked["record_state"][0] == "refuse" and "earlier Jen CA" in parked["record_state"][1], parked[
        "record_state"
    ]
    left = _s22_host_state()
    for name in S22_TLS_FILES:
        assert left[name] == baseline[name], (
            f"INVARIANT: {name} on kea-a is the baseline (a parked daemon is not touched by a rotation)"
        )
    # switched back to https: the socket is already in the daemon's config
    out, proc = _s22_run("write-ok", scheme="https", port="8014")
    again = emitted(out)
    assert again is not None, f"no result from the second setup:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    again_texts = " ".join(again["flashes"])
    assert "the socket is there but its certificate is from a CA Jen no longer trusts" in again_texts, again_texts
    assert "remove the direct socket and set it up again" in again_texts
    assert "firewall" not in again_texts and "reachable from here" not in again_texts, again_texts
    out, proc = st.jen_py(S22M2_SCRIPT, timeout=200)
    incidents = emitted(out)["incidents"]
    assert [1, "dhcp4", "tls-superseded"] in [list(i) for i in incidents] and not [
        i for i in incidents if i[2] == "probe-pending"
    ], incidents
    # remove, then set up again
    out, proc = st.jen_py(S22M3_SCRIPT, timeout=500)
    removed = emitted(out)
    assert removed is not None, f"no result from the removal:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    assert not [i for i in removed["incidents"] if i[2] in ("tls-superseded", "record-forgotten")], removed["incidents"]
    assert removed["record_files"] == [], removed["record_files"]
    ip = st.container_ip(st.KEA_A)
    out, proc = _s22_run("write-ok", scheme="https", port="8014", probe=f"https://{ip}:8014")
    recovered = emitted(out)
    assert recovered is not None and recovered["answers"] is True, (recovered, proc.stderr[-1500:])
    out, proc = st.jen_py(S22M4_SCRIPT, timeout=200)
    assert emitted(out)["record_state"][0] == "jen", emitted(out)
    st.wait_for(lambda: st.kea_answers("kea-b"), timeout=60, what="kea-b answering on its own socket")


S22I_BLOCK_SCRIPT = r"""
import hashlib, os, shutil
from jen.services import kea_tls

crt, key = kea_tls.ca_paths()
client = kea_tls.client_paths()
before = {p: hashlib.sha256(open(p, "rb").read()).hexdigest() for p in (crt, client[0], client[1])}
shutil.rmtree(kea_tls._copies_dir())  # the record directory is gone ...
os.unlink(key)  # ... and the CA's key with it: the common wiped-directory recovery world
os.chmod(kea_tls.SSL_DIR, 0o500)  # ... and the SSL folder is read-only
effective = True
try:
    probe = os.path.join(kea_tls.SSL_DIR, ".probe-is-the-folder-really-read-only")
    os.close(os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    os.unlink(probe)
    effective = False  # a privileged account writes anyway: the scenario cannot say anything here
except OSError:
    pass
emit({"effective": effective, "before": before, "state": kea_tls.ca_state()})
"""


S22I_RESTORE_SCRIPT = r"""
import os
from jen.services import kea_tls

os.chmod(kea_tls.SSL_DIR, 0o750)
emit({"restored": os.access(kea_tls.SSL_DIR, os.W_OK)})
"""


S22I_ROTATE_SCRIPT = r"""
import contextlib, hashlib, inspect
from unittest import mock
import jen.config as jconfig
from jen.routes.settings import infrastructure as infra
from jen.services import kea_tls

flashes = []
url = "https://__ADDR__:8014"
ca = kea_tls.ca_paths()[0]
ca_before = hashlib.sha256(open(ca, "rb").read()).hexdigest()
view = inspect.unwrap(infra.rotate_kea_ca)
with app.test_request_context(method="POST", data={"acknowledge_damaged_ca": "1"}), contextlib.ExitStack() as stack:
    stack.enter_context(mock.patch.object(infra, "flash", lambda text, style="message": flashes.append(str(text))))
    stack.enter_context(mock.patch.object(extensions, "KEA_API_CA", ca))
    stack.enter_context(mock.patch.object(infra, "_service_url", lambda server, service: url if (server.get("id"), service) == (1, "dhcp4") else ""))
    stack.enter_context(mock.patch.object(infra, "_configured_url", lambda server, service: url if (server.get("id"), service) == (1, "dhcp4") else ""))
    stack.enter_context(mock.patch.object(infra, "_daemon_creds", lambda server, service, url="": ("sysuser", "syspass-123")))
    stack.enter_context(mock.patch.object(jconfig.app_config, "write_values", lambda *a, **k: flashes.append("WRITE_VALUES WAS CALLED")))
    view()
emit({
    "flashes": flashes,
    "ca_changed": ca_before != hashlib.sha256(open(ca, "rb").read()).hexdigest(),
    "state": kea_tls.ca_state(),
})
"""


def test_22_i_a_recovery_that_cannot_write_its_certificate_records_is_refused_before_any_host_changes(stack):
    """REMOTE-001 / Q194 (AJ2, the P1/P2): kea-a is really on an https socket Jen issued the certificate for. On the Jen host `kea-servers/` is removed, the CA key is gone (the recovery world) and
    `/etc/jen/ssl` is made read-only. An acknowledged recovery used to ask whether the record directory was writable only when LISTING it raised - the directory was missing, so it never asked,
    staged, installed on kea-a and restarted it, and could not keep its copy: the daemon was cut off. Now the inventory CREATES the directory to prove it can (and cannot): the recovery is REFUSED
    before any host changes - both of kea-a's TLS files and its daemon config are byte-for-byte the baseline, Jen's CA certificate and client pair are byte-equal, and nothing was staged."""
    out, proc = _s22_run("write-ok", scheme="https", port="8014")
    assert emitted(out) is not None, f"no result from the https setup:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    baseline = _s22_host_state()
    out, proc = st.jen_py(S22I_BLOCK_SCRIPT, timeout=200)
    blocked = emitted(out)
    assert blocked is not None, (proc.stdout[-1500:], proc.stderr[-1500:])
    try:
        if not blocked["effective"]:
            st.jen_py(S22I_RESTORE_SCRIPT, timeout=200)
            pytest.skip("the Jen container's account is privileged: a read-only folder does not stop it writing")
        ip = st.container_ip(st.KEA_A)
        out, proc = st.jen_py(S22I_ROTATE_SCRIPT.replace("__ADDR__", ip), timeout=500)
        result = emitted(out)
        assert result is not None, f"no result from the recovery:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
        texts = " ".join(result["flashes"])
        assert "Rotate refused" in texts and "cannot write its certificate records" in texts, texts
        assert "Kea CA rotated" not in texts and not result["ca_changed"], "INVARIANT: nothing was rotated"
        after = _s22_host_state()
        for name in S22_TLS_FILES:
            assert after[name] == baseline[name], f"INVARIANT: {name} on kea-a is the baseline"
        assert json.loads(after["conf"]) == json.loads(baseline["conf"]), (
            "INVARIANT: kea-a's daemon config is the baseline"
        )
        out, proc = st.jen_py(S22H_CHECK_SCRIPT, timeout=200)
        local = emitted(out)
        assert local["after"] == blocked["before"], "INVARIANT: Jen's CA certificate and client pair are byte-equal"
    finally:
        st.jen_py(S22I_RESTORE_SCRIPT, timeout=200)
    st.wait_for(lambda: st.kea_answers("kea-b"), timeout=60, what="kea-b answering on its own socket")


S22J_DAMAGE_SCRIPT = r"""
import datetime, hashlib
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtendedKeyUsageOID
from jen.services import health, kea_tls

crt, key = kea_tls.ca_paths()
client = kea_tls.client_paths()
ca_key = kea_tls._new_key()
name = kea_tls._name("An operator's CA restricted to client authentication")
now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
cert = (
    x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(ca_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=3650))
    .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
    .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), critical=True)
    .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
    .sign(ca_key, hashes.SHA256())
)
# a CA that parses, pairs, is a CA by purpose and validity, is self-signed - and whose EKU leaves out serverAuth: `openssl verify -purpose sslserver` says "unsuitable certificate purpose"
kea_tls.write_atomically(key, kea_tls._key_pem(ca_key), 0o600)
kea_tls.write_atomically(crt, kea_tls._cert_pem(cert), 0o644)
before = {p: hashlib.sha256(open(p, "rb").read()).hexdigest() for p in (crt, client[0], client[1])}
row = health._kea_tls_expiry({})
emit({"state": kea_tls.ca_state(), "before": before, "health": [row.status, row.detail]})
"""


def test_22_j_a_ca_a_real_verifier_rejects_refuses_an_https_setup_and_health_names_the_restriction(stack):
    """REMOTE-001 / Q196 (AL1, the P1 and the class): kea-a is really on an https socket Jen issued the certificate for; the CA at Jen's path is then replaced by an operator's CA that parses, pairs, is a CA by
    purpose and validity - and is restricted by its Extended Key Usage to clientAuth, so a server certificate issued from it fails `openssl verify -purpose sslserver`. Beta.26 called it healthy (it checked a
    list of extensions and never the EKU). Now `ca_identity` ends with the chain verifier over throwaway leaves of both purposes: Health fails and names the restriction, an https setup is REFUSED before
    anything is sent to a host - kea-a's TLS files and daemon config are byte-for-byte the baseline - and Jen's CA certificate and client pair are byte-equal after it."""
    out, proc = _s22_run("write-ok", scheme="https", port="8014")
    assert emitted(out) is not None, f"no result from the https setup:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    baseline = _s22_host_state()
    out, proc = st.jen_py(S22J_DAMAGE_SCRIPT, timeout=200)
    damaged = emitted(out)
    assert damaged is not None, (proc.stdout[-1500:], proc.stderr[-1500:])
    assert damaged["state"][0] == "damaged" and "sslserver" in damaged["state"][1], damaged["state"]
    assert damaged["health"][0] == "fail" and "the verifier rejects" in damaged["health"][1], damaged["health"]
    out, proc = _s22_run("write-ok", scheme="https", port="8014")
    result = emitted(out)
    assert result is not None, f"no result from the refused setup:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    texts = " ".join(result["flashes"])
    assert "Jen's CA is damaged" in texts and "sslserver" in texts, texts
    after = _s22_host_state()
    for name in S22_TLS_FILES:
        assert after[name] == baseline[name], f"INVARIANT: {name} on kea-a is the baseline"
    assert json.loads(after["conf"]) == json.loads(baseline["conf"]), "INVARIANT: kea-a's daemon config is the baseline"
    out, proc = st.jen_py(S22H_CHECK_SCRIPT, timeout=200)
    local = emitted(out)
    assert local["state"][0] == "damaged", local
    assert local["after"] == damaged["before"], "INVARIANT: Jen's CA certificate and client pair are byte-equal"
    st.wait_for(lambda: st.kea_answers("kea-b"), timeout=60, what="kea-b answering on its own socket")


S22K_DAMAGE_SCRIPT = S22J_DAMAGE_SCRIPT.replace(
    "ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH])",
    "ExtendedKeyUsage([ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE])",
).replace(
    "An operator's CA restricted to client authentication", "An operator's CA whose only usage is anyExtendedKeyUsage"
)


def test_22_k_a_ca_whose_only_usage_is_any_extended_key_usage_refuses_an_https_setup_naming_the_daemons_verifier(stack):
    """REMOTE-001 / Q197 (AM1): the first pre-reviewer pass found a CA shape Jen's library verifier called healthy while BOTH real stacks reject every leaf Jen issues from it: a CA whose Extended Key Usage
    is `anyExtendedKeyUsage` alone (OpenSSL - the daemon's library - ignores it on a CA: `openssl verify -purpose sslserver` says "unsuitable certificate purpose", and a handshake fails
    CERTIFICATE_VERIFY_FAILED). kea-a is really on an https socket Jen issued the certificate for; the CA at Jen's path is replaced by that CA. Now it is damaged: Health fails and says why, an https setup is
    REFUSED before anything is sent to a host, kea-a's TLS files and daemon config are byte-for-byte the baseline, and Jen's CA certificate and client pair are byte-equal after it."""
    out, proc = _s22_run("write-ok", scheme="https", port="8014")
    assert emitted(out) is not None, f"no result from the https setup:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    baseline = _s22_host_state()
    out, proc = st.jen_py(S22K_DAMAGE_SCRIPT, timeout=200)
    damaged = emitted(out)
    assert damaged is not None, (proc.stdout[-1500:], proc.stderr[-1500:])
    assert damaged["state"][0] == "damaged" and "anyExtendedKeyUsage does not count" in damaged["state"][1], damaged[
        "state"
    ]
    assert damaged["health"][0] == "fail" and "OpenSSL ignores it on a CA" in damaged["health"][1], damaged["health"]
    out, proc = _s22_run("write-ok", scheme="https", port="8014")
    result = emitted(out)
    assert result is not None, f"no result from the refused setup:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    texts = " ".join(result["flashes"])
    assert "Jen's CA is damaged" in texts and "the verifier rejects" in texts and "OpenSSL ignores it" in texts, texts
    after = _s22_host_state()
    for name in S22_TLS_FILES:
        assert after[name] == baseline[name], f"INVARIANT: {name} on kea-a is the baseline"
    assert json.loads(after["conf"]) == json.loads(baseline["conf"]), "INVARIANT: kea-a's daemon config is the baseline"
    out, proc = st.jen_py(S22H_CHECK_SCRIPT, timeout=200)
    local = emitted(out)
    assert local["state"][0] == "damaged", local
    assert local["after"] == damaged["before"], "INVARIANT: Jen's CA certificate and client pair are byte-equal"
    st.wait_for(lambda: st.kea_answers("kea-b"), timeout=60, what="kea-b answering on its own socket")


# ── 23. Q212: a change over the daemon's own API, with a file-path server beside it ─────────────────────────────────────────

API_AND_FILE_RESTART_FAILS = (
    CHANGESET_PRELUDE
    + """
from datetime import datetime, timezone
from jen.services import kea_api_config as api

servers = {s["name"]: s for s in extensions.KEA_SERVERS}
a = {**servers["kea-a"], "config_transport": "api"}
a.pop("ssh_host", None)  # kea-a is changed over its API with no SSH (the operator's "no SSH" case); kea-b keeps the file path
b = {**servers["kea-b"], "config_transport": "file"}
now = datetime.now(timezone.utc).isoformat(timespec="seconds")
api.store_probe(a["id"], {"at": now, "config_api": True, "consented_at": now, "bound": api._bound(a)})  # the operator has read the card's facts once (a stored result names the endpoint it was read from: Q218 BH3 d)

real_action, seen = kea_host.service_action, {"b": 0}

def hooked(server, service, action, *args, **kw):
    if action == "restart" and server["name"] == "kea-b":
        seen["b"] += 1
        if seen["b"] == 1:
            return {"ok": False, "detail": "unit failed to restart (system test)"}  # only the FIRST restart of kea-b fails; the compensation's succeeds
    return real_action(server, service, action, *args, **kw)

kea_host.service_action = hooked
try:
    before = api.hash(a, "dhcp4")
    res = cs.apply_change("dhcp4", mutate, "system-test api+file", servers=[a, b])
    emit(
        {
            "status": res.status,
            "last_code": res.last_code,
            "lines": [l[1] for l in res.lines],
            "restart_failures": res.restart_failures,
            "needs_hands": res.needs_hands,
            "a_before": before,
            "a_after": api.hash(a, "dhcp4"),
        }
    )
except Exception as e:
    emit({"raised": type(e).__name__ + ": " + str(e)[:300]})
"""
)

API_WRITE_REFUSED = (
    CHANGESET_PRELUDE
    + """
from datetime import datetime, timezone
from jen.services import kea_api_config as api

a = {**[s for s in extensions.KEA_SERVERS if s["name"] == "kea-a"][0], "config_transport": "api"}
a.pop("ssh_host", None)
now = datetime.now(timezone.utc).isoformat(timespec="seconds")
api.store_probe(a["id"], {"at": now, "config_api": True, "consented_at": now, "bound": api._bound(a)})
try:
    before = api.hash(a, "dhcp4")
    first = cs.apply_change("dhcp4", mutate, "system-test write refused", servers=[a])
    refused = (api.stored_probe(a["id"]) or {}).get("refused")
    after_first = api.hash(a, "dhcp4")
    second = cs.apply_change("dhcp4", mutate, "system-test second change", servers=[a])
    emit(
        {
            "first": {"status": first.status, "lines": [l[1] for l in first.lines]},
            "refused": refused,
            "second": {"status": second.status, "last_code": second.last_code, "needs_hands": second.needs_hands, "lines": [l[1] for l in second.lines]},
            "a_before": before,
            "a_after_first": after_first,
        }
    )
except Exception as e:
    emit({"raised": type(e).__name__ + ": " + str(e)[:300]})
finally:
    api.clear_refusal(a["id"])
"""
)


def test_23_a_change_set_over_the_api_and_the_file_undoes_the_api_server_when_the_file_servers_restart_fails(stack):
    """Q212: kea-a is changed over its own API (no SSH), kea-b over the file path. kea-b's restart fails: kea-a is put back over the API, both daemons answer what they answered before, the result names kea-b.
    Then kea-a's file stops being writable (the stand-in is the file replaced by a directory: a container's root writes through a read-only mode): `config-write` is refused, the `config-set` is undone, the refusal
    is remembered, and the next change to kea-a is needs-hands before any read."""
    before_b = st.kea_command("kea-b", "config-hash-get")["arguments"]["hash"]
    objs, proc = st.jen_py(API_AND_FILE_RESTART_FAILS, check=False)
    result = emitted(objs)
    assert result is not None and "raised" not in result, (
        f"no usable result from the change set:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    )
    assert result["status"] == "rolled_back" and result["last_code"] == "restart-failed", result
    assert result["restart_failures"] == ["kea-b"], (
        f"INVARIANT: the result names the server whose restart failed: {result}"
    )
    assert result["a_before"] and result["a_after"] == result["a_before"], (
        "INVARIANT: the API server is back on the configuration it had (the daemon's own digest says so), put back over the API"
    )
    st.wait_for(lambda: st.kea_answers("kea-b"), timeout=90, what="kea-b answering after the compensation's restart")
    assert st.kea_command("kea-b", "config-hash-get")["arguments"]["hash"] == before_b, (
        "INVARIANT: the file server's daemon runs what it ran before"
    )
    assert json.loads(st.kea_conf_bytes(st.KEA_B)) == json.loads(st.BASELINE[st.KEA_B]), (
        "INVARIANT: the file server's file is what it was"
    )

    # the second half: kea-a cannot write its file
    st.sh(st.KEA_A, f"mv {st.KEA_CONF} {st.KEA_CONF}.orig && mkdir {st.KEA_CONF}")
    try:
        objs2, out = st.jen_py(API_WRITE_REFUSED, check=False)
    finally:
        st.sh(st.KEA_A, f"rmdir {st.KEA_CONF}; mv {st.KEA_CONF}.orig {st.KEA_CONF}", check=False)
    second_half = emitted(objs2)
    assert second_half is not None and "raised" not in second_half, (
        f"no usable result:\n{out.stdout[-1500:]}\n{out.stderr[-1500:]}"
    )
    texts = " ".join(second_half["first"]["lines"])
    assert second_half["first"]["status"] in ("aborted", "rolled_back") and "kea-a" in texts, second_half
    assert second_half["a_after_first"] == second_half["a_before"], (
        "INVARIANT: a write the daemon refused is undone - the daemon runs what it ran"
    )
    assert second_half["refused"], "INVARIANT: the refusal is remembered for the next change"
    assert second_half["second"]["status"] == "aborted" and second_half["second"]["last_code"] == "needs-hands", (
        second_half["second"]
    )
    assert second_half["second"]["needs_hands"] == ["kea-a"], second_half["second"]


# ── 24 and 25. the proof is the daemon's own clock: a hand edit nobody loaded is kept, one the daemon reloaded is rendered ──────────────────────────────────────────────

PROOF_CHANGE = (
    CHANGESET_PRELUDE
    + """
from datetime import datetime, timezone
from jen.services import kea_api_config as api

def lifetime(cfg):
    c = copy.deepcopy(cfg)
    c["Dhcp4"]["valid-lifetime"] = 5400
    return c, "ok"

a = {**[s for s in extensions.KEA_SERVERS if s["name"] == "kea-a"][0], "config_transport": "api"}
now = datetime.now(timezone.utc).isoformat(timespec="seconds")
api.store_probe(a["id"], {"at": now, "config_api": True, "consented_at": now, "bound": api._bound(a)})  # the operator has read the card's facts once
try:
    before = api.hash(a, "dhcp4")
    res = cs.apply_change("dhcp4", lifetime, "system-test the proof is the daemon's clock", servers=[a])
    emit({"status": res.status, "last_code": res.last_code, "lines": [l[1] for l in res.lines], "a_before": before, "a_after": api.hash(a, "dhcp4")})
except Exception as e:
    emit({"raised": type(e).__name__ + ": " + str(e)[:300]})
"""
)


def _s24_put_conf(conf):
    """The file on kea-a, replaced in place by `cat >` (the operator's editor: its mtime is now)."""
    st.dexec(st.KEA_A, "sh", "-c", f"cat > {st.KEA_CONF}", input=json.dumps(conf, indent=2), user="root")


def _s24_world():
    """kea-a runs a configuration whose subnet has a `valid-lifetime` of its own (3600) under a global of 7200, and the file on its host is that configuration - loaded: the daemon is told to
    reload it, and the reload moves the daemon's last load past the file's mtime."""
    conf = json.loads(st.BASELINE[st.KEA_A])
    conf["Dhcp4"]["valid-lifetime"] = 7200
    conf["Dhcp4"]["subnet4"][0]["valid-lifetime"] = 3600
    _s24_put_conf(conf)
    time.sleep(2)
    reloaded = st.kea_command("kea-a", "config-reload")
    assert reloaded and reloaded.get("result") == 0, f"kea-a would not reload the world's file: {reloaded}"
    return conf


def _s24_hand_edit(conf):
    """The operator deletes the subnet's `valid-lifetime: 3600` from the file on the host - AFTER the daemon's last load."""
    time.sleep(2)
    edited = json.loads(json.dumps(conf))
    del edited["Dhcp4"]["subnet4"][0]["valid-lifetime"]
    _s24_put_conf(edited)
    return edited


def _s24_conf_has_the_line():
    return "valid-lifetime" in json.loads(st.kea_conf_bytes(st.KEA_A))["Dhcp4"]["subnet4"][0]


def _s24_command_count(command):
    """How many times kea-a's own log says it received `command` (INFO: `COMMAND_RECEIVED`)."""
    p = st.sh(st.KEA_A, f"grep -c \"command '{command}'\" {st.KEA_LOG} || true", check=False)
    try:
        return int((p.stdout or "0").strip() or 0)
    except ValueError:
        return 0


def test_24_a_hand_edit_without_a_reload_is_refused_and_the_edit_survives(stack):
    """Q219 BI1 j (CFG-004, CFG-005): the file on kea-a was edited by hand AFTER the daemon's last load - a subnet's `valid-lifetime` deleted - and the daemon never reloaded it. A change over the API refuses: the
    line carries BOTH times (the file's, the daemon's last load), `config-write` is never sent (the daemon's own log counts none and the file is byte for byte what the operator left), and the deletion is
    still on the host. A model of Kea's defaults read this as agreement and put the line back (beta.3 and beta.4); the host's own clock does not."""
    conf = _s24_world()
    edited = _s24_hand_edit(conf)
    on_host = st.kea_conf_bytes(st.KEA_A)
    writes_before = _s24_command_count("config-write")
    objs, proc = st.jen_py(PROOF_CHANGE, check=False)
    result = emitted(objs)
    assert result is not None and "raised" not in result, (
        f"no usable result from the change set:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    )
    text = " ".join(result["lines"])
    assert result["status"] == "aborted", (
        f"INVARIANT: an unloaded edit stops the change before anything is sent: {result}"
    )
    assert "written at " in text and "last loaded its configuration at " in text, (
        f"INVARIANT: the refusal prints both times so the operator can see the order of events: {text}"
    )
    assert result["a_after"] == result["a_before"], "INVARIANT: nothing was set on the daemon"
    assert _s24_command_count("config-write") == writes_before, "INVARIANT: no config-write reached kea-a"
    assert st.kea_conf_bytes(st.KEA_A) == on_host and not _s24_conf_has_the_line(), (
        "INVARIANT: the operator's deletion is still on the host, byte for byte"
    )
    assert json.loads(on_host) == edited


def test_25_a_hand_edit_the_daemon_reloaded_is_accepted_and_rendered(stack):
    """Q219 BI1 j: the same edit, and the operator reloaded the daemon (`config-reload`): the daemon has loaded the file, so the change is accepted, ONE `config-write` renders the daemon's own configuration over
    it, and the file on the host is what the daemon runs."""
    conf = _s24_world()
    edited = _s24_hand_edit(conf)
    time.sleep(2)
    reloaded = st.kea_command("kea-a", "config-reload")
    assert reloaded and reloaded.get("result") == 0, f"kea-a would not reload the edited file: {reloaded}"
    on_host = st.kea_conf_bytes(st.KEA_A)
    objs, proc = st.jen_py(PROOF_CHANGE, check=False)
    result = emitted(objs)
    assert result is not None and "raised" not in result, (
        f"no usable result from the change set:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    )
    assert result["status"] == "ok", f"INVARIANT: a file the daemon has loaded is accepted: {result}"
    assert result["a_after"] != result["a_before"], "the daemon took the change"
    assert st.kea_conf_bytes(st.KEA_A) != on_host, "INVARIANT: the file is now the daemon's own rendering"
    running = st.kea_command("kea-a", "config-get")["arguments"]["Dhcp4"]
    on_file = json.loads(st.kea_conf_bytes(st.KEA_A))["Dhcp4"]
    assert on_file["valid-lifetime"] == 5400 and running["valid-lifetime"] == 5400, (
        on_file.get("valid-lifetime"),
        running.get("valid-lifetime"),
    )
    assert json.loads(json.dumps(on_file, sort_keys=True)) == json.loads(json.dumps(running, sort_keys=True)), (
        "INVARIANT: the file on the host is what the daemon runs"
    )
    assert json.loads(on_host) == edited


# ── 26. investigation logging on a server whose transport is the API (Q214) ──

S26_SCRIPT = """
from datetime import datetime, timezone
from jen.models import user
from jen.services import investigation_logging as inv, kea_api_config as api, kea_host

def logger_of(section):
    return next((x for x in section.get("loggers") or [] if x.get("name") == "kea-dhcp4"), {})

with app.app_context():
    base = next(s for s in inv._ssh_servers() if s.get("name") == "kea-a")
    a = {**base, "config_transport": "api"}
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    api.store_probe(a["id"], {"at": now, "config_api": True, "consented_at": now, "bound": api._bound(a)})  # the operator has read the card's facts once
    if MODE == "baseline":
        # what a switch to the API records: the configuration the daemon runs, as Jen's last record of it
        was = user.get_global_setting(inv.ENABLED_KEY, "false")
        user.set_global_setting(inv.ENABLED_KEY, "true")
        emit({"recorded": api.record_daemon_after_file_change(a, "dhcp4", "system-test: what kea-a runs"), "was": was})
    elif MODE == "hand":
        # a `config-set` by hand: the daemon runs a lifetime its file does not carry
        running = api._cmd(a, "dhcp4", "config-get")["arguments"]["Dhcp4"]
        running["valid-lifetime"] = 4321
        done = api._cmd(a, "dhcp4", "config-set", {"Dhcp4": running}).get("result")
        api.read(a, "dhcp4")  # (Q291) as a page that shows Kea's configuration does: the change is in Config history, "changed outside Jen", and is still in no file
        emit({"set": done})
    elif MODE in ("on", "tick"):
        out = inv.turn_on(a, 5)
        if MODE == "tick":  # (Q291, E26) the box a superadmin ticks on the page: its token is posted with the same turn-on
            out = inv.turn_on(a, 5, actor="system-test", consent=(out.get("box") or {}).get("token", ""))
        running = api._cmd(a, "dhcp4", "config-get")["arguments"]["Dhcp4"]
        emit({"ok": out["ok"], "lines": out["lines"], "lifetime": running.get("valid-lifetime"), "logger": logger_of(running), "active": [e["name"] for e in inv.active()]})
    elif MODE == "off":
        out = inv.turn_off(a)
        running = api._cmd(a, "dhcp4", "config-get")["arguments"]["Dhcp4"]
        emit({"ok": out["ok"], "lines": out["lines"], "logger": logger_of(running), "active": [e["name"] for e in inv.active()]})
    else:
        user.set_global_setting(inv.ENABLED_KEY, MODE)
        emit({"enabled": MODE})
"""


def _s26(mode):
    objs, proc = st.jen_py(f"MODE = {mode!r}\n" + S26_SCRIPT, check=False)
    result = emitted(objs)
    assert result is not None, f"no result from the {mode} step:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    return result


def test_26_turning_logging_on_never_takes_a_change_out_of_a_daemon_whose_transport_is_the_api(stack):
    """Q214 (I14): investigation logging's own write stays on the FILE path (INV-001: the Kea host restores the file) and is followed by a reload of that file. On a server whose transport is
    the API the daemon may run a change its file does not carry (a `config-set` by hand, an apply whose `config-write` did not land), and that reload would take it out. Turning logging ON
    is therefore asked what every other file write there is asked, and refused: nothing is written, the host is not armed, the daemon keeps the change and is not restarted. With the file and
    the daemon in agreement the same turn-on goes through, the daemon is at DEBUG 55 by a reload, and Turn off puts it back."""
    st.dexec(st.KEA_A, "rm", "-f", S19_STATE)
    _s24_world()
    was = "false"
    try:
        baseline = _s26("baseline")
        was = baseline["was"]
        assert baseline["recorded"] is True, f"the daemon's configuration could not be recorded: {baseline}"
        assert _s26("hand")["set"] == 0, "kea-a took the hand config-set"
        on_host, pids = st.kea_conf_bytes(st.KEA_A), _s16_pids()

        refused = _s26("on")
        text = " ".join(refused["lines"])
        assert refused["ok"] is False and "runs what its file does not hold: " in text and "valid-lifetime" in text, (
            f"INVARIANT: turning logging on over a daemon that runs what its file lacks is refused, and the line says why: {refused}"
        )
        assert st.kea_conf_bytes(st.KEA_A) == on_host and '"jen-investigation"' not in on_host, (
            "INVARIANT: nothing was written to the file on the host"
        )
        assert refused["lifetime"] == 4321, f"INVARIANT: the daemon still runs the change its file lacks: {refused}"
        assert refused["active"] == [] and not st.file_exists(st.KEA_A, S19_STATE), (
            f"INVARIANT: nothing is on and the host was not armed: {refused}"
        )
        assert _s16_pids() == pids, "INVARIANT: the daemon was not restarted"

        reloaded = st.kea_command("kea-a", "config-reload")  # the operator's way out: the daemon runs its file again
        assert reloaded and reloaded.get("result") == 0, f"kea-a would not reload its file: {reloaded}"
        assert _s26("baseline")["recorded"] is True

        on = _s26("on")
        assert on["ok"] is True, f"INVARIANT: with the file and the daemon in agreement the turn-on goes through: {on}"
        assert str(on["logger"].get("severity")).upper() == "DEBUG" and on["logger"].get("debuglevel") == 55, (
            f"INVARIANT: the running daemon is at DEBUG 55: {on['logger']}"
        )
        assert '"jen-investigation"' in st.kea_conf_bytes(st.KEA_A), "INVARIANT: the marker is in the FILE (INV-001)"
        assert on["active"] == ["kea-a"] and _s16_pids() == pids, (
            f"INVARIANT: the session is recorded and the level arrived by a reload: {on}"
        )

        off = _s26("off")
        assert off["ok"] is True and off["active"] == [], f"INVARIANT: Turn off finishes the session: {off}"
        assert '"jen-investigation"' not in st.kea_conf_bytes(st.KEA_A), "INVARIANT: the marker is out of the file"
        assert off["logger"].get("debuglevel") != 55, f"INVARIANT: the running daemon is back: {off['logger']}"

        # (Q291, E26) the way out that is always true: with the box ticked the same turn-on goes, Kea reads its file, and the change that was in no file has ended
        assert _s26("hand")["set"] == 0
        ticked = _s26("tick")
        assert ticked["ok"] is True and ticked["lifetime"] != 4321 and _s16_pids() == pids, (
            f"INVARIANT: a ticked box turns logging on by a reload, and the file wins: {ticked}"
        )
        assert _s26("off")["ok"] is True
    finally:
        _s26("off")
        _s26(was if was in ("true", "false") else "false")
        st.dexec(st.KEA_A, "rm", "-f", S19_STATE)


# ── 33. a real kea-dhcp6 behind the IPv6 pages (Q275) ─────────────────────────────────────────────────────────────────

S33_SUBNET = 1
S33_LEASE_ADDRESS = "2001:db8:1::150"
S33_LEASE_DUID = "00:03:00:01:02:aa:33:00:00:01"
S33_RESERVATION_ADDRESS = "2001:db8:1::160"
S33_RESERVATION_DUID = "00:03:00:01:02:aa:33:00:00:02"
S33_RESERVATION_HOSTNAME = "sys33-res"
S33_EDITED_HOSTNAME = "sys33-res-edited"  # (Q277) what the edit form changes the hostname to
S33_NOTE = "sys33 note written on the edit form"  # (Q277) and the note it saves, which the list page then shows
S33_KEY = f"6~{S33_SUBNET}~duid~{S33_RESERVATION_DUID.replace(':', '')}"  # (Q277) the reservation's key: the edit page's and the delete's URL

S33_SWITCH_SCRIPT = """
from jen.models import user
with app.app_context():
    emit({"stored": user.set_global_setting("ipv6_enabled", VALUE)})
"""


def _s33_kea6(command, arguments=None):
    """One command to kea-a's kea-dhcp6, over its own http control socket (`[kea6] api_url`'s twin of the :8004 one)."""
    return st.kea_command("kea-a", command, st.KEA6_PORT, arguments)


def _s33_kea6_up():
    # kea-dhcp6 shuts itself down when its database goes away (no reconnect retries), and scenarios before this one stop MariaDB on purpose; a no-op when it is running
    st.sh(st.KEA_A, "/usr/local/bin/keactl6 start", check=False)
    try:
        st.wait_for(
            lambda: st.kea_answers("kea-a", st.KEA6_PORT),
            timeout=180,
            interval=3,
            what="kea-dhcp6 on kea-a answering on its control socket",
        )
    except AssertionError as e:
        p = st.sh(
            st.KEA_A,
            "ls -l /usr/sbin/kea-dhcp6 /usr/local/bin/keactl6 /etc/kea 2>&1; "
            "for f in /var/log/kea/kea-dhcp6.stdout /var/log/kea/kea-admin6.stdout /var/log/kea/kea-dhcp6.log; do "
            'echo "--- $f"; tail -n 25 "$f" 2>&1; done; echo "--- ps"; ps',
            check=False,
        )
        raise AssertionError(e.args[0] + "\n" + p.stdout + p.stderr) from None


def _s33_clean():
    """What the scenario adds, taken away by the daemon's own commands (a result of 3 when it was never there is fine)."""
    _s33_kea6("lease6-del", {"ip-address": S33_LEASE_ADDRESS})
    _s33_kea6(
        "reservation-del",
        {"subnet-id": S33_SUBNET, "identifier-type": "duid", "identifier": S33_RESERVATION_DUID},
    )


def _s33_reservation():
    return _s33_kea6(
        "reservation-get",
        {"subnet-id": S33_SUBNET, "identifier-type": "duid", "identifier": S33_RESERVATION_DUID},
    )


def _s33_switch(web, on):
    """Jen's IPv6 switch is the `ipv6_enabled` row of its settings table (the toggle route starts and stops daemons over SSH and asks for a recent login: not what this
    scenario is about). Written from a second process, it reaches the running Jen through that process's 30 s settings cache, so the proof it took is Jen's own gate:
    `/reservations/add6` answers 404 while IPv6 is off and the form while it is on."""
    out, proc = st.jen_py("VALUE = " + repr("true" if on else "false") + "\n" + S33_SWITCH_SCRIPT, check=False)
    assert emitted(out) == {"stored": True}, (
        f"the IPv6 switch was not written:\n{proc.stdout[-800:]}\n{proc.stderr[-800:]}"
    )
    st.wait_for(
        lambda: (web.get("/reservations/add6", allow_redirects=False).status_code == 200) == on,
        timeout=90,
        interval=2,
        what=f"Jen's IPv6 gate {'open' if on else 'closed'}",
    )


def test_33_the_ipv6_pages_show_what_a_real_kea_dhcp6_holds_and_a_reservation_added_edited_and_deleted_in_jen_is_the_daemons(
    stack,
):
    """INVARIANT (Q275, the behavior of today): with IPv6 on, (a) a lease kea-dhcp6 holds in MariaDB is a row of Jen's IPv6 Leases page, with its address and its DUID; (b) a
    reservation added through Jen's own form is the host kea-dhcp6 itself then answers `reservation-get` with, by subnet and DUID, holding the address that was typed; (b2) (Q277)
    the edit page of that reservation, opened by its key, saves a new hostname and a note: the daemon's own `reservation-get` shows the new hostname and still the address, and the
    IPv6 Reservations list shows the note; (c) deleting it through Jen makes the daemon answer `reservation-get` with result 3 (not found), and the lease beside it is untouched.
    STAND-INS: there is no DHCPv6 client, and the daemon has no interface to hear one on (`interfaces: []`, a fixed `server-id`), so the lease is added with the daemon's own
    `lease6-add`; there is no systemd in a container (`compose/kea-node/keactl6` starts the daemon). The daemon, its MariaDB database (Kea's own schema from `kea-admin db-init`)
    and Jen's reads and writes are real. It is a record of today's pages, not a defense of a rule: a release that changes what these pages read changes this scenario with them."""
    web = st.Web().login()
    _s33_kea6_up()
    _s33_clean()
    before = _s33_reservation()
    assert before and before.get("result") == 3, f"the scenario's premise: no reservation for that DUID yet: {before}"
    try:
        _s33_switch(web, True)

        # (a) a lease in the daemon is a row of the page
        added = _s33_kea6(
            "lease6-add",
            {
                "subnet-id": S33_SUBNET,
                "ip-address": S33_LEASE_ADDRESS,
                "duid": S33_LEASE_DUID,
                "iaid": 1,
                "valid-lft": 3600,
                "hostname": "sys33-lease",
            },
        )
        assert added and added.get("result") == 0, f"lease6-add on kea-dhcp6: {added}"
        held = _s33_kea6("lease6-get", {"ip-address": S33_LEASE_ADDRESS})
        assert held and held.get("result") == 0, f"INVARIANT: the daemon holds the lease it was given: {held}"
        page = web.get("/leases", params={"view": "v6"})
        text = re.sub(r"<[^>]+>", " ", page.text)
        assert page.status_code == 200, f"the IPv6 Leases page answers: {page.status_code}"
        assert "Could not load IPv6 leases" not in page.text, f"INVARIANT: Jen read the lease table: {text[-600:]}"
        assert S33_LEASE_ADDRESS in page.text, (
            f"INVARIANT: the lease kea-dhcp6 holds is on the IPv6 Leases page: {text[-800:]}"
        )
        assert S33_LEASE_DUID.replace(":", "").upper() in page.text, (
            "INVARIANT: the page shows the lease's DUID (as hex, the way the table keeps it)"
        )

        # (b) a reservation added in Jen's form is the daemon's
        r = web.post(
            "/reservations/add6",
            data={
                "subnet_id": str(S33_SUBNET),
                "id_type": "duid",
                "identifier": S33_RESERVATION_DUID,
                "hostname": S33_RESERVATION_HOSTNAME,
                "addresses": S33_RESERVATION_ADDRESS,
                "prefix": "",
                "prefix_len": "",
            },
            page="/reservations/add6",
            allow_redirects=False,
        )
        assert r.status_code == 302, (
            f"INVARIANT: Jen accepted the reservation (a refusal is a 400 that names Kea's answer): {r.status_code} {re.sub(r'<[^>]+>', ' ', r.text)[-800:]}"
        )
        got = _s33_reservation()
        assert got and got.get("result") == 0, f"INVARIANT: kea-dhcp6 answers reservation-get for it: {got}"
        host = (got.get("arguments") or {}).get("host") or got.get("arguments") or {}
        assert host.get("ip-addresses") == [S33_RESERVATION_ADDRESS], (
            f"INVARIANT: the daemon's host holds the address that was typed: {got}"
        )
        assert host.get("hostname") == S33_RESERVATION_HOSTNAME, f"INVARIANT: and its hostname: {got}"

        # (b2) (Q277) edited on the page its key names: the daemon holds the new hostname and still the address, and the list shows the note
        edit_path = f"/reservations/edit6/{S33_KEY}"
        form = web.get(edit_path)
        assert form.status_code == 200, f"INVARIANT: the edit page of the key answers: {form.status_code}"
        assert S33_RESERVATION_HOSTNAME in form.text and S33_RESERVATION_ADDRESS in form.text, (
            "INVARIANT: the edit page draws the reservation as the daemon holds it"
        )
        seen = re.search(r'name="seen"\s+value="([^"]*)"', form.text)
        assert seen, "the edit form carries `seen` (what it drew), the guard against saving over a changed reservation"
        r = web.post(
            edit_path,
            data={
                "seen": seen.group(1),
                "hostname": S33_EDITED_HOSTNAME,
                "addresses": S33_RESERVATION_ADDRESS,
                "prefixes": "",
                "notes": S33_NOTE,
            },
            page=edit_path,
        )
        assert r.status_code == 200 and "Reservation updated." in r.text, (
            f"INVARIANT: Jen says the reservation was updated: {r.status_code} {re.sub(r'<[^>]+>', ' ', r.text)[-800:]}"
        )
        edited = _s33_reservation()
        assert edited and edited.get("result") == 0, (
            f"INVARIANT: kea-dhcp6 still answers reservation-get for it: {edited}"
        )
        held = (edited.get("arguments") or {}).get("host") or edited.get("arguments") or {}
        assert held.get("hostname") == S33_EDITED_HOSTNAME, f"INVARIANT: the daemon holds the new hostname: {edited}"
        assert held.get("ip-addresses") == [S33_RESERVATION_ADDRESS], f"INVARIANT: and still the address: {edited}"
        listed = web.get("/reservations", params={"view": "v6"})
        listed_text = re.sub(r"<[^>]+>", " ", listed.text)
        assert listed.status_code == 200 and S33_NOTE in listed_text and S33_EDITED_HOSTNAME in listed_text, (
            f"INVARIANT: the IPv6 Reservations list shows the note and the new hostname: {listed.status_code} {listed_text[-800:]}"
        )

        # (c) deleted in Jen (the Delete button of the edit page posts to the key's URL), gone from the daemon
        r = web.post(f"/reservations/delete6/{S33_KEY}", page=edit_path, allow_redirects=False)
        assert r.status_code == 302, f"Jen answered the delete with a redirect: {r.status_code}"
        gone = _s33_reservation()
        assert gone and gone.get("result") == 3, f"INVARIANT: the reservation is gone from kea-dhcp6 itself: {gone}"
        still = _s33_kea6("lease6-get", {"ip-address": S33_LEASE_ADDRESS})
        assert still and still.get("result") == 0, f"INVARIANT: the delete touched no lease: {still}"
    finally:
        _s33_clean()
        _s33_switch(web, False)


# ── 36. kea-dhcp6 stopped on one host and started again (Q278) ────────────────────────────────────────────────────────

S36_PORT = 5361  # the stand-in webhook receiver, inside the Jen container (see S36_RECEIVER)
S36_CHANNEL = "s36-hook"
S36_STATE = "alert_state:kea_down:1:dhcp6"  # kea-a is server id 1; the IPv6 condition's state key is the IPv4 key with `:dhcp6` appended (Q278, lane A)

# STAND-IN: a webhook receiver. The stack has no GitHub, chat or mail, and an alert that nobody takes is retried with a back-off instead of being recorded as delivered, so the
# scenario gives Jen's own webhook channel an address that answers 200 and keeps nothing: what was sent is read from Jen's `alert_log`, not from here.
S36_RECEIVER = f"""
import http.server


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("127.0.0.1", {S36_PORT}), Handler).serve_forever()
"""

S36_READ = """
from jen.models import db
with app.app_context():
    with db.jen_db() as c, c.cursor() as cur:
        cur.execute("SELECT COALESCE(MAX(id), 0) AS m FROM alert_log")
        top = cur.fetchone()["m"]
        cur.execute(
            "SELECT id, alert_type, message, status FROM alert_log WHERE id > %s AND channel_type = 'webhook' ORDER BY id", (AFTER,)
        )
        rows = cur.fetchall()
        cur.execute("SELECT setting_value FROM settings WHERE setting_key = %s", (STATE_KEY,))
        state = cur.fetchone()
    emit({"top": top, "rows": rows, "state": state and state["setting_value"]})
"""

S36_CLEAN = """
from jen.models import db
from jen.models.user import _invalidate_settings_cache
with app.app_context():
    with db.jen_db() as c, c.cursor() as cur:
        cur.execute("DELETE FROM alert_channels WHERE channel_name = %s", (CHANNEL,))
        cur.execute("DELETE FROM settings WHERE setting_key LIKE 'alert_state:%:dhcp6'")
        c.commit()
    _invalidate_settings_cache()
    emit({"cleaned": True})
"""


def _s36_read(after, key=S36_STATE):
    out, proc = st.jen_py(f"AFTER = {after!r}\nSTATE_KEY = {key!r}\n" + S36_READ, check=False)
    assert out, f"the alert log was not read:\n{proc.stdout[-800:]}\n{proc.stderr[-800:]}"
    return out[0]


def _s36_plain(message):
    """An alert's message as a person reads it: the channel templates carry `<b>` tags."""
    return re.sub(r"<[^>]+>", "", message)


def _s36_health():
    r = st.Web().login().get("/health-center/data")
    assert r.status_code == 200, f"the Health Center answered {r.status_code}"
    return {c["id"]: c for c in r.json()["checks"]}


def _s36_attention():
    r = st.Web().login().get("/api/dashboard/catalog-data", params={"widgets": "attention"})
    assert r.status_code == 200, f"the dashboard's Needs attention data answered {r.status_code}"
    return [line["text"] for line in (r.json().get("attention") or [])]


def _s36_kea6_start(node, host):
    st.sh(node, "/usr/local/bin/keactl6 start", check=False)
    st.wait_for(
        lambda: st.kea_answers(host, st.KEA6_PORT), timeout=120, interval=3, what=f"kea-dhcp6 on {host} answering"
    )


def test_36_kea_dhcp6_stopped_on_one_host_is_named_by_health_the_dashboard_and_an_alert_and_started_again_is_recovered(
    stack,
):
    """INVARIANT (Q278): with IPv6 on and a kea-dhcp6 address on BOTH hosts, stopping kea-dhcp6 on kea-a (kea-dhcp4 stays up) (a) makes Health's `kea6_reachable` check fail and say
    that kea-a does not answer, never that kea-b does not; (b) is told once to a webhook channel as `kea_down` by the alert loop, in its own words (`kea-dhcp6 on kea-a is not
    answering`), and the persisted condition `alert_state:kea_down:1:dhcp6` is active and notified; (c) puts `kea-dhcp6 on kea-a is not answering.` on the dashboard's Needs attention
    card (the data the card is drawn from, `/api/dashboard/catalog-data?widgets=attention`); and starting it again (d) turns the check back to ok for both hosts and (e) is told as
    `kea_up` (`kea-dhcp6 on kea-a is answering again.`), the condition ending. kea-b's daemon is never reported at any step.
    STAND-INS: no systemd in a container (`compose/kea-node/keactl6` stops and starts the daemon, as scenario 33 does); a webhook receiver on the Jen container's loopback
    (`S36_RECEIVER`) that answers 200 and keeps nothing, so the alert is delivered and the recovery owed is sent; `/health-center/data` and the attention data are what the pages
    read. The scenario gives kea-b a kea-dhcp6 address for itself (`[kea_server_2] api6_url`, the stack's default has none) and puts the file back after."""
    receiver = False
    channel = False
    try:
        _s33_kea6_up()
        _s36_kea6_start(st.KEA_B, "kea-b")
        st.write_jen_config(st.jen_config(server2_kea6=True))
        st.run(["docker", "restart", st.JEN])
        st.wait_jen_healthy(timeout=150)
        web = st.Web().login()

        st.dexec(st.JEN, "sh", "-c", "cat > /tmp/s36-recv.py", input=S36_RECEIVER)
        st.sh(st.JEN, "nohup python3 /tmp/s36-recv.py >/dev/null 2>&1 &")
        receiver = True
        st.wait_for(
            lambda: (
                st.sh(
                    st.JEN,
                    f"curl -s -o /dev/null -w '%{{http_code}}' -m 3 -d x http://127.0.0.1:{S36_PORT}/",
                    check=False,
                ).stdout.strip()
                == "200"
            ),
            timeout=30,
            what="the webhook receiver answering",
        )
        r = web.post(
            "/settings/alerts/save-channel",
            data={
                "channel_type": "webhook",
                "channel_name": S36_CHANNEL,
                "enabled": "1",
                "alert_types[]": ["kea_down", "kea_up"],
                "webhook_url": f"http://127.0.0.1:{S36_PORT}/",
                "payload_type": "json",
            },
            page="/settings/alerts",
        )
        assert r.status_code == 200 and S36_CHANNEL in r.text and "saved" in r.text, (
            f"the webhook channel was not saved: {r.status_code}"
        )
        channel = True
        _s33_switch(web, True)
        before = _s36_read(0)["top"]

        # both daemons answer: the check is ok and names both
        def both_ok():
            c = _s36_health()["kea6_reachable"]
            return c if c["status"] == "ok" and "kea-a" in c["detail"] and "kea-b" in c["detail"] else None

        st.wait_for(both_ok, timeout=90, interval=3, what="Health's kea6_reachable ok for both hosts")

        # (a) stopped on kea-a only
        st.dexec(st.KEA_A, "/usr/local/bin/keactl6", "stop")
        st.wait_for(lambda: not st.kea_answers("kea-a", st.KEA6_PORT), timeout=30, what="kea-dhcp6 on kea-a stopped")
        assert st.kea_answers("kea-a"), "the scenario's premise: kea-dhcp4 on kea-a still answers"
        assert st.kea_answers("kea-b", st.KEA6_PORT), "the scenario's premise: kea-dhcp6 on kea-b still answers"

        def failing():
            c = _s36_health()["kea6_reachable"]
            return c if c["status"] == "fail" else None

        down = st.wait_for(failing, timeout=90, interval=3, what="Health's kea6_reachable failing")
        assert "kea-a: not answering" in down["detail"], (
            f"INVARIANT: the failing check says that kea-a does not answer: {down}"
        )
        assert "kea-b: not answering" not in down["detail"], (
            f"INVARIANT: and never that kea-b does not (it answers): {down}"
        )

        # (b) the alert loop: told once, in its own words, and the condition is persisted as active and notified
        def told_down():
            seen = _s36_read(before)
            rows = [x for x in seen["rows"] if x["alert_type"] == "kea_down"]
            return seen if rows else None

        seen = st.wait_for(
            told_down, timeout=180, interval=5, what="the kea_down of kea-dhcp6 delivered to the webhook"
        )
        sent = [x for x in seen["rows"] if x["alert_type"] == "kea_down"]
        assert len(sent) == 1 and sent[0]["status"] == "ok", f"INVARIANT: told once and delivered: {seen['rows']}"
        assert "kea-dhcp6 on kea-a is not answering" in _s36_plain(sent[0]["message"]), (
            f"INVARIANT: the alert says it is kea-dhcp6 on kea-a: {sent[0]}"
        )
        assert "kea-b" not in _s36_plain(sent[0]["message"]), f"INVARIANT: and says nothing of kea-b: {sent[0]}"
        state = json.loads(seen["state"] or "{}")
        assert state.get("a") is True and state.get("n") is True, (
            f"INVARIANT: the persisted condition is active and notified: {seen['state']}"
        )

        # (c) the dashboard's Needs attention card
        st.wait_for(
            lambda: "kea-dhcp6 on kea-a is not answering." in _s36_attention(),
            timeout=60,
            interval=3,
            what="the Needs attention card naming kea-dhcp6 on kea-a",
        )
        assert not [t for t in _s36_attention() if "kea-dhcp6 on kea-b" in t], (
            "INVARIANT: the card never names kea-b's kea-dhcp6"
        )

        # (d) started again: the check passes for both hosts
        _s33_kea6_up()
        st.wait_for(both_ok, timeout=90, interval=3, what="Health's kea6_reachable ok again for both hosts")

        # (e) the recovery is told, once, and the condition ends
        def told_up():
            seen = _s36_read(before)
            rows = [x for x in seen["rows"] if x["alert_type"] == "kea_up"]
            return seen if rows else None

        seen = st.wait_for(told_up, timeout=180, interval=5, what="the kea_up of kea-dhcp6 delivered to the webhook")
        up = [x for x in seen["rows"] if x["alert_type"] == "kea_up"]
        assert len(up) == 1 and up[0]["status"] == "ok", (
            f"INVARIANT: the recovery is told once and delivered: {seen['rows']}"
        )
        assert "kea-dhcp6 on kea-a is answering again." in _s36_plain(up[0]["message"]), (
            f"INVARIANT: in its own words: {up[0]}"
        )
        assert json.loads(seen["state"] or "{}").get("a") is False, (
            f"INVARIANT: the condition has ended: {seen['state']}"
        )
        assert [x["alert_type"] for x in seen["rows"]] == ["kea_down", "kea_up"], (
            f"INVARIANT: nothing else was sent to the channel (no storm, nothing about kea-b): {seen['rows']}"
        )
        st.wait_for(
            lambda: "kea-dhcp6 on kea-a is not answering." not in _s36_attention(),
            timeout=60,
            interval=3,
            what="the Needs attention card without the kea-dhcp6 line",
        )
    finally:
        if receiver:
            st.sh(
                st.JEN, "pkill -f '[s]36-recv.py'", check=False
            )  # the brackets keep the pattern from matching this shell's own command line
        with contextlib.suppress(Exception):
            _s33_kea6_up()
        st.write_jen_config(st.jen_config())
        st.run(["docker", "restart", st.JEN])
        st.wait_jen_healthy(timeout=150)
        with contextlib.suppress(Exception):
            _s33_switch(st.Web().login(), False)
        if channel:
            st.jen_py(f"CHANNEL = {S36_CHANNEL!r}\n" + S36_CLEAN, check=False)


# ── 37. the IPv6 REST routes against both hosts, and DNS Sync publishing an AAAA record (Q279) ────────────────────────

S37_SUBNET = 1
S37_KEY_NAME = "s37-key"
S37_TARGET_NAME = "s37-adguard"
S37_PORT = 5371  # the stand-in AdGuard Home, inside the Jen container (see S37_ADGUARD)
S37_DUID = "00:03:00:01:02:aa:37:00:00:01"
S37_RES_ADDRESS = "2001:db8:1::170"
S37_RES_HOSTNAME = "sys37-res"
S37_LEASE_ADDRESS = "2001:db8:1::171"
S37_LEASE_DUID = "00:03:00:01:02:aa:37:00:00:02"
S37_KEY = f"6~{S37_SUBNET}~duid~{S37_DUID.replace(':', '')}"
S37_FOREIGN = [
    {"domain": "foreign4.lan", "answer": "192.0.2.99"},
    {"domain": "foreign6.lan", "answer": "2001:db8:ffff::99"},
]

# STAND-IN: an AdGuard Home. The stack has no DNS server Jen can write to (its resolver is a fault injector), so the scenario gives the plugin the one thing it talks to: the rewrite list
# of AdGuard Home's API (`GET /control/rewrite/list`, `POST /control/rewrite/add` and `/delete` with a `{"domain", "answer"}` body, which are the calls the plugin documents and
# that 1.3.0 was measured against, a real AdGuard Home v1.0.2). It keeps its list in memory, requires a Basic authorization header (which Jen always sends), holds two records of
# somebody else's (an A and an AAAA, which a sync must never touch), and, like the real one, deletes every entry equal to the one named.
S37_ADGUARD = f"""
import http.server
import json

STATE = {S37_FOREIGN!r}


class Handler(http.server.BaseHTTPRequestHandler):
    def _send(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self):
        return (self.headers.get("Authorization") or "").startswith("Basic ")

    def do_GET(self):
        if not self._authorized():
            return self._send(401)
        if self.path == "/control/rewrite/list":
            return self._send(200, json.dumps(STATE).encode())
        self._send(404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        entry = json.loads(self.rfile.read(length) or b"{{}}")
        if not self._authorized():
            return self._send(401)
        if self.path == "/control/rewrite/add":
            STATE.append({{"domain": entry["domain"], "answer": entry["answer"]}})
            return self._send(200)
        if self.path == "/control/rewrite/delete":
            STATE[:] = [e for e in STATE if not (e["domain"] == entry["domain"] and e["answer"] == entry["answer"])]
            return self._send(200)
        self._send(404)

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("127.0.0.1", {S37_PORT}), Handler).serve_forever()
"""

S37_ENABLE = """
from jen.services import plugins as plugins_svc
already = plugins_svc._is_enabled("dns-sync")
if not already:
    plugins_svc.enable_plugin("dns-sync")
emit({"already": already})
"""

S37_DISABLE = """
from jen.services import plugins as plugins_svc
with contextlib.suppress(Exception):
    plugins_svc.disable_plugin("dns-sync")
emit({"done": True})
"""

S37_TARGET_ID = """
import jen.models.db as db_mod
with db_mod.jen_db() as jdb, jdb.cursor() as cur:
    cur.execute("SELECT id FROM ds_targets WHERE name=%s", (NAME,))
    row = cur.fetchone()
emit({"id": row["id"] if row else None})
"""

S37_LEDGER = """
import jen.models.db as db_mod
with db_mod.jen_db() as jdb, jdb.cursor() as cur:
    cur.execute("SELECT name, ip, family FROM ds_records WHERE target_id=%s ORDER BY name, family", (TARGET,))
    rows = cur.fetchall()
emit({"rows": rows})
"""

S37_SYNC = """
import sys
sys.modules["jen_plugin_dns-sync"]._sync_one_target(TARGET)
emit({"synced": True})
"""

S37_CLEAN = """
import jen.models.db as db_mod
from jen.models.user import _invalidate_settings_cache
with db_mod.jen_db() as jdb, jdb.cursor() as cur:
    cur.execute("SELECT id FROM ds_targets WHERE name=%s", (TARGET,))
    for row in cur.fetchall():
        cur.execute("DELETE FROM ds_records WHERE target_id=%s", (row["id"],))
    cur.execute("DELETE FROM ds_targets WHERE name=%s", (TARGET,))
    cur.execute("DELETE FROM api_keys WHERE name=%s", (KEY,))
    jdb.commit()
_invalidate_settings_cache()
emit({"cleaned": True})
"""


def _s37_kea6(host, command, arguments=None):
    return st.kea_command(host, command, st.KEA6_PORT, arguments)


def _s37_clean_daemons():
    """What the scenario adds to either daemon, taken away by the daemon's own commands (a result of 3 when it was never there, and no answer from a daemon that is down, are fine)."""
    for host in ("kea-a", "kea-b"):
        _s37_kea6(host, "lease6-del", {"ip-address": S37_LEASE_ADDRESS})
        _s37_kea6(host, "reservation-del", {"subnet-id": S37_SUBNET, "identifier-type": "duid", "identifier": S37_DUID})


def _s37_reservation(host):
    return _s37_kea6(
        host, "reservation-get", {"subnet-id": S37_SUBNET, "identifier-type": "duid", "identifier": S37_DUID}
    )


def _s37_rewrites():
    """The stand-in AdGuard Home's list, read the way Jen reads it, from inside the Jen container."""
    p = st.sh(
        st.JEN,
        f"curl -s -m 5 -H 'Authorization: Basic eA==' http://127.0.0.1:{S37_PORT}/control/rewrite/list",
        check=False,
    )
    try:
        return json.loads(p.stdout)
    except ValueError:
        return None


def _s37_ours(rows):
    """The entries of a rewrite list that are not somebody else's."""
    return [e for e in (rows or []) if e not in S37_FOREIGN]


def test_37_the_ipv6_rest_routes_write_and_read_what_the_daemons_hold_and_dns_sync_publishes_the_aaaa_record_of_a_reservation_and_removes_it(
    stack, record_property
):
    """INVARIANT (Q279): with IPv6 on, an API key made on Jen's own page and the six IPv6 routes (a) `GET /api/v1/subnets6` lists the stack's IPv6 subnet with its pair; (b) `POST
    /api/v1/reservations6` answers 201 and kea-dhcp6 on kea-a itself then answers `reservation-get` with the address and the hostname that were sent; (c) `GET /api/v1/reservations6` lists it
    under its key and `GET /api/v1/leases6` and `/leases6/<duid>` list a lease the daemon holds; (d) with DNS Sync 1.3.0 enabled on a server (a stand-in AdGuard Home) whose AAAA switch is
    on, the hostname of the reservation is published as ONE AAAA record, none of the server's own records is touched and the plugin's ledger says so; and (e) `DELETE
    /api/v1/reservations6/<key>` answers 200, the daemon answers `reservation-get` with result 3, and the next sync removes the AAAA record and nothing else.
    STAND-INS: no systemd in a container (`keactl6` starts a daemon, as scenarios 33 and 36 do); no DHCPv6 client, so the lease is the daemon's own `lease6-add`; the DNS server is
    `S37_ADGUARD`, a few lines of Python on the Jen container's loopback speaking the three calls of AdGuard Home's rewrite API the plugin makes (a real AdGuard Home answered the same
    shapes when 1.3.0 was written). The first sync after the server is enabled is the plugin's own debounced one in the running Jen (the scenario waits for it); the removal is asked of the
    plugin directly from a second process, as scenario 15 does, because the next scheduled one is fifteen minutes away. The scenario gives Jen's `[subnets6]` entry its pair (IPv4
    subnet 1), because a plugin reads an IPv6 subnet as the IPv4 subnet it is paired with and the stack's default has none, and puts the file back after.
    NOT ASSERTED: that kea-b's daemon ALSO holds the reservation. Jen writes a reservation to the one kea-dhcp6 that `[kea6] api_url` names (kea-a's) and each default-stack host keeps its
    own database, so kea-b is asked and its answer is recorded in the job summary's notes."""
    import requests

    web = None
    receiver = False
    plugin_was_enabled = True
    try:
        out, _p = st.jen_py(S37_ENABLE)
        plugin_was_enabled = bool(emitted(out) and emitted(out)["already"])
        paired = st.jen_config().replace("1 = System6, 2001:db8:1::/64", "1 = System6, 2001:db8:1::/64, 1")
        assert paired != st.jen_config(), "the scenario's premise: the stack's [subnets6] entry is the one it pairs"
        st.write_jen_config(paired)
        st.run(["docker", "restart", st.JEN])
        st.wait_jen_healthy(timeout=150)
        web = st.Web().login()
        _s33_kea6_up()
        with contextlib.suppress(Exception):
            _s36_kea6_start(st.KEA_B, "kea-b")
        _s37_clean_daemons()
        assert _s37_reservation("kea-a").get("result") == 3, "the scenario's premise: no reservation for that DUID yet"
        _s33_switch(web, True)

        st.dexec(st.JEN, "sh", "-c", "cat > /tmp/s37-adguard.py", input=S37_ADGUARD)
        st.sh(st.JEN, "nohup python3 /tmp/s37-adguard.py >/dev/null 2>&1 &")
        receiver = True
        st.wait_for(lambda: _s37_rewrites() == S37_FOREIGN, timeout=30, what="the stand-in AdGuard Home answering")

        # the key: made on Jen's own page, read once from the page that shows it
        r = web.post(
            "/settings/api-keys/create",
            data={"name": S37_KEY_NAME, "subnet_ids": "all", "can_write": "1"},
            page="/settings/api-keys",
            allow_redirects=False,
        )
        assert r.status_code == 302, f"Jen made the key: {r.status_code}"
        shown = re.search(r'id="newKeyVal"[^>]*>\s*(jen_[0-9a-f]+)', web.get("/settings/api-keys").text)
        assert shown, "the page that follows shows the new key once"
        headers = {"Authorization": f"Bearer {shown.group(1)}"}

        def api(method, path, **kw):
            return requests.request(method, f"{st.JEN_URL}{path}", headers=headers, timeout=60, **kw)

        # (a) the subnet
        r = api("GET", "/api/v1/subnets6")
        assert r.status_code == 200, f"INVARIANT: the IPv6 subnets are listed: {r.status_code} {r.text[-300:]}"
        card = {s["id"]: s for s in r.json()["subnets"]}.get(S37_SUBNET)
        assert card and card["cidr"] == "2001:db8:1::/64" and card["paired_subnet4_id"] == 1, (
            f"INVARIANT: the stack's IPv6 subnet is listed with its pair: {r.text[-400:]}"
        )

        # (b) a reservation written through the route is the daemon's
        r = api(
            "POST",
            "/api/v1/reservations6",
            json={
                "subnet_id": S37_SUBNET,
                "identifier_type": "duid",
                "identifier": S37_DUID,
                "hostname": S37_RES_HOSTNAME,
                "addresses": [S37_RES_ADDRESS],
            },
        )
        assert r.status_code == 201, f"INVARIANT: the reservation was accepted: {r.status_code} {r.text[-400:]}"
        assert r.json()["key"] == S37_KEY and r.json()["source"] == "database", (
            f"INVARIANT: under the key the page uses: {r.text}"
        )
        got = _s37_reservation("kea-a")
        assert got and got.get("result") == 0, f"INVARIANT: kea-dhcp6 on kea-a answers reservation-get for it: {got}"
        host = (got.get("arguments") or {}).get("host") or got.get("arguments") or {}
        assert host.get("ip-addresses") == [S37_RES_ADDRESS] and host.get("hostname") == S37_RES_HOSTNAME, (
            f"INVARIANT: the daemon holds the address and the hostname that were sent: {got}"
        )
        on_b = _s37_reservation("kea-b")
        record_property(
            "note",
            "kea-b's kea-dhcp6 "
            + (
                "did not answer"
                if on_b is None
                else (
                    "holds the reservation too"
                    if on_b.get("result") == 0
                    else f"does not hold it (result {on_b.get('result')})"
                )
            )
            + ": Jen writes to the daemon `[kea6] api_url` names, each host has its own database",
        )

        # (c) the lists
        listed = api("GET", "/api/v1/reservations6")
        assert listed.status_code == 200 and S37_KEY in [x["key"] for x in listed.json()["reservations"]], (
            f"INVARIANT: the reservation is listed under its key: {listed.status_code} {listed.text[-400:]}"
        )
        added = _s37_kea6(
            "kea-a",
            "lease6-add",
            {
                "subnet-id": S37_SUBNET,
                "ip-address": S37_LEASE_ADDRESS,
                "duid": S37_LEASE_DUID,
                "iaid": 1,
                "valid-lft": 3600,
                "hostname": "sys37-lease",
            },
        )
        assert added and added.get("result") == 0, f"lease6-add on kea-dhcp6: {added}"
        leases = api("GET", "/api/v1/leases6")
        assert leases.status_code == 200 and S37_LEASE_ADDRESS in [x["address"] for x in leases.json()["leases"]], (
            f"INVARIANT: the lease the daemon holds is listed: {leases.status_code} {leases.text[-400:]}"
        )
        by_duid = api("GET", f"/api/v1/leases6/{S37_LEASE_DUID}")
        assert by_duid.status_code == 200 and by_duid.json()["leases"][0]["address"] == S37_LEASE_ADDRESS, (
            f"INVARIANT: and by its DUID: {by_duid.status_code} {by_duid.text[-400:]}"
        )

        # (d) DNS Sync: a server with the AAAA switch on, previewed and enabled, publishes the reservation's name as one AAAA record
        r = web.post(
            "/network/dns-sync/targets/add",
            data={
                "name": S37_TARGET_NAME,
                "kind": "adguard",
                "url": f"http://127.0.0.1:{S37_PORT}",
                "domain": "lan",
                "sources": ["reservations"],
                "scope_all": "on",
                "publish_ipv6": "on",
            },
            page="/network/dns-sync/",
        )
        assert r.status_code == 200, f"DNS Sync's page answered the add: {r.status_code}"
        out, _p = st.jen_py(f"NAME = {S37_TARGET_NAME!r}\n" + S37_TARGET_ID)
        target = emitted(out)["id"]
        assert target, "INVARIANT: the DNS server was saved (DNS Sync is enabled in this Jen)"
        r = web.post(f"/network/dns-sync/targets/{target}/preview", page="/network/dns-sync/")
        assert r.status_code == 200 and S37_RES_HOSTNAME in json.dumps(r.json().get("add6")), (
            f"INVARIANT: the preview says the AAAA record would be added: {r.status_code} {r.text[-600:]}"
        )
        web.post(f"/network/dns-sync/targets/{target}/toggle", page="/network/dns-sync/")

        def published():
            rows = _s37_ours(_s37_rewrites())
            return rows if rows else None

        rows = st.wait_for(published, timeout=180, interval=5, what="the plugin's own sync publishing the AAAA record")
        assert rows == [{"domain": f"{S37_RES_HOSTNAME}.lan", "answer": S37_RES_ADDRESS}], (
            f"INVARIANT: exactly one record is published, the AAAA record of the reservation: {rows}"
        )
        assert _s37_rewrites()[:2] == S37_FOREIGN, (
            f"INVARIANT: the server's own records are untouched: {_s37_rewrites()}"
        )
        out, _p = st.jen_py(f"TARGET = {target!r}\n" + S37_LEDGER)
        assert [(x["name"], x["ip"], x["family"]) for x in emitted(out)["rows"]] == [
            (S37_RES_HOSTNAME, S37_RES_ADDRESS, 6)
        ], f"INVARIANT: the plugin's ledger holds that one record, as an AAAA record: {emitted(out)}"

        # (e) the delete: the daemon forgets it and the next sync removes the record, and only that one
        r = api("DELETE", f"/api/v1/reservations6/{S37_KEY}")
        assert r.status_code == 200 and r.json() == {"deleted": S37_KEY}, (
            f"INVARIANT: the delete was accepted: {r.status_code} {r.text[-400:]}"
        )
        gone = _s37_reservation("kea-a")
        assert gone and gone.get("result") == 3, f"INVARIANT: the reservation is gone from kea-dhcp6 itself: {gone}"
        after = api("GET", "/api/v1/reservations6")
        assert S37_KEY not in [x["key"] for x in after.json()["reservations"]], "INVARIANT: and from the list"
        st.jen_py(f"TARGET = {target!r}\n" + S37_SYNC)
        assert _s37_rewrites() == S37_FOREIGN, (
            f"INVARIANT: the next sync removed the AAAA record and nothing else: {_s37_rewrites()}"
        )
        out, _p = st.jen_py(f"TARGET = {target!r}\n" + S37_LEDGER)
        assert emitted(out)["rows"] == [], f"INVARIANT: and the ledger holds nothing now: {emitted(out)}"
        still = _s37_kea6("kea-a", "lease6-get", {"ip-address": S37_LEASE_ADDRESS})
        assert still and still.get("result") == 0, f"INVARIANT: the delete touched no lease: {still}"
    finally:
        if receiver:
            st.sh(st.JEN, "pkill -f '[s]37-adguard.py'", check=False)
        with contextlib.suppress(Exception):
            _s37_clean_daemons()
        with contextlib.suppress(Exception):
            st.jen_py(f"TARGET = {S37_TARGET_NAME!r}\nKEY = {S37_KEY_NAME!r}\n" + S37_CLEAN, check=False)
        if not plugin_was_enabled:
            with contextlib.suppress(Exception):
                st.jen_py("import contextlib\n" + S37_DISABLE, check=False)
        st.write_jen_config(st.jen_config())
        st.run(["docker", "restart", st.JEN])
        st.wait_jen_healthy(timeout=150)
        with contextlib.suppress(Exception):
            _s33_switch(st.Web().login(), False)


# ── helpers of 40, 41 and 43 (Q282) ──────────────────────────────────────────────────────────────────────────────────


def _plain_text(markup):
    """A page as a person reads it: scripts, styles and tags removed, entities decoded, white space folded."""
    text = re.sub(r"<script.*?</script>|<style.*?</style>", " ", markup, flags=re.S)
    return re.sub(r"\s+", " ", _unescape(re.sub(r"<[^>]+>", " ", text))).strip()


def _jen_config_section(name):
    """One section of the live jen.config, read as root (once Jen has written the file it is www-data's private file). Callers read single keys: the section holds passwords, so it is never printed."""
    import configparser

    parser = configparser.ConfigParser(interpolation=None)
    parser.read_string(st.dexec(st.JEN, "cat", "/etc/jen/jen.config", user="root").stdout)
    return dict(parser.items(name)) if parser.has_section(name) else {}


S_AUDIT = """
from jen.models import db
with app.app_context():
    with db.jen_db() as c, c.cursor() as cur:
        cur.execute("SELECT COALESCE(MAX(id), 0) AS m FROM audit_log")
        top = cur.fetchone()["m"]
        cur.execute("SELECT id, action, entity, details FROM audit_log WHERE id > %s ORDER BY id", (AFTER,))
        rows = cur.fetchall()
    emit({"top": top, "rows": rows})
"""


def _audit_after(after):
    """`{"top": the newest audit row's id, "rows": the rows newer than `after`}`. `_audit_after(0)["top"]` is the marker a scenario takes before the act."""
    out, proc = st.jen_py(f"AFTER = {after!r}\n" + S_AUDIT, check=False)
    assert out, f"the audit log was not read:\n{proc.stdout[-800:]}\n{proc.stderr[-800:]}"
    return out[0]


# ── 40. kea-dhcp6 switched to Live API beside a kea-dhcp6 that stays on the file path (Q282) ─────────────────────────

S40_OPTION_CODE = 24  # domain-search, the code scenario 39 sets on the lease-file stack
S40_OPTION_DATA = "sys40.example.com"
S40_NEW_ID = 40
S40_NEW_NAME = "Sys40Guest"
S40_NEW_CIDR = "2001:db8:2840::/64"
S40_NEW_POOL = "2001:db8:2840::100 - 2001:db8:2840::1ff"
S40_CARD = "1-dhcp6"  # the Write mode card of kea-a's kea-dhcp6 (kea-a is server 1): `data-wm-card` (templates/settings_kea.html)
S40_PROBE_KEY = "config_transport_probe:1:dhcp6"  # kea_api_config.PROBE_KEY6 for server 1

S40_CLEAN = """
from jen.models import db
from jen.models.user import _invalidate_settings_cache
with app.app_context():
    with db.jen_db() as c, c.cursor() as cur:
        cur.execute("DELETE FROM settings WHERE setting_key = %s", (PROBE_KEY,))
        c.commit()
    _invalidate_settings_cache()
    emit({"cleaned": True})
"""


def _s40_kea6(host, command, arguments=None):
    """One command to the kea-dhcp6 of `host` ("kea-a" or "kea-b"), over its own http control socket."""
    return st.kea_command(host, command, st.KEA6_PORT, arguments)


def _s40_pid(host):
    """The process id the daemon itself reports in `status-get` (None when it does not answer). A restart changes it, a `config-set` and a `config-write` do not."""
    reply = _s40_kea6(host, "status-get")
    args = reply.get("arguments") if reply and reply.get("result") == 0 else None
    return args.get("pid") if isinstance(args, dict) else None


def _s40_summary(dhcp6):
    """What a `Dhcp6` section says about what the scenario changes, and nothing else: the option at the stack's subnet 1, and the subnet ids."""
    subnets = dhcp6.get("subnet6") or []
    first = next((s for s in subnets if s.get("id") == S33_SUBNET), {})
    return {
        "option": sorted(
            (o.get("code"), o.get("data"))
            for o in first.get("option-data") or []
            if o.get("code") == S40_OPTION_CODE and o.get("space", "dhcp6") == "dhcp6"
        ),
        "subnets": sorted(s.get("id") for s in subnets),
        "new": next((s.get("subnet") for s in subnets if s.get("id") == S40_NEW_ID), None),
    }


def _s40_in_daemon(host):
    """The RUNNING kea-dhcp6 of `host`, by its own `config-get`: the summary, or "unanswered". Only the summary is kept, never the reply (it names the database password)."""
    reply = _s40_kea6(host, "config-get")
    if not reply or reply.get("result") != 0:
        return "unanswered"
    return _s40_summary(reply["arguments"]["Dhcp6"])


def _s40_in_file(host):
    return _s40_summary(json.loads(st.dexec(f"sys-{host}", "cat", st.KEA6_CONF).stdout)["Dhcp6"])


def _s40_states():
    return {
        host: {"daemon": _s40_in_daemon(host), "file": _s40_in_file(host), "pid": _s40_pid(host)}
        for host in ("kea-a", "kea-b")
    }


def _s40_wait(want, what):
    """Wait until `want(states)` holds, the states being `_s40_states()`; the failure message carries the last states (summaries and pids only)."""
    try:
        st.wait_for(
            lambda: (lambda s: want(s) and all(x["daemon"] != "unanswered" for x in s.values()))(_s40_states()),
            timeout=90,
            interval=3,
            what=what,
        )
    except AssertionError as e:
        raise AssertionError(f"INVARIANT: {what}: {_s40_states()}") from e


def _s40_chip(web, key):
    """`(data-transport, chip text)` of the Write mode card `key` on Settings -> Kea, or None when the page draws no such card."""
    page = web.get("/settings/kea").text
    at = page.find(f'data-wm-card="{key}"')
    found = re.search(r'data-transport="(\w+)" data-wm-chip>([^<]*)<', page[at:]) if at >= 0 else None
    return (found.group(1), found.group(2).strip()) if found else None


def test_40_kea_dhcp6_switched_to_live_api_takes_a_change_with_no_restart_while_the_other_host_is_changed_over_ssh_and_the_switch_back_is_shown(
    stack,
):
    """INVARIANT (Q282, T): a superadmin runs the readiness check of kea-dhcp6 on kea-a's Write mode card and switches that daemon to Live API (kea-dhcp4's write mode is not touched); an IPv6
    subnet option and an IPv6 subnet then added through Jen's pages are (a) in the running kea-dhcp6 of kea-a by its own `config-get`, with the same process id before and after (no restart: the change
    was `config-set`), (b) in kea-a's file, which `config-write` wrote, and (c) on kea-b, which is still on the file path, in its file AND its running daemon, kea-dhcp6 there having been RESTARTED (its
    process id changed), by the same change set; the result lines say so (`over the API, no restart` for kea-a, `Kea restarted` for kea-b). Switching kea-dhcp6 back to File over SSH removes
    `config_transport6` from jen.config and the card says File over SSH again, while kea-dhcp4's card said File over SSH throughout.
    STAND-INS: no systemd in a container (`compose/kea-node/keactl6` and the `systemctl` stand-in start and restart kea-dhcp6, as in scenarios 33, 35 and 36); there is no DHCPv6 client. The daemons, their
    MariaDB databases, the helper, SSH, Jen's routes and the change set are real. NOT CHECKED BEFORE THE FIRST RUN (the first dispatch is the test): that the readiness check finds the file the daemon
    has loaded (`agree`), that the helper reports the daemon's account as able to write its file, and that the card draws a kea-dhcp6 block for kea-a. Both files and Jen's config are put back afterward."""
    web = st.Web().login()
    nodes = (st.KEA_A, st.KEA_B)
    _s33_kea6_up()
    _s36_kea6_start(st.KEA_B, "kea-b")
    originals = {node: st.dexec(node, "cat", st.KEA6_CONF).stdout for node in nodes}
    try:
        _s33_switch(web, True)
        marker = _audit_after(10**12)["top"]
        pids = {host: _s40_pid(host) for host in ("kea-a", "kea-b")}
        assert all(pids.values()), f"the scenario's premise: both kea-dhcp6 daemons answer status-get: {pids}"
        for host, state in _s40_states().items():
            assert (
                state["daemon"] != "unanswered" and state["daemon"]["option"] == [] and state["daemon"]["new"] is None
            ), f"the scenario's premise: {host} holds neither the option nor subnet {S40_NEW_ID}: {state}"
            assert state["file"] == state["daemon"], f"the scenario's premise: the file and the daemon agree on {host}"
        assert _jen_config_section("kea").get("config_transport6") is None, "the premise: kea-dhcp6 is on the file path"
        assert _s40_chip(web, "1") == ("file", "Current: File over SSH"), (
            "the premise: kea-dhcp4's card says File over SSH"
        )
        assert _s40_chip(web, S40_CARD) == ("file", "Current: File over SSH"), (
            f"INVARIANT: with IPv6 on and a kea-dhcp6 address the Write mode card has a block of its own for kea-dhcp6, on the file path: {_s40_chip(web, S40_CARD)}"
        )

        # the readiness check of kea-dhcp6
        r = web.post("/settings/infrastructure/probe-kea-config/1", data={"service": "dhcp6"}, page="/settings/kea")
        assert r.status_code == 200 and r.headers.get("Content-Type", "").startswith("application/json"), (
            f"the readiness check answered JSON: {r.status_code} {_plain_text(r.text)[-400:]}"
        )
        body = r.json()
        probe = body.get("probe") or {}
        assert body.get("ok") is True and probe.get("service") == "dhcp6" and probe.get("config_api") is True, (
            f"INVARIANT: the check read kea-dhcp6 over its API: {body}"
        )
        assert probe.get("agree") is True, (
            f"INVARIANT: the file on the host is one the daemon has loaded (the proof is helper build 23's own load time for kea-dhcp6): proof {probe.get('proof')!r}, {probe.get('agree_at')!r}"
        )
        assert body.get("transport") == "file", f"the check does not switch anything: {body.get('transport')}"

        # the switch
        consents = {"consent_rendering": "1"}
        if probe.get("auth") == "none":
            consents["consent_unauthenticated"] = "1"
        r = web.post(
            "/settings/infrastructure/kea-transport/1",
            data={"service": "dhcp6", "transport": "api", "probe_at": probe["at"], **consents},
            page="/settings/kea",
        )
        text = _plain_text(r.text)
        assert "kea-a (kea-dhcp6): switched to Live API; Kea rendered its file" in text, (
            f"INVARIANT: the switch says it was made, naming the daemon: {text[:700]}"
        )
        assert _jen_config_section("kea").get("config_transport6") == "api", (
            "INVARIANT: kea-dhcp6's write mode is written as config_transport6"
        )
        assert _jen_config_section("kea").get("config_transport") != "api", (
            "INVARIANT: kea-dhcp4's write mode is not touched"
        )
        assert _s40_chip(web, S40_CARD) == ("api", "Current: Live API"), (
            f"INVARIANT: the kea-dhcp6 block says Live API: {_s40_chip(web, S40_CARD)}"
        )
        assert _s40_chip(web, "1") == ("file", "Current: File over SSH"), (
            "INVARIANT: kea-dhcp4's block still says File over SSH"
        )
        assert _s40_pid("kea-a") == pids["kea-a"], "INVARIANT: the switch's config-write restarted nothing"
        rows = [x for x in _audit_after(marker)["rows"] if x["action"] == "KEA_TRANSPORT_SWITCHED"]
        assert (
            len(rows) == 1
            and rows[0]["details"].endswith(" kea-dhcp6")
            and "File over SSH -> Live API" in rows[0]["details"]
        ), f"INVARIANT: one audit row, naming the daemon: {rows}"

        # a subnet option, set at subnet 1: kea-a over the API, kea-b over SSH
        r = web.post(
            "/subnets/options/set",
            data={
                "family": "v6",
                "level": "subnet",
                "key": str(S33_SUBNET),
                "code": str(S40_OPTION_CODE),
                "data": S40_OPTION_DATA,
            },
            page=f"/subnets/options?family=v6&level=subnet&key={S33_SUBNET}",
        )
        text = _plain_text(r.text)
        assert re.search(r"kea-a: option [^()]*\(code 24\) set at subnet, over the API, no restart", text), (
            f"INVARIANT: kea-a took the option over the API with no restart: {text[:900]}"
        )
        assert re.search(r"kea-b: option [^()]*\(code 24\) set at subnet, Kea restarted", text), (
            f"INVARIANT: kea-b took it over SSH, with a restart: {text[:900]}"
        )
        has_option = [(S40_OPTION_CODE, S40_OPTION_DATA)]
        _s40_wait(
            lambda s: (
                s["kea-a"]["daemon"]["option"] == has_option
                and s["kea-a"]["file"]["option"] == has_option
                and s["kea-b"]["daemon"]["option"] == has_option
                and s["kea-b"]["file"]["option"] == has_option
                and s["kea-b"]["pid"] != pids["kea-b"]
            ),
            "after the option, kea-a's daemon and file and kea-b's daemon and file hold it, and kea-b's kea-dhcp6 was restarted",
        )
        assert _s40_pid("kea-a") == pids["kea-a"], (
            "INVARIANT: kea-a's kea-dhcp6 took the change with no restart (the same process id)"
        )
        pids["kea-b"] = _s40_pid("kea-b")

        # a subnet, added (Jen's own [subnets6] is written inside the same change set) and deleted
        r = web.post(
            "/subnets/add6",
            data={
                "subnet_id": str(S40_NEW_ID),
                "name": S40_NEW_NAME,
                "cidr": S40_NEW_CIDR,
                "pool": S40_NEW_POOL,
            },
            page="/subnets/add6",
        )
        text = _plain_text(r.text)
        assert f"kea-a: subnet {S40_NEW_ID} created, over the API, no restart" in text, (
            f"INVARIANT: kea-a took the subnet over the API with no restart: {text[:900]}"
        )
        assert f"kea-b: subnet {S40_NEW_ID} created, Kea restarted" in text, (
            f"INVARIANT: kea-b took it over SSH, with a restart: {text[:900]}"
        )
        _s40_wait(
            lambda s: (
                all(x["daemon"]["new"] == S40_NEW_CIDR and x["file"]["new"] == S40_NEW_CIDR for x in s.values())
                and s["kea-b"]["pid"] != pids["kea-b"]
            ),
            "after the add, both hosts' kea-dhcp6 and file hold the subnet and kea-b's kea-dhcp6 was restarted again",
        )
        assert _s40_pid("kea-a") == pids["kea-a"], "INVARIANT: still no restart of kea-a's kea-dhcp6"
        assert str(S40_NEW_ID) in _jen_config_section("subnets6"), "INVARIANT: Jen's [subnets6] holds the new subnet"
        pids["kea-b"] = _s40_pid("kea-b")
        r = web.post(f"/subnets/delete6/{S40_NEW_ID}", page="/subnets/add6", allow_redirects=False)
        assert r.status_code == 302, f"INVARIANT: the delete answers with a redirect: {r.status_code}"
        _s40_wait(
            lambda s: all(x["daemon"]["new"] is None and x["file"]["new"] is None for x in s.values()),
            "after the delete, neither host's kea-dhcp6 nor file holds the subnet",
        )
        assert str(S40_NEW_ID) not in _jen_config_section("subnets6"), "INVARIANT: and Jen's [subnets6] does not"
        assert _s40_pid("kea-a") == pids["kea-a"], (
            "INVARIANT: kea-a's kea-dhcp6 was never restarted by any of the three changes"
        )

        # back to File over SSH
        web.login()  # a recent confirmation of the password: the switch asks for one
        r = web.post(
            "/settings/infrastructure/kea-transport/1",
            data={"service": "dhcp6", "transport": "file"},
            page="/settings/kea",
        )
        text = _plain_text(r.text)
        assert "kea-a (kea-dhcp6): switched to File over SSH" in text, (
            f"INVARIANT: the switch back says it was made: {text[:900]}"
        )
        assert "config_transport6" not in _jen_config_section("kea"), (
            "INVARIANT: switching back removes config_transport6"
        )
        assert _s40_chip(web, S40_CARD) == ("file", "Current: File over SSH"), (
            f"INVARIANT: the card says File over SSH again: {_s40_chip(web, S40_CARD)}"
        )
        assert _s40_chip(web, "1") == ("file", "Current: File over SSH"), (
            "INVARIANT: kea-dhcp4's card said File over SSH throughout"
        )
    finally:
        # both files as found, the daemons on them, Jen's config as the stack wrote it, the stored check gone, IPv6 off again
        for node in nodes:
            st.dexec(node, "sh", "-c", f"cat > {st.KEA6_CONF}", input=originals[node], check=False)
            st.dexec(node, "/usr/local/bin/keactl6", "restart", check=False)
        with contextlib.suppress(Exception):
            _s33_kea6_up()
            _s36_kea6_start(st.KEA_B, "kea-b")
        st.write_jen_config(st.jen_config())
        st.run(["docker", "restart", st.JEN])
        st.wait_jen_healthy(timeout=150)
        st.jen_py(f"PROBE_KEY = {S40_PROBE_KEY!r}\n" + S40_CLEAN, check=False)
        with contextlib.suppress(Exception):
            _s33_switch(st.Web().login(), False)


# ── 41. a refused config-set puts the previous configuration back, on a real daemon, through Jen (Q282, T11) ──────────

S41_SCRIPT = """
import copy
from datetime import datetime, timezone
from jen.services import kea_api_config as api

LEASES = {"dhcp6": "lease6-get-all", "dhcp4": "lease4-get-all"}
SECTION = {"dhcp6": "Dhcp6", "dhcp4": "Dhcp4"}


def leases(server):
    reply = api._cmd(server, SERVICE, LEASES[SERVICE])
    return {"result": reply.get("result"), "text": str(reply.get("text") or "")[:120]}


with app.app_context():
    a = {**[s for s in extensions.KEA_SERVERS if s["name"] == "kea-a"][0], "config_transport": "api"}
    a.pop("ssh_host", None)  # changed over its API with no SSH, as scenarios 23 to 26 do: the unit under test is `apply`'s answer to a refused config-set
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    api.store_probe(a["id"], {"at": now, "config_api": True, "consented_at": now, "bound": api._bound(a, service=SERVICE)}, service=SERVICE)

    def refused_candidate(cfg):
        # FACTS F6 case 3 (pass/q282/s2/FACTS.md): the dhcp-ddns block with updates on over a queue size of 0 passes config-test and is refused by config-set with result 5
        bad = copy.deepcopy(cfg)
        block = bad[SECTION[SERVICE]].setdefault("dhcp-ddns", {})
        block["enable-updates"] = True
        block["max-queue-size"] = 0
        return bad

    cfg, digest, why = api._get(a, SERVICE)
    if cfg is None:
        emit({"raised": "config-get: " + why})
    else:
        # the control: the same document sent straight to the daemon, with nothing of Jen's between. What the daemon answers is what `apply` has to put right.
        raw = api._cmd(a, SERVICE, "config-set", api._body(refused_candidate(cfg), SERVICE))
        control = {"set": raw.get("result"), "leases": leases(a)}
        control["restored"] = api._cmd(a, SERVICE, "config-set", api._body(cfg, SERVICE)).get("result")
        # the change itself, through the module the change set calls
        before_cfg, before_hash, why = api._get(a, SERVICE)
        if before_cfg is None:
            emit({"raised": "config-get after the control: " + why, "control": control})
        else:
            res = api.apply(a, SERVICE, refused_candidate(before_cfg), before_hash, "system-test T11", before_cfg=before_cfg)
            emit(
                {
                    "control": control,
                    "ok": res.get("ok"),
                    "code": res.get("code"),
                    "detail": str(res.get("detail") or "")[:400],
                    "needs_hands": bool(res.get("needs_hands")),
                    "before": before_hash,
                    "after": api.hash(a, SERVICE),
                    "leases": leases(a),
                }
            )
"""


def test_41_a_config_set_the_daemon_refuses_is_followed_by_the_previous_configuration_in_kea_dhcp6_and_in_kea_dhcp4(
    stack, record_property
):
    """INVARIANT (Q282, T11): `kea_api_config.apply` sends a candidate that turns `dhcp-ddns` `enable-updates` on over a `max-queue-size` of 0 (the one `config-test` accepts and `config-set`
    refuses, result 5: FACTS F6 case 3, `pass/q282/s2/FACTS.md`) to the real daemon on kea-a. The answer is a failure that says Jen applied the previous configuration again (`set-failed`, no hands needed),
    and afterward (a) the daemon's own `config-hash-get`, asked here and not by Jen, is the digest it had before, and (b) its lease command answers (result 0, or 3 for no leases), where a daemon left with
    no lease manager answers result 1. Run for kea-dhcp6 and then for kea-dhcp4.
    STAND-INS: the server dict is kea-a's with no SSH host, as scenarios 23 to 26 do, and the stored readiness check is written the way they write it; the daemons, `config-test`, `config-set` and the second
    `config-set` are real. THE CONTROL: before `apply`, the scenario sends the same refused document with no Jen in between and records what the daemon then answers to its lease command in the job summary's
    note (FACTS F6 measured result 1, "no current lease manager is available", on a memfile; this stack's kea-dhcp6 keeps its leases in MariaDB, which F6 did not measure), then sends the old document back."""
    notes = []
    try:
        for service, host, port in (("dhcp6", "kea-a", st.KEA6_PORT), ("dhcp4", "kea-a", 8004)):
            objs, proc = st.jen_py(f"SERVICE = {service!r}\n" + S41_SCRIPT, check=False)
            result = emitted(objs)
            assert result is not None and "raised" not in result, (
                f"no usable result from the {service} run:\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}\n{result}"
            )
            control = result["control"]
            assert control["set"] not in (0, None) and control["restored"] == 0, (
                f"the control: the daemon refuses the document with nothing of Jen's between, and takes the old one back: {control}"
            )
            notes.append(f"{service}: raw refused set answered {control['set']}, then {control['leases']}")
            assert result["ok"] is False and result["code"] == "set-failed", (
                f"INVARIANT: a refused config-set is a failure Jen has cleaned up after (set-failed), not one that needs hands: {result}"
            )
            assert result["needs_hands"] is False, f"INVARIANT: the previous configuration was proved back: {result}"
            assert "queue size must be greater than zero" in result["detail"], (
                f"INVARIANT: the line carries Kea's own words: {result['detail']}"
            )
            assert "applied the previous configuration again" in result["detail"], (
                f"INVARIANT: and says Jen sent the previous configuration again: {result['detail']}"
            )
            assert result["before"] and result["after"] == result["before"], (
                f"INVARIANT: the daemon's digest is the one it had before the change: Jen read {result['before']} and then {result['after']}"
            )
            asked = st.kea_command(host, "config-hash-get", port) or {}
            assert (asked.get("arguments") or {}).get("hash") == result["before"], (
                f"INVARIANT: the daemon's own config-hash-get, asked from outside Jen, is that digest: {asked.get('arguments')}"
            )
            lease_command = "lease6-get-all" if service == "dhcp6" else "lease4-get-all"
            answer = st.kea_command(host, lease_command, port)
            assert answer and answer.get("result") in (0, 3), (
                f"INVARIANT: the daemon still serves (its lease command answers, a daemon with no lease manager answers 1): {answer and answer.get('result')} {answer and answer.get('text')}"
            )
            assert result["leases"]["result"] in (0, 3), f"and Jen's own read of it said the same: {result['leases']}"
        record_property("note", "; ".join(notes))
    finally:
        # a daemon the scenario could not put right is restarted on its file (kea-dhcp4 is also healed by the per-scenario reset); the stored check of kea-dhcp6 is Jen's record of nothing real
        with contextlib.suppress(Exception):
            st.dexec(st.KEA_A, "/usr/local/bin/keactl6", "restart", check=False)
            st.wait_for(
                lambda: st.kea_answers("kea-a", st.KEA6_PORT), timeout=120, interval=3, what="kea-dhcp6 on kea-a"
            )
        st.jen_py(f"PROBE_KEY = {S40_PROBE_KEY!r}\n" + S40_CLEAN, check=False)


# ── 43. a kea-dhcp6 HA pair is shown and alerted on, beside a kea-dhcp4 pair that is not disturbed (Q282, H) ───────────

S43_PORT6 = 8007  # the HA listener of each kea-dhcp6 (kea-dhcp4's pair listens on :8005 of the same address: two pairs of one host never share a port, FACTS G8)
S43_NAMES6 = {"kea-a": "kea-a-v6", "kea-b": "kea-b-v6"}
S43_CHANNEL = "s43-hook"
S43_KEY_NAME = "s43-key"
S43_RECORD = "alert_state:event:ha_states"  # alerts._HA_KNOWN: {key: [told, seen]}, the key being the server id and, for kea-dhcp6, `<id>:dhcp6`
S43_BANNER = "This kea-dhcp6 HA pair currently has no working backup."  # templates/servers.html
# (Q286, KH) the banner's SECOND sentence (jen/routes/servers.py `HAS_FAILED` / `IF_IT_FAILS`): which of the two stands there is what Q286's row JJ is about
S43_HAS_FAILED = "The active kea-dhcp6 is not answering, and no server answers clients until Kea takes over."
S43_IF_IT_FAILS = "If the active kea-dhcp6 fails right now, there is nothing to fail over to."
# (Q286, KH) how long the survivor stays in `hot-standby` beside its stopped partner before Kea makes it `partner-down`. The alert loop tells the interim state
# once it has been read for fifteen seconds (`kea_ha.INTERIM_SECONDS`); with the five seconds of `pass/q282/s2`'s recordings Kea always took over first, so this
# scenario never met the interim it is about
S43_MAX_RESPONSE_DELAY = 60000

S43_CLEAN = """
from jen.models import db
from jen.models.user import _invalidate_settings_cache
with app.app_context():
    with db.jen_db() as c, c.cursor() as cur:
        cur.execute("DELETE FROM alert_channels WHERE channel_name = %s", (CHANNEL,))
        cur.execute("DELETE FROM settings WHERE setting_key LIKE 'alert_state:%:dhcp6'")
        cur.execute("DELETE FROM settings WHERE setting_key = 'alert_state:event:ha_states'")
        cur.execute("DELETE FROM api_keys WHERE name = %s", (KEY,))
        c.commit()
    _invalidate_settings_cache()
    emit({"cleaned": True})
"""


def _s43_ha6_document(original, host, ips):
    """kea-dhcp6's own document of `host` with the HA hook added as a hot-standby pair, `max-unacked-clients` 0 and the heartbeat of `pass/q282/s2/docs/ha-dhcp6-hot-standby-mua0-*.json` (the run
    FACTS G's timelines were measured on) but a `max-response-delay` of `S43_MAX_RESPONSE_DELAY`: the standby takes over about a minute after the primary stops, so the minute before it is the interim."""
    cfg = json.loads(original)
    cfg["Dhcp6"]["hooks-libraries"].append(
        {
            "library": "/usr/lib/kea/hooks/libdhcp_ha.so",
            "parameters": {
                "high-availability": [
                    {
                        "this-server-name": S43_NAMES6[host],
                        "mode": "hot-standby",
                        "heartbeat-delay": 2000,
                        "max-response-delay": S43_MAX_RESPONSE_DELAY,
                        "max-ack-delay": 1000,
                        "max-unacked-clients": 0,
                        "peers": [
                            {
                                "name": S43_NAMES6["kea-a"],
                                "url": f"http://{ips['kea-a']}:{S43_PORT6}/",
                                "role": "primary",
                            },
                            {
                                "name": S43_NAMES6["kea-b"],
                                "url": f"http://{ips['kea-b']}:{S43_PORT6}/",
                                "role": "standby",
                            },
                        ],
                    }
                ]
            },
        }
    )
    return cfg


def _s43_state6(host):
    """kea-dhcp6's own HA state on `host` (`status-get`: `high-availability[0].ha-servers.local.state`), None when it does not answer or has none."""
    reply = _s40_kea6(host, "status-get")
    try:
        return reply["arguments"]["high-availability"][0]["ha-servers"]["local"]["state"]
    except (TypeError, KeyError, IndexError):
        return None


def _s43_record(after):
    """`(what _s36_read returned, the stored HA record as a dict)`: `{key: [told, seen]}`."""
    seen = _s36_read(after, S43_RECORD)
    try:
        record = json.loads(seen["state"] or "{}")
    except ValueError:
        record = {}
    return seen, record if isinstance(record, dict) else {}


def _s43_servers_rows(web):
    """The `kea-dhcp6 HA` row of each server card of /servers, in page order (its state, or the word `Not` of `Not read.`), and the page as text."""
    page = web.get("/servers")
    text = _plain_text(page.text)
    # the banner of a pair with no working backup also opens with the words `kea-dhcp6 HA`; it is not a row
    return re.findall(r"kea-dhcp6 HA (?!Status)(\S+)", text.replace(S43_BANNER, "")), text


def _shown(read):
    """What a page read answers for a failure message: its value, or the exception it raised (a failure message must not raise a second one)."""
    try:
        return read()
    except Exception as e:
        return f"{type(e).__name__}: {str(e)[:300]}"


def _s43_api(headers):
    import requests

    r = requests.get(f"{st.JEN_URL}/api/v1/servers", headers=headers, timeout=60)
    assert r.status_code == 200, f"/api/v1/servers answered {r.status_code}: {r.text[-300:]}"
    return {x["name"]: x for x in r.json()["servers"]}


def test_43_a_kea_dhcp6_ha_pair_is_shown_on_servers_health_and_the_rest_list_and_a_failover_is_alerted_beside_an_untouched_kea_dhcp4_pair(
    stack,
):
    """INVARIANT (Q282, H; Q286, KH): with IPv6 on, a kea-dhcp6 address on both hosts and kea-dhcp6 run as a hot-standby HA pair next to a kea-dhcp4 HA pair, (a) after the alert loop's passes the Servers page draws
    a `kea-dhcp6 HA` row of `hot-standby` on each server, Health's `kea6_ha_state` is ok, `/api/v1/servers` carries `kea6.ha_state` and the stored HA record holds `<id>:dhcp6` beside the kea-dhcp4 keys; (b) with
    kea-dhcp6 stopped on the primary, the survivor (the standby) reads `partner-down` from its own daemon, the Servers page shows it (and the banner for a kea-dhcp6 pair with no working backup), Health
    says `warn` and names `kea-dhcp6 on kea-b`, the REST list says `partner-down`, and the webhook channel receives two `ha_failover` messages about `kea-b (kea-dhcp6)`, first from
    `hot-standby` to `hot-standby (partner unavailable)` (told while the standby still waits, `S43_MAX_RESPONSE_DELAY` long), then from that to `partner-down`, none naming any other state and NONE about kea-a's kea-dhcp6, which is stopped; (Q284, H5) the list is read AGAIN after the pages have been waited for and thirty seconds more, and is
    still that list: no repeat and no recovery that did not happen follows the first `partner-down` (`tests/system/s43_alerts.py`, tried against the product's own texts in `tests/test_q284_ha.py`); the kea-dhcp4 pair never
    moved (its states by the daemons' own `status-get`, its two records in the HA record unchanged, and no alert of its own); (c) with kea-dhcp6 started again the survivor returns to `hot-standby`, the
    return is told to the channel the same way, and every page says `hot-standby` again; (Q284, H5) over the whole scenario the survivor's alerts are its failover and then one walk back to `hot-standby`, and kea-a's are one walk from
    `hot-standby` back to it through Kea's own states (`s43_alerts.returned`): never the state between again, never a state Kea's way back does not pass.
    STAND-INS: no systemd in a container (`keactl6` and `keactl` stop and start the daemons); a webhook receiver on the Jen container's loopback, the one of scenario 36 (it answers 200 and keeps nothing, so
    an alert is delivered; what was sent is read from Jen's `alert_log`); no DHCP client, so no unacked clients are ever counted (FACTS G: with `max-unacked-clients` 0 a survivor reaches `partner-down` once
    `S43_MAX_RESPONSE_DELAY` has passed; 4 to 6 s with the short delay the scenario used before Q286). The two pairs, the HA hook, the daemons' states, the alert loop, the pages and the REST list are real. Every scenario but this one runs kea-dhcp6 with no HA hook; this one writes the hook
    into both documents itself and puts the plain documents back afterward. The scenario gives kea-b a kea-dhcp6 address for itself (`[kea_server_2] api6_url`) and puts the file back.
    NOT ASSERTED: how many alerts the RETURN sends: the restarted primary passes `waiting` and `ready` before `hot-standby`, and the loop may read one of them, which is one more `ha_failover` about kea-a's kea-dhcp6."""
    ips = {"kea-a": st.container_ip(st.KEA_A), "kea-b": st.container_ip(st.KEA_B)}
    nodes = {"kea-a": st.KEA_A, "kea-b": st.KEA_B}
    receiver = False
    channel = False
    web = None
    _s33_kea6_up()
    _s36_kea6_start(st.KEA_B, "kea-b")
    originals6 = {host: st.dexec(node, "cat", st.KEA6_CONF).stdout for host, node in nodes.items()}
    try:
        # both pairs: the HA hook in each daemon's own file, the four daemons restarted on it
        for host, node in nodes.items():
            st.dexec(
                node,
                "sh",
                "-c",
                f"cat > {st.KEA6_CONF}",
                input=json.dumps(_s43_ha6_document(originals6[host], host, ips), indent=2),
            )
            st.dexec(node, "sh", "-c", f"cat > {st.KEA_CONF}", input=json.dumps(st.ha_kea_config(host, ips), indent=2))
        for host, node in nodes.items():
            for control in ("/usr/local/bin/keactl", "/usr/local/bin/keactl6"):
                restarted = st.dexec(node, control, "restart", check=False)
                assert restarted.returncode == 0, (
                    f"the HA-configured daemon did not start on {host} ({control}): {restarted.stderr[-600:]}"
                )
        st.wait_for(
            lambda: all(st.kea_answers(h) and st.kea_answers(h, st.KEA6_PORT) for h in nodes),
            timeout=90,
            interval=3,
            what="all four daemons answering",
        )
        st.wait_for(
            lambda: all(st.ha_state(h) == "hot-standby" and _s43_state6(h) == "hot-standby" for h in nodes),
            timeout=120,
            interval=3,
            what="both HA pairs in hot-standby by the daemons' own status-get",
        )

        # Jen: IPv6 on, a kea-dhcp6 address on both hosts, a webhook channel for ha_failover, an API key
        st.write_jen_config(st.jen_config(server2_kea6=True))
        st.run(["docker", "restart", st.JEN])
        st.wait_jen_healthy(timeout=150)
        web = st.Web().login()
        st.dexec(st.JEN, "sh", "-c", "cat > /tmp/s43-recv.py", input=S36_RECEIVER)
        st.sh(st.JEN, "nohup python3 /tmp/s43-recv.py >/dev/null 2>&1 &")
        receiver = True
        st.wait_for(
            lambda: (
                st.sh(
                    st.JEN,
                    f"curl -s -o /dev/null -w '%{{http_code}}' -m 3 -d x http://127.0.0.1:{S36_PORT}/",
                    check=False,
                ).stdout.strip()
                == "200"
            ),
            timeout=30,
            what="the webhook receiver answering",
        )
        r = web.post(
            "/settings/alerts/save-channel",
            data={
                "channel_type": "webhook",
                "channel_name": S43_CHANNEL,
                "enabled": "1",
                "alert_types[]": ["ha_failover"],
                "webhook_url": f"http://127.0.0.1:{S36_PORT}/",
                "payload_type": "json",
            },
            page="/settings/alerts",
        )
        assert r.status_code == 200 and S43_CHANNEL in r.text and "saved" in r.text, (
            f"the webhook channel was not saved: {r.status_code}"
        )
        channel = True
        r = web.post(
            "/settings/api-keys/create",
            data={"name": S43_KEY_NAME, "subnet_ids": "all"},
            page="/settings/api-keys",
            allow_redirects=False,
        )
        assert r.status_code == 302, f"Jen made the key: {r.status_code}"
        shown = re.search(r'id="newKeyVal"[^>]*>\s*(jen_[0-9a-f]+)', web.get("/settings/api-keys").text)
        assert shown, "the page that follows shows the new key once"
        headers = {"Authorization": f"Bearer {shown.group(1)}"}
        _s33_switch(web, True)

        # (a) steady: the loop has asked, and every reader says hot-standby
        def steady():
            _seen, record = _s43_record(0)
            want = ["hot-standby", "hot-standby"]
            return all(record.get(k) == want for k in ("1", "2", "1:dhcp6", "2:dhcp6")) and record

        record = st.wait_for(
            steady, timeout=180, interval=5, what="the HA record holding hot-standby for both daemons of both servers"
        )

        def steady_pages():
            rows, text = _s43_servers_rows(web)
            check = _s36_health()["kea6_ha_state"]
            api = _s43_api(headers)
            ok = (
                rows == ["hot-standby", "hot-standby"]
                and S43_BANNER not in text
                and check["status"] == "ok"
                and "hot-standby" in check["detail"]
                and all(x["kea6"]["ha_state"] == "hot-standby" and x["ha_state"] == "hot-standby" for x in api.values())
            )
            return ok or (
                rows,
                check["status"],
                check["detail"],
                {n: (x["ha_state"], x["kea6"]["ha_state"]) for n, x in api.items()},
            )

        try:
            st.wait_for(
                lambda: steady_pages() is True,
                timeout=120,
                interval=5,
                what="the Servers page, Health and the REST list showing the pair",
            )
        except AssertionError as e:
            raise AssertionError(
                f"INVARIANT: the kea-dhcp6 HA pair is shown on every page once the loop has asked: {_shown(steady_pages)}"
            ) from e
        before = _s36_read(0)["top"]

        # (b) kea-dhcp6 stopped on the primary: the survivor is the standby
        st.dexec(st.KEA_A, "/usr/local/bin/keactl6", "stop")
        st.wait_for(lambda: not st.kea_answers("kea-a", st.KEA6_PORT), timeout=30, what="kea-dhcp6 on kea-a stopped")
        assert st.kea_answers("kea-a"), "the scenario's premise: kea-dhcp4 on kea-a still answers"

        # (Q286, KH) the interim: the standby still reads `hot-standby` and answers nobody, the alert loop tells it once it has lasted fifteen seconds, and
        # the banner says BOTH sentences - no working backup, and no server answers clients
        move = s43_alerts.move
        st.wait_for(
            lambda: any(
                x["alert_type"] == "ha_failover"
                and "kea-b (kea-dhcp6)" in _s36_plain(x["message"])
                and (move(x["message"]) or ("", ""))[1] == s43_alerts.INTERIM
                for x in _s36_read(before)["rows"]
            ),
            timeout=S43_MAX_RESPONSE_DELAY / 1000,
            interval=3,
            what="the ha_failover of kea-b's kea-dhcp6 naming the interim state (partner unavailable)",
        )
        assert _s43_state6("kea-b") == "hot-standby", (
            "the premise: Kea has not yet made the standby partner-down while the interim is read"
        )
        _rows, interim_page = _s43_servers_rows(web)
        assert S43_BANNER in interim_page and S43_HAS_FAILED in interim_page and S43_IF_IT_FAILS not in interim_page, (
            "INVARIANT: in the interim the Servers page says there is no working backup AND that no server answers clients until Kea takes over"
        )
        st.wait_for(
            lambda: _s43_state6("kea-b") == "partner-down",
            timeout=120,
            interval=2,
            what="the surviving kea-dhcp6 of kea-b reading partner-down by its own status-get",
        )
        assert st.ha_state("kea-a") == "hot-standby" and st.ha_state("kea-b") == "hot-standby", (
            "INVARIANT: the kea-dhcp4 pair did not move when kea-dhcp6 stopped"
        )

        def told_down():
            seen = _s36_read(before)
            down = [
                x
                for x in seen["rows"]
                if x["alert_type"] == "ha_failover"
                and "kea-b (kea-dhcp6)" in _s36_plain(x["message"])
                and (move(x["message"]) or ("", ""))[1] == "partner-down"
            ]
            return seen if down else None

        seen = st.wait_for(
            told_down,
            timeout=180,
            interval=5,
            what="the ha_failover of kea-b's kea-dhcp6 naming partner-down delivered to the webhook",
        )
        sent = [x for x in seen["rows"] if x["alert_type"] == "ha_failover"]
        plain = [_s36_plain(x["message"]) for x in sent]
        about_b = [p for p in plain if "kea-b (kea-dhcp6)" in p]
        assert all(x["status"] == "ok" for x in sent), f"INVARIANT: every failover alert is delivered: {seen['rows']}"
        assert all("(kea-dhcp6)" in p for p in plain), (
            f"INVARIANT: every failover alert of this scenario names kea-dhcp6, none is kea-dhcp4's: {plain}"
        )
        interim = s43_alerts.INTERIM
        assert [move(m) for m in about_b] == [("hot-standby", interim), (interim, "partner-down")], (
            f"INVARIANT: the alerts go from hot-standby to the interim state and then to partner-down, each once: {about_b}"
        )
        ok, saw = s43_alerts.failover(plain, "kea-b (kea-dhcp6)", "kea-a (kea-dhcp6)")
        assert ok, (
            f"INVARIANT: the failover is told as one alert or as two, and nothing is said of the stopped kea-dhcp6: {saw}"
        )
        print(f"scenario 43, the failover of kea-b's kea-dhcp6: {saw}")
        st.wait_for(
            lambda: _s43_record(before)[1].get("2:dhcp6") == ["partner-down", "partner-down"],
            timeout=60,
            interval=3,
            what="kea-b's kea-dhcp6 record told and seen as partner-down",
        )
        record_after = _s43_record(before)[1]
        assert record_after.get("1") == record["1"] and record_after.get("2") == record["2"], (
            f"INVARIANT: kea-dhcp4's two records are unchanged: before {record}, now {record_after}"
        )

        def failed_pages():
            rows, text = _s43_servers_rows(web)
            check = _s36_health()["kea6_ha_state"]
            api = _s43_api(headers)
            ok = (
                rows == ["partner-down"]
                and S43_BANNER in text
                and S43_IF_IT_FAILS in text
                and S43_HAS_FAILED not in text
                and check["status"] == "warn"
                and "kea-dhcp6 on kea-b: partner-down" in check["detail"]
                and api["kea-b"]["kea6"]["ha_state"] == "partner-down"
                and api["kea-a"]["kea6"]["ha_state"] is None
                and all(x["ha_state"] == "hot-standby" for x in api.values())
            )
            return ok or (
                rows,
                S43_BANNER in text,
                check["status"],
                check["detail"],
                {n: (x["ha_state"], x["kea6"]["ha_state"]) for n, x in api.items()},
            )

        try:
            st.wait_for(
                lambda: failed_pages() is True,
                timeout=120,
                interval=5,
                what="the pages showing the survivor in partner-down",
            )
        except AssertionError as e:
            raise AssertionError(
                f"INVARIANT: every page shows the failover and the kea-dhcp4 pair untouched: {_shown(failed_pages)}"
            ) from e
        # (Q284, H5) the list again, six looks of the alert loop later: a repeat or a recovery that did not happen arrives AFTER the first partner-down
        time.sleep(30)
        later = [_s36_plain(x["message"]) for x in _s36_read(before)["rows"] if x["alert_type"] == "ha_failover"]
        ok, saw_later = s43_alerts.failover(later, "kea-b (kea-dhcp6)", "kea-a (kea-dhcp6)")
        assert ok and len(later) == len(plain), (
            f"INVARIANT: nothing follows the first partner-down while the partner stays stopped: first {plain}, thirty seconds on {later} ({saw_later})"
        )

        # (c) started again: the survivor returns, and the return is told
        _s33_kea6_up()
        st.wait_for(
            lambda: _s43_state6("kea-a") == "hot-standby" and _s43_state6("kea-b") == "hot-standby",
            timeout=120,
            interval=3,
            what="both kea-dhcp6 daemons back in hot-standby by their own status-get",
        )

        def returned():
            # one read, one transaction: the rows and the record are of the same moment. Read one after the other, an alert sent between the two left the record
            # saying `hot-standby` beside a list that did not yet hold the alert which made it say so
            seen, record_now = _s43_record(before)
            told = [
                _s36_plain(x["message"])
                for x in seen["rows"]
                if x["alert_type"] == "ha_failover" and "kea-b (kea-dhcp6)" in _s36_plain(x["message"])
            ]
            back = [m for m in told if 0 <= m.find("partner-down") < m.find("hot-standby")]
            done = all(record_now.get(k) == ["hot-standby", "hot-standby"] for k in ("1:dhcp6", "2:dhcp6"))
            return (seen, told) if back and done else None

        seen, told = st.wait_for(
            returned, timeout=240, interval=5, what="the return of kea-b's kea-dhcp6 to hot-standby told and recorded"
        )
        whole = [_s36_plain(x["message"]) for x in seen["rows"] if x["alert_type"] == "ha_failover"]
        ok, saw_whole = s43_alerts.returned(whole, "kea-b (kea-dhcp6)", "kea-a (kea-dhcp6)")
        assert ok, f"INVARIANT: the way back is one walk through Kea's own states for each server: {saw_whole}: {whole}"
        print(f"scenario 43, the whole of it: {saw_whole}")
        assert all(
            "(kea-dhcp6)" in _s36_plain(x["message"]) for x in seen["rows"] if x["alert_type"] == "ha_failover"
        ), f"INVARIANT: every ha_failover of this scenario names kea-dhcp6, and none is kea-dhcp4's: {seen['rows']}"
        _seen, record_end = _s43_record(before)
        assert record_end.get("1") == record["1"] and record_end.get("2") == record["2"], (
            f"INVARIANT: kea-dhcp4's records are unchanged at the end: before {record}, now {record_end}"
        )
        st.wait_for(
            lambda: steady_pages() is True,
            timeout=120,
            interval=5,
            what="the pages showing the pair in hot-standby again",
        )
    finally:
        if receiver:
            st.sh(st.JEN, "pkill -f '[s]43-recv.py'", check=False)
        for host, node in nodes.items():
            st.dexec(node, "sh", "-c", f"cat > {st.KEA6_CONF}", input=originals6[host], check=False)
            st.dexec(node, "/usr/local/bin/keactl6", "restart", check=False)
        with contextlib.suppress(Exception):
            _s33_kea6_up()
            _s36_kea6_start(st.KEA_B, "kea-b")
        st.write_jen_config(st.jen_config())
        st.run(["docker", "restart", st.JEN])
        st.wait_jen_healthy(timeout=150)
        with contextlib.suppress(Exception):
            _s33_switch(st.Web().login(), False)
        if channel or web is not None:
            st.jen_py(f"CHANNEL = {S43_CHANNEL!r}\nKEY = {S43_KEY_NAME!r}\n" + S43_CLEAN, check=False)


# ── 44, 45. (Q283) investigation logging for kea-dhcp6: on from Jen's page, a real DHCPv6 exchange in Trace and Explain, off; and the Kea host's own timer with Jen stopped ──
S44_WIRE = st.ROOT / "tests" / "kea_compat" / "dhcp6_wire.py"
S44_IF = "jen283s"
S44_STATE = "/var/lib/jen-kea-helper/investigation-dhcp6.json"
#: three clients, each a DUID-LL nobody else has: one heard before logging is on, one while it is on, one after it is off
S44_DUIDS = {"before": "00030001025a83440001", "on": "00030001025a83440002", "after": "00030001025a83440003"}
S44_NUMBERS = {"before": 0x41, "on": 0x42, "after": 0x43}
S45_PAST = S19_PAST.replace("investigation-dhcp4.json", "investigation-dhcp6.json")
S45_LOGGER = r"""
import base64, json, urllib.request
out = {}
try:
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}/", data=json.dumps({"command": "config-get"}).encode(),
                                 headers={"Content-Type": "application/json", "Authorization": "Basic " + base64.b64encode(b"jen:jen_api_pw").decode()})
    out = json.load(urllib.request.urlopen(req, timeout=6))
    out = out[0] if isinstance(out, list) else out
except (OSError, ValueError):
    pass
loggers = (out.get("arguments") or {}).get(SECTION, {}).get("loggers") or []
entry = next((x for x in loggers if x.get("name") == NAME), {})
print(json.dumps({"answered": out.get("result") == 0, "severity": entry.get("severity"), "debuglevel": entry.get("debuglevel"),
                  "marker": "jen-investigation" in (entry.get("user-context") or {})}))
"""


def _s44_logger(port=st.KEA6_PORT, section="Dhcp6", name="kea-dhcp6"):
    """The root logger the RUNNING daemon shows in its own `config-get` (kea-dhcp6 of kea-a unless told): severity, debuglevel and whether Jen's marker is on it. Only these three
    values ever leave the reply: a `config-get` carries the database password."""
    reply = st.kea_command("kea-a", "config-get", port)
    loggers = ((reply or {}).get("arguments") or {}).get(section, {}).get("loggers") or []
    entry = next((x for x in loggers if x.get("name") == name), {})
    return {
        "answered": bool(reply) and reply.get("result") == 0,
        "severity": entry.get("severity"),
        "debuglevel": entry.get("debuglevel"),
        "marker": "jen-investigation" in (entry.get("user-context") or {}),
    }


def _s45_logger(port=st.KEA6_PORT, section="Dhcp6", name="kea-dhcp6"):
    """`_s44_logger` asked from inside the kea-a container, not through the Jen container: scenario 45 stops Jen. Only these four values leave the container."""
    head = f"PORT, SECTION, NAME = {port!r}, {section!r}, {name!r}\n"
    return json.loads(st.dexec(st.KEA_A, "python3", "-", input=head + S45_LOGGER).stdout.strip().splitlines()[-1])


def _s44_restored_logger(logger):
    """Is this the logger of the stack's kea-dhcp6 file: INFO, not debuglevel 55, no marker (Kea's `config-get` writes a `debuglevel` of its own, 0, for an entry that names none)."""
    return logger["answered"] and logger["severity"] == "INFO" and logger["debuglevel"] != 55 and not logger["marker"]


def _s44_state():
    p = st.dexec(st.KEA_A, "cat", S44_STATE, check=False)
    return json.loads(p.stdout) if p.returncode == 0 and p.stdout.strip() else None


def _s44_pids(daemon="kea-dhcp6"):
    return st.dexec(st.KEA_A, "pgrep", "-x", daemon, check=False).stdout.split()


def _s44_conf():
    return st.dexec(st.KEA_A, "cat", st.KEA6_CONF).stdout


def _s44_wire(*args, check=True):
    """`tests/kea_compat/dhcp6_wire.py` run by the runner INSIDE the network namespace of the kea-a container (`nsenter -t <pid> -n`): the veth pair it makes has both ends in that
    namespace, so the DHCPv6 packets of this scenario cross that pair and nothing else."""
    pid = st.run(["docker", "inspect", "-f", "{{.State.Pid}}", st.KEA_A]).stdout.strip()
    p = st.run(["sudo", "-n", "nsenter", "-t", pid, "-n", "python3", S44_WIRE, *args], check=check, timeout=90)
    try:
        return json.loads(p.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return None


def _s44_count(needle):
    out = st.dexec(st.KEA_A, "sh", "-c", f"grep -c {needle} {st.KEA6_LOG} || true").stdout.strip()
    return int(out or 0)


def _s44_exchange(who):
    reply = _s44_wire("exchange", S44_DUIDS[who], str(S44_NUMBERS[who]))
    assert reply and reply["request"] and reply["request"]["msgtype"] == 7 and reply["request"]["addresses"], (
        f"kea-dhcp6 on kea-a answered the client '{who}' with a REPLY that carries an address: {reply}"
    )
    time.sleep(3)
    return reply


def _s44_on(web):
    r = web.post(
        "/servers/1/investigation-logging/on",
        data={"service": "dhcp6", "minutes": "5", "back": "servers"},
        page="/servers",
    )
    assert r.status_code == 200 and "Investigation logging is on for kea-a (kea-dhcp6)" in r.text, (
        f"INVARIANT: Jen's page turns investigation logging on for kea-dhcp6 of kea-a: what Jen said: {_s19_flashes(r.text)}"
    )
    conf = _s44_conf()
    assert '"jen-investigation"' in conf and '"debuglevel": 55' in conf, (
        "INVARIANT: turning it on writes the DEBUG level and its restore record into kea-dhcp6's own file"
    )
    logger = _s44_logger()
    assert logger["severity"] == "DEBUG" and logger["debuglevel"] == 55 and logger["marker"], (
        f"INVARIANT: the running kea-dhcp6 is at DEBUG 55 by its own config-get: {logger}"
    )
    state = _s44_state()
    assert state and state["service"] == "dhcp6" and state["path"] == st.KEA6_CONF and not state["restored_at"], (
        f"INVARIANT: the Kea host holds its own record of the kea-dhcp6 session: {state}"
    )
    assert (
        st.dexec(st.KEA_A, "systemctl", "is-active", "jen-kea-investigation.timer", check=False).stdout.strip()
        == "active"
    ), "INVARIANT: the host's timer is running"
    return state


def _s44_begin():
    """kea-dhcp6 of kea-a answering, Jen's IPv6 switch on, investigation logging switched on by the superadmin, and no session of kea-dhcp6 left by anything before."""
    _s33_kea6_up()
    web = st.Web().login()
    _s33_switch(web, True)
    _s_enable_investigation_logging(web)
    web.post("/servers/1/investigation-logging/off", data={"service": "dhcp6", "back": "servers"}, page="/servers")
    logger = _s44_logger()
    assert _s44_restored_logger(logger), f"kea-dhcp6 on kea-a starts the scenario on the logger of its file: {logger}"
    return web


def _s44_end(web_was_made):
    with contextlib.suppress(Exception):
        web = st.Web().login()
        web.post("/servers/1/investigation-logging/off", data={"service": "dhcp6", "back": "servers"}, page="/servers")
        if web_was_made:
            _s33_switch(web, False)


def test_44_investigation_logging_for_kea_dhcp6_is_turned_on_from_jens_page_and_a_real_dhcpv6_exchange_is_in_trace_and_explain(
    stack,
):
    """INVARIANT (Q283): with IPv6 on, the Servers page's own POST turns investigation logging on for kea-dhcp6 of kea-a: kea-dhcp6's own file gets the DEBUG 55 entry and its
    restore record, the RUNNING kea-dhcp6 shows DEBUG 55 in its own `config-get` (the same process: a reload, not a restart), the Kea host holds its own record of the session
    and its timer runs, and kea-dhcp4 on the same host is where it was (its logger by its own `config-get`, its process, its file). A real DHCPv6 client then asks for an
    address (SOLICIT, REQUEST) and gets one; Trace for its DUID shows the class assignment and the packet dump kea-dhcp6 logged, with the address it was given, and Explain for
    its DUID says its inputs came from one exchange of kea-dhcp6's log on kea-a, naming the transaction of the REQUEST. Turned off on the same page, the running kea-dhcp6 shows
    the logger of the file again (INFO, no marker), by the same process, and a third client leaves no class line in the log.
    THE CONTROL: a client heard BEFORE logging is on is in Trace by its DUID with the address it was given and with NO class assignment and no packet dump.
    STAND-INS: the stack's network has no IPv6 and its kea-dhcp6 opens no DHCP socket, so the scenario gives kea-dhcp6 of kea-a a link of its own: a veth pair whose two ends
    are both inside the kea-a container's network namespace, made by the runner with `nsenter` (`tests/kea_compat/dhcp6_wire.py`; nothing bridges either end to anything, so
    no DHCPv6 packet can leave the container), and kea-dhcp6's file is given that interface for the length of the scenario (`interfaces` and the subnet's `interface`) and
    put back afterward, the daemon restarted on each. The client is that script's raw sender on the pair's far end. No systemd in a container: the helper's timer is the
    stack's 5 s loop. Jen, the helper over SSH, kea-dhcp6, its log, Trace and Explain are real.
    NOT ASSERTED: a delegated prefix (the stack's subnet has no prefix pool: the client's IA_PD is answered NoPrefixAvail)."""
    web = None
    original = _s44_conf()
    given = []
    try:
        web = _s44_begin()
        _s44_wire("up")
        document = json.loads(original)
        document["Dhcp6"]["interfaces-config"] = {"interfaces": [S44_IF]}
        document["Dhcp6"]["subnet6"][0]["interface"] = S44_IF
        st.dexec(st.KEA_A, "sh", "-c", f"cat > {st.KEA6_CONF}", input=json.dumps(document, indent=2))
        restarted = st.dexec(st.KEA_A, "/usr/local/bin/keactl6", "restart", check=False)
        assert restarted.returncode == 0, f"kea-dhcp6 did not start on the veth pair: {restarted.stderr[-600:]}"
        st.wait_for(
            lambda: st.kea_answers("kea-a", st.KEA6_PORT), timeout=60, interval=2, what="kea-dhcp6 on the veth pair"
        )
        pids6, pids4 = _s44_pids(), _s44_pids("kea-dhcp4")
        assert len(pids6) == 1 and pids4, f"one kea-dhcp6 and a kea-dhcp4 run on kea-a: {pids6} {pids4}"
        logger4, conf4 = _s44_logger(8004, "Dhcp4", "kea-dhcp4"), st.kea_conf_bytes(st.KEA_A)
        assert logger4["answered"], (
            f"the premise: kea-dhcp4 on kea-a answers its own config-get (a logger nobody read equals itself): {logger4}"
        )

        # the control: a client heard at INFO
        before = _s44_exchange("before")
        given += before["request"]["addresses"]
        trace = web.get(f"/tools/trace?duid={S44_DUIDS['before']}&server=1").text
        assert "DHCP6_LEASE_ALLOC" in trace and before["request"]["addresses"][0] in trace, (
            "INVARIANT: at INFO Trace finds the client by its DUID and shows the address it was given"
        )
        assert "DHCP6_CLASSES_ASSIGNED" not in trace and "DHCP6_QUERY_DATA" not in trace, (
            "the control: with logging off Trace has no class assignment and no packet dump for the client"
        )

        _s44_on(web)
        assert _s44_pids() == pids6, (
            "INVARIANT: the new level reached the running kea-dhcp6 by a reload, not by a restart"
        )
        assert "Investigation logging is on for kea-a" in web.get("/servers").text, "INVARIANT: the banner shows it"
        assert _s44_logger(8004, "Dhcp4", "kea-dhcp4") == logger4 and st.kea_conf_bytes(st.KEA_A) == conf4, (
            "INVARIANT: turning it on for kea-dhcp6 changes neither kea-dhcp4's running logger nor its file"
        )
        assert _s44_pids("kea-dhcp4") == pids4, "INVARIANT: kea-dhcp4 was not restarted"

        on = _s44_exchange("on")
        given += on["request"]["addresses"]
        trace = web.get(f"/tools/trace?duid={S44_DUIDS['on']}&server=1").text
        assert "DHCP6_CLASSES_ASSIGNED" in trace and "DHCP6_QUERY_DATA" in trace, (
            "INVARIANT: Trace for the DUID shows the class assignment and the packet dump kea-dhcp6 logged at DEBUG 55"
        )
        assert on["request"]["addresses"][0] in trace, "INVARIANT: and the address the client was given"
        explain = web.get(f"/tools/explain?duid={S44_DUIDS['on']}").text
        sentence = re.search(r'id="explain6-exchange">([^<]*)', explain)
        tid = hex(0x283000 + (S44_NUMBERS["on"] << 8) + 2)
        assert sentence and "came from one exchange" in sentence.group(1) and "on kea-a" in sentence.group(1), (
            f"INVARIANT: Explain for the DUID reads one exchange of kea-dhcp6's log on kea-a: {sentence.group(1) if sentence else explain[:300]}"
        )
        assert "shows no class list" not in sentence.group(1), (
            f"INVARIANT: that exchange has the class list and the packet dump (the sentence Explain adds for an INFO exchange is absent): {sentence.group(1)}"
        )
        assert tid[2:] in sentence.group(1).lower(), (
            f"INVARIANT: the exchange Explain read is the client's REQUEST ({tid}): {sentence.group(1)}"
        )

        r = web.post(
            "/servers/1/investigation-logging/off", data={"service": "dhcp6", "back": "servers"}, page="/servers"
        )
        assert r.status_code == 200
        st.wait_for(
            lambda: _s44_restored_logger(_s44_logger()),
            timeout=45,
            interval=2,
            what="the running kea-dhcp6 showing the logger of its file again",
        )
        conf = _s44_conf()
        assert '"jen-investigation"' not in conf and '"debuglevel": 55' not in conf, (
            "INVARIANT: turned off, kea-dhcp6's file has the logger it had and no marker"
        )
        assert _s44_pids() == pids6, "INVARIANT: the restore is a reload too"
        classes = _s44_count("DHCP6_CLASSES_ASSIGNED")
        given += _s44_exchange("after")["request"]["addresses"]
        assert _s44_count("DHCP6_CLASSES_ASSIGNED") == classes, (
            "INVARIANT: after the restore kea-dhcp6 no longer logs at DEBUG"
        )
    finally:
        _s44_end(web is not None)
        for address in given:
            _s33_kea6("lease6-del", {"ip-address": address})
        st.dexec(st.KEA_A, "sh", "-c", f"cat > {st.KEA6_CONF}", input=original, check=False)
        st.dexec(st.KEA_A, "/usr/local/bin/keactl6", "restart", check=False)
        _s44_wire("down", check=False)
        with contextlib.suppress(Exception):
            _s33_kea6_up()


def test_45_the_kea_host_puts_kea_dhcp6s_investigation_logging_back_at_the_deadline_with_jen_stopped(stack):
    """INVARIANT (Q283): a session of kea-dhcp6 that Jen armed is ended by the Kea host alone. With investigation logging on for kea-dhcp6 of kea-a, the deadline of the HOST's
    record passed and Jen stopped (`docker stop`), the host's timer puts kea-dhcp6's logger back: the RUNNING kea-dhcp6 shows the logger of its file in its own `config-get`
    (INFO, no marker), by the same process (a SIGHUP, not a restart), the file has no marker, and the host's record says restored, by reload, on the evidence of the daemon's
    own answer (`config-get`). kea-dhcp4 on the same host is not touched: its process and its running logger are what they were. Jen, started again, recognizes the host's
    restore on its next sweep and holds no session.
    STAND-INS: no systemd in a container (the timer is the stack's 5 s loop running the same `jen-kea-helper --self-restore`); the clock (the deadline in the host's record
    is rewritten one minute into the past instead of waiting five minutes; Jen's sweep is called with a time ten minutes on, as in scenario 19). No DHCPv6 client is needed
    and none is sent."""
    web = None
    try:
        web = _s44_begin()
        pids6, pids4 = _s44_pids(), _s44_pids("kea-dhcp4")
        assert len(pids6) == 1 and pids4, f"one kea-dhcp6 and a kea-dhcp4 run on kea-a: {pids6} {pids4}"
        logger4 = _s45_logger(8004, "Dhcp4", "kea-dhcp4")
        assert logger4["answered"], (
            f"the premise: kea-dhcp4 on kea-a answers its own config-get (a logger nobody read equals itself): {logger4}"
        )
        _s44_on(web)
        # Q287: Jen is stopped BEFORE the deadline is moved into the past (`docker stop` returns when the container has
        # ended). In the earlier order the stand-in timer could restore within its 5 s while Jen still ran, and Jen's
        # sweep, reading a deadline that was still ahead on its own record, armed the host again: the scenario then
        # waited for a restore of a session with a new deadline (run 52055437806, pass row LF).
        st.run(["docker", "stop", st.JEN])
        st.dexec(st.KEA_A, "python3", "-", input=S45_PAST)

        def restored():
            logger, state = _s45_logger(), _s44_state()
            return (
                _s44_restored_logger(logger)
                and '"jen-investigation"' not in _s44_conf()
                and state
                and state["restored_at"]
                and state["how"] == "reload"
                and state.get("evidence") == "config-get"
            )

        def said():
            return f"the daemon: {_s45_logger()}; the host's record: {_s44_state()}"

        try:
            st.wait_for(restored, timeout=60, interval=2, what="the Kea host to restore kea-dhcp6's logger by itself")
        except AssertionError as e:
            raise AssertionError(f"{e.args[0]}\n{said()}") from None
        assert _s44_pids() == pids6, (
            "INVARIANT: the host told the running kea-dhcp6 by SIGHUP: the process is the same one"
        )
        assert _s44_pids("kea-dhcp4") == pids4 and _s45_logger(8004, "Dhcp4", "kea-dhcp4") == logger4, (
            "INVARIANT: kea-dhcp4 on the same host was neither restarted nor given another logger"
        )
        st.run(["docker", "start", st.JEN])
        _s19_jen_back_and_clean(web)
    finally:
        st.run(["docker", "start", st.JEN], check=False)
        with contextlib.suppress(Exception):
            st.wait_jen_healthy(timeout=180)
        _s44_end(web is not None)


# ── 46. (Q286, KH) try-restart, which no proof run had ever made the helper issue: a reload that does not take, and a daemon that is stopped ─────────
S46_DECOY = "/run/jen-decoy-mainpid"  # read by the `systemctl` stand-in (tests/system/compose/kea-node/systemctl)


def _s46_running():
    return st.dexec(st.KEA_A, "pgrep", "-x", "kea-dhcp4", check=False).stdout.split()


def test_46_the_kea_hosts_restore_restarts_a_running_daemon_with_try_restart_when_the_reload_does_not_take_and_leaves_a_stopped_one_stopped(
    stack,
):
    """INVARIANT (Q286, KH; INV-028): (a) investigation logging is on for kea-dhcp4 of kea-a and the SIGHUP of the host's restore never reaches the daemon
    (the `systemctl` stand-in names a decoy process as the unit's main process while `S46_DECOY` exists): the host asks the daemon, sees it still at DEBUG,
    and restarts it with `systemctl try-restart` - the record says `how: restart`, the process is a new one and runs the logger of its file. Every restore
    of every other scenario is a reload, so `try-restart` had run in no proof run. (b) the daemon is STOPPED by a person during a session: the host puts
    the file back, records that nothing was to be told (`how: nothing`, `evidence: not-running`), spends no restart and starts nothing - after two more
    ticks of the timer the daemon is still stopped."""
    web = st.Web().login()
    _s_enable_investigation_logging(web)
    assert _s46_running(), "kea-dhcp4 is running on kea-a"
    try:
        # (a) the reload that does not take
        _s19_on(web)
        before = _s46_running()
        st.sh(
            st.KEA_A, f"setsid sh -c 'trap \"\" HUP; exec sleep 900' >/dev/null 2>&1 & echo $! > {S46_DECOY}"
        )  # the decoy outlives the SIGHUP meant for the daemon
        # (Q288, fixup 1) Jen is stopped BEFORE the host's deadline is moved, as in scenario 45. Jen's own record still holds the real deadline, so with Jen
        # running its sweep read the file the host had just restored, found no marker under an entry that says DEBUG, finished the session itself (Q288, LF)
        # and reloaded the daemon over its API before the host had asked it: the host then recorded a reload and the try-restart this scenario is about never
        # ran (run 52349065036: `('reload', 0)`). With equal deadlines, as in production, Jen's entry is due at the same moment and that path is not taken.
        st.run(["docker", "stop", st.JEN])
        _s19_deadline_passes()

        def restarted():
            state = _s19_state()
            logger = _s19_logger()
            return state and state["restored_at"] and logger["severity"] != "DEBUG" and not logger["marker"] and state

        state = st.wait_for(restarted, timeout=150, interval=3, what="the Kea host to restore the logger by a restart")
        assert (state["how"], state.get("restarts")) == ("restart", 1), (
            f"INVARIANT: the host used its one try-restart: {state}"
        )
        assert _s46_running() and _s46_running() != before, (
            "INVARIANT: the daemon is running again, and it is a new process"
        )
        assert '"jen-investigation"' not in st.kea_conf_bytes(st.KEA_A)
        st.run(["docker", "start", st.JEN])
        _s19_jen_back_and_clean(web)

        # (b) the daemon stopped during a session
        web = st.Web().login()
        _s19_on(web)
        st.dexec(st.KEA_A, "/usr/local/bin/keactl", "stop")
        assert not _s46_running(), "the premise: kea-dhcp4 is stopped"
        st.run(["docker", "stop", st.JEN])  # (Q288, fixup 1) the host alone closes it, as in (a)
        _s19_deadline_passes()

        def closed():
            state = _s19_state()
            return state and state["restored_at"] and state

        state = st.wait_for(
            closed, timeout=60, interval=2, what="the Kea host to close the session of a stopped daemon"
        )
        assert (state["how"], state["evidence"], state.get("restarts", 0)) == ("nothing", "not-running", 0), state
        st.run(["docker", "start", st.JEN])  # Jen is back for the two ticks: it starts nothing either
        st.wait_jen_healthy(timeout=180)
        time.sleep(12)  # two more ticks of the timer (5 s each)
        assert not _s46_running(), "INVARIANT: a stopped daemon stays stopped: nothing started it"
        assert '"jen-investigation"' not in st.kea_conf_bytes(st.KEA_A), "the file was put back all the same"
    finally:
        st.sh(
            st.KEA_A, f"kill $(cat {S46_DECOY}) 2>/dev/null; rm -f {S46_DECOY}", check=False
        )  # the decoy alone: the timer sleeps too
        st.run(["docker", "start", st.JEN], check=False)  # a failure above may have left Jen stopped
        with contextlib.suppress(Exception):
            st.wait_jen_healthy(timeout=180)
        st.dexec(st.KEA_A, "/usr/local/bin/keactl", "start", check=False)
        with contextlib.suppress(Exception):
            web = st.Web().login()
            web.post("/servers/1/investigation-logging/off", data={"back": "servers"}, page="/servers")


# ── 47. (Q291, B2-F5) "Set up direct socket" over a socket whose user is in a file on the Kea host: refused, and nothing is issued, sent or changed ──
#: every file under a directory with its size, its time and its hash (one line where there is no such directory)
S47_FILES = "[ -d {d} ] || echo none; find {d} -type f -printf '%p %s %T@ ' -exec sha256sum {{}} \\; 2>/dev/null | sort"

#: Jen's own CA and certificate records set aside (scenarios 22 leave a CA behind that they damaged on purpose, and that is a refusal of its own) and put back
S47_ASIDE = "mkdir /etc/jen/.s47 && find /etc/jen/ssl -mindepth 1 -maxdepth 1 -exec mv -t /etc/jen/.s47 {} +"
S47_BACK = "[ ! -d /etc/jen/.s47 ] || { find /etc/jen/ssl -mindepth 1 -delete; find /etc/jen/.s47 -mindepth 1 -maxdepth 1 -exec mv -t /etc/jen/ssl {} +; rmdir /etc/jen/.s47; }"


def _s47_state():
    """What a refused press must leave as it was: kea-a's file, the sockets and the process of the running daemon by its own answers, the certificates on the host and Jen's own."""
    config = st.kea_command("kea-a", "config-get") or {}
    status = st.kea_command("kea-a", "status-get") or {}
    return {
        "file": st.kea_conf_bytes(st.KEA_A),
        "sockets": ((config.get("arguments") or {}).get("Dhcp4") or {}).get("control-sockets"),
        "pid": (status.get("arguments") or {}).get("pid"),
        "on the host": st.sh(st.KEA_A, S47_FILES.format(d="/etc/kea/tls")).stdout,
        "in Jen": st.sh(st.JEN, S47_FILES.format(d="/etc/jen/ssl")).stdout,
        "jen.config": st.dexec(st.JEN, "sha256sum", "/etc/jen/jen.config").stdout,
    }


def test_47_a_direct_socket_over_a_user_whose_name_is_in_a_file_is_refused_and_nothing_is_issued_sent_or_changed(stack):
    """INVARIANT (Q291, B2-F5; CFG-022): kea-dhcp4 of kea-a has an API socket whose user is in a file on the Kea host (`user-file` and `password-file`, the way the guide for Kea 3.2 sets one up).
    Jen cannot tell whether that is the user typed into the form, and Kea would let the name in with either password. So "Set up direct socket" on Jen's page, for http and for https, says so and
    changes nothing: kea-a's file is byte for byte what it was, the running daemon shows the socket it had in its own `config-get` and is the same process, no certificate was issued in Jen or
    written to the host, and Jen's own settings are what they were. The control is scenario 22: the same form over a socket whose user is NAMED in the file is taken.
    Jen's CA and its records are set aside for it, so that a certificate issued would be the first, and put back. No stand-in: nothing is restarted."""
    web = st.Web().login()
    try:
        st.dexec(st.JEN, "sh", "-c", S47_ASIDE, user="root")
        before = _s47_state()
        assert before["in Jen"] == "", f"the premise: Jen has issued nothing, and has no CA: {before['in Jen']}"
        assert before["pid"] and [list(c) for s in before["sockets"] for c in s["authentication"]["clients"]] == [
            ["password-file", "user-file"]
        ], "the premise: the running daemon has one API user, whose name and password are in files"
        for scheme in ("http", "https"):
            r = web.post(
                "/settings/infrastructure/direct-socket/1/dhcp4",
                data={
                    "scheme": scheme,
                    "address": st.container_ip(st.KEA_A),
                    "port": "8014",
                    "user": "jen",
                    "password": "sys47-another-password",
                },
                page="/settings/kea",
            )
            text = _plain_text(r.text)
            assert r.status_code == 200 and "has a user whose name is in a file on the Kea host" in text, (
                f"INVARIANT: the page says why the {scheme} socket is not set up: {r.status_code} {text[:1500]}"
            )
            assert "Nothing was changed." in text and "sys47-another-password" not in r.text, (
                "INVARIANT: and that nothing was changed, without the password that was typed"
            )
            after = _s47_state()
            changed = [what for what in before if after[what] != before[what]]
            assert not changed, f"INVARIANT: a refused {scheme} setup changes nothing, and this changed: {changed}"
            assert not st.kea_answers("kea-a", 8014), "INVARIANT: there is no second socket"
    finally:
        st.dexec(st.JEN, "sh", "-c", S47_BACK, user="root", check=False)

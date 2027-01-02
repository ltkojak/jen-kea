# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What Jen is

A single Flask web application that manages ISC Kea DHCP servers for a homelab-scale
operator. Deployed as one process (`run.py`), no per-server agent — Jen connects
*out* to each Kea box via the Kea Control Agent HTTP API (reads/status) and via SSH
(config file edits, service restarts). Targets Ubuntu 22.04/24.04/26.04 + Python 3.10 to 3.14 +
Kea 3.0+ with a MySQL/MariaDB backend.

**Read `docs/ARCHITECTURE.md` first.** It is the threat model and the record of every
deliberate security tradeoff (the self-update triggers, SSH trust-on-first-use,
SSH-based config push, global-scope API keys, floor-pinned deps). Changes that touch
those areas need to be informed by it, not rediscovered.

## Commands

The app itself only runs on Linux (hardcoded `/opt/jen`, `/etc/jen`, `/tmp` paths;
SSH; systemd). On Windows, work through WSL or a Linux box for anything that executes.

```bash
# Install deps — requirements.txt is the single source of truth (v5.4.1),
# shared by install.sh, Dockerfile, and CI. requirements-dev.txt adds the
# test/lint tooling. Never re-list packages inline anywhere else —
# tests/test_dependency_consistency.py fails CI if you do.
pip install -r requirements-dev.txt

# Tests — needs a running MariaDB/MySQL with a `jen_test` database reachable.
# jen_test serves as BOTH jen_db and kea_db in tests; conftest.py creates the
# Kea-side tables and patches jen/extensions.py globals to point at it.
JEN_DB_HOST=127.0.0.1 JEN_DB_USER=jen JEN_DB_PASS=... python3 -m pytest tests/ -v
python3 -m pytest tests/test_subnets.py -v                 # one file
python3 -m pytest tests/test_subnets.py::TestEditSubnet -v # one class/test

# Lint / format (Ruff, added v5.3.3 — config in ruff.toml, conservative rule set)
ruff check .
ruff format .

# Security checks that gate CI (see .github/workflows/tests.yml)
bandit -r jen/ plugins/ -ll -b .github/bandit-baseline.json
pip-audit

# Run locally (Linux; expects /etc/jen/jen.config or JEN_* env vars — see run.py)
JEN_ROOT=$(pwd) python3 run.py
```

CI (`.github/workflows/ci.yml` → `tests.yml`) runs pytest against a real MariaDB
service container, bandit diffed against the baseline, and pip-audit — on every push/PR
and as a gate on every tagged release (`release.yml`). Since Q287 each leg of the unit suite runs as
`PYTEST_PARTS` parts (`tools/ci_shard.py`: whole files, every test in exactly one part, held by
`tests/test_ci_shards.py` and the job `pytest-parts`), and `release.yml` takes a green CI run of EXACTLY
the tag's commit (job `already-tested`) instead of running the tests a second time; with no such run it
runs them itself.

### Test environment notes

- `JEN_ROOT` env var (v5.3.3) overrides the `/opt/jen` install root for local/CI use.
  Since Q114 it also moves the config and content *defaults* to `$JEN_ROOT/etc` and
  `$JEN_ROOT/var` (`JEN_CONFIG_DIR` / `JEN_DATA_DIR` win over it) — config is NOT read
  from `/etc/jen` once it is set — and `runtime.deployment()` never reads it.
  CI still symlinks `/opt/jen/templates` and `/opt/jen/static` and pre-creates
  `/etc/jen/{ssl,ssh}` because `init_jen_db()` and `create_app()` touch those paths.
- `tests/conftest.py`: `client` is function-scoped (fresh cookie jar per test),
  `app`/`test_database` are session-scoped. Use the `logged_in_client` fixture for an
  admin session, `restricted_client()` helper for a subnet-restricted non-superadmin,
  `mock_kea` fixture to stub the Kea API.
- A new schema change is a **new numbered migration**, never an edit to an existing one
  — then add a test in `tests/test_migrations.py` that interrupts it between its statements
  and re-runs it. Every DDL statement has its own guard (Q151); the only edit to a released
  migration is tightening its guards.
- **Six layers (Q154).** A Q that states a contract ends by naming where it is true in each of: live, persisted, derived, delivered, restored, exported - and
  the test that says so (`docs/ARCHITECTURE.md` §2). The review keeps reading the archive and asking "where else is this true?"; ask it first.
- **A fix to a definition is a fix to every use.** A Q that introduces or changes a definition (what "current lease" means, how a pool's size
  is read, what a threshold alert's state is) carries the repository-wide grep of its uses as a deliverable - the count goes in the report - and
  a source test over the WHOLE tree, never a file list (Q145 pinned `ACTIVE_LEASE4` over three files and twenty-five other queries kept
  `state=0`; Q153 moved them and made the guard whole-tree: `tests/test_active_lease.py`, `jen/services/leases_sql.py`).
- **The audits are tests.** `tests/test_invariant_sweeps.py` (Q151) is the whole-repo audit of
  the invariants that kept being re-found by hand: S1 a secret is never written by a plain
  `open`/redirect/`cp` (private from the first byte, `jen/services/private_files.py`,
  `tools/private_write.py`), S2 a `.prev` is made only by `certs.commit_file_set`, S3 every
  migration statement has its own guard, S4 one identity resolver and no swallowed
  `chown`/`replace`/`fsync` in the helper, S5 the legacy config script never runs for authoring,
  S9 root never copies anything into the app tree from the config or content dirs. A new
  violation fails CI; do not add to a sweep's reviewed allowlist without saying why in the test.
- **The registry and the release audit (Q166).** `docs/SAFETY_INVARIANTS.md` is the version-controlled list of the rules this project has learned - one per entry, with the Q that
  established it, the choke point it is enforced at and the tests that fail when it breaks; `tests/test_safety_invariants.py` parses it with `ast` and fails on a missing test, an unresolved
  reference or a reused id. A new rule gets its entry in the commit that adds its test. `docs/RELEASE_AUDIT.md` is the procedure run on a release candidate's diff BEFORE a tarball goes to a
  reviewer (seven steps and an independent adversarial second pass). Sweep S10 in `tests/test_invariant_sweeps.py` is the fail-closed audit: an `except` on a security or safety path that returns
  an empty value or passes must be on its reviewed list with the reason it fails closed there.
- **The model test.** `tests/test_investigation_model.py` (Q163) is a seeded random walk over EVERY operation and fault of investigation logging, with twenty-seven
  invariants (I1 no DEBUG without responsibility ... I9 unavailable is refused, and the later ones up to I27: I23, neither the Kea host's restore nor Jen's own restart step starts a daemon its operator stopped, or cancels a stop in progress, whether or not the host answers the unit question - the helper (builds 26 to 28) and Jen send `try-restart` only, Jen only to a unit the host said is running (a host on a helper before 27 is asked first and sent `restart` only for a running one); a restart that is part of a change a person asked for, turning logging on or a configuration change, is that person's act and is not judged: Q284, Q285, Q286; I24, the sweep never arms a Kea host over a file that carries no investigation marker, and after a full scan no live entry says "debug" over one: Q288; I25, what Jen vouches for as a reload of Kea's file is one the Kea host signed, never a configuration another program gave Kea, and a file is on record as loaded only at a commit the maker of the reload named; I26, what only the running Kea had ends by a turn-on only with a superadmin's box ticked for exactly that, and an audit row that names it; I27, logging is never turned on over a text the host's helper misreads (a letter outside ASCII, a helper before build 28): Q291) checked after every step against the STORED record (two settings since Q284: `investigation_logging` holds kea-dhcp4's sessions as every release wrote them, `investigation_logging6` kea-dhcp6's, so an older release reads its own record: INV-024), plus a second walk over Explain's
  log evidence (E1). Since Q283 every host of the walk runs kea-dhcp6 beside kea-dhcp4 (its own file, logger, control socket and host record; ONE host timer for both records) and about three steps
  in ten are kea-dhcp6's (`JEN_MODEL_V6_SHARE`, default 0.3; 0 draws the steps the walk drew before kea-dhcp6, in the same order - what each step DOES is today's product, so an outcome differs from the older walk's wherever a later fix changed it - and the tests that count or pin walks of the default share skip, with that reason, at any other share), with five invariants of their own: I18 Kea is never handed a file it does
  not take (no restore leaves `"loggers": []`), I19 kea-dhcp6 is never turned on with Jen's IPv6 switch off, I20 one SERVER at a time, I21 an operation on one daemon never changes the other
  daemon of the host, I22 what an entry says of the Kea host is that daemon's own record; `TestKeaDhcp6BesideKeaDhcp4` holds the mutation check of each. Since Q288 things also happen to a session without this Jen (`JEN_MODEL_OTHER_SHARE`, default 0.04, from a random source of its own; 0 takes it out): a second Jen on the same Kea extends a session and turns it off, a person puts the Kea back by hand (with or without removing the host's record), and the operator stops a daemon just after its next restart by a restore. The mutation check of the API write (`TestTheApiWriteCannotLandOverTheHostsRestore`) runs 120 seeds with that share at 0, so it still goes red. Reviews kept finding SEQUENCES no path test named; this composes them. Any change under `jen/services/investigation_logging.py`,
  `jen/services/explain_context.py` or the Kea settings routes runs it locally before the push
  (`py -m pytest --noconftest tests/test_investigation_model.py -q`; `JEN_MODEL_SEEDS=500` widens it, `JEN_MODEL_SEED=<n>` replays one walk and a failure prints the
  seed and the step log), and a new operation, state or fault in those modules is added to the walk in the SAME commit - the test that lists the service's public
  functions fails until it is. A defect the walk finds is fixed and its sequence pinned by name beside it (`TestWhatTheWalkFound`).
- **Probe, redirect and TLS behavior is tested against real local servers**, not a
  mocked `urlopen`. v5.8.3's SSL health-check bug shipped behind a test that mocked
  `urlopen` *raising* `HTTPError(302)` — a real redirect is followed, never raised. Stand
  up `http.server` / `jen.httpredirect.make_server` / an `ssl`-wrapped server on an
  ephemeral port (see `tests/test_jen_update_root.py::TestServiceHealthy`).
- **One test's stubs never answer for the next (Q220).** A module-level cache under `jen/` or `plugins/` is on `tests/test_cache_resets.py`'s reviewed list with what the unit suite does about it; the nav pill is inert in every unit test (`_nav_pill_is_inert`; `real_nav_pill` opts in). A red run's assertion is read from the RAW job log (`gh api --allow-escape-sequences repos/<owner>/<repo>/actions/jobs/<job id>/logs`) - the viewer drops a line that carries a whole page.

### Local verification (Windows dev box)

The full suite cannot run here: `tests/conftest.py` has a session-scoped **autouse** DB
fixture, so every test errors without a reachable MariaDB. What works locally:

- `py_compile` / `ruff check` / `ruff format --check` / `bash -n install.sh`.
- A standalone harness that `importlib`-loads `jen-update-root.py` (pure stdlib) and
  exercises the function under test against real temp dirs, real venvs, real local
  servers — this is how the updater work has been verified before each push.
- Tests that need no DB *do* run here, straight up: `py -m pytest --noconftest
  tests/test_config_doctor.py` (Q41 — `jen/services/config_doctor.py` is pure, no
  DB/Kea/Flask). Others can be listed and reasoned about but still won't *run* without
  `--noconftest` skipping the autouse DB fixture, or will themselves error even with it
  (a DB-backed test class mixed into an otherwise-pure file): test_dependency_consistency,
  test_docker_config, test_small_hardening_fixes, test_htmx_vendoring, test_pwa_manifest,
  test_device_identity, test_sudoers_command_matching, test_jen_update_root,
  test_changelog, test_no_hardcoded_layout_paths (Q114 — pure `ast` analysis, no DB, but
  needs --noconftest the same way test_config_doctor doesn't). test_layout (Q114 — sources
  install.sh's own functions into a real bash process) self-skips its whole module on
  Windows regardless of --noconftest; it and test_jen_update_root's `TestLoadLayout` both
  need real Linux to mean anything, and even there the plain `pytest` CI job runs as a
  non-root user — a test that needs a *trusted* (root-owned) file bypasses just the
  ownership check via a post-source/monkeypatched override rather than skipping outright,
  the same technique test_kea_helper.py already established for jen-kea-helper's own
  analogous `_bin_dir_ok`. CI is the arbiter; expect one push per round.
- `tests/e2e/` (Q40 — Playwright, `pytest.mark.e2e`) needs both a MariaDB **and**
  `playwright install chromium`, so it doesn't run here either — but its collection
  *safety* does: `py -m pytest --collect-only -q` must still exit 0 and collect every
  other test unchanged, because `tests/e2e/conftest.py` opens with
  `pytest.importorskip("playwright")` precisely so the default `pytest`/`pytest tests/`
  run never notices playwright is absent. Verify that property after touching anything
  under `tests/e2e/`. Template changes for the suite's journeys can still be checked the
  usual way: `py -m ruff check`/`format --check`, and a plain Jinja `Environment` with
  `StrictUndefined` rendering the template against a fabricated context catches undefined
  variables without a server. Run it for real with `JEN_DB_HOST=... python -m pytest
  tests/e2e -m e2e -v` once `playwright install chromium` has run — CI's `e2e` job
  (`.github/workflows/tests.yml`) is what actually gates every push and release.
- `tests/kea_compat/` (Q50 — `pytest.mark.kea_compat`) drives Jen's Kea client against
  REAL kea-dhcp4 3.0 / 3.2 / 3.3 from ISC's Cloudsmith images, and since Q275 a kea-dhcp6 of the same version and database beside it
  (step "Start kea-dhcp6", `KEA_COMPAT_URL6`, `tests/kea_compat/test_lease6_facts.py`; the same replies are `tests/vectors/lease6_replies.json`,
  read by the pure `tests/test_q275_vectors.py`), and since Q276 a second kea-dhcp6 of the same image on a lease file with no database (step "Start kea-dhcp6 on a lease file",
  container `kea6f`, :8016, `KEA_COMPAT_URL6F`, the `kea6f` fixture; the last step "kea-dhcp6 on a lease file started" fails a leg that lacks it), and since Q278 a third kea-dhcp6 started with NO hook library at all (step "Start kea-dhcp6 with no hook libraries", container `kea6n`, :8026, `KEA_COMPAT_URL6N`, the `kea6n` fixture, its own results column `<tag>-nohook`; the last step "kea-dhcp6 with no hook libraries started" fails a leg that lacks it) against which `TestARealKeaDhcp6WithoutTheHook` (`KEA_COMPAT_NO_LEASE_CMDS=1`) and `tests/kea_compat/test_q278_monitoring.py` (is kea-dhcp6 up, are its pool sizes the daemon's own `statistic-get-all` totals) run; the monitoring file also runs in the main run and in the lease-file run. Since Q277 `tests/kea_compat/test_reservations6.py` (Jen's IPv6 reservation reads and writes against the daemon of the leg, its hosts database and its file's reservations; its last class asks the lease-file daemon) runs in both runs of the IPv6 files. Since Q279 `tests/kea_compat/test_q279_api6.py` (Jen's six IPv6 REST routes through a Flask test client with an API key, against the daemon of the run: the leg's database daemon, the lease-file daemon and the daemon with no hook library; only the key's lookup, the audit row and the note table are stood in, the job having no database of Jen's own) runs in all three runs of the IPv6 files. Since Q280 `tests/kea_compat/test_q280_config6.py` (the configuration Jen's IPv6 subnet, shared-network and delegated-prefix routes write, replayed from the calls recorded in `tests/vectors/q280_config6.json` on the daemon's own `config-get` and given to the daemon with `config-test`, read-only; and the documents the Subnets page refuses, which Kea must refuse too; `tests/test_q280_config6_vectors.py` keeps the recorded calls true to the routes) runs in all three runs of the IPv6 files as well. Since Q281 `tests/kea_compat/test_q281_config6.py` (the documents Jen's IPv6 option, client-class and DDNS routes write, made by the engine from the cases of `tests/vectors/q281_config6.json` on the daemon's own `config-get` and given to the daemon with `config-test`, read-only; a case only Kea's FILE parser answers is marked `by: file` and skipped there, since a daemon's `config-test` is not `kea-dhcp6 -t`; `tests/test_q281_config6_vectors.py` keeps the cases true to the routes) runs in all three runs too. Since Q285 `tests/kea_compat/test_q285_import6.py` (what the IPv6 importers make of the dhcpd6.conf fixtures and of the synthetic Windows export, on the daemon's own `config-get`, given to `config-test`, read-only) runs in all three runs of the IPv6 files. Since Q282 the steps that write have daemons of their OWN (`tests/kea_compat/own_daemons.py`): kea-dhcp4 `kea4w` (:8024) and kea-dhcp6 `kea6w` (:8036), each on a persisted lease file with its configuration directory read-write from the start (steps "Start kea-dhcp4 for the write step" and "Start kea-dhcp6 for the write step", `KEA_COMPAT_URL4W`/`KEA_COMPAT_URL6W`; the last steps "kea-dhcp4 for the write step started" and "kea-dhcp6 for the write step started" fail a leg that lacks one): row 10 of `test_config_write.py` is Jen's own `kea_api_config.apply` for `dhcp6` on `kea6w` (never `kea6f`, the lease-file daemon the IPv6 files read), and the step "Configuration over the API on daemons of their own" (its own results column `<tag>-write`) runs `tests/kea_compat/test_q282_writes.py` (a refused `config-set` followed by the previous configuration, the three cases of `pass/q282/s2/FACTS.md` F6 on both daemons, each with its control: the same refused document sent raw, so the test proves it measured the case; and the API-only guard refusing a candidate with no `control-sockets`, another socket or, for kea-dhcp6, another `server-id`, before anything is sent) and `tests/kea_compat/test_q282_helper6.py` (`jen-kea-helper` build 23 `config-loaded` for a kea-dhcp6 file against the real daemon, with the build-22 reading as its control) and `tests/kea_compat/test_q282_defaults6.py` (the defaults kea-dhcp6 writes out, recorded with a `config-set` of a rich and a minimal document and compared with `jen/data/kea_defaults6_<major.minor>.json`, and a subnet's lifetime edited by Jen's own function and `config-set` on `kea6w` and `kea4w`, each with its control; `pytest.mark.kea_write`, so nothing of it runs in the main run or in the IPv6 runs). A pair of kea-dhcp6 daemons in hot-standby (step "Start a kea-dhcp6 HA pair", containers `kea6ha-a` and `kea6ha-b`, :8046 and :8056, the HA listeners :8501 and :8502; the last step "kea-dhcp6 HA pair started" fails a leg that lacks it) is read by `tests/kea_compat/test_q282_ha6.py` (`ha_status`, `ha_config` and the heartbeat for `hot-standby`, then `partner-down` after Kea's own `shutdown` of the partner; its own column `<tag>-ha6`, run only where `KEA_COMPAT_HA6_RUN=1`), and the file's no-hook class (a kea-dhcp6 with no HA hook is not a member: Kea's result 2, `ha_status` None) runs in all three runs of the IPv6 files. `tests/vectors/q281_config6.json` also holds the text options with a comma, a backslash and both (written escaped) and the DDNS saves that leave `server-ip` out; a case marked `by: file` is a SKIPPED row of its own (`TestTheRowsOnlyTheFileParserAnswersAreSkipped`), never a passed one, and the results table is keyed by each test's whole node id. Since Q283 a kea-dhcp6 that HEARS a client (step "Start kea-dhcp6 for the log step", container `kea6l`, started with `--network none`: the runner makes a veth pair with BOTH ends inside the container's own network namespace, `tests/kea_compat/dhcp6_wire.py` entered with `nsenter -t <pid> -n`, so no DHCPv6 packet of the job can reach a network; it is reached on its unix socket only and logs to a file; `KEA_COMPAT_LOG6_SOCK`/`_CONF`/`_LOG`/`_NETNS`; the last step "kea-dhcp6 for the log step started" fails a leg that lacks it) is read by `tests/kea_compat/test_log_levels6.py` (`pytest.mark.kea_log`, step "What kea-dhcp6's log carries at each level", its own column `<tag>-log6`: the logger changed by `config-reload`, a SOLICIT and a REQUEST of a new client at INFO, DEBUG 45 and DEBUG 55, the log file read through `kea_log_trace6.parse_lines6` and `kea_log_inputs.transactions6` by the DUID; the DEBUG 55 file is the one `kea_config_edit.set_investigation_logging(cfg, until, "dhcp6")` makes; and the ids of a reload the helper reads for kea-dhcp6), and the step "The Kea host's investigation logging for kea-dhcp6" (its own column `<tag>-helper`) runs `tests/kea_compat/test_q283_helper6.py` (`pytest.mark.kea_write`: `jen-kea-helper` build 24's `investigation-arm`, `-status`, `-disarm` and the timer's routine on `kea6w`, the daemon's own `config-get` as the witness of every restore, with the build-23 reading as the control; and a file with no `loggers` key ending as it began and accepted by the daemon's own `-t` on `kea6w` and `kea4w`, with build 23's restore as the control on kea-dhcp4; the `-t` is the daemon's own binary in its container and the SIGHUP is `docker kill -s HUP`, the executables `own-bin/t4w`, `t6w`, `hup4w`, `hup6w` the start steps write: `KEA_COMPAT_T4W`/`T6W`/`HUP4W`/`HUP6W`, `KEA_COMPAT_SOCK4W`). Since Q291 the step "Configuration over the API on daemons of their own" also runs `tests/kea_compat/test_q291_standard_options.py` (every standard option name given alone to `kea4w` and `kea6w`, the code the daemon answers compared with `jen/data/kea_standard_options.json`; the same answers are `tests/vectors/q291_standard_options.json`, read by the pure `tests/test_q291_i_standard_options.py`), and the workflow has a job of its own, `install-beside-isc` (`tests/kea_compat/q291_install_beside_isc.sh` on bare Ubuntu 22.04, 24.04 and 26.04 images: `jen-kea-helper` build 28's `install-package` beside ISC's packages installs ISC's package at the host's version and removes nothing; no Kea is started in it), and the job `way-back` (`tests/kea_compat/q291_way_back.sh` on the same three releases, in a container with systemd: the script `docs/troubleshooting.md` prints to put ISC's Kea back after an Install of 7.4.3 or earlier, with real apt, dpkg, systemd and Kea, cut and restarted at each of its steps; a change of that script or of its cells is pinned by `TestTheWayBackInTheDocs`, and the cells are run again before the pin is moved). Since Q291 `tests/kea_compat/test_q291_clear_credentials.py` (the control socket Jen's own form writes, given to the daemon of the leg with `config-test`: Kea 3.0 takes it, Kea 3.2 and later refuses it with the sentence Jen recognizes; the control is the same socket with its user and password in files, as the admin guide's steps by hand write it; read-only) runs in the main run for kea-dhcp4 and kea-dhcp6. It belongs to its own
  workflow, `.github/workflows/kea-compat.yml` (weekly + `workflow_dispatch`, NOT called
  from ci.yml/release.yml, so a Kea release can't redden a push or a tag); every test skips
  unless `KEA_COMPAT_URL` is set, so `pytest` here just reports them skipped. Image tags are
  exact patch versions (no floating `3.0`) — bump the matrix when Kea ships a patch; the
  3.3 dev leg is `continue-on-error`. Read-only against Kea (`config-test`) EXCEPT
  its write steps, the daemons of their own above and the step "Configuration over the API" (Q211, `tests/kea_compat/test_config_write.py`,
  `pytest.mark.kea_write`): it recreates the daemon once with `/etc/kea` read-write,
  `config-set`s and `config-write`s Jen's own mutations, and puts the original file back, so
  the log-level step after it starts from the file it always did. Run it by hand with `gh workflow run kea-compat.yml`; a workflow-only
  change carries no version bump and no release tag.
- `tests/system/` (Q84 — `pytest.mark.system`) breaks ten of Jen's boundaries on purpose
  against REAL processes: a docker compose stack (`tests/system/compose/`) of Jen under
  gunicorn, two Kea hosts (real kea-dhcp4 + sshd + `jen-kea-helper` installed through
  Jen's own `install_helper`), MariaDB, a resolver that goes silent and a Control Agent
  that answers 500. Driven with `docker compose` / `docker exec` only (scenario `test_44` alone also enters the kea-a container's network namespace from the runner with `sudo nsenter`, to make its private link and send on it); the scenario
  scripts run INSIDE the Jen container. Every test skips unless `JEN_SYSTEM_TESTS=1`,
  and `tests/system/conftest.py` overrides the unit suite's autouse DB fixtures the way
  `tests/kea_compat/conftest.py` does. It belongs to its own workflow,
  `.github/workflows/system-tests.yml` (weekly, `workflow_dispatch` with an optional `-k`
  selector, any `-rc.` tag, and — the critical subset only, `test_00/01/02/03/11/12/14/16/17/19/21/22/23/24/25/26/33/36/37/40/41/44/45` and, in the lease-file job, `test_27/28/29/30/34/35/38/39/42` — any `-beta.` tag (the lease-file job is `SYS_VARIANT=leasefile`, a stack whose Kea hosts have no database and, since Q276, run a kea-dhcp6 on a lease file);
  NOT called from ci.yml/release.yml, so a slow boundary
  test can't redden a push or a tag). It has no Docker or WSL here, so a change to it
  is verified by dispatching the workflow (`gh workflow run system-tests.yml`, ~10 min a
  round). The job summary is the per-scenario table (`summarize.py`); a red run is read
  there and does NOT open an issue. A scenario that fails because Jen really has the bug
  it names is marked `known_bug(...)` (xfail, strict) so it reads "known bug" in the
  table and goes red the day the bug is fixed with the marker still on. Since Q275 each Kea host of the default stack also runs a real
  kea-dhcp6 on its own MariaDB database (`kea6a`/`kea6b`, Kea's own schema from `kea-admin db-init`; the lease-file stack's runs on a file, below) and
  scenario `test_33` is the IPv6 pages against it (since Q276 in the beta subset). Since Q276 each Kea host of the lease-file stack also runs a kea-dhcp6 on a
  persisted lease file with no database (`[kea6]` and `[subnets6]` in Jen's config, no `[kea6_db]`), and scenario `test_34` is the IPv6 Leases page listing it, a release there
  and the page saying Not read. with the daemon stopped (in the beta subset of the lease-file job); since Q277 scenario `test_35` is an IPv6 reservation added, edited and deleted in
  kea-dhcp6's configuration FILE on both hosts through Jen's change set over SSH, with the daemons' own `config-get` as the witness (the stack's `systemctl` stand-in answers a kea-dhcp6 unit with `keactl6`); since Q278 scenario `test_36` stops kea-dhcp6 on one host and starts it again with Jen's IPv6 switch on and a kea-dhcp6 address on both hosts, and reads Health's `kea6_reachable`, the dashboard's Needs attention data and Jen's `alert_log` (a webhook receiver on the Jen container's loopback is the stand-in; in the beta subset); since Q279 scenario `test_37` is the IPv6 REST routes with an API key made on Jen's own page (a reservation posted is the daemon's own `reservation-get`, listed, deleted and gone), then DNS Sync 1.3.0 on a stand-in AdGuard Home on the Jen container's loopback publishing the AAAA record of the reservation and removing it (in the beta subset); since Q280 scenario `test_38` is an IPv6 shared network and a subnet with an address pool and a delegated-prefix pool added into it, moved to the top level and deleted, then the network deleted, through Jen's pages as a signed-in superadmin, written to kea-dhcp6's configuration FILE on both hosts of the lease-file stack by Jen's change set over SSH, with the daemons' own `config-get`, the file and Jen's `[subnets6]` as the witnesses (in the beta subset of the lease-file job); since Q281 scenario `test_39` is an IPv6 option set at subnet and at global level, an IPv6 client class made, attached, detached and deleted, and DDNS naming saved for kea-dhcp6, through Jen's pages as a signed-in superadmin, written to kea-dhcp6's configuration FILE on both hosts of the lease-file stack, with the daemons' own `config-get` and the file as the witnesses (in the beta subset of the lease-file job); since Q282 scenario `test_39` also posts the address the DDNS form opened with (`opened-server-ip`) and reads `server-ip` back from the daemon's own `config-get` (Kea's default) and from each file (none: an address nobody changed is written to no file); since Q282 scenario `test_40` is kea-dhcp6 of kea-a switched to Live API on its own Write mode card (the readiness check of kea-dhcp6, the switch with its consents, then an IPv6 subnet option and an IPv6 subnet added and the subnet deleted), the daemon's own `config-get` and `status-get` (the same process id: no restart), kea-a's file and kea-b's file and daemon (changed over SSH by the same change set, kea-dhcp6 there restarted) as the witnesses, and the switch back to File over SSH shown on the card (in the beta subset); since Q282 scenario `test_41` drives `kea_api_config.apply` against the real kea-dhcp6 and kea-dhcp4 of kea-a with a `dhcp-ddns` block that `config-test` accepts and `config-set` refuses (`enable-updates` on over `max-queue-size` 0) and reads the daemon's own `config-hash-get` and lease command afterward (in the beta subset); since Q282 scenario `test_42` is the IPv6 Naming form turning DDNS updates on over a host whose kea-dhcp6 file holds a `sender-ip` that is not the host's, so that kea-dhcp6 does not start on the result, the previous file put back on both hosts and both daemons running again (in the beta subset of the lease-file job); since Q282 scenario `test_43` runs kea-dhcp6 and kea-dhcp4 as two hot-standby HA pairs on the default stack (the HA hook written into each daemon's file by the scenario, which puts the plain files back), stops kea-dhcp6 on the primary and starts it again, and reads the Servers page, Health's `kea6_ha_state`, `/api/v1/servers`, the stored HA record and the `ha_failover` rows of a webhook channel (not in the beta subset: it runs weekly, on rc tags and on dispatch); since Q286 scenario `test_43` makes the interim last (a long `max-response-delay`) and reads both sentences of the Servers banner in it, and scenario `test_46` makes a reload not take during an investigation session on kea-a so that the Kea host's restore restarts with `try-restart`, then stops the daemon during a session and reads it left stopped (not in the beta subset either); since Q291 the scenarios `test_22_*` start from a file that NAMES the API user (`user` with a `password-file`, by a fixture of theirs; the stack's own has it in a `user-file`), and scenario `test_47` presses "Set up direct socket" over the stack's own socket, for http and https, and reads the refusal on the page, kea-a's file, the daemon's own `config-get` and process id, and the certificates in Jen and on the host, all as they were (not in the beta subset); since Q283 scenario `test_44` is investigation logging turned on for kea-dhcp6 of kea-a on Jen's Servers page with IPv6 on (kea-dhcp6's file, the running daemon's own `config-get` at DEBUG 55 by the same process, the Kea host's record and timer, kea-dhcp4 on the host untouched), a real DHCPv6 exchange (the stack's network has no IPv6, so the scenario makes a veth pair with both ends inside the kea-a container's own network namespace with `sudo nsenter` from the runner, `tests/kea_compat/dhcp6_wire.py`, gives kea-dhcp6's file that interface for its length and puts the file back) shown by Trace for the DUID with its class assignment and packet dump and read by Explain for the DUID as one exchange of kea-dhcp6's log, a client heard before logging is on as the control, and logging turned off with the running daemon showing the logger of its file again; and scenario `test_45` is the Kea host's timer putting kea-dhcp6's logger back at the deadline with Jen stopped, read from the daemon's own `config-get` (the same process, the host's record restored on the evidence `config-get`, kea-dhcp4 untouched), and Jen recognizing it when it is back (both in the beta subset). Stand-ins are
  named in the test that uses them (no systemd in a container; no GitHub for the updater).
  A workflow-only change carries no version bump and no release tag.

Gotchas learned the hard way:

- **MariaDB puts an implicit `CHECK (json_valid(col))` on every `JSON` column.** A
  non-JSON string (e.g. an encrypted `v1:` blob) fails INSERT with error 4025 and will
  never show up locally. Store it as a JSON string literal: `json.dumps(token)`. MySQL 8
  additionally forbids a literal `DEFAULT` on TEXT/BLOB/JSON columns (error 1101) — use
  `VARCHAR(n)` for defaulted short strings.
- **bandit's exit code is meaningless on Windows** — it reports `jen/routes\settings.py`
  (backslash), which never matches the forward-slash baseline, so everything shows as
  new. Baseline matching is by (test_id, filename, text, severity, confidence), not line
  number.
- When adding a test class to an existing file, put it **after** the class it follows —
  dropping it mid-class silently reparents every method below it.
- After a broad `ruff format` pass, re-check every source-scanning test: line-shape
  regexes (e.g. `set_cookie\("jen_trusted"`) break silently when the formatter
  re-wraps a call.
- A venv's `bin/python` on Linux **realpaths to the system interpreter**. "Am I in this
  venv?" is `sys.prefix == venv_dir`, never a `realpath` comparison.
- Rule 7 in practice: the word "other" in new page prose has broken absence-assertion
  tests. Grep `tests/` for `not in` assertions on the page you're touching.

## Architecture

### Configuration is a single choke point

`jen/config.py` `AppConfig` owns the entire lifecycle of `jen.config` (an INI file at
`/etc/jen/jen.config`). The module-level globals in `jen/extensions.py` are the read
surface for the whole app, but they are assigned **only** by `AppConfig.apply()`. Never
assign an `extensions.*` config global anywhere else. To change config at runtime use
`app_config.write_value()` / `write_values()` / `write_subnets()` / `mutate()` — each
writes to disk *and* re-derives every global atomically, so disk and memory can't diverge.
(The test suite patching these globals directly is the one sanctioned exception.)
Every writer holds ONE lock for its whole read-modify-replace: the class-level `RLock` (threads) and an advisory `flock` on `<config>.lock`
(processes - `install.sh --configure` holds the same one, and merges its wizard's answers into the live file through `tools/config_merge.py`).
A writer called from inside a `mutate` callback raises; edit the parser you were given.
Identity-changing writes - which Kea a server is reached on (`api_url`, `ssh_host`, `ssh_user`, `kea_conf`) and the global connection mode - are guarded in `_write_parser`
(`register_identity_guard`; `app_config.preflight_identity_change` asks the same question on a copy for a route that acts on the Kea host first), and writes of the Kea
config FILE in `kea_host.apply_config` (`investigation_writer()` is the only way past it); never add a route-level check for either - `tests/test_identity_guard.py`
walks the whole tree and fails the one that does.

### App factory and request pipeline

`jen/__init__.py::create_app()` builds the Flask app: loads config, registers all
blueprints from `jen/routes/`, loads plugins, runs DB migrations, clears the
`restart_pending` flag. It does **not** start background work (v5.5.0) — the
factory is pure so the test suite and every gunicorn worker can import it freely.

Serving (v5.5.0 — see `docs/ARCHITECTURE.md` §6): `run.py` is a *launcher*, not a
server. It loads config then runs **gunicorn** `jen.wsgi:application`
(`--workers 1 --threads N`, N = `[server] threads`): `os.execvp` when there's no
SSL, or gunicorn-as-child + a stdlib HTTP→HTTPS redirect (`jen/httpredirect.py`)
when there is. `jen/wsgi.py` calls `jen.services.background.start_background_workers()`
once (the scheduler + the `check_alerts` loop) — `-w 1` keeps that single-process.
If gunicorn can't load, `run.py` falls back to the old werkzeug server with a loud
CRITICAL — safety net only, never the intended path.

`before_request` middleware, in order: request timing, session-timeout enforcement,
HTTPS redirect (only if SSL configured), forced-password-change gate
(`must_change_password`), and CSRF protection. CSRF is hand-rolled in
`jen/services/csrf.py` (not Flask-WTF) — validated globally for POST/PUT/PATCH/DELETE,
exempt for API-key-authenticated requests and when `WTF_CSRF_ENABLED=False` (tests).

### Layers

- `jen/routes/*.py` — one Blueprint per file. Thin: parse request, check access, call a
  service, render. Modules are imported with `__`-prefixed aliases (`import jen.services.kea as __kea`).
- `jen/services/*.py` — business logic. `kea.py` (Control Agent API), `kea6.py` (IPv6),
  `kea_authoring.py` (generating starter Kea configs), `auth.py` (SSH helpers, search
  sanitizing), `alerts.py`, `plugins.py`, `scheduler.py`, `csrf.py`, `access.py`.
- `jen/models/` — `db.py` (pooled connections), `migrations.py` (schema), `user.py`
  (User model + global settings key/value store in the `settings` table).

### Databases

Two logical databases, possibly on different hosts:

- **`jen_db`** — Jen's own: users, sessions, audit log, alerts, devices, plugin state,
  `schema_migrations`, `settings`. Jen owns this schema entirely (`jen/models/migrations.py`).
- **`kea_db`** — Kea's own: `lease4`/`lease6`, `hosts`, `ipv6_reservations`, DHCP options.
  Jen **never** modifies this schema and writes data only through the same tables/commands
  Kea's own tooling would (mostly via the `host_cmds` hook, not raw SQL).

Access via context managers in `jen/models/db.py`: `jen_db()`, `kea_db()`, `kea6_db()`.
Each yields a pooled connection and auto commit/rollback/return. `kea6_db()` reuses the
`kea_db` pool when v6 targets the same database (the common case).
**Every connection runs in UTC** (v5.69.0-beta.3: the `init_command` `SESSION_INIT` on every pool, direct fallback and export helper; a connection opened any other way
fails `tests/test_db_session.py`; since Q288 the same statement switches MariaDB 11.6.2+'s `innodb_snapshot_isolation` off for the session, and every pool passes `isfatal`
so DBUtils never runs a failed statement a second time), so `NOW()` in SQL and `datetime.now(timezone.utc)` in Python are one clock - never `date.today()` or a naive local time for anything stored or compared.

### Kea hosts (SSH)

**v5.11.0 — every Kea-side operation goes through `jen/services/kea_host.py`**, the one
client. It prefers `jen-kea-helper` (a fixed-function root script on the Kea host, one
sudoers line — see `docs/ARCHITECTURE.md` §3.3) and falls back to the pre-5.11.0
`sudo python3` / dual-name-systemctl / `sudo tail` / apt path per host, flashing a
warning and recording a null status. Config mutation is pure (`jen/services/kea_config_edit.py`);
`jen-kea-helper` is the shipped helper file at the repo root.

- **Adding a Kea-side capability = a new helper op** in `jen-kea-helper` (with its own
  path/arg validation) **+** a matching high-level method on `kea_host.py` (with a legacy
  fallback) **+** a docs change to the "Kea host helper" and "Legacy grant" subsections in
  BOTH `docs/admin-guide.md` and `docs/troubleshooting.md` (rule 9). Do NOT add a new
  `sudo …` string to a route.
- The `| sudo python3` pipe may appear ONLY in `kea_host.py` (the legacy engine) and
  `kea_authoring.py::render_install_helper_script` (deploys the helper once). No route
  shells out to `ssh` (except ddns.py's non-sudo `dig`/`host` lookup). A source-guard
  test in `tests/test_kea_host.py` enforces both.
- Kea's systemd unit is `isc-kea-dhcpX-server` on ISC packages (what Kea 3 comes from: the dpkg and unit files of the
  3.0.5, 3.2.1 and 3.3.4 images, pass on 7.3.0-beta.5, reader E) and `kea-dhcpX-server` on the distribution's own, older
  Debian/Ubuntu packages — the helper (`_resolve_unit`) and the legacy fallback
  both try both.
- **The Kea host owns the restore of investigation logging (v5.68.0-beta.29, Q165).** `jen-kea-helper` build 15 arms a root-owned systemd timer (`investigation-arm`;
  `--self-restore [--now]`; state in `/var/lib/jen-kea-helper/`) when logging goes on and puts the `kea-dhcp4` logger back at the deadline with Jen stopped, its database down or
  its settings pointed elsewhere. Jen's index, marker, sweep and observation are **display and audit** - a new investigation *state* on Jen's side is display and is held to
  that, and the properties to defend are the walk's I10 (`tests/test_investigation_model.py`): a daemon the host was armed for is never at DEBUG 55 past its deadline + 120 s - and I12 (Q216): a session Jen armed is never undone by the host before its own deadline - and I14 (Q214, INV-016): logging's writes stay on the file path by decision, and turning it on never takes a change out of a daemon whose transport is the API.
  The restore transformation exists twice (`kea_config_edit.clear_investigation_logging`, the helper's `_restore_logger`) and is held identical by
  `tests/vectors/investigation_restore.json`; a change to either runs the other's test.
  **The host's evidence is the daemon's own answer (v5.68.0-beta.31, Q168, helper build 17).** `restored_at` is written in one place (`_restore_state`), only with an `evidence`: the running daemon's `config-get` on
  its control socket shows the logger the FILE has, Kea's completion id read across rotation (only when no socket answered), or a NEW active process after the one restart; a reload-START line is never evidence and
  a state file that exists and cannot be read is `bad-state`, never "no session" (INV-007, INV-009..011; the walk's I11 and `tests/kea_compat/test_log_levels.py::test_the_daemons_own_control_socket_answers_config_get`).
- **Investigation logging on demand is opt-in (v5.68.0-beta.30, Q167).** `investigation_logging_enabled` (default off, superadmin toggle under Settings -> Kea) gates turning logging ON only (the buttons, the route's `on`, `turn_on`); never gate
  `turn_off`, the sweep, `forget`, `acknowledge`, Health or the host's timer - a session that exists is always restored and shown (`tests/test_investigation_host.py::TestInvestigationLoggingIsOptIn` pins who may read the switch).
  The Kea host's record of an unresolved session is authoritative (INV-008): Jen shows a conflict and refuses to arm over it, never overwrites.
- Anything interpolated into a remote command string is validated on save
  (`valid_remote_path()`, `valid_ssh_target()`, `valid_unix_username()` in
  `jen/services/auth.py`) **and** `shlex.quote`d at the call site. Local `subprocess`
  calls are always list-args.
- **Pushing one config edit to every SSH-configured Kea server goes through
  `jen/services/kea_changeset.py::apply_change()`** (v5.28.0) — plan/preflight every
  target before the first write, commit sequentially, revert already-committed targets
  if a later one fails. Do not write a new per-route read/mutate/apply/restart loop;
  every subnet/shared-network/option/class/DDNS/D2 route already goes through it.

### Access control

Three tiers: `superadmin` > `admin` > `viewer`. Decorators live in
`jen/services/access.py`: `@superadmin_required`, `@admin_required`, `@viewer_or_above`
(plus Flask-Login's `@login_required`). **Subnet-scoped data is separate:** any route
touching leases/reservations/devices/subnets must also apply subnet restriction —
`add_subnet_restriction(where, params, alias, column)` for queries,
`assert_subnet_access(subnet_id)` / `current_user.can_access_subnet()` for single-object
checks. `docs/ARCHITECTURE.md` §2 flags this as the single most common source of real
bugs in this project — new subnet-touching endpoints have repeatedly shipped without it.

### IPv6 (v5.0+)

Off by default and *verified* off by default. Gated on the `ipv6_enabled` key in the
`settings` table (NOT a config value) — checked before any v6 code path runs, UI element
renders, or v6 Kea command fires. `[kea6]`/`[kea6_db]`/`[subnets6]` config sections are
optional and each value falls back to its v4 counterpart. v6 subnet IDs are a separate
numbering space from v4 (`SUBNET6_MAP` vs `SUBNET_MAP`). The v6 suite is
`tests/test_kea6_*.py` (+ `tests/test_kea_authoring.py`), split by feature
area from the old monolithic `test_kea6.py` in v5.6.1;
`test_kea6_config.py::TestZeroBehaviorChange` guards the "nothing changes
for v4-only installs" property.

### Plugins

`jen/services/plugins.py`. A plugin is a directory under `plugins/<id>/` with
`manifest.json` (+ optional `plugin.py` defining `register(app)`). `plugin_id` is
attacker-influenced (URL path segment) — always run it through `valid_plugin_id()`
before building a filesystem path. Plugin schema changes use `db_migrations` in the
manifest, tracked per-plugin in `plugin_schema_migrations`, same append-only discipline
as core migrations. Bundled: every directory under `plugins/` (`shipped_plugin_ids()`; seven
today: ipam, network-discovery, watchdog, dns-sync, switchport, wol, presence). dns-sync, watchdog and switchport read IPv6 from 7.4.0-beta.2 and
ipam, wol, presence and network-discovery from 7.4.0-beta.4, through the IPv6 reads of `jen.plugin_api` (`leases6`, `reservations6`, `subnet6_context`, ...: KEASTORE-034). What stays IPv4 by design: IPAM's address map
(an IPv6 subnet is a prefix view, every size arithmetic, and every row of IPAM's tables carries its `family`: PLUGIN6-001), network-discovery's scan (its IPv6 is a passive view and never a scan: PLUGIN6-002) and the wake itself (one IPv4 broadcast). On a systemd host, install/remove is a request/confirm split (v5.28.0):
the route only queues a marker for a root-privileged service to act on, and
`consume_plugin_results()` is what actually applies the DB row/audit/`restart_pending`
state — called from both the page render and the status poller — once that service's
own result file confirms the root side finished.

### Frontend

Jinja templates in `templates/` + HTMX (`static/js/htmx.min.js`, vendored — see
`tests/test_htmx_vendoring.py`) + hand-rolled dashboard JS + Chart.js. Every `<script>`
tag carries a per-request nonce (`jen/services/csp.py`, `csp_nonce` in templates) —
`script-src` has no `'unsafe-inline'` (v5.22.0, Q18). Inline event handlers don't exist
anymore either: everything goes through base.html's `data-confirm`/`data-href`/
`data-submit` dispatcher or a named function bound with `addEventListener` (delegated
for anything inside an htmx-swapped partial). `style-src` still allows `'unsafe-inline'`
deliberately — 1,200+ inline `style=` attributes would need a real redesign to remove.
Partial templates are `_`-prefixed and returned for HTMX swaps; none of the ones actually
route-rendered for a swap may contain a `<script>` tag (`tests/test_csp.py` enforces it).
A row that names a client carries the Investigate action, written ONLY by the `investigate_link`
macro in `templates/_investigate.html` (the dashboard's browser-built widgets use its JS twin);
`tests/test_investigate_links.py` scans every core template that prints a MAC and refuses one
that neither imports the macro nor is on its short list of pages that are part of the investigation.

- A value placed in a **JS context** — inside a `<script>` block or an `on*=` attribute —
  goes through `|tojson`, never bare `{{ }}`. HTML autoescaping is not JS escaping.
- Uploaded SVGs (custom icons, nav logo) are served same-origin from `/static/`, so an
  SVG containing `<script>`/`on*=`/`javascript:` is executable content under this CSP.
  Reject on upload; never sanitize-and-hope.

## Deployment paths and versioning

- `/opt/jen/` — application code (override with `JEN_ROOT`). Reinstalled from the release
  tarball on every upgrade; the tarball deploy **can only add/overwrite, never delete** a
  file (`docs/ARCHITECTURE.md` §6).
- `/etc/jen/` — config, secrets, SSL certs, SSH keys. Never touched by upgrades.
- The version string lives in `jen/__init__.py` (`JEN_VERSION`), `install.sh`
  (`JEN_VERSION`), the Dockerfile and compose files — keep them in sync (never the
  README; see Versioning). Bump for a release along with a `CHANGELOG.md` entry.
- `CHANGELOG.md` entries are detailed narrative prose explaining *why*, not terse bullet
  lists; a release commonly bundles several independently-scoped fixes. Commit messages
  for releases are version-prefixed (`v5.3.3: ...`).
- Bandit findings that are reviewed-and-accepted go in `.github/bandit-baseline.json`
  with reasoning; only *new* findings fail CI.

## Versioning

`MAJOR.MINOR.PATCH`. The deciding question is what an operator has to do on upgrade:

- **PATCH** (`5.3.3 → 5.3.4`) — bug fixes, small self-contained security fixes,
  dependency bumps, docs, refactors with no behavior change, test-only changes, lint
  passes. No new user-facing capability. A migration is allowed only if it's a pure
  corrective backfill of an existing feature (e.g. migration 16).
- **MINOR** (`5.3.x → 5.4.0`) — a new user-facing feature or subsystem; a migration that
  adds a capability or changes stored-data format (e.g. encrypting MFA secrets at rest);
  security hardening bigger than a one-line fix; a new **optional / backward-compatible**
  config section. Upgrade stays fully automatic (`sudo ./install.sh`), no manual steps.
- **MAJOR** (`5.x → 7.0.0`; 6 was skipped on purpose) — anything that breaks a clean `install.sh` upgrade: a
  required config-file change, a migration that can't run automatically, dropped
  OS/Kea/Python support, a removed feature or API endpoint, or a changed default an
  operator would notice.

MAJOR is reserved for changes that require the **operator** to do something. An on-disk
layout change under `/opt/jen` (versioned release dirs, user content moving to
`/var/lib/jen`, a root-owned app tree) that `install.sh` and the in-app updater migrate
automatically is MINOR. Removing a fallback that an operator may still depend on (e.g.
the legacy `sudo python3` config-push path once a Kea-host helper exists) is what would
actually be MAJOR — so keep fallbacks, banner them, and don't remove them in 5.x.

Process:

- The version strings move together in the **same commit** — six spots:
  `jen/__init__.py` `JEN_VERSION`, `install.sh` `JEN_VERSION`, `Dockerfile`
  `LABEL version`, the `jen-dhcp:` image tag in `docker-compose.yml` and
  `docker-compose.mysql.yml`, and the CHANGELOG heading.
  `tests/test_dependency_consistency.py` enforces this — it will fail on the
  next release until every one is bumped. **The README is deliberately NOT a
  version spot** (v5.33.0): its badge is shields.io's `github/v/release`, which
  shows the latest *stable* GitHub release on its own, and its install/upgrade
  commands say `jen-vX.Y.Z.tar.gz` and link the releases page — `main` carries a
  `-beta.N` most of the time and a stranger's first screen must be the stable one.
  A test refuses a hard-coded version badge or a versioned tarball name in it.
- Bump only at release time, bundled with the `CHANGELOG.md` entry — never per-fix on a
  working branch.
- Once a version has been described as deployed it is frozen; see rule 4 below.

### Release channels (from Q38 / v5.32.0 onward)

Two channels, `stable` and `beta`, selected per install under Settings → System →
Updates (`[updates] channel` in jen.config, default `stable`). There is ONE branch,
`main`; channels are tags. The version grammar is `X.Y.Z` or `X.Y.Z-beta.N` (also
`-rc.N`); `jen/version.py::parse_version` is the only parser and the root updater
carries a byte-identical copy (a test enforces it). A beta of `X.Y.Z` satisfies a
plugin's `requires_jen: X.Y.Z`.

Q38 itself (v5.32.0) ships straight to stable: a pre-5.32 box asks only for the latest
non-prerelease, so it is the bootstrap that lets a box choose beta at all. From the
release after it, every MINOR ships beta-first (a PATCH to a stable release does not:
step 5 below and rule 11 - it ships straight to the stable channel after the pre-reviewer
executing pass):

1. Steps land on `main` as usual (CI green between commits).
2. The release commit sets **all six version spots (CHANGELOG heading included)** to
   `X.Y.Z-beta.1`; push; CI green; tag `vX.Y.Z-beta.1`. The release workflow marks any
   tag containing `-` as a GitHub **prerelease**: beta boxes are offered it, stable
   boxes never see it.
3. Fixes found in beta land on `main` and ship as `-beta.2`, `-beta.3`, … each with
   its own CHANGELOG heading.
4. **Promotion is the maintainer's call** ("promote"). The promotion commit changes
   only version strings and the CHANGELOG (fold the beta headings into one
   `## [X.Y.Z]` entry with a "Beta history" line); no code. Push, CI green, tag
   `vX.Y.Z`. Both channels are offered it. **One standard exception to
   version-only:** folding away the individual beta headings removes the literal
   CHANGELOG heading `tests/test_upgrading_doc.py`'s floor canary checks for
   directly, so the promotion commit also makes that test accept the floor on
   the newest stable entry's own Beta history line (this fix is now permanent
   code — a future promotion shouldn't need to repeat it). The floor's own
   *value* doesn't move in the promotion commit itself: `docs/upgrading.md`
   keeps its old baseline through promotion (still true, still worth reading),
   and the **first release commit after promotion** is what starts a fresh
   `docs/upgrading.md` at the new baseline (the old page archives to
   `docs/release-history/upgrading-<old>-to-<new>.md`), moves the test
   floor forward to that release's own version, **and moves
   `JEN_STABLE_VERSION` (top of `.github/workflows/tests.yml`) — the stable
   release the upgrade-from-stable CI job starts from — to the newly promoted
   one** — an un-numbered but standard part of the next Q, not the promotion
   itself.
5. A PATCH to a *stable* release (anything found after a promotion, rule 11) ships on the
   stable channel with NO beta soak: its gate is Fable's pre-reviewer executing pass on the
   tag (`docs/RELEASE_AUDIT.md`), and its version spots carry plain `X.Y.Z+1`. From `main`
   when nothing unreleased sits on top of the promotion (main IS the stable line then); from
   a branch only while a later beta soaks on `main`: `git checkout -b release/X.Y vX.Y.Z` →
   cherry-pick → bump → tag from that branch → delete the branch. Trivial fixes to a beta
   itself skip the soak too (`-beta.N+1`).

Say which channel a tag is for in the commit message and in the final report
("tagged v5.33.0-beta.1 (beta channel)"). Never tag a plain `vX.Y.Z` without the
maintainer's promote; never tag a `-beta.N` on a commit whose six version spots don't
carry that exact suffix (the box would re-install itself forever).

## Release & Working Discipline

1. **Never run `git push` or `git tag` without explicitly asking first and getting a
   clear yes** — even when confident the change is correct.
   **Delegated on "go".** When the maintainer says "go" on a filed Q in Fable's chat, the builder session Fable starts (HANDOFF.md rule 12)
   pushes `main` and tags without asking again. It still shows each command before running it, holds the tag until CI is green, never pushes a
   branch, and never tags a plain `vX.Y.Z` without the maintainer's "promote". A question the builder has goes back to Fable, not to the
   maintainer.
2. **Deploy is always the full six-line git block** — `cd`, tar extract (if applicable),
   `git add`, `git commit`, `git push`, `git tag`, tag push. Never abbreviate or skip a
   step, and always show the exact commands before running them.
3. **Hold tags until CI is confirmed green.** A push to `main` triggers CI only; the
   release workflow triggers on tag push. Never tag before the user confirms CI passed
   (a builder session started under rule 1's delegation confirms it itself, from `gh run view` on the pushed commit).
   A plain `vX.Y.Z` tag (a promotion or a PATCH) is also held until the Kea compatibility workflow and the System boundaries workflow,
   dispatched on the release commit, are green; their run ids go in the SHIPPED paragraph (`docs/RELEASE_AUDIT.md`, "The same-commit
   runs", from 7.3.2).
4. **Never reuse a version number once it's been described as deployed**, even to fix
   something found immediately afterward — bump to a new version instead.
5. **Batch related work into meaningful releases.** Don't bump the version after every
   small fix. Ask before treating a change as "done" and ready to ship — hold related
   work together first.
6. **Verify claims by actually running things** (tests, syntax checks, direct
   simulation) before saying something works. Don't call a fix correct without checking it.
7. **Watch for word-collision issues in changelog / template prose.** This codebase has
   tests asserting specific words are *absent* from certain pages (the word "other" has
   broken this before). Check new prose against the relevant test assertions before
   finalizing.
8. **Jen's own box has no sudoers line, and gets none (v7.1.0-beta.3, Q213).** A restart is a
   SIGTERM to Jen's own master; an update and a plugin install are an empty request file in
   `/run/jen` that a systemd path unit watches (`jen/services/privileged.py`,
   `jen-update.path`, `jen-plugin-install.path`, `jen-update-root.py::consume_trigger` and
   `converge_triggers`). A request file never carries content root reads, and a new privileged
   action is a new fixed unit, never a `sudo` string. The earlier `sudo` command survives in
   `privileged.py` only, for a box updated in place whose path units are not installed yet.
   `tests/test_sudoers_command_matching.py` holds all of it; `docs/ARCHITECTURE.md` §3.1
   describes it — update it in the same change; it has gone stale before.
9. **The same rule applies on the Kea hosts (v5.11.0).** A new Kea-side capability is a
   new op in `jen-kea-helper` — with its own path/argument validation — plus a matching
   `jen/services/kea_host.py` method (helper call + legacy fallback), plus a docs change
   to the "Kea host helper" and "Legacy grant" subsections in BOTH `docs/admin-guide.md`
   and `docs/troubleshooting.md`, plus the `docs/ARCHITECTURE.md` §3.3 op list. Never add
   a `sudo …` string straight to a route. The helper is behind ONE sudoers line
   (`/usr/local/sbin/jen-kea-helper`, bare command); the legacy `/usr/bin/python3` grant
   is the banner-warned fallback and is never removed in 5.x.
10. **Beta first, promote on the maintainer's word (Q38 / v5.32.0+).** A release is
   tagged `vX.Y.Z-beta.N` first (all six version spots carry the suffix); the plain
   `vX.Y.Z` tag is a separate promotion commit that changes only version strings and
   the CHANGELOG, made only when the maintainer says "promote". See "Release
   channels" above for the full flow, including the stable-hotfix branch case.
11. **A beta soak has an exit condition (the maintainer, 2026-10-24, after 5.69.0-beta.1…27).**
   Every tag gets Fable's executing pass BEFORE its archive goes to the reviewer
   (`docs/RELEASE_AUDIT.md`, "The pre-reviewer executing pass"); a tag is never sent
   without it. A review's findings become ONE Q, never one beta per finding. Promotion
   is judged against Jen's threat model (`docs/ARCHITECTURE.md`): a P1 in a supported
   configuration blocks; a finding that needs the operator to have hand-corrupted Jen's
   own identity or state files (its CA, its client pair, its records under `/etc/jen`)
   is a P2 in this model - registered, not another beta. Anything found after promotion
   ships as a PATCH on the stable channel (the `release/X.Y` branch case above); the beta
   loop is not the only vehicle for a fix. And when a review names the N-th property of
   an artifact a standard verifier judges (a certificate, a chain, a signature, a schema),
   the fix is the VERIFIER as the product's check, not the N-th property.
12. **A Q decides; the builder types (the maintainer, 2026-11-06).** The author of a Q leaves the builder the fewest decisions a spec can: every
   name, shape, signature, order, sentence, count, URL, fixture and marker is decided in the entry (its "Decided, not left to the builder" list
   is binding), code under about a hundred lines is written out in full, and before the entry is filed every literal in it is resolved against
   the tree by a command and every code block is extracted back out of the entry and linted, formatted and run as far as the box allows - what
   was not run is listed with what stands in for it. The check is `LESSONS.md` section 1, first entry; a hand-back mid-Q gets the same check.
   The builder's half: a choice the entry did not make is a deviation to REPORT in the SHIPPED paragraph, never to make silently, and a cause
   for a red run is written down only after the failing assertion's own value (the RAW job log: `gh api --allow-escape-sequences
   repos/<owner>/<repo>/actions/jobs/<job id>/logs`) and the function the failing line calls have been read. At grading, each reported
   deviation is traced to the sentence of the entry that left it open.
   **Fewest, not zero (the maintainer, 2026-11-06, after Q221 stopped on six redundant lines of a test).** A failure is not a stop. Every entry
   carries an "If it goes red" table - each failure its author can foresee, with the prescribed answer or the bounds of a guided one - and the
   builder acts on it, keeps going and reports what it did. With no matching row the builder still fixes, as a `Qnnn (fixup N)` commit, a defect
   in a test, a doc or a comment the Q added or changed, when the failing assertion's own value explains it and the fix leaves what the test
   asserts about the product as it was; a run that went red with no assertion failed (a service container, a network fetch) is re-run once
   on a push. A red TAG run is never re-run by the builder: it reports three facts (what failed, from the raw log; whether the `release` job
   started; whether CI on the same commit is green on the same leg) and stops, and one re-run is the maintainer's word (`LESSONS.md` section 4,
   "A red TAG run: the one rule"). The stops are few and named in the entry: product behavior the entry does not prescribe; the helper, a sudoers line, a
   migration, a version spot, a tag the entry's template does not prescribe; a security judgment; the same test red after two fixups. A stop comes back with the builder's proposed fix.

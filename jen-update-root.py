#!/usr/bin/env python3
"""
/usr/local/sbin/jen-update-root.py
──────────────────────────────────
v5.2.6 — security fix. This script exists to close a real privilege
escalation path: the previous design had www-data (the Jen web
process) write a helper script to /tmp/jen_update_install.sh and then
`sudo` execute it as root. Since /tmp is world-writable and www-data
is the exact account permitted to write that exact path, the entire
checksum/signature verification built into the old self_update() Flask
route was irrelevant to an attacker who had already gained ANY code
execution as www-data through a completely unrelated bug — they never
needed to go through the update route at all. They could write that
file themselves and sudo it directly: instant root.

The fix moves the entire download → verify → extract → install
pipeline into this script, which:
  - lives outside every directory www-data can write to (NOT under
    /opt/jen at all, where install.sh's own `chown -R www-data:www-data`
    would otherwise silently re-expose it)
  - is owned root:root, mode 0700 — www-data cannot read or modify it
  - takes NO arguments and reads NO input from www-data at all — it
    always re-derives "the current latest release" from GitHub itself,
    the same way the old code did, but that re-derivation now happens
    in the trusted context instead of the untrusted one
  - is only reachable via `sudo systemctl start jen-update.service`,
    which takes no parameters, mirroring the existing safe
    `sudo systemctl restart jen` sudoers pattern already used elsewhere

The practical result: even a fully-compromised www-data account can
now only ever trigger "install whatever GitHub currently publishes as
the latest jen-kea release" — nothing else. It cannot inject arbitrary
file content or arbitrary commands into the root execution context,
because nothing it controls ever reaches this script as input.

Also fixes a separate issue found in the same review: the old code
proceeded with an UNVERIFIED update if a checksum file was missing, had
no matching entry, or failed to parse — logging a warning and
continuing anyway. This script fails closed: no valid checksum match,
no update, full stop.

v5.3.3 — a third-party review of this whole redesign correctly pointed
out a maintainability gap it introduced: this script installed the
application it updates, but never a new copy of itself, or of
jen-update.service. A fix shipped inside jen-update-root.py would
therefore never reach an already-running instance via the in-app
update button — only a manual `sudo ./install.sh --upgrade` would ever
pick it up, quietly recreating the exact "self-update can't fix
itself" trap this redesign exists to close for the application. See
install_self_update_files() below for the fix and the safety reasoning
for replacing this script's own installed copy while it's the one
currently running.

v5.5.0 — the flow started running pip, non-fatally, because run.py went
from werkzeug to gunicorn and a file-only update would land run.py
expecting a package that wasn't there.

v5.8.0 — the flow is now transactional and venv-based:
  1. download + checksum-verify, extract to a staging dir
  2. ensure /opt/jen/venv exists (create it if this install predates it)
  3. pip install the *staged* requirements.txt into the venv — a failure
     here aborts before any file in /opt/jen is touched
  4. compile + import the staged jen/ package under the updated venv —
     a failure aborts, still nothing changed
  5. snapshot everything a rollback needs — the replace-wholesale parts
     of /opt/jen AND the out-of-tree files an update can replace
     (jen.service, /etc/sudoers.d/jen, this script, jen-update.service)
  6. swap the files in, restart, health-check (unit active + HTTP answers)
  7. on ANY failure from step 6 — an exception during the swap, or an
     unhealthy service — restore the whole snapshot (daemon-reload
     included) and restart the previous version

v5.8.1 — step 7 now also catches an exception *during* the file swap
(5.8.0 only rolled back on the health check), and the snapshot covers
the external unit/sudoers/updater files so a bad jen.service can't
survive a rollback.

v5.8.2 — from a real stuck box. Step 2 now demands a venv with a working
pip (a half-built venv from a failed `python3 -m venv` used to be handed
straight to pip), apt-installs python3-venv and retries if the OS package
is missing, and logs the actual pip output on every failed attempt. Step
6 also byte-compiles the *installed* tree and confirms the running
process reports the new version via /api/v1/health — either failing
rolls back. The post-restart health-check window is 90s (was 45),
overridable with `[server] update_health_timeout`.

v5.8.3 — the 5.8.2 health/version probes hit the plain-HTTP port and let
urllib follow redirects, so on an SSL install they chased
jen/httpredirect.py's 301 into a TLS handshake against a cert that
doesn't name 127.0.0.1, failed, and rolled back a *healthy* HTTPS
upgrade. Both probes now talk to the app's real port (HTTPS directly when
certs are present), don't follow redirects (a 301/302/401 is itself
proof-of-life), and don't verify TLS on the loopback call. Also:
`apt-get update` + one more retry if the python3-venv install fails on a
box with stale indices.

v5.14.0 — versioned release directories + an atomic symlink switch.
Each release is built whole under `/opt/jen/releases/<X.Y.Z>/`:
`app/` is the extracted tarball, `venv/` is a virtualenv built for
exactly that `app/requirements.txt`. `/opt/jen/current` is a relative
symlink to the live release; the update is `os.replace()` of that link,
which is atomic, and the rollback is flipping it back — the previous
release directory is never touched, so it is its own rollback. The
per-release venv finally closes the "a rollback keeps the newer deps"
gap: the old release's venv is exactly the deps it shipped with.

The updater that installs 5.14.0 is the OLD (flat) one, so 5.14.0 lands
flat and boots through the `JEN_ROOT` fallback + run.py's shim. The
first run of THIS updater on such a box has no `current` symlink yet
("migration run"): it builds `releases/<ver>/`, snapshots the flat tree
for rollback, creates `current`, and on success removes the flat
leftovers. `sudo ./install.sh --upgrade` does the same immediately.
Docker stays flat (no venv, the container is the isolation) and reaches
the app through the same `JEN_ROOT` fallback.

v5.27.0 — root-owned plugin installs (Q23). A registry-installed
plugin's code used to be extracted straight into a `www-data`-writable
directory Jen also imports code from — the one remaining persistence
foothold for a compromised web process (swap a plugin's `plugin.py`,
Jen runs it on the next restart). This script now also handles plugin
installs, on the same request/execute split as the update flow itself:
`jen/services/plugins.py::install_plugin()`/`uninstall_plugin()` write
an empty `<id>.install`/`<id>.remove` marker into
`CONTENT_DIR/plugin-requests/` and trigger `sudo systemctl start
--no-block jen-plugin-install.service` — a second, separate oneshot
unit with the exact same zero-parameter shape as `jen-update.service`.
`--plugins` (the ONE argv this script now ever accepts, and only
because the sudoers rule pins that exact invocation — see
`process_plugin_requests()`) re-derives everything from the trust root
per marker: fetches `plugins/registry.json` fresh, requires a
tag-pinned `download_url` and a real `sha256` (the same contract
`install_plugin()`'s in-process path already enforces), downloads and
verifies the zip, and extracts it root-owned into
`/opt/jen/plugins-installed/<id>` — deliberately NOT `/opt/jen/plugins`,
which `_remove_flat_leftovers()` above deletes wholesale after a
migration run. Docker and dev checkouts have no systemd unit to
trigger and keep installing in-process, unchanged.
"""

import configparser
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

GITHUB_REPO = "ltkojak/jen-kea"
# v5.32.0 (Q38) — the release LIST; pick_release() (below, shared with
# jen/version.py) filters it per the channel in [updates] channel.
GITHUB_RELEASES_API = f"https://api.github.com/repos/{GITHUB_REPO}/releases?per_page=30"
GITHUB_ASSET_PREFIX = f"https://github.com/{GITHUB_REPO}/releases/download/"

# v5.26.0 — the permanent trust root for signed releases (Q22). release.yml
# signs SHA256SUMS with the private half of this key (`ssh-keygen -Y sign`,
# held only in the repo's RELEASE_SIGNING_KEY Actions secret) and publishes
# SHA256SUMS.sig; verify_release_signature() below checks it with this
# public half via `ssh-keygen -Y verify`. Rotation: add the new key
# alongside this one (as a second line — an "allowed signers" file may list
# more than one) for one release before switching the secret, then drop
# the old one a release after that.
RELEASE_SIGNERS = "release@jen ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFXk5NbQwUy85pHCzLfOwPisL0JGLCOrHuRjRZSf25vD"
RELEASE_SIGNATURE_IDENTITY = "release@jen"
RELEASE_SIGNATURE_NAMESPACE = "jen-release"
SYSTEM_PYTHON = "/usr/bin/python3"
SELF_INSTALL_PATH = "/usr/local/sbin/jen-update-root.py"
UPDATE_SERVICE_PATH = "/etc/systemd/system/jen-update.service"
# v5.27.0 (Q23) — the second oneshot unit, triggered by
# jen/services/plugins.py the same way jen-update.service is triggered
# by settings/updates.py; see main()'s --plugins dispatch.
PLUGIN_INSTALL_SERVICE_PATH = "/etc/systemd/system/jen-plugin-install.service"
# v7.1.0-beta.3 (Q213) — zero sudoers. The app asks for a run by creating a TRIGGER FILE in its unit's runtime
# directory (`RuntimeDirectory=jen`); a systemd path unit watches for it and starts the oneshot unit. The file
# carries nothing. Fixed paths, independent of the layout file: this script must be able to remove the trigger
# BEFORE it reads anything that can make it exit (a trigger left behind re-fires the path unit until systemd fails it).
TRIGGER_DIR = "/run/jen"
TRIGGER_FILES = {"update": "update.request", "plugins": "plugins.request"}
SYSTEMD_UNIT_DIR = "/etc/systemd/system"
TRIGGER_PATH_UNITS = ("jen-update.path", "jen-plugin-install.path")
SUDOERS_PATH = "/etc/sudoers.d/jen"
PLUGIN_REGISTRY_URL = "https://raw.githubusercontent.com/ltkojak/jen-kea/main/plugins/registry.json"

# ── Layout (v5.67.0, Q114) ───────────────────────────────────────────────────
# LAYOUT_FILE is a FIXED path, never an argument (rule 8: the units that start
# this script fix its whole command line — www-data must never be able to
# hand root a path of its own choosing; see docs/ARCHITECTURE.md §3.1).
# Absent = every install before this Q, and every install that never asked
# to relocate: today's historical defaults below, unchanged. Present but
# invalid is a hard refusal (LAYOUT_ERROR, checked first thing by main()
# and process_plugin_requests() — never a silent fallback to the
# defaults). Mirrors install.sh's _resolve_layout_dirs/_layout_path_ok/
# _layout_not_nested/_validate_layout_file_or_fatal — tests/test_layout.py
# (bash) and this module's own tests (python) each exercise their own side
# of the same validation table.
LAYOUT_FILE = "/etc/jen-layout.conf"
_DEFAULT_LAYOUT = {"app_dir": "/opt/jen", "config_dir": "/etc/jen", "data_dir": "/var/lib/jen"}
# v5.67.0-beta.9 (Q121, item h) — "/root" joins the list: "/root" itself was already a refused shared
# root, but "/root/jen" passed the grammar and can never work — jen.service runs with ProtectHome=yes,
# which hides /root (and /home) from the service user entirely.
_LAYOUT_FORBIDDEN_PREFIXES = ("/tmp", "/run", "/proc", "/sys", "/dev", "/home", "/root")


# v5.67.0-beta.5 (Q117) — a ChatGPT review of 5.67.0-beta.3, confirmed by
# Fable: the forbidden-PREFIX list above stops app_dir living under /tmp
# or /home, but says nothing about `--config-dir /etc` or `--app-dir
# /usr` — both pass _layout_path_ok as written and then get recursively
# chown'd/chmod'd (install.sh's own install_files()). The contract is
# "a dedicated Jen directory", not "anywhere that isn't obviously wrong":
# every FHS shared root is refused outright, exact match (a prefix match
# would also refuse a sibling like /optional-thing, which is legitimate).
_LAYOUT_SHARED_ROOTS = frozenset(
    (
        "/etc",
        "/var",
        "/var/lib",
        "/var/log",
        "/var/cache",
        "/usr",
        "/usr/local",
        "/usr/lib",
        "/usr/share",
        "/opt",
        "/srv",
        "/mnt",
        "/media",
        "/boot",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/root",
        "/snap",
    )
)
# The path grammar every layout directory must satisfy — nothing else is
# made to work. install.sh renders jen.service with `sed -e
# s#@@APP_DIR@@#$INSTALL_DIR#g` (a `#` or `&` in the path rewrites the sed
# expression), `%` is a systemd specifier, a space splits ExecStart — all
# of those passed _layout_path_ok before this Q.
# v5.67.0-beta.9 (Q121, item h) — anchored with \A and \Z, not ^ and $: `$` also matches just before a
# trailing newline, so "/srv/jen\n" satisfied the grammar this comment is about (and then split a
# line of the rendered unit in two).
_LAYOUT_PATH_RE = re.compile(r"\A/[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)*\Z")
_LAYOUT_PATH_MAX_LEN = 200
_LAYOUT_MARKER_NAME = ".jen-directory"
_LAYOUT_ROLES = ("app_dir", "config_dir", "data_dir")


def _layout_path_ok(name, path):
    """None on success, else the reason it's rejected."""
    if not path.startswith("/"):
        return f"{name} must be an absolute path: {path}"
    if path == "/":
        return f"{name} cannot be /"
    if ".." in path:
        return f"{name} must not contain ..: {path}"
    normalized = os.path.normpath(path)
    if normalized != path:
        return f"{name} must be a normalized path (try {normalized}): {path}"
    for prefix in _LAYOUT_FORBIDDEN_PREFIXES:
        if path == prefix or path.startswith(prefix + "/"):
            return f"{name} must not live under {prefix}: {path}"
    if path in _LAYOUT_SHARED_ROOTS:
        return f"{name} must be a dedicated directory, not a shared system path: {path}"
    if len(path) > _LAYOUT_PATH_MAX_LEN:
        return f"{name} must be at most {_LAYOUT_PATH_MAX_LEN} characters: {path}"
    if not _LAYOUT_PATH_RE.match(path):
        return f"{name} may only contain letters, digits, '.', '_', '-' per path segment: {path}"
    return None


def _layout_not_nested(a_name, a_path, b_name, b_path):
    if a_path == b_path or a_path.startswith(b_path + "/") or b_path.startswith(a_path + "/"):
        return f"{a_name} ({a_path}) and {b_name} ({b_path}) must not be nested inside one another."
    return None


def _validate_layout_file(path):
    """None if `path` is trustworthy (regular file, root:root, not a
    symlink, no group/other write), else the reason it's refused."""
    if os.path.islink(path):
        return f"{path} must be a regular file, not a symlink."
    if not os.path.isfile(path):
        return f"{path} exists but is not a regular file."
    st = os.stat(path)
    if st.st_uid != 0:
        return f"{path} must be owned by root (found uid {st.st_uid}) — refusing to trust it."
    if st.st_gid != 0:
        return f"{path} must be group root (found gid {st.st_gid}) — refusing to trust it."
    if st.st_mode & 0o022:
        return f"{path} is writable by group or other (mode {oct(st.st_mode & 0o777)}) — refusing to trust it."
    return None


def load_layout(layout_file=LAYOUT_FILE):
    """The root-trusted {app_dir, config_dir, data_dir} dict. Raises
    RuntimeError (never returns a partial/guessed result) if the file is
    present but fails validation."""
    if not os.path.exists(layout_file) and not os.path.islink(layout_file):
        return dict(_DEFAULT_LAYOUT)

    err = _validate_layout_file(layout_file)
    if err:
        raise RuntimeError(err)

    cp = configparser.ConfigParser(interpolation=None)
    cp.read(layout_file)
    values = {}
    for key in ("app_dir", "config_dir", "data_dir"):
        v = cp.get("layout", key, fallback="").strip()
        if not v:
            raise RuntimeError(f"{layout_file} is missing {key}")
        err = _layout_path_ok(key, v)
        if err:
            raise RuntimeError(err)
        values[key] = v

    for a, b in (("app_dir", "config_dir"), ("app_dir", "data_dir"), ("config_dir", "data_dir")):
        err = _layout_not_nested(a, values[a], b, values[b])
        if err:
            raise RuntimeError(err)

    return values


try:
    _layout = load_layout()
    LAYOUT_ERROR = None
except (RuntimeError, configparser.Error) as _e:
    # v5.67.0-beta.7 (Q119, item d) — a present-but-malformed layout file
    # (e.g. no [layout] section at all — truncated, hand-edited, a
    # corrupted write) raises configparser.Error from cp.get() above, not
    # RuntimeError; uncaught, that crashed the WHOLE script at import
    # time, before main()/process_plugin_requests() ever got a chance to
    # see LAYOUT_ERROR and refuse cleanly.
    _layout = dict(_DEFAULT_LAYOUT)
    LAYOUT_ERROR = str(_e)

INSTALL_DIR = _layout["app_dir"]
VENV_DIR = os.path.join(INSTALL_DIR, "venv")  # legacy flat venv path (pre-5.14 / Docker); removed by the migration run
RELEASES_DIR = os.path.join(INSTALL_DIR, "releases")  # v5.14.0 — releases/<X.Y.Z>/{app,venv}
CURRENT_LINK = os.path.join(INSTALL_DIR, "current")  # v5.14.0 — relative symlink → releases/<live>
CONFIG_FILE = os.path.join(_layout["config_dir"], "jen.config")
# Hardcoded in jen/extensions.py — not configurable per-value, only via the
# shared layout above. Their presence is exactly what jen.config.ssl_configured()
# keys on, so the updater can read the same signal without importing the jen package.
SSL_CERT = os.path.join(_layout["config_dir"], "ssl", "certificate.crt")
SSL_KEY = os.path.join(_layout["config_dir"], "ssl", "private.key")

# v5.13.0 — user-writable content lives here, outside the app tree.
# Hardcoded in jen/extensions.py the same way the SSL paths above are; the
# updater migrates pre-5.13 content into it and chowns it to www-data.
CONTENT_DIR = _layout["data_dir"]

# v5.27.0 (Q23) — root-owned plugin installs. PLUGIN_REQUESTS_DIR mirrors
# extensions.CONTENT_PLUGIN_REQUESTS_DIR; ROOT_PLUGIN_DIR mirrors
# extensions.PLUGIN_DIR_ROOT. Deliberately "<app_dir>/plugins-installed",
# NOT "<app_dir>/plugins" — the latter is one of _ROLLBACK_ITEMS below and
# gets rmtree'd wholesale by _remove_flat_leftovers() after a migration
# run; a real, checked collision, not a hypothetical one.
PLUGIN_REQUESTS_DIR = os.path.join(CONTENT_DIR, "plugin-requests")
ROOT_PLUGIN_DIR = os.path.join(INSTALL_DIR, "plugins-installed")

# v5.67.0-beta.7 (Q119, item d) — the Health Center's "install path is
# trusted" row (jen/services/health.py::_layout_trusted) reads this file
# directly: www-data has no permission to exec this root:root 0700
# script itself, so a cached, world-readable result is the only way that
# row can show anything beyond "not checked yet." Refreshed on every
# real check_layout() run against the box's OWN already-resolved layout
# (the "update"/"upgrade"/"uninstall" for_modes — never "install", which
# validates a brand-new CANDIDATE path that may not match this global
# CONTENT_DIR at all). Advisory only, never a trust decision: CONTENT_DIR
# is service-owned, so a compromised www-data could edit this file to
# always say "ok" — the real enforcement is check_layout() itself running
# for real on every privileged entry point, exactly as it did before this
# cache existed.
LAYOUT_CHECK_CACHE = os.path.join(CONTENT_DIR, ".layout-check-result")


def _write_layout_check_cache(ok, result):
    """v5.69.0-beta.2 (Q171): CONTENT_DIR is service-owned and this runs as root, so the file is never opened by its pathname: an existing entry that is not a regular file
    (a symlink the service planted, a directory, a FIFO) is left alone and logged, and the new content is written to a fresh `mkstemp` file in the same directory, made 0644
    on its own descriptor, and moved over the name with `os.replace` - a rename replaces what is AT the name and never follows it, so nothing the service pointed a link at is
    truncated or re-moded. A failure stays advisory."""
    try:
        try:
            existing = os.lstat(LAYOUT_CHECK_CACHE)
        except FileNotFoundError:
            existing = None
        if existing is not None and not stat.S_ISREG(existing.st_mode):
            log(f"WARNING: {LAYOUT_CHECK_CACHE} is not a regular file - the layout-check cache was not written.")
            return
        fd, tmp = tempfile.mkstemp(prefix=".layout-check-", dir=os.path.dirname(LAYOUT_CHECK_CACHE))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write("ok\n" if ok else f"error: {result}\n")
                f.flush()
                os.fchmod(f.fileno(), 0o644)
            os.replace(tmp, LAYOUT_CHECK_CACHE)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
    except OSError:
        pass  # advisory cache — never let a write failure block the real check


# Mirrors jen/services/plugins.py::_PLUGIN_ID_RE — duplicated, not
# imported, since this script can't import the jen package. Slightly
# stricter (no leading hyphen) than the original; every real registry
# id already satisfies both.
_PLUGIN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
# Same shape tests/test_plugin_registry.py already enforces on every
# committed registry.json entry — a moving ref like `main` would make a
# checksum computed once go stale on the very next commit.
_TAG_PINNED_RE = re.compile(r"/raw/v\d+\.\d+\.\d+$")

# v5.14.0 — the flat parts of /opt/jen. In the versioned layout the
# previous release directory IS the rollback (it's never touched), so
# these matter for exactly ONE case: the migration run on a still-flat
# box, where snapshot_install()/restore_snapshot() copy them aside and
# put them back if the switch to the versioned layout fails. On success
# the migration run deletes them (they'd shadow nothing but confuse).
_ROLLBACK_ITEMS = (
    "jen",
    "run.py",
    "templates",
    "static",
    "plugins",
    "requirements.txt",
    "CHANGELOG.md",
    "jen-kea-helper",
)
_FLAT_LEFTOVERS = (*_ROLLBACK_ITEMS, "venv")

# Files an update also replaces that live OUTSIDE /opt/jen. A bad
# jen.service / sudoers / updater would make the app fail AND make a
# jen-only rollback useless (the bad unit is still installed), so these
# get snapshotted too. {live path: name under snapshot_dir/_ext/}
_EXTERNAL_ITEMS = {
    "/etc/systemd/system/jen.service": "jen.service",
    # (Q213) kept: a box that still has the grant when a run starts has it snapshotted and restored with the rest
    "/etc/sudoers.d/jen": "sudoers-jen",
    SELF_INSTALL_PATH: "jen-update-root.py",
    UPDATE_SERVICE_PATH: "jen-update.service",
    PLUGIN_INSTALL_SERVICE_PATH: "jen-plugin-install.service",
    "/etc/systemd/system/jen-update.path": "jen-update.path",
    "/etc/systemd/system/jen-plugin-install.path": "jen-plugin-install.path",
}


def log(msg):
    # Captured by journald via the systemd unit — `journalctl -u
    # jen-update.service` is the way to diagnose a failed update,
    # since this no longer runs inside a Flask request at all.
    print(f"[jen-update] {msg}", flush=True)


def fetch_json(url):
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=8) as resp:
        if resp.status != 200:
            raise RuntimeError(f"GitHub API returned HTTP {resp.status}")
        return json.loads(resp.read().decode())


def fetch_text(url, timeout=15):
    req = urllib.request.Request(url)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode()


# v5.66.0-beta.2 (Q104, item g) — a genuine ssh-keygen -Y sign signature is a few hundred
# bytes; the same bound kea_host.py's own local/fetched signature reads use. Only
# _install_kea_helper_signature() (below) uses this — a "+1" read that comes back oversize
# is treated as a fetch failure, never truncated and used anyway.
_HELPER_SIG_MAX = 8 * 1024
_PLUGIN_ZIP_MAX_BYTES = 50 * 1024 * 1024  # a plugin package is code and templates (v5.69.0-beta.5, Q174)


def fetch_bytes_bounded(url, max_bytes, timeout=15):
    """Like fetch_text(), but reads at most `max_bytes` + 1 and raises if that's exceeded —
    for small, fixed-shape assets (a signature file) where an unbounded read would let a
    compromised or misconfigured host hand back arbitrarily large data for something that
    should never be more than a few hundred bytes."""
    req = urllib.request.Request(url)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise RuntimeError(f"response exceeded {max_bytes} bytes")
    return data


def fetch_bytes_with_sha256(url, timeout=120, max_bytes=None):
    """The body of `url` and its sha256. `max_bytes` (a plugin package: 50 MB - v5.69.0-beta.5, Q174) refuses a response that declares or turns out to be bigger, before it is all
    in memory: this runs as root on a URL the registry names."""
    req = urllib.request.Request(url)
    sha256 = hashlib.sha256()
    chunks = []
    total = 0
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if resp.status != 200:
            raise RuntimeError(f"Download failed: HTTP {resp.status}")
        try:
            declared = int(resp.headers.get("Content-Length"))
        except (TypeError, ValueError, AttributeError):
            declared = None
        if max_bytes is not None and declared is not None and declared > max_bytes:
            raise RuntimeError(f"Download refused: {declared} bytes is over the {max_bytes} byte cap")
        while True:
            chunk = resp.read(8192)
            if not chunk:
                break
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                raise RuntimeError(f"Download refused: over the {max_bytes} byte cap")
            chunks.append(chunk)
            sha256.update(chunk)
    return b"".join(chunks), sha256.hexdigest()


def render_jen_service(template_path, out_path, app_dir=None, config_dir=None, data_dir=None):
    """v5.67.0 (Q114) — fill jen.service.template's @@APP_DIR@@/
    @@CONFIG_DIR@@/@@DATA_DIR@@ placeholders from the resolved layout
    (module globals by default, so a normal update needs no arguments)
    and write the result to out_path. Mirrors install.sh's own
    render_jen_service() byte-for-byte in what it substitutes, just in
    Python — install.sh renders this same template at first install,
    this function re-renders it on every later in-app update, so a
    relocated install's unit is never silently overwritten with one
    hardcoded back to the defaults."""
    app_dir = app_dir if app_dir is not None else INSTALL_DIR
    config_dir = config_dir if config_dir is not None else _layout["config_dir"]
    data_dir = data_dir if data_dir is not None else CONTENT_DIR
    with open(template_path, encoding="utf-8") as f:
        text = f.read()
    text = text.replace("@@APP_DIR@@", app_dir).replace("@@CONFIG_DIR@@", config_dir).replace("@@DATA_DIR@@", data_dir)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(text)


def install_external_files(app_dir):
    """
    v5.14.0 — install the files a release ships that live OUTSIDE the
    release directory: the systemd unit (rendered from
    `jen.service.template`, + `daemon-reload`). Until v7.1.0-beta.3 (Q213)
    it also installed the sudoers grant a release shipped; a release ships
    none now. The application tree itself is no longer copied anywhere
    — it IS `app_dir` (`releases/<ver>/app/`), reached through the
    `current` symlink. `jen-update-root.py` and `jen-update.service` are
    handled by install_self_update_files() with its atomic
    replace-while-running dance. `app_dir` is `releases/<ver>/app` and is
    already `root:root` (chowned on the staging dir before the rename).

    v5.67.0 (Q114) — the unit is RENDERED, not copied verbatim: a plain
    copy would overwrite a relocated install's correctly-rendered unit
    with the shipped template's literal @@APP_DIR@@ placeholders the
    moment an in-app update ran.

    Kept as its own function so it's testable against a hand-built
    directory without mocking the network or tar extraction.
    """
    service_src = os.path.join(app_dir, "jen.service.template")
    if os.path.isfile(service_src):
        render_jen_service(service_src, "/etc/systemd/system/jen.service")
        subprocess.run(["/usr/bin/systemctl", "daemon-reload"], check=True)
    # v7.1.0-beta.3 (Q213): no sudoers file is installed any more. A release ships none, and `converge_triggers`
    # removes the one an earlier release installed once the path units are watching.


def _remove_tree_at(name, dir_fd):
    """Remove the directory `name` inside the open directory `dir_fd`, and everything in it, following no link. Every step is relative to a handle:
    `os.scandir` of the directory's own descriptor, `os.unlink(..., dir_fd=)` for a file or a link, this function again for a directory, `os.rmdir(..., dir_fd=)`
    last. (`shutil.rmtree(dir_fd=)` does this from Python 3.11; this script runs under the system python3, which is 3.10 on Ubuntu 22.04, where that argument is a
    TypeError - not an OSError, so the caller's handler never saw it and the trigger survived. Found by CI's 3.10 leg.) Raises OSError."""
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
    try:
        with os.scandir(fd) as entries:
            children = [(entry.name, entry.is_dir(follow_symlinks=False)) for entry in entries]
        for child, is_dir in children:
            if is_dir:
                _remove_tree_at(child, fd)
            else:
                os.unlink(child, dir_fd=fd)
    finally:
        os.close(fd)
    os.rmdir(name, dir_fd=dir_fd)


def consume_trigger(kind, trigger_dir=TRIGGER_DIR):
    """v7.1.0-beta.3 (Q213) — remove the trigger file that started this run. FIRST, before the layout is read or
    anything else can exit: a path unit is level-triggered, so a trigger that outlives the run starts the unit
    again at once, and after a handful of such starts systemd FAILS the path unit - the Update button is then
    dead until someone resets it. The directory is the app's (`www-data` can write it), so nothing in it is
    trusted: it is opened without following a link, the name is fixed, and the entry is removed through that
    handle whatever it is - a file, a symbolic link (never followed) or a directory. Returns "removed",
    "absent", "no-dir" (not started by a trigger: by hand, by the earlier grant, by a test) or "failed"."""
    name = TRIGGER_FILES[kind]
    try:
        fd = os.open(trigger_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        return "no-dir"
    try:
        try:
            os.unlink(name, dir_fd=fd)
            return "removed"
        except FileNotFoundError:
            return "absent"
        except (IsADirectoryError, PermissionError):
            pass
        except OSError as e:
            log(f"ERROR: could not remove the trigger {trigger_dir}/{name}: {e} — its path unit will fire again.")
            return "failed"
        try:
            _remove_tree_at(name, fd)
            return "removed"
        except (OSError, RecursionError) as e:
            # (Q235, AT5) a directory nested deeper than Python recurses is a RecursionError, which is not an OSError: it left this function and `main`
            log(f"ERROR: could not remove the trigger {trigger_dir}/{name}: {e} — its path unit will fire again.")
            return "failed"
    finally:
        os.close(fd)


def _install_root_file(src, dest, mode):
    """Copy a release's file to a root-owned place outside it: a temp file in the destination's directory,
    owner and mode set before the rename, so the path never exists half-written or writable. True when the
    destination's content changed."""
    with open(src, "rb") as f:
        content = f.read()
    try:
        with open(dest, "rb") as f:
            if f.read() == content:
                return False
    except OSError:
        pass
    fd, tmp_path = tempfile.mkstemp(dir=os.path.dirname(dest), prefix=".jen-unit-", suffix=".tmp")
    try:
        os.write(fd, content)
    finally:
        os.close(fd)
    os.chown(tmp_path, 0, 0)
    os.chmod(tmp_path, mode)
    os.replace(tmp_path, dest)
    return True


def converge_triggers(app_dir=None, unit_dir=SYSTEMD_UNIT_DIR, sudoers_path=SUDOERS_PATH):
    """v7.1.0-beta.3 (Q213) — make this box a zero-sudoers one. Install the two path units the release at
    `app_dir` ships, enable and start them, and ONLY when systemd says both are active remove
    `/etc/sudoers.d/jen`: the grant goes after its replacement is watching, never before. Run at the start of
    every privileged run and again after an update installed a new release, so a box updated in place by an
    earlier release's script converts itself the first time this one runs. Never fatal: any failure leaves the
    grant where it is and the app keeps using it. Returns "no-units" (the release ships none: an earlier one),
    "not-active", "converged" (the grant was removed now), "watching" or "grant-kept" (Q235, AT13: both units watch and the grant could not be removed; it
    said "watching", which the installer prints as done)."""
    app_dir = app_dir or os.path.join(INSTALL_DIR, "current", "app")
    sources = [os.path.join(app_dir, unit) for unit in TRIGGER_PATH_UNITS]
    if not all(os.path.isfile(src) for src in sources):
        return "no-units"
    try:
        changed = [
            _install_root_file(src, os.path.join(unit_dir, unit), 0o644)
            for src, unit in zip(sources, TRIGGER_PATH_UNITS, strict=True)
        ]
        if any(changed):
            subprocess.run(["/usr/bin/systemctl", "daemon-reload"], check=True)
        for unit in TRIGGER_PATH_UNITS:
            subprocess.run(["/usr/bin/systemctl", "enable", "--now", unit], check=False, capture_output=True)
        active = all(
            subprocess.run(["/usr/bin/systemctl", "is-active", "--quiet", unit], check=False).returncode == 0
            for unit in TRIGGER_PATH_UNITS
        )
    except (OSError, subprocess.SubprocessError) as e:
        log(f"WARNING: could not install the trigger path units ({e}) — the earlier sudoers grant is left in place.")
        return "not-active"
    if not active:
        log("WARNING: the trigger path units are not active — the earlier sudoers grant is left in place.")
        return "not-active"
    if os.path.lexists(sudoers_path):
        try:
            os.unlink(sudoers_path)
        except OSError as e:
            log(f"WARNING: the trigger path units are active but {sudoers_path} could not be removed: {e}")
            return "grant-kept"
        log(f"The trigger path units are active: removed {sudoers_path}. Jen's own box has no sudoers grant now.")
        return "converged"
    return "watching"


_SHIPPED_PLUGIN_IDS = ("ipam", "network-discovery")


def migrate_user_content(install_dir=INSTALL_DIR, content_dir=CONTENT_DIR, extracted=None):
    """v5.13.0 — MOVE pre-5.13 user content from the /opt/jen tree into
    CONTENT_DIR, once, before the file install replaces those locations.
    Idempotent (skips anything already at the destination), never
    clobbers, and ends by making CONTENT_DIR www-data:www-data 0750.

    Pure enough to test against tmp dirs: pass `extracted` so the favicon
    comparison uses the fresh tarball's shipped default."""
    icons = os.path.join(content_dir, "icons")
    branding = os.path.join(content_dir, "branding")
    backups = os.path.join(content_dir, "backups")
    plug = os.path.join(content_dir, "plugins")
    plug_en = os.path.join(content_dir, "plugins-enabled")
    keys = os.path.join(content_dir, "keys")
    for d in (icons, branding, backups, plug, plug_en, keys):
        os.makedirs(d, exist_ok=True)

    def _mv(src, dst):
        if os.path.exists(src) and not os.path.exists(dst):
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.move(src, dst)

    old_static = os.path.join(install_dir, "static")
    old_custom = os.path.join(old_static, "icons", "custom")
    if os.path.isdir(old_custom):
        for name in os.listdir(old_custom):
            _mv(os.path.join(old_custom, name), os.path.join(icons, name))
    for ext in ("png", "svg", "jpg", "jpeg", "webp"):
        _mv(os.path.join(old_static, f"nav_logo.{ext}"), os.path.join(branding, f"nav_logo.{ext}"))

    old_favicon = os.path.join(old_static, "favicon.ico")
    shipped_favicon = os.path.join(extracted, "static", "favicon.ico") if extracted else None
    if os.path.isfile(old_favicon) and not os.path.exists(os.path.join(branding, "favicon.ico")):
        differs = True
        if shipped_favicon and os.path.isfile(shipped_favicon):
            differs = _file_sha256(old_favicon) != _file_sha256(shipped_favicon)
        if differs:
            shutil.move(old_favicon, os.path.join(branding, "favicon.ico"))

    old_backups = os.path.join(install_dir, "backups")
    if os.path.isdir(old_backups):
        for name in os.listdir(old_backups):
            _mv(os.path.join(old_backups, name), os.path.join(backups, name))

    old_plugins = os.path.join(install_dir, "plugins")
    if os.path.isdir(old_plugins):
        for pid in os.listdir(old_plugins):
            src = os.path.join(old_plugins, pid)
            if not os.path.isdir(src):
                continue
            if pid not in _SHIPPED_PLUGIN_IDS:
                _mv(src, os.path.join(plug, pid))
                src = os.path.join(plug, pid)  # the .enabled marker moved with the dir
            marker = os.path.join(src, ".enabled")
            new_marker = os.path.join(plug_en, pid)
            if os.path.isfile(marker) and not os.path.exists(new_marker):
                shutil.move(marker, new_marker)

    for fn in (".secret_key", ".mfa_key"):
        _mv(os.path.join(install_dir, fn), os.path.join(keys, fn))

    subprocess.run(["/bin/chown", "-R", "www-data:www-data", content_dir], check=False)
    subprocess.run(["/bin/chmod", "750", content_dir], check=False)


def _file_sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def install_self_update_files(
    extracted,
    self_install_path=SELF_INSTALL_PATH,
    update_service_path=UPDATE_SERVICE_PATH,
    plugin_install_service_path=PLUGIN_INSTALL_SERVICE_PATH,
):
    """
    v5.3.3 fix — a real gap found by a third-party review of the v5.2.6
    redesign: the file install (the release directory, plus
    install_external_files() for jen.service and, then, the sudoers file) never
    installed a new copy of THIS script or of jen-update.service itself.
    A fix shipped inside jen-update-root.py would never reach
    an already-running instance via the in-app update button — only a
    manual `sudo ./install.sh --upgrade` would pick it up, silently
    reintroducing the exact "self-update can't fix itself" maintenance
    trap this whole redesign was meant to close for the application it
    updates.

    Safe to do while this exact script is the one currently running:
    the interpreter already read this script's full source into memory
    before execution began, so replacing the file on disk has no
    effect on the process executing right now — only the *next*
    invocation (the next time jen-update.service starts) sees the new
    content. Confirmed this reasoning is standard, correct POSIX
    behavior, not just assumed.

    Writes to a temp file in the SAME directory as the real
    destination, then uses os.replace() (atomic on POSIX, and
    guaranteed atomic specifically because source and destination
    share a filesystem) rather than overwriting in place — so a
    concurrent invocation can never observe a partially-written file.
    Ownership and mode are set on the temp file BEFORE the rename, so
    there is no window where the installed path exists with the wrong
    permissions either. Both this script and the systemd unit that
    invokes it must remain root-owned and unwritable by www-data at
    every point in time, not just at the end of this function.
    """
    new_script_src = os.path.join(extracted, "jen-update-root.py")
    if os.path.isfile(new_script_src):
        dest_dir = os.path.dirname(self_install_path)
        fd, tmp_path = tempfile.mkstemp(dir=dest_dir, prefix=".jen-update-root-", suffix=".tmp")
        try:
            with open(new_script_src, "rb") as src_f:
                content = src_f.read()
            os.write(fd, content)
        finally:
            os.close(fd)
        os.chown(tmp_path, 0, 0)
        os.chmod(tmp_path, 0o700)
        os.replace(tmp_path, self_install_path)
        log(f"Updated {self_install_path} from this release.")

    new_service_src = os.path.join(extracted, "jen-update.service")
    if os.path.isfile(new_service_src):
        dest_dir = os.path.dirname(update_service_path)
        fd, tmp_path = tempfile.mkstemp(dir=dest_dir, prefix=".jen-update-service-", suffix=".tmp")
        try:
            with open(new_service_src, "rb") as src_f:
                content = src_f.read()
            os.write(fd, content)
        finally:
            os.close(fd)
        os.chown(tmp_path, 0, 0)
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, update_service_path)
        subprocess.run(["/usr/bin/systemctl", "daemon-reload"], check=True)
        log(f"Updated {update_service_path} and reloaded systemd.")

    # v5.27.0 (Q23) — same atomic-replace dance, for the plugin-install unit.
    new_plugin_service_src = os.path.join(extracted, "jen-plugin-install.service")
    if os.path.isfile(new_plugin_service_src):
        dest_dir = os.path.dirname(plugin_install_service_path)
        fd, tmp_path = tempfile.mkstemp(dir=dest_dir, prefix=".jen-plugin-install-service-", suffix=".tmp")
        try:
            with open(new_plugin_service_src, "rb") as src_f:
                content = src_f.read()
            os.write(fd, content)
        finally:
            os.close(fd)
        os.chown(tmp_path, 0, 0)
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, plugin_install_service_path)
        subprocess.run(["/usr/bin/systemctl", "daemon-reload"], check=True)
        log(f"Updated {plugin_install_service_path} and reloaded systemd.")


def _venv_usable(python_bin):
    """True if `python_bin` exists, runs, AND has a working pip. A venv
    left half-built by a failed `python3 -m venv` (interpreter present,
    ensurepip never ran) passes a bare `-c ''` but has no pip — v5.8.1
    handed exactly that back and then failed with 'No module named pip'."""
    try:
        if subprocess.run([python_bin, "-c", ""], capture_output=True, timeout=15).returncode != 0:
            return False
        return subprocess.run([python_bin, "-m", "pip", "--version"], capture_output=True, timeout=15).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _try_build_venv(venv_dir):
    """`python3 -m venv <dir>` + bootstrap pip. Returns True if the result
    is usable. Wipes any half-built leftover first."""
    venv_py = os.path.join(venv_dir, "bin", "python")
    if os.path.exists(venv_dir):
        shutil.rmtree(venv_dir, ignore_errors=True)
    r = subprocess.run([SYSTEM_PYTHON, "-m", "venv", venv_dir], capture_output=True, text=True)
    if r.returncode != 0:
        log(f"  `python3 -m venv` failed: {(r.stderr or r.stdout).strip()}")
        return False
    subprocess.run([venv_py, "-m", "ensurepip", "--upgrade"], capture_output=True)
    subprocess.run([venv_py, "-m", "pip", "install", "-q", "--upgrade", "pip"], capture_output=True)
    return _venv_usable(venv_py)


def _build_venv_with_apt_recovery(venv_dir):
    """`python3 -m venv <dir>`, apt-installing `python3-venv` / `python3-full`
    and retrying (once more after `apt-get update`) if the OS package is
    missing. This script runs as root, so it can. Returns True if the
    result is a usable venv."""
    if _try_build_venv(venv_dir):
        return True

    # Most common cause on Debian/Ubuntu: python3-venv isn't installed
    # (an install that has only ever used the in-app update button).
    log("Installing python3-venv / python3-full and retrying…")
    env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
    pkgs = ["python3-venv", "python3-full"]

    def _apt_install():
        # (Q290, QM) --no-remove: apt says it cannot rather than removing a package to make room
        return subprocess.run(
            ["/usr/bin/apt-get", "install", "-y", "-qq", "--no-remove", *pkgs], capture_output=True, text=True, env=env
        )

    apt = _apt_install()
    if apt.returncode != 0:
        # A box old enough to be in this state often has stale package
        # indices — the install fails with "Unable to locate package" or a
        # 404 on an old pool URL. `apt-get update` once, then one last try.
        log(f"  apt-get install failed ({(apt.stderr or apt.stdout).strip()}); refreshing indices and retrying…")
        subprocess.run(["/usr/bin/apt-get", "update", "-qq"], capture_output=True, text=True, env=env)
        apt = _apt_install()
        if apt.returncode != 0:
            log(f"  apt-get install still failed: {(apt.stderr or apt.stdout).strip()}")
    return apt.returncode == 0 and _try_build_venv(venv_dir)


def _build_release_venv(venv_dir):
    """
    Build the per-release virtualenv at `venv_dir` (a brand-new path
    under a staging directory — no "is the existing one usable" shortcut,
    it can't exist yet). This is what makes the update transactional: the
    live release's venv is never touched, so a pip failure here or a
    rollback later leaves the running install's dependencies exactly as
    they were. Returns the venv's python, or None if a venv genuinely
    can't be produced (which aborts the update).
    """
    if _build_venv_with_apt_recovery(venv_dir):
        return os.path.join(venv_dir, "bin", "python")
    log(f"ERROR: could not build a virtualenv at {venv_dir}.")
    return None


def install_python_dependencies(requirements_path, python_bin):
    """
    Install the release's pinned dependencies with `python_bin -m pip`.
    Returns True on success (or when there's nothing to do); False on a
    pip failure.

    v5.8.0 — a failure here ABORTS the update. It runs against the
    *staged* requirements.txt before any file in /opt/jen is touched, so
    a release that genuinely needs a new library (or a transient PyPI
    problem) leaves the running install exactly as it was, rather than
    the pre-5.8.0 behavior of logging a warning and restarting into a
    half-updated app.
    """
    if not os.path.isfile(requirements_path):
        log(f"WARNING: {requirements_path} not found — skipping dependency install.")
        return True
    log(f"Installing Python dependencies with {python_bin} …")
    cmd = [python_bin, "-m", "pip", "install", "--upgrade", "-r", requirements_path]
    # v5.14.0 the caller always passes a per-release venv python, so the
    # SYSTEM_PYTHON branch below is a belt-and-braces fallback only. A
    # plain string compare is right here (NOT realpath — a venv's
    # bin/python realpaths to the system interpreter, see run.py's guard).
    attempts = []
    if python_bin == SYSTEM_PYTHON:
        # No venv — system pip needs the PEP 668 override (pip >= 23).
        r1 = subprocess.run(cmd + ["--break-system-packages"], capture_output=True, text=True)
        attempts.append(("--break-system-packages", r1))
        result = r1
        if r1.returncode != 0:
            r2 = subprocess.run(cmd, capture_output=True, text=True)  # older pip
            attempts.append(("plain", r2))
            result = r2
    else:
        result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode == 0:
        log("Dependencies installed.")
        return True
    log(f"ERROR: pip install failed — aborting update, {INSTALL_DIR} untouched.")
    for label, r in attempts or [("", result)]:
        tail = (r.stderr or r.stdout or "").strip()
        log(f"  [{label or 'pip'}]: {tail}" if tail else f"  [{label or 'pip'}]: (no output, exit {r.returncode})")
    return False


def validate_staged_release(staged_root, python_bin):
    """
    Confirm the extracted release is loadable with the (now updated)
    dependencies before it replaces the running install: every module in
    the staged jen/ package compiles, and the app factory + migration
    registry import cleanly. Returns True if the staged code is sound.
    """
    staged_pkg = os.path.join(staged_root, "jen")
    compiled = subprocess.run([python_bin, "-m", "compileall", "-q", staged_pkg], capture_output=True, text=True)
    if compiled.returncode != 0:
        log(f"ERROR: staged jen/ failed to compile — aborting:\n{compiled.stdout}\n{compiled.stderr}")
        return False
    # Import the staged tree by putting it on PYTHONPATH (not by reading
    # anything from this script's own argv — see the "no caller input"
    # property tested in tests/test_jen_update_root.py).
    env = {**os.environ, "PYTHONPATH": staged_root}
    imported = subprocess.run(
        [python_bin, "-c", "import jen; from jen import create_app; from jen.models import migrations"],
        capture_output=True,
        text=True,
        env=env,
    )
    if imported.returncode != 0:
        log(f"ERROR: staged code did not import cleanly — aborting:\n{imported.stderr.strip()}")
        return False
    log("Staged release validated (compiles + imports).")
    return True


def _copy_any(src, dst):
    """Replace dst (file or dir) with a copy of src.

    symlinks=True: copy a symlink AS a symlink, never follow it. A
    snapshot must reproduce the tree as it is, and following links is
    how v5.8.2/5.8.3 died on a real box — a stray dangling
    `/opt/jen/templates/templates -> (gone)` left behind by some ancient
    install made copytree raise ENOENT at the snapshot step, before the
    swap, on every single update attempt."""
    if os.path.isdir(src):
        if os.path.isdir(dst):
            shutil.rmtree(dst)
        elif os.path.exists(dst) or os.path.islink(dst):
            os.unlink(dst)
        shutil.copytree(src, dst, symlinks=True)
    else:
        if os.path.isdir(dst):
            shutil.rmtree(dst)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(src, dst)


def snapshot_install(snapshot_dir, install_dir=INSTALL_DIR):
    """Copy aside everything a failed update would need to put back — the
    replace-wholesale parts of /opt/jen, plus the unit/sudoers/updater
    files that live outside it."""
    ext_dir = os.path.join(snapshot_dir, "_ext")
    os.makedirs(ext_dir, exist_ok=True)
    for item in _ROLLBACK_ITEMS:
        src = os.path.join(install_dir, item)
        if os.path.exists(src):
            _copy_any(src, os.path.join(snapshot_dir, item))
    for live_path, name in _EXTERNAL_ITEMS.items():
        if os.path.exists(live_path):
            shutil.copy2(live_path, os.path.join(ext_dir, name))


def restore_snapshot(snapshot_dir, install_dir=INSTALL_DIR, current_link=None):
    """Put a snapshot_install() snapshot back — the flat /opt/jen tree,
    then the external files, then daemon-reload + chown + restart jen.
    v5.14.0 — this is the MIGRATION-run rollback: a half-created `current`
    symlink is removed so the box stays on the flat layout it started
    from. (The steady-state versioned rollback is just an os.replace() of
    the `current` link back to the previous release — main() does that
    inline; the previous release dir was never touched.)"""
    if current_link is None:
        current_link = CURRENT_LINK
    if os.path.islink(current_link) or os.path.lexists(current_link):
        with contextlib.suppress(OSError):
            os.unlink(current_link)
    for item in _ROLLBACK_ITEMS:
        src = os.path.join(snapshot_dir, item)
        if os.path.exists(src):
            _copy_any(src, os.path.join(install_dir, item))
    ext_dir = os.path.join(snapshot_dir, "_ext")
    reload_needed = False
    for live_path, name in _EXTERNAL_ITEMS.items():
        saved = os.path.join(ext_dir, name)
        if os.path.isfile(saved):
            shutil.copy2(saved, live_path)
            # (Q235, AT14) a path unit is a unit too: a restored `jen-update.path` went back with no reload, and systemd kept the content it had
            if live_path.endswith((".service", ".path")):
                reload_needed = True
    if reload_needed:
        subprocess.run(["/usr/bin/systemctl", "daemon-reload"], check=False)
    # v5.13.0 — the application tree is root-owned; CONTENT_DIR (untouched
    # by a rollback) stays www-data.
    subprocess.run(
        ["/bin/chown", "-R", "root:root", *[os.path.join(install_dir, i) for i in _ROLLBACK_ITEMS]],
        check=False,
    )
    subprocess.run(["/usr/bin/systemctl", "restart", "jen"], check=False)


def _remove_flat_leftovers(install_dir=INSTALL_DIR):
    """v5.14.0 — after a successful migration run, delete the flat
    application tree from /opt/jen. Everything now lives under
    releases/<ver>/ and is reached through `current`; the flat copies
    would shadow nothing (JEN_ROOT resolves to current/app) but they are
    confusing and waste disk. /opt/jen itself, /opt/jen/releases,
    /opt/jen/current and any .rollback-* snapshot are left alone."""
    for item in _FLAT_LEFTOVERS:
        path = os.path.join(install_dir, item)
        if os.path.islink(path) or os.path.isfile(path):
            with contextlib.suppress(OSError):
                os.unlink(path)
                log(f"Removed flat leftover {path}")
        elif os.path.isdir(path):
            shutil.rmtree(path, ignore_errors=True)
            log(f"Removed flat leftover {path}/")


def _server_cfg(key, fallback):
    try:
        cfg = configparser.ConfigParser(interpolation=None)
        cfg.read(CONFIG_FILE)
        return cfg.getint("server", key, fallback=fallback)
    except Exception:
        return fallback


def _update_channel(config_file=None):
    """`[updates] channel` from jen.config — "stable" (default) or "beta".
    Same rule as jen/config.py::_parse_update_channel: anything else is
    stable, never beta (v5.32.0, Q38)."""
    try:
        cfg = configparser.ConfigParser(interpolation=None)
        cfg.read(config_file or CONFIG_FILE)
        value = cfg.get("updates", "channel", fallback="stable").strip().lower()
    except Exception:
        return "stable"
    return value if value in CHANNELS else "stable"


def _is_downgrade(installed, candidate):
    """True when `candidate` is a strictly older release than `installed`.
    An unreadable/unparsable installed version is never treated as newer."""
    have = parse_version(installed)
    return have != (0, 0, 0, 0, 0) and parse_version(candidate) < have


def _installed_version():
    """JEN_VERSION out of the on-disk jen/__init__.py — the versioned
    layout's `current/app/jen/__init__.py` first (v5.14.0), the flat
    `/opt/jen/jen/__init__.py` second (pre-5.14, Docker, and the one
    transitional boot)."""
    for base in (os.path.join(CURRENT_LINK, "app"), INSTALL_DIR):
        try:
            with open(os.path.join(base, "jen", "__init__.py")) as f:
                for line in f:
                    if line.startswith("JEN_VERSION"):
                        return line.split("=", 1)[1].strip().strip("\"'")
        except OSError:
            continue
    return "?"


# ── --check-layout (v5.67.0-beta.5, Q117) ───────────────────────────────────
# ONE implementation of every layout-safety rule, called by install.sh (the
# copy in the extracted tarball — it's already running as root via `sudo
# ./install.sh`, so this is a direct function call, not a sudoers-gated
# one) and by uninstall.sh (the installed /usr/local/sbin copy, same
# reasoning). Neither this mode nor any other new argv is EVER reachable
# from a compromised www-data: the two systemd units' ExecStart lines are
# fixed, root-owned text (no argv, or exactly "--plugins" — see
# main() below and docs/ARCHITECTURE.md §3.1), and the installed script
# itself is root:root mode 0700, so www-data cannot even exec it directly.
# Only a human already running install.sh/uninstall.sh as root reaches
# --check-layout at all.


def _layout_marker_path(path):
    return os.path.join(path, _LAYOUT_MARKER_NAME)


def _read_layout_marker(path):
    """{"role":..., "version":...} if `path` carries a valid marker
    (plain "key = value" lines, same format as the layout file itself —
    never sourced, nothing resembling shell syntax is ever executed),
    else None."""
    marker = _layout_marker_path(path)
    if os.path.islink(marker) or not os.path.isfile(marker):
        return None
    values = {}
    try:
        with open(marker, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, _, v = line.partition("=")
                values[k.strip()] = v.strip()
    except OSError:
        return None
    return values if "role" in values else None


def write_layout_marker(path, role, version):
    """Stamp `path` as genuinely Jen's own — root:root 0644, same trust
    level as the layout file itself. Called by install.sh once a layout
    directory actually exists (this module's own --for install check runs
    BEFORE anything is created, so it never writes one itself), and by
    check_layout() below to retroactively mark a pre-Q117 install the
    first time it's recognized by its own content.

    v5.67.0-beta.7 (Q119, item b) — `config_dir`/`data_dir` are owned by
    the SERVICE user (by design — §6.1), so a compromised service account
    could plant `.jen-directory` as a symlink to a root-owned file
    elsewhere (`/etc/sudoers.d/jen`, `/etc/shadow`). The old `open(marker,
    "w")` + `os.chown(marker, ...)` followed that symlink on both calls,
    truncating and re-owning whatever it pointed at, as root, on the next
    install/upgrade. Refuse outright if something already there isn't a
    plain regular file (a symlink, FIFO, device — anything unexpected IS
    the attack signal, not something to silently paper over); otherwise
    write to a sibling `mkstemp` file (a brand-new inode, nothing can
    pre-exist as a symlink under ITS name), `fchown`/`fchmod` the
    descriptor directly (never the marker's own path — immune to a
    symlink swapped in after the check above), then `os.replace()` it
    over the marker's name — replacing a directory entry is never
    "follow the symlink and write through it", even for the TOCTOU
    window between the check and this call."""
    marker = _layout_marker_path(path)
    try:
        st = os.lstat(marker)
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"{marker} exists and is not a regular file — refusing to touch it")
    fd, tmp_path = tempfile.mkstemp(prefix=".jen-directory.", dir=path)
    try:
        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(
                f"# Written by jen-update-root.py --check-layout. Do not edit or remove.\nrole = {role}\nversion = {version}\n"
            )
        os.replace(tmp_path, marker)
    except BaseException:
        with contextlib.suppress(OSError):
            os.remove(tmp_path)
        raise


def _recognized_by_content(path, role):
    """True if `path` looks like a genuine pre-Q117 Jen directory for
    `role`, judged by the same content each role's own install step
    already puts there — used ONLY to retroactively stamp a marker on an
    upgrade of an install that predates markers, never to let a directory
    with no real connection to Jen through."""
    if role == "config_dir":
        return os.path.isfile(os.path.join(path, "jen.config"))
    if role == "app_dir":
        # releases/ (5.14+), run.py (2.6+ flat) or jen.py (older flat) — the same three signals
        # install.sh's detect_existing() has always read a version from.
        return (
            os.path.isdir(os.path.join(path, "releases"))
            or os.path.isfile(os.path.join(path, "run.py"))
            or os.path.isfile(os.path.join(path, "jen.py"))
        )
    if role == "data_dir":
        return any(os.path.isdir(os.path.join(path, sub)) for sub in ("icons", "branding", "backups", "keys"))
    return False


def _layout_target_ok_for_install(name, path):
    """None on success (absent, an empty directory, or already carrying
    Jen's own marker), else the refusal reason. A directory that exists
    with real, unrelated content is never silently reused — that's the
    whole point of the marker."""
    if not os.path.exists(path):
        return None
    if os.path.islink(path):
        return f"{name} ({path}) already exists and is a symlink — refusing to install through it."
    if not os.path.isdir(path):
        return f"{name} ({path}) already exists and is not a directory."
    if _read_layout_marker(path) is not None:
        return None
    if not os.listdir(path):
        return None
    # v5.67.0-beta.9 (Q121, item c) — an app-only uninstall (uninstall.sh level 1, which has always promised
    # "your existing config will be detected automatically") leaves config_dir and data_dir behind; before
    # this, a box whose uninstall predated markers refused its own config directory here as "not empty and
    # unmarked". Recognised by CONTENT (jen.config; the icons/branding/backups/keys subdirectories) they
    # are Jen's own, and install.sh stamps them with a marker once the install completes. app_dir is
    # deliberately not on this list: an app_dir with Jen's content is an UPGRADE (detect_layout_mode), and
    # one with anything else is refused.
    if name in ("config_dir", "data_dir") and _recognized_by_content(path, name):
        return None
    return f"{name} ({path}) already exists, is not empty, and does not carry Jen's own marker — refusing to reuse it."


def _layout_ancestors_ok(name, path):
    """None on success, else the refusal reason. v5.67.0-beta.5 (Q117) —
    EVERY existing ancestor must be root-owned and not group/other-
    writable, full stop: v5.67.0-beta.2 (Q114) downgraded the writable
    case to a warning because GitHub's hosted CI runner ships /opt mode
    777, reasoning that pre-planting app_dir as a symlink (closed
    separately, below) was the only real attack. It wasn't — write
    permission on a parent lets a local user RENAME the root-owned child
    aside and put a symlink in its place AFTER install finishes, which
    the root updater then follows on its next privileged run. The CI
    accommodation belongs in CI (a `chmod 755 /opt` before the job runs),
    not in the check."""
    d = path
    while d != "/":
        d = os.path.dirname(d)
        if not os.path.exists(d) and not os.path.islink(d):
            continue
        st = os.lstat(d)
        if stat.S_ISLNK(st.st_mode):
            return f"{name}'s existing parent {d} is a symlink — refusing to install under it."
        if st.st_uid != 0:
            return f"{name}'s existing parent {d} is not root-owned (uid {st.st_uid}) — refusing to install under it."
        if st.st_mode & 0o022:
            return (
                f"{name}'s existing parent {d} is writable by group or other "
                f"(mode {oct(st.st_mode & 0o777)}) — refusing to install under it (fix: sudo chmod go-w {d})."
            )
    return None


def _layout_appdir_itself_ok(path):
    """None on success, else the refusal reason. Once app_dir exists it
    must be a real root-owned directory: not a symlink, not group/other-
    writable — re-checked on every privileged run (install, upgrade,
    uninstall), not just once at fresh-install time, since a local user
    gaining write access to app_dir's own parent after the fact is
    exactly the attack _layout_ancestors_ok's history above describes.
    config_dir/data_dir are intentionally www-data-owned
    (docs/ARCHITECTURE.md §6.1), so this check is app_dir-only; their own
    safety comes from the ancestor walk and the marker."""
    if not os.path.exists(path) and not os.path.islink(path):
        return None
    if os.path.islink(path):
        return f"app_dir ({path}) is a symlink — refusing to trust it."
    st = os.stat(path)
    if not stat.S_ISDIR(st.st_mode):
        return f"app_dir ({path}) exists and is not a directory."
    if st.st_uid != 0:
        return f"app_dir ({path}) is not root-owned (uid {st.st_uid}) — refusing to trust it."
    if st.st_mode & 0o022:
        return (
            f"app_dir ({path}) is writable by group or other (mode {oct(st.st_mode & 0o777)}) "
            f"— refusing to trust it (fix: sudo chmod go-w {path})."
        )
    return None


def detect_layout_mode(app_dir=None):
    """ "upgrade" when an install already exists, else "install" — decided HERE, by the same marker-or-
    content rule the rest of this contract uses, never by whether a directory merely exists
    (v5.67.0-beta.9, Q121, item b). install.sh used to ask `[[ -d "$INSTALL_DIR" ]]`: a pre-created EMPTY
    --app-dir (which the contract allows) was refused as "relocating an existing install", and an existing
    non-Jen /opt/jen with no layout file was treated as an upgrade — tolerated, then chowned and stamped.

    An install exists when the root-trusted layout file records one, or when the (candidate) app_dir
    carries Jen's marker or is recognised by its content. Anything else — absent, empty, or somebody
    else's files — is "install", whose own check then accepts the first two and refuses the third."""
    if os.path.exists(LAYOUT_FILE) or os.path.islink(LAYOUT_FILE):
        return "upgrade"
    path = app_dir or _DEFAULT_LAYOUT["app_dir"]
    if os.path.islink(path) or not os.path.isdir(path):
        return "install"
    if _read_layout_marker(path) is not None or _recognized_by_content(path, "app_dir"):
        return "upgrade"
    return "install"


def check_layout(for_mode, app_dir=None, config_dir=None, data_dir=None):
    """Validate a layout for `for_mode` ("install", "upgrade" or
    "uninstall"). Returns (ok, result): result is {"app_dir", "config_dir",
    "data_dir"} on success, or a single refusal string on failure — never
    a partial result either way."""
    if for_mode == "install":
        if not (app_dir and config_dir and data_dir):
            return False, "install mode needs --app-dir, --config-dir and --data-dir"
        values = {"app_dir": app_dir, "config_dir": config_dir, "data_dir": data_dir}
    else:
        if os.path.exists(LAYOUT_FILE) or os.path.islink(LAYOUT_FILE):
            err = _validate_layout_file(LAYOUT_FILE)
            if err:
                return False, err
            # v5.67.0-beta.7 (Q119, item d) — _validate_layout_file above
            # only checks ownership/permissions/symlink-ness, never
            # parseability: a root-owned, correctly-permissioned but
            # MALFORMED file (no [layout] section at all) raised
            # configparser.Error uncaught here, crashing whichever
            # privileged entry point called this instead of refusing
            # cleanly like every other bad-layout case in this function.
            try:
                cp = configparser.ConfigParser(interpolation=None)
                cp.read(LAYOUT_FILE)
                values = {}
                for key in _LAYOUT_ROLES:
                    v = cp.get("layout", key, fallback="").strip()
                    if not v:
                        return False, f"{LAYOUT_FILE} is missing {key}"
                    values[key] = v
            except configparser.Error as e:
                return False, f"{LAYOUT_FILE} could not be parsed: {e}"
        else:
            values = dict(_DEFAULT_LAYOUT)
        for key, flag in (("app_dir", app_dir), ("config_dir", config_dir), ("data_dir", data_dir)):
            if flag and flag != values[key]:
                return False, (
                    f"This install's {key} is already {values[key]} — relocating an existing "
                    "install is a runbook (docs/runbooks.md), not a flag."
                )

    for key in _LAYOUT_ROLES:
        err = _layout_path_ok(key, values[key])
        if err:
            return False, err

    for a, b in (("app_dir", "config_dir"), ("app_dir", "data_dir"), ("config_dir", "data_dir")):
        err = _layout_not_nested(a, values[a], b, values[b])
        if err:
            return False, err

    for key in _LAYOUT_ROLES:
        err = _layout_ancestors_ok(key, values[key])
        if err:
            return False, err

    err = _layout_appdir_itself_ok(values["app_dir"])
    if err:
        return False, err

    if for_mode == "install":
        for key in _LAYOUT_ROLES:
            err = _layout_target_ok_for_install(key, values[key])
            if err:
                return False, err
    else:
        for key in _LAYOUT_ROLES:
            path = values[key]
            if not os.path.isdir(path):
                continue  # nothing to check/stamp yet — not expected on a real install, never crash over it
            if _read_layout_marker(path) is not None:
                continue
            if _recognized_by_content(path, key):
                try:
                    write_layout_marker(path, key, _installed_version())
                except OSError as e:
                    return False, f"{key} ({path}) could not be marked: {e}"
            elif for_mode == "uninstall":
                # Destructive — refuse rather than guess at an unmarked,
                # unrecognized directory. An upgrade logs and continues
                # (handled by the caller), since refusing every upgrade
                # until a human intervenes would be its own outage.
                return (
                    False,
                    f"{key} ({path}) does not carry Jen's own marker and isn't recognizable as one — refusing.",
                )

    return True, values


def write_layout_markers_cli(argv):
    """`--write-layout-markers --app-dir X --config-dir Y --data-dir Z
    --version V`. Stamps all three once install.sh has actually created
    them (check_layout's own "install" validation runs earlier, before
    they exist, so it never writes a marker itself). Never called for an
    upgrade — check_layout("upgrade", ...) already retroactively stamps a
    pre-Q117 install the first time it recognizes one by content. Returns
    0 on success; prints one refusal line to stderr and returns 1 on any
    write failure. Never reachable from www-data — see the module comment
    above."""
    app_dir = config_dir = data_dir = version = None
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--app-dir" and i + 1 < len(argv):
            app_dir = argv[i + 1]
            i += 2
        elif arg == "--config-dir" and i + 1 < len(argv):
            config_dir = argv[i + 1]
            i += 2
        elif arg == "--data-dir" and i + 1 < len(argv):
            data_dir = argv[i + 1]
            i += 2
        elif arg == "--version" and i + 1 < len(argv):
            version = argv[i + 1]
            i += 2
        else:
            print(f"--write-layout-markers: unrecognized argument {arg!r}", file=sys.stderr)
            return 1

    if not (app_dir and config_dir and data_dir and version):
        print("--write-layout-markers needs --app-dir, --config-dir, --data-dir and --version", file=sys.stderr)
        return 1

    for path, role in ((app_dir, "app_dir"), (config_dir, "config_dir"), (data_dir, "data_dir")):
        try:
            write_layout_marker(path, role, version)
        except OSError as e:
            print(f"{role} ({path}) could not be marked: {e}", file=sys.stderr)
            return 1
    return 0


_CHECK_LAYOUT_USAGE = (
    "usage: jen-update-root.py --check-layout --for {install,upgrade,uninstall,auto} "
    "[--app-dir DIR] [--config-dir DIR] [--data-dir DIR]\n"
    "  auto decides install versus upgrade itself (detect_layout_mode) and prints it as mode=<install|upgrade>."
)


_RENDER_UNIT_USAGE = (
    "usage: jen-update-root.py --render-unit TEMPLATE OUT [--app-dir DIR] [--config-dir DIR] [--data-dir DIR]\n"
    "  renders jen.service.template (its @@APP_DIR@@/@@CONFIG_DIR@@/@@DATA_DIR@@ placeholders) to OUT using this\n"
    "  box's layout — /etc/jen-layout.conf, else /opt/jen, /etc/jen, /var/lib/jen — or the directories given."
)


def render_unit_cli(argv):
    """`--render-unit TEMPLATE OUT [--app-dir X --config-dir Y --data-dir Z]` — the ONE renderer of
    jen.service.template, usable by hand (v5.67.0-beta.10, Q122). docs/manual-install.md used to tell an
    operator to copy a `jen.service` that stopped shipping in 5.67.0 and append an `Environment=` line to the
    missing file; install.sh renders the unit with sed and the in-app updater with render_jen_service(), and a
    third way — a hand-copied literal — is exactly how a relocated install ends up with a unit that points
    back at the defaults. This calls the same render_jen_service() the updater itself runs on every update.

    Defaults to this box's own resolved layout (so on an install that never relocated, the template renders
    with /opt/jen, /etc/jen and /var/lib/jen). Every directory — given or resolved — passes the layout
    path grammar before anything is written, an unresolved placeholder in the output is an error, and the
    file is written root-owned 0644 through a temporary file and a rename. Run by hand as root, like
    --check-layout and --write-layout-markers: never reachable from the service user (a trigger file starts a unit
    whose command line is fixed, and neither unit's is this)."""
    if argv[:1] in (["--help"], ["-h"]):
        print(_RENDER_UNIT_USAGE)
        return 0
    positional = []
    dirs = {}
    i = 0
    flags = {"--app-dir": "app_dir", "--config-dir": "config_dir", "--data-dir": "data_dir"}
    while i < len(argv):
        arg = argv[i]
        if arg in flags and i + 1 < len(argv):
            dirs[flags[arg]] = argv[i + 1]
            i += 2
        elif arg.startswith("--"):
            print(f"--render-unit: unrecognized argument {arg!r}", file=sys.stderr)
            return 1
        else:
            positional.append(arg)
            i += 1
    if len(positional) != 2:
        print(_RENDER_UNIT_USAGE, file=sys.stderr)
        return 1
    template, out = positional
    resolved = {
        "app_dir": dirs.get("app_dir", INSTALL_DIR),
        "config_dir": dirs.get("config_dir", _layout["config_dir"]),
        "data_dir": dirs.get("data_dir", CONTENT_DIR),
    }
    for key, path in resolved.items():
        err = _layout_path_ok(key, path)
        if err:
            print(err, file=sys.stderr)
            return 1
    if not os.path.isfile(template):
        print(f"--render-unit: template not found: {template}", file=sys.stderr)
        return 1
    out_dir = os.path.dirname(os.path.abspath(out))
    if not os.path.isdir(out_dir):
        print(f"--render-unit: {out_dir} is not a directory", file=sys.stderr)
        return 1
    fd, tmp = tempfile.mkstemp(prefix=".jen.service.", dir=out_dir)
    os.close(fd)
    try:
        render_jen_service(template, tmp, **resolved)
        with open(tmp, encoding="utf-8") as f:
            text = f.read()
        if "@@" in text:
            print(
                "--render-unit: the template has a placeholder this renderer does not fill — refusing.", file=sys.stderr
            )
            return 1
        os.chmod(tmp, 0o644)
        with contextlib.suppress(PermissionError, OSError):
            os.chown(tmp, 0, 0)
        os.replace(tmp, out)
    finally:
        with contextlib.suppress(OSError):
            os.remove(tmp)
    print(
        f"rendered {out}  (app_dir={resolved['app_dir']} config_dir={resolved['config_dir']} data_dir={resolved['data_dir']})"
    )
    return 0


def check_layout_cli(argv):
    """`--check-layout --for {install,upgrade,uninstall,auto} [--app-dir X
    --config-dir Y --data-dir Z]`. Prints the three validated paths
    (`key=value`, one per line) and returns 0 on success; prints one
    refusal line to stderr and returns 1 on failure. Never reachable from
    www-data — see the module comment above.

    v5.67.0-beta.9 (Q121) — `auto` (item b) first prints `mode=install|upgrade` as decided by
    detect_layout_mode(), then validates for that mode, filling any directory not given from today's
    defaults when the mode is install. `--help` (item d) exits 0 with the usage line: uninstall.sh asks an
    INSTALLED updater `--check-layout --help` to learn whether it understands this mode at all — a 5.66.0
    copy answers "unrecognized arguments" and a nonzero status."""
    if argv[:1] in (["--help"], ["-h"]):
        print(_CHECK_LAYOUT_USAGE)
        return 0
    for_mode = None
    app_dir = config_dir = data_dir = None
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--for" and i + 1 < len(argv):
            for_mode = argv[i + 1]
            i += 2
        elif arg == "--app-dir" and i + 1 < len(argv):
            app_dir = argv[i + 1]
            i += 2
        elif arg == "--config-dir" and i + 1 < len(argv):
            config_dir = argv[i + 1]
            i += 2
        elif arg == "--data-dir" and i + 1 < len(argv):
            data_dir = argv[i + 1]
            i += 2
        else:
            print(f"--check-layout: unrecognized argument {arg!r}", file=sys.stderr)
            return 1

    if for_mode not in ("install", "upgrade", "uninstall", "auto"):
        print("--check-layout: --for must be install, upgrade, uninstall or auto", file=sys.stderr)
        return 1

    if for_mode == "auto":
        for_mode = detect_layout_mode(app_dir)
        if for_mode == "install":
            app_dir = app_dir or _DEFAULT_LAYOUT["app_dir"]
            config_dir = config_dir or _DEFAULT_LAYOUT["config_dir"]
            data_dir = data_dir or _DEFAULT_LAYOUT["data_dir"]
        print(f"mode={for_mode}")

    ok, result = check_layout(for_mode, app_dir=app_dir, config_dir=config_dir, data_dir=data_dir)
    if for_mode != "install":
        # "install" validates a brand-new candidate path, not this box's
        # real, already-resolved layout — see LAYOUT_CHECK_CACHE's own
        # comment above for why only upgrade/uninstall (and "update",
        # written separately in main()/process_plugin_requests()) do.
        _write_layout_check_cache(ok, result)
    if not ok:
        print(result, file=sys.stderr)
        return 1
    for key in _LAYOUT_ROLES:
        print(f"{key}={result[key]}")
    return 0


def _ssl_enabled():
    """Same signal jen.config.ssl_configured() uses — cert + key present."""
    return os.path.exists(SSL_CERT) and os.path.exists(SSL_KEY)


def _local_base_url():
    """
    scheme://127.0.0.1:port the running app actually answers on. When SSL
    is on we talk to the HTTPS port directly rather than the plain-HTTP
    port — that port serves only jen/httpredirect.py's 301 to
    `https://<host>:<https_port>/`, and chasing that redirect means a TLS
    handshake against a cert that names a hostname (or is self-signed),
    not 127.0.0.1, which fails and made a healthy HTTPS upgrade look dead.
    """
    if _ssl_enabled():
        return f"https://127.0.0.1:{_server_cfg('https_port', 8443)}"
    return f"http://127.0.0.1:{_server_cfg('http_port', 5050)}"


def _local_opener():
    """
    An opener for probing the local instance that (1) does NOT follow
    redirects — a 301/302 is itself proof the app is serving — and (2)
    does NOT verify TLS: this is a loopback call and Jen's cert
    legitimately won't validate against 127.0.0.1 anyway.
    """

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ctx))


def _running_version():
    """
    Version reported by the *running* process, via the public
    /api/v1/health endpoint. This is the real proof the restart picked up
    the new code — the on-disk string is near-tautological right after we
    wrote it. Returns None if the endpoint can't be read as JSON; the
    caller then falls back to the on-disk string.
    """
    try:
        resp = _local_opener().open(f"{_local_base_url()}/api/v1/health", timeout=5)
        payload = json.loads(resp.read().decode("utf-8", "replace"))
        if isinstance(payload, dict):
            return payload.get("jen_version") or None
    except (urllib.error.URLError, OSError, ValueError):
        pass
    return None


def service_healthy(timeout=None):
    """
    After the restart, wait up to `timeout`s for jen to be back: the unit
    active AND the app answering on its real port (HTTPS when SSL is
    configured, HTTP otherwise) with anything below 500 — a 200, or a
    301/302/401 all mean it's serving. Default is 90s (a slow homelab box
    + migrations + background-worker init + gunicorn spawn), override with
    `[server] update_health_timeout`.
    """
    if timeout is None:
        timeout = _server_cfg("update_health_timeout", 90)
    opener = _local_opener()
    url = f"{_local_base_url()}/"
    log(f"Waiting up to {timeout}s for jen at {url} …")
    deadline = time.time() + timeout
    while time.time() < deadline:
        time.sleep(3)
        if subprocess.run(["/usr/bin/systemctl", "is-active", "--quiet", "jen"]).returncode != 0:
            continue
        if _probe_once(opener, url):
            return True
    return False


def _probe_once(opener, url):
    """One HTTP probe: anything below 500 (200, a 301/302 to login, a 401)
    means the app is serving. Used by service_healthy() and, since v5.9.0,
    as the pre-swap baseline."""
    try:
        resp = opener.open(url, timeout=5)
        return resp.status < 500
    except urllib.error.HTTPError as e:
        return e.code < 500
    except (urllib.error.URLError, OSError):
        return False


def verify_release_checksum(tarball_name, actual_hash, checksum_text):
    """
    Pure function: given the checksum file's text content, confirm it
    contains a matching, correct entry for this exact tarball. Returns
    True only on an exact match. Deliberately has no "proceed anyway"
    path of any kind — the caller is expected to abort on anything
    other than True, matching the fail-closed behavior that's the
    whole point of this rewrite (the old code logged a warning and
    proceeded unverified in three separate cases; this function gives
    none of them anywhere to hide).
    """
    expected_hash = None
    for line in checksum_text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("*") == tarball_name:
            expected_hash = parts[0].lower()
            break
    return expected_hash is not None and expected_hash == actual_hash


def verify_release_signature(message, sig_bytes, signers_text, namespace=RELEASE_SIGNATURE_NAMESPACE):
    """
    v5.26.0 (Q22) — confirm `message` carries a valid `ssh-keygen -Y sign`
    signature from an identity/key listed in `signers_text` (an "allowed
    signers" file body — RELEASE_SIGNERS at module scope in production; a
    throwaway test key in tests), under `namespace` — RELEASE_SIGNATURE_
    NAMESPACE ("jen-release", the checksum file's own namespace) by
    default. v5.66.0 (Q103) — the Kea host helper's own signature is
    verified the same way, passing `namespace=HELPER_SIGNATURE_NAMESPACE`
    ("jen-kea-helper") instead, so one namespace's signature can never be
    replayed as the other's. `message` may be `str` (encoded here) or
    `bytes` (passed through unchanged) — the helper's own bytes must
    never round-trip through text decoding first, since that could
    silently alter them. Wraps a subprocess call to `ssh-keygen -Y
    verify`, since Python's stdlib has no ed25519-SSH-signature verifier
    and this avoids a new dependency entirely (openssh-client ships on
    every target OS already).

    Both the signers file and the signature itself need to be real files
    on disk for `-f`/`-s` — verify writes them to a throwaway temp
    directory and removes it unconditionally afterward, regardless of
    the result. Returns False (never raises) on anything short of a
    genuine, matching, correctly-namespaced signature: a non-zero
    `ssh-keygen` exit, a missing binary, a timeout — matching
    verify_release_checksum's fail-closed shape, so the caller's "if not
    verify_...(): abort" pattern stays identical for both checks.
    """
    if isinstance(message, str):
        message = message.encode()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            signers_path = os.path.join(tmp, "allowed_signers")
            sig_path = os.path.join(tmp, "release.sig")
            with open(signers_path, "w") as f:
                f.write(signers_text)
            with open(sig_path, "wb") as f:
                f.write(sig_bytes)
            result = subprocess.run(
                [
                    "ssh-keygen",
                    "-Y",
                    "verify",
                    "-f",
                    signers_path,
                    "-I",
                    RELEASE_SIGNATURE_IDENTITY,
                    "-n",
                    namespace,
                    "-s",
                    sig_path,
                ],
                input=message,
                capture_output=True,
                timeout=10,
            )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


# v5.66.0 (Q103) — the Kea host helper's own update-signature namespace, distinct from
# RELEASE_SIGNATURE_NAMESPACE ("jen-release", the checksum file's) so the two are never
# interchangeable. Byte-identical copy of jen-kea-helper's own _UPDATE_SIGNATURE_NAMESPACE
# (a test enforces it, the same way RELEASE_SIGNERS is diffed across the two files).
HELPER_SIGNATURE_NAMESPACE = "jen-kea-helper"


def _install_kea_helper_signature(app_dir, assets):
    """v5.66.0 (Q103) — fetch this release's jen-kea-helper.sig (a release asset: `git archive`
    can't put a signature inside the very tarball it's computed from) and, if it verifies against
    RELEASE_SIGNERS under the jen-kea-helper namespace over the JUST-EXTRACTED helper's own raw
    bytes, write it to `<app_dir>/jen-kea-helper.sig` (0644 root) — so kea_host.helper_signature()
    on the Jen side has it locally for every Kea-host helper update, with no network call of its
    own. A missing or non-verifying signature is only logged; the file is simply not written, and
    Jen's OWN update proceeds regardless — this is best-effort convenience for the Kea-host side,
    never a gate on Jen's own upgrade (already verified, checksum and signature, earlier in
    main()). A Kea-host helper update still works without this file: kea_host.helper_signature()
    falls back to fetching it straight from GitHub on demand."""
    helper_path = os.path.join(app_dir, "jen-kea-helper")
    if not os.path.isfile(helper_path):
        return
    sig_asset_url = ""
    for asset in assets:
        if asset.get("name") == "jen-kea-helper.sig":
            sig_asset_url = asset.get("browser_download_url", "")
            break
    if not sig_asset_url:
        log(
            "No jen-kea-helper.sig published for this release — the Kea host helper's signed "
            "update will fetch it from GitHub when needed."
        )
        return
    if not sig_asset_url.startswith(GITHUB_ASSET_PREFIX):
        log("WARNING: jen-kea-helper.sig asset URL is not a genuine GitHub release download link — not saving it.")
        return
    try:
        sig_bytes = fetch_bytes_bounded(sig_asset_url, _HELPER_SIG_MAX)
    except Exception as e:
        log(
            f"WARNING: could not fetch jen-kea-helper.sig — the Kea host helper's signed update will fetch it later: {e}"
        )
        return
    with open(helper_path, "rb") as f:
        helper_bytes = f.read()
    if not verify_release_signature(helper_bytes, sig_bytes, RELEASE_SIGNERS, namespace=HELPER_SIGNATURE_NAMESPACE):
        log("WARNING: jen-kea-helper.sig does not verify against this release's own helper file — not saving it.")
        return
    sig_dest = os.path.join(app_dir, "jen-kea-helper.sig")
    with open(sig_dest, "wb") as f:
        f.write(sig_bytes)
    os.chmod(sig_dest, 0o644)
    log("Saved jen-kea-helper.sig for the Kea host helper's signed update.")


def _safe_extract_zip(zf, dest_dir):
    """Extract a ZipFile to dest_dir, refusing any member whose resolved
    path would land outside dest_dir ("Zip Slip"). Mirrors
    jen/services/plugins.py::_safe_extract exactly — duplicated, not
    imported, since this script can't import the jen package."""
    dest_dir_real = os.path.realpath(dest_dir)
    os.makedirs(dest_dir_real, exist_ok=True)
    for member in zf.infolist():
        member_path = os.path.realpath(os.path.join(dest_dir_real, member.filename))
        if member_path != dest_dir_real and not member_path.startswith(dest_dir_real + os.sep):
            raise ValueError(f"Unsafe path in plugin archive: {member.filename!r}")
    zf.extractall(dest_dir_real)


def _chown_recursive_root(path):
    """chown -R root:root, in pure Python and best-effort per file —
    guarded by hasattr so the rest of this function's caller stays
    exercisable on a non-POSIX box (this whole script is stdlib-only
    and py_compile-checked on Windows; os.chown doesn't exist there)."""
    if not hasattr(os, "chown"):
        return
    for root, dirs, files in os.walk(path):
        for name in dirs + files:
            with contextlib.suppress(OSError):
                os.chown(os.path.join(root, name), 0, 0)
    with contextlib.suppress(OSError):
        os.chown(path, 0, 0)


def _chmod_recursive_a_rX_go_w(path):
    """Python re-implementation of `chmod -R a+rX,go-w`: world-readable
    everywhere; world-executable on directories (unconditionally — a
    directory needs +x to be listable) and on files that already have
    SOME execute bit (mirrors chmod's capital-X, "only if already
    executable for somebody"); never group- or other-writable. Kept in
    pure Python rather than a `/bin/chmod` subprocess call so this stays
    testable on a non-POSIX dev box."""
    for root, dirs, files in os.walk(path):
        for name in dirs:
            p = os.path.join(root, name)
            mode = (os.stat(p).st_mode | 0o444 | 0o111) & ~0o022
            os.chmod(p, mode & 0o7777)
        for name in files:
            p = os.path.join(root, name)
            mode = os.stat(p).st_mode | 0o444
            if mode & 0o111:
                mode |= 0o111
            os.chmod(p, (mode & ~0o022) & 0o7777)
    top_mode = (os.stat(path).st_mode | 0o444 | 0o111) & ~0o022
    os.chmod(path, top_mode & 0o7777)


def _looks_tag_pinned(download_url):
    """Q17's contract, enforced here too: download_url must point at a
    release tag (`.../raw/vX.Y.Z`), never a moving ref like `main` —
    the same pattern tests/test_plugin_registry.py already checks
    against the committed registry.json."""
    return bool(_TAG_PINNED_RE.search(download_url))


# v5.32.0 (Q38) — Jen's version grammar and the channel-aware release
# picker. This script can't import the jen package, so the block below is
# a byte-identical copy of jen/version.py's marked block;
# tests/test_version.py diffs the two. Edit jen/version.py, then paste.
# ── BEGIN shared-with-root ─── copied verbatim into jen-update-root.py ──────
# (`re` is imported at the top of both files; the block itself imports nothing.)
_VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-(beta|rc)\.(\d+))?$")
_PRE_RANK = {"beta": 0, "rc": 1}
_FINAL_RANK = 2
CHANNELS = ("stable", "beta")


def parse_version(v):
    """'X.Y.Z[-beta.N|-rc.N]' → (X, Y, Z, rank, N) where rank is 0 for
    beta, 1 for rc, 2 for a final release (N = 0 then), so tuples order
    the way semver does. Anything else → (0, 0, 0, 0, 0), the lowest
    possible version — an unparsable tag is never "newer"."""
    m = _VERSION_RE.match(str(v or "").strip())
    if not m:
        return (0, 0, 0, 0, 0)
    x, y, z, kind, n = m.groups()
    if kind is None:
        return (int(x), int(y), int(z), _FINAL_RANK, 0)
    return (int(x), int(y), int(z), _PRE_RANK[kind], int(n))


def numeric(v):
    """(X, Y, Z) only — for `requires_jen`-style minimums, where a
    prerelease of X.Y.Z counts as X.Y.Z."""
    return parse_version(v)[:3]


def is_prerelease(v):
    return parse_version(v)[3] != _FINAL_RANK and parse_version(v) != (0, 0, 0, 0, 0)


def pick_release(releases, channel):
    """The newest usable GitHub release for `channel` from a
    /repos/{repo}/releases listing, or None. Drafts are never offered;
    `stable` sees only non-prereleases; `beta` sees everything. Chosen by
    parsed tag, never by list position — GitHub orders by creation."""
    best, best_key = None, None
    for rel in releases or []:
        if not isinstance(rel, dict) or rel.get("draft"):
            continue
        if channel != "beta" and rel.get("prerelease"):
            continue
        key = parse_version(str(rel.get("tag_name", "")).lstrip("v"))
        if key == (0, 0, 0, 0, 0):
            continue
        if best_key is None or key > best_key:
            best, best_key = rel, key
    return best


# ── END shared-with-root ────────────────────────────────────────────────────


def _parse_version(v):
    """Plugin `requires_jen` gating compares the numeric triple only — a
    beta of X.Y.Z satisfies a plugin that needs X.Y.Z (see jen/version.py)."""
    return numeric(v)


def _install_one_plugin(
    plugin_id, root_plugin_dir=ROOT_PLUGIN_DIR, registry_url=PLUGIN_REGISTRY_URL, content_dir=CONTENT_DIR
):
    """Fetch plugins/registry.json fresh from the trust root, verify
    this plugin's entry, download+checksum its zip, extract it
    zip-slip-safe into a staging dir, then atomically replace the live
    root-owned copy. If a legacy WRITABLE copy also exists (under
    content_dir/plugins/<id>), remove it too — once the root-owned copy
    exists, the writable one would otherwise still win under
    discover_plugins()'s "later wins" precedence and this install would
    have hardened nothing.

    Returns a one-line result string: "ok" or "error: <reason>". Never
    raises — every failure mode is caught and turned into a result
    string, since the caller deletes the marker and writes this result
    unconditionally either way."""
    try:
        registry = json.loads(fetch_text(registry_url))
    except Exception as e:
        return f"error: could not fetch registry: {e}"
    if not isinstance(registry, list):
        return "error: registry format invalid (expected a JSON array)"

    entry = next((e for e in registry if e.get("id") == plugin_id), None)
    if entry is None:
        return f"error: '{plugin_id}' not found in registry"

    download_url = str(entry.get("download_url", "")).rstrip("/")
    if not download_url or not _looks_tag_pinned(download_url):
        return "error: registry entry has no tag-pinned download URL"

    expected_sha256 = str(entry.get("sha256", "")).strip().lower()
    if not _HEX64_RE.match(expected_sha256):
        return "error: registry entry has no valid checksum"

    try:
        zip_bytes, actual_sha256 = fetch_bytes_with_sha256(
            f"{download_url}/plugin.zip", max_bytes=_PLUGIN_ZIP_MAX_BYTES
        )
    except Exception as e:
        return f"error: download failed: {e}"

    if actual_sha256 != expected_sha256:
        return "error: checksum verification failed"

    staging = os.path.join(root_plugin_dir, f"{plugin_id}.staging-{int(time.time())}")
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            _safe_extract_zip(zf, staging)
    except Exception as e:
        shutil.rmtree(staging, ignore_errors=True)
        return f"error: extraction failed: {e}"

    manifest_path = os.path.join(staging, "manifest.json")
    if not os.path.isfile(manifest_path):
        shutil.rmtree(staging, ignore_errors=True)
        return "error: plugin archive missing manifest.json"
    try:
        with open(manifest_path) as f:
            manifest = json.load(f)
    except Exception as e:
        shutil.rmtree(staging, ignore_errors=True)
        return f"error: manifest.json is not valid JSON: {e}"
    if manifest.get("id") != plugin_id:
        shutil.rmtree(staging, ignore_errors=True)
        return f"error: plugin id mismatch (expected {plugin_id!r}, got {manifest.get('id')!r})"

    # v5.28.0 (Q24, A3) — the in-process installer (jen/services/plugins.py)
    # already refuses a plugin whose requires_jen exceeds the running Jen
    # version; the root path skipped that check entirely. installed == "?"
    # means _installed_version() couldn't find jen/__init__.py at all — an
    # unrelated, worse problem than this plugin's compatibility, so don't
    # let a false "?" < anything comparison block the install: skip and log.
    required = str(manifest.get("requires_jen") or "0.0.0")
    installed = _installed_version()
    if installed == "?":
        log(f"WARNING: could not determine the installed Jen version — skipping requires_jen check for '{plugin_id}'.")
    elif _parse_version(installed) < _parse_version(required):
        shutil.rmtree(staging, ignore_errors=True)
        return f"error: plugin requires Jen {required} (running {installed})"

    _chown_recursive_root(staging)
    _chmod_recursive_a_rX_go_w(staging)

    # v5.28.0 (Q24, A4) — crash-safe swap: rename the old copy aside first
    # (never delete-then-create) so a crash between the two os.rename()
    # calls leaves either the old copy or the new one fully intact under
    # root_plugin_dir/<id>, never a half-deleted directory. The old copy is
    # removed only after the new one is already live.
    live_dir = os.path.join(root_plugin_dir, plugin_id)
    old_dir = None
    if os.path.isdir(live_dir):
        old_dir = os.path.join(root_plugin_dir, f"{plugin_id}.old-{int(time.time())}")
        os.rename(live_dir, old_dir)
    os.makedirs(root_plugin_dir, exist_ok=True)
    os.rename(staging, live_dir)
    if old_dir is not None:
        shutil.rmtree(old_dir, ignore_errors=True)

    # A stale writable copy would otherwise still win over the fresh
    # root-owned one — discover_plugins() checks the writable tree last.
    # v5.28.0 (Q24, A1) — never follow a symlink here: a compromised
    # www-data could swap the writable plugin dir for a symlink to
    # anywhere, and this runs as root.
    writable_dir = os.path.join(content_dir, "plugins", plugin_id)
    if os.path.islink(writable_dir):
        log(f"WARNING: '{writable_dir}' is a symlink, not a directory — refusing to remove it.")
    elif os.path.isdir(writable_dir):
        shutil.rmtree(writable_dir, ignore_errors=True)
        log(f"Removed the now-superseded writable copy of '{plugin_id}'.")

    return "ok"


# v5.28.0 (Q24, A1) — os.O_NOFOLLOW doesn't exist on Windows; this script
# stays py_compile-checkable and importlib-loadable there (see the
# importlib harness in tests/test_jen_update_root.py), so guard with
# getattr rather than a bare AttributeError on import.
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)

_STALE_PLUGIN_DIR_RE = re.compile(r"^(?P<id>.+)\.(?P<kind>staging|old)-(?P<ts>\d+)$")


def _sweep_stale_plugin_dirs(root_plugin_dir):
    """v5.28.0 (Q24, A4) — remove any `<id>.staging-<ts>` or
    `<id>.old-<ts>` directory directly under root_plugin_dir left behind
    by a crash between the two os.rename() calls in _install_one_plugin.
    Run once at the start of every --plugins invocation, before any
    marker is processed. Never follows a symlink.

    v5.28.1 (Q26, C2) — a crash in the exact window between the two
    renames (live renamed aside to `.old-<ts>`, but staging not yet
    renamed into place) used to lose BOTH recovery copies here: there
    is no live directory at that point, and the old sweep just deleted
    the `.old-<ts>` right along with the never-verified-complete
    `.staging-<ts>`. Now leftovers are grouped by plugin id first: if a
    live copy already exists, every leftover for that id is deleted
    (the swap finished; both are simply stale, today's behavior
    unchanged). If it does NOT exist and at least one `.old-<ts>` does,
    the newest one is restored as the live copy — the swap crashed
    right after moving it aside — before everything else for that id
    (including any staging copy, which was never verified complete and
    so is never a restore candidate) is deleted. If only staging
    leftovers exist for an id, there is nothing to restore: that was
    an interrupted FIRST install, which never had a prior live copy."""
    if not os.path.isdir(root_plugin_dir):
        return
    by_id: dict[str, list[tuple[int, str, str]]] = {}  # id -> [(ts, kind, path), ...]
    for name in os.listdir(root_plugin_dir):
        m = _STALE_PLUGIN_DIR_RE.match(name)
        if not m:
            continue
        path = os.path.join(root_plugin_dir, name)
        if not os.path.isdir(path) or os.path.islink(path):
            continue
        by_id.setdefault(m.group("id"), []).append((int(m.group("ts")), m.group("kind"), path))

    for plugin_id, entries in by_id.items():
        live_dir = os.path.join(root_plugin_dir, plugin_id)
        if not os.path.isdir(live_dir):
            olds = sorted((e for e in entries if e[1] == "old"), key=lambda e: e[0], reverse=True)
            if olds:
                newest_ts, _kind, newest_path = olds[0]
                os.rename(newest_path, live_dir)
                log(
                    f"RESTORED plugin '{plugin_id}' from a leftover old copy "
                    f"(ts={newest_ts}) after an interrupted install."
                )
                entries = [e for e in entries if e[2] != newest_path]
        for _ts, _kind, path in entries:
            shutil.rmtree(path, ignore_errors=True)
            log(f"Swept stale plugin-install leftover: {os.path.basename(path)}")


def _write_plugin_result(requests_dir, plugin_id, action, result):
    """v5.28.0 (Q24, A1/A2) — <id>.<action>.result (was <id>.result —
    renamed since a stray file from an install marker and a remove
    marker for the same id could otherwise collide), written
    symlink-safely: this runs as root inside a directory www-data owns
    (750, per docs/ARCHITECTURE.md §6.1), so a pre-planted symlink at
    this exact path must never be followed — without O_NOFOLLOW, root
    would silently truncate/overwrite whatever it points at. Any
    existing entry at the path (file or symlink) is unlinked first
    (os.unlink never follows a symlink itself); O_EXCL then refuses to
    write through anything recreated at that path in the gap between
    the unlink and the open. Any failure here is logged and swallowed —
    the caller has already removed the marker either way."""
    result_path = os.path.join(requests_dir, f"{plugin_id}.{action}.result")
    with contextlib.suppress(OSError):
        os.unlink(result_path)
    try:
        fd = os.open(result_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW, 0o644)
    except OSError as e:
        log(f"ERROR: could not write result for '{plugin_id}': {e}")
        return
    with os.fdopen(fd, "w") as f:
        f.write(result + "\n")


# v5.30.0 (Q30, A1) — plugin OS-package dependencies. A `<id>.deps`
# marker asks this script to apt-install the packages the plugin's
# REGISTRY entry declares under `os_packages` (re-derived from the trust
# root, never from anything www-data wrote — the marker is empty). The
# allowlist below is the control, the same philosophy as jen-kea-helper's
# op table: a registry entry (or a compromised one) can only ever ask for
# a package this version of the script already agreed to install.
_DEPS_ALLOWED_PACKAGES = frozenset({"nmap", "iputils-ping", "snmp"})
_PKG_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9.+-]{0,63}$")
_PLUGIN_MARKER_SUFFIXES = (".install", ".remove", ".deps")


def _apt_install_packages(pkgs):
    """`apt-get install -y -qq --no-remove <pkgs>`, retried once after `apt-get update`
    on failure (stale indices on a box that has only ever used the in-app
    updater — the same dance _build_venv_with_apt_recovery does).
    Returns (ok, detail).

    (Q290, QM) --no-remove: an install that would need a package removed fails with apt's own sentence instead."""
    env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}

    def _run():
        return subprocess.run(
            ["/usr/bin/apt-get", "install", "-y", "-qq", "--no-remove", *pkgs], capture_output=True, text=True, env=env
        )

    apt = _run()
    if apt.returncode != 0:
        log(f"  apt-get install failed ({(apt.stderr or apt.stdout).strip()}); refreshing indices and retrying…")
        subprocess.run(["/usr/bin/apt-get", "update", "-qq"], capture_output=True, text=True, env=env)
        apt = _run()
    detail = (apt.stderr or apt.stdout or "").strip().splitlines()
    return apt.returncode == 0, (detail[-1] if detail else f"exit {apt.returncode}")


def _install_plugin_deps(plugin_id, registry_url=PLUGIN_REGISTRY_URL):
    """The `.deps` action: fetch the registry fresh, take THIS plugin's
    `os_packages`, refuse anything outside _DEPS_ALLOWED_PACKAGES, and
    apt-install the rest. Returns "ok" or "error: <reason>"; never
    raises."""
    try:
        registry = json.loads(fetch_text(registry_url))
    except Exception as e:
        return f"error: could not fetch registry: {e}"
    if not isinstance(registry, list):
        return "error: registry format invalid (expected a JSON array)"
    entry = next((e for e in registry if isinstance(e, dict) and e.get("id") == plugin_id), None)
    if entry is None:
        return f"error: '{plugin_id}' not found in registry"
    pkgs = entry.get("os_packages")
    if not isinstance(pkgs, list) or not pkgs:
        return "error: registry entry declares no os_packages"
    for p in pkgs:
        if not isinstance(p, str) or not _PKG_NAME_RE.match(p):
            return "error: registry entry has an invalid package name"
        if p not in _DEPS_ALLOWED_PACKAGES:
            return f"error: package {p!r} is not in this Jen version's allowlist (allowed: {', '.join(sorted(_DEPS_ALLOWED_PACKAGES))})"
    log(f"Installing OS package(s) for '{plugin_id}': {' '.join(pkgs)}")
    ok, detail = _apt_install_packages(pkgs)
    return "ok" if ok else f"error: apt-get install failed: {detail}"


def _process_one_plugin_request(name, requests_dir, root_plugin_dir, registry_url):
    """One `<id>.install` / `<id>.remove` / `<id>.deps` marker. Never raises."""
    if name.endswith(".install"):
        plugin_id, action = name[: -len(".install")], "install"
    elif name.endswith(".deps"):
        plugin_id, action = name[: -len(".deps")], "deps"
    else:
        plugin_id, action = name[: -len(".remove")], "remove"

    marker_path = os.path.join(requests_dir, name)

    # v5.28.0 (Q24, A1) — only a REGULAR FILE is ever a marker. A
    # directory or symlink named "<id>.install" is never processed —
    # left alone if it's a directory (nothing safe to do with it), the
    # symlink itself unlinked (not whatever it points at) if it's one.
    try:
        mst = os.lstat(marker_path)
    except OSError:
        return
    if not stat.S_ISREG(mst.st_mode):
        log(f"ERROR: ignoring non-regular-file plugin request marker: {name!r}")
        if stat.S_ISLNK(mst.st_mode):
            with contextlib.suppress(OSError):
                os.unlink(marker_path)
        return

    if not _PLUGIN_ID_RE.match(plugin_id):
        log(f"ERROR: ignoring plugin request with an invalid id: {name!r}")
        with contextlib.suppress(OSError):
            os.remove(marker_path)
        return

    log(f"Processing plugin {action} request for '{plugin_id}'…")
    if action == "install":
        result = _install_one_plugin(plugin_id, root_plugin_dir, registry_url)
    elif action == "deps":
        result = _install_plugin_deps(plugin_id, registry_url)
    else:
        live_dir = os.path.join(root_plugin_dir, plugin_id)
        shutil.rmtree(live_dir, ignore_errors=True)
        result = "ok"

    with contextlib.suppress(OSError):
        os.remove(marker_path)

    _write_plugin_result(requests_dir, plugin_id, action, result)
    log(f"Plugin {action} for '{plugin_id}': {result}")


def process_plugin_requests(
    requests_dir=PLUGIN_REQUESTS_DIR, root_plugin_dir=ROOT_PLUGIN_DIR, registry_url=PLUGIN_REGISTRY_URL
):
    """v5.27.0 (Q23) — the --plugins entry point. Scans requests_dir for
    <id>.install / <id>.remove marker files — empty, written by
    jen/services/plugins.py as the www-data-side "request", never
    containing any data of their own — and re-derives everything else
    from the same trust root the self-update flow already uses; nothing
    here trusts anything www-data wrote beyond the marker's existence
    and its filename. Always deletes the marker and writes a one-line
    result to <requests_dir>/<id>.<action>.result, success or failure,
    so the UI has something to show either way. Never touches the DB —
    plugin migrations still run in-app, in load_plugins(), the existing
    path.

    v5.28.0 (Q24) — hardened after an internal review of the v5.27.0
    design: (A1) requests_dir itself, and every marker/result path
    inside it, is only ever accessed via lstat/O_NOFOLLOW so a symlink
    planted by a compromised www-data is never followed by this
    root-run script; (A2) the result filename includes the action;
    (A4) a crash-leftover staging/old directory is swept before any
    marker runs; (A6) markers are drained in a loop — a request written
    while this pass is already running (jen-plugin-install.service is a
    oneshot; a second `systemctl start` while it's active is a no-op,
    so that request would otherwise sit until the NEXT trigger) is
    picked up again within the same invocation instead.

    v5.67.0 (Q114) — refuses outright, before touching anything, if
    LAYOUT_FILE was present but failed validation (see load_layout()):
    never silently falls back to the module's default constants.

    v5.67.0-beta.7 (Q119, item d) — LAYOUT_ERROR above only ever covered
    file trust/grammar/nesting (load_layout()'s own checks). The fuller
    contract — every existing ancestor root-owned and not group/other-
    writable, app_dir itself re-checked every run — lived ONLY behind the
    `--check-layout` CLI install.sh/uninstall.sh call; this privileged
    entry point never ran it at all, despite four documents claiming it
    did.
    """
    if LAYOUT_ERROR:
        log(f"ERROR: {LAYOUT_ERROR} — refusing to run.")
        return 1
    _ok, _result = check_layout("update")
    _write_layout_check_cache(_ok, _result)
    if not _ok:
        log(f"ERROR: {_result} — refusing to run.")
        return 1
    try:
        st = os.lstat(requests_dir)
    except OSError:
        return 0
    if not stat.S_ISDIR(st.st_mode):
        log(f"ERROR: {requests_dir} is not a real directory — refusing to process plugin requests.")
        return 0

    _sweep_stale_plugin_dirs(root_plugin_dir)

    max_passes = 20
    previous_markers = None
    for _pass in range(max_passes):
        try:
            markers = sorted(n for n in os.listdir(requests_dir) if n.endswith(_PLUGIN_MARKER_SUFFIXES))
        except OSError:
            return 0
        if not markers:
            break
        if markers == previous_markers:
            # Nothing was resolved by the previous pass (every remaining
            # entry is something _process_one_plugin_request leaves in
            # place, e.g. a directory shaped like a marker) — stop
            # instead of spinning through the remaining passes on marker
            # names that will never go away on their own.
            log(f"WARNING: {len(markers)} plugin request marker(s) could not be resolved: {markers}")
            break
        for name in markers:
            _process_one_plugin_request(name, requests_dir, root_plugin_dir, registry_url)
        previous_markers = markers
    else:
        log(f"WARNING: process_plugin_requests hit its {max_passes}-pass cap — a request may still be queued.")
    return 0


KEEP_MARKER = ".keep"  # written into a snapshot the CRITICAL path wants preserved


def _prune_old_releases(releases_dir=RELEASES_DIR, current_link=CURRENT_LINK, install_dir=INSTALL_DIR):
    """
    v5.14.0 — keep the disk from filling with old release dirs. Keeps:
      - the release `current` points at,
      - the single newest OTHER release directory (a hand-rollback
        target, and the CRITICAL path's fallback),
      - any release dir carrying a `.keep` marker.
    Removes the rest, plus:
      - `*.staging-*` dirs older than a day (a crashed earlier attempt),
      - any `.failed`-marked release dir,
      - legacy `.rollback-<ts>` snapshot dirs left under /opt/jen by the
        pre-5.14 updater (except a `.keep`-marked one — that may be the
        only intact copy of a previous release if a rollback died
        halfway, and "click Update again" must never delete it).
    """
    removed = 0
    now = time.time()

    def _mtime(p):
        try:
            return os.path.getmtime(p)
        except OSError:
            return 0.0

    current_target = None
    if os.path.islink(current_link):
        current_target = os.path.basename(os.readlink(current_link).rstrip("/"))

    try:
        names = os.listdir(releases_dir)
    except OSError:
        names = []
    release_dirs = []
    for name in names:
        path = os.path.join(releases_dir, name)
        if ".staging-" in name:
            if now - _mtime(path) > 86400:
                shutil.rmtree(path, ignore_errors=True)
                removed += 1
            else:
                # v5.65.1 - kept on purpose (a concurrent updater's staging must never be deleted
                # from under it), but a crashed attempt's leftover was invisible until it aged out
                log(
                    f"Leaving {name} in place: an update attempt started it and it is under a day old "
                    "(one still running, or one that was killed). It is removed automatically once it is "
                    "older than a day."
                )
            continue
        if os.path.isdir(path) and not os.path.islink(path):
            release_dirs.append(name)

    release_dirs.sort(key=lambda n: _mtime(os.path.join(releases_dir, n)), reverse=True)
    kept_one_other = False
    for name in release_dirs:
        path = os.path.join(releases_dir, name)
        if name == current_target:
            continue
        if os.path.exists(os.path.join(path, KEEP_MARKER)):
            log(f"Keeping release {name} — marked for recovery.")
            continue
        if not os.path.exists(os.path.join(path, ".failed")) and not kept_one_other:
            kept_one_other = True
            continue
        shutil.rmtree(path, ignore_errors=True)
        removed += 1

    # Legacy .rollback-<ts> snapshots from the pre-5.14 updater.
    try:
        snaps = sorted(n for n in os.listdir(install_dir) if n.startswith(".rollback-"))
    except OSError:
        snaps = []
    for name in snaps[:-1]:  # newest stays (mirrors the pre-5.14 behavior)
        path = os.path.join(install_dir, name)
        if os.path.exists(os.path.join(path, KEEP_MARKER)):
            log(f"Keeping {name} — marked for recovery by an earlier failed rollback.")
            continue
        shutil.rmtree(path, ignore_errors=True)
        removed += 1

    if removed:
        log(f"Pruned {removed} old release / staging / snapshot dir(s).")
    return removed


def _confirm_running_version(version, attempts=5, delay=3):
    """
    v5.9.1 — the running process must report the version we installed;
    the on-disk JEN_VERSION only proves the copy succeeded, so it is no
    longer accepted as "confirmed". /api/v1/health is retried a few times
    (the app may still be warming up right after service_healthy() saw
    the port answer) and a definite mismatch fails immediately.
    """
    last = None
    for i in range(attempts):
        running = _running_version()
        if running == version:
            return running
        if running is not None:
            raise RuntimeError(
                f"post-restart version mismatch — expected v{version}, the running process reports v{running}"
            )
        last = i
        if i < attempts - 1:
            time.sleep(delay)
    raise RuntimeError(
        f"could not read the running version from {_local_base_url()}/api/v1/health after {last + 1} tries — "
        f"refusing to call the update confirmed (the on-disk file says v{_installed_version()}, but that only "
        "proves the files were copied)"
    )


def _switch_current(target_release, current_link=None):
    """Atomically point `current` at `releases/<target_release>`. The
    symlink target is RELATIVE so /opt/jen can be bind-mounted; the swap
    is os.replace() of the link itself (atomic on POSIX), never
    os.remove()+os.symlink() which has a window where `current` is gone."""
    if current_link is None:
        current_link = CURRENT_LINK
    tmp_link = current_link + ".tmp"
    if os.path.lexists(tmp_link):
        os.unlink(tmp_link)
    os.symlink(os.path.join("releases", target_release), tmp_link)
    os.replace(tmp_link, current_link)


def _extract_release(tarball_path, dest_app):
    """Extract the WHOLE tarball into `dest_app`, stripping the leading
    `jen/` path component. Same tar-slip protection as before: filter by
    TYPE (files/dirs only — a member named safely under `jen/` can still
    be a sym/hardlink pointing outside) and reject `..` / absolute names.
    Extraction IS the install now — there is no second copy step."""
    os.makedirs(dest_app, exist_ok=True)
    with tarfile.open(tarball_path, "r:gz") as tf:
        members = []
        for m in tf.getmembers():
            if not m.name.startswith("jen/") or ".." in m.name or os.path.isabs(m.name):
                continue
            if not (m.isfile() or m.isdir()):
                continue
            m.name = m.name[len("jen/") :]
            if not m.name:
                continue
            members.append(m)
        tf.extractall(dest_app, members=members)


def _rollback_release(snapshot_dir, prev, migration_run, version, release_dir):
    """Undo a failed switch. Migration run → restore the flat tree and
    drop the half-made `current`. Steady state → flip `current` back to
    the previous release (its dir was never touched) and restore the
    external unit/sudoers/updater files from the snapshot. Then restart
    and health-check; an unhealthy result is the CRITICAL path."""
    if os.path.isdir(release_dir):
        with contextlib.suppress(OSError):
            open(os.path.join(release_dir, ".failed"), "w").close()

    if migration_run:
        restore_snapshot(snapshot_dir)
    else:
        try:
            _switch_current(prev)
        except OSError as e:
            log(f"  WARNING: could not flip `current` back to {prev}: {e}")
        ext_dir = os.path.join(snapshot_dir, "_ext")
        reload_needed = False
        for live_path, name in _EXTERNAL_ITEMS.items():
            saved = os.path.join(ext_dir, name)
            if os.path.isfile(saved):
                shutil.copy2(saved, live_path)
                if live_path.endswith((".service", ".path")):  # (Q235, AT14) as in restore_snapshot
                    reload_needed = True
        if reload_needed:
            subprocess.run(["/usr/bin/systemctl", "daemon-reload"], check=False)
        subprocess.run(["/usr/bin/systemctl", "restart", "jen"], check=False)

    if service_healthy():
        log(f"Rolled back to the previous install. The v{version} update was NOT applied.")
        shutil.rmtree(snapshot_dir, ignore_errors=True)
        return

    # Rollback restart itself unhealthy — keep every recovery artefact.
    with contextlib.suppress(OSError), open(os.path.join(snapshot_dir, KEEP_MARKER), "w") as f:
        f.write(f"rollback restart unhealthy after v{version} attempt; probe {_local_base_url()}/\n")
    if not migration_run and prev:
        prev_dir = os.path.join(RELEASES_DIR, prev)
        if os.path.isdir(prev_dir):
            with contextlib.suppress(OSError):
                open(os.path.join(prev_dir, KEEP_MARKER), "w").close()
    log(
        "CRITICAL: rollback restart also unhealthy. Recovery snapshot kept at "
        f"{snapshot_dir}; check `journalctl -u jen`. If `systemctl is-active jen` says active, "
        f"the PROBE is what's failing (it used {_local_base_url()}/), not the app — the previous "
        "version is restored and running; fix the probe's view of the ports/SSL and retry."
    )


def main():
    # v5.67.0-beta.5 (Q117) — --check-layout and --write-layout-markers are
    # dispatched BEFORE the LAYOUT_ERROR gate below: they do their own
    # independent validation (install.sh calls them with brand-new
    # candidate paths that have nothing to do with whatever
    # /etc/jen-layout.conf currently says, if anything), so an unrelated
    # existing-file failure must never block them. Neither is the
    # sudoers-gated path — see the module comment above check_layout_cli()
    # for why new argv here is still safe: only install.sh/uninstall.sh,
    # already running as root, ever reach them.
    if sys.argv[1:2] == ["--check-layout"]:
        return check_layout_cli(sys.argv[2:])
    if sys.argv[1:2] == ["--write-layout-markers"]:
        return write_layout_markers_cli(sys.argv[2:])
    # v5.67.0-beta.10 (Q122) — the same standing as the two above: run by hand as root (docs/manual-install.md),
    # does its own validation of the directories it is given, and is not one of the three sudoers-pinned
    # invocations.
    if sys.argv[1:2] == ["--render-unit"]:
        return render_unit_cli(sys.argv[2:])
    # v7.1.0-beta.3 (Q213) — install.sh's own step, as root: `--converge-triggers <app dir>`
    if sys.argv[1:2] == ["--converge-triggers"] and len(sys.argv) == 3:
        state = converge_triggers(sys.argv[2])
        print(state)
        return 0 if state in ("converged", "watching") else 1

    # v7.1.0-beta.3 (Q213) — the two runs a trigger file starts. Its removal is the FIRST thing either does: every
    # `return` below this line would otherwise leave it for the path unit to fire on again (`consume_trigger`).
    removed = None
    if not sys.argv[1:]:
        removed = consume_trigger("update")
    elif sys.argv[1:] == ["--plugins"]:
        removed = consume_trigger("plugins")
    if removed == "failed":
        # (Q235, AT5) the answer was discarded and the run went on with its trigger still there, to be started again the moment it ended. Nothing runs over a
        # trigger that cannot be removed: systemd stops the path unit after a few such starts, and Health says which unit is not watching
        log(
            "ERROR: the trigger file could not be removed — refusing to run. Remove it by hand, then: systemctl restart jen-update.path jen-plugin-install.path"
        )
        return 1

    # v5.67.0 (Q114) — refuses outright, before touching anything, if
    # LAYOUT_FILE was present but failed validation (see load_layout()
    # above): never silently falls back to the module's default constants.
    if LAYOUT_ERROR:
        log(f"ERROR: {LAYOUT_ERROR} — refusing to run.")
        return 1

    # v5.67.0-beta.7 (Q119, item d) — same reasoning as
    # process_plugin_requests()'s own identical gate: LAYOUT_ERROR alone
    # never covered the ancestor-ownership/app-dir-itself checks, so
    # neither privileged entry point ever actually ran the full contract
    # despite docs claiming it did. Redundant with the check inside
    # process_plugin_requests() for the --plugins dispatch below, same as
    # LAYOUT_ERROR already is — cheap, and each function stays correct in
    # isolation.
    _ok, _result = check_layout("update")
    _write_layout_check_cache(_ok, _result)
    if not _ok:
        log(f"ERROR: {_result} — refusing to run.")
        return 1

    # v5.27.0 (Q23) — the other argv this script accepts from a unit the
    # service user can start, and only because that unit's command line is
    # fixed (`jen-plugin-install.service` runs this script with
    # exactly this one flag, nothing attacker-controllable). Anything
    # else — including --check-layout/--write-layout-markers with
    # malformed args (handled above, but a disagreeing invocation would
    # have already returned) — is refused outright rather than silently
    # falling through to the self-update flow.
    if sys.argv[1:] and sys.argv[1:] not in (["--plugins"], ["--converge-triggers"]):
        log(f"ERROR: unrecognized arguments {sys.argv[1:]!r} — refusing.")
        return 2
    # v7.1.0-beta.3 (Q213) — the layout is trusted from here: install the path units of the release that is
    # current and drop the earlier grant (`converge_triggers`; never fatal)
    state = converge_triggers()
    if sys.argv[1:] == ["--converge-triggers"]:
        # `jen.service`'s own ExecStartPre, as root before every start: that step and nothing else. No path is
        # taken from the command line here - the release is the layout's `current`, checked above
        print(state)
        return 0 if state in ("converged", "watching") else 1
    if sys.argv[1:] == ["--plugins"]:
        return process_plugin_requests()

    _prune_old_releases()
    channel = _update_channel()
    log(f"Checking GitHub for the latest release on the {channel} channel…")
    data = pick_release(fetch_json(GITHUB_RELEASES_API), channel)
    if data is None:
        log(f"ERROR: no usable release found for the {channel} channel.")
        return 1
    version = data.get("tag_name", "").lstrip("v")
    if not version:
        log("ERROR: could not determine latest version from GitHub API response.")
        return 1

    # The UI only offers the update button when GitHub is ahead, but this
    # unit re-derives "latest" on its own — a race, or a second click,
    # would otherwise re-download and re-install the version already on
    # disk (and restart jen for nothing).
    installed = _installed_version()
    if installed == version:
        log(f"Already running v{version} — nothing to do.")
        return 0
    if _is_downgrade(installed, version):
        # e.g. a 5.49.0-beta.4 box whose channel was switched to stable while
        # stable is 5.32.0: the UI offers nothing, but this unit re-derives
        # "latest" on its own, so a stale button or a second click would
        # otherwise install the OLDER release. Never downgrade.
        log(f"Installed v{installed} is newer than the {channel} channel's v{version} — not downgrading.")
        return 0

    assets = data.get("assets", [])
    asset_url = ""
    for asset in assets:
        if asset["name"].endswith(".tar.gz") and "jen-v" in asset["name"]:
            asset_url = asset["browser_download_url"]
            break

    if not asset_url or not asset_url.startswith(GITHUB_ASSET_PREFIX):
        log("ERROR: no valid release asset found.")
        return 1

    checksum_asset_url = ""
    for asset in assets:
        if asset["name"].lower() in ("sha256sums", "sha256sums.txt", "checksums.txt"):
            checksum_asset_url = asset["browser_download_url"]
            break

    # ── Fail closed on checksum verification. The old code logged a
    # warning and proceeded unverified in three separate cases (no
    # checksum asset published, checksum asset present but no matching
    # entry, or an exception during verification). This script treats
    # all three as a hard stop.
    if not checksum_asset_url:
        log(f"ERROR: no checksum asset published for v{version} — refusing to install unverified.")
        return 1

    # Same scheme/host validation as asset_url above — this URL also
    # comes from GitHub's own API response, but nothing stops that
    # response from ever containing something other than a genuine
    # github.com download link, so it gets the same explicit check
    # rather than being trusted just because it came from the "assets"
    # list. Caught by bandit (B310: audit url open for permitted
    # schemes) during review — asset_url already had this check,
    # checksum_asset_url had been missed.
    if not checksum_asset_url.startswith(GITHUB_ASSET_PREFIX):
        log("ERROR: checksum asset URL is not a genuine GitHub release download link.")
        return 1

    # v5.26.0 — the checksum file itself must be signed, checked BEFORE
    # the (large) tarball download even starts. Anyone who can forge a
    # release — a compromised PAT, a hijacked Actions run — can publish
    # any SHA256SUMS/tarball pair they like, but can't produce a
    # signature RELEASE_SIGNERS accepts without the private half of a
    # key that has never left GitHub Actions secrets. Fail closed: no
    # signature asset published is refused exactly like no checksum
    # asset published above, never a warn-and-proceed.
    sig_asset_url = ""
    for asset in assets:
        if asset["name"].lower() in ("sha256sums.sig", "sha256sums.txt.sig", "checksums.txt.sig"):
            sig_asset_url = asset["browser_download_url"]
            break

    if not sig_asset_url:
        log(f"ERROR: no release signature published for v{version} — refusing to install unverified.")
        return 1

    if not sig_asset_url.startswith(GITHUB_ASSET_PREFIX):
        log("ERROR: signature asset URL is not a genuine GitHub release download link.")
        return 1

    try:
        checksum_text = fetch_text(checksum_asset_url)
    except Exception as e:
        log(f"ERROR: could not fetch checksum file — refusing to install unverified: {e}")
        return 1

    try:
        sig_bytes = fetch_text(sig_asset_url).encode()
    except Exception as e:
        log(f"ERROR: could not fetch release signature — refusing to install unverified: {e}")
        return 1

    if not verify_release_signature(checksum_text, sig_bytes, RELEASE_SIGNERS):
        log("ERROR: release signature verification failed — refusing to install unverified.")
        return 1

    log("Release signature verified.")

    log("Downloading release…")
    tarball_bytes, actual_hash = fetch_bytes_with_sha256(asset_url)

    tarball_name = asset_url.rsplit("/", 1)[-1]
    if not verify_release_checksum(tarball_name, actual_hash, checksum_text):
        log(f"ERROR: checksum verification failed for {tarball_name} — refusing to install unverified.")
        return 1

    log("Checksum verified.")

    log("Checking the on-disk layout…")
    prev = None
    if os.path.islink(CURRENT_LINK):
        prev = os.path.basename(os.readlink(CURRENT_LINK).rstrip("/"))
    migration_run = prev is None
    if migration_run:
        log("No `current` symlink — this is the migration run from the flat layout.")

    staging = os.path.join(RELEASES_DIR, f"{version}.staging-{int(time.time())}")
    staging_app = os.path.join(staging, "app")
    staging_venv = os.path.join(staging, "venv")
    release_dir = os.path.join(RELEASES_DIR, version)

    tmp_tarball = tempfile.NamedTemporaryFile(suffix=".tar.gz", prefix="jen_update_", delete=False)  # noqa: SIM115
    try:
        tmp_tarball.write(tarball_bytes)
        tmp_tarball.close()

        # ── Build the new release entirely under a staging dir. Nothing
        # the running install depends on — not its files, not its venv —
        # is touched until the switch. That is what makes this atomic.
        _extract_release(tmp_tarball.name, staging_app)
        if not os.path.isdir(os.path.join(staging_app, "jen")):
            log("ERROR: update package format invalid — expected a jen/ package inside the tarball.")
            return 1

        _install_kea_helper_signature(staging_app, assets)

        python_bin = _build_release_venv(staging_venv)
        if not python_bin:
            log(f"ERROR: could not build the release's virtualenv — aborting, {INSTALL_DIR} untouched.")
            return 1

        if not install_python_dependencies(os.path.join(staging_app, "requirements.txt"), python_bin):
            return 1

        # The whole staging tree is root-owned (www-data reads/executes,
        # never writes — a writable app tree or venv is a persistence
        # foothold), then byte-compiled with the interpreter that will run
        # it so the first post-restart request isn't paying compile cost
        # and a syntax error surfaces here, before the switch.
        subprocess.run(["/bin/chown", "-R", "root:root", staging], check=False)
        _compile_targets = [staging_venv]
        _compile_targets += [
            os.path.join(staging_app, d) for d in ("jen", "plugins") if os.path.isdir(os.path.join(staging_app, d))
        ]
        subprocess.run([python_bin, "-m", "compileall", "-q", *_compile_targets], capture_output=True)

        if not validate_staged_release(staging_app, python_bin):
            return 1

        # v5.9.0 — baseline the health probe against the app running NOW.
        # If the probe can't see a known-good Jen it can't be trusted to
        # judge the new one either (the 5.8.2 updater on an SSL box
        # installed a healthy 5.8.4 and rolled it back on that false
        # negative).
        probe_url = f"{_local_base_url()}/"
        if not _probe_once(_local_opener(), probe_url):
            log(
                f"ERROR: the health probe cannot reach the currently-running Jen at {probe_url} "
                "— it would wrongly roll back a good update. Aborting before the switch. "
                f"Check `systemctl status jen`, the [server] ports in {CONFIG_FILE}, and whether "
                f"{SSL_CERT} + {SSL_KEY} match how Jen is actually serving."
            )
            return 1

        # Snapshot the out-of-tree files an update replaces (jen.service,
        # sudoers, this script, jen-update.service). On the migration run
        # also snapshot the flat /opt/jen tree — that run's rollback is
        # "put the flat layout back", the previous release dir doesn't
        # exist yet. In steady state the _ROLLBACK_ITEMS paths don't exist
        # under /opt/jen at all, so only _ext/ gets populated.
        snapshot_dir = os.path.join(INSTALL_DIR, f".rollback-{int(time.time())}")
        log(f"Snapshotting current install → {snapshot_dir}")
        try:
            snapshot_install(snapshot_dir)
        except (OSError, shutil.Error) as e:
            log(f"ERROR: could not snapshot the current install — aborting, {INSTALL_DIR} untouched: {e}")
            shutil.rmtree(snapshot_dir, ignore_errors=True)
            return 1

        # ── From here, ANY failure flips back and restarts the previous
        # version.
        try:
            log("Installing files…")
            if migration_run:
                migrate_user_content(INSTALL_DIR, CONTENT_DIR, staging_app)

            if os.path.isdir(release_dir):
                shutil.rmtree(release_dir)  # a prior failed attempt at this exact version
            os.rename(staging, release_dir)
            staging = None  # renamed — the finally block must not delete it

            install_external_files(os.path.join(release_dir, "app"))
            install_self_update_files(os.path.join(release_dir, "app"))
            # (Q213) the release just installed may ship changed path units
            converge_triggers(os.path.join(release_dir, "app"))

            _switch_current(version)
            subprocess.run(["/usr/bin/systemctl", "daemon-reload"], check=False)
            log(f"Update to v{version} installed. Restarting jen…")
            subprocess.run(["/usr/bin/systemctl", "restart", "jen"], check=False)
            if not service_healthy():
                raise RuntimeError("jen did not come back healthy after the update")
            running = _confirm_running_version(version)
            log(f"Confirmed: the running process reports v{running}.")
        except Exception as e:
            log(f"ERROR: {e} — rolling back.")
            _rollback_release(snapshot_dir, prev, migration_run, version, release_dir)
            return 1

        if migration_run:
            _remove_flat_leftovers()
        log("jen is back up and serving.")
        shutil.rmtree(snapshot_dir, ignore_errors=True)
        _prune_old_releases()
        log("Done.")
        return 0

    finally:
        with contextlib.suppress(OSError):
            os.unlink(tmp_tarball.name)
        if staging and os.path.isdir(staging):
            shutil.rmtree(staging, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())

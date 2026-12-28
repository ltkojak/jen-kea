"""
jen/services/plugins.py
───────────────────────
Plugin framework for Jen.

A plugin is a directory under `<app_dir>/plugins/<plugin-id>/` containing:
  manifest.json   — metadata, version, Jen requirement, nav entries
  plugin.py       — optional: defines register(app) to add Flask blueprints

manifest.json schema
────────────────────
{
  "id":           "network-discovery",       # unique slug, no spaces
  "name":         "Network Discovery",       # display name
  "version":      "1.0.0",                   # semver
  "description":  "Scan subnets for...",
  "author":       "Matthew Thibodeau",
  "requires_jen": "3.6.0",                   # minimum Jen version
  "nav": [                                   # optional nav items to inject
    {
      "section":  "network",                 # which nav section: management|network|database|settings
      "label":    "Discovery",
      "icon":     "🔍",
      "endpoint": "network_discovery.index"  # Flask endpoint name from the plugin blueprint
    }
  ],
  "db_migrations": [                         # optional, v4.4.18+ format
    {
      "version": 1,                          # int, strictly increasing, never reused
      "description": "nd_scan_results table",
      "sql": "CREATE TABLE IF NOT EXISTS nd_scan_results (...)"
    }
  ]
}

Plugin DB tables should be prefixed with the plugin id to avoid collisions.

Plugin migrations (v4.4.18+)
─────────────────────────────
Each entry in db_migrations is tracked individually in
plugin_schema_migrations (plugin_id, version) — applied once, recorded,
and never re-run, the same discipline jen/models/migrations.py has used
for core Jen's own schema since migration 1. Checked on every Jen
startup (load_plugins()) as well as at install/update time, so a
manually-copied plugin or a manifest that gains a new migration in a
later release both catch up automatically. A failing migration stops
that plugin's remaining migrations and is surfaced back to the
install/update caller — it no longer just logs an error and reports
success anyway. MySQL/MariaDB DDL auto-commits and can't be rolled
back, so the tracking table is what prevents re-running an
already-applied migration. Write plain, portable DDL: CREATE TABLE IF
NOT EXISTS works everywhere, and for ALTERs (v5.28.2) the runner
records "duplicate column", "duplicate key name" and "can't DROP —
doesn't exist" as already applied rather than failing, so a plugin
never needs MariaDB-only `ADD COLUMN IF NOT EXISTS` / `DROP INDEX IF
EXISTS` (MySQL 8 has neither) to be safe on a re-run or a fresh
database — see _DDL_ALREADY_IN_EFFECT.
"""

import contextlib
import hashlib
import importlib.util
import json
import logging
import os
import re
import shutil
import subprocess
import sys

import requests

from jen import extensions
from jen.services import runtime

logger = logging.getLogger(__name__)

# In-memory registry of loaded plugin metadata
_loaded_plugins: dict[str, dict] = {}

# v5.69.0-beta.3 (Q172) - plugin_id -> the exception CLASS NAME its register(app) raised (never the text:
# the text is in the log, an exception message can carry a path or a credential). Per-process state, not
# a DB write: a plugin that failed to load failed in THIS process, and the next start tries again and
# either clears it (_load_plugin) or sets it afresh. The Plugins page reads it through
# plugin_load_failed(); only a plugin that is enabled shows it.
_load_failed: dict[str, str] = {}


def plugin_load_failed(plugin_id: str) -> str:
    """The exception class name that stopped this plugin loading in this process, or "" when it loaded
    (or was never tried). Pure read of the per-process marker."""
    return _load_failed.get(plugin_id, "")


# Registry-installed plugins go to extensions.PLUGIN_DIR (CONTENT_DIR); a
# same-id copy there wins over the bundled one. Uninstalling a shipped
# plugin only disables it. Which ids Jen ships is shipped_plugin_ids()
# below, not a literal — see its docstring for why.
_shipped_plugin_ids_cache: dict[str, frozenset[str]] = {}


def shipped_plugin_ids() -> frozenset[str]:
    """The plugin ids Jen ships in its own tree (extensions.PLUGIN_DIR_BUNDLED)
    — derived from the directory itself (v5.58.3, Q88), not the
    hand-maintained `SHIPPED_PLUGIN_IDS` literal it replaces, which
    silently went stale the moment a plugin was bundled without
    updating it: `migrate_legacy_content()` treated the new plugin as
    a rescued pre-5.13 registry install and copied it into the
    writable tree on every startup, so it never stopped shadowing the
    bundled copy no matter how many times an operator reinstalled it.

    Memoised per distinct `extensions.PLUGIN_DIR_BUNDLED` value (not a
    single flat cache): the directory's contents never change during a
    real running process — an upgrade always starts a fresh one — but
    the test suite patches PLUGIN_DIR_BUNDLED to different paths
    within the same process, and a cache that didn't key on the path
    would silently serve a wrong answer to whichever test ran first.

    Deliberately free of Flask/app context — called from
    jen/services/content.py before the app is fully built."""
    base = extensions.PLUGIN_DIR_BUNDLED
    cached = _shipped_plugin_ids_cache.get(base)
    if cached is not None:
        return cached
    ids = set()
    if os.path.isdir(base):
        for name in os.listdir(base):
            if _PLUGIN_ID_RE.match(name) and os.path.isfile(os.path.join(base, name, "manifest.json")):
                ids.add(name)
    result = frozenset(ids)
    _shipped_plugin_ids_cache[base] = result
    return result


# Every function below that turns a plugin_id into a filesystem path must
# validate it against this first — a plugin_id is attacker-influenced input
# (it arrives as a URL path segment) and several of these functions end in
# os.remove()/shutil.rmtree() against os.path.join(PLUGIN_DIR, plugin_id).
# install_plugin()/update_plugin() already had this check at the route
# layer; enable/disable/uninstall didn't (v4.4.4).
#
# v5.28.0 (Q24, A5) — unified with jen-update-root.py's own
# _PLUGIN_ID_RE, which requires the first character to be alnum
# (rejecting a leading '-', which this pattern used to accept on its
# own); www-data and the root-run request processor now agree on
# exactly which ids can ever exist. tests/test_plugin_registry.py
# asserts the two `.pattern` strings stay identical.
_PLUGIN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")


def valid_plugin_id(plugin_id: str) -> bool:
    return bool(plugin_id) and bool(_PLUGIN_ID_RE.match(plugin_id))


# ── Self-heal a stray writable copy of a bundled plugin (v5.58.3, Q88) ────────


def _read_manifest(plugin_dir: str) -> dict:
    """The copy's manifest, or {} when there is none to read: missing, not JSON, or JSON that is not an object (`[]`, `null` - v7.4.1, Q288 MM 5:
    reading one of those used to raise, so the copy could not be removed on the Plugins page)."""
    try:
        with open(os.path.join(plugin_dir, "manifest.json"), encoding="utf-8") as f:
            manifest = json.load(f)
    except (OSError, ValueError):
        return {}
    return manifest if isinstance(manifest, dict) else {}


def _read_manifest_version(plugin_dir: str) -> str | None:
    return _read_manifest(plugin_dir).get("version")


def _plugin_tree_files(root: str) -> dict:
    """{relative/path: sha256} for every file under root, skipping
    __pycache__ (present locally, never in a release tarball or a
    fresh checkout, so comparing it would always report a difference
    that isn't one)."""
    out = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != "__pycache__"]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            try:
                with open(full, "rb") as f:
                    out[rel] = hashlib.sha256(f.read()).hexdigest()
            except OSError:
                out[rel] = ""
    return out


def _plugin_trees_identical(writable: str, bundled: str) -> tuple:
    """(identical: bool, reason: str). The manifest version is checked
    first — cheap, and gives a clearer reason than "N files differ"
    for the common case of a stale copy from an older bundled
    version — then every file's sha256 if the versions do match."""
    wv = _read_manifest_version(writable)
    bv = _read_manifest_version(bundled)
    if wv != bv:
        return False, f"manifest.json version differs (writable={wv!r}, bundled={bv!r})"
    wf = _plugin_tree_files(writable)
    bf = _plugin_tree_files(bundled)
    only_writable = sorted(set(wf) - set(bf))
    if only_writable:
        return False, f"{only_writable[0]} exists only in the writable copy"
    only_bundled = sorted(set(bf) - set(wf))
    if only_bundled:
        return False, f"{only_bundled[0]} exists only in the bundled copy"
    for rel in sorted(wf):
        if wf[rel] != bf[rel]:
            return False, f"{rel} differs"
    return True, ""


def heal_stray_writable_plugin_copies() -> None:
    """A plugin bundled after this box's install (or any 5.58.0-5.58.2
    box, which hit the bug fixed above) can have a stray writable copy
    under extensions.PLUGIN_DIR that migrate_legacy_content() copied
    there by mistake, shadowing the bundled one — Reinstall can never
    fix it, since the next start just copies it back. Removes that
    stray copy automatically when it is genuinely identical to the
    bundled one (manifest version and every file's sha256 both match);
    leaves it — with a warning naming the first difference — when it
    isn't, since an operator may have edited it. The `.enabled` marker
    is untouched either way; never touches PLUGIN_DIR_ROOT (root-owned
    installs) or PLUGIN_DIR_BUNDLED itself (read-only, and one of the
    updater's own rollback items). Called once from create_app(),
    before load_plugins() — same "never crash the factory" discipline
    as migrate_legacy_content(), which this runs alongside."""
    for plugin_id in shipped_plugin_ids():
        writable = os.path.join(extensions.PLUGIN_DIR, plugin_id)
        bundled = os.path.join(extensions.PLUGIN_DIR_BUNDLED, plugin_id)
        if not os.path.isdir(writable):
            continue
        try:
            identical, reason = _plugin_trees_identical(writable, bundled)
        except OSError as e:
            logger.warning(f"could not compare writable and bundled copies of '{plugin_id}': {e}")
            continue
        if identical:
            version = _read_manifest_version(bundled) or "?"
            try:
                shutil.rmtree(writable)
                logger.info(f"removed stray writable copy of '{plugin_id}' (identical to the bundled v{version})")
            except OSError as e:
                logger.warning(f"could not remove stray writable copy of '{plugin_id}': {e}")
        else:
            logger.warning(
                f"'{plugin_id}' has both a bundled and a writable copy that differ ({reason}) — leaving the "
                "writable copy in place; an operator may have edited it"
            )


# ── Two copies of one plugin id (v7.4.0-beta.5, Q286 JX) ───────────────────


def _runnable(manifest: dict) -> bool:
    """Can this Jen run the copy (its `requires_jen` and `plugin_api`)? A manifest whose values cannot be read is not runnable."""
    try:
        return jen_version_meets(manifest.get("requires_jen", "0.0.0")) and plugin_api_ok(manifest)
    except Exception:
        return False


def _supersedes(manifest: dict, incumbent: dict) -> bool:
    """Does the copy with `manifest` replace the one already chosen? A copy this Jen can run beats one it cannot (v7.4.1, Q288 MM 4: a newer
    installed copy left behind by a rollback of Jen hid the bundled copy, and neither ran); between two that are alike in that, the HIGHER version
    wins and, on a tie, the copy looked at later does: the callers look at the bundled tree, then the root-owned one, then the writable one, so an
    installed copy keeps winning a tie and only a NEWER bundled copy takes over from it. An unparsable version sorts lowest
    (jen/version.py::parse_version)."""
    from jen.version import parse_version

    def rank(m):
        return _runnable(m), parse_version(m.get("version"))

    return rank(manifest) >= rank(incumbent)


def _version_is_higher(version, than) -> bool:
    from jen.version import parse_version

    return parse_version(version) > parse_version(than)


# ── Versioning helper ─────────────────────────────────────────────────────────


def _parse_version(v: str) -> tuple:
    """(X, Y, Z) for comparison. v5.32.0 (Q38): delegates to
    jen/version.py::numeric so a prerelease of X.Y.Z (5.32.0-beta.1)
    satisfies a plugin's `requires_jen: 5.32.0`."""
    from jen.version import numeric

    return numeric(v)


def plugin_api_ok(manifest: dict) -> bool:
    """True unless the manifest declares a `plugin_api` newer than this
    Jen's jen.plugin_api.PLUGIN_API_VERSION. Absent or malformed → True
    (pre-5.34.0 plugins declare nothing)."""
    from jen.plugin_api import PLUGIN_API_VERSION

    raw = manifest.get("plugin_api")
    if raw is None:
        return True
    try:
        return int(raw) <= PLUGIN_API_VERSION
    except (TypeError, ValueError):
        return True


#: (v7.3.0-beta.7, Q271, R43) The stores of Kea's data a plugin can read, as its manifest names them in `"kea_stores"`: `"sql"` is Kea's MySQL
#: tables read by the plugin's own statements (`plugin_api.get_kea_db`), `"api"` is "through Jen" (`plugin_api.leases4`, `reservations4`),
#: which answers on every store. A manifest that does not say is a plugin written before this release: `("sql",)`.
#: (v7.3.0-beta.8, Q272) An EMPTY list says "this plugin reads nothing of Kea's leases or reservations": `()`, and no chip anywhere.
KEA_STORES = ("sql", "api")
KEA_STORE_CHIP = "reads Kea's MySQL tables"
KEA_STORE_WHY = (
    "This plugin reads Kea's MySQL tables itself, and this install reads Kea's leases or reservations from Kea. "
    "What the plugin shows of them can be empty or out of date. Update the plugin."
)


def kea_stores_of(manifest: dict) -> tuple:
    """The stores a manifest names, in the order of `KEA_STORES`. An empty list: `()`, the plugin reads none. Absent, not a list, or a
    list that names none of them: `("sql",)`."""
    raw = manifest.get("kea_stores") if isinstance(manifest, dict) else None
    if isinstance(raw, list) and not raw:
        return ()
    named = tuple(store for store in KEA_STORES if isinstance(raw, list) and store in raw)
    return named or ("sql",)


def kea_store_ok(manifest: dict) -> bool:
    """False only when this install reads a half of Kea's data from Kea itself (`kea_store.engine()`) and the plugin does not say it reads
    through Jen. The plugin is still loaded: its pages that do not read Kea's data work as they did. The Plugins page shows a chip and Health
    names it (`health._plugin_stores`)."""
    from jen.services import kea_store

    info = kea_store.engine()
    if info.leases == kea_store.SQL and info.hosts == kea_store.SQL:
        return True
    return "sql" not in kea_stores_of(manifest) or "api" in kea_stores_of(manifest)


def jen_version_meets(required: str) -> bool:
    """Return True if the running Jen version satisfies required minimum."""
    from jen import JEN_VERSION

    return _parse_version(JEN_VERSION) >= _parse_version(required)


# ── Plugin discovery & loading ────────────────────────────────────────────────


def discover_plugins() -> list[dict]:
    """
    Scan the shipped plugin tree (extensions.PLUGIN_DIR_BUNDLED), then the
    root-owned registry-installed tree (extensions.PLUGIN_DIR_ROOT, v5.27.0
    Q23), then the legacy writable one (extensions.PLUGIN_DIR, under
    CONTENT_DIR). A plugin present in more than one is taken from the copy
    with the HIGHER version; on a tie, from the base scanned last (writable,
    then root-owned, then bundled). v7.4.0-beta.5 (Q286 JX): until then the
    last base won whatever its version, so a copy installed from the Plugins
    page before an upgrade kept running over the newer bundled one, and an
    older reader of another plugin's table read it wrongly.

    A copy this Jen cannot run (`requires_jen`, `plugin_api`) never replaces one it can run (v7.4.1, Q288).

    Returns manifest dicts with added 'path' / 'enabled' / 'version_ok' /
    'bundled' / 'root_owned' keys, 'installed_older' (the version of an
    installed copy the bundled one outranks, else ""), 'installed_unrunnable'
    (the version of a NEWER installed copy this Jen cannot run, with what it
    needs in 'installed_needs', else "") and 'installed_unreadable' (True when
    an installed copy of a bundled plugin has no manifest object to read).
    """
    by_id: dict[str, dict] = {}
    bases = (
        (extensions.PLUGIN_DIR_BUNDLED, True, False),
        (extensions.PLUGIN_DIR_ROOT, False, True),
        (extensions.PLUGIN_DIR, False, False),
    )
    for base, bundled, root_owned in bases:
        if not os.path.isdir(base):
            continue
        for name in sorted(os.listdir(base)):
            # v5.28.0 (Q24, A4) — a crash-safe swap in
            # jen-update-root.py::_install_one_plugin can leave a
            # `<id>.old-<ts>` directory sitting next to `<id>` between
            # the swap and the next --plugins run's sweep. Its
            # manifest.json still claims `id: <id>`, and it sorts AFTER
            # the real `<id>` directory — without this, "later wins"
            # would let a leftover shadow the live copy.
            if not valid_plugin_id(name):
                continue
            path = os.path.join(base, name)
            manifest_path = os.path.join(path, "manifest.json")
            if not os.path.isdir(path) or not os.path.isfile(manifest_path):
                continue
            try:
                with open(manifest_path) as f:
                    manifest = json.load(f)
                if not isinstance(manifest, dict):
                    logger.warning(f"Plugin directory '{name}': its manifest.json is not a JSON object: ignored")
                    if name in by_id and by_id[name]["bundled"]:
                        by_id[name]["installed_unreadable"] = True
                    continue
                if manifest.get("id") != name:
                    # a directory is the plugin it is named for: one whose manifest claims another id (a hand-copied tree) would shadow that plugin's own - v5.69.0-beta.5, Q174
                    logger.warning(
                        f"Plugin directory '{name}' declares id {str(manifest.get('id'))[:60]!r}: ignored (the directory name and the manifest id must be the same)"
                    )
                    continue
                current = by_id.get(name)
                if current is not None and not _supersedes(manifest, current):
                    # only the bundled copy is ever scanned first, so an outranked copy that leaves a bundled one in place is an installed one
                    if current["bundled"]:
                        if _version_is_higher(manifest.get("version"), current.get("version")):
                            # not older: outranked because this Jen cannot run it
                            current["installed_unrunnable"] = str(manifest.get("version") or "?")
                            current["installed_needs"] = (
                                f"Jen {manifest.get('requires_jen')}"
                                if not jen_version_meets(manifest.get("requires_jen", "0.0.0"))
                                else f"plugin API v{manifest.get('plugin_api')}"
                            )
                        elif not current["installed_older"] or not _version_is_higher(
                            current["installed_older"], manifest.get("version")
                        ):
                            current["installed_older"] = str(manifest.get("version") or "?")
                    continue
                manifest["installed_older"] = ""
                manifest["installed_unrunnable"] = ""
                manifest["installed_needs"] = ""
                manifest["installed_unreadable"] = False
                manifest["path"] = path
                manifest["bundled"] = bundled
                manifest["root_owned"] = root_owned
                manifest["enabled"] = _is_enabled(manifest["id"])
                manifest["version_ok"] = jen_version_meets(manifest.get("requires_jen", "0.0.0"))
                # v5.34.0 (Q33) — optional `plugin_api: N`; a plugin written
                # against a newer surface than this Jen offers is refused
                # with a chip, not an ImportError at boot.
                manifest["api_ok"] = plugin_api_ok(manifest)
                # v7.3.0-beta.7 (Q271) - a plugin that reads Kea's MySQL tables itself, on an install that reads from Kea: a chip, never a refusal
                manifest["store_ok"] = kea_store_ok(manifest)
                # the Plugins page, the cards and the screenshot job read THESE manifests, not the
                # loaded set _load_plugin sanitized: a registry plugin with a bad icon name would have
                # printed the word on its card (v5.65.8, Q97 j)
                sanitize_nav_icons(manifest)
                by_id[manifest["id"]] = manifest  # a later base replaces only at the same or a higher version
            except Exception as e:
                logger.warning(f"Could not load plugin manifest from {path}: {e}")
    return [by_id[k] for k in sorted(by_id)]


def load_plugins(app) -> None:
    """
    Load all enabled installed plugins into the Flask app.
    Called from create_app() after core blueprints are registered.

    v4.4.18: also runs any pending DB migrations for each plugin on
    every startup, not just at install/update time — mirrors
    jen.models.migrations.run_migrations() being called from
    init_jen_db() on every boot, for the same reason: a plugin that
    was manually copied into place (bypassing the install/update UI
    entirely) still needs its schema caught up, and a plugin whose
    manifest gained a new migration in a later release should apply it
    the next time Jen restarts, not only if someone happens to click
    "Update" again.

    v5.28.1 (Q26, C3-iii) — a migration failure only loads the plugin
    anyway (the v4.4.19 property below) when THIS EXACT VERSION has
    already migrated cleanly once before (`plugin_migrated_ok:<id>`
    matches `plugin["version"]`) — today's failure is then a
    format/unrelated-table quirk, not a broken migration for the code
    that's about to run. A version that has never migrated cleanly, or
    a newer version whose migration just failed for the first time, is
    not loaded at all: running new code against a schema its own
    migration never reached is worse than the plugin vanishing from the
    nav until it's fixed. A clean migration (or nothing pending) always
    (re)stamps `plugin_migrated_ok` and clears `plugin_migration_failed`
    for the version that's about to load — bundled plugins go through
    this too, harmlessly, since they have no failing migrations.
    """
    from jen.models.user import get_global_setting, set_global_setting

    for plugin in discover_plugins():
        if not plugin.get("enabled"):
            continue
        if not plugin.get("version_ok", True):
            logger.warning(
                f"Plugin '{plugin['id']}' requires Jen {plugin.get('requires_jen')} — skipping (version mismatch)"
            )
            continue
        if not plugin.get("api_ok", True):
            logger.warning(
                f"Plugin '{plugin['id']}' needs plugin API v{plugin.get('plugin_api')} — this Jen offers "
                f"v{__import__('jen.plugin_api', fromlist=['PLUGIN_API_VERSION']).PLUGIN_API_VERSION}; skipping"
            )
            continue
        plugin_id = plugin["id"]
        version = plugin.get("version")
        # v5.66.0-beta.5 (Q107) — self-heal BEFORE the normal migration run below: a plugin
        # restored from a pre-Q107 bundle can have migration rows recorded with no table behind
        # them (the migration row said "already applied", so nothing would otherwise re-create
        # it) — repair that first so the normal run just sees a clean, fully-migrated plugin.
        self_heal_missing_tables(plugin)
        mig_ok, mig_msg, mig_count = run_plugin_migrations(plugin)
        if not mig_ok:
            ok_version = get_global_setting(f"plugin_migrated_ok:{plugin_id}")
            if ok_version == version:
                # v4.4.19: log loudly, but load the plugin anyway — this
                # exact version already migrated cleanly once before, so
                # today's failure is a format/unrelated-table quirk, not
                # a broken migration for the code about to run.
                logger.error(
                    f"Plugin '{plugin_id}' has a migration problem (loading anyway — "
                    f"v{version} already migrated cleanly before): {mig_msg}"
                )
            else:
                logger.error(
                    f"Plugin '{plugin_id}' v{version} migration failed and was never "
                    f"confirmed clean at this version — not loading: {mig_msg}"
                )
                set_global_setting(f"plugin_migration_failed:{plugin_id}", mig_msg)
                continue
        else:
            set_global_setting(f"plugin_migrated_ok:{plugin_id}", version)
            set_global_setting(f"plugin_migration_failed:{plugin_id}", "")
        _load_plugin(app, plugin)


def sanitize_nav_icons(manifest: dict) -> None:
    """v5.65.3 (Q92) - validate every `nav[].icon` against the icon sprite at load: a sprite-shaped
    name that the sprite lacks is logged and replaced by `puzzle`, so a manifest naming a missing icon
    can never put the word into the navigation. (An emoji is left as the text it always was.)"""
    from jen.services.icons import checked_nav_icon

    for item in manifest.get("nav", []) or []:
        if isinstance(item, dict) and "icon" in item:
            item["icon"] = checked_nav_icon(item["icon"], f"plugin {manifest.get('id', '?')}")


def _run_register_blueprints_last(app, register) -> None:
    """v5.69.0-beta.3 (Q172) - run `register(app)` with `app.register_blueprint` swapped for a recorder, and
    register what it recorded ONLY if `register` returned normally.

    Every bundled plugin calls `app.register_blueprint(bp)` as its FIRST statement and then registers its
    periodic jobs, alert types and providers, any of which can raise (the Q89 bug: a periodic job below the
    floor). The blueprint was already on the app by then, so a plugin whose register() raised was half
    loaded - its pages answered, its job and nav did not. Doing the deferral here, once, is the same
    guarantee as moving the call to the end of each plugin's register() without editing and re-releasing
    all of them; a third-party plugin gets it too.

    The calls are replayed unchanged (`url_prefix`, `name`, ... pass through as keywords), in the order
    the plugin made them, against the ORIGINAL bound method captured before the swap. The swap is undone
    in a `finally`: a raise leaves the app exactly as it was. If a replayed registration itself raises
    (a blueprint name already taken), the ones before it stay - Flask cannot unregister a blueprint."""
    recorded: list[tuple] = []
    original = app.register_blueprint
    # A real Flask app has register_blueprint on its class: remove the instance override afterward so the
    # app is bit-for-bit what it was. Anything else (a test double) gets the original put back.
    own = "register_blueprint" in getattr(app, "__dict__", {})
    on_class = hasattr(type(app), "register_blueprint")

    def _record(blueprint, **options):
        recorded.append((blueprint, options))

    app.register_blueprint = _record
    try:
        register(app)
    finally:
        if on_class and not own:
            del app.register_blueprint
        else:
            app.register_blueprint = original
    for blueprint, options in recorded:
        original(blueprint, **options)


def _load_plugin(app, manifest: dict) -> bool:
    """
    Load a single plugin: run its plugin.py register(app) if present.
    Returns True on success.

    v5.69.0-beta.3 (Q172) - the plugin's blueprints are registered only after its register(app) returned
    (_run_register_blueprints_last). A raise registers NO route from that plugin, drops any periodic job it
    had already registered, is logged ("Failed to load plugin", with the text), and is marked for the
    Plugins page by exception class name only (plugin_load_failed).
    """
    plugin_id = manifest["id"]
    path = manifest["path"]
    plugin_py = os.path.join(path, "plugin.py")
    sanitize_nav_icons(manifest)

    try:
        if os.path.isfile(plugin_py):
            spec = importlib.util.spec_from_file_location(f"jen_plugin_{plugin_id}", plugin_py)
            module = importlib.util.module_from_spec(spec)
            sys.modules[f"jen_plugin_{plugin_id}"] = module
            spec.loader.exec_module(module)
            if hasattr(module, "register"):
                _run_register_blueprints_last(app, module.register)
                logger.info(f"Plugin '{plugin_id}' registered successfully")
            else:
                logger.warning(f"Plugin '{plugin_id}' has plugin.py but no register() function")

        # Template folder is registered by the blueprint's template_folder param
        # No need to manually append to searchpath

        _loaded_plugins[plugin_id] = manifest
        _load_failed.pop(plugin_id, None)
        return True

    except Exception as e:
        logger.error(f"Failed to load plugin '{plugin_id}': {e}")
        _load_failed[plugin_id] = type(e).__name__
        _loaded_plugins.pop(plugin_id, None)
        # a job registered before the raise would keep running for a plugin that did not load
        try:
            from jen.services.background import unregister_periodic

            unregister_periodic(plugin_id)
        except Exception as cleanup_error:
            logger.warning(
                f"Could not drop the periodic jobs of the plugin '{plugin_id}' that failed to load: {cleanup_error}"
            )
        return False


# ── Enable / disable ──────────────────────────────────────────────────────────


def _enabled_file(plugin_id: str) -> str:
    # v5.13.0 — the marker lives in CONTENT_DIR/plugins-enabled/<id>, not
    # inside the plugin dir (which for a shipped plugin is read-only).
    return os.path.join(extensions.CONTENT_PLUGINS_ENABLED_DIR, plugin_id)


def _plugin_dir(plugin_id: str) -> str | None:
    """The on-disk directory of the copy of a plugin that runs, else None.

    v5.28.0 (Q24, A7) — PLUGIN_DIR_ROOT was missing here entirely, which
    made enable_plugin()/disable_plugin() silent no-ops for a
    root-owned plugin (installed via v5.27.0's root path): the enable
    marker was never written because this always returned None for it.
    The choice is discover_plugins()'s own (Q286 JX: the higher version,
    a tie to the installed copy), so the tables `_manifest_for_owned_tables`
    derives are the running code's. A directory with no readable manifest
    counts only when no copy has one."""
    found, chosen, chosen_manifest = None, None, None
    for base in (extensions.PLUGIN_DIR_BUNDLED, extensions.PLUGIN_DIR_ROOT, extensions.PLUGIN_DIR):
        path = os.path.join(base, plugin_id)
        if not os.path.isdir(path):
            continue
        found = path
        try:
            with open(os.path.join(path, "manifest.json"), encoding="utf-8") as f:
                manifest = json.load(f)
            if manifest.get("id") != plugin_id:
                continue
        except (OSError, ValueError, AttributeError):
            continue
        if chosen is None or _supersedes(manifest, chosen_manifest):
            chosen, chosen_manifest = path, manifest
    return chosen or found


def _outranked_by_bundled(plugin_id: str, installed: dict) -> str:
    """The bundled copy's version when it is the one that runs over an installed copy with the manifest `installed` ({} for one that cannot be
    read), else ""."""
    if plugin_id not in shipped_plugin_ids():
        return ""
    bundled = _read_manifest(os.path.join(extensions.PLUGIN_DIR_BUNDLED, plugin_id))
    if not bundled.get("version") or _supersedes(installed, bundled):
        return ""
    return str(bundled["version"])


def _is_enabled(plugin_id: str) -> bool:
    return os.path.isfile(_enabled_file(plugin_id))


def enable_plugin(plugin_id: str) -> None:
    if not valid_plugin_id(plugin_id):
        logger.warning(f"enable_plugin: rejected invalid plugin_id {plugin_id!r}")
        return
    if _plugin_dir(plugin_id):
        os.makedirs(extensions.CONTENT_PLUGINS_ENABLED_DIR, exist_ok=True)
        with open(_enabled_file(plugin_id), "w"):
            pass


def disable_plugin(plugin_id: str) -> None:
    if not valid_plugin_id(plugin_id):
        logger.warning(f"disable_plugin: rejected invalid plugin_id {plugin_id!r}")
        return
    ef = _enabled_file(plugin_id)
    if os.path.isfile(ef):
        os.remove(ef)


# ── Install / uninstall ───────────────────────────────────────────────────────


def _safe_extract(zf, dest_dir: str) -> None:
    """Extract a ZipFile to dest_dir, refusing any member whose resolved
    path would land outside dest_dir (a.k.a. "Zip Slip") — an entry named
    e.g. "../../../etc/cron.d/evil" or an absolute path would otherwise
    let a malicious plugin archive write files anywhere www-data can
    reach, not just into the plugin's own directory."""
    dest_dir_real = os.path.realpath(dest_dir)
    os.makedirs(dest_dir_real, exist_ok=True)
    for member in zf.infolist():
        member_path = os.path.realpath(os.path.join(dest_dir_real, member.filename))
        if member_path != dest_dir_real and not member_path.startswith(dest_dir_real + os.sep):
            raise ValueError(f"Unsafe path in plugin archive: {member.filename!r}")
    zf.extractall(dest_dir_real)


# ── Root-owned installs (v5.27.0, Q23) ──────────────────────────────────────
# install_plugin()/uninstall_plugin() below become REQUESTERS on a real
# systemd host: they write an empty marker and trigger
# jen-plugin-install.service, which runs jen-update-root.py --plugins as
# root and re-derives everything from the registry itself — the same
# request/execute split the self-updater already uses, for the same
# reason (a compromised www-data must never be able to extract arbitrary
# code into a directory Jen imports from). Docker and dev checkouts have
# no systemd unit to trigger and keep the pre-5.27.0 in-process path.


def is_systemd_host() -> bool:
    """v5.67.0-beta.6 (Q118) — a one-line wrapper kept for the plugin
    API's own naming; the real answer lives in
    jen.services.runtime.deployment(), which replaced the JEN_ROOT-based
    heuristic this function used to BE (broken the moment a relocated —
    or even default — systemd install also started setting JEN_ROOT, in
    the rendered unit's own Environment= line — see runtime.py's
    docstring). On a systemd host, install/uninstall become
    root-privileged requests; everywhere else — Docker, a dev/CI
    checkout — they still run in-process, unchanged."""
    return runtime.deployment() == "systemd"


def _request_marker_path(plugin_id: str, action: str) -> str:
    return os.path.join(extensions.CONTENT_PLUGIN_REQUESTS_DIR, f"{plugin_id}.{action}")


def _write_plugin_request(plugin_id: str, action: str) -> None:
    """action in {"install", "remove", "deps"}. An empty marker file — the
    root-run request processor re-derives everything else from the
    registry itself; nothing here is trusted beyond the plugin_id
    (already validated by the caller) and which of the two actions was
    requested."""
    os.makedirs(extensions.CONTENT_PLUGIN_REQUESTS_DIR, exist_ok=True)
    with open(_request_marker_path(plugin_id, action), "w"):
        pass


def request_is_pending(plugin_id: str, action: str) -> bool:
    """True while `<plugin_id>.<action>` marker still exists — i.e. the
    root side hasn't picked it up (or finished it) yet. v5.28.0 (Q24,
    A9) — the route layer uses this, not response message text, to
    decide whether an install/uninstall was deferred to the root
    process or handled in-process."""
    return os.path.isfile(_request_marker_path(plugin_id, action))


def _start_plugin_install_unit() -> bool:
    """A fixed, zero-parameter request (a trigger file since v7.1.0-beta.3, Q213; the earlier
    sudo command while the path unit is not installed). --no-block matters there for the same reason it matters
    for jen-update.service: this call must not block waiting on a unit
    whose own work has nothing to do with restarting THIS process, and
    blocking here would tie up a request-handling thread/worker for no
    reason.

    v5.28.0 (Q24, A8) — returns whether the trigger actually succeeded.
    It used to be called for its side effect only, so a sudoers
    misconfiguration or a missing unit file left the caller reporting
    "Install requested" for a request that would never be picked up."""
    # v7.1.0-beta.3 (Q213): a trigger file `jen-plugin-install.path` watches (`jen/services/privileged.py`); the
    # markers and the results stay where they were, in the plugin request directory
    from jen.services import privileged

    started, why = privileged.request("plugins")
    if not started:
        logger.error(f"Failed to trigger jen-plugin-install.service: {why}")
    return started


def _parse_systemctl_show(text: str) -> dict:
    """`systemctl show -p A -p B` prints `Key=Value` lines. Pure.
    Duplicated from jen/routes/settings/updates.py's identical helper
    rather than imported — a route module importing from another route
    module the wrong direction would be worse than six lines twice."""
    props = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            props[k.strip()] = v.strip()
    return props


def plugin_install_unit_status() -> dict:
    """Read-only `systemctl show` query — no sudo needed (rule 8 only
    applies to a command that CHANGES something), same as
    settings/updates.py::update_status()'s identical query against
    jen-update.service."""
    try:
        result = subprocess.run(
            ["/usr/bin/systemctl", "show", "jen-plugin-install.service", "-p", "ActiveState", "-p", "SubState"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        props = _parse_systemctl_show(result.stdout)
    except Exception as e:
        logger.error(f"plugin_install_unit_status: could not query jen-plugin-install.service: {e}")
        props = {}
    return {"active_state": props.get("ActiveState", "unknown"), "sub_state": props.get("SubState", "")}


_RESULT_RE = re.compile(r"^(?P<id>[a-z0-9][a-z0-9-]{0,63})\.(?P<action>install|remove|deps)\.result$")

# ── OS-package dependencies (v5.30.0, Q30, A1) ──────────────────────────────
# A manifest may declare `"os_packages": ["nmap"]` — Debian/Ubuntu package
# names whose binary the plugin shells out to. Jen only
# ever REPORTS what's missing (shutil.which) and, on a systemd host, asks
# the root-run request processor to install them; that script re-derives
# the list from the registry and applies its own allowlist. Nothing here
# runs apt.

_PKG_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9.+-]{0,63}$")

# v5.69.0-beta.3 (Q172) - a package is NOT always named like its binary: `iputils-ping` ships `ping` and `snmp`
# ships `snmpbulkwalk`, so `shutil.which("<package>")` reported both missing forever and the page offered to
# install what was installed. One entry per package in the root service's allowlist
# (`_DEPS_ALLOWED_PACKAGES` in jen-update-root.py); tests/test_plugin_registry.py::TestOsPackageBinaryMap holds
# every bundled manifest's `os_packages` to this map AND to that allowlist, so a plugin cannot declare a package
# Jen cannot check. A package with no entry is looked up under its own name; one is present when ANY of its
# binaries is on PATH.
OS_PACKAGE_BINARIES: dict[str, tuple[str, ...]] = {
    "iputils-ping": ("ping",),
    "snmp": ("snmpbulkwalk",),
    "nmap": ("nmap",),
}


def os_packages_of(manifest: dict) -> list[str]:
    """The manifest's valid `os_packages` names, in order (anything that
    isn't a well-formed Debian package name is ignored, never raised on —
    a manifest is data)."""
    raw = manifest.get("os_packages") if isinstance(manifest, dict) else None
    if not isinstance(raw, list):
        return []
    return [p for p in raw if isinstance(p, str) and _PKG_NAME_RE.match(p)]


def missing_os_packages(manifest: dict) -> list[str]:
    """The declared packages none of whose binaries is on this host's PATH
    (OS_PACKAGE_BINARIES says which binaries a package provides; a package
    not in the map is looked up under its own name)."""
    return [p for p in os_packages_of(manifest) if not any(shutil.which(b) for b in OS_PACKAGE_BINARIES.get(p, (p,)))]


def request_plugin_deps(plugin_id: str) -> tuple[bool, str]:
    """Ask the root-run plugin service to install a plugin's `os_packages`.
    Same request/execute split as install: an empty `<id>.deps` marker
    plus the fixed unit trigger; the root side does everything else from
    the registry. Only meaningful on a systemd host — anywhere else the
    operator installs the package themselves."""
    if not valid_plugin_id(plugin_id):
        return False, "Invalid plugin ID."
    if not is_systemd_host():
        return False, "This Jen isn't running under systemd — install the package on the Jen host yourself."
    _write_plugin_request(plugin_id, "deps")
    if not _start_plugin_install_unit():
        with contextlib.suppress(OSError):
            os.remove(_request_marker_path(plugin_id, "deps"))
        return False, (
            "Could not start the plugin install service — run `sudo ./install.sh` to repair "
            "jen-plugin-install.path and jen-plugin-install.service, then try again."
        )
    return True, "Package install requested — the plugin service is installing it; this page will update."


def record_plugin_row(info: dict) -> None:
    """Upsert this plugin into Jen's own `plugins` bookkeeping table —
    write-only bookkeeping the app never reads back from (moved here
    from jen/routes/plugins.py, v5.28.0 Q24 A9, so both the in-process
    path and consume_plugin_results() below share one implementation).
    `info` needs id/name/version/description/author/requires_jen — a
    registry entry and a plugin manifest dict both have all of them."""
    from jen.models import db as _db

    try:
        with _db.jen_db() as db, db.cursor() as cur:
            cur.execute(
                """
                INSERT INTO plugins (id, name, version, description, author, requires_jen, enabled)
                VALUES (%s, %s, %s, %s, %s, %s, 1)
                ON DUPLICATE KEY UPDATE
                    name=VALUES(name), version=VALUES(version),
                    description=VALUES(description), enabled=1
            """,
                (
                    info.get("id"),
                    info.get("name"),
                    info.get("version"),
                    info.get("description"),
                    info.get("author"),
                    info.get("requires_jen"),
                ),
            )
            db.commit()
    except Exception as e:
        logger.error(f"Failed to record plugin in DB: {e}")


def remove_plugin_row(plugin_id: str) -> None:
    from jen.models import db as _db

    try:
        with _db.jen_db() as db, db.cursor() as cur:
            cur.execute("DELETE FROM plugins WHERE id=%s", (plugin_id,))
            db.commit()
    except Exception as e:
        logger.error(f"Failed to remove plugin record from DB: {e}")


def _apply_plugin_result(plugin_id: str, action: str, ok: bool, raw_detail: str) -> tuple[str, str, str]:
    """Apply one confirmed root-side outcome to Jen's own state (DB row,
    enable marker, restart_pending) and return (detail, audit_action,
    audit_detail) for the caller to display/record. Only ever called
    once per result, by consume_plugin_results() BEFORE it deletes the
    `.result` file (v5.28.1, Q26, C1) — never re-derives anything from
    a marker, since by this point the marker is long gone. Does NOT
    audit itself: consume_plugin_results() does that only after the
    result file is actually gone, so a crash/exception here can never
    lose the one authoritative record of what happened — the file stays
    in place and the next call retries this same apply.

    v5.28.1 (Q26, C3-ii) — an install's manifest migrations run HERE,
    against the manifest discover_plugins() finds at
    PLUGIN_DIR_ROOT/<id> (Jen has DB access; the root-run request
    processor never did). A failing migration leaves the plugin NOT
    enabled and records `plugin_migration_failed:<id>` for the Plugins
    page to show; a clean one (or nothing pending) clears that key and
    stamps `plugin_migrated_ok:<id>` with the version that just passed,
    the same bookkeeping load_plugins() relies on for its own v4.4.19
    fallback."""
    from jen.models.user import set_global_setting

    if not ok:
        action_name = {
            "install": "PLUGIN_INSTALL_FAILED",
            "remove": "PLUGIN_UNINSTALL_FAILED",
            "deps": "PLUGIN_DEPS_FAILED",
        }.get(action, "PLUGIN_INSTALL_FAILED")
        return raw_detail, action_name, raw_detail

    if action == "deps":
        # v5.30.0 (Q30, A1) — nothing of Jen's own changes: the plugin
        # checks for its binary at call time (shutil.which), so no restart
        # and no DB row either.
        return "OS packages installed", "PLUGIN_DEPS", "root-run OS package install completed"

    if action == "install":
        manifest = next((p for p in discover_plugins() if p["id"] == plugin_id), None)
        if not manifest:
            enable_plugin(plugin_id)
            set_global_setting("restart_pending", "true")
            return "install completed", "PLUGIN_INSTALL", "root-owned install completed v?"

        version = manifest.get("version", "?")
        record_plugin_row(manifest)
        mig_ok, mig_msg, _mig_count = run_plugin_migrations(manifest)
        if not mig_ok:
            set_global_setting(f"plugin_migration_failed:{plugin_id}", mig_msg)
            detail = f"installed v{version}, but its DB migration failed: {mig_msg} — not enabled"
            return detail, "PLUGIN_INSTALL_MIGRATION_FAILED", detail

        set_global_setting(f"plugin_migration_failed:{plugin_id}", "")
        set_global_setting(f"plugin_migrated_ok:{plugin_id}", version)
        enable_plugin(plugin_id)
        set_global_setting("restart_pending", "true")
        if manifest.get("installed_unrunnable"):  # Q288 MM 4: newer than the bundled copy, and this Jen cannot run it
            newer, needs = manifest["installed_unrunnable"], manifest["installed_needs"]
            detail = f"installed v{newer}, but it needs {needs}; the built-in v{version} is the one that runs"
            return detail, "PLUGIN_INSTALL", f"root-owned install completed v{newer}; built-in v{version} runs"
        if manifest.get("installed_older"):  # Q286 JX: what was just installed is older than the bundled copy
            older = manifest["installed_older"]
            detail = f"installed v{older}, but the built-in v{version} is newer and is the one that runs"
            return detail, "PLUGIN_INSTALL", f"root-owned install completed v{older}; built-in v{version} runs"
        return f"installed v{version}", "PLUGIN_INSTALL", f"root-owned install completed v{version}"

    remove_plugin_row(plugin_id)
    if plugin_id in shipped_plugin_ids():
        detail = f"the built-in copy of '{plugin_id}' is active again"
    else:
        disable_plugin(plugin_id)
        if _plugin_dir(plugin_id) is None:
            mark_plugin_uninstalled(plugin_id)  # the code is gone; its tables and data stay (Q128)
        detail = "removed"
    set_global_setting("restart_pending", "true")
    return detail, "PLUGIN_UNINSTALL", detail


def consume_plugin_results() -> list[dict]:
    """Read and apply every root-run `<id>.<action>.result` the request
    processor has written since the last call — the QUEUED -> CONFIRMED
    half of the split v5.27.0 started (v5.28.0, Q24, A9). Safe to call
    repeatedly and from more than one place: plugins_page() calls it on
    every render (so a result that lands after the browser tab was
    closed still gets applied the next time anyone opens the page, not
    only via the poller) and the install-status route calls it too.
    Never raises.

    Returns a list of {"id", "action", "ok", "detail"} — one entry per
    result consumed this call (usually 0 or 1).

    A stale `<id>.result` (the pre-5.28.0 filename, with no action —
    left over from a box that installed a plugin under 5.27.0) is
    deleted on sight without being applied: there is no way to know
    which action it belonged to, and no code writes that filename
    anymore.

    v5.28.1 (Q26, C1) — apply-then-delete-then-audit, not
    delete-then-apply: the old order deleted the `.result` file BEFORE
    calling `_apply_plugin_result`, so a crash or exception in between
    lost the only authoritative record of what the root side actually
    did. Now the file is only removed once `_apply_plugin_result` has
    returned successfully; if it raises, the file is left in place and
    logged at ERROR, so the next call (the next page render, or the
    next poll) retries the same result — safe because
    record_plugin_row/enable_plugin/disable_plugin/set_global_setting
    are all idempotent."""
    from jen.models.user import audit

    results = []
    d = extensions.CONTENT_PLUGIN_REQUESTS_DIR
    if not os.path.isdir(d):
        return results
    for name in sorted(os.listdir(d)):
        if not name.endswith(".result"):
            continue
        path = os.path.join(d, name)
        m = _RESULT_RE.match(name)
        if not m:
            with contextlib.suppress(OSError):
                os.remove(path)
            continue
        plugin_id, action = m.group("id"), m.group("action")
        try:
            with open(path) as f:
                raw_detail = f.read().strip()
        except OSError:
            continue
        ok = raw_detail == "ok"
        try:
            detail, audit_action, audit_detail = _apply_plugin_result(plugin_id, action, ok, raw_detail)
        except Exception as e:
            logger.error(f"Failed to apply plugin result for '{plugin_id}' ({action}): {e} — will retry next time.")
            continue
        with contextlib.suppress(OSError):
            os.remove(path)
        audit(audit_action, plugin_id, audit_detail)
        results.append({"id": plugin_id, "action": action, "ok": ok, "detail": detail})
    return results


#: a plugin package is code and templates: nothing real is near this, and the download is held in memory (v5.69.0-beta.5, Q174)
MAX_PLUGIN_ZIP_BYTES = 50 * 1024 * 1024


class _ZipTooBig(Exception):
    pass


def _read_capped(resp, cap: int) -> bytes:
    """The body of `resp`, refusing - before reading it all - one that declares or turns out to be more than `cap` bytes."""
    try:
        declared = int(resp.headers.get("Content-Length"))
    except (TypeError, ValueError):
        declared = None
    if declared is not None and declared > cap:
        raise _ZipTooBig()
    if isinstance(resp, requests.Response):  # streamed: stop at the cap instead of buffering whatever the server sends
        chunks, total = [], 0
        for chunk in resp.iter_content(65536):
            total += len(chunk)
            if total > cap:
                raise _ZipTooBig()
            chunks.append(chunk)
        return b"".join(chunks)
    body = resp.content  # a test double
    if len(body) > cap:
        raise _ZipTooBig()
    return body


def install_plugin(plugin_id: str, registry_entry: dict) -> tuple[bool, str]:
    """
    Download and install a plugin from its registry entry.
    Returns (success, message).

    v5.3.3 — checksum verification added, mirroring the same principle
    already applied to the self-updater in v5.2.6: HTTPS-only, manifest
    ID matching, and zip-slip-safe extraction were all already present
    here, but nothing verified the downloaded zip's integrity against
    anything published alongside it. A compromised registry.json (or a
    compromised plugin repository) could otherwise serve arbitrary code
    that gets executed as www-data, plus whatever db_migrations the
    manifest declares.

    v5.21.1 — fail-closed on a MISSING checksum too, now matching the
    self-updater exactly. `install_plugin` used to log a warning and
    install anyway when a registry entry had no `sha256`, because
    neither plugin that existed at the time (network-discovery, ipam)
    had one yet, and computing one from what this function just
    downloaded would have been circular — no real security. Every
    registry entry now pins `download_url` to a release tag (not
    `main`) and carries the real `sha256` of that tag's `plugin.zip`,
    computed out-of-band from a verified download — see plugins/README.md
    for the release process. With that in place, a missing checksum is
    no longer a legitimate transition state; it means the registry
    entry is malformed or was tampered with, and install refuses
    outright, the same as a mismatch.

    v5.27.0 (Q23) — on a real systemd host, this no longer does any of
    the above itself. It writes an empty request marker and triggers
    jen-plugin-install.service, which re-derives everything from
    registry.json fresh as root and lands the plugin at
    extensions.PLUGIN_DIR_ROOT instead of the www-data-writable
    extensions.PLUGIN_DIR — closing the one remaining persistence
    foothold for a compromised web process (swap plugin.py, Jen runs it
    on the next restart). `registry_entry` is intentionally NOT passed
    through beyond the id: the root process fetches its own copy of the
    registry, so nothing this route read moments earlier is trusted
    into the privileged path. Docker and dev checkouts (no systemd unit
    to trigger) keep the pre-5.27.0 in-process path below, unchanged.
    """
    import hashlib
    import io
    import shutil
    import time
    import zipfile

    if not valid_plugin_id(plugin_id):
        return False, "Invalid plugin ID."

    # v5.65.10 (Q99 e): refuse a plugin this Jen is too old for BEFORE anything is requested or downloaded.
    # The check used to run only after the zip had been fetched, verified and extracted (and, on a systemd
    # host, only in the root service after a marker and a service start), so a stable box that was offered
    # an update it could not take spent a download and a root run on a refusal.
    required = (registry_entry or {}).get("requires_jen", "0.0.0")
    if not jen_version_meets(required):
        from jen import JEN_VERSION

        return False, (
            f"{(registry_entry or {}).get('name') or plugin_id} needs Jen {required} or later "
            f"(this is {JEN_VERSION}): upgrade Jen first."
        )

    if is_systemd_host():
        _write_plugin_request(plugin_id, "install")
        if not _start_plugin_install_unit():
            with contextlib.suppress(OSError):
                os.remove(_request_marker_path(plugin_id, "install"))
            return False, (
                "Could not start the plugin install service — run `sudo ./install.sh` to repair "
                "jen-plugin-install.path and jen-plugin-install.service, then try again."
            )
        return True, "Install requested — Jen will pick the plugin up within a few seconds."

    download_url = registry_entry.get("download_url", "").rstrip("/")
    if not download_url:
        return False, "No download URL in registry entry."
    if not download_url.startswith("https://"):
        return False, "Refusing to install from a non-HTTPS download URL."

    # Expect a zip archive at download_url/plugin.zip
    zip_url = f"{download_url}/plugin.zip"
    dest = os.path.join(extensions.PLUGIN_DIR, plugin_id)

    try:
        with contextlib.closing(requests.get(zip_url, timeout=30, stream=True)) as resp:
            if resp.status_code != 200:
                return False, f"Download failed: HTTP {resp.status_code}"

            expected_sha256 = registry_entry.get("sha256", "").strip().lower()
            if not expected_sha256:
                return False, "Registry entry has no checksum — refusing to install."
            try:
                zip_body = _read_capped(resp, MAX_PLUGIN_ZIP_BYTES)
            except _ZipTooBig:
                return (
                    False,
                    f"The plugin package is larger than {MAX_PLUGIN_ZIP_BYTES // (1024 * 1024)} MB: refusing to install.",
                )
        actual_sha256 = hashlib.sha256(zip_body).hexdigest()
        if actual_sha256 != expected_sha256:
            logger.error(
                f"Plugin '{plugin_id}' checksum mismatch: expected {expected_sha256}, "
                f"got {actual_sha256} — refusing to install."
            )
            return False, "Plugin package failed checksum verification. Refusing to install."

        os.makedirs(extensions.PLUGIN_DIR, exist_ok=True)

        # Extract to a temp location then move
        tmp_dest = dest + "_tmp"
        if os.path.isdir(tmp_dest):
            shutil.rmtree(tmp_dest)
        with zipfile.ZipFile(io.BytesIO(zip_body)) as zf:
            _safe_extract(zf, tmp_dest)

        # Validate manifest exists in extracted content
        mf = os.path.join(tmp_dest, "manifest.json")
        if not os.path.isfile(mf):
            shutil.rmtree(tmp_dest)
            return False, "Plugin archive missing manifest.json."

        # Validate manifest content
        with open(mf) as f:
            manifest = json.load(f)
        if manifest.get("id") != plugin_id:
            shutil.rmtree(tmp_dest)
            return False, f"Plugin ID mismatch: expected '{plugin_id}', got '{manifest.get('id')}'."

        # Check Jen version requirement
        required = manifest.get("requires_jen", "0.0.0")
        if not jen_version_meets(required):
            shutil.rmtree(tmp_dest)
            from jen import JEN_VERSION

            return False, f"Plugin requires Jen {required} (running {JEN_VERSION})."

        # v5.28.1 (Q26, C3-i) — migrations run against the manifest read
        # from tmp_dest BEFORE anything touches the live directory, so a
        # failing migration leaves the existing install (if any)
        # completely untouched instead of swapping in new files and only
        # then discovering the schema doesn't work.
        mig_ok, mig_msg, mig_count = run_plugin_migrations(manifest)
        if not mig_ok:
            shutil.rmtree(tmp_dest)
            return False, f"DB migration failed — nothing was installed: {mig_msg}"

        # v5.28.1 (Q26, C3-i) — crash-safe swap, same shape as the root
        # path's own _install_one_plugin (A4): rename the old copy aside
        # first (never delete-then-create), so a crash between the two
        # os.rename() calls leaves either the old or the new copy fully
        # intact under `dest`, never a half-deleted directory.
        old_dest = None
        if os.path.isdir(dest):
            old_dest = f"{dest}.old-{int(time.time())}"
            os.rename(dest, old_dest)
        os.rename(tmp_dest, dest)
        if old_dest is not None:
            shutil.rmtree(old_dest, ignore_errors=True)

        # Enable by default on fresh install
        enable_plugin(plugin_id)

        logger.info(
            f"Plugin '{plugin_id}' v{manifest.get('version')} installed"
            + (f" ({mig_count} migration(s) applied)" if mig_count else "")
        )
        newer = _outranked_by_bundled(plugin_id, manifest)
        if newer:
            why = (
                f"but this Jen cannot run it; the built-in v{newer} is the one that runs."
                if _version_is_higher(manifest.get("version"), newer)
                else f"but the built-in v{newer} is newer and is the one that runs."
            )
            return True, f"Plugin '{manifest['name']}' v{manifest.get('version')} installed, {why}"
        return True, f"Plugin '{manifest['name']}' v{manifest.get('version')} installed. Restart Jen to activate."

    except Exception as e:
        return False, f"Install failed: {e}"


def uninstall_plugin(plugin_id: str) -> tuple[bool, str]:
    """Remove a registry-installed plugin's directory. A shipped plugin
    (ipam / network-discovery) can't be removed — the tree is read-only
    — so uninstalling one just disables it. DB tables are left alone
    either way (data preservation).

    v5.27.0 (Q23) — a ROOT-owned copy (extensions.PLUGIN_DIR_ROOT) can
    only be removed the same way it was installed: a request, handled
    by jen-plugin-install.service as root. A legacy writable copy
    (extensions.PLUGIN_DIR, under CONTENT_DIR) is still removed
    in-process exactly as before — www-data already owns that directory
    outright, so there's no privilege boundary to cross for it.
    """
    import shutil

    if not valid_plugin_id(plugin_id):
        return False, "Invalid plugin ID."

    root_path = os.path.join(extensions.PLUGIN_DIR_ROOT, plugin_id)
    if os.path.isdir(root_path) and is_systemd_host():
        _write_plugin_request(plugin_id, "remove")
        if not _start_plugin_install_unit():
            with contextlib.suppress(OSError):
                os.remove(_request_marker_path(plugin_id, "remove"))
            return False, (
                "Could not start the plugin install service — run `sudo ./install.sh` to repair "
                "jen-plugin-install.path and jen-plugin-install.service, then try again."
            )
        return True, "Removal requested — Jen will pick this up within a few seconds."

    path = os.path.join(extensions.PLUGIN_DIR, plugin_id)
    if not os.path.isdir(path):
        if plugin_id in shipped_plugin_ids():
            disable_plugin(plugin_id)
            _loaded_plugins.pop(plugin_id, None)
            _load_failed.pop(plugin_id, None)
            return True, f"'{plugin_id}' is a built-in plugin and can't be removed — it has been disabled instead."
        return False, "Plugin not found."
    try:
        # Q286 JX: an installed copy the bundled one outranks was never loaded, so removing it unloads nothing
        installed = _read_manifest(path)
        newer = _outranked_by_bundled(plugin_id, installed)
        shutil.rmtree(path)
        if newer:
            # "older" only when it is: an unreadable one, or a newer one this Jen cannot run, is just "the installed copy"
            older = "older " if installed.get("version") and not _version_is_higher(installed["version"], newer) else ""
            logger.info(f"Removed the {older}installed copy of plugin '{plugin_id}'")
            return True, f"The {older}installed copy of '{plugin_id}' was removed; the built-in v{newer} keeps running."
        _loaded_plugins.pop(plugin_id, None)
        _load_failed.pop(plugin_id, None)
        if _plugin_dir(plugin_id) is None:  # no shipped or root-owned copy left either
            mark_plugin_uninstalled(plugin_id)
        logger.info(f"Plugin '{plugin_id}' uninstalled")
        return True, f"Plugin '{plugin_id}' uninstalled. Restart Jen to fully remove."
    except Exception as e:
        return False, f"Uninstall failed: {e}"


def _plugin_applied_versions(plugin_id: str) -> set:
    """Return the set of already-applied migration versions for a plugin
    (empty if the tracking table doesn't exist yet — the very first
    core migration run creates it, but this stays defensive in case
    plugin loading is ever reachable before that)."""
    from jen.models.db import jen_db

    with jen_db() as db, db.cursor() as cur:
        cur.execute("SHOW TABLES LIKE 'plugin_schema_migrations'")
        if not cur.fetchone():
            return set()
        cur.execute("SELECT version FROM plugin_schema_migrations WHERE plugin_id=%s", (plugin_id,))
        return {r["version"] for r in cur.fetchall()}


# v5.28.2 — MySQL/MariaDB error codes that mean "this DDL's effect is
# already present": duplicate column (ADD COLUMN), duplicate key name
# (ADD INDEX/UNIQUE), can't DROP because it doesn't exist (DROP INDEX/
# COLUMN). Plugin migrations are plain SQL strings, and the only way to
# write an idempotent ALTER was MariaDB's `IF [NOT] EXISTS` — which
# MySQL 8 doesn't have, so a plugin was either MariaDB-only or
# non-idempotent. Treating these three as success (and recording the
# migration as applied) gives plain, portable ALTERs the same safety
# the tracking table already gives CREATE TABLE IF NOT EXISTS: a
# re-run, or a fresh database that never had the index a migration
# drops, is not an error. A genuinely wrong statement still fails —
# syntax errors, unknown tables and columns, type errors are none of
# these codes.
_DDL_ALREADY_IN_EFFECT = {
    1060: "duplicate column name",
    1061: "duplicate key name",
    1091: "can't DROP — column or key doesn't exist",
}


def run_plugin_migrations(manifest: dict) -> tuple[bool, str, int]:
    """
    Apply any pending DB migrations from a plugin's manifest, in version
    order, each recorded in plugin_schema_migrations as it's applied —
    v4.4.18, replacing the old _run_plugin_migrations() which re-ran
    every migration in the manifest on every single install/update with
    no tracking of what had already been applied. Every migration
    currently shipped happens to be CREATE TABLE IF NOT EXISTS, so that
    was harmless in practice — but it meant plugin authors were on their
    own to hand-write idempotent SQL forever, and any single failing
    statement silently aborted every migration after it with nothing
    but a log line, no error surfaced anywhere a user would see it.

    manifest["db_migrations"] is a list of
    {"version": int, "description": str, "sql": str} objects — the
    version field is what actually gets tracked; unlike core Jen's own
    MIGRATIONS list (Python functions), plugin migrations stay plain SQL
    strings from JSON, since that's a much lower bar for a plugin author
    to write than a Python migration function.

    Returns (success, message, applied_count). Stops at the first
    failing migration — later ones in the same manifest are not
    attempted, mirroring core Jen's "a half-migrated schema must never
    serve requests silently" rule.
    """
    plugin_id = manifest["id"]
    raw_migrations = manifest.get("db_migrations", [])
    if not raw_migrations:
        return True, "", 0

    # v4.4.19: normalize the pre-4.4.18 flat-string format instead of
    # hard-rejecting it. Found the hard way — a real installed plugin
    # (from its own separate repo, not the copy bundled in jen-kea)
    # was still on the old format, and rejecting it here meant
    # load_plugins() skipped the plugin entirely: not just its
    # migrations, its whole blueprint and nav entry vanished, even
    # though the plugin's actual data and functionality were fine. A
    # manifest format change on Jen's side should never make an
    # already-working plugin disappear from the UI. Each plain string
    # is treated as an implicit migration numbered by its 1-based
    # position in the list — exactly the order the old unversioned
    # runner already executed them in, just now actually tracked.
    # Mixed manifests (some old-format strings, some new-format dicts)
    # are accepted too, since a plugin author might migrate one entry
    # at a time rather than all at once.
    normalized = []
    for i, m in enumerate(raw_migrations):
        if isinstance(m, str):
            normalized.append({"version": i + 1, "description": "", "sql": m})
        elif isinstance(m, dict) and "version" in m and "sql" in m:
            normalized.append(m)
        else:
            return (
                False,
                (
                    f"Plugin '{plugin_id}' manifest db_migrations entries must be "
                    f'either a raw SQL string or a {{"version": int, "sql": str}} '
                    f"object — got {m!r}"
                ),
                0,
            )
    raw_migrations = normalized

    migrations = sorted(raw_migrations, key=lambda m: m["version"])
    versions = [m["version"] for m in migrations]
    if len(versions) != len(set(versions)):
        return False, f"Plugin '{plugin_id}' manifest has duplicate migration version numbers.", 0
    if any(not isinstance(v, int) for v in versions):
        return False, f"Plugin '{plugin_id}' manifest migration versions must be integers.", 0

    from jen.models.db import jen_db

    with jen_db() as db, db.cursor() as cur:
        cur.execute("""
                CREATE TABLE IF NOT EXISTS plugin_schema_migrations (
                    plugin_id VARCHAR(100) NOT NULL,
                    version INT NOT NULL,
                    description VARCHAR(255) NOT NULL,
                    applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (plugin_id, version)
                )
            """)

    applied = _plugin_applied_versions(plugin_id)
    count = 0
    for m in migrations:
        version = m["version"]
        if version in applied:
            continue
        description = m.get("description", "")
        try:
            with jen_db() as db, db.cursor() as cur:
                cur.execute(m["sql"])
                cur.execute(
                    "INSERT INTO plugin_schema_migrations (plugin_id, version, description) VALUES (%s, %s, %s)",
                    (plugin_id, version, description),
                )
            count += 1
            logger.info(f"Plugin '{plugin_id}' migration {version} applied: {description}")
        except Exception as e:
            code = e.args[0] if e.args and isinstance(e.args[0], int) else None
            if code in _DDL_ALREADY_IN_EFFECT:
                # v5.28.2 — the schema is already in the state this
                # migration produces. Record it and move on; see
                # _DDL_ALREADY_IN_EFFECT for why this is the portable
                # idempotency plugin authors need.
                try:
                    with jen_db() as db, db.cursor() as cur:
                        cur.execute(
                            "INSERT INTO plugin_schema_migrations (plugin_id, version, description) VALUES (%s, %s, %s)",
                            (plugin_id, version, description),
                        )
                    count += 1
                    logger.info(
                        f"Plugin '{plugin_id}' migration {version} already in effect "
                        f"({_DDL_ALREADY_IN_EFFECT[code]}) — recorded as applied: {description}"
                    )
                    continue
                except Exception as e2:
                    e = e2
            msg = f"Plugin '{plugin_id}' migration {version} failed: {e}"
            logger.error(msg)
            return False, msg, count

    record_owned_tables(manifest)
    return True, "", count


# ── Table ownership (v5.66.0-beta.5, Q107) ──────────────────────────────────
#
# jen/services/dbexport.py's JEN_TABLES never listed a single one of the 20
# tables the seven bundled plugins create — every export, backup, recovery
# bundle and restore silently left plugin data out, and worse: a restored
# plugin_schema_migrations row with no table behind it made load_plugins()
# believe a migration had already run and skip creating the table at all.
# owned_tables()/all_owned_tables() answer "what does this plugin own" from
# the plugin's OWN migration DDL — never executed here, only pattern-matched
# — so dbexport can build one table set that actually covers everything.

_TABLE_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_CREATE_TABLE_RE = re.compile(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?`?(\w+)`?", re.IGNORECASE)
_DROP_TABLE_RE = re.compile(r"DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?`?(\w+)`?", re.IGNORECASE)
_RENAME_TABLE_RE = re.compile(r"RENAME\s+TABLE\s+`?(\w+)`?\s+TO\s+`?(\w+)`?", re.IGNORECASE)
# ALTER TABLE a RENAME [TO] b — but "ALTER TABLE a RENAME INDEX/COLUMN/KEY x ..." renames
# something ELSE, not the table; the reserved-word check below tells the two apart.
_ALTER_RENAME_RE = re.compile(r"ALTER\s+TABLE\s+`?(\w+)`?\s+RENAME\s+(?:TO\s+)?`?(\w+)`?", re.IGNORECASE)
_RENAME_TARGET_RESERVED = {"index", "column", "key"}


def _normalize_owned_migrations(raw_migrations):
    """The same pre-4.4.18-flat-string-tolerant normalization run_plugin_migrations() applies,
    kept as its own small copy here (not shared) so a change to the migration RUNNER's error
    handling can never silently change what owned_tables() derives, or vice versa. Malformed
    entries are just skipped — a manifest bad enough to fail this is already going to fail
    run_plugin_migrations() loudly; this function only ever answers "what tables would this
    create", never executes anything."""
    normalized = []
    for i, m in enumerate(raw_migrations or []):
        if isinstance(m, str):
            normalized.append({"version": i + 1, "sql": m})
        elif isinstance(m, dict) and isinstance(m.get("sql"), str) and isinstance(m.get("version"), int):
            normalized.append(m)
    return sorted(normalized, key=lambda m: m["version"])


def _derive_owned_tables(db_migrations) -> list[str]:
    """Every table a plugin's own migration DDL creates, derived by parsing — never executing —
    each statement in version order: CREATE TABLE adds, DROP TABLE removes, and RENAME TABLE
    a TO b / ALTER TABLE a RENAME [TO] b rename in place. Order is first-created order, which is
    all that matters here (a plain list of names, not a dependency order)."""
    owned: list[str] = []
    seen: set[str] = set()

    def _add(name):
        if name not in seen:
            owned.append(name)
            seen.add(name)

    def _remove(name):
        if name in seen:
            owned.remove(name)
            seen.discard(name)

    for m in _normalize_owned_migrations(db_migrations):
        sql = m["sql"]
        cm = _CREATE_TABLE_RE.search(sql)
        if cm:
            _add(cm.group(1))
            continue
        dm = _DROP_TABLE_RE.search(sql)
        if dm:
            _remove(dm.group(1))
            continue
        rm = _RENAME_TABLE_RE.search(sql)
        if rm:
            _remove(rm.group(1))
            _add(rm.group(2))
            continue
        am = _ALTER_RENAME_RE.search(sql)
        if am and am.group(2).lower() not in _RENAME_TARGET_RESERVED:
            _remove(am.group(1))
            _add(am.group(2))
    return owned


def _manifest_for_owned_tables(plugin_id: str) -> dict | None:
    """This plugin's manifest, read fresh from whichever copy _plugin_dir() finds — None when
    its code isn't on this machine at all. Deliberately independent of discover_plugins() (which
    also sanitizes nav icons and checks version/API compatibility, none of which matters for
    "what tables does this plugin's code create")."""
    path = _plugin_dir(plugin_id)
    if path is None:
        return None
    manifest_path = os.path.join(path, "manifest.json")
    if not os.path.isfile(manifest_path):
        return None
    try:
        with open(manifest_path, encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        logger.error(f"owned_tables: could not read manifest.json for plugin '{plugin_id}': {e}")
        return None


def owned_tables(plugin_id: str, manifest: dict | None = None) -> list[str]:
    """Every table `plugin_id` owns: its manifest's optional `backup_tables` override if present
    (no bundled plugin needs one), else derived from its own db_migrations DDL. A candidate
    whose name doesn't match ^[a-z][a-z0-9_]{0,63}$, or that collides with a core Jen table, is
    refused — logged at error, left out of the returned list. Cross-plugin collisions (two
    plugins both claiming the same table) are NOT checked here — that needs every plugin's
    candidates at once to decide who claimed it first; see all_owned_tables()."""
    from jen.services import dbexport as _dbexport

    if manifest is None:
        manifest = _manifest_for_owned_tables(plugin_id)
    if manifest is None:
        return []

    override = manifest.get("backup_tables")
    if isinstance(override, list) and all(isinstance(t, str) for t in override):
        candidates = list(override)
    else:
        candidates = _derive_owned_tables(manifest.get("db_migrations"))

    result = []
    for t in candidates:
        if not _TABLE_NAME_RE.match(t):
            logger.error(f"Plugin '{plugin_id}' claims table {t!r} with an invalid name — refused, left out")
            continue
        if t in _dbexport.JEN_TABLES:
            logger.error(f"Plugin '{plugin_id}' claims core table {t!r} — refused, left out")
            continue
        result.append(t)
    return result


def all_owned_tables() -> dict[str, list[str]]:
    """{plugin_id: [tables]} for every plugin whose code is on this machine right now
    (installed, whether currently enabled or not — its data still needs backing up),
    discovered the same way load_plugins() itself does (discover_plugins(), a real directory
    scan) — NEVER Jen's own `plugins` DB table, which is write-only bookkeeping populated only
    by the registry install flow (record_plugin_row()) and never by plain enable_plugin() —
    the normal, and for a bundled plugin the ONLY, way a plugin actually gets enabled. Querying
    that table here would silently miss every bundled plugin that was enabled the ordinary way
    and never separately "installed" (v5.66.0-beta.5, caught by the system-test scenario this
    Q's restore invariant exists to prove). Processed in sorted plugin_id order so a table two
    plugins both claim is deterministically refused for whichever one sorts SECOND (logged at
    error, left out of that plugin's list; the first claimant keeps it)."""
    installed_ids = sorted(p["id"] for p in discover_plugins())

    claimed: dict[str, str] = {}
    result: dict[str, list[str]] = {}
    for plugin_id in installed_ids:
        manifest = _manifest_for_owned_tables(plugin_id)
        if manifest is None:
            continue
        kept = []
        for t in owned_tables(plugin_id, manifest):
            owner = claimed.get(t)
            if owner is not None and owner != plugin_id:
                logger.error(
                    f"Plugin '{plugin_id}' claims table {t!r}, already claimed by '{owner}' — refused, left out"
                )
                continue
            claimed[t] = plugin_id
            kept.append(t)
        result[plugin_id] = kept
    return result


# ── Persisted ownership (v5.67.0-beta.14, Q128) ─────────────────────────────
#
# owned_tables() above answers from plugin CODE, so it stops answering the moment the code is removed. The
# `plugin_tables` table (migration 29) keeps the answer: the migration runner records what a plugin owns every
# time it runs, an uninstall marks the rows retained, and dbexport.export_tables() includes every recorded table
# that still exists — the uninstalled plugin's data stays in every backup, and a reinstall simply finds its
# tables again (CREATE TABLE IF NOT EXISTS) and flips the rows back.


def record_owned_tables(manifest: dict) -> None:
    """Record every table `manifest`'s plugin owns (derived the Q107 way) as installed and not retained. Called by
    run_plugin_migrations() whenever it completes, so an install, an upgrade, a restore's replay and every start
    keep the record current, and a reinstall reconnects the retained rows. Never raises: a failure to record
    must not fail a migration (it is logged, and the next run records it)."""
    plugin_id = manifest.get("id") or ""
    if not valid_plugin_id(plugin_id):
        return
    try:
        tables = owned_tables(plugin_id, manifest)
        if not tables:
            return
        version = str(manifest.get("version") or "")[:50] or None
        from jen.models.db import jen_db

        with jen_db() as db, db.cursor() as cur:
            for t in tables:
                cur.execute(
                    "INSERT INTO plugin_tables (plugin_id, table_name, first_seen_version, code_installed, retained) "
                    "VALUES (%s, %s, %s, 1, 0) "
                    "ON DUPLICATE KEY UPDATE code_installed = 1, retained = 0",
                    (plugin_id, t, version),
                )
            db.commit()
    except Exception as e:
        logger.error(f"Could not record the tables plugin '{plugin_id}' owns: {e}")


def mark_plugin_uninstalled(plugin_id: str) -> None:
    """The plugin's code is gone but its tables and data are kept: mark every recorded table of it retained.
    Called by both uninstall paths once NO copy of the plugin's code is left anywhere (a shipped copy that takes
    over again is still code). Never raises."""
    if not valid_plugin_id(plugin_id or ""):
        return
    try:
        from jen.models.db import jen_db

        with jen_db() as db, db.cursor() as cur:
            cur.execute("UPDATE plugin_tables SET code_installed = 0, retained = 1 WHERE plugin_id = %s", (plugin_id,))
            db.commit()
    except Exception as e:
        logger.error(f"Could not mark plugin '{plugin_id}' as uninstalled in plugin_tables: {e}")


def _table_exists_now(table: str) -> bool:
    """A standalone existence check through the pooled jen_db() connection — for callers (the
    self-heal check below) that live outside dbexport.py's own raw-connection world."""
    from jen.models.db import jen_db

    with jen_db() as db, db.cursor() as cur:
        cur.execute("SHOW TABLES LIKE %s", (table,))
        return bool(cur.fetchone())


def self_heal_missing_tables(manifest: dict) -> list[str]:
    """A plugin with recorded migrations but a missing owned table is exactly the state a
    pre-5.66.0-beta.5 restore leaves (the migration row said "already applied", so nothing ever
    re-created the table) — this clears its migration rows and re-runs them fresh through the
    normal runner, safe even for ALTERs already applied elsewhere (CREATE TABLE IF NOT EXISTS,
    _DDL_ALREADY_IN_EFFECT). Returns the list of tables that were missing (empty when nothing
    needed healing) so the caller can log/audit/emit only when something actually happened."""
    plugin_id = manifest["id"]
    if not _plugin_applied_versions(plugin_id):
        return []  # never migrated at all - nothing recorded to be inconsistent with
    missing = [t for t in owned_tables(plugin_id, manifest) if not _table_exists_now(t)]
    if not missing:
        return []

    logger.warning(
        f"Plugin '{plugin_id}' has recorded migrations but is missing table(s) {missing} — "
        f"repairing by re-running its migrations (self-heal, v5.66.0-beta.5, Q107)"
    )
    from jen.models.db import jen_db

    with jen_db() as db, db.cursor() as cur:
        cur.execute("DELETE FROM plugin_schema_migrations WHERE plugin_id=%s", (plugin_id,))
        db.commit()
    ok, msg, _count = run_plugin_migrations(manifest)
    if not ok:
        logger.error(f"Plugin '{plugin_id}' self-heal migration re-run failed: {msg}")

    with contextlib.suppress(Exception):
        from jen.services import events as _events

        _events.emit(
            "plugin.schema_repaired",
            detail=f"{plugin_id}: recreated {'table' if len(missing) == 1 else 'tables'} {', '.join(missing)}",
        )
    with contextlib.suppress(Exception):
        from jen.models.user import audit as _audit

        _audit(
            "PLUGIN_SCHEMA_REPAIRED",
            plugin_id,
            f"missing {'table' if len(missing) == 1 else 'tables'} recreated: {', '.join(missing)}",
        )
    return missing


# ── Registry ──────────────────────────────────────────────────────────────────


def fetch_registry(timeout: int = 10) -> tuple[list, str | None]:
    """
    Fetch the plugin registry from GitHub. registry.json is the source
    of truth for every field, including version/description/
    db_migrations.

    v5.3.x — this used to overlay each plugin's version/description/
    db_migrations by live-fetching manifest.json from its own repo's
    `main` branch, to avoid a second, easy-to-forget manual commit
    syncing those fields on every plugin release. v5.21.1 (Q17) removes
    that: every entry's download_url is now pinned to a release TAG
    (not `main`) with a real sha256 of that tag's plugin.zip, so a live
    fetch of `main`'s manifest.json would report a version and
    migration list that may not even match what install_plugin()
    downloads and checksums. registry.json itself is the one thing that
    has to be updated by hand now, in the same commit that pins the tag
    and computes the checksum — see plugins/README.md.
    """
    try:
        resp = requests.get(extensions.PLUGIN_REGISTRY_URL, timeout=timeout)
        if resp.status_code != 200:
            return [], f"Registry fetch failed: HTTP {resp.status_code}"
        entries = resp.json()
        if not isinstance(entries, list):
            return [], "Registry format invalid (expected a JSON array)."
    except requests.Timeout:
        return [], "Registry fetch timed out."
    except Exception as e:
        logger.error(f"Registry fetch error: {e}")
        return [], "Registry fetch failed. Check server logs for details."

    return entries, None


def get_loaded_plugins() -> dict:
    """Return dict of currently loaded plugin manifests keyed by plugin_id."""
    return dict(_loaded_plugins)


def get_nav_items() -> list[dict]:
    """
    Return nav injection items from all loaded plugins.
    Each item: { section, label, icon, endpoint }
    """
    items = []
    for manifest in _loaded_plugins.values():
        for nav in manifest.get("nav", []):
            items.append(nav)
    return items

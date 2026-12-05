"""
jen/routes/database.py
──────────────────────
Database management — export, import, scheduled backup, migration.
Superadmin-only (v4.4.2): a subnet-restricted admin has no business
touching a full-database export/import, since it includes every subnet's
data plus users, password hashes, MFA secrets, and API key records —
none of which "assigned subnets only" scoping can meaningfully apply to.
Menu item hidden for non-superadmin users in base.html.
"""

import contextlib
import gzip
import json
import logging
import os
import queue
import socket
import tempfile
import threading
from datetime import datetime

from flask import (
    Blueprint,
    Response,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    stream_with_context,
    url_for,
)
from flask_login import login_required

from jen import extensions
from jen.models import user as __user
from jen.services import auth as __auth
from jen.services import dbexport
from jen.services import kea_store as __store
from jen.services.access import admin_required as _admin_required
from jen.services.access import recent_auth_required as _recent_auth_required
from jen.services.access import superadmin_required as _superadmin_required
from jen.services.forms import flash_field
from jen.services.reltime import plural as _plural
from jen.services.text import is_whole

logger = logging.getLogger(__name__)
bp = Blueprint("database", __name__)


# ── Admin guard ───────────────────────────────────────────────────────────────


# ── Main page ─────────────────────────────────────────────────────────────────
def _table_groups() -> dict:
    """`dbexport.export_table_groups()` for the page, or {} with a message when the Jen database is away (Q238, AW5: the Export and Recovery tabs were an error
    page then, and the tabs beside them rendered)."""
    try:
        return dbexport.export_table_groups()
    except Exception as e:
        logger.error(f"Databases page: the plugin tables could not be listed: {type(e).__name__}")
        flash("Jen's database is not reachable, so the plugin tables are not listed here.", "warning")
        return {}


def _kea_export_state() -> dict:
    """(Q269, R37) What the Kea export is on this install, for the pages that offer it: `kind` is `tables` (Kea's MySQL tables, today's), `api` (Kea's
    hosts database asked through Kea), `none` (Kea keeps its reservations in its configuration file) or `unknown` (Kea could not be asked); `sentence`
    says why for the last two; `tables` is what the table picker offers (the lease table only where it is read from Kea's database)."""
    tables = dict(dbexport.KEA_EXPORT_TABLES)
    if not __store.supports("lease_table_export")[0]:
        for table in dbexport.KEA_LEASE_TABLES:
            tables.pop(table, None)
    try:
        kind = __store.export_kind()
    except __store.SAID_WHY as e:
        return {"kind": "unknown", "sentence": e.sentence, "tables": tables}
    return {
        "kind": kind,
        "sentence": __store.EXPORT_NONE_SENTENCE if kind == __store.EXPORT_NONE else "",
        "tables": tables,
    }


def _render_database_page(tab: str):
    """The Settings → Databases page body, factored out of database()
    (v5.67.0-beta.5, Q117, item j) so a validation failure elsewhere in
    this module (save_schedule) can re-render the SAME page with its
    error message and a 400 status, landing on the right tab, instead of
    a redirect that can't carry a non-3xx status to the browser."""
    from flask_login import current_user

    if current_user.role != "superadmin":
        tab = "connections"
    backups = dbexport.list_backups() if current_user.role == "superadmin" else []
    schedule = dbexport.get_schedule() if current_user.role == "superadmin" else None
    cfg = extensions.cfg
    conn = {
        "jen_db_host": cfg.get("jen_db", "host", fallback=""),
        "jen_db_user": cfg.get("jen_db", "user", fallback=""),
        "jen_db_name": cfg.get("jen_db", "database", fallback="jen"),
        "kea_db_host": cfg.get("kea_db", "host", fallback=""),
        "kea_db_user": cfg.get("kea_db", "user", fallback=""),
        "kea_db_name": cfg.get("kea_db", "database", fallback="kea"),
    }
    # v5.66.0-beta.5 (Q107) — one group per plugin, only computed for the export tab (the one
    # DB round trip a superadmin viewing another tab shouldn't pay for).
    plugin_table_groups = _table_groups() if tab == "export" and current_user.role == "superadmin" else {}
    # The recovery card's one-time notice: only a superadmin viewing that tab pays for the
    # lookup, and only while it could possibly still be true — write_jen_export() flips
    # plugin_backup_notice_seen the first time any real export actually carries a plugin's
    # tables, which makes every earlier bundle/backup on this install provably stale.
    # export_table_groups() (not plugins.all_owned_tables() directly) so a plugin whose code is
    # merely present but never enabled/migrated — true for every bundled plugin on a fresh
    # install — doesn't trip the notice for data that was never there to lose.
    show_plugin_backup_notice = False
    if tab == "recovery" and current_user.role == "superadmin":
        already_seen = __user.get_global_setting("plugin_backup_notice_seen", "") == "1"
        show_plugin_backup_notice = not already_seen and any(_table_groups().values())
    kea_export = (
        _kea_export_state()
        if current_user.role == "superadmin" and tab in ("export", "backups", "schedule", "import")
        else {"kind": "tables", "sentence": "", "tables": dict(dbexport.KEA_EXPORT_TABLES)}
    )
    return render_template(
        "database.html",
        active_tab=tab,
        kea_export=kea_export,
        identifier_repair=__store.supports("identifier_repair"),
        conn=conn,
        backups=backups,
        schedule=schedule,
        jen_tables=dbexport.JEN_TABLES,
        plugin_table_groups=plugin_table_groups,
        show_plugin_backup_notice=show_plugin_backup_notice,
        kea_tables=kea_export["tables"],
        kea_default_tables=dbexport.KEA_EXPORT_DEFAULT_TABLES,
        jen_db_host=extensions.JEN_DB_HOST,
        jen_db_name=extensions.JEN_DB_NAME,
        kea_db_host=extensions.KEA_DB_HOST,
        kea_db_name=extensions.KEA_DB_NAME,
    )


@bp.route("/settings/databases")
@login_required
@_admin_required
def database():
    return _render_database_page(request.args.get("tab", "connections"))


@bp.route("/database")
@login_required
def database_legacy():
    """Pre-5.9.0 URL — 301 to Settings → Databases, keeping ?tab=."""
    return redirect(url_for("database.database", **request.args.to_dict()), code=301)


@bp.route("/database/migrate")
@login_required
def migrate_legacy():
    return redirect(url_for("database.migrate_page"), code=301)


_OK_MARK = "\u2705"  # the ok/warning glyph dbexport prefixes its per-table result lines with


def _split_mark(line: str) -> tuple[bool, str]:
    """(is_ok, text without the leading status glyph) — the glyph is a service-layer
    convention; the UI shows plain text (icons are the SVG sprite, Q57)."""
    ok = line.startswith(_OK_MARK)
    return ok, line.lstrip(_OK_MARK + "\u26a0" + dbexport.ERR_MARK + "\ufe0f ").strip()


# ── Export ────────────────────────────────────────────────────────────────────
@bp.route("/database/export/jen", methods=["POST"])
@login_required
@_superadmin_required
def export_jen():
    """v5.66.0-beta.4 (Q106) — streams from a tempfile via dbexport.write_jen_export()
    instead of building the whole document (and then a whole second gzip.compress() copy
    of it) in memory first — the same reason the recovery bundle moved onto it."""
    tables = (
        list(dict.fromkeys(request.form.getlist("tables"))) or None
    )  # (Q237, AV5) each name once, for the file and for the audit row
    # (Q234, AR1) the page's form carries `picker`: with it, no box ticked is nothing to export, the Kea card's rule. It used to mean EVERY table, the users and the
    # sessions among them, for the gesture the card beside it refuses. A request without the marker (a script) is answered as before: no `tables` is all of them
    if tables is None and "picker" in request.form:
        flash("Tick at least one Jen table to export.", "error")
        return redirect(url_for("database.database", tab="export"))
    tmp_path = None
    try:
        # (Q213, AS5) and a name the export does not offer is refused, the Kea card's rule: it used to be dropped, and a file with no table in it was written and
        # audited as an export. (Q235, AT9) Inside the `try`: the list of tables is a database read, and with the database away this was a 500 page
        # (Q238, AW7) with or without the page's marker: a script that named a table Jen does not have was sent a document with no table in it, audited as an export
        if tables is not None and not set(tables) <= set(dbexport.export_tables()):
            flash("Not an exportable Jen table.", "error")
            return redirect(url_for("database.database", tab="export"))
        os.makedirs(extensions.CONTENT_TMP_DIR, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(dir=extensions.CONTENT_TMP_DIR, suffix=".jen-export.json.gz")
        os.close(fd)
        dbexport.write_jen_export(tmp_path, tables)
        filename = f"jen-export-{datetime.utcnow().strftime('%Y-%m-%d-%H%M%S')}.json.gz"
        __user.audit("DB_EXPORT", "jen", f"Exported tables: {tables or 'all'}")

        def _stream():
            try:
                with open(tmp_path, "rb") as f:
                    while chunk := f.read(1024 * 1024):
                        yield chunk
            finally:
                with contextlib.suppress(OSError):
                    os.remove(tmp_path)

        return Response(
            stream_with_context(_stream()),
            mimetype="application/gzip",
            headers={"Content-Disposition": f"attachment; filename={filename}", "Cache-Control": "no-store"},
        )
    except Exception as e:
        if tmp_path:
            with contextlib.suppress(OSError):
                os.remove(tmp_path)
        logger.error(f"Jen DB export failed: {e}")
        flash("Export failed. Check server logs for details.", "error")
        return redirect(url_for("database.database", tab="export"))


@bp.route("/database/export/kea", methods=["POST"])
@login_required
@_superadmin_required
def export_kea():
    # (Q269, R37) which export this install writes is the door's answer: Kea's MySQL tables (below, as ever), the `kea-api` export, or none
    try:
        kind = __store.export_kind()
    except __store.SAID_WHY as e:
        flash(e.sentence, "error")
        return redirect(url_for("database.database", tab="export"))
    if kind == __store.EXPORT_NONE:
        flash(__store.EXPORT_NONE_SENTENCE, "info")
        return redirect(url_for("database.database", tab="export"))
    if kind == __store.EXPORT_API:
        return _export_kea_api()
    # v7.1.0-beta.1 (Q233) — the page posts `tables` (one per ticked box), the way the Jen card does. A
    # request that names a `group` (a script, an older page) is answered as it always was.
    if "group" in request.form:
        group, tables = request.form["group"], None
        if group not in dbexport.KEA_EXPORT_GROUPS:
            flash("Invalid export group.", "error")
            return redirect(url_for("database.database", tab="export"))
    else:
        picked = request.form.getlist("tables")
        if not picked:
            flash("Tick at least one Kea table to export.", "error")
            return redirect(url_for("database.database", tab="export"))
        try:
            tables, group = dbexport.kea_export_selection(picked)
        except ValueError:
            flash("Invalid export table.", "error")
            return redirect(url_for("database.database", tab="export"))
    tmp_path = None
    try:
        # v5.67.0-beta.11 (Q123) — streamed from a tempfile through dbexport.write_kea_export(), the way the
        # Jen export is: no whole-table dict, no second in-memory gzip copy of it.
        os.makedirs(extensions.CONTENT_TMP_DIR, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(dir=extensions.CONTENT_TMP_DIR, suffix=".kea-export.json.gz")
        os.close(fd)
        try:
            dbexport.write_kea_export(tmp_path, group, tables)
        except __store.SAID_WHY as e:
            with contextlib.suppress(OSError):
                os.remove(tmp_path)
            flash(e.sentence, "error")
            return redirect(url_for("database.database", tab="export"))
        filename = f"kea-{group}-export-{datetime.utcnow().strftime('%Y-%m-%d-%H%M%S')}.json.gz"
        __user.audit(
            "DB_EXPORT",
            "kea",
            f"Exported group: {group}" if tables is None else f"Exported tables: {', '.join(tables)}",
        )

        def _stream():
            try:
                with open(tmp_path, "rb") as f:
                    while chunk := f.read(1024 * 1024):
                        yield chunk
            finally:
                with contextlib.suppress(OSError):
                    os.remove(tmp_path)

        return Response(
            stream_with_context(_stream()),
            mimetype="application/gzip",
            headers={"Content-Disposition": f"attachment; filename={filename}", "Cache-Control": "no-store"},
        )
    except Exception as e:
        if tmp_path:
            with contextlib.suppress(OSError):
                os.remove(tmp_path)
        logger.error(f"Kea DB export failed: {e}")
        flash("Kea export failed. Check server logs for details.", "error")
        return redirect(url_for("database.database", tab="export"))


def _export_kea_api():
    """(Q269, R37) The download of the `kea-api` export: streamed from a temp file, which is removed when Kea could not be asked in full."""
    tmp_path = None
    try:
        os.makedirs(extensions.CONTENT_TMP_DIR, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(dir=extensions.CONTENT_TMP_DIR, suffix=".kea-export.json.gz")
        os.close(fd)
        dbexport.write_kea_api_export(tmp_path)
        filename = f"kea-api-export-{datetime.utcnow().strftime('%Y-%m-%d-%H%M%S')}.json.gz"
        __user.audit("DB_EXPORT", dbexport.KEA_API_KIND, "Exported the reservations of Kea's hosts database")

        def _stream():
            try:
                with open(tmp_path, "rb") as f:
                    while chunk := f.read(1024 * 1024):
                        yield chunk
            finally:
                with contextlib.suppress(OSError):
                    os.remove(tmp_path)

        return Response(
            stream_with_context(_stream()),
            mimetype="application/gzip",
            headers={"Content-Disposition": f"attachment; filename={filename}", "Cache-Control": "no-store"},
        )
    except __store.SAID_WHY as e:
        if tmp_path:
            with contextlib.suppress(OSError):
                os.remove(tmp_path)
        flash(e.sentence, "error")
        return redirect(url_for("database.database", tab="export"))
    except Exception as e:
        if tmp_path:
            with contextlib.suppress(OSError):
                os.remove(tmp_path)
        logger.error(f"Kea API export failed: {type(e).__name__}")
        flash("Kea export failed. Check server logs for details.", "error")
        return redirect(url_for("database.database", tab="export"))


# ── Recovery bundle (v5.44.0, Q45) ──────────────────────────────────────────
# Everything needed to stand Jen back up on a new machine, encrypted with a
# passphrase (jen/services/recovery.py). Deliberately NOT redacted — unlike
# the support bundle (v5.33.0), this is meant to restore the box, not to
# hand to someone else; the page and the admin guide both say so.
#
# Memory (v5.65.0, Q85): the bundle is written as JENREC2 — chunked AES-GCM —
# straight into the tempfile by `recovery.build_stream()`, and every file under
# the config dir and the content directory is handed over as a PATH, read in small
# pieces while the tar is written. Peak memory is about two 4 MB chunks plus
# the small in-memory members (manifest, config, keys, the database dump), not
# a multiple of the bundle; the size cap is 2 GB (recovery.SIZE_CAP_BYTES) and
# is checked against the file sizes before anything is written. JENREC1 bundles
# (assembled in memory, 200 MB cap) are still READABLE by restore.py.


def _recovery_manifest(db_meta: dict, without_audit_history: bool) -> dict:
    from jen import JEN_VERSION
    from jen.models.migrations import MIGRATIONS
    from jen.services import kea as __kea
    from jen.services import kea_host as __host
    from jen.services.plugins import discover_plugins

    try:
        hostname = socket.gethostname() or "jen"
    except OSError:
        hostname = "jen"

    kea_versions = {}
    for srv in extensions.KEA_SERVERS:
        try:
            r = __kea.kea_command("version-get", server=srv)
            if r.get("result") == 0:
                v = (r.get("arguments") or {}).get("extended", r.get("text", ""))
                kea_versions[srv["name"]] = v.splitlines()[0] if v else ""
        except Exception as e:
            logger.warning(f"recovery bundle: version-get failed for {srv.get('name')}: {e}")

    return {
        "jen_version": JEN_VERSION,
        "channel": extensions.UPDATE_CHANNEL,
        "hostname": hostname,
        "created_at": datetime.utcnow().isoformat() + "Z",
        "schema_version": MIGRATIONS[-1][0] if MIGRATIONS else 0,
        "kea_versions": kea_versions,
        "plugins": [{"id": p.get("id"), "version": p.get("version")} for p in discover_plugins()],
        "helper_versions": __host.helper_status(),
        # v5.66.0-beta.4 (Q106) — jen.tools.restore's pre-restore memory guard reads
        # jen_db_uncompressed_bytes; jen_db_audit_history_included is printed by the restore
        # checklist so an operator who unchecked it isn't surprised the audit trail is empty.
        "jen_db_uncompressed_bytes": db_meta.get("jen_db_uncompressed_bytes"),
        "jen_db_rows": db_meta.get("jen_db_rows"),
        "jen_db_audit_history_included": not without_audit_history,
    }


def _walk_files(root: str, prefix: str, skip: set[str] | None = None) -> dict[str, str]:
    """Every regular file under `root`, as `{f"{prefix}/{relpath}": path}`
    (forward slashes in the archive name — this goes into a tar, not a Windows
    path; the value is the file's path on disk, which `recovery.build_stream`
    reads in small pieces, so nothing is loaded whole here). `skip` is a set of
    already-`os.path.normpath`'d absolute directories pruned from the walk
    entirely (never even descended into). A file that cannot be read is skipped
    with a warning when the bundle is written."""
    out: dict[str, str] = {}
    if not os.path.isdir(root):
        return out
    skip = skip or set()
    for dirpath, dirnames, filenames in os.walk(root):
        if os.path.normpath(dirpath) in skip:
            dirnames[:] = []
            continue
        dirnames[:] = [d for d in dirnames if os.path.normpath(os.path.join(dirpath, d)) not in skip]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            if not os.path.isfile(full):  # a dangling symlink, a socket - nothing to archive
                continue
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            out[f"{prefix}/{rel}"] = full
    return out


def _recovery_members(tmp_dir: str, without_audit_history: bool = False) -> tuple[dict[str, bytes | str], str | None]:
    """Every file the bundle carries, as `{archive path: content}` — `bytes`
    for the small generated members, a filesystem path (str) for files that
    are streamed from disk. Returns (members, db_export_path): the Jen DB
    export is written to a 0600 temp file in `tmp_dir` (v5.66.0-beta.4,
    Q106, so a large audit_log never holds the whole dump in memory) and
    the caller is responsible for removing it once build_stream has read
    it — the same way it already removes its own bundle tempfile."""
    tables = None
    if without_audit_history:
        # v5.66.0-beta.5 (Q107) — export_tables(), not just JEN_TABLES minus audit_log: a
        # plugin's tables are never dropped just because audit history was left out.
        tables = [t for t in dbexport.export_tables() if t != "audit_log"]
    db_fd, db_export_path = tempfile.mkstemp(dir=tmp_dir, suffix=".jen_db.json.gz")
    os.close(db_fd)
    try:
        db_meta = dbexport.write_jen_export(db_export_path, tables=tables)
    except Exception:
        # the caller only learns db_export_path from this function's return value — a failure
        # here (a DB error mid-export, say) means it never sees it and could never clean it up
        with contextlib.suppress(OSError):
            os.remove(db_export_path)
        raise

    members: dict[str, bytes | str] = {
        "manifest.json": json.dumps(_recovery_manifest(db_meta, without_audit_history), indent=2).encode("utf-8"),
        "jen_db.json.gz": db_export_path,
    }

    if os.path.isfile(extensions.CONFIG_FILE):
        with open(extensions.CONFIG_FILE, "rb") as f:
            members["jen.config"] = f.read()

    # Same two-candidate lookup as jen.services.crypto._key_candidates() —
    # not imported directly since this bundle-building code is deliberately
    # standalone from the app's own runtime key cache.
    for candidate in (extensions.MFA_KEY_PATH, os.path.join(extensions.CONTENT_KEYS_DIR, ".mfa_key")):
        if os.path.isfile(candidate):
            with open(candidate, "rb") as f:
                members["mfa_key"] = f.read()
            break

    # secret_key gets the same treatment as mfa_key: an explicit member,
    # restored 0600, never carried as ordinary content.
    for candidate in (
        os.path.join(os.path.dirname(extensions.MFA_KEY_PATH), "secret_key"),
        os.path.join(extensions.CONTENT_KEYS_DIR, ".secret_key"),
    ):
        if os.path.isfile(candidate):
            with open(candidate, "rb") as f:
                members["secret_key"] = f.read()
            break

    members.update(_walk_files(os.path.dirname(extensions.SSL_CERT), "ssl"))
    members.update(_walk_files(os.path.dirname(extensions.SSH_KEY_PATH), "ssh"))

    # content/ — CONTENT_DIR minus the scheduled-backup archives (redundant
    # with the fresh jen_db.json.gz above) and the plugin code trees
    # (re-fetched by id+version from the registry on restore, not frozen).
    excluded = {
        os.path.normpath(p)
        for p in (
            extensions.CONTENT_BACKUP_DIR,
            extensions.CONTENT_PLUGIN_DIR,
            extensions.CONTENT_PLUGIN_REQUESTS_DIR,
            extensions.CONTENT_TMP_DIR,
            extensions.CONTENT_KEYS_DIR,  # fallback secret/MFA keys ride as explicit 0600 members
        )
    }
    members.update(_walk_files(extensions.CONTENT_DIR, "content", skip=excluded))

    from jen.services import config_revisions as __rev

    for srv in extensions.KEA_SERVERS:
        for service in ("dhcp4", "dhcp6", "d2"):
            try:
                row = __rev.latest(srv["id"], service)
            except Exception as e:
                logger.warning(f"recovery bundle: config_revisions.latest({srv['id']}, {service}) failed: {e}")
                continue
            if row and row.get("config"):
                members[f"kea-configs/{srv['name']}-{service}.json"] = row["config"].encode("utf-8")

    return members, db_export_path


# v5.67.0-beta.8 (Q120, item i) — where a refused bundle request goes back to. The setup wizard's recovery
# step posts here too, and a passphrase mismatch used to throw its operator out of the wizard into
# Settings -> Databases. `next` is a fixed choice between the two known pages — never a URL taken from the
# request, so it cannot become an open redirect.
_BUNDLE_RETURN_PAGES = ("setup", "databases")


def _bundle_return_target() -> str:
    nxt = request.form.get("next", "databases")
    if nxt not in _BUNDLE_RETURN_PAGES:
        nxt = "databases"
    if nxt == "setup":
        return url_for("setup.setup_recovery")
    return url_for("database.database", tab="recovery")


@bp.route("/settings/databases/recovery-bundle", methods=["POST"])
@login_required
@_superadmin_required
@_recent_auth_required()
def recovery_bundle():
    """v5.44.0 (Q45) — streams `jen-recovery-<host>-<ts>.tar.enc`. Built in
    a tempfile (not held whole in the response), never left on disk after
    the response is sent."""
    from jen.services import recovery

    passphrase = request.form.get("passphrase", "")
    confirm = request.form.get("passphrase_confirm", "")
    if len(passphrase) < recovery.MIN_PASSPHRASE_LEN:
        flash_field("passphrase", f"Passphrase must be at least {recovery.MIN_PASSPHRASE_LEN} characters.")
        return redirect(_bundle_return_target())
    if passphrase != confirm:
        flash_field("passphrase_confirm", "Passphrases did not match.")
        return redirect(_bundle_return_target())

    hostname = socket.gethostname() or "jen"
    ts = datetime.utcnow().strftime("%Y-%m-%d-%H%M%S")
    filename = f"jen-recovery-{hostname}-{ts}.tar.enc"
    without_audit_history = request.form.get("without_audit_history") == "1"

    tmp_path = None
    db_export_path = None

    def _discard():
        for p in (tmp_path, db_export_path):
            if p:
                with contextlib.suppress(OSError):
                    os.remove(p)

    try:
        os.makedirs(extensions.CONTENT_TMP_DIR, exist_ok=True)
        members, db_export_path = _recovery_members(extensions.CONTENT_TMP_DIR, without_audit_history)
        fd, tmp_path = tempfile.mkstemp(dir=extensions.CONTENT_TMP_DIR, suffix=".tar.enc")
        try:
            with os.fdopen(fd, "wb") as f:
                size = recovery.build_stream(members, passphrase, f)
        finally:
            # the DB export tempfile is throwaway either way — build_stream has already
            # read it (or failed trying), so it's never needed again past this point
            if db_export_path:
                with contextlib.suppress(OSError):
                    os.remove(db_export_path)
    except recovery.BundleTooLarge as e:
        _discard()
        logger.warning(f"recovery bundle too large: {e}")
        flash(
            f"Recovery bundle would be over the {recovery.SIZE_CAP_BYTES // (1024 * 1024)} MB size cap — "
            "check server logs for the exact size.",
            "error",
        )
        return redirect(_bundle_return_target())
    except Exception as e:
        # anything that fails BEFORE streaming starts leaves no file behind
        _discard()
        logger.error(f"recovery bundle build failed: {e}")
        flash("Could not build the recovery bundle — see server logs.", "error")
        return redirect(_bundle_return_target())

    try:
        __user.audit("RECOVERY_BUNDLE_EXPORT", "settings", f"{filename} ({size} bytes, {len(members)} members)")

        def _stream():
            # v5.67.0-beta.5 (Q117, item i) — `sent_fully` only flips True
            # once the whole file has been read and yielded; a client
            # that disconnects mid-stream hits GeneratorExit at the
            # `yield` and skips straight to `finally` without it, so a
            # recorded last_recovery_bundle_at always means a bundle the
            # operator actually finished downloading — not just one
            # Jen finished building.
            sent_fully = False
            try:
                with open(tmp_path, "rb") as f:
                    while chunk := f.read(1024 * 1024):
                        yield chunk
                sent_fully = True
            finally:
                with contextlib.suppress(OSError):
                    os.remove(tmp_path)
                if sent_fully:
                    from jen.models.user import set_global_setting
                    from jen.services.setup_wizard import utc_iso

                    # v5.67.0-beta.7 (Q119, item f) — utc_iso(), not a
                    # bare datetime.utcnow().isoformat(): the latter is
                    # NAIVE, but setup_wizard's own _STARTED_KEY is
                    # timezone-AWARE — comparing the two in
                    # recovery_bundle_status() raised TypeError, not the
                    # ValueError its try/except actually catches.
                    set_global_setting("last_recovery_bundle_at", utc_iso())
                    set_global_setting("last_recovery_bundle_size", str(size))
                    set_global_setting(
                        "last_recovery_bundle_excluded_audit", "true" if without_audit_history else "false"
                    )

        return Response(
            stream_with_context(_stream()),
            mimetype="application/octet-stream",
            headers={
                "Content-Disposition": f"attachment; filename={filename}",
                "Content-Length": str(size),
                "Cache-Control": "no-store",  # a secrets file: never cached by a browser or proxy
            },
        )
    except Exception as e:
        _discard()
        logger.error(f"recovery bundle write failed: {e}")
        flash("Could not build the recovery bundle — see server logs.", "error")
        return redirect(_bundle_return_target())


# ── Backup download / delete ───────────────────────────────────────────────────
@bp.route("/database/backup/download/<path:filename>")
@login_required
@_superadmin_required
def download_backup(filename):
    safe = os.path.basename(filename)
    path = os.path.join(dbexport.BACKUP_DIR, safe)
    if not os.path.isfile(path):
        flash("Backup file not found.", "error")
        return redirect(url_for("database.database", tab="backups"))
    __user.audit("DB_BACKUP_DOWNLOAD", safe, "")
    # v5.66.0-beta.6 (Q108) — send_file streams straight from disk; the old `f.read()` +
    # Response(data, ...) held the whole (possibly very large) backup in the worker's memory
    # for the length of the request. conditional=False: no ETag/If-Range machinery for a
    # file that's about to be deleted or replaced by the next backup anyway.
    resp = send_file(path, mimetype="application/gzip", as_attachment=True, download_name=safe, conditional=False)
    resp.headers["Cache-Control"] = "no-store"
    return resp


@bp.route("/database/backup/delete/<path:filename>", methods=["POST"])
@login_required
@_superadmin_required
def delete_backup(filename):
    safe = os.path.basename(filename)
    path = os.path.join(dbexport.BACKUP_DIR, safe)
    try:
        os.remove(path)
        with contextlib.suppress(OSError):
            os.remove(dbexport._sidecar_path(path))
        __user.audit("DB_BACKUP_DELETE", safe, "")
        flash(f"Backup '{safe}' deleted.", "success")
    except Exception as e:
        logger.error(f"Could not delete backup '{safe}': {e}")
        flash("Could not delete backup. Check server logs for details.", "error")
    return redirect(url_for("database.database", tab="backups"))


@bp.route("/database/backup/details/<path:filename>", methods=["POST"])
@login_required
@_superadmin_required
def backup_details(filename):
    """One-time "Read details" for a backup made before v5.66.0-beta.6 — parses it exactly
    once and writes its `.meta.json` sidecar, so list_backups() never has to open it again."""
    safe = os.path.basename(filename)
    if dbexport.read_legacy_backup_details(safe) is None:
        flash(f"Could not read details for '{safe}'.", "error")
    return redirect(url_for("database.database", tab="backups"))


@bp.route("/database/backup/now", methods=["POST"])
@login_required
@_superadmin_required
def backup_now():
    """Run a manual on-demand backup."""
    include = request.form.getlist("include")
    ts = datetime.utcnow().strftime("%Y-%m-%d-%H%M%S")
    results = []
    if "jen" in include:
        try:
            # v5.66.0-beta.6 (Q108) — publish_backup(): a failure mid-write leaves no final
            # file at all, so a manual backup can never half-exist and list as good either.
            os.makedirs(dbexport.BACKUP_DIR, exist_ok=True)
            path = os.path.join(dbexport.BACKUP_DIR, f"jen-manual-{ts}.json.gz")
            meta = dbexport.publish_backup(path, lambda f: dbexport.write_jen_export(f))
            dbexport._write_meta_sidecar(path, meta)
            results.append((True, f"Jen backup saved: {os.path.basename(path)}"))
            __user.audit("DB_BACKUP_MANUAL", "jen", path)
        except Exception:
            # v5.69.0-beta.2 (Q171): the page gets a fixed sentence; the reason (a path, a driver message) is in the Jen log
            logger.exception("manual Jen backup failed")
            results.append((False, "Jen backup failed - the reason is in the Jen log."))
    if "kea" in include:
        try:
            # v5.67.0-beta.11 (Q123) — the reservations_all group (IPv4 and IPv6), streamed through
            # publish_backup like the Jen half above.
            os.makedirs(dbexport.BACKUP_DIR, exist_ok=True)
            path = os.path.join(dbexport.BACKUP_DIR, f"kea-manual-{ts}.json.gz")
            meta = dbexport.publish_backup(path, dbexport.write_kea_backup)
            dbexport._write_meta_sidecar(path, meta)
            results.append((True, f"{dbexport.kea_backup_label()} backup saved: {os.path.basename(path)}"))
            __user.audit("DB_BACKUP_MANUAL", "kea", path)
        except dbexport.KeaExportNotApplicable as e:
            results.append((None, e.public))
        except __store.SAID_WHY as e:
            results.append((False, f"{dbexport.kea_backup_label()} backup failed - {e.sentence}"))
        except Exception:
            logger.exception("manual Kea backup failed")
            results.append((False, f"{dbexport.kea_backup_label()} backup failed - the reason is in the Jen log."))
    for ok, msg in results:
        flash(msg, "info" if ok is None else ("success" if ok else "error"))
    return redirect(url_for("database.database", tab="backups"))


# ── Import ────────────────────────────────────────────────────────────────────
_IMPORT_READ_CHUNK = 1024 * 1024

#: an inspected import that is never confirmed leaves its spooled upload behind: anything this old is somebody's abandoned one (v5.69.0-beta.5, Q174)
IMPORT_SPOOL_MAX_AGE_S = 3600


def _sweep_import_spool(now=None, max_age_s=IMPORT_SPOOL_MAX_AGE_S) -> int:
    """Delete `jen_import_*.json.gz` spool files older than `max_age_s` from the content tmp dir. Returns how many. Never raises."""
    import time

    removed = 0
    cutoff = (now if now is not None else time.time()) - max_age_s
    try:
        names = os.listdir(extensions.CONTENT_TMP_DIR)
    except OSError:
        return 0
    for name in names:
        if not (name.startswith("jen_import_") and name.endswith(".json.gz")):
            continue
        path = os.path.join(extensions.CONTENT_TMP_DIR, name)
        try:
            if os.path.isfile(path) and not os.path.islink(path) and os.path.getmtime(path) < cutoff:
                os.unlink(path)
                removed += 1
        except OSError:
            continue
    return removed


@bp.route("/database/import/inspect", methods=["POST"])
@login_required
@_superadmin_required
def import_inspect():
    """Spool the upload straight to a temp file (never `f.read()`), refuse above the
    compressed-size cap while still spooling, measure its real uncompressed size by
    streaming it through gzip exactly once (never trusting the gzip ISIZE trailer — it wraps
    at 4 GB and the file is attacker-controlled either way), run the same admission check a
    restore does, and only THEN parse it for the confirmation page. Every refusal here
    happens before a single table is touched (v5.66.0-beta.6, Q108)."""
    import base64
    import contextlib

    f = request.files.get("file")
    if not f:
        flash("No file uploaded.", "error")
        return redirect(url_for("database.database", tab="export"))

    max_mb = extensions.cfg.getint("backups", "max_import_mb", fallback=512) if extensions.cfg else 512
    max_bytes = max_mb * 1024 * 1024

    os.makedirs(extensions.CONTENT_TMP_DIR, exist_ok=True)
    _sweep_import_spool()
    fd, tmp_path = tempfile.mkstemp(dir=extensions.CONTENT_TMP_DIR, prefix="jen_import_", suffix=".json.gz")

    def _abort(message):
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
        flash(message, "error")
        return redirect(url_for("database.database", tab="export"))

    compressed_size = 0
    with os.fdopen(fd, "wb") as out:
        while True:
            chunk = f.stream.read(_IMPORT_READ_CHUNK)
            if not chunk:
                break
            compressed_size += len(chunk)
            if compressed_size > max_bytes:
                out.close()
                return _abort(f"That file is over the {max_mb} MB import cap ([backups] max_import_mb in jen.config).")
            out.write(chunk)

    # v5.67.0-beta.14 (Q128, item d) — a gzip file is recognized by its magic bytes and measured by streaming it
    # through gzip; anything else is plain JSON (the parser has always accepted both) and is its own size. Both
    # go through the same cap above and the same admission check below.
    with open(tmp_path, "rb") as head:
        is_gzip = head.read(2) == dbexport.GZIP_MAGIC
    uncompressed_size = 0
    if is_gzip:
        import zlib

        try:
            with gzip.open(tmp_path, "rb") as gz:
                while True:
                    chunk = gz.read(_IMPORT_READ_CHUNK)
                    if not chunk:
                        break
                    uncompressed_size += len(chunk)
        except (OSError, EOFError, zlib.error):
            return _abort("Cannot read file: not a valid gzip export.")
    else:
        uncompressed_size = compressed_size

    from jen.tools.restore import RESTORE_MEMORY_FACTOR, _mem_available_bytes

    available = _mem_available_bytes()
    if available is not None:
        try:
            dbexport.admission_check(uncompressed_size, 0, available, RESTORE_MEMORY_FACTOR)
        except dbexport.AdmissionRefused as e:
            return _abort(f"Cannot import: {e}")

    with open(tmp_path, "rb") as fh:
        file_bytes = fh.read()
    meta, data, err = dbexport.parse_import_file(file_bytes)
    if err:
        return _abort(f"Cannot read file: {err}")
    # (Q269, R38) the wrong kind of Kea file is refused here, before the confirmation page, with its sentence
    if meta.get("database") == "kea" and dbexport.raw_restore_refusal():
        return _abort(dbexport.raw_restore_refusal())
    if meta.get("database") == dbexport.KEA_API_KIND and __store.engine().hosts == __store.SQL:
        return _abort(dbexport.API_FILE_ON_SQL)

    return render_template(
        "database_import_confirm.html",
        meta=meta,
        data_summary={t: len(v) for t, v in data.items()},
        tmp_path=base64.b64encode(tmp_path.encode()).decode(),
        jen_tables=dbexport.JEN_TABLES,
        kea_groups=dbexport.KEA_EXPORT_GROUPS,
    )


@bp.route("/database/import/confirm", methods=["POST"])
@login_required
@_superadmin_required
def import_confirm():
    import base64

    # (Q237, the independent review's #4 and #5) the two modes are a closed set and are read BEFORE the uploaded file is opened or removed: any value but
    # `replace` used to be a merge, and an unknown Kea mode was the generic failure line after the file was gone. And a token that is not base64 of a path
    # raised out of the route as a 500: it is an import session that is not there, like a path outside the scratch directory
    mode = request.form.get("mode", "replace")
    dup = request.form.get("duplicate_mode", "skip")
    if mode not in ("replace", "merge") or dup not in ("skip", "overwrite"):
        flash("Not a mode this page offers. Nothing was changed.", "error")
        return redirect(url_for("database.database", tab="import"))
    token = request.form.get("tmp_path", "")
    try:
        tmp_path = base64.b64decode(token, validate=True).decode() if len(token) <= 4096 else ""
    except ValueError:  # binascii.Error and UnicodeDecodeError are both ValueError
        tmp_path = ""
    if "\x00" in tmp_path:
        tmp_path = ""
    # Validate the path is within Jen's own scratch directory — prevent path traversal
    real_tmp_dir = os.path.realpath(extensions.CONTENT_TMP_DIR)
    real_tmp_path = os.path.realpath(tmp_path) if tmp_path else ""
    if not tmp_path or not real_tmp_path.startswith(real_tmp_dir + os.sep) or not os.path.isfile(tmp_path):
        flash("Import session expired. Please re-upload.", "error")
        return redirect(url_for("database.database", tab="import"))
    try:
        with open(tmp_path, "rb") as f:
            file_bytes = f.read()
        os.unlink(tmp_path)
    except OSError:
        # (Q238, AW6) the file went between the check above and here - the same confirmation sent twice: the second one is a session that is not there
        flash("Import session expired. Please re-upload.", "error")
        return redirect(url_for("database.database", tab="import"))
    meta, data, parse_err = dbexport.parse_import_file(file_bytes)
    if parse_err or not meta:
        flash("Import session expired. Please re-upload.", "error")
        return redirect(url_for("database.database", tab="import"))
    db = meta.get("database")
    if db == "jen":
        # (Q213, AS2) no box ticked is nothing to restore. It used to mean EVERY table of the file - in replace mode the users among them. (Q235, AT4) With or
        # without the form's `picker` field: the one request that omits it is a confirmation page an earlier release rendered, submitted after the upgrade. And a
        # name the file does not carry is refused: it was dropped later, after a whole snapshot was taken, and the page came back with no message at all
        asked = request.form.getlist("tables")
        if not asked:
            flash("Tick at least one table to restore. Nothing was changed. Upload the file again.", "error")
            return redirect(url_for("database.database", tab="import"))
        if not set(asked) <= set(data):
            flash("Not a table of this file. Nothing was changed. Upload the file again.", "error")
            return redirect(url_for("database.database", tab="import"))

    try:
        if db == "jen":
            # (Q236, AU15) a name sent twice is one table: the importer and the audit row get each name once
            tables = list(dict.fromkeys(request.form.getlist("tables")))
            if mode == "replace":
                # v5.67.0-beta.14 (Q128, item b) — a snapshot first, put back on any failure: the confirmation
                # page's promise is true for this mode. Merge mode has no snapshot and says so on the page.
                results = dbexport.import_jen_guarded(file_bytes, tables)
            else:
                results = dbexport.import_jen(file_bytes, tables, truncate=False)
            scope = f"tables={tables or 'all'} mode={mode}"
        elif db == "kea":
            results = dbexport.import_kea(file_bytes, duplicate_mode=dup)
            scope = f"duplicate_mode={dup}"
        elif db == dbexport.KEA_API_KIND:
            results = dbexport.import_kea_api(file_bytes, duplicate_mode=dup)
            # (Q270, BS26) the audit carries the restore's own counts: one reservation is one command, and a result LINE is not a reservation
            counts = results.counts
            scope = (
                f"duplicate_mode={dup} added={counts['added']} skipped={counts['skipped']} "
                f"failed={counts['failed']} unknown={counts['unknown']}"
            )
        else:
            flash(f"Unknown database type '{db}' in export file.", "error")
            return redirect(url_for("database.database", tab="import"))
        # (Q252, the independent review of 7.2.0-beta.9) ONE status for what the lines say, for both databases. (Q244, BB4) asked only whether a plugin's
        # commit was lost, so a plugin whose migration replay failed, or whose rows were rolled back, was audited DB_IMPORT: the action of an import that
        # worked, over a page with a red line. No line's text goes into the row
        status = dbexport.import_status(results)
        if status == "ok":
            __user.audit("DB_IMPORT", db, scope)
        elif status == "unknown":
            __user.audit(
                "DB_IMPORT_FAILED", db, f"{scope}; a plugin's commit was not confirmed; the outcome is not known"
            )
        else:
            if db == dbexport.KEA_API_KIND:
                __user.audit("DB_IMPORT_FAILED", db, f"{scope}; the rest was imported")
            else:
                failed = sum(1 for r in results if r.startswith(dbexport.ERR_MARK))
                __user.audit(
                    "DB_IMPORT_FAILED", db, f"{scope}; {_plural(failed, 'part')} failed and the rest was imported"
                )
        for r in results:
            ok, msg = _split_mark(r)
            flash(msg, "success" if ok else ("error" if r.startswith(dbexport.ERR_MARK) else "warning"))
    except dbexport.StoreMismatch as e:
        # (Q269, R38) refused before anything was touched: the file is of the other kind of Kea export
        __user.audit("DB_IMPORT_FAILED", db, "refused; nothing was changed")
        flash(f"{e.public} Nothing was changed.", "error")
    except __store.SAID_WHY as e:
        __user.audit("DB_IMPORT_FAILED", db, "Kea could not be asked; nothing was changed")
        flash(f"{e.sentence} Nothing was changed.", "error")
    except dbexport.GuardedImportError as e:
        __user.audit("DB_IMPORT_FAILED", "jen", f"state={e.state}")
        flash(e.public, "error")
    except dbexport.ScopeRefused as e:
        # refused before anything was touched (v5.67.0-beta.14, Q128)
        __user.audit(
            "DB_IMPORT_FAILED", "jen", "refused; nothing was changed"
        )  # (Q238, AW10) every way an import ends leaves a row
        flash(f"{e.public} Nothing was changed.", "error")
    except dbexport.ImportAborted as e:
        # v5.67.0-beta.13 (Q127) — an error that names the table and row (never a value): the whole import was
        # rolled back, and the page says so instead of the generic line
        logger.error(f"Kea import aborted: {e}")
        __user.audit("DB_IMPORT_FAILED", "kea", "rolled back; nothing was changed")
        flash(f"Import aborted and rolled back — {e.public}. Nothing was changed.", "error")
    except dbexport.ImportOutcomeUnknown as e:
        # (Q242) a commit that raised: the server may have applied it. It was logged as rolled back and the page said only "Import failed"
        logger.error(f"DB import: {e}")
        __user.audit("DB_IMPORT_FAILED", db, "the commit was not confirmed; the outcome is not known")
        flash(e.public, "error")
    except dbexport.ImportRolledBack as e:
        # (Q242) failed before its commit and rolled back: the audit row said "the outcome is not known" of the one failure whose outcome is known
        logger.error(f"DB import failed: {e}")
        __user.audit("DB_IMPORT_FAILED", db, "rolled back; nothing was changed")
        flash("Import failed and was rolled back. Nothing was changed. Check server logs for details.", "error")
    except Exception as e:
        logger.error(f"DB import failed: {e}")
        # (Q238, AW9, AW10) the one ending whose outcome is not known - a commit or a rollback that itself failed - is the one that left no record
        __user.audit(
            "DB_IMPORT_FAILED",
            db if db in ("jen", "kea", dbexport.KEA_API_KIND) else "unknown",
            f"{type(e).__name__}; the outcome is not known",
        )
        flash("Import failed. Check server logs for details.", "error")
    return redirect(url_for("database.database", tab="import"))


# ── Reservation identifiers (v5.67.0-beta.11, Q123) ──────────────────────────


# The damage a pre-fix restore/migration already did to Kea's hosts table: GET is the dry run (read-only,
# before/after for every row), POST repairs exactly the rows the operator ticked.
def _identifier_page(results=None):
    from jen.models.db import kea_db
    from jen.services import kea_identifiers as __ident

    found, options, total, error = [], [], 0, None
    # (Q269, R39) the repair is of Kea's MySQL table: where Jen has no account on it the page says so and runs nothing
    available, why = __store.supports("identifier_repair")
    try:
        if not available:
            error = why
            raise __store.StoreUnavailable(why)
        with kea_db() as db:
            total = __ident.count_checked(db)
            found = __ident.find_damaged(db)
            options = __ident.find_option_candidates(db)
    except __store.StoreUnavailable:
        pass  # `error` is the sentence of `supports`
    except Exception as e:
        logger.error(f"Kea identifier check failed: {e}")
        error = "Could not read Kea's database. Check server logs for details."
    # v5.67.0-beta.15 (Q129) — three groups: certain enough to tick, ambiguous (listed, unticked) and proven
    # legitimate by a lease (listed for the record, no checkbox)
    return render_template(
        "database_kea_identifiers.html",
        damaged=[d for d in found if d["confidence"] == "damaged"],
        ambiguous=[d for d in found if d["confidence"] == "ambiguous"],
        legitimate=[d for d in found if d["confidence"] == "legitimate"],
        options=options,
        total=total,
        error=error,
        results=results or [],
    )


@bp.route("/database/kea-identifiers")
@login_required
@_superadmin_required
def kea_identifiers():
    return _identifier_page()


@bp.route("/database/kea-identifiers/repair", methods=["POST"])
@login_required
@_superadmin_required
def kea_identifiers_repair():
    from jen.models.db import kea_db
    from jen.services import kea_identifiers as __ident

    available, why = __store.supports("identifier_repair")
    if not available:
        flash(why, "error")
        return redirect(url_for("database.kea_identifiers"))
    ids = [i for i in request.form.getlist("host_id") if is_whole(i)]
    option_ids = [i for i in request.form.getlist("option_id") if is_whole(i)]
    if not ids and not option_ids:
        flash("Nothing was selected.", "warning")
        return redirect(url_for("database.kea_identifiers"))
    try:
        with kea_db() as db:
            results = __ident.repair(db, ids) if ids else []
            for r in __ident.repair_options(db, option_ids) if option_ids else []:
                results.append({"host_id": f"option {r['option_id']}", "status": r["status"], "detail": r["detail"]})
    except Exception as e:
        logger.error(f"Kea identifier repair failed: {e}")
        flash("Repair failed. Check server logs for details.", "error")
        return redirect(url_for("database.kea_identifiers"))
    fixed = sum(1 for r in results if r["status"] == "repaired")
    # (Q267) a repaired identifier is a new key: the note of each repaired reservation follows it
    from jen.services import reservation_notes as __notes

    __notes.rekey_hosts([r["host_id"] for r in results if r["status"] == "repaired" and isinstance(r["host_id"], int)])
    __user.audit(
        "KEA_IDENTIFIER_REPAIR",
        "kea",
        f"repaired={fixed} skipped={len(results) - fixed} hosts={ids} options={option_ids}",
    )
    flash(f"{_plural(fixed, 'value')} repaired, {len(results) - fixed} left unchanged.", "success")
    return _identifier_page(results)


# ── Schedule ──────────────────────────────────────────────────────────────────
@bp.route("/database/schedule", methods=["POST"])
@login_required
@_superadmin_required
def save_schedule():
    values, errors = dbexport.validate_schedule(request.form)
    if errors:
        for e in errors:
            flash(e, "error")
        return _render_database_page("schedule"), 400
    try:
        dbexport.save_schedule(
            values["enabled"],
            values["frequency"],
            values["hour"],
            values["keep_count"],
            values["include_jen"],
            values["include_kea"],
        )
        flash("Backup schedule saved.", "success")
        __user.audit(
            "DB_SCHEDULE", "backup", f"enabled={values['enabled']} freq={values['frequency']} hour={values['hour']}"
        )
    except Exception as e:
        logger.error(f"Could not save backup schedule: {e}")
        flash("Could not save schedule. Check server logs for details.", "error")
    return redirect(url_for("database.database", tab="schedule"))


# ── Migration — SSE progress ───────────────────────────────────────────────────
@bp.route("/settings/databases/migrate", methods=["GET"])
@login_required
@_superadmin_required
def migrate_page():
    return render_template(
        "database_migrate.html",
        kea_migrate=__store.supports("migrate"),
        jen_db_host=extensions.JEN_DB_HOST,
        jen_db_name=extensions.JEN_DB_NAME,
        kea_db_host=extensions.KEA_DB_HOST,
        kea_db_name=extensions.KEA_DB_NAME,
        jen_tables=dbexport.JEN_TABLES,
        kea_groups=dbexport.KEA_EXPORT_GROUPS,
    )


def _migrate_target_ca():
    """(ca_path, error) — the optional CA bundle for the migration TARGET (v5.67.0-beta.15, Q129). The same path
    check as the Kea API CA: a file that exists on the Jen host. Without it a target that requires TLS refused the
    connection, and one that merely allows TLS got the credentials in clear."""
    ca = request.form.get("ssl_ca", "").strip()
    if ca and not __auth.usable_file(ca):
        return "", __auth.unusable_file_message("CA bundle", ca)
    return ca, None


@bp.route("/database/migrate/test", methods=["POST"])
@login_required
@_superadmin_required
def migrate_test():
    host = request.form.get("host", "").strip()
    port = request.form.get("port", "3306").strip() or "3306"
    user = request.form.get("user", "").strip()
    pw = request.form.get("password", "")
    db = request.form.get("database", "").strip()
    ca, ca_err = _migrate_target_ca()
    if ca_err:
        return {"ok": False, "error": ca_err}
    ok, info = dbexport.test_connection(host, port, user, pw, db, ca)
    if ok:
        return {"ok": True, "info": info}
    return {"ok": False, "error": info}


@bp.route("/database/migrate/run", methods=["POST"])
@login_required
@_superadmin_required
def migrate_run():
    """SSE endpoint — streams migration progress to the browser."""
    which = request.form.get("which", "jen")  # "jen" or "kea"
    host = request.form.get("host", "").strip()
    port = request.form.get("port", "3306").strip() or "3306"
    user = request.form.get("user", "").strip()
    pw = request.form.get("password", "")
    db = request.form.get("database", "").strip()
    # v5.67.0-beta.13 (Q127) — the Jen selection is exactly what was ticked: nothing ticked is refused by
    # migrate_jen (it used to turn an empty list into "everything"); None would mean everything
    # (Q237, AV6) a name sent twice is one table: the second one used to stop the run as "appeared on the target while the migration was starting"
    tables = list(dict.fromkeys(request.form.getlist("tables"))) if which == "jen" else None
    kea_grp = request.form.get("kea_group", dbexport.KEA_BACKUP_GROUP)
    ca, ca_err = _migrate_target_ca()
    if ca_err:
        return Response(f"event: error\ndata: {ca_err}\n\n", mimetype="text/event-stream")
    if which != "jen":
        # (Q269, R39) refused with the sentence of `supports`, not a traceback; `migrate_kea` asks the same question itself
        group_tables = dbexport.KEA_EXPORT_GROUPS.get(kea_grp, {}).get("tables", [])
        feature = "lease_table_export" if any(t in dbexport.KEA_LEASE_TABLES for t in group_tables) else "migrate"
        available, why = __store.supports(feature)
        if not available:
            return Response(f"event: error\ndata: {why}\n\n", mimetype="text/event-stream")

    q = queue.Queue()

    def _progress(msg):
        q.put(("progress", msg))

    def _run():
        try:
            if which == "jen":
                results = dbexport.migrate_jen(host, port, user, pw, db, tables, _progress, target_ssl_ca=ca)
            else:
                results = dbexport.migrate_kea(host, port, user, pw, db, kea_grp, _progress, target_ssl_ca=ca)
            q.put(("done", results))
            __user.audit("DB_MIGRATE", which, f"target={host}/{db} tables={tables or 'all'}")
        # (Q252) Two endings have a sentence of their own, made by Jen and holding nothing of the driver's: a refusal before anything was written, and a
        # commit that was not confirmed. And every failed run leaves an audit row, as a failed import does: there was none
        except dbexport.MigrationRefused as e:
            logger.exception("database migration refused")
            _failed(str(e), "refused")
        except dbexport.ImportOutcomeUnknown as e:
            logger.exception("database migration: the commit was not confirmed")
            _failed(e.public, "the commit was not confirmed; the outcome is not known")
        except Exception:
            # the stream is read by the browser: a driver message can name the target host's account and schema (v5.69.0-beta.2, Q171)
            logger.exception("database migration failed")
            _failed("failed: see the Jen log", "failed")

    def _failed(shown, how):
        """The audit row of a run that did not complete, then the stream's last event. Never the exception's text in the row."""
        __user.audit("DB_MIGRATE_FAILED", which, f"target={host}/{db} tables={tables or 'all'}; {how}")
        q.put(("error", shown))

    t = threading.Thread(target=_run, daemon=True)
    t.start()

    def _generate():
        yield "retry: 1000\n\n"
        while True:
            try:
                kind, payload = q.get(timeout=120)
            except queue.Empty:
                yield "event: error\ndata: Timed out\n\n"
                break
            if kind == "progress":
                yield f"event: progress\ndata: {payload}\n\n"
            elif kind == "done":
                summary = "\n".join(payload)
                yield f"event: done\ndata: {summary}\n\n"
                break
            elif kind == "error":
                yield f"event: error\ndata: {payload}\n\n"
                break

    return Response(
        stream_with_context(_generate()),
        mimetype="text/event-stream",
        headers={"X-Accel-Buffering": "no", "Cache-Control": "no-cache"},
    )

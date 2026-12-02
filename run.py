#!/usr/bin/env python3
"""
run.py — Jen entrypoint / launcher (v5.5.0)
──────────────────────────────────────────
Not a server anymore. `run.py` loads configuration and then launches
**gunicorn** (`jen.wsgi:application`, `--workers 1 --threads N`):

  no SSL : `os.execvp` gunicorn on the HTTP port — this process is
           replaced, systemd owns gunicorn directly, SIGTERM flows
           straight to it.
  SSL    : spawn gunicorn (HTTPS) as a child, run the HTTP->HTTPS
           redirect (jen/httpredirect.py) on the main thread, and
           forward SIGTERM/SIGINT to gunicorn so a `systemctl restart`
           drains in-flight requests instead of cutting them.

One worker keeps the backup scheduler and alert loop a single-process
concern (they're started from jen/wsgi.py); `--threads` carries the
I/O-bound concurrency. The thread count is `[server] threads` in
jen.config (Settings -> Infrastructure), clamped 1-64.

**Werkzeug fallback.** If gunicorn can't be imported or launched — a
botched dependency install, a non-Linux dev box — `run.py` falls back
to the werkzeug server with a loud CRITICAL log. That path is a safety
net so the console never goes dark on a bad update; it is NOT a
supported way to run Jen in production.

Docker / .env auto-config
─────────────────────────
  If JEN_KEA_API_URL is set, a config file is auto-generated from env
  vars so Docker users don't need to mount a jen.config manually.

  Required env vars for auto-config:
    JEN_DB_HOST, JEN_DB_USER, JEN_DB_PASS

  Kea, each optional (Jen's own /setup connects it):
    JEN_KEA_API_URL, JEN_KEA_API_USER, JEN_KEA_API_PASS
    JEN_KEA_DB_HOST, JEN_KEA_DB_USER, JEN_KEA_DB_PASS   only for a Kea that keeps its leases or
                                                        reservations in MySQL (7.3.0-beta.2, Q266):
                                                        left blank, Jen reads leases from Kea itself

  Optional env vars:
    JEN_KEA_DB_NAME        (default: kea)
    JEN_DB_NAME            (default: jen)
    JEN_HTTP_PORT          (default: 5050)
    JEN_HTTPS_PORT         (default: 8443)
    JEN_KEA_SSH_HOST
    JEN_KEA_SSH_USER
    JEN_KEA_CONF           (default: /etc/kea/kea-dhcp4.conf)
    JEN_DDNS_PROVIDER      (default: none)
    JEN_DDNS_URL
    JEN_DDNS_TOKEN
    JEN_DDNS_ZONE
    JEN_DDNS_LOG           (default: /var/log/kea/kea-ddns.log)
    JEN_SUBNETS            (format: "1=Production,10.10.10.0/24;30=IoT,10.10.30.0/24")
"""

import os
import sys

# ── venv re-exec (v5.8.0) ───────────────────────────────────────────────────
# Bare-metal Jen keeps its Python dependencies in /opt/jen/venv (built by
# install.sh, kept current by the self-updater) rather than system
# site-packages. jen.service still invokes the *system* python3 — so this
# file must be importable there — and we re-exec into the venv interpreter
# here, before `from jen import …` below pulls in a single dependency.
#
# A missing venv (not built yet) or a broken one (an OS python bump
# stranded it — `sudo ./install.sh --repair` rebuilds) simply falls
# through to the current interpreter. Set JEN_NO_VENV_REEXEC=1 to opt out.
#
# v5.14.0 — the versioned layout puts the venv beside run.py at
# `<run.py dir>/../venv` (i.e. /opt/jen/current/venv when jen.service runs
# /opt/jen/current/app/run.py). That is tried first, then the flat
# /opt/jen/venv (Docker, and any pre-5.14 box the migration hasn't
# reached). Running from current/venv makes `sys.prefix` match the first
# candidate, so no re-exec happens.
#
# "Are we already the venv interpreter?" is `sys.prefix == the venv dir`,
# NOT a realpath comparison of the executables: a POSIX venv's bin/python
# is a symlink chain back to the base interpreter, so both realpath to
# /usr/bin/pythonX.Y and the guard would wrongly conclude "already in the
# venv" and never re-exec (v5.8.0 shipped with exactly that bug).
_VENV_DIR = "/opt/jen/venv"


def _venv_reexec_target(script_path=None, fallback_venv=_VENV_DIR):
    """The venv interpreter this process should re-exec into, or None to
    stay put — opted out, no venv present, or we're already running it.
    Candidates, in order: the venv beside the running run.py
    (`<dir>/../venv`), then `fallback_venv` (the flat /opt/jen/venv)."""
    if os.environ.get("JEN_NO_VENV_REEXEC") == "1":
        return None
    here = os.path.dirname(os.path.abspath(script_path or __file__))
    sibling_venv = os.path.normpath(os.path.join(here, os.pardir, "venv"))
    for venv_dir in (sibling_venv, fallback_venv):
        venv_python = os.path.join(venv_dir, "bin", "python")
        if not os.path.exists(venv_python):
            continue
        if os.path.abspath(sys.prefix) == os.path.abspath(venv_dir):
            return None
        return venv_python
    return None


_reexec_target = _venv_reexec_target()
if _reexec_target:
    # Literal try/except, not contextlib.suppress: this guard is sliced out and
    # run standalone by tests/test_venv_isolation.py, so it must stay
    # dependency-free (nothing imported below the slice point is available).
    # A broken venv (dangling interpreter symlink, etc.) falls through to
    # whatever interpreter we're already running under.
    try:  # noqa: SIM105
        os.execv(_reexec_target, [_reexec_target, os.path.abspath(__file__), *sys.argv[1:]])
    except OSError:
        pass

import logging  # noqa: E402
import signal  # noqa: E402
import subprocess  # noqa: E402

from jen import JEN_VERSION, create_app, extensions  # noqa: E402
from jen.config import app_config, ssl_configured  # noqa: E402
from jen.logging_config import configure_logging  # noqa: E402

logger = logging.getLogger("jen.launch")

_TLS_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:DHE+CHACHA20:!aNULL:!MD5:!DSS"


# v5.67.0-beta.7 (Q119, item e) — a value still equal to a placeholder
# .env.example shipped before this same Q blanked them is treated as
# unset, same rule and same reason as install.sh's own
# _blank_if_placeholder (Q113): an old .env carried over from before
# this fix must not write a literal "YOUR-KEA-SERVER" into a fresh
# container's config — Jen's own Health/Getting-started pages already
# know how to say "not configured" for a truly blank value.
_ENV_PLACEHOLDERS = {
    "http://YOUR-KEA-SERVER:8000",
    "YOUR-KEA-SERVER",
    "YOUR-DB-SERVER",
    "your-kea-api-password",
    "your-kea-db-password",
    "your-jen-db-password",
}


def _env_or_blank(key, default=""):
    v = os.environ.get(key, default)
    return "" if v in _ENV_PLACEHOLDERS else v


def _build_config_from_env():
    """
    Write <config_dir>/jen.config from environment variables the first
    time Jen ever boots in this container, so a Docker deployment with no
    mounted config file still gets one. Skips entirely once a config file
    exists AT ALL, whatever it says — once anything has been configured
    (Kea via /setup, subnets, users...), a container restart must never
    regenerate it out from under that.

    v5.67.0 (Q114) — config_path/key_path use extensions.CONFIG_DIR
    directly (JEN_CONFIG_DIR env override, same as everywhere else) so
    a relocated install's container still writes/finds its
    auto-generated config in the right place.

    v5.67.0-beta.7 (Q119, item e) — this used to require JEN_KEA_API_URL
    to be set before writing anything at all, which meant the README's
    own advertised "leave Kea blank, connect it later from /setup" path
    booted with no jen.config whatsoever — AppConfig.load() raises
    FileNotFoundError, and `restart: unless-stopped` crash-loops forever.
    The real precondition is Jen's OWN database, the one thing
    AppConfig.load() genuinely cannot run without; Kea is optional here
    the same way it already is everywhere else since Q115.
    """
    config_dir = extensions.CONFIG_DIR
    config_path = os.path.join(config_dir, "jen.config")

    if not os.environ.get("JEN_DB_HOST"):
        return  # nothing to generate from — rely on a mounted jen.config

    if os.path.exists(config_path):
        return  # already configured, by an earlier boot or by hand — never overwrite

    # Parse subnet env var: "1=Production,10.0.0.0/24;30=IoT,10.30.0.0/24"
    subnets_raw = os.environ.get("JEN_SUBNETS", "")
    subnet_lines = ""
    if subnets_raw:
        for entry in subnets_raw.split(";"):
            entry = entry.strip()
            if "=" in entry:
                sid, rest = entry.split("=", 1)
                subnet_lines += f"{sid.strip()} = {rest.strip()}\n"

    os.makedirs(config_dir, exist_ok=True)
    config_content = f"""# Jen - auto-generated from environment variables
[kea]
api_url  = {_env_or_blank("JEN_KEA_API_URL")}
api_user = {os.environ.get("JEN_KEA_API_USER", "")}
api_pass = {_env_or_blank("JEN_KEA_API_PASS")}
name     = {os.environ.get("JEN_KEA_NAME", "Kea Server 1")}
role     = {os.environ.get("JEN_KEA_ROLE", "primary")}
ha_mode  = {os.environ.get("JEN_HA_MODE", "")}

[kea_db]
host     = {_env_or_blank("JEN_KEA_DB_HOST")}
user     = {os.environ.get("JEN_KEA_DB_USER", "")}
password = {_env_or_blank("JEN_KEA_DB_PASS")}
database = {os.environ.get("JEN_KEA_DB_NAME", "kea")}

[jen_db]
host     = {_env_or_blank("JEN_DB_HOST")}
user     = {os.environ.get("JEN_DB_USER", "")}
password = {_env_or_blank("JEN_DB_PASS")}
database = {os.environ.get("JEN_DB_NAME", "jen")}

[server]
http_port  = {os.environ.get("JEN_HTTP_PORT", "5050")}
https_port = {os.environ.get("JEN_HTTPS_PORT", "8443")}

[kea_ssh]
host     = {os.environ.get("JEN_KEA_SSH_HOST", "")}
user     = {os.environ.get("JEN_KEA_SSH_USER", "")}
key_path = {os.path.join(config_dir, "ssh", "jen_rsa")}
kea_conf = {os.environ.get("JEN_KEA_CONF", "/etc/kea/kea-dhcp4.conf")}

[jen]
credential_model = explicit

[subnets]
{subnet_lines}
[ddns]
log_path     = {os.environ.get("JEN_DDNS_LOG", "/var/log/kea/kea-ddns.log")}
dns_provider = {os.environ.get("JEN_DDNS_PROVIDER", "none")}
api_url      = {os.environ.get("JEN_DDNS_URL", "")}
api_token    = {os.environ.get("JEN_DDNS_TOKEN", "")}
forward_zone = {os.environ.get("JEN_DDNS_ZONE", "")}
"""
    # v5.68.0-beta.16 (Q151): through the one private writer - a unique O_EXCL 0600 temp, fsync, replace - so a crash mid-write leaves NO live
    # file (the guard above is `os.path.exists`: a truncated live jen.config used to survive and never be regenerated) and the file is
    # never created with the umask. 0600, not the 0640 it used to be chmod'ed to: the container runs as ONE user, so the group bit never
    # granted anyone anything.
    from jen.services.private_files import write_private_file

    write_private_file(config_path, config_content, 0o600)

    print(f"Jen: config generated from environment variables → {config_path}")


# ── gunicorn launch ─────────────────────────────────────────────────────────


def gunicorn_argv(
    bind: str, threads: int, certfile: str = "", keyfile: str = "", forwarded_allow_ips: str = ""
) -> list[str]:
    """Build the gunicorn command line. Pure — unit-tested directly.

    v5.17.0 (Q6 6D) — `forwarded_allow_ips` is the raw [server]
    trusted_proxies string; when set it's passed to gunicorn so its own
    X-Forwarded-Proto handling agrees with Jen's TrustedProxyMiddleware.
    Unset leaves gunicorn's default (127.0.0.1)."""
    argv = [
        sys.executable,
        "-m",
        "gunicorn",
        "jen.wsgi:application",
        "--config",
        "python:jen.gunicorn_conf",
        "--workers",
        "1",
        "--threads",
        str(max(1, min(int(threads), 64))),
        "--timeout",
        "120",
        "--graceful-timeout",
        "30",
        "--access-logfile",
        "-",
        "--error-logfile",
        "-",
        "--name",
        "jen",
        # (Q265, BO28) gunicorn 27 opens a control socket under the service account's home at every start. Jen's unit gives that account no
        # writable home, so every start logged `[ERROR] Control server error: [Errno 30] Read-only file system`, and Jen uses no such socket: a
        # restart is a SIGTERM to the master (`jen/services/privileged.py`). The floor of `requirements.txt` (27.0.1) has this switch.
        "--no-control-socket",
        # v5.65.1 - gunicorn finds `jen` through its own CWD (`python -m gunicorn` has no
        # PYTHONPATH here). The Docker image sets no working directory, so from `/` it died with
        # "No module named 'jen'"; pin it to the directory this file, and the `jen/` package, live in.
        "--chdir",
        os.path.dirname(os.path.abspath(__file__)),
    ]
    if certfile:
        # --ciphers + the TLS 1.2 floor from jen/gunicorn_conf.py's
        # ssl_context hook (gunicorn has no CLI flag for the version floor).
        argv += ["--certfile", certfile, "--keyfile", keyfile, "--ciphers", _TLS_CIPHERS]
    _allow = ",".join(t.strip() for t in (forwarded_allow_ips or "").split(",") if t.strip())
    if _allow:
        argv += ["--forwarded-allow-ips", _allow]
    argv += ["--bind", bind]
    return argv


def _ssl_cert_paths() -> tuple[str, str]:
    cert = extensions.SSL_COMBINED if os.path.exists(extensions.SSL_COMBINED) else extensions.SSL_CERT
    return cert, extensions.SSL_KEY


def _cert_pair_loadable(certfile: str, keyfile: str) -> bool:
    """
    v5.9.1 — can this cert/key pair actually be loaded as a TLS server
    chain? gunicorn would find out the hard way: a mismatched key or a
    truncated PEM makes it exit at startup, systemd's Restart=always spins,
    and the console is gone until someone SSHes in. Checked here first so
    a bad pair means "HTTP-only with a CRITICAL in the journal", not an
    outage. Pure — unit-tested with a generated pair in tests/test_ssl_material.py.
    """
    import ssl

    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile, keyfile)
        return True
    except Exception as e:  # ssl.SSLError, OSError, ValueError
        logger.critical(
            "SSL certificate/key (%s + %s) cannot be loaded: %s — starting HTTP-ONLY so the "
            "console stays reachable. Replace the certificate under Settings → Access & Security → SSL Certificate.",
            certfile,
            keyfile,
            e,
        )
        return False


def _gunicorn_importable() -> bool:
    try:
        import gunicorn  # noqa: F401

        return True
    except Exception:
        return False


def main():
    # v5.68.0-beta.15 (Q150): a secret this process (or gunicorn, which inherits it through exec/Popen) ever creates is private from its
    # first byte. The unit sets UMask=0077 for the same reason; this covers Docker and a hand-run `python run.py`, which have no unit.
    os.umask(0o077)
    # Logging from env only first — create_app()/config load below log
    # before extensions.cfg exists. Reconfigure once it's populated.
    configure_logging()
    _build_config_from_env()
    app_config.reload()
    configure_logging(extensions.cfg)

    http_port = extensions.HTTP_PORT
    https_port = extensions.HTTPS_PORT
    threads = extensions.WORKER_THREADS
    trusted_proxies = extensions.cfg.get("server", "trusted_proxies", fallback="").strip()
    use_ssl = ssl_configured()
    if use_ssl and not _cert_pair_loadable(*_ssl_cert_paths()):
        # Tell the app (inherited by gunicorn via exec/Popen) so the HTTPS
        # redirect, the Secure cookie flag and the settings badges all agree
        # that we're serving plain HTTP — see jen.config.ssl_configured().
        os.environ["JEN_SSL_DISABLED"] = "1"
        use_ssl = False

    if not _gunicorn_importable():
        logger.critical(
            "gunicorn is not importable — falling back to the werkzeug development "
            "server. This is NOT a supported way to run Jen in production. Install "
            f"dependencies (pip install -r {extensions.JEN_ROOT}/requirements.txt) and "
            "restart. Running on werkzeug for now so the console stays up."
        )
        return _serve_werkzeug_fallback(use_ssl, http_port, https_port)

    if use_ssl:
        cert, key = _ssl_cert_paths()
        argv = gunicorn_argv(
            f"0.0.0.0:{https_port}", threads, certfile=cert, keyfile=key, forwarded_allow_ips=trusted_proxies
        )
        print(f"Jen v{JEN_VERSION} — gunicorn HTTPS:{https_port}  HTTP redirect:{http_port}  threads:{threads}")
        try:
            proc = subprocess.Popen(argv)
        except (OSError, ValueError) as e:
            logger.critical("Could not start gunicorn (%s) — werkzeug fallback.", e)
            return _serve_werkzeug_fallback(use_ssl, http_port, https_port)

        def _forward(_signum, _frame):
            try:  # noqa: SIM105 — run.py stays contextlib-free
                proc.send_signal(signal.SIGTERM)
            except Exception:
                pass

        signal.signal(signal.SIGTERM, _forward)
        signal.signal(signal.SIGINT, _forward)

        # Redirect responder in the background; main thread waits on gunicorn.
        import threading

        from jen.httpredirect import serve_forever

        threading.Thread(
            target=serve_forever,
            args=(http_port, https_port),
            name="jen-http-redirect",
            daemon=True,
        ).start()

        try:
            rc = proc.wait()
        except KeyboardInterrupt:
            proc.wait()
            rc = proc.returncode
        sys.exit(rc if rc is not None else 0)

    argv = gunicorn_argv(f"0.0.0.0:{http_port}", threads, forwarded_allow_ips=trusted_proxies)
    print(f"Jen v{JEN_VERSION} — gunicorn HTTP:{http_port}  threads:{threads}")
    try:
        os.execvp(argv[0], argv)
    except OSError as e:
        logger.critical("Could not exec gunicorn (%s) — werkzeug fallback.", e)
        return _serve_werkzeug_fallback(use_ssl, http_port, https_port)


def _http_redirect_response(host_header, path, query_string, https_port):
    """The fallback server's HTTP->HTTPS redirect (v5.69.0-beta.5, Q174): the host goes through the same `safe_host` the real redirect listener uses (a Host header it would
    never serve is a 400, not a Location), and the query string is kept - it used to be dropped, so a bookmarked `/leases?search=x` landed on `/leases`."""
    from flask import redirect

    from jen.httpredirect import safe_host

    host = safe_host(host_header)
    if host is None:
        return "Bad Request", 400
    query = (query_string.decode("latin-1") if isinstance(query_string, bytes) else query_string or "").strip()
    return redirect(f"https://{host}:{https_port}/{path}" + (f"?{query}" if query else ""), code=301)


def _serve_werkzeug_fallback(use_ssl: bool, http_port: int, https_port: int):
    """The pre-v5.5.0 server, kept only as a safety net (see module
    docstring). Starts the background workers in-process since there's
    no gunicorn worker to do it."""
    import ssl
    import threading

    from flask import Flask, request
    from werkzeug.serving import make_server

    from jen.services.background import start_background_workers

    # (Q235, AT8) `runtime.restart_service` reads this: there is no gunicorn master to signal here, the process restarts by ending itself
    os.environ["JEN_SERVER"] = "werkzeug"
    app = create_app()
    start_background_workers(app)

    if use_ssl:
        print(f"Jen v{JEN_VERSION} — [FALLBACK] werkzeug HTTPS:{https_port}  HTTP redirect:{http_port}")
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ssl_ctx.options |= ssl.OP_NO_SSLv2 | ssl.OP_NO_SSLv3
        ssl_ctx.set_ciphers(_TLS_CIPHERS)
        cert, key = _ssl_cert_paths()
        ssl_ctx.load_cert_chain(cert, key)
        https_server = make_server("0.0.0.0", https_port, app, ssl_context=ssl_ctx, threaded=True)

        http_redirect = Flask("http_redirect")

        @http_redirect.route("/", defaults={"path": ""})
        @http_redirect.route("/<path:path>")
        def _redirect(path):
            return _http_redirect_response(request.host, path, request.query_string, https_port)

        http_server = make_server("0.0.0.0", http_port, http_redirect, threaded=True)
        t1 = threading.Thread(target=https_server.serve_forever, daemon=True)
        t2 = threading.Thread(target=http_server.serve_forever, daemon=True)
        t1.start()
        t2.start()
        t1.join()
    else:
        print(f"Jen v{JEN_VERSION} — [FALLBACK] werkzeug HTTP only, port {http_port}")
        app.run(host="0.0.0.0", port=http_port, debug=False, threaded=True)


if __name__ == "__main__":
    main()

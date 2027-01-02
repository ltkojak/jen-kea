"""
jen/routes/settings/authoring.py
──────────────────────────────
Generate a starter Kea config over SSH; check/install Kea binaries.
"""

import ipaddress
import logging
import re
from urllib.parse import urlparse

from flask import flash, jsonify, redirect, render_template, request, session, url_for
from flask_login import login_required

import jen.config as __config
import jen.models.user as __user
import jen.services.auth as __auth
import jen.services.capabilities as __caps
import jen.services.kea6 as __kea6
import jen.services.kea_authoring as __authoring
import jen.services.kea_changeset as __changeset
import jen.services.kea_host as __host
import jen.services.kea_readiness as __kr
import jen.services.kea_tls as __tls
from jen import extensions
from jen.config import AppConfig
from jen.routes.settings import bp
from jen.services.access import admin_required as _admin_required
from jen.services.access import recent_auth_required as _recent_auth_required
from jen.services.access import superadmin_required as _superadmin_required

logger = logging.getLogger(__name__)


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


#: (Q290, QJ) why `kea_host.read_conf_file` got nothing from a file, as the page says it
_UNREAD_WHY = {
    "unreadable": "it could not be opened or is not plain JSON",
    "no-helper": "the Kea host helper did not answer and Jen's SSH user could not read it",
    "not-allowed": "the Kea host helper does not read that folder and Jen's SSH user could not read it",
}


def _author_kea_detect(service: str):
    """Shared detection logic for the GET form and both POST routes below —
    connects to the first server with ssh_host configured, prefers reading
    the sibling protocol's real config over autodetecting, and only
    autodetects live interfaces when there's nothing to inherit from.
    Returns (target_server, detected, autodetected_interfaces, ca_socket,
    detected_addresses) or (None, ...) if no server has SSH configured.
    detected_addresses is only populated in direct mode (for the
    bind-address picker) — one extra exec_command on the same session."""
    target_server = next((s for s in extensions.KEA_SERVERS if s.get("ssh_host")), None)
    if not target_server:
        return None, None, [], None, []
    detected = {
        "found": False,
        "interfaces": [],
        "lease_db_type": "",
        "lease_db_host": "",
        "lease_db_name": "",
        "hooks": [],
    }
    autodetected_interfaces = []
    ca_socket = None
    detected_addresses = []
    direct_mode = __caps.is_direct()
    # (Q290, QJ) The two files the form takes from are read through the Kea host helper (kea_host.read_conf_file), not as the SSH user: ISC's packages keep
    # /etc/kea closed to that user. A file that is there and could not be read is named; a file that is not there is not.
    unread: list[tuple[str, str]] = []

    def _read(path):
        cfg, why = __host.read_conf_file(target_server, path)
        if cfg is None and why != "missing":
            unread.append((path, why))
        return cfg

    try:
        ssh = __kea6._connect_ssh(target_server)
        try:
            detected = __authoring.detect_sibling_config(ssh, target_server, service, read=_read)
            if not detected["found"]:
                autodetected_interfaces = __authoring.autodetect_interfaces(ssh, service)
            ca_socket = __authoring.detect_ca_socket_path(ssh, target_server, service, read=_read)
            if direct_mode:
                detected_addresses = __authoring.autodetect_addresses(ssh)
        finally:
            ssh.close()
    except Exception:
        logger.exception("authoring: could not connect to %s", target_server.get("name", target_server.get("ssh_host")))
        flash(
            f"Could not connect to {target_server.get('name', target_server.get('ssh_host'))} - the reason is in the Jen log.",
            "error",
        )
    # (Q290, QJ) the page's own sentence must not say "No sibling Kea config found" of a file that is there
    sibling_path = __authoring.conf_path_for(target_server, __authoring.SIBLING_SERVICE[service])
    detected["sibling_unread"] = sibling_path if sibling_path in [p for p, _why in unread] else ""
    for path, why in unread:
        flash(
            f"Jen could not read {path} on {target_server.get('name', target_server.get('ssh_host'))} ({_UNREAD_WHY[why]}), so nothing was taken from it.",
            "warning",
        )
    return target_server, detected, autodetected_interfaces, ca_socket, detected_addresses


def _author_kea_subnets_and_db(service: str):
    """Default DB connection info comes from Jen's own already-
    authoritative config, never re-typed. The EXISTING subnet map
    (possibly empty — that's expected and fine here) is returned too,
    to pre-fill the wizard's editable subnet list; it is NOT the source
    of truth for what gets built into the generated config — see
    _parse_subnet_lines() below for that. Authoring a config from
    scratch is exactly the case where nothing may exist in Jen yet."""
    if service == "dhcp4":
        existing_subnets = extensions.SUBNET_MAP
        db = {
            "host": extensions.KEA_DB_HOST,
            "user": extensions.KEA_DB_USER,
            "password": extensions.KEA_DB_PASS,
            "name": extensions.KEA_DB_NAME,
        }
    else:
        existing_subnets = extensions.SUBNET6_MAP
        db = {
            "host": extensions.KEA6_DB_HOST,
            "user": extensions.KEA6_DB_USER,
            "password": extensions.KEA6_DB_PASS,
            "name": extensions.KEA6_DB_NAME,
        }
    return existing_subnets, db


def _subnets_to_lines(subnets: dict, service: str) -> str:
    """Render Jen's existing subnet map into the same editable line
    format the wizard's textarea uses (and jen.config's own
    [subnets]/[subnets6] line syntax) — id = name, cidr[, paired_id]."""
    lines = []
    for sid, info in subnets.items():
        line = f"{sid} = {info['name']}, {info['cidr']}"
        if service == "dhcp6" and info.get("paired_subnet4_id") is not None:
            line += f", {info['paired_subnet4_id']}"
        lines.append(line)
    return "\n".join(lines)


def _parse_subnet_lines(text: str, service: str):
    """
    Parse the wizard's editable subnet textarea — one subnet per line,
    `id = name, cidr[, paired_v4_subnet_id]`, the exact same syntax
    jen.config's own [subnets]/[subnets6] sections already use.
    Deliberately reuses AppConfig.derive_subnet_map() (already tested
    against malformed lines, invalid CIDRs, etc. in Phase 1/2) rather
    than writing new parsing logic — the wizard is just letting the
    operator define what would otherwise have to be hand-added to
    jen.config directly. Returns (subnet_dict, error).
    """
    import configparser

    section = "subnets" if service == "dhcp4" else "subnets6"
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read_string(f"[{section}]\n{text}\n")
    except configparser.Error as e:
        return None, f"Could not parse subnet list: {e}"
    subnets = AppConfig.derive_subnet_map(parser, section=section)
    if not subnets:
        return None, 'At least one subnet is required — one per line, e.g. "1 = LAN, 192.168.1.0/24".'
    # v5.68.0-beta.16 (Q151): a name Kea accepts and Jen's own record refuses (a comma, `=`, a bracket, a control character, too long) used to
    # fail only AFTER every server had committed, when the subnet record was written. Every typed name is validated here, before the preview and
    # before any change set starts: refused with the reason, nothing touched.
    for sid, info in subnets.items():
        reason = __config.invalid_subnet_name_reason(info["name"])
        if reason:
            return None, f"Subnet {sid} ({info['name']!r}): {reason}"
    return subnets, None


@bp.route("/settings/infrastructure/author-kea/<service>")
@login_required
@_superadmin_required
def author_kea_config(service):
    if service not in ("dhcp4", "dhcp6"):
        flash("Invalid service.", "error")
        return redirect(url_for("settings.settings_kea"))

    target_server, detected, autodetected_interfaces, ca_socket, detected_addresses = _author_kea_detect(service)
    if not target_server:
        flash(
            "No Kea server has SSH configured — nothing to author against. "
            "Configure SSH under Kea Server settings first.",
            "error",
        )
        return redirect(url_for("settings.settings_kea"))

    existing_subnets, default_db = _author_kea_subnets_and_db(service)
    conf_path = __authoring.conf_path_for(target_server, service)
    # ISC's conventional per-daemon unix socket name when there's no
    # Control Agent config to read the real one from (the common case in
    # direct mode). Editable in the form; kea-dhcpX -t validates it.
    default_socket = ca_socket or f"/run/kea/kea{'4' if service == 'dhcp4' else '6'}-ctrl-socket"
    direct_mode = __caps.is_direct()

    # v5.10.3 — every ssh-configured server gets its own bind picker. An
    # HA pair has two management IPs; 5.10.2 detected one address on the
    # first server and wrote it into every server's socket.
    bind_candidates = _author_bind_candidates(service, target_server, detected_addresses) if direct_mode else []
    target_candidate = next((c for c in bind_candidates if c["id"] == target_server.get("id")), None)
    # The scheme drives whether the form asks for TLS paths; "" means the
    # target server's endpoint couldn't be resolved at all (bug 8).
    endpoint_scheme = target_candidate["endpoint_scheme"] if target_candidate else ""
    endpoint_error = target_candidate["endpoint_error"] if target_candidate else ""
    any_http = direct_mode and [c["name"] for c in bind_candidates if c["endpoint_scheme"] == "http"]

    cert_required = bool(extensions.KEA_API_CLIENT_CERT and extensions.KEA_API_CLIENT_KEY)
    subnet_lines = _subnets_to_lines(existing_subnets, service)
    return render_template(
        "author_kea_config.html",
        service=service,
        target_server=target_server,
        conf_path=conf_path,
        detected=detected,
        sibling_unread=detected.get("sibling_unread", ""),
        autodetected_interfaces=autodetected_interfaces,
        default_socket=default_socket,
        direct_mode=direct_mode,
        endpoint_scheme=endpoint_scheme,
        endpoint_error=endpoint_error,
        any_http=any_http,
        credential_guide_url=__kr.CREDENTIAL_GUIDE_URL,
        credential_guide_title=__kr.CREDENTIAL_GUIDE_TITLE,
        bind_candidates=bind_candidates,
        api_servers=_authoring_api_servers(service),
        cert_required=cert_required,
        subnet_lines=subnet_lines,
        has_existing_subnets=bool(existing_subnets),
        default_db=default_db,
    )


def _author_bind_candidates(service: str, target_server: dict = None, target_addresses=None):
    """
    v5.10.3 — one bind-address picker per ssh-configured server, direct
    mode only. Each entry: {id, name, endpoint_scheme, endpoint_host,
    endpoint_error, options, preselect}.

    A server's options are ITS OWN detected global addresses plus the host
    Jen dials for it (when that's an IP literal), and the preselect is
    that endpoint host — never 0.0.0.0, never another server's address.
    One best-effort SSH session per server; a connection failure just
    leaves that server with whatever the endpoint tells us. `target_server`
    / `target_addresses` let the caller pass in what _author_kea_detect()
    already fetched so the same host isn't dialed twice.
    """
    from jen.services.kea import _endpoint_for

    target_id = (target_server or {}).get("id")
    out = []
    for server in extensions.KEA_SERVERS:
        if not server.get("ssh_host"):
            continue
        entry = {
            "id": server.get("id"),
            "name": server.get("name") or server.get("ssh_host") or "server",
            "endpoint_scheme": "",
            "endpoint_host": "",
            "endpoint_error": "",
            "options": [],
            "preselect": "",
        }
        ep = _endpoint_for(server, service)
        if isinstance(ep, dict):  # direct + dhcp6 with no v6 URL for this server
            entry["endpoint_error"] = ep["text"]
            out.append(entry)
            continue
        p = urlparse(ep[0] or "")
        entry["endpoint_scheme"] = p.scheme or "http"
        entry["endpoint_host"] = p.hostname or ""

        if server.get("id") == target_id and target_addresses is not None:
            detected = list(target_addresses)
        else:
            detected = []
            try:
                ssh = __kea6._connect_ssh(server)
                try:
                    detected = __authoring.autodetect_addresses(ssh)
                finally:
                    ssh.close()
            except Exception as e:
                # a picker with fewer options, not a page failure
                logger.warning(f"_author_bind_candidates({entry['name']}): {e}")

        options = list(detected)
        if _looks_like_ip(entry["endpoint_host"]):
            if entry["endpoint_host"] not in options:
                options.insert(0, entry["endpoint_host"])
            entry["preselect"] = entry["endpoint_host"]
        elif options:
            entry["preselect"] = options[0]
        entry["options"] = options
        out.append(entry)
    return out


def _direct_control_socket(service: str, server: dict, form_tls: dict):
    """v5.10.2 — the http/https control-socket entry an authored config
    needs in connection_mode = direct, for ONE server. URL / scheme /
    port / credentials come from kea._endpoint_for(server, service) — the
    exact endpoint Jen will dial for this server — never from globals, so
    a standby with its own api_url/creds gets a config Jen can actually
    reach. The bind address is added by the caller (_author_kea_config_for).

    Returns (socket_dict, None) or (None, error_text)."""
    from jen.services.kea import _endpoint_for

    name = server.get("name") or server.get("ssh_host") or "server"
    ep = _endpoint_for(server, service)
    if isinstance(ep, dict):  # direct + dhcp6 + no v6 URL
        return None, f"{name}: {ep['text']}"
    url, user, pwd = ep
    p = urlparse(url or "")
    if p.scheme not in ("http", "https"):
        return None, f"{name}: API URL {__auth.shown_url(url)!r} must be http:// or https://."
    port = __authoring.socket_port_from_url(url)
    if port is None:
        return None, (
            f"{name}: API URL {__auth.shown_url(url)} has no explicit port — direct mode requires one "
            "(Settings → Kea / Additional Servers)."
        )
    if not (user and pwd):
        return None, (
            f"{name}: direct mode needs a Kea API username and password "
            "(Settings → Kea) — they become the http control socket's basic-auth credentials."
        )
    return {
        "scheme": p.scheme,
        "port": port,
        "user": user,
        "password": pwd,
        "endpoint_host": p.hostname or "",
        "tls": form_tls if p.scheme == "https" else None,
    }, None


def _author_kea_common(service, form):
    """Form validation shared by preview + post. Returns (common, subnets,
    error). `common` carries everything that's the same for every target
    server; per-server config is built by _author_kea_config_for()."""
    interfaces = [i.strip() for i in form.get("interfaces", "").replace(",", "\n").splitlines() if i.strip()]
    control_socket_path = form.get("control_socket", "").strip()
    db_host = form.get("db_host", "").strip()
    db_user = form.get("db_user", "").strip()
    db_name = form.get("db_name", "").strip()

    if not interfaces:
        return None, None, "At least one interface is required."
    if not control_socket_path:
        return None, None, "Control socket path is required."
    # (Q269, R40) no database host at all is a config with a lease file (memfile); a host with the rest missing is still a mistake
    if db_host and not (db_user and db_name):
        return None, None, "Database host, username, and name are required."
    if not db_host:
        db_user = db_name = ""

    direct = __caps.is_direct()
    bind_addresses = {}
    interfaces_by_server = {}
    tls = None
    if direct:
        # v5.10.3 — one bind address PER SERVER. An HA pair has two
        # management IPs; a single shared value meant kea02 was told to
        # bind kea01's address.
        # v5.19.1 — likewise, an optional per-server interface list: an
        # HA pair can have different NIC names on each node (ens18 vs
        # eth0), and `interfaces` above used to be written into every
        # target's config unconditionally.
        for srv in extensions.KEA_SERVERS:
            if not srv.get("ssh_host"):
                continue
            sid = srv.get("id")
            raw = form.get(f"bind_address_custom_{sid}", "").strip() or form.get(f"bind_address_{sid}", "").strip()
            if not raw:
                continue  # no picker rendered (unresolvable endpoint) — a per-server error later
            if not _looks_like_ip(raw):
                name = srv.get("name") or srv.get("ssh_host")
                return None, None, f"Bind address for {name} must be an IP address, not a hostname (Kea binds it)."
            bind_addresses[sid] = raw

            raw_ifaces = form.get(f"interfaces_{sid}", "").strip()
            if raw_ifaces:
                parsed = [i.strip() for i in raw_ifaces.replace(",", "\n").splitlines() if i.strip()]
                for iface in parsed:
                    if not re.match(r"^[A-Za-z0-9_.:-]{1,32}$", iface):
                        name = srv.get("name") or srv.get("ssh_host")
                        return None, None, f"Invalid interface name for {name}: {iface}"
                interfaces_by_server[sid] = parsed

        # TLS paths are required only if a target endpoint is https.
        from jen.services.kea import _endpoint_for

        any_https = False
        for srv in extensions.KEA_SERVERS:
            if not srv.get("ssh_host"):
                continue
            _ep = _endpoint_for(srv, service)
            if not isinstance(_ep, dict) and urlparse(_ep[0] or "").scheme == "https":
                any_https = True
                break
        if any_https:
            cert_file = form.get("tls_cert_file", "").strip()
            key_file = form.get("tls_key_file", "").strip()
            trust_anchor = form.get("tls_trust_anchor", "").strip()
            for label, val in (
                ("TLS certificate file", cert_file),
                ("TLS key file", key_file),
                ("trust anchor", trust_anchor),
            ):
                if not val:
                    return None, None, f"{label} is required — the Kea endpoint is https://."
                if not __auth.valid_remote_path(val):
                    return None, None, f"{label} must be an absolute path with no special characters: {val}"
            tls = {
                "trust_anchor": trust_anchor,
                "cert_file": cert_file,
                "key_file": key_file,
                # Jen presents a client cert ⇒ Kea can demand one. Never
                # emit cert-required:true when Jen has no client cert —
                # that's the mTLS handshake failure authored into a file.
                "cert_required": bool(extensions.KEA_API_CLIENT_CERT and extensions.KEA_API_CLIENT_KEY),
            }

    subnets, error = _parse_subnet_lines(form.get("subnets", ""), service)
    if error:
        return None, None, error

    _, default_db = _author_kea_subnets_and_db(service)
    common = {
        "interfaces": interfaces,
        "interfaces_by_server": interfaces_by_server,
        "control_socket_path": control_socket_path,
        "bind_addresses": bind_addresses,
        "tls": tls,
        "lease_db": {
            "host": db_host,
            "user": db_user,
            "name": db_name,
            "password": default_db["password"],  # Jen's own stored password, never re-typed
        },
    }
    return common, subnets, None


def _author_kea_config_for(service, server, common, subnets):
    """Build the config for ONE target server. Returns
    (config, tls_paths, warning, error) — warning is amber (bind-address
    mismatch / all-interfaces), error skips just this server.

    v5.19.1 — `common["interfaces"]` used to be written into every
    target's config unconditionally, so an HA pair with different NIC
    names on each node (ens18 vs eth0) got the wrong one on one of
    them. A per-server override in `interfaces_by_server` (optional;
    direct mode only, since that's the only mode with a per-server
    section in the form) wins when present, in both connection modes."""
    ifaces = common["interfaces_by_server"].get(server.get("id")) or common["interfaces"]
    if not __caps.is_direct():
        config = __authoring.build_new_kea_config(
            service, ifaces, common["lease_db"], common["control_socket_path"], subnets, api_socket=None
        )
        return config, [], None, None

    sock, err = _direct_control_socket(service, server, common["tls"])
    if err:
        return None, [], None, err
    bind = common["bind_addresses"].get(server.get("id"))
    if not bind:
        name = server.get("name") or server.get("ssh_host") or "server"
        return None, [], None, f"{name}: no bind address chosen for the control API."
    sock["address"] = bind
    config = __authoring.build_new_kea_config(
        service, ifaces, common["lease_db"], common["control_socket_path"], subnets, api_socket=sock
    )

    # Q204 AT3: the one definition of which paths a config needs checked is `referenced_tls_paths` - Jen's three files, each a FILE, only when the config names them
    # (the trust anchor was a "dir" here: the helper checked isdir on Jen's CA file and refused a config a restore of the same text passes). A path that is not Jen's is not Jen's to check.
    tls_paths = (
        __authoring.referenced_tls_paths(config, __tls.remote_tls_paths(service)) if sock["scheme"] == "https" else []
    )

    warning = None
    if bind == "0.0.0.0":  # nosec B104 — comparing an operator-chosen value to warn; not a bind Jen performs
        warning = f"{server.get('name', 'server')}: the control API will bind every interface (0.0.0.0)."
    elif _looks_like_ip(sock["endpoint_host"]) and bind != sock["endpoint_host"]:
        warning = (
            f"{server.get('name', 'server')}: Jen connects to {sock['endpoint_host']} but the socket binds {bind}."
        )
    return config, tls_paths, warning, None


_BASE_SHA_RE = re.compile(r"^[0-9A-Za-z:_\-]{0,128}$")


def _author_server_state(server, service):
    """(exists, base_sha, error) for the config file on `server` as the PREVIEW shows it (v5.68.0-beta.15, Q150): `exists` False and
    `base_sha` "" when the host answered and has no file - the state a first authoring expects - else the sha the commit is guarded
    with (the helper's raw sha, or the canonical sentinel on a host without it). `error` is the reason a host could not be read
    at all; such a host is not 'absent'."""
    errors = []
    cfg, sha = __host.read_config_versioned(server, service, errors=errors)
    if cfg is None:
        return False, "", (errors[0] if errors else None)
    return True, sha or "", None


AUTHORING_API_SENTENCE = "this server's write mode is Live API; switch it to File over SSH under Settings → Kea → Write mode to author its file"


def _authoring_api_servers(service: str = "dhcp4") -> list[dict]:
    """(Q216 AA - the second pass's P3b) Author Kea Config writes Jen's whole FILE (the include, the hooks path, the loggers) and the API carries none of the file's layout: a server whose transport is
    `api` is named as not a target - on the page, in the preview, and by the POST before anything is built - with this one sentence."""
    return [
        {"name": s.get("name") or s.get("ssh_host") or "server", "sentence": AUTHORING_API_SENTENCE}
        for s in extensions.KEA_SERVERS
        if s.get("ssh_host")
        and __changeset._transport(s, service)
        == "api"  # (second pass, row 3) the service's own transport: dhcp6 and D2 stay on the file path
    ]


@bp.route("/settings/infrastructure/author-kea/<service>/preview", methods=["POST"])
@login_required
@_superadmin_required
def author_kea_config_preview(service):
    if service not in ("dhcp4", "dhcp6"):
        return jsonify({"ok": False, "error": "Invalid service."}), 400

    common, subnets, error = _author_kea_common(service, request.form)
    if error:
        return jsonify({"ok": False, "error": error}), 400

    server_results = []
    first_config = None
    for server in extensions.KEA_SERVERS:
        if not server.get("ssh_host"):
            continue
        name = server.get("name", server["ssh_host"])
        if __changeset._transport(server, service) == "api":
            server_results.append({"name": name, "ok": False, "message": f"{name}: {AUTHORING_API_SENTENCE}."})
            continue
        config, tls_paths, warning, cfg_err = _author_kea_config_for(service, server, common, subnets)
        if cfg_err:
            server_results.append({"name": name, "ok": False, "message": cfg_err})
            continue
        try:
            res = __host.test_config(server, service, config, tls_paths=tls_paths, helper_only=True)
            row = {"name": name, "config": __authoring.redact_secrets(config)}
            # v5.68.0-beta.15 (Q150): the preview records which file it is previewing. The form carries each server's `base_sha` back
            # (`base_sha_<id>`): "overwrite" then means "replace the file I previewed", never "replace whatever is there".
            exists, base_sha, read_error = _author_server_state(server, service)
            row["id"] = server.get("id")
            if read_error:
                # the preview is about whether Kea accepts the config; a host whose file could not be READ simply carries no base sha
                # (the commit reads it again itself and aborts on a host it cannot read, and will not overwrite an unpreviewed file)
                row["exists"], row["base_sha"], row["state_error"] = None, None, read_error
            else:
                row["exists"], row["base_sha"] = exists, base_sha
            row["interfaces"] = common["interfaces_by_server"].get(server.get("id")) or common["interfaces"]
            bind = common["bind_addresses"].get(server.get("id"))
            if bind:
                row["bind_address"] = bind
            if warning:
                row["warning"] = warning
            if res["ok"]:
                row.update(
                    {
                        "ok": True,
                        "message": "Config test passed"
                        + (
                            " — could not check what is on the server now"
                            if read_error
                            else " — a config file already exists here: tick overwrite to replace THIS file"
                            if exists
                            else " — no config file here yet"
                        ),
                    }
                )
            elif res["code"] == "missingbinary":
                row.update(
                    {
                        "ok": False,
                        "missing_binary": res["binary"],
                        "message": f"{__host.missing_binary_text(res)}.",
                    }
                )
            elif res["code"] == "tlsmissing":
                row.update({"ok": False, "message": f"TLS file not found on this server: {res['path']}"})
            elif res["code"] == "testerror":
                row.update({"ok": False, "message": res["detail"]})
            else:
                row.update({"ok": False, "message": res["detail"] or "Unknown error"})
            server_results.append(row)
            if first_config is None and row["ok"]:
                first_config = row["config"]
        except Exception:
            logger.exception("authoring: the check failed on %s", name)
            server_results.append({"name": name, "ok": False, "message": "The check failed - see the Jen log."})

    if not server_results:  # (Q218 D10, the AC26 class) "all of none passed" is not a pass: a fleet with no server that has an SSH host says why
        server_results = [
            {
                "name": "no server",
                "ok": False,
                "message": "no server can be written to: none has an SSH host (Settings → Kea → SSH)",
            }
        ]
    all_passed = all(r["ok"] for r in server_results)
    return jsonify({"ok": True, "config": first_config, "servers": server_results, "all_passed": all_passed})


@bp.route("/settings/infrastructure/author-kea/<service>", methods=["POST"])
@login_required
@_superadmin_required
@_recent_auth_required(
    minutes=10
)  # Q203 (second pass G1): it overwrites the whole config of every Kea host - the gate every other writer of that file carries
def author_kea_config_post(service):
    if service not in ("dhcp4", "dhcp6"):
        flash("Invalid service.", "error")
        return redirect(url_for("settings.settings_kea"))

    common, subnets, error = _author_kea_common(service, request.form)
    if error:
        flash(error, "error")
        return redirect(url_for("settings.author_kea_config", service=service))

    allow_overwrite = request.form.get("allow_overwrite", "") == "true"
    servers = [s for s in extensions.KEA_SERVERS if s.get("ssh_host")]
    if not servers:
        flash("No Kea server has SSH configured.", "error")
        return redirect(url_for("settings.settings_kea"))
    api_servers = _authoring_api_servers(service)
    if api_servers:  # before a helper is asked, before a candidate is built, before `apply_change`: nothing is sent
        flash(
            "; ".join(f"{s['name']}: {s['sentence']}" for s in api_servers) + ". Nothing was written.",
            "error",
        )
        return redirect(url_for("settings.author_kea_config", service=service))

    # v5.68.0-beta.16 (Q151) - the rollback of a file Jen created is the helper's `remove-config` (build 13+), and the legacy script cannot roll
    # anything back: every target must have a current helper BEFORE anything is previewed for write or preflighted, and the whole change set runs
    # `helper_only` (a helper-less target used to be written through the legacy script and then could not be undone).
    needs_update, unreachable = [], []
    for server in servers:
        info = __host.helper_build(server)
        name = server.get("name", server["ssh_host"])
        if info["code"] == "unreachable":
            unreachable.append(f"{name} ({info['detail']})")
        elif info["code"] != "ok" or info["build"] is None or info["build"] < __host.AUTHORING_MIN_HELPER_BUILD:
            needs_update.append(name)
    if needs_update or unreachable:
        if needs_update:
            flash(
                f"Author Kea Config needs the Kea host helper at build {__host.AUTHORING_MIN_HELPER_BUILD} or later on every server, so a failed "
                f"write can be undone: press Update helper on {', '.join(needs_update)} (Settings → Kea → SSH). Nothing was written.",
                "error",
            )
        if unreachable:
            flash(f"Could not reach {', '.join(unreachable)} to check its helper. Nothing was written.", "error")
        __user.audit(
            "AUTHOR_KEA_CONFIG", service, f"overwrite={allow_overwrite} servers={len(servers)} status=helper-required"
        )
        return redirect(url_for("settings.settings_kea"))

    # v5.68.0-beta.15 (Q150) - Author Kea Config is a change set like every other multi-server push (jen/services/kea_changeset.py):
    # build EVERY server's candidate first (one that cannot be built stops the whole thing before a byte is written), preflight every
    # target, commit with each server's previewed sha, put earlier targets back if a later one fails, and write Jen's own
    # [subnets]/[subnets6] only when the whole change stood. This used to loop here, server by server, with none of that.
    candidates, errors = {}, []
    for server in servers:
        name = server.get("name", server["ssh_host"])
        config, tls_paths, _warning, cfg_err = _author_kea_config_for(service, server, common, subnets)
        if cfg_err:
            errors.append(f"{name}: {cfg_err}")
            continue
        candidates[server.get("id")] = (config, tls_paths)
    if errors:
        for e in errors:
            flash(e, "error")
        flash("Nothing was written to any server.", "error")
        __user.audit(
            "AUTHOR_KEA_CONFIG", service, f"overwrite={allow_overwrite} servers={len(servers)} status=not-built"
        )
        return redirect(url_for("settings.settings_kea"))

    # the sha each server's file had when the form was PREVIEWED ("" = there was none); a value that is not shaped like one is
    # ignored, which makes the write refuse rather than guard against something the user could have typed
    base_shas = {}
    for server in servers:
        raw = request.form.get(f"base_sha_{server.get('id')}")
        base_shas[server.get("id")] = raw if raw is not None and _BASE_SHA_RE.match(raw) else None

    def candidate_for(server, cfg):
        if cfg is not None:
            if not allow_overwrite:
                return None, "exists"
            if base_shas.get(server.get("id")) is None:
                return None, "needspreview"
        return candidates[server.get("id")][0], "ok"

    def expected_sha_for(server):
        sha = base_shas.get(server.get("id"))
        return "" if sha is None else sha

    def finalize(_result):
        # Persist the subnets used to author this config into Jen's own [subnets]/[subnets6] - INSIDE the change set (v5.68.0-beta.16, Q151):
        # it runs after every server committed, and an exception (a failed write, an OSError) puts every server back and leaves Jen's map
        # as it was. This is what closes the loop this whole flow exists for: authoring a config from a blank slate must leave Jen actually
        # able to see/edit those subnets afterward, not just Kea. Merges with (doesn't replace) any subnets Jen already knew about, so
        # authoring never silently drops existing entries.
        existing, _ = _author_kea_subnets_and_db(service)
        merged = dict(existing)
        merged.update(subnets)
        if service == "dhcp4":
            __config.write_subnets_config(merged)
        else:
            __config.write_subnets6_config(merged)

    result = __changeset.apply_change(
        service,
        None,
        f"authored a new {service} config",
        servers=servers,
        restart=False,  # authoring never restarts: "Enable/restart the service to use it"
        helper_only=True,  # never the legacy script: the rollback (remove-config) exists only in the helper
        finalize=finalize,
        candidate_for=candidate_for,
        absent_is_expected=True,
        expected_sha_for=expected_sha_for,
        tls_paths_for=lambda server: candidates[server.get("id")][1],
        conflict_phrase=lambda name: f"the config on {name} changed since you previewed it - nothing was written",
        code_messages={
            "exists": 'a config file already exists here - tick "overwrite" to replace the file you previewed',
            "needspreview": "a config file already exists here - use Preview & Validate first, so Jen replaces the file you saw "
            "and not whatever is there now",
        },
    )

    categories = {"success": "success", "warning": "warning", "error": "error"}
    if result.status == "ok":
        session["author_draft_done"] = (
            service  # Q205 (SP-1): the ONE writer - the next page drops the form's draft kept in the browser tab, once (templates/base.html)
        )
        written = {s.get("name") or s.get("ssh_host") or "?": __authoring.conf_path_for(s, service) for s in servers}
        for name in result.covered:
            flash(f"{name}: {written.get(name, '')} written. Enable/restart the service to use it.", "success")
    else:
        # aborted / rolled_back / rollback_failed (a rollback_failed also lands on the Servers page as an incident; a failed finalize is
        # rolled_back with every server restored): the lines say what happened server by server; Jen's own subnet record is left as it was
        for kind, text in result.lines:
            flash(text, categories.get(kind, "error"))
        if result.status == "noservers":
            flash("No Kea server has SSH configured.", "error")
    __user.audit(
        "AUTHOR_KEA_CONFIG",
        service,
        f"overwrite={allow_overwrite} servers={len(servers)} status={result.status}",
    )
    return redirect(url_for("settings.settings_kea"))


@bp.route("/settings/infrastructure/check-kea-binaries", methods=["POST"])
@login_required
@_superadmin_required
def check_kea_binaries():
    """
    Whether kea-dhcp4/kea-dhcp6 are actually installed on each
    configured server — for both protocols, checked together, since a
    reasonable next question after "why did dhcp6 fail" is "is dhcp4
    actually fine, or was I wrong about that too." A manual check
    (button-triggered), not run automatically on every Settings page
    load — an SSH round trip per server isn't something every visitor
    to this page should pay for.

    (Q291, RK) Three answers a daemon: `true` (its file is on the host), `false` (the host said it is not) and `null` (the host did not answer the
    question): the page offers Install only for `false`. `packages` names the installed package and its version where dpkg knows one.
    """
    results = []
    for server in extensions.KEA_SERVERS:
        if not server.get("ssh_host"):
            continue
        name = server.get("name", server["ssh_host"])
        try:
            ssh = __kea6._connect_ssh(server)
            try:
                found = __authoring.detect_installed_kea_services(ssh)
            finally:
                ssh.close()
            row = {"name": name, "ok": True, "packages": {}, "notes": []}
            for service in ("dhcp4", "dhcp6"):
                entry = found[service]
                row[service] = {"there": True, "missing": False}.get(entry["state"])
                row["packages"][service] = f"{entry['package']} {entry['version']}".strip()
                if entry["note"]:
                    row["notes"].append(entry["note"])
            results.append(row)
        except Exception:
            logger.exception("authoring: could not list the installed Kea services on %s", name)
            results.append({"name": name, "ok": False, "error": "Could not check - see the Jen log."})
    return jsonify({"servers": results})


@bp.route("/settings/infrastructure/install-kea-binary/<service>", methods=["POST"])
@login_required
@_superadmin_required
@_recent_auth_required(
    minutes=10, fetch=True
)  # Q204 AT6: `apt` on every SSH host; the page calls it with jenFetch, so a stale confirmation is a 401 JSON the page follows, not a redirect
def install_kea_binary(service):
    """
    Installs the package of kea-dhcp4 or kea-dhcp6 with apt on each configured server with SSH set up that lacks it. Superadmin only: this runs a real
    system-level package install as root, a bigger blast radius than anything else reachable from this page short of the config-authoring write itself.

    (Q291, RK) Each host answers for itself (`kea_host.install_package`), and the answer of each is a row of the reply and a row of the audit log:
    `installed`, `already-there` (nothing was run there), `refused` (apt would remove or change a package that is installed; nothing was installed),
    `helper-old` (nothing was sent), `unknown` (Jen could not look, so it says neither "there" nor "installed") or `failed`.
    """
    if service not in ("dhcp4", "dhcp6"):
        return jsonify({"ok": False, "error": "Invalid service."}), 400

    results = []
    for server in extensions.KEA_SERVERS:
        if not server.get("ssh_host"):
            continue
        name = server.get("name", server["ssh_host"])
        try:
            res = __host.install_package(server, service)
            # an answer that names no state is not an install, whatever its `ok` says
            state = res.get("state") or "unknown"
            ok = bool(res["ok"]) and state in ("installed", "already-there")
            output = res.get("output", res.get("detail", ""))
        except Exception:
            logger.exception("authoring: the Kea package install failed on %s", name)
            ok, state = False, "unknown"
            output = f"Jen could not finish on this host - see the Jen log. {__host.INSTALL_CHECK_PLACE}."
        results.append({"name": name, "ok": ok, "state": state, "output": output})
        __user.audit(
            "INSTALL_KEA_BINARY", service, f"server={name} state={state} {' '.join(str(output).split())[:400]}"
        )

    all_ok = bool(results) and all(r["ok"] for r in results)
    __user.audit("INSTALL_KEA_BINARY", service, f"all_ok={all_ok} servers={len(results)}")
    return jsonify({"ok": all_ok, "servers": results})


def _find_server(server_id):
    return next((s for s in extensions.KEA_SERVERS if s.get("id") == server_id), None)


@bp.route("/settings/infrastructure/check-kea-helper/<int:server_id>", methods=["POST"])
@login_required
@_admin_required
def check_kea_helper(server_id):
    """Probe jen-kea-helper on one server and record its status."""
    server = _find_server(server_id)
    if not server or not server.get("ssh_host"):
        flash("Server not found or SSH not configured.", "error")
        return redirect(url_for("settings.settings_kea") + "#kea-ssh")
    res = __host.check_helper(server)
    if res.get("version"):
        flash(f"{server.get('name', server_id)}: jen-kea-helper v{res['version']}.", "success")
    elif res.get("code") == "unreachable":
        # v5.67.0-beta.8 (Q120, item a) — Jen never reached the host, so it cannot say whether
        # the helper is installed; the legacy-path warning below would be a guess.
        flash(f"{server.get('name', server_id)}: {res['detail']}", "error")
    else:
        flash(
            f"{server.get('name', server_id)}: the helper did not answer. It is not installed, or the sudoers line is missing. "
            "Jen falls back to the legacy root python3 path for this host, which works only where that sudoers grant exists.",
            "warning",
        )
    return redirect(url_for("settings.settings_kea") + "#kea-ssh")


@bp.route("/settings/infrastructure/test-legacy-grant/<int:server_id>", methods=["POST"])
@login_required
@_admin_required
def test_legacy_grant(server_id):
    """v5.65.13 (Q102) — probe the legacy sudo grant and show exactly what sudo said, without
    attempting an install. A maintainer report found "no legacy grant" was the only answer
    Update helper ever gave, even when the grant genuinely existed and sudo refused it for an
    unrelated reason (a later sudoers rule, no PTY, a wrong host) — this button exists so an
    operator can see that BEFORE pressing Update helper, or diagnose an install-helper refusal
    without changing anything."""
    server = _find_server(server_id)
    if not server or not server.get("ssh_host"):
        flash("Server not found or SSH not configured.", "error")
        return redirect(url_for("settings.settings_kea") + "#kea-ssh")
    name = server.get("name", server_id)
    status = __host.legacy_grant_status(server)
    if status["ok"]:
        flash(f"{name}: the legacy grant is present (probed as {status['user_at_host']}).", "success")
    else:
        detail = f'sudo said: "{status["reason"]}"'
        if status["summary"]:
            detail += f" — {status['summary']}"
        flash(f"{name}: legacy grant probe failed (probed as {status['user_at_host']}): {detail}", "warning")
    return redirect(url_for("settings.settings_kea") + "#kea-ssh")


@bp.route("/settings/infrastructure/install-kea-helper/<int:server_id>", methods=["POST"])
@login_required
@_superadmin_required
@_recent_auth_required(minutes=10)  # Q203 (second pass G1): it installs a root-run file on the Kea host over SSH
def install_kea_helper(server_id):
    """Deploy or upgrade jen-kea-helper on one server. Below helper v6 this
    still goes through the legacy sudo-python3 path (the one time it's
    needed per hop); at v6+, kea_host.install_helper() takes the signed
    `update` path instead and no sudoers file is touched (v5.66.0, Q103) —
    either way the branching lives in kea_host, not here."""
    server = _find_server(server_id)
    if not server or not server.get("ssh_host"):
        flash("Server not found or SSH not configured.", "error")
        return redirect(url_for("settings.settings_kea") + "#kea-ssh")
    name = server.get("name", server_id)
    res = __host.install_helper(server)
    # v5.19.1 — install_helper() now targets JEN_HELPER_WANT_VERSION and
    # re-checks after copying, so it can report a genuine "upgraded" or a
    # copy that silently didn't take ("stale"), not just installed/already.
    if res["ok"] and res["code"] == "already":
        flash(f"{name}: jen-kea-helper v{res['version']} is already installed.", "success")
    elif res["ok"] and res["code"] == "upgraded":
        __user.audit("INSTALL_KEA_HELPER", str(name), f"upgraded to helper v{res['version']}")
        flash(f"{name}: jen-kea-helper upgraded to v{res['version']}.", "success")
    elif res["ok"]:
        __user.audit("INSTALL_KEA_HELPER", str(name), f"helper v{res['version']}")
        flash(
            f"{name}: jen-kea-helper v{res['version']} installed. Once every host shows the helper "
            # v5.65.13 (Q102) — a maintainer report caught this: /etc/sudoers.d/jen is Jen's OWN
            # self-update grant, on the Jen box (install.sh's SUDOERS_FILE); removing it breaks
            # self-update. The legacy Kea-host grant this flash means is /etc/sudoers.d/jen-kea.
            "you can remove the legacy /etc/sudoers.d/jen-kea (the python3 = root grant).",
            "success",
        )
    elif res["code"] in (
        "no-path",
        "stale",
        "no-signature",
        "bad-signature",
        "no-ssh-keygen",
        "symlink",
        "unreachable",
    ):
        flash(f"{name}: {res['detail']}", "error")
    elif res["code"] == "not-newer":
        # v5.66.0 (Q103) — a benign race (the recorded version was stale), not a real failure.
        flash(f"{name}: {res['detail']}", "warning")
    elif res["code"] == "no-source":
        flash("jen-kea-helper is missing from this Jen install — reinstall Jen.", "error")
    elif res["code"] == "sudoerror":
        flash(f"{name}: the sudoers file failed validation, nothing was installed: {res['detail']}", "error")
    else:
        flash(f"{name}: helper install failed: {res['detail']}", "error")
    return redirect(url_for("settings.settings_kea") + "#kea-ssh")


@bp.route("/settings/infrastructure/remove-legacy-grant/<int:server_id>", methods=["POST"])
@login_required
@_superadmin_required
@_recent_auth_required(minutes=10)
def remove_legacy_grant(server_id):
    """v5.49.0 (Q51) — remove the legacy /etc/sudoers.d/jen-kea grant on one
    host, through that grant (it removes itself). There is no route that
    adds it back: granting root to Jen stays a by-hand act."""
    server = _find_server(server_id)
    if not server or not server.get("ssh_host"):
        flash("Server not found or SSH not configured.", "error")
        return redirect(url_for("settings.settings_kea") + "#kea-ssh")
    name = server.get("name", server_id)
    res = __host.remove_legacy_grant(server)
    if res["ok"]:
        __user.audit("REMOVE_LEGACY_GRANT", str(name), res["code"])
        flash(
            f"Legacy root grant removed on {name}; the helper's own grant (/etc/sudoers.d/jen-kea-helper) stays."
            if res["code"] == "removed"
            else f"{name}: the legacy grant was already gone.",
            "success",
        )
    else:
        flash(f"{name}: legacy grant not removed — {res['detail']}", "error")
    return redirect(url_for("settings.settings_kea") + "#kea-ssh")

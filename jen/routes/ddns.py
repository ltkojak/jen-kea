"""
jen/routes/ddns.py
───────────────────
DDNS status and configuration routes.

v5.23.0 (Q19) — grew from a single status/log page into in-page tabs:
Status, Naming, D2 Configuration, and Verify. Sub-navigation reuses
base.html's shared `_settings_subtabs.html` macro directly rather than
nav.py's SUBTABS table — that table is keyed by Settings groups only,
and /ddns lives under the "network" section strip, not Settings, so
there's no natural entry there. Viewers see the Status tab only;
everything else is admin+.
"""

import csv
import io
import json
import logging
import shlex
import socket
import subprocess
from datetime import datetime, timezone

from flask import Blueprint, Response, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

import jen.models.user as __user
import jen.services.auth as __auth
import jen.services.ddns_writers as __writers
import jen.services.dns_reconcile as __reconcile
import jen.services.kea as __kea
import jen.services.kea6 as __kea6
import jen.services.kea_changeset as __changeset
import jen.services.kea_config_edit as __edit
import jen.services.kea_credentials as __creds
import jen.services.kea_ddns as __d2
import jen.services.kea_host as __host
import jen.services.kea_names as __keys
import jen.services.kea_readiness as __kr
import jen.services.kea_store as __store
import jen.services.opened_form as __opened
from jen import extensions
from jen.services.access import accessible_subnet6_map, diagnostic_surface, scope_for_user
from jen.services.access import add_subnet_restriction as _add_subnet_restriction
from jen.services.access import admin_required as _admin_required
from jen.services.csv_safe import safe_row as _safe_row
from jen.services.forms import flash_field
from jen.services.text import is_whole, whole

logger = logging.getLogger(__name__)
bp = Blueprint("ddns", __name__)

TABS = ("status", "naming", "d2config", "verify")

#: (Q282, EB) the two sentences of a caller without every subnet: the global DDNS naming and D2's own file belong to no single subnet (docs/SAFETY_INVARIANTS.md, RBAC-009)
NAMING_NEEDS_ALL = "DDNS naming needs access to all subnets."
D2_NEEDS_ALL = "D2 configuration needs access to all subnets."


def _d2_refused() -> bool:
    """(Q282, EB) True, with the flash made, when the caller may not write D2's configuration: it needs every subnet. The first line of each of the four D2 routes."""
    if current_user.all_subnets:
        return False
    flash(D2_NEEDS_ALL, "error")
    return True


def _family():
    """(Q281) "v6" when the request names the IPv6 half of a page, else "v4". IPv6 off is a 404 for the IPv6 half."""
    if (request.values.get("family") or "").strip() == "v6":
        if not __kea6.is_ipv6_enabled():
            abort(404)
        return "v6"
    return "v4"


#: (Q281, FACTS C3) the four modes every kea-dhcp6 version holds
_CONFLICT_MODES = ("check-with-dhcid", "no-check-with-dhcid", "check-exists-with-dhcid", "no-check-without-dhcid")


def _hostname_char_set_refusal(pattern: str) -> str:
    """(Q282, C8) The sentence for a `hostname-char-set` that Kea does not take, "" when it does. The ONLY check is Kea's own dialect, `kea_ddns.hostname_char_set_problem`, which names
    the construct: a pattern is never judged in Python's (its `re` accepts `(?i)` and refuses `a*+`, the other way round; `tests/vectors/q282_hostname_char_set.json`). Kea checks the
    pattern at load below the global level only; at the global level it loads one it cannot use."""
    construct = __d2.hostname_char_set_problem(pattern)
    return f"hostname-char-set is not a pattern Kea accepts: {construct} is not supported." if construct else ""


def _naming_refusal(values: dict, v6: bool) -> str:
    """(Q281) The sentence for a value of the Naming form that Kea accepts and should not hold, "" when every value is fine. (Q282, C8) One function for both families: the
    `hostname-char-set` check is both families' (`_hostname_char_set_refusal`), the rest is the IPv6 form's. Each row is a row of `pass/q281/s/FACTS.md` part C
    (real kea-dhcp6 3.0.5, 3.2.1, 3.3.4): C4 row 4 (`ncr-protocol` TCP is refused by Kea at write time, `ncr-format` is JSON), row 7 (a `hostname-char-set` that does not compile is
    accepted at global level and refused below it; a replacement of more than one character is kept), row 9 (a space or a leading dot in the suffix, a space in the prefix), and the
    four modes of C3. The port is checked by the route's own 1 to 65535 rule before this."""
    if not v6:
        return _hostname_char_set_refusal(values["hostname-char-set"])
    if values["ncr-protocol"] != "UDP":
        return "kea-dhcp6 sends its updates to D2 over UDP only: Kea refuses TCP."
    if values["ncr-format"] != "JSON":
        return "kea-dhcp6 sends its updates to D2 as JSON only."
    if values["ddns-conflict-resolution-mode"] not in _CONFLICT_MODES:
        return "The conflict resolution mode must be one of " + ", ".join(_CONFLICT_MODES) + "."
    refusal = _hostname_char_set_refusal(values["hostname-char-set"])
    if refusal:
        return refusal
    if len(values["hostname-char-replacement"]) > 1:
        return "The replacement character must be one character, or blank to delete."
    suffix, prefix = values["ddns-qualifying-suffix"], values["ddns-generated-prefix"]
    if any(c.isspace() for c in suffix) or suffix.startswith("."):
        return "The qualifying suffix must not contain a space or start with a dot."
    if any(c.isspace() for c in prefix):
        return "The generated name prefix must not contain a space."
    return ""


def _no_dhcp6_target() -> str:
    """(Q281) The sentence the IPv6 Naming form says when no server takes a change to kea-dhcp6, "" when one does (the Subnets page's own sentence and test)."""
    from jen.routes import subnets as _subnets

    return "" if _subnets._dhcp6_write_targets() else _subnets._NO_DHCP6_TARGET


LOOKUP_FAILED = "Lookup failed (the provider did not answer)."
#: (Q273, BU20) the lookup's answer when the provider's address answers with a redirect. It names no address
LOOKUP_REDIRECTED = (
    "Lookup failed: the DNS server answered with a redirect (HTTP {code}). Jen does not follow one, because the provider's password or "
    "token would go with it: save the address the server itself answers on (Settings → Kea → DDNS)."
)


class _Redirected(Exception):
    """A provider's address answered 3xx; `args[0]` is the code."""


def _no_redirect(resp):
    """(Q273, BU20 of the pass on v7.3.0-beta.8) Every request of the lookup is sent with `allow_redirects=False` and its answer passes through
    here. `requests` follows a redirect by default: on a 307 or a 308 the Pi-hole sign-in's body, the password, went to the address the answer
    named, and the session id went with any redirect after it. A 3xx is a failed lookup with its own sentence (`tests/test_q273.py`)."""
    if 300 <= resp.status_code < 400:
        raise _Redirected(resp.status_code)
    return resp


def _stat_value(args: dict, key: str) -> int:
    """Kea statistic-get-all shape: {key: [[value, timestamp], ...]}
    newest first. Missing key or malformed sample → 0. Mirrors
    jen/services/health.py's own _stat_value — small enough, and pure
    enough, that duplicating it beats coupling these two modules."""
    samples = args.get(key)
    try:
        return int(samples[0][0])
    except (TypeError, IndexError, ValueError):
        return 0


MODES = ("provider", "d2", "both", "none", "hook")


def _ddns_mode(dhcp4_enable_updates: bool | None, hook_loaded: bool | None = False) -> str:
    """The DDNS mode the Status tab reports: provider | d2 | both | none | hook | unknown. An explicit `[ddns] mode` (any of the five) wins; absent, it is derived at read
    time and never written back - `d2` when dhcp4 sends updates to D2; else `hook` when a run_script hook is loaded (what it writes is outside Jen's view, and it is not a
    DNS provider); else `provider` when a lookup server is set; else `unknown` when the config could not be read (`dhcp4_enable_updates` None - a failed read is not a
    statement about configuration), else `none`: nothing is configured, and the Status tab says so instead of showing a provider nobody chose (v5.69.0-beta.7, Q176: a
    fresh install used to read "Provider (technitium)" and tail a log that did not exist). v5.69.0-beta.8 (Q177): an explicit `none` is honored (it was documented and
    ignored), and a loaded hook is a mode of its own. Both-on (D2 and the hook) stays `d2`: the two-writers warning is the separate fact."""
    configured = extensions.cfg.get("ddns", "mode", fallback="").strip()
    if configured in MODES:
        return configured
    if dhcp4_enable_updates:
        return "d2"
    if hook_loaded:
        return "hook"
    provider = __writers.effective_provider(extensions.cfg)
    if provider and provider != "none":
        return "provider"
    return "unknown" if dhcp4_enable_updates is None else "none"


def _status_tab_context():
    """Everything the Status tab needs: the existing log tail + hostname
    lookup (unchanged since before v5.23.0 — tests/test_ddns.py pins
    this exact behavior), plus mode, per-server dhcp4 enable-updates,
    and D2 up/version/stats."""
    lines = []
    log_status = "ok"
    log_message = ""
    # v5.69.0-beta.2 (Q171): D2's log has no per-line subnet boundary Jen can trust, and the Hostname Lookup asks the DNS provider about any name - both are
    # for a caller who may see every subnet (docs/ARCHITECTURE.md section 2, the rule Trace follows). Everyone else gets the dhcp4 -> D2 table alone.
    show_log = bool(current_user.all_subnets)
    if not show_log:
        pass
    elif not extensions.KEA_SSH_HOST:
        log_status = "error"
        log_message = "SSH host not configured. Set it in Settings → Kea → SSH."
    else:
        # v5.11.0 — the DDNS log read goes through jen.services.kea_host
        # (helper op `tail-log`, or the legacy `sudo tail` over SSH). The
        # primary server carries the SSH details.
        primary = next(iter(extensions.KEA_SERVERS), None) or {
            "id": 1,
            "ssh_host": extensions.KEA_SSH_HOST,
            "ssh_user": extensions.KEA_SSH_USER,
        }
        try:
            res = __host.tail_log(primary, extensions.DDNS_LOG, 200)
            if res["code"] == "missing":
                log_status = "missing"
                log_message = f"Log file not found on Kea server: {extensions.DDNS_LOG}"
            elif not res["ok"]:
                log_status = "error"
                log_message = f"SSH error: {res.get('detail') or 'unknown error'}"
                logger.error(f"DDNS log read error: {res.get('detail')}")
            else:
                lines = list(reversed(res.get("lines", [])))
                if not lines:
                    log_status = "empty"
                    log_message = "Log file exists but contains no entries yet."
        except Exception as e:
            log_status = "error"
            log_message = "Could not read DDNS log. Check server logs for details."
            logger.error(f"DDNS error: {e}")

    lookup_host = request.args.get("host", "").strip() if show_log else ""
    lookup_result = ""
    if lookup_host and not __auth.valid_dns_lookup_host(lookup_host):
        lookup_result = "Invalid hostname or IP address."
    elif lookup_host:
        lookup_result = _provider_lookup(lookup_host)

    # v5.23.0 — per-server enable-updates comes from the Kea API
    # (config-get), the same live source /servers and Health Center
    # already use, NOT an SSH file read: kea_command() never raises and
    # needs no SSH configured at all, so a Status-tab page view can't
    # hang or 500 a server that only has API access. kea_host.read_config
    # is for the Naming tab's own edit flow below, which genuinely needs
    # the raw file + sha for the write guard.
    # get_active_kea_server() indexes KEA_SERVERS[0] as its last resort —
    # safe in real deployments (derive_kea_servers() always seeds at
    # least the primary) but not against a test's deliberately-empty
    # list, so guard it explicitly rather than relying on that.
    active_server = __kea.get_active_kea_server() if extensions.KEA_SERVERS else None
    server_updates = []
    active_enabled = False
    active_read = active_server is None  # no server at all is a known nothing; a server whose config-get failed is not
    active_hook = None  # whether the active server loads libdhcp_run_script.so: None when its config could not be read
    for server in extensions.KEA_SERVERS:
        name = server.get("name") or server.get("ssh_host") or f"Server {server.get('id')}"
        r = __kea.kea_command("config-get", server=server)
        cfg = r.get("arguments") if r.get("result") == 0 else None
        enabled = bool((cfg or {}).get("Dhcp4", {}).get("dhcp-ddns", {}).get("enable-updates")) if cfg else None
        hook = __writers.hook_loaded((cfg or {}).get("Dhcp4", {})) if cfg else None
        if server is active_server:
            active_enabled = bool(enabled)
            active_read = cfg is not None
            active_hook = hook
        server_updates.append({"name": name, "enabled": enabled, "hook": hook})

    # (Q281) while IPv6 is on, each server's kea-dhcp6 is asked the same question over its own address (a server Jen has none for, or one that did not answer, is
    # "not read", never "off")
    ipv6 = __kea6.is_ipv6_enabled()
    server_updates6 = []
    active_enabled6 = False
    if ipv6:
        active_server6 = __kea.get_active_kea6_server() if extensions.KEA_SERVERS else None
        for server in extensions.KEA_SERVERS:
            name = server.get("name") or server.get("ssh_host") or f"Server {server.get('id')}"
            r6 = __kea6.kea6_command("config-get", server=server)
            section6 = (r6.get("arguments") or {}).get("Dhcp6") if r6.get("result") == 0 else None
            enabled6 = (
                bool(((section6.get("dhcp-ddns") or {}) if isinstance(section6, dict) else {}).get("enable-updates"))
                if isinstance(section6, dict)
                else None
            )
            if server is active_server6 and enabled6:
                active_enabled6 = True
            server_updates6.append({"name": name, "enabled": enabled6})

    if not ipv6:
        mode = _ddns_mode(active_enabled if active_read else None, active_hook)
    else:
        # D2 is one daemon for both: the mode is `d2` when either of the active server's daemons sends to it
        mode = _ddns_mode(
            (active_enabled or active_enabled6) if active_read else (True if active_enabled6 else None), active_hook
        )

    d2_status = "skip"
    d2_detail = "DDNS updates disabled in dhcp4 and dhcp6" if ipv6 else "DDNS updates disabled in dhcp4"
    d2_stats = None
    if any(s["enabled"] for s in server_updates) or any(s["enabled"] for s in server_updates6):
        r = __kea.kea_command("version-get", service="d2", server=active_server)
        if r.get("result") == 0:
            ver = __kea.parse_kea_version((r.get("arguments") or {}).get("extended", "") or r.get("text", ""))
            d2_status = "ok"
            d2_detail = f"answered{' v' + '.'.join(map(str, ver)) if ver else ''}"
            stats_r = __kea.kea_command("statistic-get-all", service="d2", server=active_server)
            if stats_r.get("result") == 0:
                args = stats_r.get("arguments") or {}
                d2_stats = {
                    k: _stat_value(args, k)
                    for k in (
                        "ncr-received",
                        "ncr-invalid",
                        "ncr-error",
                        "update-sent",
                        "update-signed",
                        "update-unsigned",
                        "update-timeout",
                        "update-error",
                    )
                }
        else:
            d2_status = "warn"
            d2_detail = r.get("text") or "D2 did not answer version-get"

    return {
        "lines": lines,
        "show_log": show_log,
        "lookup_host": lookup_host,
        "lookup_result": lookup_result,
        "log_status": log_status,
        "log_message": log_message,
        "ddns_log": extensions.DDNS_LOG if show_log else "",
        "dns_provider": __writers.effective_provider(extensions.cfg),
        "mode": mode,
        # v5.69.0-beta.7 (Q176): the lease hook is read from the SAME config-get as the update switch; both on is the two-writers warning
        "hook_loaded": active_hook,
        "two_writers": bool(active_hook and active_enabled),
        "two_writers_sentence": __writers.TWO_WRITERS_SENTENCE,
        "server_updates": server_updates,
        "ipv6_enabled": ipv6,
        "server_updates6": server_updates6,
        "d2_status": d2_status,
        "d2_detail": d2_detail,
        "d2_stats": d2_stats,
    }


def _provider_lookup(lookup_host: str):
    """The existing dns_provider-backed hostname lookup — the
    return shape from before v5.23.0; since 7.3.1 a redirect is
    answered with `LOOKUP_REDIRECTED` (see tests/test_ddns.py's
    TestDdnsSshLookupProvider, which still calls this with no ?tab= and
    expects it to run)."""
    try:
        dns_provider = __writers.effective_provider(extensions.cfg)
        if dns_provider == "technitium":
            dns_url = extensions.cfg.get("ddns", "api_url", fallback="")
            dns_token = extensions.cfg.get("ddns", "api_token", fallback="")
            forward_zone = extensions.cfg.get("ddns", "forward_zone", fallback="")
            if dns_url and dns_token:
                import requests as req

                r = _no_redirect(
                    req.get(
                        f"{dns_url}/api/zones/records/get",
                        params={"token": dns_token, "domain": lookup_host, "zone": forward_zone},
                        timeout=5,
                        allow_redirects=False,
                    )
                )
                data = r.json()
                records = data.get("response", {}).get("records", [])
                return records if records else f"No DNS records found for {lookup_host}"
            return "Technitium API not configured."

        if dns_provider == "pihole":
            dns_url = extensions.cfg.get("ddns", "api_url", fallback="")
            dns_pass = extensions.cfg.get("ddns", "api_token", fallback="")
            if dns_url and dns_pass:  # an empty credential is never sent (v5.69.0-beta.8, Q177)
                import requests as req

                try:
                    auth = _no_redirect(
                        req.post(f"{dns_url}/api/auth", json={"password": dns_pass}, timeout=5, allow_redirects=False)
                    )
                    if auth.status_code == 200 and auth.json().get("session", {}).get("valid"):
                        sid = auth.json()["session"]["sid"]
                        r = _no_redirect(
                            req.get(
                                f"{dns_url}/api/dns/records",
                                params={"domain": lookup_host},
                                headers={"X-FTL-SID": sid},
                                timeout=5,
                                allow_redirects=False,
                            )
                        )
                        data = r.json()
                        records = data.get("records", [])
                        return records if records else f"No DNS records found for {lookup_host}"
                    raise Exception("Auth failed")
                except _Redirected:
                    # (Q273, BU20) a redirect is the lookup's answer, never a reason to try the older API with the password in its query
                    raise
                except Exception:
                    r = _no_redirect(
                        req.get(
                            f"{dns_url}/admin/api.php",
                            params={"customdns": "", "action": "get", "auth": dns_pass},
                            timeout=5,
                            allow_redirects=False,
                        )
                    )
                    data = r.json()
                    matches = [e for e in data.get("data", []) if lookup_host in str(e)]
                    return matches if matches else f"No records found for {lookup_host} (Pi-hole v5 API)"
            return "Pi-hole not configured: it needs its address and a password or API token (Settings → Kea → DDNS) - an empty credential is never sent."

        if dns_provider == "adguard":
            dns_url = extensions.cfg.get("ddns", "api_url", fallback="")
            dns_user = extensions.cfg.get("ddns", "api_user", fallback="")
            dns_pass = extensions.cfg.get("ddns", "api_token", fallback="")
            if dns_url and dns_pass:
                import requests as req

                r = _no_redirect(
                    req.get(
                        f"{dns_url}/control/rewrite/list", auth=(dns_user, dns_pass), timeout=5, allow_redirects=False
                    )
                )
                data = r.json()
                matches = [e for e in data if lookup_host in str(e.get("domain", ""))]
                return matches if matches else f"No rewrite rules found for {lookup_host}"
            return "AdGuard Home not configured: it needs its address and a password (Settings → Kea → DDNS) - an empty credential is never sent."

        if dns_provider in ("ssh", "generic"):
            active = __kea.get_active_kea_server()
            ssh_host = active.get("ssh_host") or extensions.KEA_SSH_HOST
            ssh_user = active.get("ssh_user") or extensions.KEA_SSH_USER
            if ssh_host:
                quoted_host = shlex.quote(lookup_host)
                result = subprocess.run(
                    ["ssh"]
                    + __auth.ssh_cli_opts()
                    + ["-o", "ConnectTimeout=10"]
                    + [
                        f"{ssh_user}@{ssh_host}",
                        f"dig +short {quoted_host} 2>/dev/null || host {quoted_host} 2>/dev/null",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                return result.stdout.strip() or f"No DNS result for {lookup_host}"
            import socket

            return socket.gethostbyname(lookup_host)

        return "DNS lookup not configured."
    except _Redirected as e:
        logger.warning("DDNS lookup failed (the provider answered with a redirect, HTTP %s)", e.args[0])
        return LOOKUP_REDIRECTED.format(code=e.args[0])
    except Exception as e:
        # v5.69.0-beta.2 (Q171): requests puts the URL, query string included, in a ConnectionError's text, and Technitium's token and Pi-hole's auth ride in the
        # query. The page gets one sentence for every failure; the log gets the class only.
        logger.warning("DDNS lookup failed (%s)", type(e).__name__)
        return LOOKUP_FAILED


# Kea's own documented defaults for the naming knobs — used to fill in
# a key absent from the live config, so the form shows what Kea would
# actually do today, not a blank/unchecked field that looks unset.
_NAMING_DEFAULTS = {
    "ddns-send-updates": True,
    "ddns-override-no-update": False,
    "ddns-override-client-update": False,
    "ddns-replace-client-name": "never",
    "ddns-generated-prefix": "myhost",
    "ddns-qualifying-suffix": "",
    "ddns-update-on-renew": False,
    "ddns-conflict-resolution-mode": "check-with-dhcid",
    "hostname-char-set": "[^A-Za-z0-9.-]",
    "hostname-char-replacement": "",
}


def _naming_of(section: dict, v6: bool) -> dict:
    """The global naming knobs as a daemon's section has them, Kea's defaults where it has none."""
    naming = {k: section.get(k, _NAMING_DEFAULTS[k]) for k in __edit.DDNS_NAMING_KEYS}
    # (Q281, FACTS C3; Q291, B2-F10: IPv4 too) a file may hold the mode under its older name, as true or false
    mode = __keys.CONFLICT_MODE
    return {**naming, mode: __keys.get(section, mode, _NAMING_DEFAULTS[mode])}


#: the lists of the Naming form: a value that is not in one shows as its first
_REPLACE_NAME = ("never", "always", "when-present", "when-not-present")
#: the checkboxes of the Naming form
_NAMING_BOXES = (
    "enable-updates",
    "ddns-send-updates",
    "ddns-override-no-update",
    "ddns-override-client-update",
    "ddns-update-on-renew",
)


def _naming_posted(get) -> dict:
    """The values of a Naming form as Kea is given them, from `get(name, default)`: a post's own `form.get`, or `_naming_view`'s."""
    values = {name: get(name, "") == "1" for name in _NAMING_BOXES}
    port = get("server-port", "").strip() or "53001"
    values.update(
        {
            "server-ip": get("server-ip", "").strip() or "127.0.0.1",
            # (Q282, C8) the one whole-number test of the tree: `+53001`, `53_001` and a digit that is not ASCII are refused as `+5` is
            "server-port": whole(port),
            "ncr-protocol": get("ncr-protocol", "UDP"),
            "ncr-format": get("ncr-format", "JSON"),
            "ddns-replace-client-name": get("ddns-replace-client-name", "never"),
            "ddns-generated-prefix": get("ddns-generated-prefix", "").strip() or "myhost",
            "ddns-qualifying-suffix": get("ddns-qualifying-suffix", "").strip(),
            "ddns-conflict-resolution-mode": get("ddns-conflict-resolution-mode", "check-with-dhcid"),
            "hostname-char-set": get("hostname-char-set", "").strip() or "[^A-Za-z0-9.-]",
            "hostname-char-replacement": get("hostname-char-replacement", "x"),
        }
    )
    if values["ddns-replace-client-name"] not in _REPLACE_NAME:
        values["ddns-replace-client-name"] = "never"
    return values


def _naming_view(cfg, v6: bool) -> dict:
    """(Q291, B2-F7) What the Naming form of a server with this configuration posts when nobody touches it."""
    section = (cfg or {}).get("Dhcp6" if v6 else "Dhcp4") or {}
    block = section.get("dhcp-ddns") or {}
    held = {**_naming_of(section, v6), **block}
    shown = {k: ("1" if v is True else "" if v is False else str(v)) for k, v in held.items()}
    if v6 or shown.get("ncr-protocol") not in ("UDP", "TCP"):
        shown["ncr-protocol"] = "UDP"  # (kea-dhcp6 has no TCP: its form lists the one)
    shown.pop("ncr-format", None)  # the form has no such field
    if shown.get("ddns-conflict-resolution-mode") not in _CONFLICT_MODES:
        shown["ddns-conflict-resolution-mode"] = _CONFLICT_MODES[0]
    return _naming_posted(lambda name, default="": shown.get(name, default))


def _naming_tab_context(family="v4"):
    """The Naming tab shows the active server. (Q291, B2-F7) A save goes to every
    server and writes only what was changed on the page, over the
    configuration each server had when the page was opened.
    (Q281) `family` "v6" reads kea-dhcp6.conf the same way and the page is one block of settings of THAT daemon; with no server that takes a
    change to kea-dhcp6.conf the form is shown read-only with the Subnets page's sentence."""
    v6 = family == "v6"
    daemon, service = ("Dhcp6", "dhcp6") if v6 else ("Dhcp4", "dhcp4")
    server = __kea.get_active_kea6_server() if v6 else __kea.get_active_kea_server()
    cfg = __host.read_via_transport(server, service)[0] if __host.read_kind(server, service) else None
    section = (cfg or {}).get(daemon, {})
    block = section.get("dhcp-ddns", {})
    naming = _naming_of(section, v6)
    # (Q282, R2) the address Kea holds for a block that leaves `server-ip` out is 127.0.0.1 in both families, with `enable-updates` true too (`pass/q281/s/out/<version>/C.jsonl`,
    # document `C-block-enable-only`: `held_delta` is `{'/dhcp-ddns/enable-updates': True}` alone on 3.0.5, 3.2.1 and 3.3.4)
    server_ip = block.get("server-ip", "127.0.0.1")
    from jen.routes import subnets as _subnets

    # (Q291, B2-F7) the page shows ONE server and a save goes to every one: what each field showed, and each server's configuration as it was then (`opened_form`)
    shown = _naming_view(cfg, v6)
    writes = cfg is not None and current_user.all_subnets and not (v6 and _no_dhcp6_target())
    return {
        "base_shas": _subnets._config_shas(service) if writes else {},
        "opened": json.dumps(shown, sort_keys=True),
        "family": family,
        "write_modes": _subnets._write_modes(service),  # (Q290, QQ)
        "server_ip_shown": server_ip,
        "ipv6_enabled": __kea6.is_ipv6_enabled(),
        "daemon_conf": "kea-dhcp6.conf" if v6 else "kea-dhcp4.conf",
        "read_only_reason": _no_dhcp6_target() if v6 else "",
        # (Q282, EB) a caller without every subnet sees the values and the sentence, and no control that changes anything
        "needs_all_subnets": NAMING_NEEDS_ALL if not current_user.all_subnets else "",
        # (Q282, C8) the pattern the file holds reads `\\d`, `\\w` or `\\s`: Kea takes those as the letters d, w and s
        "perl_class_hint": __d2.PERL_CLASS_HINT if __d2.holds_perl_class(str(naming["hostname-char-set"])) else "",
        "config_unavailable": cfg is None,
        "ddns_block": block,
        # v5.69.0-beta.7 (Q176): a run_script hook that is loaded while the form turns updates on is two writers - the form asks first, and the saved result says it again
        "hook_loaded": __writers.hook_loaded(section),
        "two_writers_sentence": __writers.two_writers_sentence([service]),
        # section.get(k, default) rather than a .setdefault-shaped dict
        # comprehension — a key genuinely present but explicitly `null`
        # in Kea's own JSON is not the same as "absent," but Kea never
        # emits that for these fields, so the simple .get() reads right
        # either way.
        "naming": naming,
    }


def _opened_shas():
    from jen.routes import subnets as _subnets

    return _subnets._opened_shas()


#: (Q282, C4) the refusal of a save that turns updates on over a `max-queue-size` of 0: the daemon does not start with it (`pass/q282/s1/out/<version>/C6.jsonl`, `C4.jsonl`)
QUEUE_ZERO_SENTENCE = (
    "DDNS updates cannot be turned on: the dhcp-ddns block of {conf} on {server} holds max-queue-size 0, and {daemon} does not start with it. "
    "Remove that line from the file first."
)


def _with_the_server_named(edit_fn, values: dict, conf: str, daemon: str, old_page=None):
    """(Q282, C4) The `candidate_for` of a DDNS save: `edit_fn(cfg, values)` for the server's OWN document, and when the engine refuses it for a `max-queue-size` of 0 the refusal
    is the sentence with THIS server in it. The change set writes no server when any one answers with a code it does not skip (the sentence is the code: the change set prints
    `code_messages.get(code, code)`). (Q291, B2-F7) `old_page` (`opened_form.Alike`) is there when the post does not say what its page showed; a server that already has
    every value is not written and not restarted."""

    def candidate(server, cfg):
        if old_page is not None and old_page.differs(cfg):
            return cfg, __opened.OLD_PAGE
        after, code = edit_fn(cfg, values)
        if code == __edit.QUEUE_SIZE_ZERO:
            name = server.get("name") or server.get("ssh_host") or f"Server {server.get('id')}"
            return cfg, QUEUE_ZERO_SENTENCE.format(conf=conf, server=name, daemon=daemon)
        if after == cfg:
            return cfg, "nochange"
        return after, code

    return candidate


def _save_ddns6(values: dict, old_page=None):
    """(Q281) `_save_ddns4` for kea-dhcp6.conf: the same change set, the same per-server guard. Returns True when it applied."""
    result = __changeset.apply_change(
        "dhcp6",
        lambda cfg: __edit.set_ddns6(cfg, values),
        "IPv6 DDNS naming updated",
        code_messages={"nochange": "nothing to change"},
        expected_sha_for=_opened_shas(),
        conflict_phrase=lambda name: "the config on this server changed since you opened the form",
        candidate_for=_with_the_server_named(__edit.set_ddns6, values, "kea-dhcp6.conf", "kea-dhcp6", old_page),
    )
    if result.status == "noservers":
        flash(_no_dhcp6_target() or "No Kea server takes a change to kea-dhcp6.", "error")
        return False
    for style, text in result.lines:
        flash(text, style)
    return result.status == "ok"


def _save_ddns4(values: dict, old_page=None):
    """Write the `values` a person changed to every Kea server that takes
    changes, each guarded by its OWN sha as the page was opened
    (`subnets._form_base_sha`, as Edit Subnet). v5.28.0 (Q24, C2) — a thin
    wrapper over kea_changeset.apply_change()."""
    result = __changeset.apply_change(
        "dhcp4",
        lambda cfg: __edit.set_ddns4(cfg, values),
        "DDNS naming updated",
        code_messages={"nochange": "nothing to change"},
        expected_sha_for=_opened_shas(),
        conflict_phrase=lambda name: "the config on this server changed since you opened the form",
        candidate_for=_with_the_server_named(__edit.set_ddns4, values, "kea-dhcp4.conf", "kea-dhcp4", old_page),
    )
    if result.status == "noservers":
        flash("No Kea server has SSH configured.", "error")
        return False
    for style, text in result.lines:
        flash(text, style)
    return result.status == "ok"


@bp.route("/ddns")
@login_required
def ddns():
    tab = request.args.get("tab", "status")
    if tab not in TABS:
        tab = "status"
    if tab != "status" and (current_user.role == "viewer" or (tab == "verify" and not current_user.all_subnets)):
        # Viewers see Status only (v5.23.0) — the other tabs are all
        # write surfaces or things a viewer has no matching action for.
        # v5.69.0-beta.2 (Q171 fixup, G3): Verify resolves any name and reverse-resolves any address through the Jen host's resolver - it is for a caller who may see
        # every subnet, like the log and the lookup (a scoped caller could read the PTR of a hidden client).
        tab = "status"

    ctx = {"tab": tab, "tabs": TABS}
    if tab == "status":
        ctx.update(_status_tab_context())
    elif tab == "naming":
        ctx.update(_naming_tab_context(_family()))
    elif tab == "d2config":
        ctx.update(_d2config_tab_context())
    elif tab == "verify":
        ctx.update(_verify_tab_context())
    return render_template("ddns.html", **ctx)


# ── Reconcile (v5.47.0 — Q48) ────────────────────────────────────────────────


def _reconcile_rows():
    """Reservations first, then active leases with a hostname — subnet-
    restricted to what current_user can see — plus the set of hostnames
    that belong to an EXPIRED lease somewhere (for telling a stale PTR
    record apart from one that was simply never right). Read-only;
    never touches Kea."""
    rows = []
    expired_names = set()
    # (Q269, BR12) a reconcile that leaves out the file's reservations without a word is not run: Kea's file may hold some and cannot be read
    __store.refuse_if_file_may_hold()
    with __store.statements(beside_leases=True) as db, db.cursor() as cur:
        # bandit B608 (reviewed, baselined): the f-string interpolates only a
        # WHERE clause joined from fixed literals and add_subnet_restriction's
        # fixed fragments — the same pattern every subnet-scoped query uses.
        # Every value is a bound parameter.
        where, params = ["dhcp4_subnet_id > 0", "hostname != ''"], []
        where, params = _add_subnet_restriction(where, params, "hosts", "dhcp4_subnet_id")
        cur.ddns_reconcile_rows_1(where=where, params=params)
        for row in cur.fetchall():
            rows.append({"name": row["hostname"], "ip": row["ip"], "source": "reservation"})

    # the leases of the account's own subnets: its scope, applied inside the door
    for row in __store.active_named_leases(scope=scope_for_user()):
        rows.append({"name": row["hostname"], "ip": row["ip"], "source": "lease"})

    # Expired names are scoped like the two queries above: a restricted user
    # must not learn hostnames from subnets they cannot see. A fixed
    # statement, read for every subnet and filtered per row.
    for row in __store.not_active_lease_names(scope=__store.Scope.ALL):
        if current_user.all_subnets or current_user.can_access_subnet(row["subnet_id"]):
            expired_names.add(row["hostname"].lower())
    return rows, expired_names


def _reconcile_ipv6_note() -> str:
    """(Q281) The one sentence the Reconcile page says while IPv6 is on and kea-dhcp6 sends updates: AAAA records are not compared here yet (the rows are IPv4's). "" otherwise,
    and when kea-dhcp6's config could not be read (nothing is claimed about a daemon that did not answer)."""
    if not __kea6.is_ipv6_enabled():
        return ""
    active_server = __kea.get_active_kea6_server() if extensions.KEA_SERVERS else None
    if active_server is None:
        return ""
    r = __kea6.kea6_command("config-get", server=active_server)
    section = (r.get("arguments") or {}).get("Dhcp6") if r.get("result") == 0 else None
    if isinstance(section, dict) and (section.get("dhcp-ddns") or {}).get("enable-updates"):
        return RECONCILE_IPV6_NOTE
    return ""


#: (Q281) what the Reconcile page says under its heading while kea-dhcp6 sends updates
RECONCILE_IPV6_NOTE = "IPv6 records (AAAA) are not compared on this page yet."


def _reconcile_suffix() -> str:
    active_server = __kea.get_active_kea_server() if extensions.KEA_SERVERS else None
    if active_server is None:
        return ""
    r = __kea.kea_command("config-get", server=active_server)
    if r.get("result") != 0:
        return ""
    return (r.get("arguments") or {}).get("Dhcp4", {}).get("ddns-qualifying-suffix", "")


@bp.route("/ddns/reconcile")
@login_required
@_admin_required
@diagnostic_surface(subject="client")
def ddns_reconcile():
    try:
        limit = int(request.args.get("limit", "200"))
    except ValueError:
        limit = 200
    limit = max(1, min(limit, 1000))
    verdict_filter = request.args.get("verdict", "").strip()

    try:
        rows, expired_names = _reconcile_rows()
    except __store.SAID_WHY as e:
        # (Q268, BP8) the store said why: its own sentence, which carries no credential and no driver's text
        logger.error(f"dns_reconcile row fetch failed: {e}")
        flash(e.sentence, "error")
        return redirect(url_for("ddns.ddns"))
    except Exception as e:
        logger.error(f"dns_reconcile row fetch failed: {e}")
        flash("Could not load reservations/leases to reconcile. Check server logs for details.", "error")
        return redirect(url_for("ddns.ddns"))

    suffix = _reconcile_suffix()
    try:
        results = __reconcile.reconcile(rows, _run_verify, suffix=suffix, limit=limit, expired_names=expired_names)
    except __reconcile.ReconcileBusy:
        # Single-flight: no work, HTTP 200, the same page with a notice.
        flash("A reconciliation is already running — try again in a moment.", "warning")
        return render_template(
            "ddns_reconcile.html",
            results=[],
            counts=__reconcile.summarize([]),
            total=0,
            limit=limit,
            verdict_filter=verdict_filter,
            verdicts=__reconcile.VERDICTS,
            verdict_labels=__reconcile.VERDICT_LABELS,
            tab="reconcile",
            ipv6_note=_reconcile_ipv6_note(),
        )
    counts = __reconcile.summarize(results)

    # Cached for the Health Center check — that check must stay cheap
    # (never resolves at render), so it reads this instead. It is a FLEET-WIDE
    # summary, so only a run by an unrestricted account may write it: a
    # subnet-scoped run would otherwise overwrite it with counts for a subset
    # and show that subset's numbers to everyone.
    if current_user.all_subnets:
        __user.set_global_setting(
            "dns_reconcile_last",
            json.dumps({"ts": datetime.now(timezone.utc).isoformat(), "total": len(results), "verdicts": counts}),
        )
    elif request.args.get("format") != "csv":
        flash("Not cached for the Health Center — this run was limited to your subnets.", "info")

    filtered = [r for r in results if not verdict_filter or r["verdict"] == verdict_filter]

    if request.args.get("format") == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["name", "ip", "source", "expected_a", "observed_a", "expected_ptr", "observed_ptr", "verdict"])
        for r in filtered:
            writer.writerow(
                _safe_row(
                    [
                        r["name"],
                        r["ip"],
                        r["source"],
                        r["expected_a"],
                        r["observed_a"],
                        r["expected_ptr"],
                        r["observed_ptr"],
                        r["verdict"],
                    ]
                )
            )
        output.seek(0)
        return Response(
            output.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment;filename=dns_reconcile.csv"},
        )

    return render_template(
        "ddns_reconcile.html",
        results=filtered,
        counts=counts,
        total=len(results),
        limit=limit,
        verdict_filter=verdict_filter,
        verdicts=__reconcile.VERDICTS,
        verdict_labels=__reconcile.VERDICT_LABELS,
        tab="reconcile",
        ipv6_note=_reconcile_ipv6_note(),
    )


@bp.route("/ddns/naming/save", methods=["POST"])
@login_required
@_admin_required
def ddns_naming_save():
    family = _family()  # (Q281) a family=v6 request is a 404 while IPv6 is off, before anything else is read
    v6 = family == "v6"
    back = url_for("ddns.ddns", tab="naming", family="v6") if v6 else url_for("ddns.ddns", tab="naming")
    if not current_user.all_subnets:
        # (Q282, EB) the naming knobs are the daemon's own, for every subnet: a caller with fewer is told so before anything is read
        flash(NAMING_NEEDS_ALL, "error")
        return redirect(back)
    if v6 and _no_dhcp6_target():
        # (Q281) the same sentence the read-only form shows: a POST never says nothing
        flash(_no_dhcp6_target(), "error")
        return redirect(back)
    # v5.28.0 (Q24, D3) — server-ip/server-port used to reach Kea
    # unvalidated: a non-numeric server-port raised ValueError (a raw
    # 500), and any string at all was accepted as server-ip.
    values = _naming_posted(request.form.get)
    if not __auth.valid_ip(values["server-ip"]):
        flash("DDNS server address must be an IPv4 or IPv6 address.", "error")
        return redirect(back)
    if values["server-port"] is None or not (1 <= values["server-port"] <= 65535):
        flash("DDNS server port must be 1-65535.", "error")
        return redirect(back)
    if v6:
        values["ncr-protocol"] = values["ncr-protocol"].strip().upper()
        values["ncr-format"] = values["ncr-format"].strip().upper()
    # (Q291, B2-F7) a field left as the page showed it is written to no server, and is not held to the form's rules: another server may hold another value there
    opened = __opened.read(request.form)
    new = {name: values[name] for name in __opened.changed(values, opened)}
    if opened:
        new.pop("ncr-format", None)  # (the form has no field for it)
    elif values["server-ip"] == request.form.get("opened-server-ip", "").strip():
        # (Q282, R2) a page of 7.4.0 to 7.4.3 says this much: the address it opened with is no change
        del new["server-ip"]
    refusal = _naming_refusal({**_naming_view({}, v6), **new}, v6)
    if refusal:
        flash(refusal, "error")
        return redirect(back)
    old_page = None if opened else __opened.Alike(lambda cfg: _naming_view(cfg, v6))
    # v5.69.0-beta.7 (Q176): is a run_script hook loaded? Asked of the active server's own file before the save; a config that cannot be read is "not known", which warns nothing
    hook = False
    if values["enable-updates"]:
        active = __kea.get_active_kea6_server() if v6 else __kea.get_active_kea_server()
        # a read for one value: no config revision recorded (it must not race the save that follows), and bounded
        service, daemon = ("dhcp6", "Dhcp6") if v6 else ("dhcp4", "Dhcp4")
        current = (
            __host.read_via_transport(active, service, capture=False, timeout=15)[0]
            if active and __host.read_kind(active, service)
            else None
        )
        hook = __writers.hook_loaded((current or {}).get(daemon, {}))
    saved = _save_ddns6(new, old_page) if v6 else _save_ddns4(new, old_page)
    if saved and v6:
        # (Q281) the audit row of the IPv6 half: the IPv4 noun with a 6; no secret is in this form
        __user.audit(
            "SAVE_DDNS6",
            "dhcp6",
            f"enable-updates={values['enable-updates']} suffix={values['ddns-qualifying-suffix'] or '-'}",
        )
    if saved and __d2.holds_perl_class(values["hostname-char-set"]):
        flash(
            __d2.PERL_CLASS_HINT, "warning"
        )  # (Q282, C8) the save went through: the pattern is Kea's to read, and it reads these as letters
    if saved and values["enable-updates"] and hook:
        flash(__writers.two_writers_sentence(["dhcp6" if v6 else "dhcp4"]), "warning")
    return redirect(back)


# ── D2 configuration (v5.23.0 — Q19) ────────────────────────────────────────


def _d2config_tab_context():
    """Reads D2's own config (kea-dhcp-ddns.conf) from the active
    server, same "one representative server" reasoning as the Naming
    tab — _save_d2_change below pushes to every SSH-configured server."""
    server = __kea.get_active_kea_server() if extensions.KEA_SERVERS else None
    cfg = __host.read_via_transport(server, "d2")[0] if server and __host.read_kind(server, "d2") else None
    d2cfg = (cfg or {}).get("DhcpDdns", {})
    tsig_keys = [
        {"name": k.get("name"), "algorithm": k.get("algorithm")}
        for k in d2cfg.get("tsig-keys", [])
        if isinstance(k, dict)
    ]
    visible_cidrs = [info.get("cidr", "") for info in current_user.filter_subnet_map(extensions.SUBNET_MAP).values()]
    if __kea6.is_ipv6_enabled():
        # (Q281) the IPv6 subnets this account may see (`accessible_subnet6_map`: the same scope rule, for the other numbering space) add their ip6.arpa. zones
        visible_cidrs += [info.get("cidr", "") for info in accessible_subnet6_map().values()]
    reverse_hints = sorted(
        # Q204 (RBAC-005, S16): a reverse zone is derived from a subnet's CIDR - only from the subnets this account may see
        {s for s in (__d2.suggest_reverse_zone(cidr) for cidr in visible_cidrs) if s}
    )
    return {
        # (Q282, EB) a caller without every subnet sees D2's file read-only
        "needs_all_subnets": D2_NEEDS_ALL if not current_user.all_subnets else "",
        "config_unavailable": cfg is None,
        "forward_domains": d2cfg.get("forward-ddns", {}).get("ddns-domains", []),
        "reverse_domains": d2cfg.get("reverse-ddns", {}).get("ddns-domains", []),
        "tsig_keys": tsig_keys,
        "tsig_algorithms": __d2.TSIG_ALGORITHMS,
        # (Q291) Kea 3.2 takes no secret written in its configuration, and that is what the form writes
        "clear_secret_refused_on": __creds.refusing_servers(),
        "credential_guide_url": __kr.CREDENTIAL_GUIDE_URL,
        "credential_guide_title": __kr.CREDENTIAL_GUIDE_TITLE,
        "reverse_zone_hints": reverse_hints,
    }


def _parse_dns_servers(raw: str):
    """One "ip[:port]" per line (or comma-separated) → [(ip, port), ...].
    Port defaults to 53. Returns (servers, error) — error is a message
    string on the first bad entry, else None.

    v5.28.0 (Q24, D3) — an IPv6 address is only ever accepted bracketed
    (`[addr]` or `[addr]:port`) or bare with no port at all; a bare v6
    address can itself end in a colon plus digits, so a trailing
    `:NNN` can never be safely split off as "the port" without
    brackets — that's ambiguous, not parseable, and gets its own
    actionable message rather than a generic "not a valid IP"."""
    servers = []
    for chunk in raw.replace(",", "\n").splitlines():
        chunk = chunk.strip()
        if not chunk:
            continue
        if chunk.startswith("["):
            end = chunk.find("]")
            if end == -1:
                return [], f"'{chunk}' is not a valid IP address."
            ip = chunk[1:end].strip()
            rest = chunk[end + 1 :]
            port_s = rest[1:] if rest.startswith(":") else ""
            if not __auth.valid_ip(ip):
                return [], f"'{ip}' is not a valid IP address."
        elif chunk.count(":") >= 2:
            if __auth.valid_ip(chunk):
                ip, port_s = chunk, ""
            else:
                maybe_ip, _, maybe_port = chunk.rpartition(":")
                if __auth.valid_ip(maybe_ip) and is_whole(maybe_port):
                    return [], f"'{chunk}' looks like an IPv6 address with a port — use [addr]:port for IPv6."
                return [], f"'{chunk}' is not a valid IP address."
        else:
            ip, _, port_s = chunk.partition(":")
            ip = ip.strip()
            if not __auth.valid_ip(ip):
                return [], f"'{ip}' is not a valid IP address."
        port = 53
        if port_s:
            try:
                port = int(port_s)
            except ValueError:
                return [], f"'{port_s}' is not a valid port (1-65535)."
            if not (1 <= port <= 65535):
                return [], f"'{port}' is not a valid port (1-65535)."
        servers.append((ip, port))
    if not servers:
        return [], "At least one DNS server is required."
    return servers, None


def _apply_d2_change(mutate_fn, done_phrase: str):
    """Push a D2 config mutation to every SSH-configured Kea server,
    each guarded by its OWN freshly-read sha (Q11) — same shape as
    _save_ddns4 above, targeting kea-dhcp-ddns.conf instead of
    kea-dhcp4.conf. mutate_fn(cfg) -> (cfg, "ok"|"notfound"|"referenced").
    v5.28.0 (Q24, C2) — a thin wrapper over kea_changeset.apply_change().
    "notfound"/"referenced" are both genuinely per-server, informational,
    skip-and-continue outcomes here (unlike subnets.py's callers, where a
    non-"ok" code aborts the whole change set) — so both are passed as
    skip_codes, overriding the default ("notfound", "nochange")."""
    result = __changeset.apply_change(
        "d2",
        mutate_fn,
        done_phrase,
        skip_codes=("notfound", "referenced"),
        code_messages={"referenced": "still referenced by a domain — remove that first", "notfound": "not found"},
        conflict_phrase=lambda name: "the D2 config on this server changed since you opened the form",
        daemon_label="D2",
    )
    if result.status == "noservers":
        flash("No Kea server has SSH configured.", "error")
        return
    for style, text in result.lines:
        flash(text, style)


@bp.route("/ddns/d2config/domain/add", methods=["POST"])
@login_required
@_admin_required
def ddns_d2_domain_add():
    if _d2_refused():
        return redirect(url_for("ddns.ddns", tab="d2config"))
    direction = request.form.get("direction", "")
    name = request.form.get("name", "").strip()
    key_name = request.form.get("key_name", "").strip()
    servers_raw = request.form.get("servers", "")

    if direction not in ("forward", "reverse"):
        flash("Invalid direction.", "error")
        return redirect(url_for("ddns.ddns", tab="d2config"))
    if not __auth.valid_ddns_zone_name(name):
        flash_field(f"zone-{direction}", "Zone name must be fully-qualified with a trailing dot, e.g. example.com.")
        return redirect(url_for("ddns.ddns", tab="d2config"))
    servers, err = _parse_dns_servers(servers_raw)
    if err:
        flash(err, "error")
        return redirect(url_for("ddns.ddns", tab="d2config"))

    def mutate(cfg):
        return __d2.add_ddns_domain(cfg, direction, name, key_name or None, servers)

    _apply_d2_change(mutate, f"{direction} domain {name} saved")
    return redirect(url_for("ddns.ddns", tab="d2config"))


@bp.route("/ddns/d2config/domain/remove", methods=["POST"])
@login_required
@_admin_required
def ddns_d2_domain_remove():
    if _d2_refused():
        return redirect(url_for("ddns.ddns", tab="d2config"))
    direction = request.form.get("direction", "")
    name = request.form.get("name", "").strip()
    if direction not in ("forward", "reverse") or not name:
        flash("Invalid request.", "error")
        return redirect(url_for("ddns.ddns", tab="d2config"))

    def mutate(cfg):
        return __d2.remove_ddns_domain(cfg, direction, name)

    _apply_d2_change(mutate, f"{direction} domain {name} removed")
    return redirect(url_for("ddns.ddns", tab="d2config"))


@bp.route("/ddns/d2config/tsig/add", methods=["POST"])
@login_required
@_admin_required
def ddns_d2_tsig_add():
    if _d2_refused():
        return redirect(url_for("ddns.ddns", tab="d2config"))
    name = request.form.get("name", "").strip()
    algorithm = request.form.get("algorithm", "")
    secret = request.form.get("secret", "")

    if not __auth.valid_class_name(name):
        # TSIG key names have no Kea-mandated shape; reusing this
        # validator just keeps it to a sane, shell/JSON-safe identifier.
        flash("Key name must start with a letter and contain only letters, digits, - or _.", "error")
        return redirect(url_for("ddns.ddns", tab="d2config"))
    if algorithm not in __d2.TSIG_ALGORITHMS:
        flash("Invalid TSIG algorithm.", "error")
        return redirect(url_for("ddns.ddns", tab="d2config"))
    if not secret:
        flash("A secret is required.", "error")
        return redirect(url_for("ddns.ddns", tab="d2config"))

    def mutate(cfg):
        return __d2.set_tsig_key(cfg, name, algorithm, secret)

    _apply_d2_change(mutate, f"TSIG key {name} saved")
    return redirect(url_for("ddns.ddns", tab="d2config"))


@bp.route("/ddns/d2config/tsig/remove", methods=["POST"])
@login_required
@_admin_required
def ddns_d2_tsig_remove():
    if _d2_refused():
        return redirect(url_for("ddns.ddns", tab="d2config"))
    name = request.form.get("name", "").strip()
    if not name:
        flash("Invalid request.", "error")
        return redirect(url_for("ddns.ddns", tab="d2config"))

    def mutate(cfg):
        return __d2.remove_tsig_key(cfg, name)

    _apply_d2_change(mutate, f"TSIG key {name} removed")
    return redirect(url_for("ddns.ddns", tab="d2config"))


# ── Verify (v5.23.0 — Q19) ───────────────────────────────────────────────────


def _run_verify(hostname: str, ip: str) -> dict:
    """Forward (hostname -> IP) and reverse (IP -> hostname) lookups via
    the Jen host's OWN system resolver — not Kea, not D2 directly; this
    confirms what a client actually sees, whatever put that record there
    (D2 or a provider)."""
    out = {"hostname": hostname, "ip": ip}
    if hostname:
        try:
            infos = socket.getaddrinfo(hostname, None)
            out["forward_ips"] = sorted({info[4][0] for info in infos})
            if ip:
                out["forward_ok"] = ip in out["forward_ips"]
        except socket.gaierror as e:
            out["forward_error"] = str(e)
            out["forward_errno"] = e.errno
    if ip:
        try:
            resolved_name, _aliases, _ips = socket.gethostbyaddr(ip)
            out["reverse_name"] = resolved_name
            if hostname:
                out["reverse_ok"] = resolved_name.rstrip(".").lower() == hostname.rstrip(".").lower()
        except (OSError, socket.herror) as e:
            out["reverse_error"] = str(e)
            out["reverse_errno"] = e.errno
    return out


def _verify_tab_context():
    hostname = request.args.get("hostname", "").strip()
    ip = request.args.get("ip", "").strip()
    result = None
    error = None
    if hostname and not __auth.valid_hostname(hostname):
        error = "Invalid hostname."
    elif ip and not __auth.valid_ip(ip):
        error = "Invalid IP address."
    elif hostname or ip:
        result = _run_verify(hostname, ip)

    active_server = __kea.get_active_kea_server() if extensions.KEA_SERVERS else None
    qualifying_suffix = ""
    if active_server is not None:
        r = __kea.kea_command("config-get", server=active_server)
        if r.get("result") == 0:
            qualifying_suffix = (r.get("arguments") or {}).get("Dhcp4", {}).get("ddns-qualifying-suffix", "")

    return {
        "verify_hostname": hostname,
        "verify_ip": ip,
        "verify_error": error,
        "verify_result": result,
        "forward_zone": extensions.cfg.get("ddns", "forward_zone", fallback=""),
        "qualifying_suffix": qualifying_suffix,
    }

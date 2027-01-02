"""
jen/services/kea.py
───────────────────
The Kea command transport (v5.10.0).

Two connection modes, picked by [kea] connection_mode:

  ca (default)  — one HTTP endpoint (a kea-ctrl-agent) routes every
                  command to kea-dhcp4 / kea-dhcp6 by the JSON "service"
                  field. Byte-identical to every release before 5.10.0.
  direct        — talk to each daemon's own HTTP control socket. ISC
                  deprecated the Control Agent in Kea 3.0 and REMOVED it
                  in 3.2, so a 3.2+ install has nothing to run in ca mode.
                  dhcp4 commands go to KEA_API_URL, dhcp6 commands to that
                  server's api6_url (KEA6_API_URL for the primary) with no
                  fallback — a v4 daemon can't answer v6 — and the
                  "service" field is omitted (3.2 rejects a wrong one;
                  omitting is the portable choice — the daemon still wraps
                  its reply in a one-element list for compatibility, so the
                  response handling below is unchanged).
"""

import logging
import re
import ssl
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import requests
import urllib3
from urllib3.util.ssl_ import create_urllib3_context

from jen import extensions
from jen.services.kea_settings_names import no_dhcp6_address_where as _where

logger = logging.getLogger(__name__)

# v5.10.3 — with [kea] api_tls_verify = false, urllib3 emits an
# InsecureRequestWarning on EVERY request; the dashboard polls, so that
# fills the journal. Say it once per process instead.
_insecure_warned = False


def parse_kea_version(text: str):
    """Pull an (X, Y, Z) integer tuple out of a Kea version string —
    version-get's `arguments.extended` ("3.2.0\\ntarball...") or its
    `text` ("3.2.0"). Returns None when there's no dotted triple to find,
    so callers can say "couldn't tell" rather than guess. The tuple
    compares the obvious way: (3, 0, 0) < (3, 2, 0)."""
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", text or "")
    return tuple(int(g) for g in m.groups()) if m else None


def _tls_verify():
    """The `verify` kwarg for the requests call — only relevant when the
    endpoint URL is https://. A [kea] api_ca path pins verification to that
    CA bundle; otherwise the [kea] api_tls_verify boolean (default True,
    identical to requests' own default).

    v5.10.3 — when verification is deliberately off, suppress urllib3's
    per-request InsecureRequestWarning and log the reason once instead."""
    global _insecure_warned
    verify = extensions.KEA_API_CA or extensions.KEA_API_TLS_VERIFY
    if verify is False and not _insecure_warned:
        _insecure_warned = True
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        logger.warning("Kea TLS verification is disabled ([kea] api_tls_verify = false)")
    return verify


def _tls_client_cert():
    """The `cert` kwarg for the requests call — an (cert, key) pair when
    [kea] api_client_cert AND api_client_key are both set, else None
    (requests' own default). Kea's per-daemon https control socket
    defaults cert-required=true, so an https:// endpoint needs this;
    None keeps ca-mode / http:// behavior byte-identical (v5.10.2)."""
    if extensions.KEA_API_CLIENT_CERT and extensions.KEA_API_CLIENT_KEY:
        return (extensions.KEA_API_CLIENT_CERT, extensions.KEA_API_CLIENT_KEY)
    return None


def validate_client_tls_material(cert_path: str, key_path: str, ca_path: str) -> str | None:
    """
    v5.10.3 — None if the [kea] mTLS material is usable, else a short
    reason. Loads it with the same API requests/urllib3 will use, AS THIS
    PROCESS (www-data), so a mismatched pair, a non-PEM file, or a key the
    service user can't read is caught at save time instead of turning
    every Kea call into an opaque SSLError. os.path.isfile() — the only
    check before this — is a stat(), which succeeds without read
    permission.

    Pure; tested in tests/test_kea_tls_material.py. Deliberately separate
    from security.py::validate_cert_material, which validates Jen's own
    SERVER certificate with PROTOCOL_TLS_SERVER and takes PEM text; this
    one takes paths (the files already live on the Jen host).
    """
    import ssl

    if not cert_path and not key_path and not ca_path:
        return None
    if bool(cert_path) != bool(key_path):
        return "set both the client certificate and key, or neither"
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if cert_path:
        try:
            ctx.load_cert_chain(cert_path, key_path)
        except ssl.SSLError as e:
            if "mismatch" in (e.strerror or str(e)).lower():
                return "the client key does not match the client certificate"
            return f"the client certificate/key could not be loaded ({e.strerror or e})"
        except PermissionError:
            return "the client certificate or key is not readable by the Jen service user — chown root:www-data and chmod 640 it"
        except (OSError, ValueError) as e:
            return f"the client certificate/key could not be loaded ({e})"
    if ca_path:
        try:
            ctx.load_verify_locations(cafile=ca_path)
        except PermissionError:
            return "the CA bundle is not readable by the Jen service user"
        except (ssl.SSLError, OSError, ValueError) as e:
            return f"the CA bundle could not be loaded ({getattr(e, 'strerror', None) or e})"
    return None


class _NoClientCert:
    """The type of NO_CLIENT_CERT — a sentinel with a readable repr."""

    def __repr__(self):
        return "NO_CLIENT_CERT"

    def __bool__(self):
        return False


# v5.67.0-beta.8 (Q120, item f) — "probe with NO client certificate at all". `cert=None` has always meant
# "nothing given, fall back to the SAVED [kea] client certificate", which is right for a caller with no
# opinion and wrong for the setup wizard's Connect step: a form that cleared the certificate fields was
# probed WITH the saved certificate (so the probe passed), then saved the empty fields (so every later call
# failed). A caller that means "none" passes this.
NO_CLIENT_CERT = _NoClientCert()


def _resolve_cert(cert):
    if cert is NO_CLIENT_CERT:
        return None
    return cert if cert is not None else _tls_client_cert()


#: (Q273, BU5) what a call gets when the configured Kea address answers with a redirect. It names no address: this text reaches a page and Jen's log
REDIRECT_REFUSED = (
    "Kea's address answered with a redirect (HTTP {code}). Jen does not follow one, because the command and Jen's client certificate "
    "would go with it: save the address Kea itself answers on (Settings → Kea)."
)


class KeaRedirect(Exception):
    """The configured Kea address answered 3xx. `sentence` (and `str()`) is `REDIRECT_REFUSED` with the code: Jen's own words, no address
    and nothing the far end said, so it is shown as it is."""

    def __init__(self, code: int):
        self.sentence = REDIRECT_REFUSED.format(code=code)
        super().__init__(self.sentence)


def is_redirect_refusal(text) -> bool:
    """(Q274, BV35 and BV16 of the pass on v7.3.1) Whether `text` is this module's own redirect sentence (`REDIRECT_REFUSED` with any code).
    A reader that classifies a failed call by its words asks this FIRST: the sentence names "Jen's client certificate", and the CA rotation
    read it as the daemon turning that certificate down."""
    return isinstance(text, str) and text.startswith(REDIRECT_REFUSED.split(" (HTTP", 1)[0])


def failed_call_text(reply, said_by_kea: str, unknown: str = "no reason given") -> str:
    """(Q274, BV36) The words for a call that did not answer 0. Kea's own refusal is `"<said_by_kea>: <Kea's text>"`. A call Kea never
    answered (`transport`: a timeout, a refused connection, a redirect) is Jen's own sentence alone: eleven places printed it after "Kea
    refused" or "Kea error", so a redirect read "Kea refused the deletion: Kea's address answered with a redirect"."""
    reply = reply or {}
    text = str(reply.get("text") or unknown)
    # (Q275, BW15 R3) two replies Jen fabricates carry no `transport` (nothing was sent, or Kea did answer): `said_by_jen` marks them as Jen's
    # own sentence without saying "Kea may have received this", which is what `transport` means to the ten readers that act on it.
    return text if reply.get("transport") or reply.get("said_by_jen") else f"{said_by_kea}: {text}"


def kea_tls_context() -> ssl.SSLContext:
    """(Q288, E5) The context every verified request to Kea's API is made with: urllib3's own, without the two flags Python 3.13 added to it
    (`VERIFY_X509_STRICT` and `VERIFY_X509_PARTIAL_CHAIN`), so that Jen's verdict on a Kea certificate chain is the same on Python 3.10 and 3.14. Strict
    mode refuses honest private-CA chains (a CA with no key usage, a certificate with no key identifiers: Q237 rejected it on purpose; what a CA must be is
    judged by Jen's own checks in `jen.services.kea_tls`), and a partial chain would accept as an anchor a certificate the earlier Pythons did not. A new
    context each time: the CA of the address being asked is loaded INTO it, and a shared one would trust that CA at every other address."""
    context = create_urllib3_context()
    context.verify_flags &= ~(ssl.VERIFY_X509_STRICT | ssl.VERIFY_X509_PARTIAL_CHAIN)
    return context


class _KeaHttpsAdapter(requests.adapters.HTTPAdapter):
    """`requests`' adapter, with `kea_tls_context()` as the context of the connection. The CA file and the client certificate are still what the call
    names: urllib3 loads them into the context it is given."""

    def build_connection_pool_key_attributes(self, request, verify, cert=None):
        host_params, pool_kwargs = super().build_connection_pool_key_attributes(request, verify, cert)
        pool_kwargs["ssl_context"] = kea_tls_context()
        return host_params, pool_kwargs


class _KeaRequests:
    """(Q288, E5) What `_post` sends with: `requests`, except that a request verified over https is verified with `kea_tls_context()`. With verification
    off, and over http, nothing is verified and the call is `requests`' own. It never follows a redirect, whatever it is asked."""

    exceptions = requests.exceptions

    def post(self, url, *, timeout, **kwargs):
        kwargs.pop("allow_redirects", None)
        if kwargs.get("verify", True) is False or not str(url).lower().startswith("https:"):
            return requests.post(url, timeout=timeout, allow_redirects=False, **kwargs)
        with requests.Session() as session:
            session.mount("https://", _KeaHttpsAdapter())
            return session.post(url, timeout=timeout, allow_redirects=False, **kwargs)


#: the name the module has always sent through, and the one seam a test stands a far end in at
http = _KeaRequests()


def _post(url, *, timeout, **kwargs):
    """THE one outbound request to Kea's API (Q273, BU5 of the pass on v7.3.0-beta.8). `requests` follows a redirect by default: on a 307 or a
    308 the command's body went to the address the answer named (a `config-set` carries Kea's database password), Jen's client certificate
    was presented there, and that server's answer was returned as Kea's. No Kea answers its own API with a redirect, so one is a failed call
    with its own sentence, and nothing is sent to a second address. Every request of this module goes through here (`tests/test_q273.py`)."""
    resp = http.post(url, timeout=timeout, allow_redirects=False, **kwargs)
    if 300 <= resp.status_code < 400:
        raise KeaRedirect(resp.status_code)
    return resp


def test_connection(
    url: str,
    user: str,
    password: str,
    *,
    service: str = "dhcp4",
    omit_service: bool = False,
    verify=None,
    cert=None,
    timeout: int = 8,
):
    """One version-get probe against `url`, independent of the globally
    configured connection. The ONE TLS-aware probe primitive (v5.67.0-beta.5,
    Q117, item f) — Settings' own probe-kea route and /setup's Connect
    step both call this rather than each keeping a separate copy; the
    setup wizard's own prior copy never looked at TLS settings at all,
    so a site with a private CA or Kea's default mTLS socket failed at
    the very first step of the flagship flow.

    `verify`/`cert` explicitly override the configured TLS material —
    for probing a candidate that hasn't been saved yet (as both callers
    above do); omitted (None), they fall back to the current [kea]
    api_ca/api_tls_verify / api_client_cert+api_client_key via
    `_tls_verify()`/`_tls_client_cert()`. Returns (version_text, error):
    exactly one is non-empty.
    """
    result, err = probe_command(
        url,
        user,
        password,
        "version-get",
        service=service,
        omit_service=omit_service,
        verify=verify,
        cert=cert,
        timeout=timeout,
    )
    if result is None:
        return "", err
    return ((result.get("arguments") or {}).get("extended", "") or result.get("text", "")).strip(), ""


def probe_command(
    url: str,
    user: str,
    password: str,
    command: str,
    *,
    service: str = "dhcp4",
    omit_service: bool = False,
    arguments: dict = None,
    verify=None,
    cert=None,
    timeout: int = 8,
):
    """Like test_connection, but for an arbitrary read-only command —
    test_connection's own TLS-aware POST, generalized (v5.67.0-beta.5,
    Q117, item g) so the setup wizard's explicit "Check for DHCPv6" probe
    can follow a successful version-get with a config-get against the
    SAME not-yet-adopted candidate, to list what the daemon actually
    serves before anything is saved. Returns (result_dict, error):
    exactly one is non-empty/non-None — `result_dict` is Kea's own reply
    (`{"result": 0, "arguments": {...}, ...}`), not just its text."""
    payload = {"command": command}
    if not omit_service:
        payload["service"] = [service]
    if arguments:
        payload["arguments"] = arguments
    try:
        resp = _post(
            url,
            json=payload,
            auth=_auth(user, password),
            timeout=timeout,
            verify=verify if verify is not None else _tls_verify(),
            cert=_resolve_cert(cert),
        )
        resp.raise_for_status()
        data = resp.json()
        if isinstance(data, list) and not data:
            return None, "Kea answered with an empty list"
        d = data[0] if isinstance(data, list) else data
        if not isinstance(d, dict):
            return None, "Kea answered with something that is not a reply"
        if d.get("result") != 0:
            return None, d.get("text", "Kea returned an error")
        return d, ""
    except Exception as e:
        from jen.services.auth import scrub_urls

        return None, scrub_urls(str(e))  # (Q190, AF2: a `requests` message may carry the address as it was typed)


# The top-level key a daemon (or the Control Agent) answers a direct-style `config-get` with.
_DAEMON_CONFIG_KEYS = ("Dhcp4", "Dhcp6", "D2", "Control-agent")


def identify_daemon(url: str, user: str, password: str, *, verify=None, cert=None, timeout: int = 8):
    """WHICH process answered at `url`: the reply's top-level config key to a direct-style `config-get`
    (no `service` field) — "Dhcp4"/"Dhcp6"/"D2" for a daemon's own control socket, "Control-agent" for a
    Control Agent — or None on any failure. Advisory only: never raises, and never changes whether a
    probe as a whole succeeded.

    v5.28.1 (Q26, D2) introduced this for Settings' probe-kea (a Control Agent left listening on :8000
    answers `version-get` identically to a real control socket); v5.67.0-beta.8 (Q120, item b) moved it
    here so the setup wizard decides its connection mode the SAME way. It is the only reliable test:
    verified against real kea-dhcp4 3.0.3, 3.2.0 and 3.3.1 (tests/kea_compat), a daemon answers a command
    carrying `service: ["dhcp4"]` exactly as it answers one without, so "it answered a service-style
    probe" says nothing about whether a Control Agent is there.

    A real reply is `{"Dhcp4": {...}, "hash": "..."}` — the known daemon keys are looked for first so the
    trailing `hash` is never mistaken for the answer."""
    result, _err = probe_command(
        url, user, password, "config-get", omit_service=True, verify=verify, cert=cert, timeout=timeout
    )
    if result is None:
        return None
    args = result.get("arguments") or {}
    for key in _DAEMON_CONFIG_KEYS:
        if key in args:
            return key
    return next((k for k in args if k != "hash"), None)


class _NoAuth:
    """An explicit "send no Authorization header". `auth=None` would let `requests` look in the service user's ~/.netrc and send what it finds there to an endpoint that said it has no
    authentication; a callable that leaves the request alone does not."""

    def __call__(self, request):
        return request


_NO_AUTH = _NoAuth()


def _auth(user, password):
    """The Basic credential a request carries (v5.69.0-beta.12, Q181): exactly the endpoint's resolved user and password - and NO Authorization header when both are blank (an endpoint
    that says it has no authentication is sent none, not an empty Basic one)."""
    return (user, password) if (user or password) else _NO_AUTH


def _shown(url) -> str:
    """The ONE way this module puts an address into text a person reads (Q190, AF2): scheme, host and port, never user-info (`auth.shown_url`)."""
    from jen.services.auth import shown_url

    return shown_url(url)


def _endpoint_for(server: dict, service: str):
    """
    (url, user, pwd) for one command - or an error dict when the endpoint has no address or no credential it may use.

    v5.69.0-beta.12 (Q181, V1; CRED-004) - THIS FUNCTION DECIDES NOTHING. Every field it returns is what `credentials.resolve` gave the endpoint, carried on the server dict by
    `derive_kea_servers` (`api_url`/`api_user`/`api_pass`, `api6_*`, `api_d2_*`, and `*_withheld`) and on the KEA6_* / D2_* globals by `AppConfig.apply`: url, user and password under
    ONE reading (a value is its own, a present-blank key is explicit, an absent key inherits - the url in CA mode, the user and password on the same host only). There is no `or`
    here and no fallback to the Control Agent's url, because a second place that decides is how a password reached a host its owner never named four times. An endpoint with no
    address answers with a sentence; one whose password was refused (`*_withheld`) answers with a sentence and NOTHING is sent. `tests/test_credential_transport.py` proves the
    transport posts exactly what `resolve` says; a whole-tree test refuses a new fallback.

    dhcp4 (and anything that isn't "dhcp6"/"d2"): the given server dict, or the [kea] globals when server is None. The primary-only KEA6_*/D2_* globals serve server=None.
    """

    def _no_credential(who: str, url: str, withheld: str):
        from jen.services import credentials as _cred

        return {
            "result": 1,
            "said_by_jen": True,  # (Q275, BW15 R3) Jen's sentence, not Kea's refusal: `failed_call_text` prints it alone
            "text": (
                f"{who} has no credential: {_shown(url)} is on a different host from the one whose password it would inherit ({_cred.label(withheld)}) - "
                'set its own under Settings → Kea (or tick "No password" there if it has no authentication)'
            ),
        }

    if service in ("d2", "dhcp6"):
        if server is None:
            if service == "d2":
                url, user, pwd = extensions.D2_API_URL, extensions.D2_API_USER, extensions.D2_API_PASS
                withheld, who = extensions.D2_API_WITHHELD, "D2"
            else:
                url, user, pwd = extensions.KEA6_API_URL, extensions.KEA6_API_USER, extensions.KEA6_API_PASS
                withheld, who = extensions.KEA6_API_WITHHELD, "Kea6"
        else:
            prefix, label_ = ("api_d2", "D2") if service == "d2" else ("api6", "IPv6")
            url, user, pwd = (
                server.get(f"{prefix}_url", ""),
                server.get(f"{prefix}_user", ""),
                server.get(f"{prefix}_pass", ""),
            )
            withheld, who = (
                server.get(f"{prefix}_withheld", ""),
                f"{server.get('name', 'This server')}'s {label_} endpoint",
            )
        if not url:
            direct = extensions.KEA_CONNECTION_MODE == "direct"
            if service == "d2":
                text = (
                    "D2 needs a kea-dhcp-ddns control-socket URL — set [d2] api_url (Settings → Kea)."
                    if direct
                    else f"{who} has no address to send to (set one under Settings → Kea)."
                )
            else:
                text = (
                    f"IPv6 direct mode needs a kea-dhcp6 control-socket URL — set [kea6] api_url ({_where(is_first_server(server))})."
                    if direct
                    else f"{who} has no address to send to (set one under Settings → Kea)."
                )
            # (Q276, BX8) Jen's sentence, Kea was not asked. (Q277) `no_address` tells this reply from Jen's two other sentences (a
            # credential Jen was not given, an address that answered as another daemon): there a kea-dhcp6 exists and was not reached
            return {"result": 1, "said_by_jen": True, "no_address": True, "text": text}
        if withheld:
            return _no_credential(who, url, withheld)
        return url, user, pwd

    if server is None:
        return extensions.KEA_API_URL, extensions.KEA_API_USER, extensions.KEA_API_PASS
    if server.get("api_withheld") and server.get("api_url"):
        return _no_credential(server.get("name", "This server"), server["api_url"], server["api_withheld"])
    return server.get("api_url", ""), server.get("api_user", ""), server.get("api_pass", "")


def is_first_server(server: dict | None) -> bool:
    """(Q283, F5) Is `server` the first configured Kea server, the one whose kea-dhcp6 address is `[kea6] api_url` (None is that one)?"""
    if server is None or not extensions.KEA_SERVERS:
        return True
    return server.get("id") == extensions.KEA_SERVERS[0].get("id")


def configured_url(server: dict | None, service: str) -> str:
    """The address Jen is CONFIGURED to dial for this daemon (Q189, second pass, finding 1) - "" when it has none. `_endpoint_for` answers a sentence, not a url, for an endpoint whose password
    the credential rule withheld; but that endpoint still EXISTS and still runs whatever TLS material Jen put on its host. A caller that enumerates endpoints (the rotation's inventory) asks this,
    never `_endpoint_for`, or an endpoint drops out of its set the day its credential is withheld."""
    if service in ("d2", "dhcp6"):
        if server is None:
            return (extensions.D2_API_URL if service == "d2" else extensions.KEA6_API_URL) or ""
        return server.get("api_d2_url" if service == "d2" else "api6_url", "") or ""
    if server is None:
        return extensions.KEA_API_URL or ""
    return server.get("api_url", "") or ""


def kea_command(
    command: str,
    service: str = "dhcp4",
    arguments: dict = None,
    server: dict = None,
    timeout: int = 10,
    name_the_daemon: bool = False,
) -> dict:
    """
    Send a command to a specific Kea server (or the primary if None).
    Always returns a dict — never raises. `timeout` defaults to 10s;
    pass a smaller value on a page that must not stall when Kea is slow
    (the Settings landing hint uses 3s).

    Q212 (BB1 b): a reply Jen FABRICATES for a transport fault carries `"transport": "timeout" | "connect" | "error"`; a reply Kea sent never does. The
    configuration-over-the-API module (`jen/services/kea_api_config.py`) tells "Kea refused this" from "no answer" by that key and never by the sentence.

    (Q279) `name_the_daemon=True` sends `"service": [service]` in direct mode as well. A daemon's own socket on Kea 3.2 and 3.3 refuses a
    request that names another daemon ("unsupported service 'dhcp6', expected 'dhcp4'"), which is how the probe of kea-dhcp6 tells an address that
    reaches kea-dhcp4 from one that reaches kea-dhcp6; 3.0 ignores the key. Only that probe passes it: every other request is as it was.
    """
    endpoint = _endpoint_for(server, service)
    if isinstance(endpoint, dict):  # e.g. direct mode with no [kea6] api_url
        return endpoint
    url, user, pwd = endpoint

    if extensions.KEA_CONNECTION_MODE == "direct" and not name_the_daemon:
        payload = {"command": command}
    else:
        payload = {"command": command, "service": [service]}
    if arguments:
        payload["arguments"] = arguments
    try:
        resp = _post(
            url, json=payload, auth=_auth(user, pwd), timeout=timeout, verify=_tls_verify(), cert=_tls_client_cert()
        )
        resp.raise_for_status()
        data = resp.json()
        reply = data[0] if isinstance(data, list) else data
        if not isinstance(reply, dict):
            # (Q242, AZ12) "always returns a dict": JSON that is not an object (a number, a string, null, a list in a list) was returned as it came,
            # and the first caller to read it with `.get` raised. It is no reply, like an answer that is not JSON at all
            logger.error(f"kea_command({command!r}): the answer is a {type(reply).__name__}, not a reply")
            return {"result": 1, "text": "Kea answered with something that is not a reply.", "transport": "error"}
        # v5.28.1 (Q26, D1) — in direct mode, a successful config-get that
        # answers as the WRONG daemon (most often the Control Agent,
        # still listening on :8000 because only its unix socket — not an
        # http one — was ever configured) used to pass straight through
        # as an empty-looking Dhcp4/Dhcp6/DhcpDdns to every silent
        # caller (dashboard, subnets page, drift, Health). Only
        # config-get, only direct mode, only a "successful" reply —
        # ca mode and every other command are untouched.
        if extensions.KEA_CONNECTION_MODE == "direct" and command == "config-get" and reply.get("result") == 0:
            expected = {"dhcp4": "Dhcp4", "dhcp6": "Dhcp6", "d2": "DhcpDdns"}.get(service)
            args = reply.get("arguments") or {}
            if expected and expected not in args:
                found_key = "Control-agent" if "Control-agent" in args else next(iter(args), None)
                found = "the Control Agent" if found_key == "Control-agent" else found_key
                return {
                    "result": 1,
                    "said_by_jen": True,  # (Q275, BW15 R3) as above: Kea did answer, but the sentence is Jen's
                    "text": (
                        f"{_shown(url)} answered config-get as {found or 'an unknown daemon'}, not kea-{service} — "
                        "direct mode needs each daemon's own http control socket (conventionally :8004 for "
                        "dhcp4, :8006 for dhcp6), not the Control Agent (:8000). Settings → Kea → Probe, "
                        'or let Jen add the socket: Settings → Kea → "Set up direct socket" (on Kea 3.2 and later by hand: "Credentials in files on the Kea host" in the admin guide).'
                    ),
                }
        return reply
    except KeaRedirect as e:
        # (Q273, BU5) not Kea's answer: the address Kea is configured on sent Jen elsewhere, and Jen did not go. A reply Jen fabricates, like the
        # three below, so it carries `transport`
        logger.error(f"kea_command({command!r}) against {_shown(url)}: {e}")
        return {"result": 1, "text": e.sentence, "transport": "error"}
    except http.exceptions.ConnectionError:
        return {"result": 1, "text": f"Cannot connect to Kea API at {_shown(url)}", "transport": "connect"}
    except http.exceptions.Timeout:
        return {"result": 1, "text": "Kea API request timed out.", "transport": "timeout"}
    except Exception as e:
        # v5.65.12 (Q101 b): the connect/timeout cases above are canned deliberately (the connect
        # message names the URL - admin-facing and useful, kept). Anything else - a TLS handshake
        # failure, a malformed response, any other transport exception - used to render the raw
        # exception text on the dashboard's config-error banner and the Doctor page. Canned here too;
        # the real text is logged, with the URL and command, for whoever reads Jen's log.
        from jen.services.auth import scrub_urls, shown_url

        logger.error(
            f"kea_command({command!r}) against {shown_url(url)} raised {type(e).__name__}: {scrub_urls(str(e))}"
        )
        return {"result": 1, "text": "Kea API call failed — the details are in Jen's log.", "transport": "error"}


def kea_command_all(command: str, service: str = "dhcp4", arguments: dict = None) -> list:
    """Send command to ALL configured servers. Returns [(server, result), ...]."""
    return [(server, kea_command(command, service, arguments, server=server)) for server in extensions.KEA_SERVERS]


def server_clock_offset(server: dict = None) -> float | None:
    """Seconds the given Kea server's clock is ahead of Jen's, read from
    the HTTP `Date` header on a version-get reply. Positive = Kea ahead.
    Returns None when the server sends no parseable Date header (some
    builds omit it) or the request fails — the caller treats that as
    "couldn't tell", never a failure.

    Built exactly like kea_command's request (same _endpoint_for, auth,
    verify, cert, timeout); never raises. Kea has no clock command, so
    the response header is the only signal available."""
    endpoint = _endpoint_for(server, "dhcp4")
    if isinstance(endpoint, dict):
        return None
    url, user, pwd = endpoint
    if extensions.KEA_CONNECTION_MODE == "direct":
        payload = {"command": "version-get"}
    else:
        payload = {"command": "version-get", "service": ["dhcp4"]}
    try:
        t0 = datetime.now(timezone.utc)
        resp = _post(
            url, json=payload, auth=_auth(user, pwd), timeout=10, verify=_tls_verify(), cert=_tls_client_cert()
        )
        t1 = datetime.now(timezone.utc)
    except Exception:
        return None
    date_hdr = resp.headers.get("Date")
    if not date_hdr:
        return None
    try:
        server_time = parsedate_to_datetime(date_hdr)
    except (TypeError, ValueError):
        return None
    if server_time.tzinfo is None:  # e.g. a "-0000" zone parses naive
        server_time = server_time.replace(tzinfo=timezone.utc)
    local_midpoint = t0 + (t1 - t0) / 2
    return (server_time - local_midpoint).total_seconds()


# v5.65.6 (Q95) - the last version-get answer per server, remembered by kea_is_up() itself.
# The background alert loop asks every server every ~5 s, so this is fresh whenever the app is
# running under its normal entrypoint; /api/v1/health answers from it instead of a live call
# (see cached_kea_health) so it can never block on a Kea that is down.
_HEALTH_CACHE: dict = {}
_PROBE_TIMEOUT_S = 10  # (Q270, BS4) what one probe of a server may take; the name a test shortens
_HEALTH_MAX_AGE_S = 120


def _health_key(server):
    if server and server.get("id") is not None:
        return server["id"]
    servers = extensions.KEA_SERVERS
    return servers[0].get("id") if servers else None


def _version_line(reply: dict) -> str:
    text = (reply.get("arguments") or {}).get("extended") or reply.get("text") or ""
    return text.splitlines()[0] if text else ""


def probe_kea_health(server: dict = None) -> dict:
    """THE Kea probe (v5.65.10, Q99): one version-get, remembered. Returns {"up", "version", "at"} and
    writes the health cache entry. kea_is_up, the status page, the API's live probe and the cache
    the public health endpoint reads all go through this, so a probe is one call: it used to be a
    version-get inside kea_is_up and then a second version-get beside it (two calls at the 10 s
    timeout on a dead server, and `up` true with an empty version when only the second one failed)."""
    reply = kea_command("version-get", server=server, timeout=_PROBE_TIMEOUT_S)
    up = reply.get("result") == 0
    entry = {"up": up, "version": _version_line(reply) if up else None, "at": time.time()}
    _HEALTH_CACHE[_health_key(server)] = entry
    return entry


def kea_is_up(server: dict = None) -> bool:
    """Return True if the given server (or server 1) responds to version-get."""
    return probe_kea_health(server)["up"]


def cached_active_server() -> dict | None:
    """The server Jen is serving from, WITHOUT a probe: the one get_active_kea_server() last chose (its
    10 s cache), else the first configured server. get_active_kea_server() itself probes in an HA pair,
    so the health endpoint, which must never wait on Kea, reads this instead."""
    cached = extensions._active_server_cache.get("server")
    if cached:
        return cached
    servers = extensions.KEA_SERVERS
    return servers[0] if servers else None


def all_cached_kea_health() -> list:
    """Per server, what Jen last learned and when: [{"name", "up", "version", "checked_at"}]. No probe."""
    return [{"name": s.get("name"), **cached_kea_health(s)} for s in extensions.KEA_SERVERS]


def cached_kea_health(server: dict = None, max_age: float = _HEALTH_MAX_AGE_S) -> dict:
    """What Jen last learned about a server, WITHOUT asking Kea: {"up": bool | None, "version":
    str | None, "checked_at": iso | None}. None means "not known" - nothing has probed yet, or the
    last probe is older than `max_age` seconds (the poller stopped) - never a guess. Never blocks."""
    entry = _HEALTH_CACHE.get(_health_key(server if server is not None else cached_active_server()))
    # (Q286, KK) a negative age (the clock set back) is not fresh
    if not entry or not 0 <= time.time() - entry["at"] <= max_age:
        return {"up": None, "version": None, "checked_at": None}
    return {
        "up": entry["up"],
        "version": entry["version"],
        "checked_at": datetime.fromtimestamp(entry["at"], timezone.utc).isoformat(timespec="seconds"),
    }


def ha_arguments(answer) -> dict | None:
    """The `arguments` of an `ha-heartbeat` answer whose result is 0, as an object; None for any other answer (Q244, BB1). Three readers took
    `(answer.get("arguments") or {}).get(...)`: with `arguments` a list, a string or a number that raised `AttributeError`, and the one in
    `get_active_kea_server` is called from inside the alert cycle's one `try`, so the rest of that pass did not run. Arguments of another shape are an
    object with nothing in it: the answer still says the daemon runs HA, and names no state."""
    if not isinstance(answer, dict) or answer.get("result") != 0:
        return None
    arguments = answer.get("arguments")
    return arguments if isinstance(arguments, dict) else {}


def ha_text(arguments, name, default="") -> str:
    """`arguments[name]` when it is text, else `default`: a state that is a number, a list or an object is no state (the rule of `alerts.heartbeat_state`)."""
    value = arguments.get(name)
    return value if isinstance(value, str) else default


#: (Q282, H11) What the alert loop last learned of each server's kea-dhcp6 HA state: `{server id: {"asked", "state", "partner", "member", "at"}}`, `at` a
#: `time.monotonic()` stamp. Written ONLY by `alerts.check_ha6_in_the_loop` (through `remember_ha6` and `forget_ha6`), which is the one sender of kea-dhcp6's
#: `ha-heartbeat`; read by `get_all_server_status`, which sends nothing to kea-dhcp6. The suite resets it with `_reset_kea_health_cache`.
_LAST_HA6: dict = {}
_HA6_MAX_AGE_S = 90  # an answer older than this is "not asked": a page never shows a stale state


def remember_ha6(server: dict, *, state, partner, member, partner_unreachable=False) -> None:
    """(Q282, H11) The alert loop's own answer for one server's kea-dhcp6 (the question was sent): `state` and `partner` are text or None, `member` is True (a
    state was named), False (Kea's "no such command": no HA hook) or None (no answer that was Kea's). Called only by `alerts.check_ha6_in_the_loop`."""
    was = _LAST_HA6.get(server.get("id"))
    now = time.monotonic()
    _LAST_HA6[server.get("id")] = {
        # (Q286, KK) the seconds since the last record, a measured pass of the loop: how long what it learned is good for
        "every": (now - was["at"]) if was else 0.0,
        "asked": True,
        "state": state,
        "partner": partner,
        "member": member,
        "partner_unreachable": bool(
            partner_unreachable
        ),  # (Q283, F2) `kea_ha.partner_unreachable` of the `status-get` the loop sent beside the heartbeat
        "at": now,
    }


def forget_ha6(server: dict) -> None:
    """(Q282, H11) The loop did not ask this server's kea-dhcp6 this pass (no address, not answering, one server): what it remembered is gone. Called only by
    `alerts.check_ha6_in_the_loop`."""
    _LAST_HA6.pop(server.get("id"), None)


def last_ha6(server: dict) -> dict | None:
    """(Q282, H11) What the alert loop last learned of this server's kea-dhcp6 HA state, or None when it learned nothing or it is older than
    `_HA6_MAX_AGE_S` seconds (Q286: or than two passes of the loop, when a pass is longer). Sends nothing."""
    from jen.services import kea_ha

    got = _LAST_HA6.get(server.get("id"))
    if not got or (time.monotonic() - got["at"]) > kea_ha.max_age(got, _HA6_MAX_AGE_S):
        return None
    return got


def get_all_server_status() -> list:
    """
    Return a list of status dicts for every configured server.
    Each dict: {server, up, ha_state, ha_partner, version, ha6_state, ha6_partner, ha6_asked, ha6_member}

    (Q282, H11) The `ha6_*` keys are kea-dhcp6's own HA state as the alert loop last learned it (`last_ha6`): THIS FUNCTION SENDS NOTHING TO kea-dhcp6, so no
    page view, poll or scrape waits on it. With IPv6 off, one server, nothing learned or an answer older than 90 seconds, `ha6_state` and `ha6_partner` are
    None, `ha6_asked` is False and `ha6_member` is None (with IPv6 off the record is not read). `ha6_asked` is True when the loop sent the question.
    `ha6_member` is False when kea-dhcp6 answered, with Kea's own "no such command", that it runs no HA hook (it is not an HA member: never a failure),
    True when it named a state, and None for an answer that was not Kea's (no answer at all). The kea-dhcp4 keys are what they were.
    """
    statuses = []
    from jen.services import kea6

    ha6_on = len(extensions.KEA_SERVERS) > 1 and kea6.is_ipv6_enabled()
    for server in extensions.KEA_SERVERS:
        probe = probe_kea_health(server)  # one version-get: the answer's version is used, not asked for again
        up = probe["up"]
        ha_state = None
        ha_partner = None
        version = probe["version"] or ""
        if up and len(extensions.KEA_SERVERS) > 1:
            args = ha_arguments(kea_command("ha-heartbeat", server=server))
            if args is not None:
                ha_state = ha_text(args, "state", "unknown")
                ha_partner = ha_text(args, "partner-state", "")
        ha6_state = None
        ha6_partner = None
        ha6_asked = False
        ha6_member = None
        ha6_partner_unreachable = False
        learned = last_ha6(server) if ha6_on else None
        if learned:
            ha6_partner_unreachable = bool(learned.get("partner_unreachable"))
            ha6_asked = learned["asked"]
            ha6_state = learned["state"]
            ha6_partner = learned["partner"]
            ha6_member = learned["member"]
        statuses.append(
            {
                "server": server,
                "up": up,
                "ha_state": ha_state,
                "ha_partner": ha_partner,
                "version": version,
                "ha6_state": ha6_state,
                "ha6_partner": ha6_partner,
                "ha6_partner_unreachable": ha6_partner_unreachable,
                "ha6_asked": ha6_asked,
                "ha6_member": ha6_member,
            }
        )
    return statuses


def get_active_kea_server() -> dict | None:
    """
    Return the best server to target for config-get and subnet editing.
    - No server configured: None (it used to raise IndexError).
    - Single server: always returns server 1.
    - HA: returns the primary in a state that serves (`kea_ha.SERVING_STATES`); else (Q286, JW) any server in such a state, before one that is
      `waiting`, `syncing`, `ready` or in a state Jen does not know: a failed primary that comes back answers `ha-heartbeat` in `waiting` with the leases
      of before the outage, while the standby serves. A choice made while the chosen server was not in such a state is not kept for the ten seconds
      (where every server that was asked answered, so asking again costs no timeout).
    - Falls back to the first reachable server that may answer for the first one: the first configured server itself, or a server that
      answers `ha-heartbeat` (it says itself that it runs HA; Jen does not ask whose partner it is), unless the first server itself last
      answered that it runs no HA (Q275).
    Result is cached for 10 seconds to avoid hammering ha-heartbeat. (Q286, KK) A negative age, Jen's clock set back, is not fresh: it pinned the
    choice, a dead server too, for the length of the step.

    (Q274, BV24 of the pass on v7.3.1) Until 7.3.2 the fallback was the first reachable server whatever it was. With two servers that are
    not an HA pair and the first one stopped, every read went to the second, and its answer was shown as the answer: the Leases page of a
    lease-file install said "0 active leases" for as long as the first server was down. A server that does not answer `ha-heartbeat` is
    another Kea with its own leases and its own file, so it never stands in: the first server is the answer, and a first server that is
    down is "did not answer".

    (Q275, BW6 of the pass on v7.3.2) With three servers, the first standalone and the second in HA with the third, a stopped first server was
    stood in for by the second, because it answers `ha-heartbeat` and says nothing of whose partner it is. Now the first server's own answer is
    remembered (`_active_server_cache["first_runs_ha"]`): True when it answered `ha-heartbeat`, False only when Kea itself said it has no such
    command (a reply with no `transport` and `result` 2), never on a timeout or a refused connection. While it is False no other server is asked
    and none stands in. A config write forgets it. What it leaves open: a Jen started while the first server is already stopped has not heard
    its answer and behaves as before, and so does one whose first server was stopped before it ever answered this process.

    (Q276, BX2; Q277, BY4) Q276 forgot "no HA" on a silence: a first server that answered `version-get` and then did not answer `ha-heartbeat` (a
    reply with `transport`) was treated as not having said it. BY4 of the pass on Q276 showed that this lets an HA pair's primary stand in for a
    first server that is UP and only slow, in that same round, and for the whole outage if the first server then stopped. From Q277 a silence
    changes nothing: what was remembered stays, and it is replaced only by the first server's own answer (`args` is not None: True; Kea's own
    result 2: False). BX2's own case (a first server that said "no HA", was restarted WITH HA, and does not answer the heartbeat before it is asked
    again) is open again and registered.
    (BX9, older) With two HA pairs Jen does not ask whose partner a server is: the other pair's primary may stand in.
    """
    if not extensions.KEA_SERVERS:
        return None
    if len(extensions.KEA_SERVERS) == 1:
        return extensions.KEA_SERVERS[0]

    def up(server):
        return kea_is_up(server=server)

    def heartbeat(server):
        reply = kea_command("ha-heartbeat", server=server, timeout=_PROBE_TIMEOUT_S)
        args = ha_arguments(reply)
        return reply, args

    return _choose_server(extensions._active_server_cache, up, heartbeat)


def get_active_kea6_server() -> dict | None:
    """
    (Q288, LS) The server kea-dhcp6 is read from, and written first: `get_active_kea_server`'s rules, asked of kea-dhcp6 (its own `version-get`, and its
    own HA state as the alert loop last learned it, `last_ha6`), with its own ten-second choice and its own memory of a first server that runs no HA
    (`_active_server_cache["v6"]`). (H11) No heartbeat is sent from here: where the loop has learned nothing of a server (a Jen just started, a daemon
    back since the last pass), its `version-get` alone says it is there, and it stands in only where neither the first server nor an HA member answers. Until 7.4.1
    every IPv6 read took kea-dhcp4's choice: with kea-dhcp6 of the chosen server stopped and its partner's in `partner-down` and serving, the IPv6
    pages and routes asked the stopped daemon. With fewer than two servers it is `get_active_kea_server`, and nothing is sent. Callers are IPv6 code,
    which runs only while IPv6 is on.
    """
    if len(extensions.KEA_SERVERS) < 2:
        return get_active_kea_server()

    shared = extensions._active_server_cache
    cache = shared.get("v6")
    if (
        not cache or cache.get("of") is not extensions.KEA_SERVERS
    ):  # the servers were read again: nothing remembered of the old list is used
        cache = shared["v6"] = {"server": None, "ts": 0, "first_runs_ha": None, "of": extensions.KEA_SERVERS}

    def up(server):
        # asked live and written nowhere: what `probe_kea6_health` remembers is what the pages and `/metrics` show as learned, and a choice is not that
        return kea_command("version-get", service="dhcp6", server=server, timeout=_PROBE_TIMEOUT_S).get("result") == 0

    def heartbeat(server):
        # what the alert loop learned (`last_ha6`: 90 s, or two passes of the loop): nothing is sent (H11). The shapes a heartbeat has, for the chooser
        learned = last_ha6(server)
        if not learned:
            return {"result": 1, "transport": "error", "unknown": True}, None
        if learned["member"]:
            return {"result": 0}, {"state": learned["state"]}
        return ({"result": 2} if learned["member"] is False else {"result": 1, "transport": "error"}), None

    return _choose_server(cache, up, heartbeat)


def _choose_server(cache: dict, up, heartbeat) -> dict:
    """The one choice `get_active_kea_server` and `get_active_kea6_server` make: `up(server)` says the daemon answered, `heartbeat(server)` returns
    its `ha-heartbeat` reply and the reply's HA arguments (None where it named none). A reply marked `unknown` is nothing asked and nothing remembered (kea-dhcp6
    alone, Q288): that server is taken only where no first server and no HA member answered. `cache` is that daemon's memory."""
    now = time.time()
    if cache["server"] and 0 <= now - cache["ts"] < 10:
        return cache["server"]

    # (Q270, BS4) ONE probe round per call: each server is asked once (a server that does not answer costs one timeout, and the answer - it is not answering - is what the choice below
    # and the cache hold), and the cache is stamped when the answer ARRIVED, not when the call began: after a 20 s round a stamp from before it was already stale.
    from jen.services.kea_ha import SERVING_STATES

    chosen = None
    serving = None  # (Q286, JW) the first server, of any role, that serves
    first_up = None
    first_up_is_ha = False
    states: dict = {}  # {server id: the state its heartbeat named}
    silent = False  # a server that did not answer `version-get` in this round
    spare = None  # (Q288) the first server that answered and of whose HA nothing is known
    first = extensions.KEA_SERVERS[0]
    for server in extensions.KEA_SERVERS:
        if server is not first and cache.get("first_runs_ha") is False:
            # (Q275, BW6) the first server said itself that it runs no HA: no other server is its partner, so none is asked
            continue
        if not up(server):
            silent = True
            continue
        reply, args = heartbeat(server)
        if server is first:
            if args is not None:
                cache["first_runs_ha"] = True
            elif isinstance(reply, dict) and not reply.get("transport") and reply.get("result") == 2:
                # Kea's own answer that it has no such command: the HA hook is not loaded. A timeout or a refused connection says nothing.
                cache["first_runs_ha"] = False
        if first_up is None and (server is first or args is not None):
            first_up = server
            first_up_is_ha = args is not None
        if args is None and isinstance(reply, dict) and reply.get("unknown"):
            spare = spare or server
        if args is not None:
            state = states[server.get("id")] = ha_text(args, "state", "")
            if state in SERVING_STATES:
                if server.get("role", "primary") == "primary":
                    chosen = server
                    break
                serving = serving or server

    # Fallback: the first reachable server that may answer for the first, and with none the first configured one - remembered too, so a pair that is down is not probed again by every call for ten seconds
    # (Q286, JW) a serving server stands before one that is not, but never before a first server that answered as no HA member (BW6)
    if chosen is None and serving is not None and (first_up is None or first_up_is_ha or cache.get("first_runs_ha")):
        chosen = serving
    chosen = chosen or first_up or spare or extensions.KEA_SERVERS[0]
    cache["server"] = chosen
    unsettled = states.get(chosen.get("id"), "serving") not in (*SERVING_STATES, "serving")
    cache["ts"] = 0 if unsettled and not silent else time.time()
    return chosen


def format_mac(raw_bytes) -> str:
    """Convert raw MAC bytes to colon-separated lowercase hex string."""
    if not raw_bytes:
        return ""
    return ":".join(f"{b:02x}" for b in raw_bytes)

"""
tests/test_kea_transport.py
───────────────────────────
v5.10.0 — jen/services/kea.py became a transport layer. [kea]
connection_mode picks between:

  ca (default)  — one endpoint (a kea-ctrl-agent) routes by the JSON
                  "service" field. Byte-identical to every prior release.
  direct        — talk straight to each daemon's HTTP control socket
                  (Kea 3.2 removed the Control Agent). dhcp4 → KEA_API_URL,
                  dhcp6 → KEA6_API_URL (no fallback), "service" omitted.

The GOLDEN class is the one that matters most: with connection_mode
absent, the outgoing request (URL + JSON body + auth) is unchanged.
"""

import pytest

from jen import extensions
from jen.services import kea as kea_svc


class _Resp:
    def __init__(self, body):
        self._body = body
        self.status_code = 200

    def raise_for_status(self):
        return None

    def json(self):
        return self._body


class _FakeRequests:
    """Drop-in for `jen.services.kea.http` (the `requests` module) that
    records every .post() and returns a canned reply. `.exceptions` is
    the real module so kea_command's except-branches still resolve."""

    import requests as _r

    exceptions = _r.exceptions

    def __init__(self):
        self.calls = []
        self.reply = [{"result": 0, "arguments": {"extended": "3.2.0"}}]

    def post(self, url, json=None, auth=None, timeout=None, verify=None, cert=None, allow_redirects=True):
        self.calls.append({"url": url, "json": json, "auth": auth, "timeout": timeout, "verify": verify, "cert": cert})
        return _Resp(self.reply)


@pytest.fixture
def fake_http(monkeypatch):
    fake = _FakeRequests()
    monkeypatch.setattr(kea_svc, "http", fake)
    return fake


@pytest.fixture(autouse=True)
def _kea_globals(monkeypatch):
    monkeypatch.setattr(extensions, "KEA_API_URL", "http://kea4:8000")
    monkeypatch.setattr(extensions, "KEA_API_USER", "u4")
    monkeypatch.setattr(extensions, "KEA_API_PASS", "p4")
    # ca-mode default: KEA6_* equals KEA_* (AppConfig.apply does this fallback)
    monkeypatch.setattr(extensions, "KEA6_API_URL", "http://kea4:8000")
    monkeypatch.setattr(extensions, "KEA6_API_USER", "u4")
    monkeypatch.setattr(extensions, "KEA6_API_PASS", "p4")
    monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "ca")
    monkeypatch.setattr(extensions, "KEA_API_CA", "")
    monkeypatch.setattr(extensions, "KEA_API_TLS_VERIFY", True)
    monkeypatch.setattr(extensions, "KEA_API_CLIENT_CERT", "")
    monkeypatch.setattr(extensions, "KEA_API_CLIENT_KEY", "")


class TestGoldenCaMode:
    """connection_mode absent/'ca' — nothing about the request changes."""

    def test_dhcp4_request_is_unchanged(self, fake_http):
        kea_svc.kea_command("config-get")
        c = fake_http.calls[0]
        assert c["url"] == "http://kea4:8000"
        assert c["json"] == {"command": "config-get", "service": ["dhcp4"]}
        assert c["auth"] == ("u4", "p4")
        assert c["timeout"] == 10
        assert c["verify"] is True  # == requests' own default
        assert c["cert"] is None  # == requests' own default (no client cert)

    def test_timeout_defaults_to_10_and_is_overridable(self, fake_http):
        # v5.13.0 — the Settings landing hint passes a short timeout so
        # an unreachable Kea can't stall the whole page.
        kea_svc.kea_command("version-get")
        assert fake_http.calls[0]["timeout"] == 10
        kea_svc.kea_command("version-get", timeout=3)
        assert fake_http.calls[1]["timeout"] == 3

    def test_dhcp4_with_arguments(self, fake_http):
        kea_svc.kea_command("subnet4-get", arguments={"id": 1})
        assert fake_http.calls[0]["json"] == {
            "command": "subnet4-get",
            "service": ["dhcp4"],
            "arguments": {"id": 1},
        }

    def test_dhcp6_via_kea6_command_still_routes_through_the_one_endpoint(self, fake_http):
        from jen.services.kea6 import kea6_command

        kea6_command("config-get")
        c = fake_http.calls[0]
        assert c["url"] == "http://kea4:8000"
        assert c["json"] == {"command": "config-get", "service": ["dhcp6"]}

    def test_explicit_kea6_url_is_used_in_ca_mode(self, fake_http, monkeypatch):
        monkeypatch.setattr(extensions, "KEA6_API_URL", "http://kea6-ca:9000")
        from jen.services.kea6 import kea6_command

        kea6_command("version-get")
        assert fake_http.calls[0]["url"] == "http://kea6-ca:9000"

    def test_server_dict_overrides_the_endpoint(self, fake_http):
        srv = {"api_url": "http://kea-standby:8000", "api_user": "us", "api_pass": "ps"}
        kea_svc.kea_command("ha-heartbeat", server=srv)
        c = fake_http.calls[0]
        assert c["url"] == "http://kea-standby:8000"
        assert c["auth"] == ("us", "ps")
        assert c["json"] == {"command": "ha-heartbeat", "service": ["dhcp4"]}


class TestDirectMode:
    @pytest.fixture(autouse=True)
    def _direct(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
        monkeypatch.setattr(extensions, "KEA6_API_URL", "")  # no v4 fallback in direct mode

    def test_dhcp4_omits_the_service_field(self, fake_http):
        kea_svc.kea_command("config-get")
        c = fake_http.calls[0]
        assert c["url"] == "http://kea4:8000"
        assert c["json"] == {"command": "config-get"}
        assert "service" not in c["json"]

    def test_dhcp4_with_arguments_omits_service(self, fake_http):
        kea_svc.kea_command("subnet4-get", arguments={"id": 1})
        assert fake_http.calls[0]["json"] == {"command": "subnet4-get", "arguments": {"id": 1}}

    def test_dhcp6_hits_the_kea6_socket_url(self, fake_http, monkeypatch):
        monkeypatch.setattr(extensions, "KEA6_API_URL", "http://kea6:8006")
        from jen.services.kea6 import kea6_command

        kea6_command("config-get")
        c = fake_http.calls[0]
        assert c["url"] == "http://kea6:8006"
        assert c["json"] == {"command": "config-get"}

    def test_dhcp6_with_no_kea6_url_returns_an_error_dict_without_posting(self, fake_http):
        from jen.services.kea6 import kea6_command

        result = kea6_command("config-get")
        assert result["result"] == 1
        assert "kea-dhcp6 control-socket" in result["text"]
        assert fake_http.calls == []

    def test_kea6_is_up_is_false_when_no_kea6_url(self, fake_http):
        from jen.services.kea6 import kea6_is_up

        assert kea6_is_up() is False
        assert fake_http.calls == []

    def test_per_server_api6_url_wins_over_the_global(self, fake_http, monkeypatch):
        monkeypatch.setattr(extensions, "KEA6_API_URL", "http://global6:8006")
        srv = {
            "api_url": "http://kea4a:8000",
            "api_user": "u",
            "api_pass": "p",
            "api6_url": "http://kea6a:8006",
        }
        kea_svc.kea_command("config-get", service="dhcp6", server=srv)
        assert fake_http.calls[0]["url"] == "http://kea6a:8006"

    def test_per_server_dhcp6_does_not_fall_back_to_that_servers_v4_url(self, fake_http):
        srv = {"api_url": "http://kea4a:8000", "api_user": "u", "api_pass": "p"}  # no api6_url
        result = kea_svc.kea_command("config-get", service="dhcp6", server=srv)
        assert result["result"] == 1
        assert fake_http.calls == []


class TestDirectModeDaemonIdentity:
    """v5.28.1 (Q26, D1) — in direct mode, a "successful" config-get
    that actually answered as the WRONG daemon (most often a Control
    Agent still listening on :8000 because only its unix socket, never
    an http one, was configured) used to pass straight through as an
    empty-looking Dhcp4/Dhcp6/DhcpDdns to every silent caller. Only
    config-get, only direct mode, only a reply with result 0."""

    @pytest.fixture(autouse=True)
    def _direct(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")

    def test_control_agent_reply_in_direct_mode_is_an_error(self, fake_http):
        fake_http.reply = [{"result": 0, "arguments": {"Control-agent": {}}}]
        result = kea_svc.kea_command("config-get")
        assert result["result"] == 1
        assert "Control Agent" in result["text"]
        assert "kea-dhcp4" in result["text"]
        assert "8004" in result["text"]

    def test_correctly_keyed_reply_in_direct_mode_passes_through(self, fake_http):
        fake_http.reply = [{"result": 0, "arguments": {"Dhcp4": {"subnet4": []}}}]
        result = kea_svc.kea_command("config-get")
        assert result == {"result": 0, "arguments": {"Dhcp4": {"subnet4": []}}}

    def test_dhcp6_service_checks_for_dhcp6_key(self, fake_http, monkeypatch):
        monkeypatch.setattr(extensions, "KEA6_API_URL", "http://kea6:8006")
        fake_http.reply = [{"result": 0, "arguments": {"Control-agent": {}}}]
        result = kea_svc.kea_command("config-get", service="dhcp6")
        assert result["result"] == 1
        assert "kea-dhcp6" in result["text"]
        assert "8006" in result["text"]

    def test_the_identical_stub_in_ca_mode_passes_through_unchanged(self, fake_http, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "ca")
        fake_http.reply = [{"result": 0, "arguments": {"Control-agent": {}}}]
        result = kea_svc.kea_command("config-get")
        assert result == {"result": 0, "arguments": {"Control-agent": {}}}

    def test_other_commands_are_not_checked(self, fake_http):
        fake_http.reply = [{"result": 0, "arguments": {"Control-agent": {}}}]
        result = kea_svc.kea_command("version-get")
        assert result == {"result": 0, "arguments": {"Control-agent": {}}}

    def test_an_error_reply_is_not_checked(self, fake_http):
        fake_http.reply = [{"result": 1, "text": "unrelated Kea-side error"}]
        result = kea_svc.kea_command("config-get")
        assert result == {"result": 1, "text": "unrelated Kea-side error"}


class TestPerServerV6Precedence:
    """v5.10.3 — a server's dhcp6 endpoint is THAT server's. Before this,
    the chain hopped through the KEA6_* globals (the PRIMARY's [kea6], or
    in ca mode the primary's [kea] api_url) before reaching the server's
    own api_url — so an HA standby sent its dhcp6 commands to the primary
    with the primary's credentials. The autouse _kea_globals fixture sets
    KEA6_* to the primary's values, which is exactly the trap."""

    # (Q180: a server dict is what `derive_kea_servers` makes - every password already resolved by `credentials.resolve`; `_endpoint_for` no longer falls back from the IPv6 or D2 password
    # to the API's, so the same-host inheritance the resolver would have made is spelled out here)
    STANDBY = {
        "api_url": "http://kea02:8000",
        "api_user": "u2",
        "api_pass": "p2",
        # (Q181: what `derive_kea_servers` writes in CA mode for an endpoint with no IPv6 keys of its own: the server's own address, user and password)
        "api6_url": "http://kea02:8000",
        "api6_user": "u2",
        "api6_pass": "p2",
    }

    def test_ca_standby_without_api6_uses_its_own_v4_endpoint(self, fake_http):
        kea_svc.kea_command("config-get", service="dhcp6", server=dict(self.STANDBY))
        c = fake_http.calls[0]
        assert c["url"] == "http://kea02:8000"  # NOT the primary's kea4:8000
        assert c["auth"] == ("u2", "p2")  # NOT the primary's u4/p4
        assert c["json"] == {"command": "config-get", "service": ["dhcp6"]}

    def test_ca_standby_api6_fields_win(self, fake_http):
        srv = dict(self.STANDBY, api6_url="http://kea02:8006", api6_user="u26", api6_pass="p26")
        kea_svc.kea_command("config-get", service="dhcp6", server=srv)
        c = fake_http.calls[0]
        assert c["url"] == "http://kea02:8006"
        assert c["auth"] == ("u26", "p26")

    def test_ca_standby_api6_url_only_keeps_its_own_v4_creds(self, fake_http):
        srv = dict(self.STANDBY, api6_url="http://kea02:8006")
        kea_svc.kea_command("config-get", service="dhcp6", server=srv)
        c = fake_http.calls[0]
        assert c["url"] == "http://kea02:8006"
        assert c["auth"] == ("u2", "p2")  # not the global KEA6_API_USER ("u4")

    def test_direct_standby_with_api6_url_posts_there(self, fake_http, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
        srv = dict(self.STANDBY, api6_url="http://kea02:8006")
        kea_svc.kea_command("config-get", service="dhcp6", server=srv)
        c = fake_http.calls[0]
        assert c["url"] == "http://kea02:8006"
        assert "service" not in c["json"]

    def test_primary_path_still_uses_the_globals(self, fake_http, monkeypatch):
        """server=None is the primary-only call — KEA6_* is right there."""
        monkeypatch.setattr(extensions, "KEA6_API_URL", "http://kea6-primary:8006")
        kea_svc.kea_command("config-get", service="dhcp6")
        assert fake_http.calls[0]["url"] == "http://kea6-primary:8006"


class TestD2Transport:
    """v5.23.0 (Q19) — D2 (kea-dhcp-ddns) is mode-aware like dhcp6, but
    with its own precedence: a server's api_d2_url wins outright; failing
    that, the primary-only [d2] globals (server is None); failing that,
    in ca mode, that server's own api_url (the CA proxies D2 too); direct
    mode with nothing configured returns the Q9 error dict."""

    @pytest.fixture(autouse=True)
    def _d2_globals(self, monkeypatch):
        # ca-mode default: D2_API_URL equals KEA_API_URL — AppConfig.apply's
        # ca-mode fallback (same reasoning as _kea_globals's KEA6_API_URL
        # default above). Direct-mode tests below explicitly clear this,
        # same as TestDirectMode._direct does for KEA6_API_URL.
        monkeypatch.setattr(extensions, "D2_API_URL", "http://kea4:8000")
        monkeypatch.setattr(extensions, "D2_API_USER", "u4")
        monkeypatch.setattr(extensions, "D2_API_PASS", "p4")

    def test_ca_mode_primary_falls_back_to_kea_api_url_when_no_d2_global(self, fake_http):
        kea_svc.kea_command("version-get", service="d2")
        c = fake_http.calls[0]
        assert c["url"] == "http://kea4:8000"
        assert c["json"] == {"command": "version-get", "service": ["d2"]}

    def test_ca_mode_primary_prefers_the_d2_global_when_set(self, fake_http, monkeypatch):
        monkeypatch.setattr(extensions, "D2_API_URL", "http://d2-primary:8000")
        monkeypatch.setattr(extensions, "D2_API_USER", "ud2")
        monkeypatch.setattr(extensions, "D2_API_PASS", "pd2")
        kea_svc.kea_command("version-get", service="d2")
        c = fake_http.calls[0]
        assert c["url"] == "http://d2-primary:8000"
        assert c["auth"] == ("ud2", "pd2")

    def test_ca_mode_standby_without_api_d2_url_uses_its_own_v4_endpoint(self, fake_http):
        srv = {
            "api_url": "http://kea02:8000",
            "api_user": "u2",
            "api_pass": "p2",
            "api_d2_url": "http://kea02:8000",  # (Q181: resolved - CA mode, no D2 keys of its own)
            "api_d2_user": "u2",
            "api_d2_pass": "p2",
        }
        kea_svc.kea_command("version-get", service="d2", server=srv)
        c = fake_http.calls[0]
        assert c["url"] == "http://kea02:8000"
        assert c["auth"] == ("u2", "p2")

    def test_per_server_api_d2_url_wins_over_everything(self, fake_http, monkeypatch):
        monkeypatch.setattr(extensions, "D2_API_URL", "http://global-d2:8000")
        srv = {
            "api_url": "http://kea02:8000",
            "api_user": "u2",
            "api_pass": "p2",
            "api_d2_url": "http://kea02-d2:8000",
            "api_d2_user": "u2d2",
            "api_d2_pass": "p2d2",
        }
        kea_svc.kea_command("version-get", service="d2", server=srv)
        c = fake_http.calls[0]
        assert c["url"] == "http://kea02-d2:8000"
        assert c["auth"] == ("u2d2", "p2d2")

    def test_api_d2_url_only_keeps_its_own_v4_creds(self, fake_http):
        srv = {
            "api_url": "http://kea02:8000",
            "api_user": "u2",
            "api_pass": "p2",
            "api_d2_pass": "p2",
            "api_d2_user": "u2",
            "api_d2_url": "http://kea02:8001",  # (Q180: another port of the SAME host - `resolve` gives a daemon on a different host no inherited password)
        }
        kea_svc.kea_command("version-get", service="d2", server=srv)
        c = fake_http.calls[0]
        assert c["url"] == "http://kea02:8001"
        assert c["auth"] == ("u2", "p2")  # not the global D2 user/pass

    def test_direct_mode_with_nothing_configured_returns_an_error_dict_without_posting(self, fake_http, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
        monkeypatch.setattr(extensions, "D2_API_URL", "")  # no v4 fallback in direct mode
        result = kea_svc.kea_command("version-get", service="d2")
        assert result["result"] == 1
        assert "kea-dhcp-ddns control-socket" in result["text"]
        assert fake_http.calls == []

    def test_direct_mode_uses_the_d2_global_for_the_primary(self, fake_http, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
        monkeypatch.setattr(extensions, "D2_API_URL", "http://d2:53001")
        kea_svc.kea_command("version-get", service="d2")
        c = fake_http.calls[0]
        assert c["url"] == "http://d2:53001"
        assert "service" not in c["json"]

    def test_direct_mode_per_server_api_d2_url_posts_there(self, fake_http, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
        srv = {"api_url": "http://kea02:8000", "api_d2_url": "http://kea02-d2:53001"}
        kea_svc.kea_command("version-get", service="d2", server=srv)
        assert fake_http.calls[0]["url"] == "http://kea02-d2:53001"

    def test_direct_mode_standby_with_no_api_d2_url_does_not_fall_back_to_its_v4_url(self, fake_http, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
        srv = {"api_url": "http://kea02:8000"}  # no api_d2_url
        result = kea_svc.kea_command("version-get", service="d2", server=srv)
        assert result["result"] == 1
        assert fake_http.calls == []


class TestResponseNormalization:
    def test_list_wrapped_response_is_unwrapped(self, fake_http):
        fake_http.reply = [{"result": 0, "text": "ok"}]
        assert kea_svc.kea_command("version-get") == {"result": 0, "text": "ok"}

    def test_bare_object_response_passes_through(self, fake_http):
        fake_http.reply = {"result": 0, "text": "ok"}
        assert kea_svc.kea_command("version-get") == {"result": 0, "text": "ok"}


class TestInsecureWarningIsSaidOnce:
    """v5.10.3 — with api_tls_verify = false urllib3 warns on EVERY
    request; the dashboard polls, so that fills the journal. Suppress the
    per-request warning and log the reason once per process instead."""

    def test_disabled_once_and_logged_once(self, fake_http, monkeypatch, caplog):
        import urllib3

        monkeypatch.setattr(extensions, "KEA_API_TLS_VERIFY", False)
        monkeypatch.setattr(kea_svc, "_insecure_warned", False)
        calls = []
        monkeypatch.setattr(urllib3, "disable_warnings", lambda *a, **kw: calls.append(a))

        with caplog.at_level("WARNING", logger="jen.services.kea"):
            kea_svc.kea_command("version-get")
            kea_svc.kea_command("version-get")

        assert len(calls) == 1
        assert calls[0][0] is urllib3.exceptions.InsecureRequestWarning
        assert sum("verification is disabled" in r.message for r in caplog.records) == 1
        assert [c["verify"] for c in fake_http.calls] == [False, False]

    def test_not_touched_when_verification_is_on(self, fake_http, monkeypatch):
        import urllib3

        monkeypatch.setattr(kea_svc, "_insecure_warned", False)
        calls = []
        monkeypatch.setattr(urllib3, "disable_warnings", lambda *a, **kw: calls.append(a))
        kea_svc.kea_command("version-get")
        assert calls == []


class TestClientCert:
    """v5.10.2 — [kea] api_client_cert / api_client_key become requests'
    `cert=(cert, key)` pair (Kea's https socket defaults cert-required)."""

    def test_none_when_neither_is_set(self, fake_http):
        kea_svc.kea_command("version-get")
        assert fake_http.calls[0]["cert"] is None

    def test_pair_when_both_set(self, fake_http, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_API_CLIENT_CERT", "/etc/jen/ssl/c.pem")
        monkeypatch.setattr(extensions, "KEA_API_CLIENT_KEY", "/etc/jen/ssl/c.key")
        kea_svc.kea_command("version-get")
        assert fake_http.calls[0]["cert"] == ("/etc/jen/ssl/c.pem", "/etc/jen/ssl/c.key")

    def test_none_when_only_cert_set(self, fake_http, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_API_CLIENT_CERT", "/etc/jen/ssl/c.pem")
        kea_svc.kea_command("version-get")
        assert fake_http.calls[0]["cert"] is None

    def test_passed_in_direct_mode_too(self, fake_http, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
        monkeypatch.setattr(extensions, "KEA_API_CLIENT_CERT", "/c.pem")
        monkeypatch.setattr(extensions, "KEA_API_CLIENT_KEY", "/c.key")
        kea_svc.kea_command("config-get")
        assert fake_http.calls[0]["cert"] == ("/c.pem", "/c.key")


class TestTlsVerify:
    def test_ca_bundle_path_is_passed_as_verify(self, fake_http, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_API_CA", "/etc/jen/ssl/kea-ca.pem")
        kea_svc.kea_command("version-get")
        assert fake_http.calls[0]["verify"] == "/etc/jen/ssl/kea-ca.pem"

    def test_verify_false_when_toggle_off_and_no_ca(self, fake_http, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_API_TLS_VERIFY", False)
        kea_svc.kea_command("version-get")
        assert fake_http.calls[0]["verify"] is False

    def test_ca_path_wins_over_the_toggle(self, fake_http, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_API_CA", "/ca.pem")
        monkeypatch.setattr(extensions, "KEA_API_TLS_VERIFY", False)
        kea_svc.kea_command("version-get")
        assert fake_http.calls[0]["verify"] == "/ca.pem"


class _RaisingRequests(_FakeRequests):
    """A .post() that raises instead of answering — the three except-branches this class covers."""

    def __init__(self, exc):
        super().__init__()
        self._exc = exc

    def post(self, url, json=None, auth=None, timeout=None, verify=None, cert=None, allow_redirects=True):
        self.calls.append({"url": url})
        raise self._exc


class TestExceptionHandling:
    """v5.65.12 (Q101 b). ConnectionError and Timeout are canned deliberately (the ConnectionError
    line names the API URL — admin-facing and useful); anything else used to return the raw
    exception's own str(e), which reached the dashboard's config-error banner and the Doctor page
    verbatim — a TLS handshake failure, a malformed response, whatever the transport happened to
    raise. Canned now too, with the real text logged instead."""

    def test_connection_error_names_the_url(self, monkeypatch):
        import requests

        fake = _RaisingRequests(requests.exceptions.ConnectionError("refused"))
        monkeypatch.setattr(kea_svc, "http", fake)
        result = kea_svc.kea_command("version-get")
        assert result["result"] == 1
        assert "http://kea4:8000" in result["text"]
        assert "refused" not in result["text"]

    def test_timeout_is_canned(self, monkeypatch):
        import requests

        fake = _RaisingRequests(requests.exceptions.Timeout("took too long"))
        monkeypatch.setattr(kea_svc, "http", fake)
        result = kea_svc.kea_command("version-get")
        assert result["result"] == 1
        assert result["text"] == "Kea API request timed out."

    def test_any_other_transport_exception_is_canned_not_raw(self, monkeypatch, caplog):
        """A non-HTTP exception (e.g. ssl.SSLError) used to reach the caller as str(e) - the
        message must carry no exception class name and no URL, and the real detail is logged."""
        import logging
        import ssl

        fake = _RaisingRequests(ssl.SSLError("certificate verify failed: self-signed certificate"))
        monkeypatch.setattr(kea_svc, "http", fake)
        with caplog.at_level(logging.ERROR, logger="jen.services.kea"):
            result = kea_svc.kea_command("version-get")
        assert result["result"] == 1
        assert result["text"] == "Kea API call failed — the details are in Jen's log."
        assert "SSLError" not in result["text"] and "http://kea4:8000" not in result["text"]
        assert "certificate verify failed" not in result["text"]
        logged = "\n".join(r.message for r in caplog.records)
        assert "SSLError" in logged and "http://kea4:8000" in logged and "version-get" in logged

    def test_a_generic_exception_is_canned_the_same_way(self, monkeypatch):
        fake = _RaisingRequests(ValueError("unexpected token at position 4"))
        monkeypatch.setattr(kea_svc, "http", fake)
        result = kea_svc.kea_command("config-get")
        assert result == {
            "result": 1,
            "text": "Kea API call failed — the details are in Jen's log.",
            "transport": "error",
        }


class TestTransportKey:
    """Q212 (BB1 b): a reply Jen fabricates for a transport fault carries `transport` (`timeout` | `connect` | `error`); a reply Kea sent never does. The
    configuration-over-the-API module reads that key and never the sentence, so a Kea refusal and a missing answer cannot be confused."""

    def test_a_connection_error_is_connect(self, monkeypatch):
        import requests

        monkeypatch.setattr(kea_svc, "http", _RaisingRequests(requests.exceptions.ConnectionError("refused")))
        assert kea_svc.kea_command("config-set")["transport"] == "connect"

    def test_a_timeout_is_timeout(self, monkeypatch):
        import requests

        monkeypatch.setattr(kea_svc, "http", _RaisingRequests(requests.exceptions.Timeout("slow")))
        assert kea_svc.kea_command("config-write")["transport"] == "timeout"

    def test_anything_else_is_error(self, monkeypatch):
        monkeypatch.setattr(kea_svc, "http", _RaisingRequests(ValueError("bad json")))
        assert kea_svc.kea_command("config-get")["transport"] == "error"

    def test_a_refusal_from_kea_never_carries_it(self, monkeypatch):
        class _Resp:
            status_code = 200  # (Q273) the real answer has one, and `kea._post` reads it

            def raise_for_status(self):
                pass

            def json(self):
                return [{"result": 1, "text": "a pool does not match the prefix of a subnet"}]

        class _Http:
            exceptions = __import__("requests").exceptions

            def post(self, *a, **kw):
                return _Resp()

        monkeypatch.setattr(kea_svc, "http", _Http())
        reply = kea_svc.kea_command("config-set")
        assert reply["result"] == 1 and "transport" not in reply

"""
tests/test_settings_direct_socket.py
────────────────────────────────────
v5.29.0 (Q29, B1/B2) — Settings → Kea → "Set up direct socket": Jen
adds the daemon's own http control socket to its config over SSH
(kea_changeset.apply_change on that one server), restarts it, probes
the new socket, and only if it answers AS that daemon writes its own
config (per-daemon URL, and `connection_mode = direct` for dhcp4).
Driven by tests/_kea_host_fakes.py::FakeHelper for the Kea-host side
and test_kea_probe's _FakeHTTP for the command API — no SSH, no Kea.

The property every test here protects: a failed probe (didn't answer,
or answered as the Control Agent) leaves Jen's settings untouched —
the 2026-09-13 dashboard-blank trap can't be produced through this
path.
"""

import configparser
import pathlib

import pytest

from jen import extensions
from jen.config import app_config
from jen.services import credentials as cred
from jen.services import kea as kea_svc
from jen.services import kea_host
from tests._kea_host_fakes import FakeHelper
from tests.test_kea_probe import _FakeHTTP, _ok

CA_URL = "http://1.2.3.4:8000"
SOCK = "http://10.0.0.5:8004"
DHCP4_OK = [{"result": 0, "arguments": {"Dhcp4": {}}}]
AS_CA = [{"result": 0, "arguments": {"Control-agent": {}}}]


@pytest.fixture
def isolated_config(tmp_path):
    """A throwaway jen.config with an SSH host on the primary (the flow
    edits the daemon's config over SSH) and a second, SSH-less server."""
    original_path = extensions.CONFIG_FILE
    cfg = configparser.ConfigParser()
    cfg["kea"] = {"api_url": CA_URL, "api_user": "u4", "api_pass": "p4"}
    cfg["kea_db"] = {"host": "dbhost", "user": "du", "password": "dp", "database": "kea"}
    cfg["jen_db"] = {"host": "dbhost", "user": "ju", "password": "jp", "database": "jen"}
    cfg["server"] = {"http_port": "5050", "https_port": "8443"}
    cfg["subnets"] = {"1": "LAN, 192.168.1.0/24"}
    cfg["kea_ssh"] = {"host": "10.0.0.5", "user": "kea", "kea_conf": "/etc/kea/kea-dhcp4.conf"}
    cfg["kea_server_2"] = {
        "name": "standby",
        "api_url": "http://kea02:8000",
        "api_user": "u2",
        "api_pass": "p2",
        "ssh_host": "10.0.0.6",
        "ssh_user": "kea",
    }
    path = tmp_path / "jen.config"
    with open(path, "w") as f:
        cfg.write(f)
    extensions.CONFIG_FILE = str(path)
    app_config.reload()
    yield path
    extensions.CONFIG_FILE = original_path
    from tests.conftest import _patch_extensions

    _patch_extensions()


def _on_disk(path):
    p = configparser.ConfigParser()
    p.read(str(path))
    return p


@pytest.fixture(autouse=True)
def no_probe_sleep(monkeypatch):
    """v5.29.3 — the post-restart probe retries with real sleeps; the
    tests only care about the attempt sequence, never the wall clock."""
    slept = []
    monkeypatch.setattr("jen.routes.settings.infrastructure.time.sleep", lambda s: slept.append(s))
    return slept


@pytest.fixture(autouse=True)
def no_leftover_recovery_incident():
    """Q187 (AC3): an unproved recovery is a settings row that outlives the request - one test's probe-pending must not be the next test's banner."""
    from jen.services import kea_changeset

    kea_changeset.clear_attention()
    yield
    kea_changeset.clear_attention()


class _RefusesThenAnswers(_FakeHTTP):
    """A socket that isn't listening yet: ConnectionError for the first
    `refuse` posts to `frag`, then normal answers — a daemon opening its
    HTTP listener a few seconds after `systemctl restart`."""

    def __init__(self, replies, config_replies=None, frag="10.0.0.5:8004", refuse=2):
        super().__init__(replies, config_replies)
        self.frag, self.refuse = frag, refuse

    def post(self, url, json=None, auth=None, timeout=None, verify=None, cert=None, allow_redirects=True):
        if self.frag in url and self.refuse > 0:
            self.refuse -= 1
            self.calls.append({"url": url, "json": json, "cert": cert, "auth": auth})
            raise self.exceptions.ConnectionError("[Errno 111] Connection refused")
        return super().post(url, json=json, auth=auth, timeout=timeout, verify=verify, cert=cert)


@pytest.fixture
def fake(monkeypatch):
    f = FakeHelper()
    f.configs[(1, "dhcp4")] = {
        "Dhcp4": {
            "interfaces-config": {"interfaces": ["eth0"]},
            "control-socket": {"socket-type": "unix", "socket-name": "/run/kea/kea4-ctrl-socket"},
            "subnet4": [],
        }
    }
    f.configs[(1, "dhcp6")] = {"Dhcp6": {"control-socket": {"socket-type": "unix", "socket-name": "/run/kea/kea6"}}}
    f.configs[(1, "d2")] = {"DhcpDdns": {"ip-address": "127.0.0.1"}}
    f.configs[(2, "dhcp4")] = {"Dhcp4": {"control-socket": {"socket-type": "unix", "socket-name": "/run/kea/kea4"}}}
    for k in list(f.configs):
        f.shas[k] = f"sha-{k[0]}-{k[1]}"
    f.responses["test-config"] = {"ok": True}
    f.responses["apply-config"] = {"ok": True, "backup": None, "sha256": "sha-new"}
    f.responses["service"] = {"ok": True, "unit": "kea-dhcp4-server", "state": "active"}
    monkeypatch.setattr(kea_host, "helper_call", f.helper_call)
    monkeypatch.setattr(kea_host, "record_helper_status", lambda *a, **k: None)
    monkeypatch.setattr(kea_host, "helper_status", dict)
    monkeypatch.setattr("jen.services.config_revisions.latest", lambda *a, **k: None)
    monkeypatch.setattr("jen.services.config_revisions.record", lambda *a, **k: None)
    return f


@pytest.fixture
def http(monkeypatch):
    """`http(replies, config_replies)` — the version check on the current
    endpoint, the probe of the new socket, and the identity config-get
    all go through kea_svc.http."""

    def _install(replies, config_replies=None):
        fk = _FakeHTTP(replies, config_replies)
        monkeypatch.setattr(kea_svc, "http", fk)
        return fk

    return _install


def _setup(client, server_id=1, service="dhcp4", follow=True, **over):
    data = {"scheme": "http", "address": "10.0.0.5", "port": "8004", "user": "kea-api", "password": "s3cret"}
    data.update(over)
    return client.post(
        f"/settings/infrastructure/direct-socket/{server_id}/{service}", data=data, follow_redirects=follow
    )


def _happy_http(http):
    """Current CA endpoint answers Kea 3.0.4; the new socket answers and
    identifies as Dhcp4."""
    return http(
        {"1.2.3.4:8000": _ok("3.0.4"), "10.0.0.5:8004": _ok("3.0.4")}, config_replies={"10.0.0.5:8004": DHCP4_OK}
    )


class TestHttpFlowSuccess:
    def test_writes_the_socket_restarts_probes_and_switches_jen_to_direct(
        self, logged_in_client, db, isolated_config, fake, http
    ):
        fk = _happy_http(http)
        r = _setup(logged_in_client)
        assert r.status_code == 200

        # Kea side: read → test → apply → restart, on server 1 only.
        assert [op for op in fake.ops() if op != "read-config"] == ["test-config", "apply-config", "service"]
        assert {sid for (sid, _op, _p) in fake.calls} == {1}
        applied = fake.payload_for("apply-config")["config"]["Dhcp4"]
        assert "control-socket" not in applied
        assert applied["control-sockets"][0] == {"socket-type": "unix", "socket-name": "/run/kea/kea4-ctrl-socket"}
        assert applied["control-sockets"][1] == {
            "socket-type": "http",
            "socket-address": "10.0.0.5",
            "socket-port": 8004,
            "authentication": {"type": "basic", "realm": "kea", "clients": [{"user": "kea-api", "password": "s3cret"}]},
        }
        assert fake.payload_for("service")["action"] == "restart"

        # Probe: version-get with no service field, then config-get, both at
        # the NEW url. (Later calls at that url are the settings page
        # rendering after the redirect, now in direct mode — kea_is_up.)
        probe_calls = [c for c in fk.calls if "10.0.0.5:8004" in c["url"]]
        assert [c["json"]["command"] for c in probe_calls[:2]] == ["version-get", "config-get"]
        assert all("service" not in c["json"] for c in probe_calls)
        assert probe_calls[0]["auth"] == ("kea-api", "s3cret")

        # Jen side, written only after the probe.
        on_disk = _on_disk(isolated_config)
        assert on_disk.get("kea", "connection_mode") == "direct"
        assert on_disk.get("kea", "api_url") == SOCK
        assert on_disk.get("kea", "api_user") == "kea-api"
        assert on_disk.get("kea", "api_pass") == "s3cret"
        assert on_disk.get("kea", "direct_prev_api_url") == CA_URL
        assert extensions.KEA_CONNECTION_MODE == "direct"
        assert b"answers directly at http://10.0.0.5:8004" in r.data

    def test_probe_waits_for_a_daemon_that_is_still_starting(
        self, logged_in_client, db, isolated_config, fake, monkeypatch, no_probe_sleep
    ):
        """v5.29.3 — the maintainer's first https setup: everything on the
        Kea side succeeded, then the probe got "connection refused"
        because kea-dhcp4 hadn't opened its listener yet. The probe now
        retries for ~15 s; two refusals then an answer is a success."""
        fk = _RefusesThenAnswers(
            {"1.2.3.4:8000": _ok("3.0.4"), "10.0.0.5:8004": _ok("3.0.4")}, config_replies={"10.0.0.5:8004": DHCP4_OK}
        )
        monkeypatch.setattr(kea_svc, "http", fk)
        r = _setup(logged_in_client)
        socket_calls = [c for c in fk.calls if "10.0.0.5:8004" in c["url"]]
        assert [c["json"]["command"] for c in socket_calls[:4]] == ["version-get"] * 3 + ["config-get"]
        assert len(no_probe_sleep) == 2  # slept between the refused attempts only
        assert _on_disk(isolated_config).get("kea", "connection_mode") == "direct"
        assert b"answers directly at http://10.0.0.5:8004" in r.data

    def test_a_socket_that_never_answers_reports_the_attempts(
        self, logged_in_client, db, isolated_config, fake, http, no_probe_sleep
    ):
        from jen.services import kea_changeset

        kea_changeset.clear_attention()
        http({"1.2.3.4:8000": _ok("3.0.4")})
        r = _setup(logged_in_client)
        assert b"after 8 attempts over 16 s" in r.data
        assert len(no_probe_sleep) == 7
        assert _on_disk(isolated_config).get("kea", "connection_mode", fallback="ca") == "ca"
        # Q187 (AC1/AC3): nothing was replaced (the daemon had only its unix socket), so the new one STAYS - as a recorded, unproved state, not only a flash
        assert [(i["server_id"], i["category"]) for i in kea_changeset.recovery_incidents()] == [(1, "probe-pending")]
        kea_changeset.clear_attention()

    def test_a_replacement_that_never_answers_puts_the_socket_you_had_back(
        self, logged_in_client, db, isolated_config, fake, http, no_probe_sleep
    ):
        """Q187 (AC1): the executed P1 of beta.17 - the new socket replaced a working one in place and, when it did not answer, the old one was simply gone."""
        import copy

        from jen.services import kea_changeset
        from jen.services.kea_authoring import build_control_socket

        kea_changeset.clear_attention()
        original = [
            fake.configs[(1, "dhcp4")]["Dhcp4"].pop("control-socket"),
            build_control_socket("http", "10.0.0.9", 8004, "u4", "p4"),
        ]
        fake.configs[(1, "dhcp4")]["Dhcp4"]["control-sockets"] = copy.deepcopy(original)

        def apply(server, op, payload):
            fake.configs[(server.get("id"), payload["service"])] = copy.deepcopy(payload["config"])
            return {"ok": True, "backup": None, "sha256": "sha-new"}

        fake.responses["apply-config"] = apply
        # (Q188: "undone" needs the endpoint Jen dials - the Control Agent at 1.2.3.4:8000 - to answer as one, so it identifies itself)
        http({"1.2.3.4:8000": _ok("3.0.4")}, config_replies={"1.2.3.4:8000": AS_CA})
        r = _setup(logged_in_client)
        assert b"The socket you had (http 10.0.0.9:8004) is back" in r.data
        assert b"the new one (http 10.0.0.5:8004) did not answer" in r.data
        assert fake.configs[(1, "dhcp4")]["Dhcp4"]["control-sockets"] == original, (
            "the daemon's list is what it was, key for key"
        )
        on_disk = _on_disk(isolated_config)
        assert on_disk.get("kea", "connection_mode", fallback="ca") == "ca" and on_disk.get("kea", "api_url") == CA_URL
        assert kea_changeset.recovery_incidents() == []

    def test_blank_credentials_default_to_the_pair_jen_already_uses(
        self, logged_in_client, db, isolated_config, fake, http
    ):
        fk = _happy_http(http)
        _setup(logged_in_client, user="", password="")
        entry = fake.payload_for("apply-config")["config"]["Dhcp4"]["control-sockets"][1]
        assert entry["authentication"]["clients"] == [{"user": "u4", "password": "p4"}]
        probe = next(c for c in fk.calls if "10.0.0.5:8004" in c["url"])
        assert probe["auth"] == ("u4", "p4")

    def test_socket_already_present_still_probes_and_writes(self, logged_in_client, db, isolated_config, fake, http):
        """A re-run after a firewall fix: set_control_socket says nochange,
        so nothing is applied or restarted — but the probe and the Jen
        config write still happen."""
        from jen.services.kea_authoring import build_control_socket

        fake.configs[(1, "dhcp4")]["Dhcp4"]["control-sockets"] = [
            fake.configs[(1, "dhcp4")]["Dhcp4"].pop("control-socket"),
            build_control_socket("http", "10.0.0.5", 8004, "kea-api", "s3cret"),
        ]
        _happy_http(http)
        r = _setup(logged_in_client)
        assert "apply-config" not in fake.ops()
        assert "service" not in fake.ops()
        assert _on_disk(isolated_config).get("kea", "connection_mode") == "direct"
        assert b"already has exactly this socket" in r.data

    def test_dhcp6_on_the_primary_writes_kea6_url_and_not_the_mode(
        self, logged_in_client, db, isolated_config, fake, http
    ):
        http(
            {"1.2.3.4:8000": _ok("3.0.4"), "10.0.0.5:8006": _ok("3.0.4")},
            config_replies={"10.0.0.5:8006": [{"result": 0, "arguments": {"Dhcp6": {}}}]},
        )
        r = _setup(logged_in_client, service="dhcp6", port="8006", user="u4", password="p4")
        on_disk = _on_disk(isolated_config)
        assert on_disk.get("kea6", "api_url") == "http://10.0.0.5:8006"
        # Q182 (X4): the fixture reaches the Control Agent at 1.2.3.4 and the new socket by 10.0.0.5 - two spellings of the host, which the resolver compares as written - so the
        # pair that answered the probe is the endpoint's OWN (it used to be dropped as "the same pair as [kea]", leaving [kea6] without a credential)
        endpoint = cred.resolve(on_disk)[
            "kea6"
        ]  # (the user rides with the endpoint's own password, so it need not be a key of its own)
        assert (endpoint.user, endpoint.password, endpoint.source) == ("u4", "p4", "own")
        assert on_disk.get("kea", "connection_mode", fallback="ca") == "ca"
        assert b"still in Control Agent mode" in r.data
        assert fake.payload_for("apply-config")["service"] == "dhcp6"

    def test_dhcp6_on_the_same_host_spelled_the_same_way_writes_no_override(
        self, logged_in_client, db, isolated_config, fake, http
    ):
        """The other half of X4: a socket on the Control Agent's own host (spelled the same) inherits the pair - no redundant [kea6] override."""
        cfg = _on_disk(isolated_config)
        cfg.set("kea", "api_url", "http://10.0.0.5:8000")
        with open(isolated_config, "w") as f:
            cfg.write(f)
        app_config.reload()
        http(
            {"10.0.0.5:8000": _ok("3.0.4"), "10.0.0.5:8006": _ok("3.0.4")},
            config_replies={"10.0.0.5:8006": [{"result": 0, "arguments": {"Dhcp6": {}}}]},
        )
        _setup(logged_in_client, service="dhcp6", port="8006", user="u4", password="p4")
        on_disk = _on_disk(isolated_config)
        assert on_disk.get("kea6", "api_url") == "http://10.0.0.5:8006"
        assert not on_disk.has_option("kea6", "api_user") and not on_disk.has_option("kea6", "api_pass")

    def test_dhcp6_set_up_by_ip_on_a_primary_named_by_hostname_is_read_with_the_probed_pair(
        self, logged_in_client, db, isolated_config, fake, http
    ):
        """S2 (subagent): the route end to end. The primary is reached by name, the dhcp6 socket by IP: [kea6] holds the pair that answered, and the transport sends exactly it."""
        cfg = _on_disk(isolated_config)
        cfg.set("kea", "api_url", "http://kea-a.lan:8000")
        with open(isolated_config, "w") as f:
            cfg.write(f)
        app_config.reload()
        fk = http(
            {"kea-a.lan:8000": _ok("3.0.4"), "10.0.0.5:8006": _ok("3.0.4")},
            config_replies={"10.0.0.5:8006": [{"result": 0, "arguments": {"Dhcp6": {}}}]},
        )
        r = _setup(logged_in_client, service="dhcp6", port="8006", user="", password="")
        # the form was left blank: the default for an address on a different spelling of the host is nothing (`_daemon_creds` is `resolve`'s answer), so the person is asked
        # and nothing is sent to the Kea host or written
        assert b"fill both in" in r.data and "apply-config" not in fake.ops()
        assert not _on_disk(isolated_config).has_section("kea6")
        fk.calls.clear()
        _setup(logged_in_client, service="dhcp6", port="8006", user="u4", password="p4")
        on_disk = _on_disk(isolated_config)
        endpoint = cred.resolve(on_disk)[
            "kea6"
        ]  # (the user rides with the endpoint's own password, so it need not be a key of its own)
        assert (endpoint.user, endpoint.password, endpoint.source) == ("u4", "p4", "own")
        fk.calls.clear()
        reply = kea_svc.kea_command("version-get", "dhcp6", server=extensions.KEA_SERVERS[0])
        assert reply.get("result") == 0
        assert [(c["url"], c["auth"]) for c in fk.calls] == [("http://10.0.0.5:8006", ("u4", "p4"))]

    def test_dhcp6_with_its_own_credentials_writes_the_override(
        self, logged_in_client, db, isolated_config, fake, http
    ):
        http(
            {"1.2.3.4:8000": _ok("3.0.4"), "10.0.0.5:8006": _ok("3.0.4")},
            config_replies={"10.0.0.5:8006": [{"result": 0, "arguments": {"Dhcp6": {}}}]},
        )
        _setup(logged_in_client, service="dhcp6", port="8006", user="six", password="6pw")
        on_disk = _on_disk(isolated_config)
        assert on_disk.get("kea6", "api_user") == "six"
        assert on_disk.get("kea6", "api_pass") == "6pw"

    def test_d2_on_the_primary_writes_d2_url(self, logged_in_client, db, isolated_config, fake, http):
        http(
            {"1.2.3.4:8000": _ok("3.0.4"), "10.0.0.5:53001": _ok("3.0.4")},
            config_replies={"10.0.0.5:53001": [{"result": 0, "arguments": {"DhcpDdns": {}}}]},
        )
        _setup(logged_in_client, service="d2", port="53001")
        on_disk = _on_disk(isolated_config)
        assert on_disk.get("d2", "api_url") == "http://10.0.0.5:53001"
        assert fake.payload_for("apply-config")["config"]["DhcpDdns"]["control-sockets"][0]["socket-port"] == 53001

    def test_extra_server_writes_its_own_section_and_warns_about_the_others(
        self, logged_in_client, db, isolated_config, fake, http
    ):
        http({"kea02:8000": _ok("3.0.4"), "10.0.0.6:8004": _ok("3.0.4")}, config_replies={"10.0.0.6:8004": DHCP4_OK})
        r = _setup(logged_in_client, server_id=2, address="10.0.0.6")
        on_disk = _on_disk(isolated_config)
        assert on_disk.get("kea_server_2", "api_url") == "http://10.0.0.6:8004"
        assert on_disk.get("kea_server_2", "direct_prev_api_url") == "http://kea02:8000"
        assert on_disk.get("kea", "connection_mode") == "direct"
        # The primary still points at its Control Agent — named in the warning.
        assert b"still point at something that isn" in r.data
        assert CA_URL.encode() in r.data


class TestHttpFlowRefusesToMisconfigureJen:
    """Every branch here must leave [kea] exactly as the fixture wrote it."""

    def _assert_untouched(self, path):
        on_disk = _on_disk(path)
        assert on_disk.get("kea", "api_url") == CA_URL
        assert on_disk.get("kea", "connection_mode", fallback="ca") == "ca"
        assert not on_disk.has_option("kea", "direct_prev_api_url")

    def test_socket_answering_as_the_control_agent_is_not_adopted(
        self, logged_in_client, db, isolated_config, fake, http
    ):
        http({"1.2.3.4:8000": _ok("3.0.4"), "10.0.0.5:8004": _ok("3.0.4")}, config_replies={"10.0.0.5:8004": AS_CA})
        r = _setup(logged_in_client)
        assert "apply-config" in fake.ops()  # the Kea edit itself happened
        self._assert_untouched(isolated_config)
        assert b"answered as the Control Agent, not kea-dhcp4" in r.data
        assert b"none of its settings were changed" in r.data

    def test_socket_that_does_not_answer_is_not_adopted(self, logged_in_client, db, isolated_config, fake, http):
        http({"1.2.3.4:8000": _ok("3.0.4")})  # nothing at :8004
        r = _setup(logged_in_client)
        assert "apply-config" in fake.ops()
        self._assert_untouched(isolated_config)
        assert b"answer a version-get" in r.data  # "didn't" — Jinja escapes the apostrophe
        assert b"firewall" in r.data

    def test_restart_failure_stops_before_the_probe(self, logged_in_client, db, isolated_config, fake, http):
        fk = http(
            {"1.2.3.4:8000": _ok("3.0.4"), "10.0.0.5:8004": _ok("3.0.4")}, config_replies={"10.0.0.5:8004": DHCP4_OK}
        )
        fake.responses["service"] = {"ok": False, "error": "systemctl failed", "detail": "unit failed"}
        r = _setup(logged_in_client)
        self._assert_untouched(isolated_config)
        assert b"did NOT restart" in r.data
        assert not any("10.0.0.5:8004" in c["url"] for c in fk.calls)

    def test_preflight_failure_aborts_with_no_write(self, logged_in_client, db, isolated_config, fake, http):
        http({"1.2.3.4:8000": _ok("3.0.4")})
        fake.responses["test-config"] = {"ok": False, "error": "testerror", "detail": "unknown parameter"}
        r = _setup(logged_in_client)
        assert "apply-config" not in fake.ops()
        self._assert_untouched(isolated_config)
        assert b"config validation failed" in r.data

    def test_kea_older_than_272_is_refused_before_any_ssh(self, logged_in_client, db, isolated_config, fake, http):
        http({"1.2.3.4:8000": _ok("2.6.1")})
        r = _setup(logged_in_client)
        assert fake.calls == []
        self._assert_untouched(isolated_config)
        assert b"predates per-daemon control sockets" in r.data

    def test_unreachable_current_endpoint_does_not_block(self, logged_in_client, db, isolated_config, fake, http):
        """A Kea 3.2 box with the Control Agent gone answers nothing in ca
        mode — the version check must not stand in the way of the fix."""
        http({"10.0.0.5:8004": _ok("3.2.0")}, config_replies={"10.0.0.5:8004": DHCP4_OK})
        _setup(logged_in_client)
        assert _on_disk(isolated_config).get("kea", "connection_mode") == "direct"

    @pytest.mark.parametrize(
        "address,phrase",
        [
            ("0.0.0.0", b"Refusing to bind 0.0.0.0"),
            ("::", b"Refusing to bind 0.0.0.0"),
            ("kea.example", b"must be an IP literal"),
            ("", b"must be an IP literal"),
        ],
    )
    def test_bad_bind_address_is_refused_before_any_ssh(
        self, logged_in_client, db, isolated_config, fake, http, address, phrase
    ):
        http({"1.2.3.4:8000": _ok("3.0.4")})
        r = _setup(logged_in_client, address=address)
        assert fake.calls == []
        assert phrase in r.data
        self._assert_untouched(isolated_config)

    @pytest.mark.parametrize("port", ["0", "70000", "abc"])
    def test_bad_port_is_refused(self, logged_in_client, db, isolated_config, fake, http, port):
        http({"1.2.3.4:8000": _ok("3.0.4")})
        r = _setup(logged_in_client, port=port)
        assert fake.calls == []
        assert b"between 1 and 65535" in r.data

    def test_the_control_agents_own_address_is_refused(self, logged_in_client, db, isolated_config, fake, http):
        http({"1.2.3.4:8000": _ok("3.0.4")})
        r = _setup(logged_in_client, address="1.2.3.4", port="8000")
        assert fake.calls == []
        assert b"own address on Kea Server 1" in r.data

    def test_an_unknown_scheme_is_refused(self, logged_in_client, db, isolated_config, fake, http):
        http({"1.2.3.4:8000": _ok("3.0.4")})
        r = _setup(logged_in_client, scheme="ftp")
        assert fake.calls == []
        assert b"must be http or https" in r.data

    def test_server_without_ssh_host_is_refused(self, logged_in_client, db, isolated_config, fake, http, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [dict(extensions.KEA_SERVERS[0], ssh_host="")])
        http({"1.2.3.4:8000": _ok("3.0.4")})
        r = _setup(logged_in_client)
        assert fake.calls == []
        assert b"has no SSH host configured" in r.data

    def test_unknown_service_and_server_are_refused(self, logged_in_client, db, isolated_config, fake, http):
        http({})
        assert b"Unknown Kea service" in _setup(logged_in_client, service="ca").data
        assert b"Unknown Kea server" in _setup(logged_in_client, server_id=9).data
        assert fake.calls == []

    def test_superadmin_only(self, client, db, isolated_config, fake, http):
        from tests.conftest import restricted_client

        http({"1.2.3.4:8000": _ok("3.0.4")})
        c, _uid = restricted_client(client, db, allowed_subnets=[], role="admin")
        r = _setup(c, follow=False)
        assert r.status_code == 302
        assert "/settings/kea" not in r.headers["Location"]  # bounced to the dashboard, not back to the form
        assert fake.calls == []
        self._assert_untouched(isolated_config)


class TestSwitchBack:
    @pytest.fixture
    def direct_primary(self, isolated_config, fake):
        """The primary already on its own socket, mode direct, CA URL remembered."""
        from jen.services.kea_authoring import build_control_socket

        app_config.write_values(
            [
                ("kea", "connection_mode", "direct"),
                ("kea", "api_url", SOCK),
                ("kea", "direct_prev_api_url", CA_URL),
            ],
            typed={
                "kea",
                "kea6",
                "d2",
            },  # (Q180: this fixture seeds the state the route would have written - the superadmin's explicit act)
        )
        fake.configs[(1, "dhcp4")]["Dhcp4"]["control-sockets"] = [
            fake.configs[(1, "dhcp4")]["Dhcp4"].pop("control-socket"),
            build_control_socket("http", "10.0.0.5", 8004, "u4", "p4"),
        ]
        return isolated_config

    def test_removes_the_socket_restores_the_ca_url_and_mode(self, logged_in_client, db, direct_primary, fake, http):
        http(
            {"1.2.3.4:8000": _ok("3.0.4")}, config_replies={"1.2.3.4:8000": AS_CA}
        )  # second pass (Q186): the saved Control Agent address is identified before the socket goes
        # (the standby's v4 URL answers nothing → it isn't on a direct socket)
        # (Q184, Z1: the Control Agent is at a different address from the socket, so the person types its password - the route infers nothing)
        r = logged_in_client.post(
            "/settings/infrastructure/direct-socket/1/dhcp4/remove", data={"password": "p4"}, follow_redirects=True
        )
        assert r.status_code == 200
        applied = fake.payload_for("apply-config")["config"]["Dhcp4"]["control-sockets"]
        assert [s["socket-type"] for s in applied] == ["unix"]
        assert fake.payload_for("service")["action"] == "restart"
        on_disk = _on_disk(direct_primary)
        assert on_disk.get("kea", "api_url") == CA_URL
        assert not on_disk.has_option("kea", "direct_prev_api_url")
        assert on_disk.get("kea", "connection_mode") == "ca"
        assert b"switched back to Control Agent mode" in r.data

    def test_mode_stays_direct_while_another_server_answers_as_dhcp4(
        self, logged_in_client, db, direct_primary, fake, http
    ):
        http(
            {"kea02:8000": _ok("3.0.4"), "1.2.3.4:8000": _ok("3.0.4")},
            config_replies={
                "kea02:8000": DHCP4_OK,
                "1.2.3.4:8000": AS_CA,
            },  # (Q187, AC6: the saved address is identified here too)
        )
        r = logged_in_client.post(
            "/settings/infrastructure/direct-socket/1/dhcp4/remove", data={"password": "p4"}, follow_redirects=True
        )
        on_disk = _on_disk(direct_primary)
        assert on_disk.get("kea", "api_url") == CA_URL
        assert on_disk.get("kea", "connection_mode") == "direct"
        assert b"stays in direct mode" in r.data
        assert b"standby" in r.data

    def test_dhcp6_switch_back_clears_the_override_only(self, logged_in_client, db, isolated_config, fake, http):
        app_config.write_values(
            [("kea", "connection_mode", "direct"), ("kea6", "api_url", "http://10.0.0.5:8006")], typed={"kea", "kea6"}
        )
        fake.responses["service"] = {"ok": True, "unit": "kea-dhcp6-server", "state": "active"}
        http({})
        r = logged_in_client.post("/settings/infrastructure/direct-socket/1/dhcp6/remove", follow_redirects=True)
        on_disk = _on_disk(isolated_config)
        assert not on_disk.has_section("kea6")
        assert on_disk.get("kea", "connection_mode") == "direct"  # dhcp6 never touches the mode
        assert b"no http/https control socket to remove" in r.data  # the fixture's dhcp6 config had none
        assert b"inherits the v4 URL" in r.data

    def test_without_a_typed_password_a_move_to_the_control_agents_address_is_refused_before_the_kea_host_is_touched(
        self, logged_in_client, db, direct_primary, fake, http
    ):
        """Q184 (Z1): the socket is at 10.0.0.5, the Control Agent at 1.2.3.4 - a different host - and nothing was typed: the writer refuses, the Kea host is never asked, the file is byte-identical."""
        http({})
        before = direct_primary.read_bytes()
        r = logged_in_client.post("/settings/infrastructure/direct-socket/1/dhcp4/remove", follow_redirects=True)
        assert b"moved to a different host" in r.data and b"Nothing was changed" in r.data
        assert "apply-config" not in fake.ops() and "service" not in fake.ops()
        assert direct_primary.read_bytes() == before

    def test_the_saved_control_agent_pair_is_restored_when_asked(
        self, logged_in_client, db, direct_primary, fake, http
    ):
        app_config.write_values(
            [("kea", "direct_prev_api_user", "ca-user"), ("kea", "direct_prev_api_pass", "ca-pass")], typed=set()
        )
        http(
            {"1.2.3.4:8000": _ok("3.0.4")}, config_replies={"1.2.3.4:8000": AS_CA}
        )  # second pass (Q186): the saved Control Agent address is identified before the socket goes
        logged_in_client.post(
            "/settings/infrastructure/direct-socket/1/dhcp4/remove", data={"restore_saved": "1"}, follow_redirects=True
        )
        on_disk = _on_disk(direct_primary)
        assert (on_disk.get("kea", "api_user"), on_disk.get("kea", "api_pass")) == ("ca-user", "ca-pass")
        assert on_disk.get("kea", "api_url") == CA_URL and on_disk.get("kea", "connection_mode") == "ca"
        assert not on_disk.has_option("kea", "direct_prev_api_pass") and not on_disk.has_option(
            "kea", "direct_prev_api_user"
        )

    def test_with_no_saved_control_agent_address_the_removal_is_refused_before_the_kea_host_is_touched(
        self, logged_in_client, db, direct_primary, fake, http
    ):
        """AB3 (Q186): the saved address is gone and no other server keeps direct mode - flipping to Control Agent mode would leave Jen pointing at the socket it just removed."""
        app_config.write_values([("kea", "direct_prev_api_url", "")], typed=set())
        http({})
        before = direct_primary.read_bytes()
        r = logged_in_client.post(
            "/settings/infrastructure/direct-socket/1/dhcp4/remove", data={"password": "p4"}, follow_redirects=True
        )
        assert b"no Control Agent address to return to" in r.data
        assert "apply-config" not in fake.ops() and "service" not in fake.ops()
        assert direct_primary.read_bytes() == before

    def test_a_saved_address_that_answers_as_the_daemon_is_not_restored(
        self, logged_in_client, db, direct_primary, fake, http
    ):
        """Second pass (Q186, finding 1): the saved address merely differs as text from a direct socket - it is identified like a typed one, and refused."""
        http({"1.2.3.4:8000": _ok("3.0.4")}, config_replies={"1.2.3.4:8000": DHCP4_OK})
        before = direct_primary.read_bytes()
        r = logged_in_client.post(
            "/settings/infrastructure/direct-socket/1/dhcp4/remove", data={"password": "p4"}, follow_redirects=True
        )
        assert b"not as a Control Agent" in r.data and b"Type the Control Agent" in r.data
        assert "apply-config" not in fake.ops() and direct_primary.read_bytes() == before

    def test_the_forms_control_agent_address_is_identified_first_and_then_used(
        self, logged_in_client, db, direct_primary, fake, http
    ):
        app_config.write_values([("kea", "direct_prev_api_url", "")], typed=set())
        http({"ca.lan:8000": _ok("3.0.4")}, config_replies={"ca.lan:8000": AS_CA})
        r = logged_in_client.post(
            "/settings/infrastructure/direct-socket/1/dhcp4/remove",
            data={"ca_url": "http://ca.lan:8000", "password": "ca-pass", "user": "ca-user"},
            follow_redirects=True,
        )
        assert r.status_code == 200
        on_disk = _on_disk(direct_primary)
        assert on_disk.get("kea", "api_url") == "http://ca.lan:8000" and on_disk.get("kea", "connection_mode") == "ca"
        assert (on_disk.get("kea", "api_user"), on_disk.get("kea", "api_pass")) == ("ca-user", "ca-pass")
        assert fake.payload_for("service")["action"] == "restart"

    def test_an_address_that_answers_as_the_daemon_is_not_a_control_agent(
        self, logged_in_client, db, direct_primary, fake, http
    ):
        app_config.write_values([("kea", "direct_prev_api_url", "")], typed=set())
        http({"ca.lan:8000": _ok("3.0.4")}, config_replies={"ca.lan:8000": DHCP4_OK})
        before = direct_primary.read_bytes()
        r = logged_in_client.post(
            "/settings/infrastructure/direct-socket/1/dhcp4/remove",
            data={"ca_url": "http://ca.lan:8000", "password": "ca-pass"},
            follow_redirects=True,
        )
        assert b"not as a Control Agent" in r.data and "apply-config" not in fake.ops()
        assert direct_primary.read_bytes() == before

    def test_the_page_offers_the_password_field_and_names_the_address(
        self, logged_in_client, db, direct_primary, mock_kea
    ):
        app_config.write_values([("kea", "direct_prev_api_pass", "ca-pass")], typed=set())
        r = logged_in_client.get("/settings/kea")
        assert b'name="no_password"' in r.data and b'name="restore_saved"' in r.data
        assert b"The password Jen will use at" in r.data and CA_URL.encode() in r.data

    def test_aborted_kea_edit_leaves_jen_untouched(self, logged_in_client, db, direct_primary, fake, http):
        fake.responses["test-config"] = {"ok": False, "error": "testerror", "detail": "nope"}
        http(
            {"1.2.3.4:8000": _ok("3.0.4")}, config_replies={"1.2.3.4:8000": AS_CA}
        )  # second pass (Q186): the saved Control Agent address is identified before the socket goes
        logged_in_client.post(
            "/settings/infrastructure/direct-socket/1/dhcp4/remove", data={"password": "p4"}, follow_redirects=True
        )
        on_disk = _on_disk(direct_primary)
        assert on_disk.get("kea", "api_url") == SOCK
        assert on_disk.get("kea", "connection_mode") == "direct"

    def test_superadmin_only(self, client, db, direct_primary, fake, http):
        from tests.conftest import restricted_client

        http({})
        c, _uid = restricted_client(client, db, allowed_subnets=[], role="admin")
        r = c.post("/settings/infrastructure/direct-socket/1/dhcp4/remove")
        assert r.status_code == 302
        assert "/settings/kea" not in r.headers["Location"]
        assert fake.calls == []
        assert _on_disk(direct_primary).get("kea", "connection_mode") == "direct"


class TestSettingsPage:
    def test_superadmin_sees_the_form_with_the_ssh_host_as_bind_default(
        self, logged_in_client, db, isolated_config, mock_kea
    ):
        body = logged_in_client.get("/settings/kea").data
        assert b'action="/settings/infrastructure/direct-socket/1/dhcp4"' in body
        assert b'name="address" value="10.0.0.5"' in body
        assert b'name="port" value="8004"' in body
        assert b"Set up direct socket for kea-dhcp4" in body
        # the standby's row carries its own form with its own id
        assert b'action="/settings/infrastructure/direct-socket/2/dhcp4"' in body
        assert b'name="address" value="10.0.0.6"' in body
        # a plain <details>, no script of its own (tests/test_csp.py covers
        # the inline-handler rule page-wide)
        assert b'<details class="direct-socket-setup' in body

    def test_switch_back_only_in_direct_mode(self, logged_in_client, db, isolated_config, mock_kea):
        body = logged_in_client.get("/settings/kea").data
        assert b"/direct-socket/1/dhcp4/remove" not in body
        app_config.write_value("kea", "connection_mode", "direct")
        body = logged_in_client.get("/settings/kea").data
        assert b"/direct-socket/1/dhcp4/remove" in body

    def test_ssh_less_server_gets_the_hint_not_the_form(self, logged_in_client, db, isolated_config, mock_kea):
        app_config.write_values([("kea_ssh", "host", "")])
        body = logged_in_client.get("/settings/kea").data
        assert b'action="/settings/infrastructure/direct-socket/1/dhcp4"' not in body
        assert b"Needs an SSH host for this server" in body

    def test_hidden_when_kea_is_known_to_predate_272(
        self, logged_in_client, db, isolated_config, mock_kea, monkeypatch
    ):
        monkeypatch.setattr(
            kea_svc, "kea_command", lambda *a, **kw: {"result": 0, "arguments": {"extended": "2.6.1"}, "text": ""}
        )
        body = logged_in_client.get("/settings/kea").data
        assert b"Set up direct socket" not in body

    def test_admin_does_not_see_it(self, client, db, isolated_config, mock_kea):
        from tests.conftest import restricted_client

        c, _uid = restricted_client(client, db, allowed_subnets=[], role="admin")
        body = c.get("/settings/kea").data
        assert b"Set up direct socket" not in body


class TestProbeWordingPointsAtTheButton:
    """Q28 (2026-09-13): the maintainer read the Kea 3.0.x "warn"
    recommendation and couldn't tell WHERE the http socket goes."""

    def test_control_agent_identity_below_32_names_the_file_key_and_button(self, logged_in_client, db, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
        fk = _FakeHTTP({"localhost:18000": _ok("3.0.4")}, {"localhost:18000": AS_CA})
        monkeypatch.setattr(kea_svc, "http", fk)
        data = logged_in_client.post("/settings/infrastructure/probe-kea").get_json()
        text = data["recommendation"]["text"]
        assert data["recommendation"]["level"] == "warn"
        assert "control-sockets" in text
        assert "kea-dhcp4.conf" in text
        assert "Set up direct socket" in text
        assert "8004" in text

    def test_control_agent_identity_at_32_points_at_the_button_not_authoring(self, logged_in_client, db, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
        fk = _FakeHTTP({"localhost:18000": _ok("3.2.0")}, {"localhost:18000": AS_CA})
        monkeypatch.setattr(kea_svc, "http", fk)
        text = logged_in_client.post("/settings/infrastructure/probe-kea").get_json()["recommendation"]["text"]
        assert "Set up direct socket" in text
        assert "Author a starting" not in text

    def test_probe_reports_whether_the_jen_issued_https_socket_answers(
        self, logged_in_client, db, isolated_config, fake, httpv, tls_env, monkeypatch
    ):
        """v5.29.3 — the maintainer's state after a setup that stopped at
        the probe: Jen still points at the Control Agent, a certificate
        has been issued for kea-dhcp4 on 10.0.0.5. Probe must say whether
        https://10.0.0.5:8004 (from the cert's SAN) answers with Jen's
        material — the one thing to know at that moment."""
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
        tls_env.ensure_ca()
        tls_env.issue_client_cert()
        tls_env.issue_server_cert(extensions.KEA_SERVERS[0], "dhcp4", "10.0.0.5")
        # listening: :8000 answers as the Control Agent, :8004 answers as Dhcp4
        fk = httpv(
            {"1.2.3.4:8000": _ok("3.0.4"), "10.0.0.5:8004": _ok("3.0.4")},
            config_replies={"1.2.3.4:8000": AS_CA, "10.0.0.5:8004": DHCP4_OK},
        )
        data = logged_in_client.post("/settings/infrastructure/probe-kea").get_json()
        assert data["jen_socket"] == {"url": "https://10.0.0.5:8004", "ok": True, "error": ""}
        assert "answers as kea-dhcp4" in data["recommendation"]["text"]
        jen_calls = [c for c in fk.calls if "10.0.0.5:8004" in c["url"]]
        assert jen_calls[0]["verify"] == tls_env.ca_paths()[0] and jen_calls[0]["cert"] == tls_env.client_paths()
        # not listening
        httpv({"1.2.3.4:8000": _ok("3.0.4")}, config_replies={"1.2.3.4:8000": AS_CA})
        data = logged_in_client.post("/settings/infrastructure/probe-kea").get_json()
        assert data["jen_socket"]["ok"] is False and data["jen_socket"]["url"] == "https://10.0.0.5:8004"
        assert "does not answer" in data["recommendation"]["text"]
        assert "journalctl -u kea-dhcp4-server" in data["recommendation"]["text"]
        assert any(a["mode"] == "direct (Jen's CA)" for a in data["attempts"])

    def test_probe_without_a_jen_issued_cert_is_unchanged(
        self, logged_in_client, db, isolated_config, httpv, tls_env, monkeypatch
    ):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
        httpv({"1.2.3.4:8000": _ok("3.0.4")}, config_replies={"1.2.3.4:8000": AS_CA})
        data = logged_in_client.post("/settings/infrastructure/probe-kea").get_json()
        assert data["jen_socket"] is None
        assert "The https socket Jen set up" not in data["recommendation"]["text"]

    def test_config_get_wrong_daemon_error_points_at_the_button(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
        fk = _FakeHTTP({}, {"localhost:18000": AS_CA})
        monkeypatch.setattr(kea_svc, "http", fk)
        res = kea_svc.kea_command("config-get", "dhcp4")
        assert res["result"] == 1
        assert "Set up direct socket" in res["text"]


# ── https (v5.29.0, Q29 C3/C4) ──────────────────────────────────────────────


class _FakeHTTPV(_FakeHTTP):
    """_FakeHTTP plus the `verify` kwarg on each recorded call — the
    https flow must probe with the CA it hasn't adopted yet."""

    def post(self, url, json=None, auth=None, timeout=None, verify=None, cert=None, allow_redirects=True):
        try:
            return super().post(url, json=json, auth=auth, timeout=timeout, verify=verify, cert=cert)
        finally:
            self.calls[-1]["verify"] = verify


@pytest.fixture
def httpv(monkeypatch):
    def _install(replies, config_replies=None):
        fk = _FakeHTTPV(replies, config_replies)
        monkeypatch.setattr(kea_svc, "http", fk)
        return fk

    return _install


@pytest.fixture
def tls_env(tmp_path, monkeypatch, fake):
    """A throwaway /etc/jen/ssl, both hosts on helper v4, install-tls ok."""
    from jen.services import kea_tls

    monkeypatch.setattr(kea_tls, "SSL_DIR", str(tmp_path / "ssl"))
    monkeypatch.setattr(kea_tls, "_hostname", lambda: "jenhost")
    monkeypatch.setattr(kea_host, "helper_status", lambda: {"1": {"version": 4}, "2": {"version": 4}})

    def presented(url, client):
        """Q188 (AD2): a completed https setup is reported only when the socket presents the certificate Jen holds for it. There is no TLS listener here, so the fake daemon presents exactly that
        (found from the url: the port names the daemon, the host names the server) - the route's own comparison still runs."""
        from urllib.parse import urlparse

        parts = urlparse(url)
        service = {8004: "dhcp4", 8006: "dhcp6", 53001: "d2"}.get(parts.port, "dhcp4")
        for s in extensions.KEA_SERVERS:
            if parts.hostname in (s.get("ssh_host"), urlparse(s.get("api_url", "")).hostname):
                return kea_tls.fingerprint(kea_tls.server_copy_path(s["id"], service))
        return None

    from jen.routes.settings import infrastructure as _infra

    monkeypatch.setattr(_infra, "_presented_fingerprint", presented)
    fake.responses["install-tls"] = lambda server, op, payload: {
        "ok": True,
        "paths": {n: f"/etc/kea/tls/{payload['service']}/{n}" for n in ("ca.crt", "server.crt", "server.key")},
        "owner": "root:_kea",
        "helper_version": 4,
    }
    return kea_tls


TLS_PATHS = [
    ["/etc/kea/tls/dhcp4/ca.crt", "file"],
    ["/etc/kea/tls/dhcp4/server.crt", "file"],
    ["/etc/kea/tls/dhcp4/server.key", "file"],
]


class TestHttpsFlow:
    def test_install_tls_then_apply_with_tls_paths_then_probe_with_jens_material(
        self, logged_in_client, db, isolated_config, fake, httpv, tls_env
    ):
        import os

        fk = httpv(
            {"1.2.3.4:8000": _ok("3.0.4"), "10.0.0.5:8004": _ok("3.0.4")}, config_replies={"10.0.0.5:8004": DHCP4_OK}
        )
        r = _setup(logged_in_client, scheme="https")
        assert r.status_code == 200

        # Order is the whole point: material on the host BEFORE the config references it.
        assert [op for op in fake.ops() if op != "read-config"] == [
            "install-tls",
            "test-config",
            "apply-config",
            "service",
        ]
        inst = fake.payload_for("install-tls")
        assert inst["service"] == "dhcp4"
        assert set(inst["files"]) == {"ca.crt", "server.crt", "server.key"}
        ca_crt, _ = tls_env.ca_paths()
        assert inst["files"]["ca.crt"] == pathlib.Path(ca_crt).read_text(encoding="utf-8")
        assert fake.payload_for("test-config")["tls_paths"] == TLS_PATHS
        applied = fake.payload_for("apply-config")
        assert applied["tls_paths"] == TLS_PATHS
        entry = applied["config"]["Dhcp4"]["control-sockets"][1]
        assert entry["socket-type"] == "https"
        assert entry["trust-anchor"] == "/etc/kea/tls/dhcp4/ca.crt"
        assert entry["cert-file"] == "/etc/kea/tls/dhcp4/server.crt"
        assert entry["key-file"] == "/etc/kea/tls/dhcp4/server.key"
        assert entry["cert-required"] is True

        # The probe used Jen's CA and client cert — which Jen had NOT adopted yet.
        probe = next(c for c in fk.calls if "10.0.0.5:8004" in c["url"])
        assert probe["url"].startswith("https://")
        assert probe["verify"] == ca_crt
        assert probe["cert"] == tls_env.client_paths()

        on_disk = _on_disk(isolated_config)
        assert on_disk.get("kea", "api_url") == "https://10.0.0.5:8004"
        assert on_disk.get("kea", "connection_mode") == "direct"
        assert on_disk.get("kea", "api_ca") == ca_crt
        assert on_disk.get("kea", "api_client_cert"), on_disk.get("kea", "api_client_key") == tls_env.client_paths()
        assert on_disk.get("kea", "api_tls_verify") == "true"
        assert os.path.isfile(tls_env.server_copy_path(1, "dhcp4"))
        assert tls_env.client_cert_ok()
        assert b"answers directly at https://10.0.0.5:8004" in r.data

    def test_helper_below_v4_is_refused_before_anything(
        self, logged_in_client, db, isolated_config, fake, httpv, tls_env, monkeypatch
    ):
        monkeypatch.setattr(kea_host, "helper_status", lambda: {"1": {"version": 3}})
        httpv({"1.2.3.4:8000": _ok("3.0.4")})
        r = _setup(logged_in_client, scheme="https")
        assert b"needs jen-kea-helper v4" in r.data
        assert fake.calls == []
        assert tls_env.ca_state()[0] == "none"  # no CA was even created
        assert _on_disk(isolated_config).get("kea", "api_url") == CA_URL

    def test_install_tls_failure_stops_before_the_config_edit(
        self, logged_in_client, db, isolated_config, fake, httpv, tls_env
    ):
        fake.responses["install-tls"] = {
            "ok": False,
            "error": "write-failed",
            "path": "/etc/kea/tls/dhcp4/server.key",
            "detail": "disk full",
        }
        httpv({"1.2.3.4:8000": _ok("3.0.4")})
        r = _setup(logged_in_client, scheme="https")
        assert [op for op in fake.ops() if op != "read-config"] == ["install-tls"]
        assert b"disk full" in r.data and b"nothing was changed" in r.data
        on_disk = _on_disk(isolated_config)
        assert on_disk.get("kea", "api_url") == CA_URL
        assert not on_disk.has_option("kea", "api_ca")

    def test_a_probe_failure_never_writes_the_tls_settings(
        self, logged_in_client, db, isolated_config, fake, httpv, tls_env
    ):
        httpv({"1.2.3.4:8000": _ok("3.0.4")})  # nothing answers at the new socket
        r = _setup(logged_in_client, scheme="https")
        assert b"none of its settings were changed" in r.data
        on_disk = _on_disk(isolated_config)
        assert not on_disk.has_option("kea", "api_ca") and not on_disk.has_option("kea", "api_client_cert")
        assert on_disk.get("kea", "api_tls_verify", fallback="") == ""

    def test_an_operators_own_ca_is_never_overwritten(
        self, logged_in_client, db, isolated_config, fake, httpv, tls_env
    ):
        app_config.write_values([("kea", "api_ca", "/srv/own-ca.pem")])
        httpv({"1.2.3.4:8000": _ok("3.0.4")})
        r = _setup(logged_in_client, scheme="https")
        assert b"Clear the CA bundle field" in r.data
        assert fake.calls == []
        assert _on_disk(isolated_config).get("kea", "api_ca") == "/srv/own-ca.pem"

    def test_second_daemon_reuses_the_ca_and_client_cert(
        self, logged_in_client, db, isolated_config, fake, httpv, tls_env
    ):
        httpv(
            {"1.2.3.4:8000": _ok("3.0.4"), "10.0.0.5:8004": _ok("3.0.4"), "10.0.0.5:53001": _ok("3.0.4")},
            config_replies={
                "10.0.0.5:8004": DHCP4_OK,
                "10.0.0.5:53001": [{"result": 0, "arguments": {"DhcpDdns": {}}}],
            },
        )
        _setup(logged_in_client, scheme="https")
        ca_serial = tls_env.load_cert(tls_env.ca_paths()[0]).serial_number
        client_serial = tls_env.load_cert(tls_env.client_paths()[0]).serial_number
        _setup(logged_in_client, scheme="https", service="d2", port="53001")
        assert tls_env.load_cert(tls_env.ca_paths()[0]).serial_number == ca_serial
        assert tls_env.load_cert(tls_env.client_paths()[0]).serial_number == client_serial
        assert [c["service"] for c in tls_env.issued_server_copies()] == ["d2", "dhcp4"]
        assert _on_disk(isolated_config).get("d2", "api_url") == "https://10.0.0.5:53001"

    def test_https_option_is_gated_per_server_on_the_page(
        self, logged_in_client, db, isolated_config, mock_kea, tls_env, monkeypatch
    ):
        monkeypatch.setattr(kea_host, "helper_status", lambda: {"1": {"version": 4}, "2": {"version": 3}})
        body = logged_in_client.get("/settings/kea").data
        # server 1: dhcp4 + dhcp6 + d2 forms enabled; server 2: its dhcp4 form disabled
        assert body.count(b'<option value="https" disabled') == 1
        assert body.count(b'<option value="https"') == 4
        assert b"needs jen-kea-helper v4" in body

    def test_ca_block_before_and_after(self, logged_in_client, db, isolated_config, mock_kea, tls_env):
        body = logged_in_client.get("/settings/kea").data
        assert b"Not created yet" in body and b"Rotate Kea CA" not in body
        tls_env.ensure_ca()
        tls_env.issue_client_cert()
        tls_env.issue_server_cert(extensions.KEA_SERVERS[1], "dhcp4", "10.0.0.6")
        # Q189 (AE1): the page lists what Rotate WILL do, and that is the inventory - the https endpoints Jen dials, on Jen's CA - not whatever copy files exist. So the standby is an https
        # endpoint on Jen's CA here (the setup would have saved it), as in TestRotateKeaCa.
        ca_crt, _ = tls_env.ca_paths()
        pem, key = tls_env.client_paths()
        app_config.write_values(
            [
                ("kea", "connection_mode", "direct"),
                ("kea", "api_url", "https://10.0.0.5:8004"),
                ("kea_server_2", "api_url", "https://10.0.0.6:8004"),
                ("kea", "api_ca", ca_crt),
                ("kea", "api_client_cert", pem),
                ("kea", "api_client_key", key),
                ("kea", "api_tls_verify", "true"),
            ],
            typed={"kea", "server_2"},
        )
        body = logged_in_client.get("/settings/kea").data
        assert b"Jen Kea CA jenhost" in body
        assert b"Rotate Kea CA" in body
        assert b"standby kea-dhcp4" in body
        assert b"valid, signed by this CA" in body


def _https_socket(**more):
    """What the https form makes of the default form's values, with what an operator added to it by hand."""
    from jen.services.kea_authoring import build_control_socket
    from jen.services.kea_tls import remote_tls_paths

    s = build_control_socket("https", "10.0.0.5", 8004, "kea-api", "s3cret", tls=remote_tls_paths("dhcp4"))
    s["authentication"]["clients"] += more.pop("clients", [])
    return {**s, **more}


class TestB2F4NoCertificateForASocketThatStaysAsItIs:
    """(Q291, B2-F4) A certificate that replaces the one on the Kea host is loaded only when the daemon restarts. Until this fix a socket with a second API user, a header or a note was given
    a new one on every run of the form while the daemon, not restarted, went on with the old one."""

    ADDED = {
        "a second API user": {"clients": [{"user": "prom", "password-file": "prom.pw"}]},
        "a user whose name is in a file": {"clients": [{"user-file": "u", "password-file": "p"}]},
        "a header": {"http-headers": [{"name": "X-Site", "value": "mine"}]},
        "a note": {"user-context": {"n": 1}},
        "nothing": {},
    }

    @pytest.fixture
    def set_up(self, logged_in_client, db, isolated_config, fake, httpv, tls_env):
        """The socket is there with a certificate Jen issued; `run(**added)` posts the same form over what the file then holds."""
        httpv({"1.2.3.4:8000": _ok("3.0.4"), "10.0.0.5:8004": _ok("3.0.4")}, config_replies={"10.0.0.5:8004": DHCP4_OK})
        assert b"answers directly at https://10.0.0.5:8004" in _setup(logged_in_client, scheme="https").data

        def run(form=(), **added):
            unix = {"socket-type": "unix", "socket-name": "/run/kea/kea4-ctrl-socket"}
            fake.configs[(1, "dhcp4")]["Dhcp4"].pop("control-socket", None)
            fake.configs[(1, "dhcp4")]["Dhcp4"]["control-sockets"] = [unix, _https_socket(**added)]
            held = tls_env.fingerprint(tls_env.server_copy_path(1, "dhcp4"))
            del fake.calls[:]
            r = _setup(logged_in_client, scheme="https", **dict(form))
            ops = [op for op in fake.ops() if op != "read-config"]
            return ops, held == tls_env.fingerprint(tls_env.server_copy_path(1, "dhcp4")), r.get_data(as_text=True)

        return run

    @pytest.mark.parametrize("added", sorted(ADDED))
    def test_the_same_form_again_sends_nothing(self, set_up, added):
        for _run in (1, 2):
            ops, same, page = set_up(**self.ADDED[added])
            assert (ops, same) == ([], True)
            assert "already has exactly this socket" in page and "answers directly at" in page
        from jen.services import kea_changeset

        assert kea_changeset.recovery_incidents() == []

    @pytest.mark.parametrize("added", ["a second API user", "a header", "a note", "nothing"])
    def test_a_change_gets_a_certificate_and_a_restart(self, set_up, added):
        ops, same, _page = set_up({"password": "another"}, **self.ADDED[added])
        assert (ops, same) == (["install-tls", "test-config", "apply-config", "service"], False)

    def test_a_socket_written_by_somebody_between_the_read_and_the_change_gets_its_certificate_back(
        self, set_up, fake, tls_env
    ):
        now = fake.responses["install-tls"]
        put = []

        def install(server, op, payload):
            put.append(payload["files"]["server.crt"])
            fake.configs[(1, "dhcp4")]["Dhcp4"]["control-sockets"][1]["authentication"]["clients"][0] = {
                "user": "kea-api",
                "password": "another",
            }
            return now(server, op, payload)

        fake.responses["install-tls"] = install
        before = pathlib.Path(tls_env.server_copy_path(1, "dhcp4")).read_text(encoding="utf-8")
        ops, same, page = set_up({"password": "another"})
        assert (ops, same) == (["install-tls", "install-tls"], True)
        assert put[1] == before != put[0]
        assert "Run this again." in page

    def test_a_certificate_the_daemon_does_not_present_names_what_a_removal_takes(self, set_up, monkeypatch):
        from jen.routes.settings import infrastructure as infra

        monkeypatch.setattr(infra, "_presented_fingerprint", lambda url, client: "0" * 64)
        said = "takes its further API users and settings out of kea-dhcp4.conf too"
        assert said in set_up(**self.ADDED["a second API user"])[2]
        assert said not in set_up()[2]


class TestB2F5AUserWhoseNameIsInAFile:
    """(Q291, B2-F5) Kea lets one name in with either of two passwords, so the posted user is never written beside one the configuration does not name."""

    @pytest.mark.parametrize("scheme", ["http", "https"])
    @pytest.mark.parametrize("nameless", [{"user-file": "u", "password-file": "p"}, {"password-file": "pair"}])
    @pytest.mark.parametrize("others", [[], [{"user": "kea-api", "password": "old"}]])
    def test_the_save_is_refused_with_nothing_sent(
        self, logged_in_client, db, isolated_config, fake, httpv, tls_env, scheme, nameless, others
    ):
        held = {**_https_socket(), "authentication": {"type": "basic", "clients": [*others, nameless]}}
        fake.configs[(1, "dhcp4")]["Dhcp4"]["control-sockets"] = [held]
        fake.configs[(1, "dhcp4")]["Dhcp4"].pop("control-socket")
        httpv({"1.2.3.4:8000": _ok("3.0.4")})
        page = _setup(logged_in_client, scheme=scheme).get_data(as_text=True)
        assert set(fake.ops()) == {"read-config"}
        assert tls_env.ca_state()[0] == "none", "no certificate was made"
        assert "has a user whose name is in a file on the Kea host" in page and "Nothing was changed." in page
        assert "s3cret" not in page
        assert _on_disk(isolated_config).get("kea", "api_url") == CA_URL

    def test_a_change_that_leaves_the_users_as_they_are_is_made(self):
        from jen.services import kea_config_edit as edit

        clients = [{"user-file": "u", "password-file": "p"}, {"user": "kea-api", "password": "s3cret"}]
        held = {**_https_socket(), "socket-port": 9000}
        held["authentication"] = {**held["authentication"], "clients": clients}
        after, code = edit.set_control_socket({"Dhcp4": {"control-sockets": [held]}}, "dhcp4", _https_socket())
        assert code == "ok"
        assert after["Dhcp4"]["control-sockets"] == [{**held, "socket-port": 8004}]
        other = _https_socket()
        other["authentication"]["clients"][0]["password"] = "another"
        cfg = {"Dhcp4": {"control-sockets": [held]}}
        assert edit.set_control_socket(cfg, "dhcp4", other) == (cfg, "userfile")


class TestRotateKeaCa:
    @pytest.fixture
    def rotated_env(self, isolated_config, fake, httpv, tls_env):
        tls_env.ensure_ca()
        tls_env.issue_client_cert()
        ca_crt, _ = tls_env.ca_paths()
        pem, key = tls_env.client_paths()
        app_config.write_values(
            [
                ("kea", "connection_mode", "direct"),
                ("kea", "api_url", "https://10.0.0.5:8004"),
                ("kea_server_2", "api_url", "https://10.0.0.6:8004"),
                ("kea", "api_ca", ca_crt),
                ("kea", "api_client_cert", pem),
                ("kea", "api_client_key", key),
                ("kea", "api_tls_verify", "true"),
            ],
            typed={"kea", "server_2"},
        )
        tls_env.issue_server_cert(extensions.KEA_SERVERS[0], "dhcp4", "10.0.0.5")
        tls_env.issue_server_cert(extensions.KEA_SERVERS[1], "dhcp4", "10.0.0.6")
        fk = httpv(
            {"10.0.0.5:8004": _ok("3.0.4"), "10.0.0.6:8004": _ok("3.0.4")},
            config_replies={"10.0.0.5:8004": DHCP4_OK, "10.0.0.6:8004": DHCP4_OK},
        )
        return tls_env, fk

    def test_rotates_every_server_then_promotes(self, logged_in_client, db, rotated_env, fake):
        import os

        tls, fk = rotated_env
        ca_crt, _ = tls.ca_paths()
        old_serial = tls.load_cert(ca_crt).serial_number
        r = logged_in_client.post("/settings/infrastructure/kea-ca/rotate", follow_redirects=True)
        assert r.status_code == 200
        # (Q270, BS1) the three status asks after each restart are the hold check, not a step of the rotation
        ops = [(sid, op) for (sid, op, p) in fake.calls if op != "read-config" and (p or {}).get("action") != "status"]
        assert ops == [(1, "install-tls"), (1, "service"), (2, "install-tls"), (2, "service")]
        new_pem = pathlib.Path(ca_crt).read_text(encoding="utf-8")
        assert tls.load_cert(ca_crt).serial_number != old_serial
        for _sid, op, payload in fake.calls:
            if op == "install-tls":
                assert payload["files"]["ca.crt"] == new_pem  # issued from the STAGED (now live) CA
        # probed with the staged material, before promotion
        probes = [c for c in fk.calls if c["json"]["command"] == "version-get"]
        assert len(probes) >= 2
        assert all(c["verify"].endswith("kea-ca.crt.next") for c in probes[:2])
        assert all(c["cert"][0].endswith("jen-kea-client.pem.next") for c in probes[:2])
        assert os.path.isfile(ca_crt + ".prev") and not os.path.exists(ca_crt + ".next")
        assert tls.client_cert_ok()
        assert b"Kea CA rotated" in r.data
        assert b"standby kea-dhcp4" in r.data

    def test_failure_on_the_second_server_rolls_the_first_back_to_the_old_ca(
        self, logged_in_client, db, rotated_env, fake
    ):
        import os

        tls, _fk = rotated_env
        ca_crt, _ = tls.ca_paths()
        old_pem = pathlib.Path(ca_crt).read_text(encoding="utf-8")
        old_serial = tls.load_cert(ca_crt).serial_number
        good = fake.responses["install-tls"]
        fake.responses["install-tls"] = lambda server, op, payload: (
            good(server, op, payload)
            if server["id"] == 1
            else {"ok": False, "error": "write-failed", "detail": "read-only fs"}
        )
        r = logged_in_client.post("/settings/infrastructure/kea-ca/rotate", follow_redirects=True)
        # (Q270, BS1) the three status asks after each restart are the hold check, not a step of the rotation
        ops = [(sid, op) for (sid, op, p) in fake.calls if op != "read-config" and (p or {}).get("action") != "status"]
        # (Q187, second pass: the target whose install was refused is re-asserted too - a refusal can be a lost reply after the helper applied it)
        assert ops == [
            (1, "install-tls"),
            (1, "service"),
            (2, "install-tls"),
            (1, "install-tls"),
            (1, "service"),
            (2, "install-tls"),
        ]
        install_payloads = [p for (_sid, op, p) in fake.calls if op == "install-tls"]
        assert install_payloads[0]["files"]["ca.crt"] != old_pem  # the staged CA went out first
        assert install_payloads[2]["files"]["ca.crt"] == old_pem  # …and the rollback re-issued from the old one
        assert tls.load_cert(ca_crt).serial_number == old_serial
        assert not os.path.exists(ca_crt + ".next")
        assert b"Rotate stopped at standby kea-dhcp-ddns" not in r.data
        assert b"Rotate stopped at standby kea-dhcp4" in r.data
        assert b"read-only fs" in r.data
        assert b"Rolled back to the previous CA, restarted and answering: Kea Server 1 kea-dhcp4" in r.data
        assert tls.client_cert_ok()  # still the old pair, still consistent

    def test_refuses_when_a_server_on_the_ca_cannot_be_repushed(
        self, logged_in_client, db, rotated_env, fake, monkeypatch
    ):
        tls, _fk = rotated_env
        monkeypatch.setattr(kea_host, "helper_status", lambda: {"1": {"version": 4}, "2": {"version": 3}})
        old_serial = tls.load_cert(tls.ca_paths()[0]).serial_number
        r = logged_in_client.post("/settings/infrastructure/kea-ca/rotate", follow_redirects=True)
        assert b"Rotate refused" in r.data and b"standby kea-dhcp4 (helper below v4)" in r.data
        assert fake.calls == []
        assert tls.load_cert(tls.ca_paths()[0]).serial_number == old_serial

    def test_requires_recent_auth(self, logged_in_client, db, rotated_env, fake):
        from datetime import datetime, timedelta, timezone

        with logged_in_client.session_transaction() as sess:
            sess["auth_at"] = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
        r = logged_in_client.post("/settings/infrastructure/kea-ca/rotate")
        assert r.status_code == 302 and "reauth" in r.headers["Location"]
        assert fake.calls == []

    def test_no_ca_yet_is_a_noop(self, logged_in_client, db, isolated_config, fake, httpv, tls_env):
        httpv({})
        r = logged_in_client.post("/settings/infrastructure/kea-ca/rotate", follow_redirects=True)
        assert b"No Jen-managed Kea CA exists yet" in r.data
        assert fake.calls == []


class TestWhatKea32MakesOfTheForm:
    """Q291 lane S: the page says before the save what Kea 3.2 does with a user name and a password written in its configuration, by the version of Kea on that server."""

    @pytest.mark.parametrize(
        "version, says, never",
        [
            ("3.0.5", "Kea 3.0 runs that. Kea 3.2 and later does not start on it", "This server runs Kea 3.2"),
            ("3.2.1", "This server runs Kea 3.2 or later", "Kea 3.0 runs that"),
        ],
    )
    def test_each_server_s_form_says_it_for_its_own_kea(
        self, logged_in_client, db, isolated_config, mock_kea, monkeypatch, version, says, never
    ):
        from jen.services.kea_readiness import CREDENTIAL_GUIDE_URL

        monkeypatch.setattr(
            "jen.services.kea.kea_command",
            lambda cmd, *a, **k: {"result": 0, "text": version, "arguments": {"extended": version, "Dhcp4": {}}},
        )
        monkeypatch.setattr(
            "jen.services.kea.cached_kea_health", lambda *a, **k: {"up": True, "version": version, "checked_at": None}
        )
        body = " ".join(logged_in_client.get("/settings/kea").get_data(as_text=True).split())
        assert body.count("data-credential-note") >= 3  # kea-dhcp4 of both servers and kea-dhcp-ddns
        assert says in body and never not in body and CREDENTIAL_GUIDE_URL in body

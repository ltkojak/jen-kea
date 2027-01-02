"""
tests/test_kea_authoring.py
───────────────────────────
jen/services/kea_authoring.py — generating a starting kea-dhcp4/6 config when none exists: path detection, remote JSON reads, CA socket and sibling-config detection, interface autodetect, config/script building, subnet-line parsing, and every author/binary route.

Split out of the monolithic tests/test_kea6.py in v5.6.1.
"""

import json

import pytest

from jen import extensions
from tests._kea6_helpers import FakeSSHClient


class TestConfPathFor:
    def test_dhcp4_path(self):
        from jen.services.kea_authoring import conf_path_for

        server = {"kea_conf": "/etc/kea/kea-dhcp4.conf"}
        assert conf_path_for(server, "dhcp4") == "/etc/kea/kea-dhcp4.conf"

    def test_dhcp6_path_derived_from_dhcp4_sibling(self):
        from jen.services.kea_authoring import conf_path_for

        server = {"kea_conf": "/etc/kea/kea-dhcp4.conf"}
        assert conf_path_for(server, "dhcp6") == "/etc/kea/kea-dhcp6.conf"

    def test_falls_back_to_extensions_kea_conf(self, monkeypatch):
        from jen.services.kea_authoring import conf_path_for

        monkeypatch.setattr(extensions, "KEA_CONF", "/opt/kea/kea-dhcp4.conf")
        assert conf_path_for({}, "dhcp6") == "/opt/kea/kea-dhcp6.conf"

    def test_d2_path_derived_from_dhcp4_sibling(self):
        """v5.23.0 (Q19) — kea-dhcp-ddns.conf lives next to kea-dhcp4.conf,
        same convention as dhcp6."""
        from jen.services.kea_authoring import conf_path_for

        server = {"kea_conf": "/etc/kea/kea-dhcp4.conf"}
        assert conf_path_for(server, "d2") == "/etc/kea/kea-dhcp-ddns.conf"

    def test_the_configured_dhcp4_filename_is_honored_and_the_siblings_keep_the_directory(self):
        """v5.69.0-beta.3 (Q172): `kea_conf` IS the dhcp4 file. It used to be reduced to its directory and the file name replaced by `kea-dhcp4.conf`, so a host whose
        file is called anything else was read, written and rolled back as a file that does not exist there."""
        from jen.services.kea_authoring import conf_path_for

        server = {"kea_conf": "/etc/kea/kea-dhcp4-prod.conf"}
        assert conf_path_for(server, "dhcp4") == "/etc/kea/kea-dhcp4-prod.conf"
        assert conf_path_for(server, "dhcp6") == "/etc/kea/kea-dhcp6.conf"
        assert conf_path_for(server, "d2") == "/etc/kea/kea-dhcp-ddns.conf"

    def test_the_dhcp4_fallback_is_the_configured_primary_file(self, monkeypatch):
        from jen.services.kea_authoring import conf_path_for

        monkeypatch.setattr(extensions, "KEA_CONF", "/opt/kea/kea-v4.conf")
        assert conf_path_for({}, "dhcp4") == "/opt/kea/kea-v4.conf"

    def test_every_kea_host_operation_reads_and_writes_the_configured_file(self, monkeypatch):
        """The helper payload of a read, a write, a validation and a removal - and so a revert, which is the same two calls - carries the one function's answer."""
        from jen.services import kea_host

        server = {"id": 1, "name": "k", "ssh_host": "h", "kea_conf": "/etc/kea/kea-dhcp4-prod.conf"}
        seen = []

        def helper_call(server, op, payload=None, timeout=60):
            seen.append((op, (payload or {}).get("path")))
            if op == "read-config":
                return {"ok": True, "config": {"Dhcp4": {}}, "sha256": "s"}
            return {"ok": True, "sha256": "s"}

        monkeypatch.setattr(kea_host, "helper_call", helper_call)
        monkeypatch.setattr(kea_host, "record_helper_status", lambda *a, **k: None)
        monkeypatch.setattr(kea_host, "helper_status", dict)
        monkeypatch.setattr("jen.services.config_revisions.latest", lambda *a, **k: None)
        monkeypatch.setattr("jen.services.config_revisions.record", lambda *a, **k: None)
        monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal", lambda server, cfg: "")
        monkeypatch.setattr(
            "jen.services.investigation_logging.file_write_refusal_for", lambda server, cfg, service="dhcp4": ""
        )
        kea_host.read_config_versioned(server, "dhcp4")
        kea_host.test_config(server, "dhcp4", {"Dhcp4": {}})
        kea_host.apply_config(server, "dhcp4", {"Dhcp4": {}}, expect_sha256="s")
        kea_host.remove_config(server, "dhcp4", expect_sha256="s")
        paths = {p for _op, p in seen if p}
        assert paths == {"/etc/kea/kea-dhcp4-prod.conf"}, seen
        assert {op for op, _p in seen} >= {"read-config", "test-config", "apply-config", "remove-config"}


class TestCaConfPathFor:
    def test_sibling_to_kea_conf_dir(self):
        from jen.services.kea_authoring import ca_conf_path_for

        server = {"kea_conf": "/etc/kea/kea-dhcp4.conf"}
        assert ca_conf_path_for(server) == "/etc/kea/kea-ctrl-agent.conf"


class TestReadRemoteJson:
    def test_parses_valid_json(self):
        from jen.services.kea_authoring import read_remote_json

        ssh = FakeSSHClient([('{"a": 1}', "")])
        assert read_remote_json(ssh, "/x") == {"a": 1}

    def test_returns_none_for_missing_file(self):
        from jen.services.kea_authoring import read_remote_json

        ssh = FakeSSHClient([("", "")])
        assert read_remote_json(ssh, "/x") is None

    def test_returns_none_for_invalid_json(self):
        from jen.services.kea_authoring import read_remote_json

        ssh = FakeSSHClient([("not json", "")])
        assert read_remote_json(ssh, "/x") is None


class TestDetectCaSocketPath:
    def test_extracts_socket_for_service(self):
        from jen.services.kea_authoring import detect_ca_socket_path

        ca_conf = json.dumps(
            {
                "Control-agent": {
                    "control-sockets": {
                        "dhcp6": {"socket-type": "unix", "socket-name": "/run/kea/kea6-ctrl-socket"},
                    }
                },
            }
        )
        ssh = FakeSSHClient([(ca_conf, "")])
        result = detect_ca_socket_path(ssh, {"kea_conf": "/etc/kea/kea-dhcp4.conf"}, "dhcp6")
        assert result == "/run/kea/kea6-ctrl-socket"

    def test_none_when_ca_conf_missing(self):
        from jen.services.kea_authoring import detect_ca_socket_path

        ssh = FakeSSHClient([("", "")])
        assert detect_ca_socket_path(ssh, {"kea_conf": "/etc/kea/kea-dhcp4.conf"}, "dhcp6") is None

    def test_none_when_service_not_mentioned(self):
        from jen.services.kea_authoring import detect_ca_socket_path

        ca_conf = json.dumps({"Control-agent": {"control-sockets": {"dhcp4": {"socket-name": "/x"}}}})
        ssh = FakeSSHClient([(ca_conf, "")])
        assert detect_ca_socket_path(ssh, {"kea_conf": "/etc/kea/kea-dhcp4.conf"}, "dhcp6") is None


class TestDetectSiblingConfig:
    def test_pulls_interfaces_and_db_from_real_v4_config(self):
        """Core case per direct instruction: authoring v6 when v4 already
        exists should PULL from it rather than autodetect/ask."""
        from jen.services.kea_authoring import detect_sibling_config

        v4_conf = json.dumps(
            {
                "Dhcp4": {
                    "interfaces-config": {"interfaces": ["eth0"]},
                    "lease-database": {"type": "mysql", "host": "10.10.11.250", "user": "kea", "name": "kea"},
                    "hooks-libraries": [{"library": "/usr/lib/kea/hooks/libdhcp_host_cmds.so"}],
                }
            }
        )
        ssh = FakeSSHClient([(v4_conf, "")])
        result = detect_sibling_config(ssh, {"kea_conf": "/etc/kea/kea-dhcp4.conf"}, "dhcp6")
        assert result["found"] is True
        assert result["interfaces"] == ["eth0"]
        assert result["lease_db_host"] == "10.10.11.250"
        assert result["lease_db_name"] == "kea"
        assert result["hooks"] == ["host_cmds"]

    def test_not_found_returns_valid_empty_shape(self):
        from jen.services.kea_authoring import detect_sibling_config

        ssh = FakeSSHClient([("", "")])
        result = detect_sibling_config(ssh, {"kea_conf": "/etc/kea/kea-dhcp4.conf"}, "dhcp6")
        assert result["found"] is False
        assert result["interfaces"] == []
        assert result["hooks"] == []

    def test_never_leaks_password_field(self):
        """Even if a real config file has a lease-database password in
        it, detect_sibling_config must not surface it — Jen supplies its
        own known password when building the new config instead."""
        from jen.services.kea_authoring import detect_sibling_config

        v4_conf = json.dumps(
            {
                "Dhcp4": {
                    "lease-database": {
                        "type": "mysql",
                        "host": "h",
                        "user": "u",
                        "password": "supersecret",
                        "name": "kea",
                    }
                }
            }
        )
        ssh = FakeSSHClient([(v4_conf, "")])
        result = detect_sibling_config(ssh, {"kea_conf": "/etc/kea/kea-dhcp4.conf"}, "dhcp6")
        assert "password" not in result
        assert "supersecret" not in json.dumps(result)


class TestAutodetectInterfaces:
    def test_parses_ip_addr_output(self):
        from jen.services.kea_authoring import autodetect_interfaces

        ip_output = (
            "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n"
            "    inet6 ::1/128 scope host\n"
            "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n"
            "    inet6 2001:db8::1/64 scope global\n"
        )
        ssh = FakeSSHClient([(ip_output, "")])
        result = autodetect_interfaces(ssh, "dhcp6")
        assert result == ["eth0"]

    def test_empty_on_ssh_error(self):
        from jen.services.kea_authoring import autodetect_interfaces

        class BrokenSSH:
            def exec_command(self, cmd):
                raise RuntimeError("connection lost")

        assert autodetect_interfaces(BrokenSSH(), "dhcp6") == []


class TestBuildNewKeaConfig:
    def test_dhcp6_config_shape(self):
        from jen.services.kea_authoring import build_new_kea_config

        lease_db = {"host": "h", "user": "u", "password": "p", "name": "kea"}
        subnets = {1: {"name": "LAN6", "cidr": "2001:db8::/64"}}
        cfg = build_new_kea_config("dhcp6", ["eth0"], lease_db, "/run/kea/kea6.sock", subnets)
        assert "Dhcp6" in cfg
        section = cfg["Dhcp6"]
        assert section["interfaces-config"]["interfaces"] == ["eth0"]
        assert section["control-sockets"] == [{"socket-type": "unix", "socket-name": "/run/kea/kea6.sock"}]
        assert section["lease-database"]["password"] == "p"
        assert section["preferred-lifetime"] == 3000
        assert section["valid-lifetime"] == 7200
        assert len(section["subnet6"]) == 1
        assert section["subnet6"][0]["id"] == 1
        assert section["subnet6"][0]["subnet"] == "2001:db8::/64"

    def test_dhcp4_config_shape(self):
        from jen.services.kea_authoring import build_new_kea_config

        lease_db = {"host": "h", "user": "u", "password": "p", "name": "kea"}
        subnets = {1: {"name": "LAN", "cidr": "192.168.1.0/24"}}
        cfg = build_new_kea_config("dhcp4", ["eth0"], lease_db, "/run/kea/kea4.sock", subnets)
        assert "Dhcp4" in cfg
        assert cfg["Dhcp4"]["valid-lifetime"] == 86400
        assert len(cfg["Dhcp4"]["subnet4"]) == 1

    def test_always_includes_host_cmds_and_lease_cmds_hooks(self):
        from jen.services.kea_authoring import build_new_kea_config

        lease_db = {"host": "h", "user": "u", "password": "p", "name": "kea"}
        cfg = build_new_kea_config("dhcp6", ["eth0"], lease_db, "/run/x.sock", {})
        libs = [h["library"] for h in cfg["Dhcp6"]["hooks-libraries"]]
        assert any("host_cmds" in lib for lib in libs)
        assert any("lease_cmds" in lib for lib in libs)

    def test_never_includes_ha_config(self):
        """Explicit scope exclusion — must never be silently added."""
        from jen.services.kea_authoring import build_new_kea_config

        lease_db = {"host": "h", "user": "u", "password": "p", "name": "kea"}
        cfg = build_new_kea_config("dhcp6", ["eth0"], lease_db, "/run/x.sock", {})
        assert "high-availability" not in json.dumps(cfg).lower().replace("-", "").replace(
            " ", ""
        ) or "high-availability" not in str(cfg.get("Dhcp6", {}).get("hooks-libraries", []))
        # More direct: no hook library path mentions the HA hook at all.
        libs = [h["library"] for h in cfg["Dhcp6"]["hooks-libraries"]]
        assert not any("libdhcp_ha" in lib for lib in libs)

    def test_pool_spans_whole_v4_cidr(self):
        from jen.services.kea_authoring import build_new_kea_config

        lease_db = {"host": "h", "user": "u", "password": "p", "name": "kea"}
        subnets = {1: {"name": "LAN", "cidr": "192.168.1.0/24"}}
        cfg = build_new_kea_config("dhcp4", ["eth0"], lease_db, "/run/x.sock", subnets)
        pool = cfg["Dhcp4"]["subnet4"][0]["pools"][0]["pool"]
        assert pool == "192.168.1.1-192.168.1.254"

    def test_multiple_subnets_all_included_with_matching_ids(self):
        from jen.services.kea_authoring import build_new_kea_config

        lease_db = {"host": "h", "user": "u", "password": "p", "name": "kea"}
        subnets = {1: {"name": "A", "cidr": "2001:db8:1::/64"}, 7: {"name": "B", "cidr": "2001:db8:7::/64"}}
        cfg = build_new_kea_config("dhcp6", ["eth0"], lease_db, "/run/x.sock", subnets)
        ids = {s["id"] for s in cfg["Dhcp6"]["subnet6"]}
        assert ids == {1, 7}

    def test_ca_mode_writes_the_list_of_one_unix_socket(self):
        """api_socket=None (the ca default). Every release up to 7.4.3 wrote the older
        `control-socket` map, which Kea 3.3 refuses (Q291, B2-F9): the list is taken by 3.0, 3.2 and 3.3."""
        from jen.services.kea_authoring import build_new_kea_config

        lease_db = {"host": "h", "user": "u", "password": "p", "name": "kea"}
        cfg = build_new_kea_config("dhcp4", ["eth0"], lease_db, "/run/kea/kea4.sock", {})
        section = cfg["Dhcp4"]
        assert section["control-sockets"] == [{"socket-type": "unix", "socket-name": "/run/kea/kea4.sock"}]
        assert "control-socket" not in section

    def test_direct_http_socket_is_scheme_typed_with_no_tls_keys(self):
        from jen.services.kea_authoring import build_new_kea_config

        lease_db = {"host": "h", "user": "u", "password": "p", "name": "kea"}
        sock = {
            "scheme": "http",
            "address": "10.0.0.5",
            "port": 8004,
            "user": "kea-api",
            "password": "s3cret",
            "tls": None,
        }
        cfg = build_new_kea_config("dhcp4", ["eth0"], lease_db, "/run/kea/kea4.sock", {}, api_socket=sock)
        socks = cfg["Dhcp4"]["control-sockets"]
        assert "control-socket" not in cfg["Dhcp4"]
        assert {s["socket-type"] for s in socks} == {"unix", "http"}
        http = next(s for s in socks if s["socket-type"] == "http")
        assert http["socket-address"] == "10.0.0.5"
        assert http["socket-port"] == 8004
        assert "trust-anchor" not in http and "cert-required" not in http
        assert http["authentication"]["clients"] == [{"user": "kea-api", "password": "s3cret"}]

    def test_direct_https_socket_carries_the_tls_keys(self):
        from jen.services.kea_authoring import build_new_kea_config

        lease_db = {"host": "h", "user": "u", "password": "p", "name": "kea"}
        sock = {
            "scheme": "https",
            "address": "10.0.0.5",
            "port": 8004,
            "user": "ka",
            "password": "pw",
            "tls": {
                "trust_anchor": "/etc/kea/tls/ca",
                "cert_file": "/etc/kea/tls/s.crt",
                "key_file": "/etc/kea/tls/s.key",
                "cert_required": False,
            },
        }
        cfg = build_new_kea_config("dhcp4", ["eth0"], lease_db, "/run/x.sock", {}, api_socket=sock)
        https = next(s for s in cfg["Dhcp4"]["control-sockets"] if s["socket-type"] == "https")
        assert https["trust-anchor"] == "/etc/kea/tls/ca"
        assert https["cert-file"] == "/etc/kea/tls/s.crt"
        assert https["key-file"] == "/etc/kea/tls/s.key"
        assert https["cert-required"] is False

    def test_direct_mode_still_never_includes_ha(self):
        from jen.services.kea_authoring import build_new_kea_config

        lease_db = {"host": "h", "user": "u", "password": "p", "name": "kea"}
        sock = {"scheme": "http", "address": "10.0.0.5", "port": 8006, "user": "u", "password": "p", "tls": None}
        cfg = build_new_kea_config("dhcp6", ["eth0"], lease_db, "/run/x.sock", {}, api_socket=sock)
        libs = [h["library"] for h in cfg["Dhcp6"]["hooks-libraries"]]
        assert not any("libdhcp_ha" in lib for lib in libs)


class TestRedactSecrets:
    def test_replaces_every_password_key(self):
        from jen.services.kea_authoring import redact_secrets

        cfg = {
            "Dhcp4": {
                "lease-database": {"password": "dbpw", "host": "h"},
                "control-sockets": [
                    {"socket-type": "unix"},
                    {"authentication": {"clients": [{"user": "u", "password": "sockpw"}]}},
                ],
            }
        }
        red = redact_secrets(cfg)
        assert red["Dhcp4"]["lease-database"]["password"] == "********"
        assert red["Dhcp4"]["control-sockets"][1]["authentication"]["clients"][0]["password"] == "********"
        assert red["Dhcp4"]["lease-database"]["host"] == "h"  # non-secret untouched
        assert cfg["Dhcp4"]["lease-database"]["password"] == "dbpw"  # deep copy, original intact

    def test_widened_key_set_v5_20_0(self):
        # v5.20.0 — beyond the literal "password": a bare "secret" (D2's
        # tsig-keys), HA's "basic-auth-password", and anything ending in
        # -password/_password/-secret, so a future field doesn't need a
        # code change here. "password-file" NAMES A PATH, not a value —
        # it must stay visible.
        from jen.services.kea_authoring import redact_secrets

        cfg = {
            "hooks-libraries": [
                {
                    "parameters": {
                        "high-availability": [{"peers": [{"basic-auth-password": "haaapw"}]}],
                    }
                }
            ],
            "tsig-keys": [{"name": "k1", "secret": "tsigsecret"}],
            "custom_password": "legacy-underscore-form",
            "vendor-secret": "vendor-value",
            "password-file": "/etc/kea/lease-db.pass",
        }
        red = redact_secrets(cfg)
        haa_peer = red["hooks-libraries"][0]["parameters"]["high-availability"][0]["peers"][0]
        assert haa_peer["basic-auth-password"] == "********"
        assert red["tsig-keys"][0]["secret"] == "********"
        assert red["custom_password"] == "********"
        assert red["vendor-secret"] == "********"
        assert red["password-file"] == "/etc/kea/lease-db.pass"  # a path, not a secret value


class TestAutodetectAddresses:
    def test_parses_ip_o_addr_and_drops_loopback(self):
        from jen.services.kea_authoring import autodetect_addresses

        out = (
            "2: eth0    inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0\n"
            "3: eth0    inet6 2001:db8::5/64 scope global\n"
            "1: lo    inet 127.0.0.1/8 scope host lo\n"
        )
        assert autodetect_addresses(FakeSSHClient([(out, "")])) == ["10.0.0.5", "2001:db8::5"]

    def test_empty_on_ssh_failure(self):
        from jen.services.kea_authoring import autodetect_addresses

        class Boom:
            def exec_command(self, cmd):
                raise RuntimeError("no ssh")

        assert autodetect_addresses(Boom()) == []


class TestSocketPortFromUrl:
    @pytest.mark.parametrize(
        "url,expected",
        [
            ("http://kea:8004", 8004),
            ("https://kea.example:9443", 9443),
            ("http://kea", None),  # v5.10.2 — no explicit port is an error, not a guess
            ("https://kea", None),
            ("", None),
            ("not a url", None),
        ],
    )
    def test_parse(self, url, expected):
        from jen.services.kea_authoring import socket_port_from_url

        assert socket_port_from_url(url) == expected


class TestRenderAuthorConfigScript:
    def test_dry_run_never_writes_live_path(self):
        from jen.services.kea_authoring import render_author_config_script

        script = render_author_config_script(
            "dhcp6", "/etc/kea/kea-dhcp6.conf", {"Dhcp6": {}}, allow_overwrite=False, dry_run=True
        )
        assert "os.replace" not in script
        assert "preview-ok" in script
        assert "shutil.copy2" not in script

    def test_apply_refuses_overwrite_by_default(self):
        from jen.services.kea_authoring import render_author_config_script

        script = render_author_config_script(
            "dhcp6", "/etc/kea/kea-dhcp6.conf", {"Dhcp6": {}}, allow_overwrite=False, dry_run=False
        )
        assert "'exists'" in script
        assert "os.path.exists(path) and not False" in script

    def test_apply_with_overwrite_backs_up_first(self):
        from jen.services.kea_authoring import render_author_config_script

        script = render_author_config_script(
            "dhcp6", "/etc/kea/kea-dhcp6.conf", {"Dhcp6": {}}, allow_overwrite=True, dry_run=False
        )
        # v5.68.0-beta.16 (Q151): the backup is a mkstemp copy given the original's owner/mode, not shutil.copy2 (which used the umask first)
        assert ".jen_backup" in script and "shutil.copy2" not in script
        assert "tempfile.mkstemp" in script and "os.replace(tmp, path)" in script
        assert "jen_author_tmp" not in script, "no fixed temp name"
        assert "os.chmod(tmp, 0o640)" in script, (
            "a file that did not exist is never created 0644 (it carries database credentials)"
        )

    def test_uses_correct_kea_binary_per_service(self):
        from jen.services.kea_authoring import render_author_config_script

        script4 = render_author_config_script("dhcp4", "/x", {"Dhcp4": {}}, False, True)
        script6 = render_author_config_script("dhcp6", "/x", {"Dhcp6": {}}, False, True)
        assert "'kea-dhcp4'" in script4
        assert "'kea-dhcp6'" in script6


class TestParseSubnetLines:
    def test_parses_valid_v6_lines(self):
        from jen.routes.settings import _parse_subnet_lines

        subnets, error = _parse_subnet_lines("1 = LAN6, 2001:db8:1::/64\n2 = IoT6, 2001:db8:2::/64", "dhcp6")
        assert error is None
        assert subnets[1]["cidr"] == "2001:db8:1::/64"
        assert subnets[2]["name"] == "IoT6"

    def test_parses_v6_line_with_paired_id(self):
        from jen.routes.settings import _parse_subnet_lines

        subnets, error = _parse_subnet_lines("1 = LAN6, 2001:db8::/64, 1", "dhcp6")
        assert error is None
        assert subnets[1]["paired_subnet4_id"] == 1

    def test_parses_valid_v4_lines(self):
        from jen.routes.settings import _parse_subnet_lines

        subnets, error = _parse_subnet_lines("1 = LAN, 192.168.1.0/24", "dhcp4")
        assert error is None
        assert subnets[1]["cidr"] == "192.168.1.0/24"

    def test_empty_input_is_an_error_not_a_silent_empty_config(self):
        from jen.routes.settings import _parse_subnet_lines

        subnets, error = _parse_subnet_lines("", "dhcp6")
        assert subnets is None
        assert error is not None

    def test_malformed_line_alone_is_an_error(self):
        """A line that parses as nothing valid must surface an error to
        the operator, not silently produce an empty subnet dict — that
        would let 'Apply' proceed with zero subnets defined."""
        from jen.routes.settings import _parse_subnet_lines

        subnets, error = _parse_subnet_lines("not a valid line at all", "dhcp6")
        assert subnets is None
        assert error is not None

    def test_v4_cidr_rejected_on_v6_form_via_validation(self):
        from jen.routes.settings import _parse_subnet_lines

        # Not a v6-vs-v4 format check per se, but a genuinely invalid
        # CIDR (not parseable at all) must still error, not pass through.
        subnets, error = _parse_subnet_lines("1 = bad, not-a-cidr", "dhcp6")
        assert subnets is None
        assert error is not None


class TestSubnetsToLines:
    def test_renders_existing_subnets_as_editable_lines(self):
        from jen.routes.settings import _subnets_to_lines

        subnets = {1: {"name": "LAN6", "cidr": "2001:db8::/64", "paired_subnet4_id": None}}
        lines = _subnets_to_lines(subnets, "dhcp6")
        assert lines == "1 = LAN6, 2001:db8::/64"

    def test_includes_paired_id_when_present(self):
        from jen.routes.settings import _subnets_to_lines

        subnets = {1: {"name": "LAN6", "cidr": "2001:db8::/64", "paired_subnet4_id": 1}}
        lines = _subnets_to_lines(subnets, "dhcp6")
        assert lines == "1 = LAN6, 2001:db8::/64, 1"

    def test_empty_map_renders_empty_string(self):
        from jen.routes.settings import _subnets_to_lines

        assert _subnets_to_lines({}, "dhcp6") == ""

    def test_round_trips_through_parse(self):
        """What gets rendered for the textarea must parse back to the
        exact same subnet dict — the wizard's pre-fill and its own
        submission must agree on the format."""
        from jen.routes.settings import _parse_subnet_lines, _subnets_to_lines

        original = {1: {"name": "LAN6", "cidr": "2001:db8::/64", "paired_subnet4_id": 3}}
        lines = _subnets_to_lines(original, "dhcp6")
        parsed, error = _parse_subnet_lines(lines, "dhcp6")
        assert error is None
        assert parsed[1]["cidr"] == original[1]["cidr"]
        assert parsed[1]["paired_subnet4_id"] == original[1]["paired_subnet4_id"]


class TestAuthorKeaConfigRoute:
    def test_requires_superadmin(self, client, db):
        from tests.conftest import restricted_client

        c, _uid = restricted_client(client, db, allowed_subnets=[], role="admin")
        resp = c.get("/settings/infrastructure/author-kea/dhcp6", follow_redirects=False)
        assert resp.status_code == 302

    def test_invalid_service_rejected(self, logged_in_client):
        resp = logged_in_client.get("/settings/infrastructure/author-kea/dhcp5", follow_redirects=True)
        assert b"Invalid service" in resp.data

    def test_no_ssh_configured_redirects(self, logged_in_client, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "solo", "ssh_host": ""}])
        resp = logged_in_client.get("/settings/infrastructure/author-kea/dhcp6", follow_redirects=True)
        assert b"nothing to author against" in resp.data

    def test_no_existing_subnets_still_renders_form_for_manual_entry(self, logged_in_client, monkeypatch):
        """The old behavior (hard-block redirect) was the actual bug
        reported: authoring a config from scratch is exactly the case
        where nothing exists in Jen yet, so it must not be required
        as a precondition — the form renders with an empty, editable
        subnet field instead."""
        server = {"id": 1, "name": "s1", "ssh_host": "1.2.3.4", "kea_conf": "/etc/kea/kea-dhcp4.conf"}
        monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
        monkeypatch.setattr(extensions, "SUBNET6_MAP", {})
        import jen.services.kea6 as kea6_module

        monkeypatch.setattr(kea6_module, "_connect_ssh", lambda s: FakeSSHClient([("", ""), ("", "")]))
        resp = logged_in_client.get("/settings/infrastructure/author-kea/dhcp6")
        assert resp.status_code == 200
        assert b"Nothing in Jen yet for this protocol" in resp.data

    def test_existing_subnets_prefill_the_textarea(self, logged_in_client, monkeypatch):
        server = {"id": 1, "name": "s1", "ssh_host": "1.2.3.4", "kea_conf": "/etc/kea/kea-dhcp4.conf"}
        monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "V6LAN", "cidr": "2001:db8::/64", "paired_subnet4_id": None}}
        )
        import jen.services.kea6 as kea6_module

        monkeypatch.setattr(kea6_module, "_connect_ssh", lambda s: FakeSSHClient([("", ""), ("", "")]))
        resp = logged_in_client.get("/settings/infrastructure/author-kea/dhcp6")
        assert resp.status_code == 200
        assert b"1 = V6LAN, 2001:db8::/64" in resp.data

    def test_form_renders_with_detected_values(self, logged_in_client, monkeypatch):
        server = {"id": 1, "name": "theelders", "ssh_host": "10.10.11.250", "kea_conf": "/etc/kea/kea-dhcp4.conf"}
        monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "V6LAN", "cidr": "2001:db8::/64", "paired_subnet4_id": None}}
        )
        v4_conf = json.dumps(
            {
                "Dhcp4": {
                    "interfaces-config": {"interfaces": ["eth0"]},
                    "lease-database": {"host": "10.10.11.250", "user": "kea", "name": "kea"},
                }
            }
        )
        import jen.services.kea6 as kea6_module

        monkeypatch.setattr(kea6_module, "_connect_ssh", lambda s: FakeSSHClient([(v4_conf, ""), ("", "")]))
        resp = logged_in_client.get("/settings/infrastructure/author-kea/dhcp6")
        assert resp.status_code == 200
        assert b"eth0" in resp.data
        assert b"Found an existing" in resp.data

    def test_direct_mode_form_renders_bind_picker_preselecting_the_endpoint_ip(self, logged_in_client, monkeypatch):
        """v5.10.2 — direct mode: autodetect_addresses runs (a 4th
        exec_command on the same session — the fake must not run dry),
        the bind picker preselects the endpoint IP."""
        server = {"id": 1, "name": "s1", "ssh_host": "10.0.0.5", "api_url": "http://10.0.0.5:8004"}
        monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
        monkeypatch.setattr(extensions, "SUBNET_MAP", {1: {"name": "LAN", "cidr": "192.168.1.0/24"}})
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
        monkeypatch.setattr(extensions, "KEA_API_URL", "http://10.0.0.5:8004")
        addr_out = "2: eth0    inet 10.0.0.5/24 scope global eth0\n3: eth1    inet 172.16.0.9/24 scope global eth1\n"
        import jen.services.kea6 as kea6_module
        from jen.services import kea_host

        # (Q290, QJ) the sibling and Control Agent reads are kea_host.read_conf_file's own connections; the page's session runs autodetect_interfaces
        # and autodetect_addresses
        monkeypatch.setattr(kea_host, "read_conf_file", lambda server, path: (None, "missing"))
        monkeypatch.setattr(kea6_module, "_connect_ssh", lambda s: FakeSSHClient([("", ""), (addr_out, "")]))
        resp = logged_in_client.get("/settings/infrastructure/author-kea/dhcp4")
        assert resp.status_code == 200
        body = resp.data
        assert b'name="bind_address_1"' in body  # v5.10.3 — per server
        assert b'<option value="10.0.0.5" selected>' in body
        assert b'value="172.16.0.9"' in body
        assert b"Credentials are transmitted without encryption" in body  # http warning

    def test_direct_mode_two_servers_each_get_their_own_picker(self, logged_in_client, monkeypatch):
        """v5.10.3 — 5.10.2 detected one address on the FIRST ssh server and
        offered it for every server; an HA pair has two management IPs."""
        s1 = {"id": 1, "name": "kea01", "ssh_host": "10.10.10.20", "api_url": "http://10.10.10.20:8004"}
        s2 = {"id": 2, "name": "kea02", "ssh_host": "10.10.10.21", "api_url": "http://10.10.10.21:8004"}
        monkeypatch.setattr(extensions, "KEA_SERVERS", [s1, s2])
        monkeypatch.setattr(extensions, "SUBNET_MAP", {1: {"name": "LAN", "cidr": "192.168.1.0/24"}})
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
        import jen.services.kea6 as kea6_module
        from jen.services import kea_host

        monkeypatch.setattr(kea_host, "read_conf_file", lambda server, path: (None, "missing"))  # (Q290, QJ)
        fakes = {
            # target server: interfaces, addresses
            "10.10.10.20": FakeSSHClient([("", ""), ("2: eth0    inet 10.10.10.20/24 scope global eth0\n", "")]),
            # other servers: addresses only
            "10.10.10.21": FakeSSHClient([("2: eth0    inet 10.10.10.21/24 scope global eth0\n", "")]),
        }
        monkeypatch.setattr(kea6_module, "_connect_ssh", lambda s: fakes[s["ssh_host"]])
        body = logged_in_client.get("/settings/infrastructure/author-kea/dhcp4").data
        assert b'name="bind_address_1"' in body and b'name="bind_address_2"' in body
        assert b'<option value="10.10.10.20" selected>' in body
        assert b'<option value="10.10.10.21" selected>' in body
        # neither picker defaults to all-interfaces, and the old "one at a
        # time" workaround text is gone
        assert b'<option value="0.0.0.0" selected>' not in body
        assert b"one at a time" not in body

    def test_direct_dhcp6_without_a_v6_url_says_so_up_front(self, logged_in_client, monkeypatch):
        """v5.10.3 (bug 8) — the GET page used to fall back to scheme
        'http' with an empty host and only the POST explained the real
        problem."""
        server = {"id": 1, "name": "s1", "ssh_host": "10.0.0.5", "api_url": "http://10.0.0.5:8004"}
        monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
        monkeypatch.setattr(extensions, "SUBNET6_MAP", {})
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
        monkeypatch.setattr(extensions, "KEA6_API_URL", "")
        import jen.services.kea6 as kea6_module

        monkeypatch.setattr(kea6_module, "_connect_ssh", lambda s: FakeSSHClient([("", ""), ("", ""), ("", "")]))
        body = logged_in_client.get("/settings/infrastructure/author-kea/dhcp6").data
        assert b"no kea-dhcp6 control-socket URL is configured" in body
        assert b"disabled" in body  # Preview button
        assert b"Credentials are transmitted without encryption" not in body


class TestAuthorKeaConfigPreviewRoute:
    def test_requires_superadmin(self, client, db):
        from tests.conftest import restricted_client

        c, _uid = restricted_client(client, db, allowed_subnets=[], role="admin")
        resp = c.post("/settings/infrastructure/author-kea/dhcp6/preview", data={}, follow_redirects=False)
        assert resp.status_code == 302

    def test_missing_fields_rejected(self, logged_in_client):
        resp = logged_in_client.post("/settings/infrastructure/author-kea/dhcp6/preview", data={})
        assert resp.status_code == 400
        assert resp.get_json()["ok"] is False

    def test_never_sends_more_than_one_ssh_command_per_server(self, logged_in_client, monkeypatch):
        """Same safety-net property as the subnet-edit preview: dry-run
        only ever tests, never writes/restarts."""
        server = {"id": 1, "name": "s1", "ssh_host": "1.2.3.4", "kea_conf": "/etc/kea/kea-dhcp4.conf"}
        monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "V6LAN", "cidr": "2001:db8::/64", "paired_subnet4_id": None}}
        )
        fake_ssh = FakeSSHClient([('{"ok": true}', "")])
        import jen.services.kea6 as kea6_module

        monkeypatch.setattr(kea6_module, "_connect_ssh", lambda s: fake_ssh)
        resp = logged_in_client.post(
            "/settings/infrastructure/author-kea/dhcp6/preview",
            data={
                "interfaces": "eth0",
                "control_socket": "/run/kea6.sock",
                "db_host": "h",
                "db_user": "u",
                "db_name": "kea",
                "subnets": "1 = V6LAN, 2001:db8::/64",
            },
        )
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["servers"][0]["ok"] is True
        # the test-config round trip, and (v5.68.0-beta.15, Q150) the read that tells the preview which file it is previewing
        assert len(fake_ssh.calls) == 2

    # ── v5.10.2 direct-mode authoring ──────────────────────────────────────
    def _direct_form(self, **over):
        f = {
            "interfaces": "eth0",
            "control_socket": "/run/kea/kea4-ctrl-socket",
            "db_host": "h",
            "db_user": "u",
            "db_name": "kea",
            "subnets": "1 = LAN, 192.168.1.0/24",
            # v5.10.3 — the bind address is per server (id 1 by default here).
            "bind_address_1": "10.0.0.5",
        }
        f.update(over)
        return f

    def _direct_setup(self, monkeypatch, servers, connect_map=None):
        # derive_kea_servers() always populates api_user/api_pass and the
        # api6_* keys on every server dict; mirror that here so
        # _endpoint_for() resolves the way it does in production.
        for s in servers:
            s.setdefault("api_user", "kea-api")
            s.setdefault("api_pass", "s3cret")
            for k in ("api6_url", "api6_user", "api6_pass"):
                s.setdefault(k, "")
        monkeypatch.setattr(extensions, "KEA_SERVERS", servers)
        monkeypatch.setattr(extensions, "SUBNET_MAP", {1: {"name": "LAN", "cidr": "192.168.1.0/24"}})
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
        import jen.services.kea6 as kea6_module

        cmap = connect_map or {}

        def _connect(server):
            return cmap.get(server.get("name"), FakeSSHClient([('{"ok": true}', "")]))

        monkeypatch.setattr(kea6_module, "_connect_ssh", _connect)

    def test_direct_preview_http_socket_from_this_servers_url(self, logged_in_client, monkeypatch):
        srv = {"id": 1, "name": "s1", "ssh_host": "1.2.3.4", "api_url": "http://1.2.3.4:8004"}
        self._direct_setup(monkeypatch, [srv])
        data = logged_in_client.post(
            "/settings/infrastructure/author-kea/dhcp4/preview", data=self._direct_form()
        ).get_json()
        assert data["servers"][0]["ok"] is True
        socks = data["servers"][0]["config"]["Dhcp4"]["control-sockets"]
        http = next(s for s in socks if s["socket-type"] == "http")
        assert http["socket-port"] == 8004
        assert http["socket-address"] == "10.0.0.5"
        # redacted in the browser payload
        assert http["authentication"]["clients"][0]["password"] == "********"

    def test_direct_preview_is_per_server_not_the_primarys_socket(self, logged_in_client, monkeypatch):
        primary = {"id": 1, "name": "p1", "ssh_host": "1.1.1.1", "api_url": "http://1.1.1.1:8004"}
        standby = {
            "id": 2,
            "name": "s2",
            "ssh_host": "2.2.2.2",
            "api_url": "http://2.2.2.2:9004",
            "api_user": "u2",
            "api_pass": "p2",
        }
        monkeypatch.setattr(extensions, "KEA_API_URL", "http://1.1.1.1:8004")
        monkeypatch.setattr(extensions, "KEA_API_USER", "u1")
        monkeypatch.setattr(extensions, "KEA_API_PASS", "p1")
        self._direct_setup(monkeypatch, [primary, standby])
        data = logged_in_client.post(
            "/settings/infrastructure/author-kea/dhcp4/preview",
            data=self._direct_form(bind_address_2="10.0.0.6"),
        ).get_json()
        by_name = {r["name"]: r for r in data["servers"]}
        p_http = next(s for s in by_name["p1"]["config"]["Dhcp4"]["control-sockets"] if s["socket-type"] == "http")
        s_http = next(s for s in by_name["s2"]["config"]["Dhcp4"]["control-sockets"] if s["socket-type"] == "http")
        assert p_http["socket-port"] == 8004
        assert s_http["socket-port"] == 9004  # standby's OWN port, not the primary's
        assert data["all_passed"] is True

    def test_direct_preview_one_server_missing_a_port_only_fails_that_one(self, logged_in_client, monkeypatch):
        good = {"id": 1, "name": "good", "ssh_host": "1.1.1.1", "api_url": "http://1.1.1.1:8004"}
        bad = {"id": 2, "name": "bad", "ssh_host": "2.2.2.2", "api_url": "http://2.2.2.2"}  # no port
        monkeypatch.setattr(extensions, "KEA_API_URL", "http://1.1.1.1:8004")
        monkeypatch.setattr(extensions, "KEA_API_USER", "u")
        monkeypatch.setattr(extensions, "KEA_API_PASS", "p")
        self._direct_setup(monkeypatch, [good, bad])
        data = logged_in_client.post(
            "/settings/infrastructure/author-kea/dhcp4/preview",
            data=self._direct_form(bind_address_2="10.0.0.6"),
        ).get_json()
        by_name = {r["name"]: r for r in data["servers"]}
        assert by_name["good"]["ok"] is True
        assert by_name["bad"]["ok"] is False
        assert "explicit port" in by_name["bad"]["message"]
        assert data["all_passed"] is False

    def test_direct_preview_hostname_bind_address_is_400(self, logged_in_client, monkeypatch):
        srv = {"id": 1, "name": "s1", "ssh_host": "1.2.3.4", "api_url": "http://1.2.3.4:8004"}
        monkeypatch.setattr(extensions, "KEA_API_URL", "http://1.2.3.4:8004")
        monkeypatch.setattr(extensions, "KEA_API_USER", "u")
        monkeypatch.setattr(extensions, "KEA_API_PASS", "p")
        self._direct_setup(monkeypatch, [srv])
        r = logged_in_client.post(
            "/settings/infrastructure/author-kea/dhcp4/preview",
            data=self._direct_form(bind_address_1="kea.example.com"),
        )
        assert r.status_code == 400
        assert "IP address" in r.get_json()["error"]

    def test_direct_preview_0000_bind_is_a_warning_not_a_block(self, logged_in_client, monkeypatch):
        srv = {"id": 1, "name": "s1", "ssh_host": "1.2.3.4", "api_url": "http://1.2.3.4:8004"}
        monkeypatch.setattr(extensions, "KEA_API_URL", "http://1.2.3.4:8004")
        monkeypatch.setattr(extensions, "KEA_API_USER", "u")
        monkeypatch.setattr(extensions, "KEA_API_PASS", "p")
        self._direct_setup(monkeypatch, [srv])
        data = logged_in_client.post(
            "/settings/infrastructure/author-kea/dhcp4/preview",
            data=self._direct_form(bind_address_1="0.0.0.0"),
        ).get_json()
        assert data["servers"][0]["ok"] is True
        assert data["all_passed"] is True
        assert "every interface" in data["servers"][0]["warning"]

    def test_direct_preview_https_needs_tls_paths(self, logged_in_client, monkeypatch):
        srv = {"id": 1, "name": "s1", "ssh_host": "1.2.3.4", "api_url": "https://1.2.3.4:8004"}
        monkeypatch.setattr(extensions, "KEA_API_URL", "https://1.2.3.4:8004")
        monkeypatch.setattr(extensions, "KEA_API_USER", "u")
        monkeypatch.setattr(extensions, "KEA_API_PASS", "p")
        self._direct_setup(monkeypatch, [srv])
        r = logged_in_client.post("/settings/infrastructure/author-kea/dhcp4/preview", data=self._direct_form())
        assert r.status_code == 400
        assert "https" in r.get_json()["error"]

    def test_direct_preview_https_with_tls_paths_and_tlsmissing(self, logged_in_client, monkeypatch):
        srv = {"id": 1, "name": "s1", "ssh_host": "1.2.3.4", "api_url": "https://1.2.3.4:8004"}
        monkeypatch.setattr(extensions, "KEA_API_URL", "https://1.2.3.4:8004")
        monkeypatch.setattr(extensions, "KEA_API_USER", "u")
        monkeypatch.setattr(extensions, "KEA_API_PASS", "p")
        self._direct_setup(
            monkeypatch,
            [srv],
            {
                "s1": FakeSSHClient(
                    [('{"ok": false, "error": "tlsmissing", "path": "/etc/kea/tls/dhcp4/server.key"}', "")]
                )
            },
        )
        # Q204 AT3: the preflight checks Jen's own three files (as FILES), so the form names them; a path that is not Jen's is not passed to the helper at all
        data = logged_in_client.post(
            "/settings/infrastructure/author-kea/dhcp4/preview",
            data=self._direct_form(
                tls_cert_file="/etc/kea/tls/dhcp4/server.crt",
                tls_key_file="/etc/kea/tls/dhcp4/server.key",
                tls_trust_anchor="/etc/kea/tls/dhcp4/ca.crt",
            ),
        ).get_json()
        assert data["servers"][0]["ok"] is False
        assert "TLS file not found" in data["servers"][0]["message"]
        https = next(s for s in data["servers"][0]["config"]["Dhcp4"]["control-sockets"] if s["socket-type"] == "https")
        assert https["cert-file"] == "/etc/kea/tls/dhcp4/server.crt"

    def test_direct_preview_never_leaks_a_password_to_the_browser(self, logged_in_client, monkeypatch):
        srv = {"id": 1, "name": "s1", "ssh_host": "1.2.3.4", "api_url": "http://1.2.3.4:8004", "api_pass": "s3cretsock"}
        monkeypatch.setattr(extensions, "KEA_DB_PASS", "s3cretdb")
        fake = FakeSSHClient([('{"ok": true}', "")])
        self._direct_setup(monkeypatch, [srv], {"s1": fake})

        body = logged_in_client.post(
            "/settings/infrastructure/author-kea/dhcp4/preview", data=self._direct_form()
        ).get_data(as_text=True)
        assert "s3cretsock" not in body and "s3cretdb" not in body

        # but the REAL passwords reached the helper (on stdin, as the
        # test-config JSON payload)
        sent = fake.stdin_writes[0]
        assert "s3cretsock" in sent and "s3cretdb" in sent

    # ── v5.10.3: the bind address is per server ────────────────────────────
    def _pair_of_servers(self, monkeypatch):
        s1 = {"id": 1, "name": "kea01", "ssh_host": "10.10.10.20", "api_url": "http://10.10.10.20:8004"}
        s2 = {"id": 2, "name": "kea02", "ssh_host": "10.10.10.21", "api_url": "http://10.10.10.21:8004"}
        self._direct_setup(monkeypatch, [s1, s2])
        return s1, s2

    def test_each_server_binds_its_own_address(self, logged_in_client, monkeypatch):
        """5.10.2 wrote one bind address into every server's socket — kea02
        was told to bind kea01's management IP."""
        self._pair_of_servers(monkeypatch)
        data = logged_in_client.post(
            "/settings/infrastructure/author-kea/dhcp4/preview",
            data=self._direct_form(bind_address_1="10.10.10.20", bind_address_2="10.10.10.21"),
        ).get_json()
        by_name = {r["name"]: r for r in data["servers"]}
        for name, want in (("kea01", "10.10.10.20"), ("kea02", "10.10.10.21")):
            sock = next(s for s in by_name[name]["config"]["Dhcp4"]["control-sockets"] if s["socket-type"] == "http")
            assert sock["socket-address"] == want
            assert by_name[name]["bind_address"] == want
            assert "warning" not in by_name[name]
        assert data["all_passed"] is True

    def test_binding_another_servers_address_warns_but_still_passes(self, logged_in_client, monkeypatch):
        self._pair_of_servers(monkeypatch)
        data = logged_in_client.post(
            "/settings/infrastructure/author-kea/dhcp4/preview",
            data=self._direct_form(bind_address_1="10.10.10.20", bind_address_2="10.10.10.20"),
        ).get_json()
        by_name = {r["name"]: r for r in data["servers"]}
        assert "warning" not in by_name["kea01"]
        assert "10.10.10.21" in by_name["kea02"]["warning"]  # Jen connects there
        assert data["all_passed"] is True  # a warning, not a block

    def test_a_server_with_no_bind_address_fails_only_itself(self, logged_in_client, monkeypatch):
        self._pair_of_servers(monkeypatch)
        data = logged_in_client.post(
            "/settings/infrastructure/author-kea/dhcp4/preview",
            data=self._direct_form(bind_address_1="10.10.10.20"),  # nothing for server 2
        ).get_json()
        by_name = {r["name"]: r for r in data["servers"]}
        assert by_name["kea01"]["ok"] is True
        assert by_name["kea02"]["ok"] is False
        assert "no bind address" in by_name["kea02"]["message"]
        assert data["all_passed"] is False

    def test_a_hostname_bind_address_names_the_server(self, logged_in_client, monkeypatch):
        self._pair_of_servers(monkeypatch)
        r = logged_in_client.post(
            "/settings/infrastructure/author-kea/dhcp4/preview",
            data=self._direct_form(bind_address_1="kea01.example", bind_address_2="10.10.10.21"),
        )
        assert r.status_code == 400
        assert "kea01" in r.get_json()["error"]

    def test_the_custom_field_overrides_the_select(self, logged_in_client, monkeypatch):
        self._pair_of_servers(monkeypatch)
        data = logged_in_client.post(
            "/settings/infrastructure/author-kea/dhcp4/preview",
            data=self._direct_form(
                bind_address_1="10.10.10.20",
                bind_address_2="10.10.10.21",
                bind_address_custom_2="192.168.50.9",
            ),
        ).get_json()
        by_name = {r["name"]: r for r in data["servers"]}
        assert by_name["kea02"]["bind_address"] == "192.168.50.9"

    # ── v5.19.1 (14E): interfaces are per server too ────────────────────────
    def test_interfaces_per_server_override(self, logged_in_client, monkeypatch):
        self._pair_of_servers(monkeypatch)
        data = logged_in_client.post(
            "/settings/infrastructure/author-kea/dhcp4/preview",
            data=self._direct_form(
                bind_address_1="10.10.10.20", bind_address_2="10.10.10.21", interfaces="ens18", interfaces_2="eth0"
            ),
        ).get_json()
        by_name = {r["name"]: r for r in data["servers"]}
        assert by_name["kea01"]["config"]["Dhcp4"]["interfaces-config"]["interfaces"] == ["ens18"]
        assert by_name["kea02"]["config"]["Dhcp4"]["interfaces-config"]["interfaces"] == ["eth0"]
        assert by_name["kea01"]["interfaces"] == ["ens18"]
        assert by_name["kea02"]["interfaces"] == ["eth0"]

    def test_interfaces_per_server_blank_falls_back_to_the_common_list(self, logged_in_client, monkeypatch):
        self._pair_of_servers(monkeypatch)
        data = logged_in_client.post(
            "/settings/infrastructure/author-kea/dhcp4/preview",
            data=self._direct_form(bind_address_1="10.10.10.20", bind_address_2="10.10.10.21", interfaces="ens18"),
        ).get_json()
        by_name = {r["name"]: r for r in data["servers"]}
        assert by_name["kea01"]["config"]["Dhcp4"]["interfaces-config"]["interfaces"] == ["ens18"]
        assert by_name["kea02"]["config"]["Dhcp4"]["interfaces-config"]["interfaces"] == ["ens18"]

    def test_invalid_per_server_interface_name_is_rejected_naming_the_server(self, logged_in_client, monkeypatch):
        self._pair_of_servers(monkeypatch)
        r = logged_in_client.post(
            "/settings/infrastructure/author-kea/dhcp4/preview",
            data=self._direct_form(
                bind_address_1="10.10.10.20", bind_address_2="10.10.10.21", interfaces_2="bad name!"
            ),
        )
        assert r.status_code == 400
        assert "kea02" in r.get_json()["error"]

    def test_single_server_form_is_unaffected(self, logged_in_client, monkeypatch):
        srv = {"id": 1, "name": "s1", "ssh_host": "1.2.3.4", "api_url": "http://1.2.3.4:8004"}
        self._direct_setup(monkeypatch, [srv])
        data = logged_in_client.post(
            "/settings/infrastructure/author-kea/dhcp4/preview", data=self._direct_form()
        ).get_json()
        assert data["servers"][0]["config"]["Dhcp4"]["interfaces-config"]["interfaces"] == ["eth0"]


class TestAuthorBindCandidates:
    """v5.10.3 — one picker per ssh server, each from its OWN detected
    addresses and its OWN endpoint. FakeSSHClient returns ("", "") past the
    end of its reply list, so these assert the option VALUES; a
    short-changed fake would otherwise pass vacuously."""

    def _setup(self, monkeypatch, servers, connect):
        for s in servers:
            s.setdefault("api_user", "u")
            s.setdefault("api_pass", "p")
            for k in ("api6_url", "api6_user", "api6_pass"):
                s.setdefault(k, "")
        monkeypatch.setattr(extensions, "KEA_SERVERS", servers)
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
        import jen.services.kea6 as kea6_module

        monkeypatch.setattr(kea6_module, "_connect_ssh", connect)

    def test_each_server_offers_its_own_addresses(self, logged_in_client, monkeypatch):
        from jen.routes.settings.authoring import _author_bind_candidates

        s1 = {"id": 1, "name": "kea01", "ssh_host": "10.10.10.20", "api_url": "http://10.10.10.20:8004"}
        s2 = {"id": 2, "name": "kea02", "ssh_host": "10.10.10.21", "api_url": "http://10.10.10.21:8004"}
        fakes = {
            "10.10.10.20": FakeSSHClient([("2: eth0    inet 10.10.10.20/24 scope global eth0\n", "")]),
            "10.10.10.21": FakeSSHClient(
                [
                    (
                        "2: eth0    inet 10.10.10.21/24 scope global eth0\n3: eth1    inet 172.16.0.9/24 scope global eth1\n",
                        "",
                    )
                ]
            ),
        }
        self._setup(monkeypatch, [s1, s2], lambda s: fakes[s["ssh_host"]])
        by_id = {c["id"]: c for c in _author_bind_candidates("dhcp4")}
        assert by_id[1]["options"] == ["10.10.10.20"]
        assert by_id[1]["preselect"] == "10.10.10.20"
        assert by_id[2]["options"] == ["10.10.10.21", "172.16.0.9"]
        assert by_id[2]["preselect"] == "10.10.10.21"

    def test_target_addresses_are_reused_without_a_second_ssh(self, logged_in_client, monkeypatch):
        from jen.routes.settings.authoring import _author_bind_candidates

        s1 = {"id": 1, "name": "kea01", "ssh_host": "10.10.10.20", "api_url": "http://10.10.10.20:8004"}
        connects = []

        def _connect(s):
            connects.append(s["ssh_host"])
            return FakeSSHClient([("", "")])

        self._setup(monkeypatch, [s1], _connect)
        by_id = {c["id"]: c for c in _author_bind_candidates("dhcp4", s1, ["10.10.10.20", "172.16.0.9"])}
        assert connects == []  # the caller already fetched these
        assert by_id[1]["options"] == ["10.10.10.20", "172.16.0.9"]

    def test_a_connection_failure_still_offers_the_endpoint_ip(self, logged_in_client, monkeypatch):
        from jen.routes.settings.authoring import _author_bind_candidates

        s1 = {"id": 1, "name": "kea01", "ssh_host": "10.10.10.20", "api_url": "http://10.10.10.20:8004"}

        def _boom(s):
            raise TimeoutError("no route to host")

        self._setup(monkeypatch, [s1], _boom)
        c = _author_bind_candidates("dhcp4")[0]
        assert c["options"] == ["10.10.10.20"]
        assert c["preselect"] == "10.10.10.20"

    def test_an_unresolvable_endpoint_reports_the_error_and_no_options(self, logged_in_client, monkeypatch):
        from jen.routes.settings.authoring import _author_bind_candidates

        s1 = {"id": 1, "name": "kea01", "ssh_host": "10.10.10.20", "api_url": "http://10.10.10.20:8004"}
        self._setup(monkeypatch, [s1], lambda s: FakeSSHClient([("", "")]))
        monkeypatch.setattr(extensions, "KEA6_API_URL", "")
        c = _author_bind_candidates("dhcp6")[0]  # direct + dhcp6, no v6 URL
        assert "kea-dhcp6 control-socket" in c["endpoint_error"]
        assert c["options"] == [] and c["preselect"] == ""


class TestDetectInstalledKeaServices:
    def test_both_present(self):
        from jen.services.kea_authoring import detect_installed_kea_services

        ssh = FakeSSHClient([("kea-dhcp4:FOUND\nkea-dhcp6:FOUND\n", "")])
        result = detect_installed_kea_services(ssh)
        # (Q291) three answers a daemon since 7.4.4: there, missing, unknown (tests/test_q291_u_install_package.py)
        assert (result["dhcp4"]["state"], result["dhcp6"]["state"]) == ("there", "there")

    def test_only_dhcp4_present(self):
        from jen.services.kea_authoring import detect_installed_kea_services

        ssh = FakeSSHClient([("kea-dhcp4:FOUND\nkea-dhcp6:MISSING\n", "")])
        result = detect_installed_kea_services(ssh)
        assert (result["dhcp4"]["state"], result["dhcp6"]["state"]) == ("there", "missing")

    def test_neither_present(self):
        from jen.services.kea_authoring import detect_installed_kea_services

        ssh = FakeSSHClient([("kea-dhcp4:MISSING\nkea-dhcp6:MISSING\n", "")])
        result = detect_installed_kea_services(ssh)
        assert (result["dhcp4"]["state"], result["dhcp6"]["state"]) == ("missing", "missing")
        assert result["d2"]["state"] == "unknown", "a daemon the host did not answer for is not missing"

    def test_command_falls_back_to_standard_sbin_paths_not_just_path_search(self):
        """v5.1.21 — the actual bug: `which` alone only searches $PATH,
        and a non-interactive SSH session's $PATH can easily exclude
        /usr/sbin, where the real kea-dhcp4-server/kea-dhcp6-server
        packages install these binaries. A genuinely-installed,
        genuinely-running Kea server got reported as "not installed"
        purely because of this. Confirms the actual command sent checks
        the standard install locations directly, not just $PATH —
        FakeSSHClient records the exact command string regardless of
        what canned output it returns, so this verifies the fix is
        actually present rather than only that output-parsing works
        (which the pre-fix tests already covered without ever catching
        this)."""
        from jen.services.kea_authoring import detect_installed_kea_services

        ssh = FakeSSHClient([("kea-dhcp4:FOUND\nkea-dhcp6:MISSING\n", "")])
        detect_installed_kea_services(ssh)
        cmd = ssh.calls[0]
        assert "/usr/sbin/" in cmd, "must check the standard install path directly, not rely on $PATH alone"
        assert "command -v" in cmd or "which" in cmd, "should still also try a PATH-based search"


# v5.11.0 — kea_authoring.install_kea_service() was folded into
# jen/services/kea_host.py::install_package (helper op `install-package`
# or the legacy apt-over-SSH). See tests/test_kea_host.py and
# tests/test_kea_helper.py.


class TestMissingBinaryScriptHandling:
    """The actual bug report: a missing kea-dhcp6 binary must never leak
    a raw Python traceback through the SSH output — it should produce a
    clean 'missingbinary:kea-dhcp6' sentinel instead."""

    def test_authoring_script_catches_missing_binary(self):
        from jen.services.kea_authoring import render_author_config_script

        script = render_author_config_script(
            "dhcp6", "/etc/kea/kea-dhcp6.conf", {"Dhcp6": {}}, allow_overwrite=False, dry_run=True
        )
        assert "except FileNotFoundError:" in script
        assert "missingbinary:kea-dhcp6" in script
        # The try/except must wrap the actual subprocess.run call, not
        # just appear somewhere in the script text.
        assert "try:\n    result = subprocess.run" in script

    def test_missing_binary_surfaces_via_the_helper_and_the_legacy_engine(self):
        # v5.11.0 — subnet edits no longer generate their own script; the
        # missing-binary sentinel now comes from the helper's `test-config`
        # op (tests/test_kea_helper.py) or, on the legacy path, from
        # render_author_config_script (which is what test/apply run there).
        from jen.services.kea_authoring import render_author_config_script

        for svc, binary in (("dhcp4", "kea-dhcp4"), ("dhcp6", "kea-dhcp6")):
            script = render_author_config_script(svc, f"/etc/kea/{binary}.conf", {}, allow_overwrite=True, dry_run=True)
            assert "except FileNotFoundError:" in script
            assert f"missingbinary:{binary}" in script

    def test_generated_scripts_remain_valid_python(self):
        """Guard against the fix itself introducing a syntax error into
        the script that actually runs on the remote Kea server."""
        import ast

        from jen.services.kea_authoring import render_author_config_script

        scripts = [
            render_author_config_script("dhcp6", "/x", {"Dhcp6": {}}, False, True),
            render_author_config_script("dhcp4", "/x", {"Dhcp4": {}}, False, True),
            render_author_config_script("dhcp4", "/x", {"Dhcp4": {}}, True, False),
        ]
        for script in scripts:
            ast.parse(script)  # raises SyntaxError if invalid


class TestCheckKeaBinariesRoute:
    def test_requires_superadmin(self, client, db):
        from tests.conftest import restricted_client

        c, _uid = restricted_client(client, db, allowed_subnets=[], role="admin")
        resp = c.post("/settings/infrastructure/check-kea-binaries", follow_redirects=False)
        assert resp.status_code == 302

    def test_reports_per_server_status(self, logged_in_client, monkeypatch):
        server = {"id": 1, "name": "theelders", "ssh_host": "1.2.3.4"}
        monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
        import jen.services.kea6 as kea6_module

        ssh = FakeSSHClient([("kea-dhcp4:FOUND\nkea-dhcp6:MISSING\n", "")])
        monkeypatch.setattr(kea6_module, "_connect_ssh", lambda s: ssh)
        resp = logged_in_client.post("/settings/infrastructure/check-kea-binaries")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["servers"][0]["dhcp4"] is True
        assert data["servers"][0]["dhcp6"] is False

    def test_skips_servers_without_ssh(self, logged_in_client, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "no-ssh", "ssh_host": ""}])
        resp = logged_in_client.post("/settings/infrastructure/check-kea-binaries")
        assert resp.status_code == 200
        assert resp.get_json()["servers"] == []

    def test_connection_failure_reported_not_raised(self, logged_in_client, monkeypatch):
        server = {"id": 1, "name": "unreachable", "ssh_host": "9.9.9.9"}
        monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
        import jen.services.kea6 as kea6_module

        def fail_connect(s):
            raise TimeoutError("no route to host")

        monkeypatch.setattr(kea6_module, "_connect_ssh", fail_connect)
        resp = logged_in_client.post("/settings/infrastructure/check-kea-binaries")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["servers"][0]["ok"] is False
        # v5.69.0-beta.2 (Q171): the SSH error text is for the log; the response carries one sentence
        assert data["servers"][0]["error"] == "Could not check - see the Jen log."


class TestInstallKeaBinaryRoute:
    def test_requires_superadmin(self, client, db):
        from tests.conftest import restricted_client

        c, _uid = restricted_client(client, db, allowed_subnets=[], role="admin")
        resp = c.post("/settings/infrastructure/install-kea-binary/dhcp6", follow_redirects=False)
        assert resp.status_code == 302

    def test_invalid_service_rejected(self, logged_in_client):
        resp = logged_in_client.post("/settings/infrastructure/install-kea-binary/dhcp5")
        assert resp.status_code == 400

    def test_successful_install(self, logged_in_client, monkeypatch):
        server = {"id": 1, "name": "theelders", "ssh_host": "1.2.3.4"}
        monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
        import jen.services.kea6 as kea6_module

        # (Q291) three round trips a host: is kea-dhcp6 there, which helper build answers, then the op (build 28 says `result`)
        ssh = FakeSSHClient(
            [
                ("kea-dhcp4:FOUND\nkea-dhcp6:MISSING\nkea-dhcp-ddns:MISSING\ndpkg:begin\ndpkg:end\n", ""),
                ('{"ok": true, "helper_version": 7, "helper_build": 28}', ""),
                (
                    '{"ok": true, "result": "installed", "detail": "installed kea-dhcp6-server 2.4.1-3ubuntu0.2", "output": "x"}',
                    "",
                ),
            ]
        )
        monkeypatch.setattr(kea6_module, "_connect_ssh", lambda s: ssh)
        resp = logged_in_client.post("/settings/infrastructure/install-kea-binary/dhcp6")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["ok"] is True
        assert data["servers"][0]["ok"] is True and data["servers"][0]["state"] == "installed"
        assert ssh.calls[1:] == [
            "sudo -n /usr/local/sbin/jen-kea-helper version",
            "sudo -n /usr/local/sbin/jen-kea-helper install-package",
        ]

    def test_failed_install_reported(self, logged_in_client, monkeypatch):
        server = {"id": 1, "name": "theelders", "ssh_host": "1.2.3.4"}
        monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
        import jen.services.kea6 as kea6_module

        ssh = FakeSSHClient(
            [
                ("kea-dhcp4:FOUND\nkea-dhcp6:MISSING\nkea-dhcp-ddns:MISSING\ndpkg:begin\ndpkg:end\n", ""),
                ('{"ok": true, "helper_version": 7, "helper_build": 28}', ""),
                (
                    '{"ok": false, "result": "unreadable", "error": "unreadable", "detail": "E: Unable to locate package"}',
                    "",
                ),
            ]
        )
        monkeypatch.setattr(kea6_module, "_connect_ssh", lambda s: ssh)
        resp = logged_in_client.post("/settings/infrastructure/install-kea-binary/dhcp6")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["ok"] is False
        assert data["servers"][0]["ok"] is False and data["servers"][0]["state"] == "unknown"
        assert "Unable to locate package" in data["servers"][0]["output"]


class TestKeaHelperRoutes:
    """v5.11.0 — /settings/infrastructure/{check,install}-kea-helper."""

    def _one_ssh_server(self, monkeypatch):
        monkeypatch.setattr(
            extensions, "KEA_SERVERS", [{"id": 1, "name": "kea-a", "ssh_host": "1.2.3.4", "ssh_user": "kea"}]
        )

    def test_install_requires_superadmin(self, client, db):
        from tests.conftest import restricted_client

        c, _ = restricted_client(client, db, allowed_subnets=[], role="admin")
        r = c.post("/settings/infrastructure/install-kea-helper/1", follow_redirects=False)
        assert r.status_code == 302

    def test_check_is_admin_ok(self, logged_in_client, monkeypatch):
        self._one_ssh_server(monkeypatch)
        from jen.services import kea_host

        monkeypatch.setattr(kea_host, "check_helper", lambda s: {"ok": True, "version": 1})
        r = logged_in_client.post("/settings/infrastructure/check-kea-helper/1", follow_redirects=True)
        assert r.status_code == 200
        assert b"jen-kea-helper v1" in r.data

    def test_check_reports_legacy_when_no_version(self, logged_in_client, monkeypatch):
        self._one_ssh_server(monkeypatch)
        from jen.services import kea_host

        monkeypatch.setattr(kea_host, "check_helper", lambda s: {"ok": False, "version": None})
        r = logged_in_client.post("/settings/infrastructure/check-kea-helper/1", follow_redirects=True)
        assert b"legacy root python3 path" in r.data

    def test_install_flashes_the_installed_version(self, logged_in_client, monkeypatch):
        self._one_ssh_server(monkeypatch)
        from jen.services import kea_host

        monkeypatch.setattr(
            kea_host, "install_helper", lambda s: {"ok": True, "version": 2, "code": "installed", "detail": ""}
        )
        r = logged_in_client.post("/settings/infrastructure/install-kea-helper/1", follow_redirects=True)
        assert b"jen-kea-helper v2 installed" in r.data

    def test_install_flashes_upgraded(self, logged_in_client, monkeypatch):
        self._one_ssh_server(monkeypatch)
        from jen.services import kea_host

        monkeypatch.setattr(
            kea_host, "install_helper", lambda s: {"ok": True, "version": 2, "code": "upgraded", "detail": ""}
        )
        r = logged_in_client.post("/settings/infrastructure/install-kea-helper/1", follow_redirects=True)
        assert b"upgraded to v2" in r.data

    def test_install_no_path_shows_the_manual_command(self, logged_in_client, monkeypatch):
        self._one_ssh_server(monkeypatch)
        from jen.services import kea_host

        detail = (
            "helper v1 is installed but v2 needs the legacy python3 grant to be re-added for one run, "
            "or copy it by hand: sudo install -o root -g root -m 0755 ./jen-kea-helper "
            "/usr/local/sbin/jen-kea-helper"
        )
        monkeypatch.setattr(
            kea_host, "install_helper", lambda s: {"ok": False, "version": 1, "code": "no-path", "detail": detail}
        )
        r = logged_in_client.post("/settings/infrastructure/install-kea-helper/1", follow_redirects=True)
        assert b"sudo install -o root -g root -m 0755" in r.data

    def test_install_stale_shows_the_detail(self, logged_in_client, monkeypatch):
        self._one_ssh_server(monkeypatch)
        from jen.services import kea_host

        monkeypatch.setattr(
            kea_host,
            "install_helper",
            lambda s: {
                "ok": False,
                "version": 1,
                "code": "stale",
                "detail": "the copy did not take — the host still reports helper v1, expected v2",
            },
        )
        r = logged_in_client.post("/settings/infrastructure/install-kea-helper/1", follow_redirects=True)
        assert b"did not take" in r.data

    def test_install_unknown_server(self, logged_in_client, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [])
        r = logged_in_client.post("/settings/infrastructure/install-kea-helper/9", follow_redirects=True)
        assert b"not found" in r.data.lower()

    @pytest.mark.parametrize(
        "code,detail",
        [
            ("no-signature", "no signature available for v5.66.0 (offline?) — copy the helper by hand: curl ..."),
            (
                "bad-signature",
                "kea-a refused the signature on this release's helper — copy the helper by hand: curl ...",
            ),
            (
                "no-ssh-keygen",
                "kea-a has no ssh-keygen (openssh-client) — install it there, or copy the helper by hand: curl ...",
            ),
            (
                "symlink",
                "the installed path on kea-a is a symlink, not a plain file — copy the helper directly: curl ...",
            ),
        ],
    )
    def test_install_signed_update_failure_codes_show_the_detail(self, logged_in_client, monkeypatch, code, detail):
        """v5.66.0 (Q103) — each signed-update refusal is routed the same way no-path/stale
        already were: the flash IS install_helper()'s own detail (HTML-escaped by the template,
        hence comparing against markupsafe's own escape() rather than the raw string — an
        apostrophe renders as `&#39;`)."""
        from markupsafe import escape

        self._one_ssh_server(monkeypatch)
        from jen.services import kea_host

        monkeypatch.setattr(
            kea_host, "install_helper", lambda s: {"ok": False, "version": 6, "code": code, "detail": detail}
        )
        r = logged_in_client.post("/settings/infrastructure/install-kea-helper/1", follow_redirects=True)
        assert str(escape(detail)).encode() in r.data

    def test_install_not_newer_is_a_warning_not_an_error(self, logged_in_client, monkeypatch):
        """v5.66.0 (Q103) — a benign race (the recorded version was stale), never a real failure."""
        from markupsafe import escape

        self._one_ssh_server(monkeypatch)
        from jen.services import kea_host

        detail = "kea-a already reports v6, which is not older than this release's helper — nothing to do."
        monkeypatch.setattr(
            kea_host, "install_helper", lambda s: {"ok": False, "version": 6, "code": "not-newer", "detail": detail}
        )
        r = logged_in_client.post("/settings/infrastructure/install-kea-helper/1", follow_redirects=True)
        assert str(escape(detail)).encode() in r.data
        assert b"alert-warning" in r.data


class TestTestLegacyGrantRoute:
    """v5.65.13 (Q102) — POST /settings/infrastructure/test-legacy-grant/<id>: a read-only probe,
    admin-gated (not superadmin, unlike remove-legacy-grant — nothing is changed on the host)."""

    def _one_ssh_server(self, monkeypatch):
        monkeypatch.setattr(
            extensions, "KEA_SERVERS", [{"id": 1, "name": "kea-a", "ssh_host": "1.2.3.4", "ssh_user": "kea"}]
        )

    def test_admin_is_allowed(self, client, db, monkeypatch):
        from jen.services import kea_host
        from tests.conftest import restricted_client

        self._one_ssh_server(monkeypatch)
        monkeypatch.setattr(
            kea_host,
            "legacy_grant_status",
            lambda s: {"ok": True, "rc": 0, "reason": "", "user_at_host": "kea@1.2.3.4", "summary": ""},
        )
        c, _ = restricted_client(client, db, allowed_subnets=[], role="admin", username="tlg_admin1")
        r = c.post("/settings/infrastructure/test-legacy-grant/1", follow_redirects=True)
        assert r.status_code == 200
        assert b"the legacy grant is present" in r.data

    def test_success_names_the_probed_user_at_host(self, logged_in_client, monkeypatch):
        from jen.services import kea_host

        self._one_ssh_server(monkeypatch)
        monkeypatch.setattr(
            kea_host,
            "legacy_grant_status",
            lambda s: {"ok": True, "rc": 0, "reason": "", "user_at_host": "kea@1.2.3.4", "summary": ""},
        )
        r = logged_in_client.post("/settings/infrastructure/test-legacy-grant/1", follow_redirects=True)
        assert b"the legacy grant is present" in r.data
        assert b"kea@1.2.3.4" in r.data

    def test_failure_shows_sudos_reason_and_the_summary(self, logged_in_client, monkeypatch):
        from jen.services import kea_host

        self._one_ssh_server(monkeypatch)
        monkeypatch.setattr(
            kea_host,
            "legacy_grant_status",
            lambda s: {
                "ok": False,
                "rc": 1,
                "reason": "sudo: a password is required",
                "user_at_host": "kea@1.2.3.4",
                "summary": "python3 rule(s) on this host: (root) NOPASSWD: /usr/bin/python3 "
                "— a LATER rule may override it: (root) ALL",
            },
        )
        r = logged_in_client.post("/settings/infrastructure/test-legacy-grant/1", follow_redirects=True)
        assert b"legacy grant probe failed" in r.data
        assert b"kea@1.2.3.4" in r.data
        assert b"a password is required" in r.data
        assert b"LATER rule may override it" in r.data

    def test_failure_with_no_summary_still_shows_the_reason(self, logged_in_client, monkeypatch):
        from jen.services import kea_host

        self._one_ssh_server(monkeypatch)
        monkeypatch.setattr(
            kea_host,
            "legacy_grant_status",
            lambda s: {
                "ok": False,
                "rc": -1,
                "reason": "OSError: Unable to connect to port 22",
                "user_at_host": "kea@1.2.3.4",
                "summary": "",
            },
        )
        r = logged_in_client.post("/settings/infrastructure/test-legacy-grant/1", follow_redirects=True)
        assert b"Unable to connect to port 22" in r.data

    def test_unknown_server(self, logged_in_client, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [])
        r = logged_in_client.post("/settings/infrastructure/test-legacy-grant/9", follow_redirects=True)
        assert b"not found" in r.data.lower()


class TestKeaHelperTableUpgradeHint:
    """v5.19.1 — the Settings -> Kea -> SSH helper table compares each
    host's recorded version against JEN_HELPER_WANT_VERSION, not just
    JEN_HELPER_MIN_VERSION, so a v1 host shows an upgrade hint (and the
    "Update helper" button) instead of looking fully current."""

    def test_row_below_want_shows_upgrade_available_and_the_update_button(
        self, logged_in_client, monkeypatch, db, mock_kea
    ):
        import json

        from jen.models.user import set_global_setting

        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "kea-a", "ssh_host": "1.2.3.4"}])
        set_global_setting("kea_helper_status", json.dumps({"1": {"version": 1, "checked": "2026-01-01"}}))
        r = logged_in_client.get("/settings/kea")
        assert r.status_code == 200
        assert b"upgrade available" in r.data
        assert b"Update helper" in r.data

    def test_row_at_want_but_below_shipped_offers_the_button_without_the_nag(
        self, logged_in_client, monkeypatch, db, mock_kea
    ):
        """v5.29.1 — WANT (2) drives the amber nag, SHIPPED (the file's
        version) drives whether the button is offered: a v2/v3 host is
        fine for everything except https sockets, so it gets a neutral
        "v4 available" note and the button, never "upgrade available".
        (v5.29.0 gated https on v4 while hiding the button above WANT —
        a v3 host had no way to get there from the UI.)"""
        import json

        from jen.models.user import set_global_setting
        from jen.services import kea_host

        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "kea-a", "ssh_host": "1.2.3.4"}])
        set_global_setting(
            "kea_helper_status",
            json.dumps({"1": {"version": kea_host.JEN_HELPER_WANT_VERSION, "checked": "2026-01-01"}}),
        )
        r = logged_in_client.get("/settings/kea")
        assert r.status_code == 200
        assert b"upgrade available" not in r.data
        assert f"(v{kea_host.JEN_HELPER_SHIPPED_VERSION} available)".encode() in r.data
        assert b"Update helper" in r.data
        assert b"Install helper" not in r.data

    def test_row_at_shipped_shows_neither_hint_nor_button(self, logged_in_client, monkeypatch, db, mock_kea):
        import json

        from jen.models.user import set_global_setting
        from jen.services import kea_host

        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "kea-a", "ssh_host": "1.2.3.4"}])
        set_global_setting(
            "kea_helper_status",
            json.dumps(
                {
                    "1": {
                        "version": kea_host.JEN_HELPER_SHIPPED_VERSION,
                        # v5.68.0-beta.7 (Q142): "at shipped" now means the shipped BUILD too - a host that reports none is below it
                        "build": kea_host.JEN_HELPER_SHIPPED_BUILD,
                        "checked": "2026-01-01",
                    }
                }
            ),
        )
        r = logged_in_client.get("/settings/kea")
        assert r.status_code == 200
        assert b"upgrade available" not in r.data
        assert f"(v{kea_host.JEN_HELPER_SHIPPED_VERSION} available)".encode() not in r.data
        assert b"Update helper" not in r.data
        assert b"Install helper" not in r.data

    def test_a_build_only_update_offers_the_button_and_says_which_build(
        self, logged_in_client, monkeypatch, db, mock_kea
    ):
        """v5.68.0-beta.7 (Q142) - the version is current, the build is not: the label said "build N available" and the button was missing."""
        import json

        from jen.models.user import set_global_setting
        from jen.services import kea_host

        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "kea-a", "ssh_host": "1.2.3.4"}])
        set_global_setting(
            "kea_helper_status",
            json.dumps({"1": {"version": kea_host.JEN_HELPER_SHIPPED_VERSION, "build": 7, "checked": "2026-01-01"}}),
        )
        r = logged_in_client.get("/settings/kea")
        assert r.status_code == 200
        assert f"build {kea_host.JEN_HELPER_SHIPPED_BUILD} available".encode() in r.data
        assert b"Update helper" in r.data and b"Install helper" not in r.data


class TestRemoveLegacyGrantRoute:
    """v5.49.0 (Q51) - POST /settings/infrastructure/remove-legacy-grant/<id>
    and the SSH-card button + by-hand box."""

    URL = "/settings/infrastructure/remove-legacy-grant/1"

    def _server(self, monkeypatch, user="kea"):
        monkeypatch.setattr(
            extensions, "KEA_SERVERS", [{"id": 1, "name": "kea-a", "ssh_host": "1.2.3.4", "ssh_user": user}]
        )

    def test_admin_is_refused(self, client, db):
        from tests.conftest import restricted_client

        c, _ = restricted_client(client, db, allowed_subnets=[], role="admin", username="rlg_admin1")
        assert c.post(self.URL, follow_redirects=False).status_code == 302

    def test_stale_login_is_sent_to_reauth(self, logged_in_client, monkeypatch):
        from datetime import datetime, timedelta, timezone

        self._server(monkeypatch)
        with logged_in_client.session_transaction() as sess:
            sess["auth_at"] = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
        r = logged_in_client.post(self.URL, follow_redirects=False)
        assert r.status_code == 302 and "reauth" in r.headers["Location"]

    def test_success_flashes_and_audits(self, logged_in_client, monkeypatch, db):
        from jen.services import kea_host

        self._server(monkeypatch)
        monkeypatch.setattr(kea_host, "remove_legacy_grant", lambda s: {"ok": True, "code": "removed", "detail": ""})
        r = logged_in_client.post(self.URL, follow_redirects=True)
        assert b"Legacy root grant removed on kea-a" in r.data
        with db.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS n FROM audit_log WHERE action='REMOVE_LEGACY_GRANT'")
            assert cur.fetchone()["n"] >= 1

    def test_refusal_is_shown(self, logged_in_client, monkeypatch):
        from jen.services import kea_host

        self._server(monkeypatch)
        monkeypatch.setattr(
            kea_host,
            "remove_legacy_grant",
            lambda s: {"ok": False, "code": "refused", "detail": "visudo rejected the helper file"},
        )
        r = logged_in_client.post(self.URL, follow_redirects=True)
        assert b"legacy grant not removed" in r.data and b"visudo rejected the helper file" in r.data

    def test_unknown_server(self, logged_in_client, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [])
        assert b"not found" in logged_in_client.post(self.URL, follow_redirects=True).data.lower()

    def _status(self, version, grant):
        import json

        from jen.models.user import set_global_setting

        set_global_setting(
            "kea_helper_status",
            json.dumps({"1": {"version": version, "checked": "2026-01-01", "legacy_grant": grant}}),
        )

    def test_button_only_with_the_grant_present(self, logged_in_client, monkeypatch, db, mock_kea):
        self._server(monkeypatch)
        self._status(4, True)
        assert b"Remove legacy grant" in logged_in_client.get("/settings/kea").data
        self._status(4, False)
        assert b"Remove legacy grant" not in logged_in_client.get("/settings/kea").data

    def test_no_button_without_an_installed_helper(self, logged_in_client, monkeypatch, db, mock_kea):
        self._server(monkeypatch)
        self._status(None, True)
        assert b"Remove legacy grant" not in logged_in_client.get("/settings/kea").data

    def test_by_hand_box_uses_the_servers_ssh_user(self, logged_in_client, monkeypatch, db, mock_kea):
        self._server(monkeypatch, user="dhcpops")
        self._status(4, False)
        body = logged_in_client.get("/settings/kea").data.decode()
        assert "Grant or revoke the legacy root path by hand" in body
        assert "dhcpops ALL=(root) NOPASSWD: /usr/bin/python3" in body
        assert "sudo rm -f /etc/sudoers.d/jen-kea" in body

    def test_health_names_the_button(self):
        import inspect

        from jen.services import health

        assert "Remove legacy grant" in inspect.getsource(health)


class TestKeaHelperBanner:
    def test_banner_lists_legacy_hosts_for_admin(self, logged_in_client, monkeypatch, db):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "kea-legacy", "ssh_host": "1.2.3.4"}])
        from jen.models.user import set_global_setting

        set_global_setting("kea_helper_status", "{}")  # nothing recorded -> legacy
        r = logged_in_client.get("/about")
        assert b"Kea host helper not installed" in r.data
        assert b"kea-legacy" in r.data

    def test_banner_absent_once_helper_recorded(self, logged_in_client, monkeypatch, db):
        import json

        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "kea-ok", "ssh_host": "1.2.3.4"}])
        from jen.models.user import set_global_setting

        set_global_setting("kea_helper_status", json.dumps({"1": {"version": 1, "checked": "2026-01-01"}}))
        r = logged_in_client.get("/about")
        assert b"Kea host helper not installed" not in r.data

    def test_banner_absent_for_viewer(self, client, db, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "kea-legacy", "ssh_host": "1.2.3.4"}])
        from jen.models.user import set_global_setting
        from tests.conftest import restricted_client

        set_global_setting("kea_helper_status", "{}")
        c, _ = restricted_client(client, db, allowed_subnets=[1], role="viewer")
        r = c.get("/about")
        assert b"Kea host helper not installed" not in r.data


class TestAuthorKeaPreviewMissingBinary:
    def test_preview_surfaces_missing_binary_cleanly(self, logged_in_client, monkeypatch):
        """The exact scenario from the bug report: kea-dhcp6 not
        installed must produce a clean, structured response — never a
        raw traceback string reaching the browser."""
        server = {"id": 1, "name": "theelders", "ssh_host": "1.2.3.4", "kea_conf": "/etc/kea/kea-dhcp4.conf"}
        monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
        import jen.services.kea6 as kea6_module

        fake_ssh = FakeSSHClient([('{"ok": false, "error": "missingbinary", "binary": "kea-dhcp6"}', "")])
        monkeypatch.setattr(kea6_module, "_connect_ssh", lambda s: fake_ssh)
        resp = logged_in_client.post(
            "/settings/infrastructure/author-kea/dhcp6/preview",
            data={
                "interfaces": "eth0",
                "control_socket": "/run/kea6.sock",
                "db_host": "h",
                "db_user": "u",
                "db_name": "kea",
                "subnets": "1 = V6LAN, 2001:db8::/64",
            },
        )
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["servers"][0]["missing_binary"] == "kea-dhcp6"
        assert data["servers"][0]["ok"] is False
        assert "Traceback" not in json.dumps(data)


class TestAuthorKeaConfigPostRoute:
    """The write route is a change set since v5.68.0-beta.15 (Q150): see tests/test_author_config_changeset.py for the all-or-nothing, preview-sha
    and rollback behavior. These are the route's original expectations, driven against the stateful fake hosts of tests/_author_world.py."""

    def test_requires_superadmin(self, client, db):
        from tests.conftest import restricted_client

        c, _uid = restricted_client(client, db, allowed_subnets=[], role="admin")
        resp = c.post("/settings/infrastructure/author-kea/dhcp6", data={}, follow_redirects=False)
        assert resp.status_code == 302

    def test_refuses_to_overwrite_without_explicit_flag(self, logged_in_client, monkeypatch):
        from tests._author_world import FORM, URL, World

        world = World(monkeypatch)
        world.put(1, {"Dhcp6": {"old": True}}, "sha-1")
        resp = logged_in_client.post(URL, data=dict(FORM, base_sha_1="sha-1", base_sha_2=""), follow_redirects=True)
        assert resp.status_code == 200
        assert b"already exists" in resp.data
        assert world.sha(1) == "sha-1" and world.calls("apply-config") == []

    def test_successful_write_persists_subnets_to_jen_config(self, logged_in_client, monkeypatch):
        """The actual fix: authoring a config with subnets Jen didn't
        already know about must leave them saved in Jen afterward, not
        just written into the Kea config file."""
        from tests._author_world import FORM, URL, World

        world = World(monkeypatch)  # nothing in Jen yet: SUBNET6_MAP is empty
        resp = logged_in_client.post(URL, data=dict(FORM, base_sha_1="", base_sha_2=""), follow_redirects=True)
        assert resp.status_code == 200
        (captured,) = world.subnet_writes
        assert captured[1]["name"] == "V6LAN"
        assert captured[1]["cidr"] == "2001:db8::/64"

    def test_failed_write_does_not_persist_subnets(self, logged_in_client, monkeypatch):
        from tests._author_world import FORM, URL, World

        world = World(monkeypatch)
        world.fail_apply.add(1)
        logged_in_client.post(URL, data=dict(FORM, base_sha_1="", base_sha_2=""), follow_redirects=True)
        assert world.subnet_writes == []

    def test_successful_write(self, logged_in_client, monkeypatch):
        from tests._author_world import FORM, URL, World

        world = World(monkeypatch)
        resp = logged_in_client.post(URL, data=dict(FORM, base_sha_1="", base_sha_2=""), follow_redirects=True)
        assert resp.status_code == 200
        assert b"written" in resp.data and world.has(1) and world.has(2)

    def test_config_test_failure_writes_nothing(self, logged_in_client, monkeypatch):
        from tests._author_world import FORM, URL, World

        world = World(monkeypatch)
        world.fail_test.add(1)
        resp = logged_in_client.post(URL, data=dict(FORM, base_sha_1="", base_sha_2=""), follow_redirects=True)
        assert resp.status_code == 200
        assert b"config validation failed" in resp.data and b"nothing was changed" in resp.data
        assert b"bad interface" in resp.data
        assert world.calls("apply-config") == [] and not world.has(1) and not world.has(2)


class TestBuildControlSocket:
    """v5.29.0 (Q29) — the socket entry the author-from-blank flow writes
    is now built by one shared function, also used to add a socket to an
    existing config. The authored output must be identical to what
    v5.10.2–v5.28.x emitted, key order included (it's revision-recorded
    and diffed verbatim)."""

    def test_authored_http_socket_is_exactly_the_builder_output(self):
        from jen.services.kea_authoring import build_control_socket, build_new_kea_config

        lease_db = {"host": "h", "user": "u", "password": "p", "name": "kea"}
        sock = {"scheme": "http", "address": "10.0.0.5", "port": "8004", "user": "kea-api", "password": "s3cret"}
        cfg = build_new_kea_config("dhcp4", ["eth0"], lease_db, "/run/kea/kea4.sock", {}, api_socket=sock)
        assert cfg["Dhcp4"]["control-sockets"][1] == build_control_socket(
            "http", "10.0.0.5", "8004", "kea-api", "s3cret"
        )
        assert list(cfg["Dhcp4"]["control-sockets"][1]) == [
            "socket-type",
            "socket-address",
            "socket-port",
            "authentication",
        ]

    def test_https_key_order_matches_the_pre_refactor_shape(self):
        from jen.services.kea_authoring import build_control_socket

        tls = {"trust_anchor": "/etc/kea/tls/dhcp4/ca.crt", "cert_file": "/c", "key_file": "/k", "cert_required": 1}
        entry = build_control_socket("https", "10.0.0.5", 8004, "u", "p", tls=tls)
        assert list(entry) == [
            "socket-type",
            "socket-address",
            "socket-port",
            "authentication",
            "trust-anchor",
            "cert-file",
            "key-file",
            "cert-required",
        ]
        assert entry["cert-required"] is True  # normalized to a real bool, as before
        assert entry["socket-port"] == 8004

    def test_http_never_carries_tls_keys_even_if_given(self):
        from jen.services.kea_authoring import build_control_socket

        entry = build_control_socket("http", "10.0.0.5", 8004, "u", "p", tls={"trust_anchor": "x"})
        assert "trust-anchor" not in entry and "cert-required" not in entry

    def test_default_ports_per_daemon(self):
        from jen.services.kea_authoring import DIRECT_SOCKET_DEFAULT_PORTS

        assert DIRECT_SOCKET_DEFAULT_PORTS == {"dhcp4": 8004, "dhcp6": 8006, "d2": 53001}
        assert 8000 not in DIRECT_SOCKET_DEFAULT_PORTS.values()  # the Control Agent's port, never a daemon default


class TestReferencedTlsPaths:
    """Q203 AS2 (c): the `tls_paths` a config needs checked before it is written - the three files of Jen's own that a control-socket entry names, found anywhere in the config."""

    TLS = {
        "trust_anchor": "/etc/kea/tls/dhcp4/ca.crt",
        "cert_file": "/etc/kea/tls/dhcp4/server.crt",
        "key_file": "/etc/kea/tls/dhcp4/server.key",
    }

    def test_a_config_naming_all_three_returns_them_in_a_fixed_order(self):
        from jen.services.kea_authoring import referenced_tls_paths

        cfg = {
            "Dhcp4": {
                "control-sockets": [
                    {"socket-type": "http", "socket-port": 8004},
                    {
                        "socket-type": "https",
                        "key-file": self.TLS["key_file"],
                        "cert-file": self.TLS["cert_file"],
                        "trust-anchor": self.TLS["trust_anchor"],
                    },
                ]
            }
        }
        assert referenced_tls_paths(cfg, self.TLS) == [
            (self.TLS["trust_anchor"], "file"),
            (self.TLS["cert_file"], "file"),
            (self.TLS["key_file"], "file"),
        ]

    def test_a_config_naming_none_or_another_path_returns_nothing(self):
        from jen.services.kea_authoring import referenced_tls_paths

        assert referenced_tls_paths({"Dhcp4": {"subnet4": []}}, self.TLS) == []
        other = {"Dhcp4": {"control-socket": {"cert-file": "/etc/ssl/mine.crt", "key-file": "/etc/ssl/mine.key"}}}
        assert referenced_tls_paths(other, self.TLS) == [], "a path that is not Jen's is not Jen's to check"

    def test_a_path_under_the_wrong_key_is_not_a_reference(self):
        from jen.services.kea_authoring import referenced_tls_paths

        wrong = {"Dhcp4": {"control-socket": {"trust-anchor": self.TLS["key_file"]}}}
        assert referenced_tls_paths(wrong, self.TLS) == []

    @pytest.mark.parametrize(
        "spelling",
        [
            "/etc/kea/tls/dhcp4/../dhcp4/ca.crt",
            "/etc/kea/tls/dhcp4//ca.crt",
            "/etc/kea/tls//dhcp4/./ca.crt",
            "//etc/kea/tls/dhcp4/ca.crt",  # Q204 AT8 c: POSIX keeps exactly two leading slashes in normpath; Linux resolves them to one
            "///etc/kea/tls/dhcp4/ca.crt",
        ],
    )
    def test_a_path_spelled_with_dots_or_double_slashes_is_still_a_reference(self, spelling):
        """Q203 second pass G4: the daemon resolves these to the same file, so the preflight must ask about it."""
        from jen.services.kea_authoring import referenced_tls_paths

        cfg = {"Dhcp4": {"control-socket": {"trust-anchor": spelling}}}
        assert referenced_tls_paths(cfg, self.TLS) == [(self.TLS["trust_anchor"], "file")]

    def test_a_different_file_in_a_look_alike_directory_is_not(self):
        from jen.services.kea_authoring import referenced_tls_paths

        cfg = {"Dhcp4": {"control-socket": {"trust-anchor": "/etc/kea/tls/dhcp6/ca.crt"}}}
        assert referenced_tls_paths(cfg, self.TLS) == []


class TestOneDefinitionOfAConfigsTlsPaths:
    """Q204 AT3 (M6): authoring declared Kea's trust anchor `(path, "dir")` while the setup and the restore declared the same key `"file"`; the helper checks `isdir` for `"dir"`, so an authored https config
    whose trust anchor is Jen's CA FILE was refused (`tlsmissing`) while a restore of the same text passed. ONE definition: `referenced_tls_paths(cfg, kea_tls.remote_tls_paths(service))`."""

    @staticmethod
    def _authored(monkeypatch, tls):
        from jen.routes.settings import authoring as a

        sock = {"scheme": "https", "port": 8004, "user": "u", "password": "p", "endpoint_host": "10.0.0.5", "tls": tls}
        monkeypatch.setattr(a, "_direct_control_socket", lambda service, server, form_tls: (dict(sock), None))
        monkeypatch.setattr(getattr(a, "__caps"), "is_direct", lambda: True)
        common = {
            "interfaces": ["eth0"],
            "interfaces_by_server": {},
            "control_socket_path": "/run/kea/kea4-ctrl-socket",
            "bind_addresses": {1: "10.0.0.5"},
            "tls": tls,
            "lease_db": {"host": "h", "user": "u", "name": "kea", "password": "p"},
        }
        server = {"id": 1, "name": "s1", "ssh_host": "10.0.0.5"}
        return a._author_kea_config_for("dhcp4", server, common, {1: {"name": "LAN", "cidr": "192.168.1.0/24"}})

    def test_authoring_passes_three_file_entries_for_jens_own_files(self, monkeypatch):
        from jen.services import kea_tls

        jens = kea_tls.remote_tls_paths("dhcp4")
        config, tls_paths, _warning, err = self._authored(monkeypatch, jens)
        assert err is None
        assert tls_paths == [
            (jens["trust_anchor"], "file"),
            (jens["cert_file"], "file"),
            (jens["key_file"], "file"),
        ]
        https = next(s for s in config["Dhcp4"]["control-sockets"] if s["socket-type"] == "https")
        assert https["trust-anchor"] == jens["trust_anchor"]

    def test_a_path_that_is_not_jens_is_not_passed(self, monkeypatch):
        mine = {
            "trust_anchor": "/etc/kea/tls/mine/ca.crt",
            "cert_file": "/etc/kea/tls/mine/server.crt",
            "key_file": "/etc/kea/tls/mine/server.key",
            "cert_required": True,
        }
        _config, tls_paths, _warning, err = self._authored(monkeypatch, mine)
        assert err is None and tls_paths == [], "a path that is not Jen's is not Jen's to check"

    def test_an_http_socket_passes_none(self, monkeypatch):
        from jen.routes.settings import authoring as a

        monkeypatch.setattr(
            a,
            "_direct_control_socket",
            lambda service, server, form_tls: (
                {
                    "scheme": "http",
                    "port": 8004,
                    "user": "u",
                    "password": "p",
                    "endpoint_host": "10.0.0.5",
                    "tls": None,
                },
                None,
            ),
        )
        monkeypatch.setattr(getattr(a, "__caps"), "is_direct", lambda: True)
        common = {
            "interfaces": ["eth0"],
            "interfaces_by_server": {},
            "control_socket_path": "/run/kea/s",
            "bind_addresses": {1: "10.0.0.5"},
            "tls": None,
            "lease_db": {"host": "h", "user": "u", "name": "kea", "password": "p"},
        }
        out = a._author_kea_config_for("dhcp4", {"id": 1, "name": "s1", "ssh_host": "10.0.0.5"}, common, {})
        assert out[1] == []

    def test_no_tls_paths_literal_in_jen_carries_dir(self):
        """The helper keeps its `"dir"` kind for a future caller; nothing in `jen/` passes it."""
        import ast
        import pathlib

        root = pathlib.Path(__file__).resolve().parent.parent
        offenders = []
        for path in sorted((root / "jen").rglob("*.py")):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Tuple | ast.List) and len(node.elts) == 2:
                    kind = node.elts[1]
                    if (
                        isinstance(kind, ast.Constant)
                        and kind.value == "dir"
                        and not isinstance(node.elts[0], ast.Constant)
                    ):
                        offenders.append(f"{path.name}:{node.lineno}")
        assert not offenders, offenders

    def test_the_three_call_sites_are_read_by_one_test(self):
        """The setup (a literal of three `"file"` entries), the restore and authoring (both `referenced_tls_paths`) - one definition of the kind."""
        import pathlib
        import re

        root = pathlib.Path(__file__).resolve().parent.parent
        infra = (root / "jen/routes/settings/infrastructure.py").read_text(encoding="utf-8")
        setup = re.search(
            r"tls_paths = \[\((remote\[.*?\]), \"file\"\), \((remote\[.*?\]), \"file\"\), \((remote\[.*?\]), \"file\"\)\]",
            infra,
        )
        assert setup, "the setup's literal is three file entries"
        for rel in ("jen/routes/servers.py", "jen/routes/settings/authoring.py"):
            assert "referenced_tls_paths(" in (root / rel).read_text(encoding="utf-8"), rel


class TestTheKeaPackageInstallAsksForARecentPassword:
    """Q204 AT6 (the review's item 1): `install_kea_binary` runs `apt` with sudo on every SSH host; it was a superadmin's with no recent-password gate (pinned in KNOWN_OPEN). It is called by `jenFetch`, so
    a stale confirmation answers 401 JSON carrying `reauth`, never a redirect the fetch would follow into an HTML page."""

    @staticmethod
    def _stub(monkeypatch):
        from jen.services import kea_host

        calls = []
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "theelders", "ssh_host": "1.2.3.4"}])
        monkeypatch.setattr(
            kea_host,
            "install_package",
            lambda server, service: (
                calls.append((server["name"], service)) or {"ok": True, "state": "installed", "output": "done"}
            ),
        )
        return calls

    @staticmethod
    def _stale(client):
        from datetime import datetime, timedelta, timezone

        with client.session_transaction() as sess:
            sess["auth_at"] = (datetime.now(timezone.utc) - timedelta(minutes=30)).isoformat()

    def test_an_admin_is_refused_and_nothing_is_installed(self, client, db, monkeypatch):
        from tests.conftest import restricted_client

        calls = self._stub(monkeypatch)
        c, _uid = restricted_client(client, db, allowed_subnets=None, role="admin", username="q204_install_admin")
        r = c.post("/settings/infrastructure/install-kea-binary/dhcp4", follow_redirects=False)
        assert r.status_code in (302, 403)
        assert calls == []

    def test_a_stale_superadmin_gets_401_json_with_reauth_and_nothing_is_installed(self, logged_in_client, monkeypatch):
        calls = self._stub(monkeypatch)
        self._stale(logged_in_client)
        r = logged_in_client.post(
            "/settings/infrastructure/install-kea-binary/dhcp4", headers={"Referer": "http://localhost/settings/kea"}
        )
        assert r.status_code == 401
        data = r.get_json()
        assert data["ok"] is False and "password" in data["error"].lower()
        assert data["reauth"].endswith("/auth/reauth")
        assert calls == []
        with logged_in_client.session_transaction() as sess:
            assert sess.get("reauth_next") == "/settings/kea"

    def test_a_recent_confirmation_installs_and_the_answer_shape_is_unchanged(self, logged_in_client, monkeypatch):
        calls = self._stub(monkeypatch)
        r = logged_in_client.post("/settings/infrastructure/install-kea-binary/dhcp4")
        assert r.status_code == 200
        data = r.get_json()
        # (Q291) each row says what happened on that host: the state `kea_host.install_package` answered
        assert data == {
            "ok": True,
            "servers": [{"name": "theelders", "ok": True, "state": "installed", "output": "done"}],
        }
        assert calls == [("theelders", "dhcp4")]

    def test_a_partial_failure_is_reported_as_before(self, logged_in_client, monkeypatch):
        from jen.services import kea_host

        monkeypatch.setattr(
            extensions,
            "KEA_SERVERS",
            [{"id": 1, "name": "a", "ssh_host": "1.1.1.1"}, {"id": 2, "name": "b", "ssh_host": "2.2.2.2"}],
        )
        # (Q291) the stand-in answers as `kea_host.install_package` does: with the state. An answer that names none is never read as an install.
        monkeypatch.setattr(
            kea_host,
            "install_package",
            lambda server, service: {
                "ok": server["name"] == "a",
                "state": "installed" if server["name"] == "a" else "failed",
                "output": server["name"],
            },
        )
        data = logged_in_client.post("/settings/infrastructure/install-kea-binary/dhcp6").get_json()
        assert data["ok"] is False and [s["ok"] for s in data["servers"]] == [True, False]
        assert [s["state"] for s in data["servers"]] == ["installed", "failed"]

    def test_jenfetch_follows_a_401_reauth_once_and_in_one_place(self):
        """A source row: `base.html`'s `jenFetch` navigates to the `reauth` URL of a 401 JSON, once (a flag), and nowhere else in `templates/` does."""
        import pathlib

        root = pathlib.Path(__file__).resolve().parent.parent
        base = (root / "templates/base.html").read_text(encoding="utf-8")
        assert base.count("d.reauth") >= 1 and base.count("window.location.assign(d.reauth)") == 1
        assert "reauthing" in base
        others = [
            p.name
            for p in (root / "templates").glob("*.html")
            if p.name != "base.html" and "window.location.assign(d.reauth)" in p.read_text(encoding="utf-8")
        ]
        assert not others, others


class TestAnApiServerIsNamedNotAuthored:
    """Q216 (the second pass's P3b): Author Kea Config writes Jen's whole FILE and the API carries none of the file's layout, so a server whose transport is `api` is named as not a target - on the page, in the
    preview, and by the POST before anything is built or sent."""

    SENTENCE = "switch it to File over SSH under Settings"  # (the apostrophe in "Kea's API" is escaped on a page)
    FORM = {
        "interfaces": "eth0",
        "control_socket": "/run/kea6.sock",
        "db_host": "h",
        "db_user": "u",
        "db_name": "kea",
        "subnets": "1 = LAN, 192.168.1.0/24",
    }

    def _api_server(self, monkeypatch):
        server = {
            "id": 1,
            "name": "s1",
            "ssh_host": "1.2.3.4",
            "kea_conf": "/etc/kea/kea-dhcp4.conf",
            "config_transport": "api",
        }
        monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
        monkeypatch.setattr(extensions, "SUBNET_MAP", {1: {"name": "LAN", "cidr": "192.168.1.0/24"}})
        return server

    def test_dhcp6_authoring_is_the_files_whatever_dhcp4s_transport_is(self, monkeypatch):
        """Second pass, row 3: dhcp6 and D2 stay on the file path, so a server whose dhcp4 transport is `api` is still a target for them."""
        from jen.routes.settings import authoring

        self._api_server(monkeypatch)
        assert authoring._authoring_api_servers("dhcp4") and authoring._authoring_api_servers("dhcp6") == []

    def test_the_page_says_so(self, logged_in_client, monkeypatch):
        import jen.services.kea6 as kea6_module

        self._api_server(monkeypatch)
        monkeypatch.setattr(kea6_module, "_connect_ssh", lambda s: FakeSSHClient([("", "")] * 6))
        body = logged_in_client.get("/settings/infrastructure/author-kea/dhcp4").get_data(as_text=True)
        assert "data-author-api-server" in body and self.SENTENCE in body

    def test_the_preview_names_it_and_never_checks_it(self, logged_in_client, monkeypatch):
        import jen.services.kea6 as kea6_module

        self._api_server(monkeypatch)
        fake_ssh = FakeSSHClient([])
        monkeypatch.setattr(kea6_module, "_connect_ssh", lambda s: fake_ssh)
        data = logged_in_client.post("/settings/infrastructure/author-kea/dhcp4/preview", data=self.FORM).get_json()
        assert data["servers"][0]["ok"] is False and self.SENTENCE in data["servers"][0]["message"]
        assert data["all_passed"] is False and fake_ssh.calls == []

    def test_the_post_refuses_before_a_helper_is_asked_or_anything_is_sent(self, logged_in_client, monkeypatch):
        import jen.services.kea6 as kea6_module
        from jen.services import kea_changeset, kea_host

        self._api_server(monkeypatch)
        monkeypatch.setattr(kea6_module, "_connect_ssh", lambda s: FakeSSHClient([("", "")] * 6))
        sent = []
        monkeypatch.setattr(
            kea_host, "helper_build", lambda server: sent.append("helper") or {"code": "ok", "build": 99}
        )
        monkeypatch.setattr(kea_changeset, "apply_change", lambda *a, **k: sent.append("apply_change"))
        monkeypatch.setattr("jen.services.kea.kea_command", lambda *a, **k: sent.append("kea_command") or {"result": 0})
        resp = logged_in_client.post("/settings/infrastructure/author-kea/dhcp4", data=self.FORM, follow_redirects=True)
        text = resp.get_data(as_text=True)
        assert self.SENTENCE in text and "Nothing was written" in text and sent == []

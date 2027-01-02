"""
tests/test_q291_s_clear_credentials.py
──────────────────────────────────────
Q291 lane S - Kea 3.2 refuses a control-socket password or user name, a TSIG secret written in its configuration and an http socket without authentication; Kea 3.0
runs them. What Jen reads for that (`kea_readiness.scan_refused_credentials`), what it says of it on Health, in the readiness summary, on the forms that write them and after
Kea's refusal.

The documents of `tests/vectors/q291_clear_credentials.json` are what the real daemons answered: `config-get` of kea-dhcp4, kea-dhcp6 and kea-dhcp-ddns 3.0.5, 3.2.1 and
3.3.4 (their control sockets and TSIG keys only, every value replaced), and Kea's own sentence where one refused. The daemons themselves are asked again, with Jen's own
output, by tests/kea_compat/test_q291_clear_credentials.py.
"""

import json
import os
import pathlib
import re
import shutil
import subprocess

import pytest

from jen import extensions
from jen.services import health, kea_credentials
from jen.services import kea_readiness as kr

ROOT = pathlib.Path(__file__).resolve().parent.parent
VECTORS = json.loads((ROOT / "tests" / "vectors" / "q291_clear_credentials.json").read_text(encoding="utf-8"))
PW, SECRET, WHO = "clear-pw-291", "c2VjcmV0LTI5MQ==", "user-291"


def _http(**auth):
    return {"socket-type": "http", "socket-address": "10.0.0.5", "socket-port": 8004, **auth}


CLEAR = {"control-sockets": [_http(authentication={"type": "basic", "clients": [{"user": WHO, "password": PW}]})]}
FILES = {
    "control-sockets": [
        _http(authentication={"type": "basic", "clients": [{"user-file": "a.user", "password-file": "a.password"}]})
    ]
}
CLEAR_D2 = {**FILES, "tsig-keys": [{"name": "k", "algorithm": "hmac-sha256", "secret": SECRET}]}


class TestTheReadingAgainstRealAnswers:
    @pytest.mark.parametrize("row", VECTORS["accepted"], ids=lambda r: f"{r['kea']}-{r['service']}-{r['form']}")
    def test_what_a_running_daemon_reports_reads_as_the_form_it_was_given(self, row):
        """`refused` is what Kea 3.2.1 itself did with the same document, never this module's opinion."""
        found = kr.scan_refused_credentials(row["service"], row["section"])
        assert bool(found) is row["refused_by_32"], found

    @pytest.mark.parametrize("row", VECTORS["refused"], ids=lambda r: f"{r['kea']}-{r['service']}-{r['form']}")
    def test_every_refusal_kea_answers_is_recognized_and_gets_the_way_out(self, row):
        assert kr.refuses_clear_credentials(tuple(int(n) for n in row["kea"].split("."))) is True
        said = kr.with_way_out(row["text"])
        assert row["text"].rstrip(".") in said and kr.CREDENTIAL_WAY_OUT in said
        assert kr.with_way_out(said) == said

    def test_the_vectors_hold_every_form_on_every_version(self):
        forms = {(r["kea"], r["service"], r["form"]) for r in VECTORS["accepted"] + VECTORS["refused"]}
        for kea in ("3.0.5", "3.2.1", "3.3.4"):
            for service in ("dhcp4", "dhcp6", "d2"):
                for form in (
                    "password",
                    "user",
                    "files",
                    "one-file",
                    "no-auth",
                    "https",
                    "https-files",
                    "https-no-auth",
                ):
                    assert (kea, service, form) in forms, (kea, service, form)
            assert {(kea, "d2", "secret"), (kea, "d2", "secret-file")} <= forms

    def test_the_text_of_an_ordinary_refusal_is_left_alone(self):
        for text in ("subnet 10.0.0.0/24 is not valid", "", None):
            assert kr.with_way_out(text) == (text or "")


class TestTheReading:
    def test_each_phrase_names_the_place_and_no_value(self):
        assert kr.scan_refused_credentials("dhcp4", CLEAR) == [
            "a user name and a password in clear text in its http control socket"
        ]
        assert kr.scan_refused_credentials("d2", CLEAR_D2) == ["a TSIG secret in clear text"]
        assert kr.scan_refused_credentials("dhcp6", {"control-sockets": [_http()]}) == [
            "an http control socket without authentication"
        ]
        assert kr.scan_refused_credentials("dhcp4", FILES) == []

    def test_an_empty_password_is_one_kea_refuses_too(self):
        doc = {"control-sockets": [_http(authentication={"clients": [{"user-file": "a", "password": ""}]})]}
        assert kr.scan_refused_credentials("dhcp4", doc) == ["a password in clear text in its http control socket"]

    def test_the_older_single_socket_and_every_client_are_read(self):
        doc = {
            "control-socket": _http(
                authentication={"clients": [{"password-file": "a"}, {"user": WHO, "password-file": "b"}]}
            )
        }
        assert kr.scan_refused_credentials("dhcp4", doc) == ["a user name in clear text in its http control socket"]

    def test_the_socket_for_the_command_line_is_not_judged(self):
        doc = {"control-sockets": [{"socket-type": "unix", "socket-name": "/run/kea/s"}]}
        assert kr.scan_refused_credentials("dhcp4", doc) == []

    @pytest.mark.parametrize(
        "doc", [None, [], {"control-sockets": "x"}, {"control-sockets": [None, 3]}, {"tsig-keys": 4}]
    )
    def test_a_document_of_no_known_shape_holds_nothing(self, doc):
        if doc == {"tsig-keys": 4}:
            doc = {"tsig-keys": {"a": 1}}
        assert kr.scan_refused_credentials("d2", doc) == []

    def test_the_first_version_that_refuses(self):
        assert [kr.refuses_clear_credentials(v) for v in ((3, 0, 5), (3, 1, 0), (3, 2, 1), None)] == [
            False,
            True,
            True,
            None,
        ]


SERVER = {"id": 1, "name": "kea-a", "api_url": "http://a:8004", "ssh_host": "10.0.0.5", "kea_conf": ""}


@pytest.fixture
def one(monkeypatch):
    """One direct-mode server; a stand-in Kea and a stand-in Kea host that say what the test put in `world`, and record who was asked. Nothing is remembered at the start."""
    kea_credentials.forget()
    world = {"daemon": {}, "file": {}, "asked": [], "read": []}
    monkeypatch.setattr(extensions, "KEA_SERVERS", [dict(SERVER)])
    monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
    monkeypatch.setattr(extensions, "D2_API_URL", "http://a:53001")
    monkeypatch.setattr("jen.services.kea6.is_ipv6_enabled", lambda: world.get("ipv6", False))

    def command(cmd, service="dhcp4", server=None, **kw):
        world["asked"].append((cmd, service))
        section = world["daemon"].get(service)
        if section is None:
            return {"result": 1, "text": "no answer"}
        return {"result": 0, "arguments": {kr.CREDENTIAL_SECTIONS[service]: section}}

    def read(server, path):
        service = {"kea-dhcp4.conf": "dhcp4", "kea-dhcp6.conf": "dhcp6", "kea-dhcp-ddns.conf": "d2"}[
            path.rsplit("/", 1)[1]
        ]
        world["read"].append(service)
        held = world["file"].get(service, "missing")
        return (None, held) if isinstance(held, str) else ({kr.CREDENTIAL_SECTIONS[service]: held}, "")

    monkeypatch.setattr("jen.services.kea.kea_command", command)
    monkeypatch.setattr("jen.services.kea_host.read_conf_file", read)
    return world


def _ctx(version="3.0.5", up=True, **over):
    status = {"server": {"id": 1, "name": "kea-a"}, "up": up, "ha_state": None, "version": version if up else None}
    return {
        "server_status": [status],
        "active_server": None,
        "dhcp4_config": None,
        "subnet_filter": lambda _s: True,
        **over,
    }


def _check(**kw):
    return health._kea32_clear_credentials(_ctx(**kw))


class TestTheHealthRow:
    def test_a_clear_credential_fails_and_says_what_kea_32_does(self, one):
        one["daemon"] = {"dhcp4": CLEAR, "d2": CLEAR_D2}
        c = _check()
        assert c.status == "fail"
        assert "kea-a: kea-dhcp4 has a user name and a password in clear text" in c.detail
        assert "kea-dhcp-ddns has a TSIG secret" in c.detail
        assert "Kea 3.2 does not start on this" in c.detail and "already" not in c.detail
        assert c.link == kr.CREDENTIAL_GUIDE_URL
        assert not any(secret in c.detail for secret in (PW, SECRET, WHO))

    def test_on_a_kea_that_refuses_them_already_it_explains_the_refused_changes(self, one):
        one["daemon"] = {"dhcp4": CLEAR, "d2": FILES}
        c = _check(version="3.2.1")
        assert c.status == "fail" and "kea-a (3.2.1) is on such a Kea already" in c.detail and "-X" in c.detail

    def test_credentials_in_files_are_ok(self, one):
        one["daemon"] = {"dhcp4": FILES, "d2": {**FILES, "tsig-keys": [{"name": "k", "secret-file": "/etc/kea/k"}]}}
        assert _check().status == "ok"

    def test_a_daemon_that_gave_nothing_is_not_checked_and_never_ok(self, one):
        one["daemon"] = {"dhcp4": FILES}
        c = _check()
        assert c.status == "warn" and "Not checked: kea-dhcp-ddns on kea-a" in c.detail and "kea-dhcp4" not in c.detail

    def test_a_finding_and_an_unread_daemon_are_both_said(self, one):
        one["daemon"] = {"dhcp4": CLEAR}
        c = _check()
        assert c.status == "fail" and "Not checked: kea-dhcp-ddns" in c.detail

    def test_a_server_that_is_down_is_not_asked_on_a_render(self, one):
        c = _check(up=False)
        assert c.status == "warn" and ("config-get", "dhcp4") not in one["asked"]

    def test_ipv6_is_read_where_it_is_on(self, one):
        one["daemon"] = {"dhcp4": FILES, "d2": FILES, "dhcp6": CLEAR}
        assert _check().status == "ok"
        kea_credentials.forget()
        one["ipv6"] = True
        assert "kea-dhcp6 has a user name" in _check().detail

    def test_the_dashboard_does_not_wait_for_a_kea_dhcp6_nobody_heard(self, one):
        one["ipv6"] = True
        one["daemon"] = {"dhcp4": FILES, "d2": FILES, "dhcp6": CLEAR}
        assert _check(probe_kea6=False).status == "warn"
        assert ("config-get", "dhcp6") not in one["asked"]

    def test_the_configuration_the_page_already_has_is_not_asked_for_again(self, one):
        one["daemon"] = {"d2": FILES}
        assert _check(active_server=SERVER, dhcp4_config=CLEAR).status == "fail"
        assert ("config-get", "dhcp4") not in one["asked"]

    def test_a_fresh_page_section_replaces_an_older_answer(self, one):
        one["daemon"] = {"dhcp4": CLEAR, "d2": FILES}
        assert _check().status == "fail"
        assert _check(active_server=SERVER, dhcp4_config=FILES).status == "ok"

    def test_a_server_with_no_kea_dhcp_ddns_known_to_jen_is_not_warned_about_it(self, one, monkeypatch):
        monkeypatch.setattr(extensions, "D2_API_URL", "")
        one["daemon"] = {"dhcp4": FILES}
        assert _check().status == "ok"

    def test_no_server_and_the_light_run_skip(self, one, monkeypatch):
        assert _check(light=True).status == "skip" and not one["asked"]
        monkeypatch.setattr(extensions, "KEA_SERVERS", [])
        assert _check().status == "skip"


class TestTheFileOverSsh:
    def test_a_render_opens_no_ssh(self, one):
        one["daemon"] = {"dhcp4": FILES, "d2": FILES}
        _check()
        assert one["read"] == []

    def test_refresh_reads_a_file_the_daemon_did_not_report(self, one):
        """The file is what Kea starts on: a daemon that still runs an older configuration is no all-clear."""
        one["daemon"] = {"dhcp4": FILES, "d2": FILES}
        one["file"] = {"dhcp4": CLEAR, "d2": FILES}
        assert _check(read_files=True).status == "fail"
        assert _check().status == "fail"  # and it is remembered for the renders after it
        assert one["read"] == ["dhcp4", "d2"]

    def test_a_kea_that_is_down_is_judged_by_its_file(self, one, monkeypatch):
        monkeypatch.setattr(extensions, "D2_API_URL", "")
        one["file"] = {"dhcp4": CLEAR, "d2": "missing"}
        c = _check(up=False, read_files=True)
        assert c.status == "fail" and "Not checked" not in c.detail
        assert "No configuration file on the host: kea-dhcp-ddns on kea-a." in c.detail

    def test_a_kea_dhcp4_with_no_file_at_its_place_was_not_read(self, one, monkeypatch):
        """kea-dhcp4 runs somewhere: a wrong path in Jen is no all-clear."""
        monkeypatch.setattr(extensions, "D2_API_URL", "")
        c = _check(up=False, read_files=True)
        assert c.status == "warn" and "Not checked: kea-dhcp4 on kea-a" in c.detail

    def test_a_file_that_could_not_be_read_is_not_checked(self, one):
        one["file"] = {"dhcp4": "ssh", "d2": "ssh"}
        assert _check(up=False, read_files=True).status == "warn"

    def test_a_host_without_the_helper_is_asked_once(self, one):
        one["file"] = {"dhcp4": "no-helper", "d2": "no-helper"}
        _check(up=False, read_files=True)
        assert one["read"] == ["dhcp4"]

    def test_what_is_remembered_ends(self, one, monkeypatch):
        now = [1000.0]
        monkeypatch.setattr(kea_credentials, "_clock", lambda: now[0])
        one["daemon"] = {"dhcp4": FILES, "d2": FILES}
        one["file"] = {"dhcp4": CLEAR, "d2": FILES}
        _check(read_files=True)
        asked = len(one["asked"])
        now[0] += 120  # what the guide says: two minutes
        _check()
        assert len(one["asked"]) == asked
        now[0] += 1
        _check()
        assert len(one["asked"]) > asked
        now[0] = 1000.0 + 900  # and fifteen
        assert _check().status == "fail"
        now[0] += 1
        assert _check().status == "ok"

    def test_a_record_pointed_at_another_kea_is_another_server(self, one, monkeypatch):
        one["daemon"] = {"dhcp4": CLEAR, "d2": FILES}
        assert _check().status == "fail"
        one["daemon"] = {"dhcp4": FILES, "d2": FILES}
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{**SERVER, "api_url": "http://b:8004"}])
        assert _check().status == "ok"

    def test_a_write_or_a_restart_by_jen_forgets_that_daemon(self, one, monkeypatch):
        from jen.services import kea_host

        one["daemon"] = {"dhcp4": CLEAR, "d2": CLEAR_D2}
        monkeypatch.setattr("jen.services.config_revisions.record", lambda *a, **k: None)
        monkeypatch.setattr(kea_host, "_service_action", lambda *a: {"ok": False, "code": "error"})
        for act in (
            lambda: kea_host._record_revision_after_apply(SERVER, "dhcp4", {}, "", "x", "test"),
            lambda: kea_host.service_action(SERVER, "dhcp4", "restart"),
        ):
            _check()
            act()
            assert {key[1] for key in kea_credentials._daemon_cache} == {"d2"}
        _check()
        kea_host.service_action(SERVER, "dhcp4", "status")  # a question changes nothing
        assert {key[1] for key in kea_credentials._daemon_cache} == {"dhcp4", "d2"}


ADDRESS = "http://a:53001"
NOT_LOOKED, NO_FILE = (
    "Not looked at: kea-dhcp-ddns on kea-a",
    "No configuration file on the host: kea-dhcp-ddns on kea-a",
)
NOT_READ, READ = "Not checked: kea-dhcp-ddns on kea-a", "refuses: kea-dhcp4 on kea-a, kea-dhcp-ddns on kea-a."
D2_ROWS = [
    # Jen's address for it, its own answer, its file, Refresh -> status, `unread`, what the row says of it
    ("", None, "missing", False, "ok", False, NOT_LOOKED),
    ("", None, CLEAR_D2, False, "ok", False, NOT_LOOKED),
    ("", None, "missing", True, "ok", False, NO_FILE),
    ("", None, FILES, True, "ok", False, READ),
    ("", None, CLEAR_D2, True, "fail", False, "kea-dhcp-ddns has a TSIG secret"),
    ("", None, "unreadable", True, "warn", True, f"{NOT_READ}. The file is on the Kea host"),
    ("", None, "not-allowed", True, "warn", True, NOT_READ),
    ("", None, "no-helper", True, "warn", True, NOT_READ),
    (ADDRESS, FILES, "missing", False, "ok", False, READ),
    (ADDRESS, FILES, "unreadable", True, "ok", False, READ),
    (ADDRESS, CLEAR_D2, FILES, True, "fail", False, "kea-dhcp-ddns has a TSIG secret"),
    (ADDRESS, None, "missing", False, "warn", True, NOT_READ),
    (ADDRESS, None, "missing", True, "warn", True, NOT_READ),
    (ADDRESS, None, "unreadable", True, "warn", True, NOT_READ),
]


class TestC2G5AKeaDhcpDdnsNobodyRead:
    """C2-G5: the row was ok, and said that no TSIG secret is written, of a kea-dhcp-ddns Jen had not read. The same cases on real Kea: pass/q291/S2."""

    @pytest.mark.parametrize("address,answer,file,refresh,status,unread,says", D2_ROWS)
    def test_the_row_says_ok_only_of_what_was_read(
        self, one, monkeypatch, address, answer, file, refresh, status, unread, says
    ):
        monkeypatch.setattr(extensions, "D2_API_URL", address)
        one["daemon"] = {"dhcp4": FILES, "d2": answer}
        one["file"] = {"dhcp4": FILES, "d2": file}
        c = _check(read_files=refresh)
        assert (c.status, kr.summarize([c])["unread"]) == (status, unread), c.detail
        assert says in c.detail
        if says != READ:
            assert READ not in c.detail
        assert SECRET not in c.detail and (bool(one["read"]) == refresh)

    def test_updates_that_kea_sends_make_it_a_daemon_jen_knows_of(self, one, monkeypatch):
        """No address in Jen, and kea-dhcp4 sends updates: not read is "Not checked"; a host with no such file is said to have none."""
        monkeypatch.setattr(extensions, "D2_API_URL", "")
        on = {**FILES, "dhcp-ddns": {"enable-updates": True}}
        one["file"] = {"dhcp4": FILES, "d2": "missing"}
        c = _check(active_server=SERVER, dhcp4_config=on)
        assert c.status == "warn" and NOT_READ in c.detail
        c = _check(active_server=SERVER, dhcp4_config=on, read_files=True)
        assert c.status == "ok" and NO_FILE in c.detail

    def test_a_host_that_gave_no_answer_gave_none_for_kea_dhcp_ddns_either(self, one, monkeypatch):
        """The host is asked once, and what it did not say of the first file it did not say of the last."""
        monkeypatch.setattr(extensions, "D2_API_URL", "")
        one["daemon"] = {"dhcp4": FILES}
        one["file"] = {"dhcp4": "no-helper", "d2": CLEAR_D2}
        c = _check(read_files=True)
        assert one["read"] == ["dhcp4"] and c.status == "warn" and NOT_READ in c.detail


AGAIN = "remove the direct socket and set it up again"


@pytest.fixture
def heard(monkeypatch):
    """What the alert loop last heard of each server's version."""
    said = {}
    monkeypatch.setattr("jen.services.kea.cached_kea_health", lambda s=None: {"version": said.get((s or {}).get("id"))})
    return said


class TestC2G6TheSocketThatCannotBePutBack:
    """C2-G6: on Kea 3.2 and later the form cannot put back a socket that Remove took out, so no sentence sends anybody there. (Real rows: pass/q291/S2.)"""

    @pytest.mark.parametrize("version,by_hand", [("3.0.5", False), (None, False), ("3.1.0", True), ("3.2.1", True)])
    def test_the_one_sentence_by_what_jen_knows_of_the_version(self, heard, version, by_hand):
        heard[1] = version
        said = kea_credentials.socket_again({"id": 1}, "kea-dhcp4", " to issue a matching one")
        if by_hand:
            assert said == kr.SOCKET_BY_HAND and "do not remove it" in said and kr.SOCKET_GUIDE_TITLE in said
        else:
            assert said == "remove the kea-dhcp4 direct socket and set it up again to issue a matching one"

    def test_servers_that_differ_get_both(self, heard):
        heard.update({1: "3.0.5", 2: "3.2.1"})
        assert kea_credentials.socket_again([{"id": 1}, {"id": 2}]) == f"{AGAIN} {kr.SOCKET_ON_32}"
        assert kea_credentials.socket_again([{"id": 1}]) == AGAIN
        assert kea_credentials.socket_again([{"id": 2}, {"id": 2}]) == kr.SOCKET_BY_HAND
        assert kea_credentials.socket_again(None) == AGAIN and kea_credentials.socket_again([]) == AGAIN

    def test_a_damaged_ca_still_comes_first(self, heard, monkeypatch):
        from jen.routes.settings import infrastructure
        from jen.services import kea_tls

        heard[1] = "3.2.1"
        monkeypatch.setattr(kea_tls, "ca_state", lambda: ("damaged", "x"))
        assert kea_tls.DAMAGED_CA_ADVICE in infrastructure._reissue_action({"id": 1})
        monkeypatch.setattr(kea_tls, "ca_state", lambda: ("ok", ""))
        assert infrastructure._reissue_action({"id": 1}) == kr.SOCKET_BY_HAND

    def test_no_sentence_of_jen_names_the_way_on_its_own(self):
        """Whole tree: the words stand in the one function, or beside the word on Kea 3.2. Comments and docstrings are not sentences."""
        import ast

        words = re.compile(r"(direct )?socket (and set it )?up again|socket and set it up again", re.I)
        found = []
        for path in sorted((ROOT / "jen").rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            docs = {
                id(n.body[0].value)
                for n in ast.walk(tree)
                if isinstance(n, ast.Module | ast.ClassDef | ast.FunctionDef)
                and n.body
                and isinstance(n.body[0], ast.Expr)
            }
            inner = {id(v) for n in ast.walk(tree) if isinstance(n, ast.JoinedStr) for v in n.values}
            for n in ast.walk(tree):
                if id(n) in docs or id(n) in inner:
                    continue
                if isinstance(n, ast.JoinedStr):
                    text = ast.unparse(n)
                elif isinstance(n, ast.Constant) and isinstance(n.value, str):
                    text = n.value
                else:
                    continue
                if words.search(text) and "SOCKET_ON_32" not in text and "On Kea 3.2 and later do not" not in text:
                    found.append((path.name, text[:60]))
        # the function itself; and two notes of a change that did not finish, which only a form that Kea took can leave behind
        assert [f[0] for f in found] == ["infrastructure.py", "infrastructure.py", "kea_credentials.py"], found
        assert all("STATE" in t for name, t in found if name == "infrastructure.py"), found

    def test_the_rotations_refusal_has_one_remedy_by_hand_too(self, heard, monkeypatch):
        from jen.services import kea_tls

        heard[1] = "3.2.1"
        why = kea_tls._again({"id": 1}, " on it")
        assert why == kr.SOCKET_BY_HAND
        source = (ROOT / "jen" / "services" / "kea_tls.py").read_text(encoding="utf-8")
        assert "if _again(server)\n" in source.replace("  ", "")

    @pytest.mark.parametrize(
        "version,says,not_says",
        [
            ((3, 2, 1), "the form above cannot add this socket back", "clear text. A socket"),
            ((3, 0, 5), "with the user name and password in clear text", "cannot add this socket back"),
            (None, "On Kea 3.2 or later the form above cannot add this socket back", "there is no Control Agent"),
        ],
    )
    def test_the_question_before_remove(self, version, says, not_says):
        import html

        import jinja2

        text = (ROOT / "templates" / "settings_kea.html").read_text(encoding="utf-8")
        macro = text[text.index("{% macro not_undone") : text.index("{% macro direct_socket_setup")]
        env = jinja2.Environment(undefined=jinja2.StrictUndefined, autoescape=True)
        infra = {"refuses_clear_credentials": {1: kr.refuses_clear_credentials(version)}}
        said = html.unescape(env.from_string(macro.rstrip() + '{{ not_undone(1, "kea-dhcp6") }}').render(infra=infra))
        assert says in said and not_says not in said and '"' not in said and "\n" not in said
        form = text[text.index("/remove") : text.index("Switch back to the Control Agent")]
        assert "{% if not infra.refuses_clear_credentials.get(server_id) %}Jen returns to Control Agent mode" in form
        assert form.count("not_undone(server_id, daemon)") == 2 and "socket_guide_url" in form

    def test_the_forms_refusal_of_a_user_in_a_file_names_the_way_for_everything_else(self):
        source = (ROOT / "jen" / "routes" / "settings" / "infrastructure.py").read_text(encoding="utf-8")
        said = source[source.index('"userfile": f"') : source.index("def _planned(entry)")]
        assert "SOCKET_GUIDE_TITLE" in said and "port, its address or its https" in said and "no way to do that" in said

    def test_a_missing_client_pair_has_a_way_out_over_a_socket_made_by_hand(self):
        """The form refuses a socket with a user file before it issues anything; Rotate issues the pair (3.2.1, pass/q291/S2)."""
        row = (ROOT / "jen" / "services" / "health.py").read_text(encoding="utf-8")
        said = row[row.index("Jen's client certificate is {'missing'") :][:600]
        assert (
            said.index("Rotate the Kea CA") < said.index("set up an https socket again") < said.index("it cannot for")
        )
        source = (ROOT / "jen" / "routes" / "settings" / "infrastructure.py").read_text(encoding="utf-8")
        assert "restore the client pair from a backup instead" in source

    def test_the_transport_row_names_the_servers_the_form_cannot_serve(self, one):
        c = health._kea32_control_transport(_ctx(version="3.2.1"))
        assert "On kea-a (Kea 3.2 or later) the form cannot add one" in c.fix_hint
        assert "cannot add one" not in health._kea32_control_transport(_ctx(version="3.0.5")).fix_hint


class TestTheWayOutReachesEveryRoute:
    REFUSAL = "Error encountered: use of clear text 'password' is NOT SECURE (<string>:1:2)"

    def test_over_ssh(self):
        from jen.services import kea_host

        for reply in (
            kea_host._from_helper_test({"ok": False, "error": "testerror", "detail": self.REFUSAL}, "ok"),
            kea_host._parse_legacy_script_out(f"testerror:{self.REFUSAL}", "", "legacy"),
        ):
            assert reply["code"] == "testerror"
            assert self.REFUSAL in reply["detail"] and kr.CREDENTIAL_WAY_OUT in reply["detail"]

    def test_over_the_api(self, monkeypatch):
        from jen.services import kea_api_config

        monkeypatch.setattr("jen.services.kea.kea_command", lambda *a, **k: {"result": 1, "text": self.REFUSAL})
        said = kea_api_config.test(SERVER, "dhcp4", {"Dhcp4": {}})
        assert said["code"] == "testerror" and kr.CREDENTIAL_WAY_OUT in said["detail"]


class TestThePages:
    def test_health_and_the_api_show_one_state(self, logged_in_client, db, mock_kea, one, monkeypatch):
        one["daemon"] = {"dhcp4": CLEAR, "d2": FILES}
        monkeypatch.setattr("jen.services.kea.get_all_server_status", lambda: _ctx()["server_status"])
        body = logged_in_client.get("/health-center/data?partial=1").get_data(as_text=True)
        at = body.index('data-check="kea32_clear_credentials"')
        assert "Kea 3.2 does not start on this" in body[at:]
        assert kr.CREDENTIAL_GUIDE_URL in body[at:]
        assert PW not in body and one["read"] == []
        summary = kr.summarize(health.readiness_checks())
        assert summary["ready"] is False and summary["unread"] is False

    def test_a_partial_reading_is_unread_in_the_summary_every_place_shows(self, one):
        """A finding in one daemon beside one that was not read: not ready either way; clean but partly unread: `unread`."""
        one["daemon"] = {"dhcp4": FILES}
        summary = kr.summarize([_check()])
        assert summary == {"ready": False, "actions": 1, "checked": 1, "unread": True}

    def test_refresh_reads_the_files_and_a_viewer_s_does_not(self, logged_in_client, mock_kea, one):
        logged_in_client.get("/health-center/data?partial=1&refresh=1")
        assert "dhcp4" in one["read"]
        one["read"].clear()
        with logged_in_client.session_transaction() as sess:
            sess["_user_cache"] = {**sess["_user_cache"], "role": "viewer"}
        logged_in_client.get("/health-center/data?partial=1&refresh=1")
        assert one["read"] == []

    def test_settings_kea_never_says_ready(self, logged_in_client, mock_kea, monkeypatch):
        body = logged_in_client.get("/settings/kea").get_data(as_text=True)
        assert "Ready for Kea 3.2" not in body

    def test_the_starter_page_says_it(self, logged_in_client, monkeypatch):
        import jen.services.kea6 as kea6_module
        from tests.test_kea_authoring import FakeSSHClient

        monkeypatch.setattr(kea6_module, "_connect_ssh", lambda s: FakeSSHClient([("", "")] * 6))
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{**SERVER, "api_url": "http://10.0.0.5:8004"}])
        monkeypatch.setattr(extensions, "KEA_API_URL", "http://10.0.0.5:8004")
        page = "/settings/infrastructure/author-kea/dhcp4"
        assert "data-credential-note" not in logged_in_client.get(page).get_data(
            as_text=True
        )  # over the Control Agent the file has no such socket
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
        body = logged_in_client.get(page).get_data(as_text=True)
        assert "data-credential-note" in body and kr.CREDENTIAL_GUIDE_URL in body

    def test_the_two_notes_of_the_tsig_form(self):
        """The form itself needs a kea-dhcp-ddns file over SSH, so its template is read here; the real rows run it."""
        text = (ROOT / "templates" / "ddns.html").read_text(encoding="utf-8")
        note = text[text.index("data-credential-note") : text.index('action="/ddns/d2config/tsig/add"')]
        assert "clear_secret_refused_on" in note and "Kea 3.0 runs that" in note and "credential_guide_url" in note

    def test_who_refuses_is_only_a_server_a_change_reaches(self, monkeypatch):
        monkeypatch.setattr(
            extensions,
            "KEA_SERVERS",
            [{"id": 1, "name": "a", "ssh_host": "h"}, {"id": 2, "name": "b"}, {"id": 3, "name": "c", "ssh_host": "h3"}],
        )
        monkeypatch.setattr(
            "jen.services.kea.cached_kea_health", lambda s: {"version": {1: "3.2.1", 2: "3.2.1", 3: "3.0.5"}[s["id"]]}
        )
        assert kea_credentials.refusing_servers() == ["a"]


class TestTheGuide:
    """What is asserted here is what the real rows of Q291 lane S ran as printed on 3.0.5, 3.2.1 and 3.3.4."""

    GUIDE = (ROOT / "docs" / "admin-guide.md").read_text(encoding="utf-8")

    def test_the_link_every_sentence_carries_is_a_heading_of_the_guide(self):
        anchor = kr.CREDENTIAL_GUIDE_URL.rsplit("#", 1)[1]
        headings = [line.lstrip("# ").strip() for line in self.GUIDE.splitlines() if line.startswith("#")]
        assert kr.CREDENTIAL_GUIDE_TITLE in headings
        assert anchor == kr.CREDENTIAL_GUIDE_TITLE.lower().replace(" ", "-")

    def test_no_snippet_of_the_guides_is_one_kea_32_refuses(self):
        """Every JSON block of the docs with a control socket or a TSIG key is read by the check itself."""
        seen = 0
        for name in ("admin-guide.md", "troubleshooting.md", "runbooks.md", "user-guide.md"):
            text = (ROOT / "docs" / name).read_text(encoding="utf-8")
            for block in re.findall(r"```json\n(.*?)```", text, re.S):
                if not re.search(r"control-socket|authentication|tsig-keys", block):
                    continue
                doc = json.loads("{" + block.strip().rstrip(",") + "}")
                if "authentication" in doc:
                    doc = {"control-sockets": [_http(**doc)]}
                assert kr.scan_refused_credentials("d2", doc) == [], (name, block)
                seen += 1
        assert seen >= 4

    def test_both_guide_links_are_headings(self):
        headings = [line.lstrip("# ").strip() for line in self.GUIDE.splitlines() if line.startswith("#")]
        assert kr.SOCKET_GUIDE_TITLE in headings
        assert kr.SOCKET_GUIDE_URL.rsplit("#", 1)[1] == kr.SOCKET_GUIDE_TITLE.lower().replace(" ", "-")

    @pytest.mark.skipif(not (shutil.which("bash") and os.name == "posix"), reason="runs the guide's own shell lines")
    @pytest.mark.parametrize(
        "typed,written",
        [(v, v) for v in ("-n", "-e", "a\"b'c", "a\\b\\n\\", "$HOME`id`$(id)", "%s%d%%", "*?[a]~!x", "#a;b&c|d")]
        + [(v, None) for v in ("", "a b", " a", "a ", "a\tb", "p\u20ac")],
    )
    def test_c2_g7_every_block_that_writes_a_secret_writes_what_was_typed(self, tmp_path, typed, written):
        """C2-G7: `echo "$PW"` wrote an empty file for a password that is -n or -e. The blocks are the guide's own, with `sudo` taken out and the path in a folder of the test."""
        blocks = re.findall(r"^(IFS= read .*?unset PW)$", self.GUIDE, re.S | re.M)
        assert len(blocks) == 2 and not re.search(r'echo "\$', "".join(blocks))
        for block in blocks:
            target = tmp_path / "secret"
            target.write_text("before\n")
            ran = subprocess.run(
                ["bash", "-c", re.sub(r"/etc/kea/[\w.-]+", str(target), block.replace("sudo ", ""))],
                input=typed + "\n",
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            assert target.read_text() == ("before\n" if written is None else written + "\n"), (block, ran.stderr)
            assert ("Nothing was written" in ran.stdout) == (written is None)
            assert written is None or typed not in ran.stdout + ran.stderr

    def test_the_start_limit_is_described_as_systemd_shows_it(self):
        """Measured (pass/q291/S2, limit.py): after the unit's own restarts `systemctl` blames the control process, and only the journal names the limit."""
        text = " ".join((ROOT / "docs" / "troubleshooting.md").read_text(encoding="utf-8").split())
        part = text[text.index("**Kea is down after an upgrade.**") :][:1100]
        assert "`systemctl` does not say so" in part and "repeated too quickly" in part and "reset-failed" in part

    def test_the_upgrade_step_says_to_use_a_terminal_and_what_to_do_without_one(self):
        """Measured with apt itself, 3.0.5 to 3.2.1 (pass/q291/S2, notty.py)."""
        text = " ".join(self.GUIDE.split())
        step = text[
            text.index("6. Upgrade the packages, an HA pair") : text.index(
                "If a daemon does not start after the upgrade"
            )
        ]
        for said in (
            "Run the upgrade on a terminal",
            "(`N`, or Enter)",
            "the old version goes on running",
            "`sudo dpkg --configure -a`",
        ):
            assert said in step, said

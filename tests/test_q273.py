"""v7.3.1 (Q273) - BU5, BU20 and BU10 of the executing pass on v7.3.0-beta.8.

BU5: Jen's own Kea client followed a redirect. On a 307 or a 308 from the configured Kea address the command's body went to the address the
answer named (a `config-set` carries Kea's database password), Jen's client certificate was presented there, and that server's answer was
returned as Kea's. BU20: the DDNS page's lookup did the same with the provider's credential (the Pi-hole password in the sign-in's body).
Both are tested against REAL local servers: server A answers the redirect, server B records whatever reaches it, and nothing may.

BU10: `refuse_if_file_may_hold()` trusted how many reservations the last good read of Kea's configuration file showed. That count is gone;
its behavior is in `tests/test_q269_n.py` and `tests/test_q272.py`, and the source half is here.

The last class is the whole-tree half (a fix to a definition is a fix to every use): every `requests` call under the product tree says
`allow_redirects=False` or is on a reviewed list with its reason, and every `urlopen` / `build_opener` is on one too.

No database: `py -m pytest --noconftest tests/test_q273.py -q` runs it.
"""

import ast
import configparser
import contextlib
import http.server
import json
import pathlib
import threading

import pytest

from jen import extensions
from jen.routes import ddns
from jen.services import kea

ROOT = pathlib.Path(__file__).resolve().parents[1]
REDIRECTS = (301, 302, 303, 307, 308)
SECRET = "STANDIN-Q273-SECRET"


class _Handler(http.server.BaseHTTPRequestHandler):
    def _any(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        self.server.seen.append(
            {
                "method": self.command,
                "path": self.path,
                "body": body,
                "authorization": self.headers.get("Authorization"),
                "sid": self.headers.get("X-FTL-SID"),
            }
        )
        code, location, payload = self.server.rule(self)
        out = json.dumps(payload).encode() if payload is not None else b""
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_POST = _any

    def log_message(self, *args):
        pass


@contextlib.contextmanager
def _server(rule):
    """A real HTTP server on an ephemeral port of 127.0.0.1. `rule(handler)` answers `(code, Location or None, JSON payload or None)`."""
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.seen = []
    server.rule = rule
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


KEA_OK = [{"result": 0, "text": "this is not Kea", "arguments": {"extended": "9.9.9"}}]


def _elsewhere(b, where):
    """The Location server A sends: another host name, another port, or another path of A itself."""
    if where == "another host":
        return f"http://localhost:{b.server_port}/"
    if where == "another port":
        return f"http://127.0.0.1:{b.server_port}/"
    return "/moved"


@contextlib.contextmanager
def _a_and_b(code, where):
    """A answers `code` on every path but `/moved` (which answers as B would); B answers 200 with a reply that looks like Kea's."""
    with _server(lambda h: (200, None, KEA_OK)) as b:

        def rule(handler):
            if handler.path == "/moved":
                return 200, None, KEA_OK
            return code, _elsewhere(b, where), None

        with _server(rule) as a:
            yield a, b


WHERE = ("another host", "another port", "another path of the same server")
CASES = [(code, where) for code in REDIRECTS for where in WHERE]


@pytest.fixture
def direct(monkeypatch):
    monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
    monkeypatch.setattr(extensions, "KEA_API_CA", "")
    monkeypatch.setattr(extensions, "KEA_API_TLS_VERIFY", True)
    monkeypatch.setattr(extensions, "KEA_API_CLIENT_CERT", "")
    monkeypatch.setattr(extensions, "KEA_API_CLIENT_KEY", "")


def _kea_server(a):
    return {
        "id": 273,
        "name": "q273",
        "api_url": f"http://127.0.0.1:{a.server_port}/",
        "api_user": "jen",
        "api_pass": "STANDIN-Q273-API",
    }


CONFIG_SET = {"Dhcp4": {"lease-database": {"type": "mysql", "password": SECRET}}}


class TestTheKeaClientFollowsNoRedirect:
    """BU5. KEASTORE-025."""

    def test_the_control_a_plain_answer_is_kea_s_reply(self, direct):
        with _server(lambda h: (200, None, [{"result": 0, "text": "ok"}])) as a:
            reply = kea.kea_command("config-set", "dhcp4", arguments=CONFIG_SET, server=_kea_server(a))
            assert reply == {"result": 0, "text": "ok"}
            assert [seen["method"] for seen in a.seen] == ["POST"] and SECRET in a.seen[0]["body"]

    @pytest.mark.parametrize("code,where", CASES)
    def test_a_command_is_sent_once_and_nothing_reaches_a_second_address(self, direct, code, where):
        with _a_and_b(code, where) as (a, b):
            reply = kea.kea_command("config-set", "dhcp4", arguments=CONFIG_SET, server=_kea_server(a))
            assert b.seen == [], f"a second server was sent {b.seen}"
            assert [(seen["method"], seen["path"]) for seen in a.seen] == [("POST", "/")], a.seen
        # the answer is Jen's own, says what happened, and is never the second server's "result 0"
        assert reply == {"result": 1, "text": kea.REDIRECT_REFUSED.format(code=code), "transport": "error"}

    def test_the_sentence_names_the_code_and_no_address(self, direct):
        with _a_and_b(307, "another host") as (a, b):
            text = kea.kea_command("config-get", "dhcp4", server=_kea_server(a))["text"]
        assert "HTTP 307" in text and "redirect" in text
        assert "127.0.0.1" not in text and "localhost" not in text and str(b.server_port) not in text

    @pytest.mark.parametrize("code,where", CASES)
    def test_a_probe_of_an_address_not_saved_yet_follows_none_either(self, direct, code, where):
        with _a_and_b(code, where) as (a, b):
            url = f"http://127.0.0.1:{a.server_port}/"
            result, error = kea.probe_command(url, "jen", SECRET, "config-get", omit_service=True)
            version, said = kea.test_connection(url, "jen", SECRET)
            assert kea.identify_daemon(url, "jen", SECRET) is None
            assert b.seen == [] and len(a.seen) == 3
        assert result is None and error == kea.REDIRECT_REFUSED.format(code=code)
        assert version == "" and said == kea.REDIRECT_REFUSED.format(code=code)

    @pytest.mark.parametrize("code", REDIRECTS)
    def test_the_clock_is_not_read_from_a_redirect_or_from_what_it_names(self, direct, code):
        with _a_and_b(code, "another host") as (a, b):
            assert kea.server_clock_offset(_kea_server(a)) is None
            assert b.seen == [] and len(a.seen) == 1

    def test_every_request_of_the_module_goes_through_the_one_function(self):
        tree = ast.parse((ROOT / "jen" / "services" / "kea.py").read_text(encoding="utf-8"))
        posts = [
            (function.name, ast.unparse(call))
            for function in ast.walk(tree)
            if isinstance(function, ast.FunctionDef)
            for call in ast.walk(function)
            if isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id == "http"
        ]
        assert posts == [("_post", "http.post(url, timeout=timeout, allow_redirects=False, **kwargs)")], posts

    def test_what_that_function_sends_with_refuses_a_redirect_both_ways(self):
        """(Q288, E5) `http` there is `kea.py`'s own sender: `requests`' `post`, and for a verified https address a session's, whose context is Jen's."""
        tree = ast.parse((ROOT / "jen" / "services" / "kea.py").read_text(encoding="utf-8"))
        sent = sorted(
            ast.unparse(call)
            for function in ast.walk(tree)
            if isinstance(function, ast.FunctionDef) and function.name == "post"
            for call in ast.walk(function)
            if _is_requests_call(call, {"requests", "session"})
        )
        assert sent == [
            "requests.post(url, timeout=timeout, allow_redirects=False, **kwargs)",
            "session.post(url, timeout=timeout, allow_redirects=False, **kwargs)",
        ], sent


# ── BU20: the DDNS page's lookup ────────────────────────────────────────────────────────────────────

PIHOLE_SESSION = {"session": {"valid": True, "sid": "STANDIN-Q273-SID"}, "records": ["host1 10.0.0.1"]}


def _provider(monkeypatch, name, a, **more):
    cfg = configparser.ConfigParser()
    cfg.read_dict(
        {"ddns": {"dns_provider": name, "api_url": f"http://127.0.0.1:{a.server_port}", "api_token": SECRET, **more}}
    )
    monkeypatch.setattr(extensions, "cfg", cfg)


def _nowhere(b):
    return f"http://localhost:{b.server_port}/elsewhere"


class TestTheDdnsLookupFollowsNoRedirect:
    """BU20. KEASTORE-025."""

    def test_the_control_a_pi_hole_that_answers_is_looked_up(self, monkeypatch):
        with _server(lambda h: (200, None, PIHOLE_SESSION)) as a:
            _provider(monkeypatch, "pihole", a)
            assert ddns._provider_lookup("host1") == ["host1 10.0.0.1"]
            assert [(seen["method"], seen["path"].split("?")[0]) for seen in a.seen] == [
                ("POST", "/api/auth"),
                ("GET", "/api/dns/records"),
            ]

    @pytest.mark.parametrize("code", REDIRECTS)
    def test_a_redirect_on_the_pi_hole_sign_in_sends_the_password_nowhere(self, monkeypatch, code):
        with _server(lambda h: (200, None, PIHOLE_SESSION)) as b:
            with _server(lambda h: (code, _nowhere(b), None)) as a:
                _provider(monkeypatch, "pihole", a)
                answer = ddns._provider_lookup("host1")
                # one request, the sign-in: the older API, which carries the password in its query, is not tried after a redirect
                assert [(seen["method"], seen["path"]) for seen in a.seen] == [("POST", "/api/auth")], a.seen
            assert b.seen == [], f"a second server was sent {b.seen}"
        assert answer == ddns.LOOKUP_REDIRECTED.format(code=code)

    @pytest.mark.parametrize("code", REDIRECTS)
    def test_a_redirect_after_the_pi_hole_sign_in_sends_the_session_nowhere(self, monkeypatch, code):
        with _server(lambda h: (200, None, PIHOLE_SESSION)) as b:

            def rule(handler):
                if handler.path.startswith("/api/auth"):
                    return 200, None, PIHOLE_SESSION
                return code, _nowhere(b), None

            with _server(rule) as a:
                _provider(monkeypatch, "pihole", a)
                answer = ddns._provider_lookup("host1")
                assert len(a.seen) == 2
            assert b.seen == []
        assert answer == ddns.LOOKUP_REDIRECTED.format(code=code)

    @pytest.mark.parametrize("code", REDIRECTS)
    def test_a_redirect_on_the_older_pi_hole_api_is_not_followed(self, monkeypatch, code):
        with _server(lambda h: (200, None, {"data": []})) as b:

            def rule(handler):
                if handler.path.startswith("/api/auth"):
                    return 401, None, {"error": "no such API"}
                return code, _nowhere(b), None

            with _server(rule) as a:
                _provider(monkeypatch, "pihole", a)
                answer = ddns._provider_lookup("host1")
                assert [seen["path"].split("?")[0] for seen in a.seen] == ["/api/auth", "/admin/api.php"]
            assert b.seen == []
        assert answer == ddns.LOOKUP_REDIRECTED.format(code=code)

    @pytest.mark.parametrize("code", REDIRECTS)
    @pytest.mark.parametrize(
        "name,more", [("technitium", {"forward_zone": "example.test"}), ("adguard", {"api_user": "admin"})]
    )
    def test_the_two_providers_beside_it_follow_none_either(self, monkeypatch, name, more, code):
        with _server(lambda h: (200, None, {"response": {"records": ["x"]}})) as b:
            with _server(lambda h: (code, _nowhere(b), None)) as a:
                _provider(monkeypatch, name, a, **more)
                answer = ddns._provider_lookup("host1")
                assert len(a.seen) == 1
            assert b.seen == []
        assert answer == ddns.LOOKUP_REDIRECTED.format(code=code)

    def test_the_sentence_names_the_code_and_no_address_and_the_log_no_secret(self, monkeypatch, caplog):
        with _server(lambda h: (200, None, PIHOLE_SESSION)) as b:
            port = str(b.server_port)
            with _server(lambda h: (308, _nowhere(b), None)) as a:
                _provider(monkeypatch, "pihole", a)
                with caplog.at_level("WARNING"):
                    answer = ddns._provider_lookup("host1")
        assert "HTTP 308" in answer and "localhost" not in answer and port not in answer and SECRET not in answer
        assert SECRET not in caplog.text and port not in caplog.text and "HTTP 308" in caplog.text

    def test_every_request_of_the_lookup_passes_through_the_one_function(self):
        tree = ast.parse((ROOT / "jen" / "routes" / "ddns.py").read_text(encoding="utf-8"))
        lookup = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_provider_lookup")
        wrapped = [
            call.args[0]
            for call in ast.walk(lookup)
            if isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == "_no_redirect"
        ]
        sent = [call for call in ast.walk(lookup) if _is_requests_call(call, {"req"})]
        assert len(sent) == 5 and all(any(call is inner for inner in wrapped) for call in sent)


# ── BU10: a file that cannot be read may hold a reservation ─────────────────────────────────────────


class TestNoEarlierReadAnswersForAFileThatCannotBeRead:
    """BU10. KEASTORE-018. The behavior: `tests/test_q269_n.py` (the export) and `tests/test_q272.py` (what a plugin is told)."""

    def test_nothing_under_jen_keeps_what_an_earlier_read_of_the_file_showed(self):
        for path in sorted((ROOT / "jen").rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            assert "_last_file_count" not in text and "file_may_hold_reservations" not in text, path

    def test_the_gate_refuses_on_what_kea_says_now_and_reads_no_count(self):
        """(Q274) Until 7.3.2 the gate's body was `require_config_rows()`, which may answer from a reading kept ten seconds. It asks Kea now
        (`tests/test_q274.py::TestWhatLeavesJenWholeAsksKeaNow` runs it); what Q273 fixed still holds: its body reads no count."""
        tree = ast.parse((ROOT / "jen" / "services" / "kea_store" / "__init__.py").read_text(encoding="utf-8"))
        gate = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "refuse_if_file_may_hold")
        body = [node for node in gate.body if not (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant))]
        assert [ast.unparse(node) for node in body] == [
            "sentence = _config_unreadable(whole=True)",
            "if sentence:\n    raise StoreUnavailable(sentence)",
        ]


# ── the whole tree ──────────────────────────────────────────────────────────────────────────────────

_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "request"}


def _is_requests_call(node, aliases):
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in _METHODS
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id in aliases
    )


def _product_files():
    files = [p for sub in ("jen", "plugins", "tools") for p in sorted((ROOT / sub).rglob("*.py"))]
    files += [ROOT / "run.py", ROOT / "jen-update-root.py", ROOT / "jen-kea-helper"]
    return [p for p in files if "__pycache__" not in p.parts]


def _functions_with_parents(tree):
    """`{node: name of the function it is in ("" at module level)}` for every node of `tree`."""
    inside = {}

    def walk(node, name):
        for child in ast.iter_child_nodes(node):
            child_name = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else name
            inside[child] = name
            walk(child, child_name)

    walk(tree, "")
    return inside


def _requests_aliases(tree):
    aliases = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            aliases |= {alias.asname or alias.name for alias in node.names if alias.name == "requests"}
    return aliases


#: A `requests` call that may follow a redirect, with why. Nothing here carries a credential.
FOLLOWS_A_REDIRECT = {
    ("jen/services/plugins.py", "install_plugin"): (
        "a plugin's zip from its release page: GitHub answers a release download with a redirect to its storage, no credential is sent, "
        "and the bytes are checked against the registry's sha256 before anything is unpacked"
    ),
    ("jen/services/plugins.py", "fetch_registry"): "the public plugin registry: no credential is sent",
    (
        "jen/routes/settings/updates.py",
        "check_update",
    ): "GitHub's public API for the release list: no credential is sent",
}

#: A `requests.Session` in the product tree, with why it cannot follow one.
SESSIONS = {
    ("jen/services/kea.py", "post"): (
        "(Q288, E5) made for one POST so that its adapter can give the connection Jen's TLS context; that one call says allow_redirects=False "
        "(`test_what_that_function_sends_with_refuses_a_redirect_both_ways`)"
    ),
}

#: Every `urlopen` and `build_opener` of the product tree, with what it does about a redirect.
URLLIB_SITES = {
    ("jen/services/kea_host.py", "_fetch_helper_signature"): (
        "the helper's signature from a fixed https github.com download prefix: no credential, and the bytes are verified before use"
    ),
    ("jen/tools/restore.py", "_probe_health"): "Jen's own health address on the loopback, opened with `_NoRedirect`",
    (
        "plugins/dns-sync/plugin.py",
        "_open_no_redirect",
    ): "the plugin's one opener, whose redirect handler refuses (KEASTORE-024)",
    (
        "plugins/presence/plugin.py",
        "_open_no_redirect",
    ): "the plugin's one opener, whose redirect handler refuses (KEASTORE-024)",
    ("jen-update-root.py", "fetch_json"): "GitHub's public API for the release list: no credential is sent",
    (
        "jen-update-root.py",
        "fetch_text",
    ): "a release's checksum file from GitHub, which redirects to its storage: no credential is sent",
    (
        "jen-update-root.py",
        "fetch_bytes_bounded",
    ): "a release's signature from GitHub: no credential is sent, and it is verified before use",
    (
        "jen-update-root.py",
        "fetch_bytes_with_sha256",
    ): "a release archive from GitHub: no credential is sent, checked by sha256 and signature",
    ("jen-update-root.py", "_local_opener"): "the health probe's opener on the loopback, built with `_NoRedirect`",
}


class TestEveryOutboundRequestOfTheTree:
    """KEASTORE-025, the whole tree: a new `requests` call that does not say `allow_redirects=False`, and a new `urlopen` or `build_opener`, fail here
    until someone has written down what it does about a redirect."""

    def test_a_requests_call_says_no_redirect_or_is_on_the_reviewed_list(self):
        found, bad, sessions = set(), [], set()
        for path in _product_files():
            tree = ast.parse(path.read_text(encoding="utf-8"))
            aliases = _requests_aliases(tree)
            inside = _functions_with_parents(tree)
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module == "requests":
                    bad.append(
                        f"{path.relative_to(ROOT).as_posix()}: `from requests import ...` hides a call from this test"
                    )
                is_alias = (
                    isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in aliases
                )
                if is_alias and node.attr == "Session":
                    where = (path.relative_to(ROOT).as_posix(), inside[node])
                    if where in SESSIONS:
                        sessions.add(where)
                        continue
                    bad.append(
                        f"{path.relative_to(ROOT).as_posix()}: a requests.Session follows redirects on every call"
                    )
                if not _is_requests_call(node, aliases):
                    continue
                refuses = any(
                    kw.arg == "allow_redirects" and isinstance(kw.value, ast.Constant) and kw.value.value is False
                    for kw in node.keywords
                )
                if refuses:
                    continue
                site = (path.relative_to(ROOT).as_posix(), inside[node])
                found.add(site)
                if site not in FOLLOWS_A_REDIRECT:
                    bad.append(
                        f"{site[0]}::{site[1]} line {node.lineno}: {ast.unparse(node.func)} without allow_redirects=False"
                    )
        assert not bad, "\n".join(bad)
        assert found == set(FOLLOWS_A_REDIRECT), f"reviewed entries nothing uses: {set(FOLLOWS_A_REDIRECT) - found}"
        assert sessions == set(SESSIONS), f"reviewed sessions nothing uses: {set(SESSIONS) - sessions}"

    def test_every_urlopen_and_opener_is_on_the_reviewed_list(self):
        found = set()
        for path in _product_files():
            tree = ast.parse(path.read_text(encoding="utf-8"))
            inside = _functions_with_parents(tree)
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
                if name in ("urlopen", "build_opener"):
                    found.add((path.relative_to(ROOT).as_posix(), inside[node]))
        assert found == set(URLLIB_SITES), (
            f"not reviewed: {sorted(found - set(URLLIB_SITES))}; reviewed and gone: {sorted(set(URLLIB_SITES) - found)}"
        )

    def test_the_sweep_sees_a_call_that_follows_one(self):
        """The control: the same reading of a file that follows a redirect finds it."""
        tree = ast.parse("import requests as http\n\ndef ask(url):\n    return http.post(url, json={})\n")
        calls = [node for node in ast.walk(tree) if _is_requests_call(node, _requests_aliases(tree))]
        assert len(calls) == 1 and [kw.arg for kw in calls[0].keywords] == ["json"]

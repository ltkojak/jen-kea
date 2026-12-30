"""Q290, lane P: row QQ of the pass on 7.4.2 (`pass/reports/q289.md`).

A page said "Restarts Kea" without asking the write mode: a Live API server takes a change with no restart. One template says it now (`templates/_restarts.html`), from the write modes of the
servers the change goes to; the source test at the end keeps it the only one. The page tests render through the routes and need the test database.
"""

import pathlib
import re

import pytest

from jen import extensions
from jen.models.user import _invalidate_settings_cache, set_global_setting

ROOT = pathlib.Path(__file__).resolve().parent.parent
SSH = {"id": 1, "name": "kea-a", "ssh_host": "10.0.0.5", "ssh_user": "kea", "api_url": "http://127.0.0.1:9/"}
API = {
    **SSH,
    "id": 2,
    "name": "kea-b",
    "config_transport": "api",
    "config_transport6": "api",
    "api6_url": "http://127.0.0.1:9/",
}
MODES = {"file": [SSH], "api": [API], "mixed": [SSH, API]}
NOT_RESTARTED = "is not restarted: the change is sent over its API."
MIXED = "restarts on a server changed over SSH; a server on Live API is not restarted."


def _macros(app):
    return app.jinja_env.get_template("_restarts.html").module


@pytest.mark.parametrize(
    "modes, words, tail, down",
    [
        (["file"], "Kea restarts.", " and restart Kea", "Kea DHCP will be briefly unavailable while it restarts."),
        (["api"], f"Kea {NOT_RESTARTED}", "", f"Kea {NOT_RESTARTED}"),
        (["api", "api"], f"Kea {NOT_RESTARTED}", "", f"Kea {NOT_RESTARTED}"),
        (["file", "api"], f"Kea {MIXED}", "", f"Kea {MIXED}"),
        ([], "Kea restarts.", " and restart Kea", "Kea DHCP will be briefly unavailable while it restarts."),
    ],
    ids=["file", "api", "two-api", "mixed", "none"],
)
def test_qq_what_the_one_place_says(app, modes, words, tail, down):
    with app.test_request_context("/"):
        m = _macros(app)
        assert str(m.restart_words(modes)).strip() == words
        assert str(m.restart_tail(modes)) == tail
        assert str(m.restart_down(modes)).strip() == down
        after = str(m.restart_after(modes))
        assert after == (" and restarts Kea." if "api" not in modes else f". {words}"), after
        assert ("and restarts the Kea service" in str(m.restart_banner(modes))) is ("api" not in modes)


@pytest.fixture
def ssh_key(monkeypatch):
    import os

    real = os.path.exists
    monkeypatch.setattr("os.path.exists", lambda p: True if p == extensions.SSH_KEY_PATH else real(p))
    monkeypatch.setattr(extensions, "KEA_SSH_HOST", "10.0.0.5")


@pytest.fixture
def kea_config(monkeypatch, mock_kea):
    """A kea-dhcp4 with one client class and one shared network that holds subnet 1."""
    from jen.services import kea

    dhcp4 = {
        "client-classes": [{"name": "phones", "test": "option[60].text == 'x'"}],
        "shared-networks": [{"name": "net-a", "subnet4": [{"id": 1, "subnet": "10.0.0.0/24"}]}],
        "subnet4": [],
    }
    reply = {"result": 0, "text": "ok", "arguments": {"Dhcp4": dhcp4, "subnet4": [], "hosts": []}}
    monkeypatch.setattr(kea, "kea_command", lambda *a, **kw: reply)


def _page(client, path):
    r = client.get(path)
    assert r.status_code == 200, (path, r.status_code, r.headers.get("Location"))
    return " ".join(r.get_data(as_text=True).split())


class TestThePagesOfAKeaDhcp4Change:
    @pytest.mark.parametrize("mode", list(MODES))
    def test_qq_add_and_edit_subnet(self, logged_in_client, monkeypatch, ssh_key, kea_config, mode):
        monkeypatch.setattr(extensions, "KEA_SERVERS", MODES[mode])
        add = _page(logged_in_client, "/subnets/add")
        edit = _page(logged_in_client, "/subnets/edit/1")
        if mode == "file":
            assert "<code>kea-dhcp4.conf</code> and restarts the Kea service." in add
            assert "Create this subnet and restart Kea?" in add
            assert "on your Kea server and restart the Kea service." in edit
            assert "Apply &amp; Restart Kea</button>" in edit and "Yes, apply and restart</button>" in edit
            assert "from Kea&#39;s config and restarts Kea." in edit or "from Kea's config and restarts Kea." in edit
            return
        said = f"Kea {NOT_RESTARTED}" if mode == "api" else f"Kea {MIXED}"
        for page in (add, edit):
            assert said in page, page[-4000:]
            for claim in ("and restarts", "and restart Kea", "Restart Kea", "apply and restart", "while it restarts"):
                assert claim not in page, (claim, mode)
        assert ("New lease requests will queue." in edit) is (mode == "mixed")

    @pytest.mark.parametrize("mode", list(MODES))
    def test_qq_classes_networks_and_ddns(self, logged_in_client, monkeypatch, ssh_key, kea_config, mode):
        monkeypatch.setattr(extensions, "KEA_SERVERS", MODES[mode])
        said = {"file": "Kea restarts.", "api": f"Kea {NOT_RESTARTED}", "mixed": f"Kea {MIXED}"}[mode]
        page = _page(logged_in_client, "/subnets/classes")
        assert f'data-confirm="Delete class &#34;phones&#34;? {said}"' in page.replace("&quot;", "&#34;"), page[-4000:]
        page = _page(logged_in_client, "/subnets")
        assert f"It must have no subnets left. {said}" in page, page[-4000:]
        page = _page(logged_in_client, "/ddns?tab=naming")
        assert f"written to every Kea server that takes changes. {said}" in page, page[-4000:]


class TestThePagesOfAKeaDhcp6Change:
    @pytest.fixture
    def v6(self, monkeypatch):
        set_global_setting("ipv6_enabled", "true")
        _invalidate_settings_cache()
        monkeypatch.setattr(extensions, "SUBNET6_MAP", {1: {"name": "six", "cidr": "2001:db8::/64"}})
        layout = {"networks": [], "by_subnet": {}, "error": None, "ids": {1}}
        monkeypatch.setattr("jen.services.kea6.get_layout6", lambda: dict(layout))
        data = dict.fromkeys(
            ("pool_str", "preferred_lifetime", "valid_lifetime", "renew_timer", "rebind_timer", "dns_servers"), ""
        )
        data |= {"pools": [], "pd_pools": [], "pd_skipped": 0, "shared_network": None}
        monkeypatch.setattr("jen.services.kea6.get_subnet6_kea_data", lambda subnet_id: dict(data))
        monkeypatch.setattr("jen.routes.subnets._subnet6_interface", lambda subnet_id: "")
        monkeypatch.setattr("jen.routes.subnets._config_shas", lambda service: {})
        yield
        set_global_setting("ipv6_enabled", "false")
        _invalidate_settings_cache()

    @pytest.mark.parametrize("mode", list(MODES))
    def test_qq_add_and_edit_subnet6(self, logged_in_client, monkeypatch, mock_kea, v6, mode):
        monkeypatch.setattr(extensions, "KEA_SERVERS", MODES[mode])
        add = _page(logged_in_client, "/subnets/add6")
        edit = _page(logged_in_client, "/subnets/edit6/1")
        if mode == "file":
            assert "kea-dhcp6 restarts." in add and "Create this subnet and restart Kea IPv6?" in add
            assert "Apply &amp; Restart Kea IPv6</button>" in edit and "Apply changes and restart Kea IPv6?" in edit
            return
        said = f"kea-dhcp6 {NOT_RESTARTED}" if mode == "api" else f"kea-dhcp6 {MIXED}"
        for page in (add, edit):
            assert said in page, page[-4000:]
            for claim in ("and restart Kea", "Restart Kea", "apply and restart", "while it restarts"):
                assert claim not in page, (claim, mode)


# --- the source test -----------------------------------------------------------------------------

#: A word "restart", "restarts", "restarted" or "restarting" in a page's own words: not part of a name, a path or an attribute.
HIT = re.compile(r"(?<![-_/.\w])restart(?:s|ed|ing)?(?![-_/\w(]|\.\w)", re.I)

#: (template, a piece of the line, why the sentence is right whatever the write mode is)
REVIEWED = [
    ("api_docs.html", "which Jen changes over SSH and then restarts the daemon", "the file path only, over SSH"),
    ("api_docs.html", "Jen changes the file over SSH and restarts the daemon", "the file path only, over SSH"),
    ("base.html", "Jen restart required", "Jen restarts, not Kea"),
    ("base.html", "Restart Jen Now", "Jen restarts, not Kea"),
    ("base.html", "A superadmin restarts Jen.", "Jen restarts, not Kea"),
    ("base.html", "until Jen is restarted", "Jen restarts, not Kea"),
    ("database.html", "Connection changes take effect after a restart.", "Jen restarts, not Kea"),
    ("import_waiting.html", "a restart of Jen forgets them", "Jen restarts, not Kea"),
    ("import_waiting.html", "Kea did not restart on them", "what already happened"),
    ("plugins.html", "after restarting Jen", "Jen restarts, not Kea"),
    ("servers.html", "did not restart on a configuration Jen wrote", "what already happened"),
    ("servers.html", 'data-confirm="Restart kea-{{ ca.service }}', "the button that restarts it"),
    ("servers.html", ">Restart kea-{{ ca.service }}</button>", "the button that restarts it"),
    ("servers.html", "restart Kea there by hand", "an instruction to the operator"),
    ("servers.html", "before Kea restarts there", "a warning about a restart by anyone"),
    ("servers.html", "would not restart on the new config", "what already happened"),
    ("servers.html", "each server Jen had restarted was restarted again", "what already happened"),
    ("servers.html", 'data-confirm="Restart Kea on {{ s.server.name }}', "the button that restarts it"),
    ("servers.html", "Restart Kea</button>", "the button that restarts it"),
    ("servers.html", "Restart</button>", "the button that restarts it"),
    ("settings_alerts.html", "no restart needed", "Jen restarts, not Kea"),
    ("settings_home.html", "threads, restart, audit log retention", "Jen restarts, not Kea (search words)"),
    ("settings_kea.html", "restart {{ daemon }}", "the direct-socket setup, over SSH, always restarts"),
    ("settings_kea.html", "restarts {{ daemon }}", "the direct-socket setup, over SSH, always restarts"),
    ("settings_kea.html", "Kea connection changes require a Jen restart", "Jen restarts, not Kea"),
    ("settings_kea.html", ">Restart Now</button>", "Jen restarts, not Kea"),
    ("settings_kea.html", "A superadmin restarts Jen.", "Jen restarts, not Kea"),
    ("settings_kea.html", "Each daemon restarts.", "the CA rotation, over SSH, always restarts"),
    ("settings_kea.html", "File over SSH (config pushes and restarts)", "names what SSH is for"),
    ("settings_kea.html", "/usr/bin/systemctl restart", "a sudoers command"),
    ("settings_security.html", "Jen will restart in HTTP mode", "Jen restarts, not Kea"),
    ("settings_security.html", "certificate restarts Jen", "Jen restarts, not Kea"),
    ("settings_system.html", "ports Jen listens on, restart", "Jen restarts, not Kea"),
    ("settings_system.html", "Restart Jen", "Jen restarts, not Kea"),
    ("settings_system.html", "swaps, restarts, and rolls back", "Jen's own update"),
    ("settings_system.html", "Restart on save", "Jen restarts, not Kea"),
    ("settings_system.html", "restarts Jen", "Jen restarts, not Kea"),
    ("settings_system.html", "will restart Jen", "Jen restarts, not Kea"),
    ("settings_system.html", "Save &amp; Restart", "Jen restarts, not Kea"),
    ("settings_system.html", "Restart pending", "Jen restarts, not Kea"),
    ("settings_system.html", "Restarts the <code>jen</code> service", "Jen restarts, not Kea"),
    ("settings_system.html", "restart Jen", "Jen restarts, not Kea"),
    ("settings_system.html", "docker compose restart jen", "Jen restarts, not Kea"),
    ("settings_system.html", "Restart the container", "Jen restarts, not Kea"),
    ("settings_system.html", "for this page to restart", "Jen restarts, not Kea"),
    ("settings_system.html", "Restarting Jen", "Jen restarts, not Kea"),
    ("setup_helper.html", "restart services", "names what the helper does"),
]


def _prose(text: str) -> list:
    """The lines of a template without its comments and the import of the one place."""

    def blank(match):
        return "\n" * match.group(0).count("\n")

    text = text.replace('{% import "_restarts.html" as restarts %}', "")
    text = re.sub(r"\{#.*?#\}|<!--.*?-->", blank, text, flags=re.S)
    return [line for line in text.splitlines() if not line.strip().startswith(("//", "/*", "*"))]


def _templates() -> list:
    return sorted(ROOT.glob("templates/**/*.html")) + sorted(ROOT.glob("plugins/*/templates/**/*.html"))


def test_qq_no_other_template_says_that_kea_restarts():
    unreviewed, used = [], set()
    for path in _templates():
        if path.name == "_restarts.html":
            continue
        for line in _prose(path.read_text(encoding="utf-8")):
            if not HIT.search(line):
                continue
            rest = line
            for i, (name, piece, _why) in enumerate(REVIEWED):
                if name == path.name and piece in line:
                    used.add(i)
                    rest = rest.replace(piece, "")
            if HIT.search(rest):
                unreviewed.append((path.relative_to(ROOT).as_posix(), line.strip()[:200]))
    assert not unreviewed, unreviewed
    stale = [REVIEWED[i][:2] for i in range(len(REVIEWED)) if i not in used]
    assert not stale, stale


def test_qq_control_the_source_test_sees_the_sentences_it_is_for():
    for said in ("It must have no subnets left. Kea restarts.", "Apply &amp; Restart Kea", "then each one restarts."):
        assert HIT.search(said), said
    for name in ("restart_pending", "/servers/restart/7", "restarts.restart_words(write_modes)", "sys-restart"):
        assert not HIT.search(name), name

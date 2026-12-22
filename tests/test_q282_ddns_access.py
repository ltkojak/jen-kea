"""
tests/test_q282_ddns_access.py
──────────────────────────────
(Q282, EB of the pass on Q281; docs/SAFETY_INVARIANTS.md RBAC-009) The global DDNS naming of both families and D2's own file belong to no single subnet: a caller without EVERY subnet changes
neither, and sees both tabs read-only. The six POSTs (the naming save for IPv4 and for IPv6, the four D2 routes) are asked of four callers, each with its presence and its absence:

  - an admin with every subnet does it (the files of BOTH hosts change; the IPv6 save has its audit row),
  - an admin with one IPv4 subnet (`[1]`), an admin with no IPv4 subnet and an IPv6 subnet of its own (`[]` and `[5]`), and a viewer do not: the sentence (a viewer: the admin sentence),
    no file changed on either host, no helper call, no audit row.

The Kea hosts are `tests/_author_world.World` through the fixture of `tests/test_q281_ddns6.py` (a kea-dhcp6.conf, a kea-dhcp4.conf and a kea-dhcp-ddns.conf on each of two hosts).
"""

import copy
import json
import re

import pytest

from tests import test_q281_ddns6 as _q281
from tests.test_q281_ddns6 import _files, _flashes, _form

world = _q281.world  # the fixture of the IPv6 DDNS tests, by its own name

NAMING_SENTENCE = "DDNS naming needs access to all subnets."
D2_SENTENCE = "D2 configuration needs access to all subnets."


@pytest.fixture
def made(db):
    names = []
    yield names
    with db.cursor() as cur:
        for n in names:
            cur.execute("DELETE FROM users WHERE username=%s", (n,))
    db.commit()


def _login(client, db, made, name, scope, own6, role="admin"):
    """Sign in as a new account: `scope` is the IPv4 list (None is every subnet), `own6` the IPv6 list of its own (None is no list)."""
    from datetime import datetime, timezone

    from jen.models.user import hash_password

    name = f"_q282e_{name}"
    made.append(name)
    stored4 = None if scope is None else json.dumps(scope)
    stored6 = None if own6 is None else json.dumps(own6)
    with db.cursor() as cur:
        cur.execute("DELETE FROM users WHERE username=%s", (name,))
        cur.execute(
            "INSERT INTO users (username, password, role, subnet_access, subnet6_access) VALUES (%s, %s, %s, %s, %s)",
            (name, hash_password("testpass123"), role, stored4, stored6),
        )
        uid = cur.lastrowid
    db.commit()
    with client.session_transaction() as sess:
        sess["_user_cache"] = {
            "id": uid,
            "username": name,
            "role": role,
            "session_timeout": None,
            "subnet_access": stored4,
            "subnet6_access": stored6,
        }
        sess["_user_id"] = str(uid)
        sess["_fresh"] = True
        now = datetime.now(timezone.utc).isoformat()
        sess["last_active"] = now
        sess["auth_at"] = now
    return client


#: who is refused, and the sentence each is told: `(label, IPv4 list, IPv6 own list, role)`
REFUSED = [
    ("one-subnet", [1], None, "admin"),
    ("own-ipv6-only", [], [5], "admin"),
    ("viewer", None, None, "viewer"),
]


def _audit_count(db):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT COUNT(*) AS n FROM audit_log")
        return cur.fetchone()["n"]


def _with_d2_content(world):
    """A forward domain `example.com.` and a TSIG key `k1` in D2's file on both hosts, so a remove has something to remove."""
    for sid in (1, 2):
        d2 = world.fake.configs[(sid, "d2")]["DhcpDdns"]
        d2["forward-ddns"]["ddns-domains"] = [
            {"name": "example.com.", "dns-servers": [{"ip-address": "10.0.0.53", "port": 53}]}
        ]
        d2["tsig-keys"] = [{"name": "k1", "algorithm": "HMAC-SHA256", "secret": "c2VjcmV0"}]


#: the four D2 routes: `(label, url, form)`
D2_POSTS = [
    (
        "domain-add",
        "/ddns/d2config/domain/add",
        {"direction": "forward", "name": "lan.example.com.", "servers": "10.0.0.53"},
    ),
    ("domain-remove", "/ddns/d2config/domain/remove", {"direction": "forward", "name": "example.com."}),
    ("tsig-add", "/ddns/d2config/tsig/add", {"name": "k2", "algorithm": "hmac-sha256", "secret": "c2VjcmV0"}),
    ("tsig-remove", "/ddns/d2config/tsig/remove", {"name": "k1"}),
]


class TestTheNamingSave:
    @pytest.mark.parametrize("family", ["v4", "v6"])
    def test_an_admin_with_every_subnet_saves_on_both_hosts(self, logged_in_client, world, ipv6_flag_on, db, family):
        before = _files(world)
        n = _audit_count(db)
        r = logged_in_client.post("/ddns/naming/save", data=_form(family=family), follow_redirects=False)
        assert r.status_code == 302
        daemon, service = ("Dhcp6", "dhcp6") if family == "v6" else ("Dhcp4", "dhcp4")
        for sid in (1, 2):
            after = world.fake.configs[(sid, service)][daemon]
            assert after["ddns-qualifying-suffix"] == "lan6.example.com"
            assert after != before[(sid, service)][daemon]
        assert sorted((sid, p["service"]) for sid, p in world.calls("apply-config")) == [(1, service), (2, service)]
        assert not any(NAMING_SENTENCE in f for f in _flashes(logged_in_client))
        if family == "v6":
            assert _audit_count(db) > n  # the IPv6 save's own audit row

    @pytest.mark.parametrize("family", ["v4", "v6"])
    @pytest.mark.parametrize("label, scope, own6, role", REFUSED)
    def test_a_caller_without_every_subnet_changes_nothing(
        self, client, db, made, world, ipv6_flag_on, family, label, scope, own6, role
    ):
        _login(client, db, made, f"{label}-{family}", scope, own6, role)
        before = _files(world)
        n = _audit_count(db)
        calls_before = len(world.fake.calls)
        r = client.post("/ddns/naming/save", data=_form(family=family), follow_redirects=False)
        assert r.status_code == 302
        if role == "admin":
            assert _flashes(client) == [NAMING_SENTENCE]
            assert r.headers["Location"].endswith(
                "/ddns?tab=naming&family=v6" if family == "v6" else "/ddns?tab=naming"
            )
        assert _files(world) == before
        assert len(world.fake.calls) == calls_before, "no helper call: nothing was read and nothing written"
        assert world.calls("apply-config") == []
        assert _audit_count(db) == n

    def test_the_refusal_comes_after_the_family_check_and_before_any_read(self, client, db, made, world, monkeypatch):
        """IPv6 off is a 404 first (the family check), then the sentence for the IPv4 half; nothing is read in either."""
        _login(client, db, made, "order", [1], None)
        assert client.post("/ddns/naming/save", data=_form(family="v6")).status_code == 404
        r = client.post("/ddns/naming/save", data=_form(family="v4"), follow_redirects=False)
        assert r.status_code == 302 and _flashes(client) == [NAMING_SENTENCE]
        assert world.fake.calls == []


class TestTheD2Routes:
    @pytest.mark.parametrize("label, url, form", D2_POSTS)
    def test_an_admin_with_every_subnet_changes_the_file_on_both_hosts(
        self, logged_in_client, world, ipv6_flag_on, label, url, form
    ):
        _with_d2_content(world)
        before = _files(world)
        r = logged_in_client.post(url, data=form, follow_redirects=False)
        assert r.status_code == 302
        for sid in (1, 2):
            assert world.fake.configs[(sid, "d2")] != before[(sid, "d2")], (label, sid)
        assert sorted((sid, p["service"]) for sid, p in world.calls("apply-config")) == [(1, "d2"), (2, "d2")]
        assert not any(D2_SENTENCE in f for f in _flashes(logged_in_client))

    @pytest.mark.parametrize("label, url, form", D2_POSTS)
    @pytest.mark.parametrize("who, scope, own6, role", REFUSED)
    def test_a_caller_without_every_subnet_changes_nothing(
        self, client, db, made, world, ipv6_flag_on, label, url, form, who, scope, own6, role
    ):
        _login(client, db, made, f"{who}-{label}", scope, own6, role)
        _with_d2_content(world)
        before = _files(world)
        n = _audit_count(db)
        calls_before = len(world.fake.calls)
        r = client.post(url, data=form, follow_redirects=False)
        assert r.status_code == 302
        if role == "admin":
            assert _flashes(client) == [D2_SENTENCE]
            assert r.headers["Location"].endswith("/ddns?tab=d2config")
        assert _files(world) == before
        assert len(world.fake.calls) == calls_before and world.calls("apply-config") == []
        assert _audit_count(db) == n


def _naming_form(html):
    m = re.search(r'<form data-guard-unsaved method="POST" action="/ddns/naming/save".*?</form>', html, re.S)
    assert m, "no naming form"
    return m.group(0)


class TestTheTabsAreReadOnly:
    @pytest.mark.parametrize("url", ["/ddns?tab=naming", "/ddns?tab=naming&family=v6"])
    def test_the_every_subnet_admin_gets_the_form_and_the_save_button(self, logged_in_client, world, ipv6_flag_on, url):
        html = logged_in_client.get(url).data.decode()
        form = _naming_form(html)
        assert "Save DDNS Naming" in form and "<fieldset disabled" not in form and NAMING_SENTENCE not in html

    @pytest.mark.parametrize("url", ["/ddns?tab=naming", "/ddns?tab=naming&family=v6"])
    @pytest.mark.parametrize("label, scope, own6", [("one", [1], None), ("own6", [], [5])])
    def test_a_scoped_admin_sees_the_values_the_sentence_and_no_button(
        self, client, db, made, world, ipv6_flag_on, url, label, scope, own6
    ):
        _login(client, db, made, f"get-{label}", scope, own6)
        html = client.get(url).data.decode()
        form = _naming_form(html)
        assert NAMING_SENTENCE in html
        assert "<fieldset disabled" in form and "Save DDNS Naming" not in html
        assert "<button" not in form
        suffix = "v6.example.com" if "family=v6" in url else "v4.example.com"
        assert f'value="{suffix}"' in form, "every value is shown"
        # no control of the form can change anything: each is inside the disabled fieldset, which holds the whole form body
        assert form.index("<fieldset disabled") < form.index('name="enable-updates"') < form.index("</fieldset>")

    def test_the_every_subnet_admin_gets_the_d2_controls(self, logged_in_client, world, ipv6_flag_on):
        _with_d2_content(world)
        html = logged_in_client.get("/ddns?tab=d2config").data.decode()
        for needle in (
            "/ddns/d2config/domain/add",
            "/ddns/d2config/domain/remove",
            "/ddns/d2config/tsig/add",
            "/ddns/d2config/tsig/remove",
            "Add Forward Domain",
            "Add TSIG Key",
        ):
            assert needle in html, needle
        assert D2_SENTENCE not in html

    @pytest.mark.parametrize("label, scope, own6", [("one", [1], None), ("own6", [], [5])])
    def test_a_scoped_admin_sees_d2s_values_the_sentence_and_no_control(
        self, client, db, made, world, ipv6_flag_on, label, scope, own6
    ):
        _with_d2_content(world)
        _login(client, db, made, f"d2get-{label}", scope, own6)
        html = client.get("/ddns?tab=d2config").data.decode()
        assert D2_SENTENCE in html
        assert "example.com." in html and "k1" in html and "hmac-sha256".upper() in html.upper(), "every value is shown"
        for needle in ("/ddns/d2config/", "Add Forward Domain", "Add Reverse Domain", "Add TSIG Key", ">Remove<"):
            assert needle not in html, needle

    def test_a_viewer_is_treated_as_before_and_sent_to_the_status_tab(self, client, db, made, world, ipv6_flag_on):
        _login(client, db, made, "viewer-tabs", None, None, "viewer")
        for url in ("/ddns?tab=naming", "/ddns?tab=d2config"):
            html = client.get(url).data.decode()
            assert "Recent Log Activity" in html and NAMING_SENTENCE not in html and D2_SENTENCE not in html


def test_the_sentences_are_the_ones_the_design_gives():
    from jen.routes import ddns

    assert (ddns.NAMING_NEEDS_ALL, ddns.D2_NEEDS_ALL) == (NAMING_SENTENCE, D2_SENTENCE)
    assert copy.deepcopy(ddns.NAMING_NEEDS_ALL) == NAMING_SENTENCE

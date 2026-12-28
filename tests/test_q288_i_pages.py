"""
tests/test_q288_i_pages.py
──────────────────────────
(Q288, lane I) Row MU items 1, 3, 4, 5, 7 and 12: the IPv6 review table and the field it refuses, the true sentence on Edit IPv6 subnet, the
interface hint that says the name goes to every server, a refused Add subnet that keeps what was typed, the waiting page and Health after a
restart that failed, and a disabled button that looks disabled.
"""

# the `world` fixture is imported from the Q286 file and named by the tests, which is what F811 flags
# ruff: noqa: F811

from jen.services import kea_changeset
from tests.test_q286_import_plans import (  # noqa: F401  (the world fixture and the wizard's steps)
    _preview6,
    _text,
    _upload6,
    world,
)
from tests.test_q288_i_imports import _retry, _waiting

EVERY_SERVER = "written to every Kea server"


class TestTheSixReviewAndSubnetForms:
    def test_MU1_the_review_table_keeps_every_field_on_the_row_and_marks_the_refused_one(self, logged_in_client, world):
        """MU 1: thirteen columns put Interface off the screen, and the refusal never said which row."""
        plan = _upload6(logged_in_client)
        r = _preview6(logged_in_client, plan, iface_s1="eth0; rm")
        body = r.get_data(as_text=True)
        assert "Invalid interface name: eth0; rm (2001:db8:0:1::/64)" in _text(r)
        assert 'value="eth0; rm"' in body and body.count("autofocus aria-invalid") == 1
        assert "<th>Name and interface</th>" in body and "<th>Interface</th>" not in body
        again = _preview6(logged_in_client, plan, iface_s1="eth9").get_data(as_text=True)
        assert "autofocus aria-invalid" not in again

    def test_MU3_the_edit_page_says_an_emptied_interface_is_removed(self, logged_in_client, world):
        """MU 3: "Leave any field at its current value or blank to leave it unchanged" beside a box that removes when blank."""
        body = _text(logged_in_client.get("/subnets/edit6/5"))
        assert "except Interface: emptying that box removes the interface" in body

    def test_MU4_every_interface_hint_says_the_name_goes_to_every_server(self, logged_in_client, world):
        plan = _upload6(logged_in_client)
        review = _text(logged_in_client.get(f"/subnets/import-isc6/review?plan={plan}"))
        assert "goes to every Kea server" in review
        assert EVERY_SERVER in _text(logged_in_client.get("/subnets/add6"))
        assert EVERY_SERVER in _text(logged_in_client.get("/subnets/edit6/5"))

    def test_MU5_a_refused_add_keeps_what_was_typed_once(self, logged_in_client, world):
        """MU 5: a refused Add subnet came back empty."""
        data = {
            "subnet_id": "70",
            "name": "typed-name",
            "cidr": "2001:db8:70::/64",
            "pool": "2001:db8:70::10-2001:db8:70::20",
            "interface": "a b",
        }
        r = logged_in_client.post("/subnets/add6", data=data, follow_redirects=True)
        body = r.get_data(as_text=True)
        for value in ('value="70"', 'value="typed-name"', 'value="2001:db8:70::/64"', 'value="a b"'):
            assert value in body, value
        fresh = logged_in_client.get("/subnets/add6").get_data(as_text=True)
        assert "typed-name" not in fresh

    def test_MU5_the_ipv4_form_too(self, logged_in_client, monkeypatch, db):
        import os

        from jen import extensions

        monkeypatch.setattr(extensions, "KEA_SSH_HOST", "10.0.0.1")
        real = os.path.exists
        monkeypatch.setattr(os.path, "exists", lambda p: True if p == extensions.SSH_KEY_PATH else real(p))
        data = {"subnet_id": "71", "name": "typed-four", "cidr": "not a cidr", "pool": "10.71.0.10-10.71.0.20"}
        r = logged_in_client.post("/subnets/add", data=data, follow_redirects=True)
        body = r.get_data(as_text=True)
        assert 'value="typed-four"' in body and 'value="not a cidr"' in body and 'value="71"' in body

    def test_MU12_a_disabled_button_looks_disabled(self, logged_in_client, world):
        """MU 12: a disabled Confirm & Apply was the same red button."""
        page = logged_in_client.get("/subnets/add6").get_data(as_text=True)
        assert ".btn:disabled, .btn:disabled:hover { opacity: .45; cursor: not-allowed; }" in page


class TestAfterARestartThatFailed:
    def test_MU7_the_waiting_page_says_it_as_long_as_the_daemon_is_down(self, logged_in_client, world, monkeypatch):
        """MU 7: a retry that left one reservation waiting took the "did not restart" sentence off the page, with the daemon still down."""
        from jen.services.kea_store import host_writes

        monkeypatch.setattr(host_writes, "new_goes_to", lambda: host_writes.DATABASE)
        monkeypatch.setattr(host_writes, "kea_add", lambda r: {"result": 1, "text": "no answer"})
        plan = _waiting(logged_in_client, world, monkeypatch)
        _retry(logged_in_client, plan)
        assert "Kea did not restart on them" in _text(logged_in_client.get("/subnets/import-waiting"))
        kea_changeset.resolve_attention(1, "dhcp4", categories=("config-restart-failed",))
        assert "Kea did not restart on them" not in _text(logged_in_client.get("/subnets/import-waiting"))

    def test_MU7_health_names_the_incident_in_words(self, logged_in_client, db):
        from jen.services import health

        assert kea_changeset.record_attention(1, "dhcp4", "restore", "config-restart-failed", server_name="kea-a")
        detail = health._direct_socket_recovery(None).detail
        assert "kea-a (dhcp4): Kea did not restart on a configuration Jen wrote" in detail
        assert "config-restart-failed" not in detail

    def test_MU7_every_category_has_words(self):
        from jen.services import health

        assert set(health._RECOVERY_WORDS) == set(kea_changeset.ATTENTION_CATEGORIES)
        assert all(" " in words for words in health._RECOVERY_WORDS.values())

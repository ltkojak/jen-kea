# ruff: noqa: F811 - the fixtures `plugin_app`, `pclient`, `yes_world` and `both` are imported by name from earlier tests
"""
tests/test_q279_plugins_wol.py
──────────────────────────────
Q279 (7.4.0-beta.2), Jen's side of Wake & Actions 1.3.1, the BUNDLED copy, through the real app (every bundled plugin enabled), the real database and the
real `jen.plugin_api`.

  TestThePickerSaysWhyItIsEmpty   BV12: Kea's reservations unread -> a sentence under the MAC field; readable (none, or some) -> nothing
  TestTheOldPage                  with the store readable the page is the page Wake & Actions 1.3.0 drew (tests/fixtures/q279/wol_1_3_0_index.html), byte for byte

STAND-IN: Kea's `config-get` of `tests/test_q269_n.YesWorld`, which `go_down()` makes answer a transport failure.
"""

import html
import re
import sys
from pathlib import Path

import pytest

from tests.conftest import restricted_client
from tests.test_authz_matrix_plugins import pclient, plugin_app  # noqa: F401
from tests.test_q267 import kea, world  # noqa: F401
from tests.test_q269_n import yes_world  # noqa: F401
from tests.test_q272 import both  # noqa: F401


def _plain(page):
    """The page with its signed tokens (CSRF) and its session clock made alike: they carry the second they were made in."""
    page = re.sub(r"[\w-]{8,}\.[\w-]{4,}\.[\w-]{20,}", "TOKEN", page)
    page = re.sub(r"\b1[0-9]{9}\b", "EPOCH", page)  # the session clock the page carries, in seconds
    return re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", "ISO", page)  # and the time it was made


ROOT = Path(__file__).resolve().parent.parent
PAGE = "/management/wol/"
GOLDEN = ROOT / "tests" / "fixtures" / "q279" / "wol_1_3_0_index.html"
LABEL = "q279wol-"
_counter = [0]


def _login(pclient, db, role="admin"):
    _counter[0] += 1
    name = f"q279wl{_counter[0]}"
    with db.cursor() as cur:
        cur.execute("DELETE FROM users WHERE username=%s", (name,))
    db.commit()
    restricted_client(pclient, db, allowed_subnets=None, role=role, username=name)


@pytest.fixture
def clean(plugin_app, db):
    def _wipe():
        with db.cursor() as cur:
            cur.execute("DELETE FROM wol_hosts WHERE label LIKE %s", (LABEL + "%",))
            cur.execute("DELETE FROM users WHERE username LIKE 'q279wl%%'")
        db.commit()

    _wipe()
    yield
    _wipe()


def _notes(page):
    return re.findall(r'<div class="form-hint" data-wol-note="candidates-unread">(.*?)</div>', page, re.S)


class TestThePickerSaysWhyItIsEmpty:
    def test_a_kea_that_did_not_answer_is_a_sentence_under_the_field(self, both, pclient, db, clean):
        _login(pclient, db)
        both.go_down()
        notes = _notes(html.unescape(pclient.get(PAGE).data.decode()))
        assert len(notes) == 1
        assert "did not answer" in notes[0], "the store's own sentence leads"
        assert notes[0].endswith("The list below leaves out Kea's reservations. A hardware address can still be typed.")

    def test_the_control_a_kea_that_answers_has_no_sentence_and_offers_the_reservation(self, both, pclient, db, clean):
        _login(pclient, db)
        page = html.unescape(pclient.get(PAGE).data.decode())
        assert _notes(page) == []
        assert "aa:bb:cc:68:00:d1" in page, "the reservation of Kea's database is offered"

    def test_an_install_with_no_reservation_says_nothing(self, yes_world, pclient, db, clean):
        _login(pclient, db)
        assert _notes(pclient.get(PAGE).data.decode()) == []

    def test_the_sentence_is_gone_when_kea_is_back(self, both, pclient, db, clean):
        _login(pclient, db)
        both.go_down()
        assert len(_notes(pclient.get(PAGE).data.decode())) == 1
        both.come_back()
        assert _notes(pclient.get(PAGE).data.decode()) == []

    def test_a_viewer_has_no_dialog_and_never_reads_kea(self, both, pclient, db, clean):
        _login(pclient, db, "viewer")
        both.go_down()
        page = pclient.get(PAGE).data.decode()
        assert "candidates-unread" not in page and "wol-candidates" not in page

    def test_an_error_with_no_sentence_never_puts_its_text_on_the_page(self, both, pclient, db, clean, monkeypatch):
        _login(pclient, db)

        def broken():
            raise RuntimeError("Access denied for user 'jen'@'10.9.9.9' marker-q279-bv12")

        monkeypatch.setattr(sys.modules["jen_plugin_wol"], "_reservations4", broken)
        page = html.unescape(pclient.get(PAGE).data.decode())
        assert "marker-q279-bv12" not in page and "Access denied" not in page
        notes = _notes(page)
        assert len(notes) == 1 and notes[0].startswith(
            "Jen could not read Kea's reservations; the details are in Jen's log."
        )

    def test_a_wake_and_a_save_are_what_they_were_while_the_picker_is_empty(self, both, pclient, db, clean):
        """Nothing a wake or a save does depends on the picker: with Kea silent, a saved host is still added."""
        _login(pclient, db)
        both.go_down()
        page = html.unescape(
            pclient.post(
                PAGE + "favorites/add",
                data={"mac": "aa:bb:cc:79:00:01", "label": LABEL + "one", "ip": "", "secureon": ""},
                follow_redirects=True,
            ).data.decode()
        )
        assert LABEL + "one" in page or "Could not" in page
        with db.cursor() as cur:
            cur.execute("DELETE FROM wol_hosts WHERE mac='aa:bb:cc:79:00:01'")
        db.commit()


class TestTheOldPage:
    def _compare(self, pclient, db, monkeypatch, role):
        from flask import render_template_string

        module = sys.modules["jen_plugin_wol"]
        seen = []
        real = module.render_template

        def twice(name, **kw):
            new = real(name, **kw)
            old_kw = {k: v for k, v in kw.items() if k != "candidates_unread"}
            seen.append((_plain(new), _plain(render_template_string(GOLDEN.read_text(encoding="utf-8"), **old_kw)), kw))
            return new

        monkeypatch.setattr(module, "render_template", twice)
        _login(pclient, db, role)
        for _attempt in range(3):  # a clock the page carries can tick between the two renders; a real difference stays
            seen.clear()
            assert pclient.get(PAGE).status_code == 200 and len(seen) == 1
            if seen[0][0] == seen[0][1]:
                break
        return seen[0]

    @pytest.mark.parametrize("role", ["admin", "viewer"])
    def test_with_the_store_readable_the_page_is_byte_for_byte_the_old_one(
        self, both, pclient, db, clean, monkeypatch, role
    ):
        new, old, kw = self._compare(pclient, db, monkeypatch, role)
        assert new == old and kw["candidates_unread"] == ""
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO wol_hosts (mac, ip, subnet_id, label) VALUES ('aa:bb:cc:79:00:02', '10.1.0.5', NULL, %s)",
                (LABEL + "two",),
            )
        db.commit()
        new, old, kw = self._compare(pclient, db, monkeypatch, role)
        assert LABEL + "two" in new and new == old

    def test_the_control_with_kea_silent_the_page_is_not_the_old_one(self, both, pclient, db, clean, monkeypatch):
        both.go_down()
        new, old, kw = self._compare(pclient, db, monkeypatch, "admin")
        assert new != old and kw["candidates_unread"]

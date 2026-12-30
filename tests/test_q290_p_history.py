"""Q290, lane P: rows PC and QA 3 of the pass on 7.4.2 (`pass/reports/q289.md`), the pages of Config history.

PC: a waiting change that the switch to File over SSH ended on purpose was shown as one whose record could not be read. QA 3: the Restore question said Kea restarts on a Live API server, where
it does not. The pages are rendered by their routes from real rows (these tests need the test database).
"""

import pytest

from jen import extensions
from jen.models.db import jen_db
from jen.services import config_revisions as rev

SID = 7292
ENDED_TITLE = (
    "a waiting change that was ended on purpose when this server was switched to File over SSH; nothing was sent to Kea"
)
ENDED_SAID = "This is a waiting change that was ended on purpose when this server was switched to File over SSH; nothing was sent to Kea."
UNREADABLE_SAID = "could not be read as a configuration"


def _wipe():
    with jen_db() as db, db.cursor() as cur:
        cur.execute("DELETE FROM kea_config_revisions WHERE server_id=%s", (SID,))


@pytest.fixture(autouse=True)
def _clean():
    _wipe()
    yield
    _wipe()


@pytest.fixture
def server(monkeypatch):
    s = {"id": SID, "name": "kea-h", "ssh_host": "10.0.0.5", "ssh_user": "kea", "api_url": "http://127.0.0.1:9/"}
    monkeypatch.setattr(extensions, "KEA_SERVERS", [s])
    return s


def waiting(summary="edit subnet 1", service="dhcp4", kind="kea", source="pending", cfg=None):
    cfg = cfg if cfg is not None else {"Dhcp4": {"valid-lifetime": 7000}}
    rid = rev.record(SID, service, cfg, "d" * 64, summary, hash_kind=kind, source=source)
    assert rid
    return rid


def history(client, service="dhcp4"):
    r = client.get(f"/servers/{SID}/config-history?service={service}")
    assert r.status_code == 200
    return r.get_data(as_text=True)


def detail(client, rid):
    r = client.get(f"/servers/{SID}/config-history/{rid}")
    assert r.status_code == 200
    return r.get_data(as_text=True)


class TestAChangeEndedOnPurpose:
    def test_pc_it_is_marked_ended_and_never_unreadable(self, logged_in_client, server):
        """Row PC. Before: the badge "damaged" and "could not be read as a configuration" for a change the operator ended."""
        rid = waiting()
        assert rev.end_on_purpose(rid, "edit subnet 1")
        row = rev.get(rid)
        assert (row["source"], row["summary"]) == ("damaged", "ended by the switch to File over SSH: edit subnet 1")
        page = history(logged_in_client)
        assert f'title="{ENDED_TITLE}">ended</span>' in page and ">damaged</span>" not in page
        page = detail(logged_in_client, rid)
        assert ENDED_SAID in page and UNREADABLE_SAID not in page

    def test_pc_control_a_record_that_could_not_be_read_reads_as_before(self, logged_in_client, server):
        rid = waiting()
        assert rev.mark_damaged(rid)
        assert rev.get(rid)["summary"] == "edit subnet 1", "no summary given: the row's own stays"
        assert ">damaged</span>" in history(logged_in_client) and ">ended</span>" not in history(logged_in_client)
        page = detail(logged_in_client, rid)
        assert UNREADABLE_SAID in page and ENDED_SAID not in page

    def test_pc_the_summary_is_cut_to_the_column(self, server):
        rid = waiting("x" * 255)
        assert rev.end_on_purpose(rid, "x" * 255)
        assert rev.get(rid)["summary"] == (rev.ENDED_BY_SWITCH + "x" * 255)[:255]

    def test_pc_a_row_put_back_to_waiting_loses_the_words(self, server):
        """The switch that does not come about puts the record back (`unsettled_again`): it is waiting, and says nothing of an end."""
        rid = waiting()
        rev.end_on_purpose(rid, "edit subnet 1")
        assert rev.finish(rid, source="pending", sha256="d" * 64)
        row = rev.get(rid)
        assert (row["source"], row["summary"]) == ("pending", "edit subnet 1")

    def test_pc_control_finish_keeps_a_summary_that_has_no_such_words(self, server):
        rid = waiting("a: b")
        rev.mark_damaged(rid)
        assert rev.finish(rid, source="pending", sha256="d" * 64)
        assert rev.get(rid)["summary"] == "a: b"


class TestTheRestoreQuestion:
    """Row QA 3."""

    def test_qa3_over_the_api_nothing_restarts(self, logged_in_client, server):
        server["config_transport"] = "api"
        page = detail(logged_in_client, waiting(source="external"))
        assert '? Kea is not restarted: the change is sent over its API."' in page, page[-3000:]
        assert "and restart Kea?" not in page and "Restore &amp; Restart Kea" not in page
        assert "restarts Kea" not in page and "-t</code>" not in page

    def test_qa3_control_over_ssh_kea_restarts(self, logged_in_client, server):
        page = detail(logged_in_client, waiting(source="external", kind="raw"))
        assert 'to kea-h and restart Kea?"' in page and "Restore &amp; Restart Kea" in page
        assert "Re-applies this exact config to kea-h and restarts Kea." in page
        assert "they are kept" not in page

    def test_pw_over_ssh_a_revision_from_the_api_says_what_is_kept(self, logged_in_client, server):
        page = detail(logged_in_client, waiting(source="external"))
        assert "where the file on the host has them, they are kept." in page
        assert "exact config" not in page


SUPERSEDED_TITLE = "a waiting change that a restore superseded before it was settled"
SUPERSEDED_SAID = "This is a waiting change that a restore superseded before it was settled."


class TestASupersededChange:
    """Row QP: a record a restore was placed over was marked `damaged` and shown as one that could not be read."""

    def test_qp_it_says_superseded_and_never_unreadable(self, logged_in_client, server):
        rid = waiting()
        assert rev.supersede(rid, "edit subnet 1")
        row = rev.get(rid)
        assert (row["source"], row["summary"]) == ("damaged", "superseded by a later change: edit subnet 1")
        page = history(logged_in_client)
        assert f'title="{SUPERSEDED_TITLE}">superseded</span>' in page and ">damaged</span>" not in page
        page = detail(logged_in_client, rid)
        assert SUPERSEDED_SAID in page and UNREADABLE_SAID not in page and ENDED_SAID not in page

    def test_qp_control_a_record_that_could_not_be_read_still_says_so(self, logged_in_client, server):
        rid = waiting()
        assert rev.mark_damaged(rid)
        page = history(logged_in_client)
        assert ">damaged</span>" in page and ">superseded</span>" not in page
        page = detail(logged_in_client, rid)
        assert UNREADABLE_SAID in page and SUPERSEDED_SAID not in page

    def test_qp_a_row_put_back_to_waiting_loses_the_words(self, server):
        """A restore that ends before anything is sent puts the record back (`_as_it_was`): it is waiting again."""
        rid = waiting()
        rev.supersede(rid, "edit subnet 1")
        assert rev.finish(rid, source="pending", sha256="d" * 64)
        row = rev.get(rid)
        assert (row["source"], row["summary"]) == ("pending", "edit subnet 1")


UNREPORTED_SAID = (
    "This revision was taken from Kea's API, which does not report the bytes of option 43 at subnet 1: "
    'this copy has "" there, whether or not Kea served bytes there.'
)


def holder_cfg(data):
    """Option 43 (a "holder": Kea's API answers "" for it whether or not it has bytes) at subnet 1."""
    subnet = {"id": 1, "subnet": "10.0.0.0/24", "option-data": [{"code": 43, "data": data}]}
    return {"Dhcp4": {"subnet4": [subnet]}}


class TestARevisionThatCannotHoldBytes:
    """Row QO: a revision taken from Kea's API was downloaded with "" where Kea reports no bytes, with no word about it."""

    def test_qo_the_page_names_what_the_copy_does_not_hold(self, logged_in_client, server):
        rid = waiting(source="external", cfg=holder_cfg(""))
        page = detail(logged_in_client, rid)
        assert UNREPORTED_SAID in page and 'id="revision-unreported"' in page, page[-4000:]
        # the download is unchanged
        r = logged_in_client.get(f"/servers/{SID}/config-history/{rid}/download")
        assert r.get_json()["Dhcp4"]["subnet4"][0]["option-data"] == [{"code": 43, "data": ""}]

    def test_qo_control_a_file_revision_says_nothing(self, logged_in_client, server):
        page = detail(logged_in_client, waiting(source="external", kind="raw", cfg=holder_cfg("")))
        assert 'id="revision-unreported"' not in page and "whether or not Kea served bytes" not in page

    def test_qo_control_a_revision_that_names_nothing_says_nothing(self, logged_in_client, server):
        page = detail(logged_in_client, waiting(source="external", cfg=holder_cfg("01:02")))
        assert 'id="revision-unreported"' not in page and "whether or not Kea served bytes" not in page


class TestTheDeleteQuestionOfTheOptionsTable:
    """Row QA 3, the Options page. The route passes `write_modes`, one word per server a change goes to; the template is rendered here on its own."""

    @pytest.mark.parametrize(
        "modes, said",
        [
            (["api"], "Kea is not restarted: the change is sent over its API."),
            (["api", "api"], "Kea is not restarted: the change is sent over its API."),
            (["file"], "Kea restarts."),
            (["api", "file"], "Kea restarts on a server changed over SSH; a server on Live API is not restarted."),
            (None, "Kea restarts."),
        ],
        ids=["api", "two-api", "file", "mixed", "not-passed"],
    )
    def test_qa3_the_question_says_what_happens(self, app, modes, said):
        from flask import render_template

        row = {"name": "domain-name", "code": 15, "managed": False, "shown": "lab", "data": "lab"}
        context = {"level": "global", "key": "", "rows": [row], "catalog": [], "read_only": False}
        if modes is not None:
            context["write_modes"] = modes
        with app.test_request_context("/subnets/options"):
            page = render_template("_dhcp_options_table.html", **context)
        assert f'data-confirm="Remove domain-name (code 15) from this level? {said}"' in page, page[-3000:]

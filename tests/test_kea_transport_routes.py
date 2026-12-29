"""
tests/test_kea_transport_routes.py
──────────────────────────────────
Q212 (BB10) - the five routes of the per-server card (the probe, the switch, the helper's grant and its inverse, "I have fixed it") against the five principals: an anonymous caller, a viewer, an admin
scoped to a subnet, an admin with no scope and a superadmin. Only the superadmin reaches the work; the four that change something also ask for a recent confirmation of the password. The work is
stubbed (nothing here talks to a daemon or a host) - the walk asks WHO gets there, `tests/test_transport_switch.py` and `tests/test_kea_api_probe.py` ask what happens when they do.
"""

from datetime import datetime, timedelta, timezone

import pytest

from jen import extensions
from tests.conftest import restricted_client

SERVER = {"id": 3, "name": "kea-c", "api_url": "http://127.0.0.1:9/", "ssh_host": "10.0.0.3", "config_transport": "off"}

ROUTES = [
    (
        "/settings/infrastructure/probe-kea-config/3",
        "fetch",
    ),  # (Q222, AG9) the step-up in its fetch form: 401 JSON naming the confirmation page
    ("/settings/infrastructure/kea-transport/3", True),
    ("/settings/infrastructure/allow-config-write/3", True),
    ("/settings/infrastructure/deny-config-write/3", True),
    ("/settings/infrastructure/config-write-fixed/3", True),
    ("/settings/infrastructure/settle-pending-change/3", True),
]


@pytest.fixture
def worked(monkeypatch):
    """Every piece of work the five routes can reach, replaced by a recorder: a request that gets through the gates is visible, one that does not leaves it empty."""
    calls = []
    monkeypatch.setattr(extensions, "KEA_SERVERS", [SERVER])
    monkeypatch.setattr(
        "jen.services.kea_api_config.probe", lambda *a, **k: calls.append("probe") or {"config_api": True}
    )
    monkeypatch.setattr(
        "jen.services.kea_transport_switch.switch",
        lambda *a, **k: (
            calls.append("switch") or {"ok": True, "level": "success", "line": "switched", "from": "off", "to": "api"}
        ),
    )
    for name in ("allow_config_write", "deny_config_write"):
        monkeypatch.setattr(
            f"jen.services.kea_host.{name}",
            lambda *a, _n=name, **k: calls.append(_n) or {"ok": True, "changed": False, "detail": "x"},
        )
    monkeypatch.setattr("jen.services.kea_api_config.stored_probe", lambda sid: {"refused": "denied", "at": "T"})
    monkeypatch.setattr("jen.services.kea_api_config.clear_refusal", lambda sid: calls.append("fixed") or True)
    monkeypatch.setattr(
        "jen.services.kea_api_config.settle_pending",
        lambda *a, **k: calls.append("settle") or (["a change was finished now"], True),
    )
    monkeypatch.setattr("jen.services.capabilities.invalidate", lambda *a, **k: None)
    return calls


def _post(client, url):
    return client.post(url, data={"transport": "api", "probe_at": "T"}, follow_redirects=False)


class TestOnlyASuperadminGetsThere:
    @pytest.mark.parametrize(("url", "_step_up"), ROUTES)
    def test_an_anonymous_caller_is_sent_to_sign_in(self, client, worked, url, _step_up):
        r = _post(client, url)
        assert r.status_code in (301, 302, 401) and worked == []
        if r.status_code in (301, 302):
            assert "login" in r.headers["Location"]

    @pytest.mark.parametrize(("url", "_step_up"), ROUTES)
    @pytest.mark.parametrize("role", ["viewer", "admin"])
    def test_a_viewer_and_an_admin_are_refused(self, client, db, worked, url, _step_up, role):
        restricted_client(client, db, None, role=role, username=f"{role}-q212")
        r = _post(client, url)
        assert r.status_code in (302, 403) and worked == []

    @pytest.mark.parametrize(("url", "_step_up"), ROUTES)
    def test_an_admin_scoped_to_a_subnet_is_refused(self, client, db, worked, url, _step_up):
        restricted_client(client, db, [1], role="admin", username="scoped-q212")
        r = _post(client, url)
        assert r.status_code in (302, 403) and worked == []

    @pytest.mark.parametrize(("url", "_step_up"), ROUTES)
    def test_a_superadmin_gets_to_the_work(self, logged_in_client, worked, url, _step_up):
        r = _post(logged_in_client, url)
        assert r.status_code in (200, 302) and worked, (url, r.status_code)


class TestTheFourThatChangeSomethingAskForARecentConfirmation:
    @pytest.mark.parametrize(("url", "needs"), ROUTES)
    def test_a_stale_confirmation_stops_it_before_any_work(self, logged_in_client, worked, url, needs):
        with logged_in_client.session_transaction() as sess:
            sess["auth_at"] = (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat()
        r = _post(logged_in_client, url)
        if needs == "fetch":
            # (Q222, AG9) the readiness check reaches the Kea host, stores what the gate answers from and can clear a remembered refusal: it asks for the confirmation like its siblings, as JSON
            assert r.status_code == 401 and r.is_json and r.get_json().get("reauth") and worked == []
        else:
            assert needs and r.status_code == 302 and "reauth" in r.headers["Location"] and worked == []

    def test_an_unknown_server_is_a_message_not_an_error(self, logged_in_client, worked):
        r = _post(logged_in_client, "/settings/infrastructure/kea-transport/99")
        assert r.status_code == 302 and worked == []


class TestAConsentIsAnActNotAClick:
    """Q217 BG2 / CFG-003 (Q216 AA1 moved here). The consent is the SWITCH POST: given for the facts the operator READ (the form carries the stored probe's `at` as `probe_at`), by a superadmin who
    confirmed the password recently, for the consents named by the boxes ticked. The readiness check reads and records nothing."""

    def test_the_readiness_check_records_no_consent(self, logged_in_client, worked, monkeypatch):
        seen = {}
        monkeypatch.setattr(
            "jen.services.kea_api_config.probe",
            lambda server, service="dhcp4", **k: seen.update(k) or {"config_api": True},
        )
        logged_in_client.post(
            "/settings/infrastructure/probe-kea-config/3", data={"consent": "1", "consent_rendering": "1"}
        )
        assert seen == {}  # no consent, no consents: the route does not even read them

    def test_the_readiness_check_leaves_an_audit_row(self, logged_in_client, worked, monkeypatch):
        """Q222 (AG9): a run of the check is on the record - who asked the host, and what it answered."""
        rows = []
        monkeypatch.setattr(
            "jen.models.user.audit", lambda action, entity, details="": rows.append((action, entity, details))
        )
        r = logged_in_client.post("/settings/infrastructure/probe-kea-config/3")
        assert r.status_code == 200 and worked == ["probe"]
        assert rows == [
            (
                "KEA_READINESS_CHECKED",
                "server:3",
                "kea-c: readiness check; daemon over the API: yes; file is the daemon's: None",
            )
        ]

    def test_a_stale_confirmation_stops_the_switch_before_any_work(self, logged_in_client, worked):
        with logged_in_client.session_transaction() as sess:
            sess["auth_at"] = (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat()
        r = _post(logged_in_client, "/settings/infrastructure/kea-transport/3")
        assert r.status_code == 302 and "reauth" in r.headers["Location"] and worked == []

    def test_a_switch_for_facts_that_are_not_the_stored_ones_is_refused(self, logged_in_client, worked):
        r = logged_in_client.post(
            "/settings/infrastructure/kea-transport/3",
            data={"transport": "api", "probe_at": "OLD", "consent_rendering": "1"},
            follow_redirects=True,
        )
        assert worked == [] and b"readiness check was refreshed" in r.data

    def test_a_switch_with_no_facts_at_all_is_refused(self, logged_in_client, worked):
        r = logged_in_client.post(
            "/settings/infrastructure/kea-transport/3", data={"transport": "api", "consent_rendering": "1"}
        )
        assert worked == [] and r.status_code == 302

    def test_the_consents_recorded_are_the_boxes_ticked(self, logged_in_client, worked, monkeypatch):
        seen = {}
        monkeypatch.setattr(
            "jen.services.kea_transport_switch.switch",
            lambda server, target, consents=(), actor="", **k: (
                seen.update(target=target, consents=set(consents))
                or {
                    "ok": True,
                    "level": "success",
                    "line": "switched",
                    "from": "file",
                    "to": "api",
                    "consents": sorted(consents),
                }
            ),
        )
        logged_in_client.post(
            "/settings/infrastructure/kea-transport/3",
            data={"transport": "api", "probe_at": "T", "consent_rendering": "1", "bogus": "1"},
        )
        assert seen == {"target": "api", "consents": {"consent_rendering"}}

    def test_a_switch_to_the_file_or_to_read_only_needs_no_facts(self, logged_in_client, worked):
        logged_in_client.post("/settings/infrastructure/kea-transport/3", data={"transport": "off"})
        assert worked == ["switch"]

    @pytest.mark.parametrize("target", ["file", "off", "api"])
    def test_probe_at_is_checked_for_every_act_that_carries_a_consent(self, logged_in_client, worked, target):
        """Q218 BH3 c (AC18): a consent is given for the facts whose time the form carries, whatever the target - `discard_file_edit` on a switch to File over SSH was bound to no facts' time."""
        r = logged_in_client.post(
            "/settings/infrastructure/kea-transport/3",
            data={"transport": target, "probe_at": "OLD", "discard_file_edit": "1"},
            follow_redirects=True,
        )
        assert worked == [] and b"readiness check was refreshed" in r.data
        logged_in_client.post(
            "/settings/infrastructure/kea-transport/3",
            data={"transport": target, "probe_at": "T", "discard_file_edit": "1"},
        )
        assert worked == ["switch"], "the same act with the facts' own time goes through"

    def test_the_audit_row_prints_the_recorded_consents(self, logged_in_client, worked, monkeypatch):
        """Q218 BH3 e (AC13): the row names what was RECORDED (and what was ignored), never the set the form submitted."""
        rows = []
        monkeypatch.setattr("jen.models.user.audit", lambda action, entity, details="": rows.append((action, details)))
        monkeypatch.setattr(
            "jen.services.kea_transport_switch.switch",
            lambda server, target, consents=(), actor="", **k: {
                "ok": True,
                "level": "success",
                "line": "switched",
                "from": "off",
                "to": "api",
                "consents": ["consent_rendering"],
                "ignored": ["discard_file_edit"],
            },
        )
        logged_in_client.post(
            "/settings/infrastructure/kea-transport/3",
            data={"transport": "api", "probe_at": "T", "consent_rendering": "1", "discard_file_edit": "1"},
        )
        details = [d for a, d in rows if a == "KEA_TRANSPORT_SWITCHED"]
        assert details and "consents: consent_rendering" in details[0] and "ignored: discard_file_edit" in details[0]
        assert "consents: consent_rendering, discard_file_edit" not in details[0]


class TestATickWithoutAStoredResultNamesTheCheck:
    """Q219 BI3 c (AD7): a tick that arrives for a server with NO stored readiness result has no facts to be given for, and the sentence names the way out - the check - instead of sending the operator
    to "refresh" something that never existed. 3 targets x tick/no tick x stored/none = 12 cells: the switch runs unless a consent (or a switch to Live API) arrives with nothing stored."""

    @pytest.mark.parametrize("stored", [True, False], ids=["stored", "none stored"])
    @pytest.mark.parametrize("tick", [True, False], ids=["ticked", "not ticked"])
    @pytest.mark.parametrize("target", ["api", "file", "off"])
    def test_the_twelve_cells(self, logged_in_client, worked, monkeypatch, target, tick, stored):
        monkeypatch.setattr("jen.services.kea_api_config.stored_probe", lambda sid: {"at": "T"} if stored else None)
        data = {"transport": target, "probe_at": "T"}
        if tick:
            data["discard_file_edit"] = "1"
        r = logged_in_client.post("/settings/infrastructure/kea-transport/3", data=data, follow_redirects=True)
        must_check = (target == "api" or tick) and not stored
        if must_check:
            assert worked == [], (target, tick, stored)
            assert b"run the readiness check first (press Run check under Readiness check on the card)" in r.data, (
                r.data[:300]
            )
        else:
            assert worked == ["switch"], (target, tick, stored)


class TestIHaveFixedItIsForAServerNothingCanProve:
    def test_a_server_whose_host_can_prove_it_is_sent_to_the_check(self, logged_in_client, worked, monkeypatch):
        monkeypatch.setattr(
            "jen.services.kea_api_config.stored_probe", lambda sid: {"refused": "denied", "write": {"may_write": False}}
        )
        r = logged_in_client.post("/settings/infrastructure/config-write-fixed/3", follow_redirects=False)
        assert r.status_code == 302 and "fixed" not in worked


class TestTheSettleRouteWorksUnderTheLockAndIsAudited:
    def test_it_settles_and_says_what_was_done(self, logged_in_client, worked):
        r = logged_in_client.post("/settings/infrastructure/settle-pending-change/3", follow_redirects=True)
        assert r.status_code == 200 and worked == ["settle"] and b"finished now" in r.data

    def test_a_young_change_flashes_warning(self, logged_in_client, worked, monkeypatch):
        monkeypatch.setattr(
            "jen.services.kea_api_config.settle_pending",
            lambda *a, **k: (["a change of T is in progress; it is not settled until it has had 120 s"], False),
        )
        r = logged_in_client.post("/settings/infrastructure/settle-pending-change/3", follow_redirects=True)
        assert r.status_code == 200 and b"in progress" in r.data and b"alert-warning" in r.data

    @pytest.mark.parametrize(
        ("form", "expected"),
        [
            ({}, False),
            ({"discard_file_edit": "1"}, True),
            ({"discard_file_edit": "on"}, False),
            ({"discard_file_edit": ""}, False),
        ],
    )
    def test_the_box_is_the_operators_word_and_only_the_consent_value_is_one(
        self, logged_in_client, worked, monkeypatch, form, expected
    ):
        """Q221 (AE11): the box beside *Settle it now* reaches `settle_pending` as `discard`, only for `write_mode.CONSENT_VALUE`, and the audit row says it was ticked."""
        from jen.services import write_mode as words

        assert words.CONSENT_VALUE == "1"
        seen, audits = [], []
        monkeypatch.setattr(
            "jen.services.kea_api_config.settle_pending",
            lambda server, service, **k: seen.append(k) or (["a change was finished now"], True),
        )
        monkeypatch.setattr("jen.models.user.audit", lambda *a, **k: audits.append(a))
        r = logged_in_client.post("/settings/infrastructure/settle-pending-change/3", data=form, follow_redirects=True)
        # (Q289, D7) the route also passes the consent for values Kea does not report; no such box was ticked here
        assert r.status_code == 200 and seen == [{"discard": expected, "replace": ""}]
        settled = [a for a in audits if a and a[0] == "KEA_PENDING_CHANGE_SETTLED"]
        assert len(settled) == 1 and settled[0][2].startswith("discard_file_edit ticked; ") is expected

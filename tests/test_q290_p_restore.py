# ruff: noqa: F811 - the fixtures are imported from the API tests and asked for by name
"""Q290, lane P: rows PW and PF of the pass on 7.4.2 (`pass/reports/q289.md`), the restore of Config history.

PW: a revision taken from Kea's API says "" for the bytes of a value the daemon does not report; on File over SSH it was written over a file that had them, and they were gone
(`unreported_keep.keep`). PF: two changes of `routes/servers.py` that no test noticed. The Kea host is the helper fake, the Live API daemon the stateful fake; each test names its row, and
each fix has a control. The revision store and the audit log are the real ones (these tests need the test database).
"""

import copy

import pytest

from jen import extensions
from jen.models.db import jen_db
from jen.services import config_revisions as rev
from jen.services import kea_changeset as cs
from jen.services import kea_host, unreported_keep
from tests import _kea_api_world as world
from tests._kea_host_fakes import FakeHelper
from tests.e2e._fake_kea_server import TWO_SUBNET_DHCP4, StatefulKeaServer
from tests.test_kea_api_config import probes, refusal  # noqa: F401  (fixtures)

SID = 7290
BYTES = "01040A000001"
ECHO = {
    "always-send": False,
    "code": 43,
    "csv-format": False,
    "data": "",
    "name": "vendor-encapsulated-options",
    "never-send": False,
    "space": "dhcp4",
}
WHAT = "option 43 at subnet 1"


def document(option_data=None, *, lifetime=4000, top="Dhcp4"):
    out = {top: copy.deepcopy(TWO_SUBNET_DHCP4)}
    out[top]["valid-lifetime"] = lifetime
    if option_data is not None:
        out[top]["subnet4"][0]["option-data"] = copy.deepcopy(option_data)
    return out


def data_of(cfg):
    return cfg["Dhcp4"]["subnet4"][0]["option-data"][0].get("data")


class TestKeep:
    """Row PW: the pure function."""

    def test_pw_the_bytes_the_file_has_are_kept(self):
        revision, file = document([ECHO], lifetime=7000), document([dict(ECHO, data=BYTES)])
        before = copy.deepcopy((revision, file))
        cfg, kept = unreported_keep.keep(revision, file, "dhcp4")
        assert data_of(cfg) == BYTES and cfg["Dhcp4"]["valid-lifetime"] == 7000
        assert [(x.code, x.where) for x in kept] == [(43, "subnet 1")]
        assert (revision, file) == before, "neither argument is changed"
        cfg["Dhcp4"]["subnet4"][0]["option-data"][0]["data"] = ""
        assert cfg == revision, "nothing differs but the kept entry"

    @pytest.mark.parametrize(
        "file_entries", [[ECHO], [{"code": 43}], []], ids=["empty-data", "no-data-key", "no-entry"]
    )
    def test_pw_control_a_file_without_bytes_leaves_the_revision_as_it_is(self, file_entries):
        revision = document([ECHO])
        cfg, kept = unreported_keep.keep(revision, document(file_entries), "dhcp4")
        assert cfg == revision and kept == []

    def test_pw_control_a_place_the_file_lacks(self):
        revision = document([ECHO])
        file = document([dict(ECHO, data=BYTES)])
        file["Dhcp4"]["subnet4"][0]["id"] = 99
        cfg, kept = unreported_keep.keep(revision, file, "dhcp4")
        assert data_of(cfg) == "" and kept == []

    def test_pw_two_reservations_of_one_subnet_are_told_apart(self):
        """Both are "a reservation of subnet 1": one has bytes in the file and the other none."""
        have = {"hw-address": "aa:bb:cc:dd:ee:01", "option-data": [copy.deepcopy(ECHO)]}
        lack = {"hw-address": "aa:bb:cc:dd:ee:02", "option-data": [copy.deepcopy(ECHO)]}
        revision, file = document(), document()
        revision["Dhcp4"]["subnet4"][0]["reservations"] = [have, lack]
        file["Dhcp4"]["subnet4"][0]["reservations"] = [
            copy.deepcopy(lack),
            {"hw-address": "AA:BB:CC:DD:EE:01", "option-data": [dict(ECHO, data=BYTES)]},
        ]
        cfg, kept = unreported_keep.keep(revision, file, "dhcp4")
        first, second = cfg["Dhcp4"]["subnet4"][0]["reservations"]
        assert first["option-data"][0]["data"] == BYTES and second["option-data"][0]["data"] == ""
        assert len(kept) == 1

    def test_pw_dhcp6_option_45(self):
        echo = {"code": 45, "space": "dhcp6", "data": "", "csv-format": False}
        revision = {"Dhcp6": {"option-data": [copy.deepcopy(echo)]}}
        file = {"Dhcp6": {"option-data": [dict(echo, data="0001")]}}
        cfg, kept = unreported_keep.keep(revision, file, "dhcp6")
        assert cfg["Dhcp6"]["option-data"][0]["data"] == "0001" and [x.code for x in kept] == [45]

    @pytest.mark.parametrize("file", [None, {}, {"Dhcp6": {}}])
    def test_pw_no_file_or_no_section_changes_nothing(self, file):
        revision = document([ECHO])
        assert unreported_keep.keep(revision, file, "dhcp4") == (revision, [])
        assert unreported_keep.keep(revision, revision, "d2") == (revision, [])


def _wipe():
    with jen_db() as db, db.cursor() as cur:
        cur.execute("DELETE FROM kea_config_revisions WHERE server_id=%s", (SID,))


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    from jen.models import user

    monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal", lambda server, cfg: "")
    monkeypatch.setattr("jen.services.investigation_logging.restore_window", lambda server, now=None: "")
    before = user.get_global_setting(cs.ATTENTION_KEY, "")
    user.set_global_setting(cs.ATTENTION_KEY, "")
    _wipe()
    yield
    _wipe()
    user.set_global_setting(cs.ATTENTION_KEY, before)


@pytest.fixture
def host(monkeypatch):
    """A File over SSH server whose file has raw option 43 at subnet 1."""
    server = {"id": SID, "name": "kea-q290", "ssh_host": "10.0.0.5", "ssh_user": "kea"}
    monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
    helper = FakeHelper()
    helper.configs[(SID, "dhcp4")] = document([dict(ECHO, data=BYTES)])
    helper.shas[(SID, "dhcp4")] = "sha-file"

    def apply(_server, _op, payload):
        helper.configs[(SID, "dhcp4")] = copy.deepcopy(payload["config"])
        helper.shas[(SID, "dhcp4")] = "sha-new"
        return {"ok": True, "sha256": "sha-new"}

    helper.responses["apply-config"] = apply
    helper.responses["test-config"] = {"ok": True}
    helper.responses["service"] = {"ok": True, "unit": "kea-dhcp4-server", "state": "active"}
    monkeypatch.setattr(kea_host, "helper_call", helper.helper_call)
    monkeypatch.setattr(kea_host, "record_helper_status", lambda *a, **k: None)
    return helper


def revision(kind="kea", option_data=None, *, latest="kea"):
    """The revision to restore: taken from the API (`kind`) with no value for option 43. `latest`: the newest row is that one, or a `raw` record of the file as it is."""
    cfg = document([ECHO] if option_data is None else option_data, lifetime=7000)
    target = rev.record(SID, "dhcp4", cfg, f"digest-of-{kind}", "the one to restore", hash_kind=kind, source="external")
    if latest == "raw":
        rev.record(SID, "dhcp4", document([dict(ECHO, data=BYTES)]), "sha-file", "what runs", hash_kind="raw")
    return target


def restore(client, rev_id):
    return client.post(f"/servers/{SID}/config-history/{rev_id}/restore", follow_redirects=True).data.decode()


def audit_line():
    with jen_db() as db, db.cursor() as cur:
        cur.execute("SELECT details FROM audit_log WHERE action='RESTORE_KEA_CONFIG' ORDER BY id DESC LIMIT 1")
        return (cur.fetchone() or {}).get("details") or ""


def written(helper):
    return [p for _s, op, p in helper.calls if op == "apply-config"]


KEPT = f"The bytes of {WHAT} were kept as the file had them: this revision was taken from Kea&#39;s API, which does not report them."


class TestARestoreOnFileOverSSH:
    @pytest.mark.parametrize("latest", ["kea", "raw"])
    def test_pw_the_file_keeps_its_bytes_and_the_line_says_so(self, logged_in_client, host, latest):
        """Row PW. Control run on 28e19074: the file's `01040A000001` became `""` and the line said only "Restored revision ... and restarted Kea."."""
        page = restore(logged_in_client, revision(latest=latest))
        assert data_of(host.configs[(SID, "dhcp4")]) == BYTES, page[-3000:]
        assert host.configs[(SID, "dhcp4")]["Dhcp4"]["valid-lifetime"] == 7000
        assert KEPT in page and "Restored revision" in page, page[-3000:]
        assert written(host)[0]["expect_sha256"] == "sha-file"
        tested = [p for _s, op, p in host.calls if op == "test-config"]
        assert data_of(tested[0]["config"]) == BYTES, "the document tested is the document written"
        assert audit_line().endswith(f"; kept the file's bytes of {WHAT}")

    def test_pw_control_a_raw_revision_is_written_exactly(self, logged_in_client, host):
        page = restore(logged_in_client, revision("raw", latest="raw"))
        assert data_of(host.configs[(SID, "dhcp4")]) == "", page[-3000:]
        assert "were kept" not in page and "kept the file" not in audit_line()

    def test_pw_control_nothing_to_keep(self, logged_in_client, host):
        host.configs[(SID, "dhcp4")] = document([ECHO])
        page = restore(logged_in_client, revision(latest="raw"))
        assert data_of(host.configs[(SID, "dhcp4")]) == "" and "Restored revision" in page, page[-3000:]
        assert "were kept" not in page and "kept the file" not in audit_line()

    def test_pw_a_file_that_cannot_be_read_is_not_written(self, logged_in_client, host, monkeypatch):
        target = revision()
        monkeypatch.setattr(
            kea_host,
            "helper_call",
            lambda server, op, payload=None, timeout=60: (
                {"ok": False, "error": "unreadable", "detail": "permission denied"}
                if op == "read-config"
                else host.helper_call(server, op, payload, timeout)
            ),
        )
        page = restore(logged_in_client, target)
        assert "Jen could not read the configuration file on kea-q290" in page, page[-3000:]
        assert "Nothing was written." in page and written(host) == []

    def test_pw_a_file_that_is_not_there_has_no_bytes_to_keep(self, logged_in_client, host):
        host.configs.pop((SID, "dhcp4"))
        page = restore(logged_in_client, revision())
        assert "Restored revision" in page and len(written(host)) == 1, page[-3000:]

    def test_pw_a_file_that_changed_after_its_bytes_were_read_is_not_written(self, logged_in_client, host, monkeypatch):
        target = revision()
        reads = []

        def helper_call(server, op, payload=None, timeout=60):
            out = host.helper_call(server, op, payload, timeout)
            if op == "read-config":
                reads.append(out)
                host.shas[(SID, "dhcp4")] = "sha-edited-by-hand"
            return out

        monkeypatch.setattr(kea_host, "helper_call", helper_call)
        page = restore(logged_in_client, target)
        assert len(reads) == 2 and written(host) == [], page[-3000:]
        assert "changed since this page loaded" in page

    def test_pw_a_restart_that_fails_still_says_what_was_kept(self, logged_in_client, host):
        host.responses["service"] = {"ok": False, "detail": "the unit failed"}
        page = restore(logged_in_client, revision())
        assert "restart Kea manually" in page and KEPT in page, page[-3000:]


# ── PF: the restore over the API ─────────────────────────────────────────────


@pytest.fixture
def daemon(monkeypatch, refusal):
    """A Live API server whose daemon has no option 43 now; its revisions hold one Kea did not report."""
    cfg = document()
    cfg["Dhcp4"]["lease-database"] = {"type": "mysql", "user": "kea", "password": "x"}
    fake = StatefulKeaServer(cfg["Dhcp4"])
    fake.start()
    monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
    world.install_wait(monkeypatch, fake)
    server = {
        "id": SID,
        "name": "kea-q290",
        "api_url": fake.url,
        "api_user": "",
        "api_pass": "",
        "config_transport": "api",
    }
    monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
    yield fake
    fake.stop()


def stored_revision(source):
    return rev.record(SID, "dhcp4", document([ECHO], lifetime=7000), "d" * 64, "x", hash_kind="kea", source=source)


class TestARestoreOverTheAPI:
    def test_pf_what_was_left_out_is_said(self, logged_in_client, daemon):
        """Row PF. Mutation: in `routes/servers.py`, `if res.get("left_out"):` -> `if False:` (this test goes red: the warning is gone)."""
        page = restore(logged_in_client, stored_revision("jen"))
        assert "Restored revision" in page, page[-3000:]
        assert f"put back without the bytes of {WHAT}" in page, page[-3000:]

    @pytest.mark.parametrize("source", ["external", "baseline"])
    def test_pf_a_revision_jen_did_not_write_is_refused(self, logged_in_client, daemon, source):
        """Row PF. Mutation: in `routes/servers.py`, `jens_own=rev.get("source") not in __api.NOT_JENS` -> `jens_own=True` (this test goes red: the revision is sent)."""
        page = restore(logged_in_client, stored_revision(source))
        assert "Restore failed on kea-q290" in page, page[-3000:]
        assert "config-set" not in daemon.commands

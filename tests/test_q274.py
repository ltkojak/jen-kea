# ruff: noqa: F811 - the fixtures `both`, `yes_world` and `world` are imported from earlier tests and asked for by name
"""
tests/test_q274.py
──────────────────
Q274 (7.3.2): the rows of the pass on v7.3.1 (BV3, BV13, BV16, BV24, BV35, BV36, BV37 and reader B's row about the selected export), and the
MFA picture drawn without Pillow.

  TestWhatLeavesJenWholeAsksKeaNow                BV13, BV37  KEASTORE-018, KEASTORE-026
  TestAServerThatIsNotAnHaPartnerNeverStandsIn    BV24        KEASTORE-027
  TestARedirectIsNotAWordOnACertificate           BV35, BV16
  TestAFailedCallIsNotKeasRefusal                 BV36
  TestTheSelectedExportDropsNoRow                 reader B, B8 item 5
  TestTheQrCodeNeedsNoImagingLibrary              the picture, the requirement and the whole tree
  TestSsoIsOnTheReviewedList                      BV3

STAND-INS, named where used. BV13 runs over `tests/test_q269_n.YesWorld` (Kea's commands answered from a dictionary the test holds, Kea's
tables in the test database): the hand move is made in both, and nothing of Jen's own is replaced. BV24 runs against REAL HTTP servers on
127.0.0.1 through Jen's own `kea_command`; each answers as a Kea with or without the HA hook answers. The probe's advice (BV16) is asked of
the real route with only `requests` replaced.
"""

import ast
import base64
import io
import pathlib
import subprocess
import sys
import threading
import xml.etree.ElementTree as ElementTree

import pytest

from jen import extensions, plugin_api
from jen.models.db import kea_db
from jen.services import kea, kea_store
from jen.services.kea_store import host_set
from tests.test_api_writes import RAW_RW, _h, _post, keys  # noqa: F401
from tests.test_appconfig import isolated_config  # noqa: F401
from tests.test_q267 import world  # noqa: F401
from tests.test_q268_b import EAST, EAST_NET, _flashes
from tests.test_q269_n import yes_world  # noqa: F401
from tests.test_q272 import DB_ONLY, DB_ONLY_HEX, both  # noqa: F401
from tests.test_q273 import _server, direct  # noqa: F401

ROOT = pathlib.Path(__file__).resolve().parents[1]
MOVED_MAC = "aa:bb:cc:68:00:d1"  # DB_ONLY_HEX, as Kea's configuration file spells a hardware address
IN_CSV = "aabbcc6800d1"  # and as the last column of both exports spells it


def _idents(rows):
    return {row["ident_hex"] for row in rows}


def _move_by_hand(world):
    """What an operator does with Kea's own tools: the reservation leaves Kea's database and is written into Kea's configuration file.
    Jen is told nothing: nothing of Jen's is called, and what Jen read of the file earlier is NOT dropped."""
    with world.db.cursor() as cur:
        cur.execute("DELETE FROM hosts WHERE hostname=%s", (DB_ONLY,))
    world.db.commit()
    east = next(subnet for subnet in world.dhcp4["subnet4"] if subnet["id"] == EAST)
    east["reservations"].append({"hw-address": MOVED_MAC, "ip-address": f"{EAST_NET}.151", "hostname": DB_ONLY})


# ── BV13, BV37: no reading of the file that was kept answers for what leaves Jen whole ───────────────


class TestWhatLeavesJenWholeAsksKeaNow:
    """BV13 of the pass on v7.3.1: DNS sync removed the record of a reservation moved into Kea's file by hand, with Kea running, because the
    file's half of the answer was a reading up to ten seconds old and the database's half was read now."""

    def test_a_reservation_moved_into_the_file_by_hand_is_in_what_a_plugin_is_told(self, both):
        assert DB_ONLY_HEX in _idents(plugin_api.reservations4())  # the file is read here, and kept
        _move_by_hand(both)
        assert DB_ONLY_HEX in _idents(plugin_api.reservations4()), (
            "the reservation is in neither half of the answer: the file's half is a reading from before the move"
        )

    def test_it_is_in_the_csv_export(self, logged_in_client, both):
        assert IN_CSV in logged_in_client.get("/reservations/export").get_data(as_text=True)
        _move_by_hand(both)
        page = logged_in_client.get("/reservations/export")
        assert page.status_code == 200 and IN_CSV in page.get_data(as_text=True)

    def test_it_is_in_the_selected_export(self, logged_in_client, both):
        key = f"{EAST}~hw-address~{DB_ONLY_HEX.lower()}"
        plugin_api.reservations4()
        _move_by_hand(both)
        page = logged_in_client.post("/reservations/bulk-export", data={"res_keys[]": [key]})
        assert page.status_code == 200 and IN_CSV in page.get_data(as_text=True)

    def test_the_gate_asks_kea_each_time_and_the_read_after_it_does_not_ask_again(self, both):
        plugin_api.reservations4()
        before = len(both.sent("config-get"))
        versions = len(both.sent("version-get"))
        plugin_api.reservations4()
        # (Q275, BW7) one `config-get` before the read (`plugin_store.reservations4`; the read between them takes the file from that asking) and
        # one `version-get` after it, which asks that Kea still answers and not for its whole configuration
        assert len(both.sent("config-get")) - before == 1
        assert len(both.sent("version-get")) - versions == 1

    def test_a_kea_that_answers_no_version_get_after_the_read_is_a_raise(self, both, monkeypatch):
        # (Q275, BW7) the second asking is a `version-get`: a Kea that stops answering it during the read is refused, with the store's sentence
        inner = kea.kea_command

        def silent_on_version_get(command, *args, **kwargs):
            if command == "version-get":
                return {"result": 1, "text": "Cannot connect to Kea API at http://k:8000", "transport": "connect"}
            return inner(command, *args, **kwargs)

        monkeypatch.setattr(kea, "kea_command", silent_on_version_get)
        with pytest.raises(kea_store.StoreUnavailable) as refused:
            plugin_api.reservations4()
        assert "did not answer" in refused.value.sentence

    def test_the_cheap_asking_is_nothing_where_there_is_no_server(self, both, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [])
        assert kea_store.refuse_if_kea_stopped() is None
        assert "refuse_if_kea_stopped" in kea_store.__all__

    def test_a_form_that_decides_on_one_reservation_may_use_the_reading_that_was_kept(self, both):
        kea_store.require_config_rows()
        before = len(both.sent("config-get"))
        kea_store.require_config_rows()
        assert len(both.sent("config-get")) == before

    def test_a_kea_that_is_down_is_not_waited_for_once_per_caller(self, both):
        both.go_down()
        asked = []
        real = host_set._ask_config

        def counted(server):
            asked.append(server)
            return real(server)

        host_set._ask_config = counted
        try:
            for _ in range(3):
                with pytest.raises(kea_store.StoreUnavailable):
                    kea_store.refuse_if_file_may_hold()
        finally:
            host_set._ask_config = real
        assert len(asked) == 1, (
            "a refusal that was kept answers the next caller; only a reading that says 'whole' is never kept"
        )

    def test_on_an_install_that_reads_reservations_from_kea_itself_the_gate_asks_now_as_well(
        self, monkeypatch, real_config_reservations
    ):
        asked = []
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "one"}])
        monkeypatch.setattr(kea_store, "engine", lambda: type("E", (), {"hosts": "api", "leases": "api"})())
        monkeypatch.setattr(host_set, "config_part", lambda fresh=False, whole=False: asked.append(whole))
        assert kea_store._config_unreadable() is None and asked == [], (
            "a reading for a page is not asked for here, as before"
        )
        assert kea_store._config_unreadable(whole=True) is None and asked == [True]

    def test_config_part_whole_never_answers_from_a_reading_that_was_kept(self, monkeypatch):
        parts = [host_set.ConfigPart((), False, True), host_set.ConfigPart(({"ip": "10.0.0.1"},), False, True)]
        monkeypatch.setattr(host_set, "_server", lambda: {"id": 274, "name": "q274"})
        monkeypatch.setattr(host_set, "_ask_config", lambda server: parts.pop(0))
        host_set.drop()
        first = host_set.config_part()
        assert host_set.config_part() is first, "the control: a page's reading is kept"
        second = host_set.config_part(whole=True)
        assert second is not first and second.rows
        assert host_set.config_part() is second, "the read that follows the gate takes the file from the gate's asking"
        host_set.drop()


# ── BV24: a second server answers for the first only when it says it runs HA ─────────────────────────

VERSION = [{"result": 0, "arguments": {"extended": "3.0.5"}, "text": "3.0.5"}]
NO_HA = [{"result": 2, "text": "'ha-heartbeat' command not supported."}]


def _kea_rule(heartbeat):
    """A server that answers `version-get` as Kea does and `ha-heartbeat` with `heartbeat` (the list Kea's API answers)."""
    import json

    def rule(handler):
        seen = handler.server.seen[-1]
        command = (json.loads(seen["body"]) if seen["body"] else {}).get("command")
        return 200, None, heartbeat if command == "ha-heartbeat" else VERSION

    return rule


def _heartbeat(state):
    return [{"result": 0, "arguments": {"state": state, "date-time": "Wed, 09 Dec 2026 12:00:00 GMT"}}]


def _closed_port():
    """An address nothing listens on: a server that was started and stopped."""
    with _server(lambda h: (200, None, VERSION)) as gone:
        port = gone.server_port
    return port


def _servers(first_port, second_port, second_role="standby"):
    return [
        {
            "id": 1,
            "name": "first",
            "role": "primary",
            "api_url": f"http://127.0.0.1:{first_port}/",
            "api_user": "",
            "api_pass": "",
        },
        {
            "id": 2,
            "name": "second",
            "role": second_role,
            "api_url": f"http://127.0.0.1:{second_port}/",
            "api_user": "",
            "api_pass": "",
        },
    ]


@pytest.fixture
def two(monkeypatch, direct):
    def install(servers):
        monkeypatch.setattr(extensions, "KEA_SERVERS", servers)
        monkeypatch.setattr(extensions, "_active_server_cache", {"server": None, "ts": 0, "first_runs_ha": None})
        monkeypatch.setattr(kea, "_HEALTH_CACHE", {})
        return servers

    return install


def _three(first_port, second_port, third_port):
    """The first standalone, the second and the third a pair: the second is the primary."""
    first, second = _servers(first_port, second_port, second_role="primary")
    third = {
        "id": 3,
        "name": "third",
        "role": "standby",
        "api_url": f"http://127.0.0.1:{third_port}/",
        "api_user": "",
        "api_pass": "",
    }
    return [first, second, third]


def _next_round():
    """The 10 s cache of the chosen server has run out; what the first server said of itself is NOT forgotten by time."""
    extensions._active_server_cache["ts"] = 0


class TestAServerThatIsNotAnHaPartnerNeverStandsIn:
    """BV24 of the pass on v7.3.1 (lease-file scenario 31 of the system run, red since it first ran): two servers that are not an HA pair,
    the first stopped; the Leases page read the second and showed its empty list as the answer."""

    def test_the_control_both_up_and_no_ha_is_the_first(self, two):
        with _server(_kea_rule(NO_HA)) as a, _server(_kea_rule(NO_HA)) as b:
            servers = two(_servers(a.server_port, b.server_port))
            assert kea.get_active_kea_server() is servers[0]

    def test_the_first_stopped_and_a_second_without_ha_is_still_the_first(self, two):
        with _server(_kea_rule(NO_HA)) as b:
            servers = two(_servers(_closed_port(), b.server_port))
            chosen = kea.get_active_kea_server()
            assert chosen is servers[0], (
                f"a Kea that is not the first one's HA partner answered for it: {chosen['name']}"
            )
            assert kea.kea_command("version-get", server=chosen).get("transport"), (
                "and the first one is 'did not answer'"
            )

    def test_the_first_stopped_and_a_partner_that_answers_ha_heartbeat_stands_in(self, two):
        with _server(_kea_rule(_heartbeat("partner-down"))) as b:
            servers = two(_servers(_closed_port(), b.server_port))
            assert kea.get_active_kea_server() is servers[1]

    def test_a_primary_in_an_active_state_is_chosen_as_before(self, two):
        # (Q275, BW6) the first server runs HA too here (it answers `ha-heartbeat`): with a first that said it has none, nothing is chosen from the others
        with _server(_kea_rule(_heartbeat("waiting"))) as a, _server(_kea_rule(_heartbeat("hot-standby"))) as b:
            servers = two(_servers(a.server_port, b.server_port, second_role="primary"))
            assert kea.get_active_kea_server() is servers[1]

    def test_with_nothing_reachable_it_is_the_first(self, two):
        servers = two(_servers(_closed_port(), _closed_port()))
        assert kea.get_active_kea_server() is servers[0]

    # (Q275, BW6 of the pass on v7.3.2) the first server's own answer is remembered: real HTTP servers on 127.0.0.1 answer as Kea does

    def test_a_first_server_that_said_it_has_no_ha_is_never_stood_in_for(self, two):
        with _server(_kea_rule(_heartbeat("partner-down"))) as b:
            with _server(_kea_rule(NO_HA)) as a:
                servers = two(_servers(a.server_port, b.server_port))
                assert kea.get_active_kea_server() is servers[0]
                assert extensions._active_server_cache["first_runs_ha"] is False
            _next_round()  # the first server is stopped now
            chosen = kea.get_active_kea_server()
            assert chosen is servers[0], (
                f"a server that answers ha-heartbeat stood in for a first that runs no HA: {chosen['name']}"
            )

    def test_a_first_server_that_said_it_has_no_ha_is_the_answer_while_a_pair_beside_it_is_active(self, two):
        with (
            _server(_kea_rule(NO_HA)) as a,
            _server(_kea_rule(_heartbeat("hot-standby"))) as b,
            _server(_kea_rule(_heartbeat("hot-standby"))) as c,
        ):
            servers = two(_three(a.server_port, b.server_port, c.server_port))
            assert kea.get_active_kea_server() is servers[0], (
                "the pair's primary was shown as the first server's answer"
            )
            _next_round()
            assert kea.get_active_kea_server() is servers[0]

    def test_a_first_server_whose_heartbeat_timed_out_keeps_its_partner(self, two, monkeypatch):
        # the control against the regression: a timeout says nothing about the hook, so the partner may still stand in
        monkeypatch.setattr(kea, "_PROBE_TIMEOUT_S", 0.5)
        done = threading.Event()

        def hangs_on_the_heartbeat(handler):
            import json

            seen = handler.server.seen[-1]
            if (json.loads(seen["body"]) if seen["body"] else {}).get("command") == "ha-heartbeat":
                done.wait(3)
            return 200, None, VERSION

        try:
            with _server(_kea_rule(_heartbeat("partner-down"))) as b:
                with _server(hangs_on_the_heartbeat) as a:
                    servers = two(_servers(a.server_port, b.server_port))
                    assert kea.get_active_kea_server() is servers[0]
                    assert extensions._active_server_cache["first_runs_ha"] is None
                    done.set()
                _next_round()
                assert kea.get_active_kea_server() is servers[1]
        finally:
            done.set()

    def test_a_first_server_that_joins_ha_later_is_believed(self, two):
        said = {"heartbeat": NO_HA}
        with _server(_kea_rule(_heartbeat("partner-down"))) as b:
            with _server(lambda h: _kea_rule(said["heartbeat"])(h)) as a:
                servers = two(_servers(a.server_port, b.server_port))
                kea.get_active_kea_server()
                assert extensions._active_server_cache["first_runs_ha"] is False
                said["heartbeat"] = _heartbeat("waiting")
                _next_round()
                # (Q286, JW) believed, and still `waiting`: the partner in `partner-down` serves and holds the leases, so it is the one read
                assert kea.get_active_kea_server() is servers[1]
                assert extensions._active_server_cache["first_runs_ha"] is True
                said["heartbeat"] = _heartbeat("hot-standby")
                _next_round()
                assert kea.get_active_kea_server() is servers[0]
            _next_round()
            assert kea.get_active_kea_server() is servers[1], "True again: the partner stands in for the stopped first"

    def test_a_jen_that_never_saw_the_first_server_behaves_as_before(self, two):
        with _server(_kea_rule(_heartbeat("partner-down"))) as b:
            servers = two(_servers(_closed_port(), b.server_port))
            assert kea.get_active_kea_server() is servers[1]
            assert extensions._active_server_cache["first_runs_ha"] is None

    def test_a_changed_configuration_forgets_what_the_first_server_said(self, two, isolated_config):
        # (Q276, BX19) `isolated_config`'s reload derived the globals of its temporary file, the servers among them. `two` records what it replaces
        # when it is CALLED and puts that back when `monkeypatch` is undone, which is after `isolated_config`'s own restore (an autouse fixture asked
        # for `monkeypatch` first): so it put the temporary file's servers back, and `tests/test_kea_probe.py` run after this file failed nine tests.
        # The conftest's values go back BEFORE `two` records them.
        from tests.conftest import _patch_extensions

        _patch_extensions()
        from jen.config import app_config

        with _server(_kea_rule(NO_HA)) as a, _server(_kea_rule(NO_HA)) as b:
            two(_servers(a.server_port, b.server_port))
            kea.get_active_kea_server()
            assert extensions._active_server_cache["first_runs_ha"] is False
            app_config.write_value("kea", "api_url", "http://5.6.7.8:8000", typed={"kea"})
            assert extensions._active_server_cache["first_runs_ha"] is None

    def test_the_stores_ask_the_same_function(self):
        for name in ("api_engine.py", "host_set.py"):
            text = (ROOT / "jen" / "services" / "kea_store" / name).read_text(encoding="utf-8")
            assert "_kea.get_active_kea_server()" in text, name


class TestASilenceNeverForgetsNoHa:
    """(Q277, BY4 of the pass on Q276) What the first server said of its HA hook is replaced only by its own answer. Q276 (BX2) forgot it on a
    silence, and a first server that was UP and slow let an HA pair's primary stand in."""

    @staticmethod
    def _hangs_on_the_heartbeat(said, done):
        import json

        def rule(handler):
            seen = handler.server.seen[-1]
            command = (json.loads(seen["body"]) if seen["body"] else {}).get("command")
            if command == "ha-heartbeat":
                if said["silent"]:
                    done.wait(3)
                return 200, None, NO_HA
            return 200, None, VERSION

        return rule

    def test_a_first_server_that_said_no_ha_and_then_went_silent_is_still_remembered_as_having_none(
        self, two, monkeypatch
    ):
        monkeypatch.setattr(kea, "_PROBE_TIMEOUT_S", 0.5)
        done = threading.Event()
        said = {"silent": False}
        try:
            with _server(_kea_rule(_heartbeat("partner-down"))) as b:
                with _server(self._hangs_on_the_heartbeat(said, done)) as a:
                    servers = two(_servers(a.server_port, b.server_port))
                    assert kea.get_active_kea_server() is servers[0]
                    assert extensions._active_server_cache["first_runs_ha"] is False
                    said["silent"] = True
                    _next_round()
                    assert kea.get_active_kea_server() is servers[0], "the first server still answers version-get"
                    assert extensions._active_server_cache["first_runs_ha"] is False, (
                        "a silence says nothing: what the first server said before stays"
                    )
                    done.set()
                _next_round()  # and now the first server is stopped
                assert kea.get_active_kea_server() is servers[0]
        finally:
            done.set()

    def test_an_up_first_server_with_a_slow_heartbeat_is_never_replaced_by_a_pair_in_any_of_the_six_rounds(
        self, two, monkeypatch
    ):
        # BY4's table, three servers: the first standalone, the second and the third an HA pair whose primary is in hot-standby
        monkeypatch.setattr(kea, "_PROBE_TIMEOUT_S", 0.5)
        done = threading.Event()
        said = {"silent": False}
        try:
            with _server(_kea_rule(_heartbeat("hot-standby"))) as c, _server(_kea_rule(_heartbeat("hot-standby"))) as b:
                with _server(self._hangs_on_the_heartbeat(said, done)) as a:
                    servers = two(_three(a.server_port, b.server_port, c.server_port))
                    for silent in (False, True, False, True):  # rounds 1 to 4
                        said["silent"] = silent
                        _next_round()
                        assert kea.get_active_kea_server() is servers[0], f"silent={silent}"
                        assert extensions._active_server_cache["first_runs_ha"] is False
                    done.set()
                for _ in range(2):  # rounds 5 and 6: the first server is stopped
                    _next_round()
                    assert kea.get_active_kea_server() is servers[0]
                    assert extensions._active_server_cache["first_runs_ha"] is False
        finally:
            done.set()

    def test_with_two_ha_pairs_the_other_pairs_primary_may_stand_in_for_a_first_server_that_is_stopped(self, two):
        # (BX9, registered, older than Q275) Jen does not ask whose partner a server is. This records today's answer; it is not a rule.
        def node(name, role, port):
            return {
                "id": 0,
                "name": name,
                "role": role,
                "api_url": f"http://127.0.0.1:{port}/",
                "api_user": "",
                "api_pass": "",
            }

        with (
            _server(_kea_rule(_heartbeat("partner-down"))) as b,
            _server(_kea_rule(_heartbeat("hot-standby"))) as c,
            _server(_kea_rule(_heartbeat("hot-standby"))) as d,
        ):
            servers = two(
                [
                    node("a1", "primary", _closed_port()),
                    node("a2", "standby", b.server_port),
                    node("b1", "primary", c.server_port),
                    node("b2", "standby", d.server_port),
                ]
            )
            assert kea.get_active_kea_server() is servers[2], "BX9: the other pair's primary stood in"

    def test_a_first_server_that_still_answers_no_ha_is_still_never_stood_in_for(self, two):
        # the control of BW6: Kea's own result 2, asked again and again, keeps the first server the answer
        with _server(_kea_rule(_heartbeat("partner-down"))) as b, _server(_kea_rule(NO_HA)) as a:
            servers = two(_servers(a.server_port, b.server_port))
            for _ in range(3):
                assert kea.get_active_kea_server() is servers[0]
                assert extensions._active_server_cache["first_runs_ha"] is False
                _next_round()


# ── BV35, BV16: the redirect sentence is not read for what it says of a certificate ──────────────────


class _Answer:
    def __init__(self, status_code):
        self.status_code = status_code
        self.headers = {}

    def json(self):
        return []

    def raise_for_status(self):
        return None


class _Requests:
    """`requests`, with a far end that answers every POST with one status code."""

    import requests as _real

    exceptions = _real.exceptions

    def __init__(self, status_code):
        self.status_code = status_code
        self.sent = []

    def post(self, url, **kwargs):
        self.sent.append((url, kwargs.get("allow_redirects")))
        return _Answer(self.status_code)


class TestARedirectIsNotAWordOnACertificate:
    @pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
    def test_the_rotation_does_not_read_a_redirect_as_a_rejected_client_certificate(self, code):
        from jen.routes.settings import infrastructure

        sentence = kea.REDIRECT_REFUSED.format(code=code)
        assert "client certificate" in sentence, "the control: the sentence still names it, which is why it was misread"
        assert kea.is_redirect_refusal(sentence)
        assert infrastructure._rejects_the_client_certificate(sentence) is False
        assert infrastructure._probe_fault_class(sentence) == "a redirect"

    @pytest.mark.parametrize(
        "text",
        [
            "[SSL: TLSV13_ALERT_CERTIFICATE_REQUIRED] tlsv13 alert certificate required",
            "the daemon rejects this client certificate",
            "EOF occurred in violation of protocol",
        ],
    )
    def test_a_real_rejection_is_still_read_as_one(self, text):
        from jen.routes.settings import infrastructure

        assert not kea.is_redirect_refusal(text)
        assert infrastructure._rejects_the_client_certificate(text) is True
        # the second classifier reads a closed connection as a transport fault, by its own design (Q193); a named certificate is ""
        assert infrastructure._probe_fault_class(text) == ("" if "certificate" in text.lower() else "a lost connection")

    @pytest.mark.parametrize("text", [None, "", 7, "Cannot connect to Kea API", "a redirect"])
    def test_other_text_is_not_the_redirect_sentence(self, text):
        assert kea.is_redirect_refusal(text) is False

    def test_the_probes_advice_under_a_redirect_is_the_address(self, logged_in_client, monkeypatch):
        from jen.routes.settings import infrastructure

        far_end = _Requests(308)
        monkeypatch.setattr(kea, "http", far_end)
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
        data = logged_in_client.post("/settings/infrastructure/probe-kea").get_json()
        assert data["ok"] is False and far_end.sent and all(allowed is False for _url, allowed in far_end.sent)
        assert kea.is_redirect_refusal(data["attempts"][0]["error"])
        assert data["recommendation"] == {"text": infrastructure.PROBE_REDIRECTED, "level": "bad"}

    def test_a_redirect_met_only_on_the_second_attempt_gets_the_same_advice(self, logged_in_client, monkeypatch):
        from jen.routes.settings import infrastructure

        class RefusedThenRedirected(_Requests):
            def post(self, url, **kwargs):
                if not self.sent:
                    self.sent.append((url, kwargs.get("allow_redirects")))
                    raise self.exceptions.ConnectionError("refused")
                return super().post(url, **kwargs)

        far_end = RefusedThenRedirected(308)
        monkeypatch.setattr(kea, "http", far_end)
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "ca")
        data = logged_in_client.post("/settings/infrastructure/probe-kea").get_json()
        assert data["ok"] is False and len(data["attempts"]) == 2
        assert not kea.is_redirect_refusal(data["attempts"][0]["error"])
        assert kea.is_redirect_refusal(data["attempts"][1]["error"])
        assert data["recommendation"] == {"text": infrastructure.PROBE_REDIRECTED, "level": "bad"}

    def test_the_probes_advice_when_nothing_answered_is_unchanged(self, logged_in_client, monkeypatch):
        class Nothing(_Requests):
            def post(self, url, **kwargs):
                raise self.exceptions.ConnectionError("refused")

        monkeypatch.setattr(kea, "http", Nothing(0))
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
        data = logged_in_client.post("/settings/infrastructure/probe-kea").get_json()
        assert data["ok"] is False and data["recommendation"]["text"].startswith("Nothing answered a version-get.")


# ── BV36: a call Kea never answered is not printed as Kea's refusal ──────────────────────────────────


class TestAFailedCallIsNotKeasRefusal:
    def test_keas_own_refusal_is_named_as_keas(self):
        assert kea.failed_call_text({"result": 1, "text": "no such subnet"}, "Kea refused the deletion") == (
            "Kea refused the deletion: no such subnet"
        )

    @pytest.mark.parametrize("code", [301, 307, 308])
    def test_a_redirect_is_jens_own_sentence_alone(self, code):
        sentence = kea.REDIRECT_REFUSED.format(code=code)
        reply = {"result": 1, "text": sentence, "transport": "error"}
        assert kea.failed_call_text(reply, "Kea refused the deletion") == sentence

    def test_a_timeout_is_jens_own_sentence_alone(self):
        assert (
            kea.failed_call_text({"result": 1, "text": "Kea API timeout", "transport": "timeout"}, "Kea error")
            == "Kea API timeout"
        )

    def test_a_reply_with_no_text_says_the_default(self):
        assert kea.failed_call_text({"result": 1}, "Kea error", "Unknown error") == "Kea error: Unknown error"
        assert kea.failed_call_text(None, "Kea error") == "Kea error: no reason given"

    def test_the_real_client_s_redirect_reply_goes_through_it_without_the_verb(self, direct):
        with _server(lambda h: (307, "/moved", None)) as a:
            server = {
                "id": 274,
                "name": "q274",
                "api_url": f"http://127.0.0.1:{a.server_port}/",
                "api_user": "",
                "api_pass": "",
            }
            reply = kea.kea_command("reservation-del", "dhcp4", arguments={}, server=server)
        said = kea.failed_call_text(reply, "Kea refused the deletion")
        assert (
            said.startswith("Kea's address answered with a redirect (HTTP 307)") and "refused the deletion" not in said
        )

    def test_the_places_use_it_and_none_prints_a_reply_s_text_after_kea_s_name(self):
        found = {}
        for name in ("api.py", "reservations.py"):
            tree = ast.parse((ROOT / "jen" / "routes" / name).read_text(encoding="utf-8"))
            found[name] = sum(
                1
                for node in ast.walk(tree)
                if isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "failed_call_text"
            )
        # (Q275, BW15 R5) the two REST sites go through `api_error_from_kea`, which makes the one call in api.py
        # (Q277) the IPv6 routes' two calls (the old Add and Delete) became one, `_kea_text`, which every IPv6 reservation route goes through: five
        # (Q279) `_kea_text` moved to `reservations6_ops.kea_text`, which the page and the REST API both go through: four stay in the route module
        assert found == {"api.py": 1, "reservations.py": 4}
        ops = ast.parse((ROOT / "jen" / "services" / "reservations6_ops.py").read_text(encoding="utf-8"))
        assert (
            sum(
                1
                for node in ast.walk(ops)
                if isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "failed_call_text"
            )
            == 1
        )
        api = (ROOT / "jen" / "routes" / "api.py").read_text(encoding="utf-8")
        assert api.count("return api_error_from_kea(result,") == 2
        for path in sorted((ROOT / "jen" / "routes").rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            for spelling in (
                '"Kea error: {',
                '"Kea refused the reservation: {',
                '"Kea refused the deletion: {',
                '"Kea refused it: {',
            ):
                assert spelling not in text, f"{path.name} prints a reply's text after Kea's name: {spelling}"

    # (Q275, BW15 R3) the two replies Jen makes itself that carry no `transport`

    def test_a_server_with_no_credential_is_jens_own_sentence_alone(self, direct):
        server = {"id": 275, "name": "Kea Server 2", "api_url": "http://k:8000/", "api_withheld": "kea"}
        reply = kea.kea_command("config-get", "dhcp4", server=server)
        assert reply["result"] == 1 and "has no credential" in reply["text"]
        said = kea.failed_call_text(reply, "Kea error")
        assert said == reply["text"] and not said.startswith("Kea error")

    def test_a_wrong_daemon_s_answer_is_jens_own_sentence_alone(self, direct):
        payload = [{"result": 0, "arguments": {"Control-agent": {}}}]
        with _server(lambda h: (200, None, payload)) as a:
            server = {
                "id": 275,
                "name": "q275",
                "api_url": f"http://127.0.0.1:{a.server_port}/",
                "api_user": "",
                "api_pass": "",
            }
            reply = kea.kea_command("config-get", "dhcp4", server=server)
        assert reply["result"] == 1 and "answered config-get as the Control Agent" in reply["text"]
        said = kea.failed_call_text(reply, "Kea error")
        assert said == reply["text"] and not said.startswith("Kea error")

    def test_neither_carries_transport(self, direct):
        # `transport` means "Kea may have received this" to the readers that act on it; for these two it is not so
        server = {"id": 275, "name": "Kea Server 2", "api_url": "http://k:8000/", "api_withheld": "kea"}
        assert "transport" not in kea.kea_command("config-get", "dhcp4", server=server)
        payload = [{"result": 0, "arguments": {"Control-agent": {}}}]
        with _server(lambda h: (200, None, payload)) as a:
            ok = {
                "id": 275,
                "name": "q275",
                "api_url": f"http://127.0.0.1:{a.server_port}/",
                "api_user": "",
                "api_pass": "",
            }
            assert "transport" not in kea.kea_command("config-get", "dhcp4", server=ok)

    def test_a_refusal_of_keas_own_with_said_by_jen_unset_is_still_named_as_keas(self):
        assert kea.failed_call_text({"result": 1, "text": "x", "said_by_jen": False}, "Kea error") == "Kea error: x"

    def test_an_ipv6_reservation_add_with_no_kea6_address_is_jens_own_sentence_alone(
        self, logged_in_client, ipv6_flag_on, monkeypatch
    ):
        # (Q276, BX8) the reply `_endpoint_for` makes up for an endpoint with no address is Jen's sentence: "Kea error:" is not printed before it
        monkeypatch.setattr(
            extensions, "SUBNET6_MAP", {1: {"name": "V6LAN", "cidr": "2001:db8::/64", "paired_subnet4_id": None}}
        )
        monkeypatch.setattr(extensions, "KEA6_API_URL", "")
        monkeypatch.setattr(extensions, "KEA6_API_WITHHELD", "")
        monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
        page = logged_in_client.post(
            "/reservations/add6",
            data={"subnet_id": "1", "duid": "00030001aabbccddeeff", "hostname": "h", "address": "2001:db8::10"},
        )
        text = page.get_data(as_text=True)
        assert "IPv6 direct mode needs a kea-dhcp6 control-socket URL" in text, (page.status_code, text[-600:])
        assert "Kea error: IPv6 direct mode" not in text


# ── (Q275, BW15 R5) a REST create or delete that never reached Kea says which kind of failure it was ──────


def _real_on_the_wire(monkeypatch, url, only=("reservation-add", "reservation-del")):
    """`kea_command` for the two writes goes to the REAL client against `url` with a one-second timeout; every other command keeps the answer
    `mock_kea` gives. The thing under test is the transport and the route's body, so nothing between them is replaced."""
    mocked = kea.kea_command  # `mock_kea` has already replaced it: this is the stand-in

    def wrapper(command, *a, **kw):
        if command in only:
            return _REAL_KEA_COMMAND(command, *a, **{**kw, "timeout": 1})
        return mocked(command, *a, **kw)

    monkeypatch.setattr(extensions, "KEA_API_URL", url)
    monkeypatch.setattr(extensions, "KEA_API_USER", "")
    monkeypatch.setattr(extensions, "KEA_API_PASS", "")
    monkeypatch.setattr(kea, "kea_command", wrapper)


_REAL_KEA_COMMAND = kea.kea_command


class TestAFailedRestCallSaysWhichKindItWas:
    def _hung(self):
        done = threading.Event()

        def rule(handler):
            done.wait(3)
            return 200, None, [{"result": 0}]

        return _server(rule), done

    def _a_host(self):
        with kea_db() as kdb, kdb.cursor() as cur:
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
                "VALUES (UNHEX('AABBCCDDEE75'), 0, 1, INET_ATON('192.168.1.75'), '_probe_q275')"
            )
            host_id = cur.lastrowid
            kdb.commit()
        return host_id

    def _forget(self, host_id):
        with kea_db() as kdb, kdb.cursor() as cur:
            cur.execute("DELETE FROM hosts WHERE host_id=%s", (host_id,))
            kdb.commit()

    def test_a_timed_out_rest_delete_says_which_kind_of_failure_it_was(
        self, client, keys, mock_kea, direct, monkeypatch
    ):
        server, done = self._hung()
        host_id = self._a_host()
        try:
            with server as a:
                _real_on_the_wire(monkeypatch, f"http://127.0.0.1:{a.server_port}/")
                r = client.delete(f"/api/v1/reservations/{host_id}", headers=_h(RAW_RW))
                done.set()
            assert r.status_code == 502, r.data
            assert r.get_json() == {"error": "Kea API request timed out.", "transport": "timeout"}
        finally:
            done.set()
            self._forget(host_id)

    def test_a_timed_out_rest_create_says_which_kind_of_failure_it_was(
        self, client, keys, mock_kea, direct, monkeypatch
    ):
        server, done = self._hung()
        try:
            with server as a:
                _real_on_the_wire(monkeypatch, f"http://127.0.0.1:{a.server_port}/")
                r = _post(
                    client,
                    "/api/v1/reservations",
                    RAW_RW,
                    {"subnet_id": 1, "ip": "10.99.0.5", "mac": "aa:bb:cc:dd:ee:75"},
                )
                done.set()
            assert r.status_code == 502, r.data
            assert r.get_json() == {"error": "Kea API request timed out.", "transport": "timeout"}
        finally:
            done.set()

    def test_a_refused_connection_says_connect(self, client, keys, mock_kea, direct, monkeypatch):
        host_id = self._a_host()
        try:
            with _server(lambda h: (200, None, [{"result": 0}])) as a:
                url = f"http://127.0.0.1:{a.server_port}/"
            _real_on_the_wire(monkeypatch, url)  # the server is closed: nothing listens on that port
            r = client.delete(f"/api/v1/reservations/{host_id}", headers=_h(RAW_RW))
            assert r.status_code == 502, r.data
            body = r.get_json()
            assert body["transport"] == "connect" and body["error"].startswith("Cannot connect to Kea API")
        finally:
            self._forget(host_id)

    def test_a_refusal_by_kea_carries_no_transport_field(self, client, keys, mock_kea, monkeypatch):
        monkeypatch.setattr(kea, "kea_command", lambda *a, **k: {"result": 1, "text": "Duplicate host"})
        r = _post(
            client, "/api/v1/reservations", RAW_RW, {"subnet_id": 1, "ip": "10.99.0.5", "mac": "aa:bb:cc:dd:ee:75"}
        )
        assert r.status_code == 502
        assert r.get_json() == {"error": "Kea refused the reservation: Duplicate host"}

    def test_the_spec_describes_the_field(self):
        from jen.routes.api_spec import build_spec

        error = build_spec("7.4.0")["components"]["schemas"]["Error"]
        assert error["required"] == ["error"] and "transport" in error["properties"]


# ── reader B, B8 item 5: the selected export is every row asked for, or it is not made ───────────────


class TestTheSelectedExportDropsNoRow:
    def test_a_row_that_raises_ends_the_export_and_no_file_goes_out_without_it(
        self, logged_in_client, both, monkeypatch
    ):
        from jen.routes import reservations

        key = f"{EAST}~hw-address~{DB_ONLY_HEX.lower()}"
        cfg = f"{EAST}~hw-address~aabbcc680001"
        real = reservations._dns_of

        def one_row_raises(cur, row):
            if row["mac_hex"].lower() == DB_ONLY_HEX.lower():
                raise RuntimeError("stand-in: this row's read failed")
            return real(cur, row)

        monkeypatch.setattr(reservations, "_dns_of", one_row_raises)
        page = logged_in_client.post("/reservations/bulk-export", data={"res_keys[]": [cfg, key]})
        assert page.status_code == 302, "a file went out with a row missing and no word about it"
        assert "Export failed. Check server logs for details." in _flashes(logged_in_client)

    def test_the_control_both_rows_are_in_the_file(self, logged_in_client, both):
        key = f"{EAST}~hw-address~{DB_ONLY_HEX.lower()}"
        cfg = f"{EAST}~hw-address~aabbcc680001"
        page = logged_in_client.post("/reservations/bulk-export", data={"res_keys[]": [cfg, key]})
        text = page.get_data(as_text=True)
        assert page.status_code == 200 and IN_CSV in text and "aabbcc680001" in text


# ── the MFA picture needs no imaging library ─────────────────────────────────────────────────────────

_DRAW_WITHOUT_PIL = """
import io, sys
sys.modules["PIL"] = None  # any `import PIL` or `from PIL import ...` raises ImportError from here on
import qrcode, qrcode.image.svg
picture = qrcode.make(sys.argv[1], image_factory=qrcode.image.svg.SvgPathFillImage)
out = io.BytesIO()
picture.save(out)
sys.stdout.write(out.getvalue().decode("utf-8"))
"""


def _imports_of(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            names.add(node.module.split(".")[0])
    return names


def _product_python():
    files = [p for sub in ("jen", "plugins", "tools", "scripts") for p in sorted((ROOT / sub).rglob("*.py"))]
    return files + [ROOT / "run.py", ROOT / "jen-update-root.py", ROOT / "jen-kea-helper"]


class TestTheQrCodeNeedsNoImagingLibrary:
    def test_the_picture_is_drawn_in_a_process_where_pil_cannot_be_imported(self):
        uri = "otpauth://totp/Jen%20DHCP:admin?secret=JBSWY3DPEHPK3PXP&issuer=Jen%20DHCP"
        done = subprocess.run(
            [sys.executable, "-c", _DRAW_WITHOUT_PIL, uri], capture_output=True, text=True, timeout=120
        )
        assert done.returncode == 0, done.stderr[-600:]
        root = ElementTree.fromstring(done.stdout.encode("utf-8"))
        assert root.tag == "{http://www.w3.org/2000/svg}svg"
        tags = [child.tag.rsplit("}", 1)[-1] for child in root]
        assert tags == ["rect", "path"], tags
        assert root[0].get("fill") == "white", "no ground of its own: the code would not scan on a dark theme"
        assert len(root[1].get("d")) > 1000, "the path that is the code is all but empty"

    def test_the_route_asks_for_that_factory_and_names_no_format(self):
        text = (ROOT / "jen" / "routes" / "mfa_routes.py").read_text(encoding="utf-8")
        assert "qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathFillImage)" in text
        assert 'format="PNG"' not in text and "qrcode.make(uri)" not in text

    def test_the_page_says_what_kind_of_picture_it_carries(self):
        page = (ROOT / "templates" / "mfa_enroll.html").read_text(encoding="utf-8")
        assert 'src="data:image/svg+xml;base64,{{ qr_b64 }}"' in page and "data:image/png" not in page

    def test_an_svg_data_url_round_trips(self):
        svg = b"<?xml version='1.0' encoding='UTF-8'?><svg xmlns='http://www.w3.org/2000/svg'/>"
        assert ElementTree.parse(io.BytesIO(base64.b64decode(base64.b64encode(svg)))).getroot().tag.endswith("svg")

    def test_nothing_jen_ships_imports_pil(self):
        offenders = [str(p.relative_to(ROOT)) for p in _product_python() if "PIL" in _imports_of(p)]
        assert offenders == []

    def test_the_list_holds_every_python_file_the_archive_ships(self):
        # (Q275, BW3) `scripts/oui_to_json.py` shipped and was never read. The files the archive carries are the tracked ones minus
        # `tests/` and the folders `.gitattributes` marks export-ignore. Skipped where there is no `.git` (a run on the archive).
        if not (ROOT / ".git").exists():
            pytest.skip("no .git here: the checkout's run reads this")
        tracked = subprocess.run(
            ["git", "ls-files", "*.py"], cwd=ROOT, capture_output=True, text=True, timeout=60, check=True
        ).stdout.split()
        ignored = [
            line.split()[0]
            for line in (ROOT / ".gitattributes").read_text(encoding="utf-8").splitlines()
            if line.strip().endswith("export-ignore") and line.split()[0].endswith("/")
        ]
        shipped = {
            f for f in tracked if not f.startswith("tests/") and not any(f.startswith(folder) for folder in ignored)
        }
        listed = {p.relative_to(ROOT).as_posix() for p in _product_python()}
        assert shipped - listed == set(), "the archive ships Python the imports test never reads"

    def test_no_test_needs_it_either(self):
        offenders = [
            str(p.relative_to(ROOT)) for p in sorted((ROOT / "tests").rglob("*.py")) if "PIL" in _imports_of(p)
        ]
        assert offenders == [], (
            "Pillow is in no requirements file: a test that imports it fails wherever it is not installed by chance"
        )

    def test_the_requirements_name_no_pillow_and_qrcode_without_its_pil_extra(self):
        for name in ("requirements.txt", "requirements-dev.txt"):
            lines = [line.strip().lower() for line in (ROOT / name).read_text(encoding="utf-8").splitlines()]
            assert not [line for line in lines if line.startswith("pillow")], name
            assert not [line for line in lines if line.startswith("qrcode[")], name
        assert "qrcode>=8.2" in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()


# ── BV3: the one outbound client the whole-tree test of Q273 cannot see ──────────────────────────────

#: (BV3 of the pass on v7.3.1) Jen's SSO goes through authlib, whose client is a `requests` session that follows redirects, and
#: `tests/test_q273.py::TestEveryOutboundRequestOfTheTree` reads `requests` calls by name in Jen's own files, so it does not see it.
#: Reviewed, executed by the pass against an identity provider answering 302, 307 and 308: the client secret is dropped on another host,
#: and every address the client posts to is named by the provider's own discovery document, so a redirect gives the provider nothing it
#: did not already choose. Left following, on purpose: providers do redirect these addresses, and a refusal would end sign-in.
LIBRARY_CLIENTS_THAT_FOLLOW = {"jen/services/oidc.py": "authlib"}


class TestSsoIsOnTheReviewedList:
    def test_authlib_is_imported_in_the_one_reviewed_file(self):
        found = {p.relative_to(ROOT).as_posix(): "authlib" for p in _product_python() if "authlib" in _imports_of(p)}
        assert found == LIBRARY_CLIENTS_THAT_FOLLOW

    def test_no_other_http_client_library_is_imported_by_what_jen_ships(self):
        clients = {"httpx", "aiohttp", "urllib3", "pycurl", "httplib2"}
        found = {p.relative_to(ROOT).as_posix(): sorted(clients & _imports_of(p)) for p in _product_python()}
        # no request is made through either: `urllib3.util.parse_url` reads an address, `urllib3.disable_warnings` quiets one warning
        allowed = {"jen/services/auth.py": ["urllib3"], "jen/services/kea.py": ["urllib3"]}
        assert {path: names for path, names in found.items() if names} == allowed

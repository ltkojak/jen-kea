"""
tests/kea_compat/test_q282_writes.py
─────────────────────────────────────
(Q282, T11 and the API-only guard) Jen's own `kea_api_config.apply` against a REAL kea-dhcp4 and a REAL kea-dhcp6, each the job's own daemon of the write steps (`own_daemons.py`: `kea4w` :8024 and
`kea6w` :8036, a persisted lease file each, the configuration directory read-write), never the leg's daemons the read-only rows use.

What a refused `config-set` leaves behind is three different things (`pass/q282/s2/FACTS.md` F6, the same on both daemons and on 3.0, 3.2 and 3.3):

* (a) a parser refusal (a pool outside its subnet): the old document, the same digest, leases answer;
* (b) a refusal at the commit (`dhcp-ddns` `enable-updates` true with `max-queue-size` 0, result 5): the old document and the SAME digest in `config-get`, and the daemon has NO lease manager: it
  cannot serve;
* (c) a refusal when the D2 client starts (a `sender-ip` that is not an address of the host, result 1): the NEW document and a new digest are held although the set was refused.

Each case is one test and each test has its control: the same refused document sent RAW (no Jen) must show the state above on this daemon, so the test proves it measured the case; then the daemon
is put back and Jen's `apply` is asked, with the candidate as it comes (Jen's preflight `config-test` passes for (b) and (c), and the page refuses (b) before sending, so `apply` is driven directly).
After Jen's `apply` the daemon's digest is the one before, its own `config-get` is the document before, a lease command answers and the lease the test added is listed, and the file is the one
before: Jen sent the previous configuration again and proved it by the daemon's own answer.

The API-only guard: a candidate without `control-sockets` (which would take the control channel away, even when the set is refused: F6 cases 4 to 6) and, for kea-dhcp6, a candidate whose
`server-id` differs (F14) are refused by `apply` BEFORE anything is sent, and the daemon still answers afterward. No control sends such a document: the daemon would lose the channel the test
reads it with.

Every test skips unless the daemon of its service is configured (KEA_COMPAT_URL4W and KEA_COMPAT_CONF4W, KEA_COMPAT_URL6W and KEA_COMPAT_CONF6W: steps "Start kea-dhcp4 for the write step"
and "Start kea-dhcp6 for the write step" of kea-compat.yml). A document and the reply of a daemon are never printed whole: a `config-get` reply can carry a database password.
"""

import copy
import json

import pytest

from tests.kea_compat import own_daemons as own

pytestmark = pytest.mark.kea_write

SUBNET_KEY = {"dhcp4": "subnet4", "dhcp6": "subnet6"}
OUTSIDE_POOL = {"dhcp4": "198.51.100.1 - 198.51.100.9", "dhcp6": "2001:db8:9::1 - 2001:db8:9::ff"}
D2_ADDRESSES = {
    "dhcp4": {"server-ip": "192.0.2.53", "sender-ip": "192.0.2.99"},
    "dhcp6": {"server-ip": "2001:db8::53", "sender-ip": "2001:db8::99"},
}
CASES = ("a-the-parser-refuses", "b-the-commit-refuses", "c-the-d2-client-refuses")
_OWN = {}


def candidate_for(service, cfg, case):
    """`cfg` (what `kea_api_config.read` answered) with the change the case makes: the document Kea refuses."""
    section = own.SECTION[service]
    doc = copy.deepcopy(cfg)
    if case == "a-the-parser-refuses":
        doc[section][SUBNET_KEY[service]][0]["pools"] = [{"pool": OUTSIDE_POOL[service]}]
        return doc
    block = dict(doc[section].get("dhcp-ddns") or {})
    block["enable-updates"] = True
    if case == "b-the-commit-refuses":
        block["max-queue-size"] = 0
    else:
        block.update(D2_ADDRESSES[service])
    doc[section]["dhcp-ddns"] = block
    return doc


@pytest.fixture(params=own.SERVICES)
def daemon(request):
    """The job's own daemon of one service, on the document it started with, a lease in it, and put back after the test."""
    service = request.param
    if not own.configured(service):
        pytest.skip(f"the job's own {service} daemon of the write step is not configured (kea-compat.yml starts it)")
    if service not in _OWN:
        _OWN[service] = own.Own(service)
    d = _OWN[service]
    assert d.put_back(), f"{service}: the daemon is not on the document it started with, or does not serve"
    d.add_lease()
    yield d
    d.put_back()


@pytest.fixture
def jen(monkeypatch):
    return own.jens_modules(monkeypatch)


@pytest.mark.parametrize("case", CASES)
class TestARefusedSetIsFollowedByThePreviousConfiguration:
    def test_the_control_shows_the_case_and_jens_apply_leaves_the_daemon_serving(self, daemon, jen, case):
        api, store = jen
        server = daemon.server()
        cfg, digest = api.read(server, daemon.service, capture=False)
        assert cfg is not None and digest == daemon.hash0, "the daemon's own read is not the document it started with"
        before = daemon.canonical_now()
        refused = candidate_for(daemon.service, cfg, case)
        body = {daemon.section: refused[daemon.section]}
        advisory = api.test(server, daemon.service, refused)

        # the control: the same document, RAW, no Jen in between
        raw = daemon.ask("config-set", body)
        assert raw.get("result") not in (0, None) and not raw.get("transport"), own.brief(raw)
        served, lease_reply = daemon.serving()
        held = (daemon.section_now() or {}).get("dhcp-ddns", {})
        if case == "a-the-parser-refuses":
            assert not advisory["ok"], advisory  # config-test refuses what the parser refuses
            assert daemon.digest() == digest and daemon.canonical_now() == before, "(a) changed the daemon"
            assert served, own.brief(lease_reply)
        elif case == "b-the-commit-refuses":
            assert advisory["ok"], advisory  # config-test does not see what only the commit finds
            assert daemon.digest() == digest and daemon.canonical_now() == before, "(b) shows the old document"
            assert not served and "lease manager" in str(lease_reply.get("text", "")), (
                f"(b) was expected to leave no lease manager: {own.brief(lease_reply)}"
            )
        else:
            assert advisory["ok"], advisory  # config-test does not see what only the D2 start finds
            assert daemon.digest() != digest, "(c) was expected to hold the new document and a new digest"
            assert held.get("sender-ip") == D2_ADDRESSES[daemon.service]["sender-ip"], "(c) holds the old block"
            assert served, own.brief(lease_reply)
        assert daemon.put_back(), "the daemon could not be put back after the control"
        assert daemon.canonical_now() == before

        # Jen's apply: a refusal is followed by the previous configuration, proved by the daemon's own answer
        result = api.apply(server, daemon.service, refused, digest, f"compat: {case}", before_cfg=cfg)
        assert result["ok"] is False and result["code"] == "set-failed", result
        assert not result.get("needs_hands"), result
        assert result["detail"].endswith("Kea refused the change; Jen applied the previous configuration again."), (
            result
        )
        assert daemon.digest() == digest, "the daemon's digest is not the one before the refused change"
        assert daemon.canonical_now() == before, "the daemon's config-get is not the document before"
        served, lease_reply = daemon.serving()
        assert served, own.brief(lease_reply)
        assert daemon.lease["ip-address"] in daemon.leases(), "the lease the test added is gone"
        assert daemon.file_text() == daemon.file_bytes, "a refused change reached the file"
        assert store.pending(server["id"], daemon.service) is None, "the record of the refused change stayed"


class TestTheApiOnlyGuardOnARealDaemon:
    def _spy(self, monkeypatch):
        from jen.services import kea

        sent = []
        real = kea.kea_command

        def spy(command, *args, **kwargs):
            sent.append(command)
            return real(command, *args, **kwargs)

        monkeypatch.setattr("jen.services.kea.kea_command", spy)
        return sent

    def _refused_before_anything_is_sent(self, daemon, jen, monkeypatch, candidate, sentence):
        api, _store = jen
        server = daemon.server()
        cfg, digest = api.read(server, daemon.service, capture=False)
        before = daemon.canonical_now()
        sent = self._spy(monkeypatch)
        result = api.apply(server, daemon.service, candidate(cfg), digest, "compat: the guard", before_cfg=cfg)
        assert result["ok"] is False and result["code"] == "guard", result
        assert result["detail"] == sentence, result
        assert sent == [], f"the guard refused after sending {sent}"
        # the daemon still answers, on its socket, with the document it had
        assert daemon.digest() == digest
        assert daemon.canonical_now() == before
        assert daemon.serving()[0]

    def test_a_candidate_without_control_sockets_is_refused_before_anything_is_sent(self, daemon, jen, monkeypatch):
        from jen.services import kea_api_config as api

        def without(cfg):
            doc = copy.deepcopy(cfg)
            del doc[daemon.section]["control-sockets"]
            return doc

        self._refused_before_anything_is_sent(daemon, jen, monkeypatch, without, api.GUARD_SENTENCE)

    def test_a_candidate_with_another_control_socket_is_refused_before_anything_is_sent(self, daemon, jen, monkeypatch):
        from jen.services import kea_api_config as api

        def moved(cfg):
            doc = copy.deepcopy(cfg)
            for entry in doc[daemon.section]["control-sockets"]:
                if entry.get("socket-type") == "unix":
                    entry["socket-name"] = entry["socket-name"].replace("-ctrl.sock", "-moved.sock")
            return doc

        self._refused_before_anything_is_sent(daemon, jen, monkeypatch, moved, api.GUARD_SENTENCE)

    def test_a_kea_dhcp6_candidate_with_another_server_id_is_refused_before_anything_is_sent(
        self, daemon, jen, monkeypatch
    ):
        from jen.services import kea_api_config as api

        if daemon.service != "dhcp6":
            pytest.skip("only kea-dhcp6 has a server-id")

        def another(cfg):
            doc = copy.deepcopy(cfg)
            doc["Dhcp6"]["server-id"] = dict(doc["Dhcp6"]["server-id"], identifier="02AA000000FE")
            return doc

        self._refused_before_anything_is_sent(daemon, jen, monkeypatch, another, api.SERVER_ID_SENTENCE)

    def test_the_server_id_the_daemon_answered_is_not_a_change(self, daemon, jen):
        """The other side of the guard: a candidate built from the daemon's own answer carries its `server-id` as the daemon wrote it (upper-cased, F14), and `apply` takes it."""
        if daemon.service != "dhcp6":
            pytest.skip("only kea-dhcp6 has a server-id")
        api, _store = jen
        server = daemon.server()
        cfg, digest = api.read(server, "dhcp6", capture=False)
        candidate = copy.deepcopy(cfg)
        candidate["Dhcp6"]["valid-lifetime"] = cfg["Dhcp6"]["valid-lifetime"] + 1
        result = api.apply(server, "dhcp6", candidate, digest, "compat: the server-id as answered", before_cfg=cfg)
        assert result["ok"], result
        assert json.dumps(daemon.section_now()["server-id"], sort_keys=True) == json.dumps(
            cfg["Dhcp6"]["server-id"], sort_keys=True
        )

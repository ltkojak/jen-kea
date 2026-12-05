"""Q270 lane T - the comparison of identifiers Kea re-spells (BS9), the sentence of a proof that is `none` for a reason that is not a difference (BS33), the compatibility
recorder's pairing (BS46, source only) and the change set's restart (BS31 a).

No database, no Kea, no Flask: `py -m pytest --noconftest tests/test_q270_t.py`."""

import copy
from types import SimpleNamespace

import pytest

from jen.services import kea_api_config as api
from jen.services import kea_changeset, kea_host

# ── BS9 ──────────────────────────────────────────────────────────────────────

# (the file's spelling, what the daemon answered, the same bytes or not) - each pair is a record of kea-dhcp4 3.0.5, 3.2.1 and 3.3.4 (`-t` and `config-get`; the pass on v7.3.0-beta.5, readers D and F)
RECORDED = [
    ("1:2:3:4:5:6", "01:02:03:04:05:06", True),  # hw-address, D3
    ("a:bb:cc:dd:ee:08", "0a:bb:cc:dd:ee:08", True),  # hw-address, D3
    ("1:2:3", "01:02:03", True),  # duid, D3
    ("1:aa:bb:cc:dd:ee:9", "01AABBCCDDEE09", True),  # client-id, D3
    ("abc", "0ABC", True),  # client-id, F4
    ("abcdef0", "0ABCDEF0", True),  # client-id, F4
    ("aabbccddeef", "0a:ab:bc:cd:de:ef", True),  # hw-address, F4
    ("0xabc", "0ABC", True),  # client-id, F4 (accepted by -t)
    ("0x01aabbccddee04", "01AABBCCDDEE04", True),  # client-id, D3
    ("01 aa bb cc dd ee 07", "01AABBCCDDEE07", True),  # client-id, D3
    ("'a:b'", "613A62", True),  # circuit-id, D3
    ("1:2:3:4:5:6", "01:02:03:04:05:07", False),  # a changed byte
    ("1:2:3", "123", False),  # no separator: `123` runs as `0123`, not `010203`
    ("abc", "0ABD", False),
    (
        "aa-bb-cc-dd-ee-02",
        "AA:BB:CC:DD:EE:02",
        False,
    ),  # Kea REFUSES a dash ("invalid host identifier value"): not an identifier
    ("aa-bb-cc-dd-ee-02", "aa-bb-cc-dd-ee-02", True),  # ... and a value that is no identifier is equal to itself
]


class TestTheOneReadingOfAnIdentifier:
    @pytest.mark.parametrize("file_spelling,daemon_spelling,same", RECORDED)
    def test_the_recorded_pairs(self, file_spelling, daemon_spelling, same):
        assert api._same_identifier(daemon_spelling, file_spelling) is same
        assert api._same_identifier(file_spelling, daemon_spelling) is same

    @pytest.mark.parametrize(
        "value,expected",
        [
            ("1:2:3:4:5:6", "010203040506"),
            ("abc", "0ABC"),
            ("0XAbC", "0ABC"),
            ("'ab'", "6162"),
            ("1:2:333", None),
            ("1::2", None),
            ("", None),
            ("''", None),
            ("g1", None),
            (None, None),
            (12, None),
        ],
    )
    def test_the_bytes(self, value, expected):
        assert api.identifier_bytes(value) == expected

    def test_the_pairing_of_a_list_and_the_comparison_use_this_function_and_no_other(self):
        """`_reservation_identity` (the pairing) and `_same_identifier` (the comparison) read through `identifier_bytes`: a spelling Kea re-spells is paired and then compared as one thing."""
        running = [
            {"hw-address": "01:02:03:04:05:06", "ip-address": "10.0.0.5"},
            {"hw-address": "0a:bb:cc:dd:ee:08", "ip-address": "10.0.0.6"},
        ]
        written = [
            {"hw-address": "a:bb:cc:dd:ee:08", "ip-address": "10.0.0.6"},
            {"hw-address": "1:2:3:4:5:6", "ip-address": "10.0.0.5"},
        ]
        assert api._in_the_daemons_order(running, written, "subnet4[0].reservations") == [written[1], written[0]]


def _file_and_daemon(identifier_in_file, ip="10.0.0.5"):
    subnet = {"id": 1, "subnet": "10.0.0.0/24", "pools": [{"pool": "10.0.0.100 - 10.0.0.200"}]}
    daemon = {
        "Dhcp4": dict(
            valid_lifetime(),
            subnet4=[dict(subnet, reservations=[{"hw-address": "01:02:03:04:05:06", "ip-address": "10.0.0.5"}])],
        )
    }
    file_ = {
        "Dhcp4": dict(
            valid_lifetime(),
            subnet4=[dict(subnet, reservations=[{"hw-address": identifier_in_file, "ip-address": ip}])],
        )
    }
    return file_, daemon


def valid_lifetime():
    return {"valid-lifetime": 4000}


class TestAFileThatOnlySpellsAnIdentifierAnotherWay:
    def test_it_is_proved_and_not_a_difference(self):
        file_, daemon = _file_and_daemon("1:2:3:4:5:6")
        assert api.file_in_daemon(file_, daemon, "dhcp4") is True
        assert api.difference_text(file_, daemon, "dhcp4") == ""

    def test_a_changed_byte_is_still_a_difference_and_is_named(self):
        file_, daemon = _file_and_daemon("1:2:3:4:5:7")
        assert api.file_in_daemon(file_, daemon, "dhcp4") is False
        assert api.difference_text(file_, daemon, "dhcp4").startswith("at Dhcp4.subnet4[0].reservations[0].hw-address:")

    def test_a_changed_address_beside_the_same_identifier_is_a_difference(self):
        file_, daemon = _file_and_daemon("1:2:3:4:5:6", ip="10.0.0.9")
        assert api.file_in_daemon(file_, daemon, "dhcp4") is False

    def test_a_list_in_another_order_with_such_spellings_is_paired_by_identifier(self):
        file_, daemon = _file_and_daemon("a:bb:cc:dd:ee:08")
        second = {"hw-address": "1:2:3:4:5:6", "ip-address": "10.0.0.5"}
        file_["Dhcp4"]["subnet4"][0]["reservations"] = [file_["Dhcp4"]["subnet4"][0]["reservations"][0], second]
        daemon["Dhcp4"]["subnet4"][0]["reservations"] = [
            {"hw-address": "01:02:03:04:05:06", "ip-address": "10.0.0.5"},
            {"hw-address": "0a:bb:cc:dd:ee:08", "ip-address": "10.0.0.5"},
        ]
        assert api.file_in_daemon(file_, daemon, "dhcp4") is True


# ── BS33 ─────────────────────────────────────────────────────────────────────

NOW = 3000


@pytest.fixture
def proof_world(monkeypatch):
    """`file_proof` over a host whose clock says what the test wants: the file written at `mtime`, the daemon's last load at `NOW - reload`. The vector is one that does NOT list a logger's `maxsize`
    (as on a hand-written file, reader D's cells), so the defaults model would name it."""
    box = {"file": None, "live": None, "mtime": 2900, "reload": 500}

    def read_config_proof(server, service, capture=True):
        times = {"mtime": box["mtime"], "now": NOW, "daemon": {"reload": box["reload"], "uptime": 5000}}
        return copy.deepcopy(box["file"]), "a" * 64, times

    monkeypatch.setattr(kea_host, "read_config_proof", read_config_proof)
    monkeypatch.setattr(api, "_get", lambda server, service, timeout=None: (copy.deepcopy(box["live"]), "d1", ""))
    vector = api.DefaultsSet({"valid-lifetime"})
    monkeypatch.setattr(api, "defaults_for", lambda server, service="dhcp4": (vector, {}))
    server = {"name": "kea-a", "ssh_host": "10.0.0.2"}  # no id: no revision store is asked
    return box, server


def _logger(maxsize=None):
    output = {"output": "/var/log/kea.log"}
    if maxsize is not None:
        output["maxsize"] = maxsize
    return {"valid-lifetime": 4000, "loggers": [{"name": "kea-dhcp4", "output-options": [output]}]}


# ── BS31 a ───────────────────────────────────────────────────────────────────


class TestAChangeSetsRestartGoesThroughThePacing:
    """(Q270, BS31 a; TXN-004, reader E's mutations: `kea_changeset._restart` calling the unpaced `_service_action`, and the "waited" line never appended.) Written against the behavior - a restart
    of a change set is asked of `kea_host.service_action`, never of what it wraps, and the line appears when `waited` is set - not against the lines of either function."""

    @pytest.fixture
    def asked(self, monkeypatch):
        box = {"paced": [], "unpaced": [], "answer": {"ok": True, "code": "ok"}}

        def paced(server, service, action):
            box["paced"].append((server["name"], service, action))
            return dict(box["answer"])

        def unpaced(*args, **kwargs):
            box["unpaced"].append(args)
            return {"ok": True, "code": "ok"}

        monkeypatch.setattr(kea_host, "service_action", paced)
        monkeypatch.setattr(kea_host, "_service_action", unpaced, raising=False)
        return box

    def _target(self):
        return SimpleNamespace(server={"name": "kea-a", "ssh_host": "10.0.0.2"}, name="kea-a")

    def test_the_restart_is_asked_of_the_paced_function_and_says_how_long_it_waited(self, asked):
        asked["answer"] = {"ok": True, "code": "ok", "waited": 4.5}
        lines = []
        answer = kea_changeset._restart(self._target(), "dhcp4", "kea-dhcp4", lines)
        assert asked["paced"] == [("kea-a", "dhcp4", "restart")] and asked["unpaced"] == []
        assert answer["ok"] is True
        assert len(lines) == 1 and lines[0][0] == "warning"
        assert "kea-a" in lines[0][1] and "waited 4.5 s before restarting kea-dhcp4" in lines[0][1]

    def test_a_restart_that_did_not_wait_adds_no_line(self, asked):
        lines = []
        kea_changeset._restart(self._target(), "dhcp4", "kea-dhcp4", lines)
        assert asked["paced"] == [("kea-a", "dhcp4", "restart")] and asked["unpaced"] == [] and lines == []

"""
tests/test_q282_options.py
──────────────────────────
Q282 (lane B): the rows of the pass on Q281 that touch the options page, through the routes with a database. Kea worlds as `tests/test_q281_options6.py`
(`tests/_author_world.World`, two Kea hosts whose kea-dhcp6.conf really changes) and `tests/test_subnet_options.py` (one Kea host, kea-dhcp4.conf).
The pure half is `tests/test_q282_options_pure.py`.
"""

import copy
import json
import pathlib

import pytest

from jen import extensions
from tests._author_world import World

V4 = {10: {"name": "LAN", "cidr": "10.0.10.0/24"}}
V6 = {5: {"name": "V6-FIVE", "cidr": "2001:db8:5::/64", "paired_subnet4_id": None}}

POSIX = "EST5EDT4,M3.2.0/02:00,M11.1.0/02:00"
POSIX_DATA = "EST5EDT4\\,M3.2.0/02:00\\,M11.1.0/02:00"
WIRE = json.loads(pathlib.Path("tests/vectors/q282_text_option_wire.json").read_text(encoding="utf-8"))


def _opt6(code, name, data, **more):
    return {"name": name, "code": code, "space": "dhcp6", "csv-format": True, "data": data, **more}


def _base6():
    return {
        "Dhcp6": {
            "interfaces-config": {"interfaces": []},
            "valid-lifetime": 4000,
            "option-data": [_opt6(24, "domain-search", "example.com")],
            "subnet6": [{"id": 5, "subnet": "2001:db8:5::/64", "pools": [{"pool": "2001:db8:5::100-2001:db8:5::1ff"}]}],
        }
    }


@pytest.fixture
def world(monkeypatch, db, mock_kea, ipv6_flag_on):
    w = World(monkeypatch)
    monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal", lambda server, cfg: "")
    monkeypatch.setattr(
        "jen.services.investigation_logging.file_write_refusal_for", lambda server, cfg, service="dhcp4": ""
    )
    w.fake.responses["service"] = {"ok": True, "unit": "kea-dhcp6-server", "state": "active"}
    for sid in (1, 2):
        w.put(sid, _base6(), f"sha-{sid}")
    monkeypatch.setattr(extensions, "SUBNET_MAP", copy.deepcopy(V4))
    monkeypatch.setattr(extensions, "SUBNET6_MAP", copy.deepcopy(V6))
    w.answer = None

    def kea6_command(command, arguments=None, server=None):
        if isinstance(w.answer, Exception):
            raise w.answer
        if w.answer is not None:
            return w.answer
        return {"result": 0, "arguments": {"Dhcp6": w.fake.configs[(1, "dhcp6")]["Dhcp6"]}}

    monkeypatch.setattr("jen.services.kea6.kea6_command", kea6_command)
    return w


def _dhcp6(w, server=1):
    return w.fake.configs[(server, "dhcp6")]["Dhcp6"]


def _audits(db, action):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT entity, details FROM audit_log WHERE action=%s ORDER BY id", (action,))
        return [(r["entity"], r["details"]) for r in cur.fetchall()]


def _flashes(client):
    with client.session_transaction() as sess:
        return [msg for _cat, msg in sess.get("_flashes", [])]


def _set6(client, level, key, code, data, **more):
    return client.post(
        "/subnets/options/set",
        data={"family": "v6", "level": level, "key": key, "code": str(code), "data": data, **more},
    )


def _set4(client, level, key, code, data, **more):
    return client.post(
        "/subnets/options/set", data={"level": level, "key": key, "code": str(code), "data": data, **more}
    )


@pytest.fixture
def world4(monkeypatch, mock_kea):
    from jen.services import kea as kea_svc
    from jen.services import kea_host
    from tests._kea_host_fakes import FakeHelper

    dhcp4 = {
        "Dhcp4": {
            "valid-lifetime": 3600,
            "option-data": [],
            "subnet4": [{"id": 10, "subnet": "10.0.10.0/24", "pools": [{"pool": "10.0.10.10 - 10.0.10.99"}]}],
        }
    }
    monkeypatch.setattr(
        extensions, "KEA_SERVERS", [{"id": 1, "name": "Kea A", "ssh_host": "10.0.0.5", "ssh_user": "kea"}]
    )
    monkeypatch.setattr(extensions, "SUBNET_MAP", copy.deepcopy(V4))
    fake = FakeHelper()
    fake.configs[(1, "dhcp4")] = copy.deepcopy(dhcp4)

    def config_get(*a, **kw):
        return {"result": 0, "arguments": copy.deepcopy(fake.configs[(1, "dhcp4")])}

    monkeypatch.setattr(kea_svc, "kea_command", config_get)
    monkeypatch.setattr(
        kea_svc,
        "get_active_kea_server",
        lambda: {"id": 1, "name": "Kea A", "api_url": "http://x", "api_user": "u", "api_pass": "p"},
    )
    fake.responses["test-config"] = {"ok": True}
    fake.responses["apply-config"] = {"ok": True, "backup": None}
    fake.responses["service"] = {"ok": True, "unit": "kea-dhcp4-server", "state": "active"}
    monkeypatch.setattr(kea_host, "helper_call", fake.helper_call)
    return fake


def _applied4(fake):
    """The Dhcp4 of the LAST apply-config sent (`payload_for` answers the first)."""
    return [p for (_sid, op, p) in fake.calls if op == "apply-config"][-1]["config"]["Dhcp4"]


# ── C3: a text option is sent as the operator typed it ──────────────────────


class TestATextOptionIsWrittenAsTyped:
    """C3. The record of what Kea does with each form is `tests/vectors/q282_text_option_wire.json` (the cases of `pass/q282/s1/out/<version>/A6.jsonl` and `A4.jsonl`)."""

    def _recorded(self, family, data, sent):
        assert any(r["family"] == family and r["data"] == data and r["sent"] == sent for r in WIRE["rows"]), (
            data,
            sent,
        )

    def test_option_41_with_the_full_posix_zone_is_written_escaped_to_both_hosts(self, logged_in_client, world):
        self._recorded("v6", POSIX_DATA, POSIX)
        _set6(logged_in_client, "global", "", 41, POSIX)
        for sid in (1, 2):
            entry = _dhcp6(world, sid)["option-data"][-1]
            assert entry == {
                "name": "new-posix-timezone",
                "code": 41,
                "space": "dhcp6",
                "csv-format": True,
                "data": POSIX_DATA,
            }

    @pytest.mark.parametrize(
        "code, text, data",
        [
            (59, "https://example.org/cp?a=1,2", "https://example.org/cp?a=1\\,2"),
            (103, "a\\b", "a\\\\b"),
            (42, 'a"b', 'a"b'),
            (41, "a\\,b", "a\\\\\\,b"),
            (41, "a,b,c", "a\\,b\\,c"),
        ],
    )
    def test_each_text_option_each_character(self, logged_in_client, world, code, text, data):
        _set6(logged_in_client, "subnet", "5", code, text)
        assert _dhcp6(world)["subnet6"][0]["option-data"][-1]["data"] == data
        assert _dhcp6(world, 2)["subnet6"][0]["option-data"][-1]["data"] == data

    def test_an_ipv4_text_option_is_written_escaped(self, logged_in_client, world4):
        self._recorded("v4", "a\\,b", "a,b")
        _set4(logged_in_client, "global", "", 12, "a,b")
        (entry,) = [o for o in _applied4(world4)["option-data"] if o["code"] == 12]
        assert entry["data"] == "a\\,b" and entry["csv-format"] is True

    def test_every_ipv4_text_option_takes_the_escape(self, logged_in_client, world4):
        written = {}
        for code in (12, 40, 47, 60, 66, 67):
            _set4(logged_in_client, "subnet", "10", code, "x,y")
            (entry,) = [o for o in _applied4(world4)["subnet4"][0]["option-data"] if o["code"] == code]
            written[code] = entry["data"]
        assert written == dict.fromkeys((12, 40, 47, 60, 66, 67), "x\\,y")

    def test_the_page_shows_the_text_as_typed(self, logged_in_client, world):
        _set6(logged_in_client, "global", "", 41, POSIX)
        html = logged_in_client.get("/subnets/options?family=v6").get_data(as_text=True)
        assert POSIX in html and POSIX_DATA not in html
        assert "only up to its first comma" not in html

    def test_the_ipv4_page_shows_the_text_as_typed(self, logged_in_client, world4):
        world4.configs[(1, "dhcp4")]["Dhcp4"]["option-data"] = [
            {"name": "host-name", "code": 12, "space": "dhcp4", "csv-format": True, "data": "a\\,b"}
        ]
        html = logged_in_client.get("/subnets/options").get_data(as_text=True)
        assert "a,b" in html and "a\\,b" not in html and "only up to its first comma" not in html

    def test_a_save_over_what_the_page_shows_changes_nothing(self, logged_in_client, world):
        _set6(logged_in_client, "global", "", 41, POSIX)
        before = copy.deepcopy(world.fake.configs)
        shown = logged_in_client.get("/subnets/options?family=v6").get_data(as_text=True)
        assert POSIX in shown
        _set6(logged_in_client, "global", "", 41, POSIX)
        assert world.fake.configs == before


class TestAHeldBareComma:
    HINT = "Kea sends this value only up to its first comma. Save it here to send all of it."

    def test_the_hint_is_under_a_value_with_a_bare_comma_and_the_text_is_shown(self, logged_in_client, world):
        _dhcp6(world)["option-data"].append(_opt6(59, "bootfile-url", "http://x/a,b"))
        html = logged_in_client.get("/subnets/options?family=v6").get_data(as_text=True)
        assert "http://x/a,b" in html and self.HINT in html
        assert html.count(self.HINT) == 1

    def test_a_save_writes_the_escaped_form_and_the_hint_goes(self, logged_in_client, world):
        _dhcp6(world)["option-data"].append(_opt6(59, "bootfile-url", "http://x/a,b"))
        _set6(logged_in_client, "global", "", 59, "http://x/a,b")
        for sid in (1,):
            entry = [o for o in _dhcp6(world, sid)["option-data"] if o["code"] == 59]
            assert [o["data"] for o in entry] == ["http://x/a\\,b"]
        html = logged_in_client.get("/subnets/options?family=v6").get_data(as_text=True)
        assert "http://x/a,b" in html and self.HINT not in html

    def test_no_hint_under_an_escaped_value_or_a_list_that_separates(self, logged_in_client, world):
        _dhcp6(world)["option-data"].append(_opt6(59, "bootfile-url", "http://x/a\\,b"))
        _dhcp6(world)["option-data"].append(_opt6(21, "sip-server-dns", "a.example,b.example"))
        _dhcp6(world)["option-data"].append(_opt6(23, "dns-servers", "2001:db8::1,2001:db8::2"))
        html = logged_in_client.get("/subnets/options?family=v6").get_data(as_text=True)
        assert self.HINT not in html

    def test_the_ipv4_page_says_it_too(self, logged_in_client, world4):
        world4.configs[(1, "dhcp4")]["Dhcp4"]["option-data"] = [
            {"name": "host-name", "code": 12, "space": "dhcp4", "csv-format": True, "data": "a,b"}
        ]
        html = logged_in_client.get("/subnets/options").get_data(as_text=True)
        assert self.HINT in html


class TestWhatIsNotText:
    def test_an_fqdn_list_an_address_list_and_a_custom_code_are_written_as_before(self, logged_in_client, world):
        _set6(logged_in_client, "global", "", 21, "a.example, b.example")
        _set6(logged_in_client, "global", "", 23, "2001:db8::1, 2001:db8::2")
        _set6(logged_in_client, "global", "", 250, "0a0b", custom="1")
        data = {
            o["code"]: (o["data"], o["csv-format"]) for o in _dhcp6(world)["option-data"] if o["code"] in (21, 23, 250)
        }
        assert data == {21: ("a.example,b.example", True), 23: ("2001:db8::1,2001:db8::2", True), 250: ("0a0b", False)}

    def test_an_fqdn_with_a_comma_is_still_refused_or_a_list_as_before(self, logged_in_client, world):
        _set6(logged_in_client, "global", "", 64, "a.example,b.example")
        assert any("must be a valid domain name" in f for f in _flashes(logged_in_client))


# ── C9: bounds and custom codes ─────────────────────────────────────────────


class TestAnOptionThatIsTooLong:
    """FACTS part E (`pass/q282/s1/FACTS.md`): one bound, 60,000 bytes, and 255 for the IPv4 lists Kea cannot split."""

    def test_ipv6_a_value_one_byte_over_is_refused_before_anything_is_read_or_written(
        self, logged_in_client, world, db
    ):
        before = copy.deepcopy(world.fake.configs)
        _set6(logged_in_client, "global", "", 250, "ab" * 60001, custom="1")
        assert any("This option is too long: 60000 bytes at most." in f for f in _flashes(logged_in_client))
        assert world.fake.configs == before and world.fake.calls == []
        assert _audits(db, "SET_OPTION6") == []

    def test_ipv6_the_most_it_takes_is_written(self, logged_in_client, world):
        _set6(logged_in_client, "global", "", 250, "ab" * 60000, custom="1")
        assert [o["code"] for o in _dhcp6(world)["option-data"]] == [24, 250]

    def test_ipv6_an_address_list_of_3751_is_refused_and_3750_is_not(self, logged_in_client, world):
        def many(n):
            return ",".join(f"2001:db8::{i + 1:x}" for i in range(n))

        _set6(logged_in_client, "global", "", 31, many(3751))
        assert any("This option is too long" in f for f in _flashes(logged_in_client))
        assert [o["code"] for o in _dhcp6(world)["option-data"]] == [24]
        _set6(logged_in_client, "global", "", 31, many(3750))
        assert [o["code"] for o in _dhcp6(world)["option-data"]] == [24, 31]

    def test_a_long_text_is_counted_as_typed_not_as_escaped(self, logged_in_client, world):
        # 40,000 commas are 40,000 bytes of text and 80,000 of escaped data: the bound is on what is sent
        _set6(logged_in_client, "global", "", 59, "," * 40000)
        assert [o["code"] for o in _dhcp6(world)["option-data"]] == [24, 59]
        assert _dhcp6(world)["option-data"][-1]["data"] == "\\," * 40000

    def test_ipv4_64_addresses_are_refused_with_the_255_bound_and_nothing_is_written(
        self, logged_in_client, world4, db
    ):
        _set4(logged_in_client, "global", "", 42, ", ".join(f"10.0.0.{i + 1}" for i in range(64)))
        assert any("This option is too long: 255 bytes at most." in f for f in _flashes(logged_in_client))
        assert "apply-config" not in world4.ops() and _audits(db, "SET_DHCP_OPTION") == []

    def test_ipv4_63_addresses_are_written(self, logged_in_client, world4):
        _set4(logged_in_client, "global", "", 42, ", ".join(f"10.0.0.{i + 1}" for i in range(63)))
        assert "apply-config" in world4.ops()

    def test_ipv4_a_long_text_is_not_refused_and_one_past_the_bound_is(self, logged_in_client, world4):
        _set4(logged_in_client, "global", "", 66, "h" * 1000)
        assert "apply-config" in world4.ops()
        before = len(world4.calls)
        _set4(logged_in_client, "global", "", 66, "h" * 60001)
        assert any("This option is too long: 60000 bytes at most." in f for f in _flashes(logged_in_client))
        assert len(world4.calls) == before


class TestACustomCodeKeaRefuses:
    SENTENCE = "cannot be set as a custom option: Kea does not accept it."

    def test_ipv6_144_is_refused_and_nothing_is_written(self, logged_in_client, world, db):
        before = copy.deepcopy(world.fake.configs)
        _set6(logged_in_client, "global", "", 144, "0a0b", custom="1")
        assert any(f"Code 144 {self.SENTENCE}" in f for f in _flashes(logged_in_client))
        assert world.fake.configs == before and world.fake.calls == [] and _audits(db, "SET_OPTION6") == []

    @pytest.mark.parametrize("code", [3, 60, 250])
    def test_ipv6_a_code_that_takes_some_body_goes_on_to_kea(self, logged_in_client, world, code):
        _set6(logged_in_client, "global", "", code, "ab" * 16, custom="1")
        assert not any(self.SENTENCE in f for f in _flashes(logged_in_client))
        assert code in [o["code"] for o in _dhcp6(world)["option-data"]]

    def test_ipv4_a_code_kea_defines_under_the_default_name_is_refused(self, logged_in_client, world4, db):
        _set4(logged_in_client, "global", "", 17, "0a0b", custom="1")
        assert any(f"Code 17 {self.SENTENCE}" in f for f in _flashes(logged_in_client))
        assert "apply-config" not in world4.ops() and _audits(db, "SET_DHCP_OPTION") == []

    def test_ipv4_255_is_refused_under_a_name_too(self, logged_in_client, world4):
        _set4(logged_in_client, "global", "", 255, "0a0b", custom="1", name="mine")
        assert any(f"Code 255 {self.SENTENCE}" in f for f in _flashes(logged_in_client))
        assert "apply-config" not in world4.ops()

    def test_ipv4_a_code_kea_defines_under_a_name_the_operator_gave_goes_on_to_kea(self, logged_in_client, world4):
        _set4(logged_in_client, "global", "", 17, "0a0b", custom="1", name="root-path")
        assert not any(self.SENTENCE in f for f in _flashes(logged_in_client))
        assert "apply-config" in world4.ops()

    def test_ipv4_an_undefined_code_is_written_as_before(self, logged_in_client, world4):
        _set4(logged_in_client, "global", "", 224, "0a0b", custom="1")
        assert "apply-config" in world4.ops()

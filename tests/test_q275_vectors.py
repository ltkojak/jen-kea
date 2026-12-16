"""
tests/test_q275_vectors.py
──────────────────────────
(Q275) tests/vectors/lease6_replies.json holds REAL answers of kea-dhcp6 3.0.5, 3.2.1 and 3.3.4, cut from the measurement records of the plan for 7.4.0
(pass/q74-plan/measure). Q-b's parser reads every shape in it. Pure: `py -m pytest --noconftest tests/test_q275_vectors.py -q`.
"""

import json
import pathlib

import pytest

PATH = pathlib.Path(__file__).resolve().parent / "vectors" / "lease6_replies.json"
KEYS = {"kea", "backend", "command", "arguments", "reply", "note"}
VERSIONS = {"3.0.5", "3.2.1", "3.3.4"}
COMMANDS = {
    "lease6-add",
    "lease6-get",
    "lease6-get-all",
    "lease6-get-page",
    "lease6-get-by-duid",
    "lease6-get-by-hw-address",
    "lease6-get-by-state",
    "stat-lease6-get",
    "reservation-add",
    "reservation-get",
    "reservation-get-all",
    "reservation-get-page",
}
SECRET_KEYS = {"password", "user"}


@pytest.fixture(scope="module")
def vectors():
    return json.loads(PATH.read_text(encoding="utf-8"))


def _walk(value):
    yield value
    if isinstance(value, dict):
        for v in value.values():
            yield from _walk(v)
    elif isinstance(value, list):
        for v in value:
            yield from _walk(v)


def _leases(vectors, version=None):
    for e in vectors:
        if version and e["kea"] != version:
            continue
        for node in _walk(e["reply"]):
            if isinstance(node, dict) and "ip-address" in node and "duid" in node:
                yield e, node


class TestTheFile:
    def test_it_parses_and_is_a_list(self, vectors):
        assert isinstance(vectors, list) and vectors

    def test_every_entry_has_the_keys(self, vectors):
        for e in vectors:
            assert set(e) == KEYS, e.get("command")
            assert e["backend"] in ("memfile", "pgsql")
            assert isinstance(e["arguments"], dict) and isinstance(e["reply"], dict) and e["note"]

    def test_every_version_is_one_of_the_three(self, vectors):
        assert {e["kea"] for e in vectors} == VERSIONS

    def test_every_command_is_present(self, vectors):
        assert {e["command"] for e in vectors} >= COMMANDS

    def test_no_secret_survives(self, vectors):
        for e in vectors:
            for node in _walk(e):
                if isinstance(node, dict):
                    assert not (SECRET_KEYS & {k.lower() for k in node}), e["command"]
        assert "password" not in PATH.read_text(encoding="utf-8").lower()

    def test_no_recorder_bookkeeping_is_left(self, vectors):
        for e in vectors:
            for node in _walk(e["reply"]):
                if isinstance(node, dict):
                    assert not [k for k in node if k.endswith("__len")]


class TestTheShapesQbReads:
    def test_an_ia_na_lease_has_no_expire_pool_id_or_prefix_len(self, vectors):
        found = [n for e, n in _leases(vectors) if e["command"] == "lease6-get" and n["type"] == "IA_NA"]
        assert found
        for n in found:
            assert not ({"expire", "pool-id", "prefix-len", "hw-address"} & set(n))

    def test_a_lease_with_hw_address_a_user_context_and_a_prefix_are_present(self, vectors):
        leases = [n for _e, n in _leases(vectors)]
        assert any("hw-address" in n for n in leases)
        assert any("user-context" in n for n in leases)
        assert any(n["type"] == "IA_PD" and "prefix-len" in n for n in leases)

    def test_prefix_len_is_only_on_a_prefix_and_no_lease_has_expire_or_pool_id(self, vectors):
        for _e, n in _leases(vectors):
            assert ("prefix-len" in n) == (n["type"] == "IA_PD")
            assert "expire" not in n and "pool-id" not in n

    def test_states_0_1_and_3_all_come_back_from_get_all(self, vectors):
        for version in VERSIONS:
            states = {n["state"] for e, n in _leases(vectors, version) if e["command"] == "lease6-get-all"}
            assert {0, 1, 3} <= states, version

    def test_the_empty_get_all_is_result_3_with_an_empty_list_on_every_version(self, vectors):
        empty = [e for e in vectors if e["command"] == "lease6-get-all" and e["reply"]["result"] == 3]
        assert {e["kea"] for e in empty} == VERSIONS
        for e in empty:
            assert e["reply"]["arguments"] == {"leases": []}

    def test_a_page_answers_count_and_a_prefix_is_not_found_without_its_type(self, vectors):
        pages = [e for e in vectors if e["command"] == "lease6-get-page" and e["reply"]["result"] == 0]
        assert pages
        for e in pages:
            assert e["reply"]["arguments"]["count"] == len(e["reply"]["arguments"]["leases"])
        untyped = [
            e
            for e in vectors
            if e["command"] == "lease6-get" and "type" not in e["arguments"] and e["reply"]["result"] == 3
        ]
        assert {e["kea"] for e in untyped} == VERSIONS
        for e in untyped:
            assert e["arguments"]["ip-address"].endswith("::")

    def test_the_versions_differ_where_the_measurement_says(self, vectors):
        def result(version, command):
            return [e["reply"]["result"] for e in vectors if e["kea"] == version and e["command"] == command]

        assert set(result("3.0.5", "lease6-get-by-hw-address")) == {2}
        assert set(result("3.0.5", "lease6-get-by-state")) == {2}
        for v in ("3.2.1", "3.3.4"):
            assert set(result(v, "lease6-get-by-hw-address")) == {0}
            assert set(result(v, "lease6-get-by-state")) == {0}
        ta = {
            e["kea"]: e["reply"]["result"]
            for e in vectors
            if e["command"] == "lease6-add" and e["arguments"].get("type") == "IA_TA"
        }
        assert ta == {"3.0.5": 0, "3.2.1": 1, "3.3.4": 1}

    def test_a_reservation_with_addresses_and_prefixes_and_a_name_only_one(self, vectors):
        hosts = [
            h
            for e in vectors
            if e["command"] == "reservation-get-all"
            for h in (e["reply"].get("arguments") or {}).get("hosts", [])
        ]
        assert any(h.get("ip-addresses") and h.get("prefixes") for h in hosts)
        assert any(h.get("hostname") == "name-only" and not h["ip-addresses"] and not h["prefixes"] for h in hosts)
        assert not any("ip-address" in h for h in hosts), "the v4 field never comes back"

    def test_the_reservation_page_with_next(self, vectors):
        pages = [
            e
            for e in vectors
            if e["command"] == "reservation-get-page" and "next" in (e["reply"].get("arguments") or {})
        ]
        assert pages
        for e in pages:
            nxt = e["reply"]["arguments"]["next"]
            assert set(nxt) == {"from", "source-index"}

    def test_with_a_hosts_database_a_host_written_to_all_comes_back_twice(self, vectors):
        both = [
            e
            for e in vectors
            if e["backend"] == "pgsql"
            and e["command"] == "reservation-get-all"
            and e["arguments"].get("operation-target") == "all"
        ]
        assert both
        for e in both:
            names = [h["hostname"] for h in e["reply"]["arguments"]["hosts"]]
            assert any(names.count(n) == 2 for n in names)

"""
tests/kea_compat/test_q280_config6.py
──────────────────────────────────────
(Q280) Does a REAL kea-dhcp6 accept what Jen's new IPv6 subnet, shared network and prefix-delegation routes write, and refuse what the Subnets page refuses?

The vector (`tests/vectors/q280_config6.json`, replayed by `config6_vector.py`) is the sequence an operator makes on the page: a shared network, a subnet with an address pool, a
delegated-prefix pool and an excluded prefix in it, a subnet with a delegated-prefix pool only, a bare one, moves in and out of a network, delegated-prefix rows edited and
removed, deletes. Each step's call is the one the ROUTE made (recorded, and re-recorded by `tests/test_q280_config6_vectors.py`). The documents are made on the daemon's OWN
configuration (`config-get`: its hook libraries, databases, control sockets and server id stay), with the vector's subnets and networks in place of its own, and each is given to the
daemon with `config-test`: read-only, never `config-set`. The refused cases are made with the engine past the page's checks; Kea's own sentence is not matched, only that it refuses and
says something.

The workflow runs this file in all three IPv6 runs of a leg (the database daemon, the lease-file daemon, the daemon with no hook library), each time with `KEA_COMPAT_URL6` at another
daemon. Every test skips unless KEA_COMPAT_URL6 is set. A document and the reply of a daemon are never printed whole: a `config-get` reply can carry a database password.
"""

import base64
import json
import os
import urllib.request

import pytest

from tests.kea_compat import config6_vector as vec

URL6 = os.environ.get("KEA_COMPAT_URL6", "")
USER = os.environ.get("KEA_COMPAT_USER", "")
PASS = os.environ.get("KEA_COMPAT_PASS", "")

pytestmark = [
    pytest.mark.kea_compat,
    pytest.mark.skipif(not URL6, reason="KEA_COMPAT_URL6 not set - the kea-dhcp6 half of the real-Kea suite"),
]

VECTOR = vec.load()


def ask(command, arguments=None):
    """One command to the daemon by plain HTTP, Kea's own reply (the test's own client, none of Jen's in between)."""
    body = {"command": command}
    if arguments is not None:
        body["arguments"] = arguments
    request = urllib.request.Request(  # nosec B310 - the compat job's own loopback daemon
        URL6, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}
    )
    if USER:
        request.add_header("Authorization", "Basic " + base64.b64encode(f"{USER}:{PASS}".encode()).decode())
    with urllib.request.urlopen(request, timeout=60) as response:  # nosec B310
        reply = json.loads(response.read())
    return reply[0] if isinstance(reply, list) else reply


def config_test(dhcp6):
    """`(result, text)` of Kea's `config-test` of this `Dhcp6` section. The text is Kea's sentence; the document is not echoed."""
    reply = ask("config-test", {"Dhcp6": dhcp6})
    return reply.get("result"), str(reply.get("text", ""))


@pytest.fixture(scope="module")
def start():
    reply = ask("config-get")
    assert reply["result"] == 0, "the daemon did not answer config-get"
    return vec.with_base(reply["arguments"]["Dhcp6"], VECTOR["base"])


@pytest.fixture(scope="module")
def documents(start):
    return vec.step_documents(start, VECTOR["steps"])


class TestTheDocumentsOfTheNewRoutes:
    def test_the_daemons_own_configuration_with_the_base_subnets_is_accepted(self, start):
        # the control: a refusal below is the change's, not the base's
        result, text = config_test(start)
        assert result == 0, text

    def test_every_step_made_a_change(self, documents):
        assert [code for _name, _doc, code in documents] == ["ok"] * len(VECTOR["steps"])

    @pytest.mark.parametrize("index", range(len(VECTOR["steps"])))
    def test_kea_accepts_the_document_after_each_step(self, documents, index):
        name, doc, _code = documents[index]
        result, text = config_test(doc)
        assert result == 0, f"{name}: {text}"

    def test_a_delegated_prefix_pool_with_an_excluded_prefix_is_in_the_document_kea_accepted(self, documents):
        by_name = {name: doc for name, doc, _code in documents}
        doc = by_name["add-9-in-guest-pool-pd-excluded-dns-paired"]
        guest = next(n for n in doc["shared-networks"] if n["name"] == "guest")
        pool = guest["subnet6"][0]["pd-pools"][0]
        assert pool["excluded-prefix"] == "2001:db8:9000:1::" and pool["excluded-prefix-len"] == 64

    def test_the_test_never_changes_the_daemon(self, start):
        # config-test only: the daemon still serves the subnets it started with (the vector's base ids are not among them unless it had them)
        live = ask("config-get")["arguments"]["Dhcp6"]
        ids = {s["id"] for s in live.get("subnet6", [])}
        for network in live.get("shared-networks", []):
            ids |= {s["id"] for s in network.get("subnet6", [])}
        assert not ({9, 10, 11} & ids)


class TestWhatTheRoutesRefuseKeaRefusesToo:
    @pytest.mark.parametrize("case", [c for c in VECTOR["refused"] if c["ops"]], ids=lambda c: c["name"])
    def test_kea_refuses_it_and_says_why(self, start, case):
        doc = vec.refused_document(start, case)
        result, text = config_test(doc)
        assert result != 0, f"{case['name']}: Kea accepted a document the page refuses ({case['why']})"
        assert text.strip(), f"{case['name']}: Kea refused without a sentence"

    @pytest.mark.parametrize("case", [c for c in VECTOR["refused"] if c.get("engine_code")], ids=lambda c: c["name"])
    def test_jens_engine_refuses_it_first_with_its_own_code(self, start, case):
        _doc, code = vec.apply_call(start, case["engine_code"]["op"])
        assert code == case["engine_code"]["code"]

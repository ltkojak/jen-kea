"""
tests/kea_compat/test_q285_import6.py
──────────────────────────────────────
(Q285) Does a REAL kea-dhcp6 accept what Jen's IPv6 importers make of a `dhcpd6.conf` and of the `<IPv6>` section of a Windows export?

Each fixture (`tests/kea_compat/import6_cases.py`: the three `dhcpd6.conf` files under `tests/fixtures/isc6/`, which a real
`dhcpd -6 -t` accepted, and the SYNTHETIC Windows export) is read by Jen's parser and mapped by `dhcp6_import.to_kea6` onto the
daemon's OWN configuration (`config-get`: its hook libraries, databases, control sockets and server id stay; its subnets and shared
networks are left out so a fixture's prefix meets none), with every subnet included, the global options and the classes ticked and
the reservations in the subnets. The document is given to the daemon with `config-test`: read-only, never `config-set`.

The workflow runs this file in the three IPv6 runs of a leg (the database daemon, the lease-file daemon, the daemon with no hook
library), each time with `KEA_COMPAT_URL6` at another daemon, and in the main run as part of `tests/kea_compat`. Every test skips
unless KEA_COMPAT_URL6 is set. A document and the reply of a daemon are never printed whole: a `config-get` reply can carry a
database password.
"""

import base64
import json
import os
import urllib.request

import pytest

from tests.kea_compat import import6_cases as cases

URL6 = os.environ.get("KEA_COMPAT_URL6", "")
USER = os.environ.get("KEA_COMPAT_USER", "")
PASS = os.environ.get("KEA_COMPAT_PASS", "")

pytestmark = [
    pytest.mark.kea_compat,
    pytest.mark.skipif(not URL6, reason="KEA_COMPAT_URL6 not set - the kea-dhcp6 half of the real-Kea suite"),
]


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
def daemon():
    reply = ask("config-get")
    assert reply["result"] == 0, "the daemon did not answer config-get"
    return reply["arguments"]["Dhcp6"]


class TestARealKeaDhcp6TakesWhatTheImportersMake:
    def test_the_daemons_own_configuration_without_its_subnets_is_accepted(self, daemon):
        # the control: a refusal below is the import's, not the base's
        base = dict(daemon, **{"subnet6": [], "shared-networks": []})
        result, text = config_test(base)
        assert result == 0, text

    @pytest.mark.parametrize("name", sorted(cases.CASES))
    def test_kea_accepts_the_candidate_of_the_fixture(self, daemon, name):
        doc = cases.candidate(name, daemon)
        assert doc.get("subnet6") or doc.get("shared-networks"), f"{name}: the candidate holds no subnet"
        result, text = config_test(doc)
        assert result == 0, f"{name}: {text}"

    def test_a_candidate_kea_must_refuse_is_refused(self, daemon):
        # the control of the test itself: the same document with a pool outside its subnet is refused, so an accept above was a judgment
        doc = cases.candidate("dhcpd6-basic", daemon)
        doc["subnet6"][0]["pools"] = [{"pool": "2001:db8:ffff::1-2001:db8:ffff::2"}]
        result, text = config_test(doc)
        assert result != 0 and text.strip()

    def test_the_test_never_changes_the_daemon(self, daemon):
        live = ask("config-get")["arguments"]["Dhcp6"]
        ids = {s["id"] for s in live.get("subnet6", [])}
        for network in live.get("shared-networks", []):
            ids |= {s["id"] for s in network.get("subnet6", [])}
        assert not ({cases.FIRST_ID, cases.FIRST_ID + 1, cases.FIRST_ID + 2} & ids)

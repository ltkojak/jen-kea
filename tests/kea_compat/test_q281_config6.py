"""
tests/kea_compat/test_q281_config6.py
──────────────────────────────────────
(Q281) Does a REAL kea-dhcp6 accept what Jen's new IPv6 options, client-class and DDNS routes write, and refuse what the pages refuse?

The vector (`tests/vectors/q281_config6.json`, read by `q281_vector.py`) holds the engine calls the three routes make (`tests/test_q281_config6_vectors.py` keeps them true to the routes).
Each case is made on the daemon's OWN configuration (`config-get`: its hook libraries, databases, control sockets and server id stay), with the vector's subnets, shared networks,
client classes and global options in place of its own and no DDNS key (a file says nothing; the daemon holds a default for each), and is given to the daemon with `config-test`:
read-only, never `config-set`. Groups: `options`, `classes`, `ddns` (accepted), `refused` (the pages refuse it and Kea refuses it on 3.0, 3.2 and 3.3: a non-zero result with a
sentence; Kea's own sentence is not matched) and `page_only` (the pages refuse it and Kea may not: each row says per version what Kea does, from `pass/q281/s/FACTS.md`; a
row whose daemon starts nothing is `accepted-not-started`: `config-test` accepts it, the start fails, so only the test is asserted). A row marked `"by": "file"` is skipped here: the control socket's `config-test` does not run the file parser's keyword and value checks and
refuses the older conflict key the file parser takes, so those rows are proved with `kea-dhcp6 -t` and a start (the real-Kea run of the pass, `by_why` says what was measured).

The workflow runs this file in all three IPv6 runs of a leg (the database daemon, the lease-file daemon, the daemon with no hook library), each time with `KEA_COMPAT_URL6` at another
daemon. Every test skips unless KEA_COMPAT_URL6 is set. A document and the reply of a daemon are never printed whole: a `config-get` reply can carry a database password.
"""

import base64
import json
import os
import urllib.request

import pytest

from tests.kea_compat import q281_vector as vec

URL6 = os.environ.get("KEA_COMPAT_URL6", "")
USER = os.environ.get("KEA_COMPAT_USER", "")
PASS = os.environ.get("KEA_COMPAT_PASS", "")

pytestmark = [
    pytest.mark.kea_compat,
    pytest.mark.skipif(not URL6, reason="KEA_COMPAT_URL6 not set - the kea-dhcp6 half of the real-Kea suite"),
]

VECTOR = vec.load()
#: (Q282, V7) the cases only Kea's FILE parser answers: each is a test of its own that is SKIPPED with the reason, never reported as passed, so the results table counts it as skipped
BY_FILE = [
    (group, case)
    for group in (*vec.GROUPS, "refused", "page_only")
    for case in VECTOR[group]
    if case.get("by") == "file"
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
def start():
    reply = ask("config-get")
    assert reply["result"] == 0, "the daemon did not answer config-get"
    return vec.with_base(reply["arguments"]["Dhcp6"], VECTOR["base"])


@pytest.fixture(scope="module")
def line():
    """`"3.0"`, `"3.2"` or `"3.3"`: the line of releases of the daemon under test (the page_only rows answer per line)."""
    reply = ask("version-get")
    assert reply["result"] == 0
    return vec.version_key(str(reply.get("text", "")))


class TestTheBaseIsOneTheDaemonAccepts:
    def test_the_daemons_own_configuration_with_the_vectors_base_is_accepted(self, start):
        # the control: a refusal below is the change's, not the base's
        result, text = config_test(start)
        assert result == 0, text

    def test_the_test_never_changes_the_daemon(self, start):
        # config-test only: a class the daemon is given to test is not one it serves afterward
        probe = dict(start, **{"client-classes": [{"name": "q281probe", "test": "option[16].exists"}]})
        result, text = config_test(probe)
        assert result == 0, text
        live = ask("config-get")["arguments"]["Dhcp6"]
        assert "q281probe" not in {c.get("name") for c in live.get("client-classes", [])}


@pytest.mark.parametrize("group", vec.GROUPS)
class TestWhatTheRoutesWriteKeaAccepts:
    def test_every_case_made_the_change_it_says(self, start, group):
        for case in VECTOR[group]:
            doc, codes = vec.case_document(start, case)
            assert codes == case["codes"], case["name"]
            assert vec.holds(doc, case["expect"]) == [], case["name"]

    def test_kea_accepts_every_document(self, start, group):
        refused = []
        for case in VECTOR[group]:
            if case.get("by") == "file":
                continue  # proved with the file parser in the real-Kea run of the pass (`by_why`): config-test answers differently
            doc, _codes = vec.case_document(start, case)
            # a case the engine answers "managed", "notfound", "noclass", "boundary" or "referenced" leaves the document as it was before that call: it is still one Kea must accept
            result, text = config_test(doc)
            if result != 0:
                refused.append(f"{case['name']}: {text.strip()[:300]}")
        assert not refused, "\n".join(refused)


class TestWhatThePagesRefuseKeaRefusesToo:
    def test_kea_refuses_every_document_and_says_why(self, start):
        accepted, silent = [], []
        for case in VECTOR["refused"]:
            if case.get("by") == "file":
                continue  # only the file parser refuses it (`by_why`)
            doc, _codes = vec.apply_calls(start, case["ops"])
            result, text = config_test(doc)
            if result == 0:
                accepted.append(f"{case['name']} ({case['why']})")
            elif not text.strip():
                silent.append(case["name"])
        assert not accepted, "Kea accepted a document the page refuses:\n" + "\n".join(accepted)
        assert not silent, "Kea refused without a sentence: " + ", ".join(silent)


class TestWhatThePagesRefuseAndKeaMayNot:
    def test_kea_does_what_the_facts_measured_on_this_line(self, start, line):
        assert line in {"3.0", "3.2", "3.3"}, f"a version line the facts did not measure: {line}"
        wrong = []
        for case in VECTOR["page_only"]:
            if case.get("by") == "file":
                continue  # the file parser and config-test answer differently (`by_why`)
            doc, _codes = vec.apply_calls(start, case["ops"])
            result, text = config_test(doc)
            want = case["kea"][line]
            if want == "refused":
                if result == 0:
                    wrong.append(f"{case['name']}: accepted, the facts say refused on {line}")
            elif result != 0:
                wrong.append(f"{case['name']}: refused on {line} ({text.strip()[:200]}), the facts say {want}")
        assert not wrong, "\n".join(wrong)


class TestTheRowsOnlyTheFileParserAnswersAreSkipped:
    @pytest.mark.parametrize(("group", "case"), BY_FILE, ids=lambda v: v if isinstance(v, str) else v["name"])
    def test_a_row_the_file_parser_answers_is_skipped_never_passed(self, group, case):
        """The control socket's `config-test` does not run the file parser's keyword and value checks (and refuses the older conflict key the file parser takes), so these rows are proved with
        `kea-dhcp6 -t` and a start in the real-Kea run of the pass. They are not given to the daemon here, and they are not counted as passed."""
        pytest.skip(f"only kea-dhcp6's file parser answers this row ({group}): {case['by_why']}")

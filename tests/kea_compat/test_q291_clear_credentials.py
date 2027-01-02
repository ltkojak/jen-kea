"""
tests/kea_compat/test_q291_clear_credentials.py
───────────────────────────────────────────────
Q291 lane S - the control socket Jen's own form writes (`kea_authoring.build_control_socket`, put in by `kea_config_edit.set_control_socket`) given to the daemon of the
leg with `config-test`: Kea 3.0 accepts it, and Kea 3.2 and later refuses it with the sentence Jen recognizes. The control on every version is the same socket with its
user and password in files, which is what the admin guide's by-hand steps write. Read-only: `config-test` changes nothing.

It runs in the leg's main step for kea-dhcp4 and kea-dhcp6. The job has no kea-dhcp-ddns, so what Kea says of a TSIG secret is held by the recorded answers of
`tests/vectors/q291_clear_credentials.json` alone (tests/test_q291_s_clear_credentials.py).
"""

import copy
import json
import os
import urllib.request

import pytest

from jen.services import kea_authoring, kea_config_edit
from jen.services import kea_readiness as kr

pytestmark = pytest.mark.kea_compat

DAEMONS = [("dhcp4", "KEA_COMPAT_URL"), ("dhcp6", "KEA_COMPAT_URL6")]


def _ask(url, command, arguments=None):
    from requests.auth import _basic_auth_str

    body = {"command": command, **({"arguments": arguments} if arguments is not None else {})}
    request = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    request.add_header(
        "Authorization", _basic_auth_str(os.environ.get("KEA_COMPAT_USER", ""), os.environ.get("KEA_COMPAT_PASS", ""))
    )
    with urllib.request.urlopen(request, timeout=20) as answer:
        reply = json.loads(answer.read())
    return reply[0] if isinstance(reply, list) else reply


@pytest.fixture(params=DAEMONS, ids=[d[0] for d in DAEMONS])
def daemon(request):
    """`(service, ask, version, document)` of the leg's daemon; the document is its own `config-get` without an API socket."""
    service, name = request.param
    url = os.environ.get(name, "")
    if not url:
        pytest.skip(f"{name} is not set")
    reply = _ask(url, "version-get")
    version = tuple(int(n) for n in str(reply["text"]).split("-")[0].split(".")[:3])
    section = kr.CREDENTIAL_SECTIONS[service]
    held = copy.deepcopy(_ask(url, "config-get")["arguments"][section])
    held["control-sockets"] = [s for s in held["control-sockets"] if s.get("socket-type") == "unix"]
    return service, lambda command, arguments=None: _ask(url, command, arguments), version, {section: held}


def _with_socket(service, document, change=None):
    entry = kea_authoring.build_control_socket("http", "127.0.0.1", 18999, "jen-291", "made-up-291")
    if change:
        change(entry)
    made, code = kea_config_edit.set_control_socket(document, service, entry)
    assert code == "ok"
    return made


def test_what_jens_form_writes_is_judged_as_kea_judges_it(daemon):
    service, ask, version, document = daemon
    made = _with_socket(service, document)
    reply = ask("config-test", made)
    refuses = kr.refuses_clear_credentials(version)
    assert (reply["result"] != 0) is refuses, str(reply.get("text"))[:300]
    assert kr.scan_refused_credentials(service, made[kr.CREDENTIAL_SECTIONS[service]])
    if refuses:
        assert kr.CREDENTIAL_WAY_OUT in kr.with_way_out(reply["text"]), str(reply.get("text"))[:300]


def test_the_same_socket_with_its_credentials_in_files_is_accepted_everywhere(daemon):
    """The control. The two files are those the leg's own daemons read (`kea_config.py`)."""
    service, ask, _version, document = daemon

    def files(entry):
        entry["authentication"].update(
            {"directory": "/etc/kea", "clients": [{"user-file": "jen-api.user", "password-file": "jen-api.pw"}]}
        )

    made = _with_socket(service, document, files)
    reply = ask("config-test", made)
    assert reply["result"] == 0, str(reply.get("text"))[:300]
    assert kr.scan_refused_credentials(service, made[kr.CREDENTIAL_SECTIONS[service]]) == []


def test_an_http_socket_without_authentication(daemon):
    service, ask, version, document = daemon
    made = _with_socket(service, document, lambda entry: entry.pop("authentication"))
    reply = ask("config-test", made)
    assert (reply["result"] != 0) is kr.refuses_clear_credentials(version), str(reply.get("text"))[:300]
    if reply["result"] != 0:
        assert kr.CREDENTIAL_WAY_OUT in kr.with_way_out(reply["text"])

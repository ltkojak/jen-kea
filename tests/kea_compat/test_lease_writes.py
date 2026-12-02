"""
tests/kea_compat/test_lease_writes.py
─────────────────────────────────────
Q266 - Jen's lease WRITES against one real kea-dhcp4 that keeps its leases in MySQL and loads the `lease_cmds` hook, with nothing faked.

What Jen relies on, each a row here:

  - `lease4-del` deletes a lease and answers 0; asked again it answers 3 (no lease there), and neither is a fault to Jen
  - a release through the door, with leases read from Kea itself, is that command; the row is gone from Kea's own table
  - "delete stale" through the door deletes a lease out of state 0 and leaves a current one
  - a release on the SQL engine deletes the ROW, and Kea itself no longer has the lease the moment after (its MySQL lease store is read
    for every question: there is no copy of the lease inside the daemon to go stale)
  - Kea's configuration test accepts a hook library named by its bare file name and refuses one that is not there

The leases are put there through Kea itself (`lease4-add`), in addresses this module alone uses. Every test skips unless KEA_COMPAT_URL AND
KEA_COMPAT_DB_HOST are set (kea-compat.yml sets both). Read-only for Kea's configuration: `config-test` changes nothing.
"""

import copy
import json
import os
import time

import pymysql
import pymysql.cursors
import pytest

from jen import extensions
from jen.services import kea as kea_svc
from jen.services import kea_store
from jen.services.kea_store import api_engine, sql_engine
from jen.services.kea_store.model import Scope

DB_HOST = os.environ.get("KEA_COMPAT_DB_HOST", "")
DB_PORT = int(os.environ.get("KEA_COMPAT_DB_PORT", "3306") or 3306)
DB_USER = os.environ.get("KEA_COMPAT_DB_USER", "kea")
DB_PASS = os.environ.get("KEA_COMPAT_DB_PASS", "kea_pw")
DB_NAME = os.environ.get("KEA_COMPAT_DB_NAME", "kea")
RESULTS = os.environ.get("KEA_COMPAT_RESULTS", "")
VERSION = os.environ.get("KEA_COMPAT_VERSION", "unknown")

pytestmark = [
    pytest.mark.kea_compat,
    pytest.mark.skipif(not os.environ.get("KEA_COMPAT_URL"), reason="KEA_COMPAT_URL not set - the real-Kea suite"),
    pytest.mark.skipif(not DB_HOST, reason="KEA_COMPAT_DB_HOST not set - the database half of the real-Kea suite"),
]

SUBNET = 1  # the compat daemon's one subnet, 10.99.0.0/24
NET = "10.99.0"
OURS = (61, 62, 63, 64, 65)
FACTS = {}


def _ask(command, arguments=None):
    return kea_svc.kea_command(command, "dhcp4", arguments)


def _add(last, state=0, left=3000):
    reply = _ask(
        "lease4-add",
        {
            "ip-address": f"{NET}.{last}",
            "hw-address": f"02:66:00:00:00:{last:02x}",
            "subnet-id": SUBNET,
            "valid-lft": 3600,
            "expire": int(time.time()) + left,
            "state": state,
            "hostname": f"q266-{last}",
        },
    )
    assert reply.get("result") == 0, (last, reply.get("text"))


def _rows(last):
    conn = pymysql.connect(
        host=DB_HOST,
        port=DB_PORT,
        user=DB_USER,
        password=DB_PASS,
        database=DB_NAME,
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=True,
        charset="utf8mb4",
        init_command="SET time_zone = '+00:00'",
    )
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS n FROM lease4 WHERE address = INET_ATON(%s)", (f"{NET}.{last}",))
            return cur.fetchone()["n"]
    finally:
        conn.close()


@pytest.fixture(scope="module", autouse=True)
def jen_at_the_compat_kea():
    names = (
        "KEA_DB_HOST",
        "KEA_DB_PORT",
        "KEA_DB_USER",
        "KEA_DB_PASS",
        "KEA_DB_NAME",
        "KEA_DB_SSL_CA",
        "KEA_DB_HOLDS_LEASES",
    )
    saved = {name: getattr(extensions, name, None) for name in names}
    extensions.KEA_DB_HOST, extensions.KEA_DB_PORT = DB_HOST, DB_PORT
    extensions.KEA_DB_USER, extensions.KEA_DB_PASS = DB_USER, DB_PASS
    extensions.KEA_DB_NAME, extensions.KEA_DB_SSL_CA = DB_NAME, ""
    real_server = kea_svc.get_active_kea_server
    compat_server = {
        "id": 1,
        "name": "the compat Kea",
        "api_url": extensions.KEA_API_URL,
        "api_user": extensions.KEA_API_USER,
        "api_pass": extensions.KEA_API_PASS,
    }
    kea_svc.get_active_kea_server = lambda: compat_server
    from jen.models.db import reset_kea_pools

    reset_kea_pools()
    for last in OURS:
        _ask("lease4-del", {"ip-address": f"{NET}.{last}"})
    yield
    for last in OURS:
        _ask("lease4-del", {"ip-address": f"{NET}.{last}"})
    api_engine.SNAPSHOT.drop()
    kea_svc.get_active_kea_server = real_server
    for name, value in saved.items():
        setattr(extensions, name, value)
    reset_kea_pools()
    if RESULTS and FACTS:
        out = os.path.join(os.path.dirname(RESULTS), f"lease-writes-{VERSION}.json")
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(FACTS, fh, indent=1, sort_keys=True, default=str)


@pytest.fixture
def from_kea():
    extensions.KEA_DB_HOLDS_LEASES = False
    api_engine.SNAPSHOT.drop()
    yield
    extensions.KEA_DB_HOLDS_LEASES = True
    api_engine.SNAPSHOT.drop()


def test_keas_own_answers_to_lease4_del():
    _add(61)
    first = _ask("lease4-del", {"ip-address": f"{NET}.61"})
    second = _ask("lease4-del", {"ip-address": f"{NET}.61"})
    FACTS["lease4_del_first"] = {"result": first.get("result"), "text": first.get("text")}
    FACTS["lease4_del_again"] = {"result": second.get("result"), "text": second.get("text")}
    assert first.get("result") == 0 and second.get("result") == 3, FACTS


def test_a_release_through_the_door_with_leases_read_from_kea(from_kea):
    _add(62)
    assert kea_store.active_lease_to_release(f"{NET}.62", scope=Scope.ALL)["subnet_id"] == SUBNET
    assert kea_store.release_lease(f"{NET}.62", scope=Scope.ALL) == 1
    assert _rows(62) == 0
    assert kea_store.active_lease_to_release(f"{NET}.62", scope=Scope.ALL) is None
    assert kea_store.release_lease(f"{NET}.62", scope=Scope.ALL) == 0  # Kea's answer 3: no fault, no lease


def test_delete_stale_through_the_door_with_leases_read_from_kea(from_kea):
    _add(63, state=1)  # declined
    _add(64)  # current
    deleted = kea_store.delete_stale_leases(scope=Scope.of([SUBNET]))
    FACTS["delete_stale_deleted"] = deleted
    assert deleted >= 1 and _rows(63) == 0 and _rows(64) == 1


def test_a_release_on_keas_database_is_gone_from_kea_at_once():
    _add(65)
    assert _ask("lease4-get", {"ip-address": f"{NET}.65"}).get("result") == 0
    assert sql_engine.release_lease(f"{NET}.65") == 1
    after = _ask("lease4-get", {"ip-address": f"{NET}.65"})
    FACTS["lease4_get_after_a_row_delete"] = {"result": after.get("result"), "text": after.get("text")}
    assert _rows(65) == 0 and after.get("result") == 3, FACTS


def test_the_configuration_test_takes_a_bare_hook_name_and_refuses_a_missing_one():
    reply = _ask("config-get")
    assert reply.get("result") == 0
    dhcp4 = reply["arguments"]["Dhcp4"]
    libraries = dhcp4.get("hooks-libraries") or []
    FACTS["hook_libraries_as_configured"] = [
        str(entry.get("library")) for entry in libraries if isinstance(entry, dict)
    ]
    bare = copy.deepcopy(dhcp4)
    for entry in bare.get("hooks-libraries") or []:
        entry["library"] = os.path.basename(str(entry["library"]))
    accepted = _ask("config-test", {"Dhcp4": bare})
    missing = copy.deepcopy(dhcp4)
    missing.setdefault("hooks-libraries", []).append({"library": "libdhcp_q266_not_there.so"})
    refused = _ask("config-test", {"Dhcp4": missing})
    FACTS["config_test_bare_names"] = {"result": accepted.get("result"), "text": str(accepted.get("text"))[:300]}
    FACTS["config_test_missing_library"] = {"result": refused.get("result"), "text": str(refused.get("text"))[:300]}
    assert accepted.get("result") == 0, FACTS["config_test_bare_names"]
    assert refused.get("result") not in (0, None), FACTS["config_test_missing_library"]

"""
tests/test_q286_cfg011.py
─────────────────────────
Q286, row KH (CFG-011): two mutations of `kea_api_config._ask_where_the_change_shows` that 392 tests passed over.

When a `config-set` is not answered and the second attempt is held back because the digest moved, Jen asks the daemon once what it runs and sends it
the document it SHOWS, and only when that IS the change and nothing else (`_is_the_change` is True). The two mutations:

  C3  `_is_the_change(...) is not True` -> `not _is_the_change(...)`: the SENTENCE ("Jen cannot tell whether the daemon holds anything else") is
      truthy, so a daemon Jen cannot tell about is sent a set, which CFG-011 forbids.
  C4  `_set_if_unchanged(server, service, got, ...)` -> `(..., document, ...)`: Jen sends ITS OWN document in place of the daemon's. The older
      assertion ("max-valid-lifetime" not in str(sent[0]) or sent[0] != sent[1]) is true when both sets are the candidate.

Pure: runs under `--noconftest` (the fixtures are tests/test_kea_api_config.py's).
"""

import copy

from jen.services import kea_api_config as api
from tests.test_kea_api_config import (  # noqa: F401  (pytest fixtures, used by name)
    _expands,
    _hang_once,
    _plan,
    fake,
    file_proof_follows_the_read,
    probes,
    refusal,
    server,
    store,
)


def _new_subnet(cfg):
    out = copy.deepcopy(cfg)
    out["Dhcp4"]["subnet4"].append({"id": 9, "subnet": "10.9.0.0/24", "pools": [{"pool": "10.9.0.10 - 10.9.0.20"}]})
    return out


def _sets(fake):  # noqa: F811
    return [args["Dhcp4"] for command, args in fake.received if command == "config-set"]


class TestCfg011:
    def test_kh_c4_the_second_set_is_the_daemons_document_not_jens(self, fake, server):  # noqa: F811
        """KH (CFG-011): the daemon writes its defaults out, so its document and Jen's candidate differ, and the second set carries the daemon's."""
        fake.expand = _expands
        _hang_once(fake, "config-set", "after")
        cfg, digest = _plan(server)
        candidate = _new_subnet(cfg)
        result = api.apply(server, "dhcp4", candidate, digest, "x", before_cfg=cfg)
        assert result["ok"], result
        sent = _sets(fake)
        assert len(sent) == 2, sent
        assert sent[0] == candidate["Dhcp4"], "the first set is Jen's candidate"
        assert sent[1] == _expands(candidate["Dhcp4"]), "the second set is the document the daemon SHOWED"
        assert sent[1] != sent[0], "control: the two documents differ, so this test can tell them apart"

    def test_kh_c3_a_daemon_jen_cannot_tell_about_is_not_sent_a_set(self, fake, server):  # noqa: F811
        """KH (CFG-011): the daemon carries the change AND something the change does not say, so `_is_the_change` answers a sentence: no second set."""

        def expands_and_adds(section):
            out = _expands(section)
            out["q286-added-by-a-stranger"] = {"key": "value"}
            return out

        fake.expand = expands_and_adds
        _hang_once(fake, "config-set", "after")
        cfg, digest = _plan(server)
        candidate = _new_subnet(cfg)
        # the premise: the daemon's document is judged "cannot tell", a sentence, never True
        verdict = api._is_the_change(server, "dhcp4", {"Dhcp4": expands_and_adds(candidate["Dhcp4"])}, candidate)
        assert isinstance(verdict, str), verdict
        result = api.apply(server, "dhcp4", candidate, digest, "x", before_cfg=cfg)
        assert not result["ok"], result
        assert len(_sets(fake)) == 1, "nothing is sent over a document Jen cannot tell is the change"

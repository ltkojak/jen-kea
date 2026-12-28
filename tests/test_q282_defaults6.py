"""
tests/test_q282_defaults6.py
────────────────────────────
(Q282, T12) What a kea-dhcp6 FILE a person wrote is, to Jen, once the real daemon has loaded it - from the replies of real daemons (kea-dhcp6 3.0.5, 3.2.1 and 3.3.4, a private network namespace, nothing faked at the
boundary), kept as vectors:

    tests/vectors/q282_plain_file6.json       the file a person wrote and the `config-get` the daemon answered after loading it
    tests/vectors/q282_defaults6_replies.json the four documents the recording of Kea's written-out defaults sends and reads back

and `jen/data/kea_defaults6_<major.minor>.json`, the vector that recording makes (`tests/kea_compat/test_q282_defaults6.py` is the row that fails the day a daemon's answer differs from the file).
Three things that file said, and `kea_api_config.file_in_daemon` read as "the daemon runs another configuration", are named here, each with the real reply that shows it:
`server-id.identifier` upper-cased, `comment` moved into `user-context`, a pool that is exactly a prefix re-spelled as the prefix. Pure: runs under `--noconftest`.
"""

import copy
import hashlib
import json
import pathlib

import pytest

from jen.services import kea_api_config as api
from tests.kea_compat import test_q282_defaults6 as twin

VECTORS = pathlib.Path(__file__).parent / "vectors"
DATA = pathlib.Path(api.KEA_DEFAULTS_DIR)
REPLIES = json.loads((VECTORS / "q282_defaults6_replies.json").read_text(encoding="utf-8"))
PLAIN = json.loads((VECTORS / "q282_plain_file6.json").read_text(encoding="utf-8"))
MINORS = ("3.0", "3.2", "3.3")


def shipped(minor):
    return api.load_vector(f"{minor}.0", service="dhcp6")[0]


class TestTheVectorsAreKeptPerService:
    """`kea_defaults_*` is kea-dhcp4's and its loading is what it was; `kea_defaults6_*` is kea-dhcp6's. A service never reads the other's files."""

    # (Q288, MA) the dhcp4 files gained the paths a reservation, a client class, a shared network and a subnet with no pool have (additions only, recorded on real kea-dhcp4)
    DHCP4_SHA256 = {
        "kea_defaults_3.0.json": "97628d4d405be3c718377e159772d09f6047989dd3d6babd5cd40f727963018c",
        "kea_defaults_3.2.json": "bd07d125fb589b1f1737e05ce1a837fe4de6890ece15161f16fb27a4c170c9b9",
        "kea_defaults_3.3.json": "5c59212b5af4302b2113fa9c4522f936ce2b9bf10c063754d11fa2bd786a7b24",
    }

    def test_the_dhcp4_files_are_the_files_they_were(self):
        # (the bytes as committed: a checkout that converts line ends reads the same JSON, so the hash is of the parsed document's canonical form too)
        for name, digest in self.DHCP4_SHA256.items():
            raw = (DATA / name).read_bytes().replace(b"\r\n", b"\n")
            assert hashlib.sha256(raw).hexdigest() == digest, name

    def test_there_is_one_dhcp6_file_per_minor_with_the_shape_the_loader_checks(self):
        for minor in MINORS:
            path = DATA / f"kea_defaults6_{minor}.json"
            assert path.exists(), path.name
            data = json.loads(path.read_text(encoding="utf-8"))
            assert set(data) == {"kea", "paths", "populated", "scalars"}
            assert data["kea"].startswith(minor + ".")
            assert api.vector_path(*map(int, minor.split(".")), "dhcp6") == path

    def test_a_dhcp6_vector_names_dhcp6_keys_and_no_dhcp4_key(self):
        for minor in MINORS:
            paths = shipped(minor)
            assert any(p.startswith("subnet6[]") for p in paths)
            assert "subnet6[].pd-pools[].option-data" in paths
            assert "server-id.time" in paths
            assert not any("subnet4" in p for p in paths)
            assert "mac-sources" in paths.populated

    def test_each_loader_reads_only_its_own_family(self):
        four, name4 = api.load_vector("3.0.5")
        six, name6 = api.load_vector("3.0.5", service="dhcp6")
        assert name4 == name6 == "3.0"
        assert any("subnet4" in p for p in four) and not any("subnet6" in p for p in four)
        assert any("subnet6" in p for p in six) and not any("subnet4" in p for p in six)
        assert api.load_vector("3.0.5", service="dhcp4") == api.load_vector("3.0.5")
        assert api.load_vector("3.0.5", service="dhcp9") == (None, "")

    def test_the_nearest_lower_minor_and_the_same_major_only(self):
        assert api.load_vector("3.1.4", service="dhcp6")[1] == "3.0"
        assert api.load_vector("3.2.1", service="dhcp6")[1] == "3.2"
        assert api.load_vector("3.3.9", service="dhcp6")[1] == "3.3"
        assert api.load_vector("3.9.0", service="dhcp6")[1] == "3.3"
        assert api.load_vector("2.6.1", service="dhcp6") == (None, "")
        assert api.load_vector("4.0.0", service="dhcp6") == (None, "")
        assert api.load_vector("", service="dhcp6") == (None, "")

    def test_a_directory_with_one_family_answers_nothing_for_the_other(self, tmp_path):
        (tmp_path / "kea_defaults_3.0.json").write_text(json.dumps({"paths": ["a"]}), encoding="utf-8")
        assert api.load_vector("3.0.1", tmp_path, "dhcp6") == (None, "")
        assert api.load_vector("3.0.1", tmp_path)[1] == "3.0"
        (tmp_path / "kea_defaults6_3.0.json").write_text(json.dumps({"paths": ["b"]}), encoding="utf-8")
        assert api.load_vector("3.0.1", tmp_path, "dhcp6")[0] == frozenset({"b"})
        assert api.load_vector("3.0.1", tmp_path)[0] == frozenset({"a"})

    def test_defaults_for_asks_the_daemon_of_the_service(self, monkeypatch):
        seen = []
        monkeypatch.setattr(api, "daemon_version", lambda server, service="dhcp4": seen.append(service) or "3.2.1")
        paths, facts = api.defaults_for({}, "dhcp6")
        assert seen == ["dhcp6"] and facts == {"version": "3.2.1", "vector": "3.2", "exact": True}
        assert any("subnet6" in p for p in paths)
        paths4, facts4 = api.defaults_for({}, "dhcp4")
        assert seen == ["dhcp6", "dhcp4"] and facts4["vector"] == "3.2"
        assert any("subnet4" in p for p in paths4)
        assert api.defaults_for({}, "dhcp9") == (None, {"version": "", "vector": "", "exact": False})


class TestTheRecordingIsReproducedFromTheRecordedReplies:
    """The row's own function, `record`, run over a daemon that answers what the real daemon answered: it sends the documents the vector file holds and makes the vector file's content from the answers."""

    @staticmethod
    def replay(minor):
        data = REPLIES[minor]
        state = {"current": None, "sent": []}

        def ask(command, arguments=None):
            if command == "version-get":
                return {"result": 0, "arguments": {"extended": data["kea"]}}
            if command == "config-get":
                if state["current"] is None:
                    return {"result": 0, "arguments": {"Dhcp6": copy.deepcopy(data["minimal"])}}
                key = "running" if state["current"] == data["rich"] else "running_min"
                return {"result": 0, "arguments": {"Dhcp6": copy.deepcopy(data[key]), "hash": "AB"}}
            if command == "config-test":
                return {"result": 0, "text": "ok"}
            assert command == "config-set"
            assert "hash" not in arguments
            state["sent"].append(arguments["Dhcp6"])
            if arguments["Dhcp6"] in (data["rich"], data["minimal"]):
                state["current"] = arguments["Dhcp6"]
            return {"result": 0, "text": "ok"}

        return ask, state

    @pytest.mark.parametrize("minor", MINORS)
    def test_it_sends_the_documents_of_the_record_and_makes_the_file(self, minor):
        ask, state = self.replay(minor)
        got = twin.record(ask)
        assert state["sent"][0] == REPLIES[minor]["rich"] and state["sent"][1] == REPLIES[minor]["minimal"]
        assert (
            state["sent"][-1] == REPLIES[minor]["minimal"]
        )  # the daemon's own configuration put back (here it is the minimal document)
        on_disk = json.loads((DATA / f"kea_defaults6_{minor}.json").read_text(encoding="utf-8"))
        assert got["vector"] == on_disk

    @pytest.mark.parametrize("minor", MINORS)
    def test_the_controls_of_the_row_hold_over_the_replies(self, minor):
        ask, _state = self.replay(minor)
        got = twin.record(ask)
        twin.check_controls(got, twin.as_defaults(got["vector"]))

    def test_a_daemon_that_adds_a_default_is_not_the_recorded_file(self):
        """The row's failing side: one more key in the daemon's answer is one more path in the vector, so the equality against the file fails."""
        ask, _state = self.replay("3.0")
        inner = ask

        def richer(command, arguments=None):
            reply = inner(command, arguments)
            if command == "config-get" and "hash" in reply["arguments"]:
                reply["arguments"]["Dhcp6"]["a-key-kea-3-9-added"] = 1
            return reply

        got = twin.record(richer)
        on_disk = json.loads((DATA / "kea_defaults6_3.0.json").read_text(encoding="utf-8"))
        assert "a-key-kea-3-9-added" in got["vector"]["paths"] and got["vector"]["paths"] != on_disk["paths"]

    def test_a_refusal_is_reported_and_the_daemons_own_configuration_is_put_back(self):
        ask, state = self.replay("3.0")

        def refusing(command, arguments=None):
            if command == "config-test" and arguments["Dhcp6"] != REPLIES["3.0"]["minimal"]:
                return {"result": 1, "text": "no"}
            return ask(command, arguments)

        with pytest.raises(AssertionError, match="refused the rich candidate"):
            twin.record(refusing)
        assert state["sent"] == [REPLIES["3.0"]["minimal"]]  # only the put-back, after a refusal that changed nothing


class TestAHandWrittenFileTheDaemonLoadedIsTheDaemonsConfiguration:
    """`file_in_daemon` (the question `file_proof`'s L asks after the load time) over the real files and the real `config-get` answers."""

    CASES = [(minor, label) for minor in MINORS for label in ("single", "rich")]

    @pytest.mark.parametrize(("minor", "label"), CASES)
    def test_the_file_as_written_is_carried_by_what_the_daemon_runs(self, minor, label):
        pair = PLAIN[minor][label]
        assert api.file_in_daemon({"Dhcp6": pair["file"]["Dhcp6"]}, pair["config_get"], "dhcp6")
        assert api.difference_text({"Dhcp6": pair["file"]["Dhcp6"]}, pair["config_get"], "dhcp6") == ""

    @pytest.mark.parametrize(("minor", "label"), CASES)
    def test_the_file_says_what_the_old_reading_called_a_different_configuration(self, minor, label):
        """The control: the same files and replies, the rules NOT applied (a daemon-side spelling is compared as text), name the three differences."""
        pair = PLAIN[minor][label]
        file_section, live_section = pair["file"]["Dhcp6"], pair["config_get"]["Dhcp6"]
        assert file_section["server-id"]["identifier"] != live_section["server-id"]["identifier"]  # the capitals
        assert file_section["server-id"]["identifier"].upper() == live_section["server-id"]["identifier"]
        if label == "rich":
            assert any("comment" in o for o in file_section["option-data"]) and not any(
                "comment" in o for o in live_section["option-data"]
            )
            assert file_section["subnet6"][0]["pools"][0]["pool"] != live_section["subnet6"][0]["pools"][0]["pool"]
            assert "/" in live_section["subnet6"][0]["pools"][0]["pool"]

    @pytest.mark.parametrize(("minor", "label"), CASES)
    def test_a_hand_edit_is_still_a_difference_and_the_place_is_named(self, minor, label):
        pair = PLAIN[minor][label]
        edited = copy.deepcopy(pair["file"])
        edited["Dhcp6"]["user-context"] = {"hand": "edit"}
        assert not api.file_in_daemon(edited, pair["config_get"], "dhcp6")
        assert "user-context" in api.difference_text(edited, pair["config_get"], "dhcp6")
        other = copy.deepcopy(pair["file"])
        other["Dhcp6"]["server-id"]["identifier"] = "02aaa00017b2"
        assert not api.file_in_daemon(other, pair["config_get"], "dhcp6")
        assert "server-id.identifier" in api.difference_text(other, pair["config_get"], "dhcp6")

    @pytest.mark.parametrize(("minor", "label"), CASES)
    def test_with_the_vector_a_key_deleted_from_the_file_is_named(self, minor, label):
        pair = PLAIN[minor][label]
        paths = shipped(minor)
        gone = copy.deepcopy(pair["file"])
        del gone["Dhcp6"]["subnet6"]
        assert not api.file_in_daemon(gone, pair["config_get"], "dhcp6", defaults=paths)
        assert "subnet6" in api.difference_text(gone, pair["config_get"], "dhcp6", defaults=paths)


class TestTheThreeRules:
    def test_the_identifier_of_the_server_id_is_one_string_in_either_case(self):
        run = {"Dhcp6": {"server-id": {"type": "LL", "identifier": "02AAA00017B1"}}}
        said = {"Dhcp6": {"server-id": {"type": "LL", "identifier": "02aaa00017b1"}}}
        assert api.file_in_daemon(said, run, "dhcp6")
        said["Dhcp6"]["server-id"]["identifier"] = "02aaa00017b2"
        assert not api.file_in_daemon(said, run, "dhcp6")

    def test_the_rule_is_for_that_path_and_no_other(self):
        assert api._case_insensitive("server-id.identifier") and api._case_insensitive("Dhcp6.server-id.identifier")
        for path in (
            "user-context.server-id.identifier",
            "server-id.type",
            "subnet6[0].server-id.identifier",
            "Dhcp6.user-context.server-id.identifier",
            "identifier",
        ):
            assert not api._case_insensitive(path), path
        run = {"Dhcp6": {"user-context": {"server-id": {"identifier": "AB"}}}}
        assert not api.file_in_daemon({"Dhcp6": {"user-context": {"server-id": {"identifier": "ab"}}}}, run, "dhcp6")

    def test_a_comment_is_the_text_at_the_user_context(self):
        run = {
            "Dhcp6": {
                "user-context": {"comment": "lab"},
                "subnet6": [{"id": 1, "user-context": {"comment": "a", "k": 1}}],
            }
        }
        said = {"Dhcp6": {"comment": "lab", "subnet6": [{"id": 1, "comment": "a", "user-context": {"k": 1}}]}}
        assert api.file_in_daemon(said, run, "dhcp6")
        wrong = copy.deepcopy(said)
        wrong["Dhcp6"]["comment"] = "another"
        assert not api.file_in_daemon(wrong, run, "dhcp6")
        absent = {"Dhcp6": {"comment": "lab"}}
        assert not api.file_in_daemon(absent, {"Dhcp6": {"user-context": {"note": "lab"}}}, "dhcp6")
        assert not api.file_in_daemon({"Dhcp6": {"comment": 5}}, {"Dhcp6": {"user-context": {"comment": 5}}}, "dhcp6")

    def test_a_comment_inside_a_user_context_or_a_hooks_parameters_is_a_key_like_any_other(self):
        """(Q283, C11) Kea moves a `comment` into the SAME object's `user-context` and nowhere deeper: it keeps a `user-context` map and a hook library's `parameters` as they were written. A file
        whose `user-context` says `comment` is not carried by a daemon whose `user-context` holds a `user-context` with that comment, in either direction of the proof."""
        said = {"Dhcp6": {"user-context": {"comment": "x"}}}
        nested = {"Dhcp6": {"user-context": {"user-context": {"comment": "x"}}}}
        assert api.file_in_daemon(said, copy.deepcopy(said), "dhcp6")
        assert not api.file_in_daemon(said, nested, "dhcp6")
        assert not api._carries(nested["Dhcp6"], said["Dhcp6"])
        hook = {"hooks-libraries": [{"library": "/x.so", "parameters": {"comment": "x"}}]}
        moved = {"hooks-libraries": [{"library": "/x.so", "parameters": {"user-context": {"comment": "x"}}}]}
        assert api._walk(moved, hook) is not None and api._walk(copy.deepcopy(hook), hook) is None
        deep = {"subnet6": [{"id": 1, "user-context": {"site": {"comment": "x"}}}]}
        deep_moved = {"subnet6": [{"id": 1, "user-context": {"site": {"user-context": {"comment": "x"}}}}]}
        assert api._walk(deep_moved, deep) is not None
        # the reverse walk: inside a `user-context`, a `user-context` holding only a comment is not "the text the file says as `comment`"
        paths = shipped("3.0")
        file = {"Dhcp6": {"user-context": {"comment": "x", "user-context": {"k": 1}}}}
        runs = {"Dhcp6": {"user-context": {"comment": "x", "user-context": {"k": 1, "comment": "x"}}}}
        assert not api.file_in_daemon(file, runs, "dhcp6", defaults=paths)
        assert not api.file_in_daemon(
            {"Dhcp6": {"user-context": {"comment": "x"}}},
            {"Dhcp6": {"user-context": {"comment": "x", "user-context": {"comment": "x"}}}},
            "dhcp6",
            defaults=paths,
        )

    def test_a_comment_the_file_does_not_say_is_a_difference_in_the_reverse_direction(self):
        """With the vector, a `user-context.comment` the daemon runs that the file does not say (said as `comment` or under its own `user-context`) is a key deleted from the file."""
        paths = shipped("3.0")
        run = {"Dhcp6": {"user-context": {"comment": "lab"}}}
        assert api.file_in_daemon({"Dhcp6": {"comment": "lab"}}, run, "dhcp6", defaults=paths)
        assert not api.file_in_daemon(
            {"Dhcp6": {"user-context": {"k": 1}}},
            {"Dhcp6": {"user-context": {"k": 1, "comment": "lab"}}},
            "dhcp6",
            defaults=paths,
        )
        assert api.file_in_daemon(
            {"Dhcp6": {"comment": "lab", "user-context": {"k": 1}}},
            {"Dhcp6": {"user-context": {"k": 1, "comment": "lab"}}},
            "dhcp6",
            defaults=paths,
        )
        assert not api.file_in_daemon(
            {"Dhcp6": {}}, {"Dhcp6": {"user-context": {"comment": "lab"}}}, "dhcp6", defaults=paths
        )

    def test_a_pool_that_is_exactly_a_prefix_is_that_prefix(self):
        same = [
            ("2001:db8:5::100/120", "2001:db8:5::100-2001:db8:5::1ff"),
            ("2001:db8:5::100/120", "2001:db8:5::100 - 2001:db8:5::1ff"),
            ("10.0.0.0/24", "10.0.0.0 - 10.0.0.255"),
        ]
        for running, said in same:
            assert api._same_pool(running, said), said
        different = [
            ("2001:db8:5::100/120", "2001:db8:5::100-2001:db8:5::1fe"),
            ("2001:db8:5::100/120", "2001:db8:5::101-2001:db8:5::1ff"),
            ("10.0.0.0/24", "2001:db8::-2001:db8::ff"),
            ("10.0.0.0/24", "not a pool"),
            ("not a pool", "not a pool"),
        ]
        for running, said in different:
            assert not api._same_pool(running, said), said

    def test_the_pool_rule_is_for_pools_and_no_other_string(self):
        run = {
            "Dhcp6": {
                "subnet6": [
                    {
                        "id": 1,
                        "pools": [{"pool": "2001:db8:5::100/120"}],
                        "user-context": {"pool": "2001:db8:5::100/120"},
                    }
                ]
            }
        }
        said = {
            "Dhcp6": {
                "subnet6": [
                    {
                        "id": 1,
                        "pools": [{"pool": "2001:db8:5::100-2001:db8:5::1ff"}],
                        "user-context": {"pool": "2001:db8:5::100/120"},
                    }
                ]
            }
        }
        assert api.file_in_daemon(said, run, "dhcp6")
        said["Dhcp6"]["subnet6"][0]["user-context"]["pool"] = "2001:db8:5::100-2001:db8:5::1ff"
        assert not api.file_in_daemon(said, run, "dhcp6")
        run2 = {"Dhcp6": {"subnet6": [{"id": 1, "pd-pools": [{"prefix": "2001:db8:5000::"}]}]}}
        assert not api.file_in_daemon(
            {"Dhcp6": {"subnet6": [{"id": 1, "pd-pools": [{"prefix": "2001:db8:5000::/48"}]}]}}, run2, "dhcp6"
        )

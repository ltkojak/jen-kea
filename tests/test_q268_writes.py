"""
tests/test_q268_writes.py
─────────────────────────
Q268: writing a reservation where Kea reads it from (`kea_config_edit`'s three mutators, `jen/services/kea_store/host_writes.py`).

  TestAddReservations4             the pure mutator: every code, subnet 0, a shared network's subnet, nothing mutated
  TestReplaceReservation4          the pure mutator: in place, `nochange`, `notfound`
  TestDeleteReservations4          the pure mutator: several with one absent, none, an emptied list
  TestNewGoesTo                    where a NEW reservation is written, and the raise
  TestEdited                       what the edit form changes of a file reservation, and what it keeps
  TestKeaCommands                  `kea_add`, `kea_delete`, `kea_get`: the command and the arguments, and the cache
  TestOneChangeSetPerAction        `config_add`, `config_replace`, `config_delete` run ONE change set however many reservations
  TestTheRealChangeSet             the same three through the REAL `kea_changeset.apply_change` against a daemon that holds a configuration
  TestTheNotice                    the sentence a form shows beside Save for a reservation in the file

Everything here is pure: `py -m pytest --noconftest tests/test_q268_writes.py -q` runs it anywhere. The daemon of `TestTheRealChangeSet` is
`tests/e2e/_fake_kea_server.py::StatefulKeaServer` reached by the real `kea_command` over a local socket.
"""

import copy
import json

import pytest

from jen import extensions
from jen.services import kea as kea_svc
from jen.services import kea_changeset as cs
from jen.services import kea_config_edit as edit
from jen.services.kea_store import host_set, host_writes
from jen.services.kea_store.model import StoreUnavailable
from tests import _kea_api_world as world
from tests.e2e._fake_kea_server import TWO_SUBNET_DHCP4, StatefulKeaServer
from tests.test_q268_set import Kea

HW1 = {"hw-address": "aa:bb:cc:dd:ee:01", "ip-address": "10.0.1.5", "hostname": "alpha"}
HW2 = {"hw-address": "aa:bb:cc:dd:ee:02", "ip-address": "10.0.1.6", "hostname": "bravo"}
CID = {"client-id": "01:02:03", "ip-address": "10.0.2.9"}


def cfg_of(**reservations):
    """`{"Dhcp4": ...}` with subnets 1 and 2 at the top and subnet 3 in a shared network; `reservations` is `{"s1": [...], "s2": [...], ...}`
    for the subnets, `g` for the global list."""
    section = {
        "subnet4": [{"id": 1, "subnet": "10.0.1.0/24"}, {"id": 2, "subnet": "10.0.2.0/24"}],
        "shared-networks": [{"name": "floor", "subnet4": [{"id": 3, "subnet": "10.0.3.0/24"}]}],
    }
    for name, found in reservations.items():
        if name == "g":
            section["reservations"] = copy.deepcopy(found)
        else:
            number = int(name[1:])
            for subnet in section["subnet4"] + section["shared-networks"][0]["subnet4"]:
                if subnet["id"] == number:
                    subnet["reservations"] = copy.deepcopy(found)
    return {"Dhcp4": section}


def held(cfg, subnet_id):
    section = cfg["Dhcp4"]
    if subnet_id == 0:
        return section.get("reservations")
    for subnet in section["subnet4"] + section["shared-networks"][0]["subnet4"]:
        if subnet["id"] == subnet_id:
            return subnet.get("reservations")
    raise KeyError(subnet_id)


class TestAddReservations4:
    @pytest.mark.parametrize("subnet_id", [0, 1, 2, 3])
    def test_every_place_a_reservation_can_go(self, subnet_id):
        before = cfg_of()
        out, code = edit.add_reservations4(before, [(subnet_id, dict(HW1))])
        assert code == "ok"
        assert held(out, subnet_id) == [HW1]

    @pytest.mark.parametrize(
        "reservation",
        [HW1, CID, {"duid": "00:01:02", "ip-address": "10.0.1.9"}, {"circuit-id": "'port1'"}, {"flex-id": "0xaabb"}],
    )
    def test_every_identifier_type_is_added(self, reservation):
        out, code = edit.add_reservations4(cfg_of(), [(1, dict(reservation))])
        assert code == "ok" and held(out, 1) == [reservation]

    def test_the_input_is_never_mutated_and_the_added_one_is_a_copy(self):
        before = cfg_of(s1=[HW2])
        snapshot = json.dumps(before, sort_keys=True)
        wanted = {**HW1, "option-data": [{"name": "domain-name-servers", "data": "10.0.0.2"}], "subnet-id": 77}
        out, code = edit.add_reservations4(before, [(1, wanted)])
        assert code == "ok" and json.dumps(before, sort_keys=True) == snapshot
        assert "subnet-id" not in held(out, 1)[1] and "subnet-id" in wanted, (
            "the file's reservation has no subnet-id of its own"
        )
        wanted["option-data"].append("changed after")
        assert held(out, 1)[1]["option-data"] == [{"name": "domain-name-servers", "data": "10.0.0.2"}]

    def test_several_in_one_call_in_the_order_given(self):
        out, code = edit.add_reservations4(
            cfg_of(), [(1, dict(HW1)), (2, dict(CID)), (1, dict(HW2)), (0, {"hw-address": "aa:00"})]
        )
        assert code == "ok"
        assert [r["hostname"] for r in held(out, 1)] == ["alpha", "bravo"] and held(out, 2) == [CID]
        assert held(out, 0) == [{"hw-address": "aa:00"}]

    def test_a_second_add_of_the_same_client_is_exists_and_adds_nothing(self):
        before = cfg_of(s1=[HW1])
        out, code = edit.add_reservations4(before, [(1, {**HW2, "hw-address": "AA-BB-CC-DD-EE-01"})])
        assert code == "exists" and held(out, 1) == [HW1]

    def test_a_second_add_of_the_same_address_is_exists_and_adds_nothing(self):
        out, code = edit.add_reservations4(cfg_of(s1=[HW1]), [(1, {"hw-address": "aa:99", "ip-address": "10.0.1.5"})])
        assert code == "exists" and held(out, 1) == [HW1]

    def test_the_same_client_or_address_in_another_subnet_is_not_a_duplicate(self):
        out, code = edit.add_reservations4(cfg_of(s1=[HW1]), [(2, dict(HW1)), (0, dict(HW1))])
        assert code == "ok" and held(out, 2) == [HW1] and held(out, 0) == [HW1]

    def test_a_client_by_another_identifier_type_is_not_a_duplicate(self):
        out, code = edit.add_reservations4(cfg_of(s1=[HW1]), [(1, {"client-id": "aa:bb:cc:dd:ee:01"})])
        assert code == "ok" and len(held(out, 1)) == 2

    def test_a_subnet_the_configuration_does_not_have_is_nosubnet(self):
        before = cfg_of()
        out, code = edit.add_reservations4(before, [(9, dict(HW1))])
        assert code == "nosubnet" and out == before

    @pytest.mark.parametrize(
        "reservation", [{"ip-address": "10.0.1.5"}, {"hw-address": "zz"}, {"hw-address": ""}, {"hw-address": None}, {}]
    )
    def test_no_identifier_kea_knows_is_invalid(self, reservation):
        before = cfg_of()
        out, code = edit.add_reservations4(before, [(1, reservation)])
        assert code == "invalid" and held(out, 1) is None or held(out, 1) == []

    def test_a_file_that_is_not_a_configuration_has_no_subnet(self):
        assert edit.add_reservations4({}, [(1, dict(HW1))])[1] == "nosubnet"
        assert edit.add_reservations4({"Dhcp4": "x"}, [(0, dict(HW1))])[1] == "nosubnet"

    def test_a_list_that_is_not_a_list_is_replaced_by_one(self):
        before = cfg_of()
        before["Dhcp4"]["reservations"] = None
        out, code = edit.add_reservations4(before, [(0, dict(HW1))])
        assert code == "ok" and held(out, 0) == [HW1]


class TestReplaceReservation4:
    def test_in_place_keeping_the_order_of_the_list(self):
        before = cfg_of(s1=[HW1, HW2, CID])
        new = {**HW2, "hostname": "bravo-2"}
        out, code = edit.replace_reservation4(before, 1, "hw-address", "AABBCCDDEE02", new)
        assert code == "ok"
        assert [r.get("hostname") for r in held(out, 1)] == ["alpha", "bravo-2", None]
        assert held(before, 1)[1]["hostname"] == "bravo", "the input is not mutated"

    @pytest.mark.parametrize("subnet_id", [0, 1, 3])
    def test_in_every_place(self, subnet_id):
        name = "g" if subnet_id == 0 else f"s{subnet_id}"
        out, code = edit.replace_reservation4(
            cfg_of(**{name: [HW1]}), subnet_id, "hw-address", "AABBCCDDEE01", {**HW1, "hostname": "x"}
        )
        assert code == "ok" and held(out, subnet_id)[0]["hostname"] == "x"

    def test_the_identifier_is_found_however_the_file_spells_it(self):
        for spelling in ("AA-BB-CC-DD-EE-01", "0xaabbccddee01", "AABBCCDDEE01"):
            before = cfg_of(s1=[{"hw-address": spelling, "hostname": "old"}])
            out, code = edit.replace_reservation4(
                before, 1, "hw-address", "aabbccddee01", {"hw-address": spelling, "hostname": "new"}
            )
            assert code == "ok" and held(out, 1)[0]["hostname"] == "new"

    def test_a_replacement_equal_to_what_is_there_is_nochange(self):
        before = cfg_of(s1=[HW1])
        out, code = edit.replace_reservation4(before, 1, "hw-address", "AABBCCDDEE01", {**HW1, "subnet-id": 1})
        assert code == "nochange" and out == before

    @pytest.mark.parametrize(
        "subnet_id, id_name, identifier",
        [
            (1, "hw-address", "AABBCCDDEE99"),
            (1, "client-id", "AABBCCDDEE01"),
            (2, "hw-address", "AABBCCDDEE01"),
            (9, "hw-address", "AABBCCDDEE01"),
            (0, "hw-address", "AABBCCDDEE01"),
        ],
    )
    def test_what_the_file_does_not_hold_is_notfound(self, subnet_id, id_name, identifier):
        before = cfg_of(s1=[HW1])
        out, code = edit.replace_reservation4(before, subnet_id, id_name, identifier, dict(HW1))
        assert code == "notfound" and out == before

    def test_the_replacement_is_a_copy_without_a_subnet_id(self):
        new = {**HW1, "hostname": "z", "subnet-id": 1}
        out, _ = edit.replace_reservation4(cfg_of(s1=[HW1]), 1, "hw-address", "AABBCCDDEE01", new)
        assert "subnet-id" not in held(out, 1)[0] and held(out, 1)[0] is not new


class TestDeleteReservations4:
    def test_several_with_one_absent_removes_the_others_and_is_ok(self):
        before = cfg_of(s1=[HW1, HW2], s3=[CID], g=[{"hw-address": "aa:00"}])
        targets = [
            (1, "hw-address", "AABBCCDDEE01"),
            (1, "hw-address", "AABBCCDDEE77"),
            (3, "client-id", "010203"),
            (0, "hw-address", "AA00"),
        ]
        out, code = edit.delete_reservations4(before, targets)
        assert code == "ok"
        assert held(out, 1) == [HW2] and held(out, 3) == [] and held(out, 0) == []
        assert len(held(before, 1)) == 2, "the input is not mutated"

    def test_none_of_them_is_notfound_and_nothing_changed(self):
        before = cfg_of(s1=[HW1])
        out, code = edit.delete_reservations4(
            before, [(1, "hw-address", "AABBCCDDEE77"), (9, "hw-address", "AA"), (2, "hw-address", "AABBCCDDEE01")]
        )
        assert code == "notfound" and out == before

    def test_an_emptied_list_stays_an_empty_list(self):
        out, code = edit.delete_reservations4(cfg_of(s1=[HW1]), [(1, "hw-address", "AABBCCDDEE01")])
        assert code == "ok" and held(out, 1) == [] and "reservations" in out["Dhcp4"]["subnet4"][0]

    def test_a_subnet_with_no_list_is_skipped(self):
        out, code = edit.delete_reservations4(
            cfg_of(s1=[HW1]), [(2, "hw-address", "AABBCCDDEE01"), (1, "hw-address", "AABBCCDDEE01")]
        )
        assert code == "ok" and held(out, 1) == [] and held(out, 2) is None

    def test_no_targets_is_notfound(self):
        assert edit.delete_reservations4(cfg_of(s1=[HW1]), [])[1] == "notfound"

    def test_the_same_client_twice_is_removed_once_and_is_ok(self):
        out, code = edit.delete_reservations4(cfg_of(s1=[HW1, HW2]), [(1, "hw-address", "AABBCCDDEE01")] * 2)
        assert code == "ok" and held(out, 1) == [HW2]


@pytest.fixture
def kea(monkeypatch):
    found = Kea()
    monkeypatch.setattr(kea_svc, "kea_command", found)
    monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: {"id": 7, "name": "kea-one"})
    host_set.drop()
    yield found
    host_set.drop()


def _engine(monkeypatch, hosts_in_database):
    monkeypatch.setattr(extensions, "KEA_DB_HOST", "db.example")
    monkeypatch.setattr(extensions, "KEA_DB_HOLDS_LEASES", True)
    monkeypatch.setattr(extensions, "KEA_DB_HOLDS_HOSTS", hosts_in_database)


class TestNewGoesTo:
    def test_the_database_when_jen_reads_it(self, kea, monkeypatch):
        _engine(monkeypatch, True)
        assert host_writes.new_goes_to() == "database"
        assert kea.count("config-get") == 0, "the answer needs nothing of Kea"

    def test_the_database_when_keas_configuration_names_one(self, kea, monkeypatch):
        _engine(monkeypatch, False)
        kea.dhcp4 = {"hosts-database": {"type": "mysql"}}
        assert host_writes.new_goes_to() == "database"

    def test_the_file_when_kea_names_no_database(self, kea, monkeypatch):
        _engine(monkeypatch, False)
        assert host_writes.new_goes_to() == "config"

    def test_no_database_connected_at_all_is_the_file_when_kea_names_none(self, kea, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_DB_HOST", "")
        assert host_writes.new_goes_to() == "config"

    def test_a_kea_that_does_not_answer_raises_and_is_never_the_file(self, kea, monkeypatch):
        _engine(monkeypatch, False)
        kea.fail["config-get"] = {"result": 1, "text": "x", "transport": "connect"}
        with pytest.raises(StoreUnavailable):
            host_writes.new_goes_to()


class TestEdited:
    RAW = {
        "hw-address": "aa:bb:cc:dd:ee:01",
        "ip-address": "10.0.1.5",
        "hostname": "alpha",
        "client-classes": ["a", "b"],
        "next-server": "10.0.0.1",
        "boot-file-name": "pxe.0",
        "user-context": {"owner": "me"},
        "option-data": [
            {"name": "domain-name-servers", "data": "10.0.0.2"},
            {"name": "tftp-server-name", "data": "tftp"},
        ],
        "subnet-id": 1,
    }

    def test_everything_else_is_kept_and_the_input_is_not_mutated(self):
        before = json.dumps(self.RAW, sort_keys=True)
        out = host_writes.edited(self.RAW, "alpha-2", "10.0.0.2")
        assert json.dumps(self.RAW, sort_keys=True) == before
        expected = copy.deepcopy(self.RAW)
        expected.pop("subnet-id")
        expected["hostname"] = "alpha-2"
        # (Q291, E16) the DNS entry stays where it stands: `option-data` is RAW's own
        assert out == expected

    def test_the_dns_option_is_replaced_whatever_it_was_called(self):
        raw = {**self.RAW, "option-data": [{"code": 6, "data": "10.9.9.9"}, {"code": 66, "data": "x"}]}
        out = host_writes.edited(raw, "alpha", "10.1.1.1")
        # (Q291, E16) the entry keeps its own spelling and its place; until 7.4.3 it was taken out and one by name was added at the end
        assert out["option-data"] == [{"code": 6, "data": "10.1.1.1"}, {"code": 66, "data": "x"}]

    def test_an_empty_dns_removes_the_option_and_keeps_the_others(self):
        out = host_writes.edited(self.RAW, "alpha", "")
        assert out["option-data"] == [{"name": "tftp-server-name", "data": "tftp"}]

    def test_an_empty_dns_with_no_other_option_removes_the_key(self):
        raw = {**self.RAW, "option-data": [{"name": "domain-name-servers", "data": "10.0.0.2"}]}
        assert "option-data" not in host_writes.edited(raw, "alpha", "")

    def test_a_dns_where_there_was_no_option_adds_the_key(self):
        raw = {k: v for k, v in self.RAW.items() if k != "option-data"}
        assert host_writes.edited(raw, "alpha", "10.0.0.2")["option-data"] == [
            {"name": "domain-name-servers", "data": "10.0.0.2"}
        ]

    def test_an_empty_hostname_removes_the_key(self):
        assert "hostname" not in host_writes.edited(self.RAW, "", "10.0.0.2")

    def test_nothing_changed_gives_the_reservation_without_its_subnet_id(self):
        out = host_writes.edited({**self.RAW, "option-data": self.RAW["option-data"][:1]}, "alpha", "10.0.0.2")
        assert (
            out["option-data"] == [{"name": "domain-name-servers", "data": "10.0.0.2"}] and out["hostname"] == "alpha"
        )


class TestKeaCommands:
    def _warm(self, kea):
        host_set.config_part()
        assert host_set._config_cache

    def test_kea_add_sends_reservation_add_with_the_reservation_and_drops_the_cache(self, kea):
        self._warm(kea)
        reservation = {"subnet-id": 1, **HW1}
        reply = host_writes.kea_add(reservation)
        assert kea.calls[-1] == ("reservation-add", {"reservation": reservation, "operation-target": "database"})
        assert reply["result"] == 2, "Kea's reply is handed back as it came"
        assert not host_set._config_cache

    def test_kea_delete_sends_reservation_del_and_drops_the_cache(self, kea):
        self._warm(kea)
        host_writes.kea_delete(4, "client-id", "010203")
        assert kea.calls[-1] == (
            "reservation-del",
            {"subnet-id": 4, "identifier-type": "client-id", "identifier": "010203", "operation-target": "database"},
        )
        assert not host_set._config_cache

    def test_kea_get_sends_reservation_get_and_reads_only(self, kea):
        self._warm(kea)
        host_writes.kea_get(4, "hw-address", "aabbcc")
        assert kea.calls[-1] == (
            "reservation-get",
            {"subnet-id": 4, "identifier-type": "hw-address", "identifier": "aabbcc", "operation-target": "database"},
        )
        assert host_set._config_cache, "a read leaves what was read"

    def test_every_command_names_the_database_and_none_names_memory(self, kea):
        # (Q270, FACTS.md K1 to K3) a host command names its store: with no target `reservation-get` answers the configuration file's copy
        host_writes.kea_add({"subnet-id": 1, **HW1})
        host_writes.kea_update({"subnet-id": 1, **HW1})
        host_writes.kea_delete(1, "hw-address", "AA")
        host_writes.kea_get(1, "hw-address", "AA")
        assert len(kea.calls) == 4
        assert all((arguments or {}).get("operation-target") == "database" for _c, arguments in kea.calls)
        assert all("memory" not in str(arguments.get("operation-target")) for _c, arguments in kea.calls)

    def test_the_commands_are_the_only_senders_in_the_module(self):
        import pathlib

        source = pathlib.Path(host_writes.__file__).read_text(encoding="utf-8")
        for command in ("reservation-add", "reservation-del", "reservation-get", "reservation-update"):
            assert source.count(f'"{command}"') == 1


class _Recorder:
    """STAND-IN for `kea_changeset.apply_change`: keeps every call and runs the mutator on a configuration."""

    def __init__(self, cfg, status="ok"):
        self.cfg, self.status, self.calls, self.result_cfg, self.code = cfg, status, [], None, None

    def __call__(self, service, mutate, summary, **kwargs):
        self.calls.append((service, summary, kwargs))
        self.result_cfg, self.code = mutate(copy.deepcopy(self.cfg))
        return cs.ChangeSetResult(status=self.status, last_code=self.code, lines=[("success", "done")])


@pytest.fixture
def one(monkeypatch):
    def install(cfg, status="ok"):
        found = _Recorder(cfg, status)
        monkeypatch.setattr(cs, "apply_change", found)
        return found

    return install


class TestOneChangeSetPerAction:
    def test_config_add_of_three_is_one_change_set_with_the_summary_and_the_messages(self, kea, one):
        found = one(cfg_of())
        host_set.config_part()
        applied, lines, code = host_writes.config_add([(1, HW1), (2, CID), (0, {"hw-address": "aa:00"})], "Add three")
        assert len(found.calls) == 1
        assert found.calls[0][0] == "dhcp4" and found.calls[0][1] == "Add three"
        assert found.calls[0][2] == {"code_messages": host_writes.CONFIG_CODES}
        assert (applied, lines, code) == (True, [("success", "done")], "ok")
        assert held(found.result_cfg, 1) == [HW1] and held(found.result_cfg, 2) == [CID] and held(found.result_cfg, 0)
        assert not host_set._config_cache, "what was read of Kea's configuration is forgotten"

    def test_a_change_set_that_did_not_apply_is_not_applied(self, kea, one):
        one(cfg_of(), status="aborted")
        assert host_writes.config_add([(1, HW1)], "x")[0] is False

    def test_the_code_of_the_mutation_comes_back(self, kea, one):
        one(cfg_of(s1=[HW1]), status="aborted")
        assert host_writes.config_add([(1, HW1)], "x")[2] == "exists"

    def test_config_add_copies_what_it_is_given(self, kea, one):
        found = one(cfg_of())
        wanted = dict(HW1)
        host_writes.config_add([(1, wanted)], "x")
        wanted["hostname"] = "changed after"
        assert held(found.result_cfg, 1)[0]["hostname"] == "alpha"

    def test_config_replace_is_one_change_set_and_one_replace_in_place(self, kea, one):
        found = one(cfg_of(s1=[HW1, HW2]))
        row = host_set.row_of(HW2, 1, "config")
        applied, _lines, code = host_writes.config_replace(row, {**HW2, "hostname": "bravo-2"}, "Edit")
        assert len(found.calls) == 1 and (applied, code) == (True, "ok")
        assert [r["hostname"] for r in held(found.result_cfg, 1)] == ["alpha", "bravo-2"]

    def test_config_replace_names_the_identifier_by_its_type(self, kea, one):
        found = one(cfg_of(s2=[CID]))
        row = host_set.row_of(CID, 2, "config")
        host_writes.config_replace(row, {**CID, "hostname": "c"}, "Edit")
        assert held(found.result_cfg, 2)[0]["hostname"] == "c"

    def test_config_delete_of_three_is_one_change_set(self, kea, one):
        found = one(cfg_of(s1=[HW1, HW2], s2=[CID]))
        rows = [host_set.row_of(HW1, 1, "config"), host_set.row_of(HW2, 1, "config"), host_set.row_of(CID, 2, "config")]
        applied, _lines, code = host_writes.config_delete(rows, "Delete three")
        assert len(found.calls) == 1 and (applied, code) == (True, "ok")
        assert held(found.result_cfg, 1) == [] and held(found.result_cfg, 2) == []

    def test_config_delete_of_a_row_the_file_no_longer_holds_is_notfound(self, kea, one):
        found = one(cfg_of())
        applied, _l, code = host_writes.config_delete([host_set.row_of(HW1, 1, "config")], "x")
        assert code == "notfound" and len(found.calls) == 1


# ── the real change set, against a daemon that holds a configuration ─────────────────────────────────────────────────


@pytest.fixture
def daemon(monkeypatch):
    monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal", lambda server, cfg: "")
    monkeypatch.setattr(
        "jen.services.investigation_logging.file_write_refusal_for", lambda server, cfg, service="dhcp4": ""
    )
    monkeypatch.setattr("jen.services.investigation_logging.restore_window", lambda server, now=None: "")
    monkeypatch.setattr(cs, "record_outcome", lambda *a, **k: None)
    monkeypatch.setattr(extensions, "KEA_CONNECTION_MODE", "direct")
    world.install_wait(monkeypatch)
    world.install_probes(monkeypatch)
    world.install_store(monkeypatch)
    found = StatefulKeaServer(copy.deepcopy(TWO_SUBNET_DHCP4))
    found.start()
    server = {"id": 1, "name": "kea-a", "api_url": found.url, "config_transport": "api"}
    monkeypatch.setattr(extensions, "KEA_SERVERS", [server])
    monkeypatch.setattr(kea_svc, "get_active_kea_server", lambda: server)
    host_set.drop()
    yield found
    host_set.drop()
    found.stop()


def _subnet_ids(daemon):
    return [s["id"] for s in daemon.running["subnet4"]]


def _the_daemons_reservations(daemon):
    """The reservations Jen reads from the daemon through its real `config-get`: (subnet, hex, hostname)."""
    host_set.drop()
    return sorted((row["subnet_id"], row["mac_hex"], row["hostname"]) for row in host_set.config_part(fresh=True).rows)


class TestTheRealChangeSet:
    def test_the_daemon_has_the_subnets_the_tests_use(self, daemon):
        assert {1, 2} <= set(_subnet_ids(daemon))

    def test_config_add_of_two_is_one_apply_and_one_write(self, daemon):
        applied, lines, code = host_writes.config_add(
            [(1, dict(HW1)), (0, {"hw-address": "aa:00", "ip-address": "10.9.9.9"})], "Add two"
        )
        assert (applied, code) == (True, "ok"), lines
        assert daemon.commands.count("config-set") == 1 and daemon.commands.count("config-write") == 1
        assert daemon.file == daemon.running, "live and persisted"
        assert _the_daemons_reservations(daemon) == [(0, "AA00", ""), (1, "AABBCCDDEE01", "alpha")]

    def test_config_replace_changes_one_in_place(self, daemon):
        daemon.running["subnet4"][0]["reservations"] = [HW1, HW2]
        daemon.file = copy.deepcopy(daemon.running)
        row = next(r for r in host_set.config_part(fresh=True).rows if r["hostname"] == "bravo")
        applied, lines, code = host_writes.config_replace(
            row, host_writes.edited(row["raw"], "bravo-2", "10.0.0.2"), "Edit"
        )
        assert (applied, code) == (True, "ok"), lines
        assert [r["hostname"] for r in daemon.running["subnet4"][0]["reservations"]] == ["alpha", "bravo-2"]
        assert daemon.running["subnet4"][0]["reservations"][1]["option-data"] == [
            {"name": "domain-name-servers", "data": "10.0.0.2"}
        ]
        assert daemon.file == daemon.running
        assert _the_daemons_reservations(daemon) == [(1, "AABBCCDDEE01", "alpha"), (1, "AABBCCDDEE02", "bravo-2")]

    def test_config_delete_of_two_is_one_change_set(self, daemon):
        daemon.running["subnet4"][0]["reservations"] = [HW1, HW2]
        daemon.running["subnet4"][1]["reservations"] = [CID]
        daemon.file = copy.deepcopy(daemon.running)
        sets = daemon.commands.count("config-set")
        rows = [r for r in host_set.config_part(fresh=True).rows if r["mac_hex"] in ("AABBCCDDEE01", "010203")]
        applied, lines, code = host_writes.config_delete(rows, "Delete two")
        assert (applied, code) == (True, "ok"), lines
        assert daemon.commands.count("config-set") == sets + 1
        assert daemon.file == daemon.running
        assert _the_daemons_reservations(daemon) == [(1, "AABBCCDDEE02", "bravo")]

    def test_an_add_that_names_a_client_the_file_has_changes_nothing(self, daemon):
        daemon.running["subnet4"][0]["reservations"] = [HW1]
        daemon.file = copy.deepcopy(daemon.running)
        before = copy.deepcopy(daemon.running)
        applied, _lines, code = host_writes.config_add([(1, dict(HW2)), (1, dict(HW1))], "Add")
        assert applied is False and code == "exists"
        assert daemon.running == before and daemon.file == before, "not even the first of the two"

    def test_a_delete_of_a_client_the_file_does_not_have_changes_nothing(self, daemon):
        before = copy.deepcopy(daemon.running)
        applied, _lines, code = host_writes.config_delete([host_set.row_of(HW1, 1, "config")], "Delete")
        assert applied is False and code == "notfound"
        assert daemon.running == before

    def test_an_add_to_a_subnet_the_configuration_lacks_is_refused_with_its_sentence(self, daemon):
        before = copy.deepcopy(daemon.running)
        applied, lines, code = host_writes.config_add([(99, dict(HW1))], "Add")
        assert applied is False and code == "nosubnet" and daemon.running == before
        assert any(host_writes.CONFIG_CODES["nosubnet"] in text for _kind, text in lines)

    def test_the_cache_is_dropped_by_each_of_the_three(self, daemon):
        host_set.config_part()
        assert host_set._config_cache
        host_writes.config_add([(1, dict(HW1))], "Add")
        assert not host_set._config_cache


class TestTheNotice:
    def test_a_file_target_restarts_kea(self, monkeypatch):
        monkeypatch.setattr(
            extensions, "KEA_SERVERS", [{"id": 1, "name": "a", "ssh_host": "h", "config_transport": "file"}]
        )
        assert host_writes.saving_restarts_kea() is True
        assert host_writes.notice_for_config() == host_writes.RESTARTS_KEA

    def test_an_api_target_applies_the_whole_configuration(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "a", "config_transport": "api"}])
        assert host_writes.saving_restarts_kea() is False
        assert host_writes.notice_for_config() == host_writes.APPLIES_WHOLE_CONFIG

    def test_no_write_target_is_not_a_restart(self, monkeypatch):
        monkeypatch.setattr(extensions, "KEA_SERVERS", [{"id": 1, "name": "a", "config_transport": "off"}])
        assert host_writes.saving_restarts_kea() is False

    def test_a_fault_telling_the_transport_gives_the_milder_sentence(self, monkeypatch):
        def boom(*a, **k):
            raise RuntimeError("no")

        monkeypatch.setattr(cs, "first_write_target", boom)
        assert host_writes.notice_for_config() == host_writes.APPLIES_WHOLE_CONFIG

    def test_the_two_sentences_say_what_happens(self):
        assert "restarts Kea" in host_writes.RESTARTS_KEA
        assert "applies Kea's whole configuration" in host_writes.APPLIES_WHOLE_CONFIG.replace(
            "Saving applies", "applies"
        )

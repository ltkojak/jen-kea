"""
tests/test_q286_merge.py
─────────────────────────
(Q286) The joins the lanes left for each other at the merge: the add forms and an id Jen still owes (KA), the Servers page's waiting-import
link (JU), the interface of an imported IPv6 subnet through the real routes (JQ), a health entry from the future (KK), one spelling of an
IPv6 address in the Investigation subject (KM), an import that is not quadratic and builds the same document (JZ), Explain's word for a
reservation by hardware address (JZ), and the importer's class attachments on a configuration kea-dhcp4 3.3 reads (JY).

Each test says its control. The route tests need the database; the rest run with `--noconftest`.
"""

import contextlib
import ipaddress
import json
import sys
import time

import pytest

from jen import extensions
from jen.services import dhcp6_import as d6
from jen.services import dhcp_explain as ex
from jen.services import isc_dhcp6_import as isc6
from jen.services import isc_dhcp_import as isc4
from jen.services import kea_changeset as cs
from jen.services import kea_config_edit as edit
from jen.services import win_dhcp_import as win4
from tests._import_plan import previewed

# ── JZ: linear, and the same document ────────────────────────────────────────


def _conf6(subnets, hosts):
    out = ['class "cpe" { match if substring(option dhcp6.client-id,0,2) = 00:03; }\n']
    for n in range(subnets):
        lines = "".join(
            f" host h{n}_{k} {{ host-identifier option dhcp6.client-id 00:03:00:01:{n // 256:02x}:{n % 256:02x}:{k:02x}:00; "
            f"fixed-address6 2001:db8:{n:x}::{k + 10:x}; }}\n"
            for k in range(hosts // subnets + (n < hosts % subnets))
        )
        out.append(
            f"subnet6 2001:db8:{n:x}::/64 {{\n"
            f' pool6 {{ allow members of "cpe"; range6 2001:db8:{n:x}::1000 2001:db8:{n:x}::2000; }}\n{lines}}}\n'
        )
    return "".join(out).encode()


def _map6(plan, base=None):
    names = {
        s.key: {"id": 1 + n, "name": s.name, "interface": "eth0" if n % 2 else ""} for n, s in enumerate(plan.scopes)
    }
    selections = {"scopes": {s.key: True for s in plan.scopes}, "server_options": True, "classes": True}
    return d6.to_kea6(plan, base, names, selections)


def _map4(plan, base=None):
    names = {s.scope_id: {"id": 1 + n, "name": s.name} for n, s in enumerate(plan.scopes)}
    selections = {"scopes": {s.scope_id: True for s in plan.scopes}, "server_options": True, "classes": True}
    return win4.to_kea(plan, base, names, selections)


def _items(reservations):
    return [(r["subnet-id"], {k: v for k, v in r.items() if k != "subnet-id"}) for r in reservations]


ISC4_GUARDED = (
    b'class "phones" { match if substring(option vendor-class-identifier,0,4) = "Cisc"; }\n'
    b"subnet 10.20.0.0 netmask 255.255.255.0 {\n"
    b'  pool { allow members of "phones"; range 10.20.0.50 10.20.0.60; }\n'
    b'  pool { deny members of "phones"; range 10.20.0.70 10.20.0.80; }\n'
    b"  host one { hardware ethernet 02:00:00:00:00:01; fixed-address 10.20.0.10; }\n"
    b"}\n"
    b'subnet 10.30.0.0 netmask 255.255.255.0 { allow members of "phones"; range 10.30.0.5 10.30.0.9; }\n'
)


def _work_of_an_import(subnets, hosts):
    """The Python functions entered while a file of `subnets` subnets and `hosts` hosts is mapped and its reservations added to the configuration.
    A count, not a time: it is the same on an idle machine and on a loaded one."""
    plan = isc6.parse_config6(_conf6(subnets, hosts))
    calls = 0

    def tally(_frame, event, _arg):
        nonlocal calls
        if event == "call":
            calls += 1

    before = sys.getprofile()
    sys.setprofile(tally)
    try:
        cfg, reservations, declare, _report = _map6(plan)
        added, code = edit.add_reservations6(cfg, _items(reservations))
    finally:
        sys.setprofile(before)
    assert code == "ok" and len(declare) == subnets and len(reservations) == hosts
    assert sum(len(s.get("reservations") or []) for s in added["Dhcp6"]["subnet6"]) == hosts
    return calls


def _growth():
    """How much more work a file twice as large is: 2 for work in proportion to the file, toward 4 for work in proportion to its square."""
    _work_of_an_import(4, 9)  # what is done once in a process is done before the counting
    return _work_of_an_import(300, 2000) / _work_of_an_import(150, 1000)


class TestJZAnImportIsNotQuadratic:
    def test_JZ_the_work_grows_with_the_file_not_with_its_square(self):
        """JZ: the code before copied the whole document once a subnet and walked every subnet once a host (64 s for 3000 subnets and 20000 hosts,
        1.1 s after). (Q288) It was held by a limit of 15 s, which a loaded machine passed by itself; the growth of the work is held instead."""
        grew = _growth()
        assert grew < 2.5, grew

    def test_JZ_the_measure_sees_a_copy_per_subnet(self, monkeypatch):
        """JZ, the control of the test above, kept in the suite: `editing_in_place` put back to doing nothing is the old copy per subnet."""
        monkeypatch.setattr(edit, "editing_in_place", lambda cfg: contextlib.nullcontext(cfg))
        grew = _growth()
        assert grew > 3, grew

    @pytest.mark.parametrize("family", [4, 6])
    def test_JZ_the_document_is_the_one_a_copy_per_change_made(self, family, monkeypatch):
        """JZ, R2: changing the importer's own copy in place writes byte for byte what a copy per change wrote. Control: `editing_in_place` put
        back to doing nothing IS the old way."""
        if family == 6:
            plan, mapper, base = (
                isc6.parse_config6(_conf6(4, 9)),
                _map6,
                {"Dhcp6": {"subnet6": [{"id": 2, "subnet": "2001:db8:ffff::/64"}]}},
            )
        else:
            plan, mapper, base = (
                isc4.parse_config(ISC4_GUARDED),
                _map4,
                {"Dhcp4": {"subnet4": [{"id": 2, "subnet": "10.99.0.0/24"}]}},
            )
        before = json.dumps(base)
        fast = json.dumps(mapper(plan, base))
        assert json.dumps(base) == before, "the caller's document is not the importer's to change"
        monkeypatch.setattr(edit, "editing_in_place", lambda cfg: contextlib.nullcontext(cfg))
        assert json.dumps(mapper(plan, base)) == fast

    def test_JZ_outside_the_importer_a_mutator_still_returns_a_copy(self):
        """JZ: the in-place rule holds only inside the block, and only for the document it names."""
        cfg = {"Dhcp4": {"subnet4": []}}
        other, _code = edit.add_subnet4(cfg, {"id": 1, "subnet": "10.1.0.0/24"})
        assert other is not cfg and cfg["Dhcp4"]["subnet4"] == []
        with edit.editing_in_place(cfg):
            same, _code = edit.add_subnet4(cfg, {"id": 1, "subnet": "10.1.0.0/24"})
            assert same is cfg
            _c, code = edit.add_subnet4(cfg, {"id": 1, "subnet": "10.2.0.0/24"})
            assert code == "idexists"
            elsewhere = {"Dhcp4": {"subnet4": []}}
            copy_, _code = edit.add_subnet4(elsewhere, {"id": 1, "subnet": "10.1.0.0/24"})
            assert copy_ is not elsewhere and elsewhere["Dhcp4"]["subnet4"] == []

    @pytest.mark.parametrize(
        "second, unique, expected",
        [
            ({"hw-address": "02:00:00:00:00:01", "ip-address": "10.0.0.6"}, True, "exists"),
            ({"hw-address": "02:00:00:00:00:02", "ip-address": "10.0.0.5"}, True, "exists"),
            ({"hw-address": "02:00:00:00:00:02", "ip-address": "10.0.0.5"}, False, "ok"),
            ({"hw-address": "02:00:00:00:00:02", "ip-address": "10.0.0.6"}, True, "ok"),
            ({"hostname": "nobody"}, True, "invalid"),
        ],
    )
    def test_JZ_the_reservation_refusals_are_the_same_ones(self, second, unique, expected):
        """JZ: the index that replaced the walk answers as the walk did, against a reservation in the file and against one added just before."""
        first = {"hw-address": "02:00:00:00:00:01", "ip-address": "10.0.0.5"}
        base = {"Dhcp4": {"ip-reservations-unique": unique, "subnet4": [{"id": 1, "subnet": "10.0.0.0/24"}]}}
        held, code = edit.add_reservations4(base, [(1, first)])
        assert code == "ok"
        assert edit.add_reservations4(held, [(1, second)])[1] == expected
        assert edit.add_reservations4(base, [(1, first), (1, second)])[1] == expected
        assert edit.add_reservations4(base, [(9, first)])[1] == "nosubnet"


class TestJYTheImporterNamesKeaTakes:
    """(Q286, the pass's lane I "for Fable") kea-dhcp4 3.3.4 refuses `client-class` (run with its own `-t`; 3.0.5 and 3.2.1 take both)."""

    def test_an_ipv4_import_writes_client_classes(self):
        cfg, _r, _d, _report = _map4(isc4.parse_config(ISC4_GUARDED))
        text = json.dumps(cfg)
        assert '"client-class"' not in text and '"require-client-classes"' not in text
        pools = {p["pool"]: p.get("client-classes") for s in cfg["Dhcp4"]["subnet4"] for p in s["pools"]}
        assert pools["10.20.0.50 - 10.20.0.60"] == ["phones"] and pools["10.20.0.70 - 10.20.0.80"] == ["not_phones"]

    def test_a_configuration_that_uses_the_old_name_keeps_its_own_and_gets_the_new_one(self):
        """(Q291, B2-F1) Kea 3.0.5 and 3.2.1 take a file with the old name on one subnet and the new one on another; nothing Kea held is written again."""
        held = {"id": 9, "subnet": "10.99.0.0/24", "client-class": "x"}
        cfg, _r, _d, _report = _map4(isc4.parse_config(ISC4_GUARDED), {"Dhcp4": {"subnet4": [dict(held)]}})
        assert next(s for s in cfg["Dhcp4"]["subnet4"] if s["id"] == 9) == held
        assert '"client-classes": ["phones"]' in json.dumps([s for s in cfg["Dhcp4"]["subnet4"] if s["id"] != 9])


class TestJZExplainSaysTheIdentifier:
    def test_JZ_a_reservation_by_hardware_address_is_not_by_0(self):
        """JZ: Kea's host table says the identifier type as a number; the step printed "reservation by 0". Control: the old line."""
        cfg = {"subnet4": [{"id": 1, "subnet": "10.0.1.0/24", "pools": [{"pool": "10.0.1.100 - 10.0.1.200"}]}]}
        rows = [
            {
                "subnet_id": 1,
                "identifier_type": 0,
                "identifier": "aabbccddee01",
                "ip": "10.0.1.9",
                "classes": [],
                "options": [],
            }
        ]
        steps = ex.explain(cfg, {"mac": "aa:bb:cc:dd:ee:01"}, subnet_id=1, reservations=rows)["steps"]
        detail = next(s for s in steps if s["stage"] == "reservation")["detail"]
        assert "subnet reservation by hw-address →" in detail, detail


# ── KK, KM ───────────────────────────────────────────────────────────────────


def test_KK_a_kea_dhcp6_look_from_the_future_is_not_fresh(monkeypatch):
    """KK (lane D, "for Fable"): with Jen's clock set back the entry's age is negative, and negative was "under the limit". Control: the old test."""
    from jen.services import kea as kea4
    from jen.services import kea6

    server = {"id": 1, "name": "a", "api_url": "http://a.invalid", "api6_url": "http://a6.invalid"}
    entry = {"configured": True, "up": True, "version": "3.0.5", "text": "", "at": time.time() + 3600}
    monkeypatch.setitem(kea4._HEALTH_CACHE, ("dhcp6", kea4._health_key(server)), entry)
    assert kea6.cached_kea6_health(server)["up"] is None
    monkeypatch.setitem(kea4._HEALTH_CACHE, ("dhcp6", kea4._health_key(server)), dict(entry, at=time.time() - 1))
    assert kea6.cached_kea6_health(server)["up"] is True


def test_KM_the_investigation_subject_spells_a_mapped_address_one_way(monkeypatch):
    """KM: `str(IPv6Address("::ffff:10.0.0.1"))` is `::ffff:a00:1` before Python 3.10.22 / 3.12.13 and dotted after. The subject's text is the
    hand-written form of `canon6`, and a reservation row spelled the other way still matches it. Control: the old `str()` calls."""
    from jen.services import client_subject as subject
    from jen.services import kea_store

    for spelled in ("::ffff:a00:1", "::ffff:10.0.0.1", "0:0:0:0:0:ffff:a00:1"):
        assert subject._canonical_v6(spelled) == "::ffff:10.0.0.1"

    class Found:
        config_read = True
        rows = [
            {
                "shadowed": False,
                "duid_hex": "",
                "dhcp_identifier_type": 1,
                "reservations": [{"address": "::ffff:a00:1"}],
            }
        ]

    monkeypatch.setattr(subject, "_v6_enabled", lambda: True)
    monkeypatch.setattr(kea_store, "reservations6", lambda **kw: Found())
    assert len(subject.load_reservations6(addresses=("::ffff:10.0.0.1",))) == 1
    assert subject.load_reservations6(addresses=("::ffff:10.0.0.2",)) == []


# ── KA: the add forms ────────────────────────────────────────────────────────


def _spy_change_set(monkeypatch):
    sent = []

    def fake(service, mutate, summary, **kw):
        sent.append(service)
        return cs.ChangeSetResult("aborted", "seen", [])

    monkeypatch.setattr(cs, "apply_change", fake)
    return sent


def _owe(family, subnet_id):
    cs._change_owed(lambda entries: [{"family": family, "id": subnet_id, "cidr": "x", "name": "n"}])


class TestKATheAddFormAndAnIdJenStillOwes:
    """KA (lane S's gap): after a change that was not proved, the add form refused "already in use" when the ACTIVE server was the one that
    held the object, so "make the change again" never reached the change set, which answers it."""

    def test_KA_the_ipv4_form(self, logged_in_client, monkeypatch, db):
        from jen.routes import subnets as routes

        monkeypatch.setattr(extensions, "SUBNET_MAP", {})
        monkeypatch.setattr(routes, "_get_kea_subnet_ids", lambda: {9})
        sent = _spy_change_set(monkeypatch)
        form = {"subnet_id": "9", "name": "Lab", "cidr": "10.9.0.0/24", "pool": "10.9.0.10-10.9.0.20"}
        _owe(6, 9)  # the control: nothing of this family is owed, the refusal stands
        logged_in_client.post("/subnets/add", data=form)
        assert sent == []
        with logged_in_client.session_transaction() as sess:
            assert "already in use" in json.dumps([sess.get("_flashes"), sess.get("field_errors")])
        _owe(4, 9)
        logged_in_client.post("/subnets/add", data=form)
        assert sent == ["dhcp4"]

    def test_KA_the_ipv6_form(self, logged_in_client, monkeypatch, db, ipv6_flag_on):
        from jen.routes import subnets as routes
        from jen.services import kea6

        monkeypatch.setattr(extensions, "SUBNET6_MAP", {})
        monkeypatch.setattr(extensions, "SUBNET_MAP", {})
        monkeypatch.setattr(routes, "_dhcp6_write_targets", lambda: True)
        monkeypatch.setattr(kea6, "get_layout6", lambda *a, **k: {"ids": {9}})
        sent = _spy_change_set(monkeypatch)
        form = {"subnet_id": "9", "name": "Lab6", "cidr": "2001:db8:9::/64"}
        _owe(4, 9)
        logged_in_client.post("/subnets/add6", data=form)
        assert sent == []
        _owe(6, 9)
        logged_in_client.post("/subnets/add6", data=form)
        assert sent == ["dhcp6"]


# ── JU: the Servers page ─────────────────────────────────────────────────────


from tests.test_q286_import_plans import (  # noqa: E402, F401  (fixtures and the wizard's steps)
    A,
    B,
    _form6,
    _restart_fails,
    _servers,
    _upload4,
    _upload6,
    world,
)


class TestJUTheServersPageLinksTheWaitingImport:
    def test_JU_a_waiting_plan_of_this_account_is_linked_and_nothing_else_is(
        self,
        logged_in_client,
        world,  # noqa: F811
        monkeypatch,
    ):
        """JU (lane P's banner). Control: the page before the import, which has no link."""
        _servers(monkeypatch, A)
        assert "/subnets/import-waiting" not in logged_in_client.get("/servers").data.decode()
        world.fake.responses["service"] = _restart_fails
        plan = _upload4(logged_in_client)
        logged_in_client.post(
            "/subnets/import-isc/preview",
            data={"plan_id": plan, "include_10.20.0.0": "1", "id_10.20.0.0": "30", "name_10.20.0.0": "lan20"},
        )
        logged_in_client.post("/subnets/import-isc/apply", data={"plan_id": plan, "previewed": previewed(plan)})
        page = logged_in_client.get("/servers").data.decode()
        assert "reservations are still waiting" in page and 'href="/subnets/import-waiting"' in page


# ── JQ: the interface, from the review form to the document ──────────────────


class TestJQTheInterfaceReachesTheChangeSet:
    @pytest.mark.parametrize("which", [(A,), (A, B)], ids=["one server", "two servers"])
    def test_JQ_the_document_applied_holds_the_interface_the_review_asked_for(
        self,
        logged_in_client,
        world,  # noqa: F811
        monkeypatch,
        which,
    ):
        """JQ, lanes I and P together: the review's `iface_<key>` is `subnet_names[key]["interface"]`, which `to_kea6` writes. Control: `to_kea6`
        without that write (the route's own adapter is gone)."""
        _servers(monkeypatch, *which)
        plan = _upload6(logged_in_client)
        logged_in_client.post("/subnets/import-isc6/preview", data=_form6(plan, iface_s1="eth1"))
        logged_in_client.post("/subnets/import-isc6/apply", data={"plan_id": plan, "previewed": previewed(plan)})
        applied = world.calls("apply-config")
        # one change set writes each server; with ONE server the reservations are a second change set on top of the first (`_finish_import6`)
        assert len(applied) == (2 if len(which) == 1 else len(which))
        for _server, payload in applied:
            held = {s["id"]: s.get("interface") for s in payload["config"]["Dhcp6"]["subnet6"]}
            assert held[60] == "eth1" and held[61] is None, held
            assert ipaddress.ip_network(payload["config"]["Dhcp6"]["subnet6"][-1]["subnet"]).version == 6


# ── JV, moved to the merge of the options (the loader answers what it answered) ──────────────────


@pytest.mark.parametrize(
    "source, from_file, shown",
    [("host database", False, "a\\"), ("host database", True, "a,b"), ("config file", False, "a,b")],
)
def test_JV_explain_reads_a_reservations_text_by_where_it_is_held(source, from_file, shown):
    from jen.services import client_subject as subject

    options = [{"code": 67, "data": "a\\,b"}]
    reservation = {
        "subnet_id": 1,
        "identifier_type": "hw-address",
        "identifier": "aabbccddeeff",
        "ip": "10.0.0.50",
        "hostname": "h",
        "classes": [],
        "options": subject.FileOptions(options) if from_file else options,
        "source": source,
    }
    cfg = {"subnet4": [{"id": 1, "subnet": "10.0.0.0/24", "pools": [{"pool": "10.0.0.100 - 10.0.0.200"}]}]}
    result = ex.explain(cfg, {"mac": "aa:bb:cc:dd:ee:ff"}, subnet_id=1, reservations=[reservation])
    option = next(o for o in result["options"] if o["code"] == 67)
    assert option["data"] == shown, option


@pytest.mark.parametrize("held, flagged", [("config", True), ("database", False)])
def test_JV_the_loader_says_which_options_come_from_keas_file(monkeypatch, held, flagged):
    from jen.services import client_subject as subject
    from jen.services import kea_store

    class Cursor:
        rows = [{"subnet_id": 1, "identifier_type": 0, "identifier": "AA", "ip": "10.0.0.5", "hostname": "h"}]
        options = [{"code": 67, "formatted_value": "a\\,b", "value_hex": None}]

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def cursor(self):
            return self

        def client_subject_load_reservations4_2(self, **kw):
            self.answer = [{**r, "source": held} for r in self.rows]

        def client_subject_load_reservations4_1(self, **kw):
            self.answer = self.options

        def fetchall(self):
            return self.answer

    monkeypatch.setattr(kea_store, "require_config_rows", lambda: None)
    monkeypatch.setattr(kea_store, "statements", lambda **kw: Cursor())
    (row,) = subject.load_reservations4(hw_hex="AA")
    # the row answers what it always answered (q263, q268): the knowledge is on the list, not in it
    assert row["source"] == "host database" and row["options"] == [{"code": 67, "data": "a\\,b"}]
    assert isinstance(row["options"], subject.FileOptions) is flagged

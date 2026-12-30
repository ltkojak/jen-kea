"""
tests/test_q288_i_imports.py
────────────────────────────
(Q288, lane I) The import wizard: what each server ends with (LJ), the file check for one server (LK), the preview a Confirm button belongs to (LN),
the waiting plan's lifetime, its names and discarding it (LO), the retry's question (MK), the one-server write's read-back (MQ, the import half) and
the guard of Apply on a waiting plan (IMPORT-002).

Two or one Kea hosts whose config files really change (`tests/_author_world.World`); SSH, the helper and the restart are stand-ins.
"""

# the `world` fixture is imported from the Q286 file and named by the tests, which is what F811 flags
# ruff: noqa: F811

import copy
import io
import time

import pytest

from jen import extensions
from jen.routes import subnets as routes
from jen.services import import_compare
from tests._author_world import A, B
from tests._import_plan import previewed
from tests.test_q286_import_plans import (  # noqa: F401  (the world fixture and the wizard's steps)
    _form4,
    _form6,
    _restart_ok,
    _servers,
    _text,
    _upload4,
    _upload6,
    world,
)

DHCP4 = b"""default-lease-time 600;
option domain-name-servers 9.9.9.9;
class "voip" { match if option vendor-class-identifier = "phone"; }
subnet 10.20.0.0 netmask 255.255.255.0 { pool { range 10.20.0.50 10.20.0.60; allow members of "voip"; } }
host one { hardware ethernet 00:11:22:33:44:01; fixed-address 10.20.0.10; }
"""
DHCP6 = b"""default-lease-time 600;
option dhcp6.name-servers 2001:db8::9;
class "voip" { match if option dhcp6.client-id = 00:03:00:01:0a:0a:0a:0a:0a:0a; }
subnet6 2001:db8:1::/64 { range6 2001:db8:1::10 2001:db8:1::20; }
host one { host-identifier option dhcp6.client-id 00:03:00:01:02:00:00:00:00:01; fixed-address6 2001:db8:1::5; }
"""
ONE_ADDRESS_TWICE4 = b"""default-lease-time 600;
subnet 10.20.0.0 netmask 255.255.255.0 { range 10.20.0.50 10.20.0.60; }
host one { hardware ethernet 00:11:22:33:44:01; fixed-address 10.20.0.10; }
host two { hardware ethernet 00:11:22:33:44:02; fixed-address 10.20.0.10; }
"""
ONE_ADDRESS_TWICE6 = b"""default-lease-time 600;
subnet6 2001:db8:1::/64 { range6 2001:db8:1::10 2001:db8:1::20; }
host one { host-identifier option dhcp6.client-id 00:03:00:01:02:00:00:00:00:01; fixed-address6 2001:db8:1::5; }
host two { host-identifier option dhcp6.client-id 00:03:00:01:02:00:00:00:00:02; fixed-address6 2001:db8:1::5; }
"""


class V4:
    family, service, section, list_key, url = "v4", "dhcp4", "Dhcp4", "subnet4", "/subnets/import-isc"
    conf, twice = DHCP4, ONE_ADDRESS_TWICE4
    other_class = {"name": "voip", "test": "option[60].text == 'printer'"}
    other_dns = {"name": "domain-name-servers", "code": 6, "space": "dhcp4", "csv-format": True, "data": "1.1.1.1"}

    @staticmethod
    def upload(client, data):
        return _upload4(client, data)

    @staticmethod
    def form(plan):
        return _form4(plan)


class V6:
    family, service, section, list_key, url = "v6", "dhcp6", "Dhcp6", "subnet6", "/subnets/import-isc6"
    conf, twice = DHCP6, ONE_ADDRESS_TWICE6
    other_class = {"name": "voip", "test": "option[1].hex == 0xbbbb"}
    other_dns = {"name": "dns-servers", "code": 23, "space": "dhcp6", "csv-format": True, "data": "2001:db8::1"}

    @staticmethod
    def upload(client, data):
        return _upload6(client, data)

    @staticmethod
    def form(plan):
        return _form6(plan, keys=("s1",))


FAMILIES = [V4, V6]


def _cfg(w, server, family):
    return w.fake.configs[(server, family.service)][family.section]


def _preview(client, family, plan):
    return client.post(f"{family.url}/preview", data=family.form(plan), follow_redirects=True)


def _apply(client, family, plan, digest=None):
    data = {"plan_id": plan, "previewed": previewed(plan) if digest is None else digest}
    return client.post(f"{family.url}/apply", data=data, follow_redirects=True)


def _raw(response) -> str:
    return response.get_data(as_text=True)


@pytest.mark.parametrize("family", FAMILIES, ids=["v4", "v6"])
class TestTheServersEndWithTheSameImport:
    def test_LJ_a_class_and_a_global_option_that_differ_stop_the_import_and_are_named(
        self, logged_in_client, world, monkeypatch, family
    ):
        """LJ, the pass's cell: kea-b already has its own `voip` and its own DNS servers. The preview was green, the apply wrote both and
        "Import Complete" left them different (and replaced kea-b's IPv4 class unseen)."""
        _servers(monkeypatch, A, B)
        _cfg(world, 2, family)["client-classes"] = [dict(family.other_class)]
        _cfg(world, 2, family)["option-data"] = [dict(family.other_dns)]
        plan = family.upload(logged_in_client, family.conf)
        before = copy.deepcopy(world.fake.configs)
        r = _preview(logged_in_client, family, plan)
        body = _text(r)
        assert "kea-a and kea-b would not take the same import" in body, body
        assert "the class &#39;voip&#39;" in body and "the global option" in body and "nothing will be written" in body
        assert 'disabled title="This import cannot be applied: see above."' in _raw(r)
        assert (
            "What this import would do to kea-a and kea-b" in body
            and "This is exactly what would be applied" not in body
        )
        _apply(logged_in_client, family, plan)
        assert world.fake.configs == before

    def test_LJ_every_servers_own_lines_and_changes_are_shown(self, logged_in_client, world, monkeypatch, family):
        """LJ: the page showed the first server's lines and diff under "applied to kea-a and kea-b"."""
        _servers(monkeypatch, A, B)
        _cfg(world, 2, family)["option-data"] = [dict(family.other_dns)]
        plan = family.upload(logged_in_client, family.conf)
        body = _text(_preview(logged_in_client, family, plan))
        assert "already present" in body or "kept as it is" in body, body
        assert body.count('class="stat-label">kea-a<') >= 1 and body.count('class="stat-label">kea-b<') >= 1
        assert "1.1.1.1" in body or "2001:db8::1" in body

    def test_LJ_equal_servers_are_not_stopped_and_end_alike(self, logged_in_client, world, monkeypatch, family):
        """The other side: nothing differs, both take it, and what differs outside the import (a server tag, the cards) does not stop it."""
        _servers(monkeypatch, A, B)
        _cfg(world, 1, family)["server-tag"] = "a"
        _cfg(world, 2, family)["server-tag"] = "b"
        _cfg(world, 2, family)["interfaces-config"] = {"interfaces": ["enp2s0"]}
        plan = family.upload(logged_in_client, family.conf)
        body = _text(_preview(logged_in_client, family, plan))
        assert "would not take the same import" not in body, body
        assert "This is exactly what would be applied to kea-a and kea-b" in body
        assert "Import Complete" in _text(_apply(logged_in_client, family, plan))
        for key in ("client-classes", "option-data"):
            assert _cfg(world, 1, family)[key] == _cfg(world, 2, family)[key]

    def test_LJ_a_server_that_already_has_exactly_the_same_is_not_stopped(
        self, logged_in_client, world, monkeypatch, family
    ):
        """One server already has the file's class and DNS servers, written by code and without the written-out defaults: the same end."""
        _servers(monkeypatch, A, B)
        plan = family.upload(logged_in_client, family.conf)
        _preview(logged_in_client, family, plan)
        made = routes._WIN_IMPORT_PLANS[plan]["candidates"][2][family.section]
        _cfg(world, 2, family)["client-classes"] = copy.deepcopy(made["client-classes"])
        _cfg(world, 2, family)["option-data"] = [{"code": o["code"], "data": o["data"]} for o in made["option-data"]]
        body = _text(_preview(logged_in_client, family, plan))
        assert "would not take the same import" not in body, body


class TestComparingTwoConfigurations:
    def test_LJ_a_default_one_api_read_writes_out_is_no_difference(self):
        """A server read over the API carries the defaults Kea writes out; the file of the server beside it does not."""
        plain = {"Dhcp4": {"client-classes": [{"name": "voip", "test": "x"}]}}
        written_out = {"Dhcp4": {"client-classes": [{"name": "voip", "test": "x", "valid-lifetime": 0}]}}
        empty = {"Dhcp4": {}}
        origs, after = [empty, empty], [plain, written_out]
        paths = frozenset({"client-classes[].valid-lifetime"})
        assert import_compare.differences(origs, after, plain, "dhcp4", [paths, paths]) == []
        assert import_compare.differences(origs, after, plain, "dhcp4", [None, None]) != []
        # (Q290) the server whose version is not known passes nothing: the key is not taken for a default on its side
        assert import_compare.differences(origs, after, plain, "dhcp4", [None, paths]) != []

    def test_LJ_a_subnet_in_another_network_is_a_difference(self):
        inside = {"Dhcp4": {"shared-networks": [{"name": "n", "subnet4": [{"id": 1, "subnet": "10.0.0.0/24"}]}]}}
        outside = {"Dhcp4": {"shared-networks": [{"name": "n"}], "subnet4": [{"id": 1, "subnet": "10.0.0.0/24"}]}}
        empty = {"Dhcp4": {}}
        found = import_compare.differences([empty, empty], [inside, outside], inside, "dhcp4", [None, None])
        assert [key for key, _ in found] == [("subnet", 1)]
        assert "subnet 1 (kea-a: 10.0.0.0/24 in n; kea-b: 10.0.0.0/24)" in import_compare.describe(
            found, ["kea-a", "kea-b"], "dhcp4"
        )

    def test_LJ_an_option_written_twice_is_not_the_same_as_written_once(self):
        """Kea takes one option code twice (read on a real kea-dhcp4 3.0.5): the second copy must not hide the first."""
        once = {"Dhcp4": {"option-data": [{"code": 6, "data": "1.1.1.1"}]}}
        twice = {
            "Dhcp4": {
                "option-data": [{"name": "domain-name-servers", "data": "9.9.9.9"}, {"code": 6, "data": "1.1.1.1"}]
            }
        }
        empty = {"Dhcp4": {}}
        found = import_compare.differences([empty, empty], [once, twice], once, "dhcp4", [None, None])
        assert [key for key, _ in found] == [("option", ("dhcp4", 6))]


def _twice_the_address(monkeypatch, family):
    """A mapper that hands over two clients reserved one address: what the check is for, whatever the mapper of the day leaves out itself."""
    module = "jen.services.dhcp6_import" if family is V6 else "jen.services.win_dhcp_import"
    name = "to_kea6" if family is V6 else "to_kea"
    import importlib

    real = getattr(importlib.import_module(module), name)

    def mapper(*args, **kwargs):
        cfg, reservations, declare, report = real(*args, **kwargs)
        if reservations:
            extra = dict(reservations[0], hostname="two")
            extra["duid" if family is V6 else "hw-address"] = (
                "00:03:00:01:02:00:00:00:00:09" if family is V6 else "00:11:22:33:44:09"
            )
            reservations = [*reservations, extra]
        return cfg, reservations, declare, report

    monkeypatch.setattr(f"{module}.{name}", mapper)


@pytest.mark.parametrize("family", FAMILIES, ids=["v4", "v6"])
class TestOneServerIsCheckedToo:
    def test_LK_two_hosts_with_one_address_are_named_and_nothing_is_written(
        self, logged_in_client, world, monkeypatch, family
    ):
        """LK: with one server Preview was green, the subnets were written and no reservation of the file could ever be added."""
        _servers(monkeypatch, A)
        _twice_the_address(monkeypatch, family)
        plan = family.upload(logged_in_client, family.conf)
        before = copy.deepcopy(world.fake.configs)
        r = _preview(logged_in_client, family, plan)
        body = _text(r)
        assert "collides with" in body and "one (" in body and "two (" in body, body
        assert "nothing will be written" in body and "disabled title=" in _raw(r)
        _apply(logged_in_client, family, plan)
        assert world.fake.configs == before

    def test_LK_a_file_with_one_address_twice_never_leaves_subnets_without_their_reservations(
        self, logged_in_client, world, monkeypatch, family
    ):
        """LK, the pass's cell: two hosts of the file with one address. Either the second is left out (and said), or the preview refuses; never
        the subnets written and no reservation."""
        _servers(monkeypatch, A)
        plan = family.upload(logged_in_client, family.twice)
        before = copy.deepcopy(world.fake.configs)
        r = _preview(logged_in_client, family, plan)
        if "disabled title=" in _raw(r):
            _apply(logged_in_client, family, plan)
            assert world.fake.configs == before
        else:
            assert "Import Complete" in _text(_apply(logged_in_client, family, plan))

    def test_LK_a_file_without_the_collision_is_written_once_per_step(
        self, logged_in_client, world, monkeypatch, family
    ):
        _servers(monkeypatch, A)
        plan = family.upload(logged_in_client, family.conf)
        _preview(logged_in_client, family, plan)
        assert "Import Complete" in _text(_apply(logged_in_client, family, plan))
        assert len(world.calls("apply-config")) == 2  # the subnets, then the reservations into the file


class TestTheConfirmBelongsToItsPage:
    def test_LN_a_confirm_from_an_older_preview_writes_nothing(self, logged_in_client, world, monkeypatch):
        """LN: one upload, two tabs; tab 1's Confirm wrote what tab 2 had previewed."""
        _servers(monkeypatch, A)
        plan = _upload4(logged_in_client, DHCP4)
        _preview(logged_in_client, V4, plan)
        first_page = previewed(plan)
        logged_in_client.post("/subnets/import-isc/preview", data=_form4(plan, first=70), follow_redirects=True)
        before = copy.deepcopy(world.fake.configs)
        r = _apply(logged_in_client, V4, plan, digest=first_page)
        assert "previewed again after the page you confirmed" in _text(r) and world.fake.configs == before
        assert "Import Complete" in _text(_apply(logged_in_client, V4, plan))

    def test_LN_the_preview_page_posts_the_hash(self, logged_in_client, world, monkeypatch):
        _servers(monkeypatch, A)
        plan = _upload4(logged_in_client, DHCP4)
        r = _preview(logged_in_client, V4, plan)
        assert f'name="previewed" value="{previewed(plan)}"' in _raw(r) and previewed(plan)


def _fail_restart(server, op, payload):
    if payload.get("action") == "restart":
        return {"ok": False, "error": "restart-failed", "detail": "boom"}
    return _restart_ok(server, op, payload)


def _waiting(client, world, monkeypatch, *servers, data=DHCP4):
    """A plan whose subnets are written and whose reservations wait because kea-a did not restart."""
    _servers(monkeypatch, *(servers or (A,)))
    world.fake.responses["service"] = _fail_restart
    plan = _upload4(client, data)
    _preview(client, V4, plan)
    r = _apply(client, V4, plan)
    assert "Import Not Complete" in _text(r), _text(r)
    world.fake.responses["service"] = _restart_ok
    return plan


def _retry(client, plan):
    return client.post("/subnets/import-isc/apply-reservations", data={"plan_id": plan}, follow_redirects=True)


class TestAPlansLifetime:
    def test_LO_preview_and_apply_start_the_thirty_minutes_again(self, logged_in_client, world, monkeypatch):
        _servers(monkeypatch, A)
        plan = _upload4(logged_in_client, DHCP4)
        routes._WIN_IMPORT_PLANS[plan]["expires"] = time.time() + 30
        _preview(logged_in_client, V4, plan)
        assert routes._WIN_IMPORT_PLANS[plan]["expires"] > time.time() + 1700
        routes._WIN_IMPORT_PLANS[plan]["expires"] = time.time() + 30
        seen = []

        def look(server, op, payload):
            seen.append(routes._WIN_IMPORT_PLANS[plan]["expires"] - time.time())
            return _restart_ok(server, op, payload)

        world.fake.responses["service"] = look
        _apply(logged_in_client, V4, plan)
        assert seen and seen[0] > 1700

    def test_LO_a_retry_does_not_write_the_names_over_a_later_edit(self, logged_in_client, world, monkeypatch):
        """LO: every retry wrote the plan's names and pairing into Jen's list again."""
        from jen.services.kea_store import host_writes

        monkeypatch.setattr(
            "jen.config.write_subnets_config",
            lambda m: (world.subnet4_writes.append(m), monkeypatch.setattr(extensions, "SUBNET_MAP", dict(m))),
        )
        monkeypatch.setattr(host_writes, "new_goes_to", lambda: host_writes.DATABASE)
        answers = [{"result": 1, "text": "no answer"}]
        monkeypatch.setattr(host_writes, "kea_add", lambda r: answers[-1])
        _servers(monkeypatch, A)
        plan = _upload4(logged_in_client, DHCP4)
        _preview(logged_in_client, V4, plan)
        assert "Import Not Complete" in _text(_apply(logged_in_client, V4, plan))
        assert len(world.subnet4_writes) == 1
        extensions.SUBNET_MAP[30] = {"name": "renamed-by-hand", "cidr": extensions.SUBNET_MAP[30]["cidr"]}
        answers.append({"result": 0, "text": "added"})
        assert "Import Complete" in _text(_retry(logged_in_client, plan))
        assert len(world.subnet4_writes) == 1 and extensions.SUBNET_MAP[30]["name"] == "renamed-by-hand"

    def test_LO_a_second_retry_while_one_runs_is_refused(self, logged_in_client, world, monkeypatch):
        plan = _waiting(logged_in_client, world, monkeypatch)
        lock = routes._WIN_IMPORT_PLANS[plan]["running"]
        lock.acquire()
        try:
            r = _retry(logged_in_client, plan)
        finally:
            lock.release()
        assert "This import is being written now" in _text(r)
        assert routes._WIN_IMPORT_PLANS[plan]["reservation_rows"]
        assert "Import Complete" in _text(_retry(logged_in_client, plan))

    def test_LO_a_waiting_plan_can_be_discarded(self, logged_in_client, world, monkeypatch):
        plan = _waiting(logged_in_client, world, monkeypatch)
        before = copy.deepcopy(world.fake.configs)
        page = _raw(logged_in_client.get("/subnets/import-waiting"))
        assert 'action="/subnets/import-waiting/discard"' in page and "data-confirm" in page
        r = logged_in_client.post("/subnets/import-waiting/discard", data={"plan_id": plan}, follow_redirects=True)
        assert "Discarded. 1 reservation" in _text(r) and plan not in routes._WIN_IMPORT_PLANS
        assert world.fake.configs == before
        r = logged_in_client.post("/subnets/import-waiting/discard", data={"plan_id": plan}, follow_redirects=True)
        assert "not waiting any more" in _text(r)

    def test_LO_the_plans_an_account_holds_are_bounded(self, logged_in_client, world, monkeypatch):
        _servers(monkeypatch, A)
        made = [_upload4(logged_in_client, DHCP4) for _ in range(8)]
        assert list(routes._WIN_IMPORT_PLANS) == made[-routes._WIN_IMPORT_PLANS_PER_ACCOUNT :]
        for entry in routes._WIN_IMPORT_PLANS.values():
            entry["state"] = routes._PLAN_SUBNETS_WRITTEN
        r = logged_in_client.post(
            "/subnets/import-isc",
            data={"conf_file": (io.BytesIO(DHCP4), "dhcpd.conf")},
            content_type="multipart/form-data",
        )
        assert r.headers["Location"].endswith("/subnets/import-waiting")
        assert len(routes._WIN_IMPORT_PLANS) == routes._WIN_IMPORT_PLANS_PER_ACCOUNT


class TestWhatTheRetryAsks:
    def test_MK_a_mended_file_takes_the_reservations(self, logged_in_client, world, monkeypatch):
        """MK: "fix that on the server first", and then the fixed file was refused as "changed since the import was applied"."""
        plan = _waiting(logged_in_client, world, monkeypatch)
        world.fake.configs[(1, "dhcp4")]["Dhcp4"]["interfaces-config"] = {"interfaces": ["eth0"]}
        world.fake.shas[(1, "dhcp4")] = "mended-by-hand"
        assert "Import Complete" in _text(_retry(logged_in_client, plan))
        assert world.fake.configs[(1, "dhcp4")]["Dhcp4"]["subnet4"][0]["reservations"]

    def test_MK_a_server_list_that_changed_is_no_reason(self, logged_in_client, world, monkeypatch):
        """MK: with a hosts database the reservations are the database's; kea-b leaving Jen's list since the apply changes nothing."""
        from jen.services.kea_store import host_writes

        answers = [{"result": 1, "text": "no answer"}]
        monkeypatch.setattr(host_writes, "new_goes_to", lambda: host_writes.DATABASE)
        monkeypatch.setattr(host_writes, "kea_add", lambda r: answers[-1])
        _servers(monkeypatch, A, B)
        plan = _upload4(logged_in_client, DHCP4)
        _preview(logged_in_client, V4, plan)
        assert "Import Not Complete" in _text(_apply(logged_in_client, V4, plan))
        _servers(monkeypatch, A)
        answers.append({"result": 0, "text": "added"})
        assert "Import Complete" in _text(_retry(logged_in_client, plan))
        assert "No import is waiting" in _text(logged_in_client.get("/subnets/import-waiting"))

    def test_MK_no_subnet_no_reservation_and_the_sentence_says_so(self, logged_in_client, world, monkeypatch):
        plan = _waiting(logged_in_client, world, monkeypatch)
        world.fake.configs[(1, "dhcp4")]["Dhcp4"]["subnet4"].clear()
        r = _retry(logged_in_client, plan)
        assert "so no reservation was added" in _text(r)
        assert world.fake.configs[(1, "dhcp4")]["Dhcp4"]["subnet4"] == []

    def test_MK_a_hosts_database_does_not_ask_a_server_added_since(self, logged_in_client, world, monkeypatch):
        """MK: the reservations are the database's; a server the preview did not confirm has no say, subnet or not."""
        from jen.services.kea_store import host_writes

        added = []
        monkeypatch.setattr(host_writes, "new_goes_to", lambda: host_writes.DATABASE)
        monkeypatch.setattr(host_writes, "kea_add", lambda r: added.append(r) or {"result": 0, "text": "added"})
        plan = _waiting(logged_in_client, world, monkeypatch)
        _servers(monkeypatch, A, B)
        world.fake.configs[(2, "dhcp4")] = {"Dhcp4": {"subnet4": []}}
        assert "Import Complete" in _text(_retry(logged_in_client, plan)) and len(added) == 1

    def test_MK_a_hosts_database_still_asks_that_the_subnets_are_there(self, logged_in_client, world, monkeypatch):
        """As on 7.4.0 (R2): a reservation is not added for a subnet a confirmed server no longer has."""
        from jen.services.kea_store import host_writes

        added = []
        monkeypatch.setattr(host_writes, "new_goes_to", lambda: host_writes.DATABASE)
        monkeypatch.setattr(host_writes, "kea_add", lambda r: added.append(r) or {"result": 0, "text": "added"})
        plan = _waiting(logged_in_client, world, monkeypatch)
        world.fake.configs[(1, "dhcp4")]["Dhcp4"]["subnet4"].clear()
        assert "so no reservation was added" in _text(_retry(logged_in_client, plan)) and added == []

    def test_MK_the_waiting_page_lists_the_reservations(self, logged_in_client, world, monkeypatch):
        _waiting(logged_in_client, world, monkeypatch)
        body = _text(logged_in_client.get("/subnets/import-waiting"))
        for text in ("10.20.0.10", "00:11:22:33:44:01", "one", "30"):
            assert text in body


class TestOneServerIsReadBack:
    def test_MQ_a_write_whose_answer_is_lost_is_read_back(self, logged_in_client, world, monkeypatch):
        """MQ: with one server an import called `apply_config` itself, so a write that landed with its answer lost was left on disk and called
        rejected. It goes through the change set: the file is read, put back, and no line says Kea rejected it."""
        _servers(monkeypatch, A)
        plan = _upload4(logged_in_client, DHCP4)
        _preview(logged_in_client, V4, plan)
        before = copy.deepcopy(world.fake.configs[(1, "dhcp4")])
        real, lost = world._apply, []

        def lose(server, op, payload):
            out = real(server, op, payload)
            if not lost:
                lost.append(out)
                raise RuntimeError("the connection went away")
            return out

        world.fake.responses["apply-config"] = lose
        r = _apply(logged_in_client, V4, plan)
        body = _text(r)
        assert lost and "Kea rejected the imported config" not in body, body
        assert "the answer to the write was lost" in body, body
        assert world.fake.configs[(1, "dhcp4")] == before
        assert extensions.SUBNET_MAP == {} and world.subnet4_writes == []

    def test_MQ_a_refused_write_is_not_called_rejected_by_kea_unless_kea_did(
        self, logged_in_client, world, monkeypatch
    ):
        _servers(monkeypatch, A)
        plan = _upload4(logged_in_client, DHCP4)
        _preview(logged_in_client, V4, plan)
        world.fail_apply = {1}
        body = _text(_apply(logged_in_client, V4, plan))
        assert "could not write on kea-a" in body and "Kea rejected the imported config" not in body, body
        assert "nothing of it is recorded in Jen" in body


class TestApplyOnAWaitingPlan:
    def test_IMPORT_002_apply_on_a_waiting_plan_goes_to_the_waiting_page(self, logged_in_client, world, monkeypatch):
        """IMPORT-002 (the mutation that survived, row MH): without the guard at the top of Apply the next check sends the same page back with
        "already been applied", which the waiting page's redirect of the review hid from a test that followed redirects."""
        plan = _waiting(logged_in_client, world, monkeypatch)
        before = copy.deepcopy(world.fake.configs)
        r = logged_in_client.post("/subnets/import-isc/apply", data={"plan_id": plan, "previewed": previewed(plan)})
        assert r.headers["Location"].endswith("/subnets/import-waiting")
        assert world.fake.configs == before
        with logged_in_client.session_transaction() as sess:
            flashes = " ".join(str(m) for _c, m in sess.get("_flashes", []))
        assert "already written" in flashes and "already been applied" not in flashes

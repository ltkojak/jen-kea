"""
tests/test_q282_classes.py
──────────────────────────
Q282 (lane B): the rows of the pass on Q281 that touch the client-class pages, with a database. A Kea world as `tests/test_q281_classes6.py`
(`tests/_author_world.World`, two Kea hosts whose kea-dhcp6.conf really changes). The pure half is `tests/test_q282_classes_pure.py`.
"""

import copy

import pytest

from jen import extensions
from tests._author_world import World

V4 = {1: {"name": "LAN-A", "cidr": "192.168.1.0/24"}}
V6 = {
    5: {"name": "V6-FIVE", "cidr": "2001:db8:5::/64", "paired_subnet4_id": 1},
    7: {"name": "V6-SEVEN", "cidr": "2001:db8:7::/64", "paired_subnet4_id": None},
}
POOL = "2001:db8:5::100-2001:db8:5::1ff"


def _base():
    return {
        "Dhcp6": {
            "interfaces-config": {"interfaces": []},
            "valid-lifetime": 4000,
            "client-classes": [{"name": "cpe", "test": "member('KNOWN')"}],
            "subnet6": [
                {"id": 5, "subnet": "2001:db8:5::/64", "pools": [{"pool": POOL}]},
                {"id": 7, "subnet": "2001:db8:7::/64"},
            ],
        }
    }


@pytest.fixture
def world(monkeypatch, db, mock_kea, ipv6_flag_on):
    w = World(monkeypatch)
    monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal", lambda server, cfg: "")
    monkeypatch.setattr(
        "jen.services.investigation_logging.file_write_refusal_for", lambda server, cfg, service="dhcp4": ""
    )
    w.fake.responses["service"] = {"ok": True, "unit": "kea-dhcp6-server", "state": "active"}
    for sid in (1, 2):
        w.put(sid, _base(), f"sha-{sid}")
    monkeypatch.setattr(extensions, "SUBNET_MAP", copy.deepcopy(V4))
    monkeypatch.setattr(extensions, "SUBNET6_MAP", copy.deepcopy(V6))
    w.reads = []
    w.answer = None

    def kea6_command(command, arguments=None, server=None):
        w.reads.append(command)
        if isinstance(w.answer, Exception):
            raise w.answer
        if w.answer is not None:
            return w.answer
        return {"result": 0, "arguments": {"Dhcp6": w.fake.configs[(1, "dhcp6")]["Dhcp6"]}}

    monkeypatch.setattr("jen.services.kea6.kea6_command", kea6_command)
    return w


def _dhcp6(w, server=1):
    return w.fake.configs[(server, "dhcp6")]["Dhcp6"]


def _flashes(client):
    with client.session_transaction() as sess:
        return [msg for _cat, msg in sess.get("_flashes", [])]


class TestAnUnreadableKeaDhcp6OnTheNewAndEditPages:
    """EH (the pass on Q281, `pass/reports/q281.md`): the redirect to the list said it twice, once as a flash and once as the list page's own alert."""

    @pytest.mark.parametrize("path", ["/subnets/classes/new?family=v6", "/subnets/classes/edit?family=v6&name=cpe"])
    @pytest.mark.parametrize(
        "answer", [{"result": 1, "text": "forwarding socket is gone"}, RuntimeError("secret-driver-text")]
    )
    def test_the_operator_reads_one_could_not_read_sentence(self, logged_in_client, world, path, answer):
        world.answer = answer
        r = logged_in_client.get(path, follow_redirects=False)
        assert r.status_code == 302 and r.headers["Location"].endswith("/subnets/classes?family=v6")
        assert _flashes(logged_in_client) == []
        page = logged_in_client.get(r.headers["Location"]).get_data(as_text=True)
        assert page.count("could not be read") == 1
        assert "secret-driver-text" not in page

    def test_followed_in_one_request_the_page_has_the_sentence_once(self, logged_in_client, world):
        world.answer = {"result": 1, "text": "forwarding socket is gone"}
        page = logged_in_client.get("/subnets/classes/new?family=v6", follow_redirects=True).get_data(as_text=True)
        assert page.count("could not be read") == 1 and "forwarding socket is gone" in page

    def test_a_readable_kea_dhcp6_still_draws_the_new_class_page(self, logged_in_client, world):
        r = logged_in_client.get("/subnets/classes/new?family=v6")
        assert r.status_code == 200 and "could not be read" not in r.get_data(as_text=True)


class TestTheOptionFifteenHint:
    """R8: what `equals` matches, said on the IPv6 class page and not on the IPv4 one."""

    SENTENCE = "Matches a client whose user class option is exactly this one entry."

    def test_the_ipv6_page_says_it(self, logged_in_client, world):
        page = logged_in_client.get("/subnets/classes/new?family=v6").get_data(as_text=True)
        assert self.SENTENCE in page

    def test_the_ipv4_page_does_not(self, logged_in_client, world, monkeypatch):
        monkeypatch.setattr("jen.routes.subnets._live_dhcp4_cfg", dict)
        page = logged_in_client.get("/subnets/classes/new").get_data(as_text=True)
        assert self.SENTENCE not in page


# ── R4 = C5, R7: the delete route names the place ───────────────────────────


def _audits(db, action):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT entity, details FROM audit_log WHERE action=%s ORDER BY id", (action,))
        return [(r["entity"], r["details"]) for r in cur.fetchall()]


def _delete6(client, name):
    return client.post("/subnets/classes/delete", data={"family": "v6", "name": name})


OPT6 = {"name": "dns-servers", "code": 23, "space": "dhcp6", "csv-format": True, "data": "2001:db8::53"}

ROUTE_PLACES6 = [
    (
        "an option of the global level (code 23)",
        lambda d: d.update({"option-data": [{**OPT6, "client-classes": ["cpe"]}]}),
    ),
    (
        "an option of subnet 5 (code 23)",
        lambda d: d["subnet6"][0].update({"option-data": [{**OPT6, "client-classes": ["cpe"]}]}),
    ),
    (
        "the template test of class voip",
        lambda d: d["client-classes"].append({"name": "voip", "template-test": "ifelse(member('cpe'),'a','b')"}),
    ),
    ("class voip (member)", lambda d: d["client-classes"].append({"name": "voip", "test": "member( 'cpe' )"})),
]


class TestTheDeleteRouteNamesThePlace:
    @pytest.mark.parametrize("label, mutate", ROUTE_PLACES6, ids=[p[0] for p in ROUTE_PLACES6])
    def test_ipv6_a_place_is_refused_on_both_hosts_with_its_label(self, logged_in_client, world, db, label, mutate):
        for sid in (1, 2):
            mutate(_dhcp6(world, sid))
        before = copy.deepcopy(world.fake.configs)
        _delete6(logged_in_client, "cpe")
        assert any(f'"cpe" is still referenced by: {label}' in f for f in _flashes(logged_in_client)), _flashes(
            logged_in_client
        )
        assert world.fake.configs == before
        assert _audits(db, "DELETE_CLASS6") == []

    def test_ipv6_once_the_last_reference_is_gone_the_delete_goes_through(self, logged_in_client, world, db):
        for sid in (1, 2):
            _dhcp6(world, sid)["option-data"] = [{**OPT6, "client-classes": ["cpe"]}]
        _delete6(logged_in_client, "cpe")
        assert [c["name"] for c in _dhcp6(world)["client-classes"]] == ["cpe"]
        for sid in (1, 2):
            _dhcp6(world, sid)["option-data"] = [dict(OPT6)]
        _delete6(logged_in_client, "cpe")
        for sid in (1, 2):
            assert _dhcp6(world, sid)["client-classes"] == []
        assert _audits(db, "DELETE_CLASS6") == [("cpe", "")]


@pytest.fixture
def world4(monkeypatch, mock_kea):
    from jen.services import kea as kea_svc
    from jen.services import kea_host
    from tests._kea_host_fakes import FakeHelper

    dhcp4 = {
        "Dhcp4": {
            "client-classes": [{"name": "cpe", "test": "member('KNOWN')"}],
            "subnet4": [{"id": 10, "subnet": "10.0.10.0/24", "pools": [{"pool": "10.0.10.10 - 10.0.10.99"}]}],
        }
    }
    monkeypatch.setattr(
        extensions, "KEA_SERVERS", [{"id": 1, "name": "Kea A", "ssh_host": "10.0.0.5", "ssh_user": "kea"}]
    )
    monkeypatch.setattr(extensions, "SUBNET_MAP", {10: {"name": "LAN", "cidr": "10.0.10.0/24"}})
    fake = FakeHelper()
    fake.configs[(1, "dhcp4")] = copy.deepcopy(dhcp4)
    monkeypatch.setattr(
        kea_svc,
        "kea_command",
        lambda *a, **kw: {"result": 0, "arguments": copy.deepcopy(fake.configs[(1, "dhcp4")])},
    )
    monkeypatch.setattr(
        kea_svc,
        "get_active_kea_server",
        lambda: {"id": 1, "name": "Kea A", "api_url": "http://x", "api_user": "u", "api_pass": "p"},
    )
    fake.responses["test-config"] = {"ok": True}
    fake.responses["apply-config"] = {"ok": True, "backup": None}
    fake.responses["service"] = {"ok": True, "unit": "kea-dhcp4-server", "state": "active"}
    monkeypatch.setattr(kea_host, "helper_call", fake.helper_call)
    return fake


ROUTE_PLACES4 = [
    (
        "an option of subnet 10 (code 3)",
        lambda d: d["subnet4"][0].update(
            {
                "option-data": [
                    {"name": "routers", "code": 3, "space": "dhcp4", "data": "10.0.10.1", "client-classes": ["cpe"]}
                ]
            }
        ),
    ),
    (
        "reservation aa:bb:cc:00:00:02 of subnet 10",
        lambda d: d["subnet4"][0].update(
            {"reservations": [{"hw-address": "aa:bb:cc:00:00:02", "client-classes": ["cpe"]}]}
        ),
    ),
    (
        "the template test of class voip",
        lambda d: d["client-classes"].append({"name": "voip", "template-test": "ifelse(member('cpe'),'a','b')"}),
    ),
]


class TestTheIpv4DeleteNamesThePlacesToo:
    @pytest.mark.parametrize("label, mutate", ROUTE_PLACES4, ids=[p[0] for p in ROUTE_PLACES4])
    def test_a_place_is_refused_with_its_label_and_nothing_is_written(
        self, logged_in_client, world4, db, label, mutate
    ):
        mutate(world4.configs[(1, "dhcp4")]["Dhcp4"])
        logged_in_client.post("/subnets/classes/delete", data={"name": "cpe"})
        assert any(f'"cpe" is still referenced by: {label}' in f for f in _flashes(logged_in_client)), _flashes(
            logged_in_client
        )
        assert "apply-config" not in world4.ops()
        assert _audits(db, "DELETE_DHCP_CLASS") == []

    def test_with_nothing_naming_it_the_delete_goes_through(self, logged_in_client, world4, db):
        logged_in_client.post("/subnets/classes/delete", data={"name": "cpe"})
        assert "apply-config" in world4.ops()
        assert _audits(db, "DELETE_DHCP_CLASS") == [("cpe", "")]

"""
tests/test_q288_j6_import_compare.py
────────────────────────────────────
(Q288, join J6; row LJ) The import's comparison of a server read over the API with a server read from its file. A key only the API server has is no
difference when Kea wrote it out by itself, which is its path AND its value (`kea_api_config.is_default`); a list or a value a person set is one.
The join's first form judged by the path alone, so two servers that really differed compared equal and the import went ahead.

One address pool spelled two ways (`a - b`, `a-b`, the prefix) is one pool, in this comparison as in the file proof.

The defaults are the recorded ones under `jen/data/`, and the control's replies are a real kea-dhcp4's and kea-dhcp6's (3.0.5, 3.2.1 and 3.3.4,
`tests/vectors/q288_c_*.json` and `q282_defaults6_replies.json`).
"""

# the `world` fixture is imported from the Q286 file and named by a test, which is what F811 flags
# ruff: noqa: F811

import copy
import io
import json
import pathlib
import re

import pytest

from jen.routes import subnets as routes
from jen.services import import_compare
from jen.services import kea_api_config as api
from tests._author_world import A, B
from tests.test_q286_import_plans import _servers, _text, world  # noqa: F401  (the world fixture and its steps)

VECTORS = pathlib.Path(__file__).resolve().parent / "vectors"
SECTION = {"dhcp4": "Dhcp4", "dhcp6": "Dhcp6"}


def _defaults(version, service):
    paths, _name = api.load_vector(version, service=service)
    assert paths is not None and paths.scalars, f"no recorded defaults for {service} {version}"
    return paths


def _differences(service, over_the_api, from_the_file, api_first=True):
    """The keys the import would refuse over, one server read over the API and one from its file, both left as they are by the import."""
    section = SECTION[service]
    paths = _defaults("3.0.5", service)
    sides = [({section: over_the_api}, paths), ({section: from_the_file}, None)]
    if not api_first:
        sides.reverse()
    configs = [cfg for cfg, _paths in sides]
    reference = {section: from_the_file}
    found = import_compare.differences(configs, configs, reference, service, [paths for _cfg, paths in sides])
    return [key for key, _values in found]


CLASS4 = {"name": "voip", "test": "option[60].text == 'x'"}
CLASS6 = {"name": "voip", "test": "option[1].hex == 0xaaaa"}
SUBNET4 = {"id": 1, "subnet": "10.0.0.0/24"}
SUBNET6 = {"id": 1, "subnet": "2001:db8:1::/64"}
RESERVED4 = [{"hw-address": "aa:bb:cc:00:00:01", "ip-address": "10.0.0.9"}]
RESERVED6 = [{"duid": "00:03:00:01:02:00:00:00:00:01", "ip-addresses": ["2001:db8:1::9"]}]


def _class(plain, **more):
    return {"client-classes": [dict(plain, **more)]}


def _subnet(service, plain, **more):
    return {f"subnet{service[-1]}": [dict(plain, **more)]}


# (id, service, what only the API server has, what the file server has, the object that must be named)
ONE_SIDED = [
    (
        "class-option-data",
        "dhcp4",
        _class(CLASS4, **{"option-data": [{"code": 66, "data": "tftp.example"}]}),
        _class(CLASS4),
    ),
    ("class-next-server", "dhcp4", _class(CLASS4, **{"next-server": "10.0.0.5"}), _class(CLASS4)),
    (
        "subnet-option-data",
        "dhcp4",
        _subnet("dhcp4", SUBNET4, **{"option-data": [{"code": 3, "data": "10.0.0.1"}]}),
        _subnet("dhcp4", SUBNET4),
    ),
    ("subnet-reservations", "dhcp4", _subnet("dhcp4", SUBNET4, reservations=RESERVED4), _subnet("dhcp4", SUBNET4)),
    (
        "subnet-valid-lifetime",
        "dhcp4",
        _subnet("dhcp4", SUBNET4, **{"valid-lifetime": 99999}),
        _subnet("dhcp4", SUBNET4),
    ),
    (
        "class-option-data",
        "dhcp6",
        _class(CLASS6, **{"option-data": [{"code": 23, "data": "2001:db8::1"}]}),
        _class(CLASS6),
    ),
    (
        "subnet-option-data",
        "dhcp6",
        _subnet("dhcp6", SUBNET6, **{"option-data": [{"code": 23, "data": "2001:db8::1"}]}),
        _subnet("dhcp6", SUBNET6),
    ),
    ("subnet-reservations", "dhcp6", _subnet("dhcp6", SUBNET6, reservations=RESERVED6), _subnet("dhcp6", SUBNET6)),
    (
        "subnet-valid-lifetime",
        "dhcp6",
        _subnet("dhcp6", SUBNET6, **{"valid-lifetime": 99999}),
        _subnet("dhcp6", SUBNET6),
    ),
    (
        "subnet-preferred-lifetime",
        "dhcp6",
        _subnet("dhcp6", SUBNET6, **{"preferred-lifetime": 99999}),
        _subnet("dhcp6", SUBNET6),
    ),
]


@pytest.mark.parametrize("api_first", [True, False], ids=["api-first", "file-first"])
@pytest.mark.parametrize(
    "service,over_the_api,from_the_file",
    [case[1:] for case in ONE_SIDED],
    ids=[f"{case[1]}-{case[0]}" for case in ONE_SIDED],
)
def test_LJ_what_only_the_api_server_holds_is_a_difference(service, over_the_api, from_the_file, api_first):
    """The path of each of these is in the recorded defaults; the value is not a default."""
    kind = "class" if "client-classes" in from_the_file else "subnet"
    assert _differences(service, over_the_api, from_the_file, api_first) == [(kind, "voip" if kind == "class" else 1)]


@pytest.mark.parametrize(
    "of_the_network,of_the_subnet,found",
    [(600, 600, []), (600, 7200, [("subnet", 1)])],
    ids=["inherited-from-its-network", "not-its-network's"],
)
def test_LJ_a_subnet_takes_what_it_inherits_from_its_shared_network_first(of_the_network, of_the_subnet, found):
    """Kea writes into a subnet what it inherits from the nearest scope above it: the shared network before the section."""

    def cfg(**of_subnet):
        network = {"name": "n", "valid-lifetime": of_the_network, "subnet4": [dict(SUBNET4, **of_subnet)]}
        return {"valid-lifetime": 7200, "shared-networks": [network]}

    assert _differences("dhcp4", cfg(**{"valid-lifetime": of_the_subnet}), cfg()) == found


# ── the control, on real replies ──────────────────────────────────────────────────────────────────────────────────────────


def _recorded():
    """`(title, service, version, sent, got)`: a configuration as it was given to a real daemon and as its `config-get` answered."""
    out = []
    for name in ("q288_c_bare", "q288_c_order"):
        for key, value in json.loads((VECTORS / f"{name}.json").read_text(encoding="utf-8")).items():
            if isinstance(value, dict) and "sent" in value:
                service, version = key.split()[:2]
                out.append((f"{name}-{service}-{version}", service, version, value["sent"], value["got"]))
    for version, value in json.loads((VECTORS / "q282_defaults6_replies.json").read_text(encoding="utf-8")).items():
        if isinstance(value, dict) and "rich" in value:
            out.append((f"q282-rich-{version}", "dhcp6", version, value["rich"], value["running"]))
            out.append((f"q282-minimal-{version}", "dhcp6", version, value["minimal"], value["running_min"]))
    return out


RECORDED = _recorded()
IDS = [row[0] for row in RECORDED]
# the minimal kea-dhcp6 documents have no subnet to change a value of
WITH_A_SUBNET = [row for row in RECORDED if not row[0].startswith("q282-minimal")]


def _paths_of(value, path=""):
    if isinstance(value, dict):
        for key, item in value.items():
            here = f"{path}.{key}" if path else key
            yield here
            yield from _paths_of(item, here)
    elif isinstance(value, list):
        for item in value:
            yield from _paths_of(item, f"{path}[]")


def _as_a_person_wrote_it(got, said: set, path="", dropped=None):
    """`got` without every key that stands at a path the sent document never wrote: the same values in the daemon's own spelling and order, so that
    the only thing left between the two is what Kea wrote out by itself."""
    if isinstance(got, dict):
        out = {}
        for key, item in got.items():
            here = f"{path}.{key}" if path else key
            if here in said:
                out[key] = _as_a_person_wrote_it(item, said, here, dropped)
            elif dropped is not None:
                dropped.add(here)
        return out
    if isinstance(got, list):
        return [_as_a_person_wrote_it(item, said, f"{path}[]", dropped) for item in got]
    return got


def _pair(service, sent, got, dropped=None):
    """`(over the API, from the file)` of one recorded reply."""
    section = SECTION[service]
    running = got.get(section, got)
    said = set(_paths_of(sent.get(section, sent)))
    return running, _as_a_person_wrote_it(running, said, dropped=dropped)


def _compare(service, version, over_the_api, from_the_file):
    section = SECTION[service]
    configs = [{section: over_the_api}, {section: from_the_file}]
    found = import_compare.differences(configs, configs, configs[1], service, [_defaults(version, service), None])
    return [key for key, _values in found]


class TestWhatKeaWritesOutIsStillNoDifference:
    def test_the_recorded_replies_cover_both_daemons_and_every_version(self):
        assert {(service, version[:3]) for _t, service, version, _s, _g in RECORDED} == {
            (service, version) for service in ("dhcp4", "dhcp6") for version in ("3.0", "3.2", "3.3")
        }

    @pytest.mark.parametrize("title,service,version,sent,got", RECORDED, ids=IDS)
    def test_LJ_control_what_a_real_daemon_writes_out_by_itself(self, title, service, version, sent, got):
        running, written = _pair(service, sent, got)
        assert _compare(service, version, running, written) == []

    def test_LJ_control_the_replies_do_hold_such_keys(self):
        """The control is not empty-handed: the replies it compares hold written-out defaults of every kind the comparison judges."""
        dropped: set = set()
        for _title, service, _version, sent, got in RECORDED:
            _pair(service, sent, got, dropped=dropped)
        plain = {re.sub(r"^shared-networks\[\]\.", "", path) for path in dropped}
        for path in (
            "subnet4[].valid-lifetime",  # inherited from the section
            "subnet4[].min-valid-lifetime",  # bound to the lifetime
            "subnet4[].t1-percent",
            "subnet6[].preferred-lifetime",
            "subnet6[].rapid-commit",
            "subnet4[].reservations[].next-server",  # a reservation's own empty boot field
            "client-classes[].next-server",
        ):
            assert path in plain, path

    @pytest.mark.parametrize("title,service,version,sent,got", WITH_A_SUBNET, ids=[row[0] for row in WITH_A_SUBNET])
    def test_LJ_a_real_reply_with_one_subnet_value_changed_is_a_difference(self, title, service, version, sent, got):
        running, written = _pair(service, sent, got)
        list_key = f"subnet{service[-1]}"
        subnets = [*(running.get(list_key) or [])]
        for network in running.get("shared-networks") or []:
            subnets.extend(network.get(list_key) or [])
        changed = copy.deepcopy(running)
        first = subnets[0]["id"]
        for holder in [changed, *(changed.get("shared-networks") or [])]:
            for subnet in holder.get(list_key) or []:
                if subnet["id"] == first:
                    subnet["valid-lifetime"] = 99999
        written_without = copy.deepcopy(written)
        for holder in [written_without, *(written_without.get("shared-networks") or [])]:
            for subnet in holder.get(list_key) or []:
                subnet.pop("valid-lifetime", None)
        assert _compare(service, version, changed, written_without) == [("subnet", first)]


# ── one pool, two spellings ───────────────────────────────────────────────────────────────────────────────────────────────


def _pools(service, *pools, network=False):
    plain = SUBNET4 if service == "dhcp4" else SUBNET6
    cfg = _subnet(service, plain, pools=[{"pool": pool} for pool in pools])
    return {"shared-networks": [dict(cfg, name="n")]} if network else cfg


# (service, as `config-get` reports the pools, as a file holds them)
ONE_POOL = [
    ("dhcp4", ["10.0.0.10-10.0.0.20"], ["10.0.0.10 - 10.0.0.20"]),
    ("dhcp4", ["10.0.0.0/24"], ["10.0.0.0 - 10.0.0.255"]),
    # two pools whose first addresses start alike, so that the spelling must not change the order they are matched in
    ("dhcp4", ["10.0.0.1-10.0.0.5", "10.0.0.10-10.0.0.20"], ["10.0.0.10 - 10.0.0.20", "10.0.0.1 - 10.0.0.5"]),
    ("dhcp6", ["2001:db8:1::10-2001:db8:1::20"], ["2001:db8:1::10 - 2001:db8:1::20"]),
    ("dhcp6", ["2001:db8:1::100/120"], ["2001:db8:1::100 - 2001:db8:1::1ff"]),
]
TWO_POOLS = [
    ("dhcp4", ["10.0.0.10-10.0.0.20"], ["10.0.0.10 - 10.0.0.21"]),
    ("dhcp4", ["10.0.0.0/24"], ["10.0.0.0 - 10.0.0.254"]),
    ("dhcp6", ["2001:db8:1::10-2001:db8:1::20"], ["2001:db8:1::11 - 2001:db8:1::20"]),
    ("dhcp6", ["2001:db8:1::100/120"], ["2001:db8:1::100 - 2001:db8:1::1fe"]),
]


@pytest.mark.parametrize("network", [False, True], ids=["top", "in-a-network"])
@pytest.mark.parametrize("api_first", [True, False], ids=["api-first", "file-first"])
class TestOnePoolInTwoSpellings:
    @pytest.mark.parametrize("service,reported,held", ONE_POOL, ids=[f"{s}-{r[0]}" for s, r, _h in ONE_POOL])
    def test_LJ_is_no_difference(self, service, reported, held, api_first, network):
        over_the_api, from_the_file = (
            _pools(service, *reported, network=network),
            _pools(service, *held, network=network),
        )
        assert _differences(service, over_the_api, from_the_file, api_first) == []

    @pytest.mark.parametrize("service,reported,held", TWO_POOLS, ids=[f"{s}-{r[0]}" for s, r, _h in TWO_POOLS])
    def test_LJ_control_two_different_pools_are_still_a_difference(self, service, reported, held, api_first, network):
        over_the_api, from_the_file = (
            _pools(service, *reported, network=network),
            _pools(service, *held, network=network),
        )
        assert _differences(service, over_the_api, from_the_file, api_first) == [("subnet", 1)]


@pytest.mark.parametrize("title,service,version,sent,got", WITH_A_SUBNET, ids=[row[0] for row in WITH_A_SUBNET])
def test_LJ_the_pools_of_a_real_reply_are_the_pools_that_were_sent(title, service, version, sent, got):
    """The spellings a real daemon answers with: the spaces gone, and a range that is a prefix as the prefix."""
    section, list_key = SECTION[service], f"subnet{service[-1]}"

    def only_pools(document):
        root = document.get(section, document)
        subnets = [s for holder in [root, *(root.get("shared-networks") or [])] for s in holder.get(list_key) or []]
        return {
            list_key: [{"id": s["id"], "pools": [{"pool": p["pool"]} for p in s.get("pools") or []]} for s in subnets]
        }

    sides = [only_pools(got), only_pools(sent)]
    sides = [{list_key: sorted(side[list_key], key=lambda s: s["id"])} for side in sides]
    assert _compare(service, version, sides[0], sides[1]) == []


def test_LJ_a_live_api_server_beside_a_file_one_takes_an_import_it_already_holds(logged_in_client, world, monkeypatch):
    """The same export imported again into a pair that holds it: the Live API server reports its pool as `a-b`, the file says `a - b`."""
    live = {"id": 1, "name": "kea-a", "api_url": "http://kea-a.invalid:8000", "config_transport": "api"}
    _servers(monkeypatch, A, B)

    def preview():
        with open("tests/fixtures/windows-dhcp-export.xml", "rb") as f:
            upload = {"xml_file": (io.BytesIO(f.read()), "export.xml")}
        r = logged_in_client.post("/subnets/import-windows", data=upload, content_type="multipart/form-data")
        plan = r.headers["Location"].split("plan=")[1]
        form = {"plan_id": plan, "include_10.0.3.0": "1", "id_10.0.3.0": "52", "name_10.0.3.0": "solo"}
        return plan, _text(logged_in_client.post("/subnets/import-windows/preview", data=form, follow_redirects=True))

    plan, _body = preview()
    held = copy.deepcopy(routes._WIN_IMPORT_PLANS[plan]["candidates"][2])
    pool = next(s for s in held["Dhcp4"]["subnet4"] if s["id"] == 52)["pools"][0]["pool"]
    assert " - " in pool, pool
    world.fake.configs[(2, "dhcp4")] = held
    running = json.loads(json.dumps(held).replace(" - ", "-"))

    def daemon(command, service="dhcp4", arguments=None, server=None, **kw):
        if command == "config-get":
            return {"result": 0, "arguments": dict(copy.deepcopy(running), hash="0" * 64)}
        return {"result": 0, "text": "3.0.5", "arguments": {"extended": "3.0.5"}}

    monkeypatch.setattr("jen.services.kea.kea_command", daemon)
    _servers(monkeypatch, live, B)
    routes._WIN_IMPORT_PLANS.clear()
    plan, body = preview()
    assert "would not take the same import" not in body, body
    assert "This is exactly what would be applied to kea-a and kea-b" in body, body
    assert set(routes._WIN_IMPORT_PLANS[plan]["candidates"]) == {1, 2}

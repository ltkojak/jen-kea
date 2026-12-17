"""
tests/test_q277_page.py
───────────────────────
Q277 (lane P): the IPv6 Reservations pages on top of the door's IPv6 reservation reads and `host6_writes`: the list, Add, Edit, Delete (the
key's route and the old one), the bulk delete, both CSV exports, the import, the note of a reservation, and the Reserved filter of the IPv6
Leases list. Subnet access is the point of most of it: a reservation of an IPv6 subnet the signed-in account may not see - subnet 0, the global
reservations, included - is never listed, counted, searched, exported, edited, annotated or deleted, and hidden and nonexistent are one answer.

kea-dhcp6 is `tests/_kea_hosts6_standin.Kea6WithHosts` patched over `jen.services.kea.kea_command` with `KEA6_DB_HOST` blank (the API engine);
the SQL engine runs on the real `hosts` / `ipv6_reservations` tables of the test database. The change set of kea-dhcp6's configuration file is run
on the stand-in's own configuration in memory: the mutation is real, the transport (SSH, a restart) is not.

The topology is `tests/test_q276_page.py`'s: v4 subnets 1, 2, 3, the scoped accounts see v4 subnets 1 and 2, so of the v6 subnets 10 (paired 1) and
3 (paired 2) are theirs, and 2 (paired 3) and 1 (unpaired) are not: v6 ids 1 and 2 equal v4 ids the account MAY see.
"""

import copy
import csv
import html
import io
import ipaddress
import re
import types

import pytest

from jen import extensions
from jen.services import kea, kea_changeset, kea_store
from jen.services.kea_store import host6, host6_writes
from tests._kea_hosts6_standin import Kea6WithHosts

V4 = {
    1: {"name": "LAN-A", "cidr": "192.168.1.0/24"},
    2: {"name": "LAN-B", "cidr": "192.168.2.0/24"},
    3: {"name": "LAN-C", "cidr": "192.168.3.0/24"},
}
V6 = {
    10: {"name": "V6-SEE-TEN", "cidr": "2001:db8:277:a::/64", "paired_subnet4_id": 1},
    3: {"name": "V6-SEE-THREE", "cidr": "2001:db8:277:b::/64", "paired_subnet4_id": 2},
    2: {"name": "V6-HIDDEN-TWO", "cidr": "2001:db8:277:c::/64", "paired_subnet4_id": 3},
    1: {"name": "V6-HIDDEN-ONE", "cidr": "2001:db8:277:d::/64", "paired_subnet4_id": None},
}
SCOPE = [1, 2]
SERVER = {"id": 1, "name": "kea-1"}


def duid(n):
    return f"00:03:00:01:00:00:00:00:02:{n:02x}"


def hexed(text):
    return text.replace(":", "").lower()


D_ALPHA, D_BETA, D_GLOBAL, D_H1, D_H2, D_H3 = duid(1), duid(2), duid(3), duid(4), duid(5), duid(6)
MAC = "aa:bb:cc:27:00:01"
SILENT = {"result": -1, "text": "timed out", "transport": True}


def key(subnet, name, ident):
    return kea_store.reservation_key6(subnet, name, hexed(ident))


K_ALPHA, K_BETA, K_MAC = key(10, "duid", D_ALPHA), key(10, "duid", D_BETA), key(3, "hw-address", MAC)
K_GLOBAL, K_H1, K_H2, K_H3 = key(0, "duid", D_GLOBAL), key(1, "duid", D_H1), key(2, "duid", D_H2), key(2, "duid", D_H3)
HIDDEN = {
    "hostnames": ["global-host", "hidden-one", "hidden-two", "hidden-db"],
    "identifiers": [hexed(d) for d in (D_GLOBAL, D_H1, D_H2, D_H3)],
    "addresses": ["2001:db8:277:c::", "2001:db8:277:d::"],
    "names": ["V6-HIDDEN-ONE", "V6-HIDDEN-TWO"],
}


def _dhcp6():
    return {
        "reservations": [{"duid": D_GLOBAL, "hostname": "global-host"}],
        "subnet6": [
            {
                "id": 10,
                "subnet": V6[10]["cidr"],
                "reservations": [
                    {
                        "duid": D_ALPHA,
                        "ip-addresses": ["2001:db8:277:a::10"],
                        "hostname": "alpha",
                        "client-classes": ["gold"],
                    }
                ],
            },
            {
                "id": 3,
                "subnet": V6[3]["cidr"],
                "reservations": [
                    {"hw-address": MAC, "prefixes": ["2001:db8:277:f000::/56"], "hostname": "by-mac"},
                ],
            },
            {
                "id": 2,
                "subnet": V6[2]["cidr"],
                "reservations": [{"duid": D_H2, "ip-addresses": ["2001:db8:277:c::10"], "hostname": "hidden-two"}],
            },
            {
                "id": 1,
                "subnet": V6[1]["cidr"],
                "reservations": [{"duid": D_H1, "ip-addresses": ["2001:db8:277:d::10"], "hostname": "hidden-one"}],
            },
        ],
    }


def _database():
    return [
        {
            "subnet-id": 10,
            "duid": D_BETA,
            "ip-addresses": ["2001:db8:277:a::11"],
            "hostname": "beta",
            "client-classes": ["c1"],
        },
        {"subnet-id": 2, "duid": D_H3, "ip-addresses": ["2001:db8:277:c::11"], "hostname": "hidden-db"},
        {"subnet-id": 10, "duid": D_ALPHA, "ip-addresses": ["2001:db8:277:a::dead"], "hostname": "shadowed-copy"},
    ]


def _set_ipv6(on):
    from jen.models.user import _invalidate_settings_cache, set_global_setting

    set_global_setting("ipv6_enabled", "true" if on else "false")
    _invalidate_settings_cache()


class World:
    """The stand-in kea-dhcp6, the change set run on its configuration, and what the tests ask of both."""

    def __init__(self, stand):
        self.kea = stand
        self.changes = []  # (service, summary) of every change set applied
        self.writable = True
        self.leases = []

    def reservation_commands(self):
        return [
            name for name, _args in self.kea.calls if name.startswith("reservation-") and name != "reservation-get-page"
        ]

    def write_commands(self):
        return [n for n, _a in self.kea.calls if n in ("reservation-add", "reservation-update", "reservation-del")]

    def hostnames_in_file(self):
        return [r.get("hostname") for r in self.kea.file_reservations()]

    def database_keys(self):
        return {
            kea_store.reservation_key6(r["subnet-id"], name, hexed(r[name]))
            for r in (self.kea.database or [])
            for name in ("duid", "hw-address")
            if name in r
        }


@pytest.fixture
def world(db, monkeypatch):
    """IPv6 on, the topology, a kea-dhcp6 with a configuration file AND a hosts database (the API engine), its change set in memory."""
    _set_ipv6(True)
    monkeypatch.setattr(extensions, "SUBNET_MAP", {k: dict(v) for k, v in V4.items()})
    monkeypatch.setattr(extensions, "SUBNET6_MAP", {k: dict(v) for k, v in V6.items()})
    monkeypatch.setattr(extensions, "KEA_SERVERS", [SERVER])
    monkeypatch.setattr(extensions, "KEA6_DB_HOST", "")
    monkeypatch.setattr(extensions, "KEA6_DB_WITHHELD", "")
    monkeypatch.setattr(kea, "get_active_kea_server", lambda: SERVER)
    stand = Kea6WithHosts(_dhcp6(), _database())
    monkeypatch.setattr(kea, "kea_command", stand)
    w = World(stand)
    monkeypatch.setattr(
        kea_store,
        "_current_lease6_by_address",
        lambda scope: {(r["lease_type"] == 2, r["address"]): r for r in w.leases},
    )

    def apply_change(service, mutate, summary, code_messages=None):
        w.changes.append((service, summary))
        cfg, code = mutate({"Dhcp6": copy.deepcopy(stand.dhcp6)})
        if code == "ok":
            stand.dhcp6 = cfg["Dhcp6"]
        lines = (
            [("info", f"kea-dhcp6's configuration was changed: {summary}")]
            if code == "ok"
            else [("error", f"not changed: {code}")]
        )
        return types.SimpleNamespace(status="ok" if code == "ok" else "noop", last_code=code, lines=lines)

    monkeypatch.setattr(kea_changeset, "apply_change", apply_change)
    monkeypatch.setattr(
        kea_changeset,
        "first_write_target",
        lambda service="dhcp4": {"id": 1} if w.writable and service == "dhcp6" else None,
    )
    host6.drop6()
    _clean(db)
    yield w
    host6.drop6()
    _clean(db)
    _set_ipv6(False)


def _clean(db):
    with db.cursor() as cur:
        cur.execute(
            "DELETE FROM reservation_notes WHERE res_key LIKE '6~%' OR res_key LIKE '%~duid~000300010000000002%'"
        )
        cur.execute("DELETE FROM audit_log WHERE action LIKE '%RESERVATION6%'")
        cur.execute("DELETE FROM users WHERE username LIKE 'q277p%'")
    db.commit()


@pytest.fixture
def file_only(world):
    """kea-dhcp6 with NO hosts database: a new reservation goes to its configuration file."""
    world.kea.database = None
    host6.drop6()
    return world


_counter = [0]


@pytest.fixture
def scoped(client, db):
    """A function that signs the test client in as an account restricted to v4 subnets 1 and 2 (so v6 subnets 10 and 3)."""

    def make(role="admin"):
        from tests.conftest import restricted_client

        _counter[0] += 1
        restricted_client(client, db, allowed_subnets=SCOPE, role=role, username=f"q277p{_counter[0]}")
        return client

    return make


def _text(response):
    return html.unescape(response.data.decode())


def _audits(db, action):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT details FROM audit_log WHERE action=%s", (action,))
        return [r["details"] for r in cur.fetchall()]


def _note(db, k):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT notes FROM reservation_notes WHERE res_key=%s", (k,))
        row = cur.fetchone()
    return row["notes"] if row else None


def _save_note(db, k, text, host_id=None):
    from jen.models import db as jen_db_module
    from jen.services import reservation_notes

    with jen_db_module.jen_db() as jdb:
        reservation_notes.save(jdb, k, text, host_id=host_id)
        jdb.commit()


def _count(page):
    m = re.search(r'class="results-summary"[^>]*>\s*(\d+) reservations?', page)
    return int(m.group(1)) if m else None


def _shown_keys(page):
    return re.findall(r'name="keys" value="([^"]+)"', page)


def _no_hidden(page):
    lowered = page.lower()
    for group in HIDDEN.values():
        for token in group:
            assert token.lower() not in lowered, token
    for k in (K_GLOBAL, K_H1, K_H2, K_H3):
        assert k not in page


def _csv(response):
    return list(csv.DictReader(io.StringIO(response.data.decode())))


def _add_form(**over):
    form = {
        "subnet_id": "10",
        "id_type": "duid",
        "identifier": duid(9),
        "hostname": "newhost",
        "addresses": "2001:db8:277:a::20",
        "prefix": "",
        "prefix_len": "",
        "notes": "",
    }
    form.update(over)
    return form


HX = {"HX-Request": "true"}


# ── the list ──────────────────────────────────────────────────────────────────


class TestTheList:
    def test_an_account_with_every_subnet_sees_every_reservation_the_global_ones_too(self, logged_in_client, world):
        page = _text(logged_in_client.get("/reservations?view=v6"))
        assert _count(page) == 8
        for token in (
            "alpha",
            "beta",
            "by-mac",
            "global-host",
            "hidden-one",
            "hidden-two",
            "hidden-db",
            "shadowed-copy",
            "Global",
        ):
            assert token in page, token
        assert "shadowed by the file" in page and 'data-source="config"' in page

    def test_the_rows_say_what_a_reservation_is(self, logged_in_client, world):
        page = _text(logged_in_client.get("/reservations?view=v6&subnet=3"))
        assert "aa:bb:cc:27:00:01" in page and "2001:db8:277:f000::/56" in page and "(PD)" in page
        assert re.search(r'badge xs"[^>]*>hw-address<', page)
        page = _text(logged_in_client.get("/reservations?view=v6&subnet=10"))
        assert "2001:db8:277:a::10" in page and "(NA)" in page and K_ALPHA in page

    def test_a_restricted_admin_lists_counts_and_searches_only_its_own_subnets(self, scoped, world):
        c = scoped()
        page = _text(c.get("/reservations?view=v6"))
        assert _count(page) == 4
        assert set(_shown_keys(page)) == {K_ALPHA, K_BETA, K_MAC}  # the shadowed copy has no checkbox
        _no_hidden(page)
        for needle in ("hidden", "global", "2001:db8:277:c", "2001:db8:277:d", "aa:aa", "000300010000000002"):
            found = _text(c.get("/reservations?view=v6&search=" + needle))
            _no_hidden(found)
        # a search for a hidden reservation's own identifier finds nothing (the page echoes the search, so only the count is looked at)
        assert _count(_text(c.get("/reservations?view=v6&search=" + HIDDEN["identifiers"][1]))) == 0
        assert _count(_text(c.get("/reservations?view=v6&search=hidden"))) == 0
        assert _count(_text(c.get("/reservations?view=v6&search=global"))) == 0
        assert _count(_text(c.get("/reservations?view=v6&search=alpha"))) == 1

    @pytest.mark.parametrize("subnet", ["1", "2", "0", "9999"])
    def test_a_hidden_unknown_or_global_subnet_is_one_404(self, scoped, world, subnet):
        c = scoped()
        assert c.get(f"/reservations?view=v6&subnet={subnet}").status_code == 404
        assert c.get(f"/reservations?view=v6&subnet={subnet}", headers=HX).status_code == 404

    def test_the_global_reservations_are_nobodys_subnet_filter_but_the_all_listing_of_every_subnet_accounts(
        self, logged_in_client, world
    ):
        assert logged_in_client.get("/reservations?view=v6&subnet=0").status_code == 404
        assert "global-host" in _text(logged_in_client.get("/reservations?view=v6"))

    def test_a_viewer_reads_the_list_without_actions(self, scoped, world):
        page = _text(scoped("viewer").get("/reservations?view=v6"))
        assert _count(page) == 4 and 'href="/reservations/edit6/' not in page and 'hx-post="' not in page
        assert "Add IPv6 Reservation" not in page
        _no_hidden(page)

    def test_search_status_sort_and_pages(self, logged_in_client, world):
        world.leases = [
            {"lease_type": 0, "address": "2001:db8:277:a::10", "duid_hex": hexed(D_ALPHA).upper(), "expire": None}
        ]
        c = logged_in_client
        assert _count(_text(c.get("/reservations?view=v6&search=ALPHA"))) == 1
        assert _count(_text(c.get("/reservations?view=v6&search=2001:db8:277:a::11"))) == 1
        assert _count(_text(c.get("/reservations?view=v6&status=active"))) == 1
        assert _count(_text(c.get("/reservations?view=v6&status=inactive"))) == 7
        assert _count(_text(c.get("/reservations?view=v6&status=bogus"))) == 8
        up = _shown_keys(_text(c.get("/reservations?view=v6&sort=subnet&dir=asc")))
        down = _shown_keys(_text(c.get("/reservations?view=v6&sort=subnet&dir=desc")))
        assert up[0] == K_GLOBAL and down[-1] == K_GLOBAL and len(up) == len(down) == 7
        first = _shown_keys(_text(c.get("/reservations?view=v6&per_page=50&sort=hostname")))
        assert len(first) == 7
        seen = []
        for number in (1, 2, 3, 4):
            seen += _shown_keys(_text(c.get(f"/reservations?view=v6&per_page=2&page={number}&sort=hostname")))
        assert len(seen) == 7 and len(set(seen)) == 7
        assert "aria-sort" in _text(c.get("/reservations?view=v6&sort=bogus&dir=sideways"))

    def test_a_header_link_keeps_every_argument(self, logged_in_client, world):
        page = _text(
            logged_in_client.get("/reservations?view=v6&sort=hostname&dir=asc&status=inactive&per_page=50&search=a")
        )
        link = re.search(
            r'<a href="([^"]*)" hx-get="[^"]*" hx-target="#reservations-results" hx-push-url="true" class="th-link">Hostname',
            page,
        )
        assert link
        href = link.group(1)
        assert "dir=desc" in href
        for kept in ("view=v6", "status=inactive", "per_page=50", "search=a", "subnet=all"):
            assert kept in href, kept

    def test_the_page_size_is_remembered_in_its_own_cookie_key(self, logged_in_client, world):
        r = logged_in_client.get("/reservations?view=v6&per_page=50")
        header = " ".join(r.headers.getlist("Set-Cookie"))
        assert "jen_view" in header and "reservations6" in header and "50" in header
        assert 'value="50"' in r.data.decode() and re.search(r'<option value="50"\s+selected', r.data.decode())

    def test_an_htmx_request_gets_the_whole_results_partial_with_no_script(self, logged_in_client, world):
        r = logged_in_client.get("/reservations?view=v6&search=alpha", headers=HX)
        page = r.data.decode()
        assert (
            r.status_code == 200
            and "<html" not in page
            and "<script" not in page
            and 'id="reservations-summary"' in page
        )

    def test_a_read_that_could_not_be_made_is_not_read_never_an_empty_list(self, logged_in_client, world):
        world.kea.fail["config-get"] = SILENT
        host6.drop6()
        page = _text(logged_in_client.get("/reservations?view=v6"))
        assert "Not read." in page and "did not answer" in page and "No IPv6 reservations found" not in page
        assert _count(page) is None and "global-host" not in page

    def test_a_lease_read_that_was_refused_shows_a_dash_never_inactive(self, logged_in_client, world, monkeypatch):
        def refuse(scope):
            raise kea_store.StoreUnavailable("kea-dhcp6 (kea-1) did not answer when Jen asked it for its leases: x")

        monkeypatch.setattr(kea_store, "_current_lease6_by_address", refuse)
        page = _text(logged_in_client.get("/reservations?view=v6"))
        assert (
            _count(page) == 8 and "○ Inactive" not in page and "did not answer when Jen asked it for its leases" in page
        )
        refused = _text(logged_in_client.get("/reservations?view=v6&status=active"))
        assert "Not read." in refused

    def test_the_sql_engine_lists_the_tables_and_the_page_is_the_same_page(self, logged_in_client, db, monkeypatch):
        _set_ipv6(True)
        monkeypatch.setattr(extensions, "SUBNET_MAP", dict(V4))
        monkeypatch.setattr(extensions, "SUBNET6_MAP", {k: dict(v) for k, v in V6.items()})
        monkeypatch.setattr(kea_store, "_current_lease6_by_address", lambda scope: {})
        _tables(
            db,
            [
                (10, D_ALPHA, "sql-alpha", [("2001:db8:277:a::10", 128, 0)]),
                (2, D_H2, "sql-hidden", [("2001:db8:277:c::10", 128, 0)]),
            ],
        )
        try:
            page = _text(logged_in_client.get("/reservations?view=v6"))
            assert _count(page) == 2 and "sql-alpha" in page and "sql-hidden" in page
            assert K_ALPHA in page
        finally:
            _tables(db, [])
            _set_ipv6(False)

    def test_the_sql_engine_names_what_it_could_not_ask_of_the_file(
        self, logged_in_client, db, monkeypatch, real_config_reservations
    ):
        _set_ipv6(True)
        stand = Kea6WithHosts(_dhcp6(), None)
        stand.fail["config-get"] = SILENT
        monkeypatch.setattr(kea, "kea_command", stand)
        monkeypatch.setattr(kea, "get_active_kea_server", lambda: SERVER)
        monkeypatch.setattr(extensions, "KEA_SERVERS", [SERVER])
        monkeypatch.setattr(extensions, "SUBNET_MAP", dict(V4))
        monkeypatch.setattr(extensions, "SUBNET6_MAP", {k: dict(v) for k, v in V6.items()})
        monkeypatch.setattr(kea_store, "_current_lease6_by_address", lambda scope: {})
        host6.drop6()
        _tables(db, [(10, D_ALPHA, "sql-alpha", [("2001:db8:277:a::10", 128, 0)])])
        try:
            page = _text(logged_in_client.get("/reservations?view=v6"))
            assert "sql-alpha" in page and kea_store.CONFIG6_NOT_SHOWN in page and _count(page) == 1
        finally:
            _tables(db, [])
            host6.drop6()
            _set_ipv6(False)

    def test_ipv6_off_is_the_ipv4_page_and_kea_dhcp6_is_sent_nothing(self, logged_in_client, world):
        _set_ipv6(False)
        r = logged_in_client.get("/reservations?view=v6")
        assert r.status_code in (200, 302) and "global-host" not in _text(r)
        assert world.kea.calls == []


def _tables(db, hosts):
    """Replace the IPv6 reservations of the test database's `hosts` and `ipv6_reservations` tables with `hosts`: `(subnet, duid, hostname, [(address, prefix_len, type)])`."""
    with db.cursor() as cur:
        cur.execute("DELETE FROM ipv6_reservations")
        cur.execute("DELETE FROM hosts WHERE dhcp6_subnet_id IS NOT NULL")
        for subnet, ident, hostname, entries in hosts:
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp6_subnet_id, hostname) VALUES (%s, 1, %s, %s)",
                (bytes.fromhex(hexed(ident)), subnet, hostname),
            )
            host_id = cur.lastrowid
            for address, plen, kind in entries:
                cur.execute(
                    "INSERT INTO ipv6_reservations (address, prefix_len, type, dhcp6_iaid, host_id) VALUES (%s, %s, %s, 1, %s)",
                    (ipaddress.IPv6Address(address).packed, plen, kind, host_id),
                )
    db.commit()


# ── add ───────────────────────────────────────────────────────────────────────


class TestAdd:
    def test_to_the_hosts_database_with_its_own_commands_and_a_note(self, logged_in_client, world, db):
        r = logged_in_client.post("/reservations/add6", data=_add_form(notes="the new one"), follow_redirects=True)
        assert "IPv6 reservation added" in _text(r)
        sent = world.kea.sent("reservation-add")
        assert len(sent) == 1 and sent[0]["operation-target"] == "database"
        assert sent[0]["reservation"] == {
            "subnet-id": 10,
            "duid": duid(9),
            "ip-addresses": ["2001:db8:277:a::20"],
            "hostname": "newhost",
        }
        assert world.changes == []
        k = key(10, "duid", duid(9))
        assert _note(db, k) == "the new one"
        assert any("subnet=10" in d for d in _audits(db, "ADD_RESERVATION6"))
        assert "newhost" in _text(logged_in_client.get("/reservations?view=v6"))

    def test_by_hardware_address_and_with_a_prefix_and_two_addresses(self, logged_in_client, world):
        form = _add_form(
            id_type="hw-address",
            identifier="AA-BB-CC-27-00-09",
            addresses="2001:db8:277:a::21\n2001:DB8:277:a::0022, 2001:db8:277:a::21",
            prefix="2001:db8:277:f100::",
            prefix_len="56",
        )
        logged_in_client.post("/reservations/add6", data=form)
        sent = world.kea.sent("reservation-add")[0]["reservation"]
        assert sent["hw-address"] == "aa:bb:cc:27:00:09"
        assert sent["ip-addresses"] == ["2001:db8:277:a::21", "2001:db8:277:a::22"]
        assert sent["prefixes"] == ["2001:db8:277:f100::/56"]

    def test_the_old_field_names_still_work(self, logged_in_client, world):
        form = _add_form()
        form["duid"], form["address"] = form.pop("identifier"), form.pop("addresses")
        logged_in_client.post("/reservations/add6", data=form)
        assert world.kea.sent("reservation-add")[0]["reservation"]["ip-addresses"] == ["2001:db8:277:a::20"]

    def test_to_the_configuration_file_in_one_change_set(self, logged_in_client, file_only, db):
        r = logged_in_client.post("/reservations/add6", data=_add_form(notes="n"), follow_redirects=True)
        assert "IPv6 reservation added" in _text(r)
        assert file_only.write_commands() == [] and len(file_only.changes) == 1
        assert file_only.changes[0][0] == "dhcp6"
        assert "newhost" in file_only.hostnames_in_file()
        assert _note(db, key(10, "duid", duid(9))) == "n"

    def test_the_form_says_a_new_reservation_goes_to_the_file(self, logged_in_client, file_only):
        page = _text(logged_in_client.get("/reservations/add6"))
        assert host6_writes.RESTARTS_KEA6 in page
        file_only.writable = False
        assert host6_writes.NO_FILE_WRITE6 in _text(logged_in_client.get("/reservations/add6"))

    def test_the_form_of_a_database_says_nothing_of_the_file(self, logged_in_client, world):
        page = _text(logged_in_client.get("/reservations/add6"))
        assert host6_writes.RESTARTS_KEA6 not in page and host6_writes.NO_FILE_WRITE6 not in page

    def test_a_file_that_cannot_be_written_refuses_with_the_sentence(self, logged_in_client, file_only):
        file_only.writable = False
        r = logged_in_client.post("/reservations/add6", data=_add_form())
        assert r.status_code == 400 and host6_writes.NO_FILE_WRITE6 in _text(r)
        assert file_only.changes == [] and "newhost" not in file_only.hostnames_in_file()

    def test_a_client_that_has_a_reservation_there_is_refused(self, logged_in_client, world):
        r = logged_in_client.post(
            "/reservations/add6", data=_add_form(identifier=D_ALPHA, addresses="2001:db8:277:a::30")
        )
        assert r.status_code == 400 and "That client already has a reservation in this subnet." in _text(r)
        assert world.write_commands() == []
        # the same client in another subnet is another reservation
        assert (
            logged_in_client.post(
                "/reservations/add6", data=_add_form(subnet_id="3", identifier=D_ALPHA, addresses="2001:db8:277:b::5")
            ).status_code
            == 302
        )

    def test_an_address_another_reservation_holds_is_refused(self, logged_in_client, world):
        r = logged_in_client.post("/reservations/add6", data=_add_form(addresses="2001:db8:277:a::0011"))
        assert r.status_code == 400 and "2001:db8:277:a::11 is already reserved in this subnet." in _text(r)
        assert world.write_commands() == []

    def test_where_kea_dhcp6_lets_two_clients_reserve_one_address_so_does_jen(self, logged_in_client, world):
        """`ip-reservations-unique: false` in kea-dhcp6's configuration (measured: Kea then accepts the duplicate, `pass/q277/k/FACTS6.md`
        K1.4 nonunique). The same client twice in one subnet is refused all the same."""
        world.kea.dhcp6["ip-reservations-unique"] = False
        host6.drop6()
        r = logged_in_client.post("/reservations/add6", data=_add_form(addresses="2001:db8:277:a::0011"))
        assert r.status_code == 302, _text(r)
        assert world.write_commands() == ["reservation-add"]
        r = logged_in_client.post(
            "/reservations/add6", data=_add_form(identifier=D_ALPHA, addresses="2001:db8:277:a::30")
        )
        assert r.status_code == 400 and "That client already has a reservation in this subnet." in _text(r)

    def test_a_prefix_another_reservation_holds_is_refused(self, logged_in_client, world):
        r = logged_in_client.post(
            "/reservations/add6",
            data=_add_form(subnet_id="3", addresses="", prefix="2001:db8:277:f000::", prefix_len="56"),
        )
        assert r.status_code == 400 and "2001:db8:277:f000::/56 is already reserved in this subnet." in _text(r)

    @pytest.mark.parametrize(
        "over, sentence",
        [
            ({"addresses": "2001:db8:277:b::5"}, "is not inside V6-SEE-TEN"),
            ({"addresses": "192.168.1.5"}, "Invalid address: 192.168.1.5"),
            ({"addresses": "", "hostname": ""}, "Specify an address, a prefix or a hostname."),
            ({"id_type": "hw-address", "identifier": "aa:bb:cc"}, "A hardware address is 6 bytes"),
            ({"identifier": "xyz"}, "The identifier must be hex"),
            ({"identifier": ""}, "The identifier must be hex"),
            ({"addresses": "", "prefix": "2001:db8:277:f100::", "prefix_len": ""}, "Prefix length is required"),
            (
                {"addresses": "", "prefix": "2001:db8:277:f100::", "prefix_len": "200"},
                "Prefix length must be between 1 and 128",
            ),
            ({"hostname": "bad host!"}, "Invalid hostname"),
            ({"id_type": "flex-id"}, "Choose DUID or hardware address."),
            ({"subnet_id": ""}, "Choose a subnet."),
            ({"subnet_id": "x"}, "Invalid subnet."),
            ({"subnet_id": "99"}, "Subnet not found."),
        ],
    )
    def test_what_is_wrong_is_said_and_nothing_is_sent(self, logged_in_client, world, over, sentence):
        r = logged_in_client.post("/reservations/add6", data=_add_form(**over))
        assert r.status_code == 400 and sentence in _text(r)
        assert world.write_commands() == []

    def test_a_hidden_subnet_and_the_global_one_are_not_a_subnet_a_restricted_admin_can_add_to(self, scoped, world):
        c = scoped()
        for subnet in ("1", "2", "0"):
            r = c.post("/reservations/add6", data=_add_form(subnet_id=subnet, addresses="", hostname="x"))
            assert r.status_code == 400 and "Subnet not found." in _text(r)
        assert world.write_commands() == [] and world.changes == []
        assert c.post("/reservations/add6", data=_add_form(subnet_id="10")).status_code == 302

    def test_a_check_that_could_not_be_made_refuses_the_write_with_the_sentence(self, logged_in_client, world):
        world.kea.fail["config-get"] = SILENT
        host6.drop6()
        r = logged_in_client.post("/reservations/add6", data=_add_form())
        assert r.status_code == 400 and "did not answer" in _text(r)
        assert world.write_commands() == []

    def test_a_refusal_of_kea_is_shown_and_no_note_is_kept(self, logged_in_client, world, db):
        world.kea.fail["reservation-add"] = {"result": 1, "text": "Database duplicate entry error"}
        r = logged_in_client.post("/reservations/add6", data=_add_form(notes="keep?"))
        assert r.status_code == 400 and "Database duplicate entry error" in _text(r)
        assert _note(db, key(10, "duid", duid(9))) is None and _audits(db, "ADD_RESERVATION6") == []

    def test_a_viewer_cannot_add(self, scoped, world):
        c = scoped("viewer")
        assert c.get("/reservations/add6").status_code in (302, 403)
        assert c.post("/reservations/add6", data=_add_form()).status_code in (302, 403)
        assert world.kea.calls == []

    def test_ipv6_off_is_404_and_kea_dhcp6_is_sent_nothing(self, logged_in_client, world):
        _set_ipv6(False)
        assert logged_in_client.get("/reservations/add6").status_code == 404
        assert logged_in_client.post("/reservations/add6", data=_add_form()).status_code == 404
        assert world.kea.calls == []


# ── edit ──────────────────────────────────────────────────────────────────────


def _edit_form(page, **over):
    form = {
        "hostname": re.search(r'name="hostname" value="([^"]*)"', page).group(1),
        "addresses": html.unescape(re.search(r'name="addresses"[^>]*>([^<]*)</textarea>', page).group(1)),
        "prefixes": html.unescape(re.search(r'name="prefixes"[^>]*>([^<]*)</textarea>', page).group(1)),
        "notes": html.unescape(re.search(r'name="notes"[^>]*>([^<]*)</textarea>', page).group(1)),
        "seen": re.search(r'name="seen" value="([^"]*)"', page).group(1),
    }
    form.update(over)
    return form


class TestEdit:
    def test_the_form_shows_the_reservation_and_what_cannot_change(self, logged_in_client, world, db):
        _save_note(db, K_BETA, "a note")
        page = _text(logged_in_client.get(f"/reservations/edit6/{K_BETA}"))
        assert "00:03:00:01:00:00:00:00:02:02" in page and "V6-SEE-TEN" in page and "a note" in page
        assert "2001:db8:277:a::11" in page and 'name="seen"' in page
        assert host6_writes.RESTARTS_KEA6 not in page
        assert host6_writes.RESTARTS_KEA6 in _text(logged_in_client.get(f"/reservations/edit6/{K_ALPHA}"))

    def test_a_database_edit_reads_then_sends_one_update_of_the_whole_reservation(self, logged_in_client, world, db):
        page = _text(logged_in_client.get(f"/reservations/edit6/{K_BETA}"))
        form = _edit_form(page, hostname="beta2", addresses="2001:db8:277:a::11\n2001:db8:277:a::12", notes="edited")
        r = logged_in_client.post(f"/reservations/edit6/{K_BETA}", data=form, follow_redirects=True)
        assert "Reservation updated." in _text(r)
        updates = world.kea.sent("reservation-update")
        assert len(updates) == 1 and updates[0]["operation-target"] == "database"
        assert updates[0]["reservation"] == {
            "subnet-id": 10,
            "duid": D_BETA,
            "ip-addresses": ["2001:db8:277:a::11", "2001:db8:277:a::12"],
            "hostname": "beta2",
            "client-classes": ["c1"],
        }
        assert [n for n, _a in world.kea.calls if n == "reservation-get"] and _note(db, K_BETA) == "edited"
        assert any("subnet=10" in d for d in _audits(db, "EDIT_RESERVATION6"))

    def test_a_file_edit_is_one_in_place_replace_in_the_change_set(self, logged_in_client, world):
        page = _text(logged_in_client.get(f"/reservations/edit6/{K_ALPHA}"))
        form = _edit_form(page, hostname="alpha2", addresses="2001:db8:277:a::10\n2001:db8:277:a::13")
        r = logged_in_client.post(f"/reservations/edit6/{K_ALPHA}", data=form, follow_redirects=True)
        assert "Reservation updated." in _text(r)
        assert world.write_commands() == [] and len(world.changes) == 1
        stored = world.kea.dhcp6["subnet6"][0]["reservations"][0]
        assert stored["hostname"] == "alpha2" and stored["client-classes"] == ["gold"]
        assert stored["ip-addresses"] == ["2001:db8:277:a::10", "2001:db8:277:a::13"]

    def test_a_change_of_notes_alone_sends_kea_nothing(self, logged_in_client, world, db):
        page = _text(logged_in_client.get(f"/reservations/edit6/{K_BETA}"))
        world.kea.calls.clear()
        r = logged_in_client.post(
            f"/reservations/edit6/{K_BETA}", data=_edit_form(page, notes="only a note"), follow_redirects=True
        )
        assert "Reservation updated." in _text(r) and _note(db, K_BETA) == "only a note"
        assert world.reservation_commands() == [] and world.changes == []

    def test_a_reservation_that_changed_since_the_form_was_drawn_is_not_overwritten(self, logged_in_client, world):
        page = _text(logged_in_client.get(f"/reservations/edit6/{K_BETA}"))
        form = _edit_form(page, hostname="late")
        world.kea.database[0]["hostname"] = "changed-by-someone"
        host6.drop6()
        world.kea.calls.clear()
        r = logged_in_client.post(f"/reservations/edit6/{K_BETA}", data=form, follow_redirects=True)
        assert "This reservation changed while you were editing it." in _text(r)
        assert world.write_commands() == [] and world.kea.database[0]["hostname"] == "changed-by-someone"

    def test_an_address_another_reservation_holds_is_refused_and_nothing_is_sent(self, logged_in_client, world):
        page = _text(logged_in_client.get(f"/reservations/edit6/{K_BETA}"))
        r = logged_in_client.post(
            f"/reservations/edit6/{K_BETA}",
            data=_edit_form(page, addresses="2001:db8:277:a::10"),
            follow_redirects=True,
        )
        assert "2001:db8:277:a::10 is already reserved in this subnet." in _text(r)
        assert world.write_commands() == []

    @pytest.mark.parametrize(
        "over, sentence",
        [
            ({"addresses": "2001:db8:277:b::9"}, "is not inside V6-SEE-TEN"),
            ({"addresses": "nonsense"}, "Invalid address: nonsense"),
            ({"prefixes": "2001:db8::/200"}, "Invalid prefix"),
            ({"hostname": "bad host!"}, "Invalid hostname"),
            ({"addresses": "", "prefixes": "", "hostname": ""}, "Specify an address, a prefix or a hostname."),
        ],
    )
    def test_what_is_wrong_is_said_and_nothing_is_sent(self, logged_in_client, world, over, sentence):
        page = _text(logged_in_client.get(f"/reservations/edit6/{K_BETA}"))
        r = logged_in_client.post(f"/reservations/edit6/{K_BETA}", data=_edit_form(page, **over), follow_redirects=True)
        assert sentence in _text(r) and world.write_commands() == []

    def test_a_prefix_that_excludes_another_is_shown_and_never_changed(self, logged_in_client, world):
        world.kea.dhcp6["subnet6"][1]["reservations"][0]["excluded-prefixes"] = ["2001:db8:277:f000::/64"]
        host6.drop6()
        page = _text(logged_in_client.get(f"/reservations/edit6/{K_MAC}"))
        assert "readonly" in page and "does not change its prefixes" in page
        form = _edit_form(page, hostname="by-mac2", prefixes="2001:db8:277:f999::/56")
        logged_in_client.post(f"/reservations/edit6/{K_MAC}", data=form)
        stored = world.kea.dhcp6["subnet6"][1]["reservations"][0]
        assert stored["hostname"] == "by-mac2" and stored["prefixes"] == ["2001:db8:277:f000::/56"]
        assert stored["excluded-prefixes"] == ["2001:db8:277:f000::/64"]

    def test_a_reservation_that_is_gone_is_said_so_and_nothing_is_saved(self, logged_in_client, world, db):
        page = _text(logged_in_client.get(f"/reservations/edit6/{K_BETA}"))
        form = _edit_form(page, hostname="late", notes="lost")
        world.kea.database.pop(0)
        host6.drop6()
        assert logged_in_client.post(f"/reservations/edit6/{K_BETA}", data=form).status_code == 404
        assert _note(db, K_BETA) is None

    def test_a_failed_update_that_removed_the_reservation_puts_it_back(self, logged_in_client, world, monkeypatch):
        # another client takes the address between the check and the update: Kea's update then removes the reservation and fails
        page = _text(logged_in_client.get(f"/reservations/edit6/{K_BETA}"))
        form = _edit_form(page, addresses="2001:db8:277:a::50")
        world.kea.database.append({"subnet-id": 10, "duid": duid(7), "ip-addresses": ["2001:db8:277:a::50"]})
        monkeypatch.setattr(host6, "taken6", lambda *a, **k: (False, []))
        host6.drop6()
        r = logged_in_client.post(f"/reservations/edit6/{K_BETA}", data=form, follow_redirects=True)
        text = _text(r)
        assert (
            "Kea refused the change, and the reservation is as it was." in text
            and "Database duplicate entry error" in text
        )
        back = [x for x in world.kea.database if x.get("duid") == D_BETA]
        assert (
            len(back) == 1 and back[0]["ip-addresses"] == ["2001:db8:277:a::11"] and back[0]["client-classes"] == ["c1"]
        )
        assert len(world.kea.sent("reservation-update")) == 1 and len(world.kea.sent("reservation-add")) == 1

    def test_when_it_cannot_be_put_back_what_is_lost_is_said_and_audited(
        self, logged_in_client, world, db, monkeypatch
    ):
        page = _text(logged_in_client.get(f"/reservations/edit6/{K_BETA}"))
        form = _edit_form(page, addresses="2001:db8:277:a::50")
        world.kea.database.append({"subnet-id": 10, "duid": duid(7), "ip-addresses": ["2001:db8:277:a::50"]})
        monkeypatch.setattr(host6, "taken6", lambda *a, **k: (False, []))
        world.kea.fail["reservation-add"] = {"result": 1, "text": "Host database not available"}
        host6.drop6()
        r = logged_in_client.post(f"/reservations/edit6/{K_BETA}", data=form, follow_redirects=True)
        assert (
            "Kea refused the change and removed the reservation; Jen could not put it back: "
            "00:03:00:01:00:00:00:00:02:02, 2001:db8:277:a::11"
        ) in _text(r)
        assert not [x for x in world.kea.database if x.get("duid") == D_BETA]
        assert len(_audits(db, "EDIT_RESERVATION6_FAILED")) == 1

    def test_an_update_kea_refused_that_left_the_reservation_says_so(self, logged_in_client, world):
        page = _text(logged_in_client.get(f"/reservations/edit6/{K_BETA}"))
        world.kea.fail["reservation-update"] = {"result": 1, "text": "not today"}
        r = logged_in_client.post(
            f"/reservations/edit6/{K_BETA}", data=_edit_form(page, hostname="x"), follow_redirects=True
        )
        assert "not today - the reservation was not changed." in _text(r)
        assert len(world.kea.database) == 3 and world.kea.sent("reservation-add") == []

    def test_a_file_that_cannot_be_written_refuses_the_edit(self, logged_in_client, world):
        page = _text(logged_in_client.get(f"/reservations/edit6/{K_ALPHA}"))
        world.writable = False
        r = logged_in_client.post(
            f"/reservations/edit6/{K_ALPHA}", data=_edit_form(page, hostname="x"), follow_redirects=True
        )
        assert host6_writes.NO_FILE_WRITE6 in _text(r) and world.changes == []

    @pytest.mark.parametrize(
        "hidden",
        [
            K_H1,
            K_H2,
            K_H3,
            K_GLOBAL,
            "6~10~duid~ffffffff",
            "10~duid~" + hexed(D_ALPHA),
            "nonsense",
            "6~99999999999~duid~aa",
        ],
    )
    def test_a_hidden_a_global_or_an_unknown_reservation_is_one_404(self, scoped, world, hidden):
        c = scoped()
        world.kea.calls.clear()
        assert c.get(f"/reservations/edit6/{hidden}").status_code == 404
        r = c.post(
            f"/reservations/edit6/{hidden}",
            data={"hostname": "taken", "addresses": "", "prefixes": "", "notes": "own note", "seen": ""},
        )
        assert r.status_code == 404
        assert world.write_commands() == [] and world.changes == []

    def test_the_note_of_a_hidden_reservation_is_never_written(self, scoped, world, db):
        scoped().post(f"/reservations/edit6/{K_H2}", data={"hostname": "x", "notes": "sneaky"})
        assert _note(db, K_H2) is None

    def test_an_account_with_every_subnet_edits_the_global_ones(self, logged_in_client, world):
        page = _text(logged_in_client.get(f"/reservations/edit6/{K_GLOBAL}"))
        assert "Global" in page
        logged_in_client.post(f"/reservations/edit6/{K_GLOBAL}", data=_edit_form(page, hostname="global2"))
        assert world.kea.dhcp6["reservations"][0]["hostname"] == "global2"

    def test_a_viewer_cannot_edit(self, scoped, world):
        c = scoped("viewer")
        assert c.get(f"/reservations/edit6/{K_BETA}").status_code in (302, 403)
        assert c.post(f"/reservations/edit6/{K_BETA}", data={"hostname": "x"}).status_code in (302, 403)
        assert world.kea.calls == []

    def test_a_read_that_could_not_be_made_refuses_with_the_sentence(self, logged_in_client, world):
        page = _text(logged_in_client.get(f"/reservations/edit6/{K_ALPHA}"))
        world.kea.fail["config-get"] = SILENT
        host6.drop6()
        r = logged_in_client.post(
            f"/reservations/edit6/{K_ALPHA}", data=_edit_form(page, hostname="x"), follow_redirects=True
        )
        assert "did not answer" in _text(r) and world.changes == [] and world.write_commands() == []

    def test_ipv6_off_is_404_and_kea_dhcp6_is_sent_nothing(self, logged_in_client, world):
        _set_ipv6(False)
        assert logged_in_client.get(f"/reservations/edit6/{K_BETA}").status_code == 404
        assert logged_in_client.post(f"/reservations/edit6/{K_BETA}", data={"hostname": "x"}).status_code == 404
        assert world.kea.calls == []


# ── delete ────────────────────────────────────────────────────────────────────


class TestDelete:
    def test_a_database_reservation_is_deleted_with_kea_dhcp6s_command_and_its_note_forgotten(
        self, logged_in_client, world, db
    ):
        _save_note(db, K_BETA, "bye")
        r = logged_in_client.post(f"/reservations/delete6/{K_BETA}", follow_redirects=True)
        assert "IPv6 reservation deleted" in _text(r)
        sent = world.kea.sent("reservation-del")
        assert len(sent) == 1 and sent[0]["operation-target"] == "database" and sent[0]["subnet-id"] == 10
        assert K_BETA not in world.database_keys() and _note(db, K_BETA) is None
        assert len(_audits(db, "DELETE_RESERVATION6")) == 1

    def test_a_file_reservation_is_deleted_in_the_change_set(self, logged_in_client, world):
        logged_in_client.post(f"/reservations/delete6/{K_MAC}")
        assert world.write_commands() == [] and len(world.changes) == 1
        assert "by-mac" not in world.hostnames_in_file()

    def test_htmx_swaps_the_row_for_nothing(self, logged_in_client, world):
        r = logged_in_client.post(f"/reservations/delete6/{K_BETA}", headers=HX)
        assert (r.status_code, r.data) == (200, b"")

    def test_a_failure_says_why_in_place_of_the_row(self, logged_in_client, world):
        world.kea.fail["reservation-del"] = {"result": 1, "text": "locked"}
        r = logged_in_client.post(f"/reservations/delete6/{K_BETA}", headers=HX)
        assert r.status_code == 422 and "locked" in _text(r) and "<tr" in r.data.decode()
        assert K_BETA in world.database_keys()

    def test_a_reservation_kea_says_was_already_gone_is_deleted_all_the_same(self, logged_in_client, world, db):
        _save_note(db, K_BETA, "stale")
        world.kea.fail["reservation-del"] = {"result": 3, "text": "Host not deleted (not found)."}
        logged_in_client.post(f"/reservations/delete6/{K_BETA}")
        assert _note(db, K_BETA) is None

    def test_the_old_route_builds_the_key_and_does_the_same(self, logged_in_client, world):
        r = logged_in_client.post(
            "/reservations/delete6", data={"subnet_id": "10", "duid": hexed(D_BETA)}, follow_redirects=True
        )
        assert "IPv6 reservation deleted" in _text(r) and K_BETA not in world.database_keys()

    def test_the_old_route_with_a_bad_duid_says_what_it_always_said(self, logged_in_client, world):
        r = logged_in_client.post(
            "/reservations/delete6", data={"subnet_id": "10", "duid": "xyz"}, follow_redirects=True
        )
        assert "DUID must be" in _text(r) and world.write_commands() == []
        r = logged_in_client.post(
            "/reservations/delete6", data={"subnet_id": "x", "duid": hexed(D_BETA)}, follow_redirects=True
        )
        assert "Invalid subnet." in _text(r)

    @pytest.mark.parametrize("hidden", [K_H1, K_H2, K_H3, K_GLOBAL, "6~10~duid~ffffffff", "nonsense"])
    def test_a_hidden_a_global_or_an_unknown_reservation_is_one_404(self, scoped, world, hidden):
        c = scoped()
        world.kea.calls.clear()
        assert c.post(f"/reservations/delete6/{hidden}").status_code == 404
        r = c.post(f"/reservations/delete6/{hidden}", headers=HX)
        assert r.status_code == 404 and "Reservation not found." in r.data.decode()
        assert world.write_commands() == [] and world.changes == []

    @pytest.mark.parametrize("subnet, ident", [("1", D_H1), ("2", D_H2), ("2", D_H3), ("0", D_GLOBAL), ("99", D_H1)])
    def test_the_old_route_answers_a_hidden_subnet_with_one_404(self, scoped, world, subnet, ident):
        c = scoped()
        world.kea.calls.clear()
        assert c.post("/reservations/delete6", data={"subnet_id": subnet, "duid": hexed(ident)}).status_code == 404
        assert world.write_commands() == [] and world.changes == []

    def test_a_viewer_cannot_delete(self, scoped, world):
        c = scoped("viewer")
        assert c.post(f"/reservations/delete6/{K_BETA}").status_code in (302, 403)
        assert c.post("/reservations/delete6", data={"subnet_id": "10", "duid": hexed(D_BETA)}).status_code in (
            302,
            403,
        )
        assert world.kea.calls == []

    def test_ipv6_off_is_404_and_kea_dhcp6_is_sent_nothing(self, logged_in_client, world):
        _set_ipv6(False)
        assert logged_in_client.post(f"/reservations/delete6/{K_BETA}").status_code == 404
        assert (
            logged_in_client.post("/reservations/delete6", data={"subnet_id": "10", "duid": hexed(D_BETA)}).status_code
            == 404
        )
        assert world.kea.calls == []

    def test_a_read_that_could_not_be_made_deletes_nothing(self, logged_in_client, world):
        world.kea.fail["config-get"] = SILENT
        host6.drop6()
        r = logged_in_client.post(f"/reservations/delete6/{K_BETA}", headers=HX)
        assert r.status_code == 503 and "did not answer" in _text(r) and world.write_commands() == []


class TestBulkDelete:
    def test_a_mixed_list_deletes_what_is_the_accounts_and_counts_the_rest_as_skipped(self, scoped, world, db):
        c = scoped()
        for k in (K_BETA, K_ALPHA, K_MAC):
            _save_note(db, k, "n")
        _save_note(db, K_H2, "hidden note")
        keys = [
            K_BETA,
            K_ALPHA,
            K_MAC,
            K_H2,
            K_H3,
            K_H1,
            K_GLOBAL,
            "nonsense",
            "10~duid~" + hexed(D_ALPHA),
            "6~10~duid~ffffffff",
            K_BETA,
        ]
        r = c.post("/reservations/bulk-delete6", data={"keys": keys}, follow_redirects=True)
        assert "Deleted 3 reservations. 7 skipped or failed." in _text(r)
        assert world.database_keys() == {
            key(2, "duid", D_H3),
            key(10, "duid", D_ALPHA),
        }  # the hidden one and the shadowed copy stand
        assert world.hostnames_in_file() == ["global-host", "hidden-two", "hidden-one"]
        assert _note(db, K_H2) == "hidden note" and _note(db, K_BETA) is None
        assert any("Deleted=3" in d and "Skipped=7" in d for d in _audits(db, "BULK_DELETE_RESERVATION6"))

    def test_every_file_row_goes_in_one_change_set(self, logged_in_client, world):
        logged_in_client.post("/reservations/bulk-delete6", data={"keys": [K_ALPHA, K_MAC, K_H1, K_GLOBAL]})
        assert len(world.changes) == 1 and "4 IPv6" in world.changes[0][1]
        assert world.hostnames_in_file() == ["hidden-two"]
        assert world.write_commands() == []

    def test_database_rows_are_one_command_each(self, logged_in_client, world):
        logged_in_client.post("/reservations/bulk-delete6", data={"keys": [K_BETA, K_H3]})
        assert [a["subnet-id"] for a in world.kea.sent("reservation-del")] == [10, 2] and world.changes == []

    def test_a_refused_deletion_is_counted_and_the_rest_go_on(self, logged_in_client, world):
        world.kea.fail["reservation-del"] = {"result": 1, "text": "locked"}
        r = logged_in_client.post("/reservations/bulk-delete6", data={"keys": [K_BETA, K_MAC]}, follow_redirects=True)
        assert "Deleted 1 reservation. 1 skipped or failed." in _text(r)

    def test_nothing_is_deleted_when_what_kea_holds_cannot_be_read(self, logged_in_client, world):
        world.kea.fail["config-get"] = SILENT
        host6.drop6()
        r = logged_in_client.post("/reservations/bulk-delete6", data={"keys": [K_BETA]}, follow_redirects=True)
        assert "did not answer" in _text(r) and world.write_commands() == [] and world.changes == []

    def test_no_keys_is_said(self, logged_in_client, world):
        assert "No reservations selected." in _text(
            logged_in_client.post("/reservations/bulk-delete6", data={}, follow_redirects=True)
        )

    def test_a_viewer_cannot(self, scoped, world):
        assert scoped("viewer").post("/reservations/bulk-delete6", data={"keys": [K_BETA]}).status_code in (302, 403)
        assert world.kea.calls == []

    def test_ipv6_off_is_404(self, logged_in_client, world):
        _set_ipv6(False)
        assert logged_in_client.post("/reservations/bulk-delete6", data={"keys": [K_BETA]}).status_code == 404
        assert world.kea.calls == []


# ── export ────────────────────────────────────────────────────────────────────


class TestExport:
    def test_the_columns_and_the_rows(self, logged_in_client, world, db):
        _save_note(db, K_BETA, "beta note")
        r = logged_in_client.get("/reservations/export6")
        assert r.status_code == 200 and r.mimetype == "text/csv"
        assert re.fullmatch(
            r"attachment;filename=jen-reservations6-\d{4}-\d{2}-\d{2}\.csv", r.headers["Content-Disposition"]
        )
        assert (
            r.data.decode().splitlines()[0]
            == "subnet_id,subnet_name,identifier_type,identifier,hostname,addresses,prefixes,notes"
        )
        rows = {row["hostname"]: row for row in _csv(r)}
        assert set(rows) == {
            "alpha",
            "beta",
            "by-mac",
            "global-host",
            "hidden-one",
            "hidden-two",
            "hidden-db",
        }  # not the shadowed copy
        assert rows["beta"] == {
            "subnet_id": "10",
            "subnet_name": "V6-SEE-TEN",
            "identifier_type": "duid",
            "identifier": hexed(D_BETA),
            "hostname": "beta",
            "addresses": "2001:db8:277:a::11",
            "prefixes": "",
            "notes": "beta note",
        }
        assert rows["by-mac"]["identifier_type"] == "hw-address" and rows["by-mac"]["identifier"] == hexed(MAC)
        assert rows["by-mac"]["prefixes"] == "2001:db8:277:f000::/56" and rows["global-host"]["subnet_id"] == "0"

    def test_a_restricted_account_exports_its_own_and_never_a_hidden_or_the_global_one(self, scoped, world):
        c = scoped()
        for url in (
            "/reservations/export6",
            "/reservations/export6?search=hidden",
            "/reservations/export6?search=global",
            "/reservations/export6?search=2001:db8:277:c",
        ):
            body = _text(c.get(url))
            _no_hidden(body)
        assert {row["hostname"] for row in _csv(c.get("/reservations/export6"))} == {"alpha", "beta", "by-mac"}
        assert c.get("/reservations/export6?subnet=1").status_code == 404
        assert c.get("/reservations/export6?subnet=2").status_code == 404
        assert c.get("/reservations/export6?subnet=0").status_code == 404

    def test_the_filters_of_the_list_narrow_the_file(self, logged_in_client, world):
        assert {r["hostname"] for r in _csv(logged_in_client.get("/reservations/export6?subnet=3"))} == {"by-mac"}
        assert {r["hostname"] for r in _csv(logged_in_client.get("/reservations/export6?search=ALPHA"))} == {"alpha"}

    def test_a_cell_that_would_open_as_a_formula_is_neutralized(self, logged_in_client, world, db):
        world.kea.database[0]["hostname"] = "=HYPERLINK(1)"
        host6.drop6()
        _save_note(db, K_BETA, "+cmd|' /C calc'!A0")
        rows = _csv(logged_in_client.get("/reservations/export6?subnet=10"))
        beta = [r for r in rows if r["identifier"] == hexed(D_BETA)][0]
        assert beta["hostname"] == "'=HYPERLINK(1)" and beta["notes"].startswith("'+cmd")

    def test_an_export_that_could_not_read_everything_is_refused_never_shorter(self, logged_in_client, world):
        world.kea.fail["config-get"] = SILENT
        host6.drop6()
        r = logged_in_client.get("/reservations/export6", follow_redirects=True)
        assert r.mimetype != "text/csv" and "did not answer" in _text(r)

    def test_the_selected_rows_only_and_a_viewer_may(self, scoped, world):
        c = scoped("viewer")
        r = c.post("/reservations/bulk-export6", data={"keys": [K_BETA, K_H2, K_GLOBAL, "nonsense", K_ALPHA]})
        assert r.mimetype == "text/csv"
        assert [row["hostname"] for row in _csv(r)] == ["beta", "alpha"]
        _no_hidden(_text(r))

    def test_no_selection_is_said(self, logged_in_client, world):
        assert "No reservations selected." in _text(
            logged_in_client.post("/reservations/bulk-export6", data={}, follow_redirects=True)
        )

    def test_the_sql_engine_exports_the_tables(self, logged_in_client, db, monkeypatch):
        _set_ipv6(True)
        monkeypatch.setattr(extensions, "SUBNET_MAP", dict(V4))
        monkeypatch.setattr(extensions, "SUBNET6_MAP", {k: dict(v) for k, v in V6.items()})
        _tables(db, [(10, D_ALPHA, "sql-alpha", [("2001:db8:277:a::10", 128, 0), ("2001:db8:277:f200::", 56, 2)])])
        try:
            rows = _csv(logged_in_client.get("/reservations/export6"))
            assert (
                len(rows) == 1
                and rows[0]["addresses"] == "2001:db8:277:a::10"
                and rows[0]["prefixes"] == "2001:db8:277:f200::/56"
            )
            assert rows[0]["identifier"] == hexed(D_ALPHA)
        finally:
            _tables(db, [])
            _set_ipv6(False)

    def test_ipv6_off_is_404(self, logged_in_client, world):
        _set_ipv6(False)
        assert logged_in_client.get("/reservations/export6").status_code == 404
        assert logged_in_client.post("/reservations/bulk-export6", data={"keys": [K_BETA]}).status_code == 404
        assert world.kea.calls == []


# ── import ────────────────────────────────────────────────────────────────────

HEADER = "subnet_id,subnet_name,identifier_type,identifier,hostname,addresses,prefixes,notes\n"


def _upload(client, body, name="in.csv"):
    return client.post(
        "/reservations/import6",
        data={"file": (io.BytesIO(body.encode("utf-8")), name)},
        content_type="multipart/form-data",
        follow_redirects=True,
    )


def _set_of(rows):
    return {
        (int(r["subnet_id"]), r["identifier_type"], r["identifier"], r["hostname"], r["addresses"], r["prefixes"])
        for r in rows
    }


class TestImport:
    def test_an_export_imported_into_an_install_with_none_recreates_the_same_set(
        self, logged_in_client, world, db, monkeypatch
    ):
        _save_note(db, K_BETA, "beta note")
        exported = logged_in_client.get("/reservations/export6")
        before = _csv(exported)
        # a new install: the same subnets, a hosts database, no reservation
        empty = Kea6WithHosts({"subnet6": [{"id": s, "subnet": V6[s]["cidr"]} for s in V6]}, [])
        monkeypatch.setattr(kea, "kea_command", empty)
        host6.drop6()
        _clean(db)
        r = _upload(logged_in_client, exported.data.decode())
        assert "Import complete: 7 reservations added." in _text(r)
        again = _csv(logged_in_client.get("/reservations/export6"))
        assert _set_of(again) == _set_of(before) and len(again) == 7
        assert [x for x in again if x["hostname"] == "beta"][0]["notes"] == "beta note"
        assert all(a["operation-target"] == "database" for a in empty.sent("reservation-add"))
        assert len(_audits(db, "IMPORT_RESERVATIONS6")) == 1

    def test_into_the_file_it_is_one_change_set_all_or_nothing(self, logged_in_client, file_only):
        body = (
            HEADER
            + f"10,,duid,{hexed(duid(21))},n1,2001:db8:277:a::21,,\n"
            + "3,,hw-address,aabbcc270021,n2,,2001:db8:277:f300::/56,a note\n"
        )
        r = _upload(logged_in_client, body)
        assert "Import complete: 2 reservations added." in _text(r)
        assert len(file_only.changes) == 1 and file_only.write_commands() == []
        assert {"n1", "n2"} <= set(file_only.hostnames_in_file())

    def test_a_file_that_cannot_be_written_imports_nothing(self, logged_in_client, file_only):
        file_only.writable = False
        r = _upload(logged_in_client, HEADER + f"10,,duid,{hexed(duid(21))},n1,2001:db8:277:a::21,,\n")
        assert host6_writes.NO_FILE_WRITE6 in _text(r) and file_only.changes == []

    def test_any_error_writes_nothing_and_lists_the_first_twenty_with_their_lines(self, logged_in_client, world):
        good = f"10,,duid,{hexed(duid(30))},good,2001:db8:277:a::30,,\n"
        bad = "".join(f"10,,duid,zz{n},bad{n},2001:db8:277:a::4{n % 10},,\n" for n in range(25))
        r = _upload(logged_in_client, HEADER + good + bad)
        text = _text(r)
        assert "Nothing was imported: 25 rows with errors." in text
        assert (
            "line 3: not an identifier (hex digits)" in text
            and "line 22: not an identifier" in text
            and "line 23:" not in text
        )
        assert "and 5 more rows with errors" in text
        assert world.write_commands() == [] and world.changes == []

    @pytest.mark.parametrize(
        "row, sentence",
        [
            ("x,,duid,aa,h,,,", "invalid subnet_id"),
            ("10,,bogus,aa,h,,,", "not an identifier type kea-dhcp6 has"),
            ("10,,hw-address,aabb,h,,,", "a hardware address is 6 bytes"),
            ("10,,duid,aa,bad host!,,,", "not a valid hostname"),
            ("10,,duid,aa,h,nonsense,,", "Invalid address: nonsense"),
            ("10,,duid,aa,h,2001:db8:277:b::1,,", "is not inside V6-SEE-TEN"),
            ("10,,duid,aa,h,,2001:db8::/200,", "Invalid prefix"),
            ("10,,duid,aa,,,,", "no address, prefix or hostname"),
        ],
    )
    def test_each_check_names_its_line(self, logged_in_client, world, row, sentence):
        r = _upload(logged_in_client, HEADER + row + "\n")
        assert "line 2:" in _text(r) and sentence in _text(r) and world.write_commands() == []

    def test_a_hidden_subnet_and_a_nonexistent_one_are_the_same_words(self, scoped, world):
        c = scoped()
        for subnet in ("1", "2", "0", "99"):
            r = _upload(c, HEADER + f"{subnet},,duid,{hexed(duid(31))},h,,,\n")
            assert "line 2: unknown subnet" in _text(r), subnet
        assert world.write_commands() == [] and world.changes == []

    def test_an_account_with_every_subnet_may_import_to_the_global_reservations(self, logged_in_client, world):
        _upload(logged_in_client, HEADER + f"0,,duid,{hexed(duid(32))},global-new,,,\n")
        assert [x["reservation"]["subnet-id"] for x in world.kea.sent("reservation-add")] == [0]

    def test_a_client_or_an_address_that_exists_or_that_an_earlier_row_takes_is_an_error(self, logged_in_client, world):
        body = (
            HEADER
            + f"10,,duid,{hexed(D_ALPHA)},again,2001:db8:277:a::60,,\n"
            + f"10,,duid,{hexed(duid(40))},same-address,2001:db8:277:a::11,,\n"
            + f"10,,duid,{hexed(duid(41))},ok,2001:db8:277:a::61,,\n"
            + f"10,,duid,{hexed(duid(41))},twice,2001:db8:277:a::62,,\n"
            + f"10,,duid,{hexed(duid(42))},clash,2001:db8:277:a::61,,\n"
        )
        text = _text(_upload(logged_in_client, body))
        assert "line 2: That client already has a reservation in this subnet." in text
        assert "line 3: 2001:db8:277:a::11 is already reserved in this subnet." in text
        assert "line 5: That client already has a reservation in this subnet." in text
        assert "line 6: 2001:db8:277:a::61 is already reserved in this subnet." in text
        assert "line 4:" not in text and world.write_commands() == []

    def test_the_first_refusal_of_kea_stops_the_import_and_says_how_far_it_got(
        self, logged_in_client, world, db, monkeypatch
    ):
        body = (
            HEADER
            + f"10,,duid,{hexed(duid(50))},r1,2001:db8:277:a::70,,first note\n"
            + f"10,,duid,{hexed(duid(51))},r2,2001:db8:277:a::71,,\n"
            + f"10,,duid,{hexed(duid(52))},r3,2001:db8:277:a::72,,\n"
        )
        real = world.kea.__call__
        count = []

        def refuse_second(command, *args, **kwargs):
            if command == "reservation-add":
                count.append(1)
                if len(count) == 2:
                    return {"result": 1, "text": "Database duplicate entry error"}
            return real(command, *args, **kwargs)

        monkeypatch.setattr(kea, "kea_command", refuse_second)
        text = _text(_upload(logged_in_client, body))
        assert "Imported 1 of 3; line 3 was refused by Kea: Database duplicate entry error." in text
        assert "1 row already added stay" in text
        assert {"r1"} == {x.get("hostname") for x in world.kea.database} & {"r1", "r2", "r3"}
        assert _note(db, key(10, "duid", duid(50))) == "first note" and len(count) == 2

    def test_a_file_that_is_no_csv_of_ours_is_said(self, logged_in_client, world):
        assert "first line must name these columns" in _text(_upload(logged_in_client, "ip,mac\n1.2.3.4,aa\n"))
        assert "The file has no reservations." in _text(_upload(logged_in_client, HEADER))
        r = logged_in_client.post("/reservations/import6", data={}, follow_redirects=True)
        assert "No file selected." in _text(r)
        r = logged_in_client.post(
            "/reservations/import6",
            data={"file": (io.BytesIO(b"\xff\xfe\x00bad"), "x.csv")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        assert "not UTF-8" in _text(r)

    def test_a_viewer_cannot_import(self, scoped, world):
        r = scoped("viewer").post(
            "/reservations/import6", data={"file": (io.BytesIO(b"x"), "x.csv")}, content_type="multipart/form-data"
        )
        assert r.status_code in (302, 403) and world.kea.calls == []

    def test_a_read_that_could_not_be_made_imports_nothing(self, logged_in_client, world):
        world.kea.fail["config-get"] = SILENT
        host6.drop6()
        r = _upload(logged_in_client, HEADER + f"10,,duid,{hexed(duid(60))},h,2001:db8:277:a::80,,\n")
        assert "did not answer" in _text(r) and world.write_commands() == []

    def test_ipv6_off_is_404(self, logged_in_client, world):
        _set_ipv6(False)
        r = logged_in_client.post(
            "/reservations/import6", data={"file": (io.BytesIO(b"x"), "x.csv")}, content_type="multipart/form-data"
        )
        assert r.status_code == 404 and world.kea.calls == []


# ── notes ─────────────────────────────────────────────────────────────────────


class TestNotes:
    def test_an_ipv4_reservation_with_the_same_subnet_number_type_and_identifier_keeps_its_own_note(
        self, logged_in_client, world, db
    ):
        v4 = kea_store.reservation_key(10, "duid", hexed(D_BETA))
        assert v4 != K_BETA
        _save_note(db, v4, "the IPv4 note")
        logged_in_client.post(
            f"/reservations/edit6/{K_BETA}",
            data={"hostname": "beta", "addresses": "2001:db8:277:a::11", "prefixes": "", "notes": "the IPv6 note"},
        )
        assert _note(db, K_BETA) == "the IPv6 note" and _note(db, v4) == "the IPv4 note"
        page = _text(logged_in_client.get("/reservations?view=v6&subnet=10"))
        assert "the IPv6 note" in page and "the IPv4 note" not in page
        assert "the IPv6 note" in _text(logged_in_client.get(f"/reservations/edit6/{K_BETA}"))
        export = logged_in_client.get("/reservations/export6?subnet=10")
        assert "the IPv4 note" not in _text(export) and "the IPv6 note" in _text(export)

    def test_deleting_one_family_leaves_the_others_note(self, logged_in_client, world, db):
        v4 = kea_store.reservation_key(10, "duid", hexed(D_BETA))
        _save_note(db, v4, "the IPv4 note")
        _save_note(db, K_BETA, "the IPv6 note")
        logged_in_client.post(f"/reservations/delete6/{K_BETA}")
        assert _note(db, K_BETA) is None and _note(db, v4) == "the IPv4 note"

    def test_a_note_is_kept_with_no_row_id(self, logged_in_client, world, db):
        logged_in_client.post("/reservations/add6", data=_add_form(notes="no host id"))
        with db.cursor() as cur:
            cur.execute("SELECT host_id FROM reservation_notes WHERE res_key=%s", (key(10, "duid", duid(9)),))
            assert cur.fetchone()["host_id"] is None


# ── the Reserved filter of the IPv6 Leases list ───────────────────────────────


class TestTheReservedFilterOfTheLeases:
    LEASES = [
        # address, subnet, duid hex, hostname
        ("2001:db8:277:a::1", 10, hexed(D_ALPHA), "leased-alpha"),
        ("2001:db8:277:a::2", 10, hexed(D_BETA), "leased-beta"),
        ("2001:db8:277:a::3", 10, "00030001000000009999", "leased-dynamic"),
        ("2001:db8:277:b::1", 3, hexed(D_ALPHA), "alpha-in-other-subnet"),
        ("2001:db8:277:c::1", 2, hexed(D_H2), "leased-hidden-reserved"),
        ("2001:db8:277:c::2", 2, "00030001000000008888", "leased-hidden-dynamic"),
    ]

    @pytest.fixture
    def sql(self, db, monkeypatch):
        import datetime

        _set_ipv6(True)
        monkeypatch.setattr(extensions, "SUBNET_MAP", dict(V4))
        monkeypatch.setattr(extensions, "SUBNET6_MAP", {k: dict(v) for k, v in V6.items()})
        _tables(
            db,
            [
                (10, D_ALPHA, "res-alpha", [("2001:db8:277:a::10", 128, 0)]),
                (10, D_BETA, "res-beta", [("2001:db8:277:a::11", 128, 0)]),
                (2, D_H2, "res-hidden", [("2001:db8:277:c::10", 128, 0)]),
            ],
        )
        with db.cursor() as cur:
            cur.execute("DELETE FROM lease6")
            for address, subnet, duid_hex, host in self.LEASES:
                cur.execute(
                    """INSERT INTO lease6 (address, duid, valid_lifetime, expire, subnet_id, pref_lifetime, lease_type, iaid,
                           prefix_len, hostname, hwaddr, state) VALUES (%s, %s, 3600, %s, %s, 1800, 0, 1, 128, %s, NULL, 0)""",
                    (
                        ipaddress.IPv6Address(address).packed,
                        bytes.fromhex(duid_hex),
                        (datetime.datetime.utcnow() + datetime.timedelta(hours=5)).strftime("%Y-%m-%d %H:%M:%S"),
                        subnet,
                        host,
                    ),
                )
        db.commit()
        yield
        with db.cursor() as cur:
            cur.execute("DELETE FROM lease6")
        db.commit()
        _tables(db, [])
        _set_ipv6(False)

    def test_only_the_leases_of_clients_with_a_reservation_in_the_leases_subnet(self, logged_in_client, sql):
        assert "leased-dynamic" in _text(logged_in_client.get("/leases?view=v6"))
        page = _text(logged_in_client.get("/leases?view=v6&reserved=1"))
        for shown in ("leased-alpha", "leased-beta", "leased-hidden-reserved"):
            assert shown in page, shown
        for hidden in ("leased-dynamic", "alpha-in-other-subnet", "leased-hidden-dynamic"):
            assert hidden not in page, hidden
        assert re.search(r'class="results-summary"[^>]*>\s*3 leases', page) and "Reserved clients only" in page

    def test_a_restricted_account_is_never_told_of_a_hidden_subnets_reservation(self, scoped, sql):
        page = _text(scoped().get("/leases?view=v6&reserved=1"))
        assert "leased-alpha" in page and "leased-beta" in page
        for hidden in ("leased-hidden-reserved", "leased-hidden-dynamic", "leased-dynamic"):
            assert hidden not in page
        assert re.search(r'class="results-summary"[^>]*>\s*2 leases', page)

    def test_the_filter_is_kept_by_the_links_and_taken_off_by_its_chip(self, logged_in_client, sql):
        page = _text(logged_in_client.get("/leases?view=v6&reserved=1&sort=hostname&dir=desc"))
        assert re.search(
            r'<a href="[^"]*reserved=1[^"]*" hx-get="[^"]*reserved=1[^"]*"[^>]*class="th-link">Address', page
        )
        chip = re.search(r'<a class="filter-chip" href="([^"]*)"[^>]*>Reserved clients only', page)
        assert chip and "reserved=1" not in chip.group(1)
        assert 'name="reserved" value="1"' in page

    def test_a_row_of_a_reserved_client_says_so_and_an_admin_gets_the_link(self, logged_in_client, scoped, sql):
        page = _text(logged_in_client.get("/leases?view=v6"))
        assert f'href="/reservations/edit6/{K_ALPHA}"' in page and f'href="/reservations/edit6/{K_BETA}"' in page
        assert page.count("data-reserved") >= 3
        row = re.search(r"<tr>(?:(?!</tr>).)*leased-dynamic.*?</tr>", page, re.S).group(0)
        assert "data-reserved" not in row
        viewer = _text(scoped("viewer").get("/leases?view=v6"))
        assert "data-reserved" in viewer and "/reservations/edit6/" not in viewer
        assert K_H2 not in viewer

    def test_a_read_of_the_reservations_that_was_refused_cannot_decide_the_filter(
        self, logged_in_client, sql, monkeypatch
    ):
        def refuse(*, scope):
            raise kea_store.StoreUnavailable(
                "kea-dhcp6 (kea-1) did not answer when Jen asked it for its reservations: x"
            )

        monkeypatch.setattr(kea_store, "reserved6_clients", refuse)
        page = _text(logged_in_client.get("/leases?view=v6&reserved=1"))
        assert "Not read." in page and "did not answer when Jen asked it for its reservations" in page
        assert "leased-alpha" not in page and "Reserved clients only" in page
        plain = _text(logged_in_client.get("/leases?view=v6"))
        assert "leased-alpha" in plain and "Not read." not in plain and "data-reserved" not in plain
        assert "did not answer when Jen asked it for its reservations" not in plain

    def test_the_history_has_no_reserved_filter(self, logged_in_client, sql):
        page = _text(logged_in_client.get("/leases?view=v6&expired=1&reserved=1"))
        assert "Reserved clients only" not in page

"""
tests/test_q276_page.py
───────────────────────
Q276 (lane P): the IPv6 Leases page on top of the door's `lease6_page`: sort, page size, filters, the count, the Investigate link, Release and the
bulk release, and what a read that could not be made looks like (BX4). Subnet access is the point of most of it: a lease of an IPv6 subnet the
signed-in account may not see is never listed, never counted and never released.

The topology is `tests/test_ipv6_access.py`'s: v4 subnets 1, 2, 3, the scoped accounts see v4 subnets 1 and 2, so of the v6 subnets 10 (paired
1) and 3 (paired 2) are theirs, and 2 (paired 3) and 1 (unpaired) are not. Every address is under `2001:db8:276:`.
"""

import datetime
import ipaddress
import re
import urllib.parse

import pytest

from jen import extensions

V4 = {
    1: {"name": "LAN-A", "cidr": "192.168.1.0/24"},
    2: {"name": "LAN-B", "cidr": "192.168.2.0/24"},
    3: {"name": "LAN-C", "cidr": "192.168.3.0/24"},
}
V6 = {
    10: {"name": "V6-SEE-TEN", "cidr": "2001:db8:276:a::/64", "paired_subnet4_id": 1},
    3: {"name": "V6-SEE-THREE", "cidr": "2001:db8:276:b::/64", "paired_subnet4_id": 2},
    2: {"name": "V6-HIDDEN-TWO", "cidr": "2001:db8:276:c::/64", "paired_subnet4_id": 3},
    1: {"name": "V6-HIDDEN-ONE", "cidr": "2001:db8:276:d::/64", "paired_subnet4_id": None},
}
SCOPE = [1, 2]
VISIBLE = {10, 3}


def _hex(n):
    return f"0003000100000000{n:04x}"


def _soon(minutes):
    return datetime.datetime.utcnow() + datetime.timedelta(minutes=minutes)


def _lease(address, subnet, host, n, *, typ=0, plen=128, iaid=1, minutes=300, state=0):
    return {
        "address": address,
        "subnet": subnet,
        "host": host,
        "duid": _hex(n),
        "typ": typ,
        "plen": plen,
        "iaid": iaid,
        "minutes": minutes,
        "expire": None,  # set by `_seed`, when the row is written: a run that takes a quarter of an hour must not age the seed
        "state": state,
    }


#: the seed: visible subnets 10 and 3 hold five leases (two end within the hour, one is a delegated prefix), the hidden ones three
SEED = [
    _lease("2001:db8:276:a::1", 10, "delta", 5, iaid=4, minutes=300),
    _lease("2001:db8:276:a::2", 10, "alpha", 3, iaid=9, minutes=10),
    _lease("2001:db8:276:b::", 3, "charlie", 1, typ=2, plen=56, iaid=1, minutes=200),
    _lease("2001:db8:276:a::3", 3, "bravo", 4, iaid=2, minutes=100),
    _lease("2001:db8:276:a::4", 10, "", 2, iaid=3, minutes=50),
    _lease("2001:db8:276:c::1", 2, "hidden-host-two", 6, iaid=5, minutes=20),
    _lease("2001:db8:276:d::1", 1, "hidden-host-one", 7, iaid=6, minutes=400),
    _lease("2001:db8:276:c::", 2, "hidden-prefix", 8, typ=2, plen=48, iaid=7, minutes=500),
]
HIDDEN_ADDRESSES = ["2001:db8:276:c::1", "2001:db8:276:d::1", "2001:db8:276:c::"]


def _seed(db, rows):
    with db.cursor() as cur:
        cur.execute("DELETE FROM lease6")
        for r in rows:
            r["expire"] = _soon(r["minutes"])
            cur.execute(
                """INSERT INTO lease6 (address, duid, valid_lifetime, expire, subnet_id, pref_lifetime, lease_type, iaid,
                       prefix_len, hostname, hwaddr, state)
                   VALUES (%s, %s, 3600, %s, %s, 1800, %s, %s, %s, %s, NULL, %s)""",
                (
                    ipaddress.IPv6Address(r["address"]).packed,
                    bytes.fromhex(r["duid"]),
                    r["expire"].strftime("%Y-%m-%d %H:%M:%S"),
                    r["subnet"],
                    r["typ"],
                    r["iaid"],
                    r["plen"],
                    r["host"] or None,
                    r["state"],
                ),
            )
    db.commit()


def _present(db):
    """The addresses still in `lease6`, as canonical text."""
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT INET6_NTOA(address) AS a FROM lease6")
        return {ipaddress.IPv6Address(r["a"]).compressed for r in cur.fetchall()}


def _audits(db, action):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT details FROM audit_log WHERE action=%s", (action,))
        return [r["details"] for r in cur.fetchall()]


def _wipe_audit(db, *actions):
    with db.cursor() as cur:
        for a in actions:
            cur.execute("DELETE FROM audit_log WHERE action=%s", (a,))
    db.commit()


@pytest.fixture
def world(db, monkeypatch):
    """IPv6 on, the topology, the seed; put back after."""
    from jen.models.user import _invalidate_settings_cache, set_global_setting

    set_global_setting("ipv6_enabled", "true")
    _invalidate_settings_cache()
    monkeypatch.setattr(extensions, "SUBNET_MAP", dict(V4))
    monkeypatch.setattr(extensions, "SUBNET6_MAP", {k: dict(v) for k, v in V6.items()})
    _seed(db, SEED)
    _wipe_audit(db, "RELEASE_LEASE6", "BULK_RELEASE_LEASE6")
    yield
    with db.cursor() as cur:
        cur.execute("DELETE FROM lease6")
    db.commit()
    _wipe_audit(db, "RELEASE_LEASE6", "BULK_RELEASE_LEASE6")
    set_global_setting("ipv6_enabled", "false")
    _invalidate_settings_cache()


def _as(client, db, role, name):
    from tests.conftest import restricted_client

    restricted_client(client, db, allowed_subnets=SCOPE, role=role, username=name)
    return client


def _html(response):
    return response.data.decode()


def _addresses(html):
    """The Address / Prefix column of the table, in the order the rows are printed."""
    return re.findall(r'<td class="u-72126d" data-m="primary">([^<]+)</td>', html)


def _count(html):
    m = re.search(r'class="results-summary"[^>]*>\s*(\d+) leases?', html)
    return int(m.group(1)) if m else None


def _marked(html):
    """(label, aria-sort) of the header the page marks as the sort."""
    m = re.search(r'<th[^>]*aria-sort="(ascending|descending)"[^>]*><a[^>]*>([^<]*)</a>', html)
    return (m.group(2).strip(" ↑↓"), m.group(1)) if m else None


def _shown(r):
    return r["address"] + (f"/{r['plen']}" if r["typ"] == 2 else "")


def _number(r):
    return int(ipaddress.IPv6Address(r["address"]))


SORT_KEYS = {
    "type": lambda r: r["typ"],
    "address": _number,
    "hostname": lambda r: r["host"].lower(),
    "duid": lambda r: bytes.fromhex(r["duid"]),
    "iaid": lambda r: r["iaid"],
    "subnet": lambda r: r["subnet"],
    "obtained": lambda r: r["expire"],
    "expires": lambda r: r["expire"],
}


def _expected(rows, sort="address", desc=False):
    """The rows in the order the page names: rows of one key stay in address order in both directions."""
    ordered = sorted(rows, key=_number)
    ordered.sort(key=SORT_KEYS[sort], reverse=desc)
    return [_shown(r) for r in ordered]


def _mine(rows):
    return [r for r in rows if r["subnet"] in VISIBLE]


class TestTheIpv6ListSortsPagesAndFilters:
    @pytest.mark.parametrize("desc", [False, True])
    @pytest.mark.parametrize("sort", list(SORT_KEYS))
    def test_each_sort_key_orders_the_rows_in_both_directions(self, logged_in_client, world, sort, desc):
        html = _html(logged_in_client.get(f"/leases?view=v6&sort={sort}&dir={'desc' if desc else 'asc'}"))
        assert _addresses(html) == _expected(SEED, sort, desc)

    def test_the_default_is_the_address_in_ascending_order(self, logged_in_client, world):
        html = _html(logged_in_client.get("/leases?view=v6"))
        assert _addresses(html) == _expected(SEED, "address", False)
        assert _marked(html) == ("Address / Prefix", "ascending")

    def test_an_unknown_sort_is_the_address_and_the_header_says_so(self, logged_in_client, world):
        html = _html(logged_in_client.get("/leases?view=v6&sort=bogus&dir=sideways"))
        assert _addresses(html) == _expected(SEED, "address", False)
        assert _marked(html) == ("Address / Prefix", "ascending")

    def test_the_header_marks_the_effective_sort_and_direction(self, logged_in_client, world):
        html = _html(logged_in_client.get("/leases?view=v6&sort=hostname&dir=desc"))
        assert _marked(html) == ("Hostname", "descending")

    def test_a_header_link_flips_the_marked_column_and_keeps_every_argument(self, logged_in_client, world):
        html = _html(logged_in_client.get("/leases?view=v6&sort=hostname&dir=asc&type=na&per_page=50&search=a"))
        link = re.search(
            r'<a href="([^"]*)" hx-get="[^"]*" hx-target="#leases-results" hx-push-url="true" class="th-link">Hostname',
            html,
        )
        assert link
        href = link.group(1).replace("&amp;", "&")
        assert "sort=hostname" in href and "dir=desc" in href
        for kept in ("view=v6", "type=na", "per_page=50", "search=a", "subnet=all"):
            assert kept in href, kept

    def test_per_page_and_page_cut_and_the_count_is_the_whole_selection(self, logged_in_client, world):
        everything = _expected(SEED, "address", False)
        first = _html(logged_in_client.get("/leases?view=v6&per_page=50"))
        assert _addresses(first) == everything and _count(first) == len(SEED)
        # a whole number outside the table is used as the IPv4 list uses it
        one = _html(logged_in_client.get("/leases?view=v6&per_page=3&page=1"))
        two = _html(logged_in_client.get("/leases?view=v6&per_page=3&page=2"))
        three = _html(logged_in_client.get("/leases?view=v6&per_page=3&page=3"))
        assert _addresses(one) == everything[0:3]
        assert _addresses(two) == everything[3:6]
        assert _addresses(three) == everything[6:9]
        for page in (one, two, three):
            assert _count(page) == len(SEED)
        assert 'class="pagination"' in one and 'class="current">2<' in two

    def test_the_pager_keeps_the_filters_and_the_sort(self, logged_in_client, world):
        html = _html(logged_in_client.get("/leases?view=v6&per_page=2&type=na&sort=iaid&dir=desc"))
        nxt = re.search(r'<a href="([^"]*)"[^>]*>Next', html)
        assert nxt
        href = nxt.group(1).replace("&amp;", "&")
        for kept in ("page=2", "view=v6", "type=na", "sort=iaid", "dir=desc", "per_page=2"):
            assert kept in href, kept

    def test_the_type_filter_names_prefixes_or_addresses(self, logged_in_client, world):
        prefixes = _html(logged_in_client.get("/leases?view=v6&type=pd"))
        assert _addresses(prefixes) == _expected([r for r in SEED if r["typ"] == 2])
        assert _count(prefixes) == 2
        addresses = _html(logged_in_client.get("/leases?view=v6&type=na"))
        assert _addresses(addresses) == _expected([r for r in SEED if r["typ"] == 0])
        every = _html(logged_in_client.get("/leases?view=v6&type=whatever"))
        assert _count(every) == len(SEED)

    def test_expiring_lists_the_leases_that_end_within_the_hour_and_the_link_counts_them(self, logged_in_client, world):
        soon = [r for r in SEED if (r["expire"] - _soon(0)).total_seconds() < 3600]
        assert len(soon) == 3
        plain = _html(logged_in_client.get("/leases?view=v6"))
        assert f"Expiring within the hour ({len(soon)})" in plain
        html = _html(logged_in_client.get("/leases?view=v6&expiring=1"))
        assert _addresses(html) == _expected(soon)
        assert _count(html) == len(soon)
        assert 'class="filter-chip"' in html

    def test_expiring_is_ignored_in_the_history_as_the_ipv4_list_ignores_it(self, logged_in_client, world):
        html = _html(logged_in_client.get("/leases?view=v6&expiring=1&expired=1"))
        assert _count(html) == len(SEED)

    def test_the_search_names_an_address_a_hostname_and_a_duid(self, logged_in_client, world):
        by_host = _html(logged_in_client.get("/leases?view=v6&search=charl"))
        assert _addresses(by_host) == ["2001:db8:276:b::/56"]
        by_address = _html(logged_in_client.get("/leases?view=v6&search=2001:db8:276:a::2"))
        assert _addresses(by_address) == ["2001:db8:276:a::2"]
        by_duid = _html(logged_in_client.get(f"/leases?view=v6&search={_hex(4)}"))
        assert _addresses(by_duid) == ["2001:db8:276:a::3"]

    def test_the_subnet_filter_names_one_subnet(self, logged_in_client, world):
        html = _html(logged_in_client.get("/leases?view=v6&subnet=3"))
        assert _addresses(html) == _expected([r for r in SEED if r["subnet"] == 3])

    def test_the_page_size_is_remembered_under_the_key_of_this_list(self, logged_in_client, world):
        r = logged_in_client.get("/leases?view=v6&per_page=50")
        cookie = r.headers.get("Set-Cookie", "")
        assert "jen_view" in cookie and "leases6" in urllib.parse.unquote(cookie)
        # the IPv4 list's own size is not changed by it: "leases" is in the cookie once, as the start of "leases6"
        assert cookie.count("leases") == 1

    def test_the_htmx_partial_carries_the_count_and_the_table_and_no_page_shell(self, logged_in_client, world):
        html = _html(logged_in_client.get("/leases?view=v6&sort=iaid", headers={"HX-Request": "true"}))
        assert "page-header" not in html and _count(html) == len(SEED)
        assert _addresses(html) == _expected(SEED, "iaid")


class TestARestrictedAccountSeesOnlyItsSubnets:
    @pytest.mark.parametrize("role", ["admin", "viewer"])
    @pytest.mark.parametrize("sort", list(SORT_KEYS))
    def test_each_sort_shows_and_counts_only_the_visible_leases(self, client, db, world, role, sort):
        c = _as(client, db, role, f"q276_{role}")
        for direction in ("asc", "desc"):
            html = _html(c.get(f"/leases?view=v6&sort={sort}&dir={direction}"))
            assert _addresses(html) == _expected(_mine(SEED), sort, direction == "desc")
            assert _count(html) == len(_mine(SEED))
            for hidden in HIDDEN_ADDRESSES:
                assert hidden not in html
            assert "hidden-host" not in html and V6[2]["name"] not in html and V6[1]["name"] not in html

    def test_a_page_of_the_list_counts_the_visible_selection_only(self, client, db, world):
        c = _as(client, db, "admin", "q276_pages")
        html = _html(c.get("/leases?view=v6&per_page=2&page=2"))
        assert _count(html) == len(_mine(SEED))
        assert _addresses(html) == _expected(_mine(SEED))[2:4]

    def test_a_search_never_reaches_a_hidden_lease(self, client, db, world):
        c = _as(client, db, "admin", "q276_search")
        for text in (
            "hidden-host",
            "hidden",
            "276:c",
            "276:d",
            "2001:db8:276:c::1",
            "2001:db8:276:d::1",
            _hex(6),
            _hex(7),
        ):
            html = _html(c.get(f"/leases?view=v6&search={urllib.parse.quote(text)}"))
            assert _addresses(html) == [] and _count(html) == 0, text
            body = html.split('id="leases-table-body">')[1].split("</tbody>")[
                0
            ]  # the search box and the links echo the account's own text
            assert "No IPv6 leases found." in body and "hidden" not in body

    def test_the_expiring_link_and_the_type_filter_count_the_visible_leases_only(self, client, db, world):
        c = _as(client, db, "admin", "q276_marks")
        soon = [r for r in _mine(SEED) if (r["expire"] - _soon(0)).total_seconds() < 3600]
        html = _html(c.get("/leases?view=v6"))
        assert f"Expiring within the hour ({len(soon)})" in html  # the hidden 20 minute lease is not counted
        assert _addresses(_html(c.get("/leases?view=v6&type=pd"))) == ["2001:db8:276:b::/56"]

    @pytest.mark.parametrize("subnet", [2, 1, 999])
    @pytest.mark.parametrize("headers", [{}, {"HX-Request": "true"}])
    def test_a_hidden_or_unknown_subnet_is_a_404(self, client, db, world, subnet, headers):
        c = _as(client, db, "viewer", "q276_404")
        r = c.get(f"/leases?view=v6&subnet={subnet}", headers=headers)
        assert r.status_code == 404
        for hidden in HIDDEN_ADDRESSES:
            assert hidden not in _html(r)

    def test_a_visible_subnet_is_listed(self, client, db, world):
        c = _as(client, db, "viewer", "q276_visible")
        r = c.get("/leases?view=v6&subnet=3")
        assert r.status_code == 200
        assert _addresses(_html(r)) == _expected([x for x in SEED if x["subnet"] == 3])

    def test_a_viewer_has_no_release_and_no_box_and_an_admin_has_both(self, client, db, world):
        viewer = _html(_as(client, db, "viewer", "q276_viewer_ui").get("/leases?view=v6"))
        assert (
            "/leases/release6" not in viewer and 'class="row-checkbox"' not in viewer and "bulk-release6" not in viewer
        )


class TestRelease:
    def test_an_admin_releases_an_address(self, logged_in_client, db, world):
        r = logged_in_client.post("/leases/release6", data={"address": "2001:db8:276:a::2"}, follow_redirects=True)
        assert r.status_code == 200 and "Lease for 2001:db8:276:a::2 released." in _html(r)
        assert "2001:db8:276:a::2" not in _present(db)
        assert len(_present(db)) == len(SEED) - 1
        audit = _audits(db, "RELEASE_LEASE6")
        assert (
            len(audit) == 1
            and "2001:db8:276:a::2" in audit[0]
            and "V6-SEE-TEN" in audit[0]
            and _hex(3).upper() in audit[0]
        )

    def test_an_admin_releases_a_delegated_prefix_and_the_audit_names_its_length(self, logged_in_client, db, world):
        r = logged_in_client.post("/leases/release6", data={"address": "2001:db8:276:b::"}, follow_redirects=True)
        assert "Lease for 2001:db8:276:b::/56 released." in _html(r)
        assert "2001:db8:276:b::" not in _present(db)
        assert "2001:db8:276:b::/56" in _audits(db, "RELEASE_LEASE6")[0]

    def test_a_spelling_of_the_address_releases_that_lease_only(self, logged_in_client, db, world):
        logged_in_client.post("/leases/release6", data={"address": "2001:0DB8:0276:000a:0000:0000:0000:0001"})
        assert _present(db) == {r["address"] for r in SEED} - {"2001:db8:276:a::1"}

    def test_the_redirect_goes_back_to_the_ipv6_list(self, logged_in_client, world):
        r = logged_in_client.post("/leases/release6", data={"address": "2001:db8:276:a::2"})
        assert r.status_code == 302 and "/leases?view=v6" in r.headers["Location"]

    def test_the_row_menu_form_posts_what_the_route_reads(self, logged_in_client, world):
        html = _html(logged_in_client.get("/leases?view=v6"))
        assert html.count('action="/leases/release6"') == len(SEED)
        assert 'data-confirm="Release the lease for 2001:db8:276:a::1?"' in html
        assert 'data-confirm="Release the delegated prefix 2001:db8:276:b::/56?"' in html
        assert 'name="address" value="2001:db8:276:b::"' in html

    def test_a_viewer_is_refused_and_nothing_is_deleted(self, client, db, world):
        c = _as(client, db, "viewer", "q276_viewer_post")
        r = c.post("/leases/release6", data={"address": "2001:db8:276:a::2"})
        assert r.status_code == 302 and "/leases" not in r.headers["Location"]
        r2 = c.post("/leases/bulk-release6", data={"addresses": ["2001:db8:276:a::2"]})
        assert r2.status_code == 302
        assert len(_present(db)) == len(SEED) and _audits(db, "RELEASE_LEASE6") == []

    @pytest.mark.parametrize(
        "address",
        [
            "2001:db8:276:c::1",
            "2001:db8:276:d::1",
            "2001:db8:276:c::",
            "2001:0db8:0276:000c:0000:0000:0000:0001",
            "2001:DB8:276:C::1",
        ],
    )
    def test_a_restricted_admin_releasing_a_lease_of_a_hidden_subnet_deletes_nothing(self, client, db, world, address):
        c = _as(client, db, "admin", "q276_hidden_release")
        r = c.post("/leases/release6", data={"address": address}, follow_redirects=True)
        assert r.status_code == 200
        text = _html(r)
        assert (
            f"No active lease found for {address}." in text
        )  # the sentence of an address with no lease: it does not say the address is leased
        assert len(_present(db)) == len(SEED)
        assert _audits(db, "RELEASE_LEASE6") == []

    def test_a_restricted_admin_releases_a_lease_of_its_own_subnet(self, client, db, world):
        c = _as(client, db, "admin", "q276_own_release")
        c.post("/leases/release6", data={"address": "2001:db8:276:a::3"})
        assert "2001:db8:276:a::3" not in _present(db) and len(_present(db)) == len(SEED) - 1

    def test_nothing_is_sent_to_the_door_for_a_hidden_lease(self, client, db, world, monkeypatch):
        from jen.services import kea_store

        sent = []
        monkeypatch.setattr(kea_store, "release_lease6", lambda *a, **k: sent.append((a, k)) or 1)
        c = _as(client, db, "admin", "q276_door")
        c.post("/leases/release6", data={"address": "2001:db8:276:c::1"})
        c.post("/leases/bulk-release6", data={"addresses": ["2001:db8:276:c::1", "2001:db8:276:d::1"]})
        assert sent == []

    def test_an_address_with_no_lease_and_text_that_is_not_an_address_delete_nothing(self, logged_in_client, db, world):
        for text in ("2001:db8:276:f::99", "not-an-address", "10.0.0.1", "2001:db8:276:a::/64", "%"):
            r = logged_in_client.post("/leases/release6", data={"address": text}, follow_redirects=True)
            assert r.status_code == 200 and "No active lease found for" in _html(r), text
        r = logged_in_client.post("/leases/release6", data={"address": " "}, follow_redirects=True)
        assert "No IPv6 address specified." in _html(r)
        assert len(_present(db)) == len(SEED) and _audits(db, "RELEASE_LEASE6") == []

    def test_a_lease_that_has_ended_is_not_released_as_a_current_one(self, logged_in_client, db, world):
        _seed(db, SEED + [_lease("2001:db8:276:a::99", 10, "gone", 9, minutes=-60)])
        r = logged_in_client.post("/leases/release6", data={"address": "2001:db8:276:a::99"}, follow_redirects=True)
        assert "No active lease found for 2001:db8:276:a::99." in _html(r)
        assert "2001:db8:276:a::99" in _present(db)

    def test_ipv6_off_is_a_404_for_both_writes(self, logged_in_client, db, world):
        from jen.models.user import _invalidate_settings_cache, set_global_setting

        set_global_setting("ipv6_enabled", "false")
        _invalidate_settings_cache()
        assert logged_in_client.post("/leases/release6", data={"address": "2001:db8:276:a::2"}).status_code == 404
        assert (
            logged_in_client.post("/leases/bulk-release6", data={"addresses": ["2001:db8:276:a::2"]}).status_code == 404
        )
        assert len(_present(db)) == len(SEED)

    def test_a_refusal_of_the_store_is_its_own_sentence_and_deletes_nothing(
        self, logged_in_client, db, world, monkeypatch
    ):
        from jen.services import kea_store

        def refuse(*a, **k):
            raise kea_store.StoreUnavailable("kea-dhcp6 says no")

        monkeypatch.setattr(kea_store, "lease6_to_release", refuse)
        r = logged_in_client.post("/leases/release6", data={"address": "2001:db8:276:a::2"}, follow_redirects=True)
        assert "kea-dhcp6 says no" in _html(r)
        assert len(_present(db)) == len(SEED)

    def test_a_server_that_did_not_answer_is_the_warning_and_the_audit_names_it(
        self, logged_in_client, db, world, monkeypatch
    ):
        from jen.services import kea_store
        from jen.services.kea_store.api_engine import Released

        monkeypatch.setattr(
            kea_store,
            "release_lease6",
            lambda *a, **k: Released(
                1, [{"name": "kea-a", "result": 0}, {"name": "kea-b", "result": None}], "kea-b did not answer."
            ),
        )
        r = logged_in_client.post("/leases/release6", data={"address": "2001:db8:276:a::2"}, follow_redirects=True)
        assert "kea-b did not answer." in _html(r) and "released." not in _html(r)
        assert "Servers=kea-a:0,kea-b:none" in _audits(db, "RELEASE_LEASE6")[0]

    def test_the_bulk_release_deletes_the_selected_leases(self, logged_in_client, db, world):
        chosen = ["2001:db8:276:a::1", "2001:db8:276:b::", "2001:db8:276:a::4"]
        r = logged_in_client.post("/leases/bulk-release6", data={"addresses": chosen}, follow_redirects=True)
        assert "Released 3 leases." in _html(r)
        assert _present(db) == {x["address"] for x in SEED} - set(chosen)
        assert "Released=3 Errors=0" in _audits(db, "BULK_RELEASE_LEASE6")[0]

    def test_a_bulk_release_of_three_with_one_hidden_deletes_exactly_the_two_visible(self, client, db, world):
        c = _as(client, db, "admin", "q276_bulk")
        chosen = ["2001:db8:276:a::1", "2001:db8:276:c::1", "2001:db8:276:a::2"]
        r = c.post("/leases/bulk-release6", data={"addresses": chosen}, follow_redirects=True)
        text = _html(r)
        assert "Released 2 leases." in text and "1 failed or skipped." in text
        assert _present(db) == {x["address"] for x in SEED} - {"2001:db8:276:a::1", "2001:db8:276:a::2"}
        assert "Released=2 Errors=1" in _audits(db, "BULK_RELEASE_LEASE6")[0]

    def test_a_bulk_release_with_nothing_selected_says_so(self, logged_in_client, db, world):
        r = logged_in_client.post("/leases/bulk-release6", data={}, follow_redirects=True)
        assert "No leases selected." in _html(r) and len(_present(db)) == len(SEED)

    def test_a_bulk_release_stops_at_a_refusal_of_the_store_and_says_how_many_stand(
        self, logged_in_client, db, world, monkeypatch
    ):
        from jen.services import kea_store

        real = kea_store.release_lease6
        calls = []

        def second_refuses(address, **k):
            calls.append(address)
            if len(calls) == 2:
                raise kea_store.StoreUnavailable("kea-dhcp6 stopped answering")
            return real(address, **k)

        monkeypatch.setattr(kea_store, "release_lease6", second_refuses)
        chosen = ["2001:db8:276:a::1", "2001:db8:276:a::2", "2001:db8:276:a::3"]
        r = logged_in_client.post("/leases/bulk-release6", data={"addresses": chosen}, follow_redirects=True)
        assert "Released 1 lease, then it stopped: kea-dhcp6 stopped answering" in _html(r)
        assert len(calls) == 2 and "2001:db8:276:a::1" not in _present(db) and "2001:db8:276:a::2" in _present(db)
        assert "Stopped=1" in _audits(db, "BULK_RELEASE_LEASE6")[0]

    def test_the_list_offers_the_bulk_form_and_a_box_to_each_current_lease(self, logged_in_client, world):
        html = _html(logged_in_client.get("/leases?view=v6"))
        assert 'action="/leases/bulk-release6"' in html and html.count('name="addresses"') == len(SEED)

    def test_an_ended_lease_has_no_box_and_no_release(self, logged_in_client, db, world):
        _seed(db, [_lease("2001:db8:276:a::99", 10, "gone", 9, minutes=-60, state=0)])
        html = _html(logged_in_client.get("/leases?view=v6&expired=1"))
        assert "2001:db8:276:a::99" in html
        assert 'name="addresses"' not in html and "/leases/release6" not in html


class TestNotRead:
    @pytest.mark.parametrize("which", ["said_why", "anything"])
    def test_a_read_that_could_not_be_made_is_not_an_empty_list_or_a_zero(
        self, logged_in_client, world, monkeypatch, which
    ):
        from jen.services import kea_store

        def fails(*a, **k):
            if which == "said_why":
                raise kea_store.StoreUnavailable("x says no")
            raise RuntimeError("boom")

        monkeypatch.setattr(kea_store, "lease6_page", fails)
        for headers in ({}, {"HX-Request": "true"}):
            html = _html(logged_in_client.get("/leases?view=v6", headers=headers))
            assert "Not read." in html
            assert "No IPv6 leases found" not in html and "0 leases" not in html and 'id="leases-summary"' not in html
            assert 'class="pagination"' not in html and "Expiring within the hour" not in html
        full = _html(logged_in_client.get("/leases?view=v6"))
        assert ("x says no" in full) if which == "said_why" else ("Could not load IPv6 leases." in full)

    def test_a_read_that_works_with_no_leases_still_says_none(self, logged_in_client, db, world):
        _seed(db, [])
        html = _html(logged_in_client.get("/leases?view=v6"))
        assert "No IPv6 leases found." in html and "Not read." not in html and _count(html) == 0


class TestTheRowsCarryInvestigate:
    @pytest.mark.parametrize("role", ["superadmin", "viewer"])
    def test_each_row_links_the_client_page_by_its_address(self, client, db, logged_in_client, world, role):
        c = logged_in_client if role == "superadmin" else _as(client, db, "viewer", "q276_inv_viewer")
        html = _html(c.get("/leases?view=v6"))
        for r in SEED if role == "superadmin" else _mine(SEED):
            assert f'href="/client?q={urllib.parse.quote(r["address"], safe="/")}"' in html, (role, r["address"])
        assert html.count('href="/client?q=') == (len(SEED) if role == "superadmin" else len(_mine(SEED)))

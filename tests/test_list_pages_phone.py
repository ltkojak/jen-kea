"""
tests/test_list_pages_phone.py
──────────────────────────────
v5.52.0 (Q59) — Leases, Reservations and Devices on the phone, using the Q58
vocabulary: `data-m` on every cell, a label on every filter select, the
reservation actions in an action bar, the type chips as a chip row.

The row and macro tests are pure (`py -m pytest --noconftest tests/test_list_pages_phone.py -k "not TestPages"`);
TestPages renders the real pages and needs the CI database.
"""

import pathlib
import re
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser

import pytest
from jinja2 import Environment, FileSystemLoader

from jen.services.icons import icon, nav_icon
from jen.services.reltime import relative_time
from jen.services.row_actions import row_actions_for

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _src(name):
    return (ROOT / "templates" / name).read_text(encoding="utf-8")


class User:
    def __init__(self, role="admin"):
        self.role = role
        self.all_subnets = True
        self.is_authenticated = True


def _env():
    env = Environment(loader=FileSystemLoader(str(ROOT / "templates")))
    env.globals.update(
        icon=icon,
        nav_icon=nav_icon,
        # v5.57.0 (Q73) — the row partials call this directly, the same
        # global create_app() registers for the real app (jen/__init__.py).
        plugin_row_actions=row_actions_for,
        csrf_token=lambda: "tok",
        get_manufacturer_icon_url=lambda m: None,
        device_type_display={"phone": ("Phone", "#00b4d8")},
        device_info={},
        # Q205 (AU1/AU8): the badge macro reads these two globals create_app() registers
        subnet_tone=lambda sid: "blue",
        subnet_filter_href=lambda sid: f"/leases?subnet={sid}" if sid is not None else None,
    )
    env.filters.update(
        hostname=lambda v: v,
        utcfmt=lambda v: "2026-09-21 10:00 UTC" if v else "—",
        utcdate=lambda v: "2026-09-21" if v else "—",
        relfmt=relative_time,
        reltext=relative_time,  # (Q205 AU3: the desktop expiry's title is the relative phrase as plain text)
        plural=lambda n, word, plural_form=None: f"{n} {word if n == 1 else (plural_form or word + 's')}",
        duration_short=lambda v: str(v),
    )
    return env


class Cells(HTMLParser):
    """Collect each row's cells as (data-m, text)."""

    def __init__(self):
        super().__init__()
        self.rows, self._cell, self._depth = [], None, 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "tr":
            self.rows.append([])
        elif tag == "td" and self.rows:
            self._cell = [a.get("data-m"), ""]
            self.rows[-1].append(self._cell)

    def handle_endtag(self, tag):
        if tag == "td":
            self._cell = None

    def handle_data(self, data):
        if self._cell is not None:
            self._cell[1] += data


def _cells(html):
    p = Cells()
    p.feed(html)
    return [[(m, " ".join(t.split())) for m, t in row] for row in p.rows]


NOW = datetime.utcnow()


@pytest.fixture(autouse=True)
def _the_rows_are_dated_from_this_test():
    """(Q288) The pages word a time against the moment they are rendered, so the rows are dated from the test's own start: dated from the import, a slow
    whole run reached this file more than an hour later and "in 3 d" read "in 2 d"."""
    global NOW
    NOW = datetime.utcnow()


def _lease(**kw):
    d = {
        "ip": "10.0.0.5",
        "mac": "aa:bb:cc:dd:ee:ff",
        "hostname": "living-tv",
        "subnet_name": "Prod",
        "subnet_id": 1,
        "has_reservation": False,
        "obtained": NOW - timedelta(hours=1),
        "expire": NOW + timedelta(days=3, hours=1),
    }
    d.update(kw)
    return d


def _render(name, **ctx):
    base = {"current_user": User(), "show_expired": False, "ipv6_enabled": False, "subnet6_map": {}}
    base.update(ctx)
    return _env().get_template(name).render(**base)


class TestLeaseRow:
    def test_cells_carry_the_vocabulary(self):
        cells = _cells(_render("_lease_rows.html", leases=[_lease()]))[0]
        assert [m for m, _ in cells] == [
            None,
            "secondary",
            "primary",
            "third",  # Q248 (V51): the MAC is the phone card's third line
            "secondary",
            "hide",
            "secondary",
            "trailing",
        ]

    def test_primary_is_the_hostname_and_secondary_the_ip_subnet_expiry(self):
        cells = _cells(_render("_lease_rows.html", leases=[_lease()]))[0]
        assert "living-tv" in cells[2][1]
        assert cells[1][1] == "10.0.0.5" and cells[4][1] == "Prod"
        assert "in 3 d" in cells[6][1]  # the expiry is the relative phrase at every width (Q248, addition 5)

    def test_expiry_is_relative_with_the_exact_time_as_its_title_and_the_mac_is_in_the_menu_too(self):
        html = _render("_lease_rows.html", leases=[_lease()])
        # Q248 (addition 5): one rendering - the relative phrase - with the exact UTC time as the title a page without script shows
        assert '<span title="2026-09-21 10:00 UTC">in 3 d</span>' in html
        assert "desk-only" not in html and "phone-only" not in html
        # Q206 (AV3): the menu's MAC line is a copy control now - the same text, inside the button
        assert re.search(
            r'action-menu-item disabled mono"><button type="button" class="copy mono" data-copy="aa:bb:cc:dd:ee:ff"[^>]*>aa:bb:cc:dd:ee:ff</button>',
            html,
        )

    def test_a_viewer_gets_no_checkbox_or_kebab(self):
        cells = _cells(_render("_lease_rows.html", leases=[_lease()], current_user=User("viewer")))[0]
        assert [m for m, _ in cells] == ["secondary", "primary", "third", "secondary", "hide", "secondary"]

    def test_the_empty_state_row_spans_the_line(self):
        cells = _cells(_render("_lease_rows.html", leases=[]))[0]
        assert cells[0][0] == "full"

    def test_the_filtered_empty_state_row_spans_the_line_too(self):
        # Q206 (AV6): the row that names the filter is the same one cell, full width
        rows = _cells(
            _render(
                "_lease_rows.html",
                leases=[],
                search="printer",
                minutes_applied=None,
                subnet_filter_name="IoT",
                per_page="all",
                sort="expires",
                direction="desc",
            )
        )
        assert len(rows) == 1 and len(rows[0]) == 1 and rows[0][0][0] == "full"
        assert "No active leases match “printer” in IoT" in rows[0][0][1]


def _res(**kw):
    d = {
        "host_id": 7,
        "ip": "10.0.0.9",
        "mac": "aa:bb:cc:00:00:01",
        "hostname": "printer",
        "subnet_name": "Prod",
        "subnet_id": 1,
        "is_conflict": False,
        "is_active": True,
        "dns_override": "",
        "notes": "",
    }
    d.update(kw)
    return d


class TestReservationRow:
    def _cells(self, **kw):
        return _cells(_render("_reservation_row.html", h=_res(**kw)))[0]

    def test_vocabulary(self):
        assert [m for m, _ in self._cells()] == [
            None,
            "secondary",
            "primary",
            "third",  # Q248 (V51): the MAC is the phone card's third line
            "secondary",
            "secondary",
            "hide",
            "hide",
            "trailing",
        ]

    def test_dns_override_and_notes_show_only_when_set(self):
        cells = self._cells(dns_override="a.example", notes="front desk")
        assert cells[6][0] == "secondary" and cells[7][0] == "secondary"

    def test_status_is_secondary_and_conflict_still_reads(self):
        cells = self._cells(is_conflict=True)
        assert cells[5][0] == "secondary" and "Conflict" in cells[5][1]


def _dev(**kw):
    d = {
        "id": 3,
        "mac": "aa:bb:cc:00:00:02",
        "device_name": "Matt's iPhone",
        "owner": "",
        "last_ip": "10.0.0.7",
        "last_hostname": "matts-iphone",
        "subnet_name": "Prod",
        "manufacturer": "Apple",
        "device_type": "phone",
        "device_icon": "",
        "first_seen": NOW - timedelta(days=30),
        "last_seen": NOW - timedelta(hours=2),
        "is_stale": False,
        "has_reservation": False,
        "v6_addresses": [],
        "notes": "",
        "type_override_key": "",
        "icon_override_key": "",
    }
    d.update(kw)
    return d


class TestDeviceRow:
    def _cells(self, **kw):
        return _cells(
            _render(
                "_device_rows.html", devices=[_dev(**kw)], v6_duid_only=[], stale_days=30, show_stale=False, search=""
            )
        )[0]

    def test_a_named_device_shows_its_name_and_hides_the_hostname(self):
        cells = self._cells()
        # Q248 (V51): the MAC, the subnet and the status are the phone card's third line
        assert [m for m, _ in cells] == [
            None,
            "third",
            "primary",
            "hide",
            "secondary",
            "hide",
            "third",
            "badge",
            "hide",
            "secondary",
            "third",
            "trailing",
        ]

    def test_an_unnamed_device_promotes_its_hostname(self):
        cells = self._cells(device_name="")
        assert cells[5][0] == "primary" and "matts-iphone" in cells[5][1]

    def test_owner_shows_only_when_set(self):
        assert self._cells()[3][0] == "hide"
        assert self._cells(owner="Matt")[3][0] == "secondary"

    def test_last_seen_is_relative_on_a_phone_and_warns_when_stale(self):
        html = _render(
            "_device_rows.html",
            devices=[_dev(is_stale=True)],
            v6_duid_only=[],
            stale_days=30,
            show_stale=False,
            search="",
        )
        assert '<span class="phone-only">2 h ago</span>' in html
        # Q248 (V13): Last seen is the column the list is sorted by, so no width drops it
        assert 'class="mono warn"' in html

    def test_a_duid_only_row_keeps_its_hostname_and_badge(self):
        duid = {"duid_hex": "00ff", "hostname": "v6-only", "subnet_name": "Prod", "addresses": [], "last_expire": NOW}
        html = _render("_device_rows.html", devices=[], v6_duid_only=[duid], stale_days=30, show_stale=False, search="")
        modes = [m for m, _ in _cells(html)[0]]
        assert "primary" in modes and "badge" in modes


class TestSourceShape:
    def test_the_three_results_tables_are_rowlists_not_mobile_cards(self):
        for f in ("_leases_results.html", "_reservations_results.html", "_devices_results.html"):
            src = _src(f)
            assert 'class="sortable rowlist"' in src and "mobile-cards" not in src, f

    def test_no_data_label_left_in_the_converted_rows(self):
        for f in ("_lease_rows.html", "_reservation_row.html", "_device_rows.html"):
            assert "data-label" not in _src(f), f

    def test_inline_styles_gone_from_the_converted_partials(self):
        for f in (
            "_lease_rows.html",
            "_reservation_row.html",
            "_leases_results.html",
            "_reservations_results.html",
            "_devices_results.html",
            "leases.html",
            "reservations.html",
        ):
            assert 'style="' not in _src(f), f

    def test_every_filter_select_has_a_label(self):
        for f in ("leases.html", "reservations.html", "devices.html"):
            for m in re.finditer(r"<select\b[^>]*>", _src(f)):
                tag = m.group(0)
                if 'id="edit' in tag:  # the Edit Device modal's own form field, labeled by its <label>
                    continue
                assert "aria-label=" in tag, (f, tag)

    def test_the_search_input_is_tagged_primary(self):
        for f in ("leases.html", "reservations.html", "devices.html"):
            for m in re.finditer(r'<input type="text" name="search"[^>]*>', _src(f)):
                assert 'data-m="primary"' in m.group(0), (f, m.group(0))

    def test_sort_controls_are_in_each_v4_filter_form(self):
        for f in ("leases.html", "reservations.html", "devices.html"):
            assert "sort_controls(" in _src(f), f
        macro = _src("_sort_controls.html")
        assert 'aria-label="Sort"' in macro and 'aria-label="Order"' in macro and "data-nocount" in macro

    def test_reservations_primary_action_lives_in_an_action_bar(self):
        src = _src("reservations.html")
        # (Q277) the page has an action bar for the IPv6 list as well (an admin's, with Add and Import, and a viewer's with the export alone);
        # the IPv4 bar is the one that links `/reservations/add`
        bars = re.findall(r'<div class="action-bar">(.*?)\n</div>', src, re.S)
        bar = next(b for b in bars if 'href="/reservations/add"' in b)
        assert "btn-primary" in bar and "Export CSV" in bar and "Dry-run Import" in bar
        bar6 = next(b for b in bars if 'href="/reservations/add6"' in b)
        assert "btn-primary" in bar6 and "Export CSV" in bar6 and "/reservations/import6" in bar6

    def test_type_chips_are_a_chip_row(self):
        assert 'id="type-filter-bar" class="chip-row' in _src("devices.html")

    def test_stale_days_sits_beside_the_filter_bar_with_a_label(self):
        # (Q248, V35: beside the bar, no longer inside it, where the phone counted it as a filter)
        src = _src("devices.html")
        assert 'aria-label="Stale after (days)"' in src
        assert "page-header-flex" not in src and 'class="page-header" style' not in src

    def test_row_tap_opens_the_menu_or_ticks_the_box(self):
        base = _src("base.html")
        assert "menu.checked = !menu.checked" in base and "box.checked = !box.checked" in base


class TestRelativeTime:
    def test_future_and_past(self):
        now = datetime.utcnow()  # the clock is passed in, so a slow suite cannot skew the result
        at = lambda **kw: relative_time(now + timedelta(**kw), now=now.replace(tzinfo=timezone.utc))  # noqa: E731
        assert at(days=3, hours=2) == "in 3 d"
        assert at(hours=-5, minutes=-1) == "5 h ago"
        assert at(minutes=-7, seconds=-5) == "7 min ago"
        assert at(seconds=10) == "now"

    def test_empty_and_junk(self):
        assert relative_time(None) == "—"
        assert relative_time("not a date") == "not a date"


class TestPages:
    def test_leases_page(self, logged_in_client):
        html = logged_in_client.get("/leases").data.decode()
        assert 'class="sortable rowlist"' in html
        for label in ("Subnet", "Time", "Rows per page", "Sort", "Order", "Saved filters"):
            assert f'aria-label="{label}"' in html, label

    def test_reservations_page(self, logged_in_client):
        html = logged_in_client.get("/reservations").data.decode()
        assert 'class="sortable rowlist"' in html
        assert re.search(r'<div class="action-bar">\s*<a href="/reservations/add" class="btn btn-primary">', html)
        for label in ("Subnet", "Status", "Rows per page", "Sort", "Order"):
            assert f'aria-label="{label}"' in html, label

    def test_devices_page(self, logged_in_client):
        html = logged_in_client.get("/devices").data.decode()
        assert 'class="sortable rowlist"' in html and 'class="chip-row' in html
        assert 'name="stale_days"' in html and 'aria-label="Stale after (days)"' in html

    def test_a_filter_change_keeps_the_sort(self, logged_in_client):
        html = logged_in_client.get("/devices?sort=owner&dir=asc").data.decode()
        assert re.search(r'<option value="owner" selected>', html)
        assert re.search(r'<option value="asc" selected>', html)

    def test_relfmt_filter_is_registered(self, app):
        assert "relfmt" in app.jinja_env.filters


class TestFilteredEmptyStates:
    """Q206 (AV6): with a filter in force an empty list names it and offers ONE way out; with none, the sentence each page always had is untouched."""

    @staticmethod
    def _escaping_render(name, **ctx):
        env = _env()
        env.autoescape = True
        base = {"current_user": User(), "show_expired": False, "ipv6_enabled": False, "subnet6_map": {}}
        base.update(ctx)
        return env.get_template(name).render(**base)

    LEASES = {
        "leases": [],
        "search": "",
        "minutes_applied": None,
        "subnet_filter_name": "",
        "per_page": "all",
        "sort": "expires",
        "direction": "desc",
    }
    DEVICES = {
        "devices": [],
        "v6_duid_only": [],
        "stale_days": 30,
        "show_stale": False,
        "search": "",
        "type_filter": "",
        "subnet_filter_name": "",
        "per_page": "all",
        "sort": "last_seen",
        "direction": "desc",
        "device_type_display": {"printer": ("Printer", "#888888")},
    }
    RESERVATIONS = {
        "hosts": [],
        "pages": 1,
        "page": 1,
        "total": 0,
        "search": "",
        "subnet_filter": "all",
        "subnet_filter_name": "",
        "status_filter": "all",
        "per_page": "all",
        "sort": "ip",
        "direction": "asc",
    }

    def _lease(self, **kw):
        return self._escaping_render("_lease_rows.html", **{**self.LEASES, **kw})

    def _device(self, **kw):
        return self._escaping_render("_device_rows.html", **{**self.DEVICES, **kw})

    def _reservation(self, **kw):
        return self._escaping_render("_reservations_results.html", **{**self.RESERVATIONS, **kw})

    # ── no filter in force: today's sentence and today's buttons ──
    def test_leases_with_no_filter_keep_their_sentence_and_the_health_button(self):
        html = self._lease()
        assert "No active leases yet" in html and "Kea hands out leases as clients ask" in html
        assert 'href="/health-center"' in html and "Clear filters" not in html

    def test_devices_with_no_filter_keep_their_sentence(self):
        html = self._device()
        assert "Devices appear as leases are seen; the inventory fills itself." in html
        assert "Clear filters" not in html

    def test_reservations_with_no_filter_keep_their_sentence_and_the_add_button(self):
        html = self._reservation()
        assert "No reservations. Convert a lease or add one." in html
        assert 'href="/reservations/add"' in html and "Clear filters" not in html

    # ── a filter in force: named, and one way out ──
    def test_leases_name_the_search_and_the_subnet(self):
        html = self._lease(search="printer", subnet_filter_name="IoT")
        assert "No active leases match “printer” in IoT" in html
        assert html.count("Clear filters") == 1
        assert "No active leases yet" not in html and "Kea hands out leases" not in html
        assert 'href="/health-center"' not in html

    def test_leases_name_the_time_window(self):
        assert "from the last 6 hours" in self._lease(minutes_applied=360)
        assert "from the last hour" in self._lease(minutes_applied=60)
        assert "from the last 45 minutes" in self._lease(minutes_applied=45)

    def test_a_window_the_route_applied_but_cannot_be_named_is_still_a_filter(self):
        # SP-3: ?minutes=-5 is applied by the route (INTERVAL -5 MINUTE); the row must not claim "no filter"
        html = self._lease(minutes_applied=-5)
        assert "No active leases in the selected time window" in html and html.count("Clear filters") == 1
        assert "No active leases yet" not in html

    def test_leases_in_history_say_expired(self):
        html = self._lease(search="printer", show_expired=True)
        assert "No expired leases match “printer”" in html

    def test_a_time_window_the_route_did_not_apply_is_no_filter(self):
        html = self._lease(minutes_applied=None)
        assert "No active leases yet" in html and "Clear filters" not in html

    def test_the_clear_filters_href_drops_every_filter_and_keeps_page_size_and_sort(self):
        html = self._lease(
            search="printer", minutes_applied=60, subnet_filter_name="IoT", per_page="100", sort="ip", direction="asc"
        )
        assert 'href="/leases?per_page=100&amp;sort=ip&amp;dir=asc"' in html
        assert "search=" not in html.split("Clear filters")[0].rsplit("href=", 1)[1]

    def test_the_clear_filters_href_stays_in_the_history_view(self):
        html = self._lease(search="x", show_expired=True)
        assert 'href="/leases?per_page=all&amp;sort=expires&amp;dir=desc&amp;expired=1"' in html

    def test_the_search_is_escaped(self):
        html = self._lease(search="<b>")
        assert "match “&lt;b&gt;”" in html and "<b>" not in html

    def test_devices_name_every_filter_in_force(self):
        html = self._device(search="printer", type_filter="printer", subnet_filter_name="IoT")
        assert "No devices match “printer” of type Printer in IoT" in html
        assert (
            html.count("Clear filters") == 1 and 'href="/devices?per_page=all&amp;sort=last_seen&amp;dir=desc"' in html
        )
        assert "the inventory fills itself" not in html

    def test_devices_stale_only_names_the_window(self):
        html = self._device(show_stale=True)
        assert "No stale devices (none inactive for 30+ days)" in html and html.count("Clear filters") == 1

    def test_devices_escape_the_search(self):
        html = self._device(search="<b>")
        assert "match “&lt;b&gt;”" in html and "<b>" not in html

    def test_reservations_name_the_subnet_and_the_search(self):
        html = self._reservation(search="printer", subnet_filter="1", subnet_filter_name="IoT")
        assert "No reservations in IoT match “printer”" in html
        assert html.count("Clear filters") == 1 and 'href="/reservations?per_page=all&amp;sort=ip&amp;dir=asc"' in html
        assert "Convert a lease or add one" not in html and "Add reservation" not in html

    def test_reservations_name_the_status(self):
        assert "No reservations that are inactive" in self._reservation(status_filter="inactive")

    def test_reservations_escape_the_search(self):
        html = self._reservation(search="<b>")
        assert "match “&lt;b&gt;”" in html and "<b>" not in html

    # ── the phone shape ──
    def test_the_row_that_names_the_filter_is_one_full_width_cell_on_each_page(self):
        for html in (
            self._lease(search="x"),
            self._device(search="x"),
            self._reservation(search="x"),
        ):
            rows = [r for r in _cells(html) if r]
            assert any(len(r) == 1 and r[0][0] == "full" for r in rows), rows

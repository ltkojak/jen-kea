"""
tests/e2e/test_q281_data_submit.py
──────────────────────────────────
(Q281, lane F1, the pass on Q280's row DV) Every `data-submit` control of the tree, USED the way a person uses it, in Chromium with the CSP on and
CSRF on: select an option, choose a file, tick a box. What is asserted is what REACHED the server: the page's own answer, and for the controls that
write, the configuration the two Kea hosts hold afterward (`tests/_author_world.World`: two hosts whose files really change).

base.html's dispatcher handed the SELECT or INPUT to `jenBeginFullPageSubmit`, which disabled it before `form.submit()`: a disabled control is not
part of the form's data, so the value was never sent (the IP map reloaded with no subnet, each Problems filter reset the other, both CSV imports
posted no file, and the Move selects moved every subnet to the top level). The two attach boxes of the class Edit page worked before the fix: their
`data-submit` is on the FORM and the control inside it is a checkbox, which the dispatcher never disabled. The source test
`tests/test_q281_data_submit_src.py` reads CONTROLS below and fails when a `data-submit` control of a template has no test here.

(Q282, EC) A select that writes to Kea no longer submits on change: one arrow key on a focused select is a change, and a change was a change set on every
server. The two Move selects have a Move button; their tests choose a network and press Move, and one test shows that the arrow keys alone post nothing.
"""

import copy
from urllib.parse import parse_qsl

import pytest

from tests.e2e.conftest import ADMIN_PASSWORD, ADMIN_USERNAME, login

pytestmark = pytest.mark.e2e

#: template -> its `data-submit` controls in the order they appear in the template, each as (the element's kind, the test of this file that uses it).
#: The kind is the tag and its `name` (`select[name=server]`, `input[name=csv_file]`, `form`): the source test keys a control by template, place and kind.
#: Eight controls (Q282: the two Move selects of templates/subnets.html have a button now and are not here).
CONTROLS = {
    "templates/ipmap.html": [("select[name=subnet]", "test_the_ip_map_subnet_select_sends_the_subnet")],
    "templates/problems.html": [
        ("select[name=server]", "test_each_problems_filter_keeps_both_values"),
        ("select[name=kind]", "test_each_problems_filter_keeps_both_values"),
    ],
    "templates/reservations.html": [
        ("input[name=file]", "test_the_ipv6_import_sends_its_file"),
        ("input[name=csv_file]", "test_the_ipv4_import_sends_its_file"),
        ("input[name=csv_file]", "test_the_dry_run_names_the_rows_of_its_file"),
    ],
    "templates/dhcp_class_edit.html": [
        ("form", "test_the_guard_box_attaches_the_class"),
        ("form", "test_the_additional_box_attaches_the_class"),
    ],
}

V6 = {
    5: {"name": "V6-Five", "cidr": "2001:db8:5::/64", "paired_subnet4_id": 1},
    6: {"name": "V6-Six", "cidr": "2001:db8:6::/64", "paired_subnet4_id": None},
    7: {"name": "V6-Seven", "cidr": "2001:db8:7::/64", "paired_subnet4_id": None},
}


@pytest.fixture
def desk(browser, base_url):
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    posted = []
    page.on(
        "request",
        lambda r: (
            posted.append((r.method, r.url, (r.post_data_buffer or b"").decode("latin-1")))
            if r.resource_type == "document"
            else None
        ),
    )
    login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
    page.posted = posted
    yield page
    ctx.close()


def _alerts(page):
    return " | ".join(t.strip() for t in page.locator(".alert").all_inner_texts())


def _why(page, w):
    """What the page said and what the two hosts were asked, for the message of a failed assertion."""
    return f"page: {_alerts(page)!r}; helper calls: {[(sid, op) for (sid, op, _p) in w.fake.calls]}"


# ── GET forms: the IP map and Problems ────────────────────────────────────────────────────────────────────────────────────────────


def test_the_ip_map_subnet_select_sends_the_subnet(desk, base_url):
    desk.goto(base_url + "/ipmap")
    select = desk.locator('select[name="subnet"][data-submit]')
    options = select.locator("option").evaluate_all("os => os.map(o => o.value)")
    assert len(options) >= 2, options
    chosen = options[-1]
    select.select_option(chosen)
    desk.wait_for_url(f"**/ipmap?subnet={chosen}")
    assert desk.locator('select[name="subnet"]').input_value() == chosen, "the map shows the subnet picked"


def test_each_problems_filter_keeps_both_values(desk, base_url):
    desk.goto(base_url + "/problems")
    server = desk.locator('select[name="server"][data-submit]')
    server.select_option("0")
    desk.wait_for_url("**/problems?*server=0*")
    assert desk.locator('select[name="server"]').input_value() == "0"
    kind = desk.locator('select[name="kind"][data-submit]')
    kinds = [k for k in kind.locator("option").evaluate_all("os => os.map(o => o.value)") if k]
    assert kinds, "the page offers a kind"
    kind.select_option(kinds[-1])
    desk.wait_for_url(f"**/problems?*kind={kinds[-1]}*")
    assert "server=0" in desk.url and f"kind={kinds[-1]}" in desk.url, desk.url
    assert desk.locator('select[name="server"]').input_value() == "0"
    assert desk.locator('select[name="kind"]').input_value() == kinds[-1]
    # and the other way round: a server picked after a kind keeps the kind
    desk.goto(base_url + f"/problems?kind={kinds[-1]}")
    desk.locator('select[name="server"][data-submit]').select_option("0")
    desk.wait_for_url("**/problems?*server=0*")
    assert f"kind={kinds[-1]}" in desk.url and "server=0" in desk.url, desk.url


# ── the CSV imports ───────────────────────────────────────────────────────────────────────────────────────────────────────────────


def test_the_dry_run_names_the_rows_of_its_file(desk, base_url, tmp_path):
    rows = tmp_path / "dry.csv"
    rows.write_text(
        "mac,ip,hostname,subnet_id\naa:bb:cc:81:00:01,10.99.0.231,q281dry1,1\naa:bb:cc:81:00:02,10.99.0.232,q281dry2,1\n"
    )
    desk.goto(base_url + "/reservations")
    desk.locator("form#dryrun-form input[type=file]").set_input_files(str(rows))
    desk.wait_for_url("**/reservations")
    desk.wait_for_selector(".alert")
    text = _alerts(desk)
    assert "Dry run: 2 would be added, 0 skipped. 0 errors." in text, text
    assert "No file selected" not in text


def test_the_ipv4_import_sends_its_file(desk, base_url, tmp_path):
    # two rows that are refused on their own line: nothing is written, and the answer names both lines of the file
    rows = tmp_path / "imp.csv"
    rows.write_text("mac,ip,hostname,subnet_id\n,,q281imp1,1\n,,q281imp2,1\n")
    desk.goto(base_url + "/reservations")
    desk.locator("form#import-form input[type=file]").set_input_files(str(rows))
    desk.wait_for_url("**/reservations")
    desk.wait_for_selector(".alert")
    text = _alerts(desk)
    assert "Import complete: 0 added, 0 skipped. 2 errors." in text, text
    assert "line 2: missing IP or MAC" in text and "line 3: missing IP or MAC" in text
    assert "No file selected" not in text


@pytest.fixture
def ipv6_on(live_server):
    from jen import extensions
    from jen.config import app_config
    from jen.models.user import _invalidate_settings_cache, set_global_setting

    before = copy.deepcopy(extensions.SUBNET6_MAP)
    set_global_setting("ipv6_enabled", "true")
    _invalidate_settings_cache()
    app_config.write_subnets6({k: dict(v) for k, v in V6.items()})
    yield
    app_config.write_subnets6(before)
    set_global_setting("ipv6_enabled", "false")
    _invalidate_settings_cache()


def test_the_ipv6_import_sends_its_file(desk, base_url, tmp_path, ipv6_on):
    rows = tmp_path / "imp6.csv"
    rows.write_text(
        "subnet_id,identifier_type,identifier,hostname,addresses,prefixes\n"
        "x,duid,000100010000000281a1,q281a,2001:db8:5::81,\n"
        "y,duid,000100010000000281a2,q281b,2001:db8:5::82,\n"
    )
    desk.goto(base_url + "/reservations?view=v6")
    desk.locator("form#import-form input[type=file]").set_input_files(str(rows))
    desk.wait_for_selector(".alert")
    text = _alerts(desk)
    assert "Nothing was imported: 2 rows with errors." in text, text
    assert "line 2: invalid subnet_id" in text and "line 3: invalid subnet_id" in text
    assert "No file selected" not in text


# ── the Move selects and the attach boxes: they write to Kea ──────────────────────────────────────────────────────────────────────


@pytest.fixture
def hosts(monkeypatch, live_server, fake_kea, tmp_path):
    """Two Kea hosts whose kea-dhcp4.conf and kea-dhcp6.conf really change, and the daemons' `config-get` answering host 1's file."""
    from jen import extensions
    from jen.config import app_config
    from jen.models.user import _invalidate_settings_cache, set_global_setting
    from tests._author_world import World
    from tests.e2e._fake_kea_server import TWO_SUBNET_DHCP4

    w = World(monkeypatch)
    monkeypatch.setattr("jen.services.investigation_logging.file_write_refusal", lambda server, cfg: "")
    # (Q284) the question a kea-dhcp6 write asks is the second name: stand in for both, or the stub above answers nothing here
    monkeypatch.setattr(
        "jen.services.investigation_logging.file_write_refusal_for", lambda server, cfg, service="dhcp4": ""
    )
    monkeypatch.setattr("jen.services.kea_host._sleep", lambda s: None)
    w.fake.responses["service"] = {"ok": True, "unit": "kea-dhcp4-server", "state": "active"}
    # the server list is derived from jen.config on every reload, so the SSH host is written there (as the Write mode journeys do), not patched in
    key = tmp_path / "ssh_key"
    key.write_text("not a key: the page only asks that the file exists")
    parser = app_config._read_parser()
    before_ssh = [(k, parser.get("kea_ssh", k, fallback="")) for k in ("host", "user", "key_path")]
    app_config.write_values(
        [("kea_ssh", "host", "10.9.9.9"), ("kea_ssh", "user", "jen"), ("kea_ssh", "key_path", str(key))],
        typed={"kea_ssh"},
    )
    dhcp4 = copy.deepcopy(TWO_SUBNET_DHCP4)
    dhcp4["shared-networks"] = [{"name": "campus", "subnet4": []}, {"name": "lab", "subnet4": []}]
    dhcp4["client-classes"] = [{"name": "q281cls", "test": "substring(option[60].hex,0,3) == 'abc'"}]
    for sid in (1,):
        w.fake.configs[(sid, "dhcp4")] = {"Dhcp4": copy.deepcopy(dhcp4)}
        w.fake.shas[(sid, "dhcp4")] = f"sha4-{sid}"
        w.put(sid, _dhcp6_base(), f"sha-{sid}")
    saved = {k: fake_kea.responses[k] for k in ("config-get", "version-get")}
    fake_kea.responses["config-get"] = {"result": 0, "arguments": {"Dhcp4": dhcp4}}
    fake_kea.responses["version-get"] = {"result": 0, "text": "3.0.5", "arguments": {"extended": "3.0.5"}}
    monkeypatch.setattr(
        "jen.services.kea6.kea6_command",
        lambda command, arguments=None, server=None: {
            "result": 0,
            "arguments": {"Dhcp6": w.fake.configs[(1, "dhcp6")]["Dhcp6"]},
        },
    )
    monkeypatch.setattr("jen.services.kea6.count_reservations6_by_subnet", lambda ids=None: {i: {} for i in ids or []})
    monkeypatch.setattr("jen.services.kea6.count_lease6_by_subnet", lambda ids=None: {i: {} for i in ids or []})
    monkeypatch.setattr("jen.config.write_subnets6_config", lambda m: w.subnet_writes.append(m))
    monkeypatch.setattr(extensions, "SUBNET6_MAP", copy.deepcopy(V6))
    set_global_setting("ipv6_enabled", "true")
    _invalidate_settings_cache()
    yield w
    set_global_setting("ipv6_enabled", "false")
    _invalidate_settings_cache()
    fake_kea.responses.update(saved)
    app_config.write_values([("kea_ssh", k, v) for k, v in before_ssh], typed={"kea_ssh"})


def _dhcp6_base():
    return {
        "Dhcp6": {
            "interfaces-config": {"interfaces": []},
            "valid-lifetime": 4000,
            "subnet6": [
                {"id": 5, "subnet": "2001:db8:5::/64", "pools": [{"pool": "2001:db8:5::100-2001:db8:5::1ff"}]},
                {"id": 7, "subnet": "2001:db8:7::/64"},
            ],
            "shared-networks": [
                {"name": "campus", "subnet6": [{"id": 6, "subnet": "2001:db8:6::/64"}]},
                {"name": "lab", "subnet6": []},
            ],
        }
    }


def _where6(w, server, sid):
    """The place of IPv6 subnet `sid` in host `server`'s file: a shared network's name, or None for the top level."""
    section = w.fake.configs[(server, "dhcp6")]["Dhcp6"]
    if any(s["id"] == sid for s in section.get("subnet6", [])):
        return None
    for network in section.get("shared-networks", []):
        if any(s["id"] == sid for s in network.get("subnet6", [])):
            return network["name"]
    raise AssertionError(f"subnet {sid} is nowhere in the file")


def _where4(w, server, sid):
    section = w.fake.configs[(server, "dhcp4")]["Dhcp4"]
    if any(s["id"] == sid for s in section.get("subnet4", [])):
        return None
    for network in section.get("shared-networks", []):
        if any(s["id"] == sid for s in network.get("subnet4", [])):
            return network["name"]
    raise AssertionError(f"subnet {sid} is nowhere in the file")


def _moves(page):
    """The POSTs to a Move route the page has made so far, as (path, the form's fields without the CSRF token)."""
    return [
        (url.split("/subnets/", 1)[1], {k: v for k, v in parse_qsl(data) if k != "csrf_token"})
        for method, url, data in page.posted
        if method == "POST" and "/subnets/move" in url
    ]


def _choose_and_press_move(page, action, network):
    """Choose a network in the select of the form `action`, then click that form's Move button: the whole of a move."""
    form = page.locator(f'form[action="{action}"]')
    before = len(_moves(page))
    form.locator("select").select_option(network)
    assert len(_moves(page)) == before, "choosing a network posts nothing: only Move does"
    with page.expect_navigation():
        form.get_by_role("button", name="Move").click()


def test_the_ipv6_move_select_puts_the_subnet_in_the_network_chosen(desk, base_url, hosts):
    desk.goto(base_url + "/subnets")
    # a top-level subnet into a network
    _choose_and_press_move(desk, "/subnets/move6/7", "campus")
    assert [_where6(hosts, sid, 7) for sid in (1,)] == ["campus"], _why(desk, hosts)
    assert "already there" not in _why(desk, hosts)
    assert _moves(desk) == [("move6/7", {"shared_network": "campus"})], _moves(desk)
    # a subnet that is in a network, into ANOTHER network: it is not taken out to the top level
    desk.goto(base_url + "/subnets")
    _choose_and_press_move(desk, "/subnets/move6/6", "lab")
    assert [_where6(hosts, sid, 6) for sid in (1,)] == ["lab"], _why(desk, hosts)
    assert _moves(desk)[1:] == [("move6/6", {"shared_network": "lab"})], _moves(desk)


def test_the_ipv4_move_select_puts_the_subnet_in_the_network_chosen(desk, base_url, hosts):
    desk.goto(base_url + "/subnets")
    desk.locator("#subnet-detail-1").evaluate("el => { el.hidden = false; }")
    _choose_and_press_move(desk, "/subnets/move/1", "campus")
    assert [_where4(hosts, sid, 1) for sid in (1,)] == ["campus"], _why(desk, hosts)
    assert "already there" not in _why(desk, hosts)
    assert _moves(desk) == [("move/1", {"shared_network": "campus"})], _moves(desk)


def test_the_arrow_keys_on_a_move_select_move_nothing_until_move_is_pressed(desk, base_url, hosts):
    """(Q282, EC, reader R's R5) One arrow key on a focused select is a change event; it used to be a move on every server, and two keys were two change
    sets. Now the select takes the keys and posts nothing; the subnet is where it was until Enter is pressed on the Move button, which is ONE post."""
    desk.goto(base_url + "/subnets")
    select = desk.locator('form[action="/subnets/move6/7"] select')
    select.focus()
    desk.keyboard.press("ArrowDown")
    desk.keyboard.press("ArrowDown")
    desk.wait_for_timeout(750)  # a submit on change would have navigated by now
    assert _moves(desk) == [], f"an arrow key posted a move: {_moves(desk)}; {_why(desk, hosts)}"
    assert select.input_value() == "lab", "the two keys chose the second network"
    assert _where6(hosts, 1, 7) is None, "the subnet is where it was"
    assert not hosts.calls("apply-config") and not hosts.calls("restart"), _why(desk, hosts)
    button = desk.locator('form[action="/subnets/move6/7"]').get_by_role("button", name="Move")
    button.focus()
    with desk.expect_navigation():
        desk.keyboard.press("Enter")
    assert _moves(desk) == [("move6/7", {"shared_network": "lab"})], _moves(desk)
    assert _where6(hosts, 1, 7) == "lab", _why(desk, hosts)


def _attach_box(page, mode):
    return page.locator(
        f'form[action$="/subnets/classes/attach"]:has(input[name=mode][value={mode}]):has(input[name=scope_level][value=subnet]):has(input[name=scope_key][value="1"]) input[type=checkbox]'
    )


def _attached(w, mode):
    from jen.services import kea_classes

    subnet = next(s for s in w.fake.configs[(1, "dhcp4")]["Dhcp4"]["subnet4"] if s["id"] == 1)
    names = kea_classes.guard_classes(subnet) if mode == "guard" else kea_classes.additional_classes(subnet)
    return "q281cls" in names


# (the daemon here is the suite's static fake: the page drawn after a change reads ITS config-get, so the witness is the host's file)
def test_the_guard_box_attaches_the_class(desk, base_url, hosts):
    desk.goto(base_url + "/subnets/classes/edit?name=q281cls")
    assert not _attached(hosts, "guard")
    box = _attach_box(desk, "guard")
    assert not box.is_checked()
    with desk.expect_navigation():
        box.click()
    assert _attached(hosts, "guard"), _why(desk, hosts)


def test_the_additional_box_attaches_the_class(desk, base_url, hosts):
    desk.goto(base_url + "/subnets/classes/edit?name=q281cls")
    assert not _attached(hosts, "additional")
    with desk.expect_navigation():
        _attach_box(desk, "additional").click()
    assert _attached(hosts, "additional"), _why(desk, hosts)

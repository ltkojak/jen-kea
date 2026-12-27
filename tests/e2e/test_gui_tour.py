"""
tests/e2e/test_gui_tour.py
───────────────────────────
The GUI tour (hygiene audit, 2026-10-10): every GET route Jen and its bundled plugins register is
opened in a real browser, as FOUR accounts - a superadmin, an admin with every subnet, an admin
restricted to one subnet and a viewer - and the result is written down: the HTTP status, the
browser's console errors and uncaught page errors, the words a server-side failure leaves in the
page ("Internal Server Error", "Traceback", "UndefinedError"), the load time and a screenshot. Every
link on every page that points back into Jen is followed too, once per account, so query-string
variants and detail pages the url_map does not name are visited as well.

The report (`artifacts/tour/report.md` + `report.json`) and the screenshots are the deliverable: the
`e2e` job uploads them on every run. The test itself FAILS only on what is unambiguously a bug for any
account: a 5xx, an uncaught page error, or a failure marker in the page. A 403 or a 404 for a route an
account may not use is the correct answer and is only recorded - and so is NOT repeated as a console error
(the browser logs "Failed to load resource" for the page's own 4xx), and a file download is a pass.

Runs only with JEN_E2E_TOUR=1 (its own step in .github/workflows/tests.yml, on the demo dataset so the
pages have rows to show). It is a tour, not a journey: nothing is submitted to Kea and nothing is changed - GET only,
except the four import uploads that give the import review pages a plan to show (an upload writes no file and no setting).

(Q286, KH) The tour runs with IPv6 ON: the demo network has two IPv6 subnets (`demo_data.SUBNETS6`), a second fake Kea
answers for kea-dhcp6, and `IPV6_PAGES` - the pages that answer 404 with IPv6 off - must each be served to the superadmin,
so a data set that stopped turning IPv6 on fails the tour instead of passing it over a hundred 404s. Before this, none of
those pages was ever opened by a browser.
"""

from __future__ import annotations

import contextlib
import itertools
import json
import os
import re
import time

import pytest

from tests.e2e import conftest as e2e
from tests.e2e import demo_data
from tests.e2e._fake_kea_server import FakeKeaServer
from tests.e2e.conftest import ADMIN_PASSWORD, ADMIN_USERNAME, login

if os.environ.get("JEN_E2E_TOUR") != "1":
    pytest.skip("only runs with JEN_E2E_TOUR=1", allow_module_level=True)

pytestmark = pytest.mark.e2e

FIXTURES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fixtures")

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOUR_DIR = os.path.join(ROOT, "artifacts", "tour")
DESKTOP = {"width": 1440, "height": 900}

TOUR_PASSWORD = "e2e-Tour!Pass1"
ACCOUNTS = {
    # name: (role, subnet_access JSON or None)
    "superadmin": ("superadmin", None),
    "admin_all": ("admin", None),
    "admin_scoped": ("admin", "[10]"),
    "viewer": ("viewer", None),
}

#: what the page says when the server failed behind a 200 or a partial - never acceptable for any account
FAILURE_MARKERS = ("Internal Server Error", "Traceback (most recent call last)", "UndefinedError", "jinja2.exceptions")

#: the browser's own console line for a response with an error status - the status is already in the report, so the line is not a second finding
CONSOLE_NOISE = re.compile(r"^Failed to load resource: the server responded with a status of \d{3}")

#: what Playwright raises for a navigation that turns into a file download: the route answered with a file, which is a pass
DOWNLOAD_STARTS = "Download is starting"

#: sample URL arguments per converter name; a converter not listed here is recorded as "skipped (no sample)". A tuple is every value to try (a rule is built once for each).
SAMPLE_ARGS = {
    "mac": "aa:bb:cc:dd:ee:01",
    # (Q279) `/api/v1/leases6/<duid>`, the one GET route that names a client by its DUID (a DUID-LL of the sample MAC)
    "duid": "00:03:00:01:aa:bb:cc:dd:ee:01",
    "filename": "nav_logo.png",
    "source": ("isc", "windows", "isc6", "windows6"),
    "subnet_id": 10,
    "server_id": 1,
    "user_id": 1,
    "target_id": 1,
    "host_id": 1,
    # (Q267) a reservation is named by its key: the featured client's own, which the demo data reserves in subnet 10
    "res_key": "10~hw-address~" + demo_data.featured_client()["mac"].replace(":", "").lower(),
    "rev_id": 1,
    "device_id": 1,
    "switch_id": 1,
    "sink_id": 1,
    "key_id": 1,
    "channel_id": 1,
    "search_id": 1,
    "ifindex": 1,
    "plugin_id": "ipam",
    "kind": "kea",
    "service": "dhcp4",
    "name": "default",
    "action": "status",
    "step": "1",
}

#: (Q286) a rule whose argument has another shape than the sample above: an IPv6 reservation's key carries its family
ENDPOINT_ARGS = {"reservations.edit_reservation6": {"res_key": demo_data.FEATURED6_KEY}}

#: (Q286, KH) the import pages whose review is opened after an upload of the file beside it (the upload page, the file field)
REVIEW_UPLOADS = [
    ("isc", "conf_file", "dhcpd.conf"),
    ("windows", "xml_file", "windows-dhcp-export.xml"),
    ("isc6", "conf_file", os.path.join("isc6", "dhcpd6-classes.conf")),
    ("windows6", "xml_file", "windows-dhcp-export-ipv6-synthetic.xml"),
]

#: (Q286, KH) pages that answer 404 while IPv6 is off (and the `view=v6`/`family=v6` halves of the shared pages): the superadmin must be served every one
IPV6_PAGES = [
    "/subnets/add6",
    "/subnets/edit6/10",
    "/subnets/edit6/30",
    "/subnets/import-isc6",
    "/subnets/import-windows6",
    "/subnets/options?family=v6",
    "/subnets/options?family=v6&level=subnet&key=10",
    "/subnets/classes?family=v6",
    "/reservations/add6",
    f"/reservations/edit6/{demo_data.FEATURED6_KEY}",
    "/reservations?view=v6",
    "/leases?view=v6",
    "/devices?view=v6",
    "/ddns?tab=naming&family=v6",
    "/network/ipam/prefix/10",
    "/network/ipam/prefix/30",
    f"/network/ipam/prefix/10?edit={demo_data.FEATURED6_ADDRESS}",
    "/network/ipam/prefix/10/export",
    "/network/discovery/ipv6",
]

#: routes that are not pages (downloads, redirects out, the logout) - visited for status only, no screenshot
NO_SCREENSHOT = re.compile(r"/(logout|export|download|\.csv|\.json|bundle|sw\.js|manifest\.json)")

MAX_CRAWL_PER_ACCOUNT = 250

#: pages a lower account must NOT be served: it is sent somewhere else (a redirect with a sentence) or answers 401/403/404 (account -> paths)
REFUSED = {
    # (Q280) /subnets/add6 is the IPv6 twin of /subnets/add: an administrator with every subnet only, and a 404 while IPv6 is off
    "tour_viewer": [
        "/settings/kea",
        "/settings/alerts",
        "/getting-started",
        "/users",
        "/subnets/add",
        "/subnets/add6",
        "/subnets/import-isc6",
        "/subnets/import-windows6",
    ],
    "tour_admin_scoped": ["/subnets/add", "/subnets/add6", "/subnets/import-isc6", "/subnets/import-windows6"],
    "tour_admin_all": ["/subnets/import-isc6", "/subnets/import-windows6"],
}


def _app():
    app = getattr(e2e, "LIVE_APP", None)
    assert app is not None, "conftest.live_server publishes the app as LIVE_APP for the tour"
    return app


def _slug(url: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", url).strip("_")[:120] or "root"


def _routes(app) -> list[tuple[str, str]]:
    """(endpoint, concrete path) for every GET rule, with sample arguments; a rule whose converter has no sample is listed as skipped."""
    out, skipped = [], []
    for rule in app.url_map.iter_rules():
        if "GET" not in (rule.methods or ()):
            continue
        if rule.endpoint == "static" or rule.rule.startswith("/static/") or "<path:" in rule.rule:
            continue
        samples = {**SAMPLE_ARGS, **ENDPOINT_ARGS.get(rule.endpoint, {})}
        missing = [a for a in rule.arguments if a not in samples]
        if missing:
            skipped.append((rule.endpoint, rule.rule, missing))
            continue
        names = sorted(rule.arguments)
        choices = [samples[a] if isinstance(samples[a], tuple) else (samples[a],) for a in names]
        built = False
        for combo in itertools.product(*choices):
            try:
                with app.test_request_context():
                    from flask import url_for

                    path = url_for(rule.endpoint, **dict(zip(names, combo, strict=True)))
            except Exception:  # a value this rule has no variant for (the other `source`)
                continue
            built = True
            out.append((rule.endpoint, path))
        if not built:
            skipped.append((rule.endpoint, rule.rule, ["url_for failed for every sample"]))
    _routes.skipped = skipped
    return sorted(set(out), key=lambda t: t[1])


@pytest.fixture(scope="module", autouse=True)
def _accounts(live_server):
    from jen.models.db import jen_db
    from jen.models.user import hash_password

    with jen_db() as db, db.cursor() as cur:
        for name, (role, access) in ACCOUNTS.items():
            if name == "superadmin":
                continue
            cur.execute("DELETE FROM users WHERE username=%s", (f"tour_{name}",))
            cur.execute(
                "INSERT INTO users (username, password, role, subnet_access, must_change_password) VALUES (%s, %s, %s, %s, 0)",
                (f"tour_{name}", hash_password(TOUR_PASSWORD), role, access),
            )
    yield
    with jen_db() as db, db.cursor() as cur:
        cur.execute("DELETE FROM users WHERE username LIKE 'tour\\_%'")


@pytest.fixture(scope="module", autouse=True)
def _ipv6(live_server):
    """(Q286, KH) IPv6 on the way an operator turns it on: the `ipv6_enabled` setting, `[kea6]` and `[subnets6]` through the config's own writer,
    a fake kea-dhcp6 that holds `demo_data.kea6_config()`, and the demo network's IPv6 leases, reservations and IPAM entries. Put back after."""
    from jen.config import app_config
    from jen.models.db import jen_db, kea_db
    from jen.models.user import set_global_setting

    assert e2e.DATASET == "demo", "the GUI tour needs JEN_E2E_DATASET=demo (.github/workflows/tests.yml sets it)"
    kea6 = FakeKeaServer()
    kea6.responses["config-get"] = {"result": 0, "arguments": {"Dhcp6": demo_data.kea6_config()}}
    kea6.responses["version-get"] = {
        "result": 0,
        "text": demo_data.KEA_VERSION,
        "arguments": {"extended": demo_data.KEA_VERSION},
    }
    kea6.start()
    set_global_setting("ipv6_enabled", "true")
    app_config.write_value("kea6", "api_url", f"http://127.0.0.1:{kea6.port}", reload=False)
    app_config.write_subnets6(demo_data.SUBNETS6)
    # an IPv6 change needs a server that takes one (an SSH host, or kea-dhcp6 on Live API, and a server whose kea-dhcp4 is Read-only never has one):
    # without it the add-subnet page is a redirect with a sentence
    for key in ("config_transport", "config_transport6"):
        app_config.write_value("kea", key, "api", reload=True, typed={"kea"})
    with kea_db() as db:
        demo_data.seed6(db)
    with jen_db() as db, db.cursor() as cur:
        demo_data.seed_ipam6(cur)
    yield
    set_global_setting("ipv6_enabled", "false")
    for key in ("config_transport", "config_transport6"):
        app_config.write_value("kea", key, "", reload=True, typed={"kea"})
    app_config.write_subnets6({})
    kea6.stop()


def _failing(r: dict) -> bool:
    """What fails the tour for any account: a 5xx on the page or on any request it made, an uncaught page error, a failure marker, a navigation that broke."""
    return bool(
        (r.get("status") or 0) >= 500
        or r.get("markers")
        or r.get("page_errors")
        or r.get("error")
        or r.get("server_errors")
    )


def _client_mac() -> str | None:
    from jen.models.db import kea_db

    with kea_db() as db, db.cursor() as cur:
        cur.execute("SELECT HEX(hwaddr) AS h FROM lease4 WHERE hwaddr IS NOT NULL ORDER BY expire DESC LIMIT 1")
        row = cur.fetchone()
    if not row:
        return None
    h = row["h"] if isinstance(row, dict) else row[0]
    return ":".join(h[i : i + 2].lower() for i in range(0, 12, 2)) if h and len(h) == 12 else None


def _visit(page, base_url, path, console, errors, server_errors):
    console.clear()
    errors.clear()
    server_errors.clear()
    started = time.monotonic()
    try:
        resp = page.goto(f"{base_url}{path}", wait_until="load", timeout=30000)
        status = resp.status if resp is not None else None
    except Exception as e:  # a navigation failure is a finding, not a crash of the tour
        ms = int((time.monotonic() - started) * 1000)
        if DOWNLOAD_STARTS in str(e):
            return {"status": None, "download": True, "ms": ms, "title": "(a file download)"}
        return {"status": None, "error": f"navigation: {e}"[:300], "ms": ms}
    with contextlib.suppress(Exception):  # a long poll is not "still loading"
        page.wait_for_load_state("networkidle", timeout=8000)
    ms = int((time.monotonic() - started) * 1000)
    text = page.evaluate("() => document.body ? document.body.innerText : ''")
    markers = [m for m in FAILURE_MARKERS if m in text]
    links = page.evaluate(
        "() => [...document.querySelectorAll('a[href]')].map(a => a.getAttribute('href')).filter(h => h && h.startsWith('/') && !h.startsWith('//'))"
    )
    return {
        "status": status,
        "final_url": page.url.replace(base_url, ""),
        "ms": ms,
        "markers": markers,
        "console_errors": list(console)[:5],
        "page_errors": list(errors)[:5],
        "server_errors": list(server_errors)[:5],
        "title": page.title()[:80],
        "links": sorted(set(links)),
    }


def _tour(browser, base_url, username, password, routes):
    ctx = browser.new_context(viewport=DESKTOP, device_scale_factor=1)
    page = ctx.new_page()
    console, errors = [], []
    page.on(
        "console",
        lambda m: console.append(m.text[:200]) if m.type == "error" and not CONSOLE_NOISE.match(m.text) else None,
    )
    page.on("pageerror", lambda e: errors.append(str(e)[:200]))
    # a 5xx answered to ANY request the page makes (an XHR, an htmx swap, a script) is a failure; the console line the browser writes for it is filtered as noise above
    server_errors = []
    page.on(
        "response",
        lambda r: server_errors.append(f"{r.status} {r.url.replace(base_url, '')}"[:200]) if r.status >= 500 else None,
    )
    # the account must really be signed in: the dashboard, never /login (which answers 200 too)
    login(page, base_url, username, password, re.compile(r"^https?://[^/]+/$"))
    rows = []
    seen = set()
    queue = [(ep, p) for ep, p in routes]
    crawled = 0
    if username == ADMIN_USERNAME:
        for row in _reviews(page, base_url, console, errors, server_errors):
            rows.append(row)
            seen.add(row["path"])
    while queue:
        endpoint, path = queue.pop(0)
        if path in seen:
            continue
        seen.add(path)
        r = _visit(page, base_url, path, console, errors, server_errors)
        r.update(endpoint=endpoint, path=path)
        shot = None
        if not NO_SCREENSHOT.search(path) and r.get("status") not in (None, 302, 303):
            folder = os.path.join(TOUR_DIR, username)
            os.makedirs(folder, exist_ok=True)
            shot = os.path.join(folder, _slug(path) + ".png")
            try:
                page.screenshot(path=shot, full_page=False)
            except Exception:
                shot = None
        r["screenshot"] = os.path.relpath(shot, ROOT) if shot else None
        rows.append(r)
        if endpoint != "(crawl)":
            for link in r.pop("links", []):
                if link not in seen and crawled < MAX_CRAWL_PER_ACCOUNT and not NO_SCREENSHOT.search(link):
                    queue.append(("(crawl)", link))
                    crawled += 1
        else:
            r.pop("links", None)
    ctx.close()
    return rows


def _reviews(page, base_url, console, errors, server_errors) -> list[dict]:
    """(Q286, KH) Each import's review page, opened with a plan: the upload page's own form with a fixture file, then the address it lands on. One upload
    at a time, so each review is the one of the file just uploaded (the IPv4 and the IPv6 plan of a session are kept beside each other)."""
    rows = []
    for source, field, name in REVIEW_UPLOADS:
        page.goto(f"{base_url}/subnets/import-{source}", wait_until="load", timeout=30000)
        page.set_input_files(f'input[name="{field}"]', os.path.join(FIXTURES, name))
        page.get_by_role("button", name="Upload & Review").click()
        page.wait_for_load_state("load")
        with contextlib.suppress(Exception):
            page.wait_for_url(re.compile(rf"/subnets/import-{source}/review"), timeout=15000)
        landed = page.url.replace(base_url, "")
        r = _visit(page, base_url, landed, console, errors, server_errors)
        r.pop("links", None)
        r.update(endpoint=f"review:{source}", path=landed, review_of=source)
        folder = os.path.join(TOUR_DIR, ADMIN_USERNAME)
        os.makedirs(folder, exist_ok=True)
        shot = os.path.join(folder, _slug(f"review_{source}") + ".png")
        page.screenshot(path=shot, full_page=False)
        r["screenshot"] = os.path.relpath(shot, ROOT)
        rows.append(r)
    return rows


def _write_report(report: dict):
    os.makedirs(TOUR_DIR, exist_ok=True)
    with open(os.path.join(TOUR_DIR, "report.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, indent=1, default=str)
    lines = [
        "# GUI tour",
        "",
        f"routes: {report['route_count']}; skipped (no sample argument): {len(report['skipped'])}",
        "",
    ]
    for account, rows in report["accounts"].items():
        bad = [r for r in rows if _failing(r)]
        lines += [
            f"## {account}: {len(rows)} pages, {len(bad)} failing",
            "",
            "| status | ms | path | title | errors |",
            "|---|---|---|---|---|",
        ]
        for r in rows:
            errs = "; ".join(
                r.get("markers", [])
                + r.get("server_errors", [])
                + r.get("page_errors", [])
                + r.get("console_errors", [])
                + ([r["error"]] if r.get("error") else [])
            )
            shown = "download" if r.get("download") else r.get("status")
            lines.append(f"| {shown} | {r.get('ms')} | `{r['path']}` | {r.get('title', '')} | {errs[:160]} |")
        lines.append("")
    lines += ["## skipped routes (no sample argument)", ""] + [
        f"- `{rule}` ({ep}): {miss}" for ep, rule, miss in report["skipped"]
    ]
    with open(os.path.join(TOUR_DIR, "report.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def test_every_get_route_renders_for_every_account(browser, base_url):
    app = _app()
    routes = _routes(app)
    mac = _client_mac()
    if mac:
        routes += [
            ("client", f"/client?q={mac}"),
            ("explain", f"/tools/explain?mac={mac}&subnet=10"),
            ("trace", f"/tools/trace?mac={mac}&server=1"),
        ]
    routes += [
        ("not-found", "/this-page-does-not-exist"),
        ("leases-filtered", "/leases?subnet=10"),
        ("problems-filtered", "/problems?server=1&kind=nak"),
        # the DDNS tabs and the other tabbed pages are links the crawl does not always reach
        ("ddns-naming", "/ddns?tab=naming"),
        ("ddns-d2config", "/ddns?tab=d2config"),
        ("ddns-verify", "/ddns?tab=verify"),
        # (Q286, KH) the IPv6 halves of the pages, which the url_map does not name, and the IPv6 client's own pages
        ("client-v6", f"/client?q={demo_data.FEATURED6_ADDRESS}"),
        ("client-duid", f"/client?q=duid:{demo_data.FEATURED6_DUID}"),
        ("explain-v6", f"/tools/explain?duid={demo_data.FEATURED6_DUID}&subnet6=10"),
        ("trace-v6", f"/tools/trace?duid={demo_data.FEATURED6_DUID}&server=1"),
        *(("ipv6", path) for path in IPV6_PAGES),
    ]
    report = {"route_count": len(routes), "skipped": _routes.skipped, "accounts": {}}
    report["accounts"][ADMIN_USERNAME] = _tour(browser, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, routes)
    for name in ACCOUNTS:
        if name == "superadmin":
            continue
        report["accounts"][f"tour_{name}"] = _tour(browser, base_url, f"tour_{name}", TOUR_PASSWORD, routes)
    _write_report(report)

    # a refusal is asserted, not only recorded: a lower account that is handed an admin page with a 200 is a finding, and the tour would otherwise call it a pass
    for account, paths in REFUSED.items():
        by_path = {r["path"]: r for r in report["accounts"][account]}
        for path in paths:
            assert path in by_path, f"{account} was never sent to {path}: the refusal check needs the route in the tour"
            r = by_path[path]
            assert r.get("final_url") != path or (r.get("status") in (401, 403, 404)), (
                f"{account} was served {path} (status {r.get('status')}, ended at {r.get('final_url')})"
            )

    # (Q286, KH) every page that exists only with IPv6 on was served to the superadmin, and every import review was a review (not the upload page it came from)
    admin = {r["path"]: r for r in report["accounts"][ADMIN_USERNAME]}
    missed = []
    for path in IPV6_PAGES:
        r = admin.get(path)
        if r is None or not (r.get("download") or (r.get("status") == 200 and r.get("final_url") == path)):
            missed.append(f"{path}: {None if r is None else (r.get('status'), r.get('final_url'))}")
    reviews = {r["review_of"]: r for r in report["accounts"][ADMIN_USERNAME] if "review_of" in r}
    for source, _field, _name in REVIEW_UPLOADS:
        r = reviews.get(source)
        if r is None or r.get("status") != 200 or f"/subnets/import-{source}/review" not in r.get("final_url", ""):
            missed.append(f"review of {source}: {None if r is None else (r.get('status'), r.get('final_url'))}")
    assert not missed, "pages the tour must open with IPv6 on were not served to the superadmin:\n" + "\n".join(missed)

    failures = []
    # every GET route must have a sample for its converters: a route the tour cannot build is a page nobody opened
    assert not _routes.skipped, f"routes with no sample argument - add them to SAMPLE_ARGS: {_routes.skipped}"
    for account, rows in report["accounts"].items():
        for r in rows:
            if _failing(r):
                failures.append(
                    f"{account} {r['path']}: status {r.get('status')} {r.get('markers')} {r.get('server_errors')} "
                    f"{r.get('page_errors')} {r.get('error', '')}"
                )
    assert not failures, (
        "pages that failed for some account (the full tour is in artifacts/tour/report.md):\n"
        + "\n".join(failures[:60])
    )

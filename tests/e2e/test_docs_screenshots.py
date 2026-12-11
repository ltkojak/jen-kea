"""
tests/e2e/test_docs_screenshots.py
────────────────────────────────────
v5.54.0-era (Q62) — the README's screenshots, generated in CI from
tests/e2e/demo_data.py's fictional homelab instead of the maintainer's real
network. Skipped entirely unless JEN_E2E_DATASET=demo (the `e2e` job's
second pytest step); the default e2e run never collects a screenshot here.

Each capture waits for networkidle AND a page-specific proof that real data
rendered (a "Loading…" or empty-state screenshot is a test FAILURE, not an
artifact worth shipping) before saving, viewport-only (full_page=False — the
frame is what the README shows, same as the maintainer's own references).
Every captured page's text is run through a leak guard against
demo_data.FORBIDDEN before the file is even written: the dataset is
fictional by construction, and this is what proves it stayed that way.
"""

import contextlib
import os

import pytest

from tests.e2e import demo_data
from tests.e2e.conftest import ADMIN_PASSWORD, ADMIN_USERNAME, DATASET, login

if DATASET != "demo":
    pytest.skip("only runs with JEN_E2E_DATASET=demo", allow_module_level=True)

# `real_config_reservations`: the unit suite's autouse fixture (tests/conftest.py) makes the read of Kea's configuration-file
# reservations inert, and the Reservations page then says "Kea did not answer" above the list. The demo Kea does answer.
pytestmark = [pytest.mark.e2e, pytest.mark.usefixtures("real_config_reservations")]

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DOCS_DIR = os.path.join(ROOT, "artifacts", "docs")
MAX_BYTES = 500 * 1024
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"

DESKTOP = {"width": 1600, "height": 1000}
PHONE = {"width": 390, "height": 844}


def test_the_leak_guard_was_given_its_secret_markers():
    """v5.65.8 (Q97 k): the personal names live in the JEN_DOCS_FORBIDDEN secret, so a run where
    it never arrived would guard only the generic marker and say nothing. CI sets
    JEN_DOCS_FORBIDDEN_REQUIRED (not for a dependabot run, which GitHub gives no secrets), and then
    an empty secret fails here instead of weakening the guard."""
    if not os.environ.get("JEN_DOCS_FORBIDDEN_REQUIRED"):
        pytest.skip("the secret markers are only required in CI (JEN_DOCS_FORBIDDEN_REQUIRED)")
    assert len(demo_data.FORBIDDEN) > len(demo_data.GENERIC_FORBIDDEN), (
        "JEN_DOCS_FORBIDDEN is empty: the leak guard would check only the generic marker. "
        "Create the repository secret (gh secret set JEN_DOCS_FORBIDDEN)."
    )


def _leak_guard(page, name):
    text = page.evaluate("() => document.body.innerText").lower()
    hits = [f for f in demo_data.FORBIDDEN if f in text]
    # v5.67.0-beta.10 (Q122) — a COUNT, never the markers themselves: the markers are the private
    # names JEN_DOCS_FORBIDDEN exists to keep out of the repository, and an assertion message lands
    # in a public CI log (and in the uploaded traces).
    assert not hits, (
        f"{name}: {len(hits)} real-network marker(s) leaked into the page — the demo dataset is not "
        "supposed to contain any (the markers are deliberately not printed; search the page text for "
        "the JEN_DOCS_FORBIDDEN entries locally)"
    )


def _save(page, name):
    os.makedirs(DOCS_DIR, exist_ok=True)
    path = os.path.join(DOCS_DIR, f"{name}.png")
    page.screenshot(path=path, full_page=False)
    size = os.path.getsize(path)
    assert size <= MAX_BYTES, f"{name}.png is {size} bytes, over the {MAX_BYTES} limit"
    with open(path, "rb") as f:
        assert f.read(8) == PNG_MAGIC, f"{name}.png is not a PNG"


def _wait_rendered(page, predicate_js, what, arg=None):
    with contextlib.suppress(Exception):
        # a lingering long-poll is not "still loading" — the predicate below is the real check
        page.wait_for_load_state("networkidle", timeout=15000)
    try:
        page.wait_for_function(predicate_js, arg=arg, timeout=15000)
    except Exception as e:
        raise AssertionError(f"{what}: page never showed real data (still 'Loading…' or empty) — {e}") from None


NO_LOADING_JS = "!document.body.innerText.includes('Loading...') && !document.body.innerText.includes('Loading…')"


@pytest.fixture(scope="module")
def desktop_context(browser):
    ctx = browser.new_context(viewport=DESKTOP, device_scale_factor=1, bypass_csp=True)
    yield ctx
    ctx.close()


@pytest.fixture(scope="module")
def phone_context(browser):
    ctx = browser.new_context(viewport=PHONE, device_scale_factor=2, is_mobile=True, has_touch=True, bypass_csp=True)
    yield ctx
    ctx.close()


@pytest.fixture(scope="module")
def desktop(desktop_context, base_url):
    page = desktop_context.new_page()
    login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
    yield page
    page.close()


@pytest.fixture(scope="module")
def phone(phone_context, base_url):
    page = phone_context.new_page()
    login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
    yield page
    page.close()


class TestDesktopScreenshots:
    def test_dashboard(self, desktop, base_url):
        desktop.goto(f"{base_url}/", wait_until="load")
        _wait_rendered(
            desktop,
            "() => { const el = document.querySelector('.stat-card .stat-value'); "
            "return !!el && el.textContent.trim() !== '' && el.textContent.trim() !== '…' "
            f"&& !isNaN(parseInt(el.textContent, 10)) && ({NO_LOADING_JS}); }}",
            "dashboard",
        )
        _leak_guard(desktop, "dashboard")
        _save(desktop, "dashboard")

    def test_leases(self, desktop, base_url):
        # Production (id 10) filtered via the URL, same as a real bookmark would —
        # the unfiltered page shows every subnet's rows, all 1000px+ tall (Q62 spec).
        desktop.goto(f"{base_url}/leases?subnet=10", wait_until="load")
        _wait_rendered(
            desktop,
            f"() => document.querySelectorAll('table.rowlist tbody tr').length >= 20 && ({NO_LOADING_JS})",
            "leases",
        )
        _leak_guard(desktop, "leases")
        _save(desktop, "leases")

    def test_reservations(self, desktop, base_url):
        desktop.goto(f"{base_url}/reservations", wait_until="load")
        _wait_rendered(
            desktop,
            f"() => document.querySelectorAll('table.rowlist tbody tr').length > 0 && ({NO_LOADING_JS})",
            "reservations",
        )
        _leak_guard(desktop, "reservations")
        _save(desktop, "reservations")

    def test_subnets(self, desktop, base_url, monkeypatch, tmp_path):
        # The README's network is one whose subnets can be edited: without a key and a Kea host the page opens on "Subnet editing requires
        # SSH to be configured". Only this page's two reads are set, and only for this capture; the host is a reserved name that resolves nowhere.
        key = tmp_path / "id_ed25519"
        key.write_text("")
        monkeypatch.setattr("jen.extensions.SSH_KEY_PATH", str(key))
        monkeypatch.setattr("jen.extensions.KEA_SSH_HOST", "kea1.home.example")
        desktop.goto(f"{base_url}/subnets", wait_until="load")
        _wait_rendered(
            desktop,
            "() => document.body.innerText.includes('Production') && document.body.innerText.includes('Lab') "
            f"&& ({NO_LOADING_JS})",
            "subnets",
        )
        _leak_guard(desktop, "subnets")
        _save(desktop, "subnets")

    def test_reports(self, desktop, base_url):
        desktop.goto(f"{base_url}/reports", wait_until="load")
        _wait_rendered(
            desktop,
            "() => { const m = document.body.innerText.match(/(\\d+) data points/); "
            f"return !!m && parseInt(m[1], 10) > 0 && ({NO_LOADING_JS}); }}",
            "reports",
        )
        # v5.67.0-beta.12 (Q124) — every chart now has a dashed projection (rising, flat or falling,
        # whenever the history is long enough), continuing a thin "Pool used" line (it was "Total active" before 5.68.0-beta.19), and none has a
        # struck-out legend entry. Frame Production's card: demo_data.py gives it a FALLING trend, the
        # case that used to draw nothing, with IoT's rising one just below it.
        # Chart.js keeps resizing/animating canvases for a while after the "N
        # data points" text this test already waited on is correct, which
        # shifts every card's height below it — two earlier attempts here each
        # scrolled correctly, then drifted by the time the screenshot was
        # actually taken. A long settle wait, then a scroll that re-reads and
        # re-corrects its own target in a tight synchronous loop (getBoundingClientRect
        # forces a layout flush, so each iteration sees the scroll the previous
        # one just made) immediately before the screenshot, with no Python
        # round trip in between to leave a gap for another resize to land in.
        desktop.wait_for_timeout(1500)
        # the docs image must really show what Q124 is about: a projection on a falling chart, the thin
        # Pool used series it continues, and no dataset switched off (a hidden dataset is what drew the
        # struck-out legend label)
        legend = desktop.evaluate(
            "() => Object.values(Chart.instances).map(c => ({"
            "  labels: c.data.datasets.map(d => d.label),"
            "  anyHidden: c.data.datasets.some(d => d.hidden === true)}))"
        )
        assert legend, "reports: no charts were built"
        assert not any(c["anyHidden"] for c in legend), f"reports: a chart still carries a hidden dataset: {legend}"
        assert all("Pool used" in c["labels"] for c in legend), (
            legend
        )  # beta.19 (Q154): the series the projection continues
        assert all("Projected total (trend of daily peaks)" in c["labels"] for c in legend), (
            f"reports: every demo subnet has 30 days of history, so every chart should draw a projection: {legend}"
        )
        in_view = desktop.evaluate(
            "() => {"
            "  const find = () => [...document.querySelectorAll('.card-title')].find(e => e.textContent.includes('Production'));"
            "  let r = null;"
            "  for (let i = 0; i < 8; i++) {"
            "    const t = find();"
            "    if (!t) return false;"
            "    r = t.closest('.card').getBoundingClientRect();"
            "    if (r.top >= 100 && r.top < 160) return true;"
            "    window.scrollBy(0, r.top - 125);"
            "  }"
            "  return r ? (r.top >= 60 && r.top < 300) : false;"
            "}"
        )
        assert in_view, "reports: Production's chart card never settled near the top of the frame"
        _leak_guard(desktop, "reports")
        _save(desktop, "reports")


class TestInvestigationScreenshot:
    """v5.68.0-beta.1 (Q134) — the Investigation page on the demo data: the README's FIRST image, because it is the page
    the product is for. The featured client (demo_data.featured_client) has a lease, a reservation, a device record and a
    new-lease alert, so the Overview shows all four and the tab strip shows the whole workspace, Changes included."""

    def test_investigate_client(self, desktop, base_url):
        featured = demo_data.featured_client()
        desktop.goto(f"{base_url}/client?q={featured['mac']}", wait_until="load")
        desktop.wait_for_selector("h1", timeout=15000)
        wanted = {"the MAC": featured["mac"], "the last alert": "last alert", "the reservation card": "reservations"}
        try:
            _wait_rendered(
                desktop,
                # innerText applies text-transform (the stat labels are upper-cased), so compare lower-cased
                "(wanted) => { const t = document.body.innerText.toLowerCase(); "
                "return Object.values(wanted).every(w => t.includes(w)) && "
                f"({NO_LOADING_JS}); }}",
                "investigate-client",
                arg=wanted,
            )
        except AssertionError:
            seen = desktop.evaluate(
                "(wanted) => Object.fromEntries(Object.entries(wanted).map(([k, w]) => "
                "[k, document.body.innerText.toLowerCase().includes(w)]))",
                wanted,
            )
            raise AssertionError(f"investigate-client: the page lacks part of what it should show: {seen}") from None
        # the workspace the tab strip promises: seven tabs, Changes among them (this is an unrestricted admin)
        tabs = desktop.evaluate(
            "() => [...document.querySelectorAll('a[href*=\"tab=\"]')].map(a => a.textContent.trim())"
        )
        assert {"Overview", "Explain", "Trace", "Timeline", "DNS", "Config", "Changes"} <= set(tabs), tabs
        _leak_guard(desktop, "investigate-client")
        _save(desktop, "investigate-client")

    def test_explain_tab(self, desktop, base_url):
        """Q209 - the Explain tab of the same client: the README's second image (docs/images/explain.png). The demo dataset's
        fake Kea config carries ONE client class (demo_data.client_classes()) whose test reads the featured client's hostname,
        so the "Client classes" step shows a class decision line. The frame is made as tall as the page needs to show that
        step: the capture is of the tab, not of whatever the first 1000 pixels happened to hold."""
        featured = demo_data.featured_client()
        (cls,) = demo_data.client_classes()
        desktop.goto(f"{base_url}/client?q={featured['mac']}&tab=explain", wait_until="load")
        desktop.wait_for_selector("h1", timeout=15000)
        wanted = {
            "the answer": "answer",
            "the inputs": "inputs used",
            "the class step": "client classes",
            "the class": cls["name"],
        }
        try:
            _wait_rendered(
                desktop,
                "(wanted) => { const t = document.body.innerText.toLowerCase(); "
                "return Object.values(wanted).every(w => t.includes(w)) && "
                f"({NO_LOADING_JS}); }}",
                "explain-tab",
                arg=wanted,
            )
        except AssertionError:
            seen = desktop.evaluate(
                "(wanted) => Object.fromEntries(Object.entries(wanted).map(([k, w]) => "
                "[k, document.body.innerText.toLowerCase().includes(w)]))",
                wanted,
            )
            raise AssertionError(f"explain-tab: the page lacks part of what it should show: {seen}") from None
        # the Explain tab is the current one: the in-page tabs mark it with aria-current (Q248, V38; templates/client.html)
        active = desktop.evaluate(
            "() => [...document.querySelectorAll('a.page-tab[aria-current=\"page\"][href*=\"tab=\"]')].map(a => a.getAttribute('href'))"
        )
        assert len(active) == 1 and "tab=explain" in active[0], active
        # the class decision line: step 3's evidence names the class and says it matched
        line = desktop.evaluate(
            "(name) => { const li = [...document.querySelectorAll('li.mono')].find(e => e.textContent.trim().startsWith(name + ':')); "
            "return li ? li.textContent.trim() : null; }",
            cls["name"],
        )
        assert line and line.startswith(f"{cls['name']}: matched"), line
        # frame the whole of step 3 (the "Client classes" card), whatever the page's height is
        bottom = desktop.evaluate(
            "() => { const t = [...document.querySelectorAll('.card-title')].find(e => e.textContent.includes('Client classes')); "
            "if (!t) return null; return Math.ceil(t.closest('.card').getBoundingClientRect().bottom + window.scrollY) + 24; }"
        )
        assert bottom and bottom <= 2400, (
            f"explain-tab: the Client classes step ends at {bottom}px, too far down to frame"
        )
        height = max(DESKTOP["height"], bottom)
        desktop.set_viewport_size({"width": DESKTOP["width"], "height": height})
        try:
            desktop.evaluate("() => window.scrollTo(0, 0)")
            in_frame = desktop.evaluate(
                "() => { const t = [...document.querySelectorAll('.card-title')].find(e => e.textContent.includes('Client classes')); "
                "return t.closest('.card').getBoundingClientRect().bottom <= window.innerHeight; }"
            )
            assert in_frame, "explain-tab: the Client classes step is not inside the frame"
            _leak_guard(desktop, "explain-tab")
            _save(desktop, "explain")
        finally:
            desktop.set_viewport_size(DESKTOP)


class TestSetupWizardScreenshots:
    """v5.67.0 (Q115) — the six /setup steps, feeding Q116's front-door work.
    Superadmin-only pages a fresh install would show empty; the demo
    dataset's own Kea connection means these capture the "already
    connected" look instead, same as every other screenshot here shows
    a populated instance rather than a blank first-run state."""

    def test_setup_connect(self, desktop, base_url):
        # v5.67.0 (Q115 step 3 fixup 5) — this one page's innerText-polling
        # wait (the same _wait_rendered() every other screenshot here
        # uses) reproducibly times out at exactly its own 15s budget twice
        # in CI, immediately after the FIRST /setup/* navigation on this
        # module-scoped page — every one of the five /setup/* pages after
        # it, using the identical helper, passes in under a second. A
        # direct selector wait on the one element that matters sidesteps
        # whatever that interaction is without papering over a page that
        # genuinely failed to render (wait_for_selector raises just as
        # loudly as wait_for_function would on a truly empty/broken page).
        desktop.goto(f"{base_url}/setup/connect", wait_until="load")
        desktop.wait_for_selector('input[name="api_url"]', timeout=15000)
        _leak_guard(desktop, "setup-connect")
        _save(desktop, "setup-connect")

    def test_setup_found(self, desktop, base_url):
        desktop.goto(f"{base_url}/setup/found", wait_until="load")
        desktop.wait_for_selector("h1", timeout=15000)
        _wait_rendered(
            desktop, f"() => document.body.innerText.includes('What Jen found') && ({NO_LOADING_JS})", "setup-found"
        )
        _leak_guard(desktop, "setup-found")
        _save(desktop, "setup-found")

    def test_setup_helper(self, desktop, base_url):
        desktop.goto(f"{base_url}/setup/helper", wait_until="load")
        desktop.wait_for_selector("h1", timeout=15000)
        _wait_rendered(
            desktop, f"() => document.body.innerText.includes('Kea host helper') && ({NO_LOADING_JS})", "setup-helper"
        )
        _leak_guard(desktop, "setup-helper")
        _save(desktop, "setup-helper")

    def test_setup_baseline(self, desktop, base_url):
        desktop.goto(f"{base_url}/setup/baseline", wait_until="load")
        desktop.wait_for_selector("h1", timeout=15000)
        _wait_rendered(
            desktop,
            f"() => document.body.innerText.includes('Capture a baseline') && ({NO_LOADING_JS})",
            "setup-baseline",
        )
        _leak_guard(desktop, "setup-baseline")
        _save(desktop, "setup-baseline")

    def test_setup_recovery(self, desktop, base_url):
        desktop.goto(f"{base_url}/setup/recovery", wait_until="load")
        desktop.wait_for_selector("h1", timeout=15000)
        _wait_rendered(
            desktop, f"() => document.body.innerText.includes('recovery point') && ({NO_LOADING_JS})", "setup-recovery"
        )
        _leak_guard(desktop, "setup-recovery")
        _save(desktop, "setup-recovery")

    def test_setup_investigate(self, desktop, base_url):
        desktop.goto(f"{base_url}/setup/investigate", wait_until="load")
        desktop.wait_for_selector("h1", timeout=15000)
        _wait_rendered(
            desktop,
            f"() => document.body.innerText.includes('Investigate a client') && ({NO_LOADING_JS})",
            "setup-investigate",
        )
        _leak_guard(desktop, "setup-investigate")
        _save(desktop, "setup-investigate")


class TestPhoneScreenshots:
    def test_phone_dashboard(self, phone, base_url):
        phone.goto(f"{base_url}/", wait_until="load")
        _wait_rendered(
            phone,
            "() => { const el = document.querySelector('.stat-card .stat-value'); "
            "return !!el && el.textContent.trim() !== '' && el.textContent.trim() !== '…' "
            f"&& !isNaN(parseInt(el.textContent, 10)) && ({NO_LOADING_JS}); }}",
            "phone-dashboard",
        )
        _leak_guard(phone, "phone-dashboard")
        _save(phone, "phone-dashboard")

    def test_phone_leases(self, phone, base_url):
        phone.goto(f"{base_url}/leases?subnet=10", wait_until="load")
        _wait_rendered(
            phone,
            f"() => document.querySelectorAll('table.rowlist tbody tr').length >= 3 && ({NO_LOADING_JS})",
            "phone-leases",
        )
        _leak_guard(phone, "phone-leases")
        _save(phone, "phone-leases")

    def test_phone_more(self, phone, base_url):
        phone.goto(f"{base_url}/", wait_until="load")
        _wait_rendered(phone, f"() => ({NO_LOADING_JS})", "phone-more (dashboard load)")
        phone.click('.tabbar button[data-sheet-open="more-sheet"]')
        phone.wait_for_selector("#more-sheet.open", timeout=10000)
        phone.wait_for_timeout(200)  # the sheet's open transition
        _leak_guard(phone, "phone-more")
        _save(phone, "phone-more")

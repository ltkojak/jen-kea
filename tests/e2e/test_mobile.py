"""
tests/e2e/test_mobile.py
────────────────────────
v5.51.0 (Q58) — the phone screenshot job.

Two jobs in one file:

1. Every GET page in PAGES is opened at 390 x 844 (device scale 2, a phone), checked
   for horizontal overflow and small tap targets, and saved as a full-page
   screenshot to artifacts/mobile/<page>.png. A desktop pass at 1440 x 900 saves
   artifacts/desktop/<page>.png. The `e2e` job uploads both directories on EVERY
   run (not only on failure) — the maintainer reviews them on the phone.
2. The foundation patterns in base.html (tab bar, More sheet, rowlist, filter
   sheet, action overflow, Select mode, chip rows) are driven against a small
   synthetic DOM, so they are tested before any page has been converted to use them.

These contexts open with bypass_csp=True: the suite tests LAYOUT here, and the
nonce-only CSP forbids the page.evaluate() the synthetic DOM needs. The journeys
in the other files keep the CSP on.
"""

import pathlib
import re

import pytest
from playwright.sync_api import expect

from jen.services import theme as thememod
from tests.e2e.conftest import ADMIN_PASSWORD, ADMIN_USERNAME, login
from tests.e2e.pages import plugin_pages
from tests.e2e.test_core_journeys import _seed_active_lease

pytestmark = pytest.mark.e2e

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
MOBILE_DIR = ROOT / "artifacts" / "mobile"
DESKTOP_DIR = ROOT / "artifacts" / "desktop"

PHONE = {"width": 390, "height": 844}
DESKTOP = {"width": 1440, "height": 900}
MIN_TAP = 44
CLIENT_MAC = "aa:bb:cc:dd:ee:01"  # the client the journeys' own lease seed creates

# name -> path. Every nav destination, the Q41-Q49 tools, Getting started, each
# Settings page, a subnet edit form and the HA maintenance chooser.
PAGES = [
    ("dashboard", "/"),
    ("leases", "/leases"),
    ("reservations", "/reservations"),
    ("devices", "/devices"),
    ("reports", "/reports"),
    ("subnets", "/subnets"),
    ("servers", "/servers"),
    ("ddns", "/ddns"),
    ("health", "/health-center"),
    ("explain", "/tools/explain"),
    ("doctor", "/tools/doctor"),
    ("timeline", "/timeline"),
    ("trace", "/tools/trace"),
    ("reconcile", "/ddns/reconcile"),
    ("getting-started", "/getting-started"),
    ("about", "/about"),
    ("profile", "/profile"),
    ("saved-searches", "/saved-searches"),
    ("navigation", "/navigation"),  # v7.2.0-beta.1 (Q243)
    ("settings-home", "/settings"),
    ("settings-kea", "/settings/kea"),
    ("settings-databases", "/settings/databases"),
    ("settings-security", "/settings/security"),
    ("settings-alerts", "/settings/alerts"),
    ("settings-appearance", "/settings/appearance"),
    ("settings-system", "/settings/system"),
    ("settings-logs", "/settings/logs"),
    ("settings-users", "/settings/users"),
    ("settings-api-keys", "/settings/api-keys"),
    ("subnet-edit", "/subnets/edit/1"),
    ("ha-maintenance", "/servers/ha/maintenance"),
    # v5.65.3 (Q92) - the Investigation page, with a client that exists (seeded below), so the
    # screenshot shows a client rather than "no client matched".
    ("client", f"/client?q={CLIENT_MAC}"),
    # Every bundled plugin's own page(s), DERIVED from its manifest's nav endpoint(s) plus any
    # `screenshot_pages` (tests/e2e/pages.py). This list used to be typed by hand and said it covered
    # every plugin while Wake and Presence had no entry at all.
    *plugin_pages(),
]

# Pages that still overflow a phone today, with the release that converts them.
# The list only shrinks: test_known_overflows_still_overflow fails when an entry
# stops overflowing so it gets removed. Empty means every page fits.
KNOWN_OVERFLOW = {}

# A phone browser widens the layout viewport to fit overflowing content, so window.innerWidth
# grows with it and "scrollWidth - innerWidth" reads 0 on a page that is 60px too wide (the
# About and Profile pages did exactly that). Measure against the device width instead.
OVERFLOW_JS = "(w) => Math.max(document.documentElement.scrollWidth, document.body.scrollWidth) - w"
WIDEST_JS = """(w) => [...document.querySelectorAll('body *')].filter((e) => e.getBoundingClientRect().right > w + 1
    && !e.closest('.table-wrap, .section-tabs, .chip-row, .card-toc, pre')).slice(0, 4)
    .map((e) => e.tagName.toLowerCase() + '.' + String(e.className).split(' ').slice(0, 2).join('.'))"""
SMALL_TAPS_JS = """(min) => {
    const out = [];
    const sel = '.tabbar a, .tabbar button, .btn';
    document.querySelectorAll(sel).forEach((el) => {
        // rows convert to the rowlist kebab in Q59/Q60; inline table buttons are not checked yet
        if (!el.closest('.tabbar') && el.closest('td, th')) return;
        const r = el.getBoundingClientRect();
        if (r.width === 0 || r.height === 0) return;      // display:none / inside a closed sheet
        const cs = getComputedStyle(el);
        if (cs.visibility === 'hidden') return;
        if (r.height < min - 0.5) out.push((el.textContent || el.className).trim().slice(0, 40) + ' = ' + Math.round(r.height));
    });
    return out;
}"""


@pytest.fixture(scope="module", autouse=True)
def _client_to_investigate():
    """A lease for CLIENT_MAC, so the `client` page in PAGES renders a client (every pass in this
    module visits it)."""
    _seed_active_lease(mac_hex=CLIENT_MAC.replace(":", "").upper())
    yield


@pytest.fixture(scope="module")
def phone_context(browser):
    ctx = browser.new_context(viewport=PHONE, device_scale_factor=2, is_mobile=True, has_touch=True, bypass_csp=True)
    yield ctx
    ctx.close()


@pytest.fixture(scope="module")
def desktop_context(browser):
    ctx = browser.new_context(viewport=DESKTOP, bypass_csp=True)
    yield ctx
    ctx.close()


@pytest.fixture(scope="module")
def phone(phone_context, base_url):
    page = phone_context.new_page()
    login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
    yield page
    page.close()


@pytest.fixture(scope="module")
def desktop(desktop_context, base_url):
    page = desktop_context.new_page()
    login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
    yield page
    page.close()


def _visit(page, base_url, path):
    resp = page.goto(f"{base_url}{path}", wait_until="load")
    page.wait_for_timeout(250)  # let deferred scripts and the first htmx swap settle
    return resp.status if resp else 0


class TestPhonePages:
    def test_every_page_fits_the_phone_and_is_screenshotted(self, phone, base_url):
        MOBILE_DIR.mkdir(parents=True, exist_ok=True)
        broken, overflow, small = [], {}, {}
        for name, path in PAGES:
            status = _visit(phone, base_url, path)
            if status >= 500:
                broken.append(f"{name} ({path}) -> HTTP {status}")
            over = phone.evaluate(OVERFLOW_JS, PHONE["width"])
            if over > 1 and name not in KNOWN_OVERFLOW:
                overflow[name] = f"{over} ({', '.join(phone.evaluate(WIDEST_JS, PHONE['width']))})"
            taps = phone.evaluate(SMALL_TAPS_JS, MIN_TAP)
            if taps:
                small[name] = taps
            phone.screenshot(path=str(MOBILE_DIR / f"{name}.png"), full_page=True)
        problems = []
        if broken:
            problems.append("server errors:\n  " + "\n  ".join(broken))
        if overflow:
            problems.append(
                "horizontal overflow (px past the viewport):\n  "
                + "\n  ".join(f"{k}: {v}" for k, v in overflow.items())
            )
        if small:
            problems.append(
                f"tap targets under {MIN_TAP}px:\n  "
                + "\n  ".join(f"{k}: {', '.join(v[:6])}" for k, v in small.items())
            )
        assert not problems, "\n".join(problems)

    def test_known_overflows_still_overflow(self, phone, base_url):
        for name, path in PAGES:
            if name in KNOWN_OVERFLOW:
                _visit(phone, base_url, path)
                assert phone.evaluate(OVERFLOW_JS, PHONE["width"]) > 1, (
                    f"{name} fits now: remove it from KNOWN_OVERFLOW"
                )

    def test_the_more_sheet_open_is_screenshotted(self, phone, base_url):
        _visit(phone, base_url, "/leases")
        phone.click('.tabbar button[data-sheet-open="more-sheet"]')
        expect(phone.locator("#more-sheet")).to_be_visible()
        phone.screenshot(path=str(MOBILE_DIR / "more-sheet.png"))
        phone.keyboard.press("Escape")
        expect(phone.locator("#more-sheet")).to_be_hidden()


class TestDashboardHeaderRowOnPhone:
    """v5.56.1 (Q68c) — the header controls stacked onto three lines at
    phone width (Customize / select / a stray dot); they must share one
    row instead."""

    def test_customize_and_the_refresh_select_share_the_same_row(self, phone, base_url):
        # Center-aligned, not top-aligned — the button and select are
        # different heights (the select keeps its compact size), so their
        # own tops legitimately differ; what "share a row" actually means
        # is their vertical centers line up and the header stays one line
        # tall, not three.
        _visit(phone, base_url, "/")
        customize_mid = phone.eval_on_selector(
            "#customize-btn", "el => { var r = el.getBoundingClientRect(); return r.top + r.height / 2; }"
        )
        select_mid = phone.eval_on_selector(
            "#refreshInterval", "el => { var r = el.getBoundingClientRect(); return r.top + r.height / 2; }"
        )
        assert abs(customize_mid - select_mid) < 2
        controls_height = phone.eval_on_selector(".page-header-controls", "el => el.getBoundingClientRect().height")
        assert controls_height < 60, f"page-header-controls is {controls_height}px tall — looks stacked, not a row"

    def test_last_updated_and_the_auto_refresh_label_stay_hidden(self, phone, base_url):
        _visit(phone, base_url, "/")
        expect(phone.locator("#last-updated")).to_be_hidden()
        expect(phone.locator(".dash-refresh-label")).to_be_hidden()


class TestSettingsCardsCollapsibleOnPhone:
    """v5.56.1 (Q68d) — settings-kea.png was 8,988px tall: seven cards,
    all expanded, under a TOC. `_card_toc.html`'s own script collapses
    every card it lists except one on the phone; desktop is untouched."""

    def test_only_the_first_card_is_open_on_load(self, phone, base_url):
        _visit(phone, base_url, "/settings/kea")
        assert "collapsed" not in (phone.get_attribute("#kea-api", "class") or "")
        for anchor in ("kea-ssh", "kea-servers", "kea-ddns", "kea6", "kea-packages", "kea-drift"):
            assert "collapsed" in (phone.get_attribute(f"#{anchor}", "class") or ""), anchor

    def test_tapping_a_folded_cards_header_opens_it(self, phone, base_url):
        # Q248 (V38): the jump list is one line of links on a desktop and is not shown on a phone, where each folded card's header is the way in
        _visit(phone, base_url, "/settings/kea")
        expect(phone.locator(".page-jump")).to_be_hidden()
        phone.click(
            "#kea-ddns > .card-header"
        )  # Q176: the D2 socket and the DNS provider are one section; its header opens both
        assert "collapsed" not in (phone.get_attribute("#kea-ddns", "class") or "")
        expect(phone.locator("#kea-ddns form").first).to_be_visible()

    def test_the_screenshot_is_well_under_3000px(self, phone, base_url):
        _visit(phone, base_url, "/settings/kea")
        MOBILE_DIR.mkdir(parents=True, exist_ok=True)
        phone.screenshot(path=str(MOBILE_DIR / "settings-kea.png"), full_page=True)
        height = phone.evaluate("document.documentElement.scrollHeight")
        assert height < 3000, f"settings-kea is {height}px tall"

    def test_desktop_shows_every_card_open(self, desktop, base_url):
        _visit(desktop, base_url, "/settings/kea")
        for anchor in ("kea-api", "kea-ssh", "kea-servers", "kea-ddns", "kea6", "kea-packages", "kea-drift"):
            expect(desktop.locator(f"#{anchor} > :not(.card-header)").first).to_be_visible()

    # THE RULE FOR EVERY CONSTANT BELOW (Q218 BH6 c, AC12): a card change moves the baseline in a FIXUP made after the first CI run, from CI's MEASURED height (the settings-kea.png of the desktop pass,
    # device_scale_factor 1, so PNG pixels == scrollHeight pixels) - never a guess - and the baseline is chosen so the ceiling (0.7 x baseline) clears the measured height by AT LEAST 20 px; the comment
    # beside the constant prints the measured height and the slack. (beta.3's constant passed by 0.4 px: a ceiling that close fails on the next sentence anyone adds.)
    # v5.56.4 (Q72c) — the two-column Settings layout at >=1280px. The
    # baseline is settings-kea.png's actual pixel height from the
    # v5.56.3-beta.1 CI artifact (1440x2546, device_scale_factor 1 so PNG
    # pixels == CSS/scrollHeight pixels) — a real measurement, not a guess.
    SETTINGS_KEA_HEIGHT_BEFORE_Q72 = 2546
    # v5.69.0-beta.7 (Q176): the DNS provider card and the DDNS section's heading and intro joined this page (the D2 card was already on it). The page had been at the old
    # ceiling (about 1770 px); with the section as one wide card, its two cards side by side, CI measured 2169 px - about 400 px more in two columns, which is 575 px in one
    # (400 / 0.7), and that is what the baseline above gains. The ceiling is still 30% under a page that holds everything it holds now.
    DDNS_SECTION_ADDED_Q176 = 575
    # v5.69.0-beta.11 (Q180): the Kea6, Kea6-database and D2 password fields gained a "No password" box beside "Inherit" (an explicit blank, for a Kea with no authentication). CI measured
    # 2201 px with the boxes on the Inherit line, against a ceiling of 2185: 16 px over, so the baseline gains 60 px (ceiling +42, 2227) - a real measurement, not a guess.
    NO_PASSWORD_BOXES_Q180 = 60
    # v7.0.0-beta.1 (Q212): the Write mode card (one block per Kea server: its mode, the probe, the switch) joined this page. CI measured 2461 px against a ceiling of 2227: 234 px
    # over, so the baseline gains 340 px (ceiling +238, 2465) - a real measurement, not a guess. On the phone the card is one of the folded ones (it is in the page's toc), so the phone budget is unchanged.
    CONFIG_TRANSPORT_CARD_Q212 = 340
    # v7.0.0-beta.3 (Q217): the card became one choice with its steps under the selected radio (three numbered rows, one set of boxes, the switch). CI measured 2542 px against a ceiling of 2465:
    # 77 px over, so the baseline gains 111 px (ceiling +78, 2543) - a real measurement (run 41949665514), not a guess. The phone budget is unchanged (the card is one of the folded ones).
    WRITE_MODE_CARD_Q217 = 111
    # v7.0.0-beta.4 (Q218, BH6 c): CI's desktop-screenshots artifact of run 42000846507 (ce42884) measured settings-kea.png at 1440x2542. The ceiling was 2542.4 - a slack of 0.4 px, which fails on the next
    # sentence anyone adds - so the baseline gains 29 px (3632 -> 3661, ceiling 2562.7): the ceiling clears the measured height by 20.7 px, per the rule above. Remeasure from the artifact of the release commit.
    WRITE_MODE_CARD_Q218 = 29
    # Q248 stage a2 (V48): the probe's address field lost its sentence of a placeholder ("optional - probe a specific direct socket URL, e.g. ...", cut on a phone) and
    # gained it as a one-line hint under the field. The page measured 2563 px on the test machine (tree q248a2e) against a ceiling of 2562.7, so the baseline gains 30 px
    # (3661 -> 3691, ceiling 2583.7): the ceiling clears the measured height by 20.7 px, per the rule above. Remeasure from the artifact of the release commit.
    PROBE_HINT_Q248 = 30
    # Q249: the Kea logging card (a superadmin's card after the SSH card: three read-only lines, three radios, three fields and a button per server). The page measured 2760 px on
    # the test machine (tree q249ag, one server) against a ceiling of 2583.7, so the baseline gains 282 px (3691 -> 3973, ceiling 2781.1): the ceiling clears the measured height by
    # 21.1 px, per the rule above. Remeasure from the artifact of the release commit.
    KEA_LOGGING_CARD_Q249 = 282
    # Q266: the card "Where Kea keeps its data" (a superadmin's card after the Kea logging card: what Kea says of its lease store, its hosts databases and its hooks, what Jen
    # reads, and the one checked change). The page measured 3001 px on the test machine (tree q266e, one server) against a ceiling of 2781.1, so the baseline gains 343 px
    # (3973 -> 4316, ceiling 3021.2): the ceiling clears the measured height by 20.2 px, per the rule above. Remeasure from the artifact of the release commit.
    STORE_CARD_Q266 = 343
    # Q268: the card "Where Kea keeps its data" gained the reservations' lines (how many the configuration file holds, where a new one is written) and the second checked
    # change (where reservations are read: two radios and a button). The page measured 3356 px on the test machine (tree q268ze, one server) against a ceiling of 3021.2, so the
    # baseline gains 507 px (4316 -> 4823, ceiling 3376.1): the ceiling clears the measured height by 20.1 px, per the rule above. Remeasure from the artifact of the release commit.
    STORE_CARD_HOSTS_Q268 = 507
    # Q291: the Packages card says what Install does beside ISC's packages and when it refuses, and the cards for credentials and the direct socket gained sentences. The page measured
    # 3380 px on the test machine (branch q291 at 781411de, one server) against a ceiling of 3376.1, so the baseline gains 35 px (4823 -> 4858, ceiling 3400.6): the ceiling clears the
    # measured height by 20.6 px, per the rule above. Remeasure from the artifact of the release commit.
    INSTALL_CARD_Q291 = 35

    def test_settings_kea_is_at_least_30_percent_shorter_than_5_56_3(self, desktop, base_url):
        _visit(desktop, base_url, "/settings/kea")
        height = desktop.evaluate("document.documentElement.scrollHeight")
        baseline = (
            self.SETTINGS_KEA_HEIGHT_BEFORE_Q72
            + self.DDNS_SECTION_ADDED_Q176
            + self.NO_PASSWORD_BOXES_Q180
            + self.CONFIG_TRANSPORT_CARD_Q212
            + self.WRITE_MODE_CARD_Q217
            + self.WRITE_MODE_CARD_Q218
            + self.PROBE_HINT_Q248
            + self.KEA_LOGGING_CARD_Q249
            + self.STORE_CARD_Q266
            + self.STORE_CARD_HOSTS_Q268
            + self.INSTALL_CARD_Q291
        )
        ceiling = baseline * 0.7
        assert height <= ceiling, f"settings-kea is {height}px tall now, needed <= {ceiling:.0f}px (was {baseline}px)"


class TestDesktopPass:
    def test_every_page_is_screenshotted_and_the_phone_chrome_is_absent(self, desktop, base_url):
        DESKTOP_DIR.mkdir(parents=True, exist_ok=True)
        broken = []
        for name, path in PAGES:
            status = _visit(desktop, base_url, path)
            if status >= 500:
                broken.append(f"{name} -> HTTP {status}")
            desktop.screenshot(path=str(DESKTOP_DIR / f"{name}.png"), full_page=True)
        assert not broken, broken
        expect(desktop.locator(".tabbar")).to_be_hidden()
        expect(desktop.locator("#more-sheet")).to_be_hidden()
        expect(desktop.locator(".nav-links")).to_be_visible()


class TestSkipLinkAndFocusOrder:
    """v5.56.4 (Q72a) — the first Tab stop on any page is the skip link;
    activating it moves real keyboard focus into <main>, not just the URL
    hash (needs tabindex="-1" on <main> — a bare landmark isn't focusable)."""

    def test_tab_then_enter_lands_focus_in_main(self, browser, base_url):
        ctx = browser.new_context(viewport=DESKTOP, bypass_csp=True)
        page = ctx.new_page()
        login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
        _visit(page, base_url, "/leases")
        page.keyboard.press("Tab")
        assert page.evaluate("document.activeElement.className") == "skip-link"
        assert page.evaluate("document.activeElement.getAttribute('href')") == "#main"
        page.keyboard.press("Enter")
        page.wait_for_timeout(100)
        assert page.evaluate("document.activeElement.id") == "main"
        ctx.close()


class TestAriaLabelSweep:
    """v5.56.4 (Q72a) — every icon-only button/label/anchor across the
    whole PAGES list carries an accessible name; a visible text sibling
    (any non-whitespace textContent) is an accessible name on its own and
    doesn't need one too."""

    def test_every_icon_only_control_has_an_accessible_name(self, desktop, base_url):
        js = """() => {
            const out = [];
            document.querySelectorAll('button, a, label[for], [role="button"]').forEach((el) => {
                if (el.offsetParent === null) return;  // hidden (closed sheet/dropdown, display:none)
                const text = (el.textContent || '').replace(/\\s+/g, '');
                if (text.length > 0) return;  // has a visible accessible name already
                const named = el.getAttribute('aria-label') || el.getAttribute('aria-labelledby')
                    || el.getAttribute('title') || (el.tagName === 'IMG' && el.getAttribute('alt'));
                if (!named) out.push(el.outerHTML.slice(0, 120));
            });
            return out;
        }"""
        offenders = {}
        for name, path in PAGES:
            _visit(desktop, base_url, path)
            found = desktop.evaluate(js)
            if found:
                offenders[name] = found
        assert not offenders, offenders


class TestProgressBarAndFullPageSubmit:
    """v5.56.4 (Q72b) — #jen-progress driven by jenFetch (htmx already has
    its own beforeRequest/afterRequest path, not re-tested here), and a
    plain full-page <form> submit disables its button until the response
    lands, resetting again on a bfcache pageshow."""

    def test_progress_bar_toggles_on_jen_progress_start_and_stop(self, browser, base_url):
        # jenFetch is a two-line wrapper (window.jenFetch = function(url,
        # opts) { start(); return fetch(url, opts).finally(stop); }) —
        # tests/test_desktop_polish.py checks that source directly. What's
        # worth an actual browser is the DOM half: does #jen-progress
        # actually pick up and drop the "active" class.
        #
        # Found by making a failing version of this test return its own
        # diagnostics: the dashboard's own page-load fetches (the Kea-
        # status poll, lease-history, alert-summary, …) share jenProgress's
        # ONE counter, and one or more were still in flight when start()/
        # stop() ran here — stop() only ever decrements, so a start() on
        # top of an already-nonzero count never brought it back to zero,
        # and the class never cleared. reset() forces a known zero first,
        # exactly the guarantee a bfcache pageshow needs for the same
        # reason (see the pageshow test below).
        # reset() alone isn't enough across two separate page.evaluate()
        # round trips either: a background fetch already in flight (the
        # Kea-status poll fires on every authenticated page, dashboard or
        # not) can complete and call stop() in the gap between one Python
        # call and the next, racing my own start()/stop() the same way.
        # JS is single-threaded — nothing can interleave INSIDE one
        # synchronous script — so reset, start, read, stop, read all
        # happen in one evaluate() call with no window for that race.
        ctx = browser.new_context(viewport=DESKTOP, bypass_csp=True)
        page = ctx.new_page()
        login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
        result = page.evaluate(
            "() => { "
            "window.jenProgress.reset(); "
            "window.jenProgress.start(); "
            "var afterStart = document.getElementById('jen-progress').className; "
            "window.jenProgress.stop(); "
            "var afterStop = document.getElementById('jen-progress').className; "
            "return { afterStart: afterStart, afterStop: afterStop }; "
            "}"
        )
        assert "active" in result["afterStart"], result
        assert "active" not in result["afterStop"], result
        ctx.close()

    # Explain's own submit button, not any of the several other
    # button[type=submit] on the page (the nav's Logout forms in particular).
    _EXPLAIN_SUBMIT = 'form[action="/tools/explain"] button[type=submit]'

    def test_explain_submit_disables_its_button_before_navigating(self, browser, base_url):
        ctx = browser.new_context(viewport=DESKTOP, bypass_csp=True)
        page = ctx.new_page()
        login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
        _visit(page, base_url, "/tools/explain")
        page.fill('input[name="mac"]', "aa:bb:cc:dd:ee:ff")
        # Read state back in the SAME script that triggers the click,
        # before the browser's own (real, unmocked) navigation has a
        # chance to tear the page down — jenBeginFullPageSubmit runs
        # synchronously inside the 'submit' handler, ahead of navigation,
        # so this doesn't need a slow route to observe it; racing a real
        # click()-then-assert against a real page navigation is exactly
        # the kind of flake a synchronous round trip avoids.
        state = page.eval_on_selector(
            self._EXPLAIN_SUBMIT,
            "b => { b.click(); return { disabled: b.disabled, ariaBusy: b.getAttribute('aria-busy') }; }",
        )
        assert state["disabled"] is True
        assert state["ariaBusy"] == "true"
        ctx.close()

    def test_pageshow_clears_a_stale_disabled_submit_button(self, browser, base_url):
        ctx = browser.new_context(viewport=DESKTOP, bypass_csp=True)
        page = ctx.new_page()
        login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
        _visit(page, base_url, "/tools/explain")
        page.eval_on_selector(
            self._EXPLAIN_SUBMIT,
            "b => { b.disabled = true; b.setAttribute('aria-busy', 'true'); "
            "window.dispatchEvent(new Event('pageshow')); }",
        )
        expect(page.locator(self._EXPLAIN_SUBMIT)).to_be_enabled()
        assert page.get_attribute(self._EXPLAIN_SUBMIT, "aria-busy") is None
        ctx.close()


class TestStickyTableHeaderOnDesktop:
    """v5.58.1 (Q87) — Q72d's sticky header never actually worked:
    `.table-wrap { overflow-x: auto }` (needed on a phone) already made
    the wrapper the nearest ancestor with a scrolling mechanism, so a
    sticky th stuck to THAT box instead of the viewport — offset by
    --sticky-top INSIDE the wrapper, either a blank band at the top or
    the header drawn over the rows wherever content existed. (Q74 Step
    0's ".settings-cols is a multi-column container" diagnosis was a
    red herring; removed from base.html.) Desktop widths now unset
    .table-wrap's overflow-x so it isn't a scroll container there at
    all; sideways scroll becomes the opt-in .table-wrap--scroll, whose
    header is static since sticky cannot work inside a real scroll
    container. These check actual rendered geometry, not computed
    style alone — Q72's own style-only check stayed green through this
    exact bug."""

    def test_every_table_wrap_fits_at_1440_or_opts_into_scroll(self, browser, base_url):
        # Decides which tables, if any, must opt into .table-wrap--scroll
        # (whose header is static, since sticky can't work inside a real
        # scroll container) — anything not opted in must fit without
        # horizontal overflow at this width.
        ctx = browser.new_context(viewport=DESKTOP, bypass_csp=True)
        page = ctx.new_page()
        login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
        overflowing = []
        for name, path in PAGES:
            status = _visit(page, base_url, path)
            if status >= 400:
                continue
            gaps = page.eval_on_selector_all(
                ".table-wrap:not(.table-wrap--scroll)",
                "els => els.map(el => el.scrollWidth - el.clientWidth)",
            )
            bad = [g for g in gaps if g > 1]
            if bad:
                overflowing.append((name, bad))
        ctx.close()
        assert not overflowing, (
            "these pages have a .table-wrap wider than its container at 1440px and must opt into "
            f".table-wrap--scroll: {overflowing}"
        )

    def test_no_page_displaces_its_table_header(self, browser, base_url):
        """At scrollY 0, a sticky thead's top must equal its table's own
        top — any gap means the header stuck to the wrong scroll
        ancestor (the bug this Q fixes)."""
        ctx = browser.new_context(viewport=DESKTOP, bypass_csp=True)
        page = ctx.new_page()
        login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
        displaced = []
        for name, path in PAGES:
            status = _visit(page, base_url, path)
            if status >= 400:
                continue
            gaps = page.eval_on_selector_all(
                ".table-wrap table",
                "els => els.filter(t => t.querySelector('thead')).map(t => "
                "Math.round(t.querySelector('thead').getBoundingClientRect().top - t.getBoundingClientRect().top))",
            )
            bad = [g for g in gaps if abs(g) > 1]
            if bad:
                displaced.append((name, bad))
        ctx.close()
        assert not displaced, f"these pages' table header is not flush with the table top: {displaced}"

    def test_leases_header_stops_at_sticky_top_after_scrolling(self, browser, base_url):
        # The standard (non-demo) e2e dataset's fake Kea server reports zero
        # leases (tests/e2e/_fake_kea_server.py's canned lease4-get-all) —
        # nowhere near enough rows to scroll the header into its sticky
        # position, so seed a batch directly the same way
        # TestTouchNav::test_a_vertical_drag_starting_on_a_leases_row_...
        # does for the same reason.
        from jen.models.db import kea_db

        with kea_db() as db, db.cursor() as cur:
            cur.execute("DELETE FROM lease4 WHERE hostname LIKE 'sticky-probe-%%'")
            for i in range(40):
                cur.execute(
                    "INSERT INTO lease4 (address, hwaddr, subnet_id, state, expire, valid_lifetime, hostname) "
                    "VALUES (INET_ATON(%s), UNHEX(%s), 1, 0, DATE_ADD(NOW(), INTERVAL 1 HOUR), 3600, %s)",
                    (f"10.99.0.{i + 2}", f"aabbcc{i:06x}", f"sticky-probe-{i}"),
                )
            db.commit()
        try:
            ctx = browser.new_context(viewport={"width": 1440, "height": 600}, bypass_csp=True)
            page = ctx.new_page()
            login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
            _visit(page, base_url, "/leases")  # per_page defaults to "all"
            expect(page.locator("table.rowlist thead th").first).to_be_visible()
            sticky_top = page.evaluate("getComputedStyle(document.body).getPropertyValue('--sticky-top').trim()")
            initial_top = page.eval_on_selector("table.rowlist thead th", "el => el.getBoundingClientRect().top")
            sticky_top_px = float(sticky_top.replace("px", ""))
            # Scroll comfortably past the point the header would stick at,
            # while 40 rows (well over a 600px-tall viewport's worth) keep
            # the table itself from scrolling out from under it.
            page.evaluate(f"window.scrollTo(0, {initial_top - sticky_top_px + 200})")
            page.wait_for_timeout(100)
            header_rect = page.eval_on_selector(
                "table.rowlist thead th",
                "el => { var r = el.getBoundingClientRect(); return { top: Math.round(r.top), bottom: Math.round(r.bottom) }; }",
            )
            th_top = header_rect["top"]
            # "The first visible row" means the first row not obscured by
            # the sticky header at all — its own top must clear the
            # header's BOTTOM edge, not just be >= 0 (a row whose top sits
            # between 0 and the header's bottom is still partly hidden
            # behind it).
            first_row_top = page.eval_on_selector(
                "table.rowlist tbody",
                f"el => {{ var first = [...el.children].find(r => r.getBoundingClientRect().top >= {header_rect['bottom']}); "
                "return first ? Math.round(first.getBoundingClientRect().top) : null; }",
            )
            assert f"{th_top}px" == sticky_top, f"th top is {th_top}px, --sticky-top is {sticky_top!r}"
            assert first_row_top is not None, "every row has scrolled past the viewport"
            assert th_top < first_row_top, (
                f"header (top={th_top}) is not above the first visible row (top={first_row_top})"
            )
            ctx.close()
        finally:
            with kea_db() as db, db.cursor() as cur:
                cur.execute("DELETE FROM lease4 WHERE hostname LIKE 'sticky-probe-%%'")
                db.commit()


class TestPluginManagerTableHeaderGeometry:
    """v5.58.1 (Q87) item 3 — the concrete case that surfaced this bug:
    Settings -> System's Plugins table sits inside .settings-cols
    (Q72c); both bundled plugins are enabled for this whole suite
    (conftest.py), so the card renders two real rows, not the empty
    state CI could not see this bug through before."""

    def _check(self, browser, base_url, theme_pick=None):
        ctx = browser.new_context(viewport=DESKTOP, bypass_csp=True)
        if theme_pick:
            ctx.add_init_script(f"localStorage.setItem('jen-theme-pick', '{theme_pick}')")
        page = ctx.new_page()
        login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
        _visit(page, base_url, "/settings/system")
        card = page.locator("#sys-plugins")
        expect(card.locator("tbody tr").first).to_be_visible()
        thead_top = card.locator("thead").bounding_box()["y"]
        first_row_top = card.locator("tbody tr").first.bounding_box()["y"]
        assert thead_top < first_row_top, (
            f"Plugins table header (y={thead_top}) is not above the first row (y={first_row_top})"
        )
        clipped = page.eval_on_selector_all(
            "#sys-plugins tbody td",
            "els => els.filter(el => el.scrollWidth > el.clientWidth + 1).length",
        )
        assert clipped == 0, f"{clipped} cell(s) in the Plugins table clip their text"
        ctx.close()

    def test_default_theme(self, browser, base_url):
        self._check(browser, base_url)

    def test_retro_theme(self, browser, base_url):
        self._check(browser, base_url, theme_pick="retro")


DEMO = """
<div id="q58-demo">
  <div class="filter-bar" id="demo-filters">
    <form method="GET" style="display:contents;">
      <select name="subnet" aria-label="Subnet"><option value="all">All Subnets</option><option value="1">Office</option></select>
      <select name="minutes" aria-label="Seen within"><option value="">All time</option><option value="5" selected>Last 5 min</option></select>
      <input type="text" name="search" placeholder="Search IP, hostname, MAC...">
      <button type="submit" class="btn btn-secondary">Filter</button>
    </form>
  </div>
  <div class="action-bar" id="demo-actions">
    <a class="btn btn-primary" href="#">Add</a>
    <a class="btn btn-secondary" href="#">Export</a>
    <a class="btn btn-secondary" href="#">Import</a>
  </div>
  <div class="chip-row" id="demo-chips">
    <a class="badge" href="#a">Alpha alpha alpha</a><a class="badge" href="#b">Beta beta beta</a>
    <a class="badge" href="#c">Gamma gamma gamma</a><a class="badge" href="#d">Delta delta delta</a>
    <a class="badge" href="#e">Epsilon epsilon</a><a class="badge" href="#f">Zeta zeta zeta zeta</a>
  </div>
  <div class="card" style="padding:0;"><table class="rowlist" id="demo-rows"><tbody>
    <tr><td><input type="checkbox" class="row-checkbox"></td>
        <td data-m="primary"><a href="/leases">host-one</a></td><td data-m="badge"><span class="badge">Apple</span></td>
        <td data-m="secondary">10.99.0.5</td><td data-m="secondary">Office</td><td data-m="secondary">—</td>
        <td data-m="secondary">3h</td><td data-m="hide">HIDDEN-CELL</td><td data-m="trailing"><span>&#8942;</span></td></tr>
    <tr><td><input type="checkbox" class="row-checkbox"></td>
        <td data-m="primary"><a href="/leases">host-two</a></td><td data-m="secondary"></td>
        <td data-m="secondary">10.99.0.6</td><td data-m="trailing"><span>&#8942;</span></td></tr>
  </tbody></table></div>
</div>
"""


@pytest.fixture
def demo(phone, base_url):
    _visit(phone, base_url, "/about")
    phone.evaluate(
        "(html) => { document.querySelector('.container').innerHTML = html; window.jenUi.enhance(document); }",
        DEMO,
    )
    return phone


class TestFoundationPatterns:
    def test_tabbar_five_controls_and_active_state(self, phone, base_url):
        _visit(phone, base_url, "/")
        bar = phone.locator(".tabbar")
        expect(bar).to_be_visible()
        expect(bar.locator("a, button")).to_have_count(5)
        expect(bar.locator("a.active")).to_have_text(re.compile("Dashboard"))
        box = bar.bounding_box()
        assert abs((box["y"] + box["height"]) - PHONE["height"]) < 2  # pinned to the bottom edge

    def test_top_bar_is_logo_dot_avatar_only(self, phone, base_url):
        _visit(phone, base_url, "/")
        expect(phone.locator(".nav .theme-toggle")).to_be_hidden()
        expect(phone.locator("#kb-hint-btn")).to_be_hidden()
        expect(phone.locator(".nav-links")).to_be_hidden()
        expect(phone.locator("#kea-indicator")).to_be_visible()
        expect(phone.locator(".nav-avatar")).to_be_visible()

    def test_more_sheet_lists_the_destinations_and_navigates(self, phone, base_url):
        _visit(phone, base_url, "/")
        phone.click('.tabbar button[data-sheet-open="more-sheet"]')
        sheet = phone.locator("#more-sheet")
        expect(sheet).to_be_visible()
        for label in ("Management", "Network", "Settings"):
            expect(sheet.locator(".sheet-group-label", has_text=label).first).to_be_visible()
        for label in ("Reservations", "Devices", "Subnets", "Health", "Timeline"):
            expect(sheet.get_by_role("link", name=re.compile(label)).first).to_be_visible()
        sheet.get_by_role("link", name=re.compile("Devices")).first.click()
        expect(phone).to_have_url(re.compile(r"/devices"))

    def test_more_sheet_traps_tab_and_restores_focus_on_escape(self, phone, base_url):
        # v5.56.1 (Q68m) — the sheet was role="dialog" aria-modal="true" but
        # never actually moved or trapped focus, and never restored it.
        _visit(phone, base_url, "/")
        more_btn = phone.locator('.tabbar button[data-sheet-open="more-sheet"]')
        more_btn.click()
        expect(phone.locator("#more-sheet")).to_be_visible()
        for _ in range(10):
            phone.keyboard.press("Tab")
            inside = phone.evaluate("document.getElementById('more-sheet').contains(document.activeElement)")
            assert inside, "focus escaped the More sheet"
        phone.keyboard.press("Escape")
        expect(phone.locator("#more-sheet")).to_be_hidden()
        expect(more_btn).to_be_focused()

    def test_content_is_never_hidden_behind_the_tabbar(self, phone, base_url):
        _visit(phone, base_url, "/about")
        pad = phone.evaluate("() => parseFloat(getComputedStyle(document.body).paddingBottom)")
        assert pad >= 56

    def test_rowlist_is_two_lines_and_drops_empty_cells(self, demo):
        row = demo.locator("#demo-rows tbody tr").first
        expect(demo.locator("#demo-rows thead")).to_have_count(0)
        expect(row.locator("td", has_text="HIDDEN-CELL")).to_be_hidden()
        assert row.bounding_box()["height"] <= 76
        primary = row.locator('td[data-m="primary"]').bounding_box()
        secondaries = row.locator('td[data-m="secondary"]:visible')
        # "—" is dropped: 10.99.0.5, Office, 3h remain, all on one line below the name
        assert secondaries.count() == 3
        ys = [secondaries.nth(i).bounding_box()["y"] for i in range(3)]
        assert max(ys) - min(ys) < 2 and min(ys) > primary["y"] + primary["height"] - 2
        # the second row's empty secondary cell is gone too
        expect(demo.locator("#demo-rows tbody tr").nth(1).locator('td[data-m="secondary"]:visible')).to_have_count(1)

    def test_tapping_a_row_opens_its_primary_link(self, demo):
        demo.locator("#demo-rows tbody tr").first.locator('td[data-m="secondary"]:visible').first.click()
        expect(demo).to_have_url(re.compile(r"/leases"))

    def test_filter_bar_collapses_to_search_plus_filters_and_opens_a_sheet(self, demo):
        bar = demo.locator("#demo-filters")
        toggle = bar.locator(".fs-filter-toggle")
        expect(toggle).to_be_visible()
        expect(toggle).to_contain_text("Filters (1)")  # the "Last 5 min" select is a non-default value
        expect(bar.locator('input[name="search"]')).to_be_visible()
        expect(bar.locator('select[name="subnet"]')).to_be_hidden()
        toggle.click()
        expect(bar).to_have_class(re.compile(r"\bopen\b"))
        expect(bar.locator('select[name="subnet"]')).to_be_visible()
        expect(bar.locator(".fs-label", has_text="Seen within")).to_be_visible()  # the select's aria-label, shown
        expect(bar.locator(".fs-head")).to_be_visible()
        bar.locator(".fs-head .btn").click()
        expect(bar.locator('select[name="subnet"]')).to_be_hidden()

    def test_action_bar_keeps_the_primary_and_folds_the_rest(self, demo):
        bar = demo.locator("#demo-actions")
        expect(bar.locator(".btn-primary")).to_be_visible()
        expect(bar.get_by_text("Export")).to_be_hidden()
        bar.locator(".fs-actions-toggle").click()
        expect(bar.get_by_text("Export")).to_be_visible()
        expect(bar.get_by_text("Import")).to_be_visible()
        demo.keyboard.press("Escape")
        expect(bar.get_by_text("Export")).to_be_hidden()

    def test_select_mode_reveals_the_checkboxes(self, demo):
        boxes = demo.locator("#demo-rows .row-checkbox")
        expect(boxes.first).to_be_hidden()
        toggle = demo.locator(".select-toggle")
        expect(toggle).to_be_visible()
        toggle.click()
        expect(demo.locator("body")).to_have_class(re.compile(r"select-mode"))
        expect(boxes.first).to_be_visible()
        assert boxes.first.bounding_box()["height"] >= 20
        toggle.click()
        expect(boxes.first).to_be_hidden()

    def test_chip_row_is_one_scrolling_line(self, demo):
        chips = demo.locator("#demo-chips")
        expect(chips).to_have_css("flex-wrap", "nowrap")
        expect(chips).to_have_css("overflow-x", "auto")
        assert demo.evaluate(
            "() => { const e = document.getElementById('demo-chips'); return e.scrollWidth > e.clientWidth; }"
        )


class TestDesktopIsUntouched:
    def test_the_phone_patterns_do_nothing_at_1440(self, desktop, base_url):
        _visit(desktop, base_url, "/about")
        desktop.evaluate(
            "(html) => { document.querySelector('.container').innerHTML = html; window.jenUi.enhance(document); }",
            DEMO,
        )
        expect(desktop.locator(".fs-filter-toggle")).to_be_hidden()
        expect(desktop.locator('#demo-filters select[name="subnet"]')).to_be_visible()
        expect(desktop.locator(".select-toggle")).to_be_hidden()
        expect(desktop.locator("#demo-actions .btn", has_text="Export")).to_be_visible()
        expect(desktop.locator("#demo-rows .row-checkbox").first).to_be_visible()
        expect(desktop.locator("#demo-chips")).to_have_css("flex-wrap", "wrap")


class TestListPagesOnThePhone:
    """v5.52.0 (Q59): the real Leases / Reservations / Devices pages use the vocabulary."""

    def test_leases_filters_collapse_into_a_labeled_sheet(self, phone, base_url):
        _visit(phone, base_url, "/leases")
        bar = phone.locator(".filter-bar").first
        expect(bar.locator(".fs-filter-toggle")).to_be_visible()
        expect(bar.locator('input[name="search"]')).to_be_visible()
        expect(bar.locator('select[name="subnet"]')).to_be_hidden()
        bar.locator(".fs-filter-toggle").click()
        for label in ("Subnet", "Time", "Rows per page", "Sort", "Order"):
            expect(bar.locator(".fs-label", has_text=label).first).to_be_visible()
        phone.screenshot(path=str(MOBILE_DIR / "leases-filter-sheet.png"))
        bar.locator(".fs-head .btn").click()
        expect(bar.locator('select[name="subnet"]')).to_be_hidden()

    def test_reservations_keep_add_and_fold_the_csv_actions(self, phone, base_url):
        _visit(phone, base_url, "/reservations")
        bar = phone.locator(".action-bar").first
        expect(bar.locator(".btn-primary")).to_contain_text("Add Reservation")
        expect(bar.get_by_text("Export CSV")).to_be_hidden()
        bar.locator(".fs-actions-toggle").click()
        expect(bar.get_by_text("Export CSV")).to_be_visible()
        expect(bar.get_by_text("Dry-run Import")).to_be_visible()
        phone.keyboard.press("Escape")

    def test_devices_type_chips_are_one_row_and_stale_days_is_beside_the_filters(self, phone, base_url):
        # Q248 (V35): the stale-days form is a setting, not a filter. Inside the sheet its number was counted as a filter that was set ("Filters (1)" with none set),
        # so it sits under the search now, in view without opening the sheet, and the sheet holds filters only.
        _visit(phone, base_url, "/devices")
        expect(phone.locator("#type-filter-bar")).to_have_css("flex-wrap", "nowrap")
        bar = phone.locator(".filter-bar").first
        expect(bar.locator('input[name="stale_days"]')).to_have_count(0)
        expect(phone.locator('.devices-stale input[name="stale_days"]')).to_be_visible()
        expect(bar.locator(".fs-count-label")).to_have_text("Filters")

    def test_the_desktop_keeps_its_columns_and_hides_the_phone_controls(self, desktop, base_url):
        for path in ("/leases", "/reservations", "/devices"):
            _visit(desktop, base_url, path)
            expect(desktop.locator("table.rowlist thead").first).to_be_visible()
            expect(desktop.locator(".fs-filter-toggle")).to_be_hidden()
            expect(desktop.locator('select[name="sort"]')).to_be_hidden()


class TestGeneratedStylesheetLoads:
    def test_the_extracted_stylesheet_is_served_and_applied(self, phone, base_url):
        resp = phone.request.get(f"{base_url}/static/css/ui-classes.css")
        assert resp.status == 200 and ".u-" in resp.text()
        _visit(phone, base_url, "/ddns")
        expect(phone.locator("link[href*='ui-classes.css']")).to_have_count(1, timeout=5000)


class TestThemePicker:
    """v5.55.0 (Q63) — the preset picker. One context per preset (an
    add_init_script that seeds localStorage before any page load, same
    trick the picker itself relies on to avoid FOUC) so each gets its own
    screenshot pair and a real computed --bg to assert against."""

    @pytest.fixture(params=list(thememod.PRESET_IDS))
    def preset_id(self, request):
        return request.param

    @pytest.fixture
    def themed_page(self, browser, base_url, preset_id):
        ctx = browser.new_context(viewport=DESKTOP, bypass_csp=True)
        ctx.add_init_script(f"localStorage.setItem('jen-theme-pick', {preset_id!r})")
        page = ctx.new_page()
        login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
        yield page
        ctx.close()

    def test_computed_bg_matches_the_preset_and_is_screenshotted(self, themed_page, base_url, preset_id):
        _visit(themed_page, base_url, "/")
        assert themed_page.get_attribute("html", "data-theme") == preset_id
        bg = themed_page.evaluate("getComputedStyle(document.documentElement).getPropertyValue('--bg').trim()")
        assert bg == thememod.PRESETS[preset_id]["tokens"]["bg"]
        DESKTOP_DIR.mkdir(parents=True, exist_ok=True)
        themed_page.screenshot(path=str(DESKTOP_DIR / f"theme-{preset_id}.png"), full_page=True)

        themed_page.set_viewport_size(PHONE)
        _visit(themed_page, base_url, "/")
        MOBILE_DIR.mkdir(parents=True, exist_ok=True)
        themed_page.screenshot(path=str(MOBILE_DIR / f"theme-{preset_id}.png"), full_page=True)
        # Phosphor's mono UI is desktop-only (widens tables past the phone
        # overflow guard) — confirm it did NOT switch --font-ui on the phone.
        if preset_id == "phosphor":
            font_ui = themed_page.evaluate(
                "getComputedStyle(document.documentElement).getPropertyValue('--font-ui').trim()"
            )
            font_mono = themed_page.evaluate(
                "getComputedStyle(document.documentElement).getPropertyValue('--font-mono').trim()"
            )
            assert font_ui != font_mono
        # Phosphor's mono UI and Retro's 2px bevel borders (extra_css) are
        # the two presets that add width beyond the shared layout — both get
        # the phone overflow guard.
        if preset_id in ("phosphor", "retro"):
            over = themed_page.evaluate(OVERFLOW_JS, PHONE["width"])
            assert over <= 1, f"{preset_id} overflows the phone by {over}px"

    def test_reports_chart_border_color_tracks_the_theme(self, themed_page, base_url, preset_id):
        _visit(themed_page, base_url, "/reports")
        canvas = themed_page.locator("canvas").first
        if canvas.count() == 0:
            pytest.skip("no history data seeded for a chart canvas")
        resolved = themed_page.evaluate("window.jenColor('var(--primary)')")
        assert resolved.replace(" ", "").lower() == thememod.PRESETS[preset_id]["tokens"]["primary"].lower()


class TestRetroNavContrast:
    """v5.56.1 (Q68f) — once (a) landed and Retro's nav actually turned
    navy, its non-anchor controls (still var(--text-muted), ~1.5:1 on
    navy) became unreadable. palette_warnings() only ever sees a
    preset's *tokens*, never extra_css, so it can't catch this — the
    e2e is the only guard."""

    def test_theme_toggle_and_the_version_string_are_white_on_navy(self, browser, base_url):
        ctx = browser.new_context(viewport=DESKTOP, bypass_csp=True)
        ctx.add_init_script("localStorage.setItem('jen-theme-pick', 'retro')")
        page = ctx.new_page()
        login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
        _visit(page, base_url, "/")
        toggle_color = page.eval_on_selector(".theme-toggle", "el => getComputedStyle(el).color")
        version_color = page.eval_on_selector(".nav-brand span", "el => getComputedStyle(el).color")
        assert toggle_color == "rgb(255, 255, 255)"
        assert version_color == "rgb(255, 255, 255)"
        ctx.close()


class TestThemeAppliesBeforeContentPaints:
    """v5.56.1 (Q68h) — the theme used to apply from a script positioned
    after {% block content %}, so a non-Dark pick painted Dark first.
    The fix is a synchronous <head> script; the earliest this test can
    observe data-theme without literally capturing paint frames is the
    moment the HTML parser reaches the closing </html> tag (readyState
    'interactive', reached the instant after every parser-blocking
    script — including the <head> one — has run, and before body
    content the OLD code depended on for its own script tag to even
    exist). A regression back to a post-content script would still be
    'interactive' by definition of when that event fires, but would no
    longer be true at the moment content itself starts parsing — this
    still catches the concrete fix (the constant is read and applied
    before <style>/<body>, never after)."""

    def test_data_theme_is_already_correct_at_interactive(self, browser, base_url):
        ctx = browser.new_context(viewport=DESKTOP, bypass_csp=True)
        ctx.add_init_script("""
            localStorage.setItem('jen-theme-pick', 'light');
            window.__themeAtInteractive = null;
            document.addEventListener('readystatechange', function() {
                if (document.readyState === 'interactive' && window.__themeAtInteractive === null) {
                    window.__themeAtInteractive = document.documentElement.getAttribute('data-theme');
                }
            });
        """)
        page = ctx.new_page()
        login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
        _visit(page, base_url, "/")
        assert page.evaluate("window.__themeAtInteractive") == "light"
        ctx.close()


class TestThemePickerSwitchesWithoutReload:
    def test_picking_a_theme_in_the_nav_dropdown_applies_immediately(self, desktop, base_url):
        _visit(desktop, base_url, "/leases")
        desktop.click("#dd-theme + label.theme-toggle")
        desktop.click('.theme-pick[data-theme-id="light"]')
        expect(desktop.locator("html")).to_have_attribute("data-theme", "light")
        bg = desktop.evaluate("getComputedStyle(document.documentElement).getPropertyValue('--bg').trim()")
        assert bg == thememod.PRESETS["light"]["tokens"]["bg"]
        stored = desktop.evaluate("localStorage.getItem('jen-theme-pick')")
        assert stored == "light"
        meta = desktop.get_attribute('meta[name="theme-color"]', "content")
        assert meta.lower() == thememod.PRESETS["light"]["tokens"]["primary"].lower()
        # Reset so this module-scoped `desktop` page doesn't leak into later tests. Q248 (T1): Dark is the install's default here, so it is the
        # first row (the empty id), which clears the pick.
        desktop.click("#dd-theme + label.theme-toggle")
        desktop.click('.nav-dropdown-content .theme-pick[data-theme-id=""]')
        expect(desktop.locator("html")).to_have_attribute("data-theme", "dark")
        assert desktop.evaluate("localStorage.getItem('jen-theme-pick')") is None


class TestTouchNav:
    """v5.55.1 (Q64) — base.html's old touchstart/touchmove/touchend block
    (in the tree since v2.5.10) navigated on ANY touchend that started on a
    link, including one that ended a vertical scroll — deleted. These prove
    the property via a real touch drag through CDP (Input.dispatchTouchEvent,
    the Q40 precedent), not just a source-guard absence check: a drag must
    behave like a drag (scroll, no navigation), and a tap must still behave
    like a tap (navigation, or the row-tap click handler)."""

    def _touch_drag_up(self, page, x, y, steps=3, step_px=40):
        cdp = page.context.new_cdp_session(page)
        cdp.send("Input.dispatchTouchEvent", {"type": "touchStart", "touchPoints": [{"x": x, "y": y}]})
        for i in range(1, steps + 1):
            cdp.send(
                "Input.dispatchTouchEvent",
                {"type": "touchMove", "touchPoints": [{"x": x, "y": y - i * step_px}]},
            )
        cdp.send("Input.dispatchTouchEvent", {"type": "touchEnd", "touchPoints": []})

    def test_a_vertical_drag_starting_on_a_settings_tile_scrolls_not_navigates(self, phone, base_url):
        _visit(phone, base_url, "/settings")
        start_url = phone.url
        tile = phone.locator(".settings-tile").first
        box = tile.bounding_box()
        self._touch_drag_up(phone, box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
        phone.wait_for_timeout(200)
        assert phone.url == start_url, "a scroll that started on a link navigated"
        assert phone.evaluate("window.scrollY") > 0, "the drag did not actually scroll the page"

    def test_a_tap_on_the_same_tile_still_navigates(self, phone, base_url):
        _visit(phone, base_url, "/settings")
        tile = phone.locator(".settings-tile").first
        href = tile.get_attribute("href")
        box = tile.bounding_box()
        phone.touchscreen.tap(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
        phone.wait_for_url(f"{base_url}{href}", timeout=5000)

    def test_a_vertical_drag_starting_on_a_leases_row_does_not_open_its_action_menu(self, phone, base_url):
        # The standard (non-demo) e2e dataset's fake Kea server reports zero
        # leases (tests/e2e/_fake_kea_server.py's canned lease4-get-all) — the
        # existing Leases journeys never needed an actual row, only this one
        # does, so seed one directly (subnet 1 = "Office", 10.99.0.0/24, the
        # standard E2E_SUBNETS fixture every other journey already assumes).
        from jen.models.db import kea_db

        with kea_db() as db, db.cursor() as cur:
            cur.execute("DELETE FROM lease4 WHERE HEX(hwaddr)='AABBCCDDEEFF'")
            cur.execute(
                "INSERT INTO lease4 (address, hwaddr, subnet_id, state, expire, valid_lifetime, hostname) "
                "VALUES (INET_ATON('10.99.0.222'), UNHEX('AABBCCDDEEFF'), 1, 0, "
                "DATE_ADD(NOW(), INTERVAL 1 HOUR), 3600, 'touch-nav-probe')"
            )
            db.commit()
        try:
            _visit(phone, base_url, "/leases")
            row = phone.locator("table.rowlist tbody tr").first
            box = row.bounding_box()
            self._touch_drag_up(phone, box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
            phone.wait_for_timeout(200)
            toggle = row.locator(".action-menu-toggle").first
            if toggle.count():
                assert not toggle.is_checked(), "a scroll that started on a row opened its action menu"
        finally:
            with kea_db() as db, db.cursor() as cur:
                cur.execute("DELETE FROM lease4 WHERE HEX(hwaddr)='AABBCCDDEEFF'")
                db.commit()


class TestAlertSummaryStatusColumn:
    """v5.55.1 (Q64) — an "ok" row used to print "✓ ok" on every single
    line; only a failure needs the reader's eye, so only a failure gets a
    cell at all now."""

    def test_one_failed_and_one_ok_row_shows_exactly_one_failed_chip(self, desktop, base_url):
        from jen.models.db import jen_db

        with jen_db() as db, db.cursor() as cur:
            cur.execute(
                "INSERT INTO alert_log (channel_type, alert_type, message, status, error) "
                "VALUES ('telegram', 'kea_up', 'ok test message', 'ok', NULL)"
            )
            cur.execute(
                "INSERT INTO alert_log (channel_type, alert_type, message, status, error) "
                "VALUES ('telegram', 'kea_down', 'failed test message', 'failed', 'Connection refused')"
            )
            db.commit()
            # v1 shape (a plain list of widget ids) — dashboard_prefs.upgrade()
            # reads it same as a v2 dict; simplest way to make an opt-in
            # catalog widget visible without driving the Customize UI.
            cur.execute(
                "INSERT INTO dashboard_prefs (user_id, widgets) VALUES (1, %s) ON DUPLICATE KEY UPDATE widgets=%s",
                (
                    '["subnet_stats","recent_leases","alert_summary"]',
                    '["subnet_stats","recent_leases","alert_summary"]',
                ),
            )
            db.commit()

        _visit(desktop, base_url, "/")
        panel = desktop.locator("#alert-summary-body")
        expect(panel.locator("table")).to_be_visible(timeout=5000)
        text = panel.inner_text()
        assert text.count("✗") == 1, f"expected exactly one failed chip, got: {text!r}"
        assert "✓" not in text, f"an ok row still printed a checkmark: {text!r}"
        assert panel.locator(".badge-danger").count() == 1

        # Reset so this module-scoped `desktop` page's account doesn't carry
        # alert_summary into later tests in this file.
        with jen_db() as db, db.cursor() as cur:
            cur.execute("DELETE FROM dashboard_prefs WHERE user_id=1")
            cur.execute("DELETE FROM alert_log WHERE message IN ('ok test message', 'failed test message')")
            db.commit()


class TestInstallDefaultPrecedence:
    """v5.55.3 (Q66) — the install default silently never applied from
    v5.55.0 through v5.55.2: applyTheme() wrote the fallback into
    localStorage on every single page load, including the very first one
    any browser ever made, pinning it as if it had been a deliberate pick
    forever after. Fixed: applyTheme(id, persist) only writes when a real
    pick happens (the picker's own click handler), under a new key
    (jen-theme-pick) the old, permanently-polluted one (jen-theme) can
    never leak into. Each test opens its own fresh context — the
    module-scoped `phone`/`desktop` fixtures elsewhere in this file
    already have an opinion about what's stored."""

    @pytest.fixture(autouse=True)
    def install_default_phosphor(self, logged_in_page, base_url):
        page = logged_in_page
        page.goto(f"{base_url}/settings/appearance")
        page.locator('select[name="theme_default"]').select_option("phosphor")
        page.locator('form[action="/settings/theme/default"] button[type="submit"]').click()
        expect(page.get_by_text("Install default theme updated.")).to_be_visible()
        yield
        page.goto(f"{base_url}/settings/appearance")
        page.locator('select[name="theme_default"]').select_option("dark")
        page.locator('form[action="/settings/theme/default"] button[type="submit"]').click()
        expect(page.get_by_text("Install default theme updated.")).to_be_visible()

    def test_a_fresh_context_never_pins_the_fallback_into_storage(self, browser, base_url):
        ctx = browser.new_context(viewport=DESKTOP, bypass_csp=True)
        try:
            page = ctx.new_page()
            login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
            for _ in range(2):
                page.goto(f"{base_url}/")
                assert page.evaluate("localStorage.getItem('jen-theme-pick')") is None
                assert page.get_attribute("html", "data-theme") == "phosphor"
        finally:
            ctx.close()

    def test_a_new_browser_gets_the_new_install_default_with_the_check_mark_on_it(self, browser, base_url):
        ctx = browser.new_context(viewport=DESKTOP, bypass_csp=True)
        try:
            page = ctx.new_page()
            login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
            page.goto(f"{base_url}/")
            expect(page.locator("html")).to_have_attribute("data-theme", "phosphor")
            page.click("#dd-theme + label.theme-toggle")
            # Scoped to the nav dropdown specifically — the phone sheet has
            # its own copy of the same data-theme-id="" button, always in
            # the DOM (just CSS-hidden on desktop), so the bare selector
            # matches two elements and Playwright's strict-mode Locator
            # API (unlike the legacy page.click(selector) string form used
            # elsewhere in this file) refuses to resolve it.
            install_default_btn = page.locator('.nav-dropdown-content .theme-pick[data-theme-id=""]')
            expect(install_default_btn).to_contain_text("Phosphor (default)")
            expect(install_default_btn).to_have_class(re.compile(r"\bactive\b"))
        finally:
            ctx.close()

    def test_picking_light_stores_it_and_survives_reload_while_the_default_stays_phosphor(self, browser, base_url):
        ctx = browser.new_context(viewport=DESKTOP, bypass_csp=True)
        try:
            page = ctx.new_page()
            login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
            page.goto(f"{base_url}/")
            page.click("#dd-theme + label.theme-toggle")
            page.click('.theme-pick[data-theme-id="light"]')
            expect(page.locator("html")).to_have_attribute("data-theme", "light")
            page.reload()
            expect(page.locator("html")).to_have_attribute("data-theme", "light")
            assert page.evaluate("localStorage.getItem('jen-theme-pick')") == "light"
        finally:
            ctx.close()

    def test_picking_install_default_clears_the_stored_pick(self, browser, base_url):
        ctx = browser.new_context(viewport=DESKTOP, bypass_csp=True)
        ctx.add_init_script("localStorage.setItem('jen-theme-pick', 'light')")
        try:
            page = ctx.new_page()
            login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
            page.goto(f"{base_url}/")
            expect(page.locator("html")).to_have_attribute("data-theme", "light")
            page.click("#dd-theme + label.theme-toggle")
            page.click('.nav-dropdown-content .theme-pick[data-theme-id=""]')
            expect(page.locator("html")).to_have_attribute("data-theme", "phosphor")
            assert page.evaluate("localStorage.getItem('jen-theme-pick')") is None
        finally:
            ctx.close()

    def test_the_old_polluted_key_is_dropped_and_ignored(self, browser, base_url):
        ctx = browser.new_context(viewport=DESKTOP, bypass_csp=True)
        ctx.add_init_script("localStorage.setItem('jen-theme', 'light')")
        try:
            page = ctx.new_page()
            login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")
            page.goto(f"{base_url}/")
            expect(page.locator("html")).to_have_attribute("data-theme", "phosphor")
            assert page.evaluate("localStorage.getItem('jen-theme')") is None
        finally:
            ctx.close()


class TestTapATimeForItsUtcReading:
    """Q208 (AX9): a touch screen has no tooltip, so a tap on a time shows its UTC reading as a notice; a desktop pointer keeps the title and the click does nothing."""

    @staticmethod
    def _a_time_in_a_cell_that_shows(page):
        """The phone shows few columns and the times sit in the hidden ones: put one `<time>` exactly as the server prints it into a cell that is showing (the handler is delegated, so it does not care where)."""
        page.evaluate(
            """() => {
                const td = document.querySelector('table.rowlist tbody tr td[data-m="primary"]');
                const t = document.createElement('time');
                t.id = 'q208-time';
                t.setAttribute('data-jen-time', 'fmt');
                t.setAttribute('datetime', '2026-11-02T08:30:00Z');
                t.setAttribute('data-jen-utc', '2026-11-02 08:30 UTC');
                t.textContent = '2026-11-02 08:30 UTC';
                td.appendChild(t);
            }"""
        )
        return page.locator("#q208-time")

    def test_a_tap_on_a_time_shows_utc(self, phone, base_url):
        _seed_active_lease()
        _visit(phone, base_url, "/leases")
        self._a_time_in_a_cell_that_shows(phone).tap()
        toast = phone.locator("#jen-toasts .toast").last
        expect(toast).to_contain_text("UTC: 2026-11-02 08:30 UTC")
        assert (toast.inner_text() or "").startswith("UTC: ")

    def test_a_tap_on_a_time_does_not_also_open_the_row(self, phone, base_url):
        _seed_active_lease()
        _visit(phone, base_url, "/leases")
        before = phone.url
        self._a_time_in_a_cell_that_shows(phone).tap()
        phone.wait_for_timeout(300)
        assert phone.url == before
        expect(phone.locator("#jen-toasts .toast").last).to_contain_text("UTC: ")

    def test_a_click_on_a_desktop_does_nothing(self, desktop, base_url):
        _seed_active_lease()
        _visit(desktop, base_url, "/leases")
        desktop.locator("time[data-jen-time][data-jen-utc]:visible").first.click()
        expect(desktop.locator("#jen-toasts .toast")).to_have_count(0)

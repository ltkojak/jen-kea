"""
tests/e2e/test_q265_b.py
────────────────────────
Q265, lane B, in a real browser with the CSP on, against the live server: the sign-in pages draw their look from the Login Page settings, and a superadmin sets
it under Settings, Appearance with a live preview.

* default colors      the sign-in page as an install that has stored nothing gets it: the colors, the full logo at about 124 px, the moving waterfall.
* custom colors       one saved look on all three pages (sign-in, forced password change, MFA challenge) and on the idle-session dialog's button.
* the card            the preview follows every control with no navigation, the waterfall recolors with no reload, the preview derives exactly what the
                      server derives, Save reaches an anonymous browser at once and Reset to Defaults puts the look back; a bad value is caught in the page.
* logo contrast       a light card takes the logo with dark letters; an uploaded logo is shown with the text tagline and is never stretched.
* a 375 px page       no sideways scroll on any of the three pages.
* reduced motion      the waterfall is one still frame (two readings of the canvas are the same) and the orbs do not drift; the control is the same page without it.
"""

import os
import random

import pymysql
import pymysql.cursors
import pyotp
import pytest
from playwright.sync_api import expect

from tests.conftest import TEST_DB
from tests.e2e.conftest import ADMIN_PASSWORD, ADMIN_USERNAME, login

pytestmark = pytest.mark.e2e

FORCED_USER = "q265_b_forced"
MFA_USER = "q265_b_mfa"
USER_PASSWORD = "q265-B-Pw!long1"

CUSTOM = {
    "login_bg_color": "#101822",
    "login_card_color": "#182430",
    "login_accent_color": "#2ECC71",
    "login_waterfall_color": "#F39C12",
    "login_glow_color": "#9B59B6",
    "login_anim_opacity": "0.30",
    "login_anim_enabled": "1",
    "login_glow_enabled": "1",
    "login_grid_enabled": "1",
}
LIGHT = {"login_bg_color": "#E9EEF2", "login_card_color": "#FFFFFF", "login_accent_color": "#0086A3"}

#: the custom properties of the root of the look (the page's body, or the preview's stage), as written
READ_VARS = "(e, names) => { const s = getComputedStyle(e); const out = {}; names.forEach(n => { out[n] = s.getPropertyValue(n).trim(); }); return out; }"
#: how much of a canvas is painted, how much of that is red, and what it holds
PAINTED = """c => {
    const d = c.getContext('2d').getImageData(0, 0, c.width, c.height).data;
    let any = 0, red = 0;
    for (let i = 0; i < d.length; i += 4) {
        if (d[i + 3] > 0) any++;
        if (d[i] > 180 && d[i + 1] < 100 && d[i + 2] < 100 && d[i + 3] > 200) red++;
    }
    return {any: any, red: red, width: c.width, height: c.height};
}"""


def _sql(statement, args=()):
    conn = pymysql.connect(**TEST_DB, cursorclass=pymysql.cursors.DictCursor, autocommit=True)
    try:
        with conn.cursor() as cur:
            cur.execute(statement, args)
            return cur.fetchall()
    finally:
        conn.close()


def _defaults():
    from jen.routes.settings import branding

    return dict(branding.LOGIN_LOOK_DEFAULTS)


def _derived(values):
    from jen.routes.settings import branding

    return branding.login_look_derive({**_defaults(), **values})


def _set_look(values):
    """Store a look the way the Save route does (the live server runs in this process and reads the same settings)."""
    from jen.models.user import set_global_settings

    assert set_global_settings({**_defaults(), **values})


def _clear_look():
    from jen.models.user import _invalidate_settings_cache

    _sql("DELETE FROM settings WHERE setting_key LIKE 'login\\_%%'")
    _invalidate_settings_cache()


def _stored():
    return {
        r["setting_key"]: r["setting_value"] for r in _sql("SELECT * FROM settings WHERE setting_key LIKE 'login\\_%%'")
    }


@pytest.fixture(autouse=True)
def the_default_look():
    """Every test starts from an install that has stored nothing, and leaves one behind for the journeys after it."""
    _clear_look()
    yield
    _clear_look()


def _user(username, must_change):
    from jen.models.user import hash_password

    _sql("DELETE FROM users WHERE username=%s", (username,))
    _sql(
        "INSERT INTO users (username, password, role, must_change_password) VALUES (%s, %s, 'superadmin', %s)",
        (username, hash_password(USER_PASSWORD), must_change),
    )


def _drop_users():
    _sql("DELETE FROM mfa_methods WHERE user_id IN (SELECT id FROM users WHERE username=%s)", (MFA_USER,))
    _sql("DELETE FROM mfa_backup_codes WHERE user_id IN (SELECT id FROM users WHERE username=%s)", (MFA_USER,))
    _sql("DELETE FROM users WHERE username IN (%s, %s)", (FORCED_USER, MFA_USER))


def _errors(page):
    found = []
    page.on("pageerror", lambda e: found.append(str(e)))
    page.on("console", lambda m: found.append(m.text) if m.type == "error" else None)
    return found


def _to_forced_page(page, base_url):
    _user(FORCED_USER, 1)
    page.context.clear_cookies()
    login(page, base_url, FORCED_USER, USER_PASSWORD, f"{base_url}/force-password-change")


def _to_mfa_page(page, base_url):
    """An account with an authenticator, signed out and in again: the challenge page."""
    _user(MFA_USER, 0)
    page.context.clear_cookies()
    login(page, base_url, MFA_USER, USER_PASSWORD, f"{base_url}/")
    page.goto(f"{base_url}/mfa/enroll")
    secret = page.locator("#totp-secret").text_content().strip()
    page.fill('input[name="code"]', pyotp.TOTP(secret).now())
    page.get_by_role("button", name="Enroll Authenticator").click()
    page.wait_for_load_state("networkidle")
    page.context.clear_cookies()
    page.goto(f"{base_url}/login")
    page.fill('input[name="username"]', MFA_USER)
    page.fill('input[name="password"]', USER_PASSWORD)
    page.click(".btn-login")
    page.wait_for_url("**/mfa/verify")


def _no_sideways_scroll(page):
    return page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")


def _rgb(color):
    return f"rgb({int(color[1:3], 16)}, {int(color[3:5], 16)}, {int(color[5:7], 16)})"


def _page_matches(page, values, where):
    """The page in front of the browser draws exactly what the server derives from `values`."""
    look = _derived(values)
    found = page.locator("body").evaluate(READ_VARS, list(look["vars"]))
    assert found == look["vars"], where
    assert page.locator("body").evaluate("e => getComputedStyle(e).backgroundColor") == _rgb(
        look["settings"]["login_bg_color"]
    ), where
    button = page.locator(".login-btn:visible").first
    fill = button.evaluate("e => getComputedStyle(e).backgroundImage")
    start, end = look["button_fill"]
    assert fill == f"linear-gradient(135deg, {_rgb(start)}, {_rgb(end)})", (where, fill)
    assert button.evaluate("e => getComputedStyle(e).color") == _rgb(look["button_text"]), where
    return look


class TestTheDefaultLook:
    def test_the_sign_in_page_as_an_install_that_stored_nothing_gets_it(self, page, base_url):
        errors = _errors(page)
        page.set_viewport_size({"width": 1280, "height": 900})
        page.goto(f"{base_url}/login")
        look = _page_matches(page, {}, "sign-in")
        assert look["vars"]["--login-bg"] == "#0D0D0D" and look["button_text"] == "#050505"
        card = page.locator(".login-card")
        assert card.evaluate("e => getComputedStyle(e).backgroundColor") == "rgba(20, 20, 20, 0.92)"
        assert card.evaluate("e => getComputedStyle(e).borderTopColor") == "rgba(0, 180, 216, 0.2)"
        # Jen's full logo, loaded, about 124 px high, in its own proportions, with no text tagline under it
        logo = page.locator(".logo-img")
        expect(logo).to_have_attribute("src", "/static/icons/jen-logo-full-transparent.svg")
        shape = logo.evaluate(
            "e => ({w: e.naturalWidth, h: e.naturalHeight, box: e.getBoundingClientRect().toJSON(), fit: getComputedStyle(e).objectFit})"
        )
        assert shape["w"] > 0 and abs(shape["box"]["height"] - 124) <= 1 and shape["fit"] == "contain", shape
        assert abs(shape["box"]["width"] / shape["box"]["height"] - 3000 / 1384) < 0.02, shape
        expect(page.locator(".logo-sub")).to_have_count(0)
        # the grid, both orbs and a waterfall that moves
        expect(page.locator(".bg-grid")).to_have_count(1)
        expect(page.locator(".orb")).to_have_count(2)
        canvas = page.locator("#bgCanvas")
        assert canvas.evaluate("e => getComputedStyle(e).opacity") == "0.18"
        page.wait_for_function(
            "() => document.getElementById('bgCanvas').jenWaterfall && document.getElementById('bgCanvas').jenWaterfall.moving()"
        )
        first = canvas.evaluate("c => c.toDataURL()")
        page.wait_for_timeout(400)
        assert canvas.evaluate("c => c.toDataURL()") != first, "the waterfall is moving"
        # a field's focus ring is the accent
        page.locator("#f-username").focus()
        assert (
            page.locator("#f-username").evaluate("e => getComputedStyle(e).borderTopColor") == "rgba(0, 180, 216, 0.5)"
        )
        assert not errors, errors

    def test_signing_in_still_works(self, page, base_url):
        login(page, base_url, ADMIN_USERNAME, ADMIN_PASSWORD, f"{base_url}/")

    def test_the_bar_shows_one_logo_and_a_light_theme_shows_the_light_file(self, logged_in_page, base_url):
        page = logged_in_page
        page.goto(f"{base_url}/about")
        shown = page.locator(".nav-brand-logo:visible")
        expect(shown).to_have_count(1)
        expect(shown).to_have_attribute("src", "/static/icons/jen-logo-navbar.svg")
        assert shown.evaluate("e => e.naturalWidth") > 0
        expect(page.locator(".jen-own-logo--about:visible")).to_have_attribute(
            "src", "/static/icons/jen-logo-transparent.svg"
        )
        page.evaluate("localStorage.setItem('jen-theme-pick', 'light')")
        try:
            page.reload()
            assert page.evaluate("document.documentElement.dataset.theme") == "light"
            shown = page.locator(".nav-brand-logo:visible")
            expect(shown).to_have_count(1)
            expect(shown).to_have_attribute("src", "/static/icons/jen-logo-navbar-light.svg")
            assert shown.evaluate("e => e.naturalWidth") > 0
            expect(page.locator(".jen-own-logo--about:visible")).to_have_attribute(
                "src", "/static/icons/jen-logo-transparent-light.svg"
            )
        finally:
            page.evaluate("localStorage.removeItem('jen-theme-pick')")


class TestCustomColors:
    def test_one_saved_look_is_on_all_three_pages_and_on_the_idle_dialog(self, page, base_url):
        errors = _errors(page)
        _set_look(CUSTOM)
        page.set_viewport_size({"width": 1280, "height": 900})
        try:
            page.goto(f"{base_url}/login")
            look = _page_matches(page, CUSTOM, "sign-in")
            assert page.locator("#bgCanvas").evaluate("e => getComputedStyle(e).opacity") == "0.3"
            assert page.locator(".orb-1").evaluate("e => getComputedStyle(e).backgroundColor") == "rgb(155, 89, 182)"

            _to_forced_page(page, base_url)
            _page_matches(page, CUSTOM, "forced password change")
            expect(page.locator(".bg-canvas, .bg-grid, .orb")).to_have_count(4)
            # the idle-session dialog on this page: its button is the same fill (it is not showing; its style is the question)
            stay = page.locator("#jen-session-stay")
            start, end = look["button_fill"]
            assert (
                stay.evaluate("e => getComputedStyle(e).backgroundImage")
                == f"linear-gradient(135deg, {_rgb(start)}, {_rgb(end)})"
            )
            assert stay.evaluate("e => getComputedStyle(e).color") == _rgb(look["button_text"])

            _to_mfa_page(page, base_url)
            _page_matches(page, CUSTOM, "MFA challenge")
            expect(page.locator(".bg-canvas, .bg-grid, .orb")).to_have_count(4)
            expect(page.locator(".logo-img")).to_have_attribute("src", "/static/icons/jen-logo-full-transparent.svg")
        finally:
            _drop_users()
        assert not errors, errors

    def test_a_switch_that_is_off_takes_its_layer_off_the_page(self, page, base_url):
        _set_look({"login_anim_enabled": "0", "login_glow_enabled": "0", "login_grid_enabled": "0"})
        page.goto(f"{base_url}/login")
        expect(page.locator(".bg-canvas, .bg-grid, .orb")).to_have_count(0)
        assert page.evaluate("typeof window.jenLoginWaterfall") == "undefined", "no canvas, so the script is not loaded"
        expect(page.locator(".login-card")).to_be_visible()


def _open_card(page, base_url, width=1440):
    page.set_viewport_size({"width": width, "height": 1000})
    page.goto(f"{base_url}/settings/appearance")
    card = page.locator("#app-login")
    card.scroll_into_view_if_needed()
    expect(card.locator(".card-title")).to_contain_text("Login Page")
    # the preview is a shadow root; its canvas has its size once the stylesheet inside it has loaded. (Every wait in this file is a FUNCTION: a string that is an
    # expression is evaluated with eval when it has to be asked a second time, and the page's Content-Security-Policy refuses eval.)
    page.wait_for_function(
        "() => { const c = document.getElementById('login-look-preview').shadowRoot.querySelector('.bg-canvas'); return c && c.jenWaterfall && c.width > 100; }"
    )
    return card


def _stage(page):
    return page.locator("#login-look-preview .login-look")


def _type_color(page, key, value):
    field = page.locator(f"#f-{key}")
    field.fill(value)
    return field


def _slide(page, value):
    page.locator("#f-login_anim_opacity").evaluate(
        "(e, v) => { e.value = v; e.dispatchEvent(new Event('input', {bubbles: true})); }", value
    )


class TestTheCard:
    def test_the_preview_follows_every_control_without_a_navigation(self, logged_in_page, base_url):
        page = logged_in_page
        errors = _errors(page)
        card = _open_card(page, base_url)
        page.evaluate("window.__q265 = 'the same page'")
        stage = _stage(page)
        names = list(_derived({})["vars"])
        assert stage.evaluate(READ_VARS, names) == _derived({})["vars"], "the preview opens on the stored look"
        expect(page.locator("#login-look-preview .login-card")).to_be_visible()
        expect(page.locator("#login-look-preview .logo-img")).to_have_attribute(
            "src", "/static/icons/jen-logo-full-transparent.svg"
        )

        # the accent: the preview's button follows, and the picker beside the field
        _type_color(page, "login_accent_color", "#c0392b")
        now = {"login_accent_color": "#C0392B"}
        assert stage.evaluate(READ_VARS, names) == _derived(now)["vars"]
        button = page.locator("#login-look-preview .login-btn")
        assert "rgb(192, 57, 43)" in button.evaluate("e => getComputedStyle(e).backgroundImage")
        assert button.evaluate("e => getComputedStyle(e).color") == "rgb(255, 255, 255)"
        assert card.locator('.login-look-picker[data-pairs="login_accent_color"]').input_value() == "#c0392b"

        # the background, the illumination, the opacity
        _type_color(page, "login_bg_color", "#221133")
        _type_color(page, "login_glow_color", "#FFAA00")
        _slide(page, "0.45")
        now.update(login_bg_color="#221133", login_glow_color="#FFAA00", login_anim_opacity="0.45")
        assert stage.evaluate(READ_VARS, names) == _derived(now)["vars"]
        assert stage.evaluate("e => getComputedStyle(e).backgroundColor") == "rgb(34, 17, 51)"
        assert page.locator("#login-look-preview .bg-canvas").evaluate("e => getComputedStyle(e).opacity") == "0.45"
        assert (
            page.locator("#login-look-preview .orb-1").evaluate("e => getComputedStyle(e).backgroundColor")
            == "rgb(255, 170, 0)"
        )
        expect(page.locator("#login-look-opacity-value")).to_have_text("0.45")

        # a light card: the logo with dark letters, and dark text
        _type_color(page, "login_card_color", "#FFFFFF")
        now.update(login_card_color="#FFFFFF")
        assert stage.evaluate(READ_VARS, names) == _derived(now)["vars"]
        expect(page.locator("#login-look-preview .logo-img")).to_have_attribute(
            "src", "/static/icons/jen-logo-full-transparent-light.svg"
        )
        assert (
            page.locator("#login-look-preview .login-card").evaluate("e => getComputedStyle(e).color")
            == "rgb(28, 28, 28)"
        )

        # the three switches
        for key, selector, count in (
            ("login_grid_enabled", ".bg-grid", 1),
            ("login_glow_enabled", ".orb", 2),
            ("login_anim_enabled", ".bg-canvas", 1),
        ):
            layer = page.locator(f"#login-look-preview {selector}")
            expect(layer.locator("visible=true")).to_have_count(count)
            page.locator(f"#f-{key}").uncheck()
            expect(layer.locator("visible=true")).to_have_count(0)
            page.locator(f"#f-{key}").check()
            expect(layer.locator("visible=true")).to_have_count(count)

        # all of it in the one page, and nothing of it stored
        assert (
            page.evaluate("window.__q265") == "the same page"
            and page.url.split("#")[0] == f"{base_url}/settings/appearance"
        )
        assert _stored() == {}
        expect(page.locator("iframe")).to_have_count(0)
        assert not errors, errors

    def test_the_waterfall_recolors_with_no_reload(self, logged_in_page, base_url):
        page = logged_in_page
        _open_card(page, base_url)
        page.evaluate("window.__q265 = 'the same page'")
        canvas = page.locator("#login-look-preview .bg-canvas")
        page.wait_for_function(
            "() => { const c = document.getElementById('login-look-preview').shadowRoot.querySelector('.bg-canvas');"
            " const d = c.getContext('2d').getImageData(0, 0, c.width, c.height).data; for (let i = 3; i < d.length; i += 4) if (d[i] > 0) return true; return false; }"
        )
        before = canvas.evaluate(PAINTED)
        assert before["any"] > 0 and before["red"] == 0, before
        _type_color(page, "login_waterfall_color", "#FF0000")
        # (fixup 1) the waterfall draws a few glyphs a frame, and a slow machine has drawn few of them after any fixed wait (13 on CI's runner after
        # 1.5 s): wait for the red ones themselves. A waterfall that never recolors ends this wait with a timeout
        page.wait_for_function(f"c => ({PAINTED})(c).red > 20", arg=canvas.element_handle(), timeout=20000)
        assert page.evaluate("window.__q265") == "the same page"

    def test_the_preview_derives_exactly_what_the_server_derives(self, logged_in_page, base_url):
        """The page has its own copy of the derivation (it cannot ask the server on every keystroke). Seventy palettes, each compared name by name and value by
        value: the defaults, the light card, colors at the edge of each rule, and sixty at random from a fixed seed."""
        page = logged_in_page
        _open_card(page, base_url)
        rng = random.Random(265)

        def any_color():
            return "#" + "".join(f"{rng.randrange(256):02X}" for _ in range(3))

        palettes = [
            {},
            LIGHT,
            {k: v for k, v in CUSTOM.items() if k.endswith("_color")},
            {"login_accent_color": "#767676"},
            {"login_accent_color": "#777777"},
            {"login_accent_color": "#0086A3"},
            {"login_card_color": "#808080", "login_bg_color": "#808080", "login_accent_color": "#808080"},
            {"login_card_color": "#757575", "login_bg_color": "#000000"},
            {"login_card_color": "#FFFFFF", "login_bg_color": "#000000", "login_accent_color": "#FFFFFF"},
            {"login_card_color": "#000000", "login_bg_color": "#FFFFFF", "login_accent_color": "#000000"},
        ]
        for _ in range(60):
            palettes.append(
                {
                    k: any_color()
                    for k in (
                        "login_bg_color",
                        "login_card_color",
                        "login_accent_color",
                        "login_waterfall_color",
                        "login_glow_color",
                    )
                }
            )
            palettes[-1]["login_anim_opacity"] = f"{rng.randrange(61) / 100:.2f}"
        sent = []
        for p in palettes:
            v = {**_defaults(), **p}
            sent.append(
                {
                    "bg": v["login_bg_color"],
                    "card": v["login_card_color"],
                    "accent": v["login_accent_color"],
                    "rain": v["login_waterfall_color"],
                    "glow": v["login_glow_color"],
                    "opacity": v["login_anim_opacity"],
                }
            )
        found = page.evaluate("list => list.map(v => loginLookVars(v))", sent)
        for p, got in zip(palettes, found, strict=True):
            want = _derived(p)
            assert got["vars"] == want["vars"], p
            assert got["side"] == want["scheme"], p

    def test_save_reaches_an_anonymous_browser_at_once_and_reset_puts_the_look_back(
        self, logged_in_page, base_url, browser
    ):
        page = logged_in_page
        card = _open_card(page, base_url)
        for key in (
            "login_bg_color",
            "login_card_color",
            "login_accent_color",
            "login_waterfall_color",
            "login_glow_color",
        ):
            _type_color(page, key, CUSTOM[key].lower())
        _slide(page, "0.3")
        page.locator("#f-login_grid_enabled").uncheck()
        card.get_by_role("button", name="Save Login Page", exact=True).click()
        page.wait_for_url(f"{base_url}/settings/appearance#app-login")
        expect(page.locator(".alert", has_text="Login page appearance saved.")).to_be_visible()
        saved = {**CUSTOM, "login_grid_enabled": "0"}
        assert _stored() == saved
        expect(page.locator("#f-login_accent_color")).to_have_value("#2ECC71")

        # someone who is not signed in, in a browser that has never seen this install
        context = browser.new_context()
        try:
            anonymous = context.new_page()
            anonymous.goto(f"{base_url}/login")
            _page_matches(anonymous, saved, "sign-in, anonymous")
            expect(anonymous.locator(".bg-grid")).to_have_count(0)

            # Reset to Defaults asks first, then puts the nine values back
            _open_card(page, base_url)
            page.locator("#app-login").get_by_role("button", name="Reset to Defaults").click()
            expect(page.locator("#jen-confirm-ok")).to_have_text("Reset")
            page.locator("#jen-confirm-ok").click()
            page.wait_for_url(f"{base_url}/settings/appearance#app-login")
            expect(page.locator(".alert", has_text="Login page appearance reset to defaults.")).to_be_visible()
            assert _stored() == _defaults()
            anonymous.reload()
            _page_matches(anonymous, {}, "sign-in, anonymous, after the reset")
            expect(anonymous.locator(".bg-grid")).to_have_count(1)
        finally:
            context.close()

    def test_a_bad_value_is_caught_in_the_page_and_by_the_server(self, logged_in_page, base_url):
        page = logged_in_page
        card = _open_card(page, base_url)
        page.evaluate("window.__q265 = 'the same page'")
        names = list(_derived({})["vars"])
        # (the field takes seven characters, so a longer value cannot be typed into it at all: `#00B4D8;}` and 300 characters are the server's to refuse,
        # tests/test_q265_b.py TestHostileValues)
        for bad in ("red", "#12", "#GGGGGG", "</style"):
            field = _type_color(page, "login_accent_color", bad)
            assert field.evaluate("e => e.matches(':invalid')"), bad
            assert _stage(page).evaluate(READ_VARS, names) == _derived({})["vars"], f"{bad!r} reached the preview"
        # the browser does not send the form
        card.get_by_role("button", name="Save Login Page", exact=True).click()
        page.wait_for_timeout(300)
        assert page.evaluate("window.__q265") == "the same page" and _stored() == {}
        # and when a form is sent anyway (no browser check), the server refuses it under its field
        page.locator("#login-look-form").evaluate("f => { f.noValidate = true; }")
        card.get_by_role("button", name="Save Login Page", exact=True).click()
        page.wait_for_url(f"{base_url}/settings/appearance#app-login")
        expect(page.locator("#f-login_accent_color-error")).to_contain_text(
            "Primary accent color must be a # and six hex digits"
        )
        expect(page.locator("#f-login_accent_color")).to_have_value("#00B4D8")
        assert _stored() == {} and "</style>" not in page.locator("#app-login").inner_text()

    def test_the_card_fits_a_phone(self, logged_in_page, base_url):
        page = logged_in_page
        page.set_viewport_size({"width": 375, "height": 800})
        page.goto(f"{base_url}/settings/appearance")
        expect(page.locator("#app-login")).to_have_count(1)
        assert _no_sideways_scroll(page)


class TestLogoContrast:
    def test_a_light_card_takes_the_logo_with_dark_letters(self, page, base_url):
        _set_look(LIGHT)
        page.goto(f"{base_url}/login")
        look = _page_matches(page, LIGHT, "sign-in, light card")
        assert look["scheme"] == "light"
        logo = page.locator(".logo-img")
        expect(logo).to_have_attribute("src", "/static/icons/jen-logo-full-transparent-light.svg")
        assert logo.evaluate("e => e.naturalWidth") > 0
        assert page.locator(".login-card").evaluate("e => getComputedStyle(e).color") == "rgb(28, 28, 28)"
        assert page.evaluate("getComputedStyle(document.documentElement).colorScheme") == "light"

    @pytest.mark.parametrize(("viewbox", "wide"), [("0 0 300 80", False), ("0 0 2000 100", True)])
    def test_an_uploaded_logo_is_shown_with_the_text_tagline_and_is_never_stretched(
        self, page, base_url, viewbox, wide
    ):
        from jen import extensions

        width, height = (int(n) for n in viewbox.split()[2:])
        path = f"{extensions.NAV_LOGO_PATH}.svg"
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(
                f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="{viewbox}"><rect width="{width}" height="{height}" fill="orange"/></svg>'
            )
        try:
            # the wide file on a phone, where the card is narrowest; the ordinary one where the card has room for it at 72 px
            page.set_viewport_size({"width": 375 if wide else 1280, "height": 800})
            page.goto(f"{base_url}/login")
            logo = page.locator(".logo-img")
            expect(logo).to_have_class("logo-img logo-img--uploaded")
            assert "/content/branding/nav_logo.svg?v=" in logo.get_attribute("src")
            expect(page.locator(".logo-sub")).to_have_text("The Kea DHCP Management Console")
            shape = logo.evaluate(
                "e => ({w: e.naturalWidth, box: e.getBoundingClientRect().toJSON(), fit: getComputedStyle(e).objectFit})"
            )
            inner = page.locator(".logo-wrap").bounding_box()["width"]
            assert shape["w"] > 0 and shape["fit"] == "contain" and abs(shape["box"]["height"] - 72) <= 1, shape
            assert shape["box"]["width"] <= inner + 0.5, (shape, inner)
            if wide:
                # the file is twenty times as wide as it is high: the box is the card's width and the drawing keeps its proportions inside it
                assert abs(shape["box"]["width"] - inner) <= 1, (shape, inner)
            else:
                assert abs(shape["box"]["width"] / shape["box"]["height"] - width / height) < 0.05, shape
            assert _no_sideways_scroll(page)
        finally:
            os.remove(path)
        page.reload()
        expect(page.locator(".logo-img")).to_have_attribute("src", "/static/icons/jen-logo-full-transparent.svg")
        expect(page.locator(".logo-sub")).to_have_count(0)


class TestAPhone:
    def test_none_of_the_three_pages_scrolls_sideways_at_375_px(self, page, base_url):
        page.set_viewport_size({"width": 375, "height": 667})
        try:
            page.goto(f"{base_url}/login")
            self._fits(page, "sign-in")
            _to_forced_page(page, base_url)
            self._fits(page, "forced password change")
            _to_mfa_page(page, base_url)
            self._fits(page, "MFA challenge")
        finally:
            _drop_users()

    @staticmethod
    def _fits(page, where):
        assert _no_sideways_scroll(page), where
        card = page.locator(".login-card").bounding_box()
        logo = page.locator(".logo-img").bounding_box()
        assert card["x"] >= 0 and card["x"] + card["width"] <= 375, (where, card)
        assert logo["x"] >= card["x"] and logo["x"] + logo["width"] <= card["x"] + card["width"], (where, logo, card)
        # a card taller than the window is reached by scrolling: its top is on the page, never above it
        assert card["y"] >= 0, (where, card)
        button = page.locator(".login-btn:visible").first.bounding_box()
        assert button["x"] >= card["x"] and button["x"] + button["width"] <= card["x"] + card["width"], (where, button)


class TestReducedMotion:
    MOTION = """() => {
        const c = document.getElementById('bgCanvas');
        return {moving: c.jenWaterfall.moving(), orb: getComputedStyle(document.querySelector('.orb-1')).animationName};
    }"""

    def test_the_waterfall_is_one_still_frame_and_the_orbs_do_not_drift(self, page, base_url):
        page.emulate_media(reduced_motion="reduce")
        page.goto(f"{base_url}/login")
        page.wait_for_function("() => !!document.getElementById('bgCanvas').jenWaterfall")
        canvas = page.locator("#bgCanvas")
        assert page.evaluate(self.MOTION) == {"moving": False, "orb": "none"}
        painted = canvas.evaluate(PAINTED)
        assert painted["any"] > 0 and painted["width"] > 100, f"the still frame is drawn: {painted}"
        first = canvas.evaluate("c => c.toDataURL()")
        page.wait_for_timeout(600)
        assert canvas.evaluate("c => c.toDataURL()") == first, "the canvas changed between two frames"

    def test_the_control_without_the_preference_it_moves(self, page, base_url):
        page.emulate_media(reduced_motion="no-preference")
        page.goto(f"{base_url}/login")
        page.wait_for_function("() => !!document.getElementById('bgCanvas').jenWaterfall")
        canvas = page.locator("#bgCanvas")
        assert page.evaluate(self.MOTION) == {"moving": True, "orb": "login-orb-drift"}
        first = canvas.evaluate("c => c.toDataURL()")
        page.wait_for_timeout(600)
        assert canvas.evaluate("c => c.toDataURL()") != first

    def test_a_preference_that_changes_while_the_page_is_open_is_followed(self, page, base_url):
        page.goto(f"{base_url}/login")
        page.wait_for_function("() => document.getElementById('bgCanvas').jenWaterfall.moving()")
        page.emulate_media(reduced_motion="reduce")
        page.wait_for_function("() => !document.getElementById('bgCanvas').jenWaterfall.moving()")
        first = page.locator("#bgCanvas").evaluate("c => c.toDataURL()")
        page.wait_for_timeout(400)
        assert page.locator("#bgCanvas").evaluate("c => c.toDataURL()") == first

    def test_the_previews_still_frame_is_drawn_again_in_a_new_color(self, logged_in_page, base_url):
        page = logged_in_page
        page.emulate_media(reduced_motion="reduce")
        _open_card(page, base_url)
        canvas = page.locator("#login-look-preview .bg-canvas")
        assert canvas.evaluate("c => c.jenWaterfall.moving()") is False
        assert canvas.evaluate(PAINTED)["red"] == 0
        _type_color(page, "login_waterfall_color", "#FF0000")
        assert canvas.evaluate(PAINTED)["red"] > 20
        first = canvas.evaluate("c => c.toDataURL()")
        page.wait_for_timeout(400)
        assert canvas.evaluate("c => c.toDataURL()") == first

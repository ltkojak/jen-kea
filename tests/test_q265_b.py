"""
tests/test_q265_b.py
────────────────────
Q265, lane B: the sign-in pages take the new Jen brand, and a superadmin sets their look under Settings, Appearance, Login Page.

The contract, and where it is true:

* persisted  nine rows of the `settings` table (`LOGIN_LOOK_DEFAULTS`), written all or none by two superadmin routes;
* derived    ONE reader, `jen/routes/settings/branding.py login_look`: each stored value validated (a missing or bad one is its default), every color derived;
* delivered  CSS custom properties written by ONE partial on the sign-in page, the MFA challenge and the forced password change page; no template computes a color;
* live       a save shows on the next request (the settings cache is invalidated by the write);
* exported and restored  the rows ride in Jen's own export of `settings` and come back with its import.

The classes follow the specification's section 6 by name: default colors, custom colors, persistence, reset, authorization, the unauthenticated page, logo
contrast, the button's contrast floor, an upgrade, export and import, and every hostile value a field can be sent. What needs a browser (a 375 px page, reduced
motion, the live preview) is tests/e2e/test_q265_b.py; this file holds the source half of each.
"""

import hashlib
import html
import math
import pathlib
import re

import pytest

from jen import extensions
from jen.models.user import _invalidate_settings_cache
from jen.routes.settings import branding
from tests.conftest import restricted_client

ROOT = pathlib.Path(__file__).resolve().parent.parent
TEMPLATES = ROOT / "templates"
STATIC = ROOT / "static"

KEYS = list(branding.LOGIN_LOOK_DEFAULTS)
SAVE, RESET = "/settings/login-look/save", "/settings/login-look/reset"

#: A look that differs from the default in every one of the nine values.
CUSTOM = {
    "login_bg_color": "#101822",
    "login_card_color": "#182430",
    "login_accent_color": "#2ECC71",
    "login_waterfall_color": "#F39C12",
    "login_glow_color": "#9B59B6",
    "login_anim_opacity": "0.30",
    "login_anim_enabled": "1",
    "login_glow_enabled": "0",
    "login_grid_enabled": "0",
}
LIGHT = {
    **branding.LOGIN_LOOK_DEFAULTS,
    "login_bg_color": "#E9EEF2",
    "login_card_color": "#FFFFFF",
    "login_accent_color": "#0086A3",
}


def _form(values):
    """What a browser sends for these nine values: an unticked box sends nothing."""
    return {k: v for k, v in values.items() if not (k in branding.LOGIN_LOOK_SWITCH_KEYS and v == "0")}


def _stored(db):
    db.commit()  # the routes wrote through their own connections
    with db.cursor() as cur:
        cur.execute("SELECT setting_key, setting_value FROM settings WHERE setting_key LIKE 'login\\_%%'")
        return {r["setting_key"]: r["setting_value"] for r in cur.fetchall()}


def _store(db, key, value):
    with db.cursor() as cur:
        cur.execute(
            "INSERT INTO settings (setting_key, setting_value) VALUES (%s, %s) ON DUPLICATE KEY UPDATE setting_value=VALUES(setting_value)",
            (key, value),
        )
    db.commit()
    _invalidate_settings_cache()


def _audits(db, action):
    db.commit()
    with db.cursor() as cur:
        cur.execute("SELECT details FROM audit_log WHERE action=%s", (action,))
        return [r["details"] for r in cur.fetchall()]


def _vars(page_html):
    """The custom properties the partial wrote on the page: {name: value}."""
    block = re.search(r"\.login-look \{ ((?:--login-[a-z0-9-]+: [^;]+; )+)\}", page_html)
    assert block, "the page carries no .login-look block"
    return dict(re.findall(r"(--login-[a-z0-9-]+): ([^;]+);", block.group(1)))


def _absent(value, page, before):
    """`value` did not reach `page`: it is there exactly as often as on the same page before it was sent (`</style>` is on every page; the others are on none).
    A value of three characters or fewer is not looked for (`red` is in `required`): for those the page's custom properties are compared instead."""
    if len(value) > 3:
        for form in {value, html.escape(value)}:
            assert page.count(form) == before.count(form), f"{form[:40]!r} is on the page"
        if value != "</style>":
            assert value not in page


def _sign_in_page(app):
    return app.test_client().get("/login").get_data(as_text=True)


def _mfa_page(app):
    c = app.test_client()
    with c.session_transaction() as sess:
        sess["mfa_pending_user_id"] = 1
        sess["mfa_pending_username"] = "admin"
    r = c.get("/mfa/verify")
    assert r.status_code == 200
    return r.get_data(as_text=True)


def _forced_page(app, db, username):
    from tests.test_password_change_enforcement import _client_with_must_change_password

    c, _ = _client_with_must_change_password(app.test_client(), db, username=username)
    r = c.get("/force-password-change")
    assert r.status_code == 200
    return r.get_data(as_text=True)


def _three_pages(app, db, tag):
    return {
        "sign-in": _sign_in_page(app),
        "MFA challenge": _mfa_page(app),
        "forced password change": _forced_page(app, db, f"q265b_{tag}"),
    }


class TestTheDefaultsTable:
    def test_the_nine_keys_and_their_defaults(self):
        assert branding.LOGIN_LOOK_DEFAULTS == {
            "login_bg_color": "#0D0D0D",
            "login_card_color": "#141414",
            "login_accent_color": "#00B4D8",
            "login_waterfall_color": "#00B4D8",
            "login_glow_color": "#00B4D8",
            "login_anim_opacity": "0.18",
            "login_anim_enabled": "1",
            "login_glow_enabled": "1",
            "login_grid_enabled": "1",
        }
        assert branding.LOGIN_ANIM_OPACITY_MAX == 0.6, "the mockup's slider maximum"
        assert set(branding.LOGIN_LOOK_LABELS) == set(KEYS) == set(branding.LOGIN_LOOK_REFUSALS)

    def test_every_default_passes_its_own_rule_unchanged(self):
        for key, default in branding.LOGIN_LOOK_DEFAULTS.items():
            assert branding.login_look_clean(key, default) == default, key

    @pytest.mark.parametrize(
        ("key", "raw", "stored"),
        [
            ("login_bg_color", "#abcdef", "#ABCDEF"),
            ("login_bg_color", "  #AbCdEf ", "#ABCDEF"),
            ("login_anim_opacity", "0", "0.00"),
            ("login_anim_opacity", "0.6", "0.60"),
            ("login_anim_opacity", "0.25", "0.25"),
            ("login_anim_enabled", "0", "0"),
            ("login_grid_enabled", "1", "1"),
        ],
    )
    def test_a_good_value_is_stored_in_one_form(self, key, raw, stored):
        assert branding.login_look_clean(key, raw) == stored

    @pytest.mark.parametrize(
        ("key", "raw"),
        [
            ("login_bg_color", "#FFF"),
            ("login_bg_color", "0D0D0D"),
            ("login_bg_color", "#0D0D0D0"),
            ("login_bg_color", "#0D0D0D\n#111111"),
            ("login_bg_color", None),
            ("login_bg_color", 13),
            ("login_anim_opacity", "0.61"),
            ("login_anim_opacity", "1"),
            ("login_anim_opacity", "-0.1"),
            ("login_anim_opacity", "0.185"),
            ("login_anim_opacity", "1e-1"),
            ("login_anim_opacity", "nan"),
            ("login_anim_opacity", ".5"),
            ("login_anim_opacity", ""),
            ("login_anim_enabled", "on"),
            ("login_anim_enabled", "true"),
            ("login_anim_enabled", "2"),
            ("login_anim_enabled", ""),
            ("no_such_key", "#0D0D0D"),
        ],
    )
    def test_a_value_that_fails_its_rule_is_none(self, key, raw):
        assert branding.login_look_clean(key, raw) is None


class TestDefaultColors:
    """A fresh install, and an upgraded one that has stored nothing: the specification's defaults, on all three pages."""

    def test_the_three_pages_carry_the_default_look(self, app, db):
        assert _stored(db) == {}
        expected = branding.login_look_derive(dict(branding.LOGIN_LOOK_DEFAULTS))["vars"]
        for name, page in _three_pages(app, db, "default").items():
            found = _vars(page)
            assert found == expected, name
            assert found["--login-bg"] == "#0D0D0D" and found["--login-card"] == "rgba(20, 20, 20, 0.92)", name
            assert found["--login-rain-mid"] == found["--login-glow"] == "#00B4D8", name
            assert found["--login-anim-opacity"] == "0.18", name
            assert found["--login-btn-from"] == "#00B4D8" and found["--login-btn-text"] == "#050505", name
            # the waterfall, the grid and both orbs are on, and the one script is there for the canvas
            assert page.count('<canvas class="bg-canvas" id="bgCanvas"') == 1, name
            assert page.count('<div class="bg-grid"></div>') == 1, name
            assert '<div class="orb orb-1"></div>' in page and '<div class="orb orb-2"></div>' in page, name
            assert page.count('<script src="/static/js/login-waterfall.js?v=') == 1, name
            assert "html { color-scheme: dark; }" in page, name

    def test_the_canvas_fade_is_the_background(self):
        for bg in ("#0D0D0D", "#E9EEF2", "#123456"):
            look = branding.login_look_derive({**branding.LOGIN_LOOK_DEFAULTS, "login_bg_color": bg})
            r, g, b = (int(bg[i : i + 2], 16) for i in (1, 3, 5))
            assert look["vars"]["--login-rain-fade"] == f"rgba({r}, {g}, {b}, 0.05)"
            assert look["vars"]["--login-bg"] == bg

    def test_the_waterfalls_shades_are_the_old_ones_at_the_default(self):
        """The drawing had three fixed colors (#48cae4, #00b4d8, #0d3a4a). Derived from Jen Blue on the new background they are within a few steps of them."""
        v = branding.login_look_derive(dict(branding.LOGIN_LOOK_DEFAULTS))["vars"]
        assert (v["--login-rain-bright"], v["--login-rain-mid"], v["--login-rain-dim"]) == (
            "#4DCBE4",
            "#00B4D8",
            "#093C46",
        )

    def test_every_translucent_accent_is_derived_from_the_one_color(self):
        look = branding.login_look_derive({**branding.LOGIN_LOOK_DEFAULTS, "login_accent_color": "#102030"})
        tints = {k: v for k, v in look["vars"].items() if re.fullmatch(r"--login-accent-\d\d", k)}
        assert len(tints) == len(branding.LOGIN_LOOK_RULES["accent_alphas"]) == 12
        for name, value in tints.items():
            assert value == f"rgba(16, 32, 48, {int(name[-2:]) / 100:g})", name


class TestCustomColors:
    def test_a_saved_look_is_on_all_three_pages(self, app, logged_in_client, db):
        r = logged_in_client.post(SAVE, data=_form(CUSTOM))
        assert r.status_code == 302 and r.headers["Location"].endswith("/settings/appearance#app-login")
        expected = branding.login_look_derive(dict(CUSTOM))["vars"]
        for name, page in _three_pages(app, db, "custom").items():
            found = _vars(page)
            assert found == expected, name
            assert found["--login-bg"] == "#101822" and found["--login-card"] == "rgba(24, 36, 48, 0.92)", name
            assert found["--login-btn-from"] == "#2ECC71" and found["--login-rain-mid"] == "#F39C12", name
            assert found["--login-glow"] == "#9B59B6" and found["--login-anim-opacity"] == "0.30", name
            # illumination and grid are off: neither is on the page; the waterfall is on
            assert "bg-grid" not in page and 'class="orb' not in page, name
            assert 'id="bgCanvas"' in page and "login-waterfall.js" in page, name
            assert "#00B4D8" not in page and "0, 180, 216" not in page, f"{name} still draws Jen Blue somewhere"

    def test_with_the_animation_off_there_is_no_canvas_and_no_script(self, app, logged_in_client, db):
        logged_in_client.post(SAVE, data=_form({**branding.LOGIN_LOOK_DEFAULTS, "login_anim_enabled": "0"}))
        for name, page in _three_pages(app, db, "noanim").items():
            assert "bgCanvas" not in page and "login-waterfall.js" not in page, name
            assert '<div class="bg-grid"></div>' in page and '<div class="orb orb-1"></div>' in page, name

    def test_the_look_does_not_follow_a_persons_theme(self, app, logged_in_client, db):
        """The install's default theme is another matter: Light as the default theme changes nothing on the sign-in page."""
        from jen.models.user import set_global_setting

        before = _vars(_sign_in_page(app))
        set_global_setting("theme_default", "light")
        page = _sign_in_page(app)
        assert _vars(page) == before and "html { color-scheme: dark; }" in page


class TestPersistence:
    def test_a_save_writes_nine_rows_in_their_stored_form(self, logged_in_client, db):
        sent = {**CUSTOM, "login_bg_color": " #abcdef ", "login_anim_opacity": "0.3"}
        logged_in_client.post(SAVE, data=_form(sent))
        assert _stored(db) == {**CUSTOM, "login_bg_color": "#ABCDEF", "login_anim_opacity": "0.30"}
        assert _audits(db, "SAVE_LOGIN_LOOK") == ["Login page appearance saved by admin"]

    def test_it_is_read_back_in_a_new_session_after_a_restart(self, app, logged_in_client, db):
        logged_in_client.post(SAVE, data=_form(CUSTOM))
        _invalidate_settings_cache()  # what a restart of the service does to the 30-second cache: the next read is the table's
        fresh = app.test_client()
        assert _vars(fresh.get("/login").get_data(as_text=True))["--login-btn-from"] == "#2ECC71"
        look = branding.login_look()
        assert look["settings"] == CUSTOM

    def test_a_save_shows_on_the_very_next_request(self, app, logged_in_client):
        assert _vars(_sign_in_page(app))["--login-btn-from"] == "#00B4D8"  # the cache now holds the default
        logged_in_client.post(SAVE, data=_form(CUSTOM))
        assert _vars(_sign_in_page(app))["--login-btn-from"] == "#2ECC71"

    def test_the_card_shows_what_is_stored(self, logged_in_client):
        logged_in_client.post(SAVE, data=_form(CUSTOM))
        body = logged_in_client.get("/settings/appearance").get_data(as_text=True)
        card = body[body.index('id="app-login"') : body.index("<!-- Favicon -->")]
        for key in branding.LOGIN_LOOK_COLOR_KEYS:
            assert re.search(rf'name="{key}" id="f-{key}" class="login-look-hex" value="{CUSTOM[key]}"', card), key
        assert 'id="f-login_anim_opacity" min="0" max="0.6" step="0.01" value="0.30"' in card
        assert re.search(r'name="login_anim_enabled" id="f-login_anim_enabled" value="1" checked>', card)
        assert re.search(r'name="login_glow_enabled" id="f-login_glow_enabled" value="1" >', card)
        assert "Login page appearance saved." in body


class TestReset:
    def test_reset_puts_the_nine_keys_back_to_their_defaults(self, app, logged_in_client, db):
        logged_in_client.post(SAVE, data=_form(CUSTOM))
        r = logged_in_client.post(
            RESET, data=_form(CUSTOM)
        )  # the button is in the form, so the fields ride along and are not read
        assert r.status_code == 302 and r.headers["Location"].endswith("/settings/appearance#app-login")
        assert _stored(db) == branding.LOGIN_LOOK_DEFAULTS
        assert _vars(_sign_in_page(app)) == branding.login_look_derive(dict(branding.LOGIN_LOOK_DEFAULTS))["vars"]
        assert _audits(db, "RESET_LOGIN_LOOK") == ["Login page appearance reset to defaults by admin"]
        assert "Login page appearance reset to defaults." in logged_in_client.get("/settings/appearance").get_data(
            as_text=True
        )

    def test_reset_is_a_post(self, logged_in_client, db):
        logged_in_client.post(SAVE, data=_form(CUSTOM))
        assert logged_in_client.get(RESET).status_code == 405 and logged_in_client.get(SAVE).status_code == 405
        assert _stored(db) == CUSTOM


class TestAuthorization:
    @pytest.mark.parametrize("role", ["admin", "viewer"])
    @pytest.mark.parametrize("path", [SAVE, RESET])
    def test_an_admin_and_a_viewer_are_refused_and_nothing_changes(self, client, db, role, path):
        _store(db, "login_accent_color", "#123456")
        c, _uid = restricted_client(client, db, allowed_subnets=[], role=role)
        r = c.post(path, data=_form(CUSTOM), follow_redirects=False)
        assert (
            r.status_code == 302
            and "login-look" not in r.headers["Location"]
            and "#app-login" not in r.headers["Location"]
        )
        assert _stored(db) == {"login_accent_color": "#123456"}
        assert _audits(db, "SAVE_LOGIN_LOOK") == [] and _audits(db, "RESET_LOGIN_LOOK") == []

    @pytest.mark.parametrize("path", [SAVE, RESET])
    def test_an_anonymous_client_is_sent_to_sign_in_and_nothing_changes(self, client, db, path):
        _store(db, "login_accent_color", "#123456")
        r = client.post(path, data=_form(CUSTOM), follow_redirects=False)
        assert r.status_code == 302 and "/login" in r.headers["Location"]
        assert _stored(db) == {"login_accent_color": "#123456"}

    def test_a_superadmin_sees_the_card(self, logged_in_client):
        body = logged_in_client.get("/settings/appearance").get_data(as_text=True)
        assert body.count('id="app-login"') == 1 and '<a href="#app-login">Login Page</a>' in body
        assert f'action="{SAVE}"' in body and f'formaction="{RESET}"' in body

    def test_an_admin_does_not_see_the_card(self, client, db):
        c, _uid = restricted_client(client, db, allowed_subnets=[], role="admin")
        r = c.get("/settings/appearance")
        body = r.get_data(as_text=True)
        assert r.status_code == 200 and 'id="app-branding"' in body, "an admin still has the Appearance page"
        # the card, its styles and its script are all a superadmin's: nothing of them is on an admin's page
        for needle in (
            'id="app-login"',
            "login-look",
            "Login Page",
            "LOGIN_LOOK_RULES",
            "loginLook",
            "login-waterfall.js",
            "reads_step",
        ):
            assert needle not in body, needle

    def test_a_viewer_does_not_reach_the_page(self, client, db):
        c, _uid = restricted_client(client, db, allowed_subnets=[], role="viewer")
        r = c.get("/settings/appearance", follow_redirects=False)
        assert r.status_code == 302 and b"app-login" not in r.data

    def test_both_routes_are_a_superadmins_by_the_decorator(self):
        import inspect

        for fn in (branding.save_login_look, branding.reset_login_look):
            src = inspect.getsource(fn)
            head = src[: src.index("def ")]
            assert "@login_required" in head and "@_superadmin_required" in head, fn.__name__
            assert 'methods=["POST"]' in head, fn.__name__

    def test_a_post_without_its_token_is_refused(self, app, logged_in_client, db):
        """CSRF as every POST: the unit suite runs with the check off, so this test turns it on for itself."""
        before = app.config.get("WTF_CSRF_ENABLED", False)
        app.config["WTF_CSRF_ENABLED"] = True
        try:
            for path in (SAVE, RESET):
                assert logged_in_client.post(path, data=_form(CUSTOM)).status_code == 403, path
        finally:
            app.config["WTF_CSRF_ENABLED"] = before
        assert _stored(db) == {}

    def test_no_new_route_answers_an_unauthenticated_client(self, app):
        """The lane adds two routes and no third: the sign-in pages get the look in the page itself."""
        rules = sorted(r.rule for r in app.url_map.iter_rules() if "login-look" in r.rule or "login_look" in r.rule)
        assert rules == [RESET, SAVE]
        for rule in app.url_map.iter_rules():
            if rule.rule in (SAVE, RESET):
                assert rule.methods - {"OPTIONS", "HEAD"} == {"POST"}, rule.rule


class TestTheUnauthenticatedPage:
    def test_it_carries_the_look_and_nothing_else_of_the_settings(self, app, logged_in_client):
        logged_in_client.post(SAVE, data=_form(CUSTOM))
        page = _sign_in_page(app)
        for key in KEYS:
            assert key not in page, f"the setting key {key} is on the sign-in page"
        assert "/settings" not in page, "a path under /settings is on the sign-in page"
        for needle in (
            "LOGIN_LOOK",
            "reads_step",
            "label_toward",
            "accent_alphas",
            "data-logo-light",
            "login-look-preview",
        ):
            assert needle not in page, needle
        # what IS there: the custom properties, the stylesheet, and the script only while there is a canvas
        assert set(_vars(page)) == set(branding.login_look_derive(dict(CUSTOM))["vars"])
        assert '<link rel="stylesheet" href="/static/css/login-look.css?v=' in page

    def test_the_static_files_it_asks_for_need_no_session(self, client):
        for path in (
            "/static/css/login-look.css",
            "/static/js/login-waterfall.js",
            "/static/icons/jen-logo-full-transparent.svg",
        ):
            r = client.get(path)
            assert r.status_code == 200, path
            r.close()

    def test_no_frame_exception_was_made_for_the_preview(self, client, logged_in_client):
        assert client.get("/login").headers["X-Frame-Options"] == "DENY"
        r = logged_in_client.get("/settings/appearance")
        assert (
            r.headers["X-Frame-Options"] == "DENY" and "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
        )
        assert "<iframe" not in r.get_data(as_text=True)


class TestLogoContrast:
    def test_a_dark_card_gets_the_logo_with_light_letters_and_no_text_tagline(self, app):
        page = _sign_in_page(app)
        assert (
            '<img src="/static/icons/jen-logo-full-transparent.svg" alt="Jen - Kea DHCP Management" class="logo-img">'
            in page
        )
        assert "jen-logo-full-transparent-light.svg" not in page
        assert "The Kea DHCP Management Console" not in page and "logo-sub" not in page, (
            "the full logo already draws the tagline"
        )
        assert "jen-logo-wide.png" not in page

    def test_a_light_card_gets_the_logo_with_dark_letters_and_dark_text(self, app, logged_in_client, db):
        logged_in_client.post(SAVE, data=_form(LIGHT))
        for name, page in _three_pages(app, db, "light").items():
            assert (
                '<img src="/static/icons/jen-logo-full-transparent-light.svg" alt="Jen - Kea DHCP Management" class="logo-img">'
                in page
            ), name
            assert "jen-logo-full-transparent.svg" not in page, name
            assert "html { color-scheme: light; }" in page, name
            assert _vars(page)["--login-text"] == "#1C1C1C", name

    @pytest.mark.parametrize(
        ("card", "side"),
        [
            ("#000000", "dark"),
            ("#141414", "dark"),
            ("#3A3A3A", "dark"),
            ("#808080", "light"),
            ("#C0C0C0", "light"),
            ("#FFFFFF", "light"),
        ],
    )
    def test_the_file_follows_the_cards_brightness(self, card, side):
        look = branding.login_look_derive(
            {**branding.LOGIN_LOOK_DEFAULTS, "login_bg_color": card, "login_card_color": card}
        )
        assert look["scheme"] == side and look["card_is_light"] == (side == "light")
        assert look["logo"].endswith("-light.svg") == (side == "light")

    def test_the_cards_text_reads_on_any_card(self):
        """Text, the muted text, a label and the accent as text: each is 4.5:1 or better on what is really behind it, the card at 92% over the page."""
        floor = branding.LOGIN_LOOK_RULES["floor"]
        steps = range(0, 256, 51)
        for card in [f"#{r:02X}{g:02X}{b:02X}" for r in steps for g in steps for b in steps]:
            for bg, accent in (("#0D0D0D", "#00B4D8"), ("#FFFFFF", "#808080"), (card, card)):
                look = branding.login_look_derive(
                    {
                        **branding.LOGIN_LOOK_DEFAULTS,
                        "login_bg_color": bg,
                        "login_card_color": card,
                        "login_accent_color": accent,
                    }
                )
                ground = branding._mix(bg, card, branding.LOGIN_LOOK_RULES["card_alpha"])
                for name in ("--login-text", "--login-muted", "--login-label", "--login-accent-ink"):
                    ratio = branding.login_contrast(look["vars"][name], ground)
                    assert ratio >= floor, (card, bg, accent, name, look["vars"][name], round(ratio, 2))

    def test_an_uploaded_logo_is_shown_with_the_text_tagline_under_it(self, app, db, tmp_path, monkeypatch):
        (tmp_path / "nav_logo.svg").write_bytes(
            b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 300 80"><rect width="300" height="80"/></svg>'
        )
        monkeypatch.setattr(extensions, "NAV_LOGO_PATH", str(tmp_path / "nav_logo"))
        for name, page in _three_pages(app, db, "uploaded").items():
            assert re.search(
                r'<img src="/content/branding/nav_logo\.svg\?v=\d+" alt="Jen" class="logo-img logo-img--uploaded">',
                page,
            ), name
            assert page.count('<div class="logo-sub">The Kea DHCP Management Console</div>') == 1, name
            assert "jen-logo-full-transparent" not in page, name

    def test_an_uploaded_logo_is_never_stretched(self):
        css = (STATIC / "css" / "login-look.css").read_text(encoding="utf-8")
        rule = re.search(r"\.login-look \.logo-img \{([^}]*)\}", css).group(1)
        assert "width: auto;" in rule and "max-width: 100%;" in rule and "object-fit: contain;" in rule
        assert re.search(r"\.login-look \.logo-img--uploaded \{ height: 72px; \}", css)
        assert "height: 124px;" in rule, "the full logo needs about 124 px for its tagline to read"

    SHA256 = {
        "jen-logo-full-transparent-light.svg": "d732f3871c7cae5a59a71a0c5315093610406483a32e0b1ec06826c67c267e10",
        "jen-logo-full-transparent.svg": "097238903ddcf817dad41825c6d468e9bf3ae83e5cacfdb90e40145e75b9ca00",
        "jen-logo-navbar-light.svg": "8295cf8e5e5765f242e4bcfe69cdeb6f3e13ea97c9cdec31a79da86b9aad554b",
        "jen-logo-navbar.svg": "aa54982366e9cc04715551f789e1a3771c9c82edfa6a7b4fd545b061089cf338",
        "jen-logo-transparent-light.svg": "06ad876d2579e8e745da79dcb753932c467f2189089ea98b848434df89711e22",
        "jen-logo-transparent.svg": "4e4f440191139e3280d57941418b33ed51b15bb79f4877c67dd56bca0ae8b143",
    }

    @pytest.mark.parametrize("name", sorted(SHA256))
    def test_the_six_files_are_the_ones_that_were_given_and_would_pass_an_upload(self, name):
        data = (
            (STATIC / "icons" / name).read_bytes().replace(b"\r\n", b"\n")
        )  # a Windows checkout may have rewritten the line ends
        assert hashlib.sha256(data).hexdigest() == self.SHA256[name]
        assert branding.svg_upload_rejection(data) is None
        text = data.decode("utf-8")
        for tag in ("<text", "<image", "<script", "<style", "font-family"):
            assert tag not in text, (name, tag)

    def test_the_old_png_files_are_still_shipped(self):
        """An upgrade can only add or overwrite a file: the two old logos stay, and nothing in a template asks for them."""
        for name in ("jen-logo-wide.png", "jen-logo-navbar.png"):
            assert (STATIC / "icons" / name).is_file(), name
            users = [p.name for p in TEMPLATES.rglob("*.html") if name in p.read_text(encoding="utf-8")]
            assert users == [], (name, users)


class TestTheButton:
    """The Sign In button, the same button on the MFA challenge and the forced password change page, and the idle-session dialog's: the accent, with the dark
    text or white, whichever has the higher contrast. Q248 (V4)'s floor, 4.5:1, for EVERY accent."""

    FLOOR = 4.5

    @staticmethod
    def _button(accent):
        look = branding.login_look_derive({**branding.LOGIN_LOOK_DEFAULTS, "login_accent_color": accent})
        return look["button_text"], look["button_fill"]

    def test_the_default_is_dark_text_on_jen_blue(self):
        text, (start, end) = self._button("#00B4D8")
        assert text == "#050505" and start == "#00B4D8" and end == "#008CA8"
        assert branding.login_contrast(text, start) > 7.5 and branding.login_contrast(text, end) > 5

    def test_the_text_is_whichever_has_the_higher_contrast_on_the_accent(self):
        for accent in ("#000000", "#0077B6", "#C0392B", "#2ECC71", "#F1C40F", "#FFFFFF", "#0086A3", "#777777"):
            text, _fill = self._button(accent)
            dark, white = branding.login_contrast("#050505", accent), branding.login_contrast("#FFFFFF", accent)
            assert text == ("#050505" if dark >= white else "#FFFFFF"), accent

    def test_the_floor_holds_over_a_grid_of_accents_and_on_both_ends_of_the_fill(self):
        steps = list(range(0, 256, 15))
        accents = [f"#{r:02X}{g:02X}{b:02X}" for r in steps for g in steps for b in steps]
        accents += [f"#{v:02X}{v:02X}{v:02X}" for v in range(256)]
        accents += (
            [f"#00{v:02X}00" for v in range(256)]
            + [f"#{v:02X}0000" for v in range(256)]
            + [f"#0000{v:02X}" for v in range(256)]
        )
        worst = (99.0, None)
        for accent in accents:
            text, (start, end) = self._button(accent)
            assert start == accent
            for shade in (start, end):
                ratio = branding.login_contrast(text, shade)
                assert ratio >= self.FLOOR, (accent, shade, text, round(ratio, 3))
                worst = min(worst, (ratio, accent))
        assert len(accents) > 6500 and 4.5 <= worst[0] < 4.6, worst

    def test_the_worst_case(self):
        """On a fill of luminance L the dark text has (L + 0.05) / (Ld + 0.05) and white has 1.05 / (L + 0.05). The better of the two is lowest where they are
        equal, (L + 0.05)^2 = 1.05 (Ld + 0.05), and there it is sqrt(1.05 / (Ld + 0.05)). With #050505 that is about 4.51:1; with the page's own #0D0D0D it
        was 4.41:1, under the floor, which is why the dark text is #050505."""
        dark = branding._luminance(branding.LOGIN_LOOK_RULES["dark"])
        bound = math.sqrt(1.05 / (dark + 0.05))
        assert branding.LOGIN_LOOK_RULES["dark"] == "#050505" and 4.5 < bound < 4.52, bound
        assert math.sqrt(1.05 / (branding._luminance("#0D0D0D") + 0.05)) < 4.5, (
            "the control: #0D0D0D does not hold the floor"
        )
        tie = math.sqrt(1.05 * (dark + 0.05)) - 0.05  # the luminance of the worst fill, about 0.183
        assert 0.18 < tie < 0.19
        # every gray, the densest walk through that luminance: none is under the bound
        ratios = [
            branding.login_contrast(self._button(f"#{v:02X}{v:02X}{v:02X}")[0], f"#{v:02X}{v:02X}{v:02X}")
            for v in range(256)
        ]
        assert min(ratios) >= bound - 1e-9 and min(ratios) < bound + 0.05, (min(ratios), bound)

    def test_the_second_shade_is_darker_only_where_the_text_still_reads_on_it(self):
        for accent in ("#00B4D8", "#2ECC71", "#FFFFFF"):  # dark text, and it holds the floor on the darker end too
            text, (start, end) = self._button(accent)
            assert text == "#050505" and end == branding._mix(accent, "#000000", 0.22) and end != start, accent
        for accent in ("#0077B6", "#C0392B", "#000000"):  # white text: a darker end only helps
            text, (start, end) = self._button(accent)
            assert text == "#FFFFFF" and end == branding._mix(accent, "#000000", 0.22), accent
        text, (start, end) = self._button(
            "#0086A3"
        )  # dark text reads on the accent (4.79) and would not on a darker end: the fill is flat
        assert text == "#050505" and end == start
        assert branding.login_contrast("#050505", branding._mix("#0086A3", "#000000", 0.22)) < self.FLOOR

    def test_the_four_buttons_draw_the_one_fill(self):
        css = (STATIC / "css" / "login-look.css").read_text(encoding="utf-8")
        rule = re.search(r"\.login-look \.login-btn \{([^}]*)\}", css).group(1)
        assert "background: linear-gradient(135deg, var(--login-btn-from), var(--login-btn-to));" in rule
        assert "color: var(--login-btn-text);" in rule
        for name, count in (("login.html", 2), ("mfa_challenge.html", 3), ("force_password_change.html", 1)):
            text = (TEMPLATES / name).read_text(encoding="utf-8")
            # (the sign-in page's second is the single sign-on link)
            assert len(re.findall(r'class="[^"]*\blogin-btn\b[^"]*"', text)) == count, name
        dialog = (STATIC / "css" / "session-watch.css").read_text(encoding="utf-8")
        assert (
            ".jen-dialog .btn-primary { background: linear-gradient(135deg, var(--login-btn-from), var(--login-btn-to)); "
            "border-color: var(--login-btn-from); color: var(--login-btn-text); }"
        ) in dialog


class TestAnUpgrade:
    def test_no_key_stored_reads_as_the_defaults(self, app, db):
        assert _stored(db) == {}
        look = branding.login_look()
        assert look["settings"] == branding.LOGIN_LOOK_DEFAULTS
        assert _stored(db) == {}, (
            "reading stores nothing: an upgraded install has nothing to do and nothing is written for it"
        )
        assert app.test_client().get("/login").status_code == 200

    HOSTILE = [
        "red",
        "#12",
        "#GGGGGG",
        "#00B4D8;}",
        "</style>",
        "#" + "A" * 299,
        "",
        "</style><script>alert(1)</script>",
        "url(//x)",
    ]

    @pytest.mark.parametrize("key", KEYS)
    @pytest.mark.parametrize("value", HOSTILE)
    def test_a_stored_value_that_fails_its_rule_reads_as_the_default_and_the_page_renders(self, app, db, key, value):
        """A row written by an older Jen, by hand, or restored from a file: no stored text reaches a page unvalidated."""
        before = _sign_in_page(app)
        _store(db, key, value)
        assert branding.login_look()["settings"] == branding.LOGIN_LOOK_DEFAULTS
        r = app.test_client().get("/login")
        page = r.get_data(as_text=True)
        assert (
            r.status_code == 200
            and _vars(page) == branding.login_look_derive(dict(branding.LOGIN_LOOK_DEFAULTS))["vars"]
        )
        _absent(value, page, before)

    def test_one_bad_row_does_not_take_the_good_ones_with_it(self, app, db):
        for key, value in CUSTOM.items():
            _store(db, key, value)
        _store(db, "login_accent_color", "#GGGGGG")
        found = branding.login_look()["settings"]
        assert found == {**CUSTOM, "login_accent_color": "#00B4D8"}

    def test_a_stored_lowercase_color_is_a_color(self, db):
        _store(db, "login_accent_color", "#2ecc71")
        assert branding.login_look()["settings"]["login_accent_color"] == "#2ECC71"


class TestHostileValues:
    """Every hostile value a field can be sent is refused by the server, with a sentence that names the field, and never appears in a page."""

    COLOR_VALUES = ["red", "#12", "#GGGGGG", "#00B4D8;}", "</style>", "#" + "A" * 299]

    @pytest.mark.parametrize("key", branding.LOGIN_LOOK_COLOR_KEYS)
    @pytest.mark.parametrize("value", COLOR_VALUES)
    def test_a_color_field(self, app, logged_in_client, db, key, value):
        self._refused(app, logged_in_client, db, key, value)

    @pytest.mark.parametrize("value", ["red", "0.61", "-1", "1e-1", "0.185", "</style>", "9" * 300, ""])
    def test_the_opacity(self, app, logged_in_client, db, value):
        self._refused(app, logged_in_client, db, "login_anim_opacity", value)

    @pytest.mark.parametrize("key", branding.LOGIN_LOOK_SWITCH_KEYS)
    @pytest.mark.parametrize("value", ["on", "yes", "2", "</style>", "1" * 300])
    def test_a_switch(self, app, logged_in_client, db, key, value):
        self._refused(app, logged_in_client, db, key, value)

    @staticmethod
    def _refused(app, logged_in_client, db, key, value):
        before = logged_in_client.get("/settings/appearance").get_data(as_text=True), _sign_in_page(app)
        r = logged_in_client.post(
            SAVE, data={**_form(CUSTOM), key: value}, headers={"Referer": "http://localhost/settings/appearance"}
        )
        assert r.status_code == 302 and r.headers["Location"].endswith("#app-login")
        assert _stored(db) == {}, "one bad value refuses the whole save: none of the eight good ones is stored"
        assert _audits(db, "SAVE_LOGIN_LOOK") == []
        page = logged_in_client.get("/settings/appearance").get_data(as_text=True)
        sentence = branding.LOGIN_LOOK_REFUSALS[key]
        assert sentence.startswith(branding.LOGIN_LOOK_LABELS[key] + " must be "), "the sentence names the field"
        assert f'data-field="{key}"' in page and html.escape(sentence) in page
        assert "Login page appearance saved." not in page
        sign_in = _sign_in_page(app)
        assert _vars(sign_in) == branding.login_look_derive(dict(branding.LOGIN_LOOK_DEFAULTS))["vars"]
        _absent(value, page, before[0])
        _absent(value, sign_in, before[1])

    def test_a_missing_color_is_refused_and_a_missing_box_is_off(self, logged_in_client, db):
        sent = _form(CUSTOM)
        del sent["login_card_color"]
        logged_in_client.post(SAVE, data=sent)
        assert _stored(db) == {}
        logged_in_client.post(SAVE, data={k: v for k, v in CUSTOM.items() if k not in branding.LOGIN_LOOK_SWITCH_KEYS})
        stored = _stored(db)
        assert [stored[k] for k in branding.LOGIN_LOOK_SWITCH_KEYS] == ["0", "0", "0"]

    def test_two_bad_values_get_a_sentence_each(self, logged_in_client, db):
        logged_in_client.post(SAVE, data={**_form(CUSTOM), "login_bg_color": "red", "login_anim_opacity": "2"})
        page = logged_in_client.get("/settings/appearance").get_data(as_text=True)
        assert "Background color must be a # and six hex digits, like #0D0D0D." in page
        assert "Animation opacity must be a number from 0 to 0.6 with at most two decimals." in page
        assert _stored(db) == {}

    def test_the_frontend_checks_the_same_rule(self, logged_in_client):
        body = logged_in_client.get("/settings/appearance").get_data(as_text=True)
        card = body[body.index('id="app-login"') : body.index("<!-- Favicon -->")]
        assert card.count('maxlength="7" pattern="#[0-9A-Fa-f]{6}"') == 5 and card.count(" required>") == 5
        assert 'type="range" name="login_anim_opacity" id="f-login_anim_opacity" min="0" max="0.6" step="0.01"' in card
        assert card.count('type="checkbox"') == 3 and card.count('type="color"') == 5
        assert "const HEX = /^#[0-9A-Fa-f]{6}$/;" in body


class TestExportAndImport:
    def test_the_nine_keys_survive_jens_own_export_and_import(self, app, logged_in_client, db, tmp_path):
        """A backup taken with a custom look, restored over an install that has gone back to the defaults: the look is back. The file is Jen's own export of the
        `settings` table (the same writer the Databases page and the scheduled backup use) and the restore is its replace-mode import."""
        from jen.services import dbexport

        logged_in_client.post(SAVE, data=_form(CUSTOM))
        path = tmp_path / "export.json.gz"
        dbexport.write_jen_export(str(path), ["settings"])
        logged_in_client.post(RESET)
        assert _stored(db) == branding.LOGIN_LOOK_DEFAULTS
        with db.cursor() as cur:
            cur.execute("DELETE FROM settings WHERE setting_key LIKE 'login\\_%%'")
        db.commit()
        assert dbexport.import_jen(path.read_bytes(), tables_to_restore=["settings"], strict=True)
        assert _stored(db) == CUSTOM
        _invalidate_settings_cache()
        assert branding.login_look()["settings"] == CUSTOM
        assert _vars(_sign_in_page(app)) == branding.login_look_derive(dict(CUSTOM))["vars"]

    def test_the_settings_table_is_in_jens_backup(self):
        from jen.services import dbexport

        assert "settings" in dbexport.JEN_TABLES


class TestOneReader:
    def test_the_nine_keys_are_named_in_one_module(self):
        """One function reads them and two routes write them, all in jen/routes/settings/branding.py."""
        named = {}
        for path in sorted((ROOT / "jen").rglob("*.py")) + sorted((ROOT / "plugins").rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            if any(key in text for key in KEYS):
                named[path.relative_to(ROOT).as_posix()] = True
        assert list(named) == ["jen/routes/settings/branding.py"]

    def test_the_pages_get_the_function_itself_and_one_partial_calls_it(self):
        init = (ROOT / "jen" / "__init__.py").read_text(encoding="utf-8")
        assert '"login_look": _branding.login_look,' in init
        callers = {p.name: p.read_text(encoding="utf-8").count("login_look()") for p in TEMPLATES.rglob("*.html")}
        assert {n: c for n, c in callers.items() if c} == {"_login_look.html": 1}
        for name in ("login.html", "mfa_challenge.html", "force_password_change.html"):
            text = (TEMPLATES / name).read_text(encoding="utf-8")
            assert text.count('{% import "_login_look.html" as look with context %}') == 1, name
            for call in ("{{ look.head() }}", "{{ look.layers() }}", "{{ look.logo() }}", "{{ look.script() }}"):
                assert text.count(call) == 1, (name, call)
            assert '<body class="login-look"' in text, name
        card = (TEMPLATES / "settings_appearance.html").read_text(encoding="utf-8")
        assert '{% import "_login_look.html" as login_parts with context %}' in card and "login_parts.L" in card

    #: The only colors a sign-in page still names itself: an error, a warning and a success keep their own, whatever the accent is.
    SEMANTIC = {
        "login.html": {"#e74c3c", "#f39c12"},
        "mfa_challenge.html": {"#e74c3c"},
        "force_password_change.html": {"#2a1418", "#4a2028", "#f0808a", "#142a18", "#204a28", "#7fd88f"},
    }
    HEX = re.compile(r"#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})\b")
    RGB = re.compile(r"rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)")

    def test_no_template_computes_or_names_a_color_of_the_look(self):
        for name, allowed in self.SEMANTIC.items():
            text = (TEMPLATES / name).read_text(encoding="utf-8")
            assert set(self.HEX.findall(text)) == allowed, name
            assert set(self.RGB.findall(text)) <= {("231", "76", "60"), ("243", "156", "18")}, (
                f"{name}: only the error red and the warning amber"
            )
            assert "color-mix(" not in text and "calc(" not in text, name
        partial = (TEMPLATES / "_login_look.html").read_text(encoding="utf-8")
        assert not self.HEX.findall(partial) and not self.RGB.findall(partial)
        assert "{{ name }}: {{ value }}; " in partial and "|safe" not in partial and "| safe" not in partial
        css = (STATIC / "css" / "login-look.css").read_text(encoding="utf-8")
        assert not self.HEX.findall(css)
        assert set(self.RGB.findall(css)) == {("0", "0", "0")}, (
            "the stylesheet's only color of its own is the black of a shadow"
        )
        script = (STATIC / "js" / "login-waterfall.js").read_text(encoding="utf-8")
        assert not self.HEX.findall(script) and not self.RGB.findall(script)

    def test_the_stylesheet_uses_only_properties_the_function_writes(self):
        written = set(branding.login_look_derive(dict(branding.LOGIN_LOOK_DEFAULTS))["vars"])
        used = set()
        for path in (
            STATIC / "css" / "login-look.css",
            STATIC / "css" / "session-watch.css",
            STATIC / "js" / "login-waterfall.js",
        ):
            used |= set(re.findall(r"--login-[a-z0-9-]+", path.read_text(encoding="utf-8")))
        for name in ("login.html", "mfa_challenge.html", "force_password_change.html"):
            used |= set(re.findall(r"--login-[a-z0-9-]+", (TEMPLATES / name).read_text(encoding="utf-8")))
        assert used <= written, sorted(used - written)
        assert written - used == set(), f"written and never drawn: {sorted(written - used)}"

    def test_the_previews_script_reads_the_servers_table_of_constants(self):
        card = (TEMPLATES / "settings_appearance.html").read_text(encoding="utf-8")
        assert "const LOGIN_LOOK_RULES = {{ login_look_form.rules | tojson }};" in card
        script = card[card.index("const LOGIN_LOOK_RULES") :]
        assert not self.HEX.findall(script.replace("/^#[0-9A-Fa-f]{6}$/", "").replace("'#' + ", "")), (
            "the preview's script names no color of its own"
        )
        for name in branding.login_look_derive(dict(branding.LOGIN_LOOK_DEFAULTS))["vars"]:
            stem = re.sub(r"-\d\d$", "-", name)
            assert f"'{stem}" in script, f"the preview does not derive {name}"


class TestTheOldBlues:
    """No template under templates/ and no file under static/ names one of the old hard-coded blues of the sign-in pages outside the reviewed list. (The
    defaults table is Python: jen/routes/settings/branding.py LOGIN_LOOK_DEFAULTS.)"""

    HEXES = ("#00b4d8", "#0077b6", "#005f92", "#48cae4", "#0d3a4a", "#080c10")
    TRIPLET = re.compile(r"0,\s*180,\s*216")
    #: what stays, and why: none of these is a sign-in page, and the app's own themes are not this lane's
    REVIEWED = {
        "templates/error.html": "the fallback --primary of the app's Dark theme, for a render with no theme at hand; the error page is drawn in the app's theme",
        "templates/servers.html": "a card border on the Servers page, an app page drawn in the app's theme",
        "templates/users.html": "the single sign-on badge on the Users page, an app page drawn in the app's theme",
        "static/css/ui-classes.css": "a generated class (tools/extract_inline_styles.py) for a border on an app page",
        "static/manifest.webmanifest": "the PWA manifest's theme_color: the manifest, the favicon and the phone icons are not changed by this lane",
    }
    BINARY = {".png", ".ico", ".jpg", ".jpeg", ".webp", ".woff", ".woff2", ".gif"}

    def _named(self, root=ROOT):
        found = {}
        files = sorted((root / "templates").rglob("*.html")) + sorted(
            p for p in (root / "static").rglob("*") if p.is_file()
        )
        for path in files:
            if path.suffix.lower() in self.BINARY:
                continue
            text = path.read_text(encoding="utf-8", errors="replace").lower()
            hits = [h for h in self.HEXES if h in text] + (["0, 180, 216"] if self.TRIPLET.search(text) else [])
            if hits:
                found[path.relative_to(root).as_posix()] = hits
        return found

    def test_only_the_reviewed_files_name_one(self):
        found = self._named()
        assert set(found) == set(self.REVIEWED), {k: v for k, v in found.items() if k not in self.REVIEWED} or (
            f"reviewed and no longer needed: {sorted(set(self.REVIEWED) - set(found))}"
        )

    def test_no_sign_in_page_and_nothing_it_loads_is_on_the_list(self):
        for name in (
            "templates/login.html",
            "templates/mfa_challenge.html",
            "templates/force_password_change.html",
            "templates/_login_look.html",
            "templates/_session_watch.html",
            "templates/_password_toggle.html",
            "templates/settings_appearance.html",
            "templates/about.html",
            "templates/base.html",
            "static/css/login-look.css",
            "static/css/session-watch.css",
            "static/js/login-waterfall.js",
        ):
            assert (ROOT / name).is_file() and name not in self.REVIEWED, name

    def test_the_scan_finds_one_when_it_is_there(self, tmp_path):
        """The control: the same scan over a tree that has the old sign-in page's lines."""
        (tmp_path / "templates").mkdir()
        (tmp_path / "static" / "js").mkdir(parents=True)
        (tmp_path / "templates" / "login.html").write_text(
            "body { background: #080C10; } .x { color: rgba(0,180,216,0.2); }", encoding="utf-8"
        )
        (tmp_path / "static" / "js" / "rain.js").write_text("ctx.fillStyle = '#48CAE4';", encoding="utf-8")
        (tmp_path / "static" / "logo.png").write_bytes(b"\x89PNG #00b4d8")
        assert self._named(tmp_path) == {
            "templates/login.html": ["#080c10", "0, 180, 216"],
            "static/js/rain.js": ["#48cae4"],
        }


class TestReducedMotion:
    """The source half; a browser that emulates the preference is tests/e2e/test_q265_b.py."""

    def test_the_stylesheet_stops_the_orbs(self):
        css = (STATIC / "css" / "login-look.css").read_text(encoding="utf-8")
        block = css[css.index("@media (prefers-reduced-motion: reduce)") :]
        assert ".login-look .orb { animation: none; }" in block

    def test_the_script_draws_one_still_frame_and_starts_no_timer(self):
        js = (STATIC / "js" / "login-waterfall.js").read_text(encoding="utf-8")
        assert "window.matchMedia('(prefers-reduced-motion: reduce)')" in js
        run = js[js.index("function run() {") : js.index("window.addEventListener('resize'")]
        assert run.index("if (still()) { paintStill(); return; }") < run.index("window.setInterval(")
        assert js.count("setInterval(") == 1 and "requestAnimationFrame" not in js

    def test_the_waterfall_is_the_drawing_it_was(self):
        """Its behavior, speed and density: the characters, the column width, the step, the two chances and the fall are the numbers login.html had."""
        js = (STATIC / "js" / "login-waterfall.js").read_text(encoding="utf-8")
        for kept in (
            "var CHARS = '01';",
            "var FONT_SIZE = 13;",
            "var STEP_MS = 50;",
            "drops.push(Math.random() * -100);",
            "if (brightness > 0.97) {",
            "} else if (brightness > 0.9) {",
            "if (y > canvas.height && Math.random() > 0.975) {",
            "drops[i] += 0.3 + Math.random() * 0.2;",
            "ctx.font = FONT_SIZE + 'px monospace';",
        ):
            assert kept in js, kept
        for name in ("--login-rain-bright", "--login-rain-mid", "--login-rain-dim", "--login-rain-fade"):
            assert f"getPropertyValue('{name}')" in js, (
                f"{name} is read on every frame, so the preview recolors with no reload"
            )

    def test_one_script_and_no_inline_copy(self):
        for name in ("login.html", "mfa_challenge.html", "force_password_change.html"):
            text = (TEMPLATES / name).read_text(encoding="utf-8")
            assert "getContext('2d')" not in text and "setInterval(" not in text and "fillText" not in text, name
        partial = (TEMPLATES / "_login_look.html").read_text(encoding="utf-8")
        assert partial.count("<script") == 1
        assert (
            '<script src="/static/js/login-waterfall.js?v={{ jen_version }}" nonce="{{ csp_nonce }}"></script>'
            in partial
        )


class TestTheCard:
    def test_it_has_no_inline_handler_and_no_frame(self):
        text = (TEMPLATES / "settings_appearance.html").read_text(encoding="utf-8")
        card = text[text.index('id="app-login"') : text.index("<!-- Favicon -->")]
        assert not re.search(r"\bon[a-z]+\s*=", card) and "<iframe" not in card and 'style="' not in card
        assert '<div id="login-look-preview" role="img" aria-label="Preview of the sign-in page" inert></div>' in card
        assert '<template id="login-look-preview-template">' in card
        assert "{{ login_parts.layers(preview=true) }}" in card and "{{ login_parts.logo(preview=true) }}" in card

    def test_the_preview_is_the_real_stylesheet_in_a_shadow_root(self):
        text = (TEMPLATES / "settings_appearance.html").read_text(encoding="utf-8")
        template = text[text.index('<template id="login-look-preview-template">') : text.index("</template>")]
        assert '<link rel="stylesheet" href="/static/css/login-look.css?v={{ jen_version }}">' in template
        assert 'type="password"' not in template, "the sample field is not a password field: nothing offers to fill it"
        assert "host.attachShadow({ mode: 'open' })" in text

    def test_save_and_reset_are_in_the_card(self, logged_in_client):
        body = logged_in_client.get("/settings/appearance").get_data(as_text=True)
        card = body[body.index('id="app-login"') : body.index("<!-- Favicon -->")]
        assert re.search(r'<button type="submit" class="btn btn-primary">.*?Save Login Page</button>', card, re.S)
        assert re.search(
            r'<button type="submit" formaction="/settings/login-look/reset" formnovalidate class="btn btn-secondary" data-confirm="[^"]+" '
            r'data-confirm-label="Reset">.*?Reset to Defaults</button>',
            card,
            re.S,
        )
        for label in branding.LOGIN_LOOK_LABELS.values():
            assert label in card, label

    def test_the_constants_reach_the_script_through_tojson(self, logged_in_client):
        import json

        body = logged_in_client.get("/settings/appearance").get_data(as_text=True)
        raw = re.search(r"const LOGIN_LOOK_RULES = (\{.*?\});\n", body).group(1)
        assert json.loads(raw) == json.loads(json.dumps(branding.LOGIN_LOOK_RULES))


class TestJensLogoElsewhere:
    """The navigation bar's default, About, the error page and the Appearance preview: the new logo, light or dark by what is behind it."""

    def test_the_bar_carries_both_files_and_the_theme_shows_one(self, logged_in_client):
        body = logged_in_client.get("/about").get_data(as_text=True)
        nav = body[body.index('<a href="/" class="nav-brand">') :]
        nav = nav[: nav.index("</a>")]
        assert (
            '<img src="/static/icons/jen-logo-navbar.svg" alt="Jen" class="nav-brand-logo jen-own-logo--on-dark">'
            in nav
        )
        assert (
            '<img src="/static/icons/jen-logo-navbar-light.svg" alt="Jen" class="nav-brand-logo jen-own-logo--on-light">'
            in nav
        )
        assert ".jen-own-logo--on-light { display: none; }" in body
        for theme in ("light", "retro"):
            assert f':root[data-theme="{theme}"] .jen-own-logo--on-dark {{ display: none; }}' in body, theme
            assert f':root[data-theme="{theme}"] .jen-own-logo--on-light {{ display: inline-block; }}' in body, theme
        for theme in ("dark", "contrast", "phosphor", "slate", "ember"):
            assert f':root[data-theme="{theme}"] .jen-own-logo--on-dark' not in body, theme

    def test_the_list_of_light_themes_is_every_theme_with_a_light_color_scheme(self, logged_in_client):
        from jen.services import theme

        body = logged_in_client.get("/about").get_data(as_text=True)
        listed = set(re.findall(r':root\[data-theme="([a-z]+)"\] \.jen-own-logo--on-dark \{ display: none; \}', body))
        assert listed == {tid for tid, p in theme.PRESETS.items() if p["color_scheme"] == "light"} and listed

    @pytest.mark.parametrize(
        ("color", "file"),
        [
            ("#FFFFFF", "jen-logo-navbar-light.svg"),
            ("#eee", "jen-logo-navbar-light.svg"),
            ("#101820", "jen-logo-navbar.svg"),
        ],
    )
    def test_a_saved_bar_color_decides_the_file(self, logged_in_client, db, color, file):
        _store(db, "branding_nav_color", color)
        body = logged_in_client.get("/about").get_data(as_text=True)
        nav = body[body.index('<a href="/" class="nav-brand">') :]
        nav = nav[: nav.index("</a>")]
        assert nav.count("<img") == 1 and f'<img src="/static/icons/{file}" alt="Jen" class="nav-brand-logo">' in nav

    def test_an_uploaded_logo_is_the_bars_only_logo(self, logged_in_client, tmp_path, monkeypatch):
        (tmp_path / "nav_logo.png").write_bytes(b"not a real image: the page only asks whether the file exists")
        monkeypatch.setattr(extensions, "NAV_LOGO_PATH", str(tmp_path / "nav_logo"))
        body = logged_in_client.get("/about").get_data(as_text=True)
        nav = body[body.index('<a href="/" class="nav-brand">') :]
        nav = nav[: nav.index("</a>")]
        assert (
            nav.count("<img") == 1 and 'src="/content/branding/nav_logo.png?v=' in nav and "jen-logo-navbar" not in nav
        )

    @pytest.mark.parametrize(
        ("color", "light"),
        [
            ("#FFFFFF", True),
            ("#fff", True),
            ("#000", False),
            ("#141414", False),
            ("#12345", None),
            ("", None),
            (None, None),
            ("red", None),
        ],
    )
    def test_ground_is_light(self, color, light):
        assert branding.ground_is_light(color) is light

    def test_about_keeps_its_text_tagline_and_takes_the_logo_without_one(self, logged_in_client):
        body = logged_in_client.get("/about").get_data(as_text=True)
        assert (
            '<img src="/static/icons/jen-logo-transparent.svg" alt="Jen" class="jen-own-logo--about jen-own-logo--on-dark">'
            in body
        )
        assert (
            '<img src="/static/icons/jen-logo-transparent-light.svg" alt="Jen" class="jen-own-logo--about jen-own-logo--on-light">'
            in body
        )
        assert "The Kea DHCP Management Console" in body and "jen-logo-full-transparent" not in body

    def test_the_error_page_shows_one_of_two_files_by_the_theme(self, client):
        from jen.models.user import set_global_setting

        set_global_setting("theme_default", "light")
        body = client.get("/no-such-page-q265").get_data(as_text=True)
        assert '<img src="/static/icons/jen-logo-transparent.svg" alt="Jen" class="logo-img logo-img--on-dark">' in body
        assert (
            '<img src="/static/icons/jen-logo-transparent-light.svg" alt="Jen" class="logo-img logo-img--on-light">'
            in body
        )
        assert ':root[data-theme="light"] .logo-img--on-dark { display:none; }' in body
        assert ':root[data-theme="dark"] .logo-img--on-dark' not in body

    def test_the_phone_icons_the_manifest_and_the_readme_keep_what_they_had(self):
        """The zip has no PNG and no ICO, and none is made: these still name the files and the words they did."""
        manifest = (STATIC / "manifest.webmanifest").read_text(encoding="utf-8")
        assert '"name": "Jen \u2014 Kea DHCP Management Console"' in manifest
        assert (
            "/static/icons/icon-192.png" in manifest
            and "/static/icons/icon-512.png" in manifest
            and ".svg" not in manifest
        )
        for name in ("icon-192.png", "icon-512.png", "apple-touch-icon.png"):
            assert (STATIC / "icons" / name).is_file(), name
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        assert '<img src="docs/images/jen-logo.png" alt="Jen" width="320">' in readme

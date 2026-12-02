"""
jen/routes/settings/branding.py
─────────────────────────────
Custom icons, favicon, nav logo, nav color, and the sign-in pages' look (Q265).
"""

import contextlib
import logging
import os
import re

from flask import flash, redirect, request, url_for
from flask_login import current_user, login_required

import jen.models.user as __user
from jen import extensions
from jen.routes.settings import bp
from jen.services.access import admin_required as _admin_required
from jen.services.access import superadmin_required as _superadmin_required
from jen.services.forms import flash_field

logger = logging.getLogger(__name__)

# v5.8.4 — uploaded SVGs are served same-origin from /static/, and the CSP
# allows 'unsafe-inline'. Navigated to directly, an SVG's <script> (or an
# onload= handler, a javascript: href, a <foreignObject> wrapping HTML)
# runs in Jen's origin — stored XSS by an admin against a superadmin.
# Reject, don't sanitize: a stripped SVG that still "works" invites
# creative bypasses; a refused one gets fixed by the uploader.
_SVG_FORBIDDEN = re.compile(
    r"<\s*script\b"  # inline script
    r"|\bon[a-z]+\s*="  # onload=, onclick=, onerror=, …
    r"|javascript\s*:"  # javascript: URLs
    r"|<\s*foreignObject\b"  # arbitrary HTML inside the SVG
    r"|<\s*(?:iframe|embed|object)\b"
    r"|<\s*(?:set|animate)\b"  # SMIL can rewrite attributes into handlers
    r"|<!ENTITY"  # XML entities — no reason in an icon
    r"|(?:xlink:)?href\s*=\s*[\"']?\s*(?:https?:|//|data:)",  # external / data loads
    re.IGNORECASE,
)


def svg_upload_rejection(data: bytes) -> str | None:
    """Return None if the SVG is acceptable, else a short reason. Pure —
    tested directly in tests/test_svg_upload.py."""
    try:
        text = data.decode("utf-8", "replace")
    except Exception:
        return "not valid text"
    if "<svg" not in text.lower():
        return "does not contain an <svg> element"
    m = _SVG_FORBIDDEN.search(text)
    if m:
        return f"contains active content ({m.group(0).strip()[:30]!r})"
    return None


@bp.route("/settings/upload-favicon", methods=["POST"])
@login_required
@_admin_required
def upload_favicon():
    favicon_file = request.files.get("favicon")
    if not favicon_file or not favicon_file.filename:
        flash("No file selected.", "error")
        return redirect(url_for("settings.settings_appearance"))
    if not favicon_file.filename.lower().endswith((".ico", ".png")):
        flash("Favicon must be a .ico or .png file.", "error")
        return redirect(url_for("settings.settings_appearance"))
    favicon_file.seek(0, 2)
    size = favicon_file.tell()
    favicon_file.seek(0)
    if size > 200 * 1024:  # the same cap the nav logo has; a favicon is a few KB
        flash("Favicon file must be under 200KB.", "error")
        return redirect(url_for("settings.settings_appearance"))
    os.makedirs(os.path.dirname(extensions.FAVICON_PATH), exist_ok=True)
    try:
        favicon_file.save(extensions.FAVICON_PATH)
        __user.audit("UPLOAD_FAVICON", "branding", f"Favicon replaced by {current_user.username}")
        flash("Favicon updated.", "success")
    except Exception as e:
        logger.error(f"Error saving favicon: {e}")
        flash("Error saving favicon. Check server logs for details.", "error")
    return redirect(url_for("settings.settings_appearance"))


@bp.route("/settings/remove-favicon", methods=["POST"])
@login_required
@_admin_required
def remove_favicon():
    if os.path.exists(extensions.FAVICON_PATH):
        os.remove(extensions.FAVICON_PATH)
        __user.audit("REMOVE_FAVICON", "branding", f"Custom favicon removed by {current_user.username}")
    flash("Custom favicon removed — the default is back.", "success")
    return redirect(url_for("settings.settings_appearance"))


def icon_lists():
    """(bundled, custom) brand-icon lists for the Appearance page. A
    missing custom dir (fresh checkout, CI) is simply "no custom icons"."""
    bundled = []
    if os.path.isdir(extensions.ICONS_BUNDLED_DIR):
        for f in sorted(os.listdir(extensions.ICONS_BUNDLED_DIR)):
            if f.endswith(".svg"):
                name = f.replace(".svg", "")
                custom_override = os.path.exists(f"{extensions.ICONS_CUSTOM_DIR}/{f}")
                bundled.append({"name": name, "file": f, "custom_override": custom_override})
    custom = []
    if os.path.isdir(extensions.ICONS_CUSTOM_DIR):
        for f in sorted(os.listdir(extensions.ICONS_CUSTOM_DIR)):
            if f.endswith(".svg"):
                custom.append({"name": f.replace(".svg", ""), "file": f})
    return bundled, custom


@bp.route("/settings/icons")
@login_required
@_admin_required
def settings_icons():
    """v5.9.0 — brand icons live on the Appearance page now."""
    return redirect(url_for("settings.settings_appearance") + "#app-icons", code=301)


@bp.route("/settings/icons/upload", methods=["POST"])
@login_required
@_admin_required
def upload_custom_icon():
    svg_file = request.files.get("icon")
    icon_name = request.form.get("icon_name", "").strip().lower()
    if not svg_file or not icon_name:
        flash("Icon file and name are required.", "error")
        return redirect(url_for("settings.settings_appearance"))
    if not icon_name.replace("-", "").replace("_", "").isalnum():
        flash("Icon name must be alphanumeric (hyphens/underscores allowed).", "error")
        return redirect(url_for("settings.settings_appearance"))
    if not svg_file.filename.lower().endswith(".svg"):
        flash("Only SVG files are accepted.", "error")
        return redirect(url_for("settings.settings_appearance"))
    svg_file.seek(0, 2)
    size = svg_file.tell()
    svg_file.seek(0)
    if size > 100 * 1024:
        flash("SVG file must be under 100KB.", "error")
        return redirect(url_for("settings.settings_appearance"))
    data = svg_file.read()
    reason = svg_upload_rejection(data)
    if reason:
        flash(f"SVG rejected — {reason}. Icons must be plain vector graphics with no scripts or handlers.", "error")
        return redirect(url_for("settings.settings_appearance"))
    os.makedirs(extensions.ICONS_CUSTOM_DIR, exist_ok=True)
    dest = f"{extensions.ICONS_CUSTOM_DIR}/{icon_name}.svg"
    with open(dest, "wb") as f:
        f.write(data)
    # Update MANUFACTURER_ICON_MAP if name matches a known manufacturer
    __user.audit("UPLOAD_ICON", "settings", f"Custom icon '{icon_name}.svg' uploaded by {current_user.username}")
    flash(f"Icon '{icon_name}.svg' uploaded. It will be used for any manufacturer mapped to '{icon_name}'.", "success")
    return redirect(url_for("settings.settings_appearance"))


@bp.route("/settings/icons/delete/<name>", methods=["POST"])
@login_required
@_admin_required
def delete_custom_icon(name):
    # Same validation as upload_custom_icon — Flask's default <name>
    # converter already rejects any segment containing "/" (encoded or
    # not), so this isn't reachable as a traversal today, but the check
    # belongs here regardless in case the route ever changes to <path:name>.
    if not name or not name.replace("-", "").replace("_", "").isalnum():
        flash("Invalid icon name.", "error")
        return redirect(url_for("settings.settings_appearance"))
    path = f"{extensions.ICONS_CUSTOM_DIR}/{name}.svg"
    if os.path.exists(path):
        os.remove(path)
        __user.audit("DELETE_ICON", "settings", f"Custom icon '{name}.svg' deleted by {current_user.username}")
        flash(f"Custom icon '{name}.svg' removed.", "success")
    else:
        flash("Icon not found.", "error")
    return redirect(url_for("settings.settings_appearance"))


@bp.route("/settings/upload-nav-logo", methods=["POST"])
@login_required
@_admin_required
def upload_nav_logo():
    logo_file = request.files.get("logo")
    if not logo_file or not logo_file.filename:
        flash("No file selected.", "error")
        return redirect(url_for("settings.settings_appearance"))
    ext = logo_file.filename.rsplit(".", 1)[-1].lower()
    if ext not in ("png", "svg", "jpg", "jpeg", "webp"):
        flash("Logo must be PNG, SVG, JPG, or WebP.", "error")
        return redirect(url_for("settings.settings_appearance"))
    logo_file.seek(0, 2)
    size = logo_file.tell()
    logo_file.seek(0)
    if size > 200 * 1024:
        flash("Logo file must be under 200KB.", "error")
        return redirect(url_for("settings.settings_appearance"))
    if ext == "svg":
        reason = svg_upload_rejection(logo_file.read())
        logo_file.seek(0)
        if reason:
            flash(f"SVG rejected — {reason}. Use a plain vector logo, or a PNG/JPG/WebP.", "error")
            return redirect(url_for("settings.settings_appearance"))
    os.makedirs(os.path.dirname(extensions.NAV_LOGO_PATH), exist_ok=True)
    final = f"{extensions.NAV_LOGO_PATH}.{ext}"
    staging = final + ".new"
    try:
        # the new logo is written first and the old ones go only after it is in place: they used to be deleted BEFORE the save, so a failed save left no logo at all (Q174)
        logo_file.save(staging)
        os.replace(staging, final)
        for old_ext in ("png", "svg", "jpg", "jpeg", "webp"):
            old = f"{extensions.NAV_LOGO_PATH}.{old_ext}"
            if old != final and os.path.exists(old):
                with contextlib.suppress(
                    OSError
                ):  # the new logo is in place; an old one that will not go is not "error saving"
                    os.remove(old)
        __user.audit("BRANDING", "settings", f"Nav logo uploaded by {current_user.username}")
        flash("Nav logo updated.", "success")
    except Exception as e:
        logger.error(f"Error saving nav logo: {e}")
        with contextlib.suppress(OSError):
            os.remove(staging)
        flash("Error saving logo. Check server logs for details.", "error")
    return redirect(url_for("settings.settings_appearance"))


@bp.route("/settings/remove-nav-logo", methods=["POST"])
@login_required
@_admin_required
def remove_nav_logo():
    for ext in ("png", "svg", "jpg", "jpeg", "webp"):
        f = f"{extensions.NAV_LOGO_PATH}.{ext}"
        if os.path.exists(f):
            os.remove(f)
    __user.audit("BRANDING", "settings", f"Nav logo removed by {current_user.username}")
    flash("Nav logo removed.", "success")
    return redirect(url_for("settings.settings_appearance"))


@bp.route("/settings/save-nav-color", methods=["POST"])
@login_required
@_admin_required
def save_nav_color():
    # Accept value from either the color picker or the text field
    color = request.form.get("nav_color_hex", "").strip() or request.form.get("nav_color", "").strip()
    # Validate — must be empty or a valid hex color
    if color and not re.match(r"^#[0-9a-fA-F]{3,6}$", color):
        flash("Invalid color value. Use a hex code like #1a1a2a.", "error")
        return redirect(url_for("settings.settings_appearance"))
    __user.set_global_setting("branding_nav_color", color)
    __user.audit("BRANDING", "settings", f"Nav color set to '{color}' by {current_user.username}")
    flash("Nav bar color updated." if color else "Nav bar color reset to default.", "success")
    return redirect(url_for("settings.settings_appearance"))


# ── The sign-in pages' look (Q265) ──────────────────────────────────────────
#
# Nine rows of the settings table decide how the sign-in page, the MFA challenge and the forced password change page look. `login_look()` below is the ONE reader: it
# validates each stored value by the rule the Save route applies (a missing or a bad one reads as its default, so nothing stored reaches a page unchecked) and derives
# every color those pages draw. No template computes a color: templates/_login_look.html writes `vars` as CSS custom properties and static/css/login-look.css draws with them.

#: The defaults table: the nine keys, in the order of the card's controls, with what an install that has stored nothing gets.
LOGIN_LOOK_DEFAULTS = {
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
#: What each field is called on the card.
LOGIN_LOOK_LABELS = {
    "login_bg_color": "Background color",
    "login_card_color": "Login card background",
    "login_accent_color": "Primary accent color",
    "login_waterfall_color": "Animated waterfall color",
    "login_glow_color": "Background illumination color",
    "login_anim_opacity": "Animation opacity",
    "login_anim_enabled": "Enable animated background",
    "login_glow_enabled": "Enable background illumination",
    "login_grid_enabled": "Enable background grid",
}
LOGIN_LOOK_COLOR_KEYS = tuple(k for k in LOGIN_LOOK_DEFAULTS if k.endswith("_color"))
LOGIN_LOOK_SWITCH_KEYS = tuple(k for k in LOGIN_LOOK_DEFAULTS if k.endswith("_enabled"))
LOGIN_ANIM_OPACITY_MAX = 0.6

_LOGIN_HEX = re.compile(r"#[0-9A-Fa-f]{6}")
_LOGIN_OPACITY = re.compile(r"[0-9](?:\.[0-9]{1,2})?")

#: The constants of the derivation. The Login Page card's live preview reads the same table (templates/settings_appearance.html, `loginLookVars`), so the
#: page a superadmin previews is the page the server draws; tests/e2e/test_q265_b.py compares the two over a set of palettes.
LOGIN_LOOK_RULES = {
    "floor": 4.5,  # the contrast every text color below is held to on its ground
    "white": "#FFFFFF",
    # the button's dark text. With #050505 the better of dark and white is never under 4.51:1 on ANY fill (the worst fill has a luminance of about 0.183);
    # with the page's own #0D0D0D the worst case was 4.41:1
    "dark": "#050505",
    "black": "#000000",
    "card_alpha": 0.92,  # the card is this opaque over the page
    "button_deep": 0.22,  # how far the button's second shade goes toward black, when its text still reads there
    "text": {"dark": "#E0E0E0", "light": "#1C1C1C"},  # by the card: "dark" is a dark card, "light" a light one
    "muted": {"dark": "#6F7A80", "light": "#6A6A6A"},
    "label_toward": {"dark": "#8A8A8A", "light": "#333333"},
    "label_mix": 0.45,
    "placeholder": {"dark": "#4A4A4A", "light": "#A0A0A0"},
    "reads_step": 0.05,  # a text color under the floor moves toward white or the dark text by this much at a time
    "rain_bright": 0.3,  # the waterfall's bright shade: this far toward white
    "rain_dim": 0.72,  # its dim shade: this far toward the page background
    "rain_fade": 0.05,  # the canvas fade is the page background at this opacity
    "glow_second": 0.3,  # the second orb: this far toward black
    # every translucent accent a sign-in page draws, in percent
    "accent_alphas": [3, 4, 5, 7, 8, 10, 12, 15, 20, 22, 40, 50],
    "text_alphas": [5, 10],
}

_LOGO_FULL = {
    "dark": "/static/icons/jen-logo-full-transparent.svg",
    "light": "/static/icons/jen-logo-full-transparent-light.svg",
}

#: The sentence a refused save prints under the field. It names the field and the rule, and never repeats what was sent.
LOGIN_LOOK_REFUSALS = {
    **{
        key: f"{LOGIN_LOOK_LABELS[key]} must be a # and six hex digits, like {LOGIN_LOOK_DEFAULTS[key]}."
        for key in LOGIN_LOOK_COLOR_KEYS
    },
    "login_anim_opacity": f"Animation opacity must be a number from 0 to {LOGIN_ANIM_OPACITY_MAX:g} with at most two decimals.",
    **{key: f"{LOGIN_LOOK_LABELS[key]} must be on or off." for key in LOGIN_LOOK_SWITCH_KEYS},
}


def login_look_clean(key: str, raw) -> str | None:
    """The stored form of `raw` for the setting `key`, or None when it fails that key's rule. The Save route and the reader both ask here: a color is `#` and
    exactly six hex digits (stored uppercase), the opacity is a number from 0 to 0.6 with at most two decimals (stored with two), a switch is `1` or `0`."""
    if not isinstance(raw, str) or key not in LOGIN_LOOK_DEFAULTS:
        return None
    value = raw.strip()
    if key in LOGIN_LOOK_COLOR_KEYS:
        return value.upper() if _LOGIN_HEX.fullmatch(value) else None
    if key in LOGIN_LOOK_SWITCH_KEYS:
        return value if value in ("0", "1") else None
    if not _LOGIN_OPACITY.fullmatch(value) or float(value) > LOGIN_ANIM_OPACITY_MAX:
        return None
    return f"{float(value):.2f}"


def _rgb(color: str) -> tuple[int, int, int]:
    return int(color[1:3], 16), int(color[3:5], 16), int(color[5:7], 16)


def _mix(a: str, b: str, t: float) -> str:
    """`a` moved `t` of the way to `b` (0 is `a`, 1 is `b`), as `#RRGGBB`. A half rounds up, as the preview's script rounds."""
    x, y = _rgb(a), _rgb(b)
    return "#" + "".join(f"{int(x[i] + (y[i] - x[i]) * t + 0.5):02X}" for i in range(3))


def _luminance(color: str) -> float:
    def channel(v: int) -> float:
        c = v / 255
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    r, g, b = _rgb(color)
    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)


def login_contrast(a: str, b: str) -> float:
    """The WCAG contrast ratio of two `#RRGGBB` colors."""
    x, y = _luminance(a), _luminance(b)
    return (max(x, y) + 0.05) / (min(x, y) + 0.05)


def _rgba(color: str, alpha: float) -> str:
    r, g, b = _rgb(color)
    return f"rgba({r}, {g}, {b}, {alpha:g})"


def login_look_derive(values: dict, uploaded_logo: str | None = None) -> dict:
    """Everything a sign-in page draws, from nine VALIDATED values (the shape of LOGIN_LOOK_DEFAULTS). Pure: the reader below is its only caller in the app."""
    k = LOGIN_LOOK_RULES
    bg, card, accent = values["login_bg_color"], values["login_card_color"], values["login_accent_color"]
    rain, glow = values["login_waterfall_color"], values["login_glow_color"]

    def better(ground: str) -> str:
        return k["dark"] if login_contrast(k["dark"], ground) >= login_contrast(k["white"], ground) else k["white"]

    def reads(color: str, ground: str, pole: str) -> str:
        """`color`, moved toward `pole` only as far as it takes to reach the floor on `ground`."""
        out, step = color, 0
        while login_contrast(out, ground) < k["floor"] and step * k["reads_step"] < 1:
            step += 1
            out = _mix(color, pole, min(1.0, step * k["reads_step"]))
        return out

    # the button: the accent, with the dark text or white, whichever has the higher contrast on it. Its second shade is darker only when that text reads there too.
    button_text = better(accent)
    deep = _mix(accent, k["black"], k["button_deep"])
    if login_contrast(button_text, deep) < k["floor"]:
        deep = accent
    # the card's text: what is behind it is the card at 92% over the page
    ground = _mix(bg, card, k["card_alpha"])
    pole = better(ground)
    side = "light" if pole == k["dark"] else "dark"
    text = reads(k["text"][side], ground, pole)
    css = {
        "--login-bg": bg,
        "--login-card": _rgba(card, k["card_alpha"]),
        "--login-text": text,
        "--login-muted": reads(k["muted"][side], ground, pole),
        "--login-label": reads(_mix(accent, k["label_toward"][side], k["label_mix"]), ground, pole),
        "--login-placeholder": k["placeholder"][side],
        # the accent as TEXT on the card (the MFA challenge's active tab)
        "--login-accent-ink": reads(accent, ground, pole),
        # the button's first shade is the accent itself
        "--login-btn-from": accent,
        "--login-btn-to": deep,
        "--login-btn-text": button_text,
        "--login-glow": glow,
        "--login-glow-2": _mix(glow, k["black"], k["glow_second"]),
        "--login-anim-opacity": values["login_anim_opacity"],
        "--login-rain-bright": _mix(rain, k["white"], k["rain_bright"]),
        "--login-rain-mid": rain,
        "--login-rain-dim": _mix(rain, bg, k["rain_dim"]),
        "--login-rain-fade": _rgba(bg, k["rain_fade"]),
    }
    for pct in k["accent_alphas"]:
        css[f"--login-accent-{pct:02d}"] = _rgba(accent, pct / 100)
    for pct in k["text_alphas"]:
        css[f"--login-text-{pct:02d}"] = _rgba(text, pct / 100)
    return {
        "settings": dict(
            values
        ),  # the nine, validated (not "values": a template would read a dict's own method by that name)
        "vars": css,
        "card_is_light": side == "light",
        "scheme": side,
        "button_text": button_text,
        "button_fill": (accent, deep),
        "anim_enabled": values["login_anim_enabled"] == "1",
        "glow_enabled": values["login_glow_enabled"] == "1",
        "grid_enabled": values["login_grid_enabled"] == "1",
        # an uploaded logo when there is one, with the text tagline under it; else Jen's full logo, whose tagline is part of the drawing
        "logo": uploaded_logo or _LOGO_FULL[side],
        "logo_is_uploaded": bool(uploaded_logo),
        "logo_files": dict(_LOGO_FULL),
    }


def uploaded_logo_url() -> str | None:
    """The URL of the logo an administrator uploaded (the navigation bar's), or None."""
    for ext in ("png", "svg", "jpg", "jpeg", "webp"):
        path = f"{extensions.NAV_LOGO_PATH}.{ext}"
        if os.path.exists(path):
            return f"/content/branding/nav_logo.{ext}?v={int(os.path.getmtime(path))}"
    return None


def login_look() -> dict:
    """THE reader of the sign-in pages' look: the nine settings as stored (each validated; a missing or bad one is its default), and everything derived from them."""
    values = {}
    for key, default in LOGIN_LOOK_DEFAULTS.items():
        values[key] = login_look_clean(key, __user.get_global_setting(key, default)) or default
    return login_look_derive(values, uploaded_logo_url())


def ground_is_light(color) -> bool | None:
    """Whether a `#RGB` or `#RRGGBB` color is a light ground (Jen's dark-lettered logo goes on it), or None when it is neither form: the navigation bar's saved
    color is behind Jen's logo there, and its own rule also lets four and five digits through."""
    value = color.strip() if isinstance(color, str) else ""
    if re.fullmatch(r"#[0-9A-Fa-f]{3}", value):
        value = "#" + "".join(c * 2 for c in value[1:])
    if not _LOGIN_HEX.fullmatch(value):
        return None
    k = LOGIN_LOOK_RULES
    return login_contrast(k["dark"], value) >= login_contrast(k["white"], value)


def _login_look_back():
    return redirect(url_for("settings.settings_appearance") + "#app-login")


@bp.route("/settings/login-look/save", methods=["POST"])
@login_required
@_superadmin_required
def save_login_look():
    """All nine values or none: each is checked by `login_look_clean`, one bad value refuses the save with a sentence that names its field, and the nine rows are one transaction."""
    cleaned, refused = {}, []
    for key in LOGIN_LOOK_DEFAULTS:
        # a browser sends nothing for an unticked box: for the three switches, absent is off
        value = login_look_clean(key, request.form.get(key, "0" if key in LOGIN_LOOK_SWITCH_KEYS else ""))
        if value is None:
            refused.append(key)
        else:
            cleaned[key] = value
    if refused:
        for key in refused:
            flash_field(key, LOGIN_LOOK_REFUSALS[key])
        return _login_look_back()
    if not __user.set_global_settings(cleaned):
        flash("The login page appearance could not be saved. Check the server logs.", "error")
        return _login_look_back()
    __user.audit("SAVE_LOGIN_LOOK", "settings", f"Login page appearance saved by {current_user.username}")
    flash("Login page appearance saved.", "success")
    return _login_look_back()


@bp.route("/settings/login-look/reset", methods=["POST"])
@login_required
@_superadmin_required
def reset_login_look():
    if not __user.set_global_settings(dict(LOGIN_LOOK_DEFAULTS)):
        flash("The login page appearance could not be reset. Check the server logs.", "error")
        return _login_look_back()
    __user.audit("RESET_LOGIN_LOOK", "settings", f"Login page appearance reset to defaults by {current_user.username}")
    flash("Login page appearance reset to defaults.", "success")
    return _login_look_back()

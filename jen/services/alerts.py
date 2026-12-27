"""
jen/services/alerts.py
──────────────────────
Alert channel management: templates, sending, and the background
check_alerts loop that monitors Kea health and HA state.
"""

import html
import logging
import re
import time

import requests

from jen import extensions
from jen.services import device_duids as __device_duids
from jen.services import kea_store as __store
from jen.services import pools as __pools
from jen.services import reltime as __reltime
from jen.services import setting_bounds as __bounds
from jen.services import text as __text

logger = logging.getLogger(__name__)


# ── Lazy service imports (avoids circular imports) ───────────────────────────
def __jen_db_ctx():
    from jen.models.db import jen_db

    return jen_db()


def __kea_db_ctx():
    # (Q263) Kea's database is read through the door: the connection that runs the engine's named statements
    return __store.statements(beside_leases=True)


def __kea_command(*a, **kw):
    from jen.services.kea import kea_command

    return kea_command(*a, **kw)


def __kea_is_up(*a, **kw):
    from jen.services.kea import kea_is_up

    return kea_is_up(*a, **kw)


def __get_active_kea_server():
    from jen.services.kea import get_active_kea_server

    return get_active_kea_server()


def __iter_subnet4(dhcp4_cfg):
    from jen.services.kea_config_view import iter_subnet4

    return iter_subnet4(dhcp4_cfg)


def __format_mac(*a, **kw):
    from jen.services.kea import format_mac

    return format_mac(*a, **kw)


def __classify_device(*a, **kw):
    from jen.services.fingerprint import classify_device

    return classify_device(*a, **kw)


def _int_setting(key, default):
    """A setting read as an integer; a value that is not one (a table edit is the only way to store it) is `default`, never an exception that stops the rest of the cycle
    (v5.69.0-beta.5, Q174: the threshold reads raised out of `check_utilization_alerts` and the outer handler skipped every later check of every pass). (Q226, AL9) read through the one
    bounded reader: the value is also held inside the bound its form has. (Q227, AM27) `default` is NOT read: the answer for a missing or damaged row is the table's default, and the
    argument stays for the three callers' readability. A test holds each caller's number equal to the table's, so the two cannot drift."""
    from jen.services.setting_bounds import bounded_setting

    return bounded_setting(key)


def __get_stale_device_days():
    from jen.models.user import get_stale_device_days

    return get_stale_device_days()


def __get_global_setting(key, default=None, strict=False):
    # (Q239, AX1) `strict` is passed through. Q238 called this with `strict=True` and it took no such argument: the call raised TypeError before any database
    # was asked, the caller's `except Exception` read that as "the record cannot be read", and the HA failover alert announced nothing on any box
    from jen.models.user import get_global_setting

    return get_global_setting(key, default, strict=strict)


def __set_global_setting(key, value):
    from jen.models.user import set_global_setting

    return set_global_setting(key, value)


def __emit_event(*a, **kw):
    from jen.services.events import emit

    return emit(*a, **kw)


def __check_config_drift():
    from jen.services.config_drift import check_config_drift

    return check_config_drift()


def __drift_issue_key(*a, **kw):
    from jen.services.config_drift import issue_key

    return issue_key(*a, **kw)


# v5.50.0 (Q57) — the Lucide icon (jen/services/icons.py) the dashboard's Alert
# Summary shows for each alert type. The API returns the NAME; the page builds
# <svg><use> from a fixed whitelist of names (never from server-supplied HTML).
# tests/test_icons.py keeps this, the sprite and the dashboard's whitelist in step.
ALERT_TYPE_ICONS = {
    "kea_down": "circle-x",
    "kea_up": "circle-check",
    "ha_failover": "zap",
    "new_lease": "clipboard-list",
    "new_device": "badge-question-mark",
    "unknown_device": "badge-question-mark",
    "new_reserved_lease": "pin",
    "utilization_high": "triangle-alert",
    "utilization_ok": "circle-check",
    "pool_exhaustion": "circle-x",
    "pool_exhaustion_ok": "circle-check",
    "pool_forecast": "trending-up",
    "packet_health": "triangle-alert",
    "packet_health_ok": "circle-check",
    "reservation_added": "plus",
    "reservation_deleted": "trash",
    "stale_reservation": "clock",
    "kea_config_changed": "info",
    "config_drift_detected": "triangle-alert",
    "config_drift_resolved": "circle-check",
    "client_problems": "triangle-alert",
    "cert_expiring": "lock",
    "daily_summary": "chart-bar",
    "rogue_device": "siren",
}
DEFAULT_ALERT_ICON = "bell"

DEFAULT_TEMPLATES = {
    "kea_down": "🚨 <b>Kea Alert</b>\n{server_name} is <b>DOWN</b>!",
    "kea_up": "✅ <b>Kea Alert</b>\n{server_name} is back <b>UP</b>.",
    "ha_failover": "⚠️ <b>HA Failover</b>\n{server_name} state changed: <b>{old_state}</b> → <b>{new_state}</b>",
    "new_lease": "ℹ️ <b>New DHCP Lease</b>\nIP: {ip}\nMAC: {mac}\nHostname: {hostname}\nSubnet: {subnet}",
    "new_device": "⚠️ <b>Unknown Device</b>\nNew MAC never seen before\nIP: {ip}\nMAC: {mac}\nHostname: {hostname}\nSubnet: {subnet}",
    "new_reserved_lease": "ℹ️ <b>Reserved Device Online</b>\nA reserved device's IP just went active\nIP: {ip}\nMAC: {mac}\nHostname: {hostname}\nSubnet: {subnet}",
    "utilization_high": "⚠️ <b>Utilization Alert</b>\nSubnet <b>{subnet}</b> ({cidr})\nUsage: <b>{pct}%</b> ({used}/{total} addresses)",
    "utilization_ok": "✅ <b>Utilization Recovery</b>\nSubnet <b>{subnet}</b> ({cidr})\nUsage back to <b>{pct}%</b> ({used}/{total} addresses)",
    "pool_exhaustion": "🚨 <b>Pool Exhaustion Warning</b>\nSubnet <b>{subnet}</b> ({cidr})\nOnly <b>{free}</b> addresses remaining!",
    "pool_exhaustion_ok": "✅ <b>Pool Exhaustion Recovery</b>\nSubnet <b>{subnet}</b> ({cidr})\n<b>{free}</b> addresses free again.",
    "pool_forecast": "⚠️ <b>Pool Exhaustion Forecast</b>\nSubnet <b>{subnet}</b> ({cidr})\nTrend <b>{trend}/day</b> — on track to reach 90% in ~<b>{days}</b> days ({date})\nPeak so far: {peak}/{total}",
    "packet_health": "⚠️ <b>Packet Health Alert</b> ({status})\n{server_name}: {detail}",
    "packet_health_ok": "✅ <b>Packet Health Recovered</b>\n{server_name} is back to clean packet processing.",
    "reservation_added": "ℹ️ <b>Reservation Added</b>\nIP: {ip}\nMAC: {mac}\nHostname: {hostname}\nSubnet: {subnet}",
    "reservation_deleted": "ℹ️ <b>Reservation Deleted</b>\nIP: {ip}\nMAC: {mac}\nSubnet: {subnet}",
    "stale_reservation": "⚠️ <b>Stale Reservation</b>\nIP: {ip}\nMAC: {mac}\nHostname: {hostname}\nNot seen in {days} days",
    "kea_config_changed": "ℹ️ <b>Kea Config Changed</b>\nSubnet {subnet} was modified via Jen\nChange: {details}",
    "config_drift_detected": "⚠️ <b>Config Drift Detected</b>\n{message}",
    "config_drift_resolved": "✅ <b>Config Drift Resolved</b>\n{message}",
    "client_problems": "⚠️ <b>Client had DHCP trouble</b>\nClient: {mac} {ip}\nWhat: {kind}, {count} in the last hour (as of {at} UTC)\nServer: {server}\nInvestigate: {investigate}",
    "cert_expiring": "⚠️ <b>TLS Certificate Expiring</b>\nJen's HTTPS certificate {when}.",
    "daily_summary": "ℹ️ <b>Daily Summary</b>\n{summary}",
    "rogue_device": "🚨 <b>{subject}</b>\n{body}",
}


# One glyph, one meaning — the standard set every default alert message opens
# with (the Settings → Alerts page shows this legend). Customized templates in
# the database are never rewritten.
GLYPH_LEGEND = [
    ("🚨", "Critical", "something is down or about to run out"),
    ("⚠️", "Warning", "needs attention soon"),
    ("✅", "Recovered", "an earlier problem cleared"),
    ("ℹ️", "Information", "something happened; no action needed"),
]

# ── IPv6 alerting: what each type does for IPv6 (v5.0 Phase 4 decided it; Q278 changed most of it) ────────────────────────────────────
#
# No type has an IPv6 twin (the maintainer, Q278 D1): the types below fire for both families, one switch each, and the message says which
# family it is about. An IPv6 condition keeps its state under a key of its own in the same table, so it never touches an IPv4 one. Every
# IPv6 branch runs only while IPv6 is on, and a read the store refused (kea-dhcp6 not answering, a configuration it could not show) judges
# nothing: it sends nothing and changes no state, and is never read as a zero.
#
# - kea_down / kea_up: per server for kea-dhcp4 as before, and per server for kea-dhcp6 (`check_kea6_status_alert`, state key
#   `<server id>:dhcp6`, probed beside the IPv4 probe by `kea6.probe_kea6_health`). A server Jen has no kea-dhcp6 address for is never down.
#   (Q282) ha_failover is kea-dhcp4's HA state, and kea-dhcp6's own beside it (`check_ha6_in_the_loop`, `ha-heartbeat` of service dhcp6): the same alert type,
#   its state under `<server id>:dhcp6` in both stores, the message naming the daemon, announced under the same delivery contract (ALERT-001).
# - utilization_high / utilization_ok / pool_exhaustion / pool_exhaustion_ok: for IPv6 where a pool is FINITE (`pools6.FINITE_MAX`, 2**20
#   addresses or delegated prefixes: a /108). A /64 of addresses is not, and has no percentage; a prefix-delegation pool nearly always is.
#   Addresses and prefixes are judged apart, from kea-dhcp6's own configuration and the current leases inside the pools (`check_pool_alerts6`),
#   with the IPv4 settings (`alert_threshold_pct`, `pool_exhaustion_free`) and hysteresis. State keys `v6:<subnet id>:na` and `v6:<subnet id>:pd`.
# - new_lease: for IPv6 a current lease whose DUID this process has not seen (`check_new_lease6`); the first pass only learns. new_device and
#   new_reserved_lease stay IPv4: a device is a hardware address, and a DUID is linked to one only by Jen's DUID table (Q278, Part 5).
# - stale_reservation: IPv4 only. It is built on Jen's `devices` table and the IPv4 reservations.
# - pool_forecast: IPv4 only. The forecast is fitted to `lease_history`; `lease6_history` carries the pool sizes (migration 45) and the
#   forecast over them is registered, not built.
# - reservation_added / reservation_deleted / kea_config_changed: found to NOT fire from any route for either family (grepped for send_alert()
#   call sites - none exist for these three types; they are selectable channel filters and currently dead). Nothing to generalize.
# - daily_summary: IPv4 subnets only. rogue_device: the Network Discovery plugin, IPv4 only.
#
# Which channels hear an IPv6 subnet's alert (the maintainer, Q278 D5): `alert_channels.subnet_scope` is a list of IPv4 subnet ids, so an alert
# about an IPv6 subnet is sent with the id of the IPv4 subnet it is paired with (`access.paired_v4_id`), and `scoped=True`; an unpaired IPv6
# subnet has no id and reaches the channels with no scope and no other. A scope of its own for IPv6 subnets is a later Q. kea-dhcp6 down and up
# is about a server and goes where kea-dhcp4's goes.

ALERT_TYPE_LABELS = {
    "kea_down": "Kea goes down",
    "kea_up": "Kea comes back up",
    "ha_failover": "HA failover / state change",
    "new_lease": "New dynamic lease",
    "new_device": "Unknown device detected",
    "new_reserved_lease": "Reserved device's lease goes active",
    "utilization_high": "Subnet utilization high",
    "utilization_ok": "Subnet utilization recovery",
    "pool_exhaustion": "Pool exhaustion warning",
    "pool_exhaustion_ok": "Pool exhaustion recovery",
    "pool_forecast": "Pool exhaustion forecast (90% within 30 days)",
    "packet_health": "Packet health warn/fail (drops, NAKs, allocation failures)",
    "packet_health_ok": "Packet health recovery",
    "reservation_added": "Reservation added",
    "reservation_deleted": "Reservation deleted",
    "stale_reservation": "Stale reservation detected",
    "kea_config_changed": "Kea config changed via Jen",
    "config_drift_detected": "Config drift detected (Jen's subnet map disagrees with Kea)",
    "config_drift_resolved": "Config drift resolved",
    "client_problems": "Client had DHCP trouble",
    "cert_expiring": "TLS certificate expiring soon",
    "daily_summary": "Daily summary",
    # v5.57.1 (Q74) — legacy, kept in 5.x. Network Discovery 1.2.0 moved
    # to its own plugin-registered type, network-discovery_rogue_device
    # (register_alert_type, Q73's API); this core entry stays only so an
    # install whose channels already opted into it keeps working. No
    # plugin sends under it any more.
    "rogue_device": "Rogue device detected (legacy — superseded by Network Discovery's own alert type)",
}


# v5.57.0 (Q73) — plugin-registered alert types. type_id -> plugin_id, so
# Settings → Alerts can group registered types under "From plugins" with
# the owning plugin's name.
PLUGIN_ALERT_TYPES: dict[str, str] = {}

ALERT_TYPE_MAX_LENGTH = 50  # alert_log.alert_type / alert_templates.alert_type VARCHAR(50)


def register_alert_type(plugin_id: str, type_id: str, *, label: str, icon: str, default_template: str) -> None:
    """Merges `type_id` into ALERT_TYPE_LABELS/ALERT_TYPE_ICONS/
    DEFAULT_TEMPLATES at plugin load. `type_id` must start with
    `<plugin_id>_` so two plugins can never collide, and so a type_id
    alone is enough to tell which plugin owns it if the plugin itself is
    ever removed (its rows in alert_log just keep the id, unlabeled).
    A custom template a channel saved earlier survives a plugin upgrade
    unchanged — templates live in the settings-table-backed
    alert_templates table by type id, exactly like a core type's."""
    prefix = f"{plugin_id}_"
    if not type_id.startswith(prefix):
        raise ValueError(f"type_id {type_id!r} must start with {prefix!r}")
    if len(type_id) > ALERT_TYPE_MAX_LENGTH:
        # alert_log.alert_type and alert_templates.alert_type are VARCHAR(50): a longer id makes every
        # INSERT for that type fail. Raised here, so the plugin fails to load with this message
        # instead of silently losing every alert it sends.
        raise ValueError(
            f"type_id {type_id!r} is {len(type_id)} characters; alert type ids are limited to {ALERT_TYPE_MAX_LENGTH}"
        )
    from jen.services.icons import is_icon

    if not is_icon(icon):
        logger.warning(
            f"plugin {plugin_id}: alert type {type_id!r} names icon {icon!r}, which is not in the sprite - using 'bell'"
        )
        icon = "bell"
    ALERT_TYPE_LABELS[type_id] = label
    ALERT_TYPE_ICONS[type_id] = icon
    DEFAULT_TEMPLATES[type_id] = default_template
    PLUGIN_ALERT_TYPES[type_id] = plugin_id


def get_alert_template(alert_type):
    try:
        with __jen_db_ctx() as db, db.cursor() as cur:
            cur.execute("SELECT template_text FROM alert_templates WHERE alert_type=%s", (alert_type,))
            row = cur.fetchone()
        if row and row["template_text"]:
            return row["template_text"]
    except Exception:
        pass
    return DEFAULT_TEMPLATES.get(alert_type, "")


def render_template_str(template, **kwargs):
    """Render alert template with variable substitution.

    v5.1.11 — previously only caught KeyError (a placeholder with no
    matching kwarg). str.format() can also raise IndexError (a stray
    positional placeholder like '{0}'), ValueError (an invalid format
    spec, e.g. '{days:d}' against a non-numeric value), or AttributeError
    (a dotted placeholder like '{x.foo}' where the value has no such
    attribute) — any admin-authored template typo in those categories
    used to propagate out of send_alert() uncaught. Since check_alerts()
    wraps its whole loop iteration in one try/except with no per-section
    isolation for these particular calls, that exception skipped every
    remaining check for that cycle — utilization, stale-reservation,
    lease-history snapshot, daily summary — and repeated on every 30s pass
    for as long as the bad template existed, with nothing but a log line
    to show for it. Falling back to the raw template on any formatting
    failure keeps a single bad template from silently disabling unrelated
    monitoring."""
    try:
        return template.format(**kwargs)
    except Exception:
        return template


def safe_text(value):
    """HTML-escape a single untrusted, device-supplied value before it
    goes into an alert template.

    v5.1.15 — hostname (DHCP option 12) is attacker/device-controlled:
    any client on the network can set it to anything, including raw
    '&', '<', '>'. Telegram (parse_mode=HTML) and Pushover (html=1) both
    strictly validate the message as HTML and reject the ENTIRE send if
    it doesn't parse — so a device with an ordinary, not even malicious
    hostname like "AT&T-Hotspot" could silently kill every new_lease/
    new_device alert for that one device, every time, while every other
    device's alerts kept working fine. That's exactly the "some
    notifications never go out" pattern: not a broken channel, not a
    broken alert type — content-dependent, per-message failures with no
    retry and nothing surfaced except a row in alert_log's history that
    nobody's watching in real time.

    This is deliberately applied per-value at each call site, not
    generically to every kwarg inside render_template_str — some kwargs
    (daily_summary's `summary` above all) are pre-built strings that
    already contain deliberate <b> tags from Jen itself, and blanket-
    escaping those would turn the intended bold formatting into visible
    "&lt;b&gt;" text instead of fixing anything."""
    return html.escape(str(value), quote=False)


def _active_channels_or_raise():
    """Every enabled alert channel; a database failure RAISES (the daily summary's audience question must not read "no channels" for "the database did not answer")."""
    with __jen_db_ctx() as db, db.cursor() as cur:
        cur.execute("SELECT * FROM alert_channels WHERE enabled=1")
        return cur.fetchall()


def get_active_channels():
    """Get all enabled alert channels."""
    try:
        return _active_channels_or_raise()
    except Exception as e:
        logger.error(f"get_active_channels error: {e}")
        return []


def channel_handles_alert(channel, alert_type):
    """Check if channel is configured to send this alert type.

    (Q227, AM2) An alert about the WHOLE network (`WHOLE_NETWORK_ALERT_TYPES`: the daily summary, whose text names every subnet and counts every device) is handled only by
    a channel for every subnet. A channel limited to some subnets - which is the only kind a subnet-restricted admin can make - does not receive it, whatever its stored
    list of alert types says; a damaged scope does not either."""
    try:
        alert_types = channel.get("alert_types")
        if not alert_types:
            return False
        if isinstance(alert_types, str):
            import json

            alert_types = json.loads(alert_types)
        if alert_type not in alert_types:
            return False
        return alert_type not in WHOLE_NETWORK_ALERT_TYPES or channel_scope(channel) is None
    except Exception:
        return False


# v5.68.0-beta.9 (Q144): alert types about ONE CLIENT. For these an alert with no attributable subnet is not "not tied to a subnet" (the
# kea_down kind of alert, which goes everywhere): it is a client Jen could not place, and a channel that is scoped to some subnets
# must not receive it. The channel scope is the operator's statement of which clients they want to hear about.
SCOPED_ALERT_TYPES = frozenset({"client_problems"})

# (Q227, AM2) alert types whose text is about the WHOLE network, with no one subnet to ask a channel's scope about. The daily summary lists every subnet in the subnet map with
# its utilization and counts every known device, so it goes only to a channel for every subnet (`channel_handles_alert`). A summary per scope is not built: see the Q.
WHOLE_NETWORK_ALERT_TYPES = frozenset({"daily_summary"})


def channel_scope(channel):
    """The ONE reading of a channel's stored subnet scope (Q227, AM24/AM25). None: the channel is for every subnet (a NULL column - what an unrestricted account's form stores
    for "All Subnets"). A tuple of subnet ids: the channel is limited to those. An EMPTY tuple: a scope that is present and damaged (empty, not a list of whole numbers, or
    unreadable) - no form writes one, it delivers no subnet-specific alert and no whole-network one, and a subnet-restricted admin may not act on the channel. Delivery
    (`channel_allows_subnet`, `channel_handles_alert`), the route's `_may_act_on` and the page's card all ask this, so they cannot disagree about one stored value."""
    scope = channel.get("subnet_scope")
    if scope is None:
        return None
    try:
        import json

        allowed = json.loads(scope) if isinstance(scope, str) else scope
    except Exception:
        return ()
    if (
        not isinstance(allowed, (list, tuple))
        or not allowed
        or not all(isinstance(s, int) and not isinstance(s, bool) for s in allowed)
    ):
        return ()
    return tuple(allowed)


def channel_inside(channel, user) -> bool:
    """May `user` see and act on this channel (RBAC-001; Q226 AL24, moved here in Q228, AN3): an unrestricted account acts on every channel; a subnet-restricted one only on a
    channel whose scope lies inside its own subnets. A channel for every subnet (None) and a damaged scope (the empty tuple) are inside nobody's restriction. The Alerts page's
    list, edit, test and delete ask this through the route's `_may_act_on`, and so does EVERY count of channels a page prints (`/settings`, `/getting-started`): Q227 fixed the
    first count and left the second on a bare `COUNT(*)`."""
    if user.all_subnets:
        return True
    scope = channel_scope(channel)
    if not scope:
        return False
    allowed = set(user.accessible_subnet_ids(extensions.SUBNET_MAP))
    return all(s in allowed for s in scope)


def enabled_channels_for(user, rows) -> int:
    """How many of these enabled channels `user` may act on: the number a page prints beside the word "channels" (Q228, AN3)."""
    return sum(1 for ch in rows if channel_inside(ch, user))


def channel_allows_subnet(channel, subnet_id, scoped=False):
    """v5.1.16 — per-channel subnet scoping for notifications. A NULL
    scope means unrestricted (what an unrestricted account's form stores
    for "All Subnets", and what every channel had before this existed).
    subnet_id=None means the alert isn't tied to one specific subnet
    (kea_down, ha_failover, etc.) — those always go through
    regardless of scope, since "which subnets do you want lease/device
    alerts for" doesn't apply to them. (Q227, AM2) The daily summary is
    not one of them: it names every subnet, and `channel_handles_alert`
    sends it only to a channel for every subnet.

    (Q226, the beta.11 review's P1 #2) A scope that is present but empty,
    not a list of ids, or unreadable fails CLOSED for a subnet-specific
    alert. It used to fail open ("a notification preference, not an
    access-control boundary"); Q225's AK1 showed the boundary: the alert's
    text names clients and subnets the channel's creator may not see.

    `scoped=True` (v5.68.0-beta.9, Q144) is for an alert about one client: with no subnet_id it FAILS CLOSED for a channel that has a
    scope (a channel with no scope still receives it). (Q226) A malformed or empty scope fails CLOSED for a subnet-specific alert: see the body."""
    if subnet_id is None and not scoped:
        return True
    # (Q226, the beta.11 review's P1 #2) a scope that is PRESENT but empty, not a list, or unreadable was read as every subnet. No form writes one (Q225: a restricted admin's branch never
    # stores `[]` or NULL; the unrestricted branch stores NULL for "all"), so such a row is damaged, and a damaged scope delivers NO subnet-specific alert: the alert's text names clients
    # and subnets the channel's creator may not see. A server-level alert (no subnet) still goes to it. (Q227) the reading is `channel_scope`, the one the page and the route use too
    allowed = channel_scope(channel)
    if allowed is None:
        return True  # NULL is the one deliberate "every subnet": what an unrestricted account's form stores for "All Subnets"
    if not allowed or subnet_id is None:
        return False
    return int(subnet_id) in allowed


def get_channel_config(channel):
    """Return a channel's config as a dict, decrypting it first if it's
    stored in the v5.7.0 encrypted-at-rest form (see jen/services/crypto.py
    and encode_channel_config below). A legacy plaintext JSON object still
    parses unchanged. Any failure (bad key, corrupt row, JSON typo) yields
    `{}` so a misconfigured channel goes quiet rather than crashing
    dispatch — the same fail-soft stance as channel_allows_subnet()."""
    import json

    cfg_data = channel.get("config")
    if not cfg_data:
        return {}
    if isinstance(cfg_data, dict):
        return cfg_data
    try:
        from jen.services import crypto

        value = json.loads(cfg_data)
        # New form: the JSON column holds a *string* — the `v1:` token.
        # Legacy form: it holds the config object directly.
        if isinstance(value, str) and crypto.is_encrypted(value):
            value = json.loads(crypto.decrypt_secret(value, what="alert channel config"))
        return value if isinstance(value, dict) else {}
    except Exception as e:
        logger.error("Could not decode config for alert channel %r: %s", channel.get("channel_name"), e)
        return {}


def encode_channel_config(config):
    """Serialize a channel config dict for storage, encrypted at rest.

    Returns a JSON string *literal* — `json.dumps("v1:…")` — so the value
    still satisfies the `config` column's JSON validity (MariaDB enforces
    `json_valid()` on a JSON column; a bare Fernet token would fail it).

    Raises (MfaKeyUnavailable) if the encryption key can't be loaded —
    callers surface that as a save error rather than silently writing the
    tokens in plaintext.
    """
    import json

    from jen.services import crypto

    return json.dumps(crypto.encrypt_secret(json.dumps(config)))


# v5.69.0-beta.3 (Q172, item 4): a channel's token, webhook URL or password rides in the REQUEST (a Telegram token is in the URL path, a Slack or Discord webhook IS a URL),
# and `requests` puts the URL in its error text. That text was stored in alert_log.error, in the event detail, in the log and - for the test button - flashed to the page, and
# /settings/logs?tab=alerts shows alert_log. Nothing a channel's config holds as a secret is written as text any more.
_SECRET_KEY_HINTS = ("token", "pass", "secret", "key", "url", "webhook", "auth", "header_value")


def redact(text, config=None) -> str:
    """`text` with every secret-looking value of a channel's `config` (a key naming a token, key, password, secret, URL, webhook or header value - four characters or
    longer) replaced by `***`, in its plain and its percent-encoded forms, longest first."""
    from urllib.parse import quote

    out = str(text)
    values = set()
    for name, value in (config or {}).items():
        if isinstance(value, str) and len(value) >= 4 and any(hint in str(name).lower() for hint in _SECRET_KEY_HINTS):
            values.update((value, quote(value, safe=""), quote(value)))
    for value in sorted(values, key=len, reverse=True):
        out = out.replace(value, "***")
    return out


def _transport_error_text(error, config=None) -> str:
    """What is stored and shown for a failed send. A transport error (anything `requests` or the socket layer raised: its text is a URL, an address, a certificate
    path) is stored as its CLASS - `ConnectionError`, `Timeout`, `SSLError`. A message Jen's own sender wrote about a reply (`Telegram error: Bad Request: ...`) is
    kept, redacted."""
    import smtplib

    if isinstance(error, (requests.RequestException, OSError, smtplib.SMTPException)):
        return type(error).__name__
    return redact(str(error), config)


#: (Q229, the beta.14 review's #1) said for a channel whose address answers with a redirect. It names no address: this text is stored in alert_log and shown on the page
REDIRECT_REFUSED = (
    "the address answered with a redirect (HTTP {code}). Jen does not follow one, because the alert and the channel's secret would go with it: "
    "save the address it redirects to"
)


def _post(url, **kwargs):
    """THE one outbound POST of an alert (Q229, the beta.14 review's #1; CRED-002 at the send). `requests` follows a redirect by default and takes every header it was given
    along except `Authorization` - so a webhook's own header (`X-API-Key`) and, on a 307 or a 308, the alert's body were sent to whatever address the configured one named, a place
    nobody typed. A channel's secret goes to the address that was saved and nowhere else: no redirect is followed, and one is a failed send with its own sentence. Every sender
    in this module posts through here (a source test holds the module to it)."""
    # (Q230, AP24) the timeout is named HERE, so no caller can post without one and the gate needs no reviewed exception for this line
    timeout = kwargs.pop("timeout", 10)
    resp = requests.post(url, allow_redirects=False, timeout=timeout, **kwargs)
    if 300 <= resp.status_code < 400:
        raise Exception(REDIRECT_REFUSED.format(code=resp.status_code))
    return resp


def _smtp_tls_context(config):
    """The TLS context of an SMTP channel's STARTTLS (Q229, the beta.14 review's #2). `smtplib.SMTP.starttls()` with no context does not verify the server's certificate or its
    name, so the SMTP password was sent to whatever answered on that address. The default context verifies both against the system's trust store (an internal CA is added there,
    or named with `SSL_CERT_FILE`); a channel saved with "Verify the server's certificate" unticked (`tls_verify` = "false") is encrypted and not verified, by the operator's own
    choice. A row an earlier release stored has no `tls_verify` and is verified."""
    import ssl

    context = ssl.create_default_context()
    if config.get("tls_verify", "true") == "false":
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def send_alert(alert_type, log_result=True, subnet_id=None, scoped=False, body=None, **kwargs):
    """Send alert to all enabled channels that handle this alert type.

    (Q278) `body` is the text of an alert that says which protocol family it is about (kea-dhcp6 on a server, an IPv6 address pool, an
    IPv6 lease): the type's own glyph and title line, then `body`. It stands in for the type's DEFAULT template only. A template the
    operator wrote for the type is still the one rendered, from `kwargs`, so a customized text is never replaced by Jen's.

    subnet_id (v5.1.16): the raw subnet id an alert relates to, used
    only for per-channel subnet-scope filtering (channel_allows_subnet)
    — never passed into the message template itself. Leave as None for
    alert types that aren't tied to one specific subnet. For an alert about one client (SCOPED_ALERT_TYPES, or `scoped=True`) a
    subnet_id of None means the client could not be placed, and a channel with a subnet scope does not receive it.

    Returns [(channel_type, ok, error), ...] - one entry per channel that was ELIGIBLE (handles this type and allows this subnet),
    so a caller can tell "delivered" from "nobody was eligible" from "every eligible channel failed"."""
    scoped = scoped or alert_type in SCOPED_ALERT_TYPES
    template = get_alert_template(alert_type)
    if body is not None and template == DEFAULT_TEMPLATES.get(alert_type):
        message = f"{template.split(chr(10), 1)[0]}\n{body}"
    else:
        message = render_template_str(template, **kwargs)
    channels = get_active_channels()
    results = []
    for channel in channels:
        if not channel_handles_alert(channel, alert_type):
            continue
        if not channel_allows_subnet(channel, subnet_id, scoped=scoped):
            continue
        ctype = channel["channel_type"]
        config = get_channel_config(channel)
        ok = False
        error = ""
        try:
            if ctype == "telegram":
                ok = _send_telegram_channel(message, config)
            elif ctype == "email":
                ok = _send_email_channel(message, alert_type, config)
            elif ctype == "slack":
                ok = _send_slack_channel(message, config)
            elif ctype == "webhook":
                ok = _send_webhook_channel(message, alert_type, config)
            elif ctype == "ntfy":
                ok = _send_ntfy_channel(message, config)
            elif ctype == "pushover":
                ok = _send_pushover_channel(message, config)
            elif ctype == "discord":
                ok = _send_discord_channel(message, config)
        except Exception as e:
            error = _transport_error_text(e, config)
            logger.error(f"Alert send error ({ctype}): {error}")
        if log_result:
            try:
                with __jen_db_ctx() as db:
                    with db.cursor() as cur:
                        cur.execute(
                            """
                            INSERT INTO alert_log (channel_type, alert_type, message, status, error)
                            VALUES (%s, %s, %s, %s, %s)
                        """,
                            (
                                ctype,
                                alert_type,
                                message[:500],
                                "ok" if ok else "failed",
                                error[:500] if error else None,
                            ),
                        )
                    db.commit()
            except Exception as e:
                logger.error(f"Alert log error: {e}")
        # v5.42.0 (Q43) — one event per delivery attempt (per channel),
        # not per send_alert() call, so the timeline shows exactly what
        # was tried and whether it landed.
        __emit_event(
            "alert.sent",
            mac=kwargs.get("mac"),
            ip=kwargs.get("ip"),
            subnet_id=subnet_id,
            server=ctype,
            detail=f"{alert_type} -> {'ok' if ok else 'failed'}" + (f": {error}" if error else ""),
        )
        results.append((ctype, ok, error))
    return results


def _send_telegram_channel(message, config):
    """v5.1.16 — Telegram's Bot API rate-limits at roughly one message
    per second per chat and returns HTTP 429 with a retry_after value
    when exceeded, with no automatic retry previously. A burst of
    several new leases landing in the same 30-second poll cycle (e.g.
    after an outage, when many devices re-associate at once) sends that
    many sendMessage calls back-to-back with no delay between them —
    easily enough to trip this limit, permanently dropping whichever
    messages got rate-limited with no retry and no distinguishing
    marker beyond a generic "failed" row in alert_log. One retry,
    honoring Telegram's own requested wait (capped at 10s so a single
    alert can't stall the whole 30-second poll loop) covers the
    ordinary burst case without an unbounded retry loop."""
    token = config.get("token", "")
    chat_id = config.get("chat_id", "")
    if not token or not chat_id:
        return False
    last_data = {}
    for attempt in range(2):
        resp = _post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat_id, "text": message, "parse_mode": "HTML"},
            timeout=10,
        )
        data = resp.json()
        if data.get("ok"):
            return True
        last_data = data
        if resp.status_code == 429 and attempt == 0:
            retry_after = data.get("parameters", {}).get("retry_after", 1)
            time.sleep(min(max(retry_after, 1), 10))
            continue
        break
    raise Exception(f"Telegram error: {last_data.get('description', 'Unknown')}")


def _send_email_channel(message, alert_type, config):
    import smtplib
    from email.mime.multipart import MIMEMultipart
    from email.mime.text import MIMEText

    host = config.get("smtp_host", "")
    port = int(config.get("smtp_port", 587))
    user = config.get("smtp_user", "")
    password = config.get("smtp_pass", "")
    # a stored-but-empty from_addr is no from_addr (`config.get("from_addr", user)` returned "" for it); `to_addr` may list several recipients (v5.69.0-beta.3, Q172)
    from_addr = (config.get("from_addr") or "").strip() or user
    recipients = [a.strip() for a in str(config.get("to_addr", "")).split(",") if a.strip()]
    if not host or not recipients:
        return False
    if port == 465:
        raise Exception("Port 465 (implicit TLS) is not supported - use 587 with STARTTLS, or 25")
    # Strip HTML tags for email subject, keep for body
    # (Q248, BH7) unescaped like the plain part; split() then drops any line break an entity such as &#10; turns into, so
    # an unescaped value can never start a second header
    subject_text = " ".join(html.unescape(re.sub(r"<[^>]+>", "", message.split("\n")[0])).split())
    msg = MIMEMultipart("alternative")
    msg["Subject"] = f"Jen Alert: {subject_text}"
    msg["From"] = from_addr
    msg["To"] = ", ".join(recipients)
    # Plain text version. (Q248, BH7) unescaped like Slack, ntfy and the webhook below: a value a plugin escaped for the
    # HTML part (IPAM Lite, Host Watchdog) read "Lab &amp; &lt;one&gt;" in the part a text-only mail client shows.
    plain = html.unescape(re.sub(r"<[^>]+>", "", message))
    # HTML version
    html_body = message.replace("\n", "<br>").replace("<b>", "<strong>").replace("</b>", "</strong>")
    html_part = f"<html><body style='font-family:sans-serif;'>{html_body}</body></html>"
    msg.attach(MIMEText(plain, "plain"))
    msg.attach(MIMEText(html_part, "html"))
    use_tls = config.get("use_tls", "true") == "true"
    with smtplib.SMTP(host, port, timeout=15) as server:
        if use_tls:
            server.starttls(context=_smtp_tls_context(config))  # (Q229) verified before `login` sends the password
        if user and password:
            server.login(user, password)
        server.sendmail(from_addr, recipients, msg.as_string())
    return True


def _send_slack_channel(message, config):
    webhook_url = config.get("webhook_url", "")
    if not webhook_url:
        return False
    import html

    # Convert HTML bold to Slack bold
    slack_text = message.replace("<b>", "*").replace("</b>", "*")
    slack_text = re.sub(r"<[^>]+>", "", slack_text)
    # v5.1.15 — message now arrives with untrusted values (hostname, etc.)
    # HTML-escaped (e.g. "AT&amp;T-Hotspot"), so a Slack message would
    # otherwise show the raw escaped entity instead of the actual
    # character. Slack doesn't parse HTML at all, so unescape for display.
    slack_text = html.unescape(slack_text)
    resp = _post(webhook_url, json={"text": slack_text}, timeout=10)
    if resp.status_code != 200:
        raise Exception(f"Slack error {resp.status_code}: {resp.text[:200]}")
    return True


def _send_webhook_channel(message, alert_type, config):
    webhook_url = config.get("webhook_url", "")
    if not webhook_url:
        return False
    import html

    # v5.1.15 — same unescape-for-plain-text reasoning as Slack/ntfy/
    # Discord. The "html" field below intentionally keeps the raw
    # escaped `message` as-is, for consumers that do want valid HTML.
    plain = html.unescape(re.sub(r"<[^>]+>", "", message).replace("\n", "\n"))
    payload_type = config.get("payload_type", "json")
    headers = {"Content-Type": "application/json"}
    custom_header_name = config.get("header_name", "")
    custom_header_value = config.get("header_value", "")
    if custom_header_name:
        headers[custom_header_name] = custom_header_value
    if payload_type == "json":
        payload = {"alert_type": alert_type, "message": plain, "html": message}
    else:
        payload = {"text": plain}
    resp = _post(webhook_url, json=payload, headers=headers, timeout=10)
    if resp.status_code not in (200, 201, 202, 204):
        raise Exception(f"Webhook error {resp.status_code}: {resp.text[:200]}")
    return True


def ntfy_target(config) -> str:
    """THE address an ntfy channel posts to (Q230, AP2, AP21): the server's scheme, host and path, then the topic as ONE path segment. The sender built it as `url + "/" + topic`
    while the save compared a kept token against the `url` alone, so a topic of `../admin` sent the token to another path of the server, and a stored address with a query or a
    fragment swallowed the topic. Built from the parts: a query and a fragment of the address are dropped, and every character of the topic that is not a letter, a digit or one
    of `-._~` is percent-encoded. The sender and the save's comparison (`_endpoint`) both ask this function. An address that cannot be read is "", which is no destination."""
    from urllib.parse import quote, urlsplit, urlunsplit

    try:
        parts = urlsplit(str(config.get("url", "https://ntfy.sh")).strip())
    except ValueError:
        return ""
    topic = quote(str(config.get("topic", "")), safe="")
    # (Q234, AQ2) `quote` leaves a dot as it is and a client removes a `.` or `..` segment from the path it dials: a stored topic of `..` posted the token one level up.
    # No encoding survives the client, so such a topic is no destination. (AQ5) user-info in a stored address made the client send basic auth IN PLACE of the channel's
    # token: the authority is the host and the port alone
    if topic in (".", ".."):
        return ""
    return urlunsplit((parts.scheme, parts.netloc.rpartition("@")[2], parts.path.rstrip("/") + "/" + topic, "", ""))


def _send_ntfy_channel(message, config):
    """Send alert via ntfy.sh or self-hosted ntfy."""
    import html

    topic = config.get("topic", "")
    token = config.get("token", "")
    priority = config.get("priority", "default")
    if not topic:
        raise Exception("ntfy topic not configured")
    # v5.1.15 — unescape for the same reason as Slack/webhook: ntfy
    # doesn't parse HTML, so the raw escaped entity would otherwise show
    # up literally instead of the actual character.
    plain = html.unescape(re.sub(r"<[^>]+>", "", message).strip())
    headers = {"Title": "Jen Alert", "Priority": priority, "Tags": "bell"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    target = ntfy_target(config)
    if not target:
        raise Exception("ntfy address or topic cannot be used as a destination")
    resp = _post(target, data=plain.encode("utf-8"), headers=headers, timeout=10)
    if resp.status_code not in (200, 201, 204):
        raise Exception(f"ntfy error: HTTP {resp.status_code} — {resp.text[:200]}")
    return True


def _send_pushover_channel(message, config):
    """Send alert via Pushover."""
    user_key = config.get("user_key", "")
    api_token = config.get("api_token", "")
    if not user_key or not api_token:
        raise Exception("Pushover user key and API token are required")
    plain = re.sub(r"<[^>]+>", "", message).strip()
    # Use first line as title, rest as message
    lines = plain.split("\n", 1)
    title = lines[0].strip() if lines else "Jen Alert"
    body = lines[1].strip() if len(lines) > 1 else plain
    resp = _post(
        "https://api.pushover.net/1/messages.json",
        data={
            "token": api_token,
            "user": user_key,
            "title": title,
            "message": body,
            "html": 1,
        },
        timeout=10,
    )
    data = resp.json()
    if data.get("status") != 1:
        raise Exception(f"Pushover error: {data.get('errors', resp.text)}")
    return True


def _send_discord_channel(message, config):
    """Send alert via Discord webhook."""
    import html

    webhook_url = config.get("webhook_url", "")
    if not webhook_url:
        raise Exception("Discord webhook URL not configured")
    text = message.replace("<b>", "**").replace("</b>", "**")
    text = re.sub(r"<[^>]+>", "", text).strip()
    # v5.1.15 — same unescape-for-plain-text reasoning as Slack/ntfy.
    text = html.unescape(text)
    resp = _post(webhook_url, json={"content": text, "username": "Jen DHCP"}, timeout=10)
    if resp.status_code not in (200, 204):
        raise Exception(f"Discord error: HTTP {resp.status_code} — {resp.text[:200]}")
    return True


class _SnapshotSkipped(Exception):
    """(Q270, BS21) the v4 lease snapshot was not taken this pass because the reservations could not be read; not an error."""


def take_lease_snapshot():
    """Record current lease counts for all subnets."""
    try:
        # (Q270, BS21) a snapshot whose reservation half cannot be read is not stored: the reserved and dynamic counts of an unread file would be
        # 1 and 2 for a true 3 and 1. The next pass that can read stores.
        try:
            __store.require_config_rows()
        except __store.StoreUnavailable as e:
            logger.warning(f"lease snapshot skipped: the reservations could not be read: {e.sentence}")
            raise _SnapshotSkipped() from e
        with __kea_db_ctx() as kdb, __jen_db_ctx() as jdb:
            # Get pool sizes from Kea config
            pool_sizes = {}
            pool_defs = {}  # subnet id -> its pool list, for pool consumption (None for every subnet when Kea's config was not readable)
            result = __kea_command("config-get", server=__get_active_kea_server())
            config_read = result.get("result") == 0
            if config_read:
                for s, _sn in __iter_subnet4(result["arguments"].get("Dhcp4", {})):
                    pool_defs[s["id"]] = s.get("pools", [])
                    # v5.68.0-beta.18 (Q153): the TOTAL of every pool (ranges and CIDRs, merged) - it was the last range's size, and a CIDR
                    # pool was skipped. This number is what lease_history, Health, Reports, Prometheus and the forecast read back.
                    size = __pools.total_pool_size(s.get("pools", []))
                    if size:
                        pool_sizes[s["id"]] = size

            with kdb.cursor() as kcur, jdb.cursor() as jcur:
                for subnet_id, _info in extensions.SUBNET_MAP.items():
                    active = __store.lease_count_on(kcur, "alerts_take_lease_snapshot_3", subnet_id)
                    dynamic = __store.lease_count_on(kcur, "alerts_take_lease_snapshot_2", subnet_id)
                    kcur.alerts_take_lease_snapshot_1(subnet_id=subnet_id)
                    reserved = kcur.fetchone()["cnt"]
                    pool_size = pool_sizes.get(subnet_id, 0)
                    # v5.68.0-beta.19 (Q154): the persisted number every derived capacity figure reads - the active leases INSIDE the pools.
                    # NULL (unknown, never 0) when Kea's config could not be read: a zero would be a reading.
                    pool_used = (
                        __store.pool_use_on(kcur, subnet_id, pool_defs.get(subnet_id, [])) if config_read else None
                    )
                    jcur.execute(
                        """
                        INSERT INTO lease_history (subnet_id, active_leases, dynamic_leases, reserved_leases, pool_size, pool_used)
                        VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                        (subnet_id, active, dynamic, reserved, pool_size, pool_used),
                    )

            jdb.commit()
    except _SnapshotSkipped:
        pass
    except Exception as e:
        logger.error(f"Snapshot error: {e}")
    # v5.68.0-beta.17 (Q152): the IPv6 counts are recorded by the same pass, and only when IPv6 is on - a v4-only install does not
    # even reach take_lease6_snapshot's body. Its failure never takes the v4 snapshot above down with it (that is already committed).
    try:
        from jen.services import kea6 as _kea6

        if _kea6.is_ipv6_enabled():
            take_lease6_snapshot()
    except Exception as e:
        logger.error(f"IPv6 snapshot error: {e}")


def take_lease6_snapshot():
    """v5.68.0-beta.17 (Q152) - fill `lease6_history`, which migration 11 created in v5.0 and nothing ever wrote (so every install had
    an empty table, the backup described "historical IPv6 lease counts" that did not exist, and an IPv6 subnet had no history on
    Reports). One row per IPv6 subnet per snapshot: the ACTIVE leases by type (IA_NA addresses, IA_TA, IA_PD delegated prefixes) and the
    reservations by type (address, prefix), counted with the predicate the pages use (`ACTIVE_LEASE6`). (Q278) A subnet whose pools are finite (`pools6.FINITE_MAX`: a /64 of
    addresses is not) also stores `pool_na` and `pool_pd`, the addresses and the delegated prefixes its pools hold, and `used_na` and `used_pd`, the current leases inside them
    (`kea_store.pool6_use`, the one definition the IPv6 alerts judge too); a kind with no finite pool is NULL in both columns, and so is every one of the four when that read was
    refused (never a zero: the row still carries the counts). Counted by two aggregate queries (`kea6.count_lease6_by_subnet` / `count_reservations6_by_subnet`,
    v5.68.0-beta.18); old rows are removed by `purge_history` with the IPv4 history's `history_retention_days`."""
    from jen.services import kea6 as _kea6

    # v5.68.0-beta.18 (Q153): two aggregate queries for the whole map (it was `list_lease6` + `get_ipv6_reservations` per subnet,
    # materializing every lease with a MAC lookup each), and no DELETE here: the retention of every history table is one
    # unconditional pass (`take_lease_snapshot`), so turning IPv6 off no longer leaves months of rows behind forever.
    # (Q276) a lease count that could not be read writes NO row (never a row of zeros): one line in the log. Where the install cannot read
    # IPv6 reservations the row is written with the lease counts and NULL for the two reserved columns (they are nullable, DEFAULT 0, in
    # migration 11), which the Reports chart draws as a gap; never a 0 for a count that was not read.
    try:
        leases = _kea6.count_lease6_by_subnet()
    except __store.SAID_WHY as e:
        logger.warning(f"IPv6 snapshot skipped, the leases could not be read: {e.sentence}")
        return
    # (Q277) the reservations are read through the door, from every source kea-dhcp6 has; a read that was refused leaves the two
    # reserved columns NULL, as an install that could not read IPv6 reservations always did
    try:
        reservations = _kea6.count_reservations6_by_subnet()
    except __store.SAID_WHY as e:
        logger.warning(
            f"IPv6 snapshot: the reservations could not be read, so their counts are left empty: {e.sentence}"
        )
        reservations = None
    # (Q278) the pools of each subnet and the leases inside them, one definition with the alerts; a read that was refused leaves the four
    # pool columns NULL and the row is still written with the counts
    try:
        pool_use = __store.pool6_use(scope=__store.Scope.ALL)
    except __store.SAID_WHY as e:
        logger.warning(
            f"IPv6 snapshot: the pools could not be read, so their sizes and use are left empty: {e.sentence}"
        )
        pool_use = {}
    with __jen_db_ctx() as jdb, jdb.cursor() as jcur:
        for subnet_id in list(extensions.SUBNET6_MAP):
            pools = pool_use.get(subnet_id) or {}
            pool_na, pool_pd = pools.get("na"), pools.get("pd")
            used_na = pools.get("na_used") if pool_na is not None else None
            used_pd = pools.get("pd_used") if pool_pd is not None else None
            active = leases.get(subnet_id, {})
            reserved = (reservations or {}).get(subnet_id, {})
            active = {"IA_NA": active.get("IA_NA", 0), "IA_TA": active.get("IA_TA", 0), "IA_PD": active.get("IA_PD", 0)}
            reserved = (
                {"IA_NA": None, "IA_PD": None}
                if reservations is None
                else {"IA_NA": reserved.get("IA_NA", 0), "IA_PD": reserved.get("IA_PD", 0)}
            )
            jcur.execute(
                "INSERT INTO lease6_history (subnet_id, active_na, active_ta, active_pd, reserved_na, reserved_pd, "
                "pool_na, pool_pd, used_na, used_pd) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (
                    subnet_id,
                    active["IA_NA"],
                    active["IA_TA"],
                    active["IA_PD"],
                    reserved["IA_NA"],
                    reserved["IA_PD"],
                    pool_na,
                    pool_pd,
                    used_na,
                    used_pd,
                ),
            )


def _packet_stat_key(key):
    """pkt4-* (all of it — received/sent/drop reasons, present and
    future) plus the two v4-* counters packet health cares about."""
    return key.startswith(("pkt4-", "v4-allocation-fail")) or key == "v4-lease-reuses"


def take_server_stats_snapshot():
    """Record pkt4-*/v4-allocation-fail*/v4-lease-reuses counters for every
    Kea server (packet health, Q42). One row per server per snapshot;
    `stats` captures whatever keys statistic-get-all actually returns, so a
    newer Kea version's counters show up without a Jen upgrade."""
    import json

    try:
        with __jen_db_ctx() as jdb:
            with jdb.cursor() as jcur:
                for srv in extensions.KEA_SERVERS:
                    try:
                        result = __kea_command("statistic-get-all", server=srv)
                    except Exception as e:
                        logger.warning(f"Packet health snapshot ({srv['name']}): {e}")
                        continue
                    if result.get("result") != 0:
                        continue
                    args = result.get("arguments") or {}
                    stats = {}
                    for key, samples in args.items():
                        if not _packet_stat_key(key):
                            continue
                        try:
                            stats[key] = int(samples[0][0])
                        except (TypeError, IndexError, ValueError):
                            continue
                    if not stats:
                        continue
                    jcur.execute(
                        "INSERT INTO server_stats (server_id, stats) VALUES (%s, %s)",
                        (srv["id"], json.dumps(stats)),
                    )

            jdb.commit()
    except Exception as e:
        logger.error(f"Server stats snapshot error: {e}")


def run_snapshot_pass() -> None:
    """The periodic snapshot job (v5.68.0-beta.19, Q154): the Kea-facing snapshots, the packet-health alert, then Jen's own retention -
    `purge_history` runs in a `finally`, so a Kea outage (or a snapshot that raised) never stops it."""
    try:
        take_lease_snapshot()
        take_server_stats_snapshot()
        _check_packet_health_alerts()
    finally:
        purge_history()


def purge_history() -> dict:
    """Every history table's retention, in ONE place, on Jen's own database alone (v5.68.0-beta.19, Q154). The deletes of `lease_history` and
    `lease6_history` used to run inside `take_lease_snapshot` after the Kea database was opened - a Kea outage stopped Jen's own retention
    - and `server_stats` inside the stats snapshot. None of them needs Kea: this touches `jen_db` only, each table in its own try (one failure
    never stops the rest), and is called by the snapshot job AFTER the Kea snapshots whatever their outcome and by the daily cleanup job.

        lease_history, lease6_history, server_stats   `history_retention_days`   (default 90)
        events                                        `events_retention_days`    (default 90)
        alert_log                                     `alert_log_retention_days` (default 180)
        audit_log                                     `audit_retention_days`     (default 90; 0 = keep forever) - by `created_at`; the cleanup
                                                      this replaced deleted by a `timestamp` column the table does not have, so it never ran

    Returns {table: rows removed, or None when that table's purge failed}."""
    removed = {}

    def days(key, default):
        # (Q225, AK13) read as the pages BOUND it: a value stored past the bound by an earlier release reached `INTERVAL %s DAY`, the DELETE failed on every pass and the table was never
        # pruned, silently. (Q226, AL11) and BELOW it: a stored 0 on a history key rendered `INTERVAL 0 DAY` and deleted the whole table on every pass - only the audit log may say 0 (keep
        # forever), and the table's lower bound says which. `default` is the table's and is kept for the plan's readability
        return __bounds.bounded_setting(key)

    history = days("history_retention_days", 90)
    plan = (
        ("lease_history", "DELETE FROM lease_history WHERE snapshot_time < DATE_SUB(NOW(), INTERVAL %s DAY)", history),
        (
            "lease6_history",
            "DELETE FROM lease6_history WHERE snapshot_time < DATE_SUB(NOW(), INTERVAL %s DAY)",
            history,
        ),
        ("server_stats", "DELETE FROM server_stats WHERE snapshot_time < DATE_SUB(NOW(), INTERVAL %s DAY)", history),
        ("events", "DELETE FROM events WHERE ts < DATE_SUB(NOW(), INTERVAL %s DAY)", days("events_retention_days", 90)),
        (
            "audit_log",
            "DELETE FROM audit_log WHERE created_at < DATE_SUB(NOW(), INTERVAL %s DAY)",
            days("audit_retention_days", 90),
        ),
    )
    for table, sql, keep in plan:
        if table == "audit_log" and keep <= 0:
            continue  # 0 = keep forever
        try:
            with __jen_db_ctx() as jdb, jdb.cursor() as jcur:
                jcur.execute(sql, (keep,))
                removed[table] = jcur.rowcount
        except Exception as e:
            logger.error(f"History retention ({table}): {e}")
            removed[table] = None
    removed["alert_log"] = _purge_old_alert_log()
    return removed


ALERT_LOG_DEFAULT_RETENTION_DAYS = 180
ALERT_LOG_PRUNED_KEY = "alert_log_pruned_totals"
#: the longest retention a page accepts and a reader applies (Q224 AJ18 bounded the form; Q225 AK13 bounds the read): ten years of days - the table is `setting_bounds` (Q226, AL9)
MAX_RETENTION_DAYS = __bounds.bounds("audit_retention_days")[2]


def alert_log_retention_days() -> int:
    """v5.68.0-beta.17 (Q152) - how long a delivery-log row is kept: the `alert_log_retention_days` setting (a settings key beside
    `events_retention_days`), default 180. A value that is not a whole number of days, or is below 1, is the default - a typo must
    not turn into "delete everything" or "keep nothing"."""
    return __bounds.bounded_setting(
        "alert_log_retention_days"
    )  # (Q226, AL8) the fourth retention key, through the one bounded reader


def _purge_old_alert_log():
    """v5.68.0-beta.17 (Q152) - `alert_log` was the one history table nothing pruned: a row on every delivery (and one per client and
    kind per day from the Problems alert), read by the Alerts log, the dashboard, the Timeline and a client's alert status. Rows older
    than `alert_log_retention_days` are removed in the same pass as the other history tables.

    `jen_alerts_sent_total` is a Prometheus COUNTER built from this table, and a counter that drops is read as a reset. So what is
    removed is first counted into `alert_log_pruned_totals` (a JSON object keyed "type|status") in the same transaction, and
    `alert_sent_totals()` adds the two back together: the exported number never goes down.

    v5.68.0-beta.20 (Q155): the pass SERIALIZES FIRST and counts after. beta.17 counted the expiring rows and only then took `FOR UPDATE` on the
    totals row, and this runs from the alert thread every `snapshot_interval_minutes` AND from the daily 00:05 cleanup - two overlapping passes
    both counted the same rows, so a counter that by design never decreases was permanently high; and a `FOR UPDATE` on a row that does not exist
    yet (the first purge) serializes nothing. Now: (1) the totals row is created if absent (`INSERT IGNORE`, its own committed statement so its
    shared lock is gone before the next one asks for the exclusive one - two passes would otherwise deadlock on the upgrade); (2) it is locked
    `FOR UPDATE`; (3) only THEN are the expiring rows counted, deleted and added - a second pass waits at (2), then finds the rows already gone;
    (4) the DELETE's rowcount must equal what was counted, else everything rolls back. Stored totals that are not a JSON object are never
    overwritten: the pass fails, the rows stay, the error is logged.

    Returns the number of rows removed, or None when the purge failed (`purge_history` reports that as a failure, never as "nothing to remove")."""
    import json

    try:
        days = alert_log_retention_days()
        with __jen_db_ctx() as jdb, jdb.cursor() as jcur:
            jcur.execute(
                "INSERT IGNORE INTO settings (setting_key, setting_value) VALUES (%s, %s)", (ALERT_LOG_PRUNED_KEY, "{}")
            )
        with __jen_db_ctx() as jdb, jdb.cursor() as jcur:
            jcur.execute("SELECT setting_value FROM settings WHERE setting_key=%s FOR UPDATE", (ALERT_LOG_PRUNED_KEY,))
            row = jcur.fetchone()
            try:
                totals = json.loads(row["setting_value"]) if row else None
            except (TypeError, ValueError):
                totals = None
            if not isinstance(totals, dict):
                logger.error(
                    f"Alert log retention: the stored {ALERT_LOG_PRUNED_KEY} is not a JSON object - nothing was purged and nothing was overwritten"
                )
                jdb.rollback()
                return None
            jcur.execute("SELECT DATE_SUB(NOW(), INTERVAL %s DAY) AS cutoff", (days,))
            cutoff = jcur.fetchone()["cutoff"]
            jcur.execute(
                "SELECT alert_type, status, COUNT(*) AS cnt FROM alert_log WHERE sent_at < %s GROUP BY alert_type, status",
                (cutoff,),
            )
            gone = jcur.fetchall()
            if not gone:
                jdb.rollback()
                return 0
            counted = 0
            for g in gone:
                key = f"{g['alert_type']}|{g['status']}"
                totals[key] = int(totals.get(key, 0)) + int(g["cnt"])
                counted += int(g["cnt"])
            jcur.execute("DELETE FROM alert_log WHERE sent_at < %s", (cutoff,))
            if jcur.rowcount != counted:
                logger.error(
                    f"Alert log retention: counted {counted} expiring rows but the DELETE removed {jcur.rowcount} - rolled back, nothing changed"
                )
                jdb.rollback()
                return None
            jcur.execute(
                "UPDATE settings SET setting_value=%s WHERE setting_key=%s", (json.dumps(totals), ALERT_LOG_PRUNED_KEY)
            )
            return counted
    except Exception as e:
        logger.error(f"Alert log retention purge error: {e}")
        return None


def alert_sent_totals(cur) -> dict:
    """{(alert_type, status): count} of every delivery ever recorded: the rows still in `alert_log` plus those the retention job has
    already removed. `cur` is an open jen_db cursor. This is what `jen_alerts_sent_total` exports (a counter never decreases)."""
    import json

    totals: dict = {}
    cur.execute("SELECT setting_value FROM settings WHERE setting_key=%s", (ALERT_LOG_PRUNED_KEY,))
    row = cur.fetchone()
    try:
        pruned = json.loads(row["setting_value"]) if row else {}
    except (TypeError, ValueError):
        pruned = {}
    for key, n in pruned.items() if isinstance(pruned, dict) else ():
        atype, _, status = str(key).partition("|")
        totals[(atype, status)] = int(n)
    cur.execute("SELECT alert_type, status, COUNT(*) AS cnt FROM alert_log GROUP BY alert_type, status")
    for r in cur.fetchall():
        k = (str(r["alert_type"]), str(r["status"]))
        totals[k] = totals.get(k, 0) + int(r["cnt"])
    return totals


# ── Transition state for threshold alerts, in the settings table (v5.68.0-beta.18, Q153) ─────────────────────────────────────────────
# `utilization_high`/`utilization_ok`, `pool_exhaustion`/`pool_exhaustion_ok` and `packet_health`/`packet_health_ok` fire on a TRANSITION, so
# something has to remember which side a condition is on. That memory was a local set of `check_alerts()`: a Jen restart (every upgrade) re-sent
# every alert whose condition was still true and never sent the `_ok` for one that cleared while Jen was down - and pool_exhaustion had no state
# at all and re-sent every cycle. The state is now a settings row per (alert type, key), `alert_state:<type>:<key>` = "1" while the condition
# holds - the same pattern `pool_forecast_alerted_<id>` already used - read on every pass.
#
# v5.68.0-beta.19 (Q154) - the state also knows whether ANYONE WAS TOLD. beta.18 set it after the send whatever the send returned: every channel
# down, or no channel eligible yet, and the condition was marked handled until it recovered - and a later `_ok` went out for a warning nobody
# had received. The value is now a small JSON object: `a` active, `n` notified (true only when at least one ELIGIBLE channel returned ok),
# `t` the time of the last attempt, `c` the attempts since it last changed, `d` when it was notified. A pending notification retries with backoff
# (1, 2, 4 ... 60 minutes) for as long as the condition holds - including after a channel is enabled later; the `_ok` goes out only after a
# delivered warning. One helper, `notify_condition`, does this for utilization, pool_exhaustion, packet_health, cert_expiring and pool_forecast.
#
# v5.68.0-beta.20 (Q155) - three more edges of the same contract. (1) A RECOVERY is state too: `r` (recovery pending) is set when the `_ok` was
# not delivered, the condition is inactive, and each pass retries the `_ok` with the same backoff until a channel takes it - or the condition
# comes back (the earlier warning stands; nothing is re-sent). The warning is never re-sent while a recovery waits. (2) beta.18's "1" is read as
# active and NOT notified: beta.18 wrote it without checking the send, so "delivered" was a guess; one attempt on the next pass (a possible single
# duplicate beats a missed warning). (3) The state is written only when it changed: the quiet path used to upsert a settings row per (type, key)
# on every 30-second pass.

#: v5.68.0-beta.20 (Q155) - how often the certificate and forecast CONDITIONS are evaluated by the alert loop. They ran once per process-day, but
#: `notify_condition` retries a failed delivery after 1, 2, 4 ... minutes: a one-day certificate warning whose channel was down was next tried
#: tomorrow, after the certificate had expired. Evaluating a delivered condition is free (nothing is written, nothing is sent); the EXPENSIVE inputs
#: - the certificate file's days-left and the forecast fit - are cached for `CONDITION_CACHE_MINUTES`.
CONDITION_INTERVAL_MINUTES = 15
CONDITION_CACHE_MINUTES = 60
_CONDITION_CACHE: dict = {}

_BACKOFF_MINUTES = (1, 2, 4, 8, 16, 32, 60)


def _utcnow():
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).replace(tzinfo=None)


def _alert_state_key(alert_type, key) -> str:
    return f"alert_state:{alert_type}:{key}"


def _load_state(alert_type, key) -> dict:
    """{"a": active, "n": notified, "t": iso | None, "c": attempts, "d": iso | None, "r": recovery pending}. A value written by beta.18 ("1"/"0")
    is read as active-and-NOT-notified / inactive (v5.68.0-beta.20, Q155): beta.18 set "1" after a send whose result nobody checked, so an
    undelivered warning survived the upgrade as "delivered" until the condition recovered. Not notified means one attempt on the next pass - a
    possible single duplicate beats a missed warning."""
    import json

    if _alert_state_key(alert_type, key) in _unsaved_states:
        return dict(_unsaved_states[_alert_state_key(alert_type, key)])
    raw = __get_global_setting(_alert_state_key(alert_type, key), "") or ""
    if raw in ("1", "0"):
        return {"a": raw == "1", "n": False, "t": None, "c": 0, "d": None, "r": False}
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        value = None
    if not isinstance(value, dict):
        return {"a": False, "n": False, "t": None, "c": 0, "d": None, "r": False}
    return {
        "a": bool(value.get("a")),
        "n": bool(value.get("n")),
        "t": value.get("t"),
        "c": int(value.get("c") or 0),
        "d": value.get("d"),
        "r": bool(value.get("r")),
    }


# State a write could not store (the Jen database down): kept here so the NEXT pass of this process reads it back. Without it a condition read as inactive again and
# was re-sent on every pass - `kea_down` is checked every five seconds, and the database is often down when Kea is (the second pass, Q172, finding 6).
_unsaved_states: dict = {}


def _save_state(alert_type, key, state) -> None:
    import json

    k = _alert_state_key(alert_type, key)
    if __set_global_setting(k, json.dumps(state, separators=(",", ":"))):
        _unsaved_states.pop(k, None)
    else:
        # v5.68.0-beta.22 (Q157): the write failed (it is logged by the setter); the state lives in this process's memory until a write lands, so a restart may repeat a notification
        _unsaved_states[k] = dict(state)
        logger.warning(f"alert state {alert_type}:{key} could not be stored: a restart may repeat this notification")


def _clear_orphan_states(alert_type, live_keys) -> int:
    """Delete `alert_state:<alert_type>:<key>` rows whose key is no longer configured (v5.68.0-beta.21, Q156). A subnet that left Jen's map (or a server
    that was removed) used to leave its state behind for ever: active, never recovered, loaded on every settings reload. No `_ok` is sent - the thing
    the alert was about is gone. Returns the number of rows removed.

    v5.68.0-beta.22 (Q157): an EMPTY live set is no longer a reason to clear nothing. beta.21 guarded against "a configuration that could not be
    read", but `extensions.SUBNET_MAP` / `KEA_SERVERS` are the LAST APPLIED config (`AppConfig.apply`) - there is no runtime state in which they are
    unreadable - so an empty map is a box whose last subnet was removed, and its state stayed active for ever. The validity gate is whether a config
    has been applied at all (`extensions.cfg`)."""
    if getattr(extensions, "cfg", None) is None:
        return 0
    live = {str(k) for k in live_keys}
    prefix = f"alert_state:{alert_type}:"
    try:
        with __jen_db_ctx() as jdb, jdb.cursor() as jcur:
            jcur.execute("SELECT setting_key FROM settings WHERE setting_key LIKE %s", (prefix + "%",))
            stale = [
                r["setting_key"]
                for r in jcur.fetchall()
                if r["setting_key"].startswith(prefix) and r["setting_key"][len(prefix) :] not in live
            ]
            for key in stale:
                jcur.execute("DELETE FROM settings WHERE setting_key=%s", (key,))
        if stale:
            from jen.models.user import _invalidate_settings_cache

            _invalidate_settings_cache()
            logger.info(f"alert state: cleared {len(stale)} {alert_type} row(s) for keys that are no longer configured")
        return len(stale)
    except Exception as e:
        logger.error(f"alert state: orphan cleanup for {alert_type} failed: {e}")
        return 0


def alert_state(alert_type, key) -> bool:
    """Is the condition for (alert_type, key) currently recorded as ACTIVE (alerted or pending, and not yet recovered)?"""
    return _load_state(alert_type, key)["a"]


def alert_delivery(alert_type, key) -> dict:
    """{"active", "notified", "attempts", "last_attempt"} for (alert_type, key) - what the delivery half of the state says."""
    s = _load_state(alert_type, key)
    return {"active": s["a"], "notified": s["n"], "attempts": s["c"], "last_attempt": s["t"]}


def _delivered(results) -> bool:
    """True when at least one ELIGIBLE channel returned ok. `send_alert` answers [(channel, ok, error), ...] - empty when nobody was eligible."""
    return isinstance(results, (list, tuple)) and any(r[1] for r in results)


def _iso(moment) -> str:
    return moment.isoformat()


def _parse(moment):
    from datetime import datetime

    try:
        return datetime.fromisoformat(moment) if moment else None
    except ValueError:
        return None


def mark_notified(alert_type, key, now=None) -> None:
    """Record (alert_type, key) as active AND notified without sending - for a condition that is true but that a TIGHTER alert has already
    spoken for (cert_expiring's 30-day bucket when the 7-day one fires)."""
    now = now or _utcnow()
    s = _load_state(alert_type, key)
    if not (s["a"] and s["n"]):
        _save_state(alert_type, key, {"a": True, "n": True, "t": _iso(now), "c": 0, "d": _iso(now), "r": False})


def notify_condition(
    alert_type, key, active, *, kwargs, ok_type=None, ok_kwargs=None, repeat_after=None, now=None
) -> str:
    """The one place a threshold alert is sent, retried and recovered (v5.68.0-beta.19, Q154). `active` is whether the condition holds NOW.
    Returns what it did: "sent", "pending" (attempted, nobody took it; will retry), "waiting" (backing off), "quiet" (nothing to do),
    "recovered" (the `_ok` was delivered), "recovery-pending" (the `_ok` was attempted and nobody took it; it will be retried), "cleared" (the
    condition ended; no `_ok`: no warning had been delivered, or the type has none).

      * a condition that becomes true starts a pending notification; it is `notified` only when at least one eligible channel returned ok -
        every channel failing, or none eligible, leaves it pending and it is retried with backoff (1, 2, 4 ... 60 min) while it holds;
      * a condition that ends sends `ok_type` ONLY if its warning was delivered (a recovery for a warning nobody got is noise) - and, since
        v5.68.0-beta.20 (Q155), a recovery nobody took is retried with the same backoff until it is delivered (`r`): the operator used to keep
        "high" forever. The warning is NEVER re-sent while a recovery waits; if the condition comes back first, the earlier warning stands;
      * `repeat_after` (a timedelta) re-opens a delivered condition that is still true after that long (the forecast's weekly reminder);
      * the state is written only when it CHANGED (a quiet pass writes nothing).
    """
    from datetime import timedelta

    now = now or _utcnow()
    state = _load_state(alert_type, key)
    original = dict(state)

    def persist():
        if state != original:
            _save_state(alert_type, key, state)

    def backing_off():
        last = _parse(state["t"])
        if last is None or state["c"] <= 0:
            return False
        return now < last + timedelta(minutes=_BACKOFF_MINUTES[min(state["c"] - 1, len(_BACKOFF_MINUTES) - 1)])

    def attempt(send_type, send_kwargs):
        try:
            return _delivered(send_alert(send_type, **send_kwargs))
        except Exception as e:
            logger.error(f"alert {send_type} ({key}): send failed: {e}")
            return False

    inactive = {"a": False, "n": False, "t": None, "c": 0, "d": None, "r": False}
    if not active:
        if state["a"]:  # the condition has just ended
            if state["n"] and ok_type:
                if attempt(ok_type, ok_kwargs if ok_kwargs is not None else kwargs):
                    state.clear()
                    state.update(inactive)
                    persist()
                    return "recovered"
                # not delivered: the condition is over, the recovery is owed
                state.update(a=False, n=False, t=_iso(now), c=1, r=True)
                persist()
                return "recovery-pending"
            state.clear()
            state.update(inactive)
            persist()
            return "cleared"
        if state["r"]:  # a recovery still owed
            if not ok_type:
                state.clear()
                state.update(inactive)
                persist()
                return "cleared"
            if backing_off():
                return "waiting"
            if attempt(ok_type, ok_kwargs if ok_kwargs is not None else kwargs):
                state.clear()
                state.update(inactive)
                persist()
                return "recovered"
            state.update(t=_iso(now), c=state["c"] + 1)
            persist()
            return "recovery-pending"
        return "quiet"
    if state["r"] and not state["a"]:
        # the condition came back before its recovery was delivered: the warning that was delivered earlier still stands - nothing is re-sent
        state.update(a=True, n=True, t=None, c=0, r=False)
    elif not state["a"]:
        state.clear()
        state.update(a=True, n=False, t=None, c=0, d=None, r=False)
    elif state["n"] and repeat_after is not None:
        told = _parse(state["d"])
        if told is not None and now - told >= repeat_after:
            state.update(n=False, t=None, c=0, d=None)
    if state["n"]:
        persist()
        return "quiet"
    if backing_off():
        persist()
        return "waiting"
    delivered = attempt(alert_type, kwargs)
    state["t"] = _iso(now)
    if delivered:
        state.update(n=True, c=0, d=_iso(now))
    else:
        state["c"] += 1
    persist()
    return "sent" if delivered else "pending"


def _pool_thresholds():
    """(Q278) The three numbers every pool condition, IPv4 and IPv6, is judged by: `(threshold percent, exhaustion free count, the free count it recovers at)`.
    `pool_exhaustion` has hysteresis: it fires at `free <= N` (`pool_exhaustion_free`, default 5) and recovers only at `free >= N + max(2, N // 5)`."""
    threshold = _int_setting("alert_threshold_pct", 80)
    exhaustion = _int_setting("pool_exhaustion_free", 5)
    return threshold, exhaustion, exhaustion + max(2, exhaustion // 5)


def _is_exhausted(key, free, exhaustion, recover_at) -> bool:
    """(Q278) Is the pool exhausted NOW: at or under the line, or still inside the margin of a condition that is already recorded."""
    return free <= exhaustion or (alert_state("pool_exhaustion", key) and free < recover_at)


def _pool_state_live_keys() -> list:
    """(Q278) Every key a pool condition's state may hold: the IPv4 subnet ids, and `v6:<subnet id>:na` and `v6:<subnet id>:pd` for each IPv6 subnet of Jen's map."""
    v6 = getattr(extensions, "SUBNET6_MAP", None) or {}
    return [*extensions.SUBNET_MAP, *(f"v6:{sid}:{kind}" for sid in v6 for kind in ("na", "pd"))]


def check_utilization_alerts(cur, dhcp4_cfg) -> None:
    """`utilization_high`/`utilization_ok` and `pool_exhaustion`/`pool_exhaustion_ok`, judged per SUBNET over the union of its pools
    (v5.68.0-beta.18, Q153): capacity is the total of every pool (`pools.total_pool_size`), consumption is the active leases whose address is
    INSIDE a pool (`pools.consumption` - a reservation outside every pool consumes no dynamic capacity). It was the subnet's whole active
    count compared with each pool in turn (100 leases over pools of 50 and 200 read as 200 % and 50 %, and two pools could flip one subnet's
    state twice in a pass). `cur` is an open Kea-database cursor; `dhcp4_cfg` the Dhcp4 section of Kea's config.

    State is persisted (`alert_state`): a repeated pass sends nothing, a restart re-sends nothing, and a condition that cleared while Jen was
    down sends its `_ok` once. `pool_exhaustion` has hysteresis - it fires at `free <= N` (`pool_exhaustion_free`, default 5) and recovers,
    with `pool_exhaustion_ok`, only at `free >= N + max(2, N // 5)` - so a subnet hovering at the line does not flap."""
    cur = __store.statements_over(cur)  # (Q263) the door's connection in the loop; a plain cursor where one is handed
    threshold, exhaustion, recover_at = _pool_thresholds()
    present = set()  # subnets Jen knows AND Kea's config has with a pool: the ones a state may stay active for
    for s, _sn in __iter_subnet4(dhcp4_cfg):
        sid = s["id"]
        info = extensions.SUBNET_MAP.get(sid)
        if info is None:
            continue
        pool_size = __pools.total_pool_size(s.get("pools", []))
        if pool_size <= 0:
            continue
        present.add(sid)
        used = __store.pool_use_on(cur, sid, s.get("pools", []))
        pct = round(used / pool_size * 100)
        free = pool_size - used
        details = {
            "subnet": info["name"],
            "cidr": info["cidr"],
            "pct": pct,
            "used": used,
            "total": pool_size,
            "subnet_id": sid,
        }
        notify_condition("utilization_high", sid, pct >= threshold, kwargs=details, ok_type="utilization_ok")
        # hysteresis: once exhausted the condition holds until free climbs back to `recover_at`
        exhausted = _is_exhausted(sid, free, exhaustion, recover_at)
        warn = {"subnet": info["name"], "cidr": info["cidr"], "free": free, "subnet_id": sid}
        notify_condition("pool_exhaustion", sid, exhausted, kwargs=warn, ok_type="pool_exhaustion_ok")
    _end_states_of_departed_subnets(present)
    # a subnet that is no longer in Jen's map keeps no state (v5.68.0-beta.21, Q156)
    for orphan_type in ("utilization_high", "pool_exhaustion"):
        _clear_orphan_states(orphan_type, _pool_state_live_keys())


def _end_states_of_departed_subnets(present) -> None:
    """A subnet Jen still lists that has left Kea's config (or lost its pools) keeps `utilization_high` / `pool_exhaustion` ACTIVE for ever: the loop above never
    visits it, so its condition is never judged false and the operator is never told it is over (v5.69.0-beta.3, Q172). Each such state is ended through
    `notify_condition(..., False)` - the `_ok` is sent only if the warning was delivered, and a recovery nobody took is retried - with the sentence on the subnet's name."""
    for alert_type, ok_type in (("utilization_high", "utilization_ok"), ("pool_exhaustion", "pool_exhaustion_ok")):
        for key in _state_keys(alert_type):
            try:
                sid = int(key)
            except ValueError:
                continue
            info = extensions.SUBNET_MAP.get(sid)
            if sid in present or info is None:
                continue  # still judged by the loop, or not in Jen's map at all (the orphan cleanup's)
            state = _load_state(alert_type, key)
            if not (state["a"] or state["r"]):
                continue
            gone = {
                "subnet": f"{info['name']} (no longer in Kea's config)",
                "cidr": info["cidr"],
                "pct": "n/a",
                "used": "-",
                "total": "-",
                "free": "n/a",
                "subnet_id": sid,
            }
            notify_condition(alert_type, key, False, kwargs=gone, ok_type=ok_type, ok_kwargs=gone)


def _state_keys(alert_type) -> list:
    """The keys that have a stored `alert_state:<alert_type>:<key>` row."""
    prefix = f"alert_state:{alert_type}:"
    try:
        with __jen_db_ctx() as jdb, jdb.cursor() as jcur:
            jcur.execute("SELECT setting_key FROM settings WHERE setting_key LIKE %s", (prefix + "%",))
            return [r["setting_key"][len(prefix) :] for r in jcur.fetchall() if r["setting_key"].startswith(prefix)]
    except Exception as e:
        logger.error(f"alert state: could not list {alert_type} keys: {e}")
        return []


def _check_packet_health_alerts() -> None:
    """Fire `packet_health` (warn/fail) / `packet_health_ok` (recovery)
    once per server per transition — the utilization_high/utilization_ok
    pattern. Reads the server_stats rows take_server_stats_snapshot() just
    wrote; called right after it in the same snapshot pass. The transition
    state is `alert_state:packet_health:<server id>` in the settings table
    (v5.68.0-beta.18, Q153: it was a set local to check_alerts(), lost on
    every restart)."""
    import json

    from jen.services import packet_health

    try:
        with __jen_db_ctx() as jdb, jdb.cursor() as jcur:
            for srv in extensions.KEA_SERVERS:
                jcur.execute(
                    "SELECT snapshot_time, stats FROM server_stats WHERE server_id=%s "
                    "AND snapshot_time > DATE_SUB(NOW(), INTERVAL 90 MINUTE) ORDER BY snapshot_time",
                    (srv["id"],),
                )
                rows = []
                for r in jcur.fetchall():
                    stats = r["stats"]
                    if isinstance(stats, str):
                        stats = json.loads(stats)
                    rows.append({"snapshot_time": r["snapshot_time"], "stats": stats})
                if len(rows) < 2:
                    continue
                a = packet_health.assess(packet_health.rates(packet_health.deltas(rows), window_minutes=60))
                sid = srv["id"]
                notify_condition(
                    "packet_health",
                    sid,
                    a["status"] in ("warn", "fail"),
                    kwargs={"server_name": srv["name"], "status": a["status"], "detail": "; ".join(a["notes"])},
                    ok_type="packet_health_ok",
                    ok_kwargs={"server_name": srv["name"]},
                )
    except Exception as e:
        logger.error(f"Packet health alert check error: {e}")
    _clear_orphan_states("packet_health", [srv["id"] for srv in extensions.KEA_SERVERS or []])


_pending_summary = (
    None  # (date, text): a summary that was built and NOT delivered - a retry sends this text, it does not rebuild
)


def _build_daily_summary() -> str:
    lines = ["<b>Daily Network Summary</b>"]
    with __kea_db_ctx() as db, __jen_db_ctx() as jdb:
        with db.cursor() as cur:
            for subnet_id, info in extensions.SUBNET_MAP.items():
                active = __store.lease_count_on(cur, "alerts_build_daily_summary_2", subnet_id)
                cur.alerts_build_daily_summary_1(subnet_id=subnet_id)
                reserved = cur.fetchone()["cnt"]
                # Q248 (V19): the second number counts reservations, not leases, and says so ("reserved" is said of leases only)
                lines.append(
                    f"\n<b>{info['name']}</b> ({info['cidr']}): {active} active, {__reltime.plural(reserved, 'reservation')}"
                )
            # New devices in last 24h
            with jdb.cursor() as jcur:
                jcur.execute(
                    "SELECT COUNT(*) as cnt FROM devices WHERE first_seen >= DATE_SUB(NOW(), INTERVAL 24 HOUR)"
                )
                new_devices = jcur.fetchone()["cnt"]
                jcur.execute("SELECT COUNT(*) as cnt FROM devices")
                total_devices = jcur.fetchone()["cnt"]
        lines.append(f"\nNew devices (24h): <b>{new_devices}</b>")
        lines.append(f"Total known devices: <b>{total_devices}</b>")
    return "\n".join(lines)


def _summary_audience() -> bool:
    """Does any enabled channel handle `daily_summary`? A database error raises: `send_daily_summary` answers "failed" and the loop retries in fifteen minutes, rather than
    reading an unreachable database as "nobody to tell" and dropping the day (the second pass, Q172, finding 5)."""
    return any(channel_handles_alert(c, "daily_summary") for c in _active_channels_or_raise())


def send_daily_summary() -> str:
    """Build (once per day) and send the daily summary. Returns "delivered" (at least one ELIGIBLE channel took it), "undelivered" (it was built
    and nobody did - every channel that handles it failed), "quiet" (no channel handles `daily_summary`: nothing is built, nothing is warned about, the day is
    simply done) or "failed" (it could not be built).

    v5.68.0-beta.22 (Q157): it returned True after `send_alert(...)` whatever the channels answered, and the loop then recorded the day as sent -
    every other notification since beta.19 is judged by `_delivered(...)`, this one was not. The built text is kept in `_pending_summary` so a retry
    sends the same text without rebuilding it; a new day drops it."""
    global _pending_summary
    today = _utcnow().date()
    try:
        # eligibility BEFORE building (v5.69.0-beta.3, Q172): with no channel that handles `daily_summary` there is nobody to tell - a quiet day, not a warning an hour
        # for ever and a query-heavy summary built to be thrown away
        if not _summary_audience():
            _pending_summary = None
            return "quiet"
        if _pending_summary is None or _pending_summary[0] != today:
            _pending_summary = (today, _build_daily_summary())
        results = send_alert("daily_summary", summary=_pending_summary[1])
    except Exception as e:
        logger.error(f"Daily summary error: {e}")
        return "failed"
    if _delivered(results):
        _pending_summary = None
        return "delivered"
    return "undelivered"


def _cached(name, compute, now):
    """`compute()` at most once per `CONDITION_CACHE_MINUTES` for `name` (v5.68.0-beta.20, Q155): the alert loop evaluates the certificate and
    forecast conditions every `CONDITION_INTERVAL_MINUTES`, and the file read and the forecast fit behind them are not worth repeating that often."""
    from datetime import timedelta

    held = _CONDITION_CACHE.get(name)
    if held is not None and now - held[0] < timedelta(minutes=CONDITION_CACHE_MINUTES):
        return held[1]
    value = compute()
    _CONDITION_CACHE[name] = (now, value)
    return value


def run_slow_conditions(now=None) -> None:
    """The certificate-expiry and pool-forecast conditions, evaluated by the alert loop every `CONDITION_INTERVAL_MINUTES` (v5.68.0-beta.20, Q155) -
    each guarded on its own, with the expensive inputs cached hourly."""
    now = now or _utcnow()
    try:
        check_cert_expiry_alert(now=now, use_cache=True)
    except Exception as e:
        logger.error(f"Cert expiry check error: {e}")
    try:
        check_pool_forecast_alerts(use_cache=True)
    except Exception as e:
        logger.error(f"Pool forecast check error: {e}")


def check_cert_expiry_alert(now=None, use_cache=False) -> None:
    """Fire `cert_expiring` when Jen's HTTPS certificate's days-left crosses
    into a tighter bucket (30 → 7 → 1). The last-fired bucket lives in the
    settings key `cert_expiry_alerted` so a restart doesn't re-alert; it
    resets to 0 once the cert is renewed (days-left back above 30). No-op
    when HTTPS isn't configured (`cert_days_left()` returns None).
    `use_cache` (the alert loop) reads the certificate's days-left through the hourly cache."""
    from jen.services.health import cert_days_left

    now = now or _utcnow()
    days = _cached("cert_days_left", cert_days_left, now) if use_cache else cert_days_left()
    if days is None:
        return
    bucket = next((b for b in (1, 7, 30) if days <= b), None)
    # v5.68.0-beta.19 (Q154): each bucket is its own condition through `notify_condition` - only the TIGHTEST reached one speaks, a looser one it
    # has passed is recorded as already told, a tighter one not reached is cleared, and a bucket whose notification was not delivered is retried.
    # A `cert_expiry_alerted` value left by an older Jen counts as the buckets it had already fired.
    try:
        legacy = int(__get_global_setting("cert_expiry_alerted", "0") or "0")
    except (TypeError, ValueError):
        legacy = 0
    for b in (30, 7, 1):
        if legacy and b >= legacy and not _load_state("cert_expiring", b)["a"]:
            mark_notified("cert_expiring", b, now=now)
        if bucket is None or b < bucket:
            notify_condition("cert_expiring", b, False, kwargs={}, now=now)
        elif b > bucket:
            mark_notified("cert_expiring", b, now=now)
        else:
            # (Q230, AP16) `days` is negative for a certificate that has expired, and the sentence said "expires in -400 day(s)" while Health said "expired 400 day(s) ago" of
            # the same number. `days_left` stays for a template an operator wrote with it
            when = (
                f"expires in <b>{days}</b> day{'' if days == 1 else 's'}"
                if days >= 0
                else f"expired <b>{-days}</b> day{'' if days == -1 else 's'} ago"
            )
            notify_condition("cert_expiring", b, True, kwargs={"days_left": days, "when": when}, now=now)
    if legacy:
        __set_global_setting("cert_expiry_alerted", "0")


def check_pool_forecast_alerts(today=None, use_cache=False) -> None:
    """v5.36.0 (Q35): fire `pool_forecast` for every subnet whose trend
    reaches 90 % of its pool within 30 days — at most once per subnet per
    7 days, tracked in the settings key `pool_forecast_alerted_<id>` (the
    date last fired) so a restart doesn't re-alert. The forecast itself is
    jen/services/capacity.py; the history read is health.lease_history_window.
    `use_cache` (the alert loop, every `CONDITION_INTERVAL_MINUTES`) reads the history and fits the forecast at most once an hour; the
    notification state of each subnet is still evaluated on every call, which costs nothing for a delivered condition."""
    from datetime import date, datetime, timedelta

    from jen.services import capacity
    from jen.services.health import lease_history_window

    # a caller-supplied `today` (the tests) is the clock; in production it is the real time, so a retry's backoff really elapses
    now = datetime.combine(today, datetime.min.time()) if today is not None else _utcnow()
    today = today or now.date()

    def fit():
        return {
            sid: (capacity.forecast(rows, today=today), capacity.high_water(rows))
            for sid, rows in lease_history_window().items()
        }

    fits = _cached("pool_forecast", fit, now) if use_cache else fit()
    for sid, (f, hw) in fits.items():
        info = extensions.SUBNET_MAP.get(sid)
        if not info:
            continue
        d = f["days_to_90pct"]
        if d is None or d > capacity.WARN_DAYS:
            notify_condition(
                "pool_forecast", sid, False, kwargs={}, now=now
            )  # the trend no longer reaches 90 %: the episode is over
            continue
        # v5.68.0-beta.19 (Q154): one `notify_condition` per subnet - retried while undelivered, a weekly reminder once delivered
        legacy_key = f"pool_forecast_alerted_{sid}"  # an older Jen's "date last fired" counts as a delivered notification on that date
        legacy = __get_global_setting(legacy_key, "") or ""
        if legacy and not _load_state("pool_forecast", sid)["a"]:
            try:
                told = datetime.combine(date.fromisoformat(legacy), datetime.min.time())
                _save_state(
                    "pool_forecast",
                    sid,
                    {"a": True, "n": True, "t": told.isoformat(), "c": 0, "d": told.isoformat(), "r": False},
                )
            except ValueError:
                pass
        if legacy:
            __set_global_setting(legacy_key, "")
        notify_condition(
            "pool_forecast",
            sid,
            True,
            kwargs={
                "subnet": info["name"],
                "cidr": info["cidr"],
                "trend": f"{f['slope_per_day']:+.1f}",
                "days": d,
                "date": f["date_90"],
                "peak": hw["peak"] if hw else f["latest_peak"],
                "total": f["pool_size"],
                "subnet_id": sid,
            },
            repeat_after=timedelta(days=7),
            now=now,
        )
    _clear_orphan_states("pool_forecast", extensions.SUBNET_MAP)


def diff_leases(prev: dict, cur: dict) -> list[dict]:
    """Pure diff between two snapshots of currently-active leases, each
    `{ip: {"mac", "hostname", "subnet_id", "is_reserved"}}` (one entry
    per CURRENT lease4 row - `ACTIVE_LEASE4`, state 0 and not past its
    expiry: v5.68.0-beta.18 moved the whole tree off a bare `state=0`). No I/O — `check_alerts()`'s
    lease-tracking block builds the two dicts and calls this; factored
    out (Q43) so it's unit-testable without a database.

    Returns event dicts (each with `kind` plus the fields above, `ip`,
    and — for `lease.ip_changed` — `old_ip`) in Q43's KINDS vocabulary:

    - `lease.new`: an IP active now that wasn't in `prev` at all.
    - `lease.ip_changed`: a MAC whose IP changed — paired by matching a
      newly-active IP to a now-inactive IP with the SAME mac, rather
      than reporting an unrelated expired+new pair for what is really
      one client moving addresses. Best-effort: if a MAC has more than
      one lease appear/disappear in the same pass, pairing is by
      iteration order, not any stronger correlation.
    - `lease.expired`: an IP that was active in `prev` and isn't now,
      whose mac wasn't matched to a `lease.ip_changed` above.
    - `lease.hostname_changed`: an IP active in both snapshots whose
      hostname differs, and the new hostname isn't empty (a client that
      stops sending option 12 isn't "renamed" to nothing).

    Iteration is sorted by IP throughout, so results are deterministic
    for a given pair of inputs — needed for tests to assert exact order.
    """
    events: list[dict] = []
    prev_ips, cur_ips = set(prev), set(cur)
    new_ips = cur_ips - prev_ips
    gone_ips = prev_ips - cur_ips

    gone_by_mac: dict[str, list[str]] = {}
    for ip in sorted(gone_ips):
        gone_by_mac.setdefault(prev[ip]["mac"], []).append(ip)

    matched_gone_ips = set()
    for ip in sorted(new_ips):
        row = cur[ip]
        candidates = gone_by_mac.get(row["mac"])
        if candidates:
            old_ip = candidates.pop(0)
            matched_gone_ips.add(old_ip)
            events.append(
                {
                    "kind": "lease.ip_changed",
                    "mac": row["mac"],
                    "ip": ip,
                    "old_ip": old_ip,
                    "subnet_id": row["subnet_id"],
                    "hostname": row["hostname"],
                    "is_reserved": row["is_reserved"],
                }
            )
        else:
            events.append(
                {
                    "kind": "lease.new",
                    "mac": row["mac"],
                    "ip": ip,
                    "subnet_id": row["subnet_id"],
                    "hostname": row["hostname"],
                    "is_reserved": row["is_reserved"],
                }
            )

    for ip in sorted(gone_ips - matched_gone_ips):
        row = prev[ip]
        events.append(
            {
                "kind": "lease.expired",
                "mac": row["mac"],
                "ip": ip,
                "subnet_id": row["subnet_id"],
                "hostname": row["hostname"],
                "is_reserved": row["is_reserved"],
            }
        )

    for ip in sorted(cur_ips & prev_ips):
        new_hostname = cur[ip]["hostname"]
        if new_hostname and new_hostname != prev[ip]["hostname"]:
            events.append(
                {
                    "kind": "lease.hostname_changed",
                    "mac": cur[ip]["mac"],
                    "ip": ip,
                    "subnet_id": cur[ip]["subnet_id"],
                    "hostname": new_hostname,
                    "old_hostname": prev[ip]["hostname"],
                    "is_reserved": cur[ip]["is_reserved"],
                }
            )

    return events


UNKNOWN = object()  # `_summary_sent_date()` could not read the settings table at all


def _summary_sent_date():
    """The date the daily summary was last sent (`daily_summary_sent`), read when the alert loop starts. With no record (a fresh install, or the first
    start after the upgrade that added it) a summary time that has already passed today counts as sent today: the loop must not announce a summary at
    an arbitrary hour just because it started after the configured time.

    v5.68.0-beta.22 (Q157): returns `UNKNOWN` when the settings table has never been read (the Jen database was down at start). Reading through the
    empty cache returned `""` and `"07:00"`, so a process that started at 09:00 with the database down decided "07:00 has passed, today is sent" and
    skipped a configured 20:00 summary that day. The loop asks again each cycle until it knows, and sends nothing meanwhile."""
    from datetime import date

    from jen.models.user import settings_ever_loaded

    try:
        raw = __get_global_setting("daily_summary_sent", "") or ""
        if not settings_ever_loaded():
            return UNKNOWN
        if raw:
            return date.fromisoformat(raw)
        now = _utcnow()
        h, m = [int(x) for x in (__get_global_setting("daily_summary_time", "07:00") or "07:00").split(":")]
        return now.date() if (now.hour, now.minute) >= (h, m) else None
    except Exception as e:
        logger.warning(f"Could not read daily_summary_sent: {e}")
        return UNKNOWN


def _seed_known_macs(known_macs: set) -> bool:
    """Add every MAC in the devices table to `known_macs`. True when it worked; False (logged) when the Jen database could not be read."""
    try:
        with __jen_db_ctx() as jdb, jdb.cursor() as jcur:
            jcur.execute("SELECT mac FROM devices")
            seeded = [row["mac"].lower() for row in jcur.fetchall()]
    except Exception as e:
        logger.warning(f"Could not seed known_macs from devices (will retry): {e}")
        return False
    known_macs.update(seeded)
    logger.info(f"Seeded {len(known_macs)} known MACs from devices table")
    return True


_DEVICE_UPSERT = """
    INSERT INTO devices (mac, last_ip, last_hostname, last_subnet_id, last_seen, manufacturer, device_type, device_icon)
    VALUES (%s, %s, %s, %s, NOW(), %s, %s, %s)
    ON DUPLICATE KEY UPDATE
        last_ip=%s, last_hostname=%s, last_subnet_id=%s, last_seen=NOW(),
        manufacturer=IF(manufacturer_override IS NULL, %s, manufacturer),
        device_type=IF(manufacturer_override IS NULL, %s, device_type),
        device_icon=IF(manufacturer_override IS NULL, %s, device_icon)
"""
DEVICE_COMMIT_EVERY = 200
STALE_PASS_EVERY_S = 600


def update_device_inventory(leases) -> dict:
    """Upsert the device inventory from the current leases (v5.69.0-beta.3, Q172 item 2; extracted from `check_alerts` so it can be tested).

    It used to be ONE transaction for every lease, and `format_mac` joins every byte: a lease whose hardware address is longer than six bytes (a client id that fits
    `lease4.hwaddr`, VARBINARY(20)) made `devices.mac` VARCHAR(17) raise, the whole batch rolled back every thirty seconds, and every device's `last_seen` froze until
    the stale-reservation alerts stormed. A lease whose address is not six bytes is now SKIPPED, with one warning per sweep that counts them; each row is its own `try`,
    so a row that fails (a value too long for its column, a lock) costs only itself; and the batch commits every 200 rows so a late failure cannot undo the early ones.
    Returns {"updated", "skipped", "failed"}."""
    import pymysql

    result = {"updated": 0, "skipped": 0, "failed": 0}
    try:
        with __jen_db_ctx() as jdb:
            with jdb.cursor() as jcur:
                since_commit = 0
                for row in leases:
                    hw = row.get("hwaddr")
                    if not hw or len(hw) != 6:
                        result["skipped"] += 1
                        continue
                    mac = __format_mac(hw)
                    try:
                        manufacturer, device_type, device_icon = __classify_device(mac, row["hostname"] or "")
                        jcur.execute(
                            _DEVICE_UPSERT,
                            (
                                mac,
                                row["ip"],
                                row["hostname"],
                                row["subnet_id"],
                                manufacturer,
                                device_type,
                                device_icon,
                                row["ip"],
                                row["hostname"],
                                row["subnet_id"],
                                manufacturer,
                                device_type,
                                device_icon,
                            ),
                        )
                        result["updated"] += 1
                    except pymysql.err.OperationalError as e:
                        code = e.args[0] if e.args and isinstance(e.args[0], int) else 0
                        if code in (1213, 1205):
                            # a deadlock or lock wait: InnoDB rolled the OPEN transaction back, so the rows counted since the last commit are lost with this one
                            result["updated"] -= since_commit
                            result["failed"] += since_commit + 1
                            since_commit = 0
                            logger.error(
                                f"Device tracking: a lock rolled back the open batch ({code}); the next sweep updates those devices"
                            )
                            continue
                        result["failed"] += 1
                        logger.error(
                            f"Device tracking: the connection failed at {mac} ({code}): the rest of this sweep is skipped"
                        )
                        break
                    except Exception as e:
                        result["failed"] += 1
                        logger.error(f"Device tracking: {mac} was not updated: {type(e).__name__}")
                    since_commit += 1
                    if since_commit >= DEVICE_COMMIT_EVERY:
                        jdb.commit()
                        since_commit = 0
            jdb.commit()
    except Exception as e:
        logger.error(f"Device tracking error: {e}")
    if result["skipped"]:
        logger.warning(
            f"Device tracking: {result['skipped']} lease(s) skipped this sweep - the hardware address is not six bytes, so it is not a MAC"
        )
    return result


def check_kea_status_alert(srv, srv_up) -> str:
    """`kea_down` / `kea_up` for one server, through the same persisted state every threshold alert has (v5.69.0-beta.3, Q172). It was `last_kea_status`, a dict in this
    process: a restart forgot that Kea was down and said so again, and `send_alert`'s answer was never looked at - a `kea_down` nobody took was never retried, and its
    `kea_up` was sent for a warning nobody had received."""
    name = srv["name"]
    return notify_condition(
        "kea_down",
        srv["id"],
        not srv_up,
        kwargs={"server_name": name},
        ok_type="kea_up",
        ok_kwargs={"server_name": name},
    )


# ── (Q278) IPv6: kea-dhcp6 down and up, the use of an IPv6 pool, a new IPv6 lease ────────────────────────────────────────────────────────────────
#
# No new alert type (the maintainer, D1): the types above fire for both families and the message says which. A condition of IPv6 keeps its
# state in the same table under a key of its own (`<server id>:dhcp6` for kea_down, `v6:<subnet id>:na` / `:pd` for the pools), so it can
# never be confused with an IPv4 one. All of it runs only while IPv6 is on, and a read that was refused changes nothing (never a zero).
#
# The text of these alerts is `body`, the family named: it stands in for the type's DEFAULT template only (`send_alert`). An alert about an
# IPv6 subnet reaches a channel limited to some subnets only through the IPv4 subnet the IPv6 one is paired with (`access.paired_v4_id`);
# an unpaired IPv6 subnet reaches the channels that have no limit and no other (`scoped=True` with no subnet id, as an alert about one client).

#: (Q278) the kinds of pool of an IPv6 subnet: the key's suffix, what it is called in a message, and what it holds
_POOLS6 = (("na", "IPv6 address pool", "addresses"), ("pd", "IPv6 prefix pool", "prefixes"))

_INACTIVE_STATE = {"a": False, "n": False, "t": None, "c": 0, "d": None, "r": False}


def _ipv6_on() -> bool:
    from jen.services import kea6

    return kea6.is_ipv6_enabled()


def _channel_scope6(subnet6_id) -> dict:
    """What `send_alert` is given so a channel's subnet scope is applied to an alert about an IPv6 subnet: the paired IPv4 subnet id (None when
    unpaired) and `scoped=True`, so that no id means "only a channel with no scope" and never "every channel"."""
    from jen.services import access

    return {"subnet_id": access.paired_v4_id(subnet6_id), "scoped": True}


def _forget_state(alert_type, key) -> None:
    """Delete the stored state of a condition whose subject is gone, sending nothing. A state that is not active, not owing a recovery and not
    retrying is left alone: there is nothing to forget, and a pass that finds nothing writes nothing."""
    if _load_state(alert_type, key) == _INACTIVE_STATE:
        return
    k = _alert_state_key(alert_type, key)
    try:
        with __jen_db_ctx() as jdb, jdb.cursor() as jcur:
            jcur.execute("DELETE FROM settings WHERE setting_key=%s", (k,))
    except Exception as e:
        logger.error(f"alert state: could not forget {alert_type}:{key}: {e}")
        return
    _unsaved_states.pop(k, None)
    from jen.models.user import _invalidate_settings_cache

    _invalidate_settings_cache()


def check_kea6_status_alert(srv, probe) -> str:
    """(Q278) `kea_down` / `kea_up` for the kea-dhcp6 of ONE server, through the same persisted state kea-dhcp4's has, under the key `<server id>:dhcp6`.
    `probe` is `kea6.probe_kea6_health(srv)`. A server Jen has no kea-dhcp6 address for (`configured` False) is never down: a state recorded for it
    (its address was removed) is forgotten and nothing is sent. Returns what `notify_condition` did, or "not-configured"."""
    key = f"{srv['id']}:dhcp6"
    if not probe.get("configured"):
        _forget_state("kea_down", key)
        return "not-configured"
    name = srv["name"]
    who = f"kea-dhcp6 on {name}"
    if not probe.get("up") and not alert_state("kea_down", key):
        # (Q279, CN-R10) Kea's own text can carry the control socket's address: what a channel receives names the server only (as kea-dhcp4's does),
        # and Jen's log keeps the reason, once per outage (the Health row shows it to an administrator)
        logger.warning(
            f"kea-dhcp6 on {name} is not answering: {safe_text(str(probe.get('text') or 'no answer')[:200])}"
        )
    return notify_condition(
        "kea_down",
        key,
        not probe.get("up"),
        kwargs={"server_name": who, "body": f"kea-dhcp6 on {safe_text(name)} is not answering."},
        ok_type="kea_up",
        ok_kwargs={"server_name": who, "body": f"kea-dhcp6 on {safe_text(name)} is answering again."},
    )


def check_kea6_servers_in_the_loop() -> None:
    """(Q278) One probe of every server's kea-dhcp6 and its alert, while IPv6 is on; nothing is asked and nothing is written while it is off. A fault
    here never stops the kea-dhcp4 checks beside it."""
    if not _ipv6_on():
        from jen.services import kea_ha as _ha

        # (Q286, KK) nothing is asked while IPv6 is off: what was remembered of kea-dhcp6 is gone
        _ha.forget_looks(service="dhcp6")
        return
    from jen.services import kea6

    for srv in extensions.KEA_SERVERS or []:
        try:
            probe = kea6.probe_kea6_health(srv)
            check_kea6_status_alert(srv, probe)
        except Exception as e:
            logger.error(f"kea-dhcp6 check error ({srv.get('name')}): {e}")
            continue
        check_ha6_in_the_loop(srv, probe)


def check_ha6_in_the_loop(srv, probe) -> str:
    """(Q282) kea-dhcp6's own HA state of ONE server, as `check_alerts` does kea-dhcp4's, from the probe this pass just made (`probe`, so no probe is added):
    the question is sent only where kea-dhcp6 has an address and answered, and there is more than one server. One heartbeat at kea-dhcp4's own timeout. An
    answer with no state (a kea-dhcp6 that runs no HA hook, an answer of another shape) is no state: nothing is checked and the stored record is not touched.
    A fault here is logged and ends this check for this server only. Returns what the check did, "asked-not" when nothing was sent, or "failed".

    (Q282, H11) THIS IS THE ONE SENDER of kea-dhcp6's `ha-heartbeat`, and the only writer of what the status list shows of it: the answer is remembered in
    `kea._LAST_HA6` (`remember_ha6`; a server not asked is forgotten, `forget_ha6`), which `kea.get_all_server_status` reads for the Servers page, the
    dashboard, `/metrics`, Health and the REST list, none of which sends kea-dhcp6 anything."""
    from jen.services import kea as _kea
    from jen.services import kea_ha as _ha

    if len(extensions.KEA_SERVERS or []) < 2 or not probe.get("configured") or not probe.get("up"):
        _kea.forget_ha6(srv)
        _ha.forget_look(srv, "dhcp6")
        return "asked-not"
    try:
        reply = __kea_command("ha-heartbeat", service="dhcp6", server=srv)
        state = heartbeat_state(srv, reply, " (kea-dhcp6)")
        args = _kea.ha_arguments(reply)
        told = state
        if args is not None and state:
            # (Q283, F2) one `status-get` beside the heartbeat, only for a steady state: is the partner answering? (a heartbeat's `partner-state` is not carried by kea-dhcp6)
            # (Q284, FI, FZ) `kea_ha.look` sends it and decides what this look says: None for a `status-get` nobody answered (what was remembered stays,
            # nothing is announced) and for a partner read unavailable for less than `kea_ha.INTERIM_SECONDS`
            told = _ha.look(srv, state, "dhcp6")
        elif args is None:
            # (Q285, IJ) Kea's own "no such command" is a daemon with no HA hook: nothing to remember. Any other answer with no state is a look that learned nothing
            if _no_ha_hook(reply):
                _ha.forget_look(srv, "dhcp6")
            else:
                _ha.miss_look(srv, "dhcp6")
        if args is not None:
            _kea.remember_ha6(
                srv,
                state=_kea.ha_text(args, "state", "unknown"),
                partner=_kea.ha_text(args, "partner-state", ""),
                member=True,
                partner_unreachable=_ha.reading(srv, "dhcp6")["unreachable"],
            )
        else:
            # Kea's own "no such command" (result 2, no `transport`): the HA hook is not loaded in kea-dhcp6; any other answer is no answer
            no_hook = _no_ha_hook(reply)
            _kea.remember_ha6(srv, state=None, partner=None, member=False if no_hook else None)
        if not state:
            return "no-state"
        if told is None:
            return "waited"
        return ha_state_alert_in_the_loop(srv, told, "dhcp6")
    except Exception as e:
        _kea.forget_ha6(srv)
        _ha.forget_look(srv, "dhcp6")
        logger.error(f"kea-dhcp6 HA check error ({srv.get('name')}): {type(e).__name__}")
        return "failed"


def _no_ha_hook(reply) -> bool:
    """Is `reply` Kea's own "no such command" (result 2, and no `transport`: it is not Jen's word for an answer it did not get): the daemon runs no HA hook."""
    return isinstance(reply, dict) and not reply.get("transport") and reply.get("result") == 2


def check_ha4_in_the_loop(srv, srv_up) -> str:
    """(Q284) kea-dhcp4's HA state of ONE server, as `check_alerts` asks it on every pass (it was written inline there): one heartbeat of a server that
    answered `version-get`, where there is more than one server, and `kea_ha.look` for what this look says. An answer with no state is no state: nothing is
    checked and the stored record is not touched. Returns what the check did, "asked-not" when nothing was sent, "no-state", or "waited" when this look
    announces nothing (a `status-get` nobody answered: FI; a partner read unavailable for less than `kea_ha.INTERIM_SECONDS`: FZ, IJ)."""
    from jen.services import kea_ha as _ha

    if not srv_up or len(extensions.KEA_SERVERS or []) < 2:
        _ha.forget_look(srv)
        return "asked-not"
    # (Q240, AY8) an answer with no `state` used to be the state "": announced as a change to nothing, stored, and announced back
    reply = __kea_command("ha-heartbeat", server=srv)
    ha_state = heartbeat_state(srv, reply)
    if not ha_state:
        if _no_ha_hook(reply):
            _ha.forget_look(srv)  # (Q286, KK) the HA hook is gone: nothing to remember, as kea-dhcp6 forgets it
        else:
            # (Q285, IJ) a heartbeat that named no state is a look that learned nothing: what was remembered is kept for three such looks
            _ha.miss_look(srv)
        return "no-state"
    try:
        # (Q283, F2) a steady state beside a partner that does not answer is announced as `<state> (partner unavailable)`: one `status-get`, asked only for a steady state
        told = _ha.look(srv, ha_state)
    except Exception as e:
        _ha.forget_look(srv)
        logger.error(f"HA check error ({srv.get('name')}): {type(e).__name__}")
        return "failed"
    if told is None:
        return "waited"
    return ha_state_alert_in_the_loop(srv, told)


def _pool6_key(key):
    """`(subnet id, kind)` of a state key `v6:<subnet id>:na|pd`, or None for any other key (an IPv4 subnet id is one)."""
    parts = str(key).split(":")
    if len(parts) != 3 or parts[0] != "v6" or parts[2] not in ("na", "pd") or not __text.is_whole(parts[1]):
        return None
    return int(parts[1]), parts[2]


def _judge_pool6(sid, kind, info, used, capacity, rules) -> None:
    """The threshold and the exhaustion conditions of ONE pool kind of an IPv6 subnet, the IPv4 conditions' own types, settings and hysteresis."""
    label, unit = next((lab, un) for k, lab, un in _POOLS6 if k == kind)
    threshold, exhaustion, recover_at = rules
    key = f"v6:{sid}:{kind}"
    pct = round(used / capacity * 100)
    free = capacity - used
    name, cidr = info["name"], info["cidr"]
    where = f"Subnet <b>{safe_text(name)}</b> ({safe_text(cidr)})"
    common = {
        "subnet": f"{name} ({label})",
        "cidr": cidr,
        "pct": pct,
        "used": used,
        "total": capacity,
        "free": free,
        **_channel_scope6(sid),
    }
    notify_condition(
        "utilization_high",
        key,
        pct >= threshold,
        kwargs={**common, "body": f"{where}\n{label} usage: <b>{pct}%</b> ({used}/{capacity} {unit})"},
        ok_type="utilization_ok",
        ok_kwargs={**common, "body": f"{where}\n{label} usage back to <b>{pct}%</b> ({used}/{capacity} {unit})"},
    )
    notify_condition(
        "pool_exhaustion",
        key,
        _is_exhausted(key, free, exhaustion, recover_at),
        kwargs={**common, "body": f"{where}\n{label}: only <b>{free}</b> {unit} remaining!"},
        ok_type="pool_exhaustion_ok",
        ok_kwargs={**common, "body": f"{where}\n{label}: <b>{free}</b> {unit} free again."},
    )


def _end_states_of_departed_pools6(present) -> None:
    """The IPv6 twin of `_end_states_of_departed_subnets`: a pool condition still recorded for a subnet Jen lists whose pool of that kind is no longer in
    kea-dhcp6's configuration, or is no longer finite, is ended through `notify_condition(..., False)`: the `_ok` goes only if the warning was delivered
    and a recovery nobody took is retried. A subnet that is not in Jen's map at all is the orphan cleanup's."""
    for alert_type, ok_type in (("utilization_high", "utilization_ok"), ("pool_exhaustion", "pool_exhaustion_ok")):
        for key in _state_keys(alert_type):
            parsed = _pool6_key(key)
            if parsed is None or key in present:
                continue
            sid, kind = parsed
            info = extensions.SUBNET6_MAP.get(sid)
            if info is None:
                continue
            state = _load_state(alert_type, key)
            if not (state["a"] or state["r"]):
                continue
            label = next(lab for k, lab, _un in _POOLS6 if k == kind)
            gone = {
                "subnet": f"{info['name']} ({label}, no longer measured)",
                "cidr": info["cidr"],
                "pct": "n/a",
                "used": "-",
                "total": "-",
                "free": "n/a",
                "body": f"Subnet <b>{safe_text(info['name'])}</b> ({safe_text(info['cidr'])})\n"
                f"{label}: no longer measured, it is not in kea-dhcp6's configuration or is no longer a finite size.",
                **_channel_scope6(sid),
            }
            notify_condition(alert_type, key, False, kwargs=gone, ok_type=ok_type, ok_kwargs=gone)


def check_pool_alerts6(leases, subnets) -> None:
    """(Q278) `utilization_high` / `pool_exhaustion` (and their recoveries) for the finite pools of every IPv6 subnet, addresses and prefixes apart.
    `leases` are the door's current IPv6 lease rows, `subnets` is `kea_store.pool6_subnets()`: the pools of kea-dhcp6's own configuration. The use is
    the leases INSIDE a pool (`pools6.use6`), so it never passes 100 %. A subnet with no finite pool of a kind has no condition of that kind."""
    from jen.services import pools6

    rules = _pool_thresholds()
    by_subnet: dict = {}
    for lease in leases:
        by_subnet.setdefault(lease["subnet_id"], []).append(lease)
    present = set()
    for sid, subnet in subnets.items():
        info = extensions.SUBNET6_MAP.get(sid)
        if info is None:
            continue
        capacity = pools6.capacity6(subnet)
        na_used, pd_used = pools6.use6(by_subnet.get(sid, ()), subnet)
        for kind, size, used in (("na", capacity.na, na_used), ("pd", capacity.pd, pd_used)):
            if size is None:
                continue
            present.add(f"v6:{sid}:{kind}")
            _judge_pool6(sid, kind, info, used, size, rules)
    _end_states_of_departed_pools6(present)
    for orphan_type in ("utilization_high", "pool_exhaustion"):
        _clear_orphan_states(orphan_type, _pool_state_live_keys())


def new_lease6_state() -> dict:
    """(Q278) What the alert loop remembers of IPv6 between passes, in memory only (as IPv4's `last_seen_leases` and `known_macs`): the DUIDs seen since
    Jen started, whether a first pass has been made, and the last sentence each refused read was logged with."""
    return {"duids": set(), "seeded": False, "warned": {}}


def check_new_lease6(leases, seen) -> list:
    """(Q278) `new_lease` for IPv6: a current lease whose DUID this process has not seen. The first pass that could read the leases only learns the DUIDs;
    after it each DUID that appears is announced once, with its first lease (by address) and the IPv6 subnet's name. A lease with no DUID cannot be told
    from another and is not announced. Returns the DUIDs announced."""
    current: dict = {}
    for lease in leases:
        duid = (lease.get("duid_hex") or "").upper()
        if duid and duid not in current:
            current[duid] = lease
    announce = [duid for duid in sorted(current) if duid not in seen["duids"]] if seen["seeded"] else []
    seen["duids"].update(current)
    seen["seeded"] = True
    for duid in announce:
        lease = current[duid]
        try:
            sid = lease.get("subnet_id")
            subnet = extensions.SUBNET6_MAP.get(sid, {}).get("name", f"Subnet {sid}")
            address = lease["address"] + (f"/{lease['prefix_len']}" if lease.get("lease_type") == 2 else "")
            what = "prefix" if lease.get("lease_type") == 2 else "address"
            hostname = safe_text(lease["hostname"]) if lease.get("hostname") else "(none)"
            send_alert(
                "new_lease",
                ip=address,
                mac=duid,
                hostname=hostname,
                subnet=subnet,
                body=f"IPv6 {what}: {address}\nDUID: {duid}\nHostname: {hostname}\nSubnet: {safe_text(subnet)}",
                **_channel_scope6(sid),
            )
        except Exception as e:
            logger.error(f"new IPv6 lease alert error: {e}")
    return announce


def _refused(seen, what, e) -> None:
    """One log line for a read the store refused, and not another while it keeps saying the same: a pass is half a minute."""
    if seen["warned"].get(what) != e.sentence:
        seen["warned"][what] = e.sentence
        logger.warning(
            f"IPv6 alerts: {what} could not be read, so nothing is judged from them this cycle: {e.sentence}"
        )


def check_ipv6_conditions(seen) -> None:
    """(Q278) The IPv6 conditions of one pass of the heavy block, from ONE read of the current IPv6 leases: which DUID is which device (`device_duids`), a new lease, and the use of every finite pool. A read
    the store refuses (kea-dhcp6 not answering, a configuration it could not show) learns nothing, sends nothing and changes no state. The pool use is
    computed here from `kea_store.pool6_subnets()` and `pools6.use6` and not by `kea_store.pool6_use`, which would read the leases a second time."""
    try:
        leases = __store.lease6_page(__store.Lease6Query(), scope=__store.Scope.ALL).rows
    except __store.SAID_WHY as e:
        _refused(seen, "the leases", e)
        return
    seen["warned"].pop("the leases", None)
    # the DUIDs of the leases that carry a hardware address Kea captured, from this same read; the pass has already written its devices
    # (`update_device_inventory` runs before this), and a pair is kept only for a device. It never raises.
    __device_duids.learn_from_leases(leases)
    check_new_lease6(leases, seen)
    try:
        subnets = __store.pool6_subnets()
    except __store.SAID_WHY as e:
        _refused(seen, "the pools", e)
        return
    seen["warned"].pop("the pools", None)
    check_pool_alerts6(leases, subnets)


_HA_KNOWN = "alert_state:event:ha_states"


def _ha_known() -> dict:
    """{server id: [told, seen]}: the HA state last ANNOUNCED for each server and the one last observed. Stored, so a restart forgets neither."""
    import json

    if _HA_KNOWN in _unsaved_states:
        return dict(_unsaved_states[_HA_KNOWN])
    # (Q238, AW2) `strict`: read from the table, and RAISE when it cannot be read. The cached read answers its default while the Jen database is away -
    # a Jen that starts with its database down - and "{}" was then "no server has been seen": the failover was recorded as the first state and never told
    raw = __get_global_setting(_HA_KNOWN, "", strict=True) or "{}"
    try:
        known = json.loads(raw)
    except (TypeError, ValueError):
        known = None
    if not isinstance(known, dict):
        logger.warning(
            "the HA state record is damaged and is started again: a failover since the last good record is not announced"
        )
        return {}
    rows = {k: v for k, v in known.items() if isinstance(v, list) and len(v) == 2}
    if len(rows) != len(known):
        # (Q240, AY7) it was dropped without a word, and that server then read as never seen
        logger.warning(
            f"the HA state record has {len(known) - len(rows)} row(s) that cannot be read: those servers are started again"
        )
    return rows


def _ha6_live_keys() -> set:
    """(Q282) The HA record's keys for kea-dhcp6 that may exist: `<server id>:dhcp6` of every server that has a kea-dhcp6 address, and only while IPv6 is on.
    Nothing is asked of any daemon: the address is the one Jen is configured to dial (`kea.configured_url`)."""
    if not _ipv6_on():
        return set()
    from jen.services import kea

    return {f"{s['id']}:dhcp6" for s in extensions.KEA_SERVERS or [] if kea.configured_url(s, "dhcp6")}


def clear_orphan_ha_states() -> int:
    """(Q282) `_clear_orphan_states` for `ha_failover`, as `check_alerts` calls it. A server's kea-dhcp6 HA state is its id and `:dhcp6`, kept while IPv6 is on and
    the server has a kea-dhcp6 address: both keys of a server that exists survive every pass, and a server's removal, IPv6 turned off or an address taken away
    ends the row. Returns the number of rows removed."""
    return _clear_orphan_states(
        "ha_failover", [srv["id"] for srv in extensions.KEA_SERVERS or []] + sorted(_ha6_live_keys())
    )


def ha6_members_recorded() -> list:
    """(Q286, KK) The ids of the configured servers whose kea-dhcp6 has an HA state on record (IPv6 on, a kea-dhcp6 address). It reads Jen's own record and
    asks no daemon; a record that cannot be read is none."""
    keys = _ha6_live_keys()
    if not keys:
        return []
    try:
        known = _ha_known()
    except Exception:
        return []
    return [s["id"] for s in extensions.KEA_SERVERS or [] if f"{s['id']}:dhcp6" in keys and f"{s['id']}:dhcp6" in known]


def ha6_members_seen() -> bool:
    """(Q282) Has the alert loop recorded an HA state for the kea-dhcp6 of a server that is configured now (IPv6 on, a kea-dhcp6 address)? The Servers page and the
    maintenance page say "kea-dhcp6's HA state is shown here" only then. It reads Jen's own record and asks no daemon; a record that cannot be read is "no"."""
    return bool(ha6_members_recorded())


def check_ha_state_alert(srv, new_state, service="dhcp4") -> str:
    """`ha_failover` for one server, through the delivery contract every other alert of this loop has (Q237, AP14). It was `last_ha_states`, a dict local to
    `check_alerts`, and a `send_alert` whose answer nobody read: a failover whose channels all failed was recorded as announced and never tried again, and the first
    observation after a restart was silent by construction, so a failover across a restart of Jen was never announced at all.

    The condition is "the state differs from the one last ANNOUNCED" (`told`, stored). While it holds, `notify_condition` sends, retries with its backoff and
    survives a restart; the alert says `told -> the state now`, so two changes nobody was told about are announced as one, from the last state the operator knows.
    When it is delivered the new state becomes `told`. A state that went back to `told` before anybody was told ends the condition with nothing sent - the same
    rule as a `kea_down` nobody received and its `kea_up`. The `ha.state_changed` event is written once per OBSERVED change (`seen`, stored), delivered or not.
    The first state ever seen for a server is recorded and announces nothing. Returns what `notify_condition` did, "first", or "unreadable" (Q238, AW2): the
    record could not be READ, so this pass decides nothing and writes nothing, and the next one asks again.

    (Q282) `service` `dhcp6` is the same contract for a server's kea-dhcp6: its state is kept under the key `<server id>:dhcp6` in the record and in the
    condition's own row, the message names the daemon (`<name> (kea-dhcp6)`), and each daemon's state is its own - one changing never announces,
    records or clears the other's. With the default `dhcp4` every line below is what it was."""
    import json

    try:
        known = _ha_known()
    except (TypeError, AttributeError, NameError):
        raise  # (Q239, AX1) a mistake in this code is not a record that cannot be read: it is raised, and the loop logs it as an error on every pass
    except Exception as e:
        logger.warning(
            f"the HA state record could not be read ({type(e).__name__}): nothing is decided about {srv['name']} on this pass"
        )
        return "unreadable"
    six = service == "dhcp6"
    condition = f"{srv['id']}:dhcp6" if six else srv["id"]
    shown = f"{srv['name']} (kea-dhcp6)" if six else srv["name"]
    key = str(condition)
    told, seen = known.get(key) or (None, None)
    if told is None:
        did, told = "first", new_state
    else:
        if new_state != seen:
            __emit_event("ha.state_changed", server=shown, detail=f"{seen} -> {new_state}")
        details = {"server_name": shown, "old_state": told, "new_state": new_state}
        did = notify_condition("ha_failover", condition, new_state != told, kwargs=details)
        if did == "sent":
            told = new_state
            notify_condition(
                "ha_failover", condition, False, kwargs=details
            )  # delivered: the condition is over, and nothing is owed for it
    # a server that left the configuration leaves the record - but never on the strength of an EMPTY list (Q238, AW2: it dropped every server's `told`)
    live = {str(s["id"]) for s in extensions.KEA_SERVERS or []}
    if live and (six or any(str(k).endswith(":dhcp6") for k in known)):
        # (Q282) a server's kea-dhcp6 row stays while IPv6 is on and the server has a kea-dhcp6 address, and goes when either stops being true; a record
        # with no such row never asks (IPv6 off is as it was)
        live |= _ha6_live_keys()
    kept = {k: v for k, v in known.items() if k in live} if live else dict(known)
    kept[key] = [told, new_state]
    if kept != known or _HA_KNOWN in _unsaved_states:
        if __set_global_setting(_HA_KNOWN, json.dumps(kept, separators=(",", ":"))):
            _unsaved_states.pop(_HA_KNOWN, None)
        else:
            _unsaved_states[_HA_KNOWN] = dict(kept)
            logger.warning("the HA state record could not be stored: a restart may repeat a failover notification")
    return did


def ha_state_alert_in_the_loop(srv, new_state, service="dhcp4") -> str:
    """`check_ha_state_alert` as `check_alerts` calls it (Q240, AY1). Q239 re-raises a programming error out of `check_ha_state_alert` so that it is never read
    as "the record cannot be read" - and `check_alerts` has ONE `try` around its whole cycle, so that raise skipped everything after it: the servers still
    to be checked, the lease passes, the certificate conditions, the stale pass, on every cycle. Whatever the HA check raises is logged here as an error, by
    name, and ends the HA check for this server on this pass. Returns what the check did, or "failed".

    (Q282) `service` is the daemon whose state it is; kea-dhcp4's call is exactly what it was, and the one for kea-dhcp6 names the daemon in its log line."""
    try:
        if service == "dhcp4":
            return check_ha_state_alert(srv, new_state)
        return check_ha_state_alert(srv, new_state, service=service)
    except Exception as e:
        who = srv.get("name") if service == "dhcp4" else f"{srv.get('name')} (kea-dhcp6)"
        logger.error(
            f"HA state alert for {who}: {type(e).__name__}: the check failed and is tried again on the next pass"
        )
        return "failed"


def heartbeat_state(srv, answer, daemon="") -> str:
    """The HA state an `ha-heartbeat` answer names, or "" (Q242, AZ12, AZ14). `check_alerts` read the answer with `.get` twice, outside the wrapper above: an
    answer that was not an object, or `arguments` that were a list or a string, raised into the ONE `try` around the whole cycle and ended it on every pass
    (the servers still to be checked, the lease passes, the certificate conditions). And a `state` that was a number, a list or an object was announced and
    stored as a state. An answer of another shape is said once per pass, by the name of the type and never by its content, and is no state: the HA check does
    not run for it and the stored record is not touched. A result other than 0 is Kea's ordinary answer where HA is not configured and is not logged.
    (Q282) `daemon` is " (kea-dhcp6)" for the answer of kea-dhcp6: the line that says an answer is of another shape then names it."""
    if isinstance(answer, dict) and answer.get("result") != 0:
        return ""
    arguments = answer.get("arguments") if isinstance(answer, dict) else None
    state = arguments.get("state") if isinstance(arguments, dict) else None
    if isinstance(state, str):
        return state
    if not isinstance(answer, dict):
        odd = f"the answer is a {type(answer).__name__}"
    elif arguments is not None and not isinstance(arguments, dict):
        odd = f"its arguments are a {type(arguments).__name__}"
    elif state is not None:
        odd = f"its state is a {type(state).__name__}"
    else:
        return ""  # no arguments, or no state among them: the answer of a daemon that names none (Q240, AY8)
    logger.warning(
        f"ha-heartbeat from {srv.get('name')}{daemon}: {odd}, not what Kea sends: no HA state was read from it"
    )
    return ""


def check_stale_reservation_alerts(cur) -> None:
    """`stale_reservation` for every device not seen for `stale_device_days` that has a reservation, once - recorded as told only when a channel TOOK it. The set of
    macs already told was `alerted_stale_macs`, local to `check_alerts`: a restart told every one of them again, and an alert nobody received was recorded as sent.
    `cur` is an open Kea-database cursor (the reservation lookup)."""
    try:
        __store.require_config_rows()  # (Q269, BR11) before the door's statements are chosen: the table alone is not "every reservation"
    except __store.StoreUnavailable as e:
        logger.warning(f"stale reservation pass skipped, no alert state changed and nothing sent: {e.sentence}")
        return
    cur = __store.statements_over(cur)  # (Q263) the door's connection in the loop; a plain cursor where one is handed
    stale_days = __get_stale_device_days()
    with __jen_db_ctx() as jdb, jdb.cursor() as jcur:
        jcur.execute(
            "SELECT mac, last_seen, DATEDIFF(NOW(), last_seen) as days FROM devices WHERE last_seen < DATE_SUB(NOW(), INTERVAL %s DAY)",
            (stale_days,),
        )
        stale_rows = jcur.fetchall()
    live = set()
    try:
        # (Q269, BR11) every reservation is looked up BEFORE any state is changed or anything is sent: one that could not be read (Kea silent for its
        # file part-way) ends the pass with the stored states as they were, and the next pass starts from them
        found = []
        for row in stale_rows:
            # the reservation is by hardware address (identifier type 0): the same bytes as another identifier type would be another client.
            # (Q251) and it is an IPv4 one: a row with no IPv4 subnet id is an IPv6 reservation, which this alert (an address, a subnet) is not about
            cur.alerts_check_stale_reservation_alerts_1(row=row)
            res = cur.fetchone()
            if res:
                found.append((row, res))
    except __store.StoreUnavailable as e:
        logger.warning(f"stale reservation pass stopped, no alert state changed and nothing sent: {e.sentence}")
        return
    for row, res in found:
        live.add(row["mac"])
        notify_condition(
            "stale_reservation",
            row["mac"],
            True,
            kwargs={
                "ip": res["ip"] or "",
                "mac": row["mac"],
                "hostname": safe_text(res["hostname"]) if res["hostname"] else "",
                "days": row["days"],
                "subnet_id": res["dhcp4_subnet_id"],
            },
        )
    # a device that was seen again, lost its reservation or was removed is no longer stale: its record goes, and it may be told about again later
    _clear_orphan_states("stale_reservation", live)


_DRIFT_KNOWN = "alert_state:event:drift_issues"


def check_drift_alerts(issues=None) -> None:
    """`config_drift_detected` once when an issue appears and `config_drift_resolved` once when it ends, through the persisted state (v5.69.0-beta.3, Q172) - the
    issues last seen were `last_drift_issues`, local to `check_alerts`, so a restart re-announced every standing issue, and neither send was checked. The message of
    each issue is kept beside its state (the issue is gone when its resolution is told) until that resolution is delivered or never needed."""
    import json

    from jen.services.config_drift import check_config_drift, issue_key

    current = {issue_key(i): i for i in (check_config_drift() if issues is None else issues)}
    if _DRIFT_KNOWN in _unsaved_states:
        # (Q230, AP15) the record a write could not store: read back from this process, as `_load_state` does for a condition's state. Without it every pass saw the issue as new
        # and emitted `drift.detected` again, and `drift.resolved` was never emitted for an issue whose record never landed
        known = dict(_unsaved_states[_DRIFT_KNOWN])
    else:
        try:
            known = json.loads(__get_global_setting(_DRIFT_KNOWN, "") or "{}")
            if not isinstance(known, dict):
                known = {}
        except (TypeError, ValueError):
            known = {}
    kept = {}
    for key, issue in current.items():
        if key not in known or known[key].get("gone"):
            __emit_event("drift.detected", subnet_id=issue["subnet_id"], detail=issue["message"])
        details = {"message": issue["message"], "subnet_id": issue["subnet_id"]}
        notify_condition(
            "config_drift_detected", key, True, kwargs=details, ok_type="config_drift_resolved", ok_kwargs=details
        )
        kept[key] = {"message": issue["message"], "subnet_id": issue["subnet_id"]}
    for key, old in known.items():
        if key in current:
            continue
        if not old.get("gone"):
            __emit_event("drift.resolved", subnet_id=old.get("subnet_id"), detail=old.get("message", ""))
        details = {"message": old.get("message", ""), "subnet_id": old.get("subnet_id")}
        notify_condition(
            "config_drift_detected", key, False, kwargs=details, ok_type="config_drift_resolved", ok_kwargs=details
        )
        state = _load_state("config_drift_detected", key)
        if state["a"] or state["r"]:  # a resolution still owed: keep the message until it lands
            kept[key] = {**old, "gone": True}
    if kept != known or _DRIFT_KNOWN in _unsaved_states:
        if __set_global_setting(_DRIFT_KNOWN, json.dumps(kept, separators=(",", ":"))):
            _unsaved_states.pop(_DRIFT_KNOWN, None)
        else:
            _unsaved_states[_DRIFT_KNOWN] = dict(kept)
            logger.warning("the drift record could not be stored: a restart may repeat a drift notification")


def check_alerts():
    import time
    from datetime import timedelta

    last_kea_status = {}
    last_seen_leases = {}  # ip -> {mac, hostname, subnet_id, is_reserved} — see diff_leases()
    known_macs = set()
    first_run = True
    last_summary_date = (
        _summary_sent_date()
    )  # v5.68.0-beta.21 (Q156): persisted, so a restart after the summary does not send it twice
    last_summary_try = None
    summary_attempts = 0
    summary_wait = timedelta(minutes=15)  # how long after an attempt the next may be made
    last_condition_pass = (
        None  # v5.68.0-beta.20 (Q155): the certificate and forecast conditions run every CONDITION_INTERVAL_MINUTES
    )
    last_snapshot_time = 0
    last_stale_pass = None  # time.time() of the last stale-reservation pass
    ipv6_seen = new_lease6_state()  # (Q278) the DUIDs this process has seen, in memory only, as `last_seen_leases` is

    # Seed known_macs from devices table so restarts don't flood with "new device" alerts for every known device. v5.68.0-beta.21 (Q156): the seed
    # is retried at the top of each cycle until it succeeds - it ran once before the loop, so a Jen database that was down at start left it empty for the
    # life of the process and every known device that was offline at start fired `new_device` when it came back - and `new_device` is not sent until it has.
    macs_seeded = False

    while True:
        try:
            if not macs_seeded:
                macs_seeded = _seed_known_macs(known_macs)
            # ── Kea up/down + HA — checked every ~5s (6 times within
            # this outer iteration's ~30s cycle), decoupled from the
            # heavier work below. v5.1.17 — everything in this loop
            # used to share one single 30-second heartbeat. A Kea/
            # server reboot that's actually down for less than ~30
            # seconds (plausible for a fast VM or lightweight OS) could
            # fall entirely between two polls and never register as
            # down at all — not a logic bug in the up/down detection
            # itself (traced it exhaustively; it's correct), just an
            # architectural blind spot from coupling a cheap, fast-
            # changing check to the same cadence as much heavier,
            # far-less time-sensitive work (utilization scans,
            # snapshots, the daily summary). Checking 6x as often
            # shrinks that blind spot to ~5 seconds without changing
            # anything about how often the heavier work below runs.
            for _ in range(6):
                for srv in extensions.KEA_SERVERS:
                    srv_id = srv["id"]
                    srv_up = __kea_is_up(server=srv)
                    check_kea_status_alert(srv, srv_up)
                    last_kea_status[srv_id] = srv_up

                    # ── HA state monitoring ──
                    check_ha4_in_the_loop(srv, srv_up)
                # (Q278) kea-dhcp6 of every server, at the same cadence and only while IPv6 is on
                check_kea6_servers_in_the_loop()
                time.sleep(5)
            # (Q278) a server's kea-dhcp6 state is its id and `:dhcp6`: both go when the server does, neither while it is listed
            _clear_orphan_states(
                "kea_down", [key for srv in extensions.KEA_SERVERS or [] for key in (srv["id"], f"{srv['id']}:dhcp6")]
            )
            clear_orphan_ha_states()
            from jen.services import kea_ha as _ha

            _ha.forget_looks(keep={srv["id"] for srv in extensions.KEA_SERVERS or []})

            kea_up = any(last_kea_status.values()) if last_kea_status else True

            if kea_up:
                with __kea_db_ctx() as db, db.cursor() as cur:
                    reserved_lease_mode = __get_global_setting("reserved_lease_mode", "always")
                    # ── Lease tracking ──
                    # v5.1.13 — this used to anti-join out any lease
                    # matching a reservation (WHERE h.host_id IS NULL),
                    # to avoid re-firing "new lease" on every renewal of
                    # every statically-reserved device. But that meant
                    # a reserved device's IP going active — moving
                    # subnets, coming back online after being off — was
                    # invisible forever, not just on its very first
                    # appearance. The fix isn't a separate one-time
                    # "ever seen" check (that would still miss a
                    # reserved device that comes back after being
                    # offline, e.g. moved between subnets) — it's to
                    # keep reservation status as a tag on the SAME
                    # freshness check dynamic leases already use.
                    # last_seen_leases already correctly distinguishes
                    # "this IP is a genuinely new binding" from "this
                    # is just a renewal of an IP already active last
                    # cycle" for the dynamic pool; there's no reason
                    # reserved leases need different freshness logic,
                    # only a different alert type once something IS
                    # fresh.
                    # (Q265) the loop's first read of a cycle: where leases are read from Kea itself, this is the read that asks Kea
                    # (Q269, BR8) the half of the cycle that needs reservations (is a new lease a reserved client's, the stale pass) is skipped
                    # for a cycle whose reservations could not be read; the leases are read all the same
                    reservations_read = True
                    try:
                        __store.require_config_rows()
                        lease_rows = __store.lease_rows_on(cur, "alerts_check_alerts_2", fresh=True)
                    except __store.StoreUnavailable as e:
                        reservations_read = False
                        lease_rows = __store.lease_rows_on(cur, "alerts_check_alerts_1", fresh=True)
                        logger.warning(
                            f"alert cycle: reservations could not be read, so new-lease alerts and the stale pass are skipped this cycle: {e.sentence}"
                        )
                    # v5.42.0 (Q43) — IP-keyed dict, not just a set of IPs,
                    # so diff_leases() (pure, factored out) can also spot
                    # an IP change or a hostname change on the same MAC,
                    # not just "this IP is newly active".
                    current_leases = {
                        row["ip"]: {
                            "mac": __format_mac(row["hwaddr"]),
                            "hostname": row["hostname"] or "",
                            "subnet_id": row["subnet_id"],
                            "is_reserved": bool(row["is_reserved"]) if reservations_read else False,
                        }
                        for row in lease_rows
                    }
                    lease_events = (
                        [] if first_run or not reservations_read else diff_leases(last_seen_leases, current_leases)
                    )

                    # ── Device inventory update ──
                    # (Q270, BS8) a cycle that could not read the reservations does not mark a device as already seen - not in `known_macs`, not in the
                    # devices table the seed reads - so the first cycle that can tell announces a new device, once. A device already known is still kept
                    # current (its last_seen, its address): that is the lease half.
                    all_leases = __store.lease_rows_on(cur, "alerts_check_alerts_1")
                    update_device_inventory(
                        all_leases
                        if reservations_read
                        else [row for row in all_leases if __format_mac(row["hwaddr"]) in known_macs]
                    )

                    # ── Event stream + new-lease alerts (Q43) ──
                    # diff_leases() (pure, factored out) does the actual
                    # comparison; this loop emits every lease/device kind
                    # to the event stream and, for lease.new specifically,
                    # ALSO drives the pre-Q43 new_lease/new_reserved_lease/
                    # new_device alerts — same semantics as before
                    # (is_reserved picks the alert type; a reserved
                    # device's recurrence follows reserved_lease_mode;
                    # new_device only fires for a MAC truly never seen),
                    # just sourced from the pure diff instead of an inline
                    # set comparison.
                    for ev in lease_events:
                        subnet_name = extensions.SUBNET_MAP.get(ev["subnet_id"], {}).get(
                            "name", f"Subnet {ev['subnet_id']}"
                        )
                        hostname = safe_text(ev["hostname"]) if ev["hostname"] else "(none)"
                        if ev["kind"] == "lease.ip_changed":
                            detail = f"was {ev['old_ip']}"
                        elif ev["kind"] == "lease.hostname_changed":
                            detail = f"was {ev['old_hostname']!r}"
                        else:
                            detail = ""
                        __emit_event(
                            ev["kind"],
                            mac=ev["mac"],
                            ip=ev["ip"],
                            subnet_id=ev["subnet_id"],
                            hostname=ev["hostname"] or None,
                            detail=detail,
                        )
                        if ev["kind"] != "lease.new":
                            continue
                        mac = ev["mac"]
                        if ev["is_reserved"]:
                            # v5.1.16 — recurrence is now an admin
                            # choice, not something hardcoded either
                            # way. "always" (default, matches the
                            # v5.1.13 fix): fires every time a
                            # reserved lease goes newly active.
                            # "once": fires only the first time a
                            # given reserved MAC is ever seen —
                            # offered as an explicit, documented
                            # option for anyone who actually wants
                            # the old quieter behavior, rather than
                            # that being an accidental bug.
                            if reserved_lease_mode == "once" and mac in known_macs:
                                continue
                            send_alert(
                                "new_reserved_lease",
                                ip=ev["ip"],
                                mac=mac,
                                hostname=hostname,
                                subnet=subnet_name,
                                subnet_id=ev["subnet_id"],
                            )
                            known_macs.add(mac)
                            continue
                        send_alert(
                            "new_lease",
                            ip=ev["ip"],
                            mac=mac,
                            hostname=hostname,
                            subnet=subnet_name,
                            subnet_id=ev["subnet_id"],
                        )
                        # New device alert — only fire for MACs truly never
                        # seen before (not in devices table, not just unknown
                        # since last restart). Not until the devices table has been read
                        # (v5.68.0-beta.21, Q156): an empty known_macs would call every
                        # known device "new" when it comes back online.
                        if mac not in known_macs and macs_seeded:
                            send_alert(
                                "new_device",
                                ip=ev["ip"],
                                mac=mac,
                                hostname=hostname,
                                subnet=subnet_name,
                                subnet_id=ev["subnet_id"],
                            )
                            __emit_event(
                                "device.first_seen",
                                mac=mac,
                                ip=ev["ip"],
                                subnet_id=ev["subnet_id"],
                                hostname=ev["hostname"] or None,
                            )
                            known_macs.add(mac)  # prevent repeat alerts this session
                        elif mac not in known_macs:
                            known_macs.add(mac)  # unseeded: remembered, not announced

                    # Update known MACs from all current leases
                    if reservations_read:
                        for row in all_leases:
                            known_macs.add(__format_mac(row["hwaddr"]))

                    if reservations_read:
                        # (Q269, BR8) a cycle that could not tell reserved from not leaves the last reading as it was: the lease that came in meanwhile
                        # is new to the next cycle that can, and is announced as what it is
                        last_seen_leases = current_leases
                        first_run = False

                    # ── Utilization alerts ──
                    kea_cfg = __kea_command("config-get", server=__get_active_kea_server())
                    if kea_cfg.get("result") == 0:
                        check_utilization_alerts(cur, kea_cfg["arguments"].get("Dhcp4", {}))

                    # ── Stale reservation alerts ──
                    # (every ten minutes: one reservation lookup per stale device is not a thirty-second job - the second pass, Q172, finding 13)
                    if reservations_read and (
                        last_stale_pass is None or time.time() - last_stale_pass >= STALE_PASS_EVERY_S
                    ):
                        last_stale_pass = time.time()
                        try:
                            check_stale_reservation_alerts(cur)
                        except Exception as e:
                            logger.error(f"Stale reservation check error: {e}")

                    # ── Config drift check (v5.2.0) ──
                    # Jen's own subnet map is a manually-maintained
                    # config file, not derived from Kea's live
                    # config at all — it can silently drift out of
                    # sync (this is exactly what caused a real bug:
                    # selecting a subnet by name returned a
                    # different subnet's data, because Jen's stored
                    # id for that name no longer matched what Kea's
                    # live config actually assigned it to). Alerts
                    # once when an issue first appears and once when
                    # it resolves — not every 30-second cycle it
                    # persists — using the same detected/resolved
                    # pairing pattern as kea_down/kea_up and
                    # utilization_high/utilization_ok.
                    try:
                        check_drift_alerts(__check_config_drift())
                    except Exception as e:
                        logger.error(f"Config drift check error: {e}")

                # ── IPv6: a new lease and the use of every finite pool (Q278) ──
                # outside the block above, which holds a connection of Kea's database (the IPv6 lease read may ask for another), and in its own try:
                # a refusal or a fault here never ends the IPv4 cycle. Nothing is read while IPv6 is off.
                if _ipv6_on():
                    try:
                        check_ipv6_conditions(ipv6_seen)
                    except Exception as e:
                        logger.error(f"IPv6 alert check error: {e}")

            # ── Lease history snapshot ──
            snapshot_interval = max(1, _int_setting("snapshot_interval_minutes", 30)) * 60
            now_ts = time.time()
            if now_ts - last_snapshot_time >= snapshot_interval:
                run_snapshot_pass()
                last_snapshot_time = now_ts

            # ── Daily summary ──
            import datetime as dt

            summary_time = __get_global_setting("daily_summary_time", "07:00")
            now = _utcnow()
            today = now.date()
            try:
                h, m = [int(x) for x in summary_time.split(":")]
                # v5.68.0-beta.21 (Q156): due AT OR AFTER its time, once per day. It was `now.hour == h and now.minute == m`, evaluated once per outer
                # cycle - and a cycle is 6 x (probe + 5 s), 90 s with one server down, plus the heavy block: the one-minute window was missed with no
                # log line. A failed build is retried no more often than every 15 minutes; `daily_summary_sent` (the date) survives a restart.
                # v5.68.0-beta.22 (Q157): the day is recorded only when a channel TOOK the summary. "undelivered" (every channel failed, or none
                # handles it) is retried with the notification backoff (1, 2, 4 ... 60 min) and never recorded; "failed" (it could not be built) is
                # retried every 15 minutes; a record that could not be WRITTEN is logged - a restart may then send one duplicate, the documented
                # trade-off against sending none.
                if last_summary_date is UNKNOWN:
                    last_summary_date = (
                        _summary_sent_date()
                    )  # the settings could not be read at start: ask again until they can, send nothing meanwhile
                summary_due = (
                    last_summary_date is not UNKNOWN and (now.hour, now.minute) >= (h, m) and last_summary_date != today
                )
                if summary_due and (last_summary_try is None or now - last_summary_try >= summary_wait):
                    last_summary_try = now
                    outcome = send_daily_summary()
                    if outcome == "quiet":
                        last_summary_date = (
                            today  # in memory only: if a channel is added today, tomorrow's summary is the first
                        )
                        summary_attempts, summary_wait = 0, dt.timedelta(minutes=15)
                    elif outcome == "delivered":
                        last_summary_date = today
                        summary_attempts, summary_wait = 0, dt.timedelta(minutes=15)
                        if not __set_global_setting("daily_summary_sent", today.isoformat()):
                            logger.warning(
                                "daily_summary_sent could not be stored: a restart before tomorrow may send today's summary again"
                            )
                    elif outcome == "undelivered":
                        summary_attempts += 1
                        summary_wait = dt.timedelta(
                            minutes=_BACKOFF_MINUTES[min(summary_attempts - 1, len(_BACKOFF_MINUTES) - 1)]
                        )
                        logger.warning(
                            f"daily summary: no channel took it (attempt {summary_attempts}); trying again in {summary_wait}"
                        )
                    else:
                        summary_wait = dt.timedelta(minutes=15)
            except Exception as e:
                logger.error(f"Daily summary scheduling error: {e}")

            # ── TLS certificate expiry (v5.12.0) and pool exhaustion forecast (v5.36.0) ──
            # v5.68.0-beta.20 (Q155): every CONDITION_INTERVAL_MINUTES, no longer once per process-day. `notify_condition` retries a failed
            # delivery after 1, 2, 4 ... minutes, and a one-day certificate warning whose channel was down used to be next tried tomorrow -
            # after the certificate expired. Evaluating a delivered condition writes and sends nothing; the file read and the forecast fit
            # are cached for CONDITION_CACHE_MINUTES.
            condition_now = _utcnow()
            if last_condition_pass is None or condition_now - last_condition_pass >= dt.timedelta(
                minutes=CONDITION_INTERVAL_MINUTES
            ):
                last_condition_pass = condition_now
                run_slow_conditions(condition_now)

        except Exception as e:
            logger.error(f"Alert thread error: {e}")
            # v5.1.17 — the inner 6x5s health-check loop above accounts
            # for normal-path cadence now (no trailing sleep needed on
            # success). This one small sleep is a safety net so a
            # persistent, immediately-raised exception (e.g. a bad
            # config value that throws before ever reaching the inner
            # loop's own sleeps) can't spin the thread at high CPU with
            # no delay at all.
            time.sleep(5)


# ─────────────────────────────────────────
# Favicon
# ─────────────────────────────────────────

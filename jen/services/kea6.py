"""
jen/services/kea6.py
─────────────────────
v5.0 Phase 1 — IPv6. Thin wrappers around jen/services/kea.py's existing
kea_command()/kea_is_up()/get_active_kea_server(), NOT a parallel module.

Why thin wrappers and not a duplicate module
─────────────────────────────────────────────
kea_command() is the single transport (v5.10.0). It routes by `service`
and connection mode:
  - ca mode: one endpoint proxies both families — v6 only needs to pass
    service="dhcp6"; KEA6_API_URL falls back to KEA_API_URL at load time.
  - direct mode: v6 commands go to the kea-dhcp6 control socket
    (KEA6_API_URL / a per-server api6_url) with no v4 fallback.
So this module just passes service="dhcp6" and the server through —
jen/services/kea.py::_endpoint_for() does all the endpoint selection.

Everything in this module is inert on a v4-only install: is_ipv6_enabled()
is the gate every other function here should be called behind, and it
reads the ipv6_enabled global setting, which defaults to false and is
never set true except through the (not yet built, Phase 1 checklist item)
Settings -> Infrastructure toggle.
"""

import contextlib
import logging

from jen import extensions
from jen.services import dhcp_options as _options
from jen.services import kea_store as __store
from jen.services import leases_sql as _leases_sql
from jen.services import pd_pools6 as _pd_pools6
from jen.services.kea import kea_command
from jen.services.kea_store import lease6 as _lease6

logger = logging.getLogger(__name__)


def is_ipv6_enabled() -> bool:
    """
    The v6 gate. `extensions.SUBNET6_MAP` is derived from the config whether or not IPv6 is on (a `[subnets6]` section is enough), so it says what is
    CONFIGURED, never what is enabled: every v6 view, nav item and write route asks this first (v5.69.0-beta.2, Q171 - the lease, device and reservation lists
    fall back to their v4 page, and the add/delete reservation and subnet-edit routes answer 404, while it is off).

    Deliberately NOT cached on jen.extensions the way KEA_SERVERS etc. are:
    this is a settings-table value (get_global_setting already has its own
    30s cache — see jen/models/user.py), not a jen.config value, so it
    follows the exact same live-read pattern restart_pending already uses
    in jen/__init__.py's context processor rather than requiring its own
    reload-and-re-derive plumbing.
    """
    from jen.models.user import get_global_setting

    try:
        return get_global_setting("ipv6_enabled", "false") == "true"
    except Exception as e:
        # Fail closed — if the settings table can't be reached, v6 stays
        # off rather than risk surfacing an inconsistent half-enabled state.
        logger.error(f"is_ipv6_enabled: {e}")
        return False


def kea6_command(command: str, arguments: dict = None, server: dict = None) -> dict:
    """
    Send a command to kea-dhcp6. Routing (which URL, whether the "service"
    field is sent) is entirely jen/services/kea.py's job now — this is
    just kea_command() with service pinned to "dhcp6". In direct mode with
    no [kea6] api_url configured, kea_command() returns an error dict.
    """
    return kea_command(command, service="dhcp6", arguments=arguments, server=server)


def kea6_is_up(server: dict = None) -> bool:
    """Return True if kea-dhcp6 responds to version-get on the given server."""
    return kea6_command("version-get", server=server).get("result") == 0


#: (Q279, CJ-1) what a Control Agent answers (result 1) for a server type it has no forwarding socket for, in lower case (Kea's own text, compared case-blind)
_AGENT_HAS_NO_DHCP6 = "forwarding socket is not configured for the server type dhcp6"


def kea6_up_state(server: dict = None) -> bool | None:
    """(Q286, JC) `kea6_is_up`, with None where there is no kea-dhcp6 to be up or down: Jen has no address for it, or a Control Agent says
    it forwards to none. One `version-get`, and nothing remembered."""
    reply = kea6_command("version-get", server=server)
    if reply.get("no_address") or _AGENT_HAS_NO_DHCP6 in str(reply.get("text") or "").lower():
        return None
    return reply.get("result") == 0


def probe_kea6_health(server: dict = None) -> dict:
    """(Q278) THE probe of ONE server's kea-dhcp6: one `version-get`, remembered. Returns
    `{"configured", "up", "version", "text", "at"}` and writes the entry `cached_kea6_health` reads.

    `configured` is False where Jen has no address for kea-dhcp6 on that server (`kea_command` made the reply itself and marked it
    `no_address`): such a server runs no kea-dhcp6 as far as Jen knows, so `up` is None there and it is never reported down. Every
    reply that is not result 0 from a server that has an address is `up` False, with what was said in `text` (Kea's text, or Jen's
    own sentence for a credential it was not given). (Q279) One reply is `configured` False as well: a Control Agent that says it has no
    forwarding socket for kea-dhcp6 (a server that runs none, which Control Agent mode gives an address all the same)."""
    import time

    from jen.services import kea as _kea

    # (Q279) the request names kea-dhcp6 in direct mode too: on Kea 3.2 and 3.3 a kea-dhcp4 reached at this address refuses it, so a wrong
    # address reads as down with Kea's own words and never as up with kea-dhcp4's version (3.0 ignores the key: registered)
    reply = kea_command(
        "version-get", service="dhcp6", server=server, timeout=_kea._PROBE_TIMEOUT_S, name_the_daemon=True
    )
    if reply.get("no_address"):
        entry = {
            "configured": False,
            "up": None,
            "version": None,
            "text": str(reply.get("text") or ""),
            "at": time.time(),
        }
    elif _AGENT_HAS_NO_DHCP6 in str(reply.get("text") or "").lower():
        # (Q279, CJ-1) A Control Agent that has no socket for kea-dhcp6 answers so for a server that runs none: Kea's own words for "there is no
        # daemon here", which is "not configured" and never "down". "unable to forward command to the dhcp6 service" (a daemon that stopped) stays down
        name = str((server or {}).get("name") or "this server")
        entry = {
            "configured": False,
            "up": None,
            "version": None,
            "text": f"The Control Agent on {name} forwards nothing to kea-dhcp6.",
            "at": time.time(),
        }
    else:
        up = reply.get("result") == 0
        entry = {
            "configured": True,
            "up": up,
            "version": _kea._version_line(reply) if up else None,
            "text": "" if up else str(reply.get("text") or "no answer")[:300],
            "at": time.time(),
        }
    _kea._HEALTH_CACHE[("dhcp6", _kea._health_key(server))] = entry
    return entry


def cached_kea6_health(server: dict = None, max_age: float = None) -> dict:
    """(Q278) What Jen last learned about one server's kea-dhcp6, WITHOUT asking it: `{"configured", "up", "version", "text",
    "checked_at"}`. `configured` and `up` are None when nothing has probed yet or the last probe is older than `max_age` seconds
    (default: the IPv4 probe's own): "not known", never a guess. It is what a page reads; the alert loop is what probes."""
    import time
    from datetime import datetime, timezone

    from jen.services import kea as _kea

    limit = _kea._HEALTH_MAX_AGE_S if max_age is None else max_age
    entry = _kea._HEALTH_CACHE.get(("dhcp6", _kea._health_key(server)))
    if not entry or not 0 <= time.time() - entry["at"] <= limit:
        return {"configured": None, "up": None, "version": None, "text": "", "checked_at": None}
    return {
        "configured": entry["configured"],
        "up": entry["up"],
        "version": entry["version"],
        "text": entry["text"],
        "checked_at": datetime.fromtimestamp(entry["at"], timezone.utc).isoformat(timespec="seconds"),
    }


# ── Service-state orchestration (Phase 1 enable/disable toggle) ────────────
#
# This is the second, real-infrastructure layer of the toggle described in
# the v5.0 plan doc — distinct from is_ipv6_enabled() above, which is only
# Jen's own *display* gate. Flipping this actually reaches every configured
# Kea server over SSH and starts or stops kea-dhcp6-server. Superadmin-only
# gating happens at the route level (jen/routes/settings.py), not here —
# this module has no notion of the logged-in user, matching how the rest
# of jen/services/ stays decoupled from Flask/auth.


def _connect_ssh(server: dict):
    """Open a paramiko connection to a server dict, matching the exact
    pattern jen/routes/subnets.py's preview endpoint already uses (known
    hosts loading, AutoAddPolicy, key-based auth from extensions.SSH_KEY_PATH,
    save_host_keys best-effort)."""
    import paramiko

    from jen.services import auth as __auth
    from jen.services import kea_host as __kea_host

    # v5.65.13 (Q102) — `server.get("ssh_user", extensions.KEA_SSH_USER)` is a dict DEFAULT that
    # never actually fires: config.py always sets the key (to "" when unset), so an extra server
    # with no explicit SSH user silently connected as the empty string here, while
    # kea_host.py's install_helper/remove_legacy_grant already used the correct `or` form for the
    # very same server. effective_ssh_user() is that one correct derivation, used everywhere now.
    # (Deferred import: kea_host.py imports this module at load time, so importing it back here
    # at module level would be circular.)
    ssh = paramiko.SSHClient()
    __auth.paramiko_load_known_hosts(ssh)
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(
        server["ssh_host"],
        username=__kea_host.effective_ssh_user(server),
        key_filename=extensions.SSH_KEY_PATH,
        timeout=10,
    )
    with contextlib.suppress(Exception):
        ssh.save_host_keys(extensions.SSH_KNOWN_HOSTS)
    return ssh


def _kea6_conf_path(server: dict) -> str:
    """kea-dhcp6.conf lives alongside kea-dhcp4.conf on the same server —
    same directory, sibling filename. No separate per-server config value
    exists yet for this (nothing in the Phase 1 checklist calls for one);
    derive it from the v4 kea_conf path rather than hardcoding /etc/kea/."""
    import os as _os

    kea4_conf = server.get("kea_conf") or extensions.KEA_CONF
    return _os.path.join(_os.path.dirname(kea4_conf), "kea-dhcp6.conf")


def set_ipv6_service_state(enable: bool) -> list:
    """
    SSH to every server in extensions.KEA_SERVERS with ssh_host set, and
    enable/disable kea-dhcp6-server accordingly. Returns a list of dicts
    in the exact same {"name", "ok", "message"} shape the subnet-preview
    server_results work already established, so the settings UI can reuse
    the same rendering pattern.

    Enable: asks whether kea-dhcp6.conf is on each server first (Jen never
    authors one from nothing), then `systemctl enable --now`. The answer is
    one of three (`kea_host.config_presence`, Q290): there, not there, or Jen
    could not look - and only "there" enables anything.
    Disable: `systemctl disable --now` — stop it AND disable at boot, so it
    can't silently come back after a reboot while Jen still thinks it's off.

    Never touches Jen's own ipv6_enabled display flag — the caller (the
    settings route) is responsible for that, after inspecting these
    results, so a partial failure across an HA pair doesn't leave Jen
    claiming v6 is enabled when some servers never actually started it.
    """
    # v5.11.0 — the systemctl call goes through jen.services.kea_host
    # (helper op `service`, or the legacy dual-name systemctl). Lazy
    # import: kea_host imports this module for _connect_ssh.
    from jen.services import kea_host

    action = "enable" if enable else "disable"
    results = []
    for server in extensions.KEA_SERVERS:
        if not server.get("ssh_host"):
            continue
        name = server.get("name", server["ssh_host"])
        try:
            if enable:
                kea6_conf = _kea6_conf_path(server)
                state, why = kea_host.config_presence(server, "dhcp6")
                if state == "missing":
                    results.append(
                        {
                            "name": name,
                            "ok": False,
                            "message": f"No {kea6_conf} on this server — use "
                            f"'Author a starting config' below to generate "
                            f"one (pulling interfaces/DB info from your "
                            f"existing kea-dhcp4.conf where possible), "
                            f"then retry.",
                        }
                    )
                    continue
                if state != "there":
                    results.append(
                        {
                            "name": name,
                            "ok": False,
                            "message": f"Jen could not look for {kea6_conf} on this server ({why}). "
                            f"kea-dhcp6-server was not changed there. Check that Jen can reach it over SSH and "
                            f"that the Kea host helper is installed (Settings → Kea → SSH), then retry.",
                        }
                    )
                    continue
            res = kea_host.service_action(server, "dhcp6", action)
            if res["ok"]:
                results.append(
                    {
                        "name": name,
                        "ok": True,
                        "message": f"kea-dhcp6-server {'enabled and started' if enable else 'stopped and disabled'}",
                    }
                )
            else:
                results.append({"name": name, "ok": False, "message": res.get("detail") or "Unknown systemctl result"})
        except Exception as e:
            results.append({"name": name, "ok": False, "message": str(e)})
    return results


# ── lease6/hosts/ipv6_reservations read layer (Phase 1, backend only) ──────
#
# Jen doesn't own any of these tables — same relationship it already has to
# lease4/hosts. Everything here is a read query built from the real schema.
#
# v5.67.0-beta.16 (Q130) — CORRECTED. This block used to say, from Phase 0/1 "research", that lease6.address is
# VARCHAR(39). It is BINARY(16) — sixteen raw bytes — and so is ipv6_reservations.address (and its
# excluded_prefix): read from `SHOW CREATE TABLE` against the database `kea-admin db-init mysql` creates for
# Kea 3.0.3 (schema 30.0), 3.2.0 and 3.3.1 (35.0), recorded by tests/kea_compat/test_db_moves.py
# (schema_facts()["address_columns"], kea-compat.yml artifacts schema-<version>.json) and asserted per version by
# test_the_v6_address_columns_are_binary_sixteen. lease4.address is an unsigned INT, duid is VARBINARY(130),
# hosts.dhcp_identifier VARBINARY(255); hwaddr/hwtype/hwaddr_source were added in a later ALTER so are nullable,
# and ipv6_reservations is a genuine one-to-many junction table off hosts (type 0=IA_NA address, 2=IA_PD
# delegated prefix; prefix_len is 128 for a plain address reservation). Every address a reader here returns goes
# through _addr_text(); a value that is already text passes through unchanged, so a database that really does
# hold text (an older schema) is read the same way.
#
# No route/template calls any of this yet — that's Phase 2. These exist now
# so Phase 2's Leases/Devices/Reservations pages have a tested layer to
# build on rather than writing raw SQL inline in each route the way lease4
# currently does.

LEASE6_TYPE_NAMES = {0: "IA_NA", 1: "IA_TA", 2: "IA_PD"}
IPV6_RESERVATION_TYPE_NAMES = {0: "IA_NA", 2: "IA_PD"}


# (Q276) The pure helpers that turn Kea's IPv6 columns into text live in `kea_store/lease6.py` now, where both engines of the door use them. The
# names below are the ones this module's callers and tests have always used.
_addr_text = _lease6.addr_text
_hex_to_colon_mac = _lease6.colon_mac
extract_mac_from_duid = _lease6.mac_from_duid
get_lease6_mac = _lease6.mac_of
_complete_v6_address = _lease6.whole_address
_address_spellings = _lease6.spellings


#: v5.68.0-beta.10 (Q145) - the v6 twin of client_subject.ACTIVE_LEASE4: a lease6 row is ACTIVE when its state is 0 and it has
#: not passed its expiry. `expired` on a row is the negation (state != 0 OR expire <= NOW()). A state-0 row past its `expire` lingers
#: until Kea reclaims it and used to count as an active v6 lease.
ACTIVE_LEASE6 = _leases_sql.ACTIVE_LEASE6  # the one definition (jen/services/leases_sql.py)


def list_lease6(
    subnet_id: int = None,
    lease_type: int = None,
    search: str = None,
    show_expired: bool = False,
    duid_hex: str = None,
    address: str = None,
    *,
    scope,
) -> list:
    """
    The IPv6 leases, optionally filtered by subnet, type, search, DUID or address, in address order. (Q276) They are read through the door
    (`kea_store.lease6_page`): from `lease6` in `[kea6_db]`, or from kea-dhcp6 itself where no database holds them. `scope` (a
    `kea_store.Scope` of IPv6 subnet ids, required) is the subnets the caller may be answered about: a lease outside it is not returned.

    Search (v5.67.0-beta.16, Q130): a search that is a COMPLETE IPv6 address finds the lease at that address (and a hostname or DUID that
    holds the text); any other search, a fragment like `2001:db8`, is matched against the address in its compressed and its expanded
    spelling, the hostname and the DUID hex.

    `duid_hex` and `address` (v5.68.0-beta.1, Q134) are EXACT filters, for the Investigation page: the leases of one DUID (colons ignored)
    or of one address (any spelling of it). An `address` that is not a whole IPv6 address matches nothing rather than everything.

    Each dict: address, duid_hex, mac (best-effort, see get_lease6_mac), mac_source, valid_lifetime, expire, obtained, subnet_id,
    pref_lifetime, lease_type, lease_type_name, iaid, prefix_len, hostname, state, expired (not current), expires_soon.

    Without `show_expired` only CURRENT leases are read: a state-0 lease past its expiry is no longer "the lease".

    `mac_source` (v5.45.0, Q46) says where `mac` came from: "hwaddr" means Kea itself captured it (raw socket, EUI-64, a relay-agent
    option), "duid" means Jen read it out of a DUID-LL or DUID-LLT, which is Jen's own inference. See lease6_by_hwaddr_mac().
    """
    from jen.services import kea_store

    query = kea_store.Lease6Query(
        subnet_id=subnet_id,
        lease_type=lease_type,
        search=search or "",
        show_expired=show_expired,
        duid_hex=duid_hex or "",
        address=address or "",
    )
    if address and _complete_v6_address(address) is None:
        return []
    return kea_store.lease6_page(query, scope=scope).rows


def _lease6_search_filter(search: str):
    """The search predicate of the IPv6 leases over a finished row (`kea_store/lease6.py`)."""
    return _lease6.search_predicate(search)


def _reservation6_matches(host: dict, needle: str) -> bool:
    """Does an IPv6 reservation match a search? (Q277) The ONE predicate of the door, `kea_store.host6.matches`: a case-insensitive
    part of the hostname, of the identifier's hex (a typed colon is ignored), or of any of its addresses in the compressed or the
    expanded spelling."""
    from jen.services.kea_store import host6

    return host6.matches(host, needle)


def count_lease6_by_subnet(subnet_ids=None) -> dict:
    """v5.68.0-beta.18 (Q153) - CURRENT leases per IPv6 subnet and type from ONE read (the same rule `list_lease6` uses):
    {subnet_id: {"IA_NA": n, "IA_TA": n, "IA_PD": n}}. `subnet_ids` (default `extensions.SUBNET6_MAP`) scopes the result: a subnet outside
    it is never read (Q276: it is the scope of the read) and never returned."""

    wanted = {sid for sid in (extensions.SUBNET6_MAP if subnet_ids is None else subnet_ids) if isinstance(sid, int)}
    out = {sid: {"IA_NA": 0, "IA_TA": 0, "IA_PD": 0} for sid in wanted}
    from jen.services import kea_store

    for row in kea_store.active_lease6_counts(scope=kea_store.Scope.of(wanted)):
        name = LEASE6_TYPE_NAMES.get(row["lease_type"])
        if row["subnet_id"] in out and name in out[row["subnet_id"]]:
            out[row["subnet_id"]][name] = int(row["cnt"])
    return out


def count_reservations6_by_subnet(subnet_ids=None) -> dict:
    """IPv6 reservations per subnet and type from ONE read: {subnet_id: {"IA_NA": n, "IA_PD": n}} (an address entry and a prefix
    entry of one host are each counted). Scoped by `subnet_ids` (default `extensions.SUBNET6_MAP`): a subnet outside it is never
    returned. (Q277) Read through the door, from every source kea-dhcp6 has (`kea_store.reservation6_counts`)."""

    wanted = {sid for sid in (extensions.SUBNET6_MAP if subnet_ids is None else subnet_ids) if isinstance(sid, int)}
    out = {sid: {"IA_NA": 0, "IA_PD": 0} for sid in wanted}
    for row in __store.reservation6_counts(scope=__store.Scope.of(wanted)):
        name = IPV6_RESERVATION_TYPE_NAMES.get(row["rtype"])
        if row["subnet_id"] in out and name in out[row["subnet_id"]]:
            out[row["subnet_id"]][name] = int(row["cnt"])
    return out


def list_lease6_devices(subnet_id: int = None, search: str = None, *, scope) -> list:
    """
    v5.0 Phase 2 — Devices page IPv6 view. Groups list_lease6() rows by
    DUID into one device row each — a single device commonly holds both
    an IA_NA (address) lease and an IA_PD (delegated prefix) lease
    simultaneously, and those must collapse to one row, not two, the same
    way the plan's one-to-many reservation shape does.

    Deliberately NOT correlated with Jen's v4 `devices` table (per the
    plan's open question #2: privacy-extension addresses rotate, and
    DUID-to-MAC extraction only works for two of several DUID types, so a
    wrong automatic v4/v6 match is worse than no match) — this returns a
    genuinely separate v6-only device list. mac/manufacturer/device_type/
    icon are best-effort via get_lease6_mac() + jen.services.fingerprint's
    existing OUI table; when no MAC can be determined at all (DUID-EN,
    DUID-UUID, or malformed), those fields are empty rather than guessed
    — callers should render that state as "IPv6 device" with no vendor
    icon, never a wrong one.
    """
    from jen.services import fingerprint as __fp

    # v5.68.0-beta.8 (Q143) — a caller's scope is applied to the LEASES, before they are grouped: one DUID commonly holds leases in
    # several subnets, and filtering the grouped rows afterward would still print a hidden subnet's addresses inside a visible row.
    # (Q276) it is the scope of the read itself.
    leases = list_lease6(subnet_id=subnet_id, search=search, show_expired=False, scope=scope)
    by_duid = {}
    order = []
    for lease in leases:
        key = lease["duid_hex"] or f"__no_duid_{lease['address']}"
        if key not in by_duid:
            manufacturer, device_type, icon = __fp.lookup_oui(lease["mac"]) if lease["mac"] else ("", "", "")
            by_duid[key] = {
                "duid_hex": lease["duid_hex"],
                "mac": lease["mac"],
                "manufacturer": manufacturer if manufacturer != "Unknown" else "",
                "device_type": device_type if device_type != "unknown" else "",
                "icon": icon if manufacturer != "Unknown" else "",
                "hostname": lease["hostname"],
                "subnet_id": lease["subnet_id"],
                "addresses": [],
                "last_expire": lease["expire"],
            }
            order.append(key)
        dev = by_duid[key]
        if not dev["hostname"] and lease["hostname"]:
            dev["hostname"] = lease["hostname"]
        if lease["expire"] and (not dev["last_expire"] or lease["expire"] > dev["last_expire"]):
            dev["last_expire"] = lease["expire"]
        dev["addresses"].append(
            {
                "address": lease["address"],
                "type_name": lease["lease_type_name"],
                "prefix_len": lease["prefix_len"],
            }
        )
    return [by_duid[k] for k in order]


def lease6_by_hwaddr_mac(*, scope) -> dict:
    """
    v5.45.0 (Q46) — v6 leases whose MAC is known because Kea itself
    captured a real hwaddr (raw socket capture, EUI-64, a relay-agent
    option — see get_lease6_mac()), keyed by that MAC, for joining onto
    Jen's v4 `devices` table on the Devices page. Deliberately excludes
    any lease whose mac came from DUID-LL/DUID-LLT inspection alone
    (list_lease6_devices()'s docstring already rejected joining v4/v6 on
    a guessed MAC as riskier than not joining at all) — those hwaddr-
    less leases are what lease6_devices_without_hwaddr() lists instead,
    as their own rows.

    One MAC can carry more than one v6 address/prefix at once (an IA_NA
    and an IA_PD simultaneously) — each MAC key maps to a list.
    """
    by_mac: dict[str, list] = {}
    for lease in list_lease6(show_expired=False, scope=scope):
        if lease["mac_source"] != "hwaddr":
            continue
        by_mac.setdefault(lease["mac"], []).append(
            {
                "address": lease["address"],
                "type_name": lease["lease_type_name"],
                "prefix_len": lease["prefix_len"],
                "subnet_id": lease["subnet_id"],
            }
        )
    return by_mac


def lease6_devices_without_hwaddr(subnet_id: int = None, *, scope) -> list:
    """
    v5.45.0 (Q46) — the Devices page's "DUID only" rows: v6 leases with
    no captured hwaddr, grouped by DUID the same way
    list_lease6_devices() groups the standalone v6 view, but without a
    MAC field at all — these are shown as their own rows precisely
    because Jen can't safely say which v4 device, if any, they belong
    to (see lease6_by_hwaddr_mac()).
    """
    leases = list_lease6(subnet_id=subnet_id, show_expired=False, scope=scope)
    by_duid = {}
    order = []
    for lease in leases:
        if lease["mac_source"] == "hwaddr":
            continue  # has a real hwaddr — lease6_by_hwaddr_mac() joins this one instead
        key = lease["duid_hex"] or f"__no_duid_{lease['address']}"
        if key not in by_duid:
            by_duid[key] = {
                "duid_hex": lease["duid_hex"],
                "hostname": lease["hostname"],
                "subnet_id": lease["subnet_id"],
                "addresses": [],
                "last_expire": lease["expire"],
            }
            order.append(key)
        dev = by_duid[key]
        if not dev["hostname"] and lease["hostname"]:
            dev["hostname"] = lease["hostname"]
        if lease["expire"] and (not dev["last_expire"] or lease["expire"] > dev["last_expire"]):
            dev["last_expire"] = lease["expire"]
        dev["addresses"].append(
            {
                "address": lease["address"],
                "type_name": lease["lease_type_name"],
                "prefix_len": lease["prefix_len"],
            }
        )
    return [by_duid[k] for k in order]


# ── Write-side: v6 reservations (Phase 3) ───────────────────────────────────
#
# Uses Kea's reservation-add/reservation-del commands (the host_cmds hook —
# already required and loaded for the v4 add/edit-reservation flow this
# mirrors) rather than SQL INSERT/DELETE against hosts/ipv6_reservations
# directly: going through Kea keeps its in-memory host cache and the DB in
# sync automatically, exactly matching how jen/routes/reservations.py's
# existing v4 add_reservation_post()/delete already work. Command/argument
# shapes (duid, ip-addresses, prefixes) are Kea's own config-file host
# reservation schema, confirmed against Kea's ARM and example configs
# during Phase 3 research — reservation-add wraps that same object shape
# in {"reservation": {...}}, identical to how the v4 add flow already
# wraps hw-address/ip-address today.


def normalize_duid(duid: str) -> str:
    """
    Accept a DUID as either bare hex ("00030001001a2b3c4d5e") or already
    colon-separated ("00:03:00:01:00:1a:2b:3c:4d:5e") and return Kea's
    expected colon-separated lowercase form. Raises ValueError on
    anything that isn't valid hex once colons are stripped, or has an
    odd number of hex digits (not a whole number of bytes) — callers
    should catch this and surface it as a form validation error, not let
    a malformed DUID reach the Kea API.
    """
    hex_only = duid.replace(":", "").replace("-", "").strip().lower()
    if not hex_only or len(hex_only) % 2 != 0:
        raise ValueError(f"DUID must be a whole number of bytes: {duid!r}")
    try:
        int(hex_only, 16)
    except ValueError as e:
        raise ValueError(f"DUID must be hex: {duid!r}") from e
    return ":".join(hex_only[i : i + 2] for i in range(0, len(hex_only), 2))


# ── Write-side: v6 subnet editing (Phase 3) ─────────────────────────────────
#
# Mirrors jen/routes/subnets.py's v4 _get_subnet_kea_data() /
# _build_subnet_patch_script() pattern exactly — same dry-run-first
# safety net (kea-dhcp6 -t against a temp file before ever touching the
# live config), same base64-python-over-SSH delivery, same backup-before-
# write discipline — adapted for what's genuinely different about v6:
#   - preferred-lifetime AND valid-lifetime are distinct fields (v4 only
#     has one); T1/T2 (renew/rebind) are the same concept as v4.
#   - DNS is delivered via the "dns-servers" DHCPv6 option (code 23,
#     space dhcp6), not v4's "domain-name-servers" (code 6, space dhcp4).
#   - No "routers" equivalent — DHCPv6 doesn't carry a default-gateway
#     option; that's Router Advertisement's job, outside Kea entirely.
#     Deliberately NOT offering a routers field here, rather than adding
#     one that would silently do nothing.
#   - Scope is address-pool editing only, matching the plan's stated
#     Phase 3 boundary — PD-pool (prefix delegation pool) editing is not
#     included here.


def get_subnet6_kea_data(subnet_id: int, server: dict = None) -> dict:
    """Fetch current v6 subnet config from Kea for pre-populating the edit
    form — same shape/intent as jen/routes/subnets.py's
    _get_subnet_kea_data(), read via kea6_command("config-get") against
    Dhcp6 rather than Dhcp4."""
    empty = {
        "pools": [],
        "pool_str": "",
        "preferred_lifetime": "",
        "valid_lifetime": "",
        "renew_timer": "",
        "rebind_timer": "",
        "own_preferred_lifetime": "",
        "own_valid_lifetime": "",
        "own_renew_timer": "",
        "own_rebind_timer": "",
        "dns_servers": "",
        "pd_pools": [],
        "pd_skipped": 0,
        "shared_network": None,
    }
    # Kea not answering used to return this form empty with no word about why (an `except: pass`): the answer now carries `error` for the page to show (v5.69.0-beta.5, Q174)
    unreadable = "Kea's DHCPv6 configuration could not be read, so the form shows no current values."
    try:
        result = kea6_command("config-get", server=server)
        if result.get("result") != 0:
            logger.warning(f"get_subnet6_kea_data: config-get answered {result.get('text')!r}")
            return {**empty, "error": unreadable}
        from jen.services.kea_classes import also_holds
        from jen.services.kea_config_view import iter_subnet6

        cfg = result["arguments"].get("Dhcp6", {})
        global_pref = cfg.get("preferred-lifetime", 0)
        global_valid = cfg.get("valid-lifetime", 0)
        global_renew = cfg.get("renew-timer", 0)
        global_rebind = cfg.get("rebind-timer", 0)
        for s, sn_name in iter_subnet6(cfg):
            if s["id"] != subnet_id:
                continue
            pools, held = [], []
            for p in s.get("pools", []):
                pool_str = p.get("pool", "") if isinstance(p, dict) else str(p)
                if pool_str:
                    pools.append(pool_str.strip())
                    held.append(also_holds(p))  # (Q291, E16) what the pool holds that the page has no field for
            # (Q291, RT) of dhcp6: a vendor's sub-option 23 is another option
            dns_servers = _options.value_at(s, 23, "v6")
            return {
                "pools": pools,
                "pools_hold": held,
                "pool_str": pools[0] if pools else "",
                "preferred_lifetime": s.get("preferred-lifetime", global_pref) or "",
                "valid_lifetime": s.get("valid-lifetime", global_valid) or "",
                "renew_timer": s.get("renew-timer", global_renew) or "",
                "rebind_timer": s.get("rebind-timer", global_rebind) or "",
                # (Q281) what the SUBNET sets itself: the edit page shows these in its fields and the inherited value as a placeholder, so a save
                # of one field never pins the others (DM)
                "own_preferred_lifetime": s.get("preferred-lifetime") or "",
                "own_valid_lifetime": s.get("valid-lifetime") or "",
                "own_renew_timer": s.get("renew-timer") or "",
                "own_rebind_timer": s.get("rebind-timer") or "",
                "dns_servers": dns_servers,
                # (Q280) the prefix delegation pools as the page's rows (`pd_pools6.rows_of`), and how many entries it cannot show
                "pd_pools": _pd_pools6.rows_of(s.get("pd-pools")),
                "pd_hold": _pd_pools6.also_held(s.get("pd-pools")),
                "pd_skipped": _pd_pools6.skipped(s.get("pd-pools")),
                "shared_network": sn_name,
            }
    except Exception as e:
        logger.warning(f"get_subnet6_kea_data: {type(e).__name__}")
        return {**empty, "error": unreadable}
    return empty


def get_layout6(server: dict = None) -> dict:
    """(Q280) kea-dhcp6's shared networks and where each subnet sits, from ONE `config-get`, for the Subnets page and the Add form:
    `{"networks": [{"name", "interface", "subnet_ids", "interface_id", "relay", "rapid_commit"}], "by_subnet": {subnet id: network name},
    "ids": every subnet id the daemon has, "error": None | a sentence}`. The network's `interface-id`, `relay` and `rapid-commit` are shown, never
    edited. A read that failed is `error` with nothing else: a page then shows no network and says why."""
    empty = {"networks": [], "by_subnet": {}, "ids": set(), "error": None}
    unreadable = "Kea's DHCPv6 configuration could not be read, so shared networks are not shown."
    try:
        result = kea6_command("config-get", server=server)
        if result.get("result") != 0:
            logger.warning(f"get_layout6: config-get answered {result.get('text')!r}")
            return {**empty, "error": unreadable}
        from jen.services import kea_config_view as view

        cfg = result["arguments"].get("Dhcp6", {})
        raw = {n.get("name"): n for n in view.shared_networks6_raw(cfg)}
        networks = []
        for summary in view.shared_networks6(cfg):
            node = raw.get(summary["name"], {})
            networks.append(
                {
                    "name": summary["name"],
                    "interface": summary["interface"],
                    "subnet_ids": summary["subnet_ids"],
                    "interface_id": node.get("interface-id"),
                    "relay": node.get("relay"),
                    "rapid_commit": node.get("rapid-commit"),
                }
            )
        by_subnet = {}
        ids = set()
        for s, sn_name in view.iter_subnet6(cfg):
            ids.add(s.get("id"))
            if sn_name is not None:
                by_subnet[s.get("id")] = sn_name
        return {"networks": networks, "by_subnet": by_subnet, "ids": ids, "error": None}
    except Exception as e:
        logger.warning(f"get_layout6: {type(e).__name__}")
        return {**empty, "error": unreadable}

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
import shlex

from jen import extensions
from jen.services import kea_store as __store
from jen.services import leases_sql as _leases_sql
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


# ── Service-state orchestration (Phase 1 enable/disable toggle) ────────────
#
# This is the second, real-infrastructure layer of the toggle described in
# the v5.0 plan doc — distinct from is_ipv6_enabled() above, which is only
# Jen's own *display* gate. Flipping this actually reaches every configured
# Kea server over SSH and starts or stops kea-dhcp6-server. Superadmin-only
# gating happens at the route level (jen/routes/settings.py), not here —
# this module has no notion of the logged-in user, matching how the rest
# of jen/services/ stays decoupled from Flask/auth.


def _config_exists(ssh, kea6_conf: str) -> bool:
    """Confirm kea-dhcp6.conf actually exists on the remote server before
    attempting to enable — Jen never authors a v6 config from nothing on
    first enable (see plan doc); if it's missing, report that plainly."""
    _, stdout, _ = ssh.exec_command(f"test -f {shlex.quote(kea6_conf)} && echo yes || echo no")
    return stdout.read().decode().strip() == "yes"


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

    Enable: confirms kea-dhcp6.conf exists on each server first (Jen never
    authors one from nothing), then `systemctl enable --now`.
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
                ssh = _connect_ssh(server)
                try:
                    kea6_conf = _kea6_conf_path(server)
                    if not _config_exists(ssh, kea6_conf):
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
                finally:
                    ssh.close()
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
    """Does a get_ipv6_reservations() host match a search? (v5.67.0-beta.17, Q131 — the one predicate global search
    applies to EVERY reservation of a subnet before it caps the list.) A case-insensitive substring of the hostname,
    of the DUID hex (a typed colon is ignored, as the lease filter does), or of ANY of its reservations' addresses in
    the compressed or the expanded spelling — so `2001:0db8` finds a reservation stored as `2001:db8::10`."""
    n = (needle or "").strip().lower()
    if not n:
        return False
    duid_n = n.replace(":", "")
    return (
        n in (host.get("hostname") or "").lower()
        or (bool(duid_n) and duid_n in (host.get("duid_hex") or "").lower())
        or any(n in s for r in host.get("reservations", []) for s in _address_spellings(r.get("address")))
    )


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
    """v5.68.0-beta.18 (Q153) - IPv6 reservations per subnet and type from ONE aggregate query over `hosts` x `ipv6_reservations`:
    {subnet_id: {"IA_NA": n, "IA_PD": n}} (an address entry and a prefix entry of one host are each counted, as
    `get_ipv6_reservations` lists them). Scoped by `subnet_ids` (default `extensions.SUBNET6_MAP`) as `count_lease6_by_subnet` is."""

    wanted = set(extensions.SUBNET6_MAP if subnet_ids is None else subnet_ids)
    out = {sid: {"IA_NA": 0, "IA_PD": 0} for sid in wanted}
    with __store.statements6() as db, db.cursor() as cur:
        cur.kea6_count_reservations6_by_subnet_1()
        for row in cur.fetchall():
            name = IPV6_RESERVATION_TYPE_NAMES.get(row["rtype"])
            if row["subnet_id"] in out and name in out[row["subnet_id"]]:
                out[row["subnet_id"]][name] = int(row["cnt"])
    return out


def get_ipv6_reservations(subnet_id: int = None) -> list:
    """
    Read v6 reservations from hosts + ipv6_reservations, genuinely
    representing the one-to-many shape rather than retrofitting it: each
    returned dict is one hosts row (one DUID) with a `reservations` list
    that can hold an IA_NA (address) entry, an IA_PD (delegated prefix)
    entry, or both — matching what a single device can actually hold
    simultaneously per the real schema (confirmed in Phase 0).

    Filters on hosts.dhcp6_subnet_id, NOT the v4 dhcp4_subnet_id column
    that's on the same row — a host can carry both a v4 and a v6
    reservation at once, and this function only cares about the v6 one.
    """

    where = ["dhcp6_subnet_id IS NOT NULL"]
    params = []
    if subnet_id is not None:
        where.append("dhcp6_subnet_id=%s")
        params.append(subnet_id)
    where_str = " AND ".join(where)

    hosts_by_id = {}
    order = []
    with __store.statements6() as db, db.cursor() as cur:
        cur.kea6_get_ipv6_reservations_2(where_str=where_str, params=params)
        for row in cur.fetchall():
            hosts_by_id[row["host_id"]] = {
                "host_id": row["host_id"],
                "duid_hex": row["duid_hex"] or "",
                "dhcp_identifier_type": row["dhcp_identifier_type"],
                "subnet_id": row["dhcp6_subnet_id"],
                "hostname": row["hostname"] or "",
                "client_classes": row["dhcp6_client_classes"] or "",
                "reservations": [],
            }
            order.append(row["host_id"])

        if hosts_by_id:
            placeholders = ",".join(["%s"] * len(hosts_by_id))
            cur.kea6_get_ipv6_reservations_1(placeholders=placeholders, hosts_by_id=hosts_by_id)
            for row in cur.fetchall():
                host = hosts_by_id.get(row["host_id"])
                if host is None:
                    continue
                host["reservations"].append(
                    {
                        "reservation_id": row["reservation_id"],
                        "address": _addr_text(row["address"]),
                        "excluded_prefix": _addr_text(row["excluded_prefix"]) or "",
                        "excluded_prefix_len": row["excluded_prefix_len"] or 0,
                        "prefix_len": row["prefix_len"],
                        "type": row["type"],
                        "type_name": IPV6_RESERVATION_TYPE_NAMES.get(row["type"], "?"),
                        "iaid": row["dhcp6_iaid"],
                    }
                )

    return [hosts_by_id[hid] for hid in order]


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


def add_v6_reservation(
    subnet_id: int,
    duid: str,
    hostname: str = "",
    addresses: list = None,
    prefix: str = None,
    prefix_len: int = None,
    server: dict = None,
) -> dict:
    """
    Add a v6 host reservation — an address (IA_NA) reservation, a
    delegated-prefix (IA_PD) reservation, or both at once (the same
    one-to-many shape get_ipv6_reservations() already reads back).
    At least one of `addresses` or `prefix` must be given.

    Returns the raw kea6_command() result — callers check result["result"]
    == 0 for success, same convention as the v4 reservation-add call this
    mirrors in jen/routes/reservations.py.
    """
    if not addresses and not prefix:
        return {"result": 1, "text": "Must specify at least one address or a prefix"}
    reservation = {"subnet-id": subnet_id, "duid": normalize_duid(duid)}
    if hostname:
        reservation["hostname"] = hostname
    if addresses:
        reservation["ip-addresses"] = list(addresses)
    if prefix:
        if not prefix_len:
            return {"result": 1, "text": "prefix_len is required when reserving a prefix"}
        reservation["prefixes"] = [f"{prefix}/{prefix_len}"]
    return kea6_command("reservation-add", arguments={"reservation": reservation}, server=server)


def delete_v6_reservation(subnet_id: int, duid: str, server: dict = None) -> dict:
    """Delete a v6 host reservation by subnet + DUID (identifier-type
    fixed at 'duid' — Jen's v6 reservation UI is DUID-only, matching how
    Jen only builds v4 reservations by hw-address, not the other v4
    identifier types Kea itself also supports)."""
    return kea6_command(
        "reservation-del",
        arguments={
            "subnet-id": subnet_id,
            "identifier-type": "duid",
            "identifier": normalize_duid(duid),
        },
        server=server,
    )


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
        "dns_servers": "",
    }
    # Kea not answering used to return this form empty with no word about why (an `except: pass`): the answer now carries `error` for the page to show (v5.69.0-beta.5, Q174)
    unreadable = "Kea's DHCPv6 configuration could not be read, so the form shows no current values."
    try:
        result = kea6_command("config-get", server=server)
        if result.get("result") != 0:
            logger.warning(f"get_subnet6_kea_data: config-get answered {result.get('text')!r}")
            return {**empty, "error": unreadable}
        from jen.services.kea_config_view import iter_subnet6

        cfg = result["arguments"].get("Dhcp6", {})
        global_pref = cfg.get("preferred-lifetime", 0)
        global_valid = cfg.get("valid-lifetime", 0)
        global_renew = cfg.get("renew-timer", 0)
        global_rebind = cfg.get("rebind-timer", 0)
        for s, _sn in iter_subnet6(cfg):
            if s["id"] != subnet_id:
                continue
            pools = []
            for p in s.get("pools", []):
                pool_str = p.get("pool", "") if isinstance(p, dict) else str(p)
                if pool_str:
                    pools.append(pool_str.strip())
            dns_servers = ""
            for opt in s.get("option-data", []):
                if opt.get("name") == "dns-servers":
                    dns_servers = opt.get("data", "")
            return {
                "pools": pools,
                "pool_str": pools[0] if pools else "",
                "preferred_lifetime": s.get("preferred-lifetime", global_pref) or "",
                "valid_lifetime": s.get("valid-lifetime", global_valid) or "",
                "renew_timer": s.get("renew-timer", global_renew) or "",
                "rebind_timer": s.get("rebind-timer", global_rebind) or "",
                "dns_servers": dns_servers,
            }
    except Exception as e:
        logger.warning(f"get_subnet6_kea_data: {type(e).__name__}")
        return {**empty, "error": unreadable}
    return empty

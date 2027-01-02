"""
jen/services/subnet_context.py
──────────────────────────────
v5.30.0 (Q30, A4) — everything Jen already knows about one IPv4 subnet,
in one call, for the plugins (IPAM Lite, Network Discovery) and any
page that wants to label an address instead of guessing:

    subnet_context(subnet_id) -> {
        "subnet_id", "name", "cidr", "network", "broadcast",
        "gateways": [...], "dns": [...],               # from the effective options
        "pools": [(first_int, last_int, "10.0.0.20 - 10.0.0.199"), ...],
        "kea_host_ips": {...}, "jen_host_ips": {...},   # inside this subnet only
        "infrastructure": {ip: "gateway" | "dns" | "network" | "broadcast"
                               | "kea-server" | "jen-host"},
        "notes": "<subnet_notes row or ''>",
    }
    classify_address(ctx, ip) -> that label or None
    in_pool(ctx, ip) -> bool

The gateway and DNS come from `dhcp_options.effective_options()` (global
→ shared-network → subnet precedence, so a subnet inheriting the global
`routers` still gets it); pools from the subnet's own `pools` list (Kea
accepts `a - b` and `cidr`). The config is one cached `config-get`
against the active server (30 s — the Dashboard and Health fetch the
same thing on every render, so this never adds a call per plugin page).
Everything is best effort: a config-get that fails yields a context with
empty gateway/DNS/pools rather than an exception, so a plugin page still
renders on a Jen whose Kea is down.

Pure apart from the cached fetch and the optional `subnet_notes` read —
`subnet_context(subnet_id, dhcp4_cfg=...)` with an explicit config
touches neither Kea nor the DB (the tests use that).
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import subprocess
import threading
import time
from urllib.parse import urlparse

from jen import extensions

logger = logging.getLogger(__name__)

_CFG_TTL_S = 30.0
_cfg_cache: dict = {"at": 0.0, "cfg": None}
_cfg_lock = threading.Lock()

_HOST_IPS_TTL_S = 300.0
_host_ips_cache: dict = {"at": 0.0, "ips": set()}


def dhcp4_config(force: bool = False) -> dict | None:
    """The active server's inner `Dhcp4` map from a cached config-get, or
    None when Kea didn't answer. Never raises."""
    with _cfg_lock:
        if not force and _cfg_cache["cfg"] is not None and time.monotonic() - _cfg_cache["at"] < _CFG_TTL_S:
            return _cfg_cache["cfg"]
    cfg = None
    try:
        from jen.services import kea as _kea

        r = _kea.kea_command("config-get", server=_kea.get_active_kea_server())
        if r.get("result") == 0:
            cfg = (r.get("arguments") or {}).get("Dhcp4")
    except Exception as e:
        logger.warning(f"subnet_context: config-get failed: {e}")
    if isinstance(cfg, dict):
        with _cfg_lock:
            _cfg_cache["cfg"], _cfg_cache["at"] = cfg, time.monotonic()
        return cfg
    return None


_cfg6_cache: dict = {"at": 0.0, "cfg": None}


def dhcp6_config(force: bool = False) -> dict | None:
    """(Q283) kea-dhcp6's inner `Dhcp6` map from a cached config-get, as `dhcp4_config()` is kea-dhcp4's, or None when kea-dhcp6
    did not answer. Never raises, and never asks while IPv6 is off."""
    with _cfg_lock:
        if not force and _cfg6_cache["cfg"] is not None and time.monotonic() - _cfg6_cache["at"] < _CFG_TTL_S:
            return _cfg6_cache["cfg"]
    cfg = None
    try:
        from jen.services import kea6 as _kea6

        if not _kea6.is_ipv6_enabled():
            return None
        r = _kea6.kea6_command("config-get")
        if r.get("result") == 0:
            cfg = (r.get("arguments") or {}).get("Dhcp6")
    except Exception as e:
        logger.warning(f"subnet_context: kea-dhcp6 config-get failed: {e}")
    if isinstance(cfg, dict):
        with _cfg_lock:
            _cfg6_cache["cfg"], _cfg6_cache["at"] = cfg, time.monotonic()
        return cfg
    return None


def invalidate_config_cache() -> None:
    with _cfg_lock:
        _cfg_cache["cfg"], _cfg_cache["at"] = None, 0.0
        _cfg6_cache["cfg"], _cfg6_cache["at"] = None, 0.0


def _ip_or_none(value: str):
    try:
        return ipaddress.IPv4Address(str(value).strip())
    except (ValueError, TypeError):
        return None


def parse_pool(pool: str, network: ipaddress.IPv4Network) -> tuple[int, int, str] | None:
    """Kea pool syntax → (first, last, text). `a - b`, `a-b`, or a CIDR. The reading itself is `jen.services.pools.parse_pool` (v5.68.0-beta.18,
    Q153: one pool parser for the whole tree); this adds the canonical text the page shows."""
    from jen.services import pools as _pools

    bounds = _pools.parse_pool(pool, network)
    if bounds is None:
        return None
    first, last = bounds
    text = str(pool or "").strip()
    if "-" in text:
        return first, last, f"{ipaddress.IPv4Address(first)} - {ipaddress.IPv4Address(last)}"
    return first, last, str(ipaddress.IPv4Network(text, strict=False))


def _split_ips(data: str) -> list[str]:
    return [p.strip() for p in str(data or "").split(",") if _ip_or_none(p.strip()) is not None]


def jen_host_ips() -> set[str]:
    """This host's IPv4 addresses, best effort and cached: `ip -4 -o addr`
    when available, else whatever the hostname resolves to."""
    if time.monotonic() - _host_ips_cache["at"] < _HOST_IPS_TTL_S:
        return set(_host_ips_cache["ips"])
    ips: set[str] = set()
    for ip_bin in ("/usr/sbin/ip", "/sbin/ip", "/bin/ip", "ip"):
        try:
            out = subprocess.run([ip_bin, "-4", "-o", "addr"], capture_output=True, text=True, timeout=5)
        except Exception:
            continue
        if out.returncode != 0:
            continue
        for line in out.stdout.splitlines():
            parts = line.split()
            if "inet" in parts:
                cand = parts[parts.index("inet") + 1].split("/")[0]
                if _ip_or_none(cand) is not None:
                    ips.add(cand)
        break
    if not ips:
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                ips.add(info[4][0])
        except OSError:
            pass
    ips.discard("127.0.0.1")
    _host_ips_cache["ips"], _host_ips_cache["at"] = ips, time.monotonic()
    return set(ips)


def kea_host_ips() -> set[str]:
    """Every IP literal Jen has on file for its Kea servers — SSH host and
    the API URL hosts (hostnames aren't resolved: a DNS name in the URL
    isn't something to label an address with)."""
    ips: set[str] = set()
    for s in extensions.KEA_SERVERS:
        for key in ("ssh_host",):
            if _ip_or_none(s.get(key, "")) is not None:
                ips.add(s[key].strip())
        for key in ("api_url", "api6_url", "api_d2_url"):
            host = urlparse(s.get(key) or "").hostname or ""
            if _ip_or_none(host) is not None:
                ips.add(host)
    return ips


def subnet_context(subnet_id: int, dhcp4_cfg: dict | None = None, with_notes: bool = True) -> dict | None:
    """See the module doc. None when `subnet_id` isn't in SUBNET_MAP."""
    info = extensions.SUBNET_MAP.get(subnet_id)
    if not info:
        return None
    try:
        network = ipaddress.IPv4Network(info["cidr"], strict=False)
    except (ValueError, KeyError):
        return None

    cfg = dhcp4_cfg if dhcp4_cfg is not None else dhcp4_config()
    gateways: list[str] = []
    dns: list[str] = []
    pools: list[tuple[int, int, str]] = []
    if isinstance(cfg, dict):
        try:
            from jen.services import dhcp_options as _opts
            from jen.services import kea_config_view as _view

            for row in _opts.effective_options(cfg, subnet_id):
                if "space" in row or "classes" in row:
                    continue  # (Q291, RT, E13) a sub-option of another option space, or a value for named classes, is not the gateway or the DNS servers
                if row.get("code") == 3 or row.get("name") == "routers":
                    gateways = _split_ips(row.get("data", ""))
                elif row.get("code") == 6 or row.get("name") == "domain-name-servers":
                    dns = _split_ips(row.get("data", ""))
            found = _view.subnet4_by_id(cfg, subnet_id)
            if found:
                for p in found[0].get("pools") or []:
                    parsed = parse_pool(p.get("pool") if isinstance(p, dict) else p, network)
                    if parsed:
                        pools.append(parsed)
        except Exception as e:
            logger.warning(f"subnet_context: could not read options/pools for subnet {subnet_id}: {e}")

    def _inside(ip: str) -> bool:
        a = _ip_or_none(ip)
        return a is not None and a in network

    infra: dict[str, str] = {}
    if network.prefixlen < 31:
        infra[str(network.network_address)] = "network"
        infra[str(network.broadcast_address)] = "broadcast"
    for ip in gateways:
        if _inside(ip):
            infra.setdefault(ip, "gateway")
    for ip in dns:
        if _inside(ip):
            infra.setdefault(ip, "dns")
    kea_ips = {ip for ip in kea_host_ips() if _inside(ip)}
    for ip in kea_ips:
        infra.setdefault(ip, "kea-server")
    jen_ips = {ip for ip in jen_host_ips() if _inside(ip)}
    for ip in jen_ips:
        infra.setdefault(ip, "jen-host")

    notes = ""
    if with_notes:
        try:
            from jen.models import db as _db

            with _db.jen_db() as db, db.cursor() as cur:
                cur.execute("SELECT notes FROM subnet_notes WHERE subnet_id=%s", (subnet_id,))
                row = cur.fetchone()
                notes = (row or {}).get("notes") or ""
        except Exception:
            notes = ""

    return {
        "subnet_id": subnet_id,
        "name": info.get("name", ""),
        "cidr": str(network),
        "network": str(network.network_address),
        "broadcast": str(network.broadcast_address),
        "gateways": gateways,
        "dns": dns,
        "pools": pools,
        "kea_host_ips": kea_ips,
        "jen_host_ips": jen_ips,
        "infrastructure": infra,
        "notes": notes,
    }


def classify_address(ctx: dict, ip: str) -> str | None:
    return (ctx or {}).get("infrastructure", {}).get(str(ip).strip())


def in_pool(ctx: dict, ip: str) -> bool:
    a = _ip_or_none(ip)
    if a is None:
        return False
    n = int(a)
    return any(first <= n <= last for first, last, _text in (ctx or {}).get("pools", []))


# ── IPv6 (Q285): what Jen knows about one IPv6 subnet ────────────────────────────


def _ip6_or_none(value):
    try:
        return ipaddress.IPv6Address(str(value).strip())
    except (ValueError, TypeError):
        return None


def parse_pool6(pool, network: ipaddress.IPv6Network) -> tuple[int, int, str] | None:
    """A kea-dhcp6 address pool (`a - b`, `a-b` or a prefix) as (first, last, text), the addresses as integers and the text in
    canonical form; None for text that is not a pool or for one that lies outside `network`."""
    text = str(pool or "").strip()
    if not text:
        return None
    if "-" in text:
        first, last = (_ip6_or_none(part) for part in text.split("-", 1))
        if first is None or last is None or int(first) > int(last) or first not in network or last not in network:
            return None
        return int(first), int(last), f"{first.compressed} - {last.compressed}"
    try:
        sub = ipaddress.IPv6Network(text, strict=False)
    except ValueError:
        return None
    if not sub.subnet_of(network):
        return None
    return int(sub.network_address), int(sub.broadcast_address), sub.compressed


def parse_pd_pool6(entry) -> dict | None:
    """One entry of a subnet's `pd-pools` as `{"prefix", "prefix_len", "delegated_len", "first", "last", "text"}` (`first` and
    `last` are the pool's first and last address as integers), or None for an entry Kea would not take."""
    if not isinstance(entry, dict):
        return None
    try:
        prefix_len, delegated_len = int(entry["prefix-len"]), int(entry["delegated-len"])
        network = ipaddress.IPv6Network(f"{str(entry['prefix']).strip()}/{prefix_len}", strict=False)
    except (KeyError, TypeError, ValueError):
        return None
    if not prefix_len <= delegated_len <= 128:
        return None
    return {
        "prefix": network.network_address.compressed,
        "prefix_len": prefix_len,
        "delegated_len": delegated_len,
        "first": int(network.network_address),
        "last": int(network.broadcast_address),
        "text": f"{network.compressed} delegating /{delegated_len}",
    }


def subnet6_context(subnet6_id: int, dhcp6_cfg: dict | None = None) -> dict | None:
    """(Q285) `subnet_context` for an IPv6 subnet: what Jen knows of it, for a plugin that shows a prefix.

        {"subnet_id", "name", "cidr", "prefixlen",
         "dns": [...],                                  # the effective `dns-servers` option
         "pools": [(first_int, last_int, "a - b"), ...],     # address pools
         "pd_pools": [{"prefix", "prefix_len", "delegated_len", "first", "last", "text"}, ...],
         "kea_host_ips": {...},                         # the Kea servers' IPv6 literals inside the prefix
         "infrastructure": {address: "dns" | "kea-server"},
         "config_read": bool}                           # False: kea-dhcp6 did not answer, so pools and DNS are unknown, not none

    None while IPv6 is off in Jen and for an id that is not in the IPv6 subnet map. An IPv6 subnet has no router option (routers are
    announced on the link, not by DHCPv6) and no broadcast address, so there is no `gateways` and no `broadcast`. Addresses are in
    canonical (compressed, lower case) form. With an explicit `dhcp6_cfg` nothing is asked of Kea."""
    try:
        from jen.services import kea6 as _kea6

        if not _kea6.is_ipv6_enabled():
            return None
        sid = int(subnet6_id)
    except (TypeError, ValueError):
        return None
    info = extensions.SUBNET6_MAP.get(sid)
    if not info:
        return None
    try:
        network = ipaddress.IPv6Network(info["cidr"], strict=False)
    except (ValueError, KeyError):
        return None

    cfg = dhcp6_cfg if dhcp6_cfg is not None else dhcp6_config()
    dns: list[str] = []
    pools: list[tuple[int, int, str]] = []
    pd_pools: list[dict] = []
    config_read = False
    if isinstance(cfg, dict):
        try:
            from jen.services import dhcp_options as _opts
            from jen.services import kea_config_view as _view

            for row in _opts.effective_options(cfg, sid, family="v6"):
                if (
                    "space" not in row
                    and "classes" not in row
                    and (row.get("code") == 23 or row.get("name") == "dns-servers")
                ):
                    found_dns = (_ip6_or_none(part) for part in str(row.get("data", "")).split(","))
                    dns = [a.compressed for a in found_dns if a is not None]
            found = _view.subnet6_by_id(cfg, sid)
            if found:
                for p in found[0].get("pools") or []:
                    parsed = parse_pool6(p.get("pool") if isinstance(p, dict) else p, network)
                    if parsed:
                        pools.append(parsed)
                for p in found[0].get("pd-pools") or []:
                    parsed_pd = parse_pd_pool6(p)
                    if parsed_pd:
                        pd_pools.append(parsed_pd)
            config_read = True
        except Exception as e:
            logger.warning(f"subnet6_context: could not read options/pools for IPv6 subnet {sid}: {e}")

    infra: dict[str, str] = {}
    for ip in dns:
        if ipaddress.IPv6Address(ip) in network:
            infra.setdefault(ip, "dns")
    kea_ips = set()
    for s in extensions.KEA_SERVERS:
        hosts = [s.get("ssh_host") or ""] + [urlparse(s.get(k) or "").hostname or "" for k in ("api_url", "api6_url")]
        for host in hosts:
            a = _ip6_or_none(host)
            if a is not None and a in network:
                kea_ips.add(a.compressed)
    for ip in kea_ips:
        infra.setdefault(ip, "kea-server")

    return {
        "subnet_id": sid,
        "name": info.get("name", ""),
        "cidr": network.compressed,
        "prefixlen": network.prefixlen,
        "dns": dns,
        "pools": pools,
        "pd_pools": pd_pools,
        "kea_host_ips": kea_ips,
        "infrastructure": infra,
        "config_read": config_read,
    }

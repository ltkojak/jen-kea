"""
tests/e2e/demo_data.py
────────────────────────
v5.54.0-era (Q62) — a fictional-by-construction homelab dataset for the docs
screenshot pass (tests/e2e/test_docs_screenshots.py). Selected with
JEN_E2E_DATASET=demo (tests/e2e/conftest.py); the default e2e run never
imports this module, so the 22 existing journeys — which depend on
E2E_SUBNETS' ids 1/2 and the Office/Guest names — never see it.

Every function here is pure (returns rows; takes a seeded `random.Random` so
the pictures come out the same run to run — seed 20260921, this Q's date).
`seed(conn)` is the one function with a side effect: it writes the rows this
module builds into an already-connected, already-migrated jen_test database
(jen_test serves as both jen_db and kea_db in tests — see CLAUDE.md).

Nothing here is a real network. Hostnames are things, never people
(`living-room-tv`, not a name); FORBIDDEN below is what
test_docs_screenshots.py's leak guard checks every captured page's text
against — every marker the maintainer gave as identifying their own network.
"""

from __future__ import annotations

import os
import random
from datetime import datetime, timedelta, timezone

# ── Subnets — obviously not the maintainer's (10.20.x.0/24, not their real
# range), named for what they are rather than copying Office/Guest. ─────────
SUBNETS = {
    10: {"name": "Production", "cidr": "10.20.10.0/24"},
    30: {"name": "IoT", "cidr": "10.20.30.0/24"},
    50: {"name": "Guest", "cidr": "10.20.50.0/24"},
    90: {"name": "Lab", "cidr": "10.20.90.0/24"},
}
SUBNET_ROUTERS = {sid: f"{info['cidr'].rsplit('.', 1)[0]}.1" for sid, info in SUBNETS.items()}
SUBNET_DNS = dict.fromkeys(SUBNETS, "10.20.10.53,9.9.9.9")
SUBNET_POOL_RANGE = dict.fromkeys(SUBNETS, (100, 220))
# 1 day / 7 days / 8 hours / 1 day, in seconds — Production/Lab renew daily,
# IoT (rarely moves) gets a week, Guest (turns over fast) gets 8 hours.
SUBNET_VALID_LIFETIME = {10: 86400, 30: 604800, 50: 28800, 90: 86400}

# Active-lease counts per subnet — about 45 total, Production heaviest.
LEASE_COUNTS = {10: 22, 30: 14, 50: 5, 90: 4}

# Real, public OUI prefixes — verified present in jen/services/oui_db.json
# (grep it before changing any of these; swap in another vendor's real
# prefix from that file if one of these is ever removed from it). Apple,
# Samsung, Amazon and Intel's prefixes named in the original spec weren't in
# the bundled DB, so these are different real prefixes for the same vendors.
VENDOR_PREFIXES = {
    "Apple": "00:03:93",
    "Samsung": "00:00:f0",
    "Raspberry Pi": "b8:27:eb",
    "Espressif": "24:6f:28",
    "Amazon": "00:bb:3a",
    "Roku": "b0:a7:37",
    "Intel": "00:02:b3",
    # v5.56.1 (Q68e) — added so every hostname below can carry a vendor
    # that actually makes sense for what it is (a printer badged Roku,
    # an AP badged Amazon), instead of one picked independently at
    # random. Every prefix re-verified present in oui_db.json (2026-09-22).
    "Brother Printer": "00:1b:a9",
    "Ubiquiti": "00:15:6d",
    "Google": "00:1a:11",
    "Sonos": "00:0e:58",
    "Synology": "00:11:32",
    "Nest": "18:b4:30",
    "Dell": "00:06:5b",
    "Lenovo": "04:7d:7b",
    "VMware": "00:0c:29",
    "TP-Link": "00:1d:0f",
}

# Things, never people. v5.56.1 (Q68e): each hostname is paired with the
# vendor that plausibly made it — a printer's OUI badges as a printer
# vendor, an access point as a networking vendor — rather than a vendor
# picked independently at random (which produced "printer-office" badged
# Roku, an AP badged Amazon).
HOSTNAMES = [
    ("living-room-tv", "Roku"),
    ("kitchen-display", "Google"),
    ("hallway-thermostat", "Nest"),
    ("printer-2f", "Brother Printer"),
    ("nas-01", "Synology"),
    ("cam-driveway", "TP-Link"),
    ("esp-garage-01", "Espressif"),
    ("pixel-guest", "Google"),
    ("lab-pve-01", "VMware"),
    ("bedroom-speaker", "Sonos"),
    ("office-desktop", "Dell"),
    ("kids-tablet", "Amazon"),
    ("garage-door", "Espressif"),
    ("doorbell-front", "Amazon"),
    ("patio-cam", "TP-Link"),
    ("esp-mailbox", "Espressif"),
    ("shop-vac-plug", "Espressif"),
    ("guest-phone-1", "Samsung"),
    ("guest-laptop", "Lenovo"),
    ("lab-switch-01", "Ubiquiti"),
    ("lab-nas-backup", "Synology"),
    ("office-laptop", "Dell"),
    ("upstairs-ap", "Ubiquiti"),
    ("downstairs-ap", "Ubiquiti"),
    ("media-server", "Synology"),
    ("printer-office", "Brother Printer"),
    ("esp-sensor-attic", "Espressif"),
    ("thermostat-upstairs", "Nest"),
    ("cam-backyard", "TP-Link"),
    ("roku-livingroom", "Roku"),
    ("sonos-kitchen", "Sonos"),
    ("raspberrypi-dns", "Raspberry Pi"),
    ("vpn-router", "Ubiquiti"),
    ("switch-core", "Ubiquiti"),
    ("ups-monitor", "Intel"),
    ("esp-plant-sensor", "Espressif"),
    ("office-phone", "Apple"),
    ("lab-esxi-01", "VMware"),
    ("lab-truenas", "Intel"),
    ("kids-console", "Samsung"),
    ("work-laptop", "Lenovo"),
    ("conference-cam", "TP-Link"),
    ("printer-lab", "Brother Printer"),
    ("guest-tablet", "Amazon"),
    ("esp-doorlock", "Espressif"),
]

RESERVATION_NOTES = [
    "Front desk printer",
    "Rack 1 U4",
    "Do not DHCP-expire — static service",
    "Conference room B",
    "Backup target",
    "Core switch mgmt",
    "Security cam PoE",
    "NAS — media share",
    "VPN gateway",
    "Lab hypervisor host",
    "Guest kiosk",
    "Reception display",
]

# The markers every captured screenshot's text is checked against. Fail closed: if any of
# these appears, the dataset stopped being fictional somewhere and the run must not upload
# the picture.
#
# v5.65.8 (Q97 k): the committed list holds only the GENERIC marker (the maintainer's real
# address range). The personal names - family first names, surname, domain - used to be spelled
# out here, which published in a public repo exactly what the guard exists to keep out of a
# picture. They now come from the CI secret JEN_DOCS_FORBIDDEN (comma-separated), appended
# when present. (`git log` keeps the old file; history is not rewritten.)
GENERIC_FORBIDDEN = ("10.10.",)


def _secret_markers(raw: str | None = None) -> tuple:
    raw = os.environ.get("JEN_DOCS_FORBIDDEN", "") if raw is None else raw
    return tuple(m.strip().lower() for m in raw.split(",") if m.strip())


FORBIDDEN = GENERIC_FORBIDDEN + _secret_markers()

ALERT_KINDS = ("kea_up", "new_lease", "new_reservation", "new_device", "daily_summary", "kea_down")


def _mac(rng: random.Random, vendor: str) -> str:
    prefix = VENDOR_PREFIXES[vendor]
    tail = ":".join(f"{rng.randint(0, 255):02x}" for _ in range(3))
    return f"{prefix}:{tail}"


def _hex(mac: str) -> str:
    return mac.replace(":", "").upper()


def active_leases(rng: random.Random | None = None) -> list[dict]:
    """~45 active leases across the four subnets (LEASE_COUNTS), each a
    distinct fictional device with a hostname from HOSTNAMES, a vendor MAC,
    and an `obtained` timestamp within the subnet's own valid-lifetime."""
    rng = rng or random.Random(20260921)
    names = list(HOSTNAMES)
    rng.shuffle(names)
    rows = []
    name_i = 0
    for sid, count in LEASE_COUNTS.items():
        lo, _hi = SUBNET_POOL_RANGE[sid]
        base = SUBNETS[sid]["cidr"].rsplit(".", 1)[0]
        lifetime = SUBNET_VALID_LIFETIME[sid]
        for i in range(count):
            hostname, vendor = names[name_i % len(names)]
            name_i += 1
            age = rng.uniform(0.05, 0.9) * lifetime  # how far into its lease it already is
            rows.append(
                {
                    "ip": f"{base}.{lo + i}",
                    "mac": _mac(rng, vendor),
                    "vendor": vendor,
                    "hostname": hostname,
                    "subnet_id": sid,
                    "valid_lifetime": lifetime,
                    "age_seconds": int(age),
                }
            )
    return rows


def featured_client() -> dict:
    """The one client the Investigation screenshot (docs/images/investigate-client.png, the README's first image) is of:
    the first Production lease, which seed() ALSO gives a reservation and the first new-lease alert names — so its
    Overview shows a lease, a reservation, a device and a last alert at once."""
    return next(lease for lease in active_leases(random.Random(20260921)) if lease["subnet_id"] == 10)


def client_classes() -> list[dict]:
    """The ONE client class the demo dataset's fake Kea config carries (Q209), so the Explain capture
    (docs/images/explain.png) has a class step to show: it tests the one input the featured client has, its hostname's
    first word, in the form Jen's own rule builder writes (`kea_classes.build_expression`, so Explain can evaluate it).
    Only the demo config gets it (tests/e2e/conftest.py::fake_kea); the default dataset's config has no
    `client-classes`, and the 22 journeys that depend on subnets 1 and 2 never see it."""
    from jen.services import kea_classes

    first_word = featured_client()["hostname"].split("-", 1)[0]
    test = kea_classes.build_expression([{"field": "hostname", "op": "starts_with", "value": first_word}])
    return [{"name": f"{first_word}-devices", "test": test}]


def reservations(rng: random.Random | None = None, count: int = 30) -> list[dict]:
    """~30 reservations, spread across subnets in proportion to their lease
    counts, about a dozen carrying a `notes` value."""
    rng = rng or random.Random(20260921)
    leased = {r["hostname"] for r in active_leases(rng=random.Random(20260921))}
    names = [n for n in HOSTNAMES if n[0] not in leased]
    if not names:
        names = list(HOSTNAMES)
    weights = list(LEASE_COUNTS.values())
    subnet_ids = list(LEASE_COUNTS)
    total_weight = sum(weights)
    rows = []
    notes_left = 12
    # every third reservation is of a client that holds its reserved address right now (the featured client's own
    # reservation is added by seed()), so the dashboard's "Reserved" (active leases held by a reservation) is not 2 of 31
    featured_mac = featured_client()["mac"]
    holders = [lease for lease in active_leases(rng=random.Random(20260921)) if lease["mac"] != featured_mac]
    for i in range(count):
        # proportional-to-lease-count subnet pick, deterministic under the seeded rng
        pick = rng.uniform(0, total_weight)
        acc = 0
        sid = subnet_ids[-1]
        for s, w in zip(subnet_ids, weights, strict=True):
            acc += w
            if pick <= acc:
                sid = s
                break
        lo, hi = SUBNET_POOL_RANGE[sid]
        base = SUBNETS[sid]["cidr"].rsplit(".", 1)[0]
        # reservations live past the dynamic pool's low end, out of the active-lease range above
        offset = hi - (i % (hi - lo - LEASE_COUNTS[sid] - 5)) if hi - lo > LEASE_COUNTS[sid] + 5 else lo + 40 + i
        hostname, vendor = names[i % len(names)]
        has_notes = notes_left > 0 and rng.random() < 0.5
        if has_notes:
            notes_left -= 1
        mac = _mac(
            rng, vendor
        )  # drawn for every row, held or not: the sequence the other rows' addresses come from stays as it was
        if i % 3 == 0:
            held = holders[(i * 4) % len(holders)]
            rows.append(
                {
                    "ip": held["ip"],
                    "mac": held["mac"],
                    "hostname": held["hostname"],
                    "subnet_id": held["subnet_id"],
                    "notes": RESERVATION_NOTES[i % len(RESERVATION_NOTES)] if has_notes else "",
                }
            )
            continue
        rows.append(
            {
                "ip": f"{base}.{max(lo, min(offset, 253))}",
                "mac": mac,
                "hostname": hostname,
                "subnet_id": sid,
                "notes": RESERVATION_NOTES[i % len(RESERVATION_NOTES)] if has_notes else "",
            }
        )
    return rows


def devices(rng: random.Random | None = None) -> list[dict]:
    """~40 devices (jen's own inventory table): every active-lease MAC plus a
    handful seen before but not currently leased, first_seen/last_seen spread
    over the last 30 days so Top Active Devices has something to rank."""
    from jen.services.fingerprint import lookup_oui

    rng = rng or random.Random(20260921)
    now = datetime.now(timezone.utc)
    seen: dict[str, dict] = {}
    for lease in active_leases(rng=random.Random(20260921)):
        mfr, dtype, dicon = lookup_oui(lease["mac"])
        last_seen = now - timedelta(minutes=rng.randint(0, 45))
        seen[lease["mac"]] = {
            "mac": lease["mac"],
            "device_name": lease["hostname"],
            "last_ip": lease["ip"],
            "last_hostname": lease["hostname"],
            "last_subnet_id": lease["subnet_id"],
            "manufacturer": mfr,
            "device_type": dtype,
            "device_icon": dicon,
            "first_seen": now - timedelta(days=rng.uniform(1, 29)),
            "last_seen": last_seen,
        }
    # a handful of "seen before, not leased right now" devices to round out to ~40
    extra_needed = max(0, 40 - len(seen))
    for i in range(extra_needed):
        hostname, vendor = HOSTNAMES[(i * 3 + 7) % len(HOSTNAMES)]
        mac = _mac(rng, vendor)
        sid = list(SUBNETS)[i % len(SUBNETS)]
        base = SUBNETS[sid]["cidr"].rsplit(".", 1)[0]
        mfr, dtype, dicon = lookup_oui(mac)
        seen[mac] = {
            "mac": mac,
            "device_name": hostname,
            "last_ip": f"{base}.{50 + i}",
            "last_hostname": hostname,
            "last_subnet_id": sid,
            "manufacturer": mfr,
            "device_type": dtype,
            "device_icon": dicon,
            "first_seen": now - timedelta(days=rng.uniform(2, 30)),
            "last_seen": now - timedelta(days=rng.uniform(1, 6)),
        }
    return list(seen.values())


def lease_history_rows(rng: random.Random | None = None, days: int = 30) -> list[dict]:
    """30 days x 4 subnets at the 30-minute snapshot interval Health/Reports
    read (jen.services.health.lease_history_window): a gentle daily sine plus
    seeded noise, IoT trending slowly upward so the pool-exhaustion forecast
    (Q35) has a real rising trend to draw a dashed projection for, and
    Production trending downward (v5.67.0-beta.12, Q124) so the Reports page
    also shows the projection a FALLING trend gets — Guest and Lab stay flat."""
    rng = rng or random.Random(20260921)
    now = datetime.now(timezone.utc)
    rows = []
    points_per_day = 48  # every 30 minutes
    for sid in SUBNETS:
        lo, hi = SUBNET_POOL_RANGE[sid]
        pool_size = hi - lo
        base_active = LEASE_COUNTS[sid]
        rising = sid == 30  # IoT
        falling = sid == 10  # Production
        for day in range(days, 0, -1):
            for p in range(points_per_day):
                ts = now - timedelta(days=day, minutes=(points_per_day - p) * 30)
                hour = ts.hour + ts.minute / 60.0
                daily = 1.0 + 0.35 * (0.5 - abs((hour - 12) / 24))  # busier at midday
                trend = 1.0 + (0.5 * (days - day) / days if rising else -0.4 * (days - day) / days if falling else 0.0)
                noise = rng.uniform(-1, 1)
                active = max(1, int(base_active * daily * trend + noise))
                active = min(active, pool_size - 2)
                dynamic = max(0, active - max(1, active // 4))
                reserved = active - dynamic
                rows.append(
                    {
                        "subnet_id": sid,
                        "snapshot_time": ts,
                        "active_leases": active,
                        "dynamic_leases": dynamic,
                        "reserved_leases": reserved,
                        "pool_size": pool_size,
                    }
                )
    return rows


def alert_log_rows(rng: random.Random | None = None) -> list[dict]:
    """Ten rows over the last day: kea up, four new-lease, two
    new-reservation, one new-device, a daily summary, and a kea down->up
    pair — the standardized alert kinds (jen/services/alerts.py)."""
    rng = rng or random.Random(20260921)
    now = datetime.now(timezone.utc)
    kinds = (
        "kea_down",
        "kea_up",
        "new_lease",
        "new_lease",
        "new_lease",
        "new_lease",
        "reservation_added",
        "reservation_added",
        "new_device",
        "daily_summary",
    )
    rows = []
    named = False
    for i, kind in enumerate(kinds):
        message = f"{kind.replace('_', ' ').title()} alert"
        if kind == "new_lease" and not named:
            named = True
            featured = featured_client()
            message = f"IP: {featured['ip']}\nMAC: {featured['mac']}\nHostname: {featured['hostname']}"
        rows.append(
            {
                "channel_type": "telegram",
                "alert_type": kind,
                "message": message,
                "status": "ok",
                "error": "",
                "sent_at": now - timedelta(minutes=rng.randint(5, 1400) + i),
            }
        )
    return rows


def server_stats_rows() -> list[dict]:
    """Two snapshots (the minimum the Q42 packet-health assessment needs for
    a delta), five minutes apart, with clean-looking climbing counters."""
    now = datetime.now(timezone.utc)
    early = {
        "pkt4-received": 4200,
        "pkt4-offer-sent": 2000,
        "pkt4-ack-sent": 4150,
        "pkt4-nak-sent": 3,
        "pkt4-receive-drop": 0,
        "pkt4-parse-failed": 0,
    }
    # a counter at zero stays at zero: "+ 5" on the two drop counters read as 11% of packets dropped
    later = {k: v + int(v * 0.02) + (5 if v else 0) for k, v in early.items()}
    later["pkt4-nak-sent"] = early["pkt4-nak-sent"] + 1
    return [
        {"snapshot_time": now - timedelta(minutes=5), "stats": early},
        {"snapshot_time": now, "stats": later},
    ]


#: What the demo Kea answers to `version-get`: a version Jen supports (the README says 3.0 and later).
KEA_VERSION = "3.0.5"


def kea_stores() -> dict:
    """Where the demo Kea says it keeps its data, and the hook libraries it loads: what a Kea on MySQL with the
    reservation commands says, which is the install the demo database stands for. Without these the fake Kea reads as
    one with a lease file and no hooks, and Health puts two red rows at the top of the dashboard capture. No password:
    Jen keeps none of these sections (`kea_store.facts.detect`)."""
    return {
        "lease-database": {"type": "mysql", "name": "kea", "host": "127.0.0.1"},
        "hosts-database": {"type": "mysql", "name": "kea", "host": "127.0.0.1"},
        "hooks-libraries": [
            {"library": "/usr/lib/x86_64-linux-gnu/kea/hooks/libdhcp_host_cmds.so"},
            {"library": "/usr/lib/x86_64-linux-gnu/kea/hooks/libdhcp_lease_cmds.so"},
        ],
    }


def dashboard_prefs_v2() -> dict:
    """The Q61 v2 shape: Total Summary first, then Subnet Statistics, the
    Forecast and Packet Health catalog widgets at half width, Recently
    Issued Leases, Server Status, Alert Summary; subnets in the order
    Production, IoT, Guest, Lab, nothing hidden."""
    return {
        "v": 2,
        "panels": [
            {"id": "totals", "w": "full"},
            {"id": "subnet_stats", "w": "full"},
            {"id": "forecast", "w": "half"},
            {"id": "packet_health", "w": "half"},
            {"id": "recent_leases", "w": "full"},
            {"id": "server_status", "w": "half"},
            {"id": "alert_summary", "w": "half"},
        ],
        "subnets": {"order": [10, 30, 50, 90], "pinned": [], "hidden": []},
        "compact": False,
    }


# ── (Q286, lane T) The same homelab's IPv6 side. Only the GUI tour turns it on
# (tests/e2e/test_gui_tour.py): the journeys and the documentation screenshots
# keep IPv6 off, so their pages are what they were. Two subnets carry the ids of
# the IPv4 subnets they are paired with: an IPv6 id is a numbering of its own,
# and the pages must say which family they mean. Addresses are 2001:db8::/32. ──
SUBNETS6 = {
    10: {"name": "Production v6", "cidr": "2001:db8:10::/64", "paired_subnet4_id": 10},
    30: {"name": "IoT v6", "cidr": "2001:db8:30::/64", "paired_subnet4_id": 30},
}
LEASE6_COUNTS = {10: 8, 30: 4}
#: the address and the key of the one reserved IPv6 client the tour opens (a DUID-LL of its own, no real hardware)
FEATURED6_DUID = "00030001025a10000001"
FEATURED6_ADDRESS = "2001:db8:10::10"
FEATURED6_PREFIX = "2001:db8:1000::"
FEATURED6_KEY = f"6~10~duid~{FEATURED6_DUID}"


def duid6(n: int) -> str:
    """The DUID of the n-th fictional IPv6 client (a DUID-LL with a locally administered MAC)."""
    return f"00030001025a20{n:06x}"


def leases6() -> list[dict]:
    """The active IPv6 leases: the featured client first, then a handful in each subnet."""
    rows = [
        {
            "address": FEATURED6_ADDRESS,
            "duid": FEATURED6_DUID,
            "subnet_id": 10,
            "hostname": "nas-01",
            "iaid": 1,
            "lease_type": 0,
            "prefix_len": 128,
        }
    ]
    n = 0
    for sid, count in LEASE6_COUNTS.items():
        for i in range(count):
            n += 1
            rows.append(
                {
                    "address": f"2001:db8:{sid}::1{i:02x}",
                    "duid": duid6(n),
                    "subnet_id": sid,
                    "hostname": HOSTNAMES[(n * 5) % len(HOSTNAMES)][0],
                    "iaid": n + 1,
                    "lease_type": 0,
                    "prefix_len": 128,
                }
            )
    rows.append(
        {
            "address": "2001:db8:1001::",
            "duid": duid6(1),
            "subnet_id": 10,
            "hostname": "lab-pve-01",
            "iaid": 100,
            "lease_type": 2,
            "prefix_len": 64,
        }
    )
    return rows


def reservations6() -> list[dict]:
    return [
        {
            "duid": FEATURED6_DUID,
            "subnet_id": 10,
            "hostname": "nas-01",
            "address": FEATURED6_ADDRESS,
            "prefix": FEATURED6_PREFIX,
        },
        {"duid": duid6(3), "subnet_id": 30, "hostname": "cam-driveway", "address": "2001:db8:30::20", "prefix": ""},
    ]


def kea6_config() -> dict:
    """The Dhcp6 section the demo kea-dhcp6 answers `config-get` with: the two subnets (one in a shared network), a delegated-prefix pool, options at
    three levels, a client class and the loggers, so every IPv6 page has something to draw."""

    def subnet(sid: int) -> dict:
        base = f"2001:db8:{sid}::"
        return {
            "id": sid,
            "subnet": SUBNETS6[sid]["cidr"],
            "interface": "eth0",
            "pools": [{"pool": f"{base}100 - {base}1ff"}],
            "option-data": [{"name": "dns-servers", "code": 23, "data": "2001:db8:10::53"}],
        }

    first = subnet(10)
    first["pd-pools"] = [{"prefix": "2001:db8:1000::", "prefix-len": 48, "delegated-len": 64}]
    return {
        "valid-lifetime": 7200,
        "preferred-lifetime": 3600,
        "renew-timer": 1800,
        "rebind-timer": 2880,
        "interfaces-config": {"interfaces": ["eth0"]},
        "lease-database": {"type": "mysql", "name": "kea", "host": "127.0.0.1"},
        "hosts-database": {"type": "mysql", "name": "kea", "host": "127.0.0.1"},
        "hooks-libraries": [
            {"library": "/usr/lib/x86_64-linux-gnu/kea/hooks/libdhcp_host_cmds.so"},
            {"library": "/usr/lib/x86_64-linux-gnu/kea/hooks/libdhcp_lease_cmds.so"},
        ],
        "option-data": [{"name": "domain-search", "code": 24, "data": "home.example"}],
        "client-classes": [{"name": "pxe-v6", "test": "option[16].exists"}],
        "subnet6": [first],
        "shared-networks": [{"name": "iot-wifi", "interface": "eth0", "subnet6": [subnet(30)]}],
    }


def seed6(conn) -> None:
    """The IPv6 leases and reservations, into the Kea tables of jen_test (`lease6`, `hosts` + `ipv6_reservations`)."""
    import ipaddress

    with conn.cursor() as cur:
        cur.execute("DELETE FROM lease6")
        cur.execute("DELETE FROM ipv6_reservations")
        cur.execute("DELETE FROM hosts WHERE dhcp6_subnet_id IS NOT NULL AND dhcp4_subnet_id IS NULL")
        for lease in leases6():
            cur.execute(
                "INSERT INTO lease6 (address, duid, valid_lifetime, expire, subnet_id, pref_lifetime, lease_type, iaid, "
                "prefix_len, hostname, hwaddr, state) VALUES (%s, %s, 7200, DATE_ADD(NOW(), INTERVAL 5 HOUR), %s, 3600, "
                "%s, %s, %s, %s, NULL, 0)",
                (
                    ipaddress.IPv6Address(lease["address"]).packed,
                    bytes.fromhex(lease["duid"]),
                    lease["subnet_id"],
                    lease["lease_type"],
                    lease["iaid"],
                    lease["prefix_len"],
                    lease["hostname"],
                ),
            )
        for res in reservations6():
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp6_subnet_id, hostname) "
                "VALUES (%s, 1, %s, %s)",
                (bytes.fromhex(res["duid"]), res["subnet_id"], res["hostname"]),
            )
            host_id = cur.lastrowid
            cur.execute(
                "INSERT INTO ipv6_reservations (address, prefix_len, type, host_id) VALUES (%s, 128, 0, %s)",
                (ipaddress.IPv6Address(res["address"]).packed, host_id),
            )
            if res["prefix"]:
                cur.execute(
                    "INSERT INTO ipv6_reservations (address, prefix_len, type, host_id) VALUES (%s, 64, 2, %s)",
                    (ipaddress.IPv6Address(res["prefix"]).packed, host_id),
                )
    conn.commit()


def seed_ipam6(cur) -> None:
    """A few IPAM Lite entries of the IPv6 subnets (`family` 6): the prefix view lists them beside Kea's leases and reservations."""
    cur.execute("DELETE FROM ipam_static_entries WHERE family=6")
    rows = [
        ("2001:db8:10::1", 10, "Core router", "Network", "static", None),
        ("2001:db8:10::53", 10, "Resolver", "Network", "static", None),
        (FEATURED6_ADDRESS, 10, "Rack NAS", "Storage", "static", FEATURED6_DUID),
        ("2001:db8:30::5", 30, "Hub (planned)", "IoT", "planned", None),
    ]
    for ip, sid, label, owner, status, duid in rows:
        cur.execute(
            "INSERT INTO ipam_static_entries (ip, subnet_kind, subnet_id, family, label, owner, entry_status, is_static, duid) "
            "VALUES (%s, 'kea', %s, 6, %s, %s, %s, 1, %s)",
            (ip, sid, label, owner, status, duid),
        )


def seed(conn) -> None:
    """Write every row this module builds into `conn` (an already-connected,
    already-migrated jen_test database — jen_test serves as both jen_db and
    kea_db in tests, so one connection reaches every table here). Called
    from tests/e2e/conftest.py's live_server fixture, after _seed_users(),
    only when JEN_E2E_DATASET=demo."""
    import json as _json

    with conn.cursor() as cur:
        for lease in active_leases(random.Random(20260921)):
            cur.execute(
                "INSERT INTO lease4 (address, hwaddr, valid_lifetime, expire, subnet_id, hostname, state) "
                "VALUES (INET_ATON(%s), UNHEX(%s), %s, DATE_ADD(NOW(), INTERVAL %s SECOND), %s, %s, 0)",
                (
                    lease["ip"],
                    _hex(lease["mac"]),
                    lease["valid_lifetime"],
                    lease["valid_lifetime"] - lease["age_seconds"],
                    lease["subnet_id"],
                    lease["hostname"],
                ),
            )
        for res in reservations(random.Random(20260921)):
            cur.execute(
                "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
                "VALUES (UNHEX(%s), 0, %s, INET_ATON(%s), %s)",
                (_hex(res["mac"]), res["subnet_id"], res["ip"], res["hostname"]),
            )
            if res["notes"]:
                cur.execute(
                    "INSERT INTO reservation_notes (host_id, notes) VALUES (LAST_INSERT_ID(), %s)",
                    (res["notes"],),
                )
        # the featured client (see featured_client) is also reserved at the address it holds
        featured = featured_client()
        cur.execute(
            "INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname) "
            "VALUES (UNHEX(%s), 0, %s, INET_ATON(%s), %s)",
            (_hex(featured["mac"]), featured["subnet_id"], featured["ip"], featured["hostname"]),
        )
        for dev in devices(random.Random(20260921)):
            cur.execute(
                "INSERT INTO devices (mac, device_name, last_ip, last_hostname, last_subnet_id, "
                "manufacturer, device_type, device_icon, first_seen, last_seen) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (
                    dev["mac"],
                    dev["device_name"],
                    dev["last_ip"],
                    dev["last_hostname"],
                    dev["last_subnet_id"],
                    dev["manufacturer"],
                    dev["device_type"],
                    dev["device_icon"],
                    dev["first_seen"],
                    dev["last_seen"],
                ),
            )
        # 30 days x 4 subnets x 48 snapshots/day (~5,760 rows) — one round trip via
        # executemany rather than one per row, which measurably slows the e2e job.
        history_rows = lease_history_rows(random.Random(20260921))
        cur.executemany(
            "INSERT INTO lease_history (subnet_id, snapshot_time, active_leases, dynamic_leases, "
            "reserved_leases, pool_size, pool_used) VALUES (%s, %s, %s, %s, %s, %s, %s)",
            [
                (
                    r["subnet_id"],
                    r["snapshot_time"],
                    r["active_leases"],
                    r["dynamic_leases"],
                    r["reserved_leases"],
                    r["pool_size"],
                    r["active_leases"],  # the demo network has no lease outside its pools: pool use == active
                )
                for r in history_rows
            ],
        )
        for row in alert_log_rows(random.Random(20260921)):
            cur.execute(
                "INSERT INTO alert_log (channel_type, alert_type, message, status, error, sent_at) "
                "VALUES (%s, %s, %s, %s, %s, %s)",
                (row["channel_type"], row["alert_type"], row["message"], row["status"], row["error"], row["sent_at"]),
            )
        for row in server_stats_rows():
            cur.execute(
                "INSERT INTO server_stats (server_id, snapshot_time, stats) VALUES (1, %s, %s)",
                (row["snapshot_time"], _json.dumps(row["stats"])),
            )
        cur.execute("SELECT id FROM users WHERE username='admin'")
        admin_id = cur.fetchone()["id"]
        prefs = _json.dumps(dashboard_prefs_v2())
        cur.execute(
            "INSERT INTO dashboard_prefs (user_id, widgets) VALUES (%s, %s) ON DUPLICATE KEY UPDATE widgets=%s",
            (admin_id, prefs, prefs),
        )
    conn.commit()

"""
jen/services/device_duids.py
────────────────────────────
(Q278) Which DUID belongs to which device. Pure SQL over `jen_db()`: no Kea is asked here.

An IPv6 client is named by its DUID (RFC 8415). Jen's device inventory is named by a MAC (`devices.mac`). The table `device_duids`
(migration 45) joins the two:

* `captured`: kea-dhcp6 recorded a hardware address on a lease of that DUID, and that hardware address is a device. The pair is
  remembered (`learn`), so a later lease of the same DUID that has no hardware address still lands on the device.
* `manual`: an administrator linked the DUID to a device (`link`). A manual link is never overwritten by what Kea captures.

A MAC that can be read out of a DUID-LL or DUID-LLT (`kea_store.lease6.mac_from_duid`) is Jen's own reading, not Kea's, and is never
written here by Jen alone: the Devices page OFFERS it and an administrator clicks.

A DUID is stored as lowercase hexadecimal with no separator, 2 to 260 characters (130 octets at most); a MAC as `aa:bb:cc:dd:ee:ff`.
"""

import logging
import re

import jen.models.db as __db

logger = logging.getLogger(__name__)

CHUNK = 500
SOURCES = ("captured", "manual")
_DUID_RE = re.compile(r"^[0-9a-f]{2,260}$")
_MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


def normalize(duid) -> str:
    """The DUID as the table keeps it: lowercase hex, colons and spaces removed. "" for anything that is not 2 to 260 hex characters of
    even length."""
    text = str(duid or "").replace(":", "").replace(" ", "").lower()
    if len(text) % 2 or not _DUID_RE.match(text):
        return ""
    return text


def normalize_mac(mac) -> str:
    """`aa:bb:cc:dd:ee:ff` (lowercase) for a six-byte MAC written with colons; "" for anything else."""
    text = str(mac or "").strip().lower()
    return text if _MAC_RE.match(text) else ""


def _chunks(items):
    items = list(items)
    for start in range(0, len(items), CHUNK):
        yield items[start : start + CHUNK]


def known_macs(macs) -> set:
    """Which of `macs` are a row of `devices`."""
    wanted = sorted({normalize_mac(m) for m in macs or ()} - {""})
    found = set()
    if not wanted:
        return found
    with __db.jen_db() as db, db.cursor() as cur:
        for part in _chunks(wanted):
            cur.execute(f"SELECT mac FROM devices WHERE mac IN ({','.join(['%s'] * len(part))})", part)  # nosec B608 - %s placeholders only
            found.update(row["mac"].lower() for row in cur.fetchall())
    return found


def devices_by_mac(macs) -> dict:
    """{mac: {"id", "mac", "device_name", "last_subnet_id"}} for each of `macs` that is a row of `devices`. One query per 500."""
    wanted = sorted({normalize_mac(m) for m in macs or ()} - {""})
    found = {}
    if not wanted:
        return found
    with __db.jen_db() as db, db.cursor() as cur:
        for part in _chunks(wanted):
            cur.execute(
                f"SELECT id, mac, device_name, last_subnet_id FROM devices WHERE mac IN ({','.join(['%s'] * len(part))})",  # nosec B608 - %s placeholders only
                part,
            )
            for row in cur.fetchall():
                found[row["mac"].lower()] = row
    return found


def links_for(duids) -> dict:
    """{duid: {"mac", "source"}} for each of `duids` (any spelling) that is linked. One query per 500 DUIDs."""
    wanted = sorted({normalize(d) for d in duids or ()} - {""})
    out = {}
    if not wanted:
        return out
    with __db.jen_db() as db, db.cursor() as cur:
        for part in _chunks(wanted):
            cur.execute(
                f"SELECT duid, mac, source FROM device_duids WHERE duid IN ({','.join(['%s'] * len(part))})",  # nosec B608 - %s placeholders only
                part,
            )
            for row in cur.fetchall():
                out[row["duid"]] = {"mac": row["mac"], "source": row["source"]}
    return out


def macs_for(duids) -> dict:
    """{duid: mac} for each of `duids` (any spelling) that is linked; the key is the normalized DUID."""
    return {duid: link["mac"] for duid, link in links_for(duids).items()}


def links_of(mac) -> list:
    """[{"duid", "mac", "source"}, ...] for every DUID linked to `mac`, oldest first. One query."""
    want = normalize_mac(mac)
    if not want:
        return []
    with __db.jen_db() as db, db.cursor() as cur:
        cur.execute("SELECT duid, mac, source FROM device_duids WHERE mac=%s ORDER BY first_seen, duid", (want,))
        return [{"duid": row["duid"], "mac": row["mac"], "source": row["source"]} for row in cur.fetchall()]


def duids_of(mac) -> list:
    """The DUIDs linked to `mac`, oldest first."""
    return [link["duid"] for link in links_of(mac)]


def learn(pairs) -> int:
    """Remember the DUID and hardware address kea-dhcp6 captured together. `pairs` is `(duid, mac)`. Only a pair whose MAC is a row of
    `devices` is learned. A row whose source is `manual` is never touched. A `captured` row for the same MAC has its `last_seen`
    moved; one for another MAC (a DUID that moved to another interface: the newest capture wins) is changed to the new MAC, with
    `last_seen`, and one INFO line says so. Returns the number of pairs written (new or refreshed)."""
    wanted = {}
    for duid, mac in pairs or ():
        key, value = normalize(duid), normalize_mac(mac)
        if key and value:
            wanted[key] = value  # the last capture of a DUID in one call wins
    if not wanted:
        return 0
    devices = known_macs(wanted.values())
    wanted = {duid: mac for duid, mac in wanted.items() if mac in devices}
    if not wanted:
        return 0
    written = 0
    with __db.jen_db() as db, db.cursor() as cur:
        for part in _chunks(sorted(wanted)):
            cur.execute(
                f"SELECT duid, mac, source FROM device_duids WHERE duid IN ({','.join(['%s'] * len(part))})",  # nosec B608 - %s placeholders only
                part,
            )
            have = {row["duid"]: row for row in cur.fetchall()}
            for duid in part:
                mac = wanted[duid]
                row = have.get(duid)
                if row is None:
                    cur.execute("INSERT INTO device_duids (duid, mac, source) VALUES (%s, %s, 'captured')", (duid, mac))
                elif row["source"] == "manual":
                    continue
                elif row["mac"] == mac:
                    cur.execute("UPDATE device_duids SET last_seen=NOW() WHERE duid=%s AND source='captured'", (duid,))
                else:
                    cur.execute(
                        "UPDATE device_duids SET mac=%s, last_seen=NOW() WHERE duid=%s AND source='captured'",
                        (mac, duid),
                    )
                    logger.info(f"Device DUIDs: DUID {duid} is now captured with {mac}, it was {row['mac']}")
                written += 1
    return written


def link(duid, mac) -> None:
    """Link a DUID to a MAC by hand (source `manual`): a new row, or the row that was there, whatever its source. Raises ValueError for a DUID
    or a MAC that is not well formed (the route has judged both before it calls)."""
    key, value = normalize(duid), normalize_mac(mac)
    if not key:
        raise ValueError("not a DUID")
    if not value:
        raise ValueError("not a MAC address")
    with __db.jen_db() as db, db.cursor() as cur:
        cur.execute(
            "INSERT INTO device_duids (duid, mac, source) VALUES (%s, %s, 'manual') "
            "ON DUPLICATE KEY UPDATE mac=VALUES(mac), source='manual', last_seen=NOW()",
            (key, value),
        )


def unlink(duid) -> bool:
    """Remove the link of a DUID, whatever its source. True when there was one."""
    key = normalize(duid)
    if not key:
        return False
    with __db.jen_db() as db, db.cursor() as cur:
        cur.execute("DELETE FROM device_duids WHERE duid=%s", (key,))
        return bool(cur.rowcount)


def learn_from_leases(leases) -> int:
    """`learn` for the leases a caller has in hand: the pairs of those that carry both a DUID and a hardware address Kea captured
    (`mac_source` "hwaddr"; a MAC read out of the DUID is Jen's own reading and is not learned). Never raises: a failure is logged once and
    returns 0."""
    try:
        return learn(
            (lease.get("duid_hex"), lease.get("mac"))
            for lease in leases or ()
            if lease.get("mac_source") == "hwaddr" and lease.get("duid_hex") and lease.get("mac")
        )
    except Exception as e:
        logger.error(f"Device DUIDs: the DUIDs of this cycle were not learned: {type(e).__name__}: {e}")
        return 0

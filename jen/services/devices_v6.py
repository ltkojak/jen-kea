"""
jen/services/devices_v6.py
──────────────────────────
(Q278) The Devices page's IPv6 side from the leases a visit has ALREADY read: which device a lease belongs to, which DUIDs are "DUID only",
and what Jen can offer an administrator for each.

`kea6.lease6_by_hwaddr_mac` and `kea6.lease6_devices_without_hwaddr` each read every current lease, so one visit read them twice. The
functions here take the leases, so the page reads them once, and they put the device a DUID is linked to (`device_duids`) before the
hardware address on the lease. Nothing here asks Kea.

`may_see` is the caller's rule for a device row (`routes/devices.py::_may_touch_device`): a device the caller may not see is not named,
not linked to, and not offered.
"""

from jen.services import device_duids
from jen.services.kea_store import lease6 as _lease6


def visible_links(duids, may_see) -> dict:
    """{duid: {"mac", "source", "device_name"}} for each of `duids` that is linked to a device the caller may see. A link to a MAC that is
    no device (a device removed from the inventory), or to a device the caller may not see, is left out: the DUID is then judged as if
    it had no link."""
    links = device_duids.links_for(duids)
    devices = device_duids.devices_by_mac(link["mac"] for link in links.values())
    out = {}
    for duid, link in links.items():
        device = devices.get(link["mac"])
        if device and may_see(device["last_subnet_id"]):
            out[duid] = {
                "mac": link["mac"],
                "source": link["source"],
                "device_name": device["device_name"] or "",
            }
    return out


def offers(duids, links, may_see) -> dict:
    """{duid: {"mac", "device_name"}} for each of `duids` that has NO link in `links` and whose DUID-LL or DUID-LLT holds a MAC that is a
    device the caller may see. It is an offer: Jen's own reading of the DUID, applied only when an administrator clicks."""
    reading = {}
    for duid in {device_duids.normalize(d) for d in duids} - {""}:
        mac = _lease6.mac_from_duid(duid)
        if mac and duid not in links:
            reading[duid] = mac
    devices = device_duids.devices_by_mac(reading.values())
    return {
        duid: {"mac": mac, "device_name": devices[mac]["device_name"] or ""}
        for duid, mac in reading.items()
        if mac in devices and may_see(devices[mac]["last_subnet_id"])
    }


def _entry(lease) -> dict:
    return {
        "address": lease["address"],
        "type_name": lease["lease_type_name"],
        "prefix_len": lease["prefix_len"],
        "subnet_id": lease["subnet_id"],
    }


def correlate(leases, links) -> tuple:
    """`(by_mac, duid_only)` for the current IPv6 `leases`. `links` is `visible_links`' answer.

    A lease whose DUID is linked belongs to that device; else a lease on which Kea captured a hardware address belongs to the device with
    that MAC (as it always has: `by_mac` is read by the rows that exist, so a MAC that is no row shows nowhere); every other lease is part
    of a "DUID only" row, grouped by DUID, in the order the leases came. A row carries `duid_hex` (as the door gave it), `duid` (lowercase,
    what the forms send), `hostname`, `subnet_id` (of its first lease), `addresses` and `last_expire`."""
    by_mac: dict = {}
    rows: dict = {}
    for lease in leases:
        duid = device_duids.normalize(lease["duid_hex"])
        link = links.get(duid) if duid else None
        if link:
            by_mac.setdefault(link["mac"], []).append(_entry(lease))
            continue
        if lease["mac_source"] == "hwaddr":
            by_mac.setdefault(lease["mac"], []).append(_entry(lease))
            continue
        key = duid or f"__no_duid_{lease['address']}"
        row = rows.get(key)
        if row is None:
            row = rows[key] = {
                "duid_hex": lease["duid_hex"],
                "duid": duid,
                "hostname": lease["hostname"],
                "subnet_id": lease["subnet_id"],
                "addresses": [],
                "last_expire": lease["expire"],
            }
        if not row["hostname"] and lease["hostname"]:
            row["hostname"] = lease["hostname"]
        if lease["expire"] and (not row["last_expire"] or lease["expire"] > row["last_expire"]):
            row["last_expire"] = lease["expire"]
        row["addresses"].append(
            {"address": lease["address"], "type_name": lease["lease_type_name"], "prefix_len": lease["prefix_len"]}
        )
    return by_mac, list(rows.values())

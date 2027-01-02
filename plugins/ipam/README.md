# IPAM Lite — Jen Plugin

Full IP address space management for Jen — covering both Kea-managed subnets and unmanaged (non-DHCP) networks. See every IP in each subnet at a glance — available, dynamic DHCP lease, Kea reservation, statically noted, or planned for future use. Add labels, owners, and notes to any address. Import from Netbox or other IPAM tools. Replaces Netbox for simple static IP tracking.

> **The address grid is IPv4 only.** A /64 holds 2^64 addresses, so an IPv6 subnet is never drawn or counted address by address. Since 1.10.0, with IPv6 on in Jen, each IPv6 subnet has a **prefix view** instead: its address pools, its prefix-delegation pools, and a list of what is known in it (see below). Unmanaged subnets, the address map, Next free and Mark Range are IPv4 only. With IPv6 off in Jen, IPAM Lite is what it was before 1.10.0.

## Requirements

- [Jen](https://github.com/ltkojak/jen-kea) v7.4.0 or later; 1.10.1's handling of global reservations needs 7.4.0-beta.5 (v1.9.x runs on 7.3.0+; v1.8.x on 5.68.0+; v1.6.x on 5.65.10+; v1.5.x on 5.34.0+)

## Features

- **Overview page** — all subnets as cards with stacked utilization bars (dynamic / reserved / static / planned / infrastructure / conflict / available), counted without enumerating the address space. While IPAM holds no entry and no unmanaged subnet (since 1.8.5) the page opens with a **Getting started** card: open a subnet or add an unmanaged one, what IPAM then shows by itself, and where the conflict alert is set
- **Unmanaged subnets** — track non-DHCP networks Kea doesn't manage (backend networks, management VLANs, etc.). Admins add them by name + CIDR; addresses support manual hostname and MAC since there's no DHCP to supply them
- **Subnet detail** — every IP with its current status and annotations, as a phone-friendly rowlist; the gateway, DNS servers, DHCP pools and the Kea/Jen hosts (from Jen's own subnet context) are shown and labeled as **infrastructure**, addresses inside a DHCP pool carry a `pool` badge, and runs of available addresses collapse into one row on every subnet (`?all=1` shows them all). One link at the top, **← IPAM Lite**, leads back to the overview, and on Jen 7.2.0 the page uses a wide screen (since 1.8.5)
- **Address map** — on a subnet up to a /22, one cell per address above the table, 32 to a row, each with its last octet in it and colored by status, a heading at the start of each /24 and the free addresses of a DHCP pool tinted: where the free space is, and whether it is one block or fragments. Click a cell to find that address's row (a collapsed run that holds it is expanded). Hidden on a screen narrower than 480 px
- **Next free** — the first available address outside every DHCP pool, one click (the **Next Free** button)
- **Devices** — a lease's row shows the device Jen knows for that MAC (name, vendor, icon); Owner prefills from it
- **Conflict** — a static/planned entry whose address a DHCP client now holds is flagged, not silently shown as a lease. A periodic check alerts once per new conflict (Settings → Alerts, type "IPAM Conflict") and emits an event for the Timeline. The subnet's name and the client's hostname are escaped in the alert (since 1.8.4), so a name with `&` or `<` in it does not stop the message on Telegram or Pushover
- **Search + JSON API** — entries show up in Jen's global search by label, owner, IP or hostname; `GET/POST /api/v1/plugins/ipam/entries` and `GET /api/v1/plugins/ipam/next-free/<subnet_id>` for scripting, authenticated with a Jen API key and scoped to the subnets that key is allowed (a key with no scope reaches every subnet)
- **When Kea cannot be read** (since 1.8.3) — nothing is decided from an empty answer. A save, a range action and an import are refused and write nothing; the JSON API answers 503; the subnet page opens on IPAM's own entries with a notice and no Next free button; the conflict check forgets no conflict in a subnet it could not read, and sends an alert only after its record is stored. Opening a collapsed run shows at most 256 of its addresses at a time
- **When IPAM's own entries cannot be read** (since 1.8.4): the same rule, and each refusal names the read that failed. A save and an import are refused with *Could not read IPAM's own entries - nothing was changed. Try again in a moment.*; the JSON API answers 503 with *IPAM's entries could not be read*; the subnet page opens on Kea's leases and reservations with a notice and no Next free button. Since 1.8.5 a save that marks an address Static or Planned on an unmanaged subnet reads the entries first too and gets the same sentence; a write that fails after the read answered is *Could not save the entry; the details are in Jen's log.*
- **IPv6 prefix view** (since 1.10.0, with IPv6 on in Jen): the overview lists each IPv6 subnet you may see under **IPv6 prefixes**, and its page shows the prefix, the address pools and the prefix-delegation pools of kea-dhcp6 with their sizes (by arithmetic: a number, or a power of two), and a list of what is known in the prefix: Kea's IPv6 reservations, the current IPv6 leases (a delegated prefix is a row too), and your own entries. You can add, edit and delete an entry for an address inside the prefix (static, planned, or a note), with a label, an owner, a hostname, notes, and the client it is for: a DUID or a MAC. An address is stored in one spelling, so `2001:DB8::0:5` and `2001:db8::5` are one entry. An entry that names its client is in conflict with a reservation or a lease of a different client on that address, and not with that client's own; on a reserved address it is no conflict when Jen cannot compare the two (a MAC on one side and only a DUID on the other, with no lease that ties them, or a MAC that is just the one inside the holder's DUID); a lease on an address nobody reserves needs that lease's DUID or MAC, and a reservation by flex-id has neither. An entry that names nobody keeps the IPv4 rule (a lease on it is a conflict unless Kea reserves the address). While an older DNS Sync (before 1.3.3), Host Watchdog (before 1.3.2) or Network Discovery (before 1.5.0) is running, IPv6 entries cannot be saved or imported. Search by a fragment of the address, the DUID, the hostname, the MAC, the label or the owner. **Export CSV** writes the list with a `family` column, and the import on the same page takes that file, a Netbox export or any CSV with an address column, with a preview first. The conflict check, the alert, global search and the JSON API cover IPv6 entries too: `GET /api/v1/plugins/ipam/prefix/<subnet6_id>`, and `family=6` on `GET` and `"family": 6` on `POST /api/v1/plugins/ipam/entries`. An IPv6 subnet is judged by Jen's IPv6 access rule for the account or the API key, and nothing of this answers while IPv6 is off in Jen (404)
- **"Open in IPAM"** row action on Jen's own Reservations page, linking straight to that address
- **Investigate** on every address row that names a client (its MAC, or its address when a static or planned entry has no MAC) and beside each MAC in the import preview, Jen's own action for a row that names a client
- **On the Investigation page** (Jen 5.68.0): a card under "What else Jen knows" with IPAM's entry for each address a client holds - static, planned or annotated - and whether the client is the one it was designated for; a conflict or a different designee is a "Needs a look" card
- **Mark Range** — mark a from–to span planned/static (one label/owner) or clear it; leases and reservations are never overwritten
- **Edit modal** — context-aware per IP status:
  - Dynamic / Reserved: notes only (Kea controls identity)
  - Available / Static / Planned: label, owner, notes, and status toggle. Typing anything while an address is Available auto-switches it to Static — pick Planned yourself if that's what you mean instead
  - Manual hostname and MAC on any subnet (a static host has no lease to supply them; Network Discovery matches on the MAC)
- **Static designation** — mark IPs as statically assigned (router, NAS, printer, etc.) without touching Kea
- **Planned designation** — earmark an IP for something coming up without calling it a DHCP reservation
- **Import Addresses** — bring in addresses from a Jen export, Netbox's IP Addresses export, or a generic CSV (column names are matched automatically). Preview and confirm before anything is written
- **Search + filter** — live client-side search across IP, hostname, label, MAC, owner, and notes; status filter tabs
- **CSV export** per subnet (**Export CSV**, **Export Netbox CSV**) — Jen's own format and a Netbox-shaped one; every cell passes a formula-injection guard
- **Assignment history** logged with user and timestamp (UTC), shown per address in the edit modal, in a Recent changes panel, and exportable
- A global Kea reservation's address counts as taken for everyone; its holder is shown only to an account that sees every subnet (others see **Reserved (not shown)**)
- Respects Jen subnet access control: a user restricted to specific Kea subnets sees only those, and none of the unmanaged subnets; unmanaged subnet add/delete needs an admin who can see every subnet, and viewers are read-only: every change needs admin

## Recorded for the audit trail, not displayed

Some columns are written and never read back by this plugin, and are kept rather than dropped: `ipam_static_entries.created_at` and `ipam_subnets.created_at` (when the row was first made; shown nowhere, while `updated_at` is read to order search results), and `ipam_conflict_state.first_detected` and `last_seen` (the conflict check inserts a row the first time it alerts, refreshes `last_seen` while the conflict lasts and deletes the row when it clears; only the row's existence and key are read, to alert once per conflict). The per-address change history (`ipam_assignment_history`, including who made each change) is shown, exported and not affected.

## Migration notes

Two of the 29 migrations in `manifest.json` have an unusual history that a reader of the file should know. **Migration 1** was edited after it had been released: the original `CREATE TABLE` declared `ip VARCHAR(15) NOT NULL UNIQUE`, and Jen 5.28.2 (the release that made the plugin's migrations portable to MySQL 8) shipped it without the `UNIQUE`, because migration 8 drops that very index and a fresh install would otherwise create it only to drop it. A box that installed earlier ran the old statement and still has the index until migration 8 removes it; a box that installs now never has it. **Migration 8** (`ALTER TABLE ipam_static_entries DROP INDEX ip`) therefore fails on a fresh install with "can't DROP" (error 1091), and relies on Jen's migration runner treating that error, like duplicate column (1060) and duplicate key name (1061), as the change already being in effect and recording the migration as applied. A released migration is not rewritten again (it would fork what existing installs have already run); a new schema change is always a new numbered migration.

**Migrations 17 to 29** (1.10.0) make room for IPv6, one statement each: a `family` column (4 for every row that existed) on the entries, the history and the conflict state, `ip` widened to hold an IPv6 address, a `duid` column on the entries, and on the entries and the conflict state a new unique key that includes the family, added BEFORE the old key is dropped so no moment has no key. An IPv4 subnet id and an IPv6 subnet id are two numberings, which is why the family is in the key. A migration that was interrupted re-runs: Jen's runner reads "already there" (a column or a key that exists, a key that is already gone) as done.

## Installation

Open Jen → **Settings → Plugins** and click **Install** next to IPAM Lite. Jen downloads the release pinned in its plugin registry, verifies its checksum, and enables it; restart Jen when prompted.

To install by hand instead (a checkout without registry access), unzip `plugin.zip` from the release tag you want into `/var/lib/jen/plugins/ipam/`, then enable it from Settings → Plugins and restart Jen.

## Development

`python3 tools/verify.py --build` rebuilds `plugin.zip` deterministically from the tree and runs the same checks CI runs on every push and tag: the zip matches the tree byte-for-byte, no template carries an inline event handler, an inline `style=` attribute or an un-nonce'd `<script>` (Jen's CSP executes neither of the first and last), `manifest.json`'s version matches the top `CHANGELOG.md` entry, and `plugin.py` compiles and passes ruff. The committed `plugin.zip` is the artifact Jen installs, so rebuild it in the same commit as any change.

## Version History

See [CHANGELOG.md](CHANGELOG.md).

## License

GPL v3 — Copyright 2026-2027 Matthew Thibodeau

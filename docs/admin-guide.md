# Jen Administrator Guide

This guide covers installation, configuration, and administration of Jen.

---

## Runbooks

Quick links into the procedures below, roughly in the order you're likely to need them. The in-app [Getting Started](#first-time-setup-checklist) checklist covers the same ground for a fresh install.

- **Install Jen** — [First-Time Setup Checklist](#first-time-setup-checklist)
- **First login** — [First-Time Setup Checklist](#first-time-setup-checklist) (forced password change, SSL certificate, SSH key)
- **Add the HA partner** — [Kea HA Configuration](#kea-ha-configuration), [Operating HA from Jen](#operating-ha-from-jen-v5210)
- **Set up direct control sockets** — [Direct control sockets](#direct-control-sockets-kea-272--required-for-32)
- **Rotate the Kea CA** — [Direct control sockets](#direct-control-sockets-kea-272--required-for-32) ("Let Jen do it" — the Rotate Kea CA button)
- **Take a node down for patching** — [Planned maintenance, step by step](#planned-maintenance-step-by-step-v5380)
- **Upgrade Kea to 3.2** — [Upgrading Kea](#upgrading-kea-the-32-readiness-group-v5380)
- **Migrate from Windows DHCP** — [Migrating from Windows DHCP](#migrating-from-windows-dhcp-v5240)
- **Migrate from ISC DHCP** — [Migrating from ISC DHCP (dhcpd.conf)](#migrating-from-isc-dhcp-dhcpdconf-v5370)
- **Import IPv6 into kea-dhcp6** from a `dhcpd6.conf` or a Windows export: [Importing IPv6 into kea-dhcp6](#importing-ipv6-into-kea-dhcp6-dhcpd6conf-and-windows-dhcpv6-v740)
- **Recover Jen on a new machine** — [Recover Jen on a new machine](#recover-jen-on-a-new-machine); `sudo ./install.sh --restore` from a Settings → Databases → Recovery bundle (stops Jen, snapshots what it replaces, health-checks, and rolls back on failure)
- **Undo a restore** — `sudo ./install.sh --rollback <snapshot dir>`, see [Recover Jen on a new machine](#recover-jen-on-a-new-machine)
- **Restore from a backup on the same machine** — Settings → Databases → Backups (export/import individual tables without moving to a new box)
- **Get help** — Settings → System → "Report an issue" opens a GitHub issue with your version filled in; grab a support bundle first from the button next to it
- **Relocate app/config/data at install time** — [On-Disk Paths](#on-disk-paths-v5670); moving an *existing* install's data directory afterward is `docs/runbooks.md` §5

---

## First-Time Setup Checklist

Before starting Jen for the first time, work through this checklist:

**On your Kea server:**
- [ ] Kea DHCP installed and running
- [ ] A reachable command API — either the Control Agent on port 8000 (Kea 3.0/3.1), **or** an `http` `control-sockets` entry on each daemon (Kea 2.7.2+; **required for 3.2+**, which removed the Control Agent — see "Direct control sockets")
- [ ] Kea MySQL backend configured
- [ ] Remote MySQL access enabled (`bind-address = 0.0.0.0` in MariaDB config)
- [ ] MySQL user created for Jen's remote access to the `kea` database
- [ ] Separate `jen` MySQL database created with a dedicated user

**On your Jen server:**
- [ ] Ubuntu 22.04, 24.04 or 26.04
- [ ] Network access to Kea server (API port and MySQL port)
- [ ] Tarball downloaded

**Run the installer:**
```bash
tar xzf jen-vX.Y.Z.tar.gz   # substitute the release you downloaded
cd jen
sudo ./install.sh
```

**After installation:**
- [ ] Log in as `admin` with the password you set during `install.sh`. If
  you were not prompted (a scripted or Docker install without
  `JEN_INITIAL_ADMIN_PASSWORD`), the installer prints a generated one and
  writes it to `/var/lib/jen/initial-admin-password` —
  `sudo cat /var/lib/jen/initial-admin-password`.
- [ ] Jen forces a password change on that first login; the file is
  deleted once you complete it
- [ ] A fresh install with Kea not yet connected lands you on **`/setup`**
  next (v5.67.0) — a six-step guided first hour: connect Kea, see what it
  found, install the Kea host helper, capture a baseline, make a recovery
  point, investigate your first client. Any step can be skipped and
  picked up later from Getting Started.
- [ ] Upload SSL certificate in Settings → Access & Security → SSL Certificate
- [ ] Configure Telegram alerts if desired

---

## On-Disk Paths (v5.67.0)

By default:

| What | Default path | Env override (systemd sets this for a relocated install) |
|------|---------------|------------------------------------------------------------|
| App tree (`app_dir`) | `/opt/jen` | `JEN_ROOT` (`<app_dir>/current/app`) |
| Config, secrets, TLS, SSH keys (`config_dir`) | `/etc/jen` | `JEN_CONFIG_DIR` |
| User-writable data — uploads, DB backups, plugins (`data_dir`) | `/var/lib/jen` | `JEN_CONTENT_DIR` |

Any or all three can be chosen at **fresh install time** with
`install.sh --app-dir`/`--config-dir`/`--data-dir` — see
`docs/installation.md` Method 1c for the flags and
`docs/ARCHITECTURE.md` §3.1/§6.1 for why the choice is recorded in a
separate, root-owned `/etc/jen-layout.conf` rather than in `jen.config`
itself. Every later `--upgrade`/`--repair`/`--configure` run reads that
file back automatically; you never repeat the flags, and passing one
again with a different value is refused.

**Moving an existing install's data directory** (the common case — a
disk running low, moving onto NFS/NAS) is a short, deliberate procedure
with Jen stopped, not a flag: `docs/runbooks.md` §5.

---

## Prerequisites — Kea MySQL Setup

**Optional (7.3.0).** Do this only if Kea keeps its leases or reservations in MySQL or MariaDB and you want Jen to read those tables. A Kea with a lease file or PostgreSQL, or one you give Jen no account on, needs none of it: see "Where Kea keeps its data" below. Jen's own database (next section) is always required.

With Kea's MySQL database, Jen needs remote read/write access to it. Run this on your MySQL server:

```sql
CREATE USER 'kea'@'YOUR-JEN-SERVER-IP' IDENTIFIED BY 'your-password';
GRANT SELECT, INSERT, UPDATE, DELETE ON kea.* TO 'kea'@'YOUR-JEN-SERVER-IP';
FLUSH PRIVILEGES;
```

Then allow remote connections by editing `/etc/mysql/mariadb.conf.d/50-server.cnf`:

```
bind-address = 0.0.0.0
```

Restart MariaDB:
```bash
sudo systemctl restart mariadb
```

---

## Prerequisites — Jen MySQL Database

Jen requires its own database for users, audit log, settings, device inventory, API keys, and reservation notes.

```sql
CREATE DATABASE jen;
CREATE USER 'jen'@'localhost' IDENTIFIED BY 'your-password';
CREATE USER 'jen'@'YOUR-JEN-SERVER-IP' IDENTIFIED BY 'your-password';
GRANT ALL PRIVILEGES ON jen.* TO 'jen'@'localhost';
GRANT ALL PRIVILEGES ON jen.* TO 'jen'@'YOUR-JEN-SERVER-IP';
FLUSH PRIVILEGES;
```

Jen creates all required tables automatically on first start and runs schema migrations automatically on upgrade.

---

## Where Kea keeps its data (7.3.0-beta.2)

Kea keeps two things Jen shows: its **leases** and its **reservations**. Kea can keep its leases in a file (`memfile`, Kea's default), in MySQL or MariaDB, or in PostgreSQL. It can keep reservations in its configuration file, in a hosts database, or in both.

Jen reads each of the two in one of two ways:

- **From Kea's database.** Jen connects to Kea's MySQL or MariaDB database (`[kea_db]` in `jen.config`) and reads the tables. This is how every install made before 7.3.0 works, and it reads on upgrade what it read.
- **From Kea itself.** Jen asks Kea over its API. For leases this needs Kea's lease commands hook, `libdhcp_lease_cmds.so`. A Kea whose leases are in a file or in PostgreSQL is read this way, and so is a MySQL one that Jen has no account on.

What works in this release:

| | Read from Kea's database | Read from Kea itself |
|---|---|---|
| Leases | yes | yes |
| Reservations | yes | yes (from 7.3.0-beta.4: the configuration file's, and a hosts database through Kea) |

**An install with no Kea database.** Leave Kea's database empty in the setup wizard (or leave `[kea_db] host` blank). The Leases page, the dashboard, Subnets, the IP map, Devices, search, alerts and the REST lease routes all work from Kea itself. From 7.3.0-beta.4 the Reservations pages and the REST reservation routes work there too: see "Reservations wherever Kea keeps them" below.

**The card.** Settings, Kea, "Where Kea keeps its data" (superadmin) shows what Jen reads, what Kea itself says about its lease store and its hosts databases, the hook libraries this install needs and whether Kea loads each, and Jen's last reading of the leases. Health has the same comparison as the check "Where Kea keeps its data". The support bundle carries it as `kea-store.json`.

**Changing where leases are read.** On that card, choose "Kea's database" or "Kea itself" and press Check and save. Jen checks the place you chose before it saves anything:

- for Kea itself, it reads the leases from Kea once;
- for the database, it reads the lease table, and it asks Kea where its leases are. If Kea says they are not in MySQL, nothing is saved. It is also refused while a row of the lease table has no hardware address: Kea 3.0 and 3.2 stop when they are asked for such a lease, so Jen does not ask. The message gives the query that finds those rows; delete them in Kea's database and check again. Kea can write such a row back when it reclaims an expired lease.

A check that fails changes nothing and says why. Jen never moves Kea's own data: change Kea first (its `lease-database`), then tell Jen. Where reservations are read from is changed the same way, on the line below it (7.3.0-beta.4). The change needs a superadmin and a password confirmed in the last ten minutes, and it is one audit row (`SAVE_KEA_STORE`).

To read leases from a database that was never connected, enter it under Databases, Connections first. When a database is named where there was none, Jen reads from it what Kea says it keeps there: its leases, its reservations, or both.

**The lease commands hook.** Where leases are read from Kea itself and Kea does not load `libdhcp_lease_cmds.so`, no page can show a lease, and the Leases page, Health and the card each say so. Add this entry to `hooks-libraries` in `kea-dhcp4.conf` and reload Kea:

```json
{"library": "libdhcp_lease_cmds.so"}
```

A bare file name is enough: Kea looks in its own hooks directory. The file comes with Kea's hooks package (`isc-kea-hooks` from ISC's packages). On a server Jen reaches over SSH the card's "Add the lease commands hook" button adds the entry as one change over the file path; Kea's own test of the file refuses it when the library is not installed, and nothing is changed then.

**Releasing a lease deletes it.** Release and bulk release delete the lease, on every install. Before 7.3.0-beta.2 Jen marked the lease's row with state 1, which is Kea's "declined": Kea kept the address out of its pool until the old lease ran out, and Jen's Problems page listed it as an address a client had refused. Where leases are read from Kea itself the lease is deleted with `lease4-del`, on the active server and, from 7.3.0-beta.5, on every other server Jen is configured with (see "A pair of Kea servers" below).

"Delete stale" on an install that reads leases from Kea is one command for each lease. If Kea stops answering part-way, the leases already deleted stay deleted; the page says how many, and the audit row carries `Stopped=1`.

A release is refused for a client that has a reservation by its hardware address or by its client identifier: Kea would give it the reserved address again. From 7.3.0-beta.5 it is also refused, with "Jen could not tell whether this client has a reservation" and the store's sentence, while Kea's configuration file cannot be read and so cannot be asked.

**The two switches.** `[kea_db] leases` and `[kea_db] reservations` (each `yes` unless it says `no`) say which of the two the database holds. The setup wizard writes both from Kea's answer when a database is first named or its host, port or name changes, and keeps what the card says when the same database is saved again. Databases, Connections writes both only when no database was named before and Kea answers; if Kea does not answer it says so and leaves both at `yes`. The card writes `leases`. You do not need to edit them by hand.


## Reservations wherever Kea keeps them (7.3.0-beta.4)

Kea reads reservations from two places at once: its configuration file (its global `reservations`, and each subnet's own) and a hosts database, when its configuration names one. Jen shows and changes both.

**What you see.** A reservation that is in Kea's configuration file has a "config file" badge on the Reservations list. It is counted on Subnets and the dashboard, its client is marked as reserved on Leases and Devices, and search, Explain, DDNS Reconcile, the IP map, the alerts and the REST API know it. When the same client is reserved in the file and in the database, Kea uses the file's: the list marks the database one "not used by Kea" and offers no action on it.

**Where a new reservation is written.** In Kea's hosts database where Kea has one, else in its configuration file. The card under Settings, Kea, "Where Kea keeps its data" says which, and how many reservations the file holds.

**Saving a reservation in the configuration file applies Kea's whole configuration.** Jen does it as one change through Config history, so it is a revision you can put back, and it is applied to every Kea server. Kea answers no DHCP request while it loads a configuration:

| Leases | A save pauses DHCP for about |
|---|---|
| a few thousand | a moment |
| 50,000 | 0.45 to 0.49 seconds |
| 200,000 | 1.7 to 1.9 seconds, and 5.1 to 5.7 with a lease file that has not been compacted (four times the leases, `lfc-interval` 3600) |

(measured on kea-dhcp4 3.0.5 and 3.3.4 with DHCP clients asking at the time; clients retry. An earlier table here, 1.6 seconds at 200,000, was measured on 3.0.5 without clients.) On a server whose write mode is File, the change is written to the file and Kea is restarted. The Add and Edit forms say which before you save. A CSV import and a bulk delete are ONE such change however many reservations they carry. A reservation in a hosts database is written by Kea's own command and pauses nothing.

**An install with no Kea database** reads and writes every reservation this way, in Kea's configuration file.

**A hosts database Jen has no account on** (PostgreSQL, or a MySQL one you give Jen no credentials for) is read and written through Kea. Set `[kea_db] reservations = no`, or use the card: "Kea itself" on the reservations line. Kea must load the host commands hook, `libdhcp_host_cmds.so`.

**When Kea does not answer.** An install that reads reservations from Kea's database shows the database's, and the list says "Kea did not answer, so reservations in its configuration file are not shown." An install that must ask Kea says why it cannot. Jen never shows "no reservations" for a read it could not make.

From 7.3.0-beta.5 the rule is the same everywhere, and it has two halves. What only shows a list (search, the dashboard's `/api/stats`, the REST list and stats, with `"incomplete": true` and `"warning"`) shows what it has and says the file's reservations are missing. What decides or changes something refuses with the sentence and does nothing: a delete, a bulk delete, an Add, an import (the dry run too), a subnet delete, a release, and the alerts' stale-reservation pass, which also changes no stored alert state. The CSV exports, DDNS Reconcile and what a plugin is told of reservations refuse too. Until 7.3.1 they went on when the last good read of the file had shown no reservation in it; a file that cannot be read may hold one, so from 7.3.1 they refuse whenever Kea does not answer for it. From 7.3.2 they ask Kea each time and take the file's reservations from that asking: a reading kept from up to ten seconds earlier answered there until then, and a reservation moved into the file by hand in those seconds was left out. Investigation says "Reservations could not be read" and the Configuration Doctor skips the four checks that are about reservations and says so.

**An Add checks every source.** The Add form, the REST create and the import all refuse an address, or a client, that already has a reservation in the same subnet in the table, the configuration file or a hosts database (a field error on the form, 409 on REST). A REST create outside its subnet answers 400. A global reservation (subnet 0) is on no list and the form's delete answers not found, as REST does.

**File mode and restarts.** On a server in File mode a save of a reservation in the configuration file is a restart of Kea, and systemd refuses a sixth start of a unit inside ten seconds. Jen sends at most four restarts to one daemon of one server in eleven seconds, whatever asked for them (a save, a rollback, a put-back); a fifth waits for the oldest to leave the window and the change says "waited N s before restarting". It cannot see a start it did not send. If Kea is `failed` with `start-limit-hit` anyway, run `systemctl reset-failed` and `systemctl start` for the unit on the Kea host (`isc-kea-dhcp4-server` on ISC's packages, which is where Kea 3 comes from).

**A restart is a success only when Kea stays running (7.3.0-beta.6).** `systemctl restart` reports success when the unit was started, and a configuration that `kea-dhcp4 -t` accepts can still be one the daemon refuses a moment later. So after every restart Jen asks the unit's state again at 1, 2 and 3 seconds, and the restart is a success only when the unit is active at all three. A unit that is not says "Kea did not stay running after the restart", the change is a failed change, and Jen puts every server back on the configuration it had and restarts it again, as for any failed restart. Every restart in File mode now takes about three seconds longer; that is the price of the answer. The rollback's restart waits for the start window (about eleven seconds) because a unit that fell over has used systemd's start limit itself. If the check could not be made (SSH or the helper did not answer in time) the restart still counts as done and the change says "Jen could not ask whether Kea stayed running after the restart"; look at the unit yourself. To see why Kea stopped, run `journalctl -u isc-kea-dhcp4-server` on the Kea host. A Jen that has only just started also waits before its first restart: it keeps no count across its own restarts, so in the first eleven seconds of its life it assumes the unit's limit is used up. Outside a change (Restart Kea, a Config history restore, the Windows import, a certificate rotation) a wait says so in the same sentence as inside one.

**Editing a reservation Kea keeps in a hosts database is one command (7.3.0-beta.6).** The Edit sends Kea one `reservation-update` of the whole reservation and deletes nothing first; what the form does not show (classes, options) is read from Kea and sent back unchanged. If Kea does not answer in time, the page says the change may still be applied and asks you to check the reservation before editing it again; Jen sends nothing more. If Kea holds two reservations for one address in the subnet, which Kea's own table allows and Kea's own update then refuses and loses, the Edit is refused before anything is sent, with "Kea holds two reservations for <address> in this subnet. Kea would refuse to write this one back, and it would be lost: remove one of the two first." Delete one of the two on the Reservations list, then edit the other. Where Kea's `ip-reservations-unique` is `false` this does not apply. An Edit also refuses, with the store's sentence, while the configuration file's reservations cannot be read, and the form's Edit of a global reservation is refused as its delete is.

**Adding a second client at one address in the configuration file (7.3.0-beta.6).** Where Kea's configuration says `ip-reservations-unique: false`, an Add that goes into the configuration file accepts a second client at an address another client has in that subnet, as Kea itself does; with the switch `true` or absent it is refused, and a second reservation of one client in one subnet is refused either way. The Configuration Doctor and Health no longer call two clients at one address a failure where the switch is `false`.

**Where reservations are in both places, the list is slower (measured, 7.3.0-beta.6).** On an install whose reservations are in Kea's MySQL table, with at least one more reservation in Kea's configuration file, every list statement reads the whole table. A page of 25 by address, measured against the table's own SQL with no reservation in the file: 10,000 reservations 125 ms against 2 ms; 100,000 reservations 1.7 s against 15 ms, and the process grows by about 180 MB; 1,000,000 reservations 17.8 s against 0.15 s and 1.9 GB. Four people loading the list at once at 100,000 each wait about 7 seconds. Keep the reservations in one place (all in the table, or all in the file) above about 10,000; with the file empty of reservations the list is the table's own SQL again.

**CSV.** The export ends with two columns, `identifier_type` and `identifier` (the whole identifier in hex), so a reservation by client identifier, DUID, circuit id or flex id is imported again as what it is. A file without them is read by its `mac` column, as before. On an install with a hosts database each imported row is Kea's own `reservation-add`; a row Kea refuses is listed with its line, and the import is then audited as `IMPORT_RESERVATIONS_FAILED`.

**A page drawn before someone else's change.** An Edit form or a Delete button that shows a reservation as it was before another admin changed it is refused: "changed since this page was loaded". Reload and try again.

## An install with no Kea MySQL database: what is and is not there (7.3.0-beta.5)

Jen's own database is always MariaDB or MySQL. Kea's is optional: Kea may keep leases in a lease file, MySQL or PostgreSQL, and reservations in its configuration file or a hosts database, and Jen asks Kea for what it has no account on. Where Jen reads nothing from Kea's MySQL tables (`[kea_db]` host blank, or both switches off) these need those tables and are absent or disabled with a sentence that says why (`kea_store.supports`):

- **Migrating Kea's database** (Settings, Databases, Migrate) and exporting the **lease table**.
- **Restoring an export of Kea's database tables**, and the **repair of reservation identifiers** with its Health check ("Kea reservations have plausible identifiers").
- **The "Kea database" ping** in Health: there is no row where nothing is read from the database.
- **IPv6.** Nothing of IPv6 needs Kea's MySQL database from 7.4.0-beta.1: reservations are read and written wherever kea-dhcp6 keeps them (the next section but one, "IPv6 reservations wherever kea-dhcp6 keeps them"), and where no database holds the **leases**, Jen asks kea-dhcp6 itself, which needs the `lease_cmds` hook library in kea-dhcp6's configuration. Which of the two Jen reads is decided by `jen.config` alone: the table `lease6` when `[kea6_db]` names a host and does not say `leases = no`, else kea-dhcp6. The host line decides whose switch is read when `[kea6_db]` has no `leases` line of its own: a `[kea6_db]` with no `host` line is `[kea_db]` and reads `[kea_db] leases`, so an install whose kea-dhcp4 keeps its leases in a file is taken to keep kea-dhcp6's there too; a `[kea6_db]` that names its own host holds the leases unless it says `leases = no`. Write `leases = no` under `[kea6_db]` for a kea-dhcp6 on a lease file beside a kea-dhcp4 on MySQL. The IPv6 Leases list sorts, pages, filters by type and releases a lease or a delegated prefix on both. A read that could not be made says **Not read.** with the reason and prints no count; the Investigation page says it too, for an IPv6 address or a DUID it cannot look up and for the IPv6 block of a client it found by its MAC.
- **The bundled plugins** that read Kea's `hosts` table themselves (ipam, network-discovery, watchdog, wol, dns-sync) need it until their own release, and none of them sees a reservation kept in Kea's configuration file.

A Kea with no hosts database has nothing of that kind to export: the `kea-api` export is offered only where Kea's configuration names a hosts database that Jen asks through Kea (see "Kea data: exports, backups and migration"). With no hosts database the export button is replaced by a sentence, and Jen's Config history holds the reservations, which are in Kea's configuration file. A starter `kea-dhcp4.conf` from Settings, Kea, authoring writes a lease file (`memfile`, persisted, `lfc-interval` 3600), no `hosts-database` and the hooks `libdhcp_lease_cmds.so`, `libdhcp_host_cmds.so` and `libdhcp_stat_cmds.so` when no database host is set, and says so on the page; with a host it writes the MySQL lease database it always wrote.

## Turning IPv6 on and off

Settings → Kea → Kea6 Control Plane, superadmin only. **Enable IPv6** asks each Kea server that has SSH configured whether `kea-dhcp6.conf` is there, through the Kea host helper (on a host without one the SSH user looks, and where that user may not, the legacy `sudo python3` grant), and then enables and starts `kea-dhcp6-server` there. For each server it says one of three things: enabled and started; there is no `kea-dhcp6.conf` on this server (author one first); or Jen could not look for it (check SSH and the helper), and then nothing is changed on that server. Jen's IPv6 switch turns on only when every such server succeeded; a server that succeeded stays enabled when another one failed. **Disable IPv6** asks for confirmation, then stops and disables `kea-dhcp6-server` on every Kea server with SSH configured. Before 7.4.3, a server installed from ISC's packages (whose `/etc/kea` only Kea's account may read) could be told there was no `kea-dhcp6.conf` when the file was there.

## IPv6 reservations wherever kea-dhcp6 keeps them (7.4.0-beta.1)

An IPv6 reservation is listed, added, edited, deleted, exported and imported the way an IPv4 one is, from all three places kea-dhcp6 can keep it: its configuration file (`reservations` at the top of `Dhcp6`, under a `subnet6` and under a shared network's `subnet6`), a hosts database Jen has an account on (`[kea6_db]`, the tables `hosts` and `ipv6_reservations`), and a hosts database Jen asks kea-dhcp6 for (`reservation-get-page`, the `host_cmds` hook library in kea-dhcp6's configuration).

**Which one Jen reads is decided by `jen.config` alone.** The tables, when `[kea6_db]` names a host and does not say `reservations = no`; else kea-dhcp6 itself. `[kea6_db] reservations` follows the rule `[kea6_db] leases` follows: with no `host` line under `[kea6_db]` it is `[kea_db] reservations` when it is not written; with a `host` line of its own it is yes unless it says no. The configuration file's reservations are read from kea-dhcp6 (`config-get`) on both, and are listed after the database's, marked **file**. A database reservation the file also holds for the same client in the same subnet is marked **shadowed by the file**: kea-dhcp6 answers that client from its file. Deleting the file's copy of such a pair leaves the database's, and the message says so: the client keeps a reservation, and the database's is the one kea-dhcp6 uses from then on.

**An install with `[kea_db] reservations = no` and no `host` line in `[kea6_db]`.** If kea-dhcp4 keeps its reservations in its configuration file (`[kea_db] reservations = no`) and `[kea6_db]` has no `host` line, `[kea6_db]` is `[kea_db]` and says no too, so Jen asks kea-dhcp6 itself for IPv6 reservations. 7.3.2 read them from the tables of the database. That needs the `host_cmds` hook library in kea-dhcp6's configuration when kea-dhcp6 keeps reservations in a hosts database; without it the IPv6 Reservations page says Not read. and names the hook. Reservations in kea-dhcp6's own configuration file are read either way. To keep reading the tables, write `reservations = yes` under `[kea6_db]` or give `[kea6_db]` a `host` line of its own; to keep asking kea-dhcp6, load `libdhcp_host_cmds.so` in its configuration.

**A read that could not be made is never an empty list.** The list says **Not read.** with the reason. Where Kea's tables were read and kea-dhcp6 did not answer for its file, the list shows the tables' reservations and says "kea-dhcp6 did not answer, so reservations in its configuration file are not shown."; anything that decides or changes something (Add, Edit, Delete, bulk delete, the CSV export and import) refuses with the sentence and does nothing.

**Where a new reservation goes.** Into kea-dhcp6's hosts database when its configuration names one, else into its configuration file. A file change is one change set to every Kea server that takes it: over SSH, restarting kea-dhcp6, where the server's kea-dhcp6 is on File over SSH, and over the API with no restart where it is on Live API (the Add page says which before you save); with neither the page says the file cannot be written and refuses. A database change is sent to kea-dhcp6 with `operation-target: database` and never touches the file.

**Edit** changes the hostname, the addresses and the delegated prefixes. The client's identifier and the subnet are not editable: delete and add. Everything else Kea holds for the reservation (client classes, options, user context) is sent back as it was, because Kea's `reservation-update` replaces the whole reservation. A reservation that excludes a prefix from a delegated one keeps its prefixes as they are. If Kea refuses an update of a database reservation it has by then removed the old one; Jen puts the old one back and says the reservation is as it was, or says it could not and prints what it held: the identifier, the addresses and prefixes, the hostname, the client classes, the excluded prefixes, the options and the user context, so that it can be added again.

**Before anything is sent**, Jen reads every reservation kea-dhcp6 has and refuses a client that has a reservation in that subnet and an address or prefix another client's reservation holds there. Kea does not check its database against its file, so this is the only check for that. Where kea-dhcp6's configuration says `ip-reservations-unique: false`, an address may be reserved for two clients, as Kea allows; the same client twice in one subnet is refused all the same. An identifier with an odd number of hex digits is refused (Kea would shift it by a leading zero).

**Notes** on an IPv6 reservation are kept by the reservation's key, which carries its family (`6~<subnet id>~<identifier type>~<hex>`; migration 44 widens the column by two characters), so an IPv6 subnet and an IPv4 subnet with the same id never share a note.

**The CSV file** has the columns `subnet_id`, `subnet_name`, `identifier_type`, `identifier`, `hostname`, `addresses`, `prefixes`, `notes` (addresses and prefixes separated by spaces in their cell). An import checks every row before it adds any and adds nothing when one row is wrong; rows already added when Kea refuses a later one stay, and the message says which line was refused and which lines of the file to remove before importing it again. A restricted account lists, exports and changes only the reservations of its own IPv6 subnets; a key or a subnet outside them answers as one that does not exist.

**The IPv6 Leases list** has a **Reserved clients only** filter and marks each lease whose client (by DUID, else by hardware address) has a reservation in the lease's subnet; for an administrator the mark links to the reservation.

**Not in this beta:** client classes and options of an IPv6 reservation are kept on an edit and cannot be changed in Jen; the bundled plugins do not see IPv6 reservations; the Investigation page shows an empty reservation half, not "Not read.", when the IPv6 reservations could not be read.

## Kea Reconnect Settings

By default, Kea shuts itself down if it loses the MySQL connection. Add reconnect settings to prevent this. In `/etc/kea/kea-dhcp4.conf`, add to both `lease-database` and `hosts-databases`:

```json
"on-fail": "serve-retry-continue",
"reconnect-wait-time": 3000,
"max-reconnect-tries": 10
```

---

## Configuration File Reference

All Jen configuration lives in `/etc/jen/jen.config`. The file is owned by `www-data:www-data` with permissions `600`.

### [kea] section

| Key | Description | Example |
|---|---|---|
| `connection_mode` | `ca` (default) or `direct` — see "Direct control sockets" below | `ca` |
| `api_url` | In `ca` mode: the Control Agent URL. In `direct` mode: kea-dhcp4's own HTTP/HTTPS control socket — **must include an explicit port** (a daemon socket is never on 80/443). | `https://10.10.10.20:8004` |
| `api_user` | API authentication username | `kea-api` |
| `api_pass` | API authentication password | `your-password` |
| `api_ca` | Optional. Path on the Jen host to a CA bundle — pins TLS verification for an `https://` `api_url`. | `/etc/jen/ssl/kea-ca.pem` |
| `api_tls_verify` | Optional, default `true`. Set `false` to skip TLS verification for an `https://` `api_url` (only sensible with a self-signed cert and no `api_ca`). | `true` |
| `api_client_cert` | Optional. Client-certificate PEM on the Jen host. Kea's per-daemon `https` socket defaults `cert-required` to `true` (mutual TLS), so without this an `https://` endpoint refuses the handshake. Set with `api_client_key` (both or neither). **Validated on save** — the pair must load and match. | `/etc/jen/ssl/jen-kea-client.pem` |
| `api_client_key` | Optional. The private key for `api_client_cert`. Must be readable by `www-data` (`root:www-data` `640` under `/etc/jen/ssl/`) — Jen checks that at save time, as the service user. | `/etc/jen/ssl/jen-kea-client.key` |
| `dhcp4_log_path` | Optional (v5.48.0; a field under Settings → Kea → SSH since v5.69.0-beta.6, blank = the default). Where kea-dhcp4 writes its log on the Kea server when its logger has no file output of its own — read by the Problems inbox, Trace and Explain through the helper's `tail-log` op. Must be an absolute `*.log` path under `/var/log`. Jen reads the file the logger's own `output-options` name first (Tools → Doctor says when the logger writes to stdout and shows the lines to paste), and this path only when it names none. | `/var/log/kea/kea-dhcp4.log` |
| `dhcp6_log_path` (section `[kea6]`) | Optional (7.4.0, Q283; a field beside the one above under Settings → Kea → SSH while IPv6 is on, blank = the default). The same for kea-dhcp6: where it writes its log when its logger has no file output of its own, read for investigation logging on kea-dhcp6 and the other readers of its log. Jen reads the file the `kea-dhcp6` logger's own `output-options` name first, and this path only when it names none. A packaged kea-dhcp6 logs to stdout, which is not a file Jen can read: Jen says so, as it does for kea-dhcp4. Must be an absolute `*.log` path under `/var/log`. | `/var/log/kea/kea-dhcp6.log` |

All of these are optional and backward-compatible — an existing
`jen.config` with none of them behaves exactly as it did before v5.10.0.

### Direct control sockets (Kea 2.7.2+ / required for 3.2+)

ISC **deprecated the Control Agent (`kea-ctrl-agent`) in Kea 3.0** and
**removed it entirely in Kea 3.2**. Since Kea 2.7.2 each daemon
(`kea-dhcp4`, `kea-dhcp6`, `kea-dhcp-ddns`) exposes its own HTTP/HTTPS
command API through a `control-sockets` list, and `connection_mode =
direct` makes Jen talk to those sockets instead — dhcp4 under `[kea]`,
dhcp6 under `[kea6]` for the primary and `api6_url` per additional
server, D2 under `[d2]` / `api_d2_url` (there is **no** fallback from
v6 or D2 to the v4 URL in direct mode; a kea-dhcp4 daemon cannot answer
DHCPv6 commands). ISC's example uses port **8004** for dhcp4; Jen's
docs use **8006** for dhcp6 and **53001** for D2.

Two ways to get there. On Kea 3.0 the first is the one to use, with one
step after it before you upgrade Kea. On Kea 3.2 and later only the
second works, because Kea refuses what the form writes: see
[Credentials in files on the Kea host](#credentials-in-files-on-the-kea-host).

#### Let Jen do it — Settings → Kea → "Set up direct socket" (v5.29.0)

Each daemon on each server has a **Set up direct socket** button: in
the Control Plane card (kea-dhcp4 on server 1), the Kea6 card
(kea-dhcp6), the D2 card (kea-dhcp-ddns), and under each additional
server's row (its kea-dhcp4, and kea-dhcp6 when IPv6 is on). Fill in
the form — it needs almost nothing:

| Field | Default | Notes |
|---|---|---|
| Scheme | `https` when the host's helper is v4+, else `http` | https = mutual TLS with Jen's own CA, below. http = basic-auth in the clear; management network only. |
| Bind address | the server's SSH host, when it's an IP | The IP the daemon listens on. Never `0.0.0.0`. Firewall the port to the Jen host. |
| Port | 8004 / 8006 / 53001 | Never the Control Agent's `:8000`. |
| API username / password | the pair Jen already uses for that server | Editable; blank keeps the defaults. |

Jen then, on that one server: adds the entry to `control-sockets` in
the daemon's config (the existing `unix` entry stays; from 7.4.4 an API
socket that is there already keeps its other API users and its headers, and
the user of the form is added or gets the password typed; a socket that
stays as it is gets no new certificate and no restart), validates the
file with `kea-dhcpX -t`, writes it, restarts the daemon, **probes the
new socket** — a `version-get`, then a `config-get` that must answer
*as that daemon* (a Control Agent left listening on the same host
answers `version-get` identically, which is exactly the trap this
avoids) — and only then writes its own settings: the daemon's URL and
credentials, `connection_mode = direct` for kea-dhcp4, and for https
the CA and client certificate paths. If anything before the probe
fails, the change set is reverted; if the probe fails, the socket stays
in the Kea config (it's valid and harmless) and **nothing in Jen
changes** — the message says exactly what didn't answer, and running
the form again as it was typed just re-probes (from 7.4.4 also where the
socket holds other users or headers). It needs an SSH host for the server and
the Kea host helper (any version for http, **v4** for https), and Kea
2.7.2 or newer.

**What it writes, and Kea 3.2.** The user name and the password go into
the daemon's configuration in clear text. Kea 3.0 runs that. Kea 3.2 and
later refuses it: there the form changes nothing and shows Kea's refusal
with the way out, and a file the form wrote on Kea 3.0 keeps the daemon
from starting once Kea is upgraded. Move them into files before the
upgrade: [Credentials in files on the Kea host](#credentials-in-files-on-the-kea-host).

A socket may hold a user whose name is in a file on the Kea host
(`user-file`, or `password-file` alone). Jen cannot tell whether that is
the user of the form, and Kea lets one name in with either of two
passwords, so a save that would add or change a user beside it is
refused and nothing is written. Change that user's password in its file
on the Kea host, restart the daemon and type the new password into the
API password field on Settings → Kea. For its port, its address or its
certificate: [Changing a socket by hand](#changing-a-socket-by-hand).

**https, and the Jen-managed Kea CA.** Choosing https makes Jen its
own certificate authority for the Kea link: a private CA at
`/etc/jen/ssl/kea-ca.crt` / `kea-ca.key` (EC P-256, 10 years, created
the first time it's needed), a server certificate per daemon (5 years;
SAN = the bind address and the SSH host) pushed to
`/etc/kea/tls/<service>/{ca.crt,server.crt,server.key}` on the Kea
host by the helper's `install-tls` op (owned `root:<daemon group>`,
key mode `0640`), and one client certificate for Jen at
`/etc/jen/ssl/jen-kea-client.pem` / `.key`. The socket is written with
`cert-required: true` — the daemon accepts *only* Jen's certificate,
which is the actual security here, not just an encrypted password. One
CA serves every server; Health Center watches every certificate's
expiry (warn at 90 days, fail at 14); **Rotate Kea CA** on the Control
Plane card re-issues everything and re-pushes every server, all or
nothing (it asks for your password again, and a push that fails part-
way rolls the already-pushed servers back to the current CA). If you
already run your own CA, Jen won't overwrite it — the `api_ca` field
above stays yours and https is a by-hand setup (next section).

**A CA you place at Jen's own paths.** If you put your own CA at
`kea-ca.crt` / `kea-ca.key`, Jen accepts it only when a real chain verifier —
the same logic a TLS peer runs — accepts BOTH a server certificate and a
client certificate issued from it. A CA that has expired, is not marked as
a CA, whose Key Usage leaves out certificate signing, or whose Extended Key
Usage leaves out `serverAuth` or `clientAuth` is shown as **damaged**: Health
fails and prints the verifier's own reason, an https setup is refused before
anything is sent to a host, and Rotate replaces it only with the
acknowledgment. A CA whose name constraints exclude the name or address of
one of your Kea hosts is refused when Jen issues that host's certificate,
before anything is installed, and the message says which name. A CA with no
Key Usage extension at all is accepted (that means unrestricted), and so is
one whose Basic Constraints or Extended Key Usage is not marked critical.
Two more shapes are damaged because the Kea daemon's own TLS library
(OpenSSL) refuses them even though a looser verifier accepts them: an
Extended Key Usage that is `anyExtendedKeyUsage` alone (or beside only one of
the two purposes), and a self-issued CA whose Authority Key Identifier names
a different key from its own Subject Key Identifier, or whose first directory name (the
one `openssl` compares; it skips every other kind of name) is not the CA's own
issuer, or whose serial number is not its own. An issuer and a subject that are the
same text in two different string types (PrintableString and UTF8String) are one
name, and healthy; so are names that differ only in letter case or white space, and a name written as a BMPString, UniversalString, IA5String or T61String holding ASCII (OpenSSL reads them all as the same UTF-8 text). A T61String or IA5String holding the UTF-8 bytes of a non-ASCII letter is another name, and a name in a VisibleString, a time or a byte string is one OpenSSL rejects even against itself: both are damaged.

**Which judge is on duty.** Where the `openssl` command is installed on the Jen
host, it judges your CA at the gate too: the same throwaway certificates are
run through `openssl verify -purpose sslserver` and `-purpose sslclient`
(security level 2, as the daemon runs), and a rejection makes the CA damaged
with `openssl`'s own line as the reason. Where `openssl` is absent, broken
or slow, it gives no opinion and Jen's own verifier alone decides. In the
enumeration run for this release (every extension class with every value
family a CA certificate has) no CA remained that Jen's verifier accepts and
`openssl` rejects once the two shapes above were closed; the `openssl` step is
there so a version difference cannot make one.

**Who may restore, import, author or replace the SSH key (v5.69.3).** Restoring a revision from Config history, applying an import, authoring a Kea config, installing the Kea host helper and saving the single-sign-on settings are a superadmin's, and each asks for the password to be confirmed within the last ten minutes; replacing Jen's SSH key is a superadmin's too (an admin sees a sentence where the button is). A restore or an import whose restart fails leaves a note on Servers and in Health until a restart of that daemon works.

**Shapes Jen's verifier is stricter about than OpenSSL.** These are shown as
damaged although `openssl verify` accepts a certificate issued from them. Jen
stays strict because it has no switch to relax them and because a daemon built
with a different library might not accept them either. Health says when
`openssl` agrees or disagrees.

| Shape | Why Jen refuses it |
| --- | --- |
| a leading-dot name constraint (`.lan`) | the verifier reads it as a malformed DNS name constraint |
| a directoryName name constraint | the verifier does not evaluate directory names |
| a key on secp256k1 | not P-256, P-384 or P-521 |
| a key on a Brainpool curve | not P-256, P-384 or P-521 |
| an Ed25519 CA | a key type Jen cannot issue from (`openssl` cannot be asked) |
| a P-224 or DSA key | not P-256, P-384, P-521 or RSA of 2048 bits or more, although `openssl` accepts it |
| a SHA-1 self-signed CA | Jen does not verify a SHA-1 signature; `openssl` accepts it |
| a CA with an empty issuer and subject | Jen needs a name to compare; `openssl` accepts it |
| an Authority Key Identifier with the issuer and serial number but no key identifier | the verifier requires the key identifier |
| an Authority Key Identifier with no field set at all | the verifier requires the key identifier; `openssl` chains to it |
| a critical CRLDistributionPoints extension on the CA | the verifier rejects the extension |
| an empty subject with a critical Subject Alternative Name | the verifier needs a non-empty issuer |
| a critical policyMappings extension | the verifier rejects the extension |
| a tampered self-signature | the CA's own signature is checked; `openssl` does not check a trust anchor's |
| no Basic Constraints (a root marked only by Key Usage) | Jen needs `ca=True` stated |
| a server certificate Jen signed with no DNS or IP name in it | `openssl verify -purpose sslserver` accepts a leaf with no subject alternative name (it checks a name only when asked); Jen refuses it as a rotation target, because it proves nothing about which daemon it was installed on |
| a server certificate whose only name is empty, or an IP network | `openssl verify -purpose sslserver` accepts a leaf whose subject alternative name holds an empty DNS name or an IP network (`10.0.0.0/24`); Jen keeps only a DNS name the verifier's own parser accepts (an empty name, a tab, a NUL, a wildcard, a label over 63 characters or a space at the edge is none) and an IP address as a name, because a network is a range and not the address a daemon serves, so such a leaf names nothing and is refused with the same sentence as one with no name at all |
| a server certificate for an IPv4-mapped IPv6 address (`::ffff:10.0.0.9`) | `openssl x509 -checkip` and urllib3 compare a subject alternative name with the dialed address byte for byte, so a certificate for the mapped spelling is accepted by no client that dials `10.0.0.9` (and the reverse). Jen compares certificate names exactly the same way (no fold), refuses the spelling where a certificate would be issued for it (the SSH host and API address savers, the bind address of the https setup), and gives a record saved with one the refusal at the setup and the rotation: use the IPv4 address spelled as itself. For a *password* the two spellings stay one place (the credential rule is unchanged) |

**A CA that is healthy but cannot issue for one address.** A CA whose name
constraints do not permit the address or host name of one Kea server is not
damaged. The https setup says so ("Jen's CA is healthy, but it cannot issue a
certificate the verifier accepts for ..."), names the address that failed (the
bind address, or the SSH host's name), changes nothing on the host and asks for
no acknowledgment: change the address, or replace the CA with **Rotate Kea
CA**. When the CA used for a rotation is one you prepared with **Prepare only** (or
placed by hand) and its name constraints do not permit a host, the message says to
discard the prepared CA under Settings → Kea and rotate again (Jen then stages its
own). A host name the form saves and a certificate cannot carry (an underscore,
a trailing dot, an empty label) is refused when you change an https address in
direct mode (an address that is already saved is left alone; the setup or Rotate names it
when a certificate is needed for it).

**Parked and stale certificate records.** A certificate Jen kept for a server that
is configured but is not on an https endpoint now (the server was switched to
the Control Agent or to http) is **parked**: the socket is still in that daemon's
config and it may still present the certificate, so Jen keeps the record, Health
counts it and keeps watching its expiry (and says "parked record for ..."),
Rotate leaves it alone and says so. A rotation changes the CA, so after one the
parked daemon is left on the CA Jen replaced: Servers and Health say so
("parked, issued by an earlier CA"), and when the server is switched back to https
the setup tells you to remove the direct socket and set it up again (on Kea 3.2 and later:
[by hand](#changing-a-socket-by-hand), here and wherever this page says so). Forget never
drops a parked record unless you tick its box ("no daemon presents these any more"),
and then Servers keeps a note that the record was forgotten on your word; removing
the socket under Settings → Kea drops it and ends both notes. The certificate Jen
keeps names the host it was issued for, in two roles: the address the daemon serves (the certificate's first name) and the machine Jen installed it on (its last name). The address Jen dials
may be any name the certificate carries (Jen compares names the way a TLS client does for the ordinary spellings; an address written as `::ffff:a.b.c.d` or with a trailing dot is where the two can differ), and the SSH host Jen logs into must be the last - the machine it was installed on - so
changing the SSH host to the daemon's address (the same machine, written differently) is refused like any alias: remove the direct socket and set it up again. A certificate Jen signed that
carries no DNS or IP name (no subject alternative name, or only an e-mail or URI one, an empty one or an IP network, or one that does not parse) proves nothing about which daemon it was installed on and is refused wherever a
name has to be judged: remove the direct socket and set it up again, or restore the certificate Jen issued. If a server record's SSH host is moved to
another machine, or its address is pointed at a different daemon, Rotate refuses it (and says so) instead of treating the old
daemon's certificate as the new one's, and the setup for the new host replaces it.
Files Jen holds for a server with no certificate record (a key whose certificate is
gone) are shown as such and are forgotten the same way; a file in the folder whose
name Jen does not write is named and never touched. A save of the additional
servers that removes a server names the certificate records it dropped. A rotation writes a note on Servers (`rotation-pending`) for every record it does not rotate before it changes anything, and finishes it after the new CA is in place; if the database cannot take the final note the rotation still completes, the note stays pending, and the next Rotate (or Forget stale records) finishes it from Jen's files; Health only names it. A scoped IPv6 address (`fe80::1%eth0`) is not accepted as an SSH host: a certificate cannot carry an interface scope. A record for a server that is **no longer configured**
is **stale**: nothing can present that certificate, Rotate ignores it, Health
does not count it and says "stale record for ...", and a superadmin can press
**Forget stale records** on the Kea CA card; that is a local change that asks no
host anything and only ever deletes records named like Jen's own. If the
certificate folder cannot be read, Forget says so and forgets nothing.

Two Kea server records that share one SSH host and service are one daemon - a record that is not
dialed over https now (parked) counts, exactly as it does for the setup, because the certificate lands
at that daemon's fixed paths whatever scheme Jen dials it on:
Rotate refuses them until one record is removed or points at its own host,
and an https setup on the second record is refused the same way ("kea-b already
manages kea-dhcp4 on ...: one daemon, two records"). A dhcp4 and a dhcp6 daemon
on one host are two daemons.

**Several servers / HA.** Run the form per server. The connection
mode is global, so after the first kea-dhcp4 switches Jen to direct
mode the Dashboard cards of servers still on the Control Agent show
the "answered as the Control Agent" error until you set theirs up
too — Jen names them when it switches. Never point a socket at an HA
peer port (see the notes below). **Switch back** (per daemon, shown in
direct mode) removes the http/https entry, restarts the daemon,
restores the remembered Control Agent URL for kea-dhcp4 and returns
Jen to `ca` mode only once no server is still answering on its own
socket. The form has a password field: Jen never moves a saved password to
a different address on its own, so type the Control Agent's password (or
tick **No password**, or **Restore** the pair Jen saved beside the
Control Agent's address when the socket was set up). A daemon whose saved
password would then reach the Control Agent's address is named in the
refusal - type it under Settings → Kea first, or clear it.

**Why not Let's Encrypt?** The Kea link needs *client* certificates
(ACME issues server certificates only), and homelab management
addresses are RFC 1918 IPs with no public name. A CA Jen owns issues
both halves and can rotate them wholesale. See
`docs/ARCHITECTURE.md` §3.12 for the tradeoff of the CA key living on
the Jen host.

#### Credentials in files on the Kea host

From version 3.2 Kea refuses a credential that is written in its
configuration: the `user` and the `password` of a control socket, and
the `secret` of a TSIG key in `kea-dhcp-ddns.conf`. It also refuses an
`http` control socket with no `authentication`. It says "use of clear
text 'password' is NOT SECURE" (or `'user'`, or `TSIG 'secret'`) or
"Unsecured HTTP control channel", and a daemon whose file holds one
does not start. Kea 3.0 accepts all of them and says nothing. Kea's
switch `-X` turns the refusal off, together with Kea's checks of paths
and permissions, and Jen's changes to the file are refused even so, so
do not use it.

Jen's "Set up direct socket" form, its starter configuration and its
TSIG key form write the credential into the configuration. Jen cannot
write it as a file on the Kea host yet. The steps below do it by hand.
Kea 3.0, 3.2 and 3.3 all accept the result, so do this **before** you
upgrade from 3.0. The **No credentials in clear text** row of the
Health Center's readiness group names each daemon that needs it.

**A control socket.** On the Kea host, make the two files. Kea's own
account (`_kea` with the Debian and Ubuntu packages) must be able to
read them, and nobody else. Type the user name in place of `kea-api`,
and the password when asked. To change nothing in Jen, use the pair the
socket has now. A password must not contain a blank, because Kea 3.0 reads
the file up to the first one, nor a letter outside plain ASCII, which Jen and
Kea spell differently. Every sign of plain ASCII is fine: quotes, `\`, `$`, a
leading `-`. The user name must not contain a colon.

```bash
sudo install -o root -g _kea -m 640 /dev/null /etc/kea/jen-api.user
sudo install -o root -g _kea -m 640 /dev/null /etc/kea/jen-api.password
printf '%s\n' 'kea-api' | sudo tee /etc/kea/jen-api.user > /dev/null
IFS= read -rsp 'Password: ' PW; echo
if printf '%s' "$PW" | LC_ALL=C grep -qx '[[:graph:]]\{1,\}'; then printf '%s\n' "$PW" | sudo tee /etc/kea/jen-api.password > /dev/null
else echo 'Nothing was written: it is empty, or has a blank or a letter that is not plain ASCII.'; fi; unset PW
```

Then edit the daemon's file (`/etc/kea/kea-dhcp4.conf`,
`/etc/kea/kea-dhcp6.conf` or `/etc/kea/kea-dhcp-ddns.conf`). In the
`http` or `https` entry of `control-sockets`, put this in place of the
whole `authentication` block and leave the rest of the entry as it is:

```json
"authentication": {
  "type": "basic",
  "realm": "kea",
  "directory": "/etc/kea",
  "clients": [ { "user-file": "jen-api.user", "password-file": "jen-api.password" } ]
}
```

Daemons on one host that use one pair can use the same two files. A
second client of a socket needs files of its own. Keep the files
directly in `/etc/kea`: Jen's helper reads them there and in no
sub-folder.

Check the file as Kea's account, and restart the daemon only when the
check reports no error:

```bash
sudo -u _kea kea-dhcp4 -t /etc/kea/kea-dhcp4.conf
sudo systemctl restart isc-kea-dhcp4-server
```

For the other two daemons the commands are `kea-dhcp6` with
`isc-kea-dhcp6-server`, and `kea-dhcp-ddns` with
`isc-kea-dhcp-ddns-server`. Then press **Refresh** on the Health Center
as an admin: Jen reads Kea's files again and the row follows.

**Changing that password later.** Jen does not change a user whose name
is in a file: "Set up direct socket" is refused for such a socket and
says so. Write the new password into `jen-api.password` with the last
three lines of the first block above, restart every daemon that uses the file,
then type it into the API password field of that daemon under Settings
→ Kea. Kea reads the file when it starts, and between the restart and
the new password in Jen, Jen cannot reach the daemon.

**A TSIG key.** Make the file on the Kea host, with the base64 secret
when asked:

```bash
sudo install -o root -g _kea -m 640 /dev/null /etc/kea/d2-key.secret
IFS= read -rsp 'Secret: ' PW; echo
if printf '%s' "$PW" | LC_ALL=C grep -qx '[[:graph:]]\{1,\}'; then printf '%s\n' "$PW" | sudo tee /etc/kea/d2-key.secret > /dev/null
else echo 'Nothing was written: it is empty, or has a blank or a letter that is not plain ASCII.'; fi; unset PW
```

In `/etc/kea/kea-dhcp-ddns.conf`, give the key a `secret-file` in place
of its `secret`:

```json
"tsig-keys": [
  { "name": "d2-key", "algorithm": "hmac-sha256", "secret-file": "/etc/kea/d2-key.secret" }
]
```

```bash
sudo -u _kea kea-dhcp-ddns -t /etc/kea/kea-dhcp-ddns.conf
sudo systemctl restart isc-kea-dhcp-ddns-server
```

Jen's D2 Configuration tab then shows the key and its domains can name
it, as before. Adding a key of the same name on that tab writes the
secret into the configuration again, in place of the file.

#### Changing a socket by hand

"Set up direct socket" cannot change every socket. On Kea 3.2 and later it
cannot write one at all, and on every version it refuses a socket whose user
is in a file (`user-file`). Change such a socket in Kea's file. Do not remove
it to set it up again: on Kea 3.2 and later the form cannot put it back, and
Jen cannot reach the daemon until you add it by hand. On Kea 3.0 the form puts
back one with the user name and password in clear text. DHCP goes on either
way.

**Another port or address.** On the Kea host, edit `socket-port` or
`socket-address` in the daemon's file, then check the file and restart the
daemon as in the section above. In Jen, under Settings → Kea, change the
daemon's address and type its password again: Jen does not send a saved
password to a new address by itself. An `https` socket at another address
needs a new certificate too, so do the next steps first.

**A certificate from Jen's CA.** You need one when an `https` socket gets
another address, when an `http` socket becomes `https`, or when Jen says that
it holds no certificate for a socket, or another one than the socket presents.
If only the certificate is wrong, try **Rotate Kea CA** on Settings → Kea
first: it gives every `https` socket a new one where it stands. It refuses, and
says so, when Jen has no usable record of a certificate. These steps make that
record. They need Jen's own CA, `/etc/jen/ssl/kea-ca.crt`. Jen makes it, with
its client certificate, the first time **Set up direct socket** is asked for
`https` on a daemon that has no socket with a user file, also when Kea then
refuses the socket. Without it, make your own certificates, as under
[By hand](#by-hand). If only Jen's client certificate is missing or damaged,
**Rotate Kea CA** makes a new one.

On the **Jen host**, set two values. The first is the server's number in Jen
(1 is the main one), a dash, and `dhcp4`, `dhcp6` or `d2`. The second is the
address the daemon listens on. If the server's SSH host in Jen is written
differently, add it after a comma (`IP:10.10.10.20,DNS:kea01`).

```bash
NAME='1-dhcp4'
SAN='IP:10.10.10.20'
sudo -u www-data bash -s "$NAME" "$SAN" <<'END'
set -e; umask 077; cd /etc/jen/ssl; mkdir -p kea-servers; T=$(mktemp -d)
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/O=Jen/CN=kea-$1" -keyout "$T/key" -out "$T/csr" 2>/dev/null
printf '%s\n' "subjectAltName=$2" basicConstraints=critical,CA:FALSE keyUsage=critical,digitalSignature extendedKeyUsage=serverAuth subjectKeyIdentifier=hash authorityKeyIdentifier=keyid > "$T/ext"
openssl x509 -req -sha256 -days 1825 -in "$T/csr" -CA kea-ca.crt -CAkey kea-ca.key -set_serial "0x$(openssl rand -hex 16)" -extfile "$T/ext" -out "$T/crt" 2>/dev/null
install -m 600 "$T/key" "kea-servers/$1.key"; install -m 644 "$T/crt" "kea-servers/$1.crt"
rm -rf "$T" "kea-servers/$1".crt.stale "kea-servers/$1".crt.unknown
echo "Made kea-servers/$1.crt and .key"
END
```

Take the three files to the **Kea host**, with the account you use there:

```bash
sudo tar -C /etc/jen/ssl -cf - kea-ca.crt "kea-servers/$NAME.crt" "kea-servers/$NAME.key" | ssh you@10.10.10.20 'umask 077; cat > jen-tls.tar'
```

On the **Kea host**, as that account (`dhcp4` here is the part after the dash):

```bash
NAME='1-dhcp4'; D="/etc/kea/tls/${NAME#*-}"; T=$(mktemp -d)
tar -C "$T" -xf jen-tls.tar
sudo install -d -o root -g root -m 755 /etc/kea/tls "$D"
sudo install -o root -g _kea -m 644 "$T/kea-ca.crt" "$D/ca.crt"
sudo install -o root -g _kea -m 644 "$T/kea-servers/$NAME.crt" "$D/server.crt"
sudo install -o root -g _kea -m 640 "$T/kea-servers/$NAME.key" "$D/server.key"
rm -rf "$T" jen-tls.tar
```

An `https` socket that Jen set up names these files already: restart the
daemon. For an `http` socket that becomes `https`, set `socket-type` to `https`
and add these lines to the entry, then check the file and restart:

```json
"trust-anchor": "/etc/kea/tls/dhcp4/ca.crt",
"cert-file": "/etc/kea/tls/dhcp4/server.crt",
"key-file": "/etc/kea/tls/dhcp4/server.key",
"cert-required": true
```

In Jen, change the daemon's address to `https://` and type its password again.
If the CA bundle and client certificate fields are empty, put
`/etc/jen/ssl/kea-ca.crt`, `/etc/jen/ssl/jen-kea-client.pem` and
`/etc/jen/ssl/jen-kea-client.key` in them. A note about the old certificate on
Servers goes away when you acknowledge it.

#### By hand

On the Kea host, make the two credential files first, with the first
block of [Credentials in files on the Kea host](#credentials-in-files-on-the-kea-host).
After the edits below, check the file and restart the daemon as shown
there, and then fill in the address, user name and password under
Settings → Kea (or `jen.config`, as shown).

Always **keep the existing `unix` entry** in `control-sockets` alongside
the new one (`kea-shell` and some hooks use it), and **firewall the
HTTP(S) port to the Jen host** regardless of which option below you pick.

**Don't just point `direct` mode at the Control Agent's port (`:8000`).**
Switching `connection_mode` to `direct` without actually adding an
`http`/`https` entry to each daemon's own `control-sockets` list means
`api_url` is still reaching the Control Agent (if it's still running) —
and in direct mode Jen sends no `service` field, so the Control Agent
answers for *itself*, not for `kea-dhcp4`. `version-get` looks
identical either way (Kea reports the same version string), but
`config-get` comes back as the Control Agent's own config — no
`Dhcp4` key at all — so every page that reads live subnet data
(Dashboard, Subnets, drift detection, Health) goes quietly blank with
no error. **v5.28.1** made this loud instead of silent: a `config-get`
that answers as the wrong daemon in direct mode now returns a real
error naming which daemon actually answered, shown as a banner on the
Dashboard and Subnets pages; Settings → Kea → Probe identifies the
same mismatch before you even switch modes. If you hit this, add a
real `http`/`https` `control-sockets` entry as shown below — or let
"Set up direct socket" do it — not just a different port number.

**Recommended — HTTPS on a management address, mutual TLS.** Bind the
control API to a management IP (not `0.0.0.0`), use HTTPS, and require
a client certificate. In `kea-dhcp4.conf`:

```json
"control-sockets": [
  { "socket-type": "unix", "socket-name": "/var/run/kea/kea4-ctrl-socket" },
  {
    "socket-type": "https",
    "socket-address": "10.10.10.20",
    "socket-port": 8004,
    "trust-anchor": "/etc/kea/tls/ca.crt",
    "cert-file": "/etc/kea/tls/server.crt",
    "key-file": "/etc/kea/tls/server.key",
    "cert-required": true,
    "authentication": {
      "type": "basic",
      "realm": "kea",
      "directory": "/etc/kea",
      "clients": [ { "user-file": "jen-api.user", "password-file": "jen-api.password" } ]
    }
  }
]
```

Jen side:

```ini
[kea]
connection_mode = direct
api_url  = https://10.10.10.20:8004
api_user = kea-api
api_pass = your-password
api_ca          = /etc/jen/ssl/kea-ca.pem
api_client_cert = /etc/jen/ssl/jen-kea-client.pem
api_client_key  = /etc/jen/ssl/jen-kea-client.key
```

**Without a client certificate.** If you can't deploy a client cert to
the Jen host, set `"cert-required": false` on the Kea socket —
otherwise Kea demands a client certificate Jen can't present and the
TLS handshake fails. Jen side: `api_ca` only (no `api_client_cert` /
`api_client_key`). The connection is still encrypted and still
firewalled to the Jen host; it just isn't mutual.

**Plain HTTP.**

> ⚠️ Basic-auth credentials are sent **in the clear** over an `http`
> socket (ISC's own guidance). Bind to a management IP, **never
> `0.0.0.0`**, and firewall the port to the Jen host.

```json
"control-sockets": [
  { "socket-type": "unix", "socket-name": "/var/run/kea/kea4-ctrl-socket" },
  {
    "socket-type": "http",
    "socket-address": "10.10.10.20",
    "socket-port": 8004,
    "authentication": {
      "type": "basic",
      "realm": "kea",
      "directory": "/etc/kea",
      "clients": [ { "user-file": "jen-api.user", "password-file": "jen-api.password" } ]
    }
  }
]
```

**Making the certificates yourself.** A minimal private CA — one CA, a
server cert per Kea host (SAN = the management IP), one client cert for
Jen:

```bash
# CA
openssl req -x509 -newkey rsa:4096 -sha256 -days 3650 -nodes \
  -keyout ca.key -out ca.crt -subj "/CN=jen-kea-ca"

# Kea server cert (repeat per host; set the SAN to that host's mgmt IP)
openssl req -newkey rsa:4096 -nodes -keyout server.key -out server.csr \
  -subj "/CN=kea01" -addext "subjectAltName=IP:10.10.10.20"
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -sha256 -days 825 -out server.crt -copy_extensions copy

# Jen client cert
openssl req -newkey rsa:4096 -nodes -keyout jen-kea-client.key \
  -out jen.csr -subj "/CN=jen"
openssl x509 -req -in jen.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -sha256 -days 825 -out jen-kea-client.pem
```

On each **Kea host**: `ca.crt`, `server.crt`, `server.key` in
`/etc/kea/tls/` (`root:_kea` `640`). On the **Jen host**: `ca.crt` (as
`api_ca`), `jen-kea-client.pem`, `jen-kea-client.key` in `/etc/jen/ssl/`
(`root:www-data` `640`).

#### Notes

- **An `http` socket with no `authentication`** is accepted by Kea 3.0 and
  refused by Kea 3.2 and later. Jen needs a user name and a password on it.
- **Never point `api_url` at an HA peer port.** In Kea 3.2 the HA hook's
  `restrict-commands` defaults to `true`, so the HA listener only accepts
  HA commands — Jen must talk to each daemon's *own* control socket.
- The **Probe** button on Settings → Kea reports the running Kea version
  and whether `ca` or `direct` answered, with a recommendation. Pick the
  server and `dhcp4`/`dhcp6` to test with **that** server's own URL and
  credentials, or paste a specific URL into the box next to it to test a
  candidate direct socket. When it finds the Control Agent answering
  where a daemon socket should be, its recommendation names the file
  and key involved and points at "Set up direct socket" (on Kea 3.2 and
  later: by hand, above).
- **On Kea 3.2 and later the starter configuration below cannot be
  written in direct mode**: it holds the socket's user name and password in
  clear text, Kea's own check refuses it, the preview shows that and nothing
  is written. Start from ISC's packaged file and add the socket by hand.
- For a **brand-new** Kea with no config yet, "Author a starting
  kea-dhcpX.conf" (Settings → Kea, superadmin) writes the `control-sockets`
  list for you when `connection_mode = direct`: it respects the endpoint
  scheme (http vs https), asks for the TLS paths, sets `cert-required`
  from whether Jen has a client certificate, and generates per server from
  each server's own API settings — including a **bind address chosen per
  server**, defaulting to the address Jen dials for that one. Every
  direct-mode API URL must include an explicit port. The **Interfaces**
  field is shared across every target by default, but an HA pair whose
  nodes use different NIC names (`ens18` on one, `eth0` on the other,
  say) can override it per server (v5.19.1) — a second field appears
  under each server's bind-address picker once more than one SSH server
  is configured; leave it blank to keep using the shared list for that
  server.
- **Where the form's starting values come from (7.4.3).** The form takes interfaces, the lease database, the hooks and the control socket from the other daemon's file and the Control Agent's file. Jen reads both through the Kea host helper, so a closed `/etc/kea` (ISC's packages) is no obstacle. A host without the helper is read as the SSH user. A file that is there and cannot be opened or parsed is named on the page. Kea accepts comments in its files and this reader does not, so nothing is taken from a file with comments; ISC's stock files have them.
- **Writing the authored config is all-or-nothing (v5.68.0-beta.15).** It
  used to write server by server, so one server could end up with the new
  file and another with none (or with its old one), and "overwrite" replaced
  whatever happened to be on the host at that moment. It now goes through the
  same change set as every other multi-server edit: every server's config is
  built and checked (`kea-dhcpX -t`) before anything is written; each write is
  guarded with the file **Preview & Validate showed you** (a server with no file
  is guarded as "must not exist", so a file that appeared meanwhile is never
  overwritten); if a later server fails, the earlier ones are put back - a file
  Jen created is removed again, one it replaced is restored from what it read -
  and Jen's own `[subnets]` is written only when every server succeeded. A server
  whose file changed after the preview refuses with *changed since you
  previewed it*, so run Preview again. **Overwrite** means "replace the file I
  previewed"; an existing file is not replaced without the tick, and not at all
  unless it was previewed. A rollback that cannot finish (a server that is
  unreachable at that moment) is a banner on the Servers page, like any other
  change set. **Every server must have the Kea host helper at build 13 or later**
  (v5.68.0-beta.16): the undo of a file Jen created is the helper's `remove-config`, and a
  server without the helper used to be written through the old script and then could
  not be undone. Authoring refuses before it writes anything and names the servers to
  press **Update helper** on. Subnet names are checked first too (no comma, `=`,
  brackets or control characters, at most 64 characters), and Jen's own subnet record is
  part of the same all-or-nothing step: if it cannot be written, every server is put
  back.

### [kea_db] section

| Key | Description | Example |
|---|---|---|
| `host` | MySQL server hostname or IP | `YOUR-KEA-SERVER` |
| `user` | MySQL username for Kea database | `kea` |
| `password` | MySQL password | `your-password` |
| `database` | Kea database name | `kea` |
| `port` | MySQL port (v5.67.0-beta.8); blank or absent means 3306 | `3306` |
| `ssl_ca` | Path to a CA bundle on the Jen host. When set, Jen connects to Kea's database over TLS, verified against it; empty means a plain connection. The setup wizard's Connect step has a field for it (v5.67.0-beta.15) | `/etc/jen/ssl/kea-db-ca.pem` |

### [jen_db] section

| Key | Description | Example |
|---|---|---|
| `host` | MySQL server hostname or IP | `localhost` |
| `user` | MySQL username for Jen database | `jen` |
| `password` | MySQL password | `your-password` |
| `database` | Jen database name | `jen` |

### [server] section

| Key | Description | Default |
|---|---|---|
| `http_port` | HTTP port (redirects to HTTPS when cert installed) | `5050` |
| `https_port` | HTTPS port | `8443` |
| `trusted_proxies` | Comma list of reverse-proxy IPs / CIDRs to trust (v5.17.0) — see below | *(unset)* |
| `metrics_token` | Bearer token required to scrape `/metrics` | *(unset)* |

### Behind a reverse proxy (v5.17.0)

If Jen sits behind nginx / Caddy / Traefik, set `trusted_proxies` to the
proxy's address (an IP or CIDR, comma-separated for several):

```ini
[server]
trusted_proxies = 127.0.0.1, 10.0.0.0/8
```

When a request arrives from one of those addresses, Jen reads the real
client IP from `X-Forwarded-For` and the scheme from `X-Forwarded-Proto`.
Without this, rate limiting, the audit log and MFA trusted-device records
would all see the proxy's IP, and every client would look like the same
one. Requests from any *other* address ignore those headers entirely.

**The proxy must terminate HTTPS.** With `trusted_proxies` set Jen marks
its session cookie `Secure` and sends HSTS, on the assumption the browser
reached the proxy over TLS. Jen itself can then serve plain HTTP on the
loopback / private network between it and the proxy (no cert needed in
`[server]`).

### [updates] section (v5.32.0)

| Key | Description | Default |
|---|---|---|
| `channel` | Release channel this install follows: `stable` or `beta` — see "Release channels" under Upgrading Jen. Set from Settings → System → Updates; anything else is read as `stable`. | `stable` |

### [alerts] section (v5.68.0-beta.5)

| Key | Description | Default |
|---|---|---|
| `client_problem_threshold` | Optional. How many times within an hour one client must have the same kind of DHCP trouble (a NAK, a decline, a failed DNS update, …) before the **Client had DHCP trouble** alert fires — once per client and kind per 24 hours, whatever the count afterward. A whole number of 1 or more; anything else is logged and read as the default. | `3` |

Everything else about alerts is configured in Settings → Alerts & Integrations; this is the one alert setting that lives in `jen.config`, because the sweep that fires it runs in the background with no page to configure it from.

### [kea_ssh] section

| Key | Description | Example |
|---|---|---|
| `host` | Kea server SSH hostname or IP | `YOUR-KEA-SERVER` |
| `user` | SSH username on Kea server | `youruser` |
| `key_path` | Path to Jen's SSH private key | `/etc/jen/ssh/jen_rsa` |
| `kea_conf` | Path to kea-dhcp4.conf on Kea server | `/etc/kea/kea-dhcp4.conf` |

Leave `host` blank to disable subnet editing.

### [subnets] section

Maps Kea subnet IDs to friendly names. Format: `id = Name, CIDR`

```ini
[subnets]
1  = Production, 192.168.1.0/24
30 = IoT, 192.168.30.0/24
70 = VLAN70, 192.168.70.0/24
```

The ID must match the `id` field in your `kea-dhcp4.conf` subnet definition.

### [ddns] section

| Key | Description | Example |
|---|---|---|
| `log_path` | The DDNS log on the Kea server that Jen tails - D2's, or your own hook script's (Settings → Kea → DDNS) | `/var/log/kea/kea-ddns.log` |
| `dns_provider` | The server Jen looks names up on - lookups only, the DDNS page writes no DNS: `technitium`, `pihole`, `adguard`, `ssh` or `none`. Default `none` (v5.69.0-beta.7; it used to read `technitium` when absent - a file with an `api_url` or `api_token` and no `dns_provider` still reads as `technitium`) | `technitium` |
| `api_url` | The DNS provider's API base URL | `https://dns.example.com/api` |
| `api_token` | The DNS provider's API token | `your-token` |
| `forward_zone` | DNS forward zone | `example.com` |

---

## User Management

### Roles

| Role | Access |
|---|---|
| **Superadmin** | Full access to everything, all subnets, always — the only role that can manage users or use Database (export/import/backup/migrate) |
| **Admin** | Full management on assigned subnets — the day-to-day DHCP estate: subnets, shared networks, options, classes, reservations, leases, alert channels. DDNS naming and D2 configuration belong to no single subnet, so they need an Admin with EVERY subnet (7.4.0). Settings except the Databases tools, user management and where Jen connects to Kea (see below). Can be restricted to specific subnets (**Settings → Access & Security → Users → subnet access**); unrestricted by default |
| **Viewer** | Read-only access to Dashboard, Leases, Reservations, Subnets, DDNS, scoped to assigned subnets the same way as Admin |

**A global reservation (subnet id 0) is for an account with every subnet (7.4.1).** Explain, the Investigation page, global search and the Timeline show its holder (name, identifier, address) to no subnet-restricted account or API key, which get the answer an unknown client gets; Explain says that a global reservation, which the account does not read, can change its result.

**Three pages are for unrestricted accounts only (an admin with every subnet, or a superadmin): Doctor, Config history and, from 7.0.0-beta.10, Settings → Logs.** The audit log and the alert-delivery log carry rows with no subnet - their text names subnets, clients and servers a scoped admin cannot see - so a subnet-restricted admin who opens Logs is sent back to Servers with "Logs need access to all subnets." instead.

On the audit log, **Export CSV** downloads the events the search and the filters match, newest first, 100,000 at most, as `jen-audit-log.csv` (columns `timestamp_utc`, `user`, `action`, `entity`, `details`, `ip`). It is for the same accounts as the page, a cell that would open as a formula in a spreadsheet starts with a single quote, and every export is itself an audit event (`EXPORT_AUDIT_LOG`, with the number of rows and the filters).

**An admin makes the authentication policy stricter only (7.0.0-beta.10).** Settings → Access & Security has three global knobs that weaken every account's protection when loosened: the MFA policy (the rule since v5.69.0), the session timeout and login rate limiting. An admin may shorten the timeout, lower the attempts allowed or lengthen the lockout, and may move the lockout to *both* (IP and username, whichever bucket fills first); turning the timeout or the rate limiting off, lengthening the timeout, allowing more attempts, shortening the lockout, or moving the lockout from *both* to one bucket or from one bucket to the other is a superadmin's change ("Only a superadmin can make ... less strict."; 7.0.0-beta.11 - *both* counts two buckets and locks on the larger, so leaving it drops one). The three rate-limit measures are judged together: a change that loosens any one of them is refused for an admin, so an admin cannot trade fewer attempts for a shorter lockout - a superadmin makes that trade. The attempts are bounded at 1000 and the lockout at a week (10080 minutes); 0 keeps its meanings (unlimited; until cleared), and a lockout of 0 counts the failed attempts of the last week and then locks the address or the account UNTIL *Clear lockouts* is pressed (7.0.0-beta.12: it used to end by itself within a day, because the failed attempts it was counted from were pruned after 24 hours; the lockout is its own record now, and the attempts are kept for a week). The minutes a locked-out user is told are the minutes until enough of their attempts have aged out for the count to fall below the threshold, so the number never grows after they have waited it. Saving the rate-limit, session-timeout, alert or report settings writes every row of the policy in one transaction and says "saved" only when it is; a write that failed is an error on the page and leaves the previous policy in force. The bounds hold on the way in and on the way out (7.0.0-beta.11): a value stored past them by an earlier release is read as the bound, a rate-limit mode outside the four words is read as *both*, and a retention stored past ten years prunes at ten years instead of never.

**Where Jen reaches Kea is a superadmin's setting (v5.69.0-beta.10).** The Kea API address, user and password, the connection mode, the SSH host, user and config path, the additional servers and the D2 control socket decide where Jen's credentials are sent, so they belong to the role that owns Jen's secrets, and a change asks for the superadmin's password if it has not been confirmed in the last ten minutes. An admin sees these cards as facts (the address, the user, whether a password is saved, the helper table and its Check button) and the sentence "Only a superadmin changes where Jen reaches Kea."; the Probe button still tests a daemon of the host Jen already reaches. The rule is held where every change to Jen's configuration passes, so a hand-made request or a plugin that changes the Kea API address, the SSH target or the set of servers is judged the same way as the page (the Kea6 and D2 sockets, an additional server's IPv6 and D2 addresses and both database hosts are on the same guard since 5.69.0-beta.11). The Kea log path sits on the SSH card and moves with it.

**Passwords follow their host (v5.69.0-beta.11).** A saved password is used at its own endpoint, or by another daemon of the SAME host (Kea6 and D2 are other daemons of one Kea: they use the Kea API's
password unless given their own). A daemon on a DIFFERENT host with no password of its own is sent nothing with the Kea API's, and the Health Center row "Every endpoint has a credential" and Tools → Doctor
name it: set its own under Settings → Kea. An additional server that used to inherit the primary's password across hosts was converted once, on the first start of 5.69.0-beta.11: its section now holds a
copy of the primary's password with the label "shared copy", an audit row (`CONFIG_MIGRATION`) says so, and a later change of the primary's password does not follow it - **Copy the primary's again** on the
Servers & HA card does that on purpose. A saved password also does not move with its endpoint: changing a host and leaving the password box empty is refused, and so is saving the same password for two hosts in a save where you typed neither
(a password you type in a save is yours to put on both). A Kea with no authentication takes a daemon's "No password" box, which is an explicit blank: nothing is withheld and nothing is sent.

**What a subnet-scoped account sees of IPv6.** The subnet list of an account is a list of IPv4 subnets, so an IPv6 subnet is judged through the IPv4 subnet it is paired with (the third field of its `[subnets6]` line). A paired IPv6 subnet is visible to the accounts that can see its IPv4 subnet. From 7.4.0-beta.3 an account can also be given an IPv6 subnet by its own id: with IPv6 on in Jen and at least one IPv6 subnet, the Add User and Edit User dialogs show a second list, **IPv6 subnets of their own**, under the subnet list, saying for each which IPv4 subnet it is paired with or that it is not paired. A subnet ticked there is visible to the account whether it is paired or not, and a paired subnet whose IPv4 subnet is ticked above needs no second tick. The list is hidden for a Superadmin and while All Subnets is ticked (such an account has every IPv6 subnet already), a single sign-on account keeps the list an administrator set (the identity provider names IPv4 subnets only), and an account may have no IPv4 subnet at all when it has an IPv6 subnet of its own (it then sees no IPv4 data). Nothing changes on upgrade: an account's list starts empty. With IPv6 off in Jen the list is not on the page and a list saved earlier is kept. An IPv6 subnet that is neither paired with an IPv4 subnet of the account nor in its own list is visible only to accounts with no subnet restriction. This holds for the IPv6 views of Leases, Devices and Reservations, the add and delete reservation forms, the Subnets page and its edit pages, the Dashboard's IPv6 numbers, global search and the Investigation page. On the Subnets page and the Dashboard an IPv6 subnet is drawn inside its IPv4 subnet's card only when the account sees that IPv4 subnet; otherwise it has a card of its own, with its Edit, Move and Delete, and the IPv4 subnet is not named. Asking for an IPv6 subnet the account cannot see, by hand-typing its id, returns "not found", the same as an id that does not exist. If a scoped account is missing IPv6 data you expect it to have, check that the subnet has a pairing.

### Adding a reservation: Use next free

On **Add Reservation**, **Use next free** fills in the lowest address of the chosen subnet's pools that has no lease and no reservation. Jen asks Kea's running configuration for the pools and Kea's database for the rest: an address counts as taken while a lease on it has not expired (a declined address too) and when any reservation names it, in any subnet. The subnet's own network and broadcast addresses are never offered. When no address is suggested the form says why: no pool, every address taken, Kea not answering, or a subnet with `reservations-out-of-pool` on, where Kea expects every reservation outside the pools and Jen cannot know which addresses there are in use. The address is a suggestion: nothing is reserved until the form is saved, and Kea decides then.

### Adding Users

Go to **Settings → Access & Security → Users → Add User**. Enter a username, password (minimum 8 characters), and select a role. Under **Subnet Access** tick **All Subnets**, or the subnets the account may use - not both; with nothing ticked the account is not created.

The list's **Last sign-in** column is the moment the account last completed a sign-in, in UTC: the password alone, the second factor when the account has one, or single sign-on. A password that was given without its second factor is no sign-in. A dash is an account with no sign-in recorded since Jen began recording it; an API key's requests are not sign-ins.

### Session Timeout

Go to **Settings → Access & Security → Session Timeout** to set the global default timeout in minutes. Individual users can have their own timeout override set from the Users page.

### Sessions and step-up (v5.17.0)

- **Sign out** is a button, not a link — a `GET /logout` shows a confirm
  page, only the `POST` ends the session. The session is fully cleared on
  every login and every logout.
- **Confirm-your-password prompts.** Changing your own MFA — enrolling
  another authenticator, regenerating backup codes, adding or removing a
  trusted device, or a superadmin resetting someone's MFA — requires that
  you authenticated (password, plus a code if you have MFA) within the
  last **10 minutes**. Otherwise Jen shows a short "confirm your identity"
  screen first. A failed confirmation counts toward the same lockout as a
  failed login.

---

## Multi-Factor Authentication (MFA)

Jen supports two kinds of second factor, and a user may enroll either or both: TOTP authenticator apps (Google Authenticator, Authy, 1Password, etc.) and, from v5.31.0, passkeys (WebAuthn / FIDO2 — Windows Hello, Touch ID / iCloud Keychain, Android, 1Password, Bitwarden, Keeper, YubiKey and similar hardware keys). Both sit *behind* the password: passkeys are a second factor here, not a passwordless login.

### MFA Policy

Go to **Settings → Access & Security → MFA policy** to set the policy:

| Policy | Behavior |
|---|---|
| Off | MFA disabled for all users |
| Optional | Users can enroll but are not required to |
| Required for Admins | Admin accounts must use MFA |
| Required for All | All accounts must use MFA |

### Enrolling MFA

Go to **Profile → Security → Enable MFA**. Scan the QR code with your authenticator app. Save your backup codes — they are shown only once.

### Passkeys (v5.31.0)

On the same **Profile → Security** page, **Add a Passkey** starts the browser's own passkey prompt; give it a name (which laptop, which key) so the list stays readable. A passkey can be a user's first factor (the forced-enrollment flow accepts one just like an authenticator app, and issues backup codes the same way) or an addition beside TOTP. At login the verification page opens on a **Passkey** tab when one is enrolled, with Authenticator and Backup Code still available; "remember this device" works the same for all three. Step-up confirmations (`/auth/reauth`) accept a passkey in place of a code.

What an administrator needs to know:

- **Passkeys are bound to the address users type.** The WebAuthn relying-party id is the hostname of the page (`jen.lan`, `10.0.0.5`, …), without the port. Renaming the host or moving Jen to a new address invalidates every enrolled passkey — users enroll again. Behind a reverse proxy, set `[server] trusted_proxies` so Jen sees the external scheme, and forward the original `Host` header.
- **Browsers only create passkeys on a secure page** — https, or `http://localhost`. Over plain http on a LAN address the Add-a-Passkey card explains this and offers nothing; set up HTTPS (or terminate TLS at a trusted proxy) first.
- **What Jen stores** is the credential's public key, its id, a signature counter, and the name — nothing secret, so nothing to encrypt (unlike TOTP secrets, ARCHITECTURE §3.6). An assertion whose counter did not advance is rejected as a cloned authenticator.
- **Removing** the last factor is refused while MFA is required for that account, exactly as for TOTP. A superadmin's **Reset MFA** on the Users page clears passkeys along with everything else.
- The lockout below applies to passkey attempts too.

### Trusted Devices

After successful MFA login, you can choose to trust the device for 30 days. Trusted devices skip MFA on subsequent logins. Manage trusted devices under **Profile → Security → Trusted Devices**.

### MFA Lockout

To prevent brute-forcing a TOTP code or backup code, the MFA verification step locks out after 10 failed attempts for 15 minutes. This is fixed and separate from the login rate limiting below — it isn't affected by that setting and is never permanent, so a locked-out user just needs to wait 15 minutes rather than contact an admin.

---

## REST API

Jen provides a REST API at `/api/v1/`, read-only unless a key is given write access, for integration with Home Assistant, Zabbix, and custom scripts.

### Authentication

All endpoints (except `/api/v1/health` and `/api/v1/openapi.json`) require an API key in the request header:

```
Authorization: Bearer jen_your_key_here
```

### Managing API Keys

Go to **Settings → Access & Security → API Keys** to generate, view, and revoke keys. A key is shown only once at creation — copy it immediately.

### Endpoints

| Method | Path | Description |
|---|---|---|
| GET | `/api/v1/health` | Jen's liveness — no auth, no Kea call, and the body is `jen_version` alone (v5.65.12; it carried Kea's cached state and the subnet count from 5.65.6, narrowed to a per-server list in 5.65.8, moved to `/api/v1/health/kea` in 5.65.10, and dropped entirely here since every real consumer reads `jen_version` only) |
| GET | `/api/v1/openapi.json` | This same API as an OpenAPI 3.0 document — no auth, by design: generated from one static description with no database access, so the only values in it specific to this install are the version (already public on `/api/v1/health`) and this server's own URL, reflected back (v5.66.0-beta.4; see `docs/ARCHITECTURE.md` §3.15 for the full unauthenticated-surface list) |
| GET | `/api/v1/health/kea` | A live probe of the server Jen is serving from (in an HA pair, the active one) — needs an API key; one Kea call, so it can take as long as the Kea API timeout when it is unreachable (v5.65.6); returns `kea_up`, `kea_version`, `kea_checked_at`, `server`, `servers` (every server's last known state, cached, since 5.65.10) and `subnets` (since 5.65.12); while IPv6 is on, each server also carries `kea6` (`configured`, `up`, `version`, `checked_at`, from the last probe: nothing is asked of kea-dhcp6 for the request) |
| GET | `/api/v1/subnets` | Subnet utilization with pool sizes; since v5.36.0 also `peak_30d`, `trend_per_day`, `days_to_90pct` and `forecast` (rising / flat / falling / insufficient) |
| GET | `/api/v1/servers` | Kea servers, HA state, and `packet_health` — `{status, window_minutes, rates}`, null until two snapshots exist (v5.41.0); while IPv6 is on, each server also carries `kea6` as `/api/v1/health/kea` does |
| GET | `/api/v1/events` | Raw event stream rows — params: mac, ip, kind, since (ISO 8601), limit (v5.42.0) |
| GET | `/api/v1/timeline/{mac}` | One client's merged timeline — events, matching audit/alert entries, current lease/reservation/device (v5.42.0) |
| GET | `/api/v1/health/checks` | The Health Center run as JSON, scoped to the key's subnet access (v5.43.0) |
| GET | `/api/v1/health/readiness` | Just the Kea 3.2 readiness group + its `{ready, actions, checked, unread}` summary (v5.43.0; `unread`, 7.4.4: the credentials in Kea's configuration were not all read, and `ready` is then false) |
| GET | `/api/v1/leases` | Active leases — params: subnet, mac, hostname, limit |
| GET | `/api/v1/leases/{mac}` | Single device lease with active boolean |
| GET | `/api/v1/devices` | Device inventory — params: mac, name, subnet, limit |
| GET | `/api/v1/devices/{mac}` | Single device with online status and current lease |
| GET | `/api/v1/reservations` | Reservations — params: subnet, limit |
| POST | `/api/v1/reservations` | Create a reservation — JSON `{subnet_id, ip, mac, hostname?, dns?, notes?}` → 201 (v5.34.0, write key) |
| DELETE | `/api/v1/reservations/{host_id}` | Delete a reservation by Kea host id (v5.34.0, write key). It works where Jen reads reservations from Kea's database |
| DELETE | `/api/v1/reservations/{res_key}` | Delete a reservation by its key (7.3.0-beta.3, write key). Every reservation the API returns carries `key`: the IPv4 subnet id, the identifier's type and the identifier in hex, joined by `~` (`30~hw-address~aabbccddeeff`) |
| GET | `/api/v1/subnets6` | IPv6 subnets with `active`, `reserved`, the pool figures of a finite pool (`na_*`, `pd_*`) and `not_read` (7.4.0-beta.2). A figure that could not be read is `null`, never 0. `not_read` holds a sentence for `active` and `reserved` only; a pool figure is `null` both for a pool that is not finite and for one whose configuration could not be read, and `not_read` does not tell them apart. While IPv6 is off, every IPv6 route answers 404 `IPv6 is off in Jen.` |
| GET | `/api/v1/leases6` | Current IPv6 leases — params: subnet (id or name), type (`na` or `pd`), search, expired (`1`), limit, page; answers `leases`, `count` and `total` (7.4.0-beta.2) |
| GET | `/api/v1/leases6/{duid}` | One client's current IPv6 leases, by DUID in hex with or without colons: an address and a delegated prefix come together (7.4.0-beta.2) |
| GET | `/api/v1/reservations6` | IPv6 reservations wherever kea-dhcp6 keeps them — params: subnet, search, limit, page; a 503 where kea-dhcp6 did not answer for its configuration file, never a short list (7.4.0-beta.2) |
| POST | `/api/v1/reservations6` | Create an IPv6 reservation — JSON `{subnet_id, identifier_type (duid or hw-address), identifier, hostname?, addresses?, prefixes?}` → 201 (7.4.0-beta.2, write key) |
| DELETE | `/api/v1/reservations6/{res_key}` | Delete an IPv6 reservation by its key (`6~<IPv6 subnet id>~duid~<hex>`), 7.4.0-beta.2, write key; `copy_remains` is true when the hosts database holds a copy of it that kea-dhcp6 uses now |
| PATCH | `/api/v1/devices/{mac}` | Set a device's `name`, `owner`, `notes` (any subset; `null` clears) (v5.34.0, write key) |
| POST | `/api/v1/subnets/{id}/notes` | Set the subnet's note — JSON `{text}` (empty clears) (v5.34.0, write key) |

Full documentation with examples is available at **Settings → Access & Security → API Docs** in the Jen interface, and as an OpenAPI 3.0 document at `/api/v1/openapi.json`.

### Writing through the API (v5.34.0)

A key has the same second list: with IPv6 on, **Create New API Key** shows **IPv6 subnets of their own** under Subnet Access, limited to the IPv6 subnets the creator can see. A key reaches an IPv6 subnet through the IPv4 subnet it is paired with or by the id ticked there; it is not used when All Subnets is ticked, and kea-dhcp6's global reservations (subnet 0) are for a key with every subnet only.

Write access is **per key and off by default**: tick *Allow writes* when creating the key. A read-only key gets `403` on every write endpoint; every key created before v5.34.0 is read-only. Writes honor the key's subnet scope exactly as reads do, are audited with the key's name as the actor (`[api-key:Home Assistant] …`), and are limited to 60 per minute per key. A reservation is written where Kea keeps its reservations, as the Reservations page does: in the hosts database through Kea's `host_cmds` hook, else in Kea's configuration file, which Jen changes over SSH and then restarts the daemon, or over the API with no restart for a daemon on Live API (IPv4 and IPv6 alike, each daemon by its own write mode). A Kea refusal (duplicate address, unknown subnet) comes back as `502` with Kea's own message, and a configuration file that was not changed as `409`. An IPv6 subnet is reached by a key limited to IPv4 subnets only through the IPv4 subnet it is paired with; an IPv6 subnet with no pair, and kea-dhcp6's global reservations, are for a key with every subnet. A hidden IPv6 subnet, reservation or lease is answered exactly as one that does not exist. A 502 whose body carries `transport` was a failure to reach Kea, not Kea's refusal: with `timeout` Kea may have applied the change, so read the reservation again before sending it a second time; with `connect` no answer came, and a connection that was lost after the request was sent may have reached Kea. Nothing else that edits a Kea configuration file (subnets, pools, options, classes) is exposed through the API; those need the preview-and-apply flow in the UI.

### Home Assistant Quick Start

```yaml
# Presence detection — is this device home?
rest:
  - resource: "https://your-jen-url/api/v1/devices/aa:bb:cc:dd:ee:ff"
    headers:
      Authorization: "Bearer jen_your_key_here"
    binary_sensor:
      - name: "Phone Home"
        value_template: "{{ value_json.online }}"
        device_class: presence
```

---

## Device Fingerprinting

Jen automatically identifies devices by manufacturer and type using OUI (MAC address prefix) lookup. This runs in the background every 30 seconds — no configuration required.

### How It Works

The first 3 bytes of every MAC address are assigned to a manufacturer by the IEEE. Jen maintains a database of 800+ OUI prefixes mapped to manufacturers and device types. Identified devices show a brand logo badge next to their hostname on the Device Inventory, Leases, Reservations, and Dashboard pages.

For devices with randomized MAC addresses (iOS 14+ private MACs), Jen falls back to hostname pattern matching.

### Manual Override

To override the auto-detected type for a device, click the edit (✏) button on the Device Inventory page and select a device type from the dropdown. Manual overrides show a 🔒 indicator and are preserved through background tracking updates.

### Custom Brand Icons

Go to **Settings → Appearance → Brand Icons** to:
- View the 24 bundled brand logos
- Upload a custom SVG to override any bundled icon or add a new manufacturer
- Remove custom icons to revert to bundled versions

Custom icons are stored in `/var/lib/jen/icons/` (v5.13.0; `/opt/jen/static/icons/custom/` before that) and survive upgrades — that directory, like the rest of `/var/lib/jen`, is never touched by an upgrade.

---

## Theming (v5.55.0)

Every color in Jen's UI is a CSS token (`jen/services/theme.py`), not a hard-coded hex value — a theme is just a set of values for those tokens.

### Choosing a theme

Any logged-in user — any role — can pick their own look from the palette icon in the nav bar (the **Display** menu, desktop) or the **Display** button in the phone's More sheet. The choice is per-browser (stored in `localStorage`), so it doesn't affect anyone else and doesn't need a page reload to take effect. The first row of the list is the install's default, marked **(default)**; **Match My System** follows the operating system's light or dark setting.

Seven presets ship with Jen:

- **Dark** — the install default since day one. Byte-identical to what every prior version rendered; upgrading never changes anyone's look.
- **Light**
- **High contrast** — every text/background pairing is at least 7:1 (WCAG AAA)
- **Phosphor** — amber-on-green terminal look, monospace UI on desktop only (a phone keeps the regular font — a mono table would overflow it)
- **Slate** — a cooler dark theme, blue-gray surfaces with a blue accent
- **Ember** — a warm dark theme, near-black with an orange accent
- **Retro** — an early-90s desktop: a teal background behind gray panels, a navy accent and beveled borders

A user who hasn't picked one gets the install's default theme, below.

### Times in your zone or in UTC (v5.70.0-beta.1)

Jen stores and prints every moment as UTC. Beside the theme, the same Display menu has a **Display Times** choice - *Local Browser Time* (the default) or *UTC Time* - and the page shows every
timestamp (lease obtained and expiry, last seen, the audit and alert logs, the dashboard's recent leases) in the one you pick. The UTC wording stays in the tooltip of a local time, and a page
without JavaScript keeps showing UTC. Like the theme, the choice belongs to the browser, not the account.

### A subnet's badge color (v5.70.0-beta.1)

On **Subnets**, an admin clicks the badge beside a subnet's name to choose its color from seven (blue, green, red, orange, yellow, purple, mono); each swatch shows the subnet's own name in that color. The
color is kept by subnet, beside the subnet's note, in Jen's own database - it is not an edit of Kea's config and restarts nothing. A subnet with no choice is blue, as every subnet was before.
Wherever a subnet badge is shown (Leases, Devices, Reservations, the dashboard, Search) it is a link to that page filtered to the subnet.

### Messages, copying and the page size (v5.70.0-beta.2)

Jen no longer opens the browser's own pop-up boxes. A short answer ("Filter saved", "Codes copied", "Could not save the color") appears as a small notice in the bottom-right corner of the
window (above the tab bar on a phone): a success or an info notice leaves after five seconds, and waits while the pointer is on it; an error or a warning stays until you close it. A question
that needs a typed answer - naming a saved filter - is Jen's own dialog: Enter confirms, Escape cancels, an empty name cancels. A note about a field (a picture over 200 KB, a missing
database choice) is printed beside the field. The messages at the top of a page have a close button too, and a success or an info message there fades after six seconds; an error stays.

On Leases, Devices, Reservations and Search, a MAC address or an IP address is a button: click it to copy it. Where the page is served over plain http, which many home LANs do, the browser
refuses its clipboard interface, so Jen selects the text and uses the older copy command instead; the notice says what was copied. On a phone, tapping an IP address copies it, and tapping
the rest of the row opens the row's actions as before.

The list pages show one summary line above the table, inside the part that changes when you filter, so it always matches what is listed: "212 active leases in IoT - 9 expire within the hour - 14
reserved" on Leases. The reserved count is for the rows on the page shown when the list is paged. A search that matches nothing says so, names what you searched for, and offers **Clear
filters**, which drops every filter and keeps your rows-per-page and sort order.

On Leases the two counts are links: "9 expire within the hour" lists only those leases (`?expiring=1`) and "14 reserved" only the leases whose client has a reservation (`?reserved=1`). Each
is one more condition of the list's own query, so it stays inside the subnets the account may see: a subnet-restricted account's "reserved" matches a reservation only in a subnet it may see,
which is also what its count and its rows' **Reserved** marks say. A subnet it may see is one of its own that Jen's `[subnets]` names, which is what the
Reservations list and Investigate show it too. A reservation of a client is one made by hardware address: a client-id, circuit-id, flex-id or DUID reservation
whose bytes happen to equal a client's hardware address belongs to another client and marks nothing. The lease of a client with a reservation is not released,
one at a time or in bulk: Kea would give it the reserved address again. The filters are kept by a search, a sort and a page change, can be saved with **Save Filter**, and do not apply to the history.

The rows-per-page choice on Leases, Devices and Reservations is remembered in the browser, one value per page, in a small cookie named `jen_view` (it holds nothing but those choices, is not a
secret, and is sent only to Jen). Show all, 50, 100 and 250 are the only values it accepts; anything else in it is ignored and rewritten. The history and stale-only views are not remembered:
they open as ordinary lists the next time.

### Install default

Go to **Settings → Appearance → Theme** (superadmin only) to set which theme a viewer gets before they've picked one for themselves. Changing it doesn't affect anyone who has already made their own choice.

### Custom palette

A superadmin can also define the install's own palette: 11 colors (background, three surface shades, border, text, muted text, and the primary/success/warning/danger accents), a corner radius, and whether to use the monospace UI on desktop. The form shows a live preview and flags any pairing under WCAG AA (4.5:1 for body text, 3:1 for muted text and the primary accent) as you edit — these are warnings, not a block, in case the install has its own reason. "Start from…" copies a built-in preset's values into the form as a starting point.

Every color is validated as a plain hex value (`#1a1a2a` or `#fff`) on save — nothing else is accepted, so a saved palette can never inject anything beyond a color into the page. Once saved, "Custom" appears as a choice both in the install-default dropdown above and in every user's own picker.

Removing the custom palette falls the install default back to Dark if it had been set to Custom; anyone who had personally picked Custom falls back to Dark too, the next time they load a page.

### Login page

Go to **Settings → Appearance → Login Page** (superadmin only) to set how the sign-in page, the MFA challenge and the forced password change page look. These pages are drawn for someone who is not signed in yet, so they follow nobody's theme: the look is one setting for the whole install, and a person's own theme pick does not change it.

| Setting | Default | Accepts |
|---|---|---|
| Background color | `#0D0D0D` | `#` and six hex digits |
| Login card background | `#141414` | `#` and six hex digits |
| Primary accent color | `#00B4D8` (Jen Blue) | `#` and six hex digits |
| Animated waterfall color | `#00B4D8` | `#` and six hex digits |
| Background illumination color | `#00B4D8` | `#` and six hex digits |
| Animation opacity | 0.18 | 0 to 0.6, two decimals |
| Enable animated background | on | on or off |
| Enable background illumination | on | on or off |
| Enable background grid | on | on or off |

The preview beside the controls is the sign-in card itself. It follows every control at once, the waterfall included, and nothing changes for anyone until you press **Save Login Page**. **Reset to Defaults** asks first and then puts all nine values back. Each save and each reset is one line in the audit log (`SAVE_LOGIN_LOOK`, `RESET_LOGIN_LOOK`).

Jen works the rest out from those values, so there is no text color to set:

- **The button** (Sign In, Verify, Set New Password and the idle-session dialog's Stay signed in on the forced password change page) is the accent color, with near-black or white text, whichever has the higher contrast on it. That is 4.5:1 or better for any accent you can pick.
- **The card's text** follows the card: light text on a dark card, dark text on a light one, each at 4.5:1 or better on the card. Field borders, the focus ring, the divider, the grid and the version badge are the accent at fixed strengths.
- **The waterfall** draws in three shades of its one color and fades toward the background color. Its behavior, speed and density do not change. The second illumination orb is a darker shade of the illumination color.
- **Errors, warnings and success messages** keep their own red, amber and green whatever the accent is.
- **The logo.** With no uploaded logo the pages show Jen's own, with "Kea DHCP Management" drawn in it: the file with light letters on a dark card, the file with dark letters on a light card. A logo uploaded under **Branding** on the same page is shown on these pages too (one upload brands the navigation bar and the sign-in pages), 72 px high and never stretched, with the line "The Kea DHCP Management Console" under it.

Every value is checked again on the server by the same rules as in the page. One bad value refuses the whole save and says which field it was; nothing is stored. A stored value that fails its rule (a row edited by hand, or restored from a file) is read as its default, so the page always renders. An install that has saved nothing shows the defaults: after an upgrade there is nothing to do.

The nine values are rows of Jen's `settings` table (`login_bg_color`, `login_card_color`, `login_accent_color`, `login_waterfall_color`, `login_glow_color`, `login_anim_opacity`, `login_anim_enabled`, `login_glow_enabled`, `login_grid_enabled`). They survive a restart and an upgrade, and they are in every Jen backup and export that includes Settings; a restore brings them back. Someone who is not signed in receives the look and nothing else: the page carries the colors it draws with, no setting name and no settings address.

A browser that asks for reduced motion (`prefers-reduced-motion`) gets one still frame of the waterfall and orbs that do not drift, whatever the switches say.

### Jen's own logo

Where no logo has been uploaded, the navigation bar, the About page, the error page and the Appearance page show Jen's logo as an SVG in one of two versions: light letters for a dark background, dark letters for a light one. The theme decides which (Light and Retro take the dark letters, as does a custom palette whose colors are light). A navigation bar with a saved **Nav Bar Color** takes the version that reads on that color. The favicon, the phone's home-screen icons and the README image are unchanged.

---

## Bundled plugins

Seven plugins ship inside Jen (every directory under `plugins/`; `shipped_plugin_ids()` in
`jen/services/plugins.py` is the list). None is on until you enable it under **Settings → Plugins**, and a change
there needs a Jen restart. Each keeps its own tables in Jen's database (created by its own migrations when it
first loads), sends nothing anywhere until you configure a target, and follows the same subnet rules as the core
pages: a restricted user sees only what belongs to their subnets. From 7.4.0-beta.4, with IPv6 on in Jen, Wake & Actions lists
the hosts kea-dhcp6 knows, Presence follows a tracked device by IPv6 too, and Network Discovery has a passive IPv6 view (it never
scans an IPv6 prefix); each is described under its own name below. From 7.4.0-beta.2, with IPv6
on in Jen, DNS Sync can publish AAAA records (a switch per DNS server, off until you turn it on), Host Watchdog can probe an
IPv6 address and Switch Port Locator can reach a switch at one, and each judges an IPv6 address by the IPv4 subnet its IPv6
subnet is paired with (the IPv6 subnets an account is given by their own id, above, are not read by the plugins: an unpaired subnet is in no plugin's scope). None needs
anything beyond what is listed below. Adding, removing and acting on things is an admin action in every one;
viewers are read-only. What a plugin needs from the Jen host is checked by the plugin, not assumed: if the
program is missing the page says so.

**Kea's leases and reservations (7.3.0-beta.7).** The plugins ask Jen for them, so they show the same leases and
reservations as Jen's own pages wherever Kea keeps them: its MySQL database, a database only Kea reaches, a lease file,
its configuration file. When Kea cannot be read, no plugin acts on an empty answer: DNS sync stops the sync and says so on
the server's row, Presence changes no client's state, and the pickers of Watchdog and Wake-on-LAN show no reservations. A plugin that is not one of the seven and reads Kea's MySQL tables itself is shown with the chip
"reads Kea's MySQL tables" under **Settings → Plugins** on an install where Jen reads a half of Kea's data from Kea, and
Health names it in "Plugins read Kea's data through Jen". It still runs; ask its author for a release that reads through Jen.

**Network Discovery** — finds devices on a subnet that Kea does not know about. *Needs* `nmap` on the Jen host
(Settings → Plugins offers an Install button on a systemd host). *Stores* scan results (the last three per
subnet), the hosts you marked known, and its schedule in its own `nd_*` tables. *Sends* probes to the addresses of
the subnet you scan and, when an unknown host appears, a "Rogue Device" alert to the channels you opted in. The
known list has no subnet, so marking or forgetting a host is for an administrator who can see every subnet (5.65.9).
The scan is IPv4 only and stays so. With IPv6 on in Jen (plugin 1.5.0), **IPv6 on the network** is a passive view that
sends nothing and stores nothing: the leases and reservations of kea-dhcp6 beside the IPv6 neighbor table of the Jen host
(`ip -6 neigh show`, run as Jen's own user, no new privilege). A device in the table that kea-dhcp6 does not know is marked
"On the network, not from DHCP" and linked to the IPv4 client of the same hardware address when Jen knows one; a link-local
address is shown as such and is never a device of its own beside a known address. The view is scoped by the IPv6 subnet.

**IPAM Lite** — the whole address space of a subnet, Kea-managed or not: what is leased, reserved, static or
planned, with labels and owners. *Needs* nothing from the host. *Stores* the static and planned entries, the
unmanaged subnets you add, and an assignment history in its own `ipam_*` tables. *Sends* nothing outside Jen, except
a conflict alert when a static entry's address is taken by a DHCP client. The subnet page folds every run of four or
more empty addresses into one row, on subnets of any size (`?all=1` shows them all).

*IPv6 (IPAM Lite 1.10.0, Jen 7.4.0).* With IPv6 on in Jen, the IPAM overview has a section **IPv6 prefixes** with a card
for each IPv6 subnet the account may see. An IPv6 subnet is shown as a prefix and never as a grid: a /64 holds 2^64
addresses, so nothing is drawn or counted address by address, and every size on the page is arithmetic (a number while
it is short, a power of two above that). The page of a prefix shows the address pools and the prefix-delegation pools
kea-dhcp6 has for it ("Not read" when kea-dhcp6 did not answer for its configuration), and a list of what is known in
it: Kea's IPv6 reservations, the current IPv6 leases (a delegated prefix is a row too), the DNS servers and Kea servers
the subnet's configuration names, and your own entries. The list is searched by a fragment of the address, the DUID,
the hostname, the MAC, the label or the owner, and each row that names a client has Investigate.

An administrator can add, edit and delete an entry for an address inside the prefix: static, planned or a note, with a
label, an owner, a hostname, notes and the client the address is for, as a DUID or a MAC. An address is stored in one
spelling, so `2001:DB8::0:5` and `2001:db8::5` are one entry. An entry that names its client is in conflict with a
reservation or a lease of a different client on that address, and not with what that client itself holds; an entry that
names nobody is in conflict with a lease on its address unless Kea also reserves the address, the IPv4 rule. An address a
lease holds and nobody reserves can be marked static or planned only by an entry that carries that lease's DUID or MAC. A reserved
address can be marked by an entry that carries the reservation's DUID or MAC, and by one Jen cannot compare with it (one side names the
client only by a MAC and the other only by a DUID, or the holder's MAC is just the one inside its DUID), unless another client's lease is
on the address. An entry that names nobody cannot mark either, and a reservation by flex-id has no DUID and no MAC an entry could carry.
A global reservation's address counts as taken; its name, DUID and MAC are shown only to an account that sees every
subnet. While DNS Sync before 1.3.3, Host Watchdog before 1.3.2 or Network Discovery before 1.5.0 is running, IPv6
entries cannot be saved or imported (IPAM Lite 1.10.1).
**Export CSV** writes the list with a `family` column, and the import on the same page takes that file, a Netbox
export or any CSV with an address column, with a preview before anything is saved. The periodic conflict check, its
alert, Jen's search and the plugin's REST routes cover IPv6 entries too (`GET /api/v1/plugins/ipam/prefix/<id>`, and
`family=6` on the `entries` routes).

An IPv6 subnet is judged by Jen's IPv6 access rule: an account or an API key limited to some subnets sees the IPv6
subnets paired with its IPv4 subnets and the ones it is given by their own id, and a prefix that is not its own answers
as one that does not exist. An IPv6 subnet id and an IPv4 subnet id are two numberings, and IPAM stores the family with
every row. The alert for an IPv6 conflict goes by the IPv4 subnet the IPv6 subnet is paired with; for an unpaired one, a
channel limited to some subnets does not get it. With IPv6 off in Jen there is no IPv6 section and no IPv6 link, every
IPv6 address of the plugin answers 404, and the IPv4 pages are what they were. Unmanaged subnets, the address map, Next
free and Mark Range are IPv4 only.

**Host Watchdog** — probes chosen hosts and alerts when one stops answering, and again when it returns. *Needs*
`ping` on the Jen host for ICMP targets (Ubuntu's `/usr/bin/ping` carries the capability, package `iputils-ping`);
a TCP target needs nothing. *Stores* the targets, their state and a short check history in its own `wd_*` tables.
*Sends* one ICMP echo or TCP connection per due target, at most every five minutes, and the up/down alerts. A target
belongs to the subnet its address is in (an address in no subnet belongs to accounts that can see every subnet), and
the history, pause and delete actions check that stored subnet, never a value in the URL. A new target's first
successful check is recorded without an alert.

**Local DNS Sync** — pushes DHCP names into Pi-hole v6 or AdGuard Home so `nas.lan` resolves without Kea DDNS.
*Needs* a Pi-hole v6 or AdGuard Home install whose API the Jen host can reach. *Stores* each target, an encrypted
credential (never shown again) and a ledger of the records Jen created, in its own `ds_*` tables. *Sends* record
changes to the DNS server, over TLS that is verified unless you switch that off per target. A target starts paused:
Preview shows exactly what would change, and it must be run before the target can be enabled. Jen only ever touches
records it created itself; an address change removes the old record before adding the new one. A target is judged as
a whole: Preview, Enable and Pause need access to every subnet it covers, and adding or removing one needs an account
that can see every subnet, while the record list and the Unbound export show only the records in the viewer's own
subnets.

**Switch Port Locator** — which switch port a MAC is on. *Needs* `snmpbulkwalk` (package `snmp`) on the Jen host
(an Install button on a systemd host) and managed switches that answer SNMPv2c. *Stores* the switches (with their
SNMP community string, which is kept as entered, so use a read-only community), the port list and the MAC sightings
in its own `sp_*` tables. *Sends* SNMP walks to the switches you add, every ten minutes, and a "moved" alert
(off until a channel opts in) when a known MAC changes port. The community string is a command-line argument of the
walk, so it is visible in the process list on the Jen host for those few seconds; net-snmp has no alternative for
SNMPv2c. A port with more than eight MACs is treated as an uplink and shown as "Auto (uplink, 37 MACs)". A switch
belongs to the subnet its management address is in: a subnet-scoped account sees and changes only switches
addressed inside its own subnets, and a switch addressed by hostname is for accounts that can see every subnet.

**Wake & Actions** — Wake-on-LAN from a lease, reservation or device row, and a list of saved hosts. *Needs* nothing
from the host beyond being able to send UDP broadcast on the target's subnet. *Stores* the saved hosts (and an
optional SecureOn password) in its own `wol_hosts` table. *Sends* one standard magic packet per wake, to the subnet's
directed broadcast address and the limited broadcast address, at most one per MAC every five seconds; every wake
is audited with how it was sent and, for the API, the key's name. A wake toward a subnet the Jen host has no
address in says that it arrives only if a router forwards directed broadcasts. The subnet of a wake or a new
saved host is the one the MAC is in (its active lease, then its reservation, then the device's last known subnet), never a value in the request, and a MAC Jen has never seen is for accounts that can see every subnet.
With IPv6 on in Jen (plugin 1.4.0) the page also lists the hosts kea-dhcp6 holds a reservation for: one reserved by hardware
address can be woken, one reserved by DUID is listed as not wakeable with the reason. The wake itself is unchanged, a layer 2
broadcast sent over IPv4, and no IPv6 packet is sent. A host only kea-dhcp6 knows is woken on the IPv4 subnet its IPv6 subnet is
paired with; with no pair it is for accounts that can see every subnet.

**Presence** — publishes tracked devices' online or offline state. *Needs* the Jen host's IPv4 neighbor table
(`ip -4 neigh`, read every five minutes alongside lease events). *Stores* the devices you track, their current
state, and your destinations (an MQTT password or HTTP bearer token is stored encrypted and never shown again) in its own
`pr_*` tables. *Sends* every state change to each destination you configured: a Home Assistant webhook, MQTT, or any HTTP
endpoint; nothing is published for a device you did not choose to track. Because every state change goes to every
enabled destination, adding, pausing, testing and removing a destination is superadmin-only; other admins see the list
read-only. A device that is not on a segment the Jen host has an interface on cannot appear in its neighbor table,
so its state follows lease events only, and the page says "lease-based" beside it.
With IPv6 on in Jen (plugin 1.4.0) the same pass also reads the IPv6 neighbor table (`ip -6 neigh show`, as Jen's own user) and
the leases kea-dhcp6 recorded a hardware address with; a device present by IPv6 alone is online, and the page and the audit row
say which family it was seen by (`pr_state.seen_family`, plugin migration 4). It may send one small UDP datagram to an IPv6
address it already holds for a tracked device, never to a multicast address. A device on privacy addresses is seen by its
neighbor entry and not by a lease, and a client kea-dhcp6 knows only by DUID cannot be matched to a tracked MAC.

*Presence* is also the push alternative to the polling example in the Home Assistant quick start above, which asks
the REST API whether a device is online.

---

## HTTPS Configuration

### Uploading a Certificate

1. Obtain an SSL certificate for your Jen server hostname (ZeroSSL, Let's Encrypt, or internal CA)
2. Go to **Settings → Access & Security → SSL Certificate**
3. Upload `certificate.crt`, `private.key`, and `ca_bundle.crt`
4. Click **Enable HTTPS** — Jen restarts automatically

After restart, HTTP on port 5050 redirects to HTTPS on port 8443.

### Renewing a Certificate

1. Go to **Settings → Access & Security → SSL Certificate → Replace Certificate**
2. Upload the three new files
3. Jen restarts automatically

---

## Rate Limiting

Configure in **Settings → Access & Security → Login Rate Limiting**.

| Setting | Description | Default |
|---|---|---|
| Max failed attempts | Attempts before lockout. 0 = disabled; at most 1000 | 10 |
| Lockout duration | Minutes locked out. 0 = until cleared (only a superadmin can set it); at most 10080 (a week) | 15 |
| Mode | Lock by: IP address, username, or both | Both |

A lockout of 0 minutes is permanent: waiting does not end it. The card shows how many permanent lockouts are in force, by account name and by address, and **Clear All Lockouts** is the one control that ends them (it says how many failed attempts it cleared and how many lockouts it ended). A sign-in through single sign-on names no account until the identity provider has answered, so its failed callbacks count against the address only. If you are the one locked out, see Troubleshooting → Locked Out.

---

## Telegram Alerts

Configure in **Settings → Alerts & Integrations**.

### Setting Up a Bot

1. Message **@BotFather** in Telegram
2. Send `/newbot` and follow the prompts — copy the token
3. Message **@userinfobot** to get your chat ID

### Alert Types

| Alert | Triggered when |
|---|---|
| Kea down/up | Kea stops responding or recovers; with IPv6 on, kea-dhcp6 is judged the same way on each server that runs one, and a customized template that uses `{server_name}` receives "kea-dhcp6 on <server>" for it |
| New device lease | A new dynamic lease is issued |
| Utilization threshold | A subnet exceeds the configured pool percentage |
| Client had DHCP trouble (v5.68.0-beta.5) | One client has the same kind of DHCP trouble (a NAK, a decline, a failed DNS update) at least three times within an hour — once per client and kind per day |

---

## IPv6 subnets, shared networks and prefix delegation pools (7.4.0-beta.3)

With IPv6 on, the Subnets page adds, edits, moves and deletes IPv6 subnets the way it does IPv4 ones. Every action changes kea-dhcp6 on every Kea server that takes the change, each by its own kea-dhcp6 write mode (see *Write mode* below): over SSH, it rewrites `kea-dhcp6.conf` and restarts kea-dhcp6; over the API (Live API), it sends `config-test`, `config-set` and `config-write` to kea-dhcp6's own address with no restart. Every target is validated (`kea-dhcp6 -t` or `config-test`) before the first write, and every server is put back when a later one refuses. A server set to Read-only, or with neither an SSH host nor Live API for kea-dhcp6, is not a target. A server on File over SSH with no `kea-dhcp6.conf` stops the whole change. While IPv6 is off every route here answers 404 and changes nothing.

- **Add IPv6 subnet** (an administrator with access to all subnets): a subnet ID (a separate numbering from IPv4, free in Jen and in kea-dhcp6), a name, a prefix (a network address with its length, not overlapping a subnet Jen knows), an optional address pool (a range or a prefix inside the subnet), an optional prefix delegation pool, the lifetimes, DNS servers, an optional interface (kea-dhcp6 picks a subnet for a client that is not behind a relay by it; set it if the Kea host is on the clients' own link; the Edit page shows it and an emptied box removes it), a shared network and a paired IPv4 subnet. A subnet with no pool hands out only reservations and delegated prefixes. Jen's own record of the subnet (`[subnets6]`, with the pairing as its third field) is written in the same change: when it cannot be saved, every server is put back as it was and nothing is recorded. IPv4 writes its record after the change instead.
- **Delete this subnet** (Edit page, an administrator who may see the subnet): refused while the subnet has a current lease or a reservation, and refused when either count could not be read; a count that was not read is never taken as none. It removes the subnet from every server's file and from Jen's record, and the id from the subnet lists of accounts and API keys, so a new subnet that gets the same id is nobody's until an administrator grants it (7.4.0; an IPv4 subnet delete does the same to the IPv4 lists). A list that becomes empty grants no subnet, never every subnet.
- **Deleting an IPv4 subnet takes its id with it (7.4.1).** In the same act Jen unpairs every `[subnets6]` entry paired with the id, takes it out of every alert channel's subnet scope (a scope that becomes empty covers no subnet and sends no subnet alert: choose its subnets again under Settings → Alerts), leaves the subnet's devices and events with no subnet, and deletes its DHCPv4 client problems and its note. The `[oidc] subnet_map` of single sign-on is yours and is not rewritten: the page and the audit row name the groups that still list the id, and their members are given it again at their next sign-on until you change the map. The setup wizard's removal of a subnet Kea no longer reports does the same.
- **IPv6 shared networks** (an administrator with access to all subnets): New IPv6 shared network, Delete network (refused while it holds subnets), and a select and a **Move** button on each IPv6 subnet: choose a network or the top level, then Move. A network's `interface-id`, `relay` and `rapid-commit` are shown on its heading and kept as they are; Jen does not edit them. A subnet paired with an IPv4 subnet stays nested under the IPv4 card and carries its network's name as a badge; an account that does not see the IPv4 subnet sees the IPv6 subnet on a card of its own. An account without every subnet sees a network's heading only when the network holds an IPv6 subnet it sees, and the Move select offers only those networks.
- **Prefix delegation pools** are rows on the IPv6 subnet's Edit page, saved in the same change as the rest of the form: prefix, prefix length, delegated length, and an optional excluded prefix with its length. Jen checks that the prefix has no bits set beyond its length, that the delegated length is not shorter than the prefix length and at most 128, that an excluded prefix lies inside the first delegated prefix of the pool (the prefix with the delegated length, which is where Kea takes it from) and is longer than the delegated length, that no prefix carries a zone id (`%eth0`), that no two pools of the subnet overlap, and that there are at most 100 rows; Kea's own test judges the rest, and the preview runs it. A pool whose prefix and lengths are unchanged keeps its remaining settings in Kea (its id, classes, options, comments). A pool Jen cannot show, or a configuration Jen could not read, leaves the rows out and the pools as they are.

The Kea IPv6 configuration is read once per Subnets page view to place each subnet; when it cannot be read the page says so and shows the cards without networks.

## Shared networks (v5.15.0)

Kea lets several subnets share one **shared network** — they share the
whole address-pool space (a client can get an address from any member
subnet) and client classification applies per network. Jen sees, groups
and edits subnets that live inside `Dhcp4.shared-networks` the same way
as top-level ones.

Before 5.15.0 a nested subnet was invisible: it didn't appear on the
Subnets page, its pool wasn't counted, editing it silently did nothing,
and config-drift reported it as *missing from Kea*.

On the **Subnets** page (admin, SSH configured):

- Rows are grouped under a **Shared network: `<name>` · `<interface>`**
  heading; a nested subnet's row carries a small **shared** chip.
- To **move** a subnet between the top level and any shared network, open its row, choose a network, then Move (the button beside the
  dropdown). It is one Kea push and restart. Choosing alone changes nothing: no key press on the dropdown moves a subnet.
- **New shared network** (bottom of the page) creates an empty one; add
  subnets to it from the Add Subnet form, or move existing ones in.
- **Delete network** removes an *empty* shared network (move its subnets
  out first). Creating and deleting a network needs access to all subnets.

Renaming a network isn't supported (Kea has none either) — delete the
empty network and create it under the new name.

**What happens when one of several Kea servers refuses a change
(v5.28.0).** Adding, deleting, or editing a subnet pushes to every
SSH-configured Kea server. Every server is validated (`kea-dhcp4 -t`)
before any of them is actually written; if one refuses (a stale
concurrency check, a config-test failure), nothing is written to
*any* server, and if a later server fails after an earlier one already
committed, that earlier write is reverted back to what it was —
never "server A has the new subnet, server B doesn't." A restart
failure after a successful write is reported per-server instead
("restart Kea manually") since the config on disk is already valid at
that point.

**Servers that hold the same subnets and pools (7.4.0).** Jen manages Kea
servers that hold the SAME subnets and pools: an HA pair, or copies of one
configuration. It reads ONE server (the page you open shows what that
server has) and writes EVERY server. A form that posts a whole list, such
as an address pool or the prefix delegation rows of an IPv6 subnet, writes
that list to every server only when you changed it. A field you left as it
was is not written to any server on these forms: Edit Subnet (IPv6 from 7.4.0,
IPv4 from 7.4.4) and, from 7.4.4, DDNS Naming, the client class form and the
edit of a reservation kept in Kea's file, for IPv4 and IPv6. Until then a save
wrote all its fields to every server. It is not so where a form is about one
whole thing: the domain and TSIG key forms of DDNS write the domain or the key
you typed to every server, and Author Kea Config writes a whole new file. To give every server a
value the page already shows, change it, save, and change it back. A DNS server list counts as left as it was
whatever its spelling in the file (a space after a comma, a trailing comma). Two servers that serve different pools
of one subnet, with no HA between them, are not a supported setup: a
change that does name a pool puts the list you saw onto both.

Jen reads these servers as one group and writes every one of them: more than one HA relationship, or an HA pair beside a server with other subnets, is not supported. The Servers page says this sentence when it sees it: two HA relationships among the servers Jen holds (a server with two, or two pairs), or a
pair beside a server without the HA hook whose subnets are other ones. It is read from the kea-dhcp4 configuration of each server that answers, and, where
kea-dhcp6 runs HA, from kea-dhcp6's too (7.4.1); the Health Center's **Servers are one HA group** row says the same sentence. Two relationship lists that
share a peer (the same name and URL) are one relationship, so a `backup` only one side lists and the HA hook listed twice draw nothing. Not seen: two
pairs with the same peer names, different URLs and the same subnets.

---

## DHCP Options (v5.18.0)

**Subnets → Options** in a subnet's open row (the "Options: N here · M
inherited" line) opens a catalog-driven editor for `option-data` at four
levels — **global**, **shared network**, **subnet**, and **pool** — plus
an "Effective options" view that shows, for a given subnet or pool,
which value actually wins and where the ones it beat came from.

**Precedence.** For a lease, the most specific level wins:

```
pool  >  subnet  >  shared network  >  global
```

An option set at a more specific level *overrides* the same option set
higher up — it doesn't merge with it. The Effective options panel lists
every overridden value (struck through) alongside the one that's live.

**Why routers and DNS servers aren't here at the subnet level.** Codes 3
(`routers`) and 6 (`domain-name-servers`) at the **subnet** level are
owned by the **Edit Subnet** form, which already has dedicated Router
and DNS Servers fields — editing them from two places would be a good
way to silently overwrite one with the other. The Options page shows
them as **managed by Edit form** at that level with a link over, and
refuses to set them there (server-side, not just hidden in the UI).
**Removing** one is done on the Options page, with **Delete** (7.4.4): an
emptied field of the Edit Subnet form changes nothing, and the form says
so. The clients of the subnet then get the value of the wider level, or
none. The same for the DNS servers (code 23) of an IPv6 subnet. The
*same* codes at global, shared-network, or pool level are ordinary
options — Jen doesn't special-case them there.

**Catalog and custom codes.** The "Add option" form offers Kea's common
DHCPv4 options by name (subnet-mask, routers, DNS, NTP, TFTP, classless
static routes, and more) with per-type validation before anything is
pushed to Kea. Anything else is a **Custom code** (1–254): give it a
number and, optionally, a name, and enter the value as raw hex — Jen
writes it with `csv-format: false` since it has no type information for
an option it doesn't recognize.

**Classless static routes** (code 121) use Kea's csv syntax — one or
more `network/prefix - router` pairs, comma-separated:

```
192.168.10.0/24 - 10.0.0.1, 0.0.0.0/0 - 10.0.0.1
```

**A text option is sent as you typed it (7.4.0).** The options that
hold one piece of text (IPv4: host name 12, NIS domain 40, NetBIOS
scope 47, vendor class identifier 60, TFTP server name 66 and boot file
name 67; IPv6: the time zone options 41 and 42, bootfile URL 59 and the
captive portal URL 103) are written the way Kea reads them: a comma and
a backslash in the text are escaped in the file (`EST5EDT4\,M3.2.0/02:00\,M11.1.0/02:00`
for the POSIX time zone `EST5EDT4,M3.2.0/02:00,M11.1.0/02:00`), because Kea
splits the value of such an option at each comma and sends only the first
piece. The page shows the text as you typed it. A value that a file
already holds with a bare comma is shown as it is written, with the note
under it that Kea sends it only up to its first comma; set the option
again on this page and the whole text is sent. Lists of addresses and of
domain names are untouched: there a comma separates the entries. The
Windows and ISC DHCP importers write a text option the same way, and the
Explain page and a held IPv6 reservation show it as the text Kea sends.

**How long an option may be (7.4.0).** The page refuses a value that
would not fit in a reply, with `This option is too long: N bytes at most.`
Kea itself accepts any size and the reply is simply not sent. One option
is at most 60,000 bytes, in DHCPv6 and DHCPv4 alike (3,750 addresses of
an IPv6 list); a text is counted as you typed it, not as it is escaped.
In DHCPv4 a list of addresses, a list of static routes or classless
routes is at most 255 bytes (63 addresses, 31 pairs of static routes),
because Kea cannot split those and a longer one breaks the whole reply.
A **Custom code** that Kea refuses whatever the value is
refused with `Code N cannot be set as a custom option: Kea does not
accept it.` (IPv6 code 144; IPv4 code 255, and an IPv4 code that Kea
already defines when it would be written under the name `custom-N`:
give such a code the name Kea knows it by, or choose it from the list).

**Rows this page shows and what they do (7.4.4).** An option is its number
and its option space. A row in another space than DHCP's own (a sub-option,
for example number 6 of `vendor-encapsulated-options-space` in the PXE
layout) says `option space ...`; its **Delete** removes that sub-option and
nothing else (an IPv6 one is shown and not edited here). A row that says
`sent only to clients of class ...` is an entry your Kea file gives to those
classes only (`client-classes` on the entry). Jen never changes it: setting
the same option here changes the value for every client, and the class keeps
its own. To change the class's value, edit Kea's file. A value for every
client at a more specific level (a subnet's over the global one) is sent to
the class too. If the page answers `This page was opened before Jen was
updated; reload it and try again.`, nothing was changed.

**Not covered by this page:** per-client-class options (see **Client
Classes** below), reservation-level options beyond the existing DNS
field, `option-def` (custom option *definitions* — listed read-only at
the bottom of the page), and vendor-space options (e.g. `vendor-4491`)
— those still require hand-editing `kea-dhcp4.conf`.

**Values Kea does not report over its API (7.4.1, narrower in 7.4.2, wider in 7.4.4).** An option that holds sub-options (43, 82 and 122; for IPv6 45, 56,
66, 94, 95 and 96; or one your own `option-def` gives the type `empty` and an `encapsulate` space) and is written as raw bytes reaches clients
as written, but Kea's `config-get` answers an empty value for it, and `config-write` puts that empty value into the file. On a server in Live
API, Jen therefore sends nothing when the configuration holds such a value: the change is refused with the option and the place named, and so
is the switch of a server to Live API. An option that really has no value gets the same answer from Kea. Jen lets it through only where it knows
the running Kea holds no bytes there: the last configuration Kea took is one Jen sent, or Kea started from a file that has none there, has not
been written since and Kea took no configuration after that start (this needs SSH). Otherwise it refuses and names the restart of Kea after which
it can tell. From 7.4.4 that holds whatever sub-options stand beside the option (Kea sends an option's own bytes and its sub-options together), Jen knows its own configuration by Kea's `status-get` numbers and no longer by its own clock, and turning investigation logging on is refused where the reload it makes could end or replace a value only the running Kea holds. The options table says "Kea shows no value for this option: it has none, or Kea does not report it." For option 43 with bytes a
`binary` definition makes Kea report them: saving 43 on this page adds it at the top level, also beside a client class that defines 43 for its
own clients. Kea takes no definition for the numbers it defines itself (82, 122 and the DHCPv6 ones): keep that server on File over SSH, or
write the option as sub-options. A number of your own that you defined with the type `empty` can be made `binary` instead. Never add a `binary`
definition by hand, or make one `binary`, while an entry of that number with no value and without `"csv-format": false` is in the file: Kea then
does not start. Removing option 43 leaves the definition in the file. Every case, with its fix, is in
[Troubleshooting](troubleshooting.md), "Kea does not report the bytes of option ... over its API".

**IPv6 options (7.4.0).** While IPv6 is on, the page has an **IPv4 /
IPv6** switch at the top, and each IPv6 subnet's row on the Subnets
page has an **Options** button. The IPv6 half is the same page with
`family=v6`: the same levels (global, shared network, subnet, address
pool, and a client class's own options), the same precedence, and an
Effective options view. The Add option form offers the standard
DHCPv6 options an operator sets by hand: preference (7), unicast (12),
SIP servers (21, 22), DNS servers (23), domain search (24), NIS and
NIS+ (27 to 30), SNTP servers (31), information refresh time (32), the
time zone options (41, 42), bootfile URL (59), AFTR name (64) and the
captive portal URL (103). A **Custom code** (1 to 65535) is raw hex, as
for IPv4. A list of addresses takes IPv6 addresses only: an IPv4
address or an address with a zone id (`%eth0`) is refused, and an
address is stored in its compressed form.

DNS servers (23) at the **subnet** level of an IPv6 subnet stay on the
**Edit** form of that subnet, as routers and DNS do for IPv4; the page
shows them as managed and refuses a write there. The options of a
prefix-delegation pool are kept as they are and are not edited on this
page. A write goes to kea-dhcp6 on every server that takes the change,
the way every IPv6 write does: over SSH to its configuration file, restarting
kea-dhcp6, or over the API with no restart for a server whose kea-dhcp6 is on
Live API. With no such server the page is read-only and says so. The page reads one kea-dhcp6 and writes every server, which assumes
Kea servers that hold the same subnets and pools (an HA pair or copies):
two independent servers with split pools and no HA are not supported.
If kea-dhcp6 cannot be read, the page says why and offers nothing to
change. An account that is limited to some subnets sets options on the
IPv6 subnets it can see and on their pools; the global, shared network
and class levels need access to all subnets.

---

## Client Classes (v5.19.0)

**Subnets → Client Classes** manages Kea's `Dhcp4.client-classes` — the
list Kea evaluates, in order, against every incoming packet. A class can
**gate** eligibility for a subnet, pool, or shared network (a *guard*:
only clients matching the class are considered for it) or just attach
extra options to whichever clients match it without gating anything
(*additional*).

**Guided rules vs. a raw expression.** Most classes reduce to a small
set of shapes — match a vendor class string, a MAC address or OUI, a
relay circuit/remote ID, a hostname, or membership in another class.
The guided builder covers those: pick a field, an operator, and a
value, combine several rules with **all**/**any**, and optionally
negate the whole thing. Anything the builder can't express — a
`substring()` at an arbitrary offset, nested boolean logic, a
comparison against `pkt4.len`, and so on — goes in the **Advanced** tab
as Kea's own classification-expression syntax. Opening a class whose
expression doesn't match what its saved guided rules would produce
(because someone hand-edited it, in the Kea config directly or on an
older Jen version) opens in Advanced mode with a notice, rather than
silently overwriting the hand edit if you happen to hit Save.

Kea string literals are single-quoted with **no escape sequence** — a
value containing `'` can't be expressed as a guided rule or a literal
in Advanced mode.

**User class (option 77) has two forms (v5.68.0-beta.10).** A client sends option 77 either as the bare string (`dhclient`'s `send user-class`, most Linux clients) or length-prefixed as RFC 3004 describes (Windows: one length byte, then the string), and Kea compares the bytes, so a rule written for one form does not match clients that send the second. The guided builder therefore offers two fields: **User class (option 77) - plain text** writes `option[77].hex == 'text'` (or `substring(option[77].hex,0,N) == 'text'` for *starts with*, exactly what it always wrote), and **User class (option 77) - length-prefixed** writes `option[77].hex == 0x<length byte><text>` (for *starts with*, `substring(option[77].hex,1,N) == 'text'`, which skips the length byte and so looks at the first user class only). Checked against real Kea 3.0.3, 3.2.0 and 3.3.1, which agreed on every case: each rule matches only the clients that send its form. A client that sends both forms, or several user classes in one option, needs an Advanced expression. Explain on the Investigation page shows which form a client actually sent, from Kea's packet dump.

**Preview.** As you edit, Jen shows the expression it will write and
runs it past Kea's own config test (`kea-dhcp4 -t`) with the candidate
class inserted into a copy of the live config — nothing is written to
disk for this. A rejection here is Kea's own error message, so it
catches a malformed expression before Save ever pushes anything.

**Only in additional list.** Kea 2.7.4 renamed several attachment keys
(`client-class` → `client-classes`, `require-client-classes` →
`evaluate-additional-classes`, `only-if-required` →
`only-in-additional-list`). Jen reads both spellings everywhere; when
*writing* the class list of a subnet, pool or shared network, or a
class, it uses the newer name (since 7.4.4; every Kea 3.x takes it, and
Kea 3.3 refuses the older ones) with every class the list had, and takes
the older key of that object out. An object you do not change keeps the
spelling it has, and Kea 3.0 and 3.2 take a file with both. Ticking the box without also
attaching the class as **Additional** somewhere means Kea will never
evaluate it — Jen warns about that both right after Save and on the
edit page itself (v5.19.1) until you fix one side or the other.

**With two or more servers (7.4.4).** The page shows the class of one
server. A save writes the fields you change to every server that takes
changes and leaves the others as each server has them; the guided rules
go with their expression. A server that has no class of that name gets
the whole class with your change.

**Every key Kea renamed (7.4.4).** The same rule holds for `control-socket`
(`control-sockets`), `ddns-use-conflict-resolution`
(`ddns-conflict-resolution-mode`), `output_options` (`output-options`) and
`hosts-database` (`hosts-databases`): Jen reads both names as one key,
writes the newer one when it changes that key, and leaves the older name of
a key it does not change. A file that holds both DDNS keys loads in Kea
only where the older one is written last, and Kea then runs the older one;
Jen shows that one. Before an upgrade to Kea 3.3 replace the first three
class keys and `control-socket` in your files: Kea 3.3 refuses them.

**Applies to.** Once a class exists, its edit page lists every subnet,
pool, and shared network with a **Guard** / **Additional** checkbox
each — check one to attach, uncheck to detach. A brand-new class has no
key to attach yet, so this list (and its option-data) only appears
after the first save.

**Deleting a class** is refused while anything in the file still names
it, with the list of what does: a subnet, an address pool, a
prefix-delegation pool (IPv6) or a shared network that guards on it or
evaluates it as an additional class, a reservation that names it, an
option whose `client-classes` list names it (at the global level, a
shared network, a subnet, a pool, a prefix-delegation pool, a reservation
or a class), and a class whose `test` or `template-test` names it in a
`member(...)` (spaces inside the parentheses are read). Kea itself
accepts the deletion of a class that any of these names and then sends
what is left to the clients, so Jen refuses it — detach or edit those
first.

**Built-in classes** (`ALL`, `KNOWN`, `UNKNOWN`, `DROP`, the
`VENDOR_CLASS_*`/`HA_*`/`AFTER_*`/`SPAWN_*` families, and `BOOTP`) show
up grayed-out if Kea's config authors option-data against them, but
Jen never creates, edits, or deletes them.

**Not covered by this page:** custom `option-def`s for
vendor spaces, per-class lease limits, and pool selection driven by class
beyond guard/additional attachment — those still require hand-editing
`kea-dhcp4.conf`. There's also no way to test a class against a
simulated packet — the config-test preview above is the closest Jen
gets; anything more needs a real DHCP exchange against a test client.
(Importing an existing Windows DHCP policy set as classes is covered
separately — see [Migrating from Windows DHCP](#migrating-from-windows-dhcp-v5240).)

**IPv6 classes (7.4.0).** While IPv6 is on, the page has an **IPv4 / IPv6** switch at the top. The IPv6 half is the same page with `family=v6`: it manages kea-dhcp6's `Dhcp6.client-classes` with the same list, the same preview (Kea's own `kea-dhcp6 -t` on a copy of the live file with the class inserted), the same **Applies to** checklist and the same deletion rule. The guided builder offers the fields of an IPv6 client: whether the vendor class option (16) names an enterprise number, the vendor class data (the enterprise number, a colon and the text, for example `4491:docsis3.0`), the user class (option 15, compared as the text of the first entry, the two-byte length in front of it written for you), the client DUID (option 1) in hex, equal or starting with, the relay's interface-id (option 18) and link address (first relay in the chain), the interface a packet arrived on, a client that has a reservation (`member('KNOWN')`) and one that has none. A class attaches to an IPv6 subnet, an address pool or a shared network. The options of a class are the options page's, with the IPv6 catalog. kea-dhcp6 has no `next-server`, `server-hostname` or `boot-file-name`, so the page draws no boot fields. A prefix-delegation pool's own class list is kept as it is: it is not edited here, but a class it names counts as still in use. So does a class a reservation in the file names. Kea itself accepts the deletion of a class that something still names and the attachment of one that does not exist, without a word, so Jen refuses both: delete is refused with what still names the class, and an attach of a class the file does not define is refused. A class the daemon defines itself (`ALL`, `KNOWN`, `UNKNOWN`, `BOOTP`) takes no expression and is never edited; `DROP`, `SKIP_DDNS` and the `VENDOR_CLASS_`, `HA_` and `AFTER_` names are ordinary names for IPv6. Jen writes only the current key names (`client-classes`, `evaluate-additional-classes`, `only-in-additional-list`), which Kea 3.0, 3.2 and 3.3 all take; Kea 3.3 refuses the older `client-class`, `require-client-classes` and `only-if-required`, so a list Jen changes under an older name is rewritten under the new one. A write goes to kea-dhcp6 on every server that takes the change - its configuration file over SSH, restarting kea-dhcp6, or the API with no restart for a server whose kea-dhcp6 is on Live API; with no such server the page is read-only and says so, and every button that would write says the same sentence. The page reads one kea-dhcp6 and writes every server, which assumes Kea servers that hold the same subnets and pools (an HA pair or copies); two independent servers with split pools and no HA are not supported. If kea-dhcp6 cannot be read, the page says why and offers nothing to change. Classes are global, so every IPv6 class page needs access to all subnets, as the IPv4 half does.

---

**Explaining a client (v5.35.0).** Network → Explain reconstructs the decision for one client — subnet, reservation, classes, guards, pools, options — from the config Jen holds. It evaluates class `test` expressions itself, but only the grammar the guided rule builder writes (`<accessor> == 'string'`, `<accessor> == 0xhex`, `substring(<accessor>,0,n) == 'string'`, `member('class')`, `and` / `or` / `not`, over option 60/77/12/61, `pkt4.mac`, relay circuit/remote id). A class written as a raw expression outside that grammar is reported as *not evaluable* and shown verbatim; an input the operator didn't supply makes a class *undecided* and the page names the input. The answer assumes those classes did not match. Built-in `KNOWN` / `UNKNOWN` follow the reservation step; `only-in-additional-list` classes are evaluated only where something in the selected subnet, its pools, its shared network or the matched reservation lists them. Subnet selection is the operator's (or the lease's) subnet — Kea's real choice depends on the receiving interface, which Jen cannot see; a supplied giaddr is checked against the subnet's relay addresses and range.

## Write mode: live API, file over SSH, or read-only

Write mode is how Jen writes configuration changes to each Kea server. It is a choice, made per server on its card (Settings → Kea → *Write mode*): three radios in a fixed order, the current one marked, and under the one you select the steps it needs.

- **Live API** - "Jen sends changes to the running daemon. Live at once, no restart, no SSH needed." Jen asks the daemon itself: `config-test`, then `config-set`, then `config-write`, guarded by the daemon's configuration digest. It needs the daemon's control socket (or Control Agent) and nothing else on the host.
- **File over SSH** - "Jen rewrites kea-dhcp4.conf over SSH, validates it, and restarts Kea. The 5.x way." Jen replaces the daemon's config file over SSH (validated with `kea-dhcpX -t`, backed up on the host) and restarts Kea. This is the path every server with an SSH host had before 7.0 and keeps unless you switch it.
- **Read-only** - "Jen monitors this server and never changes its configuration." Jen still reads it.

No existing server changes its write mode when Jen is upgraded. A server added after the upgrade starts on Live API and writes nothing until you have walked the card's three steps. Only a superadmin changes the write mode; an admin and a viewer see the card's header with the radios disabled and nothing else.

**kea-dhcp6 has its own write mode (7.4.0-beta.3).** While IPv6 is on, a server that has a kea-dhcp6 address gets a second block under its card, headed with the server's name and *(kea-dhcp6)*: the same rows and buttons, over kea-dhcp6 alone. It offers **Live API** and **File over SSH**; kea-dhcp6 has no Read-only of its own, because a server set to Read-only is Read-only for both daemons (the block then says so and offers nothing). Nothing changes on upgrade: a server whose kea-dhcp4 is on Live API keeps kea-dhcp6 on File over SSH until you switch kea-dhcp6 too, and the setting is `config_transport6 = api` in `[kea]` or `[kea_server_N]` (absent means File over SSH where the server has an SSH host). kea-dhcp6 has its own readiness check, its own consents (a consent given for kea-dhcp4 opens nothing for kea-dhcp6, nor the reverse), its own remembered refusal and its own half-done change to settle, and its check asks kea-dhcp6 at *its* address, never kea-dhcp4's. The Kea host helper must be at **build 23** for the check to prove kea-dhcp6's file by the daemon's own load time (build 22 reads only kea-dhcp4's control socket, so for kea-dhcp6 it proves nothing and the row says *press Update helper*). Every audit row of an action on this block ends *kea-dhcp6*. D2 stays on File over SSH.

**The card, top to bottom.** The header names the server, a chip says *Current: <mode>* (with *, blocked* when Live API's gate is closed) and when the readiness check last ran. Above the radios, if they apply: a change a crash left half-done (**Settle it now**), a remembered refusal (**I have fixed it**), an unreadable record of changes. Under **Live API** are three numbered steps, each with a state icon (green ok, amber needs a look, red blocks, gray not run), a sentence and its own button:

1. **Kea host helper at build 19 or later (build 22 for the daemon's own load time, build 23 for kea-dhcp6's).** Only a host reached over SSH needs one. Red with "this host has build N - press Update helper" (the button is on the row); gray "No SSH host" when there is none.
2. **Readiness check.** *Run check* reads the daemon's configuration (with its digest), asks it to `config-test` it, names how the endpoint is authenticated and over TLS or not and, where SSH is set up, whether the daemon's account may write its file, whether the file uses an `<?include?>` directive and whether the file matches the running config - and where it does not, the first path that differs ("at Dhcp4.subnet4[2].pools[0].pool: the file says …, the daemon …"; the values of a key that names a secret are not shown). When the check fails, the row prints the sentence the gate itself uses, word for word. *What the check found* unfolds the table. **Allow the daemon to write its file** and **Take the write right back** are on this row, only when the facts say what they would change.
3. **Accept what changes.** One set of boxes, each worded for what you accept: Kea rewrites its config file in its own format (comments and key order are lost, a 1,932-byte file became 4,769); this API has no authentication; the config file has an edit the daemon never loaded and you discard it; a server with no SSH host has no include and no unloaded edit.

The **Switch to live API** button sits at the bottom and is enabled when steps 1 and 2 are green and every box is ticked; otherwise it is disabled and the line beside it says which step is holding ("Waiting on step 2: …"). The switch is the consent: it needs a recent confirmation of your password and is given for the facts you read (if the check ran again since, the page asks you to read it again). Every switch is audited with both write modes named and is reversible from the card. The **File over SSH** panel needs an SSH host, compares the file with what the daemon runs before it writes anything, and keeps a file edit the daemon never loaded unless you tick that you discard it; the **Read-only** panel stops Jen writing and leaves the daemon serving.

**Jen keeps the facts fresh** without asking again: it re-reads them hourly and before a change when they are a day old, and a fact the consent you gave does not cover (an include appeared, the endpoint lost its authentication, the daemon stopped accepting its own configuration, the account lost the write) closes the gate with that fact's sentence; the badge on Servers and on the card says *blocked* in the same words. A daemon that does not answer, or a host whose facts could not be read this time, keeps the previous facts. A server consented to in 7.0.0-beta.1 or beta.2 without a record of which consents were given counts as having accepted the file rewrite only (beta.3): an endpoint that lost its authentication, or a file that no longer matches, blocks until step 3 is ticked again.

**What changes.** Kea writes its file in its own form: comments and key order are not kept, nor is a `comment` key written on an option itself, which Kea does not give back over its API (one in the entry's `user-context` stays). The switch to Live API is the one moment they are lost, and the card says so before the click. Kea writes the file in place, so a crash in the middle of a write (milliseconds, a few kilobytes) leaves a file the daemon cannot start on; where there is no SSH that is yours to repair by hand from Config history. One Jen instance per daemon is the supported configuration: inside the two round trips of a change, a second client's `config-set` is overwritten without a trace (Kea has no compare-and-set).

**How the file and the daemon are compared for reservations (7.3.0-beta.5).** Kea does not list a reservation as the file wrote it: `config-get` lists a subnet's reservations in ascending order of the identifier's bytes whatever the file's order, and spells `client-id`, `circuit-id` and `flex-id` as plain hex in capitals (measured on Kea 3.0.5, 3.2.1 and 3.3.4). Through 7.3.0-beta.4 the check "is this file what Kea runs" compared a reservation list by position and strings byte for byte, so a hand-written file in the spelling of ISC's own documentation was never proved loaded and every write to that server was refused with advice to restart Kea. Now each reservation of the file is paired with the daemon's reservation for the same identifier (the same key name and the same bytes) before the two are compared, and an identifier is compared by its bytes. Everything else of a reservation (address, hostname, classes, options) is compared exactly, and a list whose identifiers do not pair one to one is compared by position as before. So "the file is what Kea runs" is true of a file in any order and either spelling. A change made to the daemon outside Jen is still a difference.

**A file that says `dhcp-socket-type: raw` (7.0.0-beta.14).** Kea reports that key only when it is `udp`, so through 7.0.0-beta.13 the readiness check answered "the file says "raw", the daemon nothing" for a file the daemon had loaded, and step 3 asked you to accept "The config file has an edit the daemon never loaded; discard it". There was no such edit, and ticking the box lost nothing but the `raw` line (Kea uses raw sockets by default). From 7.0.0-beta.14 such a file matches. The card also comes back on the panel you pressed a button in: **Run check**, **Allow the daemon to write its file**, **Take the write right back** and **Update helper** used to reload the page on the current mode's panel, hiding the result until you selected Live API again. After a switch, step 3 of the current mode shows the consent on record - *Accepted* and when, its boxes ticked and locked, no button - where it used to look exactly as it did before you accepted. And Config history's last column is headed *Hash* and says which kind each row shows: *file* (the sha256 of the config file) or *Kea digest* (what the daemon itself reports for a change sent over the API; the two are never compared with each other).

**The daemon must be able to write its file.** On ISC's own container images the daemon runs as root and writes it already. On a package install the daemon is an unprivileged account (`_kea` on Debian and Ubuntu) and the file belongs to root: press **Allow the daemon to write its file** on step 2 (it needs the Kea host helper build 19 and a recent confirmation of your password). It changes the file's group to the daemon's and its mode to 0660 - the file only, never the directory, never an `o` bit - and **Take the write right back** returns it to 0640. Where there is no SSH, a write the daemon refuses is undone by Jen, remembered on the card ("the daemon may not write <path>") and blocks further changes to that server until you fix it and press **I have fixed it**; a restore from Config history is never held up by that memory (it is the way out), and where the host CAN prove the permission the button sends you to the readiness check instead.

**A change that was left half-done.** If Jen stopped between `config-set` and the check that follows it, the next read says what it would settle as and settles nothing - a page never settles or sends anything (it may still note a change made outside Jen in Config history). The next change finishes or removes it, and the card has **Settle it now** (a superadmin, a recent confirmation, audited). A settlement is a write, not a comparison: it sends the running daemon a `config-set` of the configuration the daemon itself shows and lets Kea's answer decide, so it needs write mode Live API and a readiness check with your consent for the server as it is configured now (`docs/troubleshooting.md`, "What Settle it now does"). **A settlement asks the file before it writes it (7.0.0-beta.4), and the file is proved by the daemon's own clock (7.0.0-beta.5).** Finishing a live change means a `config-write`, which renders the daemon's configuration over the file on the host - so Jen first reads the file (an edit it finds is kept in Config history) and proves it. The proof is three questions in order, the first that holds decides: is the file Jen's own rendering (the file Kea wrote after an earlier change over the API, by hash)? is it byte for byte the file this change was planned over (the Plan proved it before anything was sent, and the change's record carries its hash)? or did the daemon load it - the file was written before the daemon last committed a configuration, as the Kea host's own clock says (`jen-kea-helper` build 22 reads the file's modification time and the daemon's `status-get`), and the daemon carries everything the file says? A file that is none of the three stops the change: the alert above **Settle it now** says "a change of ... is live and its file write waits: the file on kea-a is not the file this change was planned over (written at ..., the daemon last loaded its configuration at ...); the daemon has not loaded that edit", the row stays, and nothing is overwritten. The way out is to restart Kea on that host or reload its configuration (it loads the file) or to press **Record consent** on the Live API panel with the box *The config file has an edit the daemon never loaded; discard it* ticked (it overwrites the edit with what the daemon runs, and the edit stays in Config history). A record an earlier release wrote carries no planned file: the sentence says the file cannot be proved against the file this change was planned over, and the way out is to restart Kea there and then press **Settle it now**. The card's *Config file matches running config* row says the same in the proof's words: *one the daemon has loaded (written ..., loaded ...)*, *Jen's own rendering*, *written at ..., after the daemon's last load at ... - the daemon has not loaded that edit*, or *cannot be proved: helper build 22 needed*. **The Health page** has a row, *Live API changes are open*, that names every Live API server whose gate is closed (a superadmin reads the gate's own words, an admin or a viewer reads that a superadmin has to read the card), and the Doctor names two server sections that point at one Kea endpoint - one daemon configured twice, where every change would stop with "changed since you started". The same question is asked before every other `config-write`: a change to a server in Live API, and a switch to it. **Record consent** on a server that is already in Live API records the consents and renders nothing, unless the file carries an edit and you discarded it; the line says which. If Jen's record of changes cannot be read, nothing is sent to that server until it can. **Author Kea Config** writes the file Jen authors; a server in Live API is named as not a target, with the way to File over SSH. From 7.0.0-beta.7 the alert carries a box beside *Settle it now* for the case where the file was edited by hand after the change stopped: tick it to keep the change (the file's edit is recorded in Config history, then Kea's configuration is written over it), or leave it and restart Kea to keep the edit instead, which drops the change. From 7.0.0-beta.8 the box works for a change recorded by a release before 7.0.0-beta.5 too (one whose record carries no planned file): the file as it stands is kept in Config history, then Kea's configuration is written over it. The readiness check (*Run check* under *Readiness check* on the Live API panel) asks for your password again like the card's other buttons, and leaves an audit row.

**A reply that was lost (7.4.0-beta.4).** When Kea does not answer a `config-set` and its configuration has moved before Jen's second attempt, Jen asks the daemon what it runs. If that is the change and nothing else, Jen sends the daemon the document it shows and takes Kea's answer to that as the answer of the change, so a lost reply ends as a finished change (or a refused one, put back) with no press from you, and a change set carries on to the next server. If the daemon shows anything else, cannot be read, or leaves that set unanswered too, the change ends unproved, its record stays on the card, and the change set's result names the server **NOT PROVED**. The server's own line says what Jen read: where the daemon runs the change, *Settle it now* finishes it there, and since the servers changed before it were put back, make the change again afterward so that every server has it; where the daemon does not run the change (Kea may have refused it and kept part of it), *Settle it now* will not finish it and the way out is a restore from Config history. The by-hand line under "ROLLBACK FAILED" is for a File over SSH server, and for a Live API server that refused the change and could not be given its previous configuration again. From 7.4.1 the same ending follows a `config-set` Kea answered whose `config-write` or verifying read it did not: the change is NOT PROVED, and settling it ends the notice on the Servers page. Finishing a change after a change set put another server of the pair back says so.

**One lost message is asked again (7.4.0-beta.5).** A read changes nothing, so every read a change depends on (the digest questions and the `config-get` that proves a change) is asked up to three times before its silence is believed: one lost reply, or a set and the question after it both lost, ends as a finished change instead of two servers on two configurations. Making a change again works: a server that already holds exactly the subnet or shared network asked for (Kea's written-out defaults aside) is done there, and a server that holds a different one under that id or name is refused as before. With one server, *Settle it now* also writes the subnet into Jen's own list. When the answer to a File over SSH write is lost, Jen reads the file back: a write that landed is put back with the others, and a file it cannot read is a notice on the Servers page that says so, never "was never changed".

**The fleet page and the support bundle (7.0.0-beta.4).** The Servers page names every server's write mode - one word beside each server, for a fleet of one, two or three, in every role (the link to the card is an admin's; the gate's own sentences - the daemon's account, a file's mode, an include's path, "this endpoint has no authentication" - are a superadmin's, on this page and on the card: an admin and a viewer read the mode and that a change will stop until a superadmin has read the card). `servers.json` in a support bundle carries each server's write mode, the configured value and the stored readiness facts (flags and strings: when it was checked, how the endpoint is authenticated, whether the file matched, the consents on record) and never a configuration or a value under a secret key.

**Recovery bundles.** A recovery bundle exported on 5.x restores on 7.0 (the major-version check accepts it); export a fresh one after upgrading.

### Kea logging

Settings → Kea → *Kea logging* (a superadmin's card, after *SSH to the Kea server*) shows, for each Kea server, what the running daemon itself answers: where kea-dhcp4 writes its log, which file Jen reads and whether that came from Kea's logger or from the **Kea log path** setting, and the logger's severity. (The **Kea log path** field of the SSH card is the fallback for a server whose logger names no file; while every server Jen reads a log from names its own file, the SSH card shows "Not needed: Kea names the file itself" in its place and keeps the stored value: the form posts no path while the field is not shown, and a save of the card neither checks nor changes the stored one.) Jen reads a log file over SSH for the Problems inbox, Trace and Explain; a package install of Kea logs to stdout (the system journal), which gives Jen nothing to read, and the Health row **Problems inbox sweep** then fails and points here.

One form per server changes it. **Write the log to** has three choices, and each stores exactly this as the `kea-dhcp4` logger's `output-options` (nothing else of the logger is touched - not its severity, not its debuglevel):

- **Logging to the system journal (Kea's default, not readable by Jen)** - `[{"output": "stdout", "pattern": "%-5p %m\n"}]`, what the package ships.
- **Logging to file (Readable by Jen)** - `[{"output": "<File>", "flush": true, "maxsize": <Rotate at, in bytes>, "maxver": <Old files kept>}]`.
- **Logging to the system journal and to file (Readable by Jen)** - the first entry followed by the second. Choose it when `journalctl`, or something that collects the journal, should keep seeing Kea's log while Jen reads the file.

**File** is a `.log` file directly in `/var/log/kea` (default `/var/log/kea/kea-dhcp4.log`), **Rotate at (MB)** a whole number from 1 to 1024 (default 10) and **Old files kept** a whole number from 1 to 50 (default 4). Kea rotates the file itself; no logrotate file is needed. A folder outside `/var/log/kea` is Kea's own refusal ("supported path is '/var/log/kea'"), so the form does not offer one. **Kea makes the file**, as the account it runs as; you do not create it.

The change goes the way every configuration change to that server goes (its Write mode: live over the API, or the file over SSH and a restart), is kept in Config history and is audited as `KEA_LOG_OUTPUT`. A choice equal to what the daemon runs answers "Nothing to change."

**The proof, and the put-back.** Kea accepts a file it may not write and then logs nothing anywhere, so Jen does not take Kea's "Configuration successful." as the answer. For the two file choices Jen reads the file over SSH before the change (can it be read at all, and is it there), applies the change, and then **asks the running daemon to write one line and looks for that line in the file** (its last 1000 lines), up to five times, one second apart. The line carries a value Jen makes up for that one change, `jen-log-proof-` followed by 32 hexadecimal digits, and Jen sends it only after the change. A line Kea wrote earlier, a line of a second kea-dhcp4 and a line a program made up without knowing the value do not carry it, so none of them proves anything (a program that can read the value is another matter: see the end of this section). What Jen asks depends on the logger's severity:

- **INFO and DEBUG.** A command Kea does not know, named with the value. Kea answers that it does not support the command and writes one INFO line: `COMMAND_RECEIVED Received command 'jen-log-proof-…'`. When that line is not in the file on the first read, Jen also sends the configuration test of the next item on every later try, and either line is the proof.
- **WARN and ERROR.** Kea writes no line for a command at these severities, so Jen sends a configuration test (`config-test`) of a configuration with one setting Kea does not know, named with the value. Kea refuses the test and applies nothing (its running configuration is what it was), and writes one ERROR line: `DHCP4_PARSER_FAIL failed to create or run parser for configuration element jen-log-proof-…: unsupported global configuration parameter: jen-log-proof-…` (at WARN, two WARN lines that Kea writes for every configuration test come before it). **If you meet that ERROR line in Kea's log, or a tool that watches Kea's errors reports it, it is this check and nothing is wrong**: one line for each try of a change made on this card.
- **FATAL and NONE.** Nothing makes Kea write a line, so Jen cannot ask. Two changes stand there. A file that was not there before the change and that Kea has now created proves it ("Kea created …"). A change that takes no output away from a file the logger already named (the journal added beside the file, or a rotation number changed) stands and says it was not checked. Anything else is put back, also for a file Kea really writes: choose a file name that does not exist yet, or set the severity to ERROR or lower first.
- **Logger entries besides `kea-dhcp4`.** An entry in `loggers` for one of Kea's own loggers can give it another severity or another output, so a line Jen asks for may not reach the file. Jen does not read what such entries do. At INFO and DEBUG it asks for both lines from the second try on and either one is the proof, so an entry that keeps one of them out changes nothing (you may then meet the one ERROR line above). When no line arrives and the configuration has such entries, Jen cannot tell an entry that keeps both lines out from a file Kea cannot write, and judges the change as at FATAL and NONE: a file Kea created proves it, a change that takes no output away from a file the logger already named stands and says it was not checked, and a file that was already there is put back with "Its configuration has logger entries besides kea-dhcp4, and no line Jen asked for was found in the last 1000 lines of the file, so Jen has no line to go by, and … was already there, so Jen could not tell whether kea-dhcp4 may write it. Choose a file name that does not exist yet (Kea creates it, and that is the proof).".

When the line is not found, the previous logging is put back and the message says what Jen did and read: "Kea accepted the change on … but Jen could not prove that it writes to …, so the previous logging was put back. Jen asked kea-dhcp4 on … to write a line to … and did not find that line in the last 1000 lines of the file, on any of 5 reads. Check that the file is writable by the account kea-dhcp4 runs as, and that nothing moved or replaced it meanwhile. A server that logs more lines than that between the ask and the read gives the same result." When the daemon answered none of the five requests, the second sentence reads "Jen asked kea-dhcp4 on … to write a line to … and kea-dhcp4 did not answer on any of 5 tries, so nothing could be proven. See the Kea Servers page." When no read of the file worked it reads "… and could not read that file over SSH on any of 5 tries (…), so nothing could be proven. See the Kea Servers page.", and when the file was never there "… and the file was not there on any of 5 reads: kea-dhcp4 did not create it. Check that the account kea-dhcp4 runs as may write that directory." At FATAL and NONE the second sentence reads "Its severity is …, so there is no line Jen can ask kea-dhcp4 to write, and … was already there, so Jen could not tell whether kea-dhcp4 may write it. Choose a file name that does not exist yet (Kea creates it, and that is the proof), or set the severity to ERROR or lower first." (or "… was not created, so Jen could not tell whether kea-dhcp4 may write there."). When the put-back itself fails, the message says so and what the daemon writes to now, or "Jen could not ask … what it writes to now: kea-dhcp4 did not answer." when the daemon did not answer. The proof reads Kea's default line pattern, which the file output this card writes always has. It does not defend against a program on the Kea host that can read the commands Jen sends to Kea; with the journal kept beside the file the line Jen asks for is in the journal too, so that includes a program that copies journal lines into the file in Kea's own line pattern (Kea then still logs to the journal). A logger entry that sends one of the two lines to the journal gives such a program the same proof for the file alone, and Kea's main logger then writes nowhere; Jen does not defend against that. The audit log keeps a `KEA_LOG_OUTPUT` row for a change that was put back, too (it says so when the previous logging was already in place and nothing was put back), and for a change that failed part way and could not be undone. A change that stands on a file is also recorded as a read of that server's log, so the Health row **Problems inbox sweep** and the dashboard's banner stop saying the log is missing at once. While one change of a server is being proven, a second save of that server, and turning investigation logging on for it, are refused with "The logging of … is being changed right now"; try again a few seconds later. A server Jen has no way to change (Write mode Read-only, or File over SSH with no SSH configured) shows what its daemon says and no form. This is why a file choice needs a server Jen reaches over SSH with the Kea host helper; without it the choice is refused before anything is sent. The journal choice needs neither.

**While investigation logging is on, the card refuses.** Investigation logging's restore can remove the whole logger entry, and the new output with it. Turn investigation logging off (or resolve its last session) on the Kea Servers page first.

## SSH Setup (the host's own work, and the file path)

SSH is for the host: logs, Trace, TLS material, the helper, and the file path (config pushes and restarts). It is not needed to change a server over its API.

### Generate the Key

1. Go to **Settings → Kea → SSH**
2. Click **Generate SSH Key**
3. Copy the public key displayed

### Authorize on Kea Server

```bash
echo "ssh-rsa AAAA... jen@your-jen-server" >> ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys
```

### Kea host helper (v5.11.0+)

Every Kea-side action Jen performs — reading a config, testing a
candidate with `kea-dhcpX -t`, replacing the live file, restarting a
daemon, reading a log, installing a Kea package — goes through
`jen-kea-helper`, a small root-owned script at
`/usr/local/sbin/jen-kea-helper`. Jen calls it over SSH as
`sudo -n /usr/local/sbin/jen-kea-helper <op>` with a JSON request on
stdin; it never runs anything it is handed.

Step-by-step procedures for rotating the signing key, recovering from a
release that shipped a broken helper build, and installing the helper
by hand (including with no route to the internet) are all in
**[docs/runbooks.md](runbooks.md)**.

That means **one** sudoers line, and it is not root-equivalent the way
the old one was — the helper's own op allowlist and path walls are the
control:

One line — a multi-line heredoc pastes badly into some terminals and web
consoles:

```bash
printf '%s\n' '# Jen (DHCP console) — SSH user "youruser". The helper op allowlist is the control; see docs/ARCHITECTURE.md §3.3' 'youruser ALL=(root) NOPASSWD: /usr/local/sbin/jen-kea-helper' | sudo tee /etc/sudoers.d/jen-kea-helper >/dev/null && sudo chmod 440 /etc/sudoers.d/jen-kea-helper && sudo visudo -c -f /etc/sudoers.d/jen-kea-helper
```

**Build 23 (7.4.0-beta.3) adds no op and no path.** `config-loaded` (build 22: a kea-dhcp4.conf's `read-config` answer plus its mtime, the host's clock and the daemon's own `status-get`) now asks the control socket of the SERVICE's own section, so for a kea-dhcp6.conf it reads `Dhcp6`'s and answers the kea-dhcp6 daemon's `pid`, `uptime` and `reload`; a credential file named in an HTTP control socket is read as the account of that service's unit. Build 22 answered `daemon: null` for every kea-dhcp6.conf (it looked for `Dhcp4` only), so kea-dhcp6's file could be proved only by Jen's own rendering. The sudoers line is the same one; **Settings → Kea → SSH → Update helper** brings a host to build 23.

**Build 24 (7.4.0-beta.4) adds no op and no path.** The helper's investigation ops (`investigation-arm`, `investigation-disarm`, `investigation-status`) and `jen-kea-helper --self-restore [--now]` now take kea-dhcp6 as well as kea-dhcp4. kea-dhcp6 has its own record, `/var/lib/jen-kea-helper/investigation-dhcp6.json`, beside `investigation-dhcp4.json`; the one timer `jen-kea-investigation.timer` puts back each daemon whose own deadline has passed, and a session of one daemon is never shortened, lengthened or ended by the session of the next. The restore of kea-dhcp6 is proved the way kea-dhcp4's is, by kea-dhcp6 itself: its own `config-get` on its own control socket shows the `kea-dhcp6` logger its file has (or, where no socket answers, its own `DHCP6_DYNAMIC_RECONFIGURATION_SUCCESS` line; or a new process after the one restart). `sudo jen-kea-helper --self-restore --now` restores both daemons. A kea-dhcp6 file with no control socket in `Dhcp6` and no log file the helper can read cannot be armed (`no-evidence`), as for kea-dhcp4: the configuration ISC's package ships logs to the journal and names its socket without a directory, so give kea-dhcp6 a file output under `/var/log/kea` or a control socket with a full path under `/run/kea` first. `config-loaded` for a kea-dhcp6 file whose HTTP control socket names no address now asks `::1`, where kea-dhcp6 listens (build 23 asked `127.0.0.1`). The sudoers line is the same one; **Settings → Kea → SSH → Update helper** brings a host to build 24 (to build 25 from this release: the next paragraph).

**Build 25 (7.4.0-beta.4) adds no op and no path either.** It changes what the timer's tick does when something is in its way, and what happens to a daemon that is stopped. (1) *Each daemon's record is worked by itself.* An error in one record, even one the helper did not foresee, is recorded for that record (`helper-exception: ...` in the tick's `failed` list and in the record's `last_error`) and the tick goes on to the next record. The record that is most overdue is worked first. A configuration lock that another operation holds is not waited for, and the one restart is not issued, until the tick's other records have been worked; then the tick waits for the lock at most 20 seconds (builds 18 to 24 waited 60) and issues the restart. The restore's `kea-dhcp4 -t` or `kea-dhcp6 -t` is given 30 seconds and its `systemctl restart` 60: a step that takes longer is a failed attempt of that record, and the next tick tries again. With build 24 a held lock, a daemon that did not answer, or a `-t` that never ended in kea-dhcp4's record kept kea-dhcp6 at DEBUG past its deadline plus two minutes, and the reverse. (2) **A daemon that is not running is not started.** When the deadline comes, or you turn logging off, and the daemon's unit is `inactive` or `failed` with no process of that daemon on the host, the helper restores the file and closes the record with the evidence `not-running`. It sends no signal and starts nothing. Jen shows the session as restored and says that the daemon was not running and was left stopped (and whether its unit had failed). Whenever the daemon is started again it reads the restored file. Builds up to 24 went on to their one restart here, which started a DHCP server its operator had stopped. A daemon of that name that somebody runs outside its unit counts as running: the helper then does what build 24 did. (3) *The timer keeps its minute.* The timer unit carries `AccuracySec=1s`; without it systemd may let a tick slide by up to a minute, so a logger could go back two minutes after its deadline. The helper writes the new unit file the next time logging is turned on or the timer is checked. The logger is back **within two minutes** of the deadline, whatever the state of the host's next daemon. The sudoers line is the same one; **Settings → Kea → SSH → Update helper** brings a host to build 25. A Jen of this release still turns logging on with a host at build 24 (kea-dhcp6) or 18 (kea-dhcp4); that host behaves as its own build does until it is updated. One thing build 25 does not change: the helper reads the configuration file as plain JSON, so a file with a comment added by hand cannot be restored by the host ("the config is not valid JSON" in the record's error; see Troubleshooting).

**Build 26 (7.4.0-beta.4) adds no op and no path either.** It closes the ways build 25 could still start a daemon its operator had stopped, and three ways a tick could do the wrong thing. (1) *The one restart is `systemctl try-restart`.* systemd does nothing with it to a unit that does not run, so a daemon stopped at any moment of the restore stays stopped; the helper also asks whether the daemon runs once more immediately before that restart, and a daemon found stopped there has its record closed as in build 25 (`how: nothing`, evidence `not-running`) with the one restart unspent. (2) *A unit that is masked or removed, with no process of the daemon on the host, is "not running".* Build 25 answered "no Kea unit was found on this host" at every tick for such a host and the session never closed. (3) *A process of the daemon that is not the unit's.* When the unit does not run and somebody runs the daemon's binary by hand, nothing is started and the record stays unresolved with the error "the unit ... is not running and was not started": the file is restored, and the daemon somebody started by hand has to be told by that person. (4) *The deadline is asked again under the config lock.* A session that was extended while the tick waited for the lock is no longer put back early; `--self-restore --now` and `investigation-disarm`, a person's word, restore whatever the deadline says. (5) *An exception is recorded on the record as it is on disk*, so a restart already counted is not forgotten. (6) *Every `systemctl` call is bounded at 15 seconds*; one that does not answer is read as "unknown", never as "stopped". Jen 7.4.0-beta.4 itself asks the unit's state (the `service` op's `status`, which every build has) before any restart of its own for investigation logging, and leaves a stopped daemon stopped: "The logger is back in the file; the daemon was not running and was left stopped, so nothing was restarted." The legacy grant has no part in any of this: a host without the helper has no timer. (What Jen's own restart does on such a host changed in build 27's release: the next paragraph.)

**Build 27 (7.4.0-beta.5) adds no op, no path and no sudoers byte.** It makes Jen's own restart of a daemon as safe as the helper's. (1) *The `service` op takes `try-restart`.* Every restart Jen issues to put a logger back (Turn off, the sweep) is `systemctl try-restart`, which does nothing to a unit that does not run, and Jen sends it only when the host has said the unit runs (`active` or `reloading`). (2) *No answer is not a yes.* A unit that is `deactivating` or `activating`, a word Jen does not know, a lost answer: nothing is restarted. The file is restored, the session stays open as not proved, and Health says what to do; Jen asks again every minute. (3) *A slow stop is not a failed restart.* The `service` op's `restart`, `try-restart`, `enable` and `disable` are given 60 seconds (build 26 gave them 15); questions stay bounded at 15. (4) *A daemon run by hand beside a stopped unit is not called stopped.* The helper looks for the process by name, by its pid file and on its control socket; Jen keeps the session open, restarts nothing, and Health is amber and says that a process of the daemon runs all the same (from 7.4.1 the sentence no longer says the process is outside its unit, and never asks you to stop it: see Troubleshooting). The record's one restart is not spent while that is so. A host on an older helper is still asked the unit's state first and is sent `restart` only for a unit that runs; a stop that lands between those two calls is the one case only `try-restart` closes, so press **Update helper**. On a host with the legacy grant only, Jen sends `systemctl try-restart`; the documented line grants it for kea-dhcp6 (`systemctl *`) and not for kea-dhcp4, where Jen therefore restarts nothing and says so.

**Build 28 (7.4.4) adds no op, no path and no sudoers byte. It changes what `install-package` does, and Jen asks for it only from a helper at build 28 or later.** `install-package` is the **Install** button beside a missing daemon in Settings → Kea, card "Kea Package Status", and on Author Kea Config. Up to build 27 it ran `apt-get install -y kea-dhcp4-server` (or `kea-dhcp6-server`), the distribution's package name, on every host. Beside ISC's packages that name conflicts with `isc-kea-common`. apt on Ubuntu 22.04 and 24.04 gave up and changed nothing. apt on Ubuntu 26.04 settled the conflict by removing `isc-kea-dhcp4` and `isc-kea-common`, so the host stopped answering DHCPv4 while Jen reported the install as done (the way back is in Troubleshooting, "An Install of 7.4.3 or earlier removed ISC's Kea and DHCP stopped"). From build 28 the op does this, in order, and stops at the first step that does not hold:

1. *It asks dpkg what is installed* (`dpkg-query`, for the eight names of Kea's daemons and their common package, ISC's and the distribution's). Installed means dpkg's status ends `ok installed`: a package that was removed and not purged is not installed, and a package on hold is.
2. *A daemon that is installed is left alone.* The answer is "already installed; nothing was run".
3. *It picks the package of the family the host runs, at the version the host runs*: `isc-kea-dhcp4`, `isc-kea-dhcp6` or `isc-kea-dhcp-ddns` at exactly the version of the installed `isc-kea-common`, or `kea-dhcp4-server`, `kea-dhcp6-server` or `kea-dhcp-ddns-server` at exactly the version of the installed `kea-common`. On a host with no Kea package it asks for the distribution's name. A host that has packages of both families, or a daemon of ISC's without `isc-kea-common`, gets nothing installed and the sentence says which packages it found. So does a host that runs the distribution's Kea where ISC's package of the daemon asked for was removed and its configuration file kept: the distribution's package would take that file over. That is the host an Install of 7.4.3 or earlier left behind on Ubuntu 26.04, and the sentence names the way back.
4. *It asks apt first.* `apt-get update`, then `apt-get -s install` (a dry run, which changes nothing). When apt's answer removes a package, or upgrades or downgrades one that is installed, nothing is installed and the sentence names the packages: "nothing was installed: to install …, apt would remove …". When dpkg has unfinished work on the host (a package that is unpacked or half configured since a run that stopped), nothing is installed either: apt would finish it along the way, and finishing a Kea package restarts its daemon. The sentence names the package and `sudo dpkg --configure -a`. An answer the helper cannot read (apt gave up, `apt-get update` failed, a lock is held) ends the same way, with apt's own last lines.
5. *The install cannot remove.* `apt-get install -y --no-remove -o APT::Get::AutomaticRemove=false -o Dpkg::Options::=--refuse-confnew -o Dpkg::Options::=--force-confold <package>=<version>`: apt itself refuses to remove anything, and a `kea-dhcpX.conf` that is already on the host is kept as it is (the packaged file is put beside it as `kea-dhcpX.conf.dpkg-dist`), also where the host's own dpkg settings say `force-confnew`. A file that you deleted while ISC's or the distribution's package was there stays deleted, as dpkg does it; the daemon then does not run until it has one (the distribution's unit starts and ends at once with `DHCP6_INIT_FAIL`; ISC's is not started), and the line of the host names the file that is missing. `AutomaticRemove=false` is there because apt refuses `--no-remove` on a host whose settings have `APT::Get::AutomaticRemove "true"`.
6. *It asks dpkg again*, and looks for the daemon's file, before it says "installed".

The daemons that run keep running, each as the same process. What the new package does with its own unit is the package's doing, and the line of the host says which it was. ISC's packages do not start or enable the unit. The distribution's packages start and enable it at once, on the `kea-dhcpX.conf` of the host: the file the distribution's package brings names no interface (`"interfaces": [ ]`), so that daemon answers no client until you configure it, and if a file of yours was there first the daemon starts on your file. (Measured on Ubuntu 22.04, 24.04 and 26.04, with ISC's Kea 3.0 and with each distribution's own Kea.)

**Build 28 answers three times more in `config-loaded`:** `ctime`, when the file last changed in any way (a copy that keeps its old time does not set it back); `file_ns`, the later of that and `mtime` in nanoseconds; and `started_ns`, when the Kea that answered wrote its pid file under `/run/kea`, which it does before it opens its configuration (null where that file is not Kea's own, or Kea keeps it elsewhere). Jen reads them to tell a file Kea started from, from one that came after it. No op and no path was added for it.

**Build 28 also says which configuration of the daemon its own reload was.** When it ends a session of investigation logging by a reload that the daemon itself confirmed, it asks Kea at once and keeps the answer in the record as `commit`: `pid`, `uptime` and `reload` of `status-get`, the host's clock as `now`, and as `stat` the time at which Kea last set the statistic `subnet[N].total-addresses` (`total-nas` for kea-dhcp6), which it sets at every configuration it takes. It keeps that time only when Kea's log has exactly one "completed configuration" line since the reload was sent; otherwise the record says `"author": false` in its place. `investigation-status` and `investigation-disarm` answer it. Jen records the reload of a Live API server only when Kea is still at that very configuration, so a configuration another program sent afterward is not taken for the reload. An older helper does not say it: Jen then records nothing, and the next change on a server whose Kea shows an option it does not report, or right after the session, can be refused until Kea is restarted, as in 7.4.3. The refusal says so and names the helper. **A Kea that logs to stdout, as ISC's packages set it up, or at a level above INFO gets no record of whose its last configuration is.** The same holds for a daemon that logs to syslog only, an output with `"flush": false`, a log that was rotated twice meanwhile, and a file with no subnet. A server whose Kea shows every option with its value takes changes after a session all the same. A server whose Kea shows an option with no value is refused after a session until Kea is restarted, as in 7.4.3. Give the `kea-dhcp4` (or `kea-dhcp6`) logger an output that is a file under `/var/log/kea`, with severity `INFO` and `flush` true (Kea's default), to have the reload recorded.

**Jen never sends `install-package` to a helper older than build 28**, because an older helper would run the old command. The line of that host reads: "the Kea host helper on <server> is build 27, and installing a Kea package needs build 28 or later, so Jen sent it nothing and nothing was run on the host. Update the helper first: Settings → Kea, card "SSH to the Kea server", table "Kea host helper", "Update helper" on the row of <server>. Then press Install again". A host that already has the daemon is asked for nothing, whatever its helper. Install asks before it runs, and afterward each host has a line of its own under the button (installed, already there, refused, helper too old, not known, failed) and a row in the audit log.

By hand, on the Kea host, the same steps (ISC's packages shown; with the distribution's, the names are `kea-common` and `kea-dhcp6-server`):

```bash
dpkg-query -W -f '${Package} ${Status} ${Version}\n' 'isc-kea-*' 'kea-*'
V="$(dpkg-query -W -f '${Version}' isc-kea-common)"
sudo apt-get update
apt-get -s install "isc-kea-dhcp6=$V"
sudo apt-get install --no-remove -o APT::Get::AutomaticRemove=false -o Dpkg::Options::=--refuse-confnew -o Dpkg::Options::=--force-confold "isc-kea-dhcp6=$V"
```

The first command may also print "no packages found matching" for the family the host does not have. Read the answer of the fourth before you run the fifth: its summary line must say `0 upgraded` and `0 to remove`. The two `Dpkg::Options` keep a `kea-dhcp6.conf` that is already there.

**Do not purge ISC's leftover packages on a host that runs the distribution's Kea.** `sudo apt-get purge isc-kea-common` (or `apt-get autoremove --purge`) deletes `/etc/kea`, `/var/lib/kea` and the account `_kea`, which the running Kea uses. `apt-get remove` leaves them. If ISC's Kea was removed by mistake, `docs/troubleshooting.md`, "An Install of 7.4.3 or earlier removed ISC's Kea and DHCP stopped", has the way back.

**Installing the helper.** From Jen: **Settings → Kea → SSH**, then
**Install helper** next to the server (this uses the legacy path once —
see below — so the old grant must still be present for the button to
work). By hand, on the Kea host — this is the exact command Jen itself
shows in every flash that offers a by-hand fallback (v5.66.0-beta.2,
Q104): it downloads BOTH the helper and its release signature, verifies
the signature locally with `ssh-keygen -Y verify` against the same key
embedded in Jen itself, runs the downloaded candidate's own `version` op
and checks it reports exactly the version/build this release ships
(v5.66.0-beta.7, Q109 — the same self-check the automatic signed-update
path already runs before installing anything), and only installs it once
both pass — nothing is ever installed unverified or unchecked (`vX.Y.Z`
is your installed Jen version, shown on the About page; `7`/`28` are this
release's `HELPER_VERSION`/`HELPER_BUILD`):

```bash
d="$(mktemp -d)" && cd "$d" && curl -fsSLO https://github.com/ltkojak/jen-kea/releases/download/vX.Y.Z/jen-kea-helper && curl -fsSLO https://github.com/ltkojak/jen-kea/releases/download/vX.Y.Z/jen-kea-helper.sig && printf '%s\n' 'release@jen ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFXk5NbQwUy85pHCzLfOwPisL0JGLCOrHuRjRZSf25vD' > allowed_signers && ssh-keygen -Y verify -f allowed_signers -I release@jen -n jen-kea-helper -s jen-kea-helper.sig < jen-kea-helper && /usr/bin/python3 -I jen-kea-helper version </dev/null | /usr/bin/python3 -c 'import json,sys;d=json.load(sys.stdin);sys.exit(0 if d.get("ok") is True and d.get("helper_version")==7 and d.get("helper_build")==28 else 1)' && sudo install -o root -g root -m 0755 jen-kea-helper /usr/local/sbin/jen-kea-helper
```

then add the sudoers line above. **Settings → Kea → SSH** shows the
installed version for each host once it is reachable — green when it's
current, amber ("upgrade available") when it isn't. A bad signature (a
corrupted download, a stripped mirror, tampering in transit) makes
`ssh-keygen` exit non-zero, a candidate that doesn't self-report what it
just verified as makes the self-check exit non-zero, and the `&&` chain
means nothing gets installed either way — never "install anyway".

**Offline / air-gapped Kea host.** If the Kea host has no route to
GitHub, fetch `jen-kea-helper` and `jen-kea-helper.sig` on any machine
that does — they are the same two release assets the one-liner above
downloads — copy both onto the Kea host by whatever transport you
trust (`scp`, a USB drive), then run the same verify-then-install steps
locally, in the directory holding both files:

```bash
printf '%s\n' 'release@jen ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFXk5NbQwUy85pHCzLfOwPisL0JGLCOrHuRjRZSf25vD' > allowed_signers && ssh-keygen -Y verify -f allowed_signers -I release@jen -n jen-kea-helper -s jen-kea-helper.sig < jen-kea-helper && /usr/bin/python3 -I jen-kea-helper version </dev/null | /usr/bin/python3 -c 'import json,sys;d=json.load(sys.stdin);sys.exit(0 if d.get("ok") is True and d.get("helper_version")==7 and d.get("helper_build")==28 else 1)' && sudo install -o root -g root -m 0755 jen-kea-helper /usr/local/sbin/jen-kea-helper
```

Never skip the verify step just because you trust the transport — it's
what catches a corrupted or partial copy before it's installed as root.
A tarball install already has both files sitting side by side in the
extracted `jen/` directory, so this is the same two files, not a
separate download.

**Upgrading the helper.** Press **Update helper** in Settings → Kea → SSH
(the same button, relabeled once a version is already recorded). What
happens next depends on the host's current version — see "v5.66.0 ships
helper v6 — signed updates, no grant" below for a host already at v6:
below that, this still runs over the legacy `sudo python3` path — the
old grant needs to be present for one run, same as a fresh install; if
it's already been removed, the flash gives you the same verified
by-hand one-liner above instead. Either way Jen never trusts the
install script's own printed version: it re-checks the freshly-updated
host and reports what it actually says, so a copy that silently didn't
take (a shadowing binary earlier on `$PATH`, a stale cache) reads as
"the copy did not take" instead of a false success. v5.16.0 shipped
**helper v2** (optimistic concurrency — see below); a host still on v1
shows the amber hint and keeps working behind the best-effort guard
until it's upgraded. **Health Center** (v5.19.1) also warns per host
once a v1 helper is more than a passing state — see "Kea host helper
installed" there.

**v5.66.0 ships helper v6 — signed updates, no grant.** From v6 on, an
"Update helper" click needs no legacy grant at all: Jen sends the new
helper file together with its release signature, and the helper's own
`update` op — never Jen — decides whether to install it, by checking
two things itself: a valid `ssh-keygen -Y verify` signature from the
Jen *project's* release key (the same permanent trust root the
self-updater already uses — never Jen's own SSH identity, and never
transferable from the release-tarball's own signature, since the two
use distinct namespaces) under the `jen-kea-helper` namespace, and a
`HELPER_VERSION` strictly higher than the one already running (equal
counts as not-newer; a downgrade is never installed, even signed). A
fully-compromised Jen can therefore install a genuine, newer Jen
release's helper and nothing else. A host still on v5 or older takes
one more hop through the legacy path to reach v6 — needing the old
grant present for that one last run — and never needs it again once
it's there. A host that shows **"signed updates"** next to its version
in the table above has already made that hop.

If a signed update is refused, the flash says exactly why: *the host
refused the signature* points at a problem with the release itself, not
this host — Jen already retried once with a freshly fetched signature
before reporting it (v5.66.0-beta.2, Q104), so this is never worth
working around by hand; the same signature would fail there too.
Reinstall Jen from the release tarball and retry, or wait for a newer
release. *No signature available* (reworded in the same Q — it used to
say "offline?") means neither Jen's own local copy nor a fresh fetch
produced a signature that verifies against this exact helper — that
points at the Jen install itself, so the fix is the same: reinstall
Jen from the release tarball. *No ssh-keygen* means the Kea host is
missing `openssh-client` (or its distro equivalent) — install it there
and retry; `ssh-keygen -Y sign`/`-Y verify` need OpenSSH 8.0+, already
true of every distro this guide targets (Ubuntu 22.04 ships 8.9, 24.04
ships 9.6), so this is never a new dependency, just a missing package.
None of these three offer the by-hand line above as a way around them
— it would fail the exact same verification, on purpose.

**Key rotation.** `/etc/jen-kea-helper/allowed_signers` on the Kea host
itself is the one place a helper update's trust root can be extended
without a new Jen release: a root-owned file (mode without group or
world write, at most 8 KiB), one line per key in the same "allowed
signers" format as the embedded key —
`release@jen <key-type> <base64-key>`. It's additive, never a
replacement: the helper always also trusts its own embedded key. This
exists for a genuine key rotation (list the new key here across every
Kea host for one release before switching which key `release.yml`
signs with — the same rotation shape as the self-updater's own trust
root) and as a test hook for the automated suite; an operator does not
normally need this file at all.

**v5.66.0-beta.2 ships helper v7 — nothing changes for you.** A
third-party review of the v6 design asked for the update machinery to
be hardened, not redesigned: every binary the helper runs
(`systemctl`, `apt-get`, `kea-dhcpX`, `ssh-keygen`) is now resolved
through a root-owned allowlist rather than trusting the caller's
`$PATH`, and a signed candidate is run once in a throwaway check
before it replaces the live helper and once more right after — a
failure at either point rolls back automatically, restoring the
previous helper rather than leaving a broken one in place. A
helper-only fix like this one doesn't change the protocol, so it ships
under a new `HELPER_BUILD` number rather than bumping `HELPER_VERSION`
— Settings → Kea → SSH shows it as **"v7 (build 7)"** once a host has
it, and still offers **Update helper** the same way it did for v6. (v5.68.0-beta.7: the button
appears for a build-only update too — a host on v7 whose build is below the one this Jen ships reads
"v7 (build 7, build 10 available)" and has the button beside it; until then the button compared
versions alone, so builds 8, 9 and 10 showed the text and no button.)
None of this needs anything from you.

**This release ships helper build 8 — the update op never installs with
no way back.** Another review found the one case the v7 rollback above
didn't cover: on the rare host with no helper file at all yet at the
installed path, a postflight failure on that very first signed update
had nothing to restore. `update` now refuses up front, before writing
anything, when there's nothing installed to update — the flash reads
*"no helper to update"* and the fix is the same by-hand install command
given for a v5-or-older host's one last hop. If a signed update fails
its postflight check AND the automatic rollback also fails (very rare —
disk full, or permissions changed on the Kea host mid-update), the flash
reads *"failed to update AND failed to roll back"* and names both the
installed path and its `.prev` backup — that one case genuinely needs
you on the host by hand; see `docs/runbooks.md`. Settings → Kea → SSH
shows this build as **"v7 (build 8)"**.

**Helper build 10 (v5.68.0-beta.6) — a Kea installed from ISC's packages can have its config validated again. Press Update helper.**
ISC's own deb packages install the daemon binary, `/usr/sbin/kea-dhcp4`, owned by the Kea service account (`_kea:_kea`, mode `0750`) — not
`root:root`. From helper build 7 (v5.66.0-beta.2) through build 9 the helper required `root:root` of every binary it runs, **including that
one**, so on such a host every operation that checks a config before writing it (`test-config` and `apply-config`: every subnet, option, class,
DDNS and logging change) answered "kea-dhcp4 is not installed on this server" for a Kea that was installed, and nothing reached Kea through the
helper. Releases 5.66.0 and 5.67.0 carry that. A host on the legacy `sudo python3` path (no helper) was never affected. Build 10 runs
`kea-dhcpX -t` **as the account the daemon runs as** — the unit's `User=`, else the binary's own owner — which is what the daemon itself does on
every start. Trust follows who executes the file: a binary the helper runs as root must still be `root:root` with no group or other write bit (nothing
else the helper runs changed); the Kea daemon binary is trusted only when it is a regular file owned by exactly that account, a system account (a
uid below 1000, never root), with no group or other write bit. Anything else is still refused, now with the reason on the Servers page ("is owned by
alice, not a system account and not the daemon's user"). The helper (root) never executes a binary an unprivileged account can replace. The file the
test reads is written mode `0644` explicitly and the helper's clean environment gains `HOME=/`. **Press Update helper on every Kea host after
upgrading Jen** — Settings → Kea → SSH shows the host as "v7 (build 9, build 10 available)", and Health Center warns "helper build < 10 on an
ISC-packaged Kea cannot validate configs" for a host whose Kea version string says so. No sudoers change: it is still the one `/usr/local/sbin/jen-kea-helper` line.

**Helper build 11 (v5.68.0-beta.13) — the config check runs with the daemon's real credentials and leaves nothing readable behind. Press Update
helper again.** Two things build 10 got only partly right about the copy of your Kea config that the helper writes beside the real file to run
`kea-dhcpX -t` on. (1) That copy is the whole config, **database credentials included**, and it was written mode `0644`; whether another local account on
the Kea host could read it depended on `/etc/kea`'s own mode on the package in use. It is now created `0600` and owned by the account that runs the check
(the daemon's own account, or root when the binary is `root:root`), whatever the umask, and is still removed on every exit path. (2) The check ran as the
daemon account's primary group with no supplementary groups, so a unit with `Group=` or `SupplementaryGroups=` (TLS material readable through a group)
started fine under systemd and failed Jen's check. The helper now reads `User`, `Group` and `SupplementaryGroups` from the unit in one `systemctl show` and
runs the check with exactly that identity; a group the unit names that the host does not have is refused with the reason on the Servers page
(*"kea-dhcp4 is present but the helper will not run it: its unit names the group 'x', which does not exist on this host"*) instead of being guessed. The
kea-compat job records `/etc/kea`'s owner and mode on each ISC image so the window build 11 closed is on record. No sudoers change.

**Helper build 12 (v5.68.0-beta.14) — the config check runs as the account the unit names, whoever owns the binary. Press Update helper again.** Build 11
looked at the unit's account only after it had decided the Kea binary was not `root:root`, so a binary owned by root (a hand install, or a package that does
not give it to the service account) under a unit that says `User=_kea` was checked **as root**: the check could pass as root on a file or a key the real
daemon, running as `_kea`, cannot read, and Jen would push a config that then failed to start. The order is now fixed: (1) the unit's identity is
resolved first (`User=` by name **or by numeric uid**, `Group=`, `SupplementaryGroups=`); (2) the binary is verified second — `root:root` with no
group/other write bit, or owned by exactly the unit's account — and a root-owned binary the unit's account cannot execute is refused; (3) the check runs as
the unit's account whenever the unit names one, and as root only when it names none (or names root). A `User=` or `Group=` this host has no account for is
refused with the reason (*"its unit runs as User=x, which is not an account on this host"*) and the check is never run as root instead. The supplementary
groups are what systemd itself gives the daemon: the account's own `/etc/group` memberships plus the unit's `SupplementaryGroups=`, so TLS material readable
because the account is in `ssl-cert` is readable to the check as it is to the daemon. No sudoers change. The by-hand install line shown in the flash and in
this guide embeds the new build.

**Helper build 13 (v5.68.0-beta.15) — every file the helper writes is private from its first byte, the lock is taken for every op, and Jen can undo
an authored config. Press Update helper again.** (1) `apply-config` wrote the candidate config — **database passwords included** — to a fixed-name
temp file created with the default permissions (0644) and only then copied the destination's mode onto it; `install-tls` wrote `server.key` the same
way and `chmod`ed it 0640 after the private key was already on disk; and the `.jen_backup` copy was made the same way. Every one of those files is now
created by one routine: a unique name in the destination's own directory, created exclusively with mode 0600, written and synced, given its final
owner, group and mode on the open file, and only then renamed into place. A replacement of a 0600 config is never readable by another account at any
instant; a new config is still `0644` (so Kea's account can read it) and the TLS key is still `0640 root:<Kea's group>`, but only once they are
complete. (2) The copy of your config that the helper writes beside the real file to check it (`kea-dhcpX -t`) is now **owned by root, group = the
Kea account's group, mode 0640**: readable by the account that runs the check, not writable by it, so that account cannot change the config between
its being written and its being checked. (3) The `.jen_lock` lock is taken for **every** config check, apply and TLS install of a file (it was
taken only when a sha was supplied), so two helper runs on one config never share a temp file or race each other. (4) A Kea binary owned by its
service account is accepted only if that account has **execute** permission on it - the check used to ask "may anyone execute it?", which is true for
a file with only the other-execute bit set and then failed to start as that account. (5) One new op, `remove-config`: it deletes a config file only
if it still is exactly the file Jen wrote (a sha is required), under the same lock - it is how Jen undoes an Author Kea Config on a server that had no
file before when a later server fails. No sudoers change: it is still the one `/usr/local/sbin/jen-kea-helper` line. A host on an older helper keeps
working, but a failed authoring there leaves the new file and the Servers banner says to delete it by hand.

**Helper build 18 (v5.69.0-beta.1) — walls round what the helper does as root, and a restore that cannot be held up. Press Update helper again on every Kea host that uses investigation logging.**
The helper reads Kea's config as root, and on a host where `/etc/kea` belongs to the Kea account that config is the daemon's to write. Build 18 bounds everything it derives from one. A credential
file named by the config is read only from `/etc/kea`, as a bare file name that is a regular file owned by root or the daemon's account, writable by neither group nor everyone, first line only;
a unix control socket is used only under `/run/kea`, `/var/run/kea` or `/tmp`; and the helper checks the file with Kea's own `-t` before it asks the running daemon anything. A symlink at a config,
state, log or TLS path is refused, never followed (`read-config`, `apply-config` and `remove-config` say `symlink`; `install-tls` works through directory descriptors). The restore's lock
lives in `/var/lib/jen-kea-helper/locks` (root only) and is bounded: a holder that never lets go makes that minute's tick fail loudly (the next minute tries again), and the timer's unit now has
`TimeoutStartSec=120`. The one restart a session may spend is recorded on disk, directory synced, before it is issued - a budget that cannot be recorded means no restart. An unreadable state
directory fails the tick instead of reading as "nothing armed", and a state record that claims a restore it could not have made is `bad-state`. `apply-config` over a config anyone could read
(0644 or 0664) writes it `root:<the daemon's group>` 0640 (`root:root` 0600 for a root daemon); one that is already stricter keeps its owner and mode. A host with no unit of the two names
Kea's packages use, but with a `_kea` or `kea` account, is refused a root-run check ("the check will not run as root") instead of being guessed at. When the helper could not ask the running Kea
what its logger is (the config's control socket is outside `/run/kea`, `/var/run/kea` and `/tmp`, it is https or not local, or its credential file is not a regular file with one link in `/etc/kea`
owned by root or the daemon's account and writable by neither group nor everyone) it says so in `socket_note`, and Health shows that beside a restore that also failed; a restore that worked
from Kea's log or a fresh process stays quiet. No sudoers change.

**Helper build 17 (v5.68.0-beta.31) — the host's restore is proven from the running daemon's own answer. Press Update helper again on every Kea host that uses investigation logging.**
Build 16 read Kea's log, and a log line is not the daemon: a reload-start line proves Kea began to re-read the file, not that it finished, and at a restored level of WARN or above Kea hides its own
completion line. Build 17 asks the running daemon. The helper finds the daemon's control socket in the file it just wrote (a unix socket, or the local HTTP one) and sends `config-get`; the restore
is recorded as done (`restored_at`, with `evidence` beside it) only when the running daemon reports the logger the restored file has (`config-get`), or Kea's own completion line
(`DHCP4_DYNAMIC_RECONFIGURATION_SUCCESS`) is found in its log - read incrementally and followed across a rotation - when no socket answered (`log`), or, after the one restart, a **new** active
process free of a start-failure id is running (`process`). A reload-start line is never evidence, and a daemon that answered even once during a verification is judged only by its answer - no log line and no fresh process rescues it. A state file that exists and cannot be read is never "no session": arm, disarm, status and the
timer tick all say so (`bad-state`; Health fails with the file's path - remove it by hand or run `sudo jen-kea-helper --self-restore --now`). A Kea with no local control socket and no readable log
is refused at the arm (`no-evidence`) because nothing could prove its restore, and `log_path` is optional in the arm. A record armed by build 15 or 16 is verified by this same contract at its next tick.
No sudoers change: it is still the one `/usr/local/sbin/jen-kea-helper` line.

**Helper build 16 (v5.68.0-beta.30) — the host's restore is proven from Kea's own log. Press Update helper again on every Kea host that uses investigation logging.**
Build 15 recorded a restore as done when the unit was `active` after the SIGHUP, which says nothing about whether Kea re-read the file. Build 16 notes the size of Kea's log (the path is
recorded by the arm - the file the `kea-dhcp4` logger writes, else `[kea] dhcp4_log_path`), sends the signal, and writes `restored_at` only when Kea itself logged the reload as completed
(`DHCP4_DYNAMIC_RECONFIGURATION_SUCCESS`) - or, when the restored level hides that line, logged it as started (`DHCP4_DYNAMIC_RECONFIGURATION`) and no failure id (`DHCP4_CONFIG_LOAD_FAIL`,
`DHCP4_DYNAMIC_RECONFIGURATION_FAIL`) in the next seconds. A refused reload keeps the state pending with Kea's own line as the error (the file is the problem, so nothing is restarted); an
unconfirmed one gets the one restart, checked the same way. Every failed tick is counted, and after ten the state says `needs_hand`: Health fails and the by-hand step is
`sudo jen-kea-helper --self-restore --now` once the cause is fixed. The arm no longer replaces an unresolved record: the same session again is a no-op, the same restore with a later deadline
is an extension, anything else is refused with the host's record (it restores itself at its deadline). The timer's own state is reported (`timer_active`, `timer_enabled`) and Jen repairs it with
the new `investigation-timer` op; `--self-restore` exits 1 when a restore failed (systemd keeps scheduling a oneshot that exited nonzero, so the next minute still runs).

**Helper build 15 (v5.68.0-beta.29) — the Kea host puts the logger back by itself. Press Update helper once on every Kea host before using investigation logging.**
Investigation logging (below) used to rest on Jen alone: if Jen stopped, its database went away or its settings pointed somewhere else, nothing put the DEBUG level back.
Build 15 adds three ops - `investigation-arm`, `investigation-disarm` and `investigation-status` - and an argv mode, `jen-kea-helper --self-restore [--now]`. When logging is
turned on, Jen asks the helper to **arm**: it writes the deadline and the original level into `/var/lib/jen-kea-helper/investigation-dhcp4.json` (root-only) and starts a systemd
timer, `jen-kea-investigation.timer` (every 60 s and at boot; its service runs `jen-kea-helper --self-restore` as root). At the deadline the helper puts the `kea-dhcp4` logger
back from its own record - it does not need Jen, Jen's database, Jen's settings or the marker in the file - checks the file with Kea's own `-t`, writes it (keeping the previous
one as `kea-dhcp4.conf.jen_backup`), and tells the running Kea to re-read it with SIGHUP (one restart is the fallback, once). There is **no sudoers change**: the timer runs the
helper as root, and the one `/usr/local/sbin/jen-kea-helper` line is unchanged. A host whose helper is older than build 15, or that has no systemd to run the timer, is refused when
you press *5/15/60 min* - nothing is turned on - and the flash says to press **Update helper**. If an armed restore ever has to be done by hand: on that Kea host,
`sudo jen-kea-helper --self-restore --now`. The legacy `sudo python3` path has no engine for these ops.

**Helper build 14 (v5.68.0-beta.16) — a new config is never world-readable, the key's group follows the same account as validation, and a TLS install is all-or-nothing.
Press Update helper again.** (1) A **brand-new** Kea config (Author Kea Config on a server with no file) carries the database password, and build 13 created it
`root:root` `0644`. It is now `root:<the Kea account's group>` `0640` when the unit names a non-root account (so Kea can read it and nobody else can), and `root:root`
`0600` when the daemon runs as root. (2) There is **one** place the helper works out which account the Kea unit runs as. `server.key`'s group used to come from a
second, simpler lookup (the unit's `User=`'s primary group), while validation used the full one (`Group=`, supplementary groups, a numeric `User=`): a unit with
`Group=kea-config` got a key its daemon could not read. Both use the full one now. (3) A requested ownership that cannot be applied **aborts** the install: the helper
used to ignore a failed `chown` and carry on, installing a config or key owned by the wrong account and reporting success. (4) `install-tls` installs `server.key`,
`server.crt` and `ca.crt` **as a set**: each is staged privately, the live ones are read (not moved), each is replaced in turn, and if any step fails every file already
replaced is put back byte for byte - a new key beside an old certificate used to be possible. No sudoers change.

**v5.20.0 — the legacy grant is now checked, not just used.** Every
time Jen checks or installs the helper it also checks whether
`/etc/sudoers.d/jen-kea` (below) is still present, and records that
alongside the version. Settings → Kea → SSH shows a **"legacy grant
still present"** chip next to a host's helper status once it does, and
Health Center's "Kea host helper installed" check warns for the same
reason — even on a host that's fully upgraded to the current helper
version, since leaving the old grant in place after you no longer need
it is itself the residual risk. **v5.49.0 puts a button on it:** with
the chip showing and the helper installed, **Remove legacy grant** (next
to the host's Check button, superadmin, recent sign-in required) makes
the grant delete itself. It refuses unless the helper's own sudoers
file exists, holds the helper line for the SSH user and passes
`visudo -c` — so a host is never left with no root path — and it
re-checks the host afterward so the chip and the Health row clear.
Jen has no button that adds the grant back: it would be Jen handing
itself root. Settings → Kea → SSH also carries a collapsed box, **Grant
or revoke the legacy root path by hand**, with both command blocks
filled in with each server's SSH user.

**v5.49.0 ships helper v5 — no new op.** `tail-log` (the op Trace and the DDNS log tab use) now reads the log through a bounded `collections.deque`, so memory is limited to the lines requested (at most 1000) however large the file is. Every host reporting v4 or older therefore shows the neutral *"v5 available"* next to its version with the **Update helper** button; nothing stops working without it.

**v5.29.0 ships helper v4 — one new op, `install-tls`.** It exists for
the https option of Settings → Kea → "Set up direct socket": Jen's own
private CA (see "Direct control sockets") issues a server certificate
for the daemon, and this op writes it — exactly three files, `ca.crt`,
`server.crt` and `server.key`, under `/etc/kea/tls/<service>/` and
nowhere else (the payload never carries a path). The key is written
`root:<daemon group>` mode `0640` so the daemon can read it and nothing
else can; the helper refuses to write through a symlink and refuses
anything that isn't PEM-shaped. Only the https setup needs v4 — the
http option, and everything else Jen does, works with any helper
version, so Settings → Kea → SSH does **not** show the amber "upgrade
available" for a v3 host — it shows a neutral *"v4 available (needed
for https sockets)"* next to the version, with the **Update helper**
button (v5.29.1; in v5.29.0 the button was missing for hosts already
at v2/v3), and the https option itself says "needs jen-kea-helper v4"
until you press it. There is no legacy-path equivalent
for this op, on purpose: certificate keys never travel in a generated
root script.

### Kea config history (v5.16.0+)

Every Kea config Jen writes to a host is saved in Jen's database as a
revision — who, when, why, and the full config — and so is any change
Jen notices was made **outside** Jen on the next read (a hand edit to
`kea-dhcp4.conf`, say). Open it from **Servers → Config history** on
each server card. A revision page shows a unified diff against the one
before it, a **Download (masked)** link, and — for superadmins — a
**Restore this revision** button that re-validates the old config with
`kea-dhcpX -t`, re-applies it, and restarts Kea.

How many revisions are kept per server and service is **Settings →
System → Kea Config History** (default 50; older ones are pruned).
Because the page shows the whole config for a server — including subnets
a subnet-restricted admin can't otherwise see — the history pages need
access to **all** subnets, not just admin.

**Bodies are encrypted at rest (v5.20.0).** Every stored revision is
encrypted with the same Fernet key already used for MFA secrets and
alert-channel credentials (`jen/services/crypto.py`) — a database
dump alone doesn't hand over your Kea configs. This is transparent
everywhere in the UI; a pre-5.20.0 install re-encrypts its existing
history automatically on the first startup after upgrading.

**History is masked by default (v5.20.0).** The diff and the
**Download (masked)** link both redact any `password`, `secret`, or
`basic-auth-password` key (and anything ending `-password`,
`_password`, or `-secret`) to `********` — HA peer credentials, DB
passwords, DDNS TSIG keys. A change to a masked value's text doesn't
show up in the diff, by design. A superadmin sees a **Download
unmasked** link as well, which re-asks for your password if it's been
more than 10 minutes (the same step-up prompt as other sensitive
actions) and is recorded in the audit log every time it's used.

**The first "baseline" revision (v5.20.0).** The very first config
Jen ever sees on a given server/service — and the first one it sees
again right after that host's helper crosses from v1 to v2 — is
recorded with a **baseline** badge instead of `external` or `restore`.
This is expected, not a hand edit Jen noticed: it's just Jen recording
"here's what I found" before anything it does is comparable to
anything else.

**Optimistic concurrency.** With helper v2, the edit-subnet / add /
delete / shared-network forms, and since 7.4.4 DDNS Naming and the
client class form, send the config's SHA as it was when the
form was opened; if the file on the host changed underneath (another
admin, a hand edit), the write is refused atomically and you get *"The
Kea config on <host> changed since you opened this form — your edit was
NOT applied. Reload and try again."* This SHA is per server (v5.19.1) —
each server in an HA pair carries its own, since two servers' configs
are never byte-identical (each has its own `this-server-name`, at
least). On a host still running **helper v1 or the legacy path** there
is no atomic guard: Jen does a best-effort re-read-and-compare instead,
warns *"No atomic guard on <host>"* once per request, and does **not**
capture out-of-band changes as revisions (no SHA to compare). Upgrade
the helper to close that gap.

### Investigation logging — the one logger entry Jen touches (v5.68.0-beta.3)

Jen can put a Kea server's `kea-dhcp4` logger at DEBUG, debuglevel 55, for 5, 15 or 60 minutes (Trace and Servers, admins with access to every subnet) and puts it back itself. It touches **one thing**: the `Dhcp4.loggers` entry named `kea-dhcp4`. It sets `severity` and `debuglevel` and adds a `user-context` marker:

```json
"user-context": { "jen-investigation": { "until": "2026-10-04T12:15:00+00:00",
                  "restore": { "severity": "INFO", "debuglevel": "absent" } } }
```

`restore` is exactly what was there before (`"absent"` removes the key again; `{"created": true}` means Jen created the entry and removes it). **If a hand edit or a partial write leaves the marker without a readable `restore` object** (missing, not an object, no `severity` or no `debuglevel`, a `created` that is not `true`), Jen does **not** guess and changes nothing: the logger and the marker stay exactly as they are, the Health row **No DEBUG logging left on** goes red with *the restore marker on &lt;server&gt; is unreadable — restore by hand* and the by-hand steps, *Turn it off now* says the same, and the sweep keeps reading the marker every minute, so once you have set `severity`/`debuglevel` back (or repaired `restore`) it finishes the job itself. (Before this release an unreadable marker was treated as proof that the keys had never existed, and its removal deleted the logger's severity and debuglevel with it.) The entry's `output-options`, every other logger and every other `user-context` key are left alone. The marker lives in the config on purpose: it survives a Jen restart, a restored database or a second Jen, and a person reading the file can see what is on and how to undo it. By hand, setting `severity`/`debuglevel` back to `restore` and deleting the `jen-investigation` key is the whole undo.

**Early access, off by default (v5.68.0-beta.30).** The `investigation_logging_enabled` setting (Settings → Kea → Investigation logging, superadmin) is off on every install. It gates turning logging ON and nothing else: the Trace, Servers and Investigation surfaces do not render the buttons, the route and `turn_on` refuse with the reason, and everything that restores, shows or ends a session - turn off, the sweep, forget, acknowledge, Health, the host's own timer - works whether it is on or off. It needs the Kea host helper at build 18 or later on the server (Update helper).

**Investigation logging for kea-dhcp6 (7.4.0-beta.4).** With IPv6 switched on in Jen, the same card and the same switch cover kea-dhcp6: the Servers card and the Trace page show a second row, *Investigation logging (kea-dhcp6)*, for a server that has SSH and a kea-dhcp6 address, and its buttons put the `kea-dhcp6` logger of `Dhcp6` in that server's `kea-dhcp6.conf` at DEBUG 55 under the same `jen-investigation` marker. A session belongs to one daemon: on the one server that may have logging on, kea-dhcp4 and kea-dhcp6 can both be on, each with its own deadline, its own marker in its own file, its own record on the Kea host (`investigation-dhcp6.json` beside `investigation-dhcp4.json`) and its own restore, and turning one off changes nothing of its twin. The rule of one server at a time is unchanged and counts both daemons: while either is on, a second server is refused, and the server cannot be removed from Jen or pointed at another host. Jen keeps two records, one per daemon: the `investigation_logging` setting holds kea-dhcp4's sessions under the server id, exactly as every release wrote them, and the `investigation_logging6` setting holds kea-dhcp6's, under the server id too. An earlier release therefore reads its own record unchanged. Nothing stored is keyed `<server id>:dhcp6`: an entry under such a key in either setting is a damaged record, and Jen says so on the Servers page; do not write one by hand. kea-dhcp6 needs **helper build 24** on that host (kea-dhcp4 still works from build 18); an older helper is refused with the build it has and *Settings → Kea → SSH → Update helper*. Switching IPv6 off in Jen removes kea-dhcp6's buttons and refuses a turn-on ("Investigation logging for kea-dhcp6 needs IPv6 switched on in Jen"); a kea-dhcp6 session that is on is still shown on the Servers card, the banner and Health, still turned off by its button, and still put back at its deadline by the host and by Jen's sweep. The write stays on the file path for kea-dhcp6 as for kea-dhcp4, whatever the daemon's Write mode: a server that is Read-only in Jen cannot have logging turned on for either daemon, and a daemon in Live API mode has its file compared with what it runs first, so turning logging on never takes a change out of it. By hand the command on the host is the same one, `sudo jen-kea-helper --self-restore --now`, and it puts back every session that host holds, kea-dhcp4's too if one is on; the file to edit by hand for a kea-dhcp6 session is `kea-dhcp6.conf` (the `kea-dhcp6` entry of `Dhcp6` → `loggers`). A restore that leaves no logger entry removes the `loggers` key itself, for both daemons: Kea refuses a file that holds an empty `loggers` list.

**The Kea host puts the logger back by itself (v5.68.0-beta.29).** Since beta.29 the promise "it is put back" is kept by the Kea host, not by Jen: turning logging on arms a root-owned timer on that host (helper build 15 - see "Kea host helper" above), and at the deadline the host restores the logger and tells Kea, **with Jen stopped, Jen's database down, or Jen's settings pointed at another Kea.** What Jen records (below) is the display of that - the banner, the Servers page, the Health row (which shows the host's own error when its restore fails) - and the way you turn it off early. The Health row says "the Kea host puts the logger back by itself then (within two minutes)" for an armed entry. At the deadline a daemon that is stopped has its file restored and is **not started** (helper build 25): Jen says the daemon was not running and was left stopped, and the by-hand step for one is the single command `sudo jen-kea-helper --self-restore --now` on that host. `install.sh --configure` refuses to change where Jen reaches a Kea (the API URL, the connection mode, an SSH host, user or config path) without `--change-endpoints` and lists what would change; the old Kea restores itself at its deadline, and Jen keeps showing its entry until you press Forget on Servers.

**What Jen records, and when it lets go (v5.68.0-beta.9).** Jen keeps an index of what it knows is on, and each entry says two things separately: whether the config file is back and whether the running Kea has taken it. An entry is dropped only when both are true. If a reload was refused and the restart failed, the file is already clean but Kea is still at DEBUG: the entry stays, the Health row says so, and the sweep tries the reload or restart again every minute until Kea takes it, even if the original time was longer. When you turn logging on and Kea does not take it, Jen puts the file straight back. **A server cannot be removed from Settings (or have its SSH host or API URL blanked) while it has an entry** until you turn the logging off from Servers. If a server is removed from Jen some different way (a hand edit of `jen.config`) while logging was on, Jen cannot reach it: the Servers page and the Health row show *Investigation logging may still be on on &lt;name&gt; (removed from Jen)*, with the host and the config path, and the by-hand edit above is the restore. Press **I restored it by hand** on the Servers page afterward so that Jen stops reporting it. A marker Jen finds in a server's config that its own index did not list, and a refused removal, each write an audit row.

**Where Jen reaches a Kea cannot change while logging is on, however it is saved (5.68.0-beta.28).** Beta.27 refused the change on three Settings pages; since beta.28 it is refused by the one place every change to `jen.config` passes, so the setup wizard and the direct-socket pages are covered too. While a server has investigation logging on (or a restore not finished), or Jen's record of it is unreadable, or Jen's own database cannot be read, a save that changes that server's API URL, SSH host, SSH user or Kea config path, that removes it, or that changes the **connection mode** (Control Agent or direct - it applies to every server) is refused with the reason and writes nothing; turn logging off from Servers first. Adding a server, the credentials, the display names and the DHCPv6/D2 URLs are not affected. Setting up or removing a direct socket is refused before anything is sent to the Kea host. **Do not run `sudo ./install.sh --configure` while investigation logging is on:** the installer is another process and cannot consult Jen's record; it leaves `[kea]` and `[kea_ssh]` alone unless an answers file says otherwise, but Jen cannot stop it. A Settings save of any key waits for a logging turn-on that is in progress (a few seconds).

**Nothing but investigation logging may erase its marker from Kea's config file (5.68.0-beta.28).** Restoring a revision from Config history, applying an import, or Author Kea Config used to write a whole candidate config over the file - marker included - while the daemon stayed at DEBUG. While a server has investigation logging on, such a write that would remove the marker is refused for that server (*Investigation logging is on for X: this write would remove the marker that tells Jen what to put back. Turn it off from Servers first*), nothing is sent to it, and a server already written in the same change is put back. Ordinary subnet, option and class edits keep the marker and are not affected. While Jen's record of investigation logging is unreadable, or its database cannot be read, every write to a Kea's DHCPv4 config is refused with that reason: repair the record (Health -> No DEBUG logging left on) or restore the database.

**A Kea that cannot be restarted, and a server id that names another Kea (5.68.0-beta.28).** When a Kea has no `config-reload` (or its API does not answer), putting the log level back needs a restart, and a restart that fails is rolled back. Jen now tries that once per entry: the file is then restored WITHOUT a restart and the Health row says *Jen restarted Kea once (it had no config-reload to try) and will not again; Kea is still at DEBUG 55 - restore it by hand*, with the host and file. Fix what stops the unit starting, restart it, then press **Forget**. Pressing **Turn it off now** is always your own act and is never held back. Separately, an entry is about the Kea it was turned on for - its SSH host and config path - not about a server number: if that number comes to name a different Kea (a server removed by hand-editing `jen.config` and another added under the same number), the entry is shown as removed with both hosts named and nothing is sent to the new server on its account; when the same Kea is back under its number the entry is live again.

**Jen reads the running Kea; it does not believe a reply (5.68.0-beta.23).** After every reload and every restart Jen asks the daemon what its `kea-dhcp4` logger is now (`config-get`) and records what it SAW: at DEBUG with the marker, back at what it was, something else, or could not be read. An entry is dropped only when the file is restored and Kea was SEEN restored. That is what makes a *lost reply* safe: a `config-reload` that Kea applied while its answer never arrived looks like a failure, so turning logging on puts the file back, restarts nothing, and then looks - and if Kea is at DEBUG anyway the entry stays and the sweep asks Kea to re-read the clean file within a minute. When Kea cannot be read, the Health row says the running level is **unconfirmed since** a time, and Jen does not reload or restart a daemon it cannot see on a guess. The every-ten-minutes scan reads each server's running logger as well as its file, so a Kea left at DEBUG with a clean file and no entry is found, indexed and put back. While investigation logging is on for a server - or a restore of it is not finished, or Jen's record is unreadable - the four settings that say which Kea Jen reaches for it (the API URL, the SSH host, the SSH user and the Kea config path) cannot be changed in Settings (5.68.0-beta.27): the save is refused with the reason, because pointing Jen at a different Kea would leave this one at DEBUG with no way to put it back. Turn logging off from Servers first; credentials and the display name can still be edited. A submitted additional-server form that repeats a server id, or names an id that is not configured but carries an SSH host, is refused outright. While Jen's record of what is on is unreadable (5.68.0-beta.26), removing a Kea server in Settings - or blanking its SSH host - is refused as well as turning logging on or off: Jen cannot tell whether that server is at investigation DEBUG, and removing it would lose the way to put it back. Repair the record first (Health → No DEBUG logging left on); if there is no Kea server Jen can reach to rebuild it from, the Servers page offers an audited button for an admin with access to every subnet. Jen does not retry for ever (5.68.0-beta.23): when the config file is back but Kea is still at DEBUG it asks for a reload up to three times and restarts Kea ONCE, then stops and the Servers page and the Health row say so, with the host and the file, for you to finish by hand and press **Forget** (Jen looks at the running Kea first). A Kea seen at some other level is left alone and reported. If the Kea that the API answers for is not the Kea whose file is edited over SSH (`api_url` and the SSH host name different servers), the restart Jen asked of the SSH host leaves the API's Kea unchanged; Jen names that contradiction instead of calling it a refusal, and Settings → Kea warns when the two hosts resolve to different addresses. If Jen's own database does not take a write, turning logging on does not ask Kea at all (the file is put back and the result says Jen could not record it), and if the write fails after Kea took the change, logging is turned off again at once.

It is applied like every Kea edit (`kea-dhcp4 -t` first, the sha guard, revert on failure, a config revision with source `jen`) and the daemon is told with `config-reload` instead of a restart; a Kea that answers and lacks `config-reload`, or refuses it, is restarted and the flash says so. **Turning logging ON never restarts Kea because its API failed, and is never left on by a lost reply (5.68.0-beta.22, 5.68.0-beta.23: Jen reads the daemon).** Two calls are made: `list-commands` (does this Kea have `config-reload`?) and then `config-reload`. If the first does not answer, nothing is written; if the second does not return success - a refusal, a connection failure and a timeout look the same - the config file is put straight back, nothing is restarted, and the result says Kea's API did not confirm the reload (beta.21 refused the first and restarted on the second). "Not listed" cannot be told from "could not ask" (every Kea 3.0+ lists `config-reload`); check Settings → Kea → Probe and try again. Only a Kea that ANSWERED and does not list `config-reload` is restarted, as documented. Turning it OFF, and the expiry sweep, still fall back to a restart when the API is down - DEBUG 55 has to come off - and the result says the API did not answer. One server at a time per Jen; there is no API route for it and `install.sh --unattended` never touches it. A more specific logger entry of your own (`kea-dhcp4.packets`, say) with its own `severity` keeps overriding the root one for that component, so a log that still lacks the packet dump after turning it on is usually that.

### The Problems inbox (v5.68.0-beta.5)

**Network → Problems** (`/problems`, every signed-in user, scoped by subnet) is fed by one core scheduler job, `jen_client_problems_sweep`, every five minutes (its first run is 45 seconds after Jen starts), beside the investigation-logging sweep. For each SSH-configured Kea server it reads the last 1000 lines of the DHCPv4 log (the file that server's own `kea-dhcp4` logger writes - v5.69.0-beta.6 - else `[kea] dhcp4_log_path`) through the helper's existing `tail-log` op — no new helper op, no sudo line — and writes one row per kind and client to the `client_problems` table (migration 30) for the messages `DHCP4_PACKET_NAK_0001`–`0004` (and the DHCPNAK Kea sends, visible at INFO), `DHCP4_DECLINE_LEASE` and its two failure forms, `DHCP4_PACKET_DROP_0007`/`0008`, `DHCP4_SUBNET_SELECTION_FAILED` and `DHCP4_DDNS_REQUEST_SEND_FAILED`. The packet-drop and subnet-selection messages and the NAK reasons beyond the first are DEBUG-level, so they appear only while a server logs at DEBUG; the DNS-update failure is an ERROR and is there at any level. Two more kinds need no log: a declined lease (a `lease4` row in state 1 that has not expired) and a reservation held by a different client, both read in one query from the lease database and resolved the moment the state is gone.

A per-server watermark (a `client_problems_wm:<server id>` row in `settings`) is the newest log time already counted, so the same line read by two sweeps is one event; log rotation between sweeps loses nothing already counted, and a server that writes more than 1000 lines between two sweeps loses the oldest. A server that cannot be read — no helper, SSH down — records nothing and is named in the job's log line; the Health Center's server rows already say why. A row whose kind has not recurred for 24 hours is marked resolved and leaves the page; rows not seen for 30 days are deleted by the daily audit cleanup (whatever the audit retention setting, including keep-forever). A row's subnet is where the event itself says (v5.68.0-beta.9): the subnet its address is in, else the subnet Kea selected for that very transaction (a DEBUG line, so only while investigation logging is on). It is never where the client is now: a NAK that names no address belongs to no subnet Jen can prove, so it is shown only to users who may see every subnet, and a client that was refused in one subnet and has since moved to a different subnet does not appear in that subnet's users' inbox. The times on a row are the events' own. Kea writes its log in the host's local time, so Jen converts each time to UTC with an offset it measures from the lease database (it matches the newest allocation lines of the tail to the lease rows' expiry, to the nearest quarter hour) and remembers per server; a server that has shown it nothing yet is read as UTC, and hovering **Last seen** on the page names the offset used for each server. The first time Jen reads a server's log it records what it finds, with those real times, and never alerts: a backlog is not news.

The alert type `client_problems` ("Client had DHCP trouble") is opt-in per channel like every alert type. It fires when one client has the same kind of trouble at least `[alerts] client_problem_threshold` times (3) within an hour of the newest log line, at most once per client and kind per 24 hours, with the subnet id attached so a channel scoped to subnets filters it. The window is the last hour from now, not from the newest line. An alert about a client Jen could not place in a subnet has no subnet id, and a channel that has a subnet scope does not receive it (a channel with no scope hears everything). A row counts as alerted only when a channel actually took the alert: a delivery that failed is recorded as attempted and tried again after half an hour while the client's trouble is still inside the window, and the sweep's log line counts attempted, delivered and failed. The two database kinds never alert: they are states, not events.

**DHCPv6 (7.4.0-beta.4, Q283).** While IPv6 is on in Jen (`ipv6_enabled`), the sweep makes a second pass over each SSH-configured server: the last 1000 lines of kea-dhcp6's log (the file that server's own `kea-dhcp6` logger writes, else `[kea6] dhcp6_log_path`), through the same `tail-log` op. It adds no helper op and needs no helper build beyond the one `tail-log` already needs. The kinds are the DHCPv4 ones with **Request refused** in the place of NAK (the failed allocation `ALLOC_ENGINE_V6_ALLOC_FAIL*`, which kea-dhcp6 logs at its default level; the `..._FAIL` lines and a status code that is not Success at DEBUG), and several lines of one packet (one DUID and one transaction id) are one event. A row is keyed by the client's DUID, never by a MAC. The log pass has its own watermark (`client_problems_wm6:<server id>`), since kea-dhcp6's log is a different file with its own newest line, and it converts the log's local times with the offset measured for kea-dhcp6 from its own log and leases, else the one measured for kea-dhcp4 of the same server, else UTC (the paragraph on the clock below). A kea-dhcp6 that writes no log file (a packaged one logs to stdout) is not an error of the sweep: its log kinds do not appear, the two lease kinds still do, and the job's log line does not name it. A log file that is not there, or a logger that names no file, is the one cause with no line; a kea-dhcp6 log that could not be read for any reason besides that one is named there as `<server> (kea-dhcp6): <code>`. The IPv6 leases are read once a sweep through the same reader the IPv6 Leases page uses (Kea's database, or kea-dhcp6 itself on an install whose leases are in a file): a declined IPv6 lease, and a reservation by DUID whose address or delegated prefix a different DUID holds. A lease read that fails opens nothing and resolves nothing, and the job's log line names it (`IPv6 leases: <error>`). Migration 47 widened `client_problems.ip` to 45 characters and added `duid` (NULL on a DHCPv4 row, the DUID in lowercase hex on a DHCPv6 client's row, empty on a DHCPv6 row about an address alone) and its key twin `duid_key`; the unique key is now `uq_client_problem_duid` (server, generation, kind, MAC, DUID, address, subnet). Both DUID columns are ASCII, which keeps the key at 656 bytes and inside what a table in the older COMPACT or REDUNDANT row format allows a column. No row is touched by the migration. A reader's subnet filter judges each family on its own numbering: DHCPv4 rows on the account's IPv4 subnets, DHCPv6 rows on the IPv6 subnets it may see (`accessible_subnet6_map`), so an IPv6 subnet id is never compared with an IPv4 list. The alert for a DHCPv6 client carries the IPv4 subnet its IPv6 subnet is paired with, as every IPv6 alert does: a channel with a subnet scope hears it only through that pair, and an unpaired IPv6 subnet's alert goes to channels with no scope. The Health Center's **Problems inbox sweep** row is still about the kea-dhcp4 log; a kea-dhcp6 log that cannot be read is named in the job's log line (`<server> (kea-dhcp6): <code>`).

**The clock of kea-dhcp6's log, and lines from the future (Q284).** The kea-dhcp6 pass converts the log's local times with an offset measured from kea-dhcp6's own evidence, the way kea-dhcp4's is: the leases its log shows being given against the IPv6 leases' expiry (`client_problems_clock6:<server id>`). Until that has been measured it uses the offset measured for the same host from kea-dhcp4, and with neither it reads the times as UTC, which the hover on **Last seen** says and, once a DHCPv6 problem has been dated that way, the Health Center's **Problems inbox sweep** row says as a warning: on a Kea host west of UTC such a problem is dated hours old and its alert is not sent. A line dated later than Jen's own clock, plus the host's measured offset (zero while none is measured), by more than five minutes never becomes the ordinary watermark, for both daemons (until 7.4.1 a line up to fourteen hours further could, while the offset was not measured). From 7.4.0-beta.4 it is still an EVENT when it is no more than fifteen hours beyond that limit: a Kea host whose clock runs ahead, or whose time zone stepped before Jen measured the offset again, is a real host with real refusals, and until this release every one of them was left out (a host one hour ahead on a busy log: no problem recorded, no alert). Such a line is counted with its time set to now and does not move the watermark; Jen remembers which of these lines it has counted (`client_problems_ahead:<server id>`, `client_problems_ahead6:<server id>`) until the watermark passes them or they leave the part of the log that is read, so each is counted once, and one line dated ahead cannot hide the honest lines after it. A server whose first read holds nothing dated before the limit is still marked as read, so the next read alerts. Only a line beyond the fifteen hours (a date of 2999, a client's text) is left out and counted (`client_problems_future:<server id>`, `client_problems_future6:<server id>`), and the Problems page says once how many lines the last read left out and what to do; that note is shown only for a log the sweep still reads (kea-dhcp6's with IPv6 on, either daemon's on a server that has SSH). A line left out this way is not recorded: on a busy log it has left the part of the log that is read before its time comes, so it is lost. **A clock that steps back** (autumn, or the host's time zone set) is followed once Jen has measured the new offset from a lease: the watermark moves back by the difference and the lines already counted are remembered by identity, so none is counted twice (7.4.1). A host whose offset was never measured, and the first hour after an upgrade from an older release, have no record to move by. A measured offset outside UTC-12 to UTC+14 is no time zone and is refused. At DEBUG Kea prints text a client chose (a vendor class, the text of an option) as the client sent it, line feed included; Jen takes a line for Kea's only where its process id fits the daemon's own: one daemon is one process at a time, so the ids of its lines are runs that never come back, and a line whose id breaks that is read as part of the line before it. A client that knows the daemon's process id, or forged lines that outnumber the daemon's own in the part of the log that was read, are not caught, which is why Trace and Problems say that at DEBUG a line carries text the client chose.

**Build 19 (7.0.0-beta.1) - who may write the daemon's own file.** Jen changes a configuration over the daemon's API and `config-write` persists it by writing the `-c` file in place, as the account the daemon runs as. Three ops answer for that account: `config-write-check` (facts only: the file's owner, group and mode, the account the unit runs as, whether it may write the file, and any `<?include?>` directive the file carries), `allow-config-write` (the daemon's group and mode 0660, set by file descriptor on a regular file the helper opens without following links, under the file's lock; never the directory, never an `o` bit) and `deny-config-write` (0640, the group kept). A later `apply-config` or restore of a group-writable file keeps the bit it finds, and the backup `<conf>.jen_backup` is never group-writable. The timer's `--self-restore` now keeps verifying after a restore - until Jen forgets the session or its deadline plus 15 minutes it asks again whether the file or the running daemon carries the investigation marker, and puts the logger back again when it does (an API write that lands over a restore is the reason). Build 20 narrows that to the marker of the session the record is of: a marker carries its session's deadline, and a NEW session's marker (written a moment before its arm replaces the record) is not a stray to put back. The sudoers line is unchanged (one line, the helper); the ops are named on the helper table of Settings → Kea → SSH, and the card offers *Allow the daemon to write its file* and *Take the write right back* behind a recent confirmation of your password.

### Legacy grant (pre-5.11.0 — `python3` is root)

The build-19 ops (`config-write-check`, `allow-config-write`, `deny-config-write`) and build 22's `config-loaded` (build 23 makes it ask kea-dhcp6's own control socket for a kea-dhcp6 file) have no legacy engine: a host without the helper, or with one older than build 19 (22 for `config-loaded`, 23 for kea-dhcp6), cannot be granted or checked or proved by the daemon's clock, and the card says to press Update helper. Build 24's investigation ops for kea-dhcp6 have no legacy engine either (the legacy `sudo python3` path never had one for kea-dhcp4): a host needs the helper at build 24. **Build 20 (7.0.0-beta.2) changes two things, and neither is a new op:** the timer's re-verify after a restore (build 19) acts only on the marker of the session its record is of - a NEW session's marker, written a moment before it arms the host, is not a stray to put back - and the three build-19 ops refuse (`not-allowed`) a `service` that disagrees with the name of Kea's own file (`config-write-check dhcp6 /etc/kea/kea-dhcp4.conf`); a custom file name names no service and is not refused. Press Update helper to move a host from 19 to 20; a build-19 host keeps working for everything but that one race. **Build 21 (7.0.0-beta.3)** changes no op and no sudoers line: the helper's basename wall (a `.conf` name) and its state-file wall are FULL matches, so a path that ends in a newline - one trailing byte, which a `$`-anchored pattern let through - is refused. Nothing depends on it to work; press Update helper to move a host from 20 to 21. **Build 22 (7.0.0-beta.5)** adds ONE op, `config-loaded`, and no sudoers line (the helper is still behind its one bare line): it answers what `read-config` answers - the file's content and sha256 - plus the file's size and modification time, the host's own clock (`now`, read before the daemon is asked) and the daemon's own `status-get` (`pid`, `uptime`, `reload`: the seconds since it last committed a configuration) read on its control socket. It is the one clock Live API proves a file with ("the file was written before the daemon last loaded a configuration"); it changes nothing and reads only a `*.conf` file in a Kea directory by the same walls `read-config` has. A host below build 22 keeps working: a Live API server there accepts a write only over a file Jen itself rendered or the one the change was planned over, and the card says "press Update helper" for the daemon's own load time. Press Update helper to move a host from 21 to 22.

A Kea host that does not have the helper yet falls back to the old path, which works only where the grant below exists:
Jen pipes a generated Python script over SSH into `sudo python3`. That
needs the grant below — and **`NOPASSWD: /usr/bin/python3` is root**,
full stop; the other lines only document what Jen runs, they don't
narrow anything. Jen shows an admin banner for every host still on this
path. (v5.68.0-beta.6: a host on this path was never affected by the
ISC-package ownership problem described under Helper build 10 above — the
generated script has no ownership check on the Kea binary — while the same
host moved onto helper build 7–9 was; press Update helper to reach build 10. Build 11 (v5.68.0-beta.13) changes only how the helper validates a
config on a host that has it — the validation copy is `0600`, owned by the account that runs the check, and runs with the unit's `Group=` and
`SupplementaryGroups=` — and the generated script of this path is unchanged. Build 12 (v5.68.0-beta.14) only changes which account the
helper validates as when the unit names one; the generated script of this path still runs no `-t` check of its own and is unchanged again. Build 14 (v5.68.0-beta.16) changes only how the helper decides ownership and commits TLS files on a host that has it. Build 13 (v5.68.0-beta.15) changes only how the helper writes and locks files on a host that has it, and
adds `remove-config`: the legacy path has no such op, so a failed Author Kea Config there leaves the file it created and says to delete it by hand. Build 15 (v5.68.0-beta.29) adds the three investigation-logging ops, which the legacy path has no engine for: investigation logging is refused on a host without the helper at build 18 or later (build 16, v5.68.0-beta.30, adds a fourth, `investigation-timer`; build 17, v5.68.0-beta.31, changes what the restore is verified against and no op).)

**Installing a Kea package under this grant (7.4.4).** On a host without the helper, Install sends the shipped helper's own text through `sudo python3` and runs its `install-package` once, so the checks and the answer are the ones described under "Build 28" above: the package of the family the host runs, at the version it runs, a dry run first, and nothing installed when apt would remove or change an installed package. Up to 7.4.3 this path ran `sudo apt-get update -qq` and `sudo DEBIAN_FRONTEND=noninteractive apt-get install -y kea-dhcp6-server` with no such check, and on Ubuntu 26.04 beside ISC's packages that removed ISC's Kea. Jen 7.4.4 no longer runs those two commands and the grant below no longer has them. Where `sudo python3` is refused the line of the host reads "the Kea host helper is not installed on this host and its legacy root grant did not run (…); nothing was installed": install the helper (by hand where the grant is not there: "Installing the helper" above), or install the package by hand with the commands under "Build 28".

**Investigation logging under this grant.** There is no restore timer on a host without the helper, and turning logging on is refused there. A session still open on a host that has lost its helper is put back like this: Jen restores the file over this path and asks Kea to reload over its API. When the reload does not take, Jen asks `systemctl status` of the daemon's unit and, only for a unit that runs, sends `sudo systemctl try-restart`, which does nothing to a unit that is stopped. The line below grants `status` and `try-restart` for kea-dhcp6 (`systemctl *`). It grants neither for kea-dhcp4 (`systemctl restart` alone): sudo refuses the question, kea-dhcp4 is not restarted, and the session stays open as not proved, with what to run on the host in the message. Do not widen the kea-dhcp4 line for this; install the helper.

The grant is needed for **one run** to install the helper, and — below
helper v6 — for **one more run** to reach v6 (Update helper copies the
file through it). The life cycle is: add the grant → Install or Update
helper → remove the grant (the **Remove legacy grant** button in
Settings → Kea → SSH, or `sudo rm -f /etc/sudoers.d/jen-kea`). Leaving
it in place between those runs is the residual risk. **From v6 on,
updates are verified by signature (see "Kea host helper" above) and
never need this grant again** — a host that shows "signed updates" next
to its helper version has already made the last hop that needed it.
Three things never use this path at all, whatever the host has: D2
(kea-dhcp-ddns) operations (v5.23.0), the https "Set up direct socket"
material push (v5.29.0's `install-tls`), Trace (v5.49.0's client trace
reads up to 1000 log lines through the helper), and — from v6 — every
helper update itself; D2/https/Trace need the helper at v3, v4 and any
version respectively.

One line — a multi-line heredoc pastes badly into some terminals and web
consoles:

```bash
printf '%s\n' '# Jen (DHCP console) — LEGACY fallback. SSH user "youruser". python3 = root; see docs/ARCHITECTURE.md §3.3' 'youruser ALL=(root) NOPASSWD: /usr/bin/python3' 'youruser ALL=(root) NOPASSWD: /usr/bin/systemctl restart kea-dhcp4-server, /usr/bin/systemctl restart isc-kea-dhcp4-server' 'youruser ALL=(root) NOPASSWD: /usr/bin/systemctl * kea-dhcp6-server, /usr/bin/systemctl * isc-kea-dhcp6-server' 'youruser ALL=(root) NOPASSWD: /usr/bin/tail -200 /var/log/kea/*' | sudo tee /etc/sudoers.d/jen-kea >/dev/null && sudo chmod 440 /etc/sudoers.d/jen-kea && sudo visudo -c -f /etc/sudoers.d/jen-kea
```

Until 7.4.3 this line also granted two `apt-get` commands. Jen no
longer runs them, and one of them removes ISC's Kea on Ubuntu 26.04: if
your `/etc/sudoers.d/jen-kea` has a line with `apt-get`, delete it, or
paste the line above again (it replaces the file).

**"No legacy python3 grant" even though the line above is definitely
there (v5.65.13).** A one-shot `sudo -n /usr/bin/python3 …` probe can't
tell "the line is missing" apart from sudo refusing a CORRECT line for
an unrelated reason — the fix is to surface what sudo actually said,
not just yes/no:

- **A later rule wins.** `/etc/sudoers.d` is read in lexical filename
  order, and for any given command the LAST matching rule decides — a
  file sorting after `jen-kea` (a per-user file named after the login,
  cloud-init's `90-cloud-init-users`, anything from `k`–`z`) that grants
  the SSH user `ALL` WITH a password makes `sudo -n /usr/bin/python3`
  need one too, even though `jen-kea`'s own line is untouched. Sudo
  says *"a password is required"*.
- **`Defaults requiretty` / `use_pty`** on a hardened box — Jen's SSH
  session runs without a terminal, and sudo without a PTY under that
  setting says *"sorry, you must have a tty to run sudo"*. Since the
  helper (once installed) is granted `NOPASSWD` too and answers fine
  over the very same connection, a host where the helper works but this
  probe doesn't is a symptom of a rule affecting `python3` specifically,
  not requiretty.
- **The grant was pasted on the wrong box.** If Jen and the Kea daemon
  aren't the same host, the SSH card's own **user@host** — the exact
  target Jen probes — tells you which one to paste on.

Settings → Kea → SSH's **Test legacy grant** button (next to Check)
probes the grant without attempting an install and shows sudo's own
first line of output, plus (when it fails) the `python3` rule(s) from a
full `sudo -n -l` and any later rule that grants `ALL` without
`NOPASSWD` — the pair that tells "a later rule overrides it" apart from
"the line is genuinely missing". Diagnose by hand the same way, reading
the rules in the order they print (last match wins):

```bash
sudo -n -l
```

Never `sudo -n -l /usr/bin/python3` (or any other `-l <command>` form)
to answer this question — sudo's `listpw` default is `any`, so it asks
for no password, and prints the command as runnable, as long as ANY of
the user's rules carries `NOPASSWD` (the helper's own rule always
does), whether or not THIS command specifically would actually need
one.

---

## Upgrading Jen

```bash
tar xzf jen-vX.X.X.tar.gz
cd jen
sudo ./install.sh
```

Select **Keep existing config** when prompted. The installer builds the new release under `/opt/jen/releases/<X.Y.Z>/`, points `/opt/jen/current` at it with one atomic symlink flip, restarts the service, and flips back to the previous release if it fails to start.

After moving the Jen server from Ubuntu 24.04 to 26.04, run `sudo ./install.sh --upgrade` from the extracted tarball of the release you have installed. Jen does not start until you do: its Python environment was built for 24.04's Python, and the log says `No module named 'flask'`.

Coming from a stable install more than one release old? **[docs/upgrading.md](upgrading.md)** covers every operator-visible change since v5.56.3, one section per change, so you know what to expect before you upgrade rather than after. Restoring a recovery bundle onto a fresh box, rotating the helper signing key, or recovering from a bad helper build are step-by-step procedures in **[docs/runbooks.md](runbooks.md)**.

Your config file and SSL certificates and SSH keys (in `/etc/jen`), and your uploads, database backups and installed plugins (in `/var/lib/jen`), are never modified during an upgrade. Each release's application tree and its own virtualenv are root-owned and read-only to the service account.

### Release channels (v5.32.0)

Jen publishes two kinds of release. A **stable** release is a plain version (`5.33.0`). A **beta** is the same code published first as a pre-release (`5.33.0-beta.1`, then `-beta.2` if something needed fixing), so it can be run for real before it becomes stable. From 5.32.0 on, every feature release goes out as a beta first; the stable release is the last beta with only the version number changed.

Each install follows one channel, chosen under **Settings → System → Updates** (superadmin, with a password confirmation) and stored as `[updates] channel` in `jen.config`:

| Channel | What "Check for Updates" and the in-app updater offer |
|---|---|
| `stable` (default) | The newest stable release. Betas are never offered. |
| `beta` | The newest release of either kind — a box on `5.33.0-beta.1` is offered `-beta.2`, then `5.33.0` when it's promoted. |

Things to know before choosing beta:

- A beta may carry bugs a stable release never sees. That's what it's for. Report them with the exact version from the About page.
- It's the same signed tarball, the same checksum and signature verification, the same staged install and automatic rollback. Beta means less soak time, not less safety.
- **Switching back to stable never downgrades.** The box keeps the beta it's running until the next stable release is newer than it; then it's offered that. Nothing is removed.
- Every beta has its own changelog entry, and a plugin that requires Jen `5.33.0` loads on `5.33.0-beta.1` — the beta *is* that version, early.

The in-app updater on a box that predates 5.32.0 only ever asks GitHub for the latest stable release, which is why 5.32.0 itself shipped straight to stable.

**v5.27.0 changes how a new plugin install lands.** Installing or reinstalling a plugin from Settings → Plugins no longer writes its files directly — Jen asks a dedicated root-privileged service to fetch, verify, and place them, and the result lands read-only under `/opt/jen/plugins-installed/`, the same way a Jen release itself is root-owned. A plugin installed before v5.27.0 still works from its old, Jen-writable location (`/var/lib/jen/plugins/`); the Plugins page marks it "writable — reinstall to harden" with a one-click Reinstall button that moves it to the new location. Nothing about enabling, disabling, or a plugin's own database tables changes.

**v5.28.2 makes plugin migrations portable across MySQL and MariaDB.** A plugin's `db_migrations` are plain SQL, and until now the only way to write a re-runnable `ALTER TABLE` was MariaDB's `IF [NOT] EXISTS` — which MySQL 8 doesn't have, so a plugin using it (IPAM did, for every schema change since its v1.3.0) simply failed to migrate on MySQL and never enabled. Jen now records a migration whose only error is "duplicate column", "duplicate key name" or "can't DROP — doesn't exist" as already applied and moves on; a genuinely wrong statement still fails. Plugin authors: write plain `ALTER`s and use the explicit `{"version": N, "description": "…", "sql": "…"}` migration form. IPAM v1.4.4 requires this release for exactly that reason — on an older Jen the Plugins page refuses it with the usual "requires Jen …" message until you upgrade.

**v5.28.1 gates activation on a plugin's own database migrations.** If a plugin declares `db_migrations` in its manifest and one fails to apply, the plugin is no longer enabled anyway — the Plugins page shows a red "migration failed — not enabled" chip with the underlying error, and Jen keeps running with the plugin's previous state (if any) untouched. Fix whatever the error names (usually a schema conflict from a manual DB change, or a genuinely broken migration in a newer plugin release) and reinstall or restart Jen to retry. The one exception: a version that has already migrated cleanly once before is still loaded even if a later attempt logs an error — that's an old, deliberate carve-out (v4.4.19) for a manifest-format quirk on an otherwise-working install, not a reason to make its existing functionality disappear.

**v5.28.0 makes the page wait for the root side to actually finish.** A root-owned install/remove used to record success (and, for an install, offer Enable) the moment the request was queued — a request that then failed root-side still looked done everywhere except a result file nobody read. The page now only shows an install as recorded, and only offers Enable, once the root service's own result file confirms it; a failure flashes the real reason (e.g. a version requirement the running Jen doesn't meet) instead of silently doing nothing.

**v5.14.0 introduces the versioned layout.** The first upgrade to 5.14.0 must be run with `sudo ./install.sh` — the in-app update button cannot make the jump (the box has no `current` symlink yet, so the new unit can't start, and the in-app attempt rolls back cleanly to your current version). Every in-app update from 5.14.0 onward is the atomic-symlink path. The 5.14.0 install also removes the now-unused flat `/opt/jen/{jen,run.py,templates,static,plugins,venv}` once the versioned layout is live.

### Rolling back by hand

The previous release directory is left on disk. To go back to it:

```bash
ls /opt/jen/releases
sudo ln -sfn releases/<X.Y.Z> /opt/jen/current
sudo systemctl restart jen
```

---

## Kea data: exports, backups and migration (v5.67.0-beta.11)

**Settings → Databases → Export** lets you tick the Kea tables to export (v7.1.0-beta.1): an All box and one box per table, the same shape as the Jen card. The four reservation tables are ticked when the page opens; `lease4` is not. Tick it to put a lease snapshot in the same file as the reservations. Export `hosts` together with the option and IPv6 tables: on import a row of those is attached only to a reservation that came in the same file. A file with any set of tables imports the same way, in the order described below.

Backups, the migration page and a request that posts `group=` use three fixed Kea groups, and they are not the same thing:

| Group | Tables | What it is for |
|---|---|---|
| **Kea reservations (IPv4 and IPv6)** | `hosts`, `dhcp4_options`, `dhcp6_options`, `ipv6_reservations` | Every permanent host reservation with its per-host options. This is what the **scheduled backup**, **Back Up Now**, and the Recovery step of the setup wizard save, and the default for a Kea migration. |
| **Kea reservations — IPv4 only** | `hosts`, `dhcp4_options` | The IPv4 half, kept for exports made before the group above existed. |
| **Active leases** | `lease4` | A point-in-time snapshot, on request only. Leases are transient — they expire and renew on their own — so they are never part of a backup. |

**Which export an install writes depends on where it reads reservations from (7.3.0-beta.5).** Where reservations are read from Kea's MySQL tables, everything in this section is as written. Where they are asked of Kea and Kea's configuration names a hosts database, the Kea export (button, backup and scheduled backup) is the **`kea-api` export**: every reservation of that hosts database as Kea's own objects, with Kea's version and the server asked, and a note of what it leaves out (reservations in Kea's configuration file, IPv6 reservations, leases). Config history and the configuration backup hold the configuration file's. An export that could not ask Kea in full fails and leaves no file. Where Kea names no hosts database the button is replaced by "Kea keeps its reservations in its configuration file here; Jen's Config history holds them." and the scheduled backup skips the Kea part, with one line in its result and its log and no error.

Restoring a `kea-api` file sends `reservation-add` for each host (it needs the host commands hook and a Kea with a hosts database). It is not saved whole or not at all: a failure part way leaves the hosts already added. A host Kea already has is skipped, or with Overwrite deleted and added again (and put back if Kea refuses the add). The restore acts on the hosts database only: a client that is also reserved in Kea's configuration file is read, deleted, added and put back as the database's row, and the file's copy is never touched. The result says how many were added, skipped, failed and not known and names the first ten failures. "Not known" is a reservation for which Kea stopped answering: Jen cannot tell whether it was written, the line says so, and restoring the same file again skips what is already there. The audit entry of a restore carries those counts. There is no dry run. A file of the other kind is refused before anything is touched: a table export on an install with no account on Kea's database ("restore it with Kea's own tools, or give Jen the database under Settings"), and a `kea-api` file on an install that reads Kea's tables. A recovery bundle holds no Kea reservations of a hosts database, on any install: its Kea part is the reference copy of Kea's configuration, which holds the reservations kept in the file and none kept in a database. After a recovery, restore the Kea reservations from a backup or an export (Settings, Databases).

A backup is *reservations*, not "Kea's database": it carries no leases and none of Kea's configuration (that lives in `kea-dhcp4.conf`, which Jen keeps a revision history of under Servers → Config history). A table that does not exist on your Kea is left out of the file rather than written empty.

The Kea export is streamed to disk one row at a time, like the Jen export, so a large `lease4` never has to fit in memory.

**Export format 3.** A binary column — a reservation's identifier, a lease's hardware address, an option's value — is written as `{"$bin": "<hex>"}`, a tagged object that cannot be confused with text that merely looks like hex, and the file's `_meta.binary_columns` lists which columns were binary. On import Jen decodes by the **target's own column types**: a tagged value always becomes bytes; a bare string bound for a binary column in an older file (formats 1 and 2 wrote hex text) is decoded as hex; a value that is not valid hex **refuses that table**, naming the column and row, and imports nothing into it — the other tables in the file are still imported. A database-to-database **migration** copies the bytes as bytes and never goes through the file format at all. Restores run in foreign-key order: `hosts` before the option and IPv6 rows that point at it, whatever order the file lists them.

**Importing Kea data (v5.67.0-beta.13): host by host, never by id.** A `host_id` in a file is never an identity — it is only a number the exporting database happened to assign. Each reservation in the file is matched to one already in the target by what Kea's own unique keys mean by "the same reservation": its identifier, identifier type, and DHCPv4 and DHCPv6 subnet. A reservation that is not there is inserted **without** its `host_id` (the target assigns one), and the options and IPv6 reservations that came with it are attached to *that* host; their own ids (`option_id`, `reservation_id`) are never carried either. The duplicate setting then means exactly this:

- **Skip** (the safe default): a reservation that already exists is left as it is, and the file's options and IPv6 reservations for it are skipped with it. Only a duplicate key is ever "skipped" — a foreign-key failure, a wrong type or a value too long **aborts the import and rolls the whole thing back**, naming the table and row; nothing is committed half-restored under a green line.
- **Overwrite**: the matched reservation is **updated in place** (its `host_id` stays the same — nothing is deleted and re-inserted), and for each child table the file *contains* (`dhcp4_options`, `dhcp6_options`, `ipv6_reservations`) that reservation's rows are replaced by the file's. A child table the file does not contain is never touched: importing an IPv4-only file over a dual-stack reservation keeps its IPv6 reservations and DHCPv6 options.
- Options in a file that belong to no reservation in it — older backups also carried global, subnet and class options — are not written anywhere; the result line counts them. (A reservation backup carries **host-scoped options only** since 5.67.0-beta.13: Kea's `dhcp_option_scope` numbers a host's options 3, and the export asks for exactly those.) A backup made before Kea 3.2 lacks columns a newer schema requires (`client_classes` on both options tables); the import fills them with their empty value rather than failing.

**Migrating a Kea database (v5.67.0-beta.13): into an initialized Kea database, data only.** Jen never creates or changes Kea's tables. The target must already be a Kea database that `kea-admin db-init mysql` has initialized — it has Kea's `schema_version` row, with the **same major version** as the source's, and every table of the group being migrated. Anything else is refused before a row is written, naming what is wrong. The rows are copied in one transaction with plain inserts (a primary-key or unique-key collision is an error, not a silently skipped row), counted from what the database reports, and verified per table. If anything fails the transaction is rolled back and nothing that was on the target is touched. Before this release a failed migration dropped whatever tables it believed it had created — including a freshly initialized target's own. **The migration copies the group's rows exactly as the backup does (v5.67.0-beta.17):** the hosts, their IPv6 reservations and a reservation's own, host-scoped options — never the options of Kea's config backend (global, subnet, shared-network, pool and class options), which are not part of a reservation move and would be written into the target by their source ids or fail on its empty subnet tables. The result says how many host-scoped option rows were copied and, when the source had any, how many config-backend option rows it left behind. **A commit the target did not confirm (7.2.1).** The last step of a migration is one commit on the target. When that commit raises, Jen cannot tell whether the target applied it: the reply may have been lost after the rows were stored. It then sends nothing more, removes nothing, and says so: *the database did not confirm the commit, so the outcome is not known: the rows may all be there or none of them. Look at the data before migrating again.* Before 7.2.1 this case was reported as rolled back. Every migration that does not complete is recorded in the audit log as `DB_MIGRATE_FAILED` with its target and one of `refused`, `the commit was not confirmed; the outcome is not known` or `failed`; a refusal and an unconfirmed commit show their own sentence on the page, and any other failure shows `failed: see the Jen log`.

**A CA bundle for the target (v5.67.0-beta.15).** The migration page has an optional **CA bundle** field, used by the connection test and by both migrations: a path to a file on the Jen host, and the connection to the target is then TLS verified against it. Without it the connection is plain, which fails against a target that requires TLS and sends the password in clear to one that merely allows it. A path that is not a file on the Jen host is refused before anything connects.

**Migrating Jen's own database** creates tables, so every table being migrated must be **absent** from the target (use an empty database). A table that already exists refuses the migration, and nothing is replaced or merged; nothing ticked on the page is refused rather than meaning "everything". A failure drops only the tables that migration created. The tables are said to be removed only when the drop ran: when it could not (the connection to the target was gone), the message names the tables that are still there and asks you to drop them before migrating again (7.2.1). When the final commit is not confirmed, Jen drops the tables it created over a new connection, which leaves the target as it was; if that fails too, the outcome is reported as not known.

> **If you restored or migrated Kea reservations through Jen before 5.67.0-beta.11** every identifier on those rows was stored as the text of its own hex (a MAC stored as the twelve characters `341343e60e2a`), and those clients never matched their reservation again. The Health Center's **Kea reservations have plausible identifiers** check finds them, and **Settings → Databases → Import → Check reservation identifiers** shows exactly which rows, with before and after, and repairs the ones you tick. See [Troubleshooting](troubleshooting.md#reservations-restored-by-an-older-jen-never-match-their-client).

## The installer: Jen's own database and its log (v5.67.0-beta.18)

**Jen's database is the one thing the installer cannot defer.** Jen runs its schema migrations against `[jen_db]` before it serves a single page, so with no reachable database the service dies on start and systemd restarts it every five seconds — there is no login page and no `/setup` to finish in. The installer therefore offers no "continue without it" for Jen's database: interactively the menu is `r` retry, `e` edit and try again, `i` install MariaDB on this machine and create the database (only when the host is `localhost`, `127.0.0.1` or `::1`), and `q` quit; unattended (`--unattended` or an answers file) an unreachable Jen database is **fatal**, with the SQL to create it and the reason. (Kea's API and database are different: Jen runs without them and `/setup` connects them, so their prompts keep a `c` continue.) If the service still fails to start, the installer prints the journal and names `[jen_db]` in `jen.config` as the likeliest cause.

**The install log.** `/var/log/jen-install.log` (root:root, mode 0600, appended per run under a dated header) receives the stdout and stderr of every `apt-get`, `pip`, `python -m venv`, `systemctl` and `mysql` call the installer makes — `apt` runs with `DEBIAN_FRONTEND=noninteractive` and `NEEDRESTART_MODE=l`, so it neither prompts nor prints its epilogue — and a failing step prints the last 20 lines and the path. Commands whose arguments or input carry the database password record only what the step is, never the argument or the statement. If the file cannot be opened the installer says so and carries on without a log.

**MariaDB here, on request.** With `JEN_DB_INSTALL_LOCAL=yes` (answers file or environment) — or `y` at the interactive prompt, or `i` in the menu — a local, unreachable Jen database makes the installer `apt-get install -y mariadb-server`, `systemctl enable --now mariadb`, wait up to 30 seconds for a root connection over the unix socket, create the database and user, and test them. It is never done for a remote host, never without that opt-in, and `uninstall.sh` leaves MariaDB and Jen's database in it alone at every level. **It is also never done where it would remove a database server (7.4.3):** MariaDB's server cannot sit beside MySQL's, so the installer first asks apt what the install would remove (`apt-get -s install mariadb-server`) and goes ahead only when that is nothing but MySQL's client packages. Otherwise, or when apt cannot answer, it installs and removes nothing, prints the package names and the two ways on (give it a login to the server that is there, or remove that server yourself first if nothing needs it), and in an unattended run exits non-zero. **"Installed" is dpkg's own status (7.4.4):** a `mariadb-server` that was removed and not purged (`rc`) is not installed, so the installer asks apt and installs it again instead of waiting for a service that is not there; a `mariadbd` command counts only when no package owns the file (a server that did not come from a package). **And it stops where it cannot go on (7.4.4):** a server on this machine whose root account refuses the socket login (MariaDB's error 1045) is said at once, with no question and no wait, and a database the installer created is not created a second time when the login still fails (a user of that name was there with another password; an unattended run of 7.4.3 created it again without end). See [Installation](installation.md) and, if an earlier installer removed your MySQL server, [Troubleshooting](troubleshooting.md#an-installer-of-742-or-earlier-removed-your-mysql-server).

## Jen data: importing, restoring and what a plugin leaves behind (v5.67.0-beta.14)

**Settings → Databases → Import** accepts a Jen export (gzip-compressed, or plain JSON) and asks, for a Jen export, how to apply it. The two modes make different promises, and the page says which:

- **Replace** (the default) clears each ticked table and inserts **exactly the rows in the file**. A row the database refuses — a missing value in a required column, a duplicate key, a value too long — fails the import; the count shown for a table is what the database reports it inserted, and it must equal the file's. Before the first change Jen saves a snapshot of the whole Jen database (an ordinary export, in a private `pre-import-<time>` folder under the backups directory); if **anything** fails — a core table, a plugin's migration, a plugin's rows — the snapshot is put back: every table, the plugin migration records, and any plugin table the failed import created. A failed replace leaves the database as it was, and the page says so. Two honest limits: Jen keeps running while it imports, so anything written to the replaced tables between the snapshot and a failure is lost along with the import; and if the snapshot itself cannot be taken (disk full, directory not writable) nothing is imported. If putting it back also fails, the folder is **kept**, named in the message, and its `jen_db.json.gz` is an ordinary export — import it with Replace once the cause is fixed. A put-back in which a plugin's migrations could not be replayed, or a plugin's rows could not be loaded, counts as one that failed (7.2.1): before it, the page said the database was put back exactly as it was. The restore tool's rollback (`install.sh --restore` after a failed apply, and `install.sh --rollback`) follows the same rule: it prints the plugin lines that failed and `ROLLBACK FAILED`, keeps the snapshot and exits 2.
- **Merge** inserts only rows whose key is not already in the table and keeps what is there. It takes **no snapshot**: the core tables are committed together, then each plugin's tables one plugin at a time, and a failure stops at the table named — what was already committed stays. The result line for each table is what really happened (`N added`, or `N added, M skipped` when rows were left out), never the number of rows in the file. The audit log records a merge as `DB_IMPORT` only when no part of it failed (7.2.1): when a plugin's migration could not be replayed or its rows were rolled back, the row is `DB_IMPORT_FAILED` with the number of parts that failed, and the rest was imported.

**A scoped replace of a parent table needs its dependents.** A restore runs with the database's foreign keys switched off, so deleting a table's rows never cascades. Replacing only `users` would leave multi-factor methods, backup codes, trusted devices, passkeys, saved searches, dashboard layouts and API keys pointing at accounts that no longer exist. If the file carries those tables and you did not tick them, the import is refused before anything changes, naming them; tick them too, or restore the whole file.

**The file is checked first.** An upload that is not a Jen export — the top level is not an object, a table is not a list of rows, a row is not an object, a number is text, `format` is newer than this Jen understands — is refused with `not a Jen export: <reason>`, never an error page. gzip is recognized by its first two bytes, so a damaged gzip says so; a plain-JSON file goes through the same size cap and memory check as a compressed one.

**Restoring onto a new machine** (`sudo ./install.sh --restore`, see below) is strict about the core tables as well as the plugins: a table that is missing, a file whose rows have no column this schema knows, a count the database does not confirm, or a skipped row stops the restore and rolls everything back. `--lenient-plugins` relaxes only the plugin half.

**What happens to a plugin's data when you uninstall it.** Uninstalling removes the plugin's files and nothing else: its tables and rows stay in the database, **and in every backup** — the scheduled and manual backups, the recovery bundle, the pre-restore and pre-import snapshots and a Jen database migration. Jen records which tables each plugin owns (`plugin_tables`, written whenever the plugin's migrations run) so the answer no longer depends on the plugin's code being on disk. Reinstalling reconnects them: the plugin finds its tables where it left them. Restoring a backup onto a **new** machine without the plugin installed cannot recreate its tables (a table is only ever created by the plugin's own code, never from a file), so that plugin's data is named in the restore output and stays inside the backup; install the plugin and restore again to bring it back. A plugin uninstalled **before** 5.67.0-beta.14 was not recorded: its data is still in the database but not in a backup until you reinstall and uninstall it once more.

**Backup schedule (v5.67.0-beta.15).** An enabled schedule must back up at least one thing: tick the Jen database, the Kea reservations, or both, or leave the schedule disabled. A schedule with neither ticked used to be accepted, to record a "run" every night with nothing in it, and to count as protection on the Getting started checklist; the page now refuses it and the checklist counts a schedule only when it is enabled and has a target. A schedule saved that way by an older Jen shows "Nothing was backed up — no target is selected" as its last status until you tick something.

## Recovery Bundle (v5.44.0)

### Recover Jen on a new machine

**Export**, on the box you're moving away from: **Settings → Databases → Recovery**, superadmin, step-up (recent password confirmation) required. Choose a passphrase (12 characters minimum, entered twice) and download `jen-recovery-<hostname>-<timestamp>.tar.enc`. This is **not the same as a regular backup** — it is NOT redacted. It contains, in the clear once decrypted:

- `jen.config` — every credential Jen holds: the Jen and Kea database passwords, Kea Control Agent credentials, and (if configured) the OIDC client secret.
- The MFA encryption key (`/etc/jen/mfa_key`) — without it, every stored TOTP secret and passkey is permanently unusable, and encrypted `kea_config_revisions`/`alert_channels` rows can't be decrypted either.
- `/etc/jen/ssl/` and `/etc/jen/ssh/` wholesale — Jen's own HTTPS certificate and key, the private Kea CA (v5.29.0) if you use direct HTTPS control sockets, and the SSH keypair Jen uses to reach your Kea hosts.
- A fresh export of every Jen database table (users, reservations notes, alert config, MFA, API keys, audit log — everything `Settings → Databases → Export` can select, plus a few tables that export never exposed individually) **and every table any currently installed plugin owns** (v5.66.0-beta.5 — a DNS Sync target's synced records, IPAM's static entries, Watchdog's targets and check history, and so on for every bundled plugin; before this release only the plugin's own enabled/disabled row came back, never its data). Check **"Without audit history"** on the form to leave `audit_log` out (the biggest table on a long-running install); export it separately from `Settings → Databases → Export` afterward if you need it.
- Uploaded content (custom icons, the nav logo) — not the plugin code trees themselves (those come back from the plugin registry on restore) and not the scheduled-backup archives (redundant with the fresh export just taken).
- The latest Kea config Jen has a record of pushing or noticing, per server and service — a reference copy, never pushed anywhere automatically. It holds the reservations kept in Kea's configuration file. **A recovery bundle holds no Kea reservations of a hosts database, and no leases:** restore those from a backup or an export of the Kea reservations (Settings, Databases), made separately.

Since 5.65.0 the bundle is written and read as a stream (format `JENREC2`), so building or restoring one no longer needs memory in proportion to its size, and the size limit is 2 GB rather than 200 MB. A bundle made by an earlier Jen (`JENREC1`) still restores exactly as before. A bundle that was cut short or edited is refused with the same message as a wrong passphrase, and nothing on the box is touched.

The database export inside the bundle is itself written straight to disk one row at a time now too (v5.66.0-beta.4) — building the bundle never needs much memory, however large `audit_log` has grown. **Restoring still does** (see the step-by-step below), which is exactly why the manifest records the export's size and `jen.tools.restore` checks it against the machine's free memory before touching anything.

The bundle is only as secret as the passphrase. Anyone with both the file and the passphrase can read all of the above. Store the file somewhere only you control, and never send the passphrase alongside it (a different channel, or memorize it).

**Restore**, on the new machine, after a normal `sudo ./install.sh` has already set up Jen (venv, systemd unit, sudoers) with its own fresh secrets:

```bash
sudo ./install.sh --restore /path/to/jen-recovery-*.tar.enc
```

You'll be prompted for the passphrase (never pass it as a command-line argument — anything on argv is visible to every other process on the box via `ps`). The installer refuses to proceed if the bundle's Jen major version doesn't match the installed one, if the Kea server the bundle's own `jen.config` points at is reachable right now and running a different Kea *major* version than the manifest recorded at export time (unreachable skips this check with a loud warning, since you may be restoring before Kea itself is back up), or if this machine does not currently report enough free memory or disk space to restore the bundle — measured, not guessed (`docs/runbooks.md`'s "Before you start: size" step), and checked BEFORE anything is stopped or touched; the check weighs whichever is bigger, the incoming bundle's own database export or the one already on this machine (v5.66.0-beta.6 — the pre-restore snapshot and a rollback both have to hold the existing database's export too), and the refusal names both the figure needed and what's actually available. Once those pass, the restore runs as a sequence, all through `python3 -m jen.tools.restore` (the module `install.sh --restore` calls):

1. **Stop** — if `jen` is a running systemd service it is stopped, so nothing is writing to the config, content or database while they are replaced.
2. **Snapshot** — everything about to be overwritten is saved to `<content dir>/backups/pre-restore-<UTC timestamp>/` (mode 0700): a tar of `/etc/jen`, a tar of the content directory (without `backups/` and `tmp/`), and a fresh export of the Jen database. If the snapshot cannot be taken, nothing is changed.
3. **Apply** — `/etc/jen/*`, the content directory and the database are replaced from the bundle. Files the bundle carries overwrite; files already on disk that it does not carry are **left in place, never deleted**, and named in the output ("left in place (not in the bundle) under …"). A plugin the bundle recorded whose code is not on this machine produces a warning — its data is **not** restored by this run (a table is only ever created by the plugin's own code), but it is still inside the bundle: keep the bundle, reinstall the plugin from Settings → Plugins, then run the restore again.
4. **Start and health-check** — Jen is started again (only if it was running before, or you passed `--start`) and `/api/v1/health` is polled for up to 60 seconds on the restored `[server] http_port`.
5. **Roll back on failure** — if anything raises during the apply, or Jen does not come up healthy, the snapshot is put back (config, content, database), Jen is started again, and the command exits non-zero naming the snapshot directory.

**A plugin that lost its data fails the restore (v5.67.0-beta.11).** For a plugin whose code is on this machine, a failed migration replay, a failed row import or a failed invariant check used to print a warning, start Jen, pass the health wait and exit 0 over missing data. It is now an error that names the plugin and the table and takes the same rollback as any failed apply: Jen is as it was before the restore, byte for byte. `--lenient-plugins` is the explicit escape — the failures are printed, and recorded with the snapshot in `restore-report.txt`. A plugin whose code is **not** on this machine stays a warning: its data is still in the bundle for a later restore. The Settings → Databases import page shows the same failures as errors, not as a line among the successes.

Flags: `--no-stop` skips the stop/start (use it in Docker, or where Jen is not a systemd unit — stop it yourself first), `--start` starts Jen afterward even if it was not running, `--force` allows a bundle from a newer Jen, `--lenient-plugins` accepts a plugin's data failing to restore (below). Snapshots are small and are kept. To undo a restore that finished but turned out wrong: `sudo ./install.sh --rollback /path/to/pre-restore-<timestamp>` (add `--no-stop` if Jen is not a systemd unit).

Afterward:

1. Confirm Jen is up and you can sign in (the restore already started it and checked `/api/v1/health` if it was running; if it was stopped, start it: `sudo systemctl start jen`).
2. Sign in and go to **Settings → Kea → SSH** — run **Update helper** on each server. A helper-version mismatch right after a restore is expected, not a bug (this box's `jen-kea-helper` copy came from wherever `install.sh` last ran, not from the old box).
3. Check **Settings → Plugins** — every plugin you had installed came back enabled with its data intact (v5.66.0-beta.5: its own tables, not just its enabled/disabled row), but the plugin *code* was not re-copied; reinstall from the registry for anything the page flags as missing. A plugin whose code isn't on this machine at all is skipped and named in the restore's own output — its data stays in the bundle, untouched, and comes back the next time you restore *after* reinstalling it.
4. **A bundle made before v5.66.0-beta.5 never contained any plugin's data to begin with** — only Jen's own core tables. Restoring one leaves every plugin exactly as this fresh install already has it (enabled with an empty schema, or not installed at all); there is nothing to recover for it. Take a fresh recovery bundle once you're on v5.66.0-beta.5 or later so the next restore actually covers plugin data too.
5. Confirm HTTPS and the SSH connection to each Kea host still work — the restored certs/keys should just work if the new box's hostname and network position match the old one, but verify rather than assume.
6. If the bundle was made with **"Without audit history"** checked, `audit_log` is empty — the restore's own printed checklist says so; restore one exported separately if you need it.

Never touches a Kea host directly — every Kea-side operation you take after a restore (the helper update, anything else) goes through the exact same UI you'd use any other day.

---

## Service Management

```bash
# Status
sudo systemctl status jen

# Start / stop / restart
sudo systemctl start jen
sudo systemctl stop jen
sudo systemctl restart jen

# Live logs
sudo journalctl -u jen -f

# Last 50 log lines
sudo journalctl -u jen -n 50 --no-pager
```

---

## Prometheus Metrics

Jen exposes a Prometheus-compatible metrics endpoint at `/metrics`.

**As of v5.3.3, this endpoint is closed by default** — a security
review correctly pointed out that defaulting to fully open access,
even though the data exposed is deliberately limited to aggregate
counts (never individual MACs, IPs, or hostnames), is backwards from
a secure-by-default posture. You need to explicitly enable it, and
the easiest way is directly from the UI:

**From Settings → Alerts & Integrations → Prometheus Metrics** — enter a
token (or click Generate for a random one) and save, or check "Allow
open access" if you're already restricting `/metrics` at the network
or reverse-proxy level. Takes effect immediately, no restart needed.

The scrape lists every subnet by name, CIDR and counts, so the token, the open-access switch and their Save need an account that may see **every** subnet (v5.69.4): an admin limited to some subnets sees a sentence where the form is, and a save they post is refused. The scrape itself is unchanged - it has no user, and the token decides.

The IPv6 lease gauge `jen_subnet6_active_leases` is printed per subnet and lease type, and is `0` where the count was read and there is no lease (7.4.0). A series that is missing means the count was not read.

If you'd rather edit `jen.config` directly, the same two options are
available under `[server]`:

**Option 1 — token-protected (recommended):**
```ini
[server]
metrics_token = some-long-random-string
```
```bash
curl -k -H "Authorization: Bearer some-long-random-string" https://your-jen-server:8443/metrics
```

**Option 2 — open access (if you're already restricting `/metrics` at
the network or reverse-proxy level and want the old behavior back):**
```ini
[server]
metrics_open = true
```
```bash
curl -k https://your-jen-server:8443/metrics
```

If neither is set, `/metrics` returns 401. **If you were already
scraping `/metrics` without a token before upgrading to v5.3.3, your
scrapes will start failing until you set one of the two options
above.**

Available metrics:
- `jen_subnet_active_leases` — active lease count per subnet (with subnet name and CIDR labels)
- `jen_kea_up` — 1 if Kea is reachable, 0 if not
- `jen_subnet_days_to_90pct` (v5.43.0) — the pool exhaustion forecast's days-to-90% per subnet; `-1` when the trend is flat, falling, or there isn't yet enough history
- `jen_server_pkt4_<name>_total` (v5.43.0) — DHCPv4 packet counters per server, one metric family per counter name (`jen_server_pkt4_received_total`, `jen_server_pkt4_ack_sent_total`, …), from the latest packet health snapshot (v5.41.0/Q42) — absent entirely until a server has taken one

### Grafana dashboard (v5.43.0)

A ready-made dashboard ships at `contrib/grafana/jen-kea.json` in the
release tarball, and Settings → System → **Download Grafana dashboard**
(admin) serves the same file at
`GET /settings/system/grafana-dashboard.json`. Import it into Grafana
(Dashboards → Import → Upload JSON file, or paste the URL) and point
its `DS_PROMETHEUS` datasource variable at whatever Prometheus instance
scrapes `/metrics`. Panels: Kea reachability per server, pool
utilization (stat + time series), active leases, the pool exhaustion
forecast, and packet health rates — the last two skip a subnet/server
gracefully rather than erroring when there isn't yet enough history or
a first packet health snapshot.

---

## Health Center

**Support bundle (v5.33.0).** When you need to ask for help, Settings → System → Support bundle → **Download** gives you one zip to attach: the Health Center results below, plus versions and channel, HA state, subnet drift, each server's latest Kea config, plugin state, schema versions, recent audit and alert rows, and a scrubbed tail of the Jen log. Every password, key, token and secret is masked before it is written (a test in the suite seeds each secret location with a sentinel and asserts none survive), key *paths* appear but key *files* are never opened, and the zip is built in memory when you click — nothing is stored on the server. Superadmin, with a password confirmation, because the bundle describes the whole topology. An address in the bundle is host and port: a user name or password inside a saved address (a legacy `api_url`) is removed from every member (7.0.0-beta.7), the notes about sections that could not be collected included (7.0.0-beta.8). The value of every query parameter and the fragment of an address are masked too, wherever the address stands: in a saved address, and inside a sentence such as an audit detail, an alert's error, a Health line or a log line (7.2.1; before it, only a value saved under a key ending in `url` lost its query values, so **a bundle made by an earlier release may carry a token that was written into such a sentence**). The parameter's name, the host and the path are kept. A secret is masked by the NAME of its key, whatever its value: before 7.0.0-beta.8 a password that began with `/` or a drive letter was taken for a path and exported in clear - **a bundle made by an earlier release on a box with such a password carries it; treat the file as a secret.**

**Network → Health** (`/health-center`) runs a fixed list of read-only
checks and shows `ok` / `warn` / `fail` / `skip` for each, with a one-line
detail and a link to the page that fixes it. It is **read-only** — no
changes are made and **no SSH is used at render time**, so it's safe to
leave open on a phone and safe to poll (it auto-refreshes every 60
seconds). Viewers can see it; a subnet-restricted user sees only their
own subnets in the capacity checks. `/health-center/data` returns the
same run as JSON for scripting (`?partial=1` returns the HTML fragment).

The page puts what needs you first: every check that fails and then every
check that warns, whatever group it belongs to (each row names its group),
under **Failures and warnings**; then each group's passing checks; and last
one closed line, "16 checks were skipped (not applicable to this install)",
which opens to show the skipped checks. An install with no HA, no DDNS and
no SSH host skips a good part of the list, and those rows used to sit
between the ones that matter. The JSON is not reordered: it lists every
check, skipped ones included, in the fixed order of the table below. The
dashboard's **Needs attention** card links each failing check to its row
here.

| Check | What it looks at | Where to fix it |
|---|---|---|
| **Kea servers reachable** | `version-get` per configured server | Settings → Kea; the server itself |
| **Kea version supported** | direct mode needs Kea ≥ 2.7.2; `ca` mode warns on Kea ≥ 3.0 (Control Agent deprecated) and fails on ≥ 3.2 (removed) | Settings → Kea → connection mode |
| **HA state healthy** | each server's HA state — `hot-standby`/`load-balancing` is ok, and so are the two states a passive-backup pair rests in (`passive-backup`, `backup`); `partner-down`/`waiting`/`syncing` warn, `terminated` fails. (7.4.0) A server in `hot-standby` or `load-balancing` whose partner is not answering warns as `hot-standby (partner unavailable)`, with who is being answered: see "A server whose partner is unavailable" under High Availability | Servers page; the Kea HA config |
| **kea-dhcp6 HA state healthy** (7.4.0) | only while IPv6 is on: the same rule for kea-dhcp6's own HA state, from `ha-heartbeat` of service `dhcp6`, asked of a server whose kea-dhcp6 answers when more than one server is configured. `skip` ("kea-dhcp6 is not an HA member") when no server answered an HA state for kea-dhcp6. No row while IPv6 is off | Servers page; the Kea HA config of kea-dhcp6 |
| **Kea pair** (7.3.0-beta.5) | where more than one server is configured: each server's `status-get` HA state, and where leases are read from Kea each server's assigned count per subnet; `ok` when both are in `hot-standby` or `load-balancing` (or a passive-backup pair in `passive-backup` and `backup`) and the counts agree; `warn` for a silent server, a server whose partner is unavailable (7.4.0: the row says whether that server is answering clients), a state that is not steady, `partner-down`, both servers saying the other is down, or counts that differ by more than the larger of 10 addresses and 1% | Servers page; "A pair of Kea servers whose leases Jen reads from Kea" |
| **Kea hooks loaded** | the hook libraries this install needs: `libdhcp_host_cmds.so` where reservations are read from Kea's database, `libdhcp_lease_cmds.so` where leases are read from Kea itself (an install that reads them from Kea's database does not need it), and `libdhcp_ha.so` when HA is configured | add the hook to `kea-dhcp4.conf` and reload, or Settings → Kea → Where Kea keeps its data → Add the lease commands hook |
| **Where Kea keeps its data** (7.3.0-beta.2) | where `jen.config` tells Jen to read Kea's leases and reservations, against what Kea itself says about its lease store and its hosts databases | Settings → Kea → Where Kea keeps its data |
| **Kea clock in sync** | the `Date` header Kea returns vs Jen's clock — warns > 30 s, fails > 5 min (HA and lease timers assume synced clocks) | NTP on the Kea host and the Jen host |
| **No DEBUG logging left on** (v5.68.0-beta.3) | Fails when a server's investigation logging should have ended and Jen's sweep has not been able to put the log level back (two minutes' grace). Reads Jen's own index, never SSH at render time. | Turn it off from Trace or Servers; see Troubleshooting → "No DEBUG logging left on" |
| **Problems inbox sweep** (v5.68.0-beta.17) | Fails when the sweep that fills the Problems inbox has not been able to read an SSH-configured server's Kea log for six sweeps in a row (thirty minutes), naming the server, its last successful read and its last error — or when the sweep itself has not run for that long. The next successful read turns it green. Skipped when no server has SSH configured. Warns (5.68.0-beta.21) when the last sweep refused new problem keys because a log held more than 200 new (kind, client, address) combinations - a NAK storm - and says how many. Reads Jen's own records (settings keys `client_problems_read:`/`_err:`/`_miss:<server id>`, `client_problems_dropped`), never SSH at render time. | Settings → Kea → SSH; see Troubleshooting → "Problems inbox sweep" |
| **Subnet map matches Kea** | `check_config_drift()` — Jen's `[subnets]` list vs Kea's live config | Settings → Kea → `[subnets]` |
| **kea-dhcp6 Live API changes are open** (7.4.0-beta.3) | While IPv6 is on: whether the write gate is closed on a server whose kea-dhcp6 is on Live API (its own readiness check, consent and remembered refusal; the row reads like the gate of kea-dhcp4's card). `ok` when every gate is open, `warn` naming each server and, for a superadmin, the gate's own words, `skip` when no kea-dhcp6 is on Live API. No row while IPv6 is off | The server's Write mode card, the kea-dhcp6 block |
| **Every Kea subnet is named** | every subnet id in Kea's config has a name in Jen's `[subnets]`, and vice-versa | Settings → Kea → `[subnets]` |
| **Configuration Doctor** (v5.40.0) | `jen/services/config_doctor.py`'s sixteen semantic checks on the live config — see "Configuration Doctor" below | Network → Doctor |
| **Packet health** (v5.41.0) | `pkt4-*`/`v4-allocation-fail*` counters from the last hour of `statistic-get-all` snapshots — worst verdict across servers; warns when drops + parse failures exceed 1 % of received or any allocation failure occurred, fails when drops exceed 10 % or NAKs exceed 10 % of all replies (ACK + NAK) once there are at least 10 NAKs in the window; on Kea 3.2 the extra drop reasons Kea reports (queue full, RFC violation, service disabled, …) are listed in the detail; `skip` until a server has two snapshots | Servers page — see "Packet Health" in the user guide |
| **Server capabilities** (v5.64.0) | What each Kea server can do right now, as Jen derives it — Control Agent vs direct control sockets, the Kea host helper (and whether it is new enough for https sockets and Trace), packet statistics and the 3.2 drop-reason counters, HA / lease / reservation commands, DDNS, the control transport Kea 3.2 needs — listed as *on* and *off* per server. Informational: it never warns or fails on its own (an unreachable server is `kea_reachable`'s to report, a missing helper the helper row's). Hook- and DDNS-derived items are read from the active server's config only; another server shows them off. A refresh also drops the cached capabilities other pages hold | Servers page; `/api/v1/health/checks` (id `capabilities`) |
| **Pool utilization** | the latest lease snapshot per subnet — warns at the alert threshold, fails at 95 % | Subnets page; widen the pool |
| **Pool exhaustion forecast** (v5.36.0) | a least-squares line through the last 30 days of daily peak active leases per subnet — warns when it reaches 90 % of the pool within 30 days, fails within 7; `skip` until a subnet has 7 days of snapshots. A pool resize restarts the fit. | Reports page; widen the pool or shorten lease lifetimes |
| **Lease snapshots current** | the newest snapshot is no older than 2× the snapshot interval | Settings → System; check the background worker is running |
| **kea-dhcp-ddns reachable** | when dhcp4 `dhcp-ddns.enable-updates` is on: `version-get` on the `d2` service (`ca` mode only) | DDNS page; the D2 service |
| **kea-dhcp-ddns error counters** | D2's `ncr-error` + `update-error` statistics | DDNS page; the DNS server / TSIG keys |
| **TLS certificate expiry** | days until Jen's HTTPS certificate expires — warns at 30 days, fails at 7 | Settings → Access & Security → upload a renewed certificate |
| **Jen database** / **Kea database** | a `SELECT 1` round trip and its latency. **Kea database** is skipped, with the reason, on an install that has none (7.3.0-beta.3; 7.3.0-beta.2 showed it as failed there) | the database host / credentials |
| **Reservation notes** (7.3.0-beta.3) | whether every note Jen keeps for a reservation is on its reservation. A note written before 7.3.0-beta.3, or restored from a backup made before it, is matched to its reservation from Kea's database; opening Health runs the match. A warning when notes wait because Kea's database is not read or did not answer. A note whose reservation is no longer in Kea's database is counted in the detail, kept, and shown on no page: nothing is wrong | nothing to do when green; when notes wait, the Kea database |
| **Database schema current** | the applied migration version matches the latest | restart Jen (migrations run at startup) |
| **Kea reservations have plausible identifiers** (v5.67.0-beta.11) | `hosts` rows whose identifier (hw-address, DUID or client-id) is the ASCII text of its own hex — the mark an older restore or migration left; `skip` for a subnet-restricted account (the count is fleet-wide) | Settings → Databases → Import → Check reservation identifiers |
| **Kea host helper installed** | each SSH-configured Kea host has recorded a `jen-kea-helper` version, and (v5.20.0) whether the legacy `python3` grant is still present | Settings → Kea → SSH → Install helper; **Remove legacy grant** (or remove `/etc/sudoers.d/jen-kea` by hand) |
| **Background workers running** | the scheduler, the alert loop, the plugin periodic loop and (5.68.0-beta.20) the event dispatcher are alive | only reported under gunicorn, not the werkzeug fallback. Fails for any worker that is down - the dispatcher included since 5.68.0-beta.21 (subscribers would run inline on the emitting thread) - and for a plugin job running more than twice its interval (named). Warns (5.68.0-beta.22) when a subscriber has been running over a minute or an event has waited over a minute, when deliveries were dropped to a full queue in the last 10 minutes, or when a plugin job failed its last three runs |
| **Jen up to date** | always `skip` here — run the check from **Settings → System → Updates** (it contacts GitHub) | — |
| **Control transport ready for 3.2** (readiness, v5.38.0) | `ca` mode fails once any server is on Kea 3.0+ and warns below that; `direct` mode warns for any server/daemon without its own control-socket URL | Settings → Kea → Set up direct socket |
| **Kea host helper current for 3.2** (readiness) | each SSH host's recorded `jen-kea-helper` version against the one Jen ships (v4 carries the direct-socket and TLS ops) | Settings → Kea → SSH → Update helper |
| **No removed config keys** (readiness) | the live config for keys Kea removed or renamed: `require-client-classes`, `only-if-required`, the singular `client-class`, `reservation-mode`, and the DDNS parameters that moved out of `dhcp-ddns` (`qualifying-suffix`, `override-*`, `replace-client-name`, `generated-prefix`, `hostname-char-*`) — each with its path and replacement | Client Classes (Jen rewrites the class keys on save); by hand for the rest |
| **HA peers on the same Kea** (readiness) | both reachable peers' Kea minor version | upgrade one node at a time (planned maintenance) but finish both |
| **kea-dhcp-ddns on its own socket** (readiness) | when DDNS updates are on: D2 answers `version-get` on its own http socket rather than via the Control Agent | Settings → Kea → D2 Control Socket |
| **No credentials in clear text** (readiness, 7.4.4) | fails when a daemon's configuration holds what Kea 3.2 does not start on: a user name or password written in a control socket, a TSIG `secret` written in `kea-dhcp-ddns.conf`, an `http` socket with no `authentication`. Each daemon's `config-get` is asked at most once in two minutes; Kea's files are read over SSH only when an admin presses Refresh, and what they said is kept for 15 minutes. Warns for a daemon that gave Jen nothing to read. Ok names the daemons that were read; a kea-dhcp-ddns Jen has no address for is "Not looked at" until a Refresh reads its file. The Control Agent's own file is not judged: Kea 3.2 has no Control Agent | the by-hand steps under [Credentials in files on the Kea host](#credentials-in-files-on-the-kea-host) |

The **TLS certificate expiring** alert (Settings → Alerts & Integrations)
fires once when the certificate crosses 30, 7, and 1 days remaining, and
resets when you install a renewed one.

### Upgrading Kea (the 3.2 readiness group, v5.38.0)

Kea 3.2 removes the Control Agent, and it does not start on a
configuration that has a password, a user name or a TSIG secret written
in it. The **Kea 3.2 readiness** group of the Health Center is the plan
for that upgrade: checks that only report, never change anything, and
`skip` wherever this install has nothing to look at. Settings → Kea
shows the number of actions as one line on the Servers card, but it
does not read Kea's configuration, so it never says "ready": the Health
Center does. The existing **Kea version supported** check keeps
reporting what is running today; readiness reports what has to happen
before tomorrow.

**The order from Kea 3.0 to 3.2 matters.** The credentials step comes
after the sockets and before the packages. Without it each daemon with
a direct socket from Jen's form stops at the upgrade and stays down,
DHCP with it.

1. Bring the Kea host helper up to date on every server (Settings → Kea
   → SSH → Update helper).
2. Put every server and daemon on its own control socket while Kea is
   still 3.0: Settings → Kea → **Set up direct socket** for kea-dhcp4 on
   each server, then kea-dhcp6 if you use IPv6, then kea-dhcp-ddns if you
   use DDNS.
3. **Move the credentials into files on each Kea host**, for each of
   those daemons and for each TSIG key:
   [Credentials in files on the Kea host](#credentials-in-files-on-the-kea-host).
   Kea 3.0 runs the result too, so you can do this days ahead.
4. Fix any removed configuration key the group names.
5. Press **Refresh** on the Health Center as an admin. **No credentials
   in clear text** must be ok before you go on. When it says "Not
   checked", check the named file yourself.
6. Upgrade the packages, an HA pair one node at a time with the
   planned-maintenance flow, and finish both nodes: Kea's HA hook expects
   matching versions. Run the upgrade on a terminal: the package manager
   asks about `kea-dhcp4.conf` and `kea-dhcp6.conf`, and you keep your own
   file (`N`, or Enter). Each daemon then restarts on the new version by
   itself.

   An upgrade that ran without a terminal cannot ask. It ends with "end of
   file on stdin at conffile prompt", and kea-dhcp4 and kea-dhcp6 are not
   finished: the old version goes on running, so DHCP works and nothing
   looks wrong. On a terminal on that host, run
   `sudo dpkg --configure -a` and keep your own file both times. That
   finishes the packages and restarts both daemons on the new version.

If a daemon does not start after the upgrade and its log says "use of
clear text", step 3 is what is missing. It can be done then as well: see
`docs/troubleshooting.md`, "Kea does not start, or refuses a change:
use of clear text".

The **Pool exhaustion forecast** alert (v5.36.0) fires when a subnet's
trend reaches 90 % of its pool within 30 days, at most once per subnet
every 7 days (the settings key `pool_forecast_alerted_<subnet id>` holds
the date it last fired). It is a complement to the utilization alert, not
a replacement: utilization says where you are, the forecast says where
you are heading.

The **Packet health** alert (v5.41.0) fires once per server when its
packet-processing verdict flips to warn or fail, and again — a separate
"recovered" notice — once it returns to a clean state, the same
detected-once/resolved-once pattern as HA failover and config drift. It
is computed in the same snapshot pass as `lease_history`, so it fires on
the same cadence as the snapshot interval, not every alert-loop tick.

### Capacity numbers and alert state (v5.68.0-beta.18)

**One pool utility.** Every capacity number - the snapshot's `pool_size` (what `lease_history`, Health, Reports, Prometheus' `jen_subnet_pool_size` and the
forecast read back), the dashboard's live stats, `GET /api/v1/subnets` (`pool_size`, `pools`, and the new `pool_used`) and the alert loop - comes from
`jen/services/pools.py`: the **total of every pool** of the subnet (ranges with or without spaces, and CIDR pools), merged so an overlap cannot count an
address twice. Consumption (`pool_used`, the alert's "used") is the active, unexpired leases whose address is **inside** that union; the history table's
`active_leases` stays the subnet's whole active count. Utilization and exhaustion are per subnet over the union. `lease_history` rows written before this
release carry the last pool's size (and none for a CIDR-only subnet); the forecast reads the newest row, so it corrects itself at the next snapshot.

**Threshold-alert state** lives in the `settings` table as `alert_state:<alert type>:<subnet or server id>` = `1` while the condition holds, for
`utilization_high`, `pool_exhaustion` and `packet_health`. Deleting a row only makes the next check treat the condition as new (one more alert if it is
still true). `pool_exhaustion_free` (default 5) is the warning line; recovery needs `free >= N + max(2, N // 5)`.

### Retention runs without Kea, and Health proves the workers are alive (v5.68.0-beta.19)

`purge_history()` removes old rows of `lease_history`, `lease6_history`, `server_stats`, `events`, `alert_log` and `audit_log` using Jen's own database only, from
the snapshot job (after the Kea snapshots, whatever their outcome) and from the daily 00:05 cleanup - a Kea outage no longer stops it. The audit log's cleanup
(and the immediate one when you save *Audit log retention* under Settings → System) had been deleting by a column the table does not have, so it never removed
anything: the first run after the upgrade removes whatever is older than `audit_retention_days` (default 90; 0 keeps everything). **Background workers running**
on the Health page now fails when the scheduler never started (or stopped), a core job is missing, or the alert or plugin loop thread has died, and says which;
**Problems inbox sweep** fails when the sweep has still never run thirty minutes after Jen started. Prometheus label values (`subnet`, `server`, `alert_type`)
are escaped, so a name containing a quote or a backslash no longer breaks the scrape.

### History retention (v5.68.0-beta.17)

Every history table has a retention, kept in the `settings` table (`history_retention_days` is the one on **Reports → History Settings**). `lease_history`, `lease6_history`
and `server_stats` keep `history_retention_days` (default 90); `events` keeps `events_retention_days` (90); `alert_log` keeps `alert_log_retention_days`
(180; it had no retention before this release, so an install that has run for a long time loses its oldest deliveries at the first pass after the
upgrade); the Problems inbox keeps 30 days; the audit log keeps `audit_retention_days` (default 90; 0 = forever). The snapshot pass runs every
`snapshot_interval_minutes` and prunes all of the first group together. `lease6_history` is written only when IPv6 is on, one row per IPv6 subnet per
snapshot. `jen_alerts_sent_total` keeps counting alerts that retention removed (a stored total, `alert_log_pruned_totals`, is added back).

**Settings saves are serialized.** Two saves at the same moment (two admins, or a save during the setup wizard) used to be able to lose one; Jen now
writes `jen.config` one writer at a time - and, since 5.68.0-beta.18, one writer at a time across processes too: `jen.config.lock` (beside the config, owned by
the service user) is an advisory lock every save takes and that `sudo ./install.sh --configure` holds from the start of its wizard until it has written the file.
A Settings save made while the wizard is open waits for it (up to 30 s, then says the config is locked) instead of being overwritten. **`--configure` starts from what is configured (5.68.0-beta.21):** the wizard no longer asks for the Kea connection, the Kea database, the SSH target or the DDNS settings, and before this release it therefore wrote them blank - a configured box lost its Kea connection and its DDNS token. It now takes every one of those values from the live `jen.config` first (an answers file or a `JEN_*` environment variable still wins), so `sudo ./install.sh --configure` changes what you answer and keeps the rest. **The prompted answers too (5.68.0-beta.22):** the HTTP and HTTPS ports and the Jen database's host, user and name used to be offered as 5050, 8443, localhost, jen and jen - Enter (or `--unattended` without an answers file) wrote those over what you had, and the Jen database host defaulted to the Kea database's host. The prompt's default is what is configured now; the Jen database password is still typed. **The lock fails closed (5.68.0-beta.19) and is never replaced (5.68.0-beta.20):** if the lock file cannot be opened (a root-owned one from an older run) the save is refused with the exact fix, `sudo chown <the Jen service user> /etc/jen/jen.config.lock; sudo chmod 600 /etc/jen/jen.config.lock`, rather than carrying on without the lock; a symlink there is refused. Jen never swaps in a new file - a lock belongs to a file, and two files would be two locks - and `install.sh` (on every upgrade and `--configure`) puts the existing file right in place for you. `install.sh` requires `flock` (`util-linux`; the dependency step installs it) and `--configure` refuses without it. Restoring from a recovery bundle writes every file the way the installer does - never through a symlink, never partly written, with the recorded owner or not at all, and `--configure` now
**merges your answers into the live file**: anything the wizard does not ask about (OIDC, extra Kea servers, `[kea6]`, the update channel) is kept rather than
dropped, and a setting you saved in Jen while the wizard was open survives unless you changed that very question. **The provider pool** that runs the plugins' investigation and search cards follows `[server] threads` (the
ceiling is `max(16, 2 × threads × providers)`), so two people opening an Investigation page together both get every card. **The live watch on Trace**
costs the Kea host one log read per three seconds however many people are watching.

## Configuration Doctor

**Network → Doctor** (`/tools/doctor`, v5.40.0) looks for things in the
live Kea config that are valid syntax and valid types — so `kea-dhcp4
-t` (Settings → Kea → Test config) has nothing to say about them — but
are contradictory, unreachable, or simply pointless. It is **not** a
syntax or type checker: run Test config for that. Admin/superadmin
only, unrestricted by subnet access, since the whole config's shape is
what the page shows. Each finding is `fail` (Kea will refuse to load
the config, or the affected part can never actually work),
`warn` (loads fine, but is very likely a mistake), or `info`
(harmless, flagged so you know it's there) and always says why, not
just what.

Findings of the same kind (v5.50.0) are grouped: 68 reservations that
sit inside a dynamic pool show as **one** row with a count and a
"Show all" list, sharing the explanation once, instead of 68 near
identical cards. The Health Center row reads "3 notes of 2 kinds" and
carries a link, **Open Doctor**, for an admin (a check's JSON has the same
link as `link` and `link_label`), and the JSON API keeps returning the flat
findings.

| Check | What it means |
|---|---|
| Pools overlap | Two pool ranges intersect — Kea refuses to load a config with overlapping pools |
| Pool outside its subnet | A pool's range extends past its subnet's prefix — Kea refuses to load this too |
| Reservation address outside its subnet | A reservation's address doesn't fall inside the subnet prefix Jen filed it under |
| Reservation address is inside a dynamic pool | Info normally (Kea excludes it automatically); `warn` when `reservations-out-of-pool` is on for that subnet, since Kea then refuses the reservation |
| Same identifier / address reserved twice in one subnet | Two host-database rows collide on (subnet, MAC or client-id) or (subnet, address) — only one is actually in effect |
| Class is never attached anywhere | A defined client class that no subnet, pool, shared network, or other class's `member()` ever references |
| `member()` references an undefined class | A class's test names another class that doesn't exist — that clause never evaluates true |
| Class test can never be true | An `and`-chain that pins the same field to two different literal values at once — only proven for the flat-AND grammar the Explain page's parser understands |
| Pool guard contradicts its subnet's guard | A pool requires class C while its subnet requires a class whose test is the exact negation of C's — the pool can never be reached |
| Subnet has nothing to hand out | No pools and no reservations — every request in it gets no offer |
| Lease timers out of order / very short / very long | `renew-timer` / `rebind-timer` / `valid-lifetime` should strictly increase; under a minute is usually a units typo; over 30 days is just flagged for awareness |
| Global option is never actually used | Every subnet overrides a globally-set option, so the global value never wins for any client |
| Shared network members disagree on lease time / gateway | Subnets in the same shared network usually should behave alike |
| HA peers disagree on configuration | The two servers' `high-availability` blocks differ in mode, timers, or peer roles beyond `this-server-name` — checked only when HA is configured, and only when both peers answer |
| Config key removed or renamed in a newer Kea | The same removed-key scan the Health Center's readiness group runs, folded in here as findings with a fix link |

Findings link straight to where you'd fix them: a subnet or pool
finding to the Subnets page, a class finding to Client Classes (which
also offers "Explain a client against this class" — the Explain page
re-evaluates every class for whatever client attributes you give it),
a reservation finding to Reservations filtered by the address in
question. **Re-run** just reloads the page — every check reads the
config fresh each time, nothing is cached.

---

## File Locations Reference

| Path | Purpose |
|---|---|
| `/opt/jen/releases/<X.Y.Z>/app/` | One release's application tree (root-owned, read-only to the service account) — v5.14.0 |
| `/opt/jen/releases/<X.Y.Z>/venv/` | That release's virtualenv |
| `/opt/jen/current` | Symlink to the live release; a rollback flips it |
| `/var/lib/jen/icons/` | User-uploaded custom brand icons (v5.13.0) |
| `/var/lib/jen/branding/` | Uploaded favicon and nav logo (v5.13.0) |
| `/var/lib/jen/backups/` | Database backups (v5.13.0) |
| `/opt/jen/plugins-installed/` | Registry-installed plugins, root-owned and read-only to Jen (v5.27.0 — see above) |
| `/var/lib/jen/plugins/`, `/var/lib/jen/plugins-enabled/` | Legacy (pre-5.27.0) registry-installed plugins, and enable markers (v5.13.0) |
| `/var/lib/jen/plugin-requests/` | Install/remove request markers and results for the flow above (v5.27.0) |
| `/var/lib/jen/keys/` | `.secret_key` / `.mfa_key` fallbacks when `/etc/jen` copies are absent (v5.13.0) |
| `/etc/jen/jen.config` | Configuration — credentials and settings |
| `/etc/jen/secret_key`, `/etc/jen/mfa_key` | Flask session secret + MFA encryption key (auto-generated) |
| `/etc/jen/ssl/` | SSL certificates |
| `/etc/jen/ssh/` | SSH keys for subnet editing |
| `/opt/jen/.rollback/config/` | `jen.config` snapshots created during upgrades (root-owned, 0700; from 5.68.0-beta.20 - earlier releases wrote them to `/etc/jen/backups/`, which an upgrade leaves exactly as it is) |
| `/etc/systemd/system/jen.service` | Systemd service definition |
| `/etc/systemd/system/jen-update.path`, `jen-plugin-install.path` | Start the update and plugin-install units when Jen leaves a request file in `/run/jen` (7.1.0 on; `/etc/sudoers.d/jen` is removed by the upgrade) |

---

## Kea HA Configuration

### Enabling HA Mode

Go to **Settings → Kea → Servers & High Availability** and set:

- **Primary Server Name** — friendly name shown in the UI and alerts
- **HA Mode** — must match the `ha-mode` configured in `kea-dhcp4.conf` on your Kea servers

| Mode | Description |
|---|---|
| Standalone | No HA — single server deployment |
| Hot Standby | Primary handles all traffic; standby takes over on failure |
| Load Balancing | Both servers share the lease load |
| Passive Backup | Primary active; backup receives updates but doesn't serve |

Or edit `jen.config` directly:

```ini
[kea]
name    = Kea Primary
role    = primary
ha_mode = hot-standby
```

### Adding a Standby Server

Go to **Settings → Kea → Servers & High Availability → Additional servers** and add your standby node, or add it to `jen.config`:

```ini
[kea_server_2]
name     = Kea Standby
role     = standby
api_url  = http://YOUR-STANDBY-SERVER:8000
api_user = kea-api
api_pass = your-kea-api-password
ssh_host = YOUR-STANDBY-SERVER
ssh_user = your-ssh-user
kea_conf = /etc/kea/kea-dhcp4.conf
# Optional per-server DHCPv6 endpoint for direct mode — only needed when
# this server's kea-dhcp6 has its own socket. api6_user / api6_pass fall
# back to api_user / api_pass (v5.10.2):
# api6_url  = http://YOUR-STANDBY-SERVER:8006
# api6_user = kea-api
# api6_pass = your-kea-api-password
```

**A standby's DHCPv6 endpoint is its own.** Jen uses that server's
`api6_url` if set, otherwise — in `ca` mode — that server's own `api_url`
and credentials. The `[kea6]` section is the **primary's** override and is
never used for another server (v5.10.3; before that a standby with no
`api6_url` sent its DHCPv6 commands to the primary).

The **Additional Servers** editor manages `name`, `role`, `api_url`,
`api_user`, `api_pass`, `api6_url`, `api6_user`, `api6_pass`, `ssh_host`,
`ssh_user`, and `kea_conf`. Any other key you've hand-added to a
`[kea_server_N]` section (for example `ssh_key`) is preserved when you
save from the UI. Preservation follows the **server**, not its position
in the list: reordering or removing rows keeps every server's password
and hand-added keys with that server. **The number in `[kea_server_N]`
is that server's permanent identity** (v5.20.0) — config history,
recorded helper status, and every `/servers/<id>` URL are keyed by it —
so saving no longer renumbers the remaining sections; removing a server
leaves a gap, and that's normal. Don't renumber `[kea_server_N]`
sections by hand.

### How Active Node Routing Works

When HA is configured, Jen automatically routes `config-get` and subnet editing commands to the active node. With IPv6 on, kea-dhcp6 has a choice of its
own (7.4.1): the IPv6 leases and reservations that Jen asks a Kea server for (the pages and the REST routes), the DDNS pages, the Health Center and the Doctor follow the server whose kea-dhcp6 says it is serving (its own HA state, as the alert loop
last read it; no page sends a heartbeat of its own, and a server of which nothing has been read yet is judged by whether its kea-dhcp6 answers), so a kea-dhcp6 that is stopped on one server while kea-dhcp4 runs does not take those with it. The IPv6 subnet configuration the Subnets page shows is still read from the first configured server, and the page says it could not be read while kea-dhcp6 there is stopped. Jen queries `ha-heartbeat` on each server and selects the primary in a state that serves (`hot-standby`, `load-balancing`, `partner-down`, `passive-backup`, `communication-recovery`, `partner-in-maintenance` or `terminated`); with no such primary, any server in one of those states, before one that is `waiting`, `syncing` or `ready` (7.4.0: a failed primary that comes back answers in `waiting` with the leases of before the outage, while the standby serves). With none, it reads the first configured server, or a server that answers `ha-heartbeat` when the first does not answer. The choice is kept for ten seconds, and not at all while the chosen server is not in a state that serves and every server answers.

### A pair of Kea servers whose leases Jen reads from Kea (7.3.0-beta.5)

This applies when more than one Kea server is configured and leases are read from Kea itself. An install that reads leases from MySQL, and a single server, send what they always sent. The measurements are in `docs/ARCHITECTURE.md` section 3.20.

- **Releasing a lease.** Kea's HA copies the leases clients make and never a lease command, and a restart or a resync puts a deleted lease back from the partner. So Jen sends `lease4-del` to every server, the active one first. A server that answers "deleted" or "no such lease" is done. A server that does not answer is named, and the page says the lease can come back and to release it again when the server answers. A bulk release and "delete stale" say this once for the run. The audit row of a release ends ` Servers=<name>:<0|3|none>,...`, and a bulk release ends ` NotReached=<names>`.
- **Health, "Kea pair".** It asks each server's `status-get` once, and each server's `stat-lease4-get`, and is `ok` when every server answers, both are in `hot-standby` or `load-balancing`, and the assigned counts of each subnet agree to within the larger of 10 addresses and one percent. Otherwise it warns and names the server and the state: a server that does not answer, a state on its way somewhere (`waiting`, `syncing`, `ready`), one server in `partner-down`, or both in `partner-down`. When both say the other is down, both answer DHCP from their own lease lists (a cut link does this) and the list Jen shows is one server's.
- **A change is applied one server at a time.** A `config-set` or a restart puts that server in `waiting` for about two seconds, and its partner does not take over meanwhile; two at once left the pair with no DHCP for 4.5 to 6.5 seconds. The change set waits for the first server's `ha-heartbeat` to report a resting state (`hot-standby`, `load-balancing` or `partner-down`) before it changes the next, for at most 15 seconds, and says "had not returned to its HA state after 15 s" if the wait ran out. A server with no HA state is not waited for.
- **Not done.** The lease list is the active server's and is not merged with the partner's.

### Operating HA from Jen (v5.21.0)

**Servers** shows an **HA Status** panel on each server card that has the
`libdhcp_ha.so` hook loaded: local role/state, the partner's last-known
state and how long ago it was in touch, unacked-clients-left (a red
"partner-down imminent" badge once it drops to 2 or fewer — the partner
is close to being declared down), a collapsed config summary (mode,
timers, peers), and a **Compare Leases** table below the server grid
showing each subnet's assigned-address count side by side, with a
mismatched row highlighted — a small, momentary difference is normal
under load-balancing, a persistent one is worth investigating.

The action buttons send Kea's own HA commands, each confirmed before it
runs and recorded in the audit log:

- **Heartbeat** (admin) — re-checks this server's HA state right now,
  the same read-only `ha-heartbeat` call the page already uses elsewhere,
  offered here as an on-demand refresh.
- **Sync** (superadmin) — `ha-sync`: pulls the partner's lease database
  onto this server. Jen determines the partner's name from this
  server's own config — never from the form — so use it when you know
  this server's leases have fallen behind and you want it caught up
  from the partner, not the other way around. Can take a while on a
  large lease database.
- **Set Scopes** (superadmin) — `ha-scopes`: forces which server serves
  which scope, overriding the HA state machine's own decision. Use this
  only when you specifically need one server to stop or start serving a
  scope outside of normal failover — Kea does not persist this across a
  restart.
- **Continue** (superadmin) — `ha-continue`: tells this server to leave
  a `waiting` or `terminated` state and resume normal HA operation. Use
  it once you've confirmed the condition that caused the stall (a config
  mismatch, a manual `ha-reset` on the partner, etc.) is resolved.
- **Take over for partner / Cancel Handover** (superadmin) —
  `ha-maintenance-start` / `ha-maintenance-cancel`. **Read the
  direction carefully — it is the opposite of what v5.21.0–v5.32.0
  said.** Kea's `ha-maintenance-start` is sent to the server that will
  *keep serving*: that server tells its partner to enter
  `in-maintenance` and takes over every scope itself
  (`partner-in-maintenance`). So to take node B down for an OS update,
  click **Take over for B** on node **A**. Wait for B's state to show
  `in-maintenance`, then shut B down; A moves to `partner-down`, and
  when B comes back Kea re-synchronizes and both return to normal on
  their own — no further clicks. **Cancel Handover** returns both
  servers to their previous states and only works while A is still
  `partner-in-maintenance` (before B is actually down). Prefer this over
  stopping the Kea service directly — it's a clean, HA-aware handover
  instead of the partner discovering a dead peer.
- **Reset** (superadmin) — `ha-reset`: re-runs the HA state machine from
  scratch. This is the last resort Kea's own HA documentation describes
  for a state that isn't otherwise recovering — don't reach for it
  first.

#### kea-dhcp6's own HA (7.4.0)

While IPv6 is on and more than one server is configured, Jen also asks each server's kea-dhcp6 for its own HA state (`ha-heartbeat` of service `dhcp6`), only of
a server whose kea-dhcp6 answered the last probe. Jen's alert loop asks, every few seconds, and the pages show its last answer (for up to 90 seconds), so a page
never waits on kea-dhcp6; the Servers page's kea-dhcp6 panel (`status-get`) is read when you open the page. It is shown and watched, **not operated**:

- **Servers.** Each card gains a **kea-dhcp6 HA** row (the local state, and the partner's), **Not read.** when kea-dhcp6 was asked and did not answer, and no
  row at all for a kea-dhcp6 that runs no HA hook. A server whose kea-dhcp6 is in HA also gets a **kea-dhcp6 HA Status** block (role, state, scopes, the
  partner's last answer). When this page shows a kea-dhcp6 HA state, the line above the action buttons says: These actions are sent to kea-dhcp4. kea-dhcp6's
  HA state is shown here and is not operated from Jen. The banner "This kea-dhcp6 HA pair currently has no working backup." appears when kea-dhcp6 is in HA
  and no server reports `hot-standby` or `load-balancing` for it beside a partner that answers (a passive-backup pair in `passive-backup` and at least one `backup` is at rest and draws no banner). Its second sentence says what is: "If the active kea-dhcp6 fails right now, there is nothing to fail over to." while any member may be answering clients; "no server answers clients until Kea takes over" only when no member may be answering and one has said Kea has yet to make it `partner-down`; "No kea-dhcp6 that Jen can reach is answering clients." when none answers at all. `GET /servers/ha/<id>/status.json?service=dhcp6` (admin) returns kea-dhcp6's status; it is a
  404 while IPv6 is off.
- **Alerts.** The **HA failover / state change** alert covers kea-dhcp6 too: the message names the daemon (`kea-a (kea-dhcp6)`), each server's two daemons
  have their own state, and a failover is announced once and only when a channel took it, as kea-dhcp4's is.
- **Health.** The check **kea-dhcp6 HA state healthy** (above). With every kea-dhcp6 of a pair down it warns "no server names a kea-dhcp6 HA state now; ...
  was an HA member" for as long as Jen's record of their HA state lasts. **REST.** `GET /api/v1/servers` carries `ha_state` and `ha_partner_unreachable` inside each server's `kea6` object.
- **Planned maintenance and a change.** A configuration change to kea-dhcp6 over more than one server waits for each server's kea-dhcp6 to be steady before
  the next, as it does for kea-dhcp4.
- **Left out, on purpose.** The HA action buttons and Planned maintenance for kea-dhcp6 (they stay kea-dhcp4's), Compare Leases for IPv6, an IPv6 column in the
  dashboard's HA widget, and the order of Explain's
  log evidence.

#### Planned maintenance, step by step (v5.38.0)

**Servers → Planned maintenance** (superadmin, with a password
confirmation) wraps the two maintenance commands above in a guided
page so the direction can't be got wrong. No new Kea command is used.

1. **Pick the server to take down** (A). Jen reads both servers' HA
   configs and finds A's partner B — the Jen server whose
   `this-server-name` is the one other peer A's config lists. If B is
   not a server under Settings → Kea, the page stops: Jen only knows one
   side of the pair; add the partner first.
2. **Preflight.** The relevant Health checks run and are shown: both
   servers reachable, HA state healthy, clocks in sync, subnet map not
   drifted, lease snapshots current. A `fail` blocks the handover; a
   `warn` is shown and lets you decide.
3. **Start handover.** Jen sends `ha-maintenance-start` to **B** — the
   server that keeps serving — and polls both every 5 seconds until B
   reports `partner-in-maintenance` and A reports `in-maintenance`. If
   that hasn't happened after 60 seconds the page says which side did
   not move and offers Cancel while B is still `partner-in-maintenance`.
4. **Do your work.** A is out of service; B answers everything. Stop
   Kea on A, patch, reboot. **Cancel** (`ha-maintenance-cancel` to B)
   is offered only while B is still `partner-in-maintenance`; once A is
   actually down, B moves to `partner-down` and cancel no longer applies
   — the page says so. Nothing advances on its own here.
5. **Bring A back.** Click Back once A is up. Jen polls until A answers
   and both report `hot-standby` / `load-balancing` again; Kea
   negotiates and syncs leases by itself (with a shared lease database
   — `send-lease-updates` / `sync-leases` false — there is nothing to
   sync, and the page says that instead).
6. **Repeat for B** with one click, if both nodes need the same work
   (an OS or Kea upgrade — see "Upgrading Kea" under Health Center).

The flow's state lives in your session, not the database; every
transition is recorded in the audit log as `ha_maintenance_<step>`
against both server names. `GET /servers/ha/<id>/status.json` (admin)
returns a server's normalized HA status for scripting.

**Kea ≥ 3.2 in `ca` mode:** these HA commands go through the Control
Agent, which Kea 3.2 removes (see "Kea Version Supported" in Health
Center). On such a host, switch to `direct` mode first (Settings → Kea)
— the existing deprecation banner already covers this, and the HA panel
simply won't work until you do. In `direct` mode, Kea's
`restrict-commands` hook parameter (default `true` since Kea 3.2)
refuses an HA command that doesn't arrive on the HA hook's own control
socket; Jen's direct mode already targets that socket, so no extra
configuration is needed there.

### HA Failover Alerts

Add an alert channel and enable the **HA failover / state change** alert type. You will receive a notification any time a server's HA state changes — including failovers, recovery, and sync events.

### A server whose partner is unavailable (7.4.0)

When one server of a pair stops, the one that is left does not become `partner-down` at once. For a while its own state still reads `hot-standby` (or
`load-balancing`) while its `status-get` says the partner is `unavailable`. Jen names that state **`hot-standby (partner unavailable)`** (or
`load-balancing (partner unavailable)`), for kea-dhcp4 and for kea-dhcp6, and says which clients are being answered, from the server's own `scopes`:

| What the Servers page and Health say | What it means | What to do |
|---|---|---|
| partner unavailable: this server is NOT answering clients yet; Kea takes over by its own failure detection | The standby of a hot-standby pair has lost its primary. It hears clients and answers none of them until Kea makes it `partner-down`, which Kea does only after enough clients (`max-unacked-clients`) have gone unanswered for long enough (`max-ack-delay`). On a quiet network that can last for as long as the primary is away | Bring the primary back. To have a standby take over without waiting for clients, set `max-unacked-clients` to `0` in the HA hook of both servers: a server then becomes `partner-down` as soon as its partner has been silent for `max-response-delay` (Kea's documentation, "High Availability", describes the trade) |
| partner unavailable: this server answers its own share only | One server of a load-balancing pair has lost its partner and still answers only the clients that are its own; the partner's share gets no answer until Kea makes this server `partner-down` | The same: bring the partner back, or let Kea take over |
| partner unavailable: this server answers alone | The primary of a hot-standby pair has lost its standby. Every client is answered; there is no backup | Bring the standby back |

While it lasts:

- **Servers.** The badge is red and the sentence above stands beside it; the banner "This HA pair currently has no working backup." (and kea-dhcp6's)
  is drawn, as it is for `partner-down`.
- **Health.** **HA state healthy**, **kea-dhcp6 HA state healthy** and **Kea pair** warn, with the same sentence about the named server.
- **Alerts.** One **HA failover / state change** alert says `hot-standby → hot-standby (partner unavailable)` once Jen has read the state for fifteen
  seconds, so in a hot-standby pair a partner that is only restarting sends nothing from the server that stayed up (measured: away 8 s). A load-balancing
  pair can: the server that stayed up leaves `communication-recovery` only at its own next heartbeat after the partner is back, up to ten seconds later, so
  a restart of 8 s can be 20 s of the state, and the alert and its way back are sent (measured at Kea's default timers on 3.2.1 and 3.3.4). The fifteen seconds are time, counted from the first
  reading: when the failed server's whole host is off and each of Jen's looks waits for a timeout, the alert still comes at the first look after them.
  `partner-down` is told at once. A failover is therefore one alert or two: the state between, when it lasts, and `partner-down`. A question Kea did
  not answer changes nothing: Jen keeps what it last read, and silence never tells a recovery. With a `heartbeat-delay` longer than Kea's default of
  10 s a partner's restart can last longer than fifteen seconds, and the state between is then told and told back.
- **Load balancing.** With Kea's default `delayed-updates-limit` a load-balancing server that loses its partner goes to `communication-recovery`
  and back when the partner answers. Jen reads that state as the same thing: the partner is not answering and this server answers its own share only;
  the pages say so from the first reading and the alert `load-balancing → communication-recovery` is sent once it has lasted fifteen seconds.
- **A passive-backup pair, and a third server in the role `backup`.** Kea says nothing of the partner in `passive-backup`, so the sign is the member
  that does not answer: the banner is drawn and both HA rows of Health warn ("named no HA state beside ...: no server is a working backup") when the
  `passive-backup` server is down, or every `backup` is (with two backups and one down the other still holds the leases; **Kea pair** says which is down).
  A server in the state `backup` is never counted as anybody's working backup: beside a hot-standby pair
  with one member gone the banner is drawn as it is without it.
- **REST and the dashboard.** `GET /api/v1/servers` keeps `ha_state` as Kea's own word (`hot-standby`) and adds `ha_partner_unreachable: true`, for the
  server and inside its `kea6` object; the dashboard's HA widget does not call the server healthy, and draws a server in `partner-down` in the warning color.

---

## DDNS

The **DDNS** page (Network → DDNS) has five tabs: **Status**, **Naming**, **D2 Configuration**, **Verify**, and **Reconcile**. It is where the pipeline is *operated*; its *settings* - the D2 control socket and the DNS provider Jen looks names up on - are under **Settings → Kea → DDNS**, beside every setting that says how Jen reaches Kea (v5.69.0-beta.7).

**Who writes DNS.** Jen writes nothing. Names are written on the Kea host by one of two things:

- **D2** - Kea's own DNS-update daemon, `kea-dhcp-ddns`, when dhcp4's `dhcp-ddns.enable-updates` is on. It sends dynamic DNS updates (RFC 2136) to whatever server D2's own config names, as leases are issued, renewed and released. Jen can read D2's status, configure its forward/reverse zones and TSIG keys, and verify what landed in DNS.
- **A hook script of your own**, loaded through Kea's `libdhcp_run_script.so` (events such as `leases4_committed` and `lease4_renew`) and calling your DNS server's API. Jen does not ship, author or know that script; it reads the hook's log when `[ddns] log_path` points at it.

The **DNS provider** setting (Technitium, Pi-hole, AdGuard Home, or `dig`/`host` over SSH) is only where Jen *reads*: the Status tab's Lookup card, Verify and Reconcile. The same server can be D2's update target and Jen's lookup provider at once. The one thing besides D2 and your hook that writes DNS is the Local DNS Sync plugin, which pushes rewrites to Pi-hole or AdGuard Home from its own target list.

`[ddns] mode` picks what the Status tab reports, and takes one of five values: `provider`, `d2`, `both`, `none` or `hook`. Left out, it is derived and never written back: `d2` when dhcp4 sends updates to D2; else `hook` when a `libdhcp_run_script.so` hook is loaded (Jen cannot see what it writes, and it is not a DNS provider, so the tab says so in those words); else `provider` when a DNS provider is set; else `none` - a fresh install, which the Status tab calls "Not configured" and points at Settings → Kea → DDNS - or `unknown` when Kea's config could not be read at all. It is display-only. The D2, hook and provider rows stay separate facts: a box with D2 on and a hook loaded reads `d2`, and the two-writers warning is its own line. Running a hook and D2 against the same records is an operator choice Jen does not block - it warns instead (Doctor's `ddns-two-writers`, a row and a sentence on the Status tab, a confirmation on the Naming tab), because with both on every lease is written twice by two writers that do not know each other, and D2's DHCID conflict check refuses a name the script wrote.

**Who may change it (7.4.0).** DDNS naming and D2's own file belong to no single subnet: they are the daemons' settings for every subnet. The Naming tab (both families) and the D2 Configuration tab are written only by an admin with access to every subnet. An admin limited to some subnets sees the tab with its values and the sentence "DDNS naming needs access to all subnets." or "D2 configuration needs access to all subnets.", no control that changes anything, and a request made by hand is refused with the same sentence before anything is read or written. The D2 address the Naming form shows is the one Kea holds (127.0.0.1 when the file leaves it out) and is written only when you change it: a save that changed another field leaves the file's `server-ip` as it is.

**What a save writes (7.4.4).** The Naming tab shows one server. A save writes the fields you change to every server that takes changes, and leaves the others as each server has them. A server that has every value already is not restarted. To give two servers one value on purpose where the page shows it already, change the field to another value, save, then change it back and save. If a server's configuration was changed after the page was opened, nothing is written: reload the page.

**What the Naming form refuses (7.4.0).** The D2 port is a whole number from 1 to 65535 (a sign, an underscore or a digit that is not ASCII is refused). The hostname character set is checked in Kea's own dialect, for both families: Kea's regular expressions are POSIX extended ones, not Python's, so a pattern with a `(?` group (`(?i)`, `(?:a)`, a named group, a lookahead), an operator with nothing before it, an unmatched parenthesis, a bracket expression that never closes, a brace that is not a repeat count or a backslash at the end is refused with `hostname-char-set is not a pattern Kea accepts: <construct> is not supported.` (Kea loads such a pattern at the global level, where this form writes it, and then answers no client). Python's own idea of a regular expression is not asked at all: this check is the only one. Kea reads `\d`, `\w` and `\s` as the letters d, w and s, not as classes: such a pattern is saved, with the warning `Kea reads \d, \w and \s as the letters d, w and s. Use [0-9], [A-Za-z0-9_] or a space.`, and the same sentence stands under the field while the file holds one. Turning updates ON over a dhcp-ddns block that holds `max-queue-size` 0 is refused for every server that holds it: the daemon does not start with it, and nothing is written to any server until the line is removed from the file.

**IPv6 (kea-dhcp6).** While IPv6 is on (Settings → Kea), the Naming tab has an IPv4 / IPv6 switch at the top, the same two links the Leases page has; `/ddns?tab=naming&family=v6` is the IPv6 half. It is one page, not two: the IPv6 form reads kea-dhcp6.conf from the active server, shows the same fields (D2 address and port, the naming keys, the qualifying suffix) with kea-dhcp6's own values, and saves to `Dhcp6` only, on every server that takes a change to kea-dhcp6.conf, through the same change set as every IPv6 write (kea-dhcp4.conf and D2's file are not touched). With no such server the form is shown read-only with the sentence that says so. The Status tab gets a second table, dhcp6 → D2, with each server's kea-dhcp6 switch (Enabled, Disabled, or Not read. when Jen could not ask); D2 itself is one daemon for both families, so its zones and TSIG keys on the D2 Configuration tab are shared and do not change, and that tab's reverse-zone hints now include the `ip6.arpa.` zone of each IPv6 subnet you may see whose prefix length is a multiple of 4 (a prefix such as /63 has no single reverse zone and gets no hint). The Health Center, the capabilities row and the Doctor read kea-dhcp6 beside kea-dhcp4: D2 checks run when either sends updates, and the two-writers warning names kea-dhcp6 when it is the one with the hook. When kea-dhcp6 could not be read, the capabilities row names "kea-dhcp4 (kea-dhcp6 could not be read)" and the two D2 checks end with "kea-dhcp6 could not be read.": a daemon that was not asked is never said to be off. Reconcile compares IPv4 records only; while kea-dhcp6 sends updates the page says AAAA records are not compared yet. The Servers must hold the same subnets and pools (a pair or copies): the IPv6 form reads one kea-dhcp6 and writes every server.

### DNS provider (lookups)

Go to **Settings → Kea → DDNS → DNS provider (lookups)** and choose:

| Provider | Description |
|---|---|
| Technitium DNS | Looks names up through Technitium's REST API |
| Pi-hole / AdGuard Home | Looks names up through their APIs |
| DNS via SSH | Uses `dig`/`host` over SSH to the Kea server |
| None (no lookups) | The default - the Lookup card has nothing to ask |

Or set it in `jen.config`:

```ini
[ddns]
log_path     = /var/log/kea/kea-ddns.log
dns_provider = technitium   # technitium, pihole, adguard, ssh, or none (the default)
api_url      = https://your-technitium-server/api
api_token    = your-token
forward_zone = your.domain.com
```

The **Status** tab's Hostname Lookup card queries whichever provider is configured and writes nothing. `log_path` is the log Jen tails on the Kea host: D2's, or your own hook script's.

### D2 mode

D2 needs three things before Jen can manage it: a reachable control socket, at least one forward or reverse zone, and (usually) a TSIG key so BIND/Unbound/Technitium accept the updates as authenticated rather than rejecting them outright.

**1. Point Jen at D2's control socket.** In `ca` connection mode (the default) the Control Agent already proxies D2 alongside dhcp4/dhcp6 — nothing to configure. In `direct` mode, set **Settings → Kea → DDNS → D2 Control Socket** (or `[d2] api_url` in `jen.config`) to D2's own HTTP control socket, conventionally port 53001:

```ini
[d2]
api_url  = http://YOUR-KEA-SERVER:53001
api_user = kea-api
api_pass = your-kea-api-password
```

`api_pass` falls back to `[kea]`'s only when the D2 socket is on the same host as the Kea API (a different host needs its own, or an empty `api_pass =` for a D2 with no authentication); `api_user` is `[kea]`'s on the same host or alongside a password of its own. Additional servers set their own `api_d2_url`/`api_d2_user`/`api_d2_pass` under their own `[kea_server_N]` section.

**2. Enable it on the dhcp4 side.** The **Naming** tab writes `Dhcp4.dhcp-ddns` (the master "send updates to D2" switch, D2's IP/port, and the NCR wire protocol) plus the naming knobs that control what hostname gets sent and how — qualifying suffix, generated-name prefix, conflict-resolution mode, and so on. Saving pushes to every SSH-configured Kea server and restarts dhcp4 on each.

**3. Configure D2's own zones and keys.** The **D2 Configuration** tab reads and writes `kea-dhcp-ddns.conf` directly (via the same helper + optimistic-concurrency guard as every other config edit in Jen — see "Kea Config History" below). Example: a BIND-hosted `lan.example.com` forward zone and its matching `/24` reverse zone, secured with a TSIG key.

On the BIND server, generate a key and allow D2 to update the zone:

```
tsig-keygen -a hmac-sha256 d2-key
```

```
key "d2-key" {
    algorithm hmac-sha256;
    secret "<the base64 secret tsig-keygen printed>";
};

zone "lan.example.com" {
    type primary;
    file "/etc/bind/db.lan.example.com";
    allow-update { key "d2-key"; };
};

zone "0.0.10.in-addr.arpa" {
    type primary;
    file "/etc/bind/db.10.0.0";
    allow-update { key "d2-key"; };
};
```

(A Technitium DNS server's UI equivalent: Zones → Add Zone → Primary, then Zone Options → Dynamic Updates → add the same TSIG key under Settings → DNS → TSIG.)

In Jen's D2 Configuration tab:

1. **TSIG Keys** → Add: name `d2-key`, algorithm `hmac-sha256` (must match what `tsig-keygen` used), paste the same base64 secret. The secret is write-only — Jen never re-displays it after saving, the same way an API key or database password never is. It is written into `kea-dhcp-ddns.conf` in clear text: Kea 3.0 runs that, and Kea 3.2 and later refuses it, so there (and before an upgrade from 3.0) the key is added by hand with its secret in a file: [Credentials in files on the Kea host](#credentials-in-files-on-the-kea-host).
2. **Forward Domains** → Add: zone `lan.example.com.` (note the trailing dot — Kea's own convention, and Jen requires it), key `d2-key`, DNS servers `10.0.0.1:53` (one `ip[:port]` per line — port defaults to 53 if omitted; an IPv6 server needs brackets around the address, `[2001:db8::53]:53`, since a bare IPv6 address can itself end in a colon plus digits — Jen never guesses which trailing digits are a port).
3. **Reverse Domains** → Add: zone `0.0.10.in-addr.arpa.`. Jen suggests this name next to the field for any subnet whose CIDR is a classful `/8`, `/16`, or `/24` — a classless `/25`–`/30` subnet needs its own RFC 2317 delegated zone name, which Jen can't safely guess and doesn't attempt to.

Each Add/Remove pushes to every SSH-configured server, guarded by that server's own current config hash (a stale read elsewhere can't silently overwrite a change made in between), tests the result with `kea-dhcp-ddns -t` before writing, and restarts D2 — exactly the same lifecycle as every other Kea config edit in Jen.

**4. Verify it actually worked.** The **Verify** tab runs `socket.getaddrinfo()`/`socket.gethostbyaddr()` from the Jen host's own system resolver — not from Kea, not from D2 directly — so a green check here means an ordinary client would see the same thing. Type a hostname and/or IP (or use one from an active lease) and Jen shows the forward and reverse results side by side with a ✓/✗ for whether they match what you typed.

### Moving from a hook script to D2

The order that worked on a real box, for a box whose names are written by a `run_script` hook script of your own. Nothing here is automatic: Jen does not read the script and cannot turn it off.

1. **The DNS server first.** Dynamic updates allowed on the forward zone and on every reverse zone, with one TSIG key (see "D2 mode" above for BIND and Technitium examples).
2. **Install and reach D2.** `kea-dhcp-ddns-server` installed on the Kea host; its control socket set up from Settings → Kea → DDNS (the direct-socket button); D2's logger given a file output under `/var/log/kea`.
3. **D2 Configuration tab.** The forward domain and one reverse domain per /24 (a /23 is two), the key on each.
4. **Naming tab, for one lease lifetime.** `ddns-update-on-renew` on and `ddns-conflict-resolution-mode` set to `no-check-with-dhcid`: the script's records carry no DHCID, and D2's default conflict check refuses to touch a name it does not own. Put the mode back to the default after one lease lifetime.
5. **The cut-over, in one dhcp4 edit.** Take the `run_script` entry out of `hooks-libraries` by hand (and check it with `kea-dhcp4 -t`), then turn updates on from the Naming tab (it restarts dhcp4). Never turn updates on with the hook still loaded - that is the two-writers warning, for exactly this step.
6. **Point `[ddns] log_path` at D2's log** (Settings → Kea → DDNS); keep the DNS provider for lookups.
7. **The proof.** The Status tab's D2 counters moving, Health's D2 checks green, Reconcile clean after one lease lifetime. Keep the script and its log until then: they are the way back.

### Reconcile (v5.47.0)

Verify checks one name at a time; **Reconcile** (Network → DDNS → Reconcile) runs the same forward/reverse check over the whole fleet at once — every reservation, then every active lease with a hostname, up to the limit you set (max 1000; each one is a live lookup, and the whole run is bounded — at most 8 lookups run at once and the whole run is capped at 10 seconds; a lookup that has not answered by then is abandoned and shown as `lookup-failed`, so one hung resolver can't hold the page). Runs are single-flight: a second click while one is running gets "a reconciliation is already running" instead of starting more work — you wait, Jen does not. Nothing is written anywhere, to Jen's database or to Kea — this is a read-only report, subnet-restricted the same way every other subnet-scoped page in Jen is.

Each row gets one verdict:

| Verdict | The page shows | Meaning |
|---|---|---|
| `ok` | OK | Forward and reverse both resolve to what's expected. |
| `missing-forward` | No address record | The resolver definitively said the name doesn't exist (NXDOMAIN / no data). |
| `lookup-failed` | Lookup failed | The resolver could not answer — a timeout, SERVFAIL or an unreachable server (v5.49.0-beta.2). This says nothing about whether the record exists; fix the resolver, then run Reconcile again. |
| `wrong-forward` | Wrong address | The name resolves, but not to the IP Jen expects. |
| `missing-ptr` | No reverse record | The resolver definitively said the IP has no PTR record. |
| `wrong-ptr` | Wrong reverse name | The PTR record points to a different name than expected. |
| `stale-ptr` | Stale reverse record | The PTR record points to a name that belongs to a lease that has since expired elsewhere — DNS wasn't cleaned up when that name's lease ended. |
| `multiple-a` | Several addresses | More than one A record exists for the name. Several A records are a legitimate design, so this is informational — review it, don't assume it's wrong. (Named `duplicate-a` before v5.49.0-beta.2.) |

The badges and the rows say the verdict in words (the second column); the name in the first column is what the filter's address and the CSV carry, and it is the badge's tooltip. Filter to one verdict with the badges above the table, or **Export CSV** for the current filter. A mismatched row has **Open Reservation** (or **Open Lease** for a row that came from a lease: Jen's own list, searched by that row's IP) and **re-verify** (jumps to the Verify tab, pre-filled) links; an `ok` row has neither, there's nothing to do.

The Health Center's **DNS/DHCP names match** check (group DDNS) reads the summary from the last time someone ran this page — it never resolves anything itself, so it stays instant like every other Health check. It shows `skip` until DDNS is on and at least one Reconcile run has happened.

### Troubleshooting D2

See `docs/troubleshooting.md` for a table mapping D2's `statistic-get-all` counters (`ncr-error`, `update-error`, etc.) to likely causes — TSIG key mismatches and an unreachable DNS server are the two most common.

---

## Alert Channels — what the page shows and keeps (7.0.0-beta.12 to 7.0.0-beta.14)

**A channel's secret is write-only.** The bot token, the SMTP password, a webhook URL (Slack, Discord or generic: from 7.0.0-beta.13 a generic webhook's URL too, because its token rides in the path or the query), a webhook's header value, the ntfy token and the Pushover user key and API token are never printed back: the page does not carry them at all (it carries only the settings it names - from 7.0.0-beta.13 a key the page does not know is not on it), and the edit form shows *Saved - leave blank to keep* in their place. A webhook or ntfy address typed with a user name and password in it (`https://user:password@host/...`) is refused: put the credential in the header or the token field. A channel whose stored settings cannot be read (a database restored without its key) keeps nothing on a blank: the save is refused with "This channel's stored settings cannot be read, so its secret cannot be kept - enter it again." Leaving such a field blank on an edit keeps the stored value, but only while the channel still delivers to the same place - for e-mail the same server, port and STARTTLS setting, for a webhook the same URL (scheme, host and port), for ntfy the same server. Change the server and leave the password blank and the save is refused with the field named ("The channel's destination changed - enter the secret again."): a stored secret is never carried to a host, a port or a wire you typed anew, and a stored password never goes in clear to a server it was typed for with STARTTLS on. The same rule holds for the Kea, D2 and database passwords (CRED-002).

**A subnet-restricted admin sees only their channels.** An admin whose account is limited to some subnets sees, edits, tests and deletes only the channels whose scope lies inside those subnets; a channel for every subnet, or for a subnet they cannot see, is not on their page and answers "Channel not found." to any action. Such an admin saving a channel must select at least one of their subnets (7.0.0-beta.11). A channel with no subnet scope says so on its card ("Subnet-specific alerts for all subnets"), so a channel a restricted admin saved before 7.0.0-beta.11 can be found and scoped. A channel whose stored scope is damaged (empty, or not a list of subnet ids - something no form writes) receives server-level alerts and no subnet-specific ones until it is saved again; it used to receive every subnet's. From 7.0.0-beta.13 its card says so ("This channel's subnet scope cannot be read, so no subnet-specific alert is delivered to it. Edit the channel and choose its subnets again."), and a subnet-restricted admin does not see it.

**The daily summary goes only to a channel for All Subnets (7.0.0-beta.13).** The summary lists every subnet with its utilization and counts every known device, so a channel limited to some subnets is not sent it: the form refuses Daily summary on such a channel ("The daily summary names every subnet, so only a channel for All Subnets can receive it. Untick Daily summary for this channel."), a subnet-restricted admin is not offered the tick box, and a channel saved with both before this release keeps its other alert types and prints "Not sent to this channel: Daily summary" on its card. To keep receiving the summary, give it a channel for All Subnets. The settings landing page counts the channels the Alerts page lists for the account looking at it, and from 7.0.0-beta.14 the Getting started page counts them the same way.

**An alert goes to the address you saved, and nowhere else (7.0.0-beta.15).** Jen does not follow a redirect when it posts an alert: a webhook, Slack, Discord or ntfy address that answers with one is a failed send, and the alert log says "the address answered with a redirect". Save the address it redirects to. An email channel that uses STARTTLS checks the SMTP server's certificate and name before it sends the password. A server whose certificate is issued by your own CA works once that CA is in the system's trust store on the Jen host (or named by `SSL_CERT_FILE` in Jen's environment); for a server whose certificate cannot be verified, such as a self-signed one, untick **Verify the server's certificate** on that channel, and the connection is encrypted without the check. Without STARTTLS the user name and password travel in clear text, as before. A blank SMTP password is kept only while the server, the port, the wire and the user name are the same; a webhook's header value is kept only for the address exactly as written, its trailing slash included. The SMTP host is a host name or an IP address alone.

**A kept secret stays with its whole address (7.0.0-beta.14).** A webhook's header value and an ntfy access token are kept on a blank only while the address is the same one, its path and query included: `https://hooks.example/team-a` and `https://hooks.example/team-b` are two receivers, and changing one to the other asks for the header value again ("The channel's destination changed - enter the secret again."). Changing the header's name or the ntfy topic does not. A secret the channel works without - a webhook's header value, an ntfy token, an SMTP password - may be left blank when there is nothing stored to keep: a channel changed to another type, or one whose stored settings cannot be read, is saved without it, and after an unreadable one the page names what is empty now. An address typed for a webhook or an ntfy server starts with `http://` or `https://`, and an ntfy server address has nothing after its path (ntfy reads `?auth=` as a credential; the access token has its own field).

**An ntfy address saved with a password in it is not shown (7.0.0-beta.14).** Before 7.0.0-beta.13 the form accepted `https://user:password@ntfy.example`. Such a channel keeps working as saved, but its address is no longer printed on the page: the card says so, and the edit form shows *Saved - leave blank to keep* in the address box. To replace it, enter the address without the user name and password and put an ntfy access token in its own field.

**Settings numbers are bounded both ways.** Every whole-number setting a page writes with a bound (login attempts, lockout minutes, the retentions, the snapshot interval, the stale-device days, the two alert thresholds) is read with the same bound: a value stored past it by an earlier release or by hand is applied at the bound, a value below it at the lower bound (a retention of 0 keeps a history table whole; only the audit log may say 0 for "forever"), and the Security and System pages print the number the server applies, not the stored text.

## Alert Channels — ntfy and Discord

### ntfy Setup

1. Go to **Settings → Alerts & Integrations → Add Channel**
2. Choose **ntfy** as the channel type
3. Enter your ntfy server URL (use `https://ntfy.sh` for the public server, or your self-hosted URL)
4. Enter the topic name (e.g. `jen-alerts`)
5. Optionally set an access token (for protected topics) and priority

No app configuration needed — ntfy delivers to any subscribed device automatically.

### Discord Setup

1. In your Discord server, go to **Server Settings → Integrations → Webhooks → New Webhook**
2. Choose the channel and copy the webhook URL
3. Go to **Settings → Alerts & Integrations → Add Channel** in Jen
4. Choose **Discord** and paste the webhook URL

---

## Migrating from Windows DHCP (v5.24.0)

**Subnets → Import from Windows DHCP** (superadmin only) reads a Windows
Server DHCP export and builds the equivalent Kea config for you to review
before anything is applied.

On the Windows DHCP server:

```powershell
Export-DhcpServer -ComputerName <server> -Leases:$False -File C:\dhcp-export.xml
```

Copy `dhcp-export.xml` to a machine you can reach Jen from and upload it.
Nothing is written to Kea during upload or review — Jen only parses the
file and shows you what it found.

**What maps:**

- Each scope → a `subnet4` with pools carved from its address range minus
  its exclusion ranges, and its lease duration.
- Scope options (routers, DNS, domain name, NTP, NetBIOS, boot server,
  domain search, and the classless static route options, 121 and the
  Microsoft-specific 249) → Kea `option-data`. An option Jen doesn't
  recognize is skipped with a warning rather than guessed at.
- Reservations → added to Kea's host database via `reservation-add` once
  you apply. Only `Dhcp`-type reservations with a real MAC address import;
  `Both`/`Bootp`-type reservations and anything with a non-MAC client ID
  are skipped and listed in the warnings.
- A superscope with two or more scopes actually selected for import
  becomes a Kea shared network; a superscope with only one scope selected
  stays a plain top-level subnet — Kea has no equivalent of a
  single-member superscope.
- Windows policies (the DHCP policy engine used for vendor/user class or
  MAC-based option overrides) become Kea client classes. A policy scoped
  to an IP range within the scope becomes a guard on just the pool
  carved out for that range; a policy with no IP range guards the whole
  subnet instead. A policy combining `Equals` and `NotEquals` conditions,
  or negating more than one condition, can't be expressed as a single
  Kea expression and is skipped with a warning — recreate it by hand
  under **Client Classes** afterward if you need it, and the preview says
  which range or subnet is then imported unguarded. A class whose name
  kea-dhcp4 already has is kept as it is in Kea.
- DHCP options 43 and 150 are written as bytes (`csv-format` false), which
  kea-dhcp4 takes with no option definition of yours. Where your configuration
  defines the option in a way that reads its text, the text is written. For
  option 43 Jen also adds an option definition of type `binary`, when your
  configuration has none: without one kea-dhcp4 sends the bytes only where
  they read as sub-options. Where the configuration uses option 43 for
  sub-options, no definition is added. The Options page writes both options
  the same way.

**What doesn't map** (skipped, with a warning, or simply not read):
IPv6 scopes, DHCP failover/HA relationships (set those up separately —
see [Kea HA Configuration](#kea-ha-configuration)), server-level policies
(only scope-level policies are read), MAC filter allow/deny lists, and
lease state — this is a config migration, not a lease migration.

**Review, then preview, then apply.** The review step lists every scope
with an include checkbox (active scopes are checked by default, inactive
ones aren't) and lets you change the subnet ID or name Jen suggests
before anything is computed. Preview runs `kea-dhcp4 -t` against the
merged config and shows a real diff against what's live right now — apply
is refused if Kea rejects the config. Applying pushes the config, restarts
Kea, adds the queued reservations one at a time (a failure on one
reservation doesn't stop the others — failures are listed at the end),
and registers the new subnets with Jen.

**Every server that takes changes gets the import (7.4.0).** Apply writes the subnets and
the reservations to every server whose write mode is not Read-only, the same set every
other change goes to, in one change: each server's own configuration is tested first.
Preview compares what every server would end with, whether or not the file brings it
(7.4.4): every client class and the order Kea tries them in, every option definition (used
or not, because Kea does not answer a client whose option does not fit its definition), every
subnet of each shared network the import touches, the settings and options in force at those
subnets, and the server-wide settings that decide what a client is given
(`host-reservation-identifiers`, `echo-client-id`, `decline-probation-period`, whether
names are sent to D2, and the like). Each configuration is compared as Kea reads it, not as
it is typed: an option written by its name and the same option written by its code are one
option, one value written as text and as hex is one value, an IPv6 address in capitals is the same
address, a class test with more or fewer blanks is one test (the few spellings Jen compares
as they are written are in `docs/troubleshooting.md`), and a default that Kea writes out is the same as a setting left out.
Where the servers would differ, or one of them cannot take what the rest would, nothing is
written to any and the preview names each server and what differs, with both ways out: make
what is named the same on those servers and preview again, or take a server out of the
import by setting its Write mode to Read-only (Settings → Kea → Write mode), preview again,
and bring that server in line afterward. The preview shows every server's own lines and
changes, and says in one sentence what Jen compared and what it did not. Jen does not
compare the interface of a subnet or shared network (and a subnet's 4o6-interface); a shared
network this import does not touch, and a subnet that is neither in such a network nor in
the file; the reservations of the global level while no compared subnet has
reservations-global on and no server has early-global-reservations-lookup on; the hook
libraries; the lease and host databases, so reservations kept in a database; the interfaces, control sockets,
loggers, server tag, server identifier and data directory; the D2 connection of dhcp-ddns
apart from enable-updates; multi-threading, dhcp-queue-control, parked-packet-limit,
expired-leases-processing, sanity-checks, the statistics settings, config-control and
dhcp4o6-port; comments, and the user-context at the top of the configuration. A line says
when an object a server has now is replaced by the file's. With one server too, reservations kept in Kea's configuration file are checked
before anything is written: a file that reserves one client or one address twice is named.
A server that then refuses the write or does not restart puts the others back. The preview,
the confirmation and the upload page name the servers. Apply writes only to the servers its
preview confirmed, and only what that page showed: when a server has changed (another write
mode, another address or configuration file, a server added or removed), or the upload was
previewed again in another tab, nothing is written and the page says so; preview again.

**If reservations could not be added,** the subnets stay written and the reservations
wait, for 30 minutes from the last step you took with the import, on **Subnets → Waiting
imports** (linked from the result page and from the upload pages), which lists them and has
a button that adds them and one that discards the import. This is so after a restart that
failed with a single target (with two or more, a failed restart puts every server back and
nothing is written), and after a hosts database that refused some of them. Where the
reservations go into Kea's configuration file, adding them asks that every server a change
goes to still has the imported subnets; a file you edited to fix the restart is no reason
to refuse. Previewing or applying the same upload again does not discard them. An account
holds at most five imports at a time: the oldest one that wrote nothing is forgotten to
make room, and with five waiting a new upload is refused. A waiting import is kept in Jen's
memory, so a restart of Jen forgets it, and **re-importing the export is not a way to
recover:** the importer skips any scope whose CIDR already exists in Kea before it reaches
that scope's reservations. Add the missed reservations by hand (Subnets → the subnet →
Reservations) if you miss the window.

**Validated against a real `Export-DhcpServer` file** (two scopes, 57
reservations, per-reservation options). Exclusions, superscopes,
policies and options 121/249 are still only exercised by a
hand-authored fixture — read the preview diff before you apply.

---

## Migrating from ISC DHCP (dhcpd.conf) (v5.37.0)

**Subnets → Import from ISC DHCP** (superadmin only) reads an ISC
`dhcpd.conf` and runs it through the same review → preview → apply
wizard as the Windows importer above. Copy `/etc/dhcp/dhcpd.conf` off
the old server and upload it; if it uses `include`, paste the included
files into it first — includes are not followed. You can add
`/var/lib/dhcp/dhcpd.leases` too: it is read only so the review page
can say how many active leases sit in the ranges you are importing.

**What maps:**

- Global `option` statements → Kea global `option-data` (on by default
  on the review page, because a dhcpd.conf's global options are
  inherited by every subnet exactly as Kea's are). `default-lease-time`
  → `valid-lifetime`, inherited down from global and `shared-network`
  the way dhcpd inherits it; dhcpd's own default (12 hours) applies when
  none is set.
- `subnet A netmask M { … }` → a `subnet4`. Every `range` becomes a pool
  (adjacent ranges are merged); `range dynamic-bootp` is treated as a
  plain range. A subnet with no range is imported without pools
  (reservations only). The comment on the line above a `subnet` is used
  as its name — `# Office LAN` — so name your subnets there.
- `shared-network N { … }` → a Kea shared network of the same name.
- `host H { hardware ethernet …; fixed-address …; }` → a reservation
  (`option host-name` names it, else the host declaration name). Hosts
  declared outside a subnet are placed by their address; options set
  directly on a host, or in an enclosing `group { }`, travel with the
  reservation, and so do `next-server` and `filename` (the host's own,
  else its group's), as the reservation's `next-server` and
  `boot-file-name`. A second reservation of one MAC, or of one address
  (unless kea-dhcp4 has `ip-reservations-unique` false), is left out and
  named.
- `class "C" { match if …; }` → a client class, for the forms Jen's
  class builder can express: `option vendor-class-identifier = "X"`,
  `substring(option vendor-class-identifier, 0, n) = "X"` (a prefix),
  the same on `user-class` and `host-name`, `hardware = 1:MAC`,
  `substring(hardware, 1, 6)` (MAC) and `substring(hardware, 1, 3)`
  (OUI), `option dhcp-client-identifier`, `option agent.circuit-id` /
  `agent.remote-id`, joined by `and` or `or` (one kind per class) and
  optionally wrapped in `not (…)`. Options and `filename` inside the
  class become its option-data.
- A pool's `allow members of "C"` guards that pool with C. `deny members
  of "C"` guards it with a generated `not_C` class (`not member('C')`);
  several `allow` lines become an `A_or_B` class. A class a guard names, and
  the classes it is made of, are written even when you untick the class
  checkbox. When one of them cannot be written, the pool is imported
  unguarded and the preview says which. A class whose name kea-dhcp4
  already has is kept as it is in Kea, and a guard then means Kea's class.
- `next-server` and `filename` on a subnet → Kea's own `next-server` /
  `boot-file-name` subnet fields.
- `option rfc3442-classless-static-routes` (and the `ms-` spelling) in
  dhcpd's decimal-byte form → option 121, decoded.

**What doesn't map** — every one is a warning with its source line
number on the review page, never a silent drop: option definitions
(`option foo code N = …`) and option spaces, `include`, `failover peer`
(set up Kea HA instead — see [Kea HA Configuration](#kea-ha-configuration)),
`if` / `elsif` / `else` blocks, `subclass` and `match` without `if`,
`spawn with`, regex (`~=`) matches, OMAPI, DDNS statements (`key`,
`zone`, `ddns-*` — configure dynamic DNS on the DDNS page), pool-level
options and lease times (Kea pools carry neither), `deny
unknown-clients` (guard the pool with Kea's built-in `KNOWN` class
afterward), `max-lease-time` (Kea's `valid-lifetime` is fixed; set
`max-valid-lifetime` by hand if clients may ask for longer), hosts
identified by `dhcp-client-identifier` rather than a MAC, hosts whose
`fixed-address` is a hostname or in no declared subnet, `deny booting`
hosts, a `filename` for one host that is longer than 127 characters or
not ASCII, the renewal and rebinding times of a host or a class and those
set for the whole server, and a `group`'s `default-lease-time` for its
hosts (a Kea reservation has no lease time). Server tuning knobs with
no Kea equivalent (`log-facility`, `ping-check`, …) are collapsed into
one summary line. A `dhcpd6.conf` has an importer of its own from 7.4.0-beta.4, with IPv6 on (the next chapter).

**Leases are never imported** — this is a config migration. Kea starts
with an empty lease database; clients keep the address dhcpd gave them
until their lease's renewal time, then ask Kea, which hands out a fresh
lease from the same pool (a reservation keeps its fixed address). The
only visible effect is that a client may change address once, at
renewal, if its old one is taken first. If you need to keep addresses
stable through the cutover, shorten `default-lease-time` on dhcpd a day
before switching so every client renews quickly afterward.

Review, preview and apply behave exactly as for the Windows importer
above, including the every-server rule and the waiting imports page.

---

## Importing IPv6 into kea-dhcp6 (dhcpd6.conf and Windows DHCPv6) (v7.4.0)

With IPv6 switched on, the Subnets page offers a superadmin two more
buttons: **Import from ISC DHCPv6** and **Import from Windows DHCPv6**. Both run the wizard
the IPv4 importers run, with the same five steps (upload, review, preview, apply, and the
retry of the reservations after a restart that failed), the same superadmin and recent
sign-in gates, and the same promise: nothing is written before Apply, and Apply writes
exactly the configuration the preview tested with `kea-dhcp6 -t` on the server it names.
With IPv6 off the buttons are not shown and the pages do not exist (404); nothing changes
for an IPv4-only install, and the IPv4 importers read a file as they always did.

Subnet IDs are IPv6 subnet IDs: the review page suggests the next free ones of kea-dhcp6
and of Jen's `[subnets6]`, an IPv4 subnet with the same number is no obstacle, and the
subnets you import are added to `[subnets6]` the way the IPv6 subnet pages add them. A
subnet whose prefix kea-dhcp6 already has, or overlaps, is skipped and said, and an ID
kea-dhcp6 already gives to another prefix is refused on the review page. The review page
has an optional **Interface** column: kea-dhcp6 picks a subnet for a client that is not
behind a relay by its interface, so set it if the Kea host is on the clients' own link.
Like the IPv4 import, the import goes to every server that takes changes. A global
option or a client class kea-dhcp6 already has under that code or name is kept as it is.

Reservations are written where kea-dhcp6 keeps reservations on your install: into its
hosts database through its own command, or into its configuration file. One difference
between the two: a reservation's own options are written to the file, and are not
written to a hosts database (the preview says how many will be left out).

### An ISC dhcpd6.conf

Upload the file `dhcpd -6` runs on (often `/etc/dhcp/dhcpd6.conf`). `include` is not
followed, and `dhcpd6.leases` is not read.

**What maps:**

- `subnet6 prefix/length { … }` → a `subnet6`, named by the comment on the line above it.
- `range6 low high;` and `range6 prefix/length;` → address pools.
- `prefix6 low high /length;` → prefix delegation pools. Kea's pool is one block, so a
  range that is not one block becomes the fewest blocks that hold exactly its prefixes.
- `host` with `host-identifier option dhcp6.client-id` (a DUID) or `hardware ethernet`,
  and `fixed-address6` and/or `fixed-prefix6` → a reservation, placed in the subnet its
  address lies in (or, for a prefix alone, the subnet whose delegation pool holds it, or
  the `subnet6` it is written inside). A host with both identifiers is imported by its
  DUID. For a host known only by `hardware ethernet`, kea-dhcp6 learns the address from
  the DUID or the link-local source (`mac-sources`); check that such clients match.
- `option dhcp6.*` for the options Jen's IPv6 option table holds: name servers, domain
  search, SIP servers and domains, NIS and NIS+ servers and domains, SNTP servers,
  information refresh time, preference, unicast, the two time zone options and the boot
  file URL. Global options are inherited by every subnet, as Kea's are.
- `default-lease-time` → `valid-lifetime`, `preferred-lifetime` → `preferred-lifetime`,
  `max-lease-time` → `max-valid-lifetime`, `option dhcp-renewal-time` and
  `option dhcp-rebinding-time` (the names dhcpd reads T1 and T2 from) → `renew-timer` and
  `rebind-timer`, each inherited from global and `shared-network` the way dhcpd inherits
  it. Those a `group` sets reach its subnets; a Kea reservation has no lifetime, so a
  group's lifetimes for its hosts are named and not imported. Where the file sets none, dhcpd's own defaults are written (12 hours valid,
  five eighths of that preferred) and a warning says so.
- `shared-network N { … }` → a shared network of that name, when two or more of its
  subnets are imported.
- `class "C" { match if … }` on `option dhcp6.client-id`, whole or its leading bytes
  (`substring(option dhcp6.client-id, 0, n)`), joined by `and` or `or`, optionally in
  `not (…)` → a client class. `pool6 { allow members of "C"; … }` guards its address
  pools and its delegation pools with C; `deny members of "C"` guards them with a
  generated `not_C`. A class a guard needs is created even with the class box unticked.

**What does not map** is a warning with its line number on the review page, never a silent
drop and never a guess: `range6 … temporary` (Kea has no temporary-address pool), any
`option dhcp6.*` outside the table above, DHCPv4 options and IPv4 `subnet` blocks in the
file, option definitions and option spaces, `option dhcp6.rapid-commit` (in Kea it is the
subnet's own `rapid-commit` setting), a class that matches on
anything but the client's DUID, a pool that names such a class (imported unguarded, and
said), `host-identifier` by a relay option, a host with no address in any `subnet6` of the
file, `include`, `if` blocks and DDNS statements.

Jen's test suite reads three `dhcpd6.conf` files that a real `dhcpd -6 -t`
(ISC DHCP 4.4.3-P1) accepted, and the configuration Jen makes of each was accepted by
`kea-dhcp6 -t` of Kea 3.0.5, 3.2.1 and 3.3.4.

### The IPv6 section of a Windows export

Upload the XML that `Export-DhcpServer` wrote (the file the IPv4 import takes; this page
reads its `<IPv6>` section).

> **Not yet checked against a real server.** The DHCPv6 import was built from Microsoft's
> published format and has not yet been checked against an export of a real server with
> IPv6 scopes. The upload page, the review page and the preview all say so. Read the
> preview before you apply. If a scope is missing from the review page or is read
> wrongly, stop there: nothing has been written.

**What maps:** each IPv6 scope → a `/64` `subnet6` (a Windows DHCPv6 scope is always a /64)
with one pool, the whole prefix minus the scope's exclusion ranges; the scope's preferred
and valid lifetimes, with T1 and T2 where the export gives them; the scope's Preference →
option 7; server and scope option values for the options Jen's IPv6 option table holds;
reservations by DUID. An inactive scope is listed unticked.

**What does not map**, each one a warning: the IAID of a reservation (Kea reserves for the
DUID alone, so two reservations of one DUID with different IAIDs become one reservation
with both addresses), options held for a vendor or user class, option codes outside
Jen's table, class registrations, a reservation whose DUID Kea does not take or whose
address is outside its scope, and leases. Windows DHCPv6 has no prefix delegation to
import.

## Single sign-on (OIDC) (v5.25.0)

**Settings → Access & Security → Single Sign-On** (superadmin only) lets
users log in through an external OpenID Connect provider — Authentik,
Keycloak, Entra ID, Okta, or anything else that speaks OIDC — with a
role mapped from a claim. Local accounts keep working exactly as before;
this is an additional login path, not a replacement.

### Setting it up

1. Register Jen as an OIDC client (a "confidential client" / "web
   application") at your IdP, with the redirect URI
   `https://your-jen-host/login/oidc/callback`.
2. On Settings → Access & Security, tick **Enable single sign-on** and
   fill in:
   - **Issuer URL** — your IdP's issuer, e.g.
     `https://authentik.example.com/application/o/jen/`. Jen reads
     `<issuer>/.well-known/openid-configuration` for everything else.
     Must be `https://` (an `http://127.0.0.1`/`localhost` issuer is
     allowed only for local testing).
   - **Client ID** / **Client Secret** — from the IdP's client
     registration. The secret is write-only, same as every other
     password field in Jen: it's never shown again, and leaving it
     blank on a later save keeps the existing value - while the issuer
     (its path included: another realm or tenant on the same host is
     another issuer) and the client ID stay the same. Change either one
     and Jen asks for the secret again (7.0.0-beta.14). A change to the
     issuer, the client ID or the client secret takes effect when Jen
     restarts; the page says so when it saves.
   - **Role Mapping** — `role=claim-value[,claim-value...];...`, e.g.
     `superadmin=jen-superadmin;admin=jen-admin;viewer=jen-viewer`. The
     right side names group(s)/claim value(s) at the IdP, not a Jen
     concept — create groups (or an equivalent claim) there with those
     exact names, or change the mapping to match names you already
     have. A user who belongs to more than one mapped group gets the
     highest-privilege one.
   - **Default Role** — used when a user's groups match nothing above.
     Set to **None** to deny login outright for anyone with no mapped
     group, rather than quietly handing out Viewer to every employee at
     the organization.
3. Save. The **Sign in with SSO** button appears on the login page
   immediately — no restart needed.

### Provider examples

**Authentik** — create a group per role (`jen-superadmin`, `jen-admin`,
`jen-viewer`), assign users to them, and add a `groups` scope mapping to
the application so the ID token/userinfo carries a `groups` claim listing
group names. Role Mapping: `superadmin=jen-superadmin;admin=jen-admin;viewer=jen-viewer`.

**Keycloak** — use Keycloak's realm or client roles, and add a "Group
Membership" or "User Realm Role" protocol mapper to the client so the
token exposes a `groups` (or `roles`) claim. If you map realm roles
instead of groups, set **Role Claim** to `roles` and point the mapping
at your role names instead.

**Entra ID (Azure AD)** — by default Entra sends `groups` as GUIDs
(object IDs), not display names, unless you configure the app
registration's optional claims to emit group names — Role Mapping
accepts either, it's just matching strings, but a GUID-based mapping is
harder for a human to audit later. Configuring "Emit groups as role
claims" or adding the `groups` optional claim with the `sAMAccountName`
or `NetbiosDomainAndSAMAccountName` group type gets you readable names.

### The linking rules

A repeat login is matched **only** on the IdP's `sub` claim — never on
username or email, both of which can be reassigned or reused at most
IdPs over time. First login for a new `sub`: if **Automatically create
an account** is on, Jen creates one (username sanitized from the
`preferred_username` claim, falling back to `email` then `sub` if that
doesn't pass Jen's username rules) with a random, immediately-discarded
password and the mapped role. If a *local* account already has that
username, the login is refused with "an account named X already exists
— ask an admin to rename it or link it" — Jen never auto-suffixes or
guesses; ambiguity here is worse than a refusal. The sanctioned way to
convert an existing local account is the **Link to SSO** action on the
Users page (edit a user → enter their external ID / `sub` claim by
hand, confirmed out of band) — from that point on it behaves exactly
like an auto-created account. That includes its subnets: the link itself
changes none, but the account's first sign-in through the identity
provider sets them, to the subnets its groups map to under **Subnet
Mapping** and to every subnet when no mapping is set. For an account
that is restricted to some subnets when it is linked, the confirmation
and the message after the link say so, and the audit row (`LINK_SSO`)
records the subnets it was restricted to.

On every subsequent login, an OIDC user's role is recomputed from
their current groups and overwritten if it changed — Jen doesn't trust
a role assigned to them locally to still be correct. Subnet access is
similarly recomputed on every login: from **Subnet Mapping** (below)
when it is configured, and to every subnet when it isn't, whatever the
account was restricted to locally before it was linked.

### Subnet Mapping (v5.46.0)

By default, SSO logins are subnet-unrestricted — the same as before
this setting existed. To scope IdP groups to specific subnets, fill in
**Subnet Mapping** on the same Single Sign-On card:
`group:subnet-id[,subnet-id...]|*;...`, for example
`network-iot-admins:30,31;network-all:*`. The left side is a group/claim
value from the same claim **Role Claim** already reads; the right side
is either a comma-separated list of subnet IDs (see each subnet's
numeric ID on the Subnets page) or a bare `*` for every subnet. A field
below it previews what the current text would resolve to against your
actual subnets as you type — no round trip, and nothing is saved until
you click Save.

This is applied on every login, after role mapping: a user whose groups
match one or more mapped entries gets the union of those subnets (or
unrestricted access outright if any matching group is `*`). A user
whose groups match **nothing** in the mapping gets **no subnet access
at all** by default — set **When no group matches the Subnet Mapping**
to **Leave unrestricted** if you'd rather that case fall back to full
access instead of a deliberately locked-out account. Subnet Mapping
never affects a local account, only SSO logins, and leaving the field
blank (the default) disables the whole feature — no existing SSO
deployment's access narrows the moment this box is upgraded to a
version that has this field.

### What's different for an SSO-managed account

- **No local password.** The Users page hides the password-reset
  fields and disables the role selector (with a note explaining why)
  for a linked account — its role comes from the IdP, and its password
  was never meant to be used. Its **Subnet Access** is not edited
  there either: the identity provider sets it at every sign-in
  (Subnet Mapping, above), so the Edit User dialog shows a sentence
  saying so where the subnet checkboxes would be, and a save keeps
  the subnets the account has. A local `/login` attempt for that
  username is refused with the same generic "invalid username or
  password" message a wrong password gets, so the login form can't be
  used to figure out which accounts are SSO-managed.
- **No Jen MFA.** The IdP owns multi-factor authentication for its own
  users; Jen's MFA enrollment page shows "managed by your identity
  provider" instead of offering to enroll a factor Jen would never
  actually check.
- **Confirming your identity for sensitive actions (v5.28.0).** A
  handful of routes (MFA management, a masked config-history download)
  require a "recent" login and bounce you to a confirmation step
  otherwise. For a local account that's a password (and TOTP/backup
  code, if enrolled) re-entry; an SSO-managed account has no usable
  local password to enter, so it's sent through a fresh sign-on round
  trip with your IdP instead (`prompt=login`, so the IdP can't just
  silently re-assert an existing session) — confirming the SAME
  identity is still behind the keyboard without ever re-running role
  mapping or creating a new session.
- **Deleting** an SSO-managed account works the same as any other.

### The local login form

**Keep the local username/password form on the login page** stays on
by default — SSO is additive. Unchecking it hides the password form
entirely, but `/login?local=1` always works regardless, as a
break-glass path if the IdP is ever unreachable.

### Behind a reverse proxy

If Jen sits behind a proxy that changes the externally-visible URL (a
different hostname, or terminating TLS in front of a plain-HTTP Jen),
set `[server] trusted_proxies` (see "Configuration File Reference →
Behind a reverse proxy" above) so Jen computes the right scheme/host
for its own redirect URI. If that still doesn't match what your IdP
expects, set **Redirect URI** explicitly to override it.

### Logout

Signing out of Jen only ends the Jen session — it does not sign you out
of the identity provider (no RP-initiated logout). If your IdP session
is still active, visiting `/login/oidc` again will sign you straight
back in.

### Not covered

SAML and LDAP providers, SCIM provisioning, RP-initiated logout, and
API keys via OIDC are all out of scope for this release.


## Icons (v5.50.0)

The interface draws its icons from one inline SVG sprite of
[Lucide](https://lucide.dev) icons (ISC license, `static/icons/LICENSE`).
They take their color from the surrounding text, so they follow the
light and dark themes, and they need no extra request and no change to
the Content-Security-Policy.

- In a template call `{{ icon("pencil") }}`; add a class with
  `{{ icon("pencil", "ico-muted") }}` and a spoken label for an icon with no
  text beside it with `{{ icon("pencil", label="Edit") }}`. A name that is not
  in the sprite renders nothing, and `tests/test_icons.py` fails on any
  such name before it ships. `icon` is a Jinja global
  (`jen/services/icons.py`), so it also works inside HTMX partials.
- Inside a `{% block scripts %}` region write the inline form instead:
  `<svg class="ico" aria-hidden="true"><use href="#i-pencil"></use></svg>`.
- **To add an icon:** save the Lucide SVG as `static/icons/src/<name>.svg`,
  run `py tools/build_icon_sprite.py` to regenerate `templates/_icon_sprite.html`,
  and commit both. A test refuses a sprite that differs from its sources.
- `tools/replace_emoji_icons.py` with `tools/icon_map.json` is the one-off
  emoji-to-icon converter used for the initial swap.
- **No emoji in the UI.** `tests/test_icons.py` scans `templates/`,
  `jen/routes/` and `static/js/` for pictographic characters. The allowlist
  holds only content that is not chrome: device-type badges on the Devices
  page and the alert channels' test messages.
- Default alert messages open with one of four glyphs, each with one meaning
  (shown as a legend on Settings → Alerts): critical, warning, recovered,
  information. Templates an operator customized are never rewritten.

# Upgrading from 7.2.0

Everything below changed since v7.2.0 — the baseline this page is
written from; v7.2.1 and v7.2.2 are the stable releases after it, and
their sections are below — that you'd actually notice or need to know
about when you upgrade. Run `sudo ./install.sh` on the new tarball (or use the in-app
updater) the normal way; nothing here needs a manual step beyond what's
called out explicitly. See `docs/runbooks.md` for step-by-step
procedures, and `CHANGELOG.md` if you want the full detail behind any
item below. The previous page, covering everything since 7.1.0 through
the 7.2.0 baseline, is archived at
[`docs/release-history/upgrading-7.1.0-to-7.2.0.md`](release-history/upgrading-7.1.0-to-7.2.0.md).

## 7.3.0-beta.8: a plugin is told every reservation or gets an error, and DNS sync and Presence follow no redirect

One step (7.3.0-beta.8). No migration, no helper build, no sudoers line.

**1. Update DNS sync and Presence if you installed them from the registry** (dns-sync 1.2.1, presence 1.3.1). The copies inside Jen are these releases. Update Jen first.

**2. A DNS server or a Presence endpoint that answers with a redirect is now a failure.** "The DNS server answered with a redirect (HTTP 302). Jen does not follow a redirect: check the server's address." If the address you saved is `http://` and the server sends every request on to `https://`, save the `https://` address under the plugin's settings. Before, the request was sent again to wherever the answer pointed, with its sign-in. This is in every earlier release of the two plugins too, on 7.2.2 as well.

**3. Where reservations are in Kea's MySQL database AND in Kea's configuration file, a plugin's reservations fail while Kea does not answer.** 7.3.0-beta.7 gave the plugins the database's reservations alone, and DNS sync removed the DNS records of the file's reservations. DNS sync now stops that sync and changes nothing until Kea answers; the same holds after a restart of Jen until Kea has answered once. Where the configuration file holds no reservation, nothing changes.

**4. DNS sync stops on IPAM entries or a saved subnet selection it could not read.** A database error on IPAM Lite's table was read as "no entries", and a damaged saved selection as "no subnets"; each removed records. The server's row says "Jen could not read Kea's leases or reservations or IPAM's entries, so nothing was changed", or "This server's saved subnet selection could not be read. Open the server, choose its subnets again and save."

**5. Presence asks once for all the clients it follows,** and marks nobody away while Kea's leases cannot be read.

Scripts: the DNS sync sentence of 7.3.0-beta.7 gained "or IPAM's entries". Plugin authors: `leases4_of_macs`, and `"kea_stores": []` for a plugin that reads nothing of Kea's (`plugins/README.md`).

## 7.3.0-beta.7: the plugins read Kea's leases and reservations through Jen

One step (7.3.0-beta.7). No migration, no helper build, no sudoers line.

**1. Update the plugins you installed from the registry.** All seven bundled plugins have a new release: dns-sync 1.2.0, ipam 1.9.0, network-discovery 1.4.0, presence 1.3.0, switchport 1.1.7, watchdog 1.2.0, wol 1.3.0. The copies inside Jen are these releases. A copy installed from the registry is updated under Settings, Plugins. Update Jen first: the six that read Kea's data need this beta, and on an earlier beta of 7.3.0 they install and then log an import error on each read.

**2. Where Jen reads Kea's leases or reservations from Kea itself, the plugins now show them.** IPAM, Network discovery, Watchdog, Wake-on-LAN, DNS sync and Presence asked Kea's MySQL tables and found nothing there. They ask Jen now.

**3. Where everything is in Kea's MySQL database, the plugins also see a reservation kept in Kea's configuration file.** DNS sync sends a record for it; IPAM and Network discovery show it as reserved; Watchdog and Wake-on-LAN list it, a global one included. Where one client is reserved in both, the file's reservation is the one Kea uses, and DNS sync replaces the database row's record with the file's hostname. If you keep reservations in the file and did not want them in DNS, look at DNS sync's preview before the next push.

**4. DNS sync stops a sync it could not read the leases or reservations for.** Before 1.2.0 a failed read was taken as "no records wanted", and the sync removed every record it had put on the DNS server. The server's row now says "Jen could not read Kea's leases or reservations, so nothing was changed", and the failure alert is sent. Presence, IPAM and Network discovery already refused to decide from a failed lookup; the pickers of Watchdog and Wake-on-LAN show no reservations and log a warning.

**5. A plugin that still reads Kea's MySQL tables itself is marked.** The Plugins page shows "reads Kea's MySQL tables" beside it, and Health has a new row, "Plugins read Kea's data through Jen". Both appear only where Jen reads a half of Kea's data from Kea. The plugin still runs; what it shows of leases and reservations can be empty there. This is about a plugin that is not one of the seven.

**6. Corrected in 7.3.0-beta.8:** this item said that a reservation in Kea's configuration file with an option of its own no longer makes Jen read the file as edited by hand. Jen never did that. The change of 7.3.0-beta.7 only shortens the sentence that names a difference between the file and the running configuration.

Scripts: `/health-center/data` has one more row, id `plugin_stores`.

## 7.3.0-beta.6: a restart Kea did not survive is rolled back, an Edit of a database reservation is one command, and the restore acts on the hosts database only

One step (7.3.0-beta.6). No migration, no helper build, no sudoers line. An install whose every reservation and lease is in Kea's MySQL database and that keeps none in Kea's configuration file has nothing to do, and sees item 1 below (and item 3, which 7.3.0-beta.5 already did).

**1. Every restart in File mode takes about three seconds longer.** After a restart Jen asks the unit's state at 1, 2 and 3 seconds, and a restart is a success only when the unit is active at all three. A Kea that starts and then falls over (a configuration that `kea-dhcp4 -t` accepts and the daemon refuses, such as a MySQL database with no backend hook) is now a failed change: every server is put back on the configuration it had and restarted, with "did not stay running after the restart". Before, Jen said "Kea restarted" and kept the change. The rollback's restart waits about eleven seconds, because the unit has used systemd's start limit. A Jen that has just started also waits before its first restart, for the first eleven seconds of its life. The wait is shown on Restart Kea, a Config history restore, the Windows import and a certificate rotation, as it is on a change. If the unit cannot be asked, the change says "Jen could not ask whether Kea stayed running after the restart" and goes on.

**2. An Edit of a reservation in Kea's hosts database is refused when Kea holds two reservations at that address in the subnet.** The Edit is now one `reservation-update`, and Kea's own update removes a row it then refuses to write; the page says "Kea holds two reservations for <address> in this subnet. Kea would refuse to write this one back, and it would be lost: remove one of the two first." Delete one of the two on the Reservations list and edit the other. With `ip-reservations-unique: false` there is no refusal. A script that edits a reservation through the form sees this answer instead of the old delete and add.

**3. On the usual install with Kea stopped, a release of a lease is refused** ("Jen could not tell whether this client has a reservation: ..."). 7.3.0-beta.4 deleted the lease by SQL, and the notes of 7.3.0-beta.5 did not say that this changed. Start Kea and release again.

**4. The restore of a `kea-api` file acts on Kea's hosts database only, and says "not known".** A client that is also reserved in Kea's configuration file keeps that file entry and the database row is restored beside it. A reservation for which Kea stopped answering is counted as "not known" in the result and its line says to restore the file again: a reservation that is already there is skipped. The audit entry carries the restore's counts.

**5. A starter `kea-dhcp4.conf` that names a MySQL database lists Kea's MySQL backend** (`libdhcp_mysql.so`). On Kea 3.2 and later the starter still cannot be used with the direct control socket (Kea refuses its clear-text password at the test); the page shows the refusal and keeps "Write this config" disabled.

**6. Smaller.** A second client at one address can be added to the configuration file where Kea's `ip-reservations-unique` is `false`, and the Configuration Doctor and Health stop failing it. The Reservations list is slow where reservations are in both Kea's MySQL table and its file (125 ms a page at 10,000 reservations, 1.7 s at 100,000): keep them in one place above about 10,000. A recovery bundle holds no Kea reservations of a hosts database; back those up separately. If Kea is `failed` with `start-limit-hit`, the unit to reset on ISC's packages is `isc-kea-dhcp4-server`: the commands in the notes of 7.3.0-beta.5 had the two names the wrong way round.

**Scripts.** The REST timeline carries `"incomplete": true` and `"warning"` when the reservation could not be read; the changed words are listed in the CHANGELOG entry under "Words a script may match".

## 7.3.0-beta.5: Kea is not restarted too often, an HA pair is handled as a pair, and no Kea database means an export

One step (7.3.0-beta.5). No migration, no helper build, no sudoers line. An install whose every reservation and lease is in Kea's MySQL database has nothing to do, and sees one difference: item 2 below.

**1. A server in File mode no longer stops Kea with a run of reservation saves.** If you run 7.3.0-beta.4 with a server in File mode and keep reservations in Kea's configuration file, six saves in ten seconds could leave Kea `failed` with no DHCP. Jen now sends at most four restarts to one daemon of one server in eleven seconds; a fifth waits and the change says so. If Kea is already `failed` with `start-limit-hit`, run `sudo systemctl reset-failed isc-kea-dhcp4-server` and then `sudo systemctl start isc-kea-dhcp4-server` on the Kea host (that is the unit of ISC's packages; the distribution's own, older Kea package calls it `kea-dhcp4-server`).

**2. An Add that repeats an address or a client is refused.** The Add form and the REST create now refuse an address, or a client, that already has a reservation in the same subnet, whichever store holds it. The form shows a field error and REST answers 409. A script that relied on Kea being asked, and on Kea's answer, sees this answer first. The CSV import already did this.

**3. A page that cannot read the file's reservations says so.** If Kea does not answer for a moment, a delete, a release, an import, a subnet delete and the alerts' stale pass now refuse or skip with the sentence, where 7.3.0-beta.4 acted as if the file held none. Search, the dashboard's stats and the REST list and stats show what they have and say the file's reservations are missing (`"incomplete": true` and `"warning"` in REST). The CSV export and DDNS Reconcile refuse when Jen last saw reservations in the file. Investigation and the Configuration Doctor say "could not be read" where they said "No reservation" or "No findings".

**4. If you run two Kea servers as an HA pair and read leases from Kea itself:** a release now deletes the lease on both servers (Kea's HA never copies a lease command to the partner, and a sync brings a deleted lease back), and says which server did not answer. Health has a new check, "Kea pair". A configuration change is applied to one server, and the next server waits until the first is back in its HA state, for at most 15 seconds. The lease list is still one server's; Health warns when both servers say the other is down.

**5. If your Kea has no MySQL database,** Settings, Databases has an export of Kea's hosts database (`kea-api`), the scheduled backup takes it, and a restore sends each reservation to Kea. If Kea keeps its reservations only in its configuration file, the export says so and the backup skips the Kea part with one line. Migrating Kea's database, the identifier repair, restoring a table export and exporting the lease table say why they are not there, and Health has no row for the Kea database check.

**6. A starter `kea-dhcp4.conf` from the authoring page writes a lease file** when `[kea_db]` has no host, with the three command hooks. With a host it writes what it did before.

**Scripts.** The changed words are listed in the CHANGELOG entry under "Words a script may match": the REST `incomplete` and `warning` fields, the 409 and 400 sentences of a create, the release sentence and the audit endings `Servers=` and `NotReached=`, the Health check `kea_pair`, and the export kind `kea-api`.

## 7.3.0-beta.4: reservations wherever Kea keeps them

One step (7.3.0-beta.4). Migration 43 runs by itself. No helper build, no sudoers line. An install whose every reservation is in Kea's MySQL database has nothing to do.

**Reservations in Kea's configuration file now show in Jen.** If your Kea has reservations in its configuration file, they appear on the Reservations list with a "config file" badge after the upgrade, are counted on Subnets and the dashboard, and their clients are marked as reserved. Nothing was added to Kea: Jen did not show them before. If the same client is reserved in the file and in the database, Kea uses the file's, and the list marks the database one "not used by Kea".

**Saving a reservation that is in the configuration file applies Kea's whole configuration.** Kea answers no DHCP request while it does: a moment on most networks, about half a second with 50,000 leases. On a server in File mode it restarts Kea. The form says which before you save. Reservations in a hosts database are written as before and pause nothing.

**An install with no Kea database** has working Reservations pages now. New reservations are written to Kea's configuration file through Config history, so each one is a revision you can put back.

**CSV import** now goes through Kea row by row on an install with a hosts database (it wrote Kea's table directly), so it needs the host commands hook, as adding one reservation always did. The export has two more columns at the end, `identifier_type` and `identifier`.

**Reservation notes.** If Jen was pointed at the wrong Kea database when 7.3.0-beta.3 first matched notes to reservations, correcting `[kea_db]` now puts the notes right at the next read; Health says how many were matched again.

**Health** has a new check, "Leases Kea stops on", which is green unless Kea's MySQL lease table holds a row with no hardware address.

**Scripts.** The changed words are listed in the CHANGELOG entry under "Words a script may match": the export's header line, the import's audit detail, `source` on REST reservations, and the 409 for a REST delete by row id on an install that does not read reservations from Kea's database.

## 7.3.0-beta.3: a reservation is named by its key, and two faults of 7.3.0-beta.2 are fixed

One step (7.3.0-beta.3). Migration 42 runs by itself. No helper build, no sudoers line. An install on Kea's MySQL database has nothing to do.

**If you run 7.3.0-beta.2 and read leases from Kea itself on a Kea whose leases are in MySQL, or were about to switch to that, upgrade first.** kea-dhcp4 3.0 and 3.2 stop when they are asked over the API for a lease whose hardware address is NULL in their MySQL lease table, and 7.3.0-beta.2 asked. Kea does not write such a row itself; a hand edit, another tool or a restored table can. Jen now looks first and does not ask: the page says how many such leases there are and the statement that finds them. `docs/troubleshooting.md` has the steps.

**Reservation notes are matched to their reservations once.** A note is now held by its reservation's key (the subnet id, the identifier's type and the identifier), not by a row id of Kea's database. The first time the Reservations list, an edit, an export or Health is opened after the upgrade, Jen reads each note's reservation from Kea's database and moves the note to its key. Nothing needs to be run. If Kea's database does not answer at that moment the notes wait, and Health's new check **Reservation notes** says how many. A backup of Jen made before this release restores the same way.

**Bookmarks and scripts.** `/reservations/edit/<number>` is redirected to `/reservations/edit/<key>`. A script that POSTs to `/reservations/delete/<number>` or `/reservations/edit/<number>` now gets a 307 to the key's URL and must follow it. The bulk forms post `res_keys[]`. In the REST API every reservation has a `key`, `DELETE /api/v1/reservations/<key>` is new, and `DELETE /api/v1/reservations/<host id>` works as before.

**A reservation by client identifier, DUID, circuit id or flex id** can now be edited and deleted in Jen. Until this release both failed with Kea's "not found", because Jen sent every reservation to Kea as one by hardware address.

**Health on an install with no Kea database** no longer shows "Kea database: FAIL". The check is skipped there.

**What the notes of 7.3.0-beta.2 got wrong** is listed in the CHANGELOG entry. The two that may matter to you: the value that makes Jen read leases from Kea itself is `[kea_db] leases = no` (a hand-written `leases = kea` means the database; use the card), and on Kea itself two leases with the same sort value may come in a different order than from the database, so the second page of a list can differ between the two.

## 7.3.0-beta.2: leases from a Kea with no database, a released lease is deleted, and the sign-in pages' new look

Two steps (7.3.0-beta.2). No migration, no helper build, no sudoers line. An install on Kea's MySQL database has nothing to do and reads what it read.

**Releasing a lease now deletes it.** Release and bulk release delete the lease. Earlier releases set its row to state 1, which Kea reads as "declined": the address stayed out of the pool until the old lease ran out, and the Problems page listed it. If a script of yours looks for released leases as rows in state 1, it finds none now.

**A release is also refused for a client reserved by its client identifier.**

**If you run 7.3.0-beta.1 with `[server] threads` at 10 or more, upgrade.** Ten requests of five kinds at one slow moment of Kea's database could stop every page that reads it until a restart. The default of 8 threads does not reach it. No stable release has the fault.

**A new Health check, "Where Kea keeps its data".** It compares where Jen reads Kea's leases and reservations with what Kea itself says. It is green on the usual MySQL install. If your Kea names no MySQL hosts database, it is a warning: reservations in Kea's configuration file are not shown by Jen (they never were; reading them is the next beta). If it fails, the card under Settings, Kea says what to change.

**A Kea with no MySQL database can be connected.** In the setup wizard leave Kea's database empty. Leases, the dashboard, Subnets, Devices, search and alerts then work from Kea itself, which needs Kea's lease commands hook (`libdhcp_lease_cmds.so`). Reservations are not read on such an install in this beta, and its Reservations pages say so. `docs/admin-guide.md`, "Where Kea keeps its data", has the whole of it.

**Settings, Kea, "Where Kea keeps its data"** is where a superadmin sees all of this and changes where leases are read. Jen checks the change before it saves. Do not edit `[kea_db] leases` or `[kea_db] reservations` by hand.

**A page that cannot read Kea's leases says why**, where it said "Check server logs". The REST API answers 503 with the same sentence in that case; every other failure is still 500. A client of the API that treats any 5xx as a failure needs no change.

**The sign-in pages look different.** Jen's new logo, a dark card and a waterfall of ones and zeros. Nothing to do. Settings, Appearance, Login Page changes the colors and switches the animation off. A logo you uploaded under Branding is now shown on the sign-in pages too.

**cryptography 51.** A new install and an upgrade now get cryptography 51.0.0. It no longer reads a certificate whose name is a NumericString that holds letters, or an IA5String that holds a non-ASCII letter. If you gave Jen a CA you made by hand with such a name, Jen now calls it "not a certificate". Jen's own CA is not affected.

**Use next free** no longer offers an address Kea's own configuration reserves, nor the address of a lease that never expires.

## 7.3.0-beta.1: one door to what Kea keeps, the Kea logging card with any logger entries, and three small additions

Ten steps (7.3.0-beta.1). It adds one migration (41, one nullable column `users.last_login_at`; it runs by itself and touches no existing row), no helper build and no sudoers line. Three dependency floors rise (gunicorn 27.0.1, paramiko 5.1.0, PyMySQL 1.2.4); `install.sh` and the in-app updater install them. There is nothing for you to do, with one exception named under "A blank Kea database host". What you may notice:

**Nothing, from the largest change.** Every read and write of Kea's leases and reservations now goes through one place in Jen's code. Each statement moved with its text unchanged, and two records written before the move hold every answer to what it was. Reading leases or reservations from a Kea with no database is not in this beta.

**A blank Kea database host.** A blank `[kea_db] host` now means "no Kea database". Earlier releases dialed Jen's own machine for it. If you edited `jen.config` by hand to a blank host and Kea's database is on Jen's own machine, write `host = localhost`. An install made by `install.sh` and `/setup` is not affected.

**The Kea logging card with logger entries of any name.** This replaces what the 7.2.2 section below says about logger entries of their own. Jen no longer matches logger names: it asks Kea for every line the severity allows and takes either one, so an entry named `commands` or `dhcp4`, or an entry that diverts nothing, no longer gets a working change put back. When no asked line arrives and the configuration has logger entries besides `kea-dhcp4`, choose a file name that does not exist yet: Kea creates it, and that is the proof. At INFO or DEBUG you may meet up to four ERROR lines, `DHCP4_PARSER_FAIL ... jen-log-proof-...`, in Kea's log when the first read did not find Jen's line (this page said one until 7.3.0-beta.3; Jen asks up to four more times).

**The card says what Jen read.** A kea-dhcp4 that is stopped behind a Control Agent is told as not answering. A file that was never created, and a file that could not be read over SSH, each have a sentence of their own.

**Reserved means reserved by hardware address.** On Leases, Devices and the dashboard, a reservation by client id, circuit id, flex id or DUID whose bytes equal a client's hardware address no longer marks that client Reserved. An account restricted to some subnets counts a reservation only in a subnet of its own that Jen's `[subnets]` names; in that one setup a Reserved mark can go away, and with it the refusal to release that lease.

**Releasing one lease of a client with a reservation is refused**, as the bulk release already was. `POST /users/set-role/<id>` refuses a single sign-on account, whose role the identity provider sets at every sign-in.

**Last sign-in on the Users list.** A new column. It shows a dash until each account next signs in.

**Export CSV on the audit log.** Settings → Logs downloads the events the filters match as `jen-audit-log.csv`, 100,000 at most. Each export is itself an audit event.

**Use next free on Add Reservation.** It fills in the lowest free address inside the chosen subnet's pools. IPAM Lite's own suggestion is the first address outside every pool; the two differ by design.

**A bulk release commits each lease as it is released.** If the database fails half-way, the releases already made stay made.

**If a script reads Jen's output:** the audit notes of `KEA_LOG_OUTPUT` that ended "a logger entry of its own" now end "other logger entries", and a put-back that wrote nothing has a row of its own ("... was accepted by Kea and not proven; the previous logging was already in place, so nothing was put back"). The two card sentences that named `kea-dhcp4.commands` and `kea-dhcp4.dhcp4` are gone. `EDIT_USER` for a single sign-on account reads "timeout=N (single sign-on: role and subnets are the identity provider's, not changed)". `EXPORT_AUDIT_LOG` is a new audit action. Two new GET routes exist: `/settings/logs/export` and `/reservations/next-free`.

## 7.2.2: the Kea logging card on a busy server, and with logger entries of their own

One step (7.2.2). It adds no migration, no helper build and no sudoers line, and there is nothing for you to do. What you may notice:

**A change of where Kea writes its log works again on a busy server.** In 7.2.1 a server that wrote more than about 150 log lines a second had every change to a file put back. Jen now looks for the line it asked for in the last 1000 lines of the file, not the last 60.

**A logger entry of its own for `kea-dhcp4.commands` or `kea-dhcp4.dhcp4`** no longer gets a working change put back. When the configuration has an entry for the commands logger, the line Jen asks for at INFO and DEBUG is one ERROR line, `DHCP4_PARSER_FAIL ... jen-log-proof-...`, from a configuration test Kea refuses and does not apply. It is the check, and nothing is wrong. When both loggers have entries, choose a file name that does not exist yet: Kea creates it, and that is the proof.

**The message of a change that was put back** now tells a daemon that did not answer from a line that was not found, and says how much of the file Jen read.

**If a script reads Jen's output:** the second sentence of a log output change that was put back reads "... and did not find that line in the last 1000 lines of the file, on any of 5 reads. ..." or "... and kea-dhcp4 did not answer on any of 5 tries, so nothing could be proven. ..."; the `KEA_LOG_OUTPUT` audit detail may end "(proven by the file Kea created: a logger entry of its own)" or "(not checked: a logger entry of its own)".

## 7.2.1: a log output change is proven by a line Jen asks for, a lost commit is never a rollback, and the fixes registered at 7.2.0

One step (7.2.1). It adds no migration, no helper build and no sudoers line, and there is nothing for you to do. What you may notice:

**A line from Jen in Kea's log after you change where Kea writes it.** Settings → Kea → Kea logging now proves a change by asking the running kea-dhcp4 to write one line that carries a value made for that change. At severity INFO or DEBUG the line is `COMMAND_RECEIVED Received command 'jen-log-proof-...'`. At WARN or ERROR it is one ERROR line, `DHCP4_PARSER_FAIL ... jen-log-proof-...`, from a configuration test that Kea refuses and does not apply. If you alert on ERROR lines in Kea's log, expect one for each such change.

**At severity FATAL or NONE a change to a file that already exists is put back** unless the logger already named that file and the change takes no output away. Kea writes nothing Jen can ask for at those levels. Choose a file name that does not exist yet, or set the severity to ERROR or lower first.

**The SSH card saves again** on a box whose stored Kea log path is outside `/var/log` while the page hides that field. The stored value is left as it was; correct it in the field when the page shows it, or under `[kea]` in `jen.config`.

**Linking a restricted account to single sign-on** now tells you, before and after, that the identity provider sets its subnets from the next sign-in: the subnets its groups map to, and every subnet when no Subnet Mapping is set. Set the mapping first if the account must stay restricted.

**Migrate, import and restore say what is known.** A migration whose commit was not confirmed says the outcome is not known and no longer says the target was rolled back; look at the target before you migrate again. Every failed migration is in the audit log as `DB_MIGRATE_FAILED`. An import in which one part failed is `DB_IMPORT_FAILED`. After a failed Replace, a snapshot that could be put back only in part is reported as not put back and is kept.

**The support bundle** masks the query values and the fragment of every address, also inside a sentence.

**If a script reads Jen's output:** seven `fix_hint` texts in Health's JSON are sentences now; the `SAVE_INFRA` audit detail may end `log_path=kept`; the `LINK_SSO` detail is longer for a restricted account; the sentences of a log output change that was put back begin "Kea accepted the change on ... but Jen could not prove that it writes to ...".

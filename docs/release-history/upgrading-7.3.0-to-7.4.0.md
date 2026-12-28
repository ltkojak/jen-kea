# Upgrading from 7.3.0

Everything below changed since v7.3.0 — the last stable release before
this one — that you'd actually notice or need to know about when you
upgrade. Run `sudo ./install.sh` on the new tarball (or use the in-app
updater) the normal way; nothing here needs a manual step beyond what's
called out explicitly. See `docs/runbooks.md` for step-by-step
procedures, and `CHANGELOG.md` if you want the full detail behind any
item below. The previous page, covering everything since 7.2.0 through
the 7.3.0 baseline, is archived at
[`docs/release-history/upgrading-7.2.0-to-7.3.0.md`](release-history/upgrading-7.2.0-to-7.3.0.md).

## 7.4.0-beta.5: who sees a global reservation, a daemon you stopped stays stopped, and imports reach every server

One step (7.4.0-beta.5). It adds no core migration and no sudoers line, and Kea host helper build 27. Seven bundled plugin releases ship with it (IPAM Lite 1.10.1, Presence 1.4.1, Wake & Actions 1.4.1, Local DNS Sync 1.3.4, Host Watchdog 1.3.3, Network Discovery 1.5.1, Switch Port Locator 1.2.1); an install updates them with Jen. What to do and what you may notice:

- **Press Update helper** (Settings, Kea, SSH) on each Kea host, for build 27. Build 27 lets Jen put an investigation logger back without ever starting a daemon you stopped. A host on an older helper is still asked whether the daemon runs, but a stop that lands between that question and the restart is closed only by build 27.
- **On a Kea host with only the legacy sudoers line, Jen no longer restarts kea-dhcp4** when investigation logging ends and a reload does not take. The documented line grants `try-restart` for kea-dhcp6 and not for kea-dhcp4. The file is restored; restart the daemon yourself when you want it.
- **The newer of two copies of a plugin runs.** A copy you installed from Settings, Plugins that is older than the one Jen ships is left in place and not loaded, and the page says so. Presence adds one table (its migration 5).
- **Going back to 7.3.2:** if IPAM Lite has entries in IPv6 subnets, delete them first. 7.3.2 and the plugins of its time read them as entries of the IPv4 subnet with the same number.
- **The global reservation fix is in Jen, not in the plugin alone.** IPAM Lite 1.10.1 on an older Jen still shows the holder, so update Jen.
- **An import is now written to every server that is not Read-only, or to none.** Reservations that could not be added wait on the page of waiting imports for thirty minutes, and a restart of Jen forgets them.
- **If you delete subnets, their ids now leave the subnet lists of accounts and API keys.** Lists that already hold the id of a subnet you deleted before are not changed; look at them if you have added subnets back with old ids.
- **A Kea host whose clock is ahead** is counted once per refusal again. More than fifteen hours ahead it is counted short, and the Problems card says so.
- **More than one HA pair on one Jen is not supported**, and the Servers page now says so.

## 7.4.0-beta.4: Explain, Trace, Problems and investigation logging for DHCPv6, the IPv6 importers, and plugins that know IPv6

Three steps (7.4.0-beta.4). It adds migration 47 (automatic: `client_problems` gains a DUID and a wider address column, no row is touched), Kea host helper build 26 and no sudoers line. Six bundled plugin releases ship with it (IPAM Lite 1.10.0, Wake & Actions 1.4.0, Presence 1.4.0, Network Discovery 1.5.0, Local DNS Sync 1.3.3, Host Watchdog 1.3.2); an install updates them with Jen. What to check, and what you may notice:

- **A reservation 7.4.0-beta.3 imported into a hosts database with a text option that holds a comma or a backslash reaches clients wrong, and this release does not repair it.** Importing the file again does not repair it (a subnet already in Kea is skipped with its reservations), and Edit reservation has no field for the option. A superadmin can list the affected DHCPv4 reservations at `/tools/explain/reservation-text` (7.4.0-beta.5 and later); change them with Kea's own reservation commands, or delete that subnet's reservations and the subnet and import again. An install that never ran beta.3 can still have a text with a comma that 7.3.2 imported into a hosts database, which Kea cuts at the comma; the list shows those too.
- **Update the Kea host helper to build 26** (Settings, Kea, SSH, Update helper; the by-hand lines are in the admin guide). An install whose `kea-dhcp4.conf` has no `loggers` entry could not turn investigation logging off on an older helper; build 26 restores such a file as it was. From build 26 a daemon you stopped is left stopped when a session ends.
- **Over Live API, a change whose answer was lost is asked of the daemon and finished at once when the daemon runs it.** Where it cannot be proved, the server reads NOT PROVED and its line says what Jen read and whether Settle it now or a restore from Config history is the way out.
- **An HA server whose partner is gone no longer reads healthy**, and the alert for the state in between is sent after fifteen seconds of it.
- **With IPv6 on:** investigation logging, Trace, Explain and the Problems inbox reach kea-dhcp6 and a DHCPv6 client; the Subnets page imports a `dhcpd6.conf` and a Windows DHCPv6 export (the Windows half has not been checked against a real server's export, and says so); IPAM Lite shows an IPv6 subnet as a prefix.
- **With IPv6 off** none of the IPv6 pages, buttons or Health rows exist. IPAM Lite 1.10.0 and Presence 1.4.0 still run their own migrations (a family column, wider address columns; no row is changed).

## 7.4.0-beta.3: kea-dhcp6 is configured from Jen, DDNS settings need every subnet, and a text option keeps its commas

Three steps (7.4.0-beta.3). It adds migration 46 (automatic: two nullable columns of Jen's own database), Kea host helper build 23 and no sudoers line. Three bundled plugin releases ship with it (Local DNS Sync 1.3.1 and 1.3.2, Host Watchdog 1.3.1); an install updates them with Jen. There is nothing you must do. What to check, and what you may notice:

**An admin limited to some subnets can no longer save DDNS settings.** DDNS naming (kea-dhcp4 and kea-dhcp6) and D2's domains and TSIG keys are settings of the whole daemon, so they need an admin with every subnet. Such an admin sees the Naming and D2 Configuration tabs with their values and the sentence "DDNS naming needs access to all subnets." or "D2 configuration needs access to all subnets.", and no button that changes anything. In 7.3.2 and earlier the save was open to them; if you gave someone a subnet limit and relied on them to keep DDNS going, give the account every subnet or let another admin do it.

**A text option is written with its commas escaped.** Kea sends only the text before the first comma of a single-text option, so a time zone or a bootfile URL with a comma in it reached clients cut short. Jen now writes a comma and a backslash in IPv4 options 12, 40, 47, 60, 66, 67 and IPv6 options 41, 42, 59, 103 the way Kea reads them, and shows the text as you typed it. A value an earlier release or your own hand wrote with a bare comma is shown as it is written, with the note "Kea sends this value only up to its first comma. Save it here to send all of it."; set the option again to send the whole text. If on 7.3.2 or earlier you typed `a\,b` to send a comma, type `a,b` now: Jen writes the escape, and `a\,b` typed here sends a backslash and a comma.

**Move a subnet with the Move button.** Choose a network, then press Move. A key press on the dropdown no longer moves a subnet. In 7.3.2 and earlier, and in the earlier betas, the Move dropdown moved a subnet to the top level whatever network you chose (take a subnet out of its shared network by mistake: move it back), the Reservations CSV import and its dry run sent no file, and the IP map's picker and the Problems filters did nothing. All of these work now.

**Deleting a class refuses more.** A class that an option's `client-classes` list, another class's `test` or `template-test`, a pool, a shared network or a reservation in the file still names is refused, with the list of what names it.

**The DDNS Naming form refuses what Kea cannot use.** A D2 port that is not a whole number from 1 to 65535, a `hostname-char-set` Kea does not accept (checked in Kea's own dialect, not Python's) and turning updates on over a `max-queue-size` of 0 are refused, with nothing written to any server. The D2 address shown is the one Kea holds (127.0.0.1 when the file leaves it out) and is written only when you change it. `\d`, `\w` and `\s` are letters in Kea's patterns, and the form says so.

**Option limits.** One option is at most 60,000 bytes, and an IPv4 list of addresses or routes at most 255 bytes. A custom code that Kea refuses whatever the value is refused with a sentence.

**A change that Kea refuses over Live API is followed by the previous configuration.** A refusal at the lease database or when D2's client starts could leave kea-dhcp4 up and answering no DHCP, or holding the refused configuration. Jen now sends the previous configuration again and proves it. If it cannot, the line says to restart Kea on that host.

**On Live API, a subnet's lifetime can be edited, and a hand-written file is no longer refused for a pool or a comment.** Kea's `config-get` writes a minimum and a maximum lifetime into every subnet, and an edit of the lifetime alone was refused by Kea, so the Edit page's lifetime failed on a server in Live API mode (kea-dhcp4 too, in 7.3.2 and earlier; nothing was changed by the refusal). Jen now moves the two bounds with the lifetime when both equal the old value, and leaves a range you wrote for Kea to judge. Also, a file with a pool written as a range that is exactly a prefix, a `comment` key, or a lower-case kea-dhcp6 `server-id` is read as what Kea loaded, so it no longer blocks Live API changes for that server.

**kea-dhcp6 has its own write mode.** If you want kea-dhcp6 changed over Kea's API (no SSH, no restart), switch it on its server's Write mode card, in the second block headed with the server's name and "(kea-dhcp6)". Nothing changes on upgrade: a server whose kea-dhcp4 is on Live API keeps kea-dhcp6 on File over SSH until you switch it. First press **Update helper** (Settings, Kea, SSH) on that host: helper build 23 lets Jen prove kea-dhcp6's file by the daemon's own load time, and build 22 cannot. A kea-dhcp4 host needs nothing.

**IPv6 pages, with IPv6 on.** Subnets adds, moves and deletes IPv6 subnets, shared networks and delegated-prefix pools; DHCP Options, Client Classes and DDNS Naming have an IPv4 / IPv6 switch. Each IPv6 write goes to every server by that server's own kea-dhcp6 mode. With IPv6 off none of it is there.

**HA for kea-dhcp6 is shown and alerted on, not operated.** With IPv6 on and more than one server, the Servers page shows each kea-dhcp6's HA state and Health has "kea-dhcp6 HA state healthy". The HA failover alert covers kea-dhcp6 too, and its message names the daemon. The action buttons stay kea-dhcp4's. A kea-dhcp6 that runs no HA hook is simply not a member.

**Accounts and keys can be given an IPv6 subnet by its own id** (migration 46). Every account and key starts with none, and sees what it saw. The API keys page says "No IPv4 subnet" for a key that has none (it said "All subnets"). A lifetime or an unsigned option typed as `+5` is refused, and so is IPv4 option 119 made only of commas.

**Local DNS Sync 1.3.2 and Host Watchdog 1.3.1.** One name that two clients send is one client's records in both families, and an IPv6 target behind a router that says "no route to destination" is a host that is down. Update Jen first.

## 7.4.0-beta.2: kea-dhcp6 is monitored, and the REST API and three plugins reach IPv6

Two steps (7.4.0-beta.2). It adds migration 45 (automatic: four columns and one table of Jen's own database), no helper build and no sudoers line. Four bundled plugins have a new release (Local DNS Sync 1.3.0, Host Watchdog 1.3.0, Switch Port Locator 1.2.0, Wake & Actions 1.3.1); an install updates them with Jen, and their own migrations run when they load. There is nothing you must do. What to check, and what you may notice:

**A stopped kea-dhcp6 now alerts.** The channels that take the Kea down and Kea up alerts take them for kea-dhcp6 too, for each server. If a server has a kea-dhcp6 address under Settings, Kea and runs no kea-dhcp6, remove the address, or the server reads as down. With a Control Agent a server that runs none is recognized and left out.

**On Kea 3.2 and 3.3, a kea-dhcp6 address that reaches kea-dhcp4 reads as down.** Until now it read as up. Check the address under Settings, Kea if the Health row "kea-dhcp6 reachable" turns red after the update.

**Health has one more row while IPv6 is on.** "kea-dhcp6 reachable"; with IPv6 off the Health page is the one it was. A kea-dhcp6 that neither answers nor refuses makes Health wait up to twenty seconds for each such server (ten for the answer, ten for the check of Jen's IPv6 subnet map against kea-dhcp6's configuration). The Dashboard's Needs attention card asks no kea-dhcp6: it reads what the alert loop last learned. The Dashboard's counts of IPv6 pools may still wait up to ten seconds for such a server.

**IPv6 reservation counts may read "Not read."** Where kea-dhcp6 keeps reservations in a database and Jen could not read the ones in its configuration file, Jen no longer counts the database's rows alone. On an install in direct mode with no kea-dhcp6 address this is every IPv6 reservation count: give the server a kea-dhcp6 address under Settings, Kea.

**`/metrics`:** `jen_subnet_reserved_hosts` prints no sample while the reservations of Kea's configuration file could not be read: a scrape shows a gap where it showed a low number. Series for IPv6 pools of a finite size are new.

**DNS Sync publishes no AAAA record until you turn it on,** for each DNS server, under Network, DNS Sync. If a sync now fails with a sentence about its ledger, the database was refusing those writes before the update too, and it was not said.

**Switch Port Locator keeps a switch's last complete result** when a poll does not finish. A switch whose row says the walk did not finish on every poll was being stored from partial answers before: check its SNMP community and its agent.

**The REST API has IPv6 routes** (`/api/v1/subnets6`, `/leases6`, `/reservations6`). An existing key reaches an IPv6 subnet only if it has every subnet, or the IPv4 subnet that IPv6 subnet is paired with.

**A plugin of your own** that will read IPv6 imports the new names of `jen.plugin_api` and sets `requires_jen` to `7.4.0` and tells its operators to be on 7.4.0-beta.2 or later: the version check cannot tell beta.1 from beta.2, so a 7.4.0-beta.1 box meets `requires_jen: 7.4.0` and has no IPv6 reads. Update Jen to 7.4.0-beta.2 or later first.

## 7.4.0-beta.1: IPv6 leases and reservations wherever kea-dhcp6 keeps them

One step (7.4.0-beta.1). It adds migration 44 (automatic: one column of Jen's own database two characters wider), no helper build and no sudoers line, and it ships no plugin update. There is nothing you must do. What to check, and what you may notice:

**If kea-dhcp6 and kea-dhcp4 keep their data in different places, check `[kea6_db]` in `jen.config`.** Jen decides where to read IPv6 from that section alone. A `[kea6_db]` with a `host` line of its own is read as kea-dhcp6's MySQL database (leases and reservations) unless it says `leases = no` or `reservations = no`. A `[kea6_db]` with no `host` line is `[kea_db]`, and follows `[kea_db] leases` and `[kea_db] reservations`. So: a kea-dhcp6 on a lease file beside a kea-dhcp4 on MySQL needs `leases = no` under `[kea6_db]` (and `reservations = no` if kea-dhcp6 has no hosts database Jen can read), or the IPv6 lists show that database's empty tables. Every other arrangement needs nothing.

**An install with `[kea_db] reservations = no` and no `host` line in `[kea6_db]`.** If kea-dhcp4 keeps its reservations in its configuration file (`[kea_db] reservations = no`) and `[kea6_db]` has no `host` line, `[kea6_db]` is `[kea_db]` and says no too, so Jen asks kea-dhcp6 itself for IPv6 reservations. 7.3.2 read them from the tables of the database. That needs the `host_cmds` hook library in kea-dhcp6's configuration when kea-dhcp6 keeps reservations in a hosts database; without it the IPv6 Reservations page says Not read. and names the hook. Reservations in kea-dhcp6's own configuration file are read either way. To keep reading the tables, write `reservations = yes` under `[kea6_db]` or give `[kea6_db]` a `host` line of its own; to keep asking kea-dhcp6, load `libdhcp_host_cmds.so` in its configuration.

**An install with no MySQL database of Kea's now has IPv6.** Leases need the `lease_cmds` hook library in kea-dhcp6's configuration, and reservations in a hosts database need `host_cmds`; each daemon loads its own. The pages say which is missing. Reservations in kea-dhcp6's configuration file need neither to be read; changing them needs an SSH host for the Kea server, and restarts kea-dhcp6, or (from 7.4.0-beta.3) kea-dhcp6 switched to Live API on its server's Write mode card, which changes it with no restart.

**The IPv6 pages say "Not read." where they said nothing or "0".** A kea-dhcp6 that is stopped or unreachable shows as "Not read." with the reason on the lists, the cards and the Investigation page. Health has a "kea-dhcp6 reachable" row for it too.

**With two Kea servers that are not an HA pair,** a first server that is slow to answer is no longer replaced by an HA pair's primary for a while. With a standalone first server and an HA pair beside it, 7.3.x read the pair's primary; 7.4.0 reads the first server.

**`/metrics`:** the IPv6 series print a `0` for a subnet with no lease or reservation when the count was read, and no line when it was not. Review a rule that used `== 0` or `absent()` on `jen_subnet6_active_leases` or `jen_subnet6_reserved_hosts`.

**If a script reads Jen's output:** the REST 502 for a Kea that was not reached carries `transport`; two of Jen's own sentences no longer begin "Kea refused".

## 7.3.2: Pillow is no longer installed, and a second Kea server answers only as an HA partner

One step (7.3.2). It adds no migration, no helper build and no sudoers line, and it ships no plugin update, and there is nothing for you to do. What you may notice:

**Pillow is no longer a requirement.** The picture on the MFA enrollment page is drawn without it. An install that is updated has no Pillow either: each release gets a new virtualenv. (Corrected after 7.3.2: this paragraph said an updated install keeps its copy and that `pip uninstall pillow` in Jen's virtualenv removes it. It does not keep it, and there is nothing to uninstall.)

**With two Kea servers that are not an HA pair, a stopped first server is "did not answer".** Until now Jen read the second server in its place and showed that server's leases, reservations and configuration as the answer. An HA pair is unchanged: a partner that answers `ha-heartbeat` stands in. If you run two Kea servers that share nothing and relied on Jen moving to the second one, that no longer happens: the second server's own data was never the first one's.

**A reservation moved from Kea's database into its configuration file by hand** is in the next CSV export, the next DDNS Reconcile and the next plugin run; for up to ten seconds after such a move it could be left out.

**If a script reads Jen's output:** a REST create or delete of a reservation that met a redirect, a timeout or a refused connection answers 502 with the reason alone as `error`; it no longer begins "Kea refused the reservation: " or "Kea refused the deletion: ". A refusal by Kea itself still does.

## 7.3.1: no redirect is followed to Kea or to a DDNS provider, and a stopped Kea refuses the reservation exports

One step (7.3.1). It adds no migration, no helper build and no sudoers line, and it ships no plugin update. What you may notice:

**If the address you saved for Kea answers with a redirect, save the address it redirects to.** Kea never answers its own API with a redirect, so this is a reverse proxy in front of it, most often one that sends `http://` on to `https://`. Until you do, the dashboard, Settings → Kea, Leases, Reservations and Subnets say "Kea's address answered with a redirect (HTTP 307). Jen does not follow one ...", Kea Servers shows the server as Offline, and Health shows it as not answering. Settings → Kea, the server's API address: the form asks for the API password again (a saved password is never sent to an address it was not typed for), it needs a superadmin who signed in recently, and Jen is restarted afterward.

**The same for the DDNS page's lookup.** With Technitium, Pi-hole or AdGuard Home as the provider, an address that answers with a redirect gives "Lookup failed: the DNS server answered with a redirect ...". Settings → Kea → DDNS, the provider's address.

**With Kea stopped, the reservation CSV exports and DDNS Reconcile are refused** ("Kea ... did not answer ...") on every install that reads reservations from Kea's database, and the plugins that read reservations (DNS sync, IPAM, Network Discovery, Watchdog, Wake-on-LAN) get an error for that run. Until now an install with no reservation in Kea's configuration file went on. Start Kea and they answer again.

**If a script reads Jen's output:** a Kea command that met a redirect answers `"result": 1` with `"transport": "error"` and the sentence above as `text`; the lookup's sentence begins "Lookup failed: the DNS server answered with a redirect".

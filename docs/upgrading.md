# Upgrading from 7.4.0

Everything below changed since v7.4.0 — the last stable release before
this one — that you'd actually notice or need to know about when you
upgrade. Run `sudo ./install.sh` on the new tarball (or use the in-app
updater) the normal way; nothing here needs a manual step beyond what's
called out explicitly. See `docs/runbooks.md` for step-by-step
procedures, and `CHANGELOG.md` if you want the full detail behind any
item below. The previous page, covering everything since 7.3.0 through
the 7.4.0 baseline, is archived at
[`docs/release-history/upgrading-7.3.0-to-7.4.0.md`](release-history/upgrading-7.3.0-to-7.4.0.md).

## 7.4.4: an option value that a change could still erase, a Kea the Install button could remove, and imports refused or taken by mistake

Most installs need no step (7.4.4); each item says which do. No migration, no configuration change and no new sudoers line. The Kea host helper is build 28. No plugin comes with it.

**1. If Install on 7.4.3 or earlier removed ISC's Kea from an Ubuntu 26.04 host, put it back before you press Install there again.** See `docs/troubleshooting.md`, "An Install of 7.4.3 or earlier removed ISC's Kea and DHCP stopped": the script there copies your configuration and leases before it changes a package. A second Install by an earlier release puts the configuration at risk. Ubuntu 22.04 and 24.04 were not affected.

**2. Update the helper on a Kea host before you press Install there.** Install is the button beside a daemon the host lacks (Settings → Kea, card "Kea Package Status", and Author Kea Config). Jen sends it only to helper build 28 or later; the line of an older host says so. Press **Update helper** on that host's row (Settings → Kea, card "SSH to the Kea server", table "Kea host helper"), then Install again. Where a host is in the state of item 1, or an apt run on it stopped half way, build 28 installs nothing and the line says what to do. A host that has its daemons needs nothing for this: every other operation works on build 27 as before. If a host still has the legacy grant (`/etc/sudoers.d/jen-kea`), delete its `apt-get` line: Jen no longer uses it.

**3. A Live API server that shows an option with no value beside sub-options of that option may refuse its next change until Kea has been restarted once.** (Once now, and once again each time a program beside Jen gives Kea a configuration.) This is option 43 with sub-options at its own level, as PXE and a UniFi controller address are usually written (and options 82 and 122; for IPv6 45, 56, 66, 94, 95, 96). The notes of 7.4.3 said this layout needs nothing; that was wrong. Jen sends nothing and says why. Restart Kea on that host and try again. A server that took a change on 7.4.3 since Kea last started is not refused, unless something else (a session of investigation logging, a reload, another program) has given Kea a configuration since, or the clocks of the two machines are more than two seconds apart. Do not delete the option to get past the sentence: where Kea's file holds bytes there, the sentence says File over SSH instead.

**4. Such a server with no SSH host is refused after every restart of Kea** until it has an SSH host (Settings → Kea). After you give it one, its Write mode card asks for the readiness check again.

**5. Turning investigation logging on may be refused on a Live API server,** where the reload it ends with could end a value that only the running Kea holds, or replace it by another one that Kea's file has. The sentence names the option. Make Kea's file say what you want there (no value, if none is meant to be there), restart Kea once and turn logging on again. It is also refused where the running Kea has something its file does not hold (another program changed it over the API and wrote no file). The sentence names the places, and a superadmin who wants the file to win ticks one box and goes on. The switch from Live API to File over SSH asks the same. Turning logging off is never refused.

**6. After a session of investigation logging, a Live API server takes changes without a restart of Kea,** once the helper on its host is build 28 (press **Update helper**), and it takes them while logging is on. Two cases are left. A server that shows an option with no value refuses changes while logging is on, as before: wait until the session ends, or restart Kea on that host (the session goes on and still ends at its time). And after the session such a server, on a Kea that logs to stdout (ISC's packages set it up so) or above INFO, is still refused until Kea is restarted. A `kea-dhcp4` logger that writes INFO to a file under `/var/log/kea` with `flush` true lifts it. If 7.4.3 left a server refusing changes after a session or after one slow answer, restart Kea on that host once.

**7. An import into two or more servers may now be refused where 7.4.3 took it,** when the servers differ in a client class, in a neighboring subnet of a shared network the import touches, in a server-wide setting that decides what a client is given, or in the global reservations while `reservations-global` or `early-global-reservations-lookup` puts them to use. The sentence names what differs, each server's value and both ways out. Imports that 7.4.3 refused over an option written by name on one server and by code on the next, or over the spelling of a value, are now taken; the few spellings that are still compared as written are in `docs/troubleshooting.md`.

**8. The installer reads dpkg's own status.** Nothing to do on a box that is installed. On a machine where MariaDB was removed and not purged, it installs MariaDB again on the data that was there: see `docs/installation.md`.

**9. If your address pools have options, client classes or an id of their own, look whether they are still there.** Every save of the Edit Subnet page for IPv4 in 7.4.3 and earlier, whatever it changed, erased all of a pool but its range and reported success; for IPv6 every save before 7.4.0 did, and since then a changed first pool or delegated-prefix pool. The update does not put anything back. Open Kea's file on the Kea host, or your own copy of it, and look at the `pools` of each subnet you ever saved in Jen. An older state is in two places: Servers → Config history, where Jen kept revisions, shows what each change took out, and `kea-dhcp4.conf.jen_backup` beside Kea's file is the file as it was before the last change over SSH. Take the lost keys of the pool from there and put them into the file by hand: restoring a whole revision also undoes every change since. An option you set on the Options page may have lost `always-send` or `never-send` the same way (IPv4), and a reservation in Kea's hosts database that held its DNS servers as bytes may have lost them when its host name was edited. If a program of yours that talks to Kea with a user of its own is answered 401 since the control socket was set in Settings → Kea, that save took its user out of `control-sockets`: put it back in Kea's file.

**10. With two Kea servers, a save of the IPv4 Edit Subnet page writes only the fields you change.** Until 7.4.3 it wrote every field to every server, which made the second server's values equal to the page's. If you relied on that, change the field to the value you want and save. If the page shows that value already, change it to another one, save, change it back and save.

**11. If a Kea 3.0 host has a direct socket or a TSIG key that was set up through Jen, do one more step before you upgrade Kea to 3.2.** Jen's forms write the socket's user name and password, and the TSIG secret, into Kea's configuration in clear text. Kea 3.0 runs that. Kea 3.2 and later does not start on it, so DHCP would stop at the upgrade, and the guide of earlier releases did not say so. Nothing changes while Kea stays on 3.0. After the update to 7.4.4, press **Refresh** on the Health Center as an admin: the row **No credentials in clear text** names each daemon this is true of. The steps are in `docs/admin-guide.md`, "Credentials in files on the Kea host": they work on Kea 3.0 too, so they can be done days before the upgrade, and nothing has to be changed in Jen.

**12. On Kea 3.2 or later, "Set up direct socket", the starter configuration in direct mode and the TSIG key form are refused by Kea.** That is not new. The pages and the message now say why, and the same steps show how to add the socket or the key by hand. Jen then works with it, Live API included. Do not remove a socket there to set it up again, as some messages used to say: the form cannot put it back. "Changing a socket by hand" in the guide has the steps for another port, address or certificate. Jen does not write these files itself in 7.4.4.

**13. "Ready for Kea 3.2" is gone from Settings → Kea.** That page does not read Kea's configuration, so it could say it of a server that would not have started. It still counts the actions it can see. A script that reads `ready` from `/api/v1/health/readiness` gets false until the configuration of every daemon Jen knows of was read and is clean; `unread` in the same summary says that a reading is missing. One daemon may run without Jen knowing: a kea-dhcp-ddns with no address in Jen, on a site where Kea sends no DNS updates that Jen sees. It does not hold `ready` back. The row names it as "Not looked at" until an admin presses **Refresh**, and then says what its file holds, or that the host has none.

**14. If Kea's file had a letter such as é typed into it as it is, look whether it is still right.** This is about File over SSH only, and only about text outside plain ASCII: an option's value, a class name or its test, a note, a database password. Every save in 7.4.3 and earlier, whatever it changed, wrote such a letter back as `\u00e9`, which Kea reads as another text, with success reported. The update does not put it back. Look for `\u00` in Kea's file on the Kea host: `sudo grep -n '\\u00[89a-f]' /etc/kea/kea-dhcp4.conf`. (`\u00c3\u00a9` is é as two bytes, the way 7.4.4 writes it, and right.) Where a single `\u00e9` was meant as two bytes (UTF-8, what an editor writes), type it into the file by hand again and restart Kea. Then press **Update helper** for that host: until you do, Jen refuses a save over a file with such a letter, and refuses to turn investigation logging on there, and writes nothing. If logging is on during the update, press it before you type the letter: when logging ends, by **Turn it off** or at its deadline, an older helper writes the letter back wrong once more. Jen's pages show one character for each byte, so that é reads as Ã© there; that is right, leave it.

## 7.4.3: an option value that an update could erase, a MySQL server the installer could remove, and imports checked by what each server runs

One step (7.4.3). No migration, no configuration change, no new sudoers line and no helper update: the Kea host helper is still build 27. No plugin comes with it.

**1. From 7.4.0 or 7.4.1 with a server on Live API, update to 7.4.3 and not to 7.4.2.** On 7.4.2 the first change to such a server could erase an option value that 7.4.0 had saved over Live API, and the line said the change succeeded. If you already run 7.4.2 and saved a change to a Live API server on it, look at the options with sub-options that were written as raw bytes there (43, 82, 122; for IPv6 45, 56, 66, 94, 95, 96): a value 7.4.0 saved over Live API may be gone from the running Kea, and Jen has no copy. Save it again.

**2. A Live API server that shows an option with no value may refuse its next change until Kea has been restarted once.** Jen sends nothing and says why. Restart Kea on that host, or delete the option on the Options page if it is not needed. A server with no such option needs nothing. *(Corrected in 7.4.4: this page also said option 43 with sub-options at its own level needs nothing. It is the layout in which 7.4.3 could still erase a value; see 7.4.4 above.)* After the restart Jen knows what the running Kea holds and changes go as before.

**3. Before that restart, read what the line says.** A value that 7.4.0 saved over Live API for an option Kea does not report is in no file. It is served until Kea restarts and is gone afterward. If you need it, write it down first and put it in Kea's file. See `docs/troubleshooting.md`.

**4. Turning investigation logging on or off reloads Kea's file.** On a Live API server that shows an option with no value, the next change is then refused until Kea has been restarted. *(Corrected in 7.4.4: this page said nothing is lost by the refusal. The reload itself could end a value that is in no file; 7.4.4 refuses the turn-on there, and refuses later changes only where item 6 of 7.4.4 above says so.)*

**5. An import into two or more servers may now be refused where 7.4.2 took it,** when the servers would serve the imported subnets differently: different global settings or options, client classes in another order, a different `user-context`. The refusal names what differs and on which server. Some imports 7.4.2 refused by mistake are now taken.

**6. The installer no longer removes a MySQL server to install MariaDB.** Nothing to do on a box that is already installed. If an earlier installer did this to you, nothing was deleted: see `docs/troubleshooting.md`, "An installer of 7.4.2 or earlier removed your MySQL server".

**7. The update itself still runs with the updater you already have.** From the next update on, the updater tells apt to remove nothing when it installs a package.

## 7.4.2: a fresh install on 22.04, a Live API server that could be locked, and imports refused by mistake

One step (7.4.2). No migration, no configuration change, no new sudoers line and no helper update: the Kea host helper is still build 27. No plugin comes with it.

**1. Look for a waiting change before you update.** On 7.4.0 or 7.4.1 the notice on the Servers page and the server's Write mode card say when a configuration change is waiting to be settled. From 7.4.2 on, Settings, System, Updates says it too, and links to the server's Write mode card. A change that 7.4.1 could not settle, because the configuration holds an option value Kea does not report, can be ended there with a box that names what is given up.

**2. A server on Live API takes changes again where 7.4.1 refused them all.** That was a server with an option, such as 43, that has no value. Jen now reads the server's file over SSH to tell. 7.4.2 believed a file Kea had written itself, which was a mistake: see 7.4.3 above. A server without SSH is still refused; give it an SSH host, or see `docs/troubleshooting.md`.

**3. A server on Live API without SSH may refuse a change 7.4.1 accepted.** That is when an option 43 with no value is in a subnet and its sub-options are at the global level, or when option 43 is saved in a subnet while the global level holds bytes Kea does not report. Give the server an SSH host, or see `docs/troubleshooting.md`.

**4. An import into two servers may now be taken where 7.4.1 refused it,** and one case is now refused that 7.4.1 took: an empty value that turns off a DDNS or host name setting on one server where the second inherits one. The refusal names the first setting that differs and each server's value.

**5. A new install on Ubuntu 22.04 works again.** Nothing to do on a box that is already installed.

## 7.4.1: Ubuntu 26.04, saves that fail whole, and fixes from 7.4.0

One step (7.4.1). No migration, no configuration change, no new sudoers line and no helper update: the Kea host helper is still build 27. Three bundled plugins come with it: IPAM Lite 1.10.2, Presence 1.4.2 and Network Discovery 1.5.2.

**1. Before you move Jen to Ubuntu 26.04, check your own CA.** 26.04 is now supported. If your mail server, webhook, DDNS provider or single sign-on server uses a certificate from your own CA, its CA certificate needs `keyUsage` (with `keyCertSign`) on 26.04, or the connection is refused. The connection to Kea's API is judged as before. See `docs/troubleshooting.md`, "A server with your own CA is refused after moving Jen to Ubuntu 26.04". After moving the Jen server from Ubuntu 24.04 to 26.04, run `sudo ./install.sh --upgrade` from the extracted tarball of the release you have installed: Jen does not start until you do, because its Python environment was built for 24.04's Python.

**2. A Kea host on Ubuntu 26.04 needs the helper.** sudo-rs does not read two lines of the legacy sudoers grant, so kea-dhcp6 restarts and the log tail do not work through that grant.

**3. You may see an error where a save used to succeed.** A lost database connection or a deadlock could write only part of a save, with no error. It now writes nothing and reports an error. Do the save again.

**4. An import into two or more servers may now be refused.** It is refused when the servers would not end the same. The preview names what differs. Make the files agree and preview again. An import now keeps a client class kea-dhcp4 already has, and adds an option definition for option 43 when your configuration has none.

**5. A limited account sees less.** Explain, the Investigation page, search and the Timeline no longer show a limited account or API key the holder of a global reservation.

**6. Deleting an IPv4 subnet removes more.** The delete now also unpairs any IPv6 subnet paired with it, takes it out of alert channel scopes, leaves its devices and events with no subnet, and deletes its DHCPv4 client problems and its note. It does not change the single sign-on subnet map; it names the groups that still list the ID.

**7. A change Kea accepted and did not confirm reads NOT PROVED,** not ROLLBACK FAILED. **Settle it now** ends the notice.

**8. A server on Live API may refuse a change.** It does so when the configuration holds an option with sub-options, such as 43, 82 or 122, written as bytes that Kea does not report. The message names the option and the place. For option 43, save it again on the Options page. For the others, use File over SSH for that server. See `docs/troubleshooting.md`.

**9. Going back to 7.3.2.** On a Kea host whose clock is ahead, the lines still in the log tail are counted once more. In one measurement, 202 refusals were counted for 131 written.
